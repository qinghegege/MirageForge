// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "vfs/mount_ns.hpp"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>
#include "core/config.hpp"
#include "prop/bionic_prop.hpp"
#include "prop/cow_prop.hpp"
#include "prop/prop_trie.hpp"
#include "vfs/mount_ns_common.hpp"
#include "vfs/vfs_common.hpp"

namespace mirage {

namespace {

struct MountNsPropChildReport {
    uint8_t mode;       // 0=fail, 1=tmpfs-xattr, 2=tmpfs-ctx, 3=data-xattr
    uint8_t fail_stage; // 0=ok, 1=open_ns, 2=setns, 3=priv, 4=stage_label
    int32_t last_errno;
    uint32_t prop_patched;
    uint32_t prop_inserted;
    uint8_t prop_results[kMaxPropMountJobs];
};

} // namespace

// ============================================================================
// Phase 1 (App 侧，preAppSpecialize)：挂载系统属性区并立即 MAP_SHARED 钉入地址空间
// ============================================================================
MountNsExecSummary request_prop_mount_ns_in_pre_specialize(int fd) {
    MountNsExecSummary summary{};
    auto send_skip = [&](const std::string &reason) -> MountNsExecSummary {
        uint8_t zero = 0;
        write_full(fd, &zero, sizeof(zero));
        summary.diag = reason;
        return summary;
    };

    bool want_prop_ns = ((g_cfg.build.enabled || g_cfg.ident.enabled) &&
                         g_cfg.build.prop_mode == PropSpoofMode::MOUNT_NS);
    if (fd < 0 || !want_prop_ns || !orig_system_property_find || g_cfg.build.prop_map.empty()) {
        return send_skip("prop_ns_disabled");
    }

    pid_t ppid = getppid();
    if (ppid <= 1) {
        return send_skip("skip=ppid_is_init");
    }

    struct PropMountJob {
        PropAreaVmaInfo vma;
        std::string mount_target;
        std::vector<std::pair<std::string, std::string>> kvs;
    };
    std::vector<PropMountJob> prop_jobs;

    struct ExistingEntry {
        uintptr_t pi_addr;
        std::string key;
        std::string val;
    };
    std::vector<ExistingEntry> existing;
    std::vector<std::pair<std::string, std::string>> missing;
    existing.reserve(g_cfg.build.prop_map.size());

    for (const auto &kv : g_cfg.build.prop_map) {
        if (kv.first.empty()) continue;
        const prop_info *pi = orig_system_property_find(kv.first.c_str());
        if (pi) {
            existing.push_back({reinterpret_cast<uintptr_t>(pi), kv.first, kv.second});
        } else {
            missing.emplace_back(kv.first, kv.second);
        }
    }

    std::vector<PropAreaVmaInfo> vmas = scan_self_prop_area_vmas(orig_fopen, orig_fclose);
    std::unordered_map<std::string, size_t> ctx_to_idx;
    for (size_t i = 0; i < vmas.size(); ++i) {
        ctx_to_idx[vmas[i].ctx_name] = i;
    }
    std::vector<std::vector<std::pair<std::string, std::string>>> grouped(vmas.size());

    for (const auto &ex : existing) {
        for (size_t i = 0; i < vmas.size(); ++i) {
            if (ex.pi_addr >= vmas[i].start + sizeof(PropAreaHeaderRaw) && ex.pi_addr < vmas[i].end) {
                grouped[i].emplace_back(ex.key, ex.val);
                break;
            }
        }
    }

    // App 进程尚未映射、但 /dev/__properties__ 下真实存在的 context 文件
    // （serialno_prop / radio_prop / vendor_default_prop 等）。
    // 这些文件不会被 VMA 扫描命中，若不单独覆盖，App 按需读取时仍是真值。
    std::unordered_map<std::string,
                       std::vector<std::pair<std::string, std::string>>> extra_ctx;

    if (!missing.empty() && !vmas.empty()) {
        PropertyInfoContextResolver resolver;
        bool has_res = resolver.load_and_verify();
        size_t def_idx = vmas.size();
        for (const char *dc : {"u:object_r:default_prop:s0", "u:object_r:exported_default_prop:s0"}) {
            auto it = ctx_to_idx.find(dc);
            if (it != ctx_to_idx.end()) {
                def_idx = it->second;
                break;
            }
        }
        for (const auto &mk : missing) {
            size_t ti = vmas.size();
            if (has_res) {
                std::string ctx = resolver.resolve_context(mk.first);
                if (!ctx.empty()) {
                    auto it = ctx_to_idx.find(ctx);
                    if (it != ctx_to_idx.end()) {
                        ti = it->second;
                    } else {
                        extra_ctx[ctx].emplace_back(mk.first, mk.second);
                    }
                } else if (def_idx < vmas.size()) {
                    ti = def_idx;
                }
            } else if (def_idx < vmas.size()) {
                ti = def_idx;
            }
            if (ti < vmas.size()) {
                grouped[ti].emplace_back(mk.first, mk.second);
            }
        }
    }

    for (size_t i = 0; i < vmas.size() && prop_jobs.size() < kMaxPropMountJobs; ++i) {
        if (grouped[i].empty()) continue;
        std::string tgt = vmas[i].vma_path;
        if (access(tgt.c_str(), F_OK) != 0 && tgt.rfind("/__properties__/", 0) == 0) {
            std::string dev_p = "/dev" + tgt;
            if (access(dev_p.c_str(), F_OK) == 0) tgt = dev_p;
        }
        if (access(tgt.c_str(), F_OK) != 0) continue;
        prop_jobs.push_back({vmas[i], std::move(tgt), std::move(grouped[i])});
    }

    // 追加未映射 context 的独立 job：Companion 以 root 打开原始文件、patch 后只读 bind，
    // 不依赖 App 侧能否读取该 context。文件不存在时 Companion 会自行跳过。
    for (auto &ec : extra_ctx) {
        if (prop_jobs.size() >= kMaxPropMountJobs) break;
        std::string tgt = "/dev/__properties__/" + ec.first;
        PropAreaVmaInfo fake{};
        fake.vma_path = tgt;
        fake.ctx_name = ec.first;
        prop_jobs.push_back({fake, std::move(tgt), std::move(ec.second)});
    }

    if (prop_jobs.empty()) {
        return send_skip("prop_ns_no_vmas");
    }

    if (unshare(CLONE_NEWNS) != 0) {
        return send_skip("prop_unshare_failed(errno=" + std::to_string(errno) + ")");
    }

    uint8_t want_flag = 1;
    int32_t ppid_i32 = static_cast<int32_t>(ppid);
    uint32_t prop_count = static_cast<uint32_t>(prop_jobs.size());

    if (!write_full(fd, &want_flag, sizeof(want_flag)) ||
        !write_full(fd, &ppid_i32, sizeof(ppid_i32)) ||
        !write_full(fd, &prop_count, sizeof(prop_count))) {
        summary.diag = "prop_ipc_write_hdr_failed";
        return summary;
    }

    for (const auto &pjob : prop_jobs) {
        uint32_t kvc = static_cast<uint32_t>(pjob.kvs.size());
        if (!write_str(fd, pjob.mount_target) || !write_full(fd, &kvc, sizeof(kvc))) {
            summary.diag = "prop_ipc_write_job_failed";
            return summary;
        }
        for (const auto &kv : pjob.kvs) {
            if (!write_str(fd, kv.first) || !write_str(fd, kv.second)) {
                summary.diag = "prop_ipc_write_kv_failed";
                return summary;
            }
        }
    }

    std::vector<uint8_t> prop_results(prop_count, 0);
    if (!read_full(fd, prop_results.data(), prop_results.size()) ||
        !read_full(fd, &summary.prop_patched, sizeof(summary.prop_patched)) ||
        !read_full(fd, &summary.prop_inserted, sizeof(summary.prop_inserted))) {
        summary.diag = "prop_ipc_read_res_failed";
        return summary;
    }
    summary.diag = read_str(fd);

    for (size_t i = 0; i < prop_jobs.size(); ++i) {
        if (prop_results[i] != 1) continue;
        const auto &pj = prop_jobs[i];
        size_t vma_len = static_cast<size_t>(pj.vma.end - pj.vma.start);
        int pfd = open(pj.mount_target.c_str(), O_RDONLY | O_CLOEXEC);
        if (pfd < 0) continue;

        struct stat st{};
        bool ok_map = false;
        if (fstat(pfd, &st) == 0 && st.st_size >= static_cast<off_t>(vma_len)) {
            void *m = mmap(
                reinterpret_cast<void *>(pj.vma.start),
                vma_len,
                PROT_READ,
                MAP_SHARED | MAP_FIXED,
                pfd,
                static_cast<off_t>(pj.vma.offset)
            );
            if (m != MAP_FAILED && reinterpret_cast<uintptr_t>(m) == pj.vma.start) {
                ok_map = true;
            }
        }
        close(pfd);
        if (ok_map) {
            g_ns_mounted_prop_paths.insert(pj.mount_target);
            ++summary.prop_vmas_ok;
        }
    }

    if (summary.prop_vmas_ok > 0) {
        g_prop_ns_mounted.store(true, std::memory_order_release);
        summary.prop_verified = verify_native_prop_spoof(
            orig_system_property_find,
            orig_system_property_read_callback,
            orig_system_property_get
        );
    }
    return summary;
}

// ============================================================================
// Phase 1 (Companion 侧)：处理系统属性区 MountNS（零脏页 MAP_SHARED）
// ============================================================================
MountNsExecSummary companion_handle_prop_mount_ns_sync(int fd, int32_t app_pid) {
    MountNsExecSummary summary{};
    uint8_t want_flag = 0;
    if (!read_full(fd, &want_flag, sizeof(want_flag)) || want_flag == 0) {
        return summary;
    }

    int32_t ppid = 0;
    uint32_t prop_count = 0;
    if (!read_full(fd, &ppid, sizeof(ppid)) ||
        !read_full(fd, &prop_count, sizeof(prop_count))) {
        return summary;
    }
    if (prop_count > kMaxPropMountJobs) prop_count = kMaxPropMountJobs;

    struct CompPropJob {
        std::string tgt_path;
        std::vector<std::pair<std::string, std::string>> kvs;
    };
    std::vector<CompPropJob> prop_jobs;
    prop_jobs.reserve(prop_count);
    for (uint32_t i = 0; i < prop_count; ++i) {
        CompPropJob pj{};
        pj.tgt_path = read_str(fd);
        uint32_t kvc = 0;
        read_full(fd, &kvc, sizeof(kvc));
        if (kvc > 512) kvc = 512;
        pj.kvs.reserve(kvc);
        for (uint32_t k = 0; k < kvc; ++k) {
            std::string key = read_str(fd);
            std::string val = read_str(fd);
            pj.kvs.emplace_back(std::move(key), std::move(val));
        }
        prop_jobs.push_back(std::move(pj));
    }

    std::vector<uint8_t> prop_results(prop_count, 0);
    auto send_reply = [&]() {
        if (prop_count > 0) write_full(fd, prop_results.data(), prop_results.size());
        write_full(fd, &summary.prop_patched, sizeof(summary.prop_patched));
        write_full(fd, &summary.prop_inserted, sizeof(summary.prop_inserted));
        write_str(fd, summary.diag);
    };

    char app_ns_path[64] = {0};
    if (prop_count == 0 || !check_target_mnt_ns_isolated(app_pid, ppid, app_ns_path, sizeof(app_ns_path))) {
        summary.diag = "prop_skip=ns_not_isolated";
        send_reply();
        return summary;
    }

    mkdir(NEUTRAL_STAGE_ROOT, 0755);
    cleanup_stale_stage_dirs_throttled();

    char pid_stage_dir[128];
    std::snprintf(pid_stage_dir, sizeof(pid_stage_dir), "%s/%d_p", NEUTRAL_STAGE_ROOT, app_pid);

    std::vector<const char *> p_paths(prop_count, nullptr);
    for (uint32_t i = 0; i < prop_count; ++i) {
        p_paths[i] = prop_jobs[i].tgt_path.c_str();
    }

    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) {
        summary.diag = "prop_fail=pipe";
        send_reply();
        return summary;
    }

    pid_t worker = fork();
    if (worker == 0) {
        close(pfd[0]);
        umask(0);
        MountNsPropChildReport rep{};

        int ns_fd = open(app_ns_path, O_RDONLY | O_CLOEXEC);
        if (ns_fd < 0) {
            rep.fail_stage = 1;
            rep.last_errno = errno;
        } else if (syscall(__NR_setns, ns_fd, CLONE_NEWNS) != 0) {
            rep.fail_stage = 2;
            rep.last_errno = errno;
            close(ns_fd);
        } else {
            close(ns_fd);
            bool root_slave = (mount(nullptr, "/", nullptr, MS_REC | MS_SLAVE, nullptr) == 0);
            bool dev_priv   = (mount(nullptr, "/dev", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0);
            bool prop_dir_priv = (mount(nullptr, "/dev/__properties__", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0) ||
                                 (mount(nullptr, "/__properties__", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0) ||
                                 dev_priv;

            if (!prop_dir_priv) {
                rep.fail_stage = 3;
                rep.last_errno = errno;
            } else {
                bool need_umount = false;
                rep.mode = prepare_stage_dir_in_worker(pid_stage_dir, root_slave, &need_umount,
                                                       &rep.fail_stage, &rep.last_errno);
                if (rep.mode != 0) {
                    const bool is_force_ctx = (rep.mode == 2);
                    for (uint32_t i = 0; i < prop_count; ++i) {
                        const char *tgt = p_paths[i];
                        if (!tgt || tgt[0] != '/') continue;

                        int rfd = open(tgt, O_RDONLY | O_CLOEXEC);
                        if (rfd < 0) continue;

                        struct stat st{};
                        if (fstat(rfd, &st) != 0 || st.st_size <= static_cast<off_t>(sizeof(PropAreaHeaderRaw)) ||
                            st.st_size > 512 * 1024) {
                            close(rfd);
                            continue;
                        }
                        size_t fsz = static_cast<size_t>(st.st_size);

                        char src_path[180];
                        std::snprintf(src_path, sizeof(src_path), "%s/p%u", pid_stage_dir, i);
                        int wfd = open(src_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0444);
                        if (wfd < 0) {
                            close(rfd);
                            continue;
                        }

                        char cbuf[4096];
                        size_t copied = 0;
                        while (copied < fsz) {
                            ssize_t nr = read(rfd, cbuf, sizeof(cbuf));
                            if (nr <= 0) break;
                            ssize_t nw = write(wfd, cbuf, static_cast<size_t>(nr));
                            if (nw != nr) break;
                            copied += static_cast<size_t>(nw);
                        }
                        close(rfd);

                        bool patched_ok = false;
                        if (copied == fsz) {
                            void *mem = mmap(nullptr, fsz, PROT_READ | PROT_WRITE, MAP_SHARED, wfd, 0);
                            if (mem != MAP_FAILED) {
                                PropAreaPatchResult pres = patch_prop_area_buffer(
                                    static_cast<uint8_t *>(mem),
                                    fsz,
                                    prop_jobs[i].kvs,
                                    /*allow_insert=*/true,
                                    /*out_touched_keys=*/nullptr
                                );
                                munmap(mem, fsz);
                                if (pres.patched_existing > 0 || pres.inserted_new > 0) {
                                    rep.prop_patched  += pres.patched_existing;
                                    rep.prop_inserted += pres.inserted_new;
                                    patched_ok = true;
                                }
                            }
                        }
                        close(wfd);

                        if (patched_ok && apply_cloned_selinux_label(src_path, tgt, is_force_ctx)) {
                            chmod(src_path, 0444);
                            if (mount(src_path, tgt, nullptr, MS_BIND, nullptr) == 0) {
                                mount(nullptr, tgt, nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr);
                                rep.prop_results[i] = 1;
                            }
                        }
                        if (rep.mode == 3) unlink(src_path);
                    }

                    if (need_umount) umount2(pid_stage_dir, MNT_DETACH);
                }
                rmdir(pid_stage_dir);
            }
        }

        write_full(pfd[1], &rep, sizeof(rep));
        close(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);
    MountNsPropChildReport rep{};
    if (worker > 0) {
        read_full(pfd[0], &rep, sizeof(rep));
        int status = 0;
        waitpid(worker, &status, 0);
    }
    close(pfd[0]);

    for (uint32_t i = 0; i < prop_count; ++i) {
        prop_results[i] = rep.prop_results[i];
        if (prop_results[i] == 1) ++summary.prop_vmas_ok;
    }
    summary.prop_patched  = rep.prop_patched;
    summary.prop_inserted = rep.prop_inserted;

    const char *mode_name = stage_mode_to_str(rep.mode);
    char diag_buf[192];
    if (summary.prop_vmas_ok > 0) {
        std::snprintf(diag_buf, sizeof(diag_buf),
                      "prop_mode=%s prop_vmas=%u/%u patched=%u inserted=%u",
                      mode_name, summary.prop_vmas_ok, prop_count,
                      summary.prop_patched, summary.prop_inserted);
    } else {
        std::snprintf(diag_buf, sizeof(diag_buf),
                      "prop_fallback stage=%u mode=%s errno=%d",
                      static_cast<unsigned>(rep.fail_stage), mode_name, rep.last_errno);
    }
    summary.diag = diag_buf;

    send_reply();
    return summary;
}

} // namespace mirage
