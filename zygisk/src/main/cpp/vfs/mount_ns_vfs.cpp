// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "vfs/mount_ns.hpp"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#include "core/config.hpp"
#include "vfs/cpu_topology.hpp"
#include "vfs/io_hooks.hpp"
#include "vfs/mount_ns_common.hpp"
#include "vfs/mount_ns_topo.hpp"
#include "vfs/vfs_common.hpp"

namespace mirage {

namespace {

struct MountNsVfsChildReport {
    uint8_t mode;       // 0=fail, 1=tmpfs-xattr, 2=tmpfs-ctx, 3=data-xattr
    uint8_t fail_stage; // 0=ok, 1=open_ns, 2=setns, 3=priv, 4=stage_label
    int32_t last_errno;
    uint8_t live_count;
    uint8_t topo_policy_mounted;
    uint8_t topo_core_mounted;
    uint8_t live_kinds[kMaxLiveUpdateNodes];
    int32_t live_param_a[kMaxLiveUpdateNodes];
    int32_t live_param_b[kMaxLiveUpdateNodes];
    uint8_t vfs_results[kMaxVfsMountJobs];
};

// 哨兵节点物理自检（以 untrusted_app 身份仅检 /proc 与 /sys 各 1 个哨兵，耗时 < 0.1ms）
bool verify_vfs_sentinel_as_app(
    const std::string &path,
    size_t expected_len,
    int *out_err,
    long long *out_sz) noexcept {
    if (out_err) *out_err = 0;
    if (out_sz) *out_sz = -1;
    if (path.empty() || expected_len == 0) return false;

    int fd = orig_open ? orig_open(path.c_str(), O_RDONLY | O_CLOEXEC, 0)
                       : open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (out_err) *out_err = errno;
        return false;
    }

    struct stat st{};
    bool ok = false;
    if (fstat(fd, &st) == 0) {
        if (out_sz) *out_sz = static_cast<long long>(st.st_size);
        bool size_distinguished = (st.st_size > 0);
        if (path.rfind("/sys/", 0) == 0 && expected_len != 4096 && st.st_size == 4096) {
            size_distinguished = false;
        }
        long long diff = static_cast<long long>(st.st_size) - static_cast<long long>(expected_len);
        if (diff < 0) diff = -diff;

        if (size_distinguished && diff <= 32) {
            char probe_ch = 0;
            ssize_t nr = read(fd, &probe_ch, 1);
            if (nr == 1) {
                ok = true;
            } else if (out_err) {
                *out_err = (nr < 0) ? errno : EIO;
            }
        }
    } else if (out_err) {
        *out_err = errno;
    }

    if (orig_close) orig_close(fd); else close(fd);
    return ok;
}

} // namespace

// ============================================================================
// Phase 2 (App 侧，postAppSpecialize)：发起 VFS 挂载 + 异构拓扑目录解耦 + 双哨兵自检
// ============================================================================
MountNsExecSummary request_vfs_mount_ns_in_post_specialize(int vfs_fd) {
    MountNsExecSummary summary{};
    auto send_skip = [&](const std::string &reason) -> MountNsExecSummary {
        uint8_t zero = 0;
        if (vfs_fd >= 0) write_full(vfs_fd, &zero, sizeof(zero));
        summary.diag = reason;
        return summary;
    };

    if (vfs_fd < 0 ||
        !(g_cfg.has_effective_vfs_work() || g_cfg.ident.has_effective_file_work()) ||
        !g_cfg.vfs.enable_mount_ns) {
        return send_skip("vfs_ns_disabled");
    }

    pid_t ppid = getppid();
    if (ppid <= 1) {
        return send_skip("vfs_skip=ppid_is_init");
    }

    struct VfsMountJob {
        std::string path;
        std::string content;
        uint8_t live_kind = LIVE_NODE_NONE;
        int32_t param_a   = 0;
        int32_t param_b   = 0;
        std::vector<std::string> aliases;
    };
    std::vector<VfsMountJob> vfs_jobs;
    std::unordered_map<std::string, size_t> canonical_to_idx;
    vfs_jobs.reserve(64);

    auto add_vfs_node = [&](const std::string &path, uint8_t live_kind = LIVE_NODE_NONE, int32_t pa = 0, int32_t pb = 0) {
        std::string content;
        if (live_kind == LIVE_NODE_MEMINFO && g_cfg.vfs.ram_gb > 0) {
            content = format_meminfo_fixed_width(g_cfg.vfs.ram_gb, 0);
        } else {
            int dyn = -1;
            if (!synthesize_vfs_node_on_demand(path, &content, &dyn) || content.empty()) {
                return;
            }
        }
        if (access(path.c_str(), F_OK) != 0 && errno == ENOENT) {
            return;
        }

        char resolved[PATH_MAX];
        std::string canonical = (realpath(path.c_str(), resolved) != nullptr) ? std::string(resolved) : path;

        auto it = canonical_to_idx.find(canonical);
        if (it != canonical_to_idx.end()) {
            VfsMountJob &existing = vfs_jobs[it->second];
            bool compatible = (live_kind == LIVE_NODE_CPUFREQ && existing.live_kind == LIVE_NODE_CPUFREQ &&
                               existing.param_a == pa && existing.param_b == pb) ||
                              (live_kind == LIVE_NODE_NONE && existing.content == content);
            if (compatible && path != canonical) {
                existing.aliases.push_back(path);
            }
            return;
        }

        if (vfs_jobs.size() >= kMaxVfsMountJobs) return;

        VfsMountJob job{};
        job.path = canonical;
        job.content = std::move(content);
        job.live_kind = live_kind;
        job.param_a = pa;
        job.param_b = pb;
        job.aliases.push_back(canonical);
        if (path != canonical) {
            job.aliases.push_back(path);
        }

        canonical_to_idx[canonical] = vfs_jobs.size();
        vfs_jobs.push_back(std::move(job));
    };

    // 标识符文件面：内容由 Rust CLI 编译期生成，这里只负责落 stage + 只读 bind
    auto add_static_file_job = [&](const std::string &path, const std::string &content) {
        if (content.empty()) return;
        if (access(path.c_str(), F_OK) != 0) return;
        char resolved[PATH_MAX];
        std::string canonical =
            (realpath(path.c_str(), resolved) != nullptr) ? std::string(resolved) : path;
        if (canonical_to_idx.count(canonical) != 0) return;
        if (vfs_jobs.size() >= kMaxVfsMountJobs) return;
        VfsMountJob job{};
        job.path = canonical;
        job.content = content;
        job.live_kind = LIVE_NODE_NONE;
        job.param_a = 0;
        job.param_b = 0;
        job.aliases.push_back(canonical);
        if (path != canonical) job.aliases.push_back(path);
        canonical_to_idx[canonical] = vfs_jobs.size();
        vfs_jobs.push_back(std::move(job));
    };
    // 标识符文件面当前默认不参与挂载：
    // /sys/class/net/*/address、/proc/sys/kernel/random/boot_id 被整体替换后，
    // 部分机型上的系统库会读到与内核不一致的值，导致目标 App 白屏 / 无法启动。
    // 仅在 META:IDENT_VFS=1 时启用（CLI 默认不输出该键）。
    if (g_cfg.ident.enabled && g_cfg.ident.enable_vfs_files) {
        for (const auto &f : g_cfg.ident.files) add_static_file_job(f.first, f.second);
    }

    if (g_cfg.vfs.enable_cpu) {
        add_vfs_node("/proc/cpuinfo");
    }
    if (g_cfg.vfs.enable_mem) {
        add_vfs_node("/proc/meminfo", LIVE_NODE_MEMINFO, g_cfg.vfs.ram_gb, 0);
        add_vfs_node("/proc/ddr_info");
        add_vfs_node("/sys/devices/system/chip-info/ddr_info");
        add_vfs_node("/sys/devices/system/chip-info/ddr_type");
        add_vfs_node("/sys/devices/system/chip-info/ddr_size");
        add_vfs_node("/sys/firmware/devicetree/base/memory/ddr_device_type");
    }

    TopoMountPlan topo_plan{};
    if (g_cfg.vfs.enable_vfs_nodes) {
        static const char *const kSysNodes[] = {
            "/proc/version",
            "/proc/sys/kernel/osrelease",
            "/sys/class/kgsl/kgsl-3d0/gpu_model",
            "/sys/devices/soc0/soc_id",
            "/sys/devices/soc0/family",
            "/sys/devices/soc0/machine",
            "/sys/devices/system/cpu/present",
            "/sys/devices/system/cpu/possible",
            "/sys/devices/system/cpu/online",
            "/sys/devices/system/cpu/offline",
            "/sys/devices/system/cpu/kernel_max",
        };
        for (const char *p : kSysNodes) add_vfs_node(p);

        int cores = resolve_configured_cpu_cores();
        topo_plan = plan_cpu_topo_overlay(cores);

        for (int i = 0; i < cores; ++i) {
            if (topo_plan.decoupled_core_set.find(i) != topo_plan.decoupled_core_set.end()) {
                continue;
            }
            std::string pfx = "/sys/devices/system/cpu/cpu" + std::to_string(i) + "/";
            add_vfs_node(pfx + "online");
            add_vfs_node(pfx + "cpu_capacity");
            add_vfs_node(pfx + "regs/identification/midr_el1");
            add_vfs_node(pfx + "topology/core_cpus_list");
            add_vfs_node(pfx + "topology/cluster_id");

            if (!topo_plan.has_policies()) {
                const CpuClusterSpec *cl = find_cluster_for_core(i);
                if (cl && cl->max_freq_khz > 0) {
                    int min_f = cl->min_freq_khz > 0 ? cl->min_freq_khz : (cl->max_freq_khz / 4);
                    add_vfs_node(pfx + "cpufreq/scaling_cur_freq", LIVE_NODE_CPUFREQ, min_f, cl->max_freq_khz);
                    add_vfs_node(pfx + "cpufreq/cpuinfo_cur_freq");
                    add_vfs_node(pfx + "cpufreq/cpuinfo_max_freq");
                    add_vfs_node(pfx + "cpufreq/cpuinfo_min_freq");
                    add_vfs_node(pfx + "cpufreq/scaling_max_freq");
                    add_vfs_node(pfx + "cpufreq/scaling_min_freq");
                }
            }
        }
    }

    summary.vfs_requested = static_cast<uint32_t>(vfs_jobs.size()) + topo_plan.requested_units();
    if (summary.vfs_requested == 0) {
        return send_skip("vfs_no_nodes");
    }

    uint8_t want_flag = 1;
    int32_t ppid_i32 = static_cast<int32_t>(ppid);
    uint32_t vfs_count = static_cast<uint32_t>(vfs_jobs.size());

    if (!write_full(vfs_fd, &want_flag, sizeof(want_flag)) ||
        !write_full(vfs_fd, &ppid_i32, sizeof(ppid_i32)) ||
        !write_full(vfs_fd, &vfs_count, sizeof(vfs_count))) {
        summary.diag = "vfs_ipc_write_hdr_failed(errno=" + std::to_string(errno) + ")";
        return summary;
    }

    for (const auto &job : vfs_jobs) {
        if (!write_str(vfs_fd, job.path) ||
            !write_str(vfs_fd, job.content) ||
            !write_full(vfs_fd, &job.live_kind, sizeof(job.live_kind)) ||
            !write_full(vfs_fd, &job.param_a, sizeof(job.param_a)) ||
            !write_full(vfs_fd, &job.param_b, sizeof(job.param_b))) {
            summary.diag = "vfs_ipc_write_body_failed(errno=" + std::to_string(errno) + ")";
            return summary;
        }
    }

    if (!write_topo_plan_ipc(vfs_fd, topo_plan)) {
        summary.diag = "vfs_ipc_write_topo_failed";
        return summary;
    }

    std::vector<uint8_t> vfs_results(vfs_count, 0);
    uint8_t topo_pol_mounted = 0;
    uint8_t topo_core_mounted = 0;

    if ((vfs_count > 0 && !read_full(vfs_fd, vfs_results.data(), vfs_results.size())) ||
        !read_full(vfs_fd, &topo_pol_mounted, sizeof(topo_pol_mounted)) ||
        !read_full(vfs_fd, &topo_core_mounted, sizeof(topo_core_mounted)) ||
        !read_full(vfs_fd, &summary.live_nodes, sizeof(summary.live_nodes))) {
        summary.diag = "vfs_ipc_read_res_failed(errno=" + std::to_string(errno) + ")";
        return summary;
    }
    std::string comp_diag = read_str(vfs_fd);

    size_t proc_sentinel = vfs_jobs.size();
    size_t sys_sentinel  = vfs_jobs.size();
    for (size_t i = 0; i < vfs_jobs.size(); ++i) {
        if (vfs_results[i] != 1) continue;
        const std::string &p = vfs_jobs[i].path;
        if (p.rfind("/proc/", 0) == 0) {
            if (p == "/proc/cpuinfo" || proc_sentinel == vfs_jobs.size()) proc_sentinel = i;
        } else if (p.rfind("/sys/", 0) == 0) {
            if (p == "/sys/devices/system/cpu/present" || sys_sentinel == vfs_jobs.size()) sys_sentinel = i;
        }
    }

    bool proc_ok = true;
    bool sys_ok  = true;
    std::string sentinel_note;

    if (proc_sentinel < vfs_jobs.size()) {
        int err = 0;
        long long sz = -1;
        proc_ok = verify_vfs_sentinel_as_app(vfs_jobs[proc_sentinel].path, vfs_jobs[proc_sentinel].content.size(), &err, &sz);
        if (!proc_ok) {
            sentinel_note += " proc_fail(err=" + std::to_string(err) + ",sz=" + std::to_string(sz) + ")";
        }
    }
    if (sys_sentinel < vfs_jobs.size()) {
        int err = 0;
        long long sz = -1;
        sys_ok = verify_vfs_sentinel_as_app(vfs_jobs[sys_sentinel].path, vfs_jobs[sys_sentinel].content.size(), &err, &sz);
        if (!sys_ok) {
            sentinel_note += " sys_fail(err=" + std::to_string(err) + ",sz=" + std::to_string(sz) + ")";
        }
    }

    uint32_t verified_ok = 0;
    uint32_t alias_total = 0;
    for (size_t i = 0; i < vfs_jobs.size(); ++i) {
        if (vfs_results[i] != 1) continue;
        bool is_proc = (vfs_jobs[i].path.rfind("/proc/", 0) == 0);
        if ((is_proc && !proc_ok) || (!is_proc && !sys_ok)) continue;

        for (const auto &alias : vfs_jobs[i].aliases) {
            g_ns_mounted_paths.insert(alias);
            ++alias_total;
        }
        ++verified_ok;
    }

    if (sys_ok && topo_pol_mounted > 0) {
        register_topo_mounted_aliases(topo_plan, &alias_total);
        verified_ok += 1u + static_cast<uint32_t>(topo_core_mounted);
    }

    summary.vfs_mounted = verified_ok;
    if (verified_ok > 0) {
        g_vfs_ns_mounted.store(true, std::memory_order_release);
    }

    summary.diag = comp_diag + " verified=" + std::to_string(verified_ok) +
                   "/" + std::to_string(summary.vfs_requested) + " aliases=" + std::to_string(alias_total) +
                   sentinel_note;
    return summary;
}

// ============================================================================
// Phase 2 (Companion 侧)：在独立 socketpair 后台线程中处理 postAppSpecialize VFS 挂载
// ============================================================================
MountNsExecSummary companion_handle_vfs_mount_ns_sync(int vfs_fd, int32_t app_pid) {
    MountNsExecSummary summary{};
    uint8_t want_flag = 0;
    if (!read_full(vfs_fd, &want_flag, sizeof(want_flag)) || want_flag == 0) {
        return summary;
    }

    int32_t ppid = 0;
    uint32_t vfs_count = 0;
    if (!read_full(vfs_fd, &ppid, sizeof(ppid)) ||
        !read_full(vfs_fd, &vfs_count, sizeof(vfs_count))) {
        return summary;
    }
    if (vfs_count > kMaxVfsMountJobs) vfs_count = kMaxVfsMountJobs;

    struct CompVfsJob {
        std::string path;
        std::string content;
        uint8_t live_kind;
        int32_t param_a;
        int32_t param_b;
    };
    std::vector<CompVfsJob> vfs_jobs;
    vfs_jobs.reserve(vfs_count);
    for (uint32_t i = 0; i < vfs_count; ++i) {
        CompVfsJob j{};
        j.path = read_str(vfs_fd);
        j.content = read_str(vfs_fd);
        if (!read_full(vfs_fd, &j.live_kind, sizeof(j.live_kind)) ||
            !read_full(vfs_fd, &j.param_a, sizeof(j.param_a)) ||
            !read_full(vfs_fd, &j.param_b, sizeof(j.param_b))) {
            return summary;
        }
        vfs_jobs.push_back(std::move(j));
    }

    TopoMountPlan topo_plan{};
    if (!read_topo_plan_ipc(vfs_fd, &topo_plan)) {
        return summary;
    }

    summary.vfs_requested = vfs_count + topo_plan.requested_units();
    std::vector<uint8_t> vfs_results(vfs_count, 0);
    uint8_t topo_pol_mounted = 0;
    uint8_t topo_core_mounted = 0;

    auto send_reply = [&]() {
        if (vfs_count > 0) write_full(vfs_fd, vfs_results.data(), vfs_results.size());
        write_full(vfs_fd, &topo_pol_mounted, sizeof(topo_pol_mounted));
        write_full(vfs_fd, &topo_core_mounted, sizeof(topo_core_mounted));
        write_full(vfs_fd, &summary.live_nodes, sizeof(summary.live_nodes));
        write_str(vfs_fd, summary.diag);
    };

    char app_ns_path[64] = {0};
    if (summary.vfs_requested == 0 || !check_target_mnt_ns_isolated(app_pid, ppid, app_ns_path, sizeof(app_ns_path))) {
        summary.diag = "vfs_skip=ns_not_isolated";
        send_reply();
        return summary;
    }

    mkdir(NEUTRAL_STAGE_ROOT, 0755);
    cleanup_stale_stage_dirs_throttled();

    char pid_stage_dir[128];
    std::snprintf(pid_stage_dir, sizeof(pid_stage_dir), "%s/%d_v", NEUTRAL_STAGE_ROOT, app_pid);

    std::vector<const char *> v_paths(vfs_count, nullptr);
    std::vector<const char *> v_datas(vfs_count, nullptr);
    std::vector<size_t>       v_lens(vfs_count, 0);
    std::vector<uint8_t>      v_live(vfs_count, LIVE_NODE_NONE);
    std::vector<int32_t>      v_pa(vfs_count, 0);
    std::vector<int32_t>      v_pb(vfs_count, 0);
    for (uint32_t i = 0; i < vfs_count; ++i) {
        v_paths[i] = vfs_jobs[i].path.c_str();
        v_datas[i] = vfs_jobs[i].content.data();
        v_lens[i]  = vfs_jobs[i].content.size();
        v_live[i]  = vfs_jobs[i].live_kind;
        v_pa[i]    = vfs_jobs[i].param_a;
        v_pb[i]    = vfs_jobs[i].param_b;
    }

    int sp[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) {
        summary.diag = "vfs_fail=socketpair";
        send_reply();
        return summary;
    }

    pid_t worker = fork();
    if (worker == 0) {
        close(sp[0]);
        umask(0);
        MountNsVfsChildReport rep{};
        int live_fds[kMaxLiveUpdateNodes];
        for (uint32_t i = 0; i < kMaxLiveUpdateNodes; ++i) live_fds[i] = -1;

        LiveFdCollector live_collector{
            live_fds,
            rep.live_kinds,
            rep.live_param_a,
            rep.live_param_b,
            &rep.live_count,
            kMaxLiveUpdateNodes,
        };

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
            bool proc_priv  = (mount(nullptr, "/proc", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0);
            bool sys_priv   = (mount(nullptr, "/sys", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0);

            if (!proc_priv && !sys_priv) {
                rep.fail_stage = 3;
                rep.last_errno = errno;
            } else {
                bool need_umount = false;
                rep.mode = prepare_stage_dir_in_worker(pid_stage_dir, root_slave, &need_umount,
                                                       &rep.fail_stage, &rep.last_errno);
                if (rep.mode != 0) {
                    const bool is_force_ctx = (rep.mode == 2);
                    const bool allow_live   = (rep.mode == 1 || rep.mode == 2);

                    // 1. 挂载常规文件 VFS 节点
                    for (uint32_t i = 0; i < vfs_count; ++i) {
                        const char *tgt = v_paths[i];
                        if (!tgt || tgt[0] != '/') continue;
                        bool is_proc = (std::strncmp(tgt, "/proc/", 6) == 0);
                        bool is_sys  = (std::strncmp(tgt, "/sys/", 5) == 0);
                        if ((is_proc && !proc_priv) || (is_sys && !sys_priv) || (!is_proc && !is_sys)) {
                            continue;
                        }
                        if (access(tgt, F_OK) != 0) continue;

                        char src_path[180];
                        std::snprintf(src_path, sizeof(src_path), "%s/v%u", pid_stage_dir, i);
                        int sfd = open(src_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0444);
                        if (sfd < 0) continue;

                        size_t written = 0;
                        while (written < v_lens[i]) {
                            ssize_t n = write(sfd, v_datas[i] + written, v_lens[i] - written);
                            if (n <= 0) break;
                            written += static_cast<size_t>(n);
                        }

                        bool keep_live_fd = false;
                        if (written == v_lens[i] && apply_vfs_readable_selinux_label(src_path, is_force_ctx)) {
                            if (mount(src_path, tgt, nullptr, MS_BIND, nullptr) == 0) {
                                mount(nullptr, tgt, nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr);
                                rep.vfs_results[i] = 1;
                                if (allow_live && v_live[i] != LIVE_NODE_NONE) {
                                    keep_live_fd = live_collector.try_push(sfd, v_live[i], v_pa[i], v_pb[i]);
                                }
                            }
                        }

                        if (!keep_live_fd) close(sfd);
                        if (rep.mode == 3) unlink(src_path);
                    }

                    // 2. 异构 CPU 拓扑目录级解耦（仅纯 RAM tmpfs 模式执行）
                    if (sys_priv && allow_live && topo_plan.has_policies()) {
                        TopoMountResult tres = apply_cpu_topo_overlay_in_worker(
                            pid_stage_dir, topo_plan, is_force_ctx, &live_collector);
                        rep.topo_policy_mounted = tres.policies_mounted;
                        rep.topo_core_mounted   = tres.cores_mounted;
                    }

                    if (need_umount) umount2(pid_stage_dir, MNT_DETACH);
                }
                rmdir(pid_stage_dir);
            }
        }

        struct msghdr msg{};
        struct iovec iov{};
        iov.iov_base = &rep;
        iov.iov_len  = sizeof(rep);
        msg.msg_iov    = &iov;
        msg.msg_iovlen = 1;

        union {
            char buf[CMSG_SPACE(sizeof(int) * kMaxLiveUpdateNodes)];
            struct cmsghdr align;
        } cmsg_u{};

        if (rep.live_count > 0) {
            msg.msg_control = cmsg_u.buf;
            msg.msg_controllen = CMSG_SPACE(sizeof(int) * rep.live_count);
            struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
            cmsg->cmsg_level = SOL_SOCKET;
            cmsg->cmsg_type  = SCM_RIGHTS;
            cmsg->cmsg_len   = CMSG_LEN(sizeof(int) * rep.live_count);
            std::memcpy(CMSG_DATA(cmsg), live_fds, sizeof(int) * rep.live_count);
        }

        ssize_t sr = sendmsg(sp[1], &msg, MSG_NOSIGNAL);
        (void)sr;

        for (uint8_t i = 0; i < rep.live_count; ++i) {
            if (live_fds[i] >= 0) close(live_fds[i]);
        }
        close(sp[1]);
        _exit(0);
    }

    close(sp[1]);
    MountNsVfsChildReport rep{};
    int recv_fds[kMaxLiveUpdateNodes];
    for (uint32_t i = 0; i < kMaxLiveUpdateNodes; ++i) recv_fds[i] = -1;
    uint32_t recv_fd_cnt = 0;

    if (worker > 0) {
        struct msghdr msg{};
        struct iovec iov{};
        iov.iov_base = &rep;
        iov.iov_len  = sizeof(rep);
        msg.msg_iov    = &iov;
        msg.msg_iovlen = 1;

        union {
            char buf[CMSG_SPACE(sizeof(int) * kMaxLiveUpdateNodes)];
            struct cmsghdr align;
        } cmsg_u{};
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = sizeof(cmsg_u.buf);

        ssize_t nr = recvmsg(sp[0], &msg, MSG_WAITALL);
        if (nr == static_cast<ssize_t>(sizeof(rep))) {
            for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
                if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
                    size_t data_len = cmsg->cmsg_len - CMSG_LEN(0);
                    uint32_t nfd = static_cast<uint32_t>(data_len / sizeof(int));
                    if (nfd > kMaxLiveUpdateNodes) nfd = kMaxLiveUpdateNodes;
                    std::memcpy(recv_fds, CMSG_DATA(cmsg), nfd * sizeof(int));
                    recv_fd_cnt = nfd;
                    break;
                }
            }
        }
        int status = 0;
        waitpid(worker, &status, 0);
    }
    close(sp[0]);

    for (uint32_t i = 0; i < vfs_count; ++i) {
        vfs_results[i] = rep.vfs_results[i];
        if (vfs_results[i] == 1) ++summary.vfs_mounted;
    }
    topo_pol_mounted  = rep.topo_policy_mounted;
    topo_core_mounted = rep.topo_core_mounted;
    if (topo_pol_mounted > 0) {
        summary.vfs_mounted += 1u + static_cast<uint32_t>(topo_core_mounted);
    }

    if (recv_fd_cnt > 0 && rep.live_count > 0) {
        uint32_t usable = recv_fd_cnt < rep.live_count ? recv_fd_cnt : rep.live_count;
        std::vector<LiveVfsItem> live_items;
        live_items.reserve(usable);
        for (uint32_t i = 0; i < usable; ++i) {
            live_items.push_back({recv_fds[i], rep.live_kinds[i], rep.live_param_a[i], rep.live_param_b[i]});
            recv_fds[i] = -1;
        }
        for (uint32_t i = usable; i < recv_fd_cnt; ++i) {
            if (recv_fds[i] >= 0) close(recv_fds[i]);
        }
        summary.live_nodes = spawn_companion_live_vfs_thread(app_pid, std::move(live_items));
    } else {
        for (uint32_t i = 0; i < recv_fd_cnt; ++i) {
            if (recv_fds[i] >= 0) close(recv_fds[i]);
        }
    }

    const char *mode_name = stage_mode_to_str(rep.mode);
    char diag_buf[224];
    if (summary.vfs_mounted > 0) {
        if (topo_pol_mounted > 0) {
            std::snprintf(diag_buf, sizeof(diag_buf),
                          "post_vfs_mode=%s mounted=%u/%u topo=%up+%uc live=%u",
                          mode_name, summary.vfs_mounted, summary.vfs_requested,
                          static_cast<unsigned>(topo_pol_mounted),
                          static_cast<unsigned>(topo_core_mounted),
                          summary.live_nodes);
        } else {
            std::snprintf(diag_buf, sizeof(diag_buf),
                          "post_vfs_mode=%s mounted=%u/%u live=%u",
                          mode_name, summary.vfs_mounted, summary.vfs_requested, summary.live_nodes);
        }
    } else {
        std::snprintf(diag_buf, sizeof(diag_buf),
                      "post_vfs_fallback stage=%u mode=%s errno=%d",
                      static_cast<unsigned>(rep.fail_stage), mode_name, rep.last_errno);
    }
    summary.diag = diag_buf;

    send_reply();
    return summary;
}

} // namespace mirage
