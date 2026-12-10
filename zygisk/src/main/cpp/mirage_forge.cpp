// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include <cstdint>
#include <sched.h>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

#include <sys/types.h>
#include "zygisk.hpp"
#include "companion/companion_handler.hpp"
#include "core/config.hpp"
#include "core/logger.hpp"
#include "core/process_scope.hpp"
#include "graphics/gles_hook.hpp"
#include "graphics/opencl_hook.hpp"
#include "graphics/vulkan_hook.hpp"
#include "java/binder_tx_router.hpp"
#include "java/mediadrm_hook.hpp"
#include "java/jvm_art.hpp"
#include "linker/elf_got_patcher.hpp"
#include "linker/linker_plt.hpp"
#include "prop/bionic_prop.hpp"
#include "prop/cow_prop.hpp"
#include "vfs/cpu_topology.hpp"
#include "vfs/mount_ns.hpp"
#include "vfs/vfs_common.hpp"

using zygisk::Api;
using zygisk::AppSpecializeArgs;
using zygisk::ServerSpecializeArgs;
using namespace mirage;

namespace {

std::string compute_residence_blockers() {
    std::string out;
    auto add = [&](const char *tag) {
        if (!out.empty()) out.push_back(',');
        out += tag;
    };
    if (needs_prop_plt_hooks()) add("PROP_HOOK");
    if (g_cfg.gl.has_any_graphics_spoof()) add("GL_HOOK");
    if (needs_display_lazy_hook()) add("DISPLAY_FPS_HDR");
    if (needs_vfs_syscall_plt()) add("VFS_SYSCALL");
    if (needs_legacy_vfs_file_plt()) add("VFS_FILE_PLT");
    if (needs_am_mem_binder_route()) add("BINDER_MEM");
    if (needs_pm_feature_binder_route()) add("BINDER_PM");
    if (g_cfg.probe.enabled) add("PROBE");
    return out.empty() ? "NONE" : out;
}

} // namespace

class MirageForgeModule : public zygisk::ModuleBase {
public:
    void onLoad(Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
        g_zygisk_api = api;
        if (env) {
            env->GetJavaVM(&g_jvm);
        }
    }

    void preAppSpecialize(AppSpecializeArgs *args) override {
        if (!args || !args->nice_name) {
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (!is_eligible_app_uid(static_cast<int32_t>(args->uid))) {
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        const char *raw_pkg = env->GetStringUTFChars(args->nice_name, nullptr);
        if (!raw_pkg) {
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        std::string full_proc_name(raw_pkg);
        env->ReleaseStringUTFChars(args->nice_name, raw_pkg);

        std::string pkg_name = full_proc_name;
        size_t colon = pkg_name.find(':');
        if (colon != std::string::npos) {
            pkg_name = pkg_name.substr(0, colon);
        }

        g_session_start_mono_ms = flight_monotonic_ms();

        int fd = api->connectCompanion();
        if (fd < 0) {
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        int32_t app_pid = static_cast<int32_t>(getpid());
        int32_t app_uid = static_cast<int32_t>(args->uid);
        write_str(fd, pkg_name);
        write_str(fd, full_proc_name);
        write_full(fd, &app_pid, sizeof(app_pid));
        write_full(fd, &app_uid, sizeof(app_uid));

        uint8_t hit = 0;
        if (!read_full(fd, &hit, sizeof(hit)) || !hit) {
            close(fd);
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        g_cfg.pkg_name = pkg_name;
        proc_name_ = full_proc_name;
        g_cfg.module_version = read_str(fd);
        uint32_t entry_count = 0;
        read_full(fd, &entry_count, sizeof(entry_count));

        std::vector<std::pair<std::string, std::string>> raw_kvs;
        raw_kvs.reserve(entry_count);
        for (uint32_t i = 0; i < entry_count; ++i) {
            std::string k = read_str(fd);
            std::string v = read_str(fd);
            if (!k.empty() && !v.empty()) {
                raw_kvs.emplace_back(std::move(k), std::move(v));
            }
        }

        load_modular_config(raw_kvs);
        for (auto &kv : raw_kvs) {
            volatile_scrub_string(kv.first);
            volatile_scrub_string(kv.second);
        }
        raw_kvs.clear();

        if (!g_cfg.is_any_enabled()) {
            uint8_t zero = 0;
            write_full(fd, &zero, sizeof(zero)); // Phase 1 prop_ns = 0
            write_full(fd, &zero, sizeof(zero)); // has_pre_status = 0
            close(fd);
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (g_cfg.has_effective_vfs_work() || g_cfg.build.enabled) {
            init_vfs_symbols();
        }
        if (g_cfg.vfs.enable_cpu || g_cfg.vfs.enable_vfs_nodes) {
            init_vfs_clusters_lightweight();
        }
        if (g_cfg.build.enabled || g_cfg.ident.enabled || g_cfg.probe.enabled) {
            init_bionic_prop_symbols();
        }
        if (g_cfg.build.enabled || g_cfg.ident.enabled) {
            prepare_bionic_prop_map_defaults();
        }
        if (g_cfg.gl.enabled) {
            if (g_cfg.gl.has_any_gles())   init_gles_symbols();
            if (g_cfg.gl.has_any_vulkan()) init_vulkan_symbols();
            if (g_cfg.gl.has_any_opencl()) init_opencl_symbols();
        }

        // 标识符层复用属性引擎：只开 IDENT 也走 MountNS，保持属性区 0 脏页
        const bool want_prop_ns = ((g_cfg.build.enabled || g_cfg.ident.enabled) &&
                                   g_cfg.build.prop_mode == PropSpoofMode::MOUNT_NS &&
                                   !g_cfg.build.prop_map.empty());
        const bool want_vfs_ns  = ((has_effective_vfs_file_work() || g_cfg.ident.has_effective_file_work()) &&
                                   g_cfg.vfs.enable_mount_ns);

        // 1. Phase 1：系统属性 MountNS（preAppSpecialize 同步挂载并立刻 MAP_SHARED 钉入地址空间）
        MountNsExecSummary prop_ns_sum = request_prop_mount_ns_in_pre_specialize(fd);

        if (!want_prop_ns && want_vfs_ns && getppid() > 1) {
            unshare(CLONE_NEWNS);
        }

        // 2. 系统属性三引擎自适应执行与降级：MountNS -> 纯 COW -> Hook
        final_prop_verified_ = 0;
        final_prop_inserted_ = 0;
        status_diag_ = prop_ns_sum.diag;

        if ((g_cfg.build.enabled || g_cfg.ident.enabled) && !g_cfg.build.prop_map.empty()) {
            g_cfg.build.effective_prop_mode = g_cfg.build.prop_mode;

            if (g_cfg.build.effective_prop_mode == PropSpoofMode::MOUNT_NS) {
                if (prop_ns_sum.prop_verified > 0) {
                    final_prop_verified_ = prop_ns_sum.prop_verified;
                    final_prop_inserted_ = prop_ns_sum.prop_inserted;
                } else {
                    g_cfg.build.effective_prop_mode = PropSpoofMode::COW;
                    if (!status_diag_.empty()) status_diag_ += "|";
                    status_diag_ += "prop_ns_fallback=cow";
                }
            }

            if (g_cfg.build.effective_prop_mode == PropSpoofMode::COW) {
                NativePropSpoofStats cow_st = apply_cow_prop_spoof(
                    orig_system_property_find,
                    orig_system_property_read_callback,
                    orig_system_property_get,
                    orig_fopen,
                    orig_fclose
                );
                if (cow_st.verified_ok > 0) {
                    final_prop_verified_ = cow_st.verified_ok;
                    final_prop_inserted_ = cow_st.inserted_new;
                    if (!status_diag_.empty()) status_diag_ += "|";
                    status_diag_ += "cow_vmas=" + std::to_string(cow_st.remapped_vmas) +
                                    ",ins=" + std::to_string(cow_st.inserted_new);
                } else {
                    g_cfg.build.effective_prop_mode = PropSpoofMode::HOOK;
                    if (!status_diag_.empty()) status_diag_ += "|";
                    status_diag_ += "cow_fallback=hook";
                }
            }

            if (g_cfg.build.effective_prop_mode == PropSpoofMode::HOOK) {
                freeze_bionic_prop_arena();
                final_prop_verified_ = static_cast<uint32_t>(g_cfg.build.prop_map.size());
            }
        }

        // 3. 同步汇报 Phase 1 状态并按需通过 SCM_RIGHTS 接收独立 socketpair
        bool will_hook_binder = needs_binder_tx_router();
        bool pre_resident = needs_any_plt_hooks() || will_hook_binder;
        uint8_t has_pre_status = 1;
        uint8_t req_chan_mask = (want_vfs_ns ? kChanBitVfs : 0u) | (g_cfg.probe.enabled ? kChanBitLog : 0u);
        uint8_t pre_zero_res = pre_resident ? 0 : 1;
        uint32_t pre_dt_ms = flight_elapsed_ms();
        std::string pre_blockers = compute_residence_blockers();

        write_full(fd, &has_pre_status, sizeof(has_pre_status));
        write_full(fd, &req_chan_mask, sizeof(req_chan_mask));
        write_str(fd, (g_cfg.build.enabled || g_cfg.ident.enabled)
                          ? prop_mode_to_str(g_cfg.build.prop_mode) : "off");
        write_str(fd, (g_cfg.build.enabled || g_cfg.ident.enabled)
                          ? prop_mode_to_str(g_cfg.build.effective_prop_mode) : "off");
        write_full(fd, &final_prop_verified_, sizeof(final_prop_verified_));
        write_full(fd, &final_prop_inserted_, sizeof(final_prop_inserted_));
        write_full(fd, &pre_zero_res, sizeof(pre_zero_res));
        write_full(fd, &pre_dt_ms, sizeof(pre_dt_ms));
        write_str(fd, pre_blockers);
        write_str(fd, status_diag_);

        uint8_t granted_mask = 0;
        int rx_fds[4] = {-1, -1, -1, -1};
        int rx_cnt = recv_fds_over_unix(fd, &granted_mask, rx_fds, 4);

        close(fd);

        int idx = 0;
        if (rx_cnt > 0 && (granted_mask & kChanBitVfs) && idx < rx_cnt && rx_fds[idx] >= 0) {
            phase2_vfs_fd_ = rx_fds[idx++];
            api->exemptFd(phase2_vfs_fd_);
        }
        if (rx_cnt > 0 && (granted_mask & kChanBitLog) && idx < rx_cnt && rx_fds[idx] >= 0) {
            g_probe_log_fd = rx_fds[idx++];
            api->exemptFd(g_probe_log_fd);
        }
        for (; idx < rx_cnt; ++idx) {
            if (rx_fds[idx] >= 0) close(rx_fds[idx]);
        }

        if (g_cfg.probe.enabled) {
            install_crash_signal_logger(pkg_name);
        }

        g_cfg.active = true;
        pending_vfs_ns_ = want_vfs_ns;

        if (pending_vfs_ns_) {
            return;
        }

        need_resident_hooks_ = pre_resident;
        if (need_resident_hooks_) {
            init_linker_symbols();
            scan_and_commit_plt_hooks();
        } else if ((!g_cfg.build.enabled && !g_cfg.ident.enabled) ||
                   (g_cfg.build.build_map.empty() && g_cfg.build.version_map.empty())) {
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void postAppSpecialize(const AppSpecializeArgs *) override {
        if (!g_cfg.active) return;
        g_post_specialized.store(true, std::memory_order_release);

        bool will_hook_binder = needs_binder_tx_router();
        MountNsExecSummary vfs_sum{};
        bool did_phase2_vfs = false;

        // 1. Phase 2：在 KernelSU / Zygisk Next unmount 结束后挂载 VFS MountNS
        if (pending_vfs_ns_) {
            did_phase2_vfs = true;
            if (phase2_vfs_fd_ >= 0) {
                vfs_sum = request_vfs_mount_ns_in_post_specialize(phase2_vfs_fd_);
                if (!vfs_sum.diag.empty()) {
                    if (!status_diag_.empty()) status_diag_ += "|";
                    status_diag_ += vfs_sum.diag;
                }
            } else {
                vfs_sum.diag = "missing_socketpair_fallback_plt";
                if (!status_diag_.empty()) status_diag_ += "|";
                status_diag_ += vfs_sum.diag;
            }

            need_resident_hooks_ = needs_any_plt_hooks() || will_hook_binder;
            pending_vfs_ns_ = false;

            if (need_resident_hooks_) {
                init_linker_symbols();
                scan_and_commit_plt_hooks();
            }
        }

        // 2. Java 层 Build 反射 / GLES JNI / BinderTxRouter / DisplayInfo 刷新率与 HDR
        uint32_t java_build_fields = 0;
        if (g_cfg.build.enabled) {
            java_build_fields = static_cast<uint32_t>(
                g_cfg.build.build_map.size() + g_cfg.build.version_map.size());
            reflect_java_build_fields(env);
            g_cfg.build.wipe_volatile_reflection_maps();
        }
        if (g_cfg.gl.enabled && g_cfg.gl.has_any_gles()) {
            install_java_gles_hooks(api, env);
        }
        if (will_hook_binder) {
            install_binder_tx_router(api, env);
        }
        // DRM 只能在安全时机安装：install 内部会对 android.media.MediaDrm
        // 做 FindClass，而在 postAppSpecialize 这么早的阶段强制加载该类会触发
        // DRM 服务初始化，实测导致目标应用启动即崩溃（8 秒内重启 6 次）。
        // 因此这里只报告「条件是否满足」，不做任何类加载；真正安装另行安排时机。
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            const char *why = "ok";
            if (!g_cfg.ident.enabled) {
                why = "ident_off";
            } else if (!g_cfg.ident.java_hook) {
                why = "hook_off";
            } else {
                auto en = g_cfg.ident.val_map.find("ENABLED");
                if (en == g_cfg.ident.val_map.end()) {
                    why = "no_enabled_key";
                } else if (en->second.find("drm_id") == std::string::npos) {
                    why = "drm_not_enabled";
                } else {
                    auto v = g_cfg.ident.val_map.find("DRM_ID");
                    if (v == g_cfg.ident.val_map.end()) {
                        why = "no_drm_value";
                    } else if (v->second.size() != 64) {
                        why = "drm_len_bad";
                    }
                }
            }
            emit_probe("DRM_NEED", "state", why);
        }
        if (needs_display_lazy_hook()) {
            try_lazy_spoof_display_modes();
        }

        // 3. 汇总 Stage 4 / 5 / 6 精确测量数据
        uint32_t plt_segs = get_hooked_elf_segment_count();
        uint32_t got_libs = get_direct_got_patched_lib_count();
        uint8_t java_flags =
            (g_java_gles_hooked.load(std::memory_order_acquire) ? kJavaBitGles : 0u) |
            (g_binder_mem_hooked.load(std::memory_order_acquire) ? kJavaBitMem : 0u) |
            (g_fps_spoof_applied.load(std::memory_order_acquire) ? kJavaBitDisplay : 0u) |
            (g_binder_pm_hooked.load(std::memory_order_acquire) ? kJavaBitPmFeat : 0u);

        bool can_zero_res = !need_resident_hooks_ &&
                            !g_binder_router_hooked.load(std::memory_order_acquire) &&
                            !g_java_gles_hooked.load(std::memory_order_acquire);
        uint8_t final_zero_res = can_zero_res ? 1 : 0;
        uint32_t total_ms = flight_elapsed_ms();
        std::string blockers = can_zero_res ? "NONE" : compute_residence_blockers();

        // 4. 若走了 Phase 2 VFS 通道，通过该通道一次性回传完整 6 阶段账本数据并关闭通道
        if (did_phase2_vfs && phase2_vfs_fd_ >= 0) {
            uint8_t has_post_ack = 1;
            write_full(phase2_vfs_fd_, &has_post_ack, sizeof(has_post_ack));
            write_full(phase2_vfs_fd_, &vfs_sum.vfs_mounted, sizeof(vfs_sum.vfs_mounted));
            write_full(phase2_vfs_fd_, &vfs_sum.vfs_requested, sizeof(vfs_sum.vfs_requested));
            write_full(phase2_vfs_fd_, &final_zero_res, sizeof(final_zero_res));
            write_str(phase2_vfs_fd_, status_diag_);
            write_full(phase2_vfs_fd_, &plt_segs, sizeof(plt_segs));
            write_full(phase2_vfs_fd_, &got_libs, sizeof(got_libs));
            write_full(phase2_vfs_fd_, &java_build_fields, sizeof(java_build_fields));
            write_full(phase2_vfs_fd_, &java_flags, sizeof(java_flags));
            write_full(phase2_vfs_fd_, &total_ms, sizeof(total_ms));
            write_str(phase2_vfs_fd_, blockers);

            close(phase2_vfs_fd_);
            phase2_vfs_fd_ = -1;
        } else if (g_probe_log_fd >= 0) {
            emit_flight_event_pipe(
                "4_got_plt", "OK", "LINKER_GOT", "hook_summary",
                "elf_whitelist",
                (plt_segs > 0 || got_libs > 0) ? "ACTIVE" : "SKIPPED",
                0,
                "plt_segs=" + std::to_string(plt_segs) + " got_libs=" + std::to_string(got_libs) +
                    " file_io_plt=" + std::string(should_use_file_io_plt() ? "1" : "0") +
                    " gpu_mode=" + std::string(g_cfg.gl.enabled ? gpu_mode_to_str(g_cfg.gl.gpu_mode) : "off") +
                    " ocl=" + std::string((g_cfg.gl.enabled && g_cfg.gl.has_any_opencl()) ? "1" : "0"));

            emit_flight_event_pipe(
                "5_java_binder", "OK", "JVM_ART", "java_hooks",
                "Build/GLES/Binder",
                "APPLIED",
                0,
                "build_fields=" + std::to_string(java_build_fields) +
                    " gles_jni=" + std::string((java_flags & kJavaBitGles) ? "1" : "0") +
                    " binder_mem=" + std::string((java_flags & kJavaBitMem) ? "1" : "0") +
                    " pm_feat=" + std::string((java_flags & kJavaBitPmFeat) ? "1" : "0") +
                    " display=" + std::string((java_flags & kJavaBitDisplay) ? "1" : "0"));

            emit_flight_event_pipe(
                "6_verdict", can_zero_res ? "OK" : "INFO", "VERDICT", "residence_check",
                proc_name_,
                can_zero_res ? "ZERO_RESIDENCE" : "RESIDENT",
                0,
                "total_ms=" + std::to_string(total_ms) + " blockers=" + blockers);
        }

        if (can_zero_res) {
            api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void preServerSpecialize(ServerSpecializeArgs *) override {
        api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
    }

private:
    Api *api = nullptr;
    JNIEnv *env = nullptr;
    int phase2_vfs_fd_ = -1;
    bool pending_vfs_ns_ = false;
    bool need_resident_hooks_ = false;
    uint32_t final_prop_verified_ = 0;
    uint32_t final_prop_inserted_ = 0;
    std::string proc_name_;
    std::string status_diag_;
};

REGISTER_ZYGISK_MODULE(MirageForgeModule)
REGISTER_ZYGISK_COMPANION(mirage::companion_handler)
