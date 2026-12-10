// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "linker/linker_plt.hpp"

#include <atomic>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <tuple>
#include <utility>
#include <vector>
#include "core/config.hpp"
#include "core/logger.hpp"
#include "graphics/gles_hook.hpp"
#include "graphics/opencl_hook.hpp"
#include "graphics/vulkan_hook.hpp"
#include "java/jvm_art.hpp"
#include "linker/elf_got_patcher.hpp"
#include "prop/bionic_prop.hpp"
#include "vfs/io_hooks.hpp"
#include "vfs/mem_sysinfo.hpp"
#include "vfs/proc_cloak.hpp"
#include "vfs/vfs_common.hpp"

namespace mirage {

zygisk::Api *g_zygisk_api = nullptr;

namespace {

using PFN_loader_dlopen             = void *(*)(const char *filename, int flags, const void *caller_addr);
using PFN_loader_android_dlopen_ext = void *(*)(const char *filename, int flags, const void *extinfo, const void *caller_addr);

enum class ElfHookRole : uint8_t {
    NONE          = 0,
    APP_ELF       = 1,
    SYS_LOADER    = 2, // 仅 libnativeloader*.so：监听 App 私有库懒加载
    SYS_SYSCALL   = 3, // 仅 5 个 Java/Core 运行时库：sysconf / sysinfo / uname
    SYS_FULL_CORE = 4, // 仅传统 Hook 属性 / 非 MountNS 文件 I/O / 探针模式启用
};

std::mutex g_maps_mtx;
std::set<std::tuple<dev_t, ino_t, uintptr_t>> g_hooked_elf_segments;
void *g_discard_old_slot = nullptr;
dev_t g_self_dev = 0;
ino_t g_self_ino = 0;

void *(*orig_dlopen)(const char *filename, int flags) = nullptr;
void *(*orig_android_dlopen_ext)(const char *filename, int flags, const void *extinfo) = nullptr;
PFN_loader_dlopen             orig_loader_dlopen             = nullptr;
PFN_loader_android_dlopen_ext orig_loader_android_dlopen_ext = nullptr;

bool ends_with_ext(const char *path, size_t path_len, const char *ext) noexcept {
    size_t ext_len = std::strlen(ext);
    if (path_len < ext_len) return false;
    return std::memcmp(path + path_len - ext_len, ext, ext_len) == 0;
}

bool seg_matches_pkg(const char *seg, const std::string &pkg, bool allow_dash) noexcept {
    if (!seg || pkg.empty()) return false;
    if (std::strncmp(seg, pkg.data(), pkg.size()) != 0) return false;
    char next = seg[pkg.size()];
    return next == '/' || (allow_dash && next == '-');
}

bool match_app_subdir_with_pkg(const char *sub, const std::string &pkg) noexcept {
    if (!sub || sub[0] == '\0') return false;
    // Android 8~10: <pkg>-<hash>/...
    if (seg_matches_pkg(sub, pkg, /*allow_dash=*/true)) return true;
    // Android 11~17: ~~<random>==/<pkg>-<random>==/...
    if (sub[0] == '~' && sub[1] == '~') {
        const char *sl = std::strchr(sub, '/');
        if (sl && seg_matches_pkg(sl + 1, pkg, /*allow_dash=*/true)) return true;
    }
    return false;
}

bool match_user_subdir_with_pkg(const char *sub, const std::string &pkg) noexcept {
    if (!sub || sub[0] < '0' || sub[0] > '9') return false;
    const char *p = sub;
    while (*p >= '0' && *p <= '9') ++p;
    return (*p == '/') && seg_matches_pkg(p + 1, pkg, /*allow_dash=*/false);
}

// 默认全拒绝（Default-Deny）纯白名单 #1：仅匹配当前目标包 (g_cfg.pkg_name) 专属目录
bool is_target_app_elf_path(const char *path, size_t len) noexcept {
    if (!path || path[0] != '/' || g_cfg.pkg_name.empty()) return false;

    bool is_binary = ends_with_ext(path, len, ".so") ||
                     ends_with_ext(path, len, ".apk") ||
                     (std::strstr(path, ".so.") != nullptr);
    if (!is_binary) return false;

    const char *slash = std::strrchr(path, '/');
    const char *fname = slash ? (slash + 1) : path;
    if (is_embedded_protected_app_engine(fname)) {
        return false;
    }

    const std::string &pkg = g_cfg.pkg_name;
    if (std::strncmp(path, "/data/app/", 10) == 0) {
        return match_app_subdir_with_pkg(path + 10, pkg);
    }
    if (std::strncmp(path, "/data/data/", 11) == 0) {
        return seg_matches_pkg(path + 11, pkg, /*allow_dash=*/false);
    }
    if (std::strncmp(path, "/data/user/", 11) == 0) {
        return match_user_subdir_with_pkg(path + 11, pkg);
    }
    if (std::strncmp(path, "/data/user_de/", 14) == 0) {
        return match_user_subdir_with_pkg(path + 14, pkg);
    }
    if (std::strncmp(path, "/mnt/asec/", 10) == 0) {
        return seg_matches_pkg(path + 10, pkg, /*allow_dash=*/true);
    }
    if (std::strncmp(path, "/mnt/expand/", 12) == 0) {
        const char *uuid_end = std::strchr(path + 12, '/');
        if (!uuid_end) return false;
        const char *after_uuid = uuid_end + 1;
        if (std::strncmp(after_uuid, "app/", 4) == 0) {
            return match_app_subdir_with_pkg(after_uuid + 4, pkg);
        }
        if (std::strncmp(after_uuid, "user/", 5) == 0) {
            return match_user_subdir_with_pkg(after_uuid + 5, pkg);
        }
        if (std::strncmp(after_uuid, "user_de/", 8) == 0) {
            return match_user_subdir_with_pkg(after_uuid + 8, pkg);
        }
    }
    return false;
}

// 默认全拒绝（Default-Deny）纯白名单 #2：系统桥接库仅限 /system/ 与 /apex/，图形 0 系统库侵入
ElfHookRole classify_system_bridge_elf(
    const char *path,
    size_t len,
    bool use_loader,
    bool use_syscall,
    bool use_prop_or_file) noexcept {
    if (!path || path[0] != '/') return ElfHookRole::NONE;
    if (!ends_with_ext(path, len, ".so")) return ElfHookRole::NONE;

    bool is_sys_root = (std::strncmp(path, "/system/", 8) == 0) ||
                       (std::strncmp(path, "/apex/", 6) == 0);
    if (!is_sys_root) return ElfHookRole::NONE;

    const char *slash = std::strrchr(path, '/');
    const char *fname = slash ? (slash + 1) : path;

    if (std::strcmp(fname, "libnativeloader.so") == 0 ||
        std::strcmp(fname, "libnativeloader_lazy.so") == 0) {
        return use_loader ? ElfHookRole::SYS_LOADER : ElfHookRole::NONE;
    }

    static const char *const kSyscallRuntimeLibs[] = {
        "libandroid_runtime.so",
        "libjavacore.so",
        "libopenjdk.so",
        "libopenjdkjvm.so",
        "libmeminfo.so",
    };
    for (const char *lib : kSyscallRuntimeLibs) {
        if (std::strcmp(fname, lib) == 0) {
            if (use_prop_or_file) return ElfHookRole::SYS_FULL_CORE;
            if (use_syscall) return ElfHookRole::SYS_SYSCALL;
            return ElfHookRole::NONE;
        }
    }

    if (use_prop_or_file) {
        static const char *const kPropFileExtraLibs[] = {
            "libprocinfo.so",
            "libandroid.so",
            "libandroidio.so",
            "libbase.so",
            "libcutils.so",
            "libutils.so",
            "libc++.so",
        };
        for (const char *lib : kPropFileExtraLibs) {
            if (std::strcmp(fname, lib) == 0) {
                return ElfHookRole::SYS_FULL_CORE;
            }
        }
    }

    return ElfHookRole::NONE;
}

bool should_rescan_on_dlopen(const char *filename) noexcept {
    if (!filename || filename[0] == '\0') return false;
    size_t len = std::strlen(filename);

    if (filename[0] == '/') {
        return is_target_app_elf_path(filename, len);
    }

    if (!ends_with_ext(filename, len, ".so")) return false;
    if (is_embedded_protected_app_engine(filename)) return false;

    static const char *const kCommonSysBare[] = {
        "libc.so", "libm.so", "libdl.so", "libz.so", "liblog.so",
        "libvulkan.so", "libOpenCL.so", "libEGL.so", "libGLESv1_CM.so",
        "libGLESv2.so", "libGLESv3.so", "libandroid.so", "libhwui.so",
    };
    for (const char *sys : kCommonSysBare) {
        if (std::strcmp(filename, sys) == 0) return false;
    }
    return g_cfg.gl.has_any_graphics_spoof() || should_use_file_io_plt();
}

void *hook_dlsym_all(void *handle, const char *symbol) {
    const void *caller_addr = __builtin_return_address(0);
    void *real_sym = raw_dlsym_lookup(handle, symbol, caller_addr);

    if (!symbol || !real_sym || g_tls_in_hook) {
        return real_sym;
    }

    // dlsym 仅注册在目标 App 自身白名单 ELF 上，不波及系统库、HWUI 与厂商驱动
    if (g_cfg.gl.enabled) {
        if (g_cfg.gl.has_any_vulkan()) {
            if (std::strcmp(symbol, "vkGetInstanceProcAddr") == 0) {
                auto fn = reinterpret_cast<PFN_vkGetInstanceProcAddr>(real_sym);
                if (fn != hook_vkGetInstanceProcAddr) {
                    __atomic_store_n(&orig_vkGetInstanceProcAddr, fn, __ATOMIC_RELEASE);
                }
                return reinterpret_cast<void *>(hook_vkGetInstanceProcAddr);
            }
            if (std::strcmp(symbol, "vkGetPhysicalDeviceProperties") == 0) {
                auto fn = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(real_sym);
                if (fn != hook_vkGetPhysicalDeviceProperties) {
                    __atomic_store_n(&orig_vkGetPhysicalDeviceProperties, fn, __ATOMIC_RELEASE);
                }
                return reinterpret_cast<void *>(hook_vkGetPhysicalDeviceProperties);
            }
            if (std::strcmp(symbol, "vkGetPhysicalDeviceProperties2") == 0 ||
                std::strcmp(symbol, "vkGetPhysicalDeviceProperties2KHR") == 0) {
                auto fn = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(real_sym);
                if (fn != hook_vkGetPhysicalDeviceProperties2) {
                    __atomic_store_n(&orig_vkGetPhysicalDeviceProperties2, fn, __ATOMIC_RELEASE);
                }
                return reinterpret_cast<void *>(hook_vkGetPhysicalDeviceProperties2);
            }
        }
        if (g_cfg.gl.has_any_gles()) {
            if (std::strcmp(symbol, "glGetString") == 0) {
                auto fn = reinterpret_cast<decltype(orig_glGetString)>(real_sym);
                if (fn != hook_glGetString) {
                    __atomic_store_n(&orig_glGetString, fn, __ATOMIC_RELEASE);
                }
                return reinterpret_cast<void *>(hook_glGetString);
            }
            if (std::strcmp(symbol, "eglGetProcAddress") == 0) {
                auto fn = reinterpret_cast<decltype(orig_eglGetProcAddress)>(real_sym);
                if (fn != hook_eglGetProcAddress) {
                    __atomic_store_n(&orig_eglGetProcAddress, fn, __ATOMIC_RELEASE);
                }
                return reinterpret_cast<void *>(hook_eglGetProcAddress);
            }
        }
        if (g_cfg.gl.has_any_opencl()) {
            if (std::strcmp(symbol, "clGetPlatformInfo") == 0) {
                auto fn = reinterpret_cast<PFN_clGetPlatformInfo>(real_sym);
                if (fn != hook_clGetPlatformInfo) {
                    __atomic_store_n(&orig_clGetPlatformInfo, fn, __ATOMIC_RELEASE);
                }
                return reinterpret_cast<void *>(hook_clGetPlatformInfo);
            }
            if (std::strcmp(symbol, "clGetDeviceInfo") == 0) {
                auto fn = reinterpret_cast<PFN_clGetDeviceInfo>(real_sym);
                if (fn != hook_clGetDeviceInfo) {
                    __atomic_store_n(&orig_clGetDeviceInfo, fn, __ATOMIC_RELEASE);
                }
                return reinterpret_cast<void *>(hook_clGetDeviceInfo);
            }
        }
    }

    if (should_use_file_io_plt()) {
        if (std::strcmp(symbol, "open") == 0) return reinterpret_cast<void *>(hook_open);
        if (std::strcmp(symbol, "open64") == 0) return reinterpret_cast<void *>(hook_open64);
        if (std::strcmp(symbol, "openat") == 0) return reinterpret_cast<void *>(hook_openat);
        if (std::strcmp(symbol, "openat64") == 0) return reinterpret_cast<void *>(hook_openat64);
        if (std::strcmp(symbol, "fopen") == 0) return reinterpret_cast<void *>(hook_fopen);
        if (std::strcmp(symbol, "fopen64") == 0) return reinterpret_cast<void *>(hook_fopen64);
        if (std::strcmp(symbol, "statfs") == 0) return reinterpret_cast<void *>(hook_statfs);
        if (std::strcmp(symbol, "statfs64") == 0) return reinterpret_cast<void *>(hook_statfs64);
        if (std::strcmp(symbol, "fstatfs") == 0) return reinterpret_cast<void *>(hook_fstatfs);
        if (std::strcmp(symbol, "fstatfs64") == 0) return reinterpret_cast<void *>(hook_fstatfs64);
    }
    if (g_cfg.vfs.enable_mem && g_cfg.vfs.ram_gb > 0 && std::strcmp(symbol, "sysinfo") == 0) {
        return reinterpret_cast<void *>(hook_sysinfo);
    }
    if (((g_cfg.vfs.enable_cpu && g_cfg.vfs.cpu_cores > 0) ||
         (g_cfg.vfs.enable_mem && g_cfg.vfs.ram_gb > 0)) &&
        std::strcmp(symbol, "sysconf") == 0) {
        return reinterpret_cast<void *>(hook_sysconf);
    }
    if ((g_cfg.vfs.enable_cpu || g_cfg.vfs.enable_vfs_nodes) &&
        (!g_cfg.vfs.kernel_release.empty() || !g_cfg.vfs.kernel_version.empty() ||
         (g_cfg.vfs.enable_cpu && !g_cfg.vfs.cpu_arch.empty())) &&
        std::strcmp(symbol, "uname") == 0) {
        return reinterpret_cast<void *>(hook_uname);
    }

    return real_sym;
}

void *hook_dlopen(const char *filename, int flags) {
    const void *caller_addr = __builtin_return_address(0);
    void *handle = orig_loader_dlopen
                       ? orig_loader_dlopen(filename, flags, caller_addr)
                       : (orig_dlopen ? orig_dlopen(filename, flags) : nullptr);
    if (handle && should_rescan_on_dlopen(filename)) {
        ScopedHookGuard guard;
        if (guard) {
            emit_probe("DLOPEN", filename, "Incremental PLT Hook");
            scan_and_commit_plt_hooks();
            if (needs_display_lazy_hook()) {
                try_lazy_spoof_display_modes();
            }
        }
    }
    return handle;
}

void *hook_android_dlopen_ext(const char *filename, int flags, const void *extinfo) {
    const void *caller_addr = __builtin_return_address(0);
    void *handle = orig_loader_android_dlopen_ext
                       ? orig_loader_android_dlopen_ext(filename, flags, extinfo, caller_addr)
                       : (orig_android_dlopen_ext ? orig_android_dlopen_ext(filename, flags, extinfo) : nullptr);
    if (handle && should_rescan_on_dlopen(filename)) {
        ScopedHookGuard guard;
        if (guard) {
            emit_probe("DLOPEN_EXT", filename, "Incremental PLT Hook");
            scan_and_commit_plt_hooks();
            if (needs_display_lazy_hook()) {
                try_lazy_spoof_display_modes();
            }
        }
    }
    return handle;
}

void run_direct_got_patches(const std::vector<ElfAddrRange> &app_exec_ranges) {
    const bool use_file_plt = should_use_file_io_plt();
    const bool use_gfx      = g_cfg.gl.has_any_graphics_spoof();
    if (app_exec_ranges.empty() || (!use_gfx && !use_file_plt)) {
        return;
    }

    std::vector<GotPatchSpec> specs;
    specs.reserve(20);

    if (use_gfx) {
        specs.push_back({"dlsym", reinterpret_cast<void *>(hook_dlsym_all), reinterpret_cast<void **>(&orig_dlsym)});
        if (g_cfg.gl.has_any_gles()) {
            specs.push_back({"glGetString", reinterpret_cast<void *>(hook_glGetString), reinterpret_cast<void **>(&orig_glGetString)});
            specs.push_back({"eglGetProcAddress", reinterpret_cast<void *>(hook_eglGetProcAddress), reinterpret_cast<void **>(&orig_eglGetProcAddress)});
        }
        if (g_cfg.gl.has_any_vulkan()) {
            specs.push_back({"vkGetInstanceProcAddr", reinterpret_cast<void *>(hook_vkGetInstanceProcAddr), reinterpret_cast<void **>(&orig_vkGetInstanceProcAddr)});
            specs.push_back({"vkGetPhysicalDeviceProperties", reinterpret_cast<void *>(hook_vkGetPhysicalDeviceProperties), reinterpret_cast<void **>(&orig_vkGetPhysicalDeviceProperties)});
            specs.push_back({"vkGetPhysicalDeviceProperties2", reinterpret_cast<void *>(hook_vkGetPhysicalDeviceProperties2), reinterpret_cast<void **>(&orig_vkGetPhysicalDeviceProperties2)});
            specs.push_back({"vkGetPhysicalDeviceProperties2KHR", reinterpret_cast<void *>(hook_vkGetPhysicalDeviceProperties2), reinterpret_cast<void **>(&orig_vkGetPhysicalDeviceProperties2)});
        }
        if (g_cfg.gl.has_any_opencl()) {
            specs.push_back({"clGetPlatformInfo", reinterpret_cast<void *>(hook_clGetPlatformInfo), reinterpret_cast<void **>(&orig_clGetPlatformInfo)});
            specs.push_back({"clGetDeviceInfo", reinterpret_cast<void *>(hook_clGetDeviceInfo), reinterpret_cast<void **>(&orig_clGetDeviceInfo)});
        }
    }

    if (use_file_plt) {
        specs.push_back({"open", reinterpret_cast<void *>(hook_open), reinterpret_cast<void **>(&orig_open)});
        specs.push_back({"open64", reinterpret_cast<void *>(hook_open64), reinterpret_cast<void **>(&orig_open64)});
        specs.push_back({"openat", reinterpret_cast<void *>(hook_openat), reinterpret_cast<void **>(&orig_openat)});
        specs.push_back({"openat64", reinterpret_cast<void *>(hook_openat64), reinterpret_cast<void **>(&orig_openat64)});
        specs.push_back({"fopen", reinterpret_cast<void *>(hook_fopen), reinterpret_cast<void **>(&orig_fopen)});
        specs.push_back({"fopen64", reinterpret_cast<void *>(hook_fopen64), reinterpret_cast<void **>(&orig_fopen64)});
    }

    uint32_t patched = apply_direct_got_patches_all(
        specs.data(), specs.size(), app_exec_ranges.data(), app_exec_ranges.size());
    if (patched > 0 && g_cfg.probe.enabled) {
        emit_probe("GOT_DIRECT", "app_whitelist", "patched_slots=" + std::to_string(patched));
    }
}

} // namespace

// 精确判断是否存在可挂载/可合成的 VFS 文件节点任务（排除仅涉及 uname 系统调用的字段）
bool has_effective_vfs_file_work() noexcept {
    // 注意：这里刻意不纳入 ident 的文件面。
    // 一旦纳入会传导到 needs_legacy_vfs_file_plt() -> needs_dynamic_loader_hooks()
    // -> needs_any_plt_hooks()，导致「只开标识符」也常驻 so 并挂一整套文件 IO PLT Hook，
    // 破坏零驻留、增加可观测痕迹。标识符文件面只走 MountNS，入口在 mount_ns_vfs.cpp 单独判断。
    if (g_cfg.vfs.enable_cpu &&
        (g_cfg.vfs.cpu_cores > 0 || !g_cfg.vfs.cpu_hardware.empty() || !g_cfg.vfs.cpu_clusters_spec.empty())) {
        return true;
    }
    if (g_cfg.vfs.enable_mem && (g_cfg.vfs.ram_gb > 0 || !g_cfg.vfs.ddr_type.empty())) {
        return true;
    }
    if (g_cfg.vfs.enable_vfs_nodes) {
        bool has_gpu_model = g_cfg.gl.enabled &&
                             (!g_cfg.gl.gl_renderer.empty() || !g_cfg.gl.vk_device_name.empty());
        if (g_cfg.vfs.cpu_cores > 0 || !g_cfg.vfs.cpu_clusters_spec.empty() ||
            !g_cfg.vfs.kernel_release.empty() || !g_cfg.vfs.soc_id.empty() ||
            !g_cfg.vfs.soc_family.empty() || !g_cfg.vfs.soc_machine.empty() ||
            has_gpu_model) {
            return true;
        }
    }
    return false;
}

bool needs_display_lazy_hook() noexcept {
    return (g_cfg.build.enabled || g_cfg.gl.enabled) &&
           (g_cfg.gl.max_refresh_rate >= 90 || g_cfg.gl.enable_hdr_spoof);
}

bool needs_vfs_syscall_plt() noexcept {
    if (g_cfg.vfs.enable_mem && g_cfg.vfs.ram_gb > 0) return true;
    if (g_cfg.vfs.enable_cpu &&
        (g_cfg.vfs.cpu_cores > 0 || !g_cfg.vfs.kernel_release.empty() ||
         !g_cfg.vfs.kernel_version.empty() || !g_cfg.vfs.cpu_arch.empty())) {
        return true;
    }
    if (g_cfg.vfs.enable_vfs_nodes &&
        (!g_cfg.vfs.kernel_release.empty() || !g_cfg.vfs.kernel_version.empty())) {
        return true;
    }
    return false;
}

// 严格 0 改动：仅在实际存在有效 VFS 文件节点任务且未走 MountNS，或传统属性 Hook 模式时挂载文件 I/O PLT
bool needs_legacy_vfs_file_plt() noexcept {
    if (has_effective_vfs_file_work() && !g_vfs_ns_mounted.load(std::memory_order_acquire)) {
        return true;
    }
    if (g_cfg.build.enabled &&
        g_cfg.build.effective_prop_mode == PropSpoofMode::HOOK &&
        !g_cfg.build.prop_map.empty()) {
        return true;
    }
    return false;
}

bool should_use_file_io_plt() noexcept {
    // 模块痕迹隐藏复用同一批 open/openat 钩子：
    // 检测方扫 /proc/self/maps 时返回过滤后的内容。
    if (g_cfg.ident.hide_maps && !g_cfg.ident.prop_only) return true;
    return needs_legacy_vfs_file_plt();
}

bool needs_dynamic_loader_hooks() noexcept {
    return g_cfg.gl.has_any_graphics_spoof() ||
           needs_legacy_vfs_file_plt() ||
           needs_prop_plt_hooks() ||
           needs_display_lazy_hook();
}

bool needs_any_plt_hooks() noexcept {
    return (g_cfg.ident.hide_maps && !g_cfg.ident.prop_only) || needs_prop_plt_hooks() ||
           g_cfg.gl.has_any_graphics_spoof() ||
           needs_display_lazy_hook() ||
           needs_vfs_syscall_plt() ||
           needs_legacy_vfs_file_plt() ||
           g_cfg.probe.enabled;
}

void init_linker_symbols() {
    if (orig_dlopen) return;
    ErrnoRestorer errno_guard;
    init_raw_dlsym_symbols();

    orig_dlopen = reinterpret_cast<decltype(orig_dlopen)>(dlsym(RTLD_DEFAULT, "dlopen"));
    orig_android_dlopen_ext = reinterpret_cast<decltype(orig_android_dlopen_ext)>(dlsym(RTLD_DEFAULT, "android_dlopen_ext"));
    orig_loader_dlopen = reinterpret_cast<PFN_loader_dlopen>(dlsym(RTLD_DEFAULT, "__loader_dlopen"));
    orig_loader_android_dlopen_ext = reinterpret_cast<PFN_loader_android_dlopen_ext>(dlsym(RTLD_DEFAULT, "__loader_android_dlopen_ext"));

    Dl_info self_info{};
    if (dladdr(reinterpret_cast<const void *>(&init_linker_symbols), &self_info) && self_info.dli_fname) {
        struct stat st{};
        if (::stat(self_info.dli_fname, &st) == 0) {
            g_self_dev = st.st_dev;
            g_self_ino = st.st_ino;
        }
    }
    g_on_vulkan_prop_hit = scan_and_commit_plt_hooks;
}

void scan_and_commit_plt_hooks() {
    if (!g_zygisk_api || !needs_any_plt_hooks()) return;
    ErrnoRestorer errno_guard;
    if (!g_maps_mtx.try_lock()) return;

    FILE *fp = orig_fopen ? orig_fopen("/proc/self/maps", "r") : std::fopen("/proc/self/maps", "r");
    if (!fp) {
        g_maps_mtx.unlock();
        return;
    }

    const bool use_file_plt     = should_use_file_io_plt();
    const bool use_prop_plt     = needs_prop_plt_hooks();
    const bool use_popen_plt    = g_cfg.build.enabled &&
                                  (g_cfg.build.effective_prop_mode == PropSpoofMode::HOOK) &&
                                  !g_cfg.build.prop_map.empty();
    const bool use_syscall_plt  = needs_vfs_syscall_plt();
    const bool use_loader_plt   = needs_dynamic_loader_hooks();
    const bool use_prop_or_file = use_prop_plt || use_file_plt || use_popen_plt;

    const bool use_gles_plt   = g_cfg.gl.enabled && g_cfg.gl.has_any_gles();
    const bool use_vulkan_plt = g_cfg.gl.enabled && g_cfg.gl.has_any_vulkan();
    const bool use_opencl_plt = g_cfg.gl.enabled && g_cfg.gl.has_any_opencl();
    const bool use_gfx_plt    = use_gles_plt || use_vulkan_plt || use_opencl_plt;

    std::vector<ElfAddrRange> app_exec_ranges;
    app_exec_ranges.reserve(16);

    std::map<std::pair<dev_t, ino_t>, ElfHookRole> batch_to_hook;
    char line[1024];

    while (std::fgets(line, sizeof(line), fp)) {
        const char *sp = std::strchr(line, ' ');
        if (!sp || sp[1] == '\0' || sp[2] == '\0' || sp[3] != 'x') {
            continue;
        }

        uintptr_t start = 0, end = 0, offset = 0;
        unsigned int dev_maj = 0, dev_min = 0;
        unsigned long inode_ul = 0;
        char perms[8] = {0};
        int path_pos = 0;

        if (std::sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s %" SCNxPTR " %x:%x %lu %n",
                        &start, &end, perms, &offset, &dev_maj, &dev_min, &inode_ul, &path_pos) < 7) {
            continue;
        }
        if (inode_ul == 0 || end <= start) continue;

        dev_t dev = makedev(dev_maj, dev_min);
        ino_t inode = static_cast<ino_t>(inode_ul);
        if (g_self_ino != 0 && dev == g_self_dev && inode == g_self_ino) {
            continue;
        }

        char *path = line + path_pos;
        while (*path == ' ' || *path == '\t') ++path;
        size_t len = std::strlen(path);
        while (len > 0 && (path[len - 1] == '\n' || path[len - 1] == '\r')) {
            path[--len] = '\0';
        }

        ElfHookRole role = ElfHookRole::NONE;
        if (is_target_app_elf_path(path, len)) {
            role = ElfHookRole::APP_ELF;
            app_exec_ranges.push_back({start, end});
        } else {
            role = classify_system_bridge_elf(
                path, len, use_loader_plt, use_syscall_plt, use_prop_or_file);
        }

        if (role == ElfHookRole::NONE) {
            continue;
        }

        auto seg_id = std::make_tuple(dev, inode, offset);
        if (g_hooked_elf_segments.find(seg_id) != g_hooked_elf_segments.end()) {
            continue;
        }

        g_hooked_elf_segments.insert(seg_id);
        auto key = std::make_pair(dev, inode);
        auto it = batch_to_hook.find(key);
        if (it == batch_to_hook.end() || role == ElfHookRole::APP_ELF) {
            batch_to_hook[key] = role;
        }
    }
    if (orig_fclose) orig_fclose(fp); else std::fclose(fp);

    for (const auto &entry : batch_to_hook) {
        dev_t dev        = entry.first.first;
        ino_t inode      = entry.first.second;
        ElfHookRole role = entry.second;
        const bool is_app = (role == ElfHookRole::APP_ELF);

        auto reg = [&](const char *sym, void *new_fn, void **orig_slot) {
            void **target_old = (orig_slot && *orig_slot == nullptr) ? orig_slot : &g_discard_old_slot;
            g_zygisk_api->pltHookRegister(dev, inode, sym, new_fn, target_old);
        };

        // 1. 动态库懒加载监听：仅 App ELF 与 libnativeloader*.so
        if (use_loader_plt && (is_app || role == ElfHookRole::SYS_LOADER)) {
            reg("dlopen", reinterpret_cast<void *>(hook_dlopen), reinterpret_cast<void **>(&orig_dlopen));
            reg("android_dlopen_ext", reinterpret_cast<void *>(hook_android_dlopen_ext), reinterpret_cast<void **>(&orig_android_dlopen_ext));
        }
        if (is_app && (use_gfx_plt || use_file_plt)) {
            reg("dlsym", reinterpret_cast<void *>(hook_dlsym_all), reinterpret_cast<void **>(&orig_dlsym));
        }

        // 2. 属性 / 文件 I/O PLT：仅 App ELF 与 SYS_FULL_CORE
        if (is_app || role == ElfHookRole::SYS_FULL_CORE) {
            if (use_prop_plt) {
                reg("__system_property_find", reinterpret_cast<void *>(hook_system_property_find), reinterpret_cast<void **>(&orig_system_property_find));
                reg("__system_property_read_callback", reinterpret_cast<void *>(hook_system_property_read_callback), reinterpret_cast<void **>(&orig_system_property_read_callback));
                reg("__system_property_read", reinterpret_cast<void *>(hook_system_property_read), reinterpret_cast<void **>(&orig_system_property_read));
                reg("__system_property_get", reinterpret_cast<void *>(hook_system_property_get), reinterpret_cast<void **>(&orig_system_property_get));
                reg("__system_property_foreach", reinterpret_cast<void *>(hook_system_property_foreach), reinterpret_cast<void **>(&orig_system_property_foreach));
                reg("__system_property_find_nth", reinterpret_cast<void *>(hook_system_property_find_nth), reinterpret_cast<void **>(&orig_system_property_find_nth));
            }
            if (use_popen_plt) {
                reg("popen", reinterpret_cast<void *>(hook_popen), reinterpret_cast<void **>(&orig_popen));
            }
            if (use_file_plt) {
                reg("open", reinterpret_cast<void *>(hook_open), reinterpret_cast<void **>(&orig_open));
                reg("open64", reinterpret_cast<void *>(hook_open64), reinterpret_cast<void **>(&orig_open64));
                reg("__open_2", reinterpret_cast<void *>(hook_open_2), reinterpret_cast<void **>(&orig_open_2));
                reg("__open64_2", reinterpret_cast<void *>(hook_open_2), reinterpret_cast<void **>(&orig_open_2));
                reg("openat", reinterpret_cast<void *>(hook_openat), reinterpret_cast<void **>(&orig_openat));
                reg("openat64", reinterpret_cast<void *>(hook_openat64), reinterpret_cast<void **>(&orig_openat64));
                reg("__openat_2", reinterpret_cast<void *>(hook_openat_2), reinterpret_cast<void **>(&orig_openat_2));
                reg("__openat64_2", reinterpret_cast<void *>(hook_openat64_2), reinterpret_cast<void **>(&orig_openat64_2));
                reg("fopen", reinterpret_cast<void *>(hook_fopen), reinterpret_cast<void **>(&orig_fopen));
                reg("fopen64", reinterpret_cast<void *>(hook_fopen64), reinterpret_cast<void **>(&orig_fopen64));
                reg("fclose", reinterpret_cast<void *>(hook_fclose), reinterpret_cast<void **>(&orig_fclose));
                reg("close", reinterpret_cast<void *>(hook_close), reinterpret_cast<void **>(&orig_close));
                reg("android_fdsan_close_with_tag", reinterpret_cast<void *>(hook_android_fdsan_close_with_tag), reinterpret_cast<void **>(&orig_fdsan_close));
                reg("lseek", reinterpret_cast<void *>(hook_lseek), reinterpret_cast<void **>(&orig_lseek));
                reg("lseek64", reinterpret_cast<void *>(hook_lseek64), reinterpret_cast<void **>(&orig_lseek64));
                reg("access", reinterpret_cast<void *>(hook_access), reinterpret_cast<void **>(&orig_access));
                reg("faccessat", reinterpret_cast<void *>(hook_faccessat), reinterpret_cast<void **>(&orig_faccessat));
                reg("stat", reinterpret_cast<void *>(hook_stat), reinterpret_cast<void **>(&orig_stat));
                reg("stat64", reinterpret_cast<void *>(hook_stat64), reinterpret_cast<void **>(&orig_stat64));
                reg("lstat", reinterpret_cast<void *>(hook_lstat), reinterpret_cast<void **>(&orig_lstat));
                reg("lstat64", reinterpret_cast<void *>(hook_lstat64), reinterpret_cast<void **>(&orig_lstat64));
                reg("fstatat", reinterpret_cast<void *>(hook_fstatat), reinterpret_cast<void **>(&orig_fstatat));
                reg("fstatat64", reinterpret_cast<void *>(hook_fstatat64), reinterpret_cast<void **>(&orig_fstatat64));
                reg("fstat", reinterpret_cast<void *>(hook_fstat), reinterpret_cast<void **>(&orig_fstat));
                reg("fstat64", reinterpret_cast<void *>(hook_fstat64), reinterpret_cast<void **>(&orig_fstat64));
                reg("statfs", reinterpret_cast<void *>(hook_statfs), reinterpret_cast<void **>(&orig_statfs));
                reg("statfs64", reinterpret_cast<void *>(hook_statfs64), reinterpret_cast<void **>(&orig_statfs64));
                reg("fstatfs", reinterpret_cast<void *>(hook_fstatfs), reinterpret_cast<void **>(&orig_fstatfs));
                reg("fstatfs64", reinterpret_cast<void *>(hook_fstatfs64), reinterpret_cast<void **>(&orig_fstatfs64));
                reg("readlink", reinterpret_cast<void *>(hook_readlink), reinterpret_cast<void **>(&orig_readlink));
                reg("readlinkat", reinterpret_cast<void *>(hook_readlinkat), reinterpret_cast<void **>(&orig_readlinkat));
            }
        }

        // 3. CPU / RAM 系统调用：仅 App ELF、SYS_SYSCALL 与 SYS_FULL_CORE
        if (use_syscall_plt &&
            (is_app || role == ElfHookRole::SYS_SYSCALL || role == ElfHookRole::SYS_FULL_CORE)) {
            if (g_cfg.vfs.enable_mem && g_cfg.vfs.ram_gb > 0) {
                reg("sysinfo", reinterpret_cast<void *>(hook_sysinfo), reinterpret_cast<void **>(&orig_sysinfo));
            }
            if ((g_cfg.vfs.enable_cpu && g_cfg.vfs.cpu_cores > 0) ||
                (g_cfg.vfs.enable_mem && g_cfg.vfs.ram_gb > 0)) {
                reg("sysconf", reinterpret_cast<void *>(hook_sysconf), reinterpret_cast<void **>(&orig_sysconf));
            }
            if ((g_cfg.vfs.enable_cpu || g_cfg.vfs.enable_vfs_nodes) &&
                (!g_cfg.vfs.kernel_release.empty() || !g_cfg.vfs.kernel_version.empty() ||
                 (g_cfg.vfs.enable_cpu && !g_cfg.vfs.cpu_arch.empty()))) {
                reg("uname", reinterpret_cast<void *>(hook_uname), reinterpret_cast<void **>(&orig_uname));
            }
        }

        // 4. 图形与 OpenCL API：严格仅注册在目标 App 自身白名单 ELF 上（0 系统库侵入）
        if (is_app) {
            if (use_gles_plt) {
                reg("glGetString", reinterpret_cast<void *>(hook_glGetString), reinterpret_cast<void **>(&orig_glGetString));
                reg("eglGetProcAddress", reinterpret_cast<void *>(hook_eglGetProcAddress), reinterpret_cast<void **>(&orig_eglGetProcAddress));
            }
            if (use_vulkan_plt) {
                reg("vkGetInstanceProcAddr", reinterpret_cast<void *>(hook_vkGetInstanceProcAddr), reinterpret_cast<void **>(&orig_vkGetInstanceProcAddr));
                reg("vkGetPhysicalDeviceProperties", reinterpret_cast<void *>(hook_vkGetPhysicalDeviceProperties), reinterpret_cast<void **>(&orig_vkGetPhysicalDeviceProperties));
                reg("vkGetPhysicalDeviceProperties2", reinterpret_cast<void *>(hook_vkGetPhysicalDeviceProperties2), reinterpret_cast<void **>(&orig_vkGetPhysicalDeviceProperties2));
                reg("vkGetPhysicalDeviceProperties2KHR", reinterpret_cast<void *>(hook_vkGetPhysicalDeviceProperties2), reinterpret_cast<void **>(&orig_vkGetPhysicalDeviceProperties2));
            }
            if (use_opencl_plt) {
                reg("clGetPlatformInfo", reinterpret_cast<void *>(hook_clGetPlatformInfo), reinterpret_cast<void **>(&orig_clGetPlatformInfo));
                reg("clGetDeviceInfo", reinterpret_cast<void *>(hook_clGetDeviceInfo), reinterpret_cast<void **>(&orig_clGetDeviceInfo));
            }
        }
    }

    if (!batch_to_hook.empty()) {
        g_zygisk_api->pltHookCommit();
    }

    run_direct_got_patches(app_exec_ranges);
    g_maps_mtx.unlock();
}

uint32_t get_hooked_elf_segment_count() noexcept {
    std::lock_guard<std::mutex> lock(g_maps_mtx);
    return static_cast<uint32_t>(g_hooked_elf_segments.size());
}

} // namespace mirage
