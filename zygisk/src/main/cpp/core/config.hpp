// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
#include <android/log.h>

#define LOG_TAG "MirageForge"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

namespace mirage {

constexpr const char *MODULE_PROP_PATH    = "/data/adb/modules/mirage_forge/module.prop";
constexpr const char *CLI_BIN_PATH        = "/data/adb/modules/mirage_forge/bin/mirageforge_cli";
constexpr const char *DATA_ROOT_DIR       = "/data/adb/mirage_forge";
constexpr const char *ROUTES_DB_PATH      = "/data/adb/mirage_forge/routes.db";
constexpr const char *APPS_CONF_DIR       = "/data/adb/mirage_forge/apps";
constexpr const char *LAUNCH_LOG_PATH     = "/data/adb/mirage_forge/launch_history.log";
constexpr const char *RUNTIME_STATUS_PATH = "/data/adb/mirage_forge/runtime_status.json";

// 公共底层动态符号解析入口（供各图形后端与 Linker 共用，消除跨模块包含）
using PFN_loader_dlsym = void *(*)(void *handle, const char *symbol, const void *caller_addr);
using PFN_dlsym        = void *(*)(void *handle, const char *symbol);

extern PFN_loader_dlsym orig_loader_dlsym;
extern PFN_dlsym        orig_dlsym;

void init_raw_dlsym_symbols() noexcept;
void *raw_dlsym_lookup(void *handle, const char *symbol, const void *caller_addr) noexcept;

extern thread_local bool g_tls_in_hook;
extern void (*g_on_vulkan_prop_hit)();

struct ErrnoRestorer {
    int saved_errno;
    inline ErrnoRestorer() noexcept : saved_errno(errno) {}
    inline ~ErrnoRestorer() noexcept { errno = saved_errno; }
};

struct ScopedHookGuard {
    int saved_errno;
    bool entered;
    inline ScopedHookGuard() noexcept : saved_errno(errno) {
        if (__builtin_expect(g_tls_in_hook, 0)) {
            entered = false;
        } else {
            g_tls_in_hook = true;
            entered = true;
        }
    }
    inline ~ScopedHookGuard() noexcept {
        if (entered) {
            g_tls_in_hook = false;
        }
        errno = saved_errno;
    }
    explicit inline operator bool() const noexcept { return entered; }
};

constexpr uint64_t fnv1a_64(const char *str, size_t len) noexcept {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        hash ^= static_cast<uint8_t>(str[i]);
        hash *= 1099511628211ULL;
    }
    return hash;
}

inline uint64_t hash_str(const std::string &s) noexcept {
    return fnv1a_64(s.data(), s.size());
}

// ============================================================================
// 系统属性伪装三引擎模式：Hook / 纯 COW / MountNS（零脏页 MAP_SHARED）
// ============================================================================
enum class PropSpoofMode : uint8_t {
    HOOK     = 0,
    COW      = 1,
    MOUNT_NS = 2,
};

const char *prop_mode_to_str(PropSpoofMode m) noexcept;
PropSpoofMode parse_prop_mode(const std::string &s) noexcept;

// ============================================================================
// GPU 伪装模式：SAFE（默认安全兼容）/ FULL（全量标识）
// ============================================================================
enum class GpuSpoofMode : uint8_t {
    SAFE = 0,
    FULL = 1,
};

const char *gpu_mode_to_str(GpuSpoofMode m) noexcept;
GpuSpoofMode parse_gpu_mode(const std::string &s) noexcept;

// ============================================================================
// 微模块 1：系统属性三引擎配置（Hook / 纯 COW / MountNS + Java Build 反射）
// ============================================================================
struct BuildModuleConfig {
    bool enabled = false;
    PropSpoofMode prop_mode = PropSpoofMode::HOOK;
    PropSpoofMode effective_prop_mode = PropSpoofMode::HOOK;
    bool force_spoof_sdk = false;

    std::unordered_map<std::string, std::string> prop_map;
    std::unordered_map<std::string, std::string> build_map;
    std::unordered_map<std::string, std::string> version_map;

    bool any_prop_enabled() const noexcept {
        return enabled;
    }

    bool is_pure_native_prop_active() const noexcept {
        return enabled && (effective_prop_mode == PropSpoofMode::COW ||
                           effective_prop_mode == PropSpoofMode::MOUNT_NS);
    }

    void wipe_volatile_reflection_maps() noexcept;
};

// ============================================================================
// 微模块 2：OpenGL ES / Vulkan / OpenCL 独立应用边界层 / 屏幕高刷 / HDR
// 严格零侵入原则：所有字段默认空 / 0，绝不静默脑补或跨后端借值
// ============================================================================
struct GraphicsModuleConfig {
    bool enabled = false;
    GpuSpoofMode gpu_mode = GpuSpoofMode::SAFE;
    int max_refresh_rate = 0;
    bool enable_hdr_spoof = false;

    // OpenGL ES（全空时不挂载 GLES 钩子）
    std::string gl_vendor;
    std::string gl_renderer;
    std::string gl_version;
    std::string gl_glsl_version;

    // Vulkan（全空/0 时不挂载 Vulkan 钩子，绝不从 GLES 借值）
    std::string vk_device_name;
    uint32_t vk_vendor_id = 0;
    uint32_t vk_device_id = 0;
    std::string vk_api_version;
    uint32_t vk_api_version_packed = 0;
    std::string vk_driver_version;
    uint32_t vk_driver_version_packed = 0;
    std::string vk_driver_name;
    std::string vk_driver_info;

    // OpenCL（全空/0 时不挂载 OpenCL 钩子，绝不从 GLES/Vulkan 借值）
    std::string ocl_device_name;
    std::string ocl_vendor;
    std::string ocl_platform_name;
    std::string ocl_version;
    std::string ocl_driver_version;
    uint32_t ocl_vendor_id = 0;
    uint32_t ocl_compute_units = 0;
    uint32_t ocl_max_clock_mhz = 0;

    bool has_any_gles() const noexcept {
        return !gl_vendor.empty() ||
               !gl_renderer.empty() ||
               !gl_version.empty() ||
               !gl_glsl_version.empty();
    }

    bool has_any_vulkan() const noexcept {
        if (!vk_device_name.empty()) return true;
        if (gpu_mode != GpuSpoofMode::FULL) return false;
        return vk_vendor_id != 0 ||
               vk_device_id != 0 ||
               vk_api_version_packed != 0 ||
               vk_driver_version_packed != 0 ||
               !vk_driver_name.empty() ||
               !vk_driver_info.empty();
    }

    bool has_any_opencl() const noexcept {
        if (!ocl_device_name.empty() || !ocl_vendor.empty() || !ocl_platform_name.empty()) {
            return true;
        }
        if (gpu_mode != GpuSpoofMode::FULL) return false;
        return !ocl_version.empty() ||
               !ocl_driver_version.empty() ||
               ocl_vendor_id != 0 ||
               ocl_compute_units != 0 ||
               ocl_max_clock_mhz != 0;
    }

    bool has_any_graphics_spoof() const noexcept {
        return enabled && (has_any_gles() || has_any_vulkan() || has_any_opencl());
    }
};

// ============================================================================
// 微模块 3：细粒度硬件与文件节点伪装配置 (CPU / 内存 / CPU&GPU节点 / MountNS)
// 严格零假值原则：所有硬件字段默认空 / 0，仅在用户显式配置后生效
// ============================================================================
struct CpuClusterSpec {
    int first_core = 0;
    int last_core = 0;
    int min_freq_khz = 0;
    int max_freq_khz = 0;
    uint32_t cpu_part = 0;
    int capacity = 0;
    std::vector<int> opp_freqs_khz;
};

struct VfsModuleConfig {
    bool enabled = false;
    bool enable_cpu = false;
    bool enable_mem = false;
    bool enable_vfs_nodes = false;
    bool enable_mount_ns = false;

    std::string cpu_hardware;
    std::string cpu_arch;
    std::string soc_id;
    std::string soc_family;
    std::string soc_machine;
    std::string cpu_midr_el1;
    std::string cpu_clusters_spec;
    int cpu_cores = 0;
    int cpu_max_freq_khz = 0;
    int ram_gb = 0;
    std::string ddr_type;
    std::string ddr_vendor;
    std::string kernel_release;
    std::string kernel_version;
    std::vector<CpuClusterSpec> clusters;

    bool any_enabled() const noexcept {
        return enable_cpu || enable_mem || enable_vfs_nodes;
    }

    bool has_effective_cpu_work() const noexcept {
        return enable_cpu &&
               (cpu_cores > 0 || !cpu_hardware.empty() || !cpu_clusters_spec.empty() ||
                !cpu_arch.empty() || !kernel_release.empty() || !kernel_version.empty());
    }

    bool has_effective_mem_work() const noexcept {
        return enable_mem && (ram_gb > 0 || !ddr_type.empty());
    }

    bool has_effective_vfs_nodes_work(bool has_gpu_model_name = false) const noexcept {
        return enable_vfs_nodes &&
               (cpu_cores > 0 || !cpu_clusters_spec.empty() ||
                !kernel_release.empty() || !kernel_version.empty() ||
                !soc_id.empty() || !soc_family.empty() || !soc_machine.empty() ||
                has_gpu_model_name);
    }

    bool has_effective_work(bool has_gpu_model_name = false) const noexcept {
        return has_effective_cpu_work() ||
               has_effective_mem_work() ||
               has_effective_vfs_nodes_work(has_gpu_model_name);
    }
};

// ============================================================================
// 微模块 3.5：标识符层（serial / IMEI / MAC / android_id / boot_id / DRM …）
// 与 build 面解耦：META:ENABLE_IDENT=1 时属性和文件面独立生效
// ============================================================================
struct IdentModuleConfig {
    bool enabled = false;
    bool java_hook = false;
    // 文件面（/sys、/proc 节点替换）默认关闭，需 META:IDENT_VFS=1 显式开启
    bool enable_vfs_files = false;
    // 隐藏模块痕迹：过滤 /proc/self/maps 中含模块名的行。
    // 由 CLI 在需要 hook 时自动下发，默认关闭。
    bool hide_maps = false;
    // 仅属性面：只改 getprop 可见的属性/文件，绝不安装任何 Binder/JNI 钩子。
    // 代价是 Build.getSerial()、TelephonyManager、Settings.Secure 这些仍返回真值；
    // 收益是 so 可以完全卸载（零驻留），进程里不留任何 hook 痕迹。
    bool prop_only = false;

    std::unordered_map<std::string, std::string> prop_map;   // 属性面（ro.serialno …）
    std::unordered_map<std::string, std::string> val_map;    // IDENT:* 成品值
    std::vector<std::pair<std::string, std::string>> files;  // 文件面（路径 -> 内容）

    bool any_enabled() const noexcept { return enabled; }
    bool has_effective_file_work() const noexcept {
        return enabled && enable_vfs_files && !files.empty();
    }

};

// ============================================================================
// 微模块 4：幻境探针与崩溃捕获配置
// ============================================================================
// ============================================================================
struct ProbeModuleConfig {
    bool enabled = false;
};

struct ModularConfig {
    bool active = false;
    std::string module_version = "dynamic";
    std::string pkg_name;

    BuildModuleConfig    build;
    GraphicsModuleConfig gl;
    VfsModuleConfig      vfs;
    IdentModuleConfig    ident;
    ProbeModuleConfig    probe;

    bool has_effective_vfs_work() const noexcept {
        bool has_gpu_model = gl.enabled && (!gl.gl_renderer.empty() || !gl.vk_device_name.empty());
        return vfs.has_effective_work(has_gpu_model);
    }

    bool is_any_enabled() const noexcept {
        return build.enabled || gl.enabled || vfs.any_enabled() || ident.enabled || probe.enabled;
    }

    bool has_effective_ident_file_work() const noexcept {
        return ident.has_effective_file_work();
    }
};

extern ModularConfig g_cfg;

// URL-Safe Base64 解码（无 padding），与 Rust 侧 base64_url_encode 对应
bool mirage_b64_decode(const std::string &in, std::string &out) noexcept;

// 通用工具函数
std::string read_module_prop_version();
void volatile_scrub_string(std::string &s) noexcept;
void volatile_scrub_map(std::unordered_map<std::string, std::string> &m) noexcept;
uint32_t parse_vk_u32(const std::string &raw) noexcept;
uint32_t pack_vk_version_str(const std::string &raw) noexcept;
void load_modular_config(const std::vector<std::pair<std::string, std::string>> &raw_kvs);

bool write_full(int fd, const void *buf, size_t len) noexcept;
bool read_full(int fd, void *buf, size_t len) noexcept;
bool write_str(int fd, const std::string &s) noexcept;
std::string read_str(int fd);
std::vector<std::string> split_str(const std::string &s, char delim = ',');

} // namespace mirage
