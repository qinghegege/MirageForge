// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "core/config.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fstream>
#include <unistd.h>

namespace mirage {

PFN_loader_dlsym orig_loader_dlsym = nullptr;
PFN_dlsym        orig_dlsym        = nullptr;

thread_local bool g_tls_in_hook = false;
void (*g_on_vulkan_prop_hit)()  = nullptr;

ModularConfig g_cfg;

void init_raw_dlsym_symbols() noexcept {
    ErrnoRestorer errno_guard;
    if (!orig_loader_dlsym) {
        orig_loader_dlsym = reinterpret_cast<PFN_loader_dlsym>(dlsym(RTLD_DEFAULT, "__loader_dlsym"));
    }
    if (!orig_dlsym) {
        orig_dlsym = reinterpret_cast<PFN_dlsym>(dlsym(RTLD_DEFAULT, "dlsym"));
    }
}

void *raw_dlsym_lookup(void *handle, const char *symbol, const void *caller_addr) noexcept {
    if (!symbol) return nullptr;
    if (orig_loader_dlsym) {
        return orig_loader_dlsym(handle, symbol, caller_addr);
    }
    if (orig_dlsym) {
        return orig_dlsym(handle, symbol);
    }
    return dlsym(handle, symbol);
}

std::string read_module_prop_version() {
    std::ifstream ifs(MODULE_PROP_PATH);
    if (!ifs.is_open()) return "dynamic";
    std::string line;
    while (std::getline(ifs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("version=", 0) == 0) {
            std::string ver = line.substr(8);
            if (!ver.empty() && ver[0] == 'v') ver.erase(0, 1);
            return ver.empty() ? "dynamic" : ver;
        }
    }
    return "dynamic";
}

void volatile_scrub_string(std::string &s) noexcept {
    if (s.empty()) return;
    volatile char *p = const_cast<volatile char *>(s.data());
    for (size_t i = 0; i < s.size(); ++i) {
        p[i] = 0;
    }
    s.clear();
    s.shrink_to_fit();
}

void volatile_scrub_map(std::unordered_map<std::string, std::string> &m) noexcept {
    for (auto &kv : m) {
        volatile_scrub_string(kv.second);
    }
    m.clear();
}

void BuildModuleConfig::wipe_volatile_reflection_maps() noexcept {
    volatile_scrub_map(build_map);
    volatile_scrub_map(version_map);
}

uint32_t parse_vk_u32(const std::string &raw) noexcept {
    if (raw.empty()) return 0;
    const char *s = raw.c_str();
    while (*s == ' ' || *s == '\t') ++s;
    if (*s == '\0') return 0;

    bool has_hex_alpha = false;
    for (const char *p = s; *p != '\0'; ++p) {
        if ((*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')) {
            has_hex_alpha = true;
            break;
        }
    }
    int base = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16 : (has_hex_alpha ? 16 : 0);
    return static_cast<uint32_t>(std::strtoul(s, nullptr, base));
}

uint32_t pack_vk_version_str(const std::string &raw) noexcept {
    if (raw.empty()) return 0;
    if (raw.find('.') == std::string::npos) {
        return parse_vk_u32(raw);
    }
    unsigned int major = 0, minor = 0, patch = 0;
    int parsed = std::sscanf(raw.c_str(), "%u.%u.%u", &major, &minor, &patch);
    if (parsed < 2) return 0;
    return ((major & 0x3FFu) << 22) | ((minor & 0x3FFu) << 12) | (patch & 0xFFFu);
}

const char *prop_mode_to_str(PropSpoofMode m) noexcept {
    switch (m) {
        case PropSpoofMode::COW:      return "cow";
        case PropSpoofMode::MOUNT_NS: return "mount_ns";
        default:                      return "hook";
    }
}

PropSpoofMode parse_prop_mode(const std::string &s) noexcept {
    if (s == "cow" || s == "COW") return PropSpoofMode::COW;
    if (s == "mount_ns" || s == "mountns" || s == "MOUNT_NS") return PropSpoofMode::MOUNT_NS;
    return PropSpoofMode::HOOK;
}

const char *gpu_mode_to_str(GpuSpoofMode m) noexcept {
    return (m == GpuSpoofMode::FULL) ? "full" : "safe";
}

GpuSpoofMode parse_gpu_mode(const std::string &s) noexcept {
    if (s == "full" || s == "FULL") return GpuSpoofMode::FULL;
    return GpuSpoofMode::SAFE;
}

void load_modular_config(const std::vector<std::pair<std::string, std::string>> &raw_kvs) {
    bool legacy_vfs_on = false;
    bool has_granular_vfs = false;
    bool has_prop_mode = false;
    bool legacy_cow_on = false;

    for (const auto &kv : raw_kvs) {
        const std::string &k = kv.first;
        const std::string &v = kv.second;
        if (k == "META:ENABLE_BUILD")          g_cfg.build.enabled = (v == "1");
        else if (k == "META:PROP_MODE")        { g_cfg.build.prop_mode = parse_prop_mode(v); has_prop_mode = true; }
        else if (k == "META:ENABLE_COW_PROP")  legacy_cow_on = (v == "1");
        else if (k == "META:ENABLE_GL")        g_cfg.gl.enabled = (v == "1");
        else if (k == "META:GPU_MODE")         g_cfg.gl.gpu_mode = parse_gpu_mode(v);
        else if (k == "META:ENABLE_HDR")       g_cfg.gl.enable_hdr_spoof = (v == "1");
        else if (k == "META:ENABLE_VFS")       legacy_vfs_on = (v == "1");
        else if (k == "META:ENABLE_CPU")       { g_cfg.vfs.enable_cpu = (v == "1"); has_granular_vfs = true; }
        else if (k == "META:ENABLE_MEM")       { g_cfg.vfs.enable_mem = (v == "1"); has_granular_vfs = true; }
        else if (k == "META:ENABLE_VFS_NODES") { g_cfg.vfs.enable_vfs_nodes = (v == "1"); has_granular_vfs = true; }
        else if (k == "META:ENABLE_PROBE")     g_cfg.probe.enabled = (v == "1");
        else if (k == "META:FORCE_SPOOF_SDK")  g_cfg.build.force_spoof_sdk = (v == "1");
        else if (k == "META:REFRESH_RATE")     g_cfg.gl.max_refresh_rate = std::atoi(v.c_str());
        else if (k == "META:ENABLE_MOUNT_NS")  g_cfg.vfs.enable_mount_ns = (v == "1");
        else if (k == "META:ENABLE_IDENT")     g_cfg.ident.enabled = (v == "1");
        else if (k == "META:IDENT_JAVA_HOOK")  g_cfg.ident.java_hook = (v == "1");
        else if (k == "META:HIDE_MAPS")       g_cfg.ident.hide_maps = (v == "1");
        else if (k == "META:IDENT_PROP_ONLY") g_cfg.ident.prop_only = (v == "1");
        else if (k == "META:IDENT_VFS")        g_cfg.ident.enable_vfs_files = (v == "1");
    }

    if (!has_granular_vfs && legacy_vfs_on) {
        g_cfg.vfs.enable_cpu = true;
        g_cfg.vfs.enable_mem = true;
        g_cfg.vfs.enable_vfs_nodes = true;
    }
    g_cfg.vfs.enabled = g_cfg.vfs.any_enabled();

    if (!has_prop_mode && legacy_cow_on) {
        g_cfg.build.prop_mode = PropSpoofMode::COW;
    }
    // 标识符层允许在 build 面关闭时单独启用属性引擎，此时不强制降级 hook
    if (!g_cfg.build.enabled && !g_cfg.ident.enabled) {
        g_cfg.build.prop_mode = PropSpoofMode::HOOK;
        g_cfg.build.force_spoof_sdk = false;
    }
    g_cfg.build.effective_prop_mode = g_cfg.build.prop_mode;

    for (const auto &kv : raw_kvs) {
        const std::string &k = kv.first;
        const std::string &v = kv.second;
        if (k.rfind("META:", 0) == 0) continue;

        if (k.rfind("GLES:", 0) == 0) {
            if (k == "GLES:REFRESH_RATE" && (g_cfg.build.enabled || g_cfg.gl.enabled) && g_cfg.gl.max_refresh_rate == 0) {
                g_cfg.gl.max_refresh_rate = std::atoi(v.c_str());
            }
            if (!g_cfg.gl.enabled) continue;
            if (k == "GLES:VENDOR")            g_cfg.gl.gl_vendor = v;
            else if (k == "GLES:RENDERER")     g_cfg.gl.gl_renderer = v;
            else if (k == "GLES:VERSION")      g_cfg.gl.gl_version = v;
            else if (k == "GLES:GLSL_VERSION") g_cfg.gl.gl_glsl_version = v;
            continue;
        }

        if (k.rfind("VULKAN:", 0) == 0) {
            if (!g_cfg.gl.enabled) continue;
            if (k == "VULKAN:DEVICE_NAME") {
                g_cfg.gl.vk_device_name = v;
            } else if (k == "VULKAN:VENDOR_ID") {
                g_cfg.gl.vk_vendor_id = parse_vk_u32(v);
            } else if (k == "VULKAN:DEVICE_ID") {
                g_cfg.gl.vk_device_id = parse_vk_u32(v);
            } else if (k == "VULKAN:API_VERSION") {
                g_cfg.gl.vk_api_version = v;
                g_cfg.gl.vk_api_version_packed = pack_vk_version_str(v);
            } else if (k == "VULKAN:DRIVER_VERSION") {
                g_cfg.gl.vk_driver_version = v;
                g_cfg.gl.vk_driver_version_packed = pack_vk_version_str(v);
            } else if (k == "VULKAN:DRIVER_NAME") {
                g_cfg.gl.vk_driver_name = v;
            } else if (k == "VULKAN:DRIVER_INFO") {
                g_cfg.gl.vk_driver_info = v;
            }
            continue;
        }

        // OpenCL 完全独立解析：不借用 GLES / VULKAN 字段，未配置项恒保持空/0
        if (k.rfind("OPENCL:", 0) == 0) {
            if (!g_cfg.gl.enabled) continue;
            if (k == "OPENCL:DEVICE_NAME")         g_cfg.gl.ocl_device_name = v;
            else if (k == "OPENCL:VENDOR")         g_cfg.gl.ocl_vendor = v;
            else if (k == "OPENCL:PLATFORM_NAME")  g_cfg.gl.ocl_platform_name = v;
            else if (k == "OPENCL:VERSION")        g_cfg.gl.ocl_version = v;
            else if (k == "OPENCL:DRIVER_VERSION") g_cfg.gl.ocl_driver_version = v;
            else if (k == "OPENCL:VENDOR_ID")      g_cfg.gl.ocl_vendor_id = parse_vk_u32(v);
            else if (k == "OPENCL:COMPUTE_UNITS")  g_cfg.gl.ocl_compute_units = static_cast<uint32_t>(std::strtoul(v.c_str(), nullptr, 10));
            else if (k == "OPENCL:MAX_CLOCK_MHZ")  g_cfg.gl.ocl_max_clock_mhz = static_cast<uint32_t>(std::strtoul(v.c_str(), nullptr, 10));
            continue;
        }

        // 标识符段：IDENT:<KEY>=<成品值>
        if (k.rfind("IDENT:", 0) == 0) {
            if (g_cfg.ident.enabled) g_cfg.ident.val_map[k.substr(6)] = v;
            continue;
        }

        if (k.rfind("VFS:", 0) == 0) {
            // 标识符文件面：VFS:IDENT_FILE_<n>=<绝对路径>|<url-safe b64 内容>
            if (k.rfind("VFS:IDENT_FILE_", 0) == 0 && g_cfg.ident.enabled) {
                size_t bar = v.find('|');
                if (bar != std::string::npos) {
                    std::string raw;
                    if (mirage_b64_decode(v.substr(bar + 1), raw)) {
                        g_cfg.ident.files.emplace_back(v.substr(0, bar), std::move(raw));
                    }
                }
                continue;
            }
            if (!g_cfg.vfs.any_enabled()) continue;
            if (k == "VFS:CPU_HARDWARE")        g_cfg.vfs.cpu_hardware = v;
            else if (k == "VFS:CPU_ARCH")       g_cfg.vfs.cpu_arch = v;
            else if (k == "VFS:CPU_CORES")      g_cfg.vfs.cpu_cores = std::atoi(v.c_str());
            else if (k == "VFS:CPU_MAX_FREQ")   g_cfg.vfs.cpu_max_freq_khz = std::atoi(v.c_str());
            else if (k == "VFS:CPU_CLUSTERS")   g_cfg.vfs.cpu_clusters_spec = v;
            else if (k == "VFS:CPU_MIDR_EL1")   g_cfg.vfs.cpu_midr_el1 = v;
            else if (k == "VFS:RAM_GB")         g_cfg.vfs.ram_gb = std::atoi(v.c_str());
            else if (k == "VFS:DDR_TYPE")       g_cfg.vfs.ddr_type = v;
            else if (k == "VFS:DDR_VENDOR")     g_cfg.vfs.ddr_vendor = v;
            else if (k == "VFS:SOC_ID")         g_cfg.vfs.soc_id = v;
            else if (k == "VFS:SOC_FAMILY")     g_cfg.vfs.soc_family = v;
            else if (k == "VFS:SOC_MACHINE")    g_cfg.vfs.soc_machine = v;
            else if (k == "VFS:KERNEL_RELEASE") g_cfg.vfs.kernel_release = v;
            else if (k == "VFS:KERNEL_VERSION") g_cfg.vfs.kernel_version = v;
            continue;
        }

        if (!g_cfg.build.enabled && !g_cfg.ident.enabled) continue;

        if (g_cfg.build.enabled && k.rfind("BUILD:", 0) == 0) {
            // 严格按显式配置反射，绝不静默联动覆写 SKU / ODM_SKU 等未填写字段
            g_cfg.build.build_map[k.substr(6)] = v;
        } else if (g_cfg.build.enabled && k.rfind("VERSION:", 0) == 0) {
            std::string v_field = k.substr(8);
            if (!g_cfg.build.force_spoof_sdk &&
                (v_field == "SDK_INT" || v_field == "DEVICE_INITIAL_SDK_INT" ||
                 v_field == "RELEASE" || v_field == "CODENAME" || v_field == "PREVIEW_SDK_INT")) {
                continue;
            }
            g_cfg.build.version_map[v_field] = v;
        } else {
            if (g_cfg.build.enabled && !g_cfg.build.force_spoof_sdk &&
                (k.find("build.version.sdk") != std::string::npos ||
                 k.find("build.version.release") != std::string::npos ||
                 k.find("first_api_level") != std::string::npos ||
                 k.find("preview_sdk") != std::string::npos ||
                 k.find("version.codename") != std::string::npos)) {
                continue;
            }
            auto &prop_pool = g_cfg.build.enabled ? g_cfg.build.prop_map : g_cfg.ident.prop_map;
            prop_pool[k] = v;
        }
    }

    // 标识符属性面并入属性引擎：mount_ns 下与 build 面共用同一份属性区副本
    if (g_cfg.ident.enabled && !g_cfg.ident.prop_map.empty()) {
        for (const auto &kv : g_cfg.ident.prop_map) {
            g_cfg.build.prop_map[kv.first] = kv.second;
        }
    }
}

bool mirage_b64_decode(const std::string &in, std::string &out) noexcept {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-' || c == '+') return 62;
        if (c == '_' || c == '/') return 63;
        return -1;
    };
    out.clear();
    uint32_t buf = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=' || c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        int v = val(c);
        if (v < 0) { out.clear(); return false; }
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back(static_cast<char>((buf >> bits) & 0xFFu)); }
    }
    return !out.empty();
}

bool write_full(int fd, const void *buf, size_t len) noexcept {
    const auto *p = static_cast<const uint8_t *>(buf);
    while (len > 0) {
        ssize_t n;
        do {
            n = write(fd, p, len);
        } while (n == -1 && errno == EINTR);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

bool read_full(int fd, void *buf, size_t len) noexcept {
    auto *p = static_cast<uint8_t *>(buf);
    while (len > 0) {
        ssize_t n;
        do {
            n = read(fd, p, len);
        } while (n == -1 && errno == EINTR);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

bool write_str(int fd, const std::string &s) noexcept {
    uint32_t len = static_cast<uint32_t>(s.size());
    if (!write_full(fd, &len, sizeof(len))) return false;
    if (len > 0 && !write_full(fd, s.data(), len)) return false;
    return true;
}

std::string read_str(int fd) {
    uint32_t len = 0;
    if (!read_full(fd, &len, sizeof(len)) || len == 0 || len > 524288) return "";
    std::string s(len, '\0');
    if (!read_full(fd, &s[0], len)) return "";
    return s;
}

std::vector<std::string> split_str(const std::string &s, char delim) {
    std::vector<std::string> res;
    size_t start = 0;
    while (start < s.size()) {
        size_t pos = s.find(delim, start);
        if (pos == std::string::npos) pos = s.size();
        if (pos > start) res.emplace_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return res;
}

} // namespace mirage
