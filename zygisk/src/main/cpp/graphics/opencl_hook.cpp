// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "graphics/opencl_hook.hpp"

#include <algorithm>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include "core/config.hpp"
#include "core/logger.hpp"

namespace mirage {

PFN_clGetPlatformInfo orig_clGetPlatformInfo = nullptr;
PFN_clGetDeviceInfo   orig_clGetDeviceInfo   = nullptr;

namespace {

constexpr cl_int CL_SUCCESS       = 0;
constexpr cl_int CL_INVALID_VALUE = -30;

// OpenCL 1.2 / 2.0 / 3.0 标准查询常量
constexpr cl_platform_info CL_PLATFORM_VERSION = 0x0901U;
constexpr cl_platform_info CL_PLATFORM_NAME    = 0x0902U;
constexpr cl_platform_info CL_PLATFORM_VENDOR  = 0x0903U;

constexpr cl_device_info CL_DEVICE_VENDOR_ID           = 0x1001U;
constexpr cl_device_info CL_DEVICE_MAX_COMPUTE_UNITS   = 0x1002U;
constexpr cl_device_info CL_DEVICE_MAX_CLOCK_FREQUENCY = 0x100CU;
constexpr cl_device_info CL_DEVICE_NAME                = 0x102BU;
constexpr cl_device_info CL_DEVICE_VENDOR              = 0x102CU;
constexpr cl_device_info CL_DRIVER_VERSION             = 0x102DU;
constexpr cl_device_info CL_DEVICE_VERSION             = 0x102FU;

void ensure_opencl_symbols_loaded() {
    auto cur_pi = __atomic_load_n(&orig_clGetPlatformInfo, __ATOMIC_ACQUIRE);
    auto cur_di = __atomic_load_n(&orig_clGetDeviceInfo, __ATOMIC_ACQUIRE);

    if (cur_pi == hook_clGetPlatformInfo) {
        __atomic_store_n(&orig_clGetPlatformInfo, nullptr, __ATOMIC_RELEASE);
        cur_pi = nullptr;
    }
    if (cur_di == hook_clGetDeviceInfo) {
        __atomic_store_n(&orig_clGetDeviceInfo, nullptr, __ATOMIC_RELEASE);
        cur_di = nullptr;
    }
    if (cur_pi && cur_di) return;

    ErrnoRestorer errno_guard;
    init_raw_dlsym_symbols();

    void *cl_handle = dlopen("libOpenCL.so", RTLD_NOW | RTLD_NOLOAD);
    const void *caller = reinterpret_cast<const void *>(&ensure_opencl_symbols_loaded);

    if (!cur_pi) {
        void *fn = cl_handle ? raw_dlsym_lookup(cl_handle, "clGetPlatformInfo", caller) : nullptr;
        if (!fn) fn = raw_dlsym_lookup(RTLD_DEFAULT, "clGetPlatformInfo", caller);
        auto typed = reinterpret_cast<PFN_clGetPlatformInfo>(fn);
        if (typed && typed != hook_clGetPlatformInfo) {
            __atomic_store_n(&orig_clGetPlatformInfo, typed, __ATOMIC_RELEASE);
        }
    }
    if (!cur_di) {
        void *fn = cl_handle ? raw_dlsym_lookup(cl_handle, "clGetDeviceInfo", caller) : nullptr;
        if (!fn) fn = raw_dlsym_lookup(RTLD_DEFAULT, "clGetDeviceInfo", caller);
        auto typed = reinterpret_cast<PFN_clGetDeviceInfo>(fn);
        if (typed && typed != hook_clGetDeviceInfo) {
            __atomic_store_n(&orig_clGetDeviceInfo, typed, __ATOMIC_RELEASE);
        }
    }
}

// 遵循 OpenCL 返回缓冲区规范：支持先查长度 (param_value==nullptr) 与防截断溢出拷贝
cl_int write_opencl_string_out(
    const std::string &val,
    size_t param_value_size,
    void *param_value,
    size_t *param_value_size_ret) noexcept {
    size_t needed = val.size() + 1;
    if (!param_value) {
        if (param_value_size_ret) *param_value_size_ret = needed;
        return CL_SUCCESS;
    }
    if (param_value_size == 0) {
        return CL_INVALID_VALUE;
    }
    size_t copy_len = std::min(val.size(), param_value_size - 1);
    if (copy_len > 0) {
        std::memcpy(param_value, val.data(), copy_len);
    }
    static_cast<char *>(param_value)[copy_len] = '\0';
    if (param_value_size_ret) {
        *param_value_size_ret = copy_len + 1;
    }
    return CL_SUCCESS;
}

cl_int write_opencl_uint_out(
    cl_uint val,
    size_t param_value_size,
    void *param_value,
    size_t *param_value_size_ret) noexcept {
    constexpr size_t kNeeded = sizeof(cl_uint);
    if (param_value_size_ret) {
        *param_value_size_ret = kNeeded;
    }
    if (param_value) {
        if (param_value_size < kNeeded) return CL_INVALID_VALUE;
        std::memcpy(param_value, &val, kNeeded);
    }
    return CL_SUCCESS;
}

} // namespace

void init_opencl_symbols() {
    init_raw_dlsym_symbols();
    if (!g_cfg.gl.enabled || !g_cfg.gl.has_any_opencl()) return;
    ensure_opencl_symbols_loaded();
}

// 应用层边界 OpenCL 拦截（不触碰 libOpenCL.so 与底层驱动，未填字段透传原生）：
// - SAFE 模式：仅覆写已显式配置的 DEVICE_NAME / VENDOR / PLATFORM_NAME
// - FULL 模式：额外覆写已显式配置的 VERSION / DRIVER_VERSION / VENDOR_ID / CU / CLOCK
cl_int hook_clGetPlatformInfo(
    cl_platform_id platform,
    cl_platform_info param_name,
    size_t param_value_size,
    void *param_value,
    size_t *param_value_size_ret) {
    ensure_opencl_symbols_loaded();
    auto fn = __atomic_load_n(&orig_clGetPlatformInfo, __ATOMIC_ACQUIRE);
    if (!fn || fn == hook_clGetPlatformInfo) return CL_INVALID_VALUE;

    cl_int ret = fn(platform, param_name, param_value_size, param_value, param_value_size_ret);
    if (ret != CL_SUCCESS || !g_cfg.gl.enabled || !g_cfg.gl.has_any_opencl()) {
        return ret;
    }

    const std::string *str_override = nullptr;
    const char *probe_key = nullptr;

    switch (param_name) {
        case CL_PLATFORM_NAME:
            if (!g_cfg.gl.ocl_platform_name.empty()) {
                str_override = &g_cfg.gl.ocl_platform_name;
                probe_key = "CL_PLATFORM_NAME";
            }
            break;
        case CL_PLATFORM_VENDOR:
            if (!g_cfg.gl.ocl_vendor.empty()) {
                str_override = &g_cfg.gl.ocl_vendor;
                probe_key = "CL_PLATFORM_VENDOR";
            }
            break;
        case CL_PLATFORM_VERSION:
            if (g_cfg.gl.gpu_mode == GpuSpoofMode::FULL && !g_cfg.gl.ocl_version.empty()) {
                str_override = &g_cfg.gl.ocl_version;
                probe_key = "CL_PLATFORM_VERSION";
            }
            break;
        default:
            break;
    }

    if (str_override) {
        cl_int wret = write_opencl_string_out(*str_override, param_value_size, param_value, param_value_size_ret);
        if (wret == CL_SUCCESS && param_value != nullptr && probe_key) {
            ScopedHookGuard guard;
            if (guard) emit_probe("OPENCL", probe_key, *str_override);
        }
        return wret;
    }
    return ret;
}

cl_int hook_clGetDeviceInfo(
    cl_device_id device,
    cl_device_info param_name,
    size_t param_value_size,
    void *param_value,
    size_t *param_value_size_ret) {
    ensure_opencl_symbols_loaded();
    auto fn = __atomic_load_n(&orig_clGetDeviceInfo, __ATOMIC_ACQUIRE);
    if (!fn || fn == hook_clGetDeviceInfo) return CL_INVALID_VALUE;

    cl_int ret = fn(device, param_name, param_value_size, param_value, param_value_size_ret);
    if (ret != CL_SUCCESS || !g_cfg.gl.enabled || !g_cfg.gl.has_any_opencl()) {
        return ret;
    }

    const bool is_full = (g_cfg.gl.gpu_mode == GpuSpoofMode::FULL);

    const std::string *str_override = nullptr;
    const char *probe_key = nullptr;
    bool has_uint_override = false;
    cl_uint uint_override = 0;

    switch (param_name) {
        case CL_DEVICE_NAME:
            if (!g_cfg.gl.ocl_device_name.empty()) {
                str_override = &g_cfg.gl.ocl_device_name;
                probe_key = "CL_DEVICE_NAME";
            }
            break;
        case CL_DEVICE_VENDOR:
            if (!g_cfg.gl.ocl_vendor.empty()) {
                str_override = &g_cfg.gl.ocl_vendor;
                probe_key = "CL_DEVICE_VENDOR";
            }
            break;
        case CL_DEVICE_VERSION:
            if (is_full && !g_cfg.gl.ocl_version.empty()) {
                str_override = &g_cfg.gl.ocl_version;
                probe_key = "CL_DEVICE_VERSION";
            }
            break;
        case CL_DRIVER_VERSION:
            if (is_full && !g_cfg.gl.ocl_driver_version.empty()) {
                str_override = &g_cfg.gl.ocl_driver_version;
                probe_key = "CL_DRIVER_VERSION";
            }
            break;
        case CL_DEVICE_VENDOR_ID:
            if (is_full && g_cfg.gl.ocl_vendor_id != 0) {
                has_uint_override = true;
                uint_override = g_cfg.gl.ocl_vendor_id;
                probe_key = "CL_DEVICE_VENDOR_ID";
            }
            break;
        case CL_DEVICE_MAX_COMPUTE_UNITS:
            if (is_full && g_cfg.gl.ocl_compute_units > 0) {
                has_uint_override = true;
                uint_override = g_cfg.gl.ocl_compute_units;
                probe_key = "CL_DEVICE_MAX_COMPUTE_UNITS";
            }
            break;
        case CL_DEVICE_MAX_CLOCK_FREQUENCY:
            if (is_full && g_cfg.gl.ocl_max_clock_mhz > 0) {
                has_uint_override = true;
                uint_override = g_cfg.gl.ocl_max_clock_mhz;
                probe_key = "CL_DEVICE_MAX_CLOCK_FREQUENCY";
            }
            break;
        default:
            break;
    }

    if (str_override) {
        cl_int wret = write_opencl_string_out(*str_override, param_value_size, param_value, param_value_size_ret);
        if (wret == CL_SUCCESS && param_value != nullptr && probe_key) {
            ScopedHookGuard guard;
            if (guard) emit_probe("OPENCL", probe_key, *str_override);
        }
        return wret;
    }
    if (has_uint_override) {
        cl_int wret = write_opencl_uint_out(uint_override, param_value_size, param_value, param_value_size_ret);
        if (wret == CL_SUCCESS && param_value != nullptr && probe_key) {
            ScopedHookGuard guard;
            if (guard) emit_probe("OPENCL", probe_key, std::to_string(uint_override));
        }
        return wret;
    }
    return ret;
}

} // namespace mirage
