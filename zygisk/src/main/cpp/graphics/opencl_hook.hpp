// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstddef>
#include <cstdint>

namespace mirage {

using cl_int           = int32_t;
using cl_uint          = uint32_t;
using cl_platform_id   = void *;
using cl_device_id     = void *;
using cl_platform_info = uint32_t;
using cl_device_info   = uint32_t;

using PFN_clGetPlatformInfo = cl_int (*)(
    cl_platform_id platform,
    cl_platform_info param_name,
    size_t param_value_size,
    void *param_value,
    size_t *param_value_size_ret);

using PFN_clGetDeviceInfo = cl_int (*)(
    cl_device_id device,
    cl_device_info param_name,
    size_t param_value_size,
    void *param_value,
    size_t *param_value_size_ret);

extern PFN_clGetPlatformInfo orig_clGetPlatformInfo;
extern PFN_clGetDeviceInfo   orig_clGetDeviceInfo;

void init_opencl_symbols();

cl_int hook_clGetPlatformInfo(
    cl_platform_id platform,
    cl_platform_info param_name,
    size_t param_value_size,
    void *param_value,
    size_t *param_value_size_ret);

cl_int hook_clGetDeviceInfo(
    cl_device_id device,
    cl_device_info param_name,
    size_t param_value_size,
    void *param_value,
    size_t *param_value_size_ret);

} // namespace mirage
