// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include <sys/system_properties.h>

namespace mirage {

struct NativePropSpoofStats {
    uint32_t patched_existing = 0;
    uint32_t inserted_new     = 0;
    uint32_t remapped_vmas    = 0;
    uint32_t verified_ok      = 0;
    uint32_t skipped_props    = 0;
};

struct PropAreaVmaInfo {
    uintptr_t start  = 0;
    uintptr_t end    = 0;
    uintptr_t offset = 0;
    bool is_shared   = false;
    std::string vma_path;
    std::string ctx_name;
};

using T_NativeReadCb = void (*)(void *, const char *, const char *, uint32_t);

bool is_native_prop_patched(const char *name) noexcept;

std::vector<PropAreaVmaInfo> scan_self_prop_area_vmas(
    FILE *(*orig_fopen_fn)(const char *, const char *),
    int (*orig_fclose_fn)(FILE *));

uint32_t verify_native_prop_spoof(
    const prop_info *(*orig_find_fn)(const char *),
    void (*orig_read_cb_fn)(const prop_info *, T_NativeReadCb, void *),
    int (*orig_get_fn)(const char *, char *));

NativePropSpoofStats apply_cow_prop_spoof(
    const prop_info *(*orig_find_fn)(const char *),
    void (*orig_read_cb_fn)(const prop_info *, T_NativeReadCb, void *),
    int (*orig_get_fn)(const char *, char *),
    FILE *(*orig_fopen_fn)(const char *, const char *),
    int (*orig_fclose_fn)(FILE *));

} // namespace mirage
