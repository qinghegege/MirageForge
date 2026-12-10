// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstddef>
#include <cstdint>

namespace mirage {

struct GotPatchSpec {
    const char *symbol;
    void *replacement;
    void **orig_out;
};

struct ElfAddrRange {
    uintptr_t start;
    uintptr_t end;
};

bool is_embedded_protected_app_engine(const char *dlpi_name) noexcept;

uint32_t apply_direct_got_patches_all(
    const GotPatchSpec *specs,
    size_t spec_count,
    const ElfAddrRange *app_ranges,
    size_t app_range_count);

uint32_t get_direct_got_patched_lib_count() noexcept;

} // namespace mirage
