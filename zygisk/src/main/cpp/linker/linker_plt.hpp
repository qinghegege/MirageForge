// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>
#include <sys/types.h>
#include "zygisk.hpp"

namespace mirage {

extern zygisk::Api *g_zygisk_api;

bool has_effective_vfs_file_work() noexcept;
bool needs_display_lazy_hook() noexcept;
bool needs_vfs_syscall_plt() noexcept;
bool needs_legacy_vfs_file_plt() noexcept;
bool should_use_file_io_plt() noexcept;
bool needs_dynamic_loader_hooks() noexcept;
bool needs_any_plt_hooks() noexcept;

void init_linker_symbols();
void scan_and_commit_plt_hooks();

uint32_t get_hooked_elf_segment_count() noexcept;

} // namespace mirage
