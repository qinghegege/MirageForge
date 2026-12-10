// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>
#include <string>
#include <sys/sysinfo.h>
#include <sys/utsname.h>

namespace mirage {

uint64_t calc_realistic_memtotal_kb(int ram_gb) noexcept;
bool synthesize_mem_soc_vfs_node(const std::string &norm, std::string *out_content);

int hook_sysinfo(struct sysinfo *info);
long hook_sysconf(int name);
int hook_uname(struct utsname *buf);

} // namespace mirage
