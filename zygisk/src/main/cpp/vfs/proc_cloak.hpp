// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdio>
#include <string>

namespace mirage {

bool sanitize_live_proc_file(const std::string &norm_path, std::string *out_clean);
bool synthesize_build_prop_vfs_node(const std::string &norm, std::string *out_content);
FILE *hook_popen(const char *command, const char *type);

} // namespace mirage
