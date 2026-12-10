// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <string>
#include "core/config.hpp"

namespace mirage {

void init_vfs_clusters_lightweight();
const CpuClusterSpec *find_cluster_for_core(int core_idx) noexcept;
int sample_live_core_freq_khz(int core_idx) noexcept;
int resolve_configured_cpu_cores() noexcept;
bool synthesize_cpu_vfs_node(const std::string &norm, std::string *out_content, int *out_dyn_core);

} // namespace mirage
