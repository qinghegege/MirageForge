// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>
#include "vfs/mount_ns_common.hpp"

namespace mirage {

struct TopoPolicyJob {
    int32_t policy_id    = 0;
    int32_t first_core   = 0;
    int32_t last_core    = 0;
    int32_t min_freq_khz = 0;
    int32_t max_freq_khz = 0;
    std::string opp_freqs;
    std::string time_in_state;
};

struct TopoCoreJob {
    int32_t core_id    = 0;
    int32_t policy_id  = 0;
    int32_t first_core = 0;
    int32_t last_core  = 0;
    int32_t capacity   = 0;
    std::string midr_el1;
};

struct TopoMountPlan {
    uint32_t total_cores = 0;
    std::vector<TopoPolicyJob> policies;
    std::vector<TopoCoreJob> cores;
    std::unordered_set<int> decoupled_core_set;

    bool has_policies() const noexcept { return !policies.empty(); }

    uint32_t requested_units() const noexcept {
        return (policies.empty() ? 0u : 1u) + static_cast<uint32_t>(cores.size());
    }
};

struct TopoMountResult {
    uint8_t policies_mounted = 0;
    uint8_t cores_mounted    = 0;
};

// App 侧：根据当前集群配置与宿主机 cpufreq 符号链接差异生成解耦计划
TopoMountPlan plan_cpu_topo_overlay(int cores);

// App <-> Companion 侧：拓扑计划 IPC 编解码
bool write_topo_plan_ipc(int fd, const TopoMountPlan &plan) noexcept;
bool read_topo_plan_ipc(int fd, TopoMountPlan *out_plan);

// Companion Worker 侧：在目标进程 MountNS 中构建 cpufreq 与错位核心目录并只读绑定
TopoMountResult apply_cpu_topo_overlay_in_worker(
    const char *pid_stage_dir,
    const TopoMountPlan &plan,
    bool is_force_ctx,
    LiveFdCollector *live_collector);

// App 侧：将已生效的 policy* 与错位核心路径登记到 g_ns_mounted_paths
void register_topo_mounted_aliases(const TopoMountPlan &plan, uint32_t *out_alias_count);

} // namespace mirage
