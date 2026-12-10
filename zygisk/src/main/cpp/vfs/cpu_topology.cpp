// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "vfs/cpu_topology.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sstream>
#include <vector>
#include "vfs/vfs_common.hpp"

namespace mirage {

namespace {

std::vector<int> build_opp_steps(int min_khz, int max_khz) {
    std::vector<int> steps;
    if (max_khz <= min_khz) {
        steps.push_back(max_khz);
        return steps;
    }
    constexpr int kNumSteps = 8;
    for (int i = 0; i < kNumSteps; ++i) {
        long raw = min_khz + ((long)(max_khz - min_khz) * i) / (kNumSteps - 1);
        if (i > 0 && i < kNumSteps - 1) {
            raw = (raw / 19200L) * 19200L;
        }
        steps.push_back(static_cast<int>(raw));
    }
    return steps;
}

std::string format_cluster_opp_freqs(const CpuClusterSpec &cl) {
    std::ostringstream ss;
    for (size_t i = 0; i < cl.opp_freqs_khz.size(); ++i) {
        if (i > 0) ss << " ";
        ss << cl.opp_freqs_khz[i];
    }
    ss << "\n";
    return ss.str();
}

std::string format_cluster_related_cpus(const CpuClusterSpec &cl) {
    std::ostringstream ss;
    for (int c = cl.first_core; c <= cl.last_core; ++c) {
        if (c > cl.first_core) ss << " ";
        ss << c;
    }
    ss << "\n";
    return ss.str();
}

bool synthesize_cpufreq_leaf(int core_id, const char *leaf, std::string *out_content, int *out_dyn_core) {
    const CpuClusterSpec *cl = find_cluster_for_core(core_id);
    if (!cl || !leaf || !out_content) return false;

    if (std::strcmp(leaf, "scaling_cur_freq") == 0 || std::strcmp(leaf, "cpuinfo_cur_freq") == 0) {
        int cur = sample_live_core_freq_khz(core_id);
        if (cur <= 0) return false;
        *out_content = std::to_string(cur) + "\n";
        if (out_dyn_core) *out_dyn_core = core_id;
        return true;
    }
    if (std::strcmp(leaf, "cpuinfo_max_freq") == 0 || std::strcmp(leaf, "scaling_max_freq") == 0 ||
        std::strcmp(leaf, "scaling_boost_frequencies") == 0) {
        *out_content = std::to_string(cl->max_freq_khz) + "\n";
        return true;
    }
    if (std::strcmp(leaf, "cpuinfo_min_freq") == 0 || std::strcmp(leaf, "scaling_min_freq") == 0) {
        *out_content = std::to_string(cl->min_freq_khz) + "\n";
        return true;
    }
    if (std::strcmp(leaf, "scaling_available_frequencies") == 0) {
        *out_content = format_cluster_opp_freqs(*cl);
        return true;
    }
    if (std::strcmp(leaf, "related_cpus") == 0 || std::strcmp(leaf, "affected_cpus") == 0) {
        *out_content = format_cluster_related_cpus(*cl);
        return true;
    }
    if (std::strcmp(leaf, "stats/time_in_state") == 0) {
        std::ostringstream ss;
        for (size_t i = 0; i < cl->opp_freqs_khz.size(); ++i) {
            ss << cl->opp_freqs_khz[i] << " " << ((i + 1) * 14200) << "\n";
        }
        *out_content = ss.str();
        return true;
    }
    return false;
}

bool cpuinfo_line_key_is(const std::string &line, const char *key) noexcept {
    size_t klen = std::strlen(key);
    if (line.size() <= klen || std::memcmp(line.data(), key, klen) != 0) return false;
    char next = line[klen];
    return next == ':' || next == ' ' || next == '\t';
}

// 读取宿主机真实 /proc/cpuinfo 做原地最小修补：
// 绝不凭空捏造 BogoMIPS、Features 或固定 CPU part/implementer
bool patch_host_cpuinfo_in_place(std::string *out_content) {
    if (!out_content) return false;
    const int target_cores = resolve_configured_cpu_cores();
    const bool has_hw = !g_cfg.vfs.cpu_hardware.empty();
    bool has_part_override = false;
    for (const auto &cl : g_cfg.vfs.clusters) {
        if (cl.cpu_part != 0) {
            has_part_override = true;
            break;
        }
    }
    if (target_cores <= 0 && !has_hw && !has_part_override) {
        return false;
    }

    FILE *fp = orig_fopen ? orig_fopen("/proc/cpuinfo", "r") : std::fopen("/proc/cpuinfo", "r");
    if (!fp) return false;

    std::vector<std::string> header_lines;
    std::vector<std::vector<std::string>> proc_blocks;
    std::vector<std::string> footer_lines;
    bool in_proc_block = false;

    char raw[1024];
    while (std::fgets(raw, sizeof(raw), fp)) {
        std::string line(raw);
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
            line.pop_back();
        }
        if (line.empty()) {
            in_proc_block = false;
            continue;
        }
        if (cpuinfo_line_key_is(line, "processor")) {
            proc_blocks.emplace_back();
            proc_blocks.back().push_back(std::move(line));
            in_proc_block = true;
            continue;
        }
        if (in_proc_block) {
            if (cpuinfo_line_key_is(line, "Hardware") ||
                cpuinfo_line_key_is(line, "Serial") ||
                cpuinfo_line_key_is(line, "Model")) {
                in_proc_block = false;
                footer_lines.push_back(std::move(line));
            } else {
                proc_blocks.back().push_back(std::move(line));
            }
        } else {
            if (proc_blocks.empty()) {
                header_lines.push_back(std::move(line));
            } else {
                footer_lines.push_back(std::move(line));
            }
        }
    }
    if (orig_fclose) orig_fclose(fp); else std::fclose(fp);

    if (proc_blocks.empty()) return false;

    if (target_cores > 0) {
        if (static_cast<int>(proc_blocks.size()) > target_cores) {
            proc_blocks.resize(static_cast<size_t>(target_cores));
        } else {
            while (static_cast<int>(proc_blocks.size()) < target_cores) {
                proc_blocks.push_back(proc_blocks.back());
            }
        }
    }

    std::ostringstream ss;
    for (const auto &hl : header_lines) {
        ss << hl << "\n";
    }

    for (size_t i = 0; i < proc_blocks.size(); ++i) {
        const CpuClusterSpec *cl = find_cluster_for_core(static_cast<int>(i));
        uint32_t part_val = cl ? (cl->cpu_part & 0xFFFFu) : 0u;
        uint32_t impl_val = cl ? ((cl->cpu_part >> 16) & 0xFFu) : 0u;

        for (const auto &line : proc_blocks[i]) {
            if (cpuinfo_line_key_is(line, "processor")) {
                ss << "processor\t: " << i << "\n";
            } else if (part_val != 0 && cpuinfo_line_key_is(line, "CPU part")) {
                ss << "CPU part\t: 0x" << std::hex << part_val << std::dec << "\n";
            } else if (impl_val != 0 && cpuinfo_line_key_is(line, "CPU implementer")) {
                ss << "CPU implementer\t: 0x" << std::hex << impl_val << std::dec << "\n";
            } else {
                ss << line << "\n";
            }
        }
        ss << "\n";
    }

    bool replaced_hw = false;
    for (const auto &fl : footer_lines) {
        if (has_hw && cpuinfo_line_key_is(fl, "Hardware")) {
            ss << "Hardware\t: " << g_cfg.vfs.cpu_hardware << "\n";
            replaced_hw = true;
        } else {
            ss << fl << "\n";
        }
    }
    if (has_hw && !replaced_hw) {
        ss << "Hardware\t: " << g_cfg.vfs.cpu_hardware << "\n";
    }

    *out_content = ss.str();
    return true;
}

} // namespace

// 解析 CPU_CLUSTERS：
// 标准格式: start-end:min_khz:max_khz
// 可选扩展: start-end:min_khz:max_khz[:cpu_part[:cpu_implementer]]
void init_vfs_clusters_lightweight() {
    g_cfg.vfs.clusters.clear();
    if (!g_cfg.vfs.enable_cpu && !g_cfg.vfs.enable_vfs_nodes) return;
    if (g_cfg.vfs.cpu_clusters_spec.empty()) return;

    auto segs = split_str(g_cfg.vfs.cpu_clusters_spec, ';');
    int global_max_freq = 0;

    for (const auto &seg : segs) {
        auto parts = split_str(seg, ':');
        if (parts.size() >= 3) {
            auto range = split_str(parts[0], '-');
            if (range.empty()) continue;
            int c_start = std::atoi(range[0].c_str());
            int c_end = (range.size() >= 2) ? std::atoi(range[1].c_str()) : c_start;
            int f_min = std::atoi(parts[1].c_str());
            int f_max = std::atoi(parts[2].c_str());
            if (c_start >= 0 && c_end >= c_start && c_end < 32 && f_max > 0) {
                CpuClusterSpec cl{};
                cl.first_core = c_start;
                cl.last_core = c_end;
                cl.min_freq_khz = (f_min > 0 && f_min <= f_max) ? f_min : (f_max / 4);
                cl.max_freq_khz = f_max;

                // 高 16 位存可选 implementer，低 16 位存可选 cpu_part；未配均为 0
                uint32_t part_val = 0;
                uint32_t impl_val = 0;
                if (parts.size() >= 4 && !parts[3].empty()) {
                    part_val = static_cast<uint32_t>(std::strtoul(parts[3].c_str(), nullptr, 0)) & 0xFFFFu;
                }
                if (parts.size() >= 5 && !parts[4].empty()) {
                    impl_val = static_cast<uint32_t>(std::strtoul(parts[4].c_str(), nullptr, 0)) & 0xFFu;
                }
                cl.cpu_part = (impl_val << 16) | part_val;
                cl.opp_freqs_khz = build_opp_steps(cl.min_freq_khz, cl.max_freq_khz);

                if (f_max > global_max_freq) global_max_freq = f_max;
                g_cfg.vfs.clusters.push_back(std::move(cl));
            }
        }
    }

    std::sort(g_cfg.vfs.clusters.begin(), g_cfg.vfs.clusters.end(),
              [](const CpuClusterSpec &a, const CpuClusterSpec &b) {
                  return a.first_core < b.first_core;
              });

    if (global_max_freq > 0) {
        for (auto &cl : g_cfg.vfs.clusters) {
            long cap = (static_cast<long>(cl.max_freq_khz) * 1024L) / static_cast<long>(global_max_freq);
            if (cap < 128L) cap = 128L;
            if (cap > 1024L) cap = 1024L;
            cl.capacity = static_cast<int>(cap);
        }
    }
}

const CpuClusterSpec *find_cluster_for_core(int core_idx) noexcept {
    for (const auto &cl : g_cfg.vfs.clusters) {
        if (core_idx >= cl.first_core && core_idx <= cl.last_core) {
            return &cl;
        }
    }
    return nullptr;
}

int sample_live_core_freq_khz(int core_idx) noexcept {
    const CpuClusterSpec *cl = find_cluster_for_core(core_idx);
    if (!cl || cl->opp_freqs_khz.empty()) return 0;

    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t tick = static_cast<uint64_t>(ts.tv_sec) * 8ULL + static_cast<uint64_t>(ts.tv_nsec / 120000000L);
    uint64_t mix = (tick + static_cast<uint64_t>(core_idx) * 3ULL) ^ (tick >> 2);

    size_t n = cl->opp_freqs_khz.size();
    size_t idx = static_cast<size_t>((mix + static_cast<uint64_t>(core_idx)) % n);
    return cl->opp_freqs_khz[idx];
}

int resolve_configured_cpu_cores() noexcept {
    if (g_cfg.vfs.cpu_cores > 0 && g_cfg.vfs.cpu_cores <= 32) {
        return g_cfg.vfs.cpu_cores;
    }
    int max_core = -1;
    for (const auto &cl : g_cfg.vfs.clusters) {
        if (cl.last_core > max_core) max_core = cl.last_core;
    }
    return (max_core >= 0 && max_core < 32) ? (max_core + 1) : 0;
}

bool synthesize_cpu_vfs_node(const std::string &norm, std::string *out_content, int *out_dyn_core) {
    if (norm == "/proc/cpuinfo") {
        if (!g_cfg.vfs.enable_cpu) return false;
        return patch_host_cpuinfo_in_place(out_content);
    }

    if (!g_cfg.vfs.enable_vfs_nodes) return false;
    const int cores = resolve_configured_cpu_cores();

    const char *cpu_sub = nullptr;
    if (norm.rfind("/sys/devices/system/cpu/", 0) == 0) {
        cpu_sub = norm.c_str() + 24;
    } else if (norm.rfind("/sys/bus/cpu/devices/", 0) == 0) {
        cpu_sub = norm.c_str() + 21;
    }
    if (!cpu_sub || cores <= 0) return false;

    if (std::strcmp(cpu_sub, "present") == 0 ||
        std::strcmp(cpu_sub, "possible") == 0 ||
        std::strcmp(cpu_sub, "online") == 0) {
        *out_content = "0-" + std::to_string(cores - 1) + "\n";
        return true;
    }
    if (std::strcmp(cpu_sub, "offline") == 0) {
        *out_content = "\n";
        return true;
    }
    if (std::strcmp(cpu_sub, "kernel_max") == 0) {
        *out_content = std::to_string(cores - 1) + "\n";
        return true;
    }

    if (std::strncmp(cpu_sub, "cpu", 3) == 0 && cpu_sub[3] >= '0' && cpu_sub[3] <= '9') {
        char *endp = nullptr;
        int core_id = static_cast<int>(std::strtol(cpu_sub + 3, &endp, 10));
        if (core_id >= 0 && core_id < cores && endp && *endp == '/') {
            const char *rest = endp + 1;
            if (std::strncmp(rest, "cpufreq/", 8) == 0) {
                return synthesize_cpufreq_leaf(core_id, rest + 8, out_content, out_dyn_core);
            }
            const CpuClusterSpec *cl = find_cluster_for_core(core_id);
            if (std::strcmp(rest, "online") == 0) { *out_content = "1\n"; return true; }
            if (std::strcmp(rest, "cpu_capacity") == 0 && cl && cl->capacity > 0) {
                *out_content = std::to_string(cl->capacity) + "\n";
                return true;
            }
            if (std::strcmp(rest, "regs/identification/midr_el1") == 0 && !g_cfg.vfs.cpu_midr_el1.empty()) {
                *out_content = g_cfg.vfs.cpu_midr_el1 + "\n";
                return true;
            }
            if (std::strcmp(rest, "topology/core_id") == 0) { *out_content = std::to_string(core_id) + "\n"; return true; }
            if (std::strcmp(rest, "topology/cluster_id") == 0 && cl) { *out_content = std::to_string(cl->first_core) + "\n"; return true; }
            if (std::strcmp(rest, "topology/physical_package_id") == 0) { *out_content = "0\n"; return true; }
            if (std::strcmp(rest, "topology/core_cpus_list") == 0 && cl) {
                *out_content = std::to_string(cl->first_core) + "-" + std::to_string(cl->last_core) + "\n";
                return true;
            }
        }
    }

    if (std::strncmp(cpu_sub, "cpufreq/policy", 14) == 0 && cpu_sub[14] >= '0' && cpu_sub[14] <= '9') {
        char *endp = nullptr;
        int pol_id = static_cast<int>(std::strtol(cpu_sub + 14, &endp, 10));
        if (pol_id >= 0 && pol_id < cores && endp && *endp == '/') {
            return synthesize_cpufreq_leaf(pol_id, endp + 1, out_content, out_dyn_core);
        }
    }

    return false;
}

} // namespace mirage
