// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "vfs/mount_ns_topo.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sstream>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#include "core/config.hpp"
#include "vfs/cpu_topology.hpp"
#include "vfs/vfs_common.hpp"

namespace mirage {

TopoMountPlan plan_cpu_topo_overlay(int cores) {
    TopoMountPlan plan{};
    if (cores <= 0 || cores > 32) return plan;
    plan.total_cores = static_cast<uint32_t>(cores);

    if (g_cfg.vfs.clusters.empty() || access("/sys/devices/system/cpu/cpufreq", F_OK) != 0) {
        return plan;
    }

    for (const auto &cl : g_cfg.vfs.clusters) {
        if (plan.policies.size() >= kMaxTopoPolicies) break;
        if (cl.first_core < 0 || cl.last_core < cl.first_core || cl.max_freq_khz <= 0) continue;

        TopoPolicyJob pj{};
        pj.policy_id    = cl.first_core;
        pj.first_core   = cl.first_core;
        pj.last_core    = cl.last_core;
        pj.min_freq_khz = cl.min_freq_khz > 0 ? cl.min_freq_khz : (cl.max_freq_khz / 4);
        pj.max_freq_khz = cl.max_freq_khz;

        std::ostringstream opp_ss;
        std::ostringstream tis_ss;
        if (!cl.opp_freqs_khz.empty()) {
            for (size_t k = 0; k < cl.opp_freqs_khz.size(); ++k) {
                if (k > 0) opp_ss << " ";
                opp_ss << cl.opp_freqs_khz[k];
                tis_ss << cl.opp_freqs_khz[k] << " " << ((k + 1) * 14200) << "\n";
            }
        } else {
            opp_ss << pj.min_freq_khz << " " << pj.max_freq_khz;
            tis_ss << pj.min_freq_khz << " 14200\n" << pj.max_freq_khz << " 28400\n";
        }
        opp_ss << "\n";
        pj.opp_freqs     = opp_ss.str();
        pj.time_in_state = tis_ss.str();
        plan.policies.push_back(std::move(pj));
    }

    if (plan.policies.empty()) {
        return plan;
    }

    // 逐核比对宿主机 cpu<i>/cpufreq 符号链接，仅对发生跨分簇错位的核心生成目录解耦任务
    for (int i = 0; i < cores && plan.cores.size() < kMaxTopoMismatchCores; ++i) {
        const CpuClusterSpec *cl = find_cluster_for_core(i);
        if (!cl) continue;

        std::string cpu_dir = "/sys/devices/system/cpu/cpu" + std::to_string(i);
        if (access(cpu_dir.c_str(), F_OK) != 0) continue;

        std::string link_path = cpu_dir + "/cpufreq";
        char link_target[128] = {0};
        ssize_t rlen = orig_readlink
                           ? orig_readlink(link_path.c_str(), link_target, sizeof(link_target) - 1)
                           : readlink(link_path.c_str(), link_target, sizeof(link_target) - 1);
        if (rlen <= 0) continue;
        link_target[rlen] = '\0';

        std::string expected_rel = "../cpufreq/policy" + std::to_string(cl->first_core);
        if (expected_rel != link_target) {
            TopoCoreJob cj{};
            cj.core_id    = i;
            cj.policy_id  = cl->first_core;
            cj.first_core = cl->first_core;
            cj.last_core  = cl->last_core;
            cj.capacity   = cl->capacity;
            cj.midr_el1   = g_cfg.vfs.cpu_midr_el1;
            plan.cores.push_back(std::move(cj));
            plan.decoupled_core_set.insert(i);
        }
    }

    return plan;
}

bool write_topo_plan_ipc(int fd, const TopoMountPlan &plan) noexcept {
    uint32_t pol_cnt = static_cast<uint32_t>(std::min<size_t>(plan.policies.size(), kMaxTopoPolicies));
    if (!write_full(fd, &pol_cnt, sizeof(pol_cnt))) return false;

    for (uint32_t i = 0; i < pol_cnt; ++i) {
        const auto &tp = plan.policies[i];
        if (!write_full(fd, &tp.policy_id, sizeof(tp.policy_id)) ||
            !write_full(fd, &tp.first_core, sizeof(tp.first_core)) ||
            !write_full(fd, &tp.last_core, sizeof(tp.last_core)) ||
            !write_full(fd, &tp.min_freq_khz, sizeof(tp.min_freq_khz)) ||
            !write_full(fd, &tp.max_freq_khz, sizeof(tp.max_freq_khz)) ||
            !write_str(fd, tp.opp_freqs) ||
            !write_str(fd, tp.time_in_state)) {
            return false;
        }
    }

    uint32_t core_cnt = static_cast<uint32_t>(std::min<size_t>(plan.cores.size(), kMaxTopoMismatchCores));
    uint32_t total_cores = plan.total_cores;
    if (!write_full(fd, &core_cnt, sizeof(core_cnt)) ||
        !write_full(fd, &total_cores, sizeof(total_cores))) {
        return false;
    }

    for (uint32_t i = 0; i < core_cnt; ++i) {
        const auto &tc = plan.cores[i];
        if (!write_full(fd, &tc.core_id, sizeof(tc.core_id)) ||
            !write_full(fd, &tc.policy_id, sizeof(tc.policy_id)) ||
            !write_full(fd, &tc.first_core, sizeof(tc.first_core)) ||
            !write_full(fd, &tc.last_core, sizeof(tc.last_core)) ||
            !write_full(fd, &tc.capacity, sizeof(tc.capacity)) ||
            !write_str(fd, tc.midr_el1)) {
            return false;
        }
    }
    return true;
}

bool read_topo_plan_ipc(int fd, TopoMountPlan *out_plan) {
    if (!out_plan) return false;
    *out_plan = TopoMountPlan{};

    uint32_t pol_cnt = 0;
    if (!read_full(fd, &pol_cnt, sizeof(pol_cnt))) return false;
    if (pol_cnt > kMaxTopoPolicies) pol_cnt = kMaxTopoPolicies;

    out_plan->policies.reserve(pol_cnt);
    for (uint32_t i = 0; i < pol_cnt; ++i) {
        TopoPolicyJob tp{};
        if (!read_full(fd, &tp.policy_id, sizeof(tp.policy_id)) ||
            !read_full(fd, &tp.first_core, sizeof(tp.first_core)) ||
            !read_full(fd, &tp.last_core, sizeof(tp.last_core)) ||
            !read_full(fd, &tp.min_freq_khz, sizeof(tp.min_freq_khz)) ||
            !read_full(fd, &tp.max_freq_khz, sizeof(tp.max_freq_khz))) {
            return false;
        }
        tp.opp_freqs = read_str(fd);
        tp.time_in_state = read_str(fd);
        out_plan->policies.push_back(std::move(tp));
    }

    uint32_t core_cnt = 0;
    if (!read_full(fd, &core_cnt, sizeof(core_cnt)) ||
        !read_full(fd, &out_plan->total_cores, sizeof(out_plan->total_cores))) {
        return false;
    }
    if (core_cnt > kMaxTopoMismatchCores) core_cnt = kMaxTopoMismatchCores;

    out_plan->cores.reserve(core_cnt);
    for (uint32_t i = 0; i < core_cnt; ++i) {
        TopoCoreJob tc{};
        if (!read_full(fd, &tc.core_id, sizeof(tc.core_id)) ||
            !read_full(fd, &tc.policy_id, sizeof(tc.policy_id)) ||
            !read_full(fd, &tc.first_core, sizeof(tc.first_core)) ||
            !read_full(fd, &tc.last_core, sizeof(tc.last_core)) ||
            !read_full(fd, &tc.capacity, sizeof(tc.capacity))) {
            return false;
        }
        tc.midr_el1 = read_str(fd);
        out_plan->cores.push_back(std::move(tc));
    }
    return true;
}

TopoMountResult apply_cpu_topo_overlay_in_worker(
    const char *pid_stage_dir,
    const TopoMountPlan &plan,
    bool is_force_ctx,
    LiveFdCollector *live_collector) {
    TopoMountResult res{};
    const uint32_t topo_pol_cnt = static_cast<uint32_t>(std::min<size_t>(plan.policies.size(), kMaxTopoPolicies));
    const uint32_t topo_core_cnt = static_cast<uint32_t>(std::min<size_t>(plan.cores.size(), kMaxTopoMismatchCores));

    if (!pid_stage_dir || topo_pol_cnt == 0 ||
        access("/sys/devices/system/cpu/cpufreq", F_OK) != 0) {
        return res;
    }

    // 覆盖前如实采集宿主机原生调速器与驱动名（严禁捏造厂商驱动）
    char host_gov[128] = {0}, host_avail_gov[256] = {0}, host_drv[128] = {0}, host_lat[64] = {0};
    size_t gov_len = 0, agov_len = 0, drv_len = 0, lat_len = 0;
    read_sysfs_small_file("/sys/devices/system/cpu/cpufreq/policy0/scaling_governor", host_gov, sizeof(host_gov), &gov_len);
    read_sysfs_small_file("/sys/devices/system/cpu/cpufreq/policy0/scaling_available_governors", host_avail_gov, sizeof(host_avail_gov), &agov_len);
    read_sysfs_small_file("/sys/devices/system/cpu/cpufreq/policy0/scaling_driver", host_drv, sizeof(host_drv), &drv_len);
    read_sysfs_small_file("/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_transition_latency", host_lat, sizeof(host_lat), &lat_len);

    // 1. 为错位核心快照宿主机真实 sysfs 子目录，并准备独立 cpufreq 符号链接
    char cpu_stage_dirs[kMaxTopoMismatchCores][180];
    uint8_t cpu_stage_ready[kMaxTopoMismatchCores] = {0};

    for (uint32_t i = 0; i < topo_core_cnt; ++i) {
        const auto &tc = plan.cores[i];
        char real_cpu_dir[128];
        std::snprintf(real_cpu_dir, sizeof(real_cpu_dir), "/sys/devices/system/cpu/cpu%d", tc.core_id);
        if (access(real_cpu_dir, F_OK) != 0) continue;

        std::snprintf(cpu_stage_dirs[i], sizeof(cpu_stage_dirs[i]), "%s/c%d", pid_stage_dir, tc.core_id);
        if (!mkdir_vfs_labeled(cpu_stage_dirs[i], is_force_ctx)) continue;

        static const char *const kTopFiles[] = {"uevent", "online", "cpu_capacity", "modalias"};
        char s_in[256], s_out[256], fbuf[4096];
        for (const char *fn : kTopFiles) {
            std::snprintf(s_in, sizeof(s_in), "%s/%s", real_cpu_dir, fn);
            std::snprintf(s_out, sizeof(s_out), "%s/%s", cpu_stage_dirs[i], fn);
            size_t flen = 0;
            if (read_sysfs_small_file(s_in, fbuf, sizeof(fbuf), &flen) && flen > 0) {
                write_vfs_small_file(s_out, fbuf, flen, is_force_ctx);
            }
        }

        static const char *const kSubDirs[] = {"cache", "topology", "regs"};
        for (const char *sd : kSubDirs) {
            std::snprintf(s_in, sizeof(s_in), "%s/%s", real_cpu_dir, sd);
            std::snprintf(s_out, sizeof(s_out), "%s/%s", cpu_stage_dirs[i], sd);
            snapshot_sysfs_subdir_shallow(s_in, s_out, is_force_ctx, 0);
        }

        std::snprintf(s_out, sizeof(s_out), "%s/online", cpu_stage_dirs[i]);
        write_vfs_small_file(s_out, "1\n", 2, is_force_ctx);

        if (tc.capacity > 0) {
            char cap_s[32];
            int cn = std::snprintf(cap_s, sizeof(cap_s), "%d\n", tc.capacity);
            if (cn > 0) {
                std::snprintf(s_out, sizeof(s_out), "%s/cpu_capacity", cpu_stage_dirs[i]);
                write_vfs_small_file(s_out, cap_s, static_cast<size_t>(cn), is_force_ctx);
            }
        }

        char topo_dir[220];
        std::snprintf(topo_dir, sizeof(topo_dir), "%s/topology", cpu_stage_dirs[i]);
        if (mkdir_vfs_labeled(topo_dir, is_force_ctx)) {
            char val_s[64];
            int vn = std::snprintf(val_s, sizeof(val_s), "%d\n", tc.core_id);
            if (vn > 0) {
                std::snprintf(s_out, sizeof(s_out), "%s/core_id", topo_dir);
                write_vfs_small_file(s_out, val_s, static_cast<size_t>(vn), is_force_ctx);
            }
            vn = std::snprintf(val_s, sizeof(val_s), "%d\n", tc.first_core);
            if (vn > 0) {
                std::snprintf(s_out, sizeof(s_out), "%s/cluster_id", topo_dir);
                write_vfs_small_file(s_out, val_s, static_cast<size_t>(vn), is_force_ctx);
            }
            std::snprintf(s_out, sizeof(s_out), "%s/physical_package_id", topo_dir);
            write_vfs_small_file(s_out, "0\n", 2, is_force_ctx);

            if (tc.first_core == tc.last_core) {
                vn = std::snprintf(val_s, sizeof(val_s), "%d\n", tc.first_core);
            } else {
                vn = std::snprintf(val_s, sizeof(val_s), "%d-%d\n", tc.first_core, tc.last_core);
            }
            if (vn > 0) {
                std::snprintf(s_out, sizeof(s_out), "%s/core_cpus_list", topo_dir);
                write_vfs_small_file(s_out, val_s, static_cast<size_t>(vn), is_force_ctx);
                std::snprintf(s_out, sizeof(s_out), "%s/core_siblings_list", topo_dir);
                write_vfs_small_file(s_out, val_s, static_cast<size_t>(vn), is_force_ctx);
            }
            if (plan.total_cores > 0) {
                vn = std::snprintf(val_s, sizeof(val_s), "0-%u\n", plan.total_cores - 1u);
                if (vn > 0) {
                    std::snprintf(s_out, sizeof(s_out), "%s/package_cpus_list", topo_dir);
                    write_vfs_small_file(s_out, val_s, static_cast<size_t>(vn), is_force_ctx);
                }
            }
        }

        if (!tc.midr_el1.empty()) {
            char regs_dir[220], id_dir[240];
            std::snprintf(regs_dir, sizeof(regs_dir), "%s/regs", cpu_stage_dirs[i]);
            std::snprintf(id_dir, sizeof(id_dir), "%s/regs/identification", cpu_stage_dirs[i]);
            if (mkdir_vfs_labeled(regs_dir, is_force_ctx) && mkdir_vfs_labeled(id_dir, is_force_ctx)) {
                std::string m_val = tc.midr_el1 + "\n";
                std::snprintf(s_out, sizeof(s_out), "%s/midr_el1", id_dir);
                write_vfs_small_file(s_out, m_val.data(), m_val.size(), is_force_ctx);
            }
        }

        char lnk_path[220], lnk_tgt[64];
        std::snprintf(lnk_path, sizeof(lnk_path), "%s/cpufreq", cpu_stage_dirs[i]);
        std::snprintf(lnk_tgt, sizeof(lnk_tgt), "../cpufreq/policy%d", tc.policy_id);
        if (symlink(lnk_tgt, lnk_path) == 0 &&
            apply_vfs_readable_selinux_label(lnk_path, is_force_ctx)) {
            cpu_stage_ready[i] = 1;
        }
    }

    // 2. 构建 /sys/devices/system/cpu/cpufreq 合成目录与各簇 policy*
    char cpufreq_stage[180];
    std::snprintf(cpufreq_stage, sizeof(cpufreq_stage), "%s/cpufreq", pid_stage_dir);
    if (!mkdir_vfs_labeled(cpufreq_stage, is_force_ctx)) {
        return res;
    }

    uint8_t built_pols = 0;
    for (uint32_t i = 0; i < topo_pol_cnt; ++i) {
        const auto &tp = plan.policies[i];
        char pol_dir[210], stats_dir[230], fpath[256], num_s[64];
        std::snprintf(pol_dir, sizeof(pol_dir), "%s/policy%d", cpufreq_stage, tp.policy_id);
        if (!mkdir_vfs_labeled(pol_dir, is_force_ctx)) continue;

        int max_n = std::snprintf(num_s, sizeof(num_s), "%d\n", tp.max_freq_khz);
        if (max_n > 0) {
            std::snprintf(fpath, sizeof(fpath), "%s/cpuinfo_max_freq", pol_dir);
            write_vfs_small_file(fpath, num_s, static_cast<size_t>(max_n), is_force_ctx);
            std::snprintf(fpath, sizeof(fpath), "%s/scaling_max_freq", pol_dir);
            write_vfs_small_file(fpath, num_s, static_cast<size_t>(max_n), is_force_ctx);
        }

        int min_n = std::snprintf(num_s, sizeof(num_s), "%d\n", tp.min_freq_khz);
        if (min_n > 0) {
            std::snprintf(fpath, sizeof(fpath), "%s/cpuinfo_min_freq", pol_dir);
            write_vfs_small_file(fpath, num_s, static_cast<size_t>(min_n), is_force_ctx);
            std::snprintf(fpath, sizeof(fpath), "%s/scaling_min_freq", pol_dir);
            write_vfs_small_file(fpath, num_s, static_cast<size_t>(min_n), is_force_ctx);
        }

        // 活体 scaling_cur_freq + 同 inode 硬链接 cpuinfo_cur_freq
        std::snprintf(fpath, sizeof(fpath), "%s/scaling_cur_freq", pol_dir);
        int cur_fd = open(fpath, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0444);
        if (cur_fd >= 0) {
            int mid_f = tp.min_freq_khz + ((tp.max_freq_khz - tp.min_freq_khz) / 2);
            int cn = std::snprintf(num_s, sizeof(num_s), "%d\n", mid_f);
            if (cn > 0) {
                ssize_t wr = write(cur_fd, num_s, static_cast<size_t>(cn));
                (void)wr;
            }
            chmod(fpath, 0444);
            apply_vfs_readable_selinux_label(fpath, is_force_ctx);

            char cur2[256];
            std::snprintf(cur2, sizeof(cur2), "%s/cpuinfo_cur_freq", pol_dir);
            if (link(fpath, cur2) != 0 && cn > 0) {
                write_vfs_small_file(cur2, num_s, static_cast<size_t>(cn), is_force_ctx);
            }

            if (!live_collector ||
                !live_collector->try_push(cur_fd, LIVE_NODE_CPUFREQ, tp.min_freq_khz, tp.max_freq_khz)) {
                close(cur_fd);
            }
        }

        char cpus_buf[128];
        size_t cpos = 0;
        for (int c = tp.first_core; c <= tp.last_core && cpos + 8 < sizeof(cpus_buf); ++c) {
            int w = std::snprintf(cpus_buf + cpos, sizeof(cpus_buf) - cpos,
                                  c == tp.first_core ? "%d" : " %d", c);
            if (w > 0) cpos += static_cast<size_t>(w);
        }
        if (cpos + 2 < sizeof(cpus_buf)) {
            cpus_buf[cpos++] = '\n';
            cpus_buf[cpos] = '\0';
        }
        std::snprintf(fpath, sizeof(fpath), "%s/related_cpus", pol_dir);
        write_vfs_small_file(fpath, cpus_buf, cpos, is_force_ctx);
        std::snprintf(fpath, sizeof(fpath), "%s/affected_cpus", pol_dir);
        write_vfs_small_file(fpath, cpus_buf, cpos, is_force_ctx);

        if (!tp.opp_freqs.empty()) {
            std::snprintf(fpath, sizeof(fpath), "%s/scaling_available_frequencies", pol_dir);
            write_vfs_small_file(fpath, tp.opp_freqs.data(), tp.opp_freqs.size(), is_force_ctx);
        }
        if (gov_len > 0) {
            std::snprintf(fpath, sizeof(fpath), "%s/scaling_governor", pol_dir);
            write_vfs_small_file(fpath, host_gov, gov_len, is_force_ctx);
        }
        if (agov_len > 0) {
            std::snprintf(fpath, sizeof(fpath), "%s/scaling_available_governors", pol_dir);
            write_vfs_small_file(fpath, host_avail_gov, agov_len, is_force_ctx);
        }
        if (drv_len > 0) {
            std::snprintf(fpath, sizeof(fpath), "%s/scaling_driver", pol_dir);
            write_vfs_small_file(fpath, host_drv, drv_len, is_force_ctx);
        }
        if (lat_len > 0) {
            std::snprintf(fpath, sizeof(fpath), "%s/cpuinfo_transition_latency", pol_dir);
            write_vfs_small_file(fpath, host_lat, lat_len, is_force_ctx);
        }

        if (!tp.time_in_state.empty()) {
            std::snprintf(stats_dir, sizeof(stats_dir), "%s/stats", pol_dir);
            if (mkdir_vfs_labeled(stats_dir, is_force_ctx)) {
                std::snprintf(fpath, sizeof(fpath), "%s/time_in_state", stats_dir);
                write_vfs_small_file(fpath, tp.time_in_state.data(), tp.time_in_state.size(), is_force_ctx);
            }
        }
        ++built_pols;
    }

    // 3. 只读绑定 cpufreq 目录及全部错位核心目录
    if (built_pols > 0 &&
        mount(cpufreq_stage, "/sys/devices/system/cpu/cpufreq", nullptr, MS_BIND, nullptr) == 0) {
        mount(nullptr, "/sys/devices/system/cpu/cpufreq", nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr);
        res.policies_mounted = built_pols;

        for (uint32_t i = 0; i < topo_core_cnt; ++i) {
            if (!cpu_stage_ready[i]) continue;
            char tgt_cpu[128];
            std::snprintf(tgt_cpu, sizeof(tgt_cpu), "/sys/devices/system/cpu/cpu%d", plan.cores[i].core_id);
            if (mount(cpu_stage_dirs[i], tgt_cpu, nullptr, MS_BIND, nullptr) == 0) {
                mount(nullptr, tgt_cpu, nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr);
                ++res.cores_mounted;
            }
        }
    }

    return res;
}

void register_topo_mounted_aliases(const TopoMountPlan &plan, uint32_t *out_alias_count) {
    static const char *const kFreqLeaves[] = {
        "scaling_cur_freq",
        "cpuinfo_cur_freq",
        "cpuinfo_max_freq",
        "cpuinfo_min_freq",
        "scaling_max_freq",
        "scaling_min_freq",
        "related_cpus",
        "affected_cpus",
        "scaling_available_frequencies",
        "scaling_governor",
        "scaling_available_governors",
        "scaling_driver",
        "stats/time_in_state",
    };

    uint32_t added = 0;
    for (const auto &tp : plan.policies) {
        std::string pol_pfx = "/sys/devices/system/cpu/cpufreq/policy" + std::to_string(tp.policy_id) + "/";
        for (const char *leaf : kFreqLeaves) {
            g_ns_mounted_paths.insert(pol_pfx + leaf);
            ++added;
        }
        for (int c = tp.first_core; c <= tp.last_core; ++c) {
            std::string cpu_pfx = "/sys/devices/system/cpu/cpu" + std::to_string(c) + "/cpufreq/";
            for (const char *leaf : kFreqLeaves) {
                g_ns_mounted_paths.insert(cpu_pfx + leaf);
                ++added;
            }
        }
    }

    for (const auto &tc : plan.cores) {
        std::string pfx = "/sys/devices/system/cpu/cpu" + std::to_string(tc.core_id) + "/";
        g_ns_mounted_paths.insert(pfx + "online");
        g_ns_mounted_paths.insert(pfx + "cpu_capacity");
        g_ns_mounted_paths.insert(pfx + "regs/identification/midr_el1");
        g_ns_mounted_paths.insert(pfx + "topology/core_id");
        g_ns_mounted_paths.insert(pfx + "topology/cluster_id");
        g_ns_mounted_paths.insert(pfx + "topology/physical_package_id");
        g_ns_mounted_paths.insert(pfx + "topology/core_cpus_list");
    }

    if (out_alias_count) *out_alias_count += added;
}

} // namespace mirage
