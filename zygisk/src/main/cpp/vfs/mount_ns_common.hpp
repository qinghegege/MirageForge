// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/types.h>
#include <vector>
#include "vfs/mount_ns.hpp"

namespace mirage {

constexpr const char *NEUTRAL_STAGE_ROOT = "/data/local/tmp/.st_ns";
constexpr uint32_t kMaxVfsMountJobs      = 192;
constexpr uint32_t kMaxPropMountJobs     = 64;
constexpr uint32_t kMaxLiveUpdateNodes   = 12;
constexpr uint32_t kMaxTopoPolicies      = 8;
constexpr uint32_t kMaxTopoMismatchCores = 16;

enum : uint8_t {
    LIVE_NODE_NONE    = 0,
    LIVE_NODE_MEMINFO = 1,
    LIVE_NODE_CPUFREQ = 2,
};

struct LiveVfsItem {
    int fd = -1;
    uint8_t kind = LIVE_NODE_NONE;
    int32_t param_a = 0;
    int32_t param_b = 0;
};

struct LiveFdCollector {
    int *fds = nullptr;
    uint8_t *kinds = nullptr;
    int32_t *param_a = nullptr;
    int32_t *param_b = nullptr;
    uint8_t *count = nullptr;
    uint8_t capacity = kMaxLiveUpdateNodes;

    bool try_push(int fd, uint8_t kind, int32_t pa, int32_t pb) noexcept {
        if (!fds || !kinds || !param_a || !param_b || !count || fd < 0) return false;
        if (*count >= capacity) return false;
        uint8_t slot = (*count)++;
        fds[slot] = fd;
        kinds[slot] = kind;
        param_a[slot] = pa;
        param_b[slot] = pb;
        return true;
    }
};

std::string format_meminfo_fixed_width(int ram_gb, int jitter_permille);
const char *stage_mode_to_str(uint8_t mode) noexcept;

void cleanup_stale_stage_dirs_throttled();

bool apply_cloned_selinux_label(const char *src_path, const char *tgt_path, bool force_ctx_mounted) noexcept;
bool apply_vfs_readable_selinux_label(const char *src_path, bool force_ctx_mounted) noexcept;
bool mkdir_vfs_labeled(const char *path, bool force_ctx_mounted) noexcept;
bool write_vfs_small_file(const char *path, const char *data, size_t len, bool force_ctx_mounted) noexcept;
bool read_sysfs_small_file(const char *path, char *out_buf, size_t out_cap, size_t *out_len) noexcept;
void snapshot_sysfs_subdir_shallow(const char *src_dir, const char *dst_dir, bool force_ctx_mounted, int depth = 0) noexcept;

uint8_t prepare_stage_dir_in_worker(
    const char *stage_dir,
    bool root_slave,
    bool *out_need_umount,
    uint8_t *out_fail_stage,
    int32_t *out_errno) noexcept;

bool check_target_mnt_ns_isolated(
    int32_t app_pid,
    int32_t ppid,
    char *out_app_ns_path,
    size_t out_sz) noexcept;

// 接管 items 中的所有 FD，拉起活体刷新线程；无论成功与否均由本函数负责生命周期
uint32_t spawn_companion_live_vfs_thread(pid_t app_pid, std::vector<LiveVfsItem> items);

} // namespace mirage
