// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>
#include <string>

namespace mirage {

struct MountNsExecSummary {
    uint32_t vfs_requested  = 0;
    uint32_t vfs_mounted    = 0;
    uint32_t prop_vmas_ok   = 0;
    uint32_t prop_patched   = 0;
    uint32_t prop_inserted  = 0;
    uint32_t prop_verified  = 0;
    uint32_t live_nodes     = 0;
    std::string diag;
};

// 通用 SCM_RIGHTS 跨进程独立 FD 传递工具（用于将自建 socketpair 交给 App 进程）
bool send_fds_over_unix(int sock, uint8_t tag, const int *fds, int fd_count) noexcept;
int recv_fds_over_unix(int sock, uint8_t *out_tag, int *out_fds, int max_fds) noexcept;

// Phase 1：系统属性 MountNS（preAppSpecialize 同步挂载并 MAP_SHARED 钉入地址空间）
MountNsExecSummary request_prop_mount_ns_in_pre_specialize(int fd);
MountNsExecSummary companion_handle_prop_mount_ns_sync(int fd, int32_t app_pid);

// Phase 2：VFS 文件节点与异构拓扑 MountNS（postAppSpecialize 通过独立 socketpair 执行）
MountNsExecSummary request_vfs_mount_ns_in_post_specialize(int vfs_fd);
MountNsExecSummary companion_handle_vfs_mount_ns_sync(int vfs_fd, int32_t app_pid);

} // namespace mirage
