// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>

namespace mirage {

constexpr const char *IPC_SOCK_PATH       = "/data/adb/mirage_forge/.ipc.sock";
constexpr uint32_t kMaxDaemonRpcFrameSize = 4U * 1024U * 1024U;

struct RuntimeStatusRecord {
    int64_t timestamp = 0;
    int32_t pid = 0;
    std::string prop_req;
    std::string prop_eff;
    uint32_t prop_verified = 0;
    uint32_t prop_inserted = 0;
    uint32_t vfs_mounted = 0;
    uint32_t vfs_requested = 0;
    uint32_t live_nodes = 0;
    bool zero_residence = false;
    std::string diag;
};

std::string json_escape_str(const std::string &in);
bool uds_rpc_exchange(const std::string &req_json, std::string *out_resp_json, int timeout_ms);

bool uds_fetch_app_config(
    const std::string &pkg_name,
    bool *out_hit,
    std::string *out_version,
    std::unordered_map<std::string, std::string> *out_entries);

bool uds_report_runtime_status(const std::string &pkg, const RuntimeStatusRecord &r);

bool uds_push_telemetry(
    const std::string &pkg,
    int32_t pid,
    const std::string &model,
    const std::string &gpu,
    int ram_gb);

bool uds_push_flight_log_batch_raw(const std::string &events_json_array);

} // namespace mirage
