// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace mirage {

constexpr const char *PROBE_LOG_PATH  = "/data/adb/mirage_forge/probe_events.log";
constexpr const char *CRASH_LOG_PATH  = "/data/adb/mirage_forge/crash_events.log";
constexpr const char *FLIGHT_LOG_PATH = "/data/adb/mirage_forge/flight_log.jsonl";

extern int g_probe_log_fd;
extern int64_t g_session_start_mono_ms;

int64_t flight_now_epoch_ms() noexcept;
int64_t flight_monotonic_ms() noexcept;
uint32_t flight_elapsed_ms() noexcept;

std::string sanitize_flight_field(const std::string &in);
std::string capture_caller_chain(size_t skip_frames = 2, size_t max_frames = 4);

void write_direct_log_raw(int prio, const char *buf, size_t len, bool mirror_logcat = true) noexcept;
void write_direct_log_line(int prio, const std::string &line);

void emit_flight_event_pipe(
    const char *phase,
    const char *level,
    const char *domain,
    const char *action,
    const std::string &target,
    const std::string &result,
    int err_no,
    const std::string &detail,
    const std::string &stack = "");

void emit_probe(const char *domain, const std::string &key, const std::string &val);
void install_crash_signal_logger(const std::string &pkg);

} // namespace mirage
