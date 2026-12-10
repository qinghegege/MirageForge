// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>
#include <string>

namespace mirage {

enum class ProcessScope : uint8_t {
    SMART     = 0, // 默认：放行主进程与常规子进程，自动跳过 isolatedProcess 与 WebView 沙盒进程
    MAIN_ONLY = 1, // 仅主进程生效（nice_name == pkg_name）
    ALL       = 2, // 全进程生效（含特殊与隔离进程）
    CUSTOM    = 3, // 自定义规则：+:白名单 / -:黑名单（支持 main 与后缀通配符 *）
};

struct ProcessMatchVerdict {
    bool allow = true;
    std::string reason;
};

int32_t extract_android_app_id(int32_t uid) noexcept;
bool is_eligible_app_uid(int32_t uid) noexcept;
bool is_isolated_app_uid(int32_t uid) noexcept;
bool is_webview_sandbox_process(const std::string &full_proc);

ProcessScope parse_process_scope(const std::string &raw);
const char *process_scope_to_str(ProcessScope sc) noexcept;

ProcessMatchVerdict evaluate_process_scope(
    const std::string &pkg_name,
    const std::string &full_proc_name,
    int32_t uid,
    const std::string &scope_raw,
    const std::string &rules_raw);

} // namespace mirage
