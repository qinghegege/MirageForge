// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "core/process_scope.hpp"

#include <cctype>
#include <cstring>
#include <vector>

namespace mirage {

namespace {

std::string proc_ascii_lower(const std::string &in) {
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string proc_trim(const std::string &in) {
    size_t a = in.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = in.find_last_not_of(" \t\r\n");
    return in.substr(a, b - a + 1);
}

bool proc_wildcard_match(const std::string &text, const std::string &pattern) noexcept {
    if (pattern.empty()) return false;
    if (pattern.back() == '*') {
        size_t prefix_len = pattern.size() - 1;
        return text.size() >= prefix_len && std::memcmp(text.data(), pattern.data(), prefix_len) == 0;
    }
    return text == pattern;
}

bool match_single_process_rule(
    const std::string &body_lower,
    const std::string &full_proc_lower,
    bool is_main,
    const std::string &suffix_lower,
    const std::string &suffix_bare_lower) noexcept {
    if (body_lower.empty()) return false;
    if (body_lower == "*" || body_lower == ":*") return true;
    if (body_lower == "main" || body_lower == ":main") return is_main;

    if (body_lower[0] == ':') {
        return !is_main && proc_wildcard_match(suffix_lower, body_lower);
    }
    if (proc_wildcard_match(full_proc_lower, body_lower)) {
        return true;
    }
    return !is_main && proc_wildcard_match(suffix_bare_lower, body_lower);
}

} // namespace

int32_t extract_android_app_id(int32_t uid) noexcept {
    if (uid < 0) return -1;
    return uid % 100000;
}

bool is_eligible_app_uid(int32_t uid) noexcept {
    int32_t app_id = extract_android_app_id(uid);
    return app_id >= 10000 || app_id == 2000;
}

bool is_isolated_app_uid(int32_t uid) noexcept {
    int32_t app_id = extract_android_app_id(uid);
    return app_id >= 90000 && app_id <= 99999;
}

bool is_webview_sandbox_process(const std::string &full_proc) {
    if (full_proc.find(':') == std::string::npos) return false;
    std::string lower = proc_ascii_lower(full_proc);
    return lower.find(":sandboxed_process") != std::string::npos ||
           lower.find(":privileged_process") != std::string::npos ||
           lower.find("webview_service") != std::string::npos ||
           lower.find("org.chromium.content.app.") != std::string::npos;
}

ProcessScope parse_process_scope(const std::string &raw) {
    std::string s = proc_ascii_lower(proc_trim(raw));
    if (s == "main_only" || s == "main") return ProcessScope::MAIN_ONLY;
    if (s == "all") return ProcessScope::ALL;
    if (s == "custom") return ProcessScope::CUSTOM;
    return ProcessScope::SMART;
}

const char *process_scope_to_str(ProcessScope sc) noexcept {
    switch (sc) {
        case ProcessScope::MAIN_ONLY: return "main_only";
        case ProcessScope::ALL:       return "all";
        case ProcessScope::CUSTOM:    return "custom";
        default:                      return "smart";
    }
}

ProcessMatchVerdict evaluate_process_scope(
    const std::string &pkg_name,
    const std::string &full_proc_name,
    int32_t uid,
    const std::string &scope_raw,
    const std::string &rules_raw) {
    ProcessScope scope = parse_process_scope(scope_raw);
    const std::string &proc = full_proc_name.empty() ? pkg_name : full_proc_name;

    size_t colon = proc.find(':');
    bool is_main = (colon == std::string::npos) || (proc == pkg_name);
    bool isolated_uid = is_isolated_app_uid(uid);
    bool webview_sandbox = is_webview_sandbox_process(proc);
    bool is_isolated = isolated_uid || webview_sandbox;

    if (scope == ProcessScope::ALL) {
        return {true, "scope_all"};
    }

    if (scope == ProcessScope::MAIN_ONLY) {
        if (is_main && !is_isolated) {
            return {true, "main_only_hit"};
        }
        return {false, is_isolated ? "main_only_isolated_skipped" : "main_only_subproc_skipped"};
    }

    if (scope == ProcessScope::SMART) {
        if (isolated_uid) {
            return {false, "smart_isolated_uid_skipped"};
        }
        if (webview_sandbox) {
            return {false, "smart_webview_sandbox_skipped"};
        }
        return {true, is_main ? "smart_main" : "smart_subproc"};
    }

    std::string full_lower = proc_ascii_lower(proc);
    std::string suffix_lower = (colon != std::string::npos) ? proc_ascii_lower(proc.substr(colon)) : "";
    std::string suffix_bare_lower =
        (colon != std::string::npos && colon + 1 < proc.size()) ? proc_ascii_lower(proc.substr(colon + 1)) : "";

    std::vector<std::string> deny_tokens;
    std::vector<std::string> allow_tokens;

    size_t pos = 0;
    while (pos < rules_raw.size()) {
        size_t sep = rules_raw.find_first_of(",;\n\r", pos);
        if (sep == std::string::npos) sep = rules_raw.size();
        std::string tok = proc_trim(rules_raw.substr(pos, sep - pos));
        pos = sep + 1;
        if (tok.empty()) continue;

        if (tok[0] == '-') {
            if (tok.size() > 1) deny_tokens.push_back(tok);
        } else if (tok[0] == '+') {
            if (tok.size() > 1) allow_tokens.push_back(tok);
        } else {
            allow_tokens.push_back("+" + tok);
        }
    }

    for (const auto &dt : deny_tokens) {
        std::string body = proc_ascii_lower(dt.substr(1));
        if (match_single_process_rule(body, full_lower, is_main, suffix_lower, suffix_bare_lower)) {
            return {false, "custom_deny(" + dt + ")"};
        }
    }

    for (const auto &at : allow_tokens) {
        std::string body = proc_ascii_lower(at.substr(1));
        if (match_single_process_rule(body, full_lower, is_main, suffix_lower, suffix_bare_lower)) {
            return {true, "custom_allow(" + at + ")"};
        }
    }

    if (!allow_tokens.empty() && deny_tokens.empty()) {
        return {false, "custom_whitelist_miss"};
    }
    if (is_isolated) {
        return {false, isolated_uid ? "custom_isolated_uid_skipped" : "custom_webview_sandbox_skipped"};
    }
    return {true, is_main ? "custom_default_main" : "custom_default_subproc"};
}

} // namespace mirage
