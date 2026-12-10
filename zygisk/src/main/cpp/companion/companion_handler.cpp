// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "companion/companion_handler.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fstream>
#include <mutex>
#include <poll.h>
#include <pthread.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#include "core/companion_uds.hpp"
#include "core/config.hpp"
#include "core/logger.hpp"
#include "core/process_scope.hpp"
#include "vfs/mount_ns.hpp"

namespace mirage {

namespace {

std::mutex g_file_write_mtx;
std::mutex g_companion_cache_mtx;
std::unordered_map<std::string, RuntimeStatusRecord> g_runtime_status_map;

void append_line_as_root(const char *path, const std::string &line) {
    std::lock_guard<std::mutex> lock(g_file_write_mtx);
    mkdir(DATA_ROOT_DIR, 0700);
    FILE *fp = std::fopen(path, "a");
    if (!fp) return;
    std::fwrite(line.data(), 1, line.size(), fp);
    std::fputc('\n', fp);
    std::fflush(fp);
    std::fclose(fp);
    chmod(path, 0600);
}

std::string make_session_id(int32_t pid, int64_t ts_ms) {
    uint32_t tag = static_cast<uint32_t>((ts_ms ^ (static_cast<int64_t>(pid) * 2654435761LL)) & 0xFFFFu);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%d-%04x", pid, tag);
    return std::string(buf);
}

std::string build_flight_event_json(
    int64_t ts_ms,
    uint32_t dt_ms,
    const std::string &sid,
    int32_t pid,
    const std::string &pkg,
    const std::string &proc,
    const std::string &phase,
    const std::string &level,
    const std::string &domain,
    const std::string &action,
    const std::string &target,
    const std::string &result,
    int32_t err_no,
    const std::string &detail,
    const std::string &stack = "") {
    std::ostringstream ss;
    ss << "{\"ts\":" << ts_ms
       << ",\"dt_ms\":" << dt_ms
       << ",\"sid\":\"" << json_escape_str(sid) << "\""
       << ",\"pid\":" << pid
       << ",\"pkg\":\"" << json_escape_str(pkg) << "\""
       << ",\"proc\":\"" << json_escape_str(proc) << "\""
       << ",\"phase\":\"" << json_escape_str(phase) << "\""
       << ",\"level\":\"" << json_escape_str(level) << "\""
       << ",\"domain\":\"" << json_escape_str(domain) << "\""
       << ",\"action\":\"" << json_escape_str(action) << "\""
       << ",\"target\":\"" << json_escape_str(target) << "\""
       << ",\"result\":\"" << json_escape_str(result) << "\""
       << ",\"errno\":" << err_no
       << ",\"detail\":\"" << json_escape_str(detail) << "\"";
    if (!stack.empty()) {
        ss << ",\"stack\":\"" << json_escape_str(stack) << "\"";
    }
    ss << ",\"count\":1}";
    return ss.str();
}

void push_flight_events_as_root(const std::vector<std::string> &event_jsons) {
    if (event_jsons.empty()) return;

    std::string arr = "[";
    for (size_t i = 0; i < event_jsons.size(); ++i) {
        if (i > 0) arr.push_back(',');
        arr += event_jsons[i];
    }
    arr.push_back(']');

    if (uds_push_flight_log_batch_raw(arr)) {
        return;
    }

    std::lock_guard<std::mutex> lock(g_file_write_mtx);
    mkdir(DATA_ROOT_DIR, 0700);
    FILE *fp = std::fopen(FLIGHT_LOG_PATH, "a");
    if (!fp) return;
    for (const auto &line : event_jsons) {
        std::fwrite(line.data(), 1, line.size(), fp);
        std::fputc('\n', fp);
    }
    std::fflush(fp);
    std::fclose(fp);
    chmod(FLIGHT_LOG_PATH, 0600);
}

void record_runtime_status_as_root(const std::string &pkg, const RuntimeStatusRecord &rec) {
    if (uds_report_runtime_status(pkg, rec)) {
        return;
    }

    std::lock_guard<std::mutex> lock(g_file_write_mtx);
    if (g_runtime_status_map.size() >= 128 && g_runtime_status_map.find(pkg) == g_runtime_status_map.end()) {
        g_runtime_status_map.erase(g_runtime_status_map.begin());
    }
    g_runtime_status_map[pkg] = rec;

    mkdir(DATA_ROOT_DIR, 0700);
    std::ostringstream ss;
    ss << "{\n";
    bool first = true;
    for (const auto &kv : g_runtime_status_map) {
        if (!first) ss << ",\n";
        first = false;
        const auto &r = kv.second;
        ss << "  \"" << json_escape_str(kv.first) << "\": {"
           << "\"timestamp\":" << r.timestamp
           << ",\"pid\":" << r.pid
           << ",\"propReq\":\"" << json_escape_str(r.prop_req) << "\""
           << ",\"propEff\":\"" << json_escape_str(r.prop_eff) << "\""
           << ",\"propVerified\":" << r.prop_verified
           << ",\"propInserted\":" << r.prop_inserted
           << ",\"vfsMounted\":" << r.vfs_mounted
           << ",\"vfsRequested\":" << r.vfs_requested
           << ",\"liveNodes\":" << r.live_nodes
           << ",\"zeroResidence\":" << (r.zero_residence ? "true" : "false")
           << ",\"diag\":\"" << json_escape_str(r.diag) << "\""
           << "}";
    }
    ss << "\n}\n";

    std::string payload = ss.str();
    std::string tmp_path = std::string(RUNTIME_STATUS_PATH) + ".tmp";
    FILE *fp = std::fopen(tmp_path.c_str(), "w");
    if (!fp) return;
    std::fwrite(payload.data(), 1, payload.size(), fp);
    std::fflush(fp);
    std::fclose(fp);
    chmod(tmp_path.c_str(), 0600);
    std::rename(tmp_path.c_str(), RUNTIME_STATUS_PATH);
}

void record_launch_telemetry(
    const std::string &pkg,
    int32_t pid,
    const std::string &model,
    const std::string &gpu,
    int ram_gb) {
    if (uds_push_telemetry(pkg, pid, model, gpu, ram_gb)) {
        return;
    }
    char buf[512];
    std::time_t now = std::time(nullptr);
    std::snprintf(buf, sizeof(buf), "%lld|%s|%d|%s|%s|%dGB",
                  static_cast<long long>(now), pkg.c_str(), pid,
                  model.c_str(), gpu.c_str(), ram_gb);
    append_line_as_root(LAUNCH_LOG_PATH, buf);
}

struct LogSinkThreadCtx {
    int sock_fd = -1;
    int32_t app_pid = 0;
    int64_t start_mono_ms = 0;
    std::string sid;
    std::string pkg_name;
    std::string proc_name;
};

bool parse_probe_line_to_flight_json(
    const std::string &line,
    const LogSinkThreadCtx &ctx,
    int64_t ts_ms,
    uint32_t dt_ms,
    std::string *out_json) {
    if (line.rfind("[PROBE][", 0) != 0) return false;
    size_t p1 = line.find(']', 8);
    if (p1 == std::string::npos || p1 + 2 >= line.size() || line[p1 + 1] != '[') return false;
    size_t p2 = line.find(']', p1 + 2);
    if (p2 == std::string::npos) return false;

    std::string domain = line.substr(p1 + 2, p2 - (p1 + 2));
    std::string body = line.substr(p2 + 1);
    size_t arrow = body.find("=>");
    if (arrow == std::string::npos) return false;

    auto trim = [](std::string s) {
        size_t a = s.find_first_not_of(" \t");
        if (a == std::string::npos) return std::string();
        size_t b = s.find_last_not_of(" \t");
        return s.substr(a, b - a + 1);
    };

    std::string target = trim(body.substr(0, arrow));
    std::string after = body.substr(arrow + 2);
    std::string val;
    std::string stack;
    size_t at_pos = after.find("@@");
    if (at_pos != std::string::npos) {
        val = trim(after.substr(0, at_pos));
        stack = trim(after.substr(at_pos + 2));
    } else {
        val = trim(after);
    }

    const char *level = (domain.find("UNMAPPED") != std::string::npos) ? "WARN" : "INFO";
    const char *result = (domain.find("UNMAPPED") != std::string::npos) ? "UNMAPPED" : "HIT";
    *out_json = build_flight_event_json(
        ts_ms, dt_ms, ctx.sid, ctx.app_pid, ctx.pkg_name, ctx.proc_name,
        "runtime", level, domain, "probe", target, result, 0, val, stack);
    return true;
}

bool parse_flight_pipe_line_to_json(
    const std::string &line,
    const LogSinkThreadCtx &ctx,
    int64_t ts_ms,
    std::string *out_json) {
    if (line.rfind("[FLIGHT_EV]|", 0) != 0) return false;
    std::vector<std::string> cols;
    cols.reserve(10);
    size_t pos = 12;
    for (int i = 0; i < 9; ++i) {
        size_t bar = line.find('|', pos);
        if (bar == std::string::npos) return false;
        cols.push_back(line.substr(pos, bar - pos));
        pos = bar + 1;
    }
    cols.push_back(pos < line.size() ? line.substr(pos) : "");
    if (cols.size() < 10) return false;

    uint32_t dt_ms = static_cast<uint32_t>(std::strtoul(cols[0].c_str(), nullptr, 10));
    int32_t err_no = static_cast<int32_t>(std::atoi(cols[7].c_str()));
    *out_json = build_flight_event_json(
        ts_ms, dt_ms, ctx.sid, ctx.app_pid, ctx.pkg_name, ctx.proc_name,
        cols[1], cols[2], cols[3], cols[4], cols[5], cols[6], err_no, cols[8], cols[9]);
    return true;
}

void *companion_log_sink_thread(void *arg) {
    auto *ctx = static_cast<LogSinkThreadCtx *>(arg);
    if (!ctx) return nullptr;

    int sock_fd = ctx->sock_fd;
    std::string pending;
    std::string pending_crash_line;
    std::time_t pending_crash_ts = 0;
    std::vector<std::string> flight_batch;
    flight_batch.reserve(24);
    char buf[1024];

    auto flush_batch = [&]() {
        if (!flight_batch.empty()) {
            push_flight_events_as_root(flight_batch);
            flight_batch.clear();
        }
    };

    auto cur_dt_ms = [&]() -> uint32_t {
        int64_t d = flight_monotonic_ms() - ctx->start_mono_ms;
        return (d > 0 && d < 600000LL) ? static_cast<uint32_t>(d) : 0U;
    };

    auto process_line = [&](const std::string &line) {
        if (line.empty()) return;
        std::time_t now = std::time(nullptr);
        int64_t ts_ms = flight_now_epoch_ms();

        if (line.rfind("[FLIGHT_EV]|", 0) == 0) {
            std::string ev_json;
            if (parse_flight_pipe_line_to_json(line, *ctx, ts_ms, &ev_json)) {
                flight_batch.push_back(std::move(ev_json));
                if (flight_batch.size() >= 24) flush_batch();
            }
            return;
        }
        if (line.rfind("[PENDING_CRASH]", 0) == 0) {
            if (pending_crash_line.empty() || (now - pending_crash_ts) > 8) {
                pending_crash_line = "[CRASH]" + line.substr(15);
                pending_crash_ts = now;
            }
            return;
        }
        if (line.rfind("[CRASH]", 0) == 0) {
            append_line_as_root(CRASH_LOG_PATH, line);
            flight_batch.push_back(build_flight_event_json(
                ts_ms, cur_dt_ms(), ctx->sid, ctx->app_pid, ctx->pkg_name, ctx->proc_name,
                "runtime", "ERR", "CRASH", "signal", "native_fault", "CRASHED", 0, line));
            flush_batch();
            return;
        }
        if (!pending_crash_line.empty() && (now - pending_crash_ts) >= 2) {
            pending_crash_line.clear();
            pending_crash_ts = 0;
        }

        append_line_as_root(PROBE_LOG_PATH, line);
        std::string ev_json;
        if (parse_probe_line_to_flight_json(line, *ctx, ts_ms, cur_dt_ms(), &ev_json)) {
            flight_batch.push_back(std::move(ev_json));
            if (flight_batch.size() >= 24) flush_batch();
        }
    };

    while (true) {
        struct pollfd pfd{};
        pfd.fd = sock_fd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, flight_batch.empty() ? -1 : 250);
        if (pr == 0) {
            flush_batch();
            continue;
        }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        ssize_t n;
        do {
            n = read(sock_fd, buf, sizeof(buf));
        } while (n == -1 && errno == EINTR);

        if (n <= 0) break;
        pending.append(buf, static_cast<size_t>(n));

        size_t nl_pos = 0;
        while ((nl_pos = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, nl_pos);
            pending.erase(0, nl_pos + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            process_line(line);
        }
    }

    if (!pending.empty()) {
        if (pending.back() == '\r') pending.pop_back();
        process_line(pending);
    }

    if (!pending_crash_line.empty()) {
        std::time_t now = std::time(nullptr);
        if (now >= pending_crash_ts && (now - pending_crash_ts) <= 8) {
            append_line_as_root(CRASH_LOG_PATH, pending_crash_line);
            flight_batch.push_back(build_flight_event_json(
                flight_now_epoch_ms(), cur_dt_ms(), ctx->sid, ctx->app_pid,
                ctx->pkg_name, ctx->proc_name,
                "runtime", "ERR", "CRASH", "signal", "native_fault", "CRASHED", 0, pending_crash_line));
        }
    }

    flush_batch();
    close(sock_fd);
    delete ctx;
    return nullptr;
}

struct PostVfsThreadCtx {
    int vfs_fd = -1;
    std::string sid;
    std::string pkg_name;
    std::string proc_name;
    std::string gpu_mode_str;
    bool ocl_on = false;
    RuntimeStatusRecord base_status;
    bool probe_on = false;
};

void *companion_post_vfs_thread(void *arg) {
    auto *ctx = static_cast<PostVfsThreadCtx *>(arg);
    if (!ctx) return nullptr;

    int vfs_fd = ctx->vfs_fd;
    MountNsExecSummary vfs_sum = companion_handle_vfs_mount_ns_sync(vfs_fd, ctx->base_status.pid);

    uint8_t has_post_ack = 0;
    if (read_full(vfs_fd, &has_post_ack, sizeof(has_post_ack)) && has_post_ack == 1) {
        uint32_t final_mounted = 0;
        uint32_t final_req = 0;
        uint8_t final_zero_res = 0;
        uint32_t plt_segs = 0;
        uint32_t got_libs = 0;
        uint32_t java_build_fields = 0;
        uint8_t java_flags = 0;
        uint32_t total_ms = 0;

        read_full(vfs_fd, &final_mounted, sizeof(final_mounted));
        read_full(vfs_fd, &final_req, sizeof(final_req));
        read_full(vfs_fd, &final_zero_res, sizeof(final_zero_res));
        std::string full_diag = read_str(vfs_fd);
        read_full(vfs_fd, &plt_segs, sizeof(plt_segs));
        read_full(vfs_fd, &got_libs, sizeof(got_libs));
        read_full(vfs_fd, &java_build_fields, sizeof(java_build_fields));
        read_full(vfs_fd, &java_flags, sizeof(java_flags));
        read_full(vfs_fd, &total_ms, sizeof(total_ms));
        std::string blockers = read_str(vfs_fd);

        RuntimeStatusRecord updated = ctx->base_status;
        updated.timestamp = static_cast<int64_t>(std::time(nullptr));
        updated.vfs_mounted = final_mounted;
        updated.vfs_requested = final_req;
        updated.live_nodes = vfs_sum.live_nodes;
        updated.zero_residence = (final_zero_res == 1);
        updated.diag = full_diag;

        record_runtime_status_as_root(ctx->pkg_name, updated);

        int64_t ts_ms = flight_now_epoch_ms();
        bool vfs_ok = (final_mounted > 0);
        std::vector<std::string> post_events;
        post_events.reserve(4);

        post_events.push_back(build_flight_event_json(
            ts_ms, total_ms, ctx->sid, updated.pid, ctx->pkg_name, ctx->proc_name,
            "3_vfs_mountns",
            vfs_ok ? "OK" : "WARN",
            "VFS_MOUNT_NS", "post_mount",
            "/proc+/sys",
            vfs_ok ? "MOUNTED" : "FALLBACK_PLT",
            0,
            "mounted=" + std::to_string(final_mounted) + "/" + std::to_string(final_req) +
                " live=" + std::to_string(vfs_sum.live_nodes) + " " + vfs_sum.diag));

        post_events.push_back(build_flight_event_json(
            ts_ms, total_ms, ctx->sid, updated.pid, ctx->pkg_name, ctx->proc_name,
            "4_got_plt", "OK", "LINKER_GOT", "hook_summary",
            "elf_whitelist",
            (plt_segs > 0 || got_libs > 0) ? "ACTIVE" : "ZERO_HOOK",
            0,
            "plt_segs=" + std::to_string(plt_segs) + " got_libs=" + std::to_string(got_libs) +
                " file_io_plt=" + std::string(vfs_ok ? "0" : "1") +
                " gpu_mode=" + ctx->gpu_mode_str +
                " ocl=" + std::string(ctx->ocl_on ? "1" : "0")));

        post_events.push_back(build_flight_event_json(
            ts_ms, total_ms, ctx->sid, updated.pid, ctx->pkg_name, ctx->proc_name,
            "5_java_binder", "OK", "JVM_ART", "java_hooks",
            "Build/GLES/Binder", "APPLIED", 0,
            "build_fields=" + std::to_string(java_build_fields) +
                " gles_jni=" + std::string((java_flags & kJavaBitGles) ? "1" : "0") +
                " binder_mem=" + std::string((java_flags & kJavaBitMem) ? "1" : "0") +
                " pm_feat=" + std::string((java_flags & kJavaBitPmFeat) ? "1" : "0") +
                " display=" + std::string((java_flags & kJavaBitDisplay) ? "1" : "0")));

        post_events.push_back(build_flight_event_json(
            ts_ms, total_ms, ctx->sid, updated.pid, ctx->pkg_name, ctx->proc_name,
            "6_verdict",
            updated.zero_residence ? "OK" : "INFO",
            "VERDICT", "residence_check",
            ctx->proc_name,
            updated.zero_residence ? "ZERO_RESIDENCE" : "RESIDENT",
            0,
            "total_ms=" + std::to_string(total_ms) + " blockers=" + blockers));

        push_flight_events_as_root(post_events);

        if (ctx->probe_on) {
            append_line_as_root(
                PROBE_LOG_PATH,
                "[PROBE][" + ctx->pkg_name + "][ENGINE_DIAG] " + updated.prop_req + "->" + updated.prop_eff +
                    " => " + updated.diag + " @@ post_vfs(pid=" + std::to_string(updated.pid) + ")"
            );
        }
    }

    close(vfs_fd);
    delete ctx;
    return nullptr;
}

struct CompanionCache {
    time_t last_sec = 0;
    long last_nsec = 0;
    std::string cached_version;
    std::unordered_map<std::string, std::unordered_map<std::string, std::string>> pkg_configs;

    void refresh_if_needed() {
        if (cached_version.empty()) {
            cached_version = read_module_prop_version();
        }
        struct stat db_st{};
        if (stat(ROUTES_DB_PATH, &db_st) != 0) {
            pkg_configs.clear();
            last_sec = 0;
            last_nsec = 0;
            return;
        }
        if (db_st.st_mtim.tv_sec == last_sec &&
            db_st.st_mtim.tv_nsec == last_nsec &&
            !pkg_configs.empty()) {
            return;
        }

        cached_version = read_module_prop_version();
        pkg_configs.clear();
        DIR *dir = opendir(APPS_CONF_DIR);
        if (!dir) return;

        struct dirent *ent = nullptr;
        while ((ent = readdir(dir)) != nullptr) {
            std::string fn(ent->d_name);
            if (fn.size() <= 5 || fn.substr(fn.size() - 5) != ".conf") continue;
            std::string pkg = fn.substr(0, fn.size() - 5);

            std::ifstream ifs(std::string(APPS_CONF_DIR) + "/" + fn);
            if (!ifs.is_open()) continue;

            std::unordered_map<std::string, std::string> kv;
            std::string line;
            while (std::getline(ifs, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty() || line[0] == '#') continue;
                size_t eq = line.find('=');
                if (eq == std::string::npos) continue;
                std::string k = line.substr(0, eq);
                std::string v = line.substr(eq + 1);
                if (!k.empty() && !v.empty()) kv[k] = v;
            }
            if (!kv.empty()) {
                pkg_configs[pkg] = std::move(kv);
            }
        }
        closedir(dir);
        last_sec = db_st.st_mtim.tv_sec;
        last_nsec = db_st.st_mtim.tv_nsec;
    }
};

CompanionCache g_companion_cache;

} // namespace

void companion_handler(int fd) {
    std::string pkg_name = read_str(fd);
    std::string proc_name = read_str(fd);
    int32_t app_pid = 0;
    int32_t app_uid = 0;
    read_full(fd, &app_pid, sizeof(app_pid));
    read_full(fd, &app_uid, sizeof(app_uid));
    if (proc_name.empty()) proc_name = pkg_name;

    if (pkg_name.empty()) {
        uint8_t zero = 0;
        write_full(fd, &zero, sizeof(zero));
        return;
    }

    std::unordered_map<std::string, std::string> entries;
    std::string version_snapshot;
    bool hit_config = false;

    bool uds_ok = uds_fetch_app_config(pkg_name, &hit_config, &version_snapshot, &entries);
    if (uds_ok) {
        if (!hit_config || entries.empty()) {
            uint8_t zero = 0;
            write_full(fd, &zero, sizeof(zero));
            return;
        }
    } else {
        std::lock_guard<std::mutex> lock(g_companion_cache_mtx);
        g_companion_cache.refresh_if_needed();
        auto it = g_companion_cache.pkg_configs.find(pkg_name);
        if (it == g_companion_cache.pkg_configs.end()) {
            uint8_t zero = 0;
            write_full(fd, &zero, sizeof(zero));
            return;
        }
        entries = it->second;
        version_snapshot = g_companion_cache.cached_version;
    }

    auto flag_on = [&](const char *k) -> bool {
        auto it = entries.find(k);
        return it != entries.end() && it->second == "1";
    };

    bool any_on = flag_on("META:ENABLE_BUILD") ||
                  flag_on("META:ENABLE_COW_PROP") ||
                  flag_on("META:ENABLE_GL") ||
                  flag_on("META:ENABLE_VFS") ||
                  flag_on("META:ENABLE_CPU") ||
                  flag_on("META:ENABLE_MEM") ||
                  flag_on("META:ENABLE_VFS_NODES") ||
                  flag_on("META:ENABLE_PROBE");

    if (!any_on) {
        uint8_t zero = 0;
        write_full(fd, &zero, sizeof(zero));
        return;
    }

    // Per-Process 进程级隔离前置裁决：未命中则直接返回 0 让 App 侧立即 DLCLOSE，不覆写主进程状态
    std::string proc_scope = entries.count("META:PROCESS_SCOPE") ? entries.at("META:PROCESS_SCOPE") : "smart";
    std::string proc_rules = entries.count("META:PROCESS_RULES") ? entries.at("META:PROCESS_RULES") : "";
    ProcessMatchVerdict proc_verdict = evaluate_process_scope(
        pkg_name, proc_name, app_uid, proc_scope, proc_rules);

    if (!proc_verdict.allow) {
        int64_t now_ms = flight_now_epoch_ms();
        std::string sid = make_session_id(app_pid, now_ms);
        std::vector<std::string> skip_events;
        skip_events.reserve(2);
        skip_events.push_back(build_flight_event_json(
            now_ms, 0, sid, app_pid, pkg_name, proc_name,
            "1_config", "INFO", "PROCESS_SCOPE", "evaluate",
            proc_name, "PROCESS_SKIPPED", 0,
            "scope=" + proc_scope + " uid=" + std::to_string(app_uid) +
                " reason=" + proc_verdict.reason));
        skip_events.push_back(build_flight_event_json(
            now_ms, 0, sid, app_pid, pkg_name, proc_name,
            "6_verdict", "OK", "VERDICT", "residence_check",
            proc_name, "ZERO_RESIDENCE", 0,
            "total_ms=0 blockers=NONE skipped_by=" + proc_verdict.reason));
        push_flight_events_as_root(skip_events);

        uint8_t zero = 0;
        write_full(fd, &zero, sizeof(zero));
        return;
    }

    uint8_t one = 1;
    write_full(fd, &one, sizeof(one));
    write_str(fd, version_snapshot);
    uint32_t count = static_cast<uint32_t>(entries.size());
    write_full(fd, &count, sizeof(count));
    for (const auto &kv : entries) {
        write_str(fd, kv.first);
        write_str(fd, kv.second);
    }

    // 1. Phase 1：同步处理系统属性 MountNS
    (void)companion_handle_prop_mount_ns_sync(fd, app_pid);

    // 2. 同步接收 Phase 1 状态并上报中枢
    uint8_t has_pre_status = 0;
    if (!read_full(fd, &has_pre_status, sizeof(has_pre_status)) || has_pre_status == 0) {
        return;
    }

    uint8_t req_chan_mask = 0;
    read_full(fd, &req_chan_mask, sizeof(req_chan_mask));

    RuntimeStatusRecord st{};
    st.timestamp = static_cast<int64_t>(std::time(nullptr));
    st.pid = app_pid;
    st.prop_req = read_str(fd);
    st.prop_eff = read_str(fd);
    read_full(fd, &st.prop_verified, sizeof(st.prop_verified));
    read_full(fd, &st.prop_inserted, sizeof(st.prop_inserted));
    uint8_t zero_res_u8 = 0;
    read_full(fd, &zero_res_u8, sizeof(zero_res_u8));
    st.zero_residence = (zero_res_u8 == 1);
    uint32_t pre_dt_ms = 0;
    read_full(fd, &pre_dt_ms, sizeof(pre_dt_ms));
    std::string pre_blockers = read_str(fd);
    st.diag = read_str(fd);

    record_runtime_status_as_root(pkg_name, st);

    std::string model = entries.count("BUILD:MODEL") ? entries.at("BUILD:MODEL") : "Native";
    std::string gpu   = entries.count("GLES:RENDERER")
                            ? entries.at("GLES:RENDERER")
                            : (entries.count("VULKAN:DEVICE_NAME") ? entries.at("VULKAN:DEVICE_NAME") : "NativeGPU");
    bool gl_on        = flag_on("META:ENABLE_GL");
    std::string gpu_mode = entries.count("META:GPU_MODE") ? entries.at("META:GPU_MODE")
                                                          : (gl_on ? "safe" : "off");
    bool ocl_on = false;
    if (gl_on) {
        for (const auto &kv : entries) {
            if (kv.first.rfind("OPENCL:", 0) == 0 && !kv.second.empty()) {
                ocl_on = true;
                break;
            }
        }
    }
    int ram_gb       = entries.count("VFS:RAM_GB") ? std::atoi(entries.at("VFS:RAM_GB").c_str()) : 0;
    bool probe_on    = flag_on("META:ENABLE_PROBE");
    bool want_vfs_ns = (req_chan_mask & kChanBitVfs) != 0;
    bool any_vfs_on  = flag_on("META:ENABLE_VFS") || flag_on("META:ENABLE_CPU") ||
                       flag_on("META:ENABLE_MEM") || flag_on("META:ENABLE_VFS_NODES");

    int64_t now_ms = flight_now_epoch_ms();
    int64_t start_mono = flight_monotonic_ms();
    std::string sid = make_session_id(app_pid, now_ms);

    std::vector<std::string> pre_events;
    pre_events.reserve(6);

    pre_events.push_back(build_flight_event_json(
        now_ms, pre_dt_ms, sid, app_pid, pkg_name, proc_name,
        "1_config", "OK", "CONFIG", "load_profile",
        model,
        uds_ok ? "UDS_HIT" : "DISK_FALLBACK",
        0,
        "ver=" + version_snapshot + " gpu=" + gpu + "(" + gpu_mode + ")" +
            " ocl=" + std::string(ocl_on ? "1" : "0") +
            " ram=" + (ram_gb > 0 ? (std::to_string(ram_gb) + "GB") : "native") +
            " prop=" + st.prop_req +
            " scope=" + proc_scope + "(" + proc_verdict.reason + ")" +
            " vfs_ns=" + std::string(want_vfs_ns ? "1" : "0") +
            " probe=" + std::string(probe_on ? "1" : "0")));

    bool prop_degraded = (st.prop_req != st.prop_eff);
    pre_events.push_back(build_flight_event_json(
        now_ms, pre_dt_ms, sid, app_pid, pkg_name, proc_name,
        "2_prop_engine",
        (st.prop_req == "off") ? "INFO" : (prop_degraded ? "WARN" : "OK"),
        "PROP_ENGINE", "apply_props",
        st.prop_req + "->" + st.prop_eff,
        (st.prop_req == "off") ? "DISABLED" : (prop_degraded ? "DEGRADED" : "ACTIVE"),
        0,
        "verified=" + std::to_string(st.prop_verified) +
            " inserted=" + std::to_string(st.prop_inserted) +
            (st.diag.empty() ? "" : (" " + st.diag))));

    if (!want_vfs_ns) {
        pre_events.push_back(build_flight_event_json(
            now_ms, pre_dt_ms, sid, app_pid, pkg_name, proc_name,
            "3_vfs_mountns", "INFO", "VFS_MOUNT_NS", "mode_check",
            "/proc+/sys",
            any_vfs_on ? "PLT_MODE" : "DISABLED",
            0,
            any_vfs_on ? "mount_ns=0 or no_vfs_file_work" : "vfs_disabled"));

        if (!probe_on) {
            pre_events.push_back(build_flight_event_json(
                now_ms, pre_dt_ms, sid, app_pid, pkg_name, proc_name,
                "4_got_plt", "OK", "LINKER_GOT", "hook_summary",
                "elf_whitelist",
                st.zero_residence ? "ZERO_HOOK" : "ACTIVE",
                0,
                "gpu_mode=" + gpu_mode + " ocl=" + std::string(ocl_on ? "1" : "0") +
                    " pre_resident=" + std::string(st.zero_residence ? "0" : "1")));

            pre_events.push_back(build_flight_event_json(
                now_ms, pre_dt_ms, sid, app_pid, pkg_name, proc_name,
                "5_java_binder", "OK", "JVM_ART", "java_hooks",
                "Build/GLES/Binder", "SCHEDULED", 0,
                "build=" + std::string(flag_on("META:ENABLE_BUILD") ? "1" : "0") +
                    " gl=" + std::string(gl_on ? "1" : "0") +
                    " mem=" + std::string(flag_on("META:ENABLE_MEM") ? "1" : "0")));

            pre_events.push_back(build_flight_event_json(
                now_ms, pre_dt_ms, sid, app_pid, pkg_name, proc_name,
                "6_verdict",
                st.zero_residence ? "OK" : "INFO",
                "VERDICT", "residence_check",
                proc_name,
                st.zero_residence ? "ZERO_RESIDENCE" : "RESIDENT",
                0,
                "pre_ms=" + std::to_string(pre_dt_ms) + " blockers=" + pre_blockers));
        }
    }
    push_flight_events_as_root(pre_events);

    record_launch_telemetry(pkg_name, app_pid, model, gpu, ram_gb);

    if (probe_on) {
        mkdir(DATA_ROOT_DIR, 0700);
        append_line_as_root(
            PROBE_LOG_PATH,
            "[PROBE][" + pkg_name + "][SESSION] MirageForge_v" + version_snapshot +
                "_Attached => " + model + " | " + gpu +
                " | prop=" + st.prop_eff + "(" + std::to_string(st.prop_verified) +
                ",+" + std::to_string(st.prop_inserted) + ")" +
                " | scope=" + proc_scope + "(" + proc_verdict.reason + ")" +
                " | zero_res=" + std::string(st.zero_residence ? "1" : "0") +
                " | ipc=" + std::string(uds_ok ? "uds" : "disk") +
                " @@ zygisk::preAppSpecialize(pid=" + std::to_string(app_pid) + ")"
        );
    }

    // 3. 按需创建完全独立的 socketpair，通过 SCM_RIGHTS 移交 App 后立刻结束 companion_handler
    uint8_t granted_mask = 0;
    int tx_fds[2] = {-1, -1};
    int tx_cnt = 0;

    if (want_vfs_ns) {
        int vfs_sp[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, vfs_sp) == 0) {
            auto *p2_ctx = new PostVfsThreadCtx();
            p2_ctx->vfs_fd = vfs_sp[0];
            p2_ctx->sid = sid;
            p2_ctx->pkg_name = pkg_name;
            p2_ctx->proc_name = proc_name;
            p2_ctx->gpu_mode_str = gpu_mode;
            p2_ctx->ocl_on = ocl_on;
            p2_ctx->base_status = st;
            p2_ctx->probe_on = probe_on;

            pthread_t tid;
            if (pthread_create(&tid, nullptr, companion_post_vfs_thread, p2_ctx) == 0) {
                pthread_detach(tid);
                granted_mask |= kChanBitVfs;
                tx_fds[tx_cnt++] = vfs_sp[1];
            } else {
                close(vfs_sp[0]);
                close(vfs_sp[1]);
                delete p2_ctx;
            }
        }
    }

    if (probe_on && (req_chan_mask & kChanBitLog)) {
        int log_sp[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, log_sp) == 0) {
            auto *sink_ctx = new LogSinkThreadCtx();
            sink_ctx->sock_fd = log_sp[0];
            sink_ctx->app_pid = app_pid;
            sink_ctx->start_mono_ms = start_mono;
            sink_ctx->sid = sid;
            sink_ctx->pkg_name = pkg_name;
            sink_ctx->proc_name = proc_name;

            pthread_t tid;
            if (pthread_create(&tid, nullptr, companion_log_sink_thread, sink_ctx) == 0) {
                pthread_detach(tid);
                granted_mask |= kChanBitLog;
                tx_fds[tx_cnt++] = log_sp[1];
            } else {
                close(log_sp[0]);
                close(log_sp[1]);
                delete sink_ctx;
            }
        }
    }

    send_fds_over_unix(fd, granted_mask, tx_fds, tx_cnt);
    for (int i = 0; i < tx_cnt; ++i) {
        if (tx_fds[i] >= 0) close(tx_fds[i]);
    }
}

} // namespace mirage
