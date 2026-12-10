// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "core/companion_uds.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "core/config.hpp"

namespace mirage {

namespace {

int64_t uds_monotonic_ms() noexcept {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

int uds_remaining_ms(int64_t deadline_ms) noexcept {
    int64_t rem = deadline_ms - uds_monotonic_ms();
    return (rem > 0) ? static_cast<int>(rem) : 0;
}

bool uds_send_all_deadline(int fd, const void *buf, size_t len, int64_t deadline_ms) noexcept {
    const auto *p = static_cast<const uint8_t *>(buf);
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n > 0) {
            p += n;
            len -= static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int rem = uds_remaining_ms(deadline_ms);
            if (rem <= 0) return false;
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            int pr = poll(&pfd, 1, rem);
            if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return false;
            continue;
        }
        return false;
    }
    return true;
}

bool uds_recv_all_deadline(int fd, void *buf, size_t len, int64_t deadline_ms) noexcept {
    auto *p = static_cast<uint8_t *>(buf);
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n > 0) {
            p += n;
            len -= static_cast<size_t>(n);
            continue;
        }
        if (n == 0) return false;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int rem = uds_remaining_ms(deadline_ms);
            if (rem <= 0) return false;
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;
            int pr = poll(&pfd, 1, rem);
            if (pr <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) return false;
            continue;
        }
        return false;
    }
    return true;
}

class MiniJsonCursor {
public:
    explicit MiniJsonCursor(const std::string &src) : s_(src.data()), n_(src.size()), i_(0) {}

    void skip_ws() noexcept {
        while (i_ < n_ && (s_[i_] == ' ' || s_[i_] == '\t' || s_[i_] == '\r' || s_[i_] == '\n')) {
            ++i_;
        }
    }

    bool consume(char ch) noexcept {
        skip_ws();
        if (i_ < n_ && s_[i_] == ch) {
            ++i_;
            return true;
        }
        return false;
    }

    char peek() noexcept {
        skip_ws();
        return (i_ < n_) ? s_[i_] : '\0';
    }

    bool parse_bool(bool &out) noexcept {
        skip_ws();
        if (i_ + 4 <= n_ && std::memcmp(s_ + i_, "true", 4) == 0) {
            i_ += 4;
            out = true;
            return true;
        }
        if (i_ + 5 <= n_ && std::memcmp(s_ + i_, "false", 5) == 0) {
            i_ += 5;
            out = false;
            return true;
        }
        return false;
    }

    bool parse_string(std::string &out) {
        if (!consume('"')) return false;
        out.clear();
        while (i_ < n_) {
            char c = s_[i_++];
            if (c == '"') return true;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (i_ >= n_) return false;
            char esc = s_[i_++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    if (i_ + 4 > n_) return false;
                    uint32_t cp = 0;
                    for (int k = 0; k < 4; ++k) {
                        char h = s_[i_++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                        else return false;
                    }
                    if (cp < 0x80u) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800u) {
                        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                    } else {
                        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                    }
                    break;
                }
                default:
                    out.push_back(esc);
                    break;
            }
        }
        return false;
    }

    bool skip_value(int depth = 0) {
        if (depth > 32) return false;
        char c = peek();
        if (c == '"') {
            std::string tmp;
            return parse_string(tmp);
        }
        if (c == '{') {
            ++i_;
            if (consume('}')) return true;
            while (i_ < n_) {
                std::string k;
                if (!parse_string(k) || !consume(':') || !skip_value(depth + 1)) return false;
                if (consume('}')) return true;
                if (!consume(',')) return false;
            }
            return false;
        }
        if (c == '[') {
            ++i_;
            if (consume(']')) return true;
            while (i_ < n_) {
                if (!skip_value(depth + 1)) return false;
                if (consume(']')) return true;
                if (!consume(',')) return false;
            }
            return false;
        }
        if (i_ + 4 <= n_ && std::memcmp(s_ + i_, "true", 4) == 0) { i_ += 4; return true; }
        if (i_ + 5 <= n_ && std::memcmp(s_ + i_, "false", 5) == 0) { i_ += 5; return true; }
        if (i_ + 4 <= n_ && std::memcmp(s_ + i_, "null", 4) == 0) { i_ += 4; return true; }

        size_t start = i_;
        while (i_ < n_) {
            char ch = s_[i_];
            if ((ch >= '0' && ch <= '9') || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E') {
                ++i_;
            } else {
                break;
            }
        }
        return i_ > start;
    }

private:
    const char *s_;
    size_t n_;
    size_t i_;
};

bool parse_rpc_ok_flag(const std::string &resp_json) {
    MiniJsonCursor cur(resp_json);
    if (!cur.consume('{')) return false;
    if (cur.consume('}')) return false;

    bool ok_val = false;
    while (true) {
        std::string key;
        if (!cur.parse_string(key) || !cur.consume(':')) return false;
        if (key == "ok") {
            if (!cur.parse_bool(ok_val)) return false;
        } else {
            if (!cur.skip_value()) return false;
        }
        if (cur.consume('}')) return ok_val;
        if (!cur.consume(',')) return false;
    }
}

} // namespace

std::string json_escape_str(const std::string &in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool uds_rpc_exchange(const std::string &req_json, std::string *out_resp_json, int timeout_ms) {
    if (req_json.empty() || req_json.size() > kMaxDaemonRpcFrameSize) return false;

    int64_t deadline = uds_monotonic_ms() + timeout_ms;
    int sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sock < 0) return false;

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (std::strlen(IPC_SOCK_PATH) >= sizeof(addr.sun_path)) {
        close(sock);
        return false;
    }
    std::strncpy(addr.sun_path, IPC_SOCK_PATH, sizeof(addr.sun_path) - 1);

    int rc = connect(sock, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr));
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            close(sock);
            return false;
        }
        int rem = uds_remaining_ms(deadline);
        if (rem <= 0) {
            close(sock);
            return false;
        }
        struct pollfd pfd{};
        pfd.fd = sock;
        pfd.events = POLLOUT;
        int pr = poll(&pfd, 1, rem);
        if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            close(sock);
            return false;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(sock);
            return false;
        }
    }

    uint32_t req_len = static_cast<uint32_t>(req_json.size());
    uint8_t len_hdr[4] = {
        static_cast<uint8_t>(req_len & 0xFFu),
        static_cast<uint8_t>((req_len >> 8) & 0xFFu),
        static_cast<uint8_t>((req_len >> 16) & 0xFFu),
        static_cast<uint8_t>((req_len >> 24) & 0xFFu),
    };

    bool ok = uds_send_all_deadline(sock, len_hdr, 4, deadline) &&
              uds_send_all_deadline(sock, req_json.data(), req_json.size(), deadline);
    if (!ok) {
        close(sock);
        return false;
    }

    uint8_t resp_hdr[4] = {0};
    if (!uds_recv_all_deadline(sock, resp_hdr, 4, deadline)) {
        close(sock);
        return false;
    }
    uint32_t resp_len = static_cast<uint32_t>(resp_hdr[0]) |
                        (static_cast<uint32_t>(resp_hdr[1]) << 8) |
                        (static_cast<uint32_t>(resp_hdr[2]) << 16) |
                        (static_cast<uint32_t>(resp_hdr[3]) << 24);
    if (resp_len == 0 || resp_len > kMaxDaemonRpcFrameSize) {
        close(sock);
        return false;
    }

    std::string resp_buf(resp_len, '\0');
    if (!uds_recv_all_deadline(sock, &resp_buf[0], resp_len, deadline)) {
        close(sock);
        return false;
    }

    close(sock);
    if (out_resp_json) {
        *out_resp_json = std::move(resp_buf);
    }
    return true;
}

bool uds_fetch_app_config(
    const std::string &pkg_name,
    bool *out_hit,
    std::string *out_version,
    std::unordered_map<std::string, std::string> *out_entries) {
    if (!out_hit || !out_version || !out_entries) return false;

    std::string req = "{\"v\":1,\"id\":1,\"op\":\"config.get_app\",\"params\":{\"pkg\":\"" +
                      json_escape_str(pkg_name) + "\"}}";
    std::string resp;
    if (!uds_rpc_exchange(req, &resp, /*timeout_ms=*/35)) {
        return false;
    }

    MiniJsonCursor cur(resp);
    if (!cur.consume('{')) return false;
    if (cur.consume('}')) return false;

    bool rpc_ok = false;
    bool has_data = false;
    bool hit_val = false;
    std::string ver_val;
    std::unordered_map<std::string, std::string> kv_map;

    while (true) {
        std::string top_key;
        if (!cur.parse_string(top_key) || !cur.consume(':')) return false;

        if (top_key == "ok") {
            if (!cur.parse_bool(rpc_ok)) return false;
        } else if (top_key == "data") {
            if (cur.peek() != '{') {
                if (!cur.skip_value()) return false;
            } else {
                cur.consume('{');
                has_data = true;
                if (!cur.consume('}')) {
                    while (true) {
                        std::string dk;
                        if (!cur.parse_string(dk) || !cur.consume(':')) return false;
                        if (dk == "hit") {
                            if (!cur.parse_bool(hit_val)) return false;
                        } else if (dk == "version") {
                            if (!cur.parse_string(ver_val)) return false;
                        } else if (dk == "entries") {
                            if (!cur.consume('[')) return false;
                            if (!cur.consume(']')) {
                                while (true) {
                                    if (!cur.consume('[')) return false;
                                    std::string ek, ev;
                                    if (!cur.parse_string(ek) || !cur.consume(',') ||
                                        !cur.parse_string(ev) || !cur.consume(']')) {
                                        return false;
                                    }
                                    if (!ek.empty() && !ev.empty()) {
                                        kv_map[std::move(ek)] = std::move(ev);
                                    }
                                    if (cur.consume(']')) break;
                                    if (!cur.consume(',')) return false;
                                }
                            }
                        } else {
                            if (!cur.skip_value()) return false;
                        }
                        if (cur.consume('}')) break;
                        if (!cur.consume(',')) return false;
                    }
                }
            }
        } else {
            if (!cur.skip_value()) return false;
        }

        if (cur.consume('}')) break;
        if (!cur.consume(',')) return false;
    }

    if (!rpc_ok || !has_data) return false;
    *out_hit = hit_val;
    *out_version = ver_val.empty() ? read_module_prop_version() : std::move(ver_val);
    *out_entries = std::move(kv_map);
    return true;
}

bool uds_report_runtime_status(const std::string &pkg, const RuntimeStatusRecord &r) {
    std::ostringstream ss;
    ss << "{\"v\":1,\"id\":2,\"op\":\"status.report\",\"params\":{\"pkg\":\""
       << json_escape_str(pkg) << "\",\"status\":{"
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
       << "}}}";

    std::string resp;
    return uds_rpc_exchange(ss.str(), &resp, /*timeout_ms=*/50) && parse_rpc_ok_flag(resp);
}

bool uds_push_telemetry(
    const std::string &pkg,
    int32_t pid,
    const std::string &model,
    const std::string &gpu,
    int ram_gb) {
    std::ostringstream ss;
    ss << "{\"v\":1,\"id\":3,\"op\":\"telemetry.push\",\"params\":{"
       << "\"pkg\":\"" << json_escape_str(pkg) << "\""
       << ",\"pid\":" << pid
       << ",\"model\":\"" << json_escape_str(model) << "\""
       << ",\"gpu\":\"" << json_escape_str(gpu) << "\""
       << ",\"ramGb\":" << ram_gb
       << "}}";

    std::string resp;
    return uds_rpc_exchange(ss.str(), &resp, /*timeout_ms=*/40) && parse_rpc_ok_flag(resp);
}

bool uds_push_flight_log_batch_raw(const std::string &events_json_array) {
    if (events_json_array.empty()) return false;
    std::string req = "{\"v\":1,\"id\":4,\"op\":\"log.push_batch\",\"params\":{\"events\":" +
                      events_json_array + "}}";
    std::string resp;
    return uds_rpc_exchange(req, &resp, /*timeout_ms=*/50) && parse_rpc_ok_flag(resp);
}

} // namespace mirage
