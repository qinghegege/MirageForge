// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "core/logger.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <signal.h>
#include <sstream>
#include <sys/socket.h>
#include <ucontext.h>
#include <unistd.h>
#include <unordered_set>
#include <unwind.h>
#include <android/log.h>
#include "core/config.hpp"

namespace mirage {

int g_probe_log_fd = -1;
int64_t g_session_start_mono_ms = 0;

namespace {

std::atomic_flag g_probe_spinlock = ATOMIC_FLAG_INIT;
std::unordered_set<uint64_t> g_probe_dedup;

struct sigaction g_old_sigsegv{};
struct sigaction g_old_sigabrt{};
struct sigaction g_old_sigbus{};
struct sigaction g_old_sigill{};
struct sigaction g_old_sigfpe{};
bool g_crash_via_sigchain = false;
char g_crash_pkg_name[128] = {0};
std::atomic<bool> g_in_crash_handler{false};

struct BacktraceState {
    void **current;
    void **end;
};

_Unwind_Reason_Code unwind_callback(struct _Unwind_Context *context, void *arg) {
    auto *state = static_cast<BacktraceState *>(arg);
    uintptr_t pc = _Unwind_GetIP(context);
    if (pc) {
        if (state->current == state->end) {
            return _URC_END_OF_STACK;
        }
        *state->current++ = reinterpret_cast<void *>(pc);
    }
    return _URC_NO_REASON;
}

struct sigaction *get_old_crash_sa(int sig) noexcept {
    switch (sig) {
        case SIGSEGV: return &g_old_sigsegv;
        case SIGABRT: return &g_old_sigabrt;
        case SIGBUS:  return &g_old_sigbus;
        case SIGILL:  return &g_old_sigill;
        case SIGFPE:  return &g_old_sigfpe;
        default:      return nullptr;
    }
}

const char *crash_sig_name(int sig) noexcept {
    switch (sig) {
        case SIGSEGV: return "SIGSEGV";
        case SIGABRT: return "SIGABRT";
        case SIGBUS:  return "SIGBUS";
        case SIGILL:  return "SIGILL";
        case SIGFPE:  return "SIGFPE";
        default:      return "SIGNAL";
    }
}

struct AsyncSafeBuf {
    char *data;
    size_t cap;
    size_t pos;

    void put_ch(char c) noexcept {
        if (pos + 1 < cap) data[pos++] = c;
    }

    void put_str(const char *s) noexcept {
        if (!s) return;
        while (*s && pos + 1 < cap) {
            data[pos++] = *s++;
        }
    }

    void put_udec(unsigned int v) noexcept {
        char tmp[16];
        size_t n = 0;
        do {
            tmp[n++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v > 0 && n < sizeof(tmp));
        while (n > 0) put_ch(tmp[--n]);
    }

    void put_dec(int v) noexcept {
        if (v < 0) {
            put_ch('-');
            unsigned int uv = static_cast<unsigned int>(-(v + 1)) + 1u;
            put_udec(uv);
        } else {
            put_udec(static_cast<unsigned int>(v));
        }
    }

    void put_hex(uintptr_t v) noexcept {
        static constexpr char kHex[] = "0123456789abcdef";
        put_str("0x");
        char tmp[20];
        size_t n = 0;
        do {
            tmp[n++] = kHex[v & 0xFu];
            v >>= 4;
        } while (v > 0 && n < sizeof(tmp));
        while (n > 0) put_ch(tmp[--n]);
    }
};

void forward_crash_signal(int sig, siginfo_t *info, void *ucontext, struct sigaction *prev) noexcept {
    if (prev && (prev->sa_flags & SA_SIGINFO) && prev->sa_sigaction) {
        prev->sa_sigaction(sig, info, ucontext);
    } else if (prev && prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN) {
        prev->sa_handler(sig);
    } else {
        signal(sig, SIG_DFL);
        raise(sig);
    }
}

// 异步信号安全 (Async-Signal-Safe) 崩溃捕获：不调用 dladdr / _Unwind_Backtrace / snprintf / malloc
void mirage_crash_signal_handler(int sig, siginfo_t *info, void *ucontext) {
    int saved_errno = errno;
    struct sigaction *prev = get_old_crash_sa(sig);
    uintptr_t fault_addr = info ? reinterpret_cast<uintptr_t>(info->si_addr) : 0;

    if (!g_crash_via_sigchain && sig == SIGSEGV && info &&
        (fault_addr < 0x1000 || (info->si_code == SEGV_ACCERR && (fault_addr & 0xFFFU) == 0))) {
        errno = saved_errno;
        forward_crash_signal(sig, info, ucontext, prev);
        return;
    }

    if (g_in_crash_handler.exchange(true, std::memory_order_acq_rel)) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }

    char crash_buf[512];
    AsyncSafeBuf b{crash_buf, sizeof(crash_buf), 0};

    b.put_str("[PENDING_CRASH][");
    b.put_str(g_crash_pkg_name);
    b.put_str("][");
    b.put_str(crash_sig_name(sig));
    b.put_str("] code=");
    b.put_dec(info ? info->si_code : 0);
    b.put_str(" fault_addr=");
    b.put_hex(fault_addr);

#if defined(__aarch64__)
    if (ucontext) {
        auto *uc = static_cast<ucontext_t *>(ucontext);
        b.put_str(" pc=");
        b.put_hex(static_cast<uintptr_t>(uc->uc_mcontext.pc));
        b.put_str(" sp=");
        b.put_hex(static_cast<uintptr_t>(uc->uc_mcontext.sp));
        b.put_str(" lr=");
        b.put_hex(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
    }
#elif defined(__arm__)
    if (ucontext) {
        auto *uc = static_cast<ucontext_t *>(ucontext);
        b.put_str(" pc=");
        b.put_hex(static_cast<uintptr_t>(uc->uc_mcontext.arm_pc));
        b.put_str(" sp=");
        b.put_hex(static_cast<uintptr_t>(uc->uc_mcontext.arm_sp));
        b.put_str(" lr=");
        b.put_hex(static_cast<uintptr_t>(uc->uc_mcontext.arm_lr));
    }
#endif

    b.put_str(" | Stack: raw_regs(async_safe)\n");

    int sock = g_probe_log_fd;
    if (sock >= 0 && b.pos > 0) {
        ssize_t sent = send(sock, crash_buf, b.pos, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0 && (errno == ENOTSOCK || errno == EBADF)) {
            ssize_t unused = write(sock, crash_buf, b.pos);
            (void)unused;
        }
    }

    g_in_crash_handler.store(false, std::memory_order_release);
    errno = saved_errno;
    forward_crash_signal(sig, info, ucontext, prev);
}

} // namespace

int64_t flight_now_epoch_ms() noexcept {
    struct timespec ts{};
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return static_cast<int64_t>(std::time(nullptr)) * 1000LL;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

int64_t flight_monotonic_ms() noexcept {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

uint32_t flight_elapsed_ms() noexcept {
    if (g_session_start_mono_ms <= 0) return 0;
    int64_t d = flight_monotonic_ms() - g_session_start_mono_ms;
    if (d < 0) return 0;
    return (d > 600000LL) ? 600000U : static_cast<uint32_t>(d);
}

std::string sanitize_flight_field(const std::string &in) {
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        if (c == '\n' || c == '\r' || c == '\t') {
            out.push_back(' ');
        } else if (c == '|') {
            out.push_back('/');
        } else if (c >= 0x20) {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string capture_caller_chain(size_t skip_frames, size_t max_frames) {
    ErrnoRestorer errno_guard;
    constexpr size_t kMaxCap = 12;
    void *buffer[kMaxCap];
    size_t total_to_cap = std::min(kMaxCap, skip_frames + max_frames);

    BacktraceState state{buffer, buffer + total_to_cap};
    _Unwind_Backtrace(unwind_callback, &state);
    size_t count = static_cast<size_t>(state.current - buffer);

    std::ostringstream ss;
    bool first = true;

    for (size_t i = skip_frames; i < count; ++i) {
        Dl_info info{};
        uintptr_t addr = reinterpret_cast<uintptr_t>(buffer[i]);
        if (dladdr(buffer[i], &info) && info.dli_fname) {
            if (std::strstr(info.dli_fname, "mirage_forge") != nullptr) {
                continue;
            }
            const char *slash = std::strrchr(info.dli_fname, '/');
            const char *lib_name = slash ? (slash + 1) : info.dli_fname;
            uintptr_t rel_pc = addr - reinterpret_cast<uintptr_t>(info.dli_fbase);

            if (!first) ss << " <- ";
            first = false;

            char hex_buf[128];
            if (info.dli_sname) {
                uintptr_t sym_off = addr - reinterpret_cast<uintptr_t>(info.dli_saddr);
                std::snprintf(hex_buf, sizeof(hex_buf), "%s!%s+0x%zx",
                              lib_name, info.dli_sname, static_cast<size_t>(sym_off));
            } else {
                std::snprintf(hex_buf, sizeof(hex_buf), "%s+0x%zx",
                              lib_name, static_cast<size_t>(rel_pc));
            }
            ss << hex_buf;
        }
    }
    std::string res = ss.str();
    return res.empty() ? "app_runtime" : res;
}

void write_direct_log_raw(int prio, const char *buf, size_t len, bool mirror_logcat) noexcept {
    ErrnoRestorer errno_guard;
    if (mirror_logcat) {
        __android_log_print(prio, LOG_TAG, "%.*s", static_cast<int>(len), buf);
    }
    int sock = g_probe_log_fd;
    if (sock >= 0 && len > 0) {
        ssize_t sent = send(sock, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent < 0 && (errno == ENOTSOCK || errno == EBADF)) {
            ssize_t unused = write(sock, buf, len);
            (void)unused;
        }
    }
}

void write_direct_log_line(int prio, const std::string &line) {
    ErrnoRestorer errno_guard;
    std::string with_nl = line + "\n";
    write_direct_log_raw(prio, with_nl.data(), with_nl.size(), true);
}

void emit_flight_event_pipe(
    const char *phase,
    const char *level,
    const char *domain,
    const char *action,
    const std::string &target,
    const std::string &result,
    int err_no,
    const std::string &detail,
    const std::string &stack) {
    if (g_probe_log_fd < 0) return;
    ErrnoRestorer errno_guard;

    std::ostringstream ss;
    ss << "[FLIGHT_EV]|" << flight_elapsed_ms()
       << "|" << (phase ? phase : "runtime")
       << "|" << (level ? level : "INFO")
       << "|" << (domain ? domain : "CORE")
       << "|" << (action ? action : "event")
       << "|" << sanitize_flight_field(target)
       << "|" << sanitize_flight_field(result)
       << "|" << err_no
       << "|" << sanitize_flight_field(detail)
       << "|" << sanitize_flight_field(stack)
       << "\n";
    std::string line = ss.str();
    write_direct_log_raw(ANDROID_LOG_DEBUG, line.data(), line.size(), false);
}

void emit_probe(const char *domain, const std::string &key, const std::string &val) {
    if (__builtin_expect(!g_cfg.probe.enabled, 1)) return;
    ErrnoRestorer errno_guard;

    uint64_t h = hash_str(std::string(domain) + ":" + key);
    while (g_probe_spinlock.test_and_set(std::memory_order_acquire)) {}
    bool should_log = (g_probe_dedup.size() < 1500) && g_probe_dedup.insert(h).second;
    g_probe_spinlock.clear(std::memory_order_release);

    if (!should_log) return;

    std::string stack = capture_caller_chain(2, 4);
    std::ostringstream ss;
    ss << "[PROBE][" << g_cfg.pkg_name << "][" << domain << "] "
       << key << " => " << val << " @@ " << stack;
    write_direct_log_line(ANDROID_LOG_WARN, ss.str());
}

void install_crash_signal_logger(const std::string &pkg) {
    std::strncpy(g_crash_pkg_name, pkg.c_str(), sizeof(g_crash_pkg_name) - 1);
    g_crash_pkg_name[sizeof(g_crash_pkg_name) - 1] = '\0';

    using PFN_sa = int (*)(int, const struct sigaction *, struct sigaction *);
    void *sc_h = dlopen("libsigchain.so", RTLD_NOW | RTLD_NOLOAD);
    PFN_sa fn_sa = sc_h ? reinterpret_cast<PFN_sa>(dlsym(sc_h, "sigaction")) : nullptr;
    g_crash_via_sigchain = (fn_sa != nullptr);
    if (!fn_sa) fn_sa = &sigaction;

    struct sigaction sa{};
    sa.sa_sigaction = mirage_crash_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;

    fn_sa(SIGSEGV, &sa, &g_old_sigsegv);
    fn_sa(SIGABRT, &sa, &g_old_sigabrt);
    fn_sa(SIGBUS,  &sa, &g_old_sigbus);
    fn_sa(SIGILL,  &sa, &g_old_sigill);
    fn_sa(SIGFPE,  &sa, &g_old_sigfpe);
}

} // namespace mirage
