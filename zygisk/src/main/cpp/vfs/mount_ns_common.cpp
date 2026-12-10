// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "vfs/mount_ns_common.hpp"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include "vfs/mem_sysinfo.hpp"

#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif

namespace mirage {

namespace {

struct LiveVfsThreadArgs {
    pid_t app_pid = 0;
    std::vector<LiveVfsItem> items;
};

std::atomic<int> g_active_live_threads{0};

void *companion_live_vfs_thread(void *arg) {
    auto *ctx = static_cast<LiveVfsThreadArgs *>(arg);
    if (!ctx) return nullptr;

    uint32_t tick = 1;
    while (ctx->app_pid > 0 && kill(ctx->app_pid, 0) == 0) {
        for (int s = 0; s < 5; ++s) {
            usleep(500000);
            if (kill(ctx->app_pid, 0) != 0) goto done;
        }

        ++tick;
        for (size_t i = 0; i < ctx->items.size(); ++i) {
            const auto &it = ctx->items[i];
            if (it.fd < 0) continue;

            if (it.kind == LIVE_NODE_MEMINFO && it.param_a > 0) {
                int jitter = static_cast<int>(((tick * 7u + static_cast<uint32_t>(i) * 5u) % 37u)) - 18;
                std::string next = format_meminfo_fixed_width(it.param_a, jitter);
                if (!next.empty()) {
                    ssize_t r = pwrite(it.fd, next.data(), next.size(), 0);
                    (void)r;
                }
            } else if (it.kind == LIVE_NODE_CPUFREQ && it.param_b > it.param_a && it.param_a > 0) {
                uint32_t step = (tick * 3u + static_cast<uint32_t>(i) * 2u) % 7u;
                long freq = static_cast<long>(it.param_a) +
                            (static_cast<long>(it.param_b - it.param_a) * static_cast<long>(step)) / 6L;
                freq = (freq / 19200L) * 19200L;
                if (freq < it.param_a) freq = it.param_a;
                if (freq > it.param_b) freq = it.param_b;

                char fbuf[32];
                int fn = std::snprintf(fbuf, sizeof(fbuf), "%ld\n", freq);
                if (fn > 0) {
                    ssize_t r = pwrite(it.fd, fbuf, static_cast<size_t>(fn), 0);
                    (void)r;
                    int tr = ftruncate(it.fd, static_cast<off_t>(fn));
                    (void)tr;
                }
            }
        }
    }

done:
    for (const auto &it : ctx->items) {
        if (it.fd >= 0) close(it.fd);
    }
    delete ctx;
    g_active_live_threads.fetch_sub(1, std::memory_order_relaxed);
    return nullptr;
}

void remove_dir_recursive_shallow(const std::string &path, int depth) {
    if (depth > 4) return;
    DIR *dir = opendir(path.c_str());
    if (!dir) return;
    struct dirent *ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        std::string child = path + "/" + ent->d_name;
        struct stat st{};
        if (lstat(child.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            remove_dir_recursive_shallow(child, depth + 1);
        } else {
            unlink(child.c_str());
        }
    }
    closedir(dir);
    rmdir(path.c_str());
}

} // namespace

bool send_fds_over_unix(int sock, uint8_t tag, const int *fds, int fd_count) noexcept {
    if (sock < 0 || fd_count < 0 || fd_count > 4) return false;

    struct msghdr msg{};
    struct iovec iov{};
    iov.iov_base = &tag;
    iov.iov_len  = sizeof(tag);
    msg.msg_iov    = &iov;
    msg.msg_iovlen = 1;

    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cmsg_u{};

    if (fd_count > 0 && fds != nullptr) {
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * static_cast<size_t>(fd_count));
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type  = SCM_RIGHTS;
        cmsg->cmsg_len   = CMSG_LEN(sizeof(int) * static_cast<size_t>(fd_count));
        std::memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * static_cast<size_t>(fd_count));
    }

    ssize_t n;
    do {
        n = sendmsg(sock, &msg, MSG_NOSIGNAL);
    } while (n == -1 && errno == EINTR);
    return n == static_cast<ssize_t>(sizeof(tag));
}

int recv_fds_over_unix(int sock, uint8_t *out_tag, int *out_fds, int max_fds) noexcept {
    if (sock < 0 || !out_tag) return -1;
    for (int i = 0; i < max_fds; ++i) out_fds[i] = -1;

    uint8_t tag = 0;
    struct msghdr msg{};
    struct iovec iov{};
    iov.iov_base = &tag;
    iov.iov_len  = sizeof(tag);
    msg.msg_iov    = &iov;
    msg.msg_iovlen = 1;

    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cmsg_u{};
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t n;
    do {
        n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
    } while (n == -1 && errno == EINTR);
    if (n != static_cast<ssize_t>(sizeof(tag))) return -1;

    *out_tag = tag;
    int got = 0;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t data_len = cmsg->cmsg_len - CMSG_LEN(0);
            int total = static_cast<int>(data_len / sizeof(int));
            int tmp[8];
            if (total > 8) total = 8;
            std::memcpy(tmp, CMSG_DATA(cmsg), static_cast<size_t>(total) * sizeof(int));
            for (int i = 0; i < total; ++i) {
                if (got < max_fds) {
                    out_fds[got++] = tmp[i];
                } else if (tmp[i] >= 0) {
                    close(tmp[i]);
                }
            }
        }
    }
    return got;
}

std::string format_meminfo_fixed_width(int ram_gb, int jitter_permille) {
    uint64_t total_kb = calc_realistic_memtotal_kb(ram_gb);
    int64_t delta_avail = (static_cast<int64_t>(total_kb) * jitter_permille) / 1000LL;
    uint64_t avail_kb   = static_cast<uint64_t>(static_cast<int64_t>((total_kb * 57ULL) / 100ULL) + delta_avail);
    uint64_t free_kb    = static_cast<uint64_t>(static_cast<int64_t>((total_kb * 23ULL) / 100ULL) + (delta_avail / 2));
    uint64_t cached_kb  = (total_kb * 28ULL) / 100ULL;
    uint64_t active_kb  = static_cast<uint64_t>(static_cast<int64_t>((total_kb * 36ULL) / 100ULL) - (delta_avail / 2));
    uint64_t inactive_kb = (total_kb * 22ULL) / 100ULL;
    uint64_t sreclaim_kb = (total_kb * 4ULL) / 100ULL;
    uint64_t sunreclaim_kb = (total_kb * 3ULL) / 100ULL;
    uint64_t mapped_kb  = (total_kb * 8ULL) / 100ULL;
    uint64_t shmem_kb   = (total_kb * 2ULL) / 100ULL;

    char buf[1024];
    int n = std::snprintf(
        buf, sizeof(buf),
        "MemTotal:     %10llu kB\n"
        "MemFree:      %10llu kB\n"
        "MemAvailable: %10llu kB\n"
        "Buffers:          184320 kB\n"
        "Cached:       %10llu kB\n"
        "SwapCached:            0 kB\n"
        "Active:       %10llu kB\n"
        "Inactive:     %10llu kB\n"
        "Shmem:        %10llu kB\n"
        "KReclaimable: %10llu kB\n"
        "Slab:         %10llu kB\n"
        "SReclaimable: %10llu kB\n"
        "SUnreclaim:   %10llu kB\n"
        "Mapped:       %10llu kB\n"
        "SwapTotal:       8388608 kB\n"
        "SwapFree:        8126464 kB\n",
        static_cast<unsigned long long>(total_kb),
        static_cast<unsigned long long>(free_kb),
        static_cast<unsigned long long>(avail_kb),
        static_cast<unsigned long long>(cached_kb),
        static_cast<unsigned long long>(active_kb),
        static_cast<unsigned long long>(inactive_kb),
        static_cast<unsigned long long>(shmem_kb),
        static_cast<unsigned long long>(sreclaim_kb),
        static_cast<unsigned long long>(sreclaim_kb + sunreclaim_kb),
        static_cast<unsigned long long>(sreclaim_kb),
        static_cast<unsigned long long>(sunreclaim_kb),
        static_cast<unsigned long long>(mapped_kb)
    );
    return (n > 0) ? std::string(buf, static_cast<size_t>(n)) : "";
}

const char *stage_mode_to_str(uint8_t mode) noexcept {
    switch (mode) {
        case 1:  return "tmpfs-xattr";
        case 2:  return "tmpfs-ctx";
        case 3:  return "data-xattr";
        default: return "none";
    }
}

void cleanup_stale_stage_dirs_throttled() {
    static std::atomic<int64_t> s_last_clean_sec{0};
    int64_t now = static_cast<int64_t>(std::time(nullptr));
    int64_t prev = s_last_clean_sec.load(std::memory_order_relaxed);
    if (now - prev < 60 || !s_last_clean_sec.compare_exchange_strong(prev, now, std::memory_order_acq_rel)) {
        return;
    }

    DIR *dir = opendir(NEUTRAL_STAGE_ROOT);
    if (!dir) return;
    struct dirent *ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        pid_t old_pid = static_cast<pid_t>(std::atoi(ent->d_name));
        if (old_pid <= 0 || kill(old_pid, 0) == 0) continue;

        std::string sub = std::string(NEUTRAL_STAGE_ROOT) + "/" + ent->d_name;
        remove_dir_recursive_shallow(sub, 0);
    }
    closedir(dir);
}

bool apply_cloned_selinux_label(const char *src_path, const char *tgt_path, bool force_ctx_mounted) noexcept {
    if (force_ctx_mounted) return true;
    static constexpr const char *kFallbackCtx = "u:object_r:system_file:s0";
    char orig_ctx[192] = {0};
    ssize_t xlen = lgetxattr(tgt_path, "security.selinux", orig_ctx, sizeof(orig_ctx) - 1);
    if (xlen > 0) {
        orig_ctx[xlen] = '\0';
        size_t len_with_nul = std::strlen(orig_ctx) + 1;
        if (lsetxattr(src_path, "security.selinux", orig_ctx, len_with_nul, 0) == 0) {
            return true;
        }
    }
    return lsetxattr(src_path, "security.selinux", kFallbackCtx, std::strlen(kFallbackCtx) + 1, 0) == 0;
}

bool apply_vfs_readable_selinux_label(const char *src_path, bool force_ctx_mounted) noexcept {
    if (force_ctx_mounted) return true;
    static constexpr const char *kSysFileCtx = "u:object_r:system_file:s0";
    return lsetxattr(src_path, "security.selinux", kSysFileCtx, std::strlen(kSysFileCtx) + 1, 0) == 0;
}

bool mkdir_vfs_labeled(const char *path, bool force_ctx_mounted) noexcept {
    if (mkdir(path, 0755) != 0 && errno != EEXIST) return false;
    chmod(path, 0755);
    return apply_vfs_readable_selinux_label(path, force_ctx_mounted);
}

bool write_vfs_small_file(const char *path, const char *data, size_t len, bool force_ctx_mounted) noexcept {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0444);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    close(fd);
    if (off != len) return false;
    chmod(path, 0444);
    return apply_vfs_readable_selinux_label(path, force_ctx_mounted);
}

bool read_sysfs_small_file(const char *path, char *out_buf, size_t out_cap, size_t *out_len) noexcept {
    if (out_len) *out_len = 0;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, out_buf, out_cap - 1);
    close(fd);
    if (n <= 0) return false;
    out_buf[n] = '\0';
    if (out_len) *out_len = static_cast<size_t>(n);
    return true;
}

void snapshot_sysfs_subdir_shallow(
    const char *src_dir,
    const char *dst_dir,
    bool force_ctx_mounted,
    int depth) noexcept {
    if (depth > 2) return;
    DIR *dir = opendir(src_dir);
    if (!dir) return;
    if (!mkdir_vfs_labeled(dst_dir, force_ctx_mounted)) {
        closedir(dir);
        return;
    }

    char src_child[256];
    char dst_child[256];
    char fbuf[4096];

    struct dirent *ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        std::snprintf(src_child, sizeof(src_child), "%s/%s", src_dir, ent->d_name);
        std::snprintf(dst_child, sizeof(dst_child), "%s/%s", dst_dir, ent->d_name);

        struct stat st{};
        if (lstat(src_child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            snapshot_sysfs_subdir_shallow(src_child, dst_child, force_ctx_mounted, depth + 1);
        } else if (S_ISREG(st.st_mode) && (st.st_mode & S_IRUSR)) {
            size_t flen = 0;
            if (read_sysfs_small_file(src_child, fbuf, sizeof(fbuf), &flen) && flen > 0) {
                write_vfs_small_file(dst_child, fbuf, flen, force_ctx_mounted);
            }
        }
    }
    closedir(dir);
}

uint8_t prepare_stage_dir_in_worker(
    const char *stage_dir,
    bool root_slave,
    bool *out_need_umount,
    uint8_t *out_fail_stage,
    int32_t *out_errno) noexcept {
    static constexpr const char *kSysFileCtx = "u:object_r:system_file:s0";
    const size_t kCtxLen = std::strlen(kSysFileCtx) + 1;

    *out_need_umount = false;
    mkdir(stage_dir, 0755);

    if (root_slave) {
        if (mount("tmpfs", stage_dir, "tmpfs", MS_NOSUID | MS_NODEV, "size=8M,mode=0755") == 0) {
            mount(nullptr, stage_dir, nullptr, MS_PRIVATE, nullptr);
            char probe_f[192];
            std::snprintf(probe_f, sizeof(probe_f), "%s/.p", stage_dir);
            int pfd = open(probe_f, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0444);
            if (pfd >= 0) {
                close(pfd);
                if (lsetxattr(probe_f, "security.selinux", kSysFileCtx, kCtxLen, 0) == 0) {
                    unlink(probe_f);
                    *out_need_umount = true;
                    return 1; // tmpfs-xattr
                }
                unlink(probe_f);
            }
            umount2(stage_dir, MNT_DETACH);
        }

        if (mount("tmpfs", stage_dir, "tmpfs", MS_NOSUID | MS_NODEV,
                  "size=8M,mode=0755,context=u:object_r:system_file:s0") == 0) {
            mount(nullptr, stage_dir, nullptr, MS_PRIVATE, nullptr);
            *out_need_umount = true;
            return 2; // tmpfs-ctx
        }
    }

    char probe_f[192];
    std::snprintf(probe_f, sizeof(probe_f), "%s/.p", stage_dir);
    int pfd = open(probe_f, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0444);
    if (pfd >= 0) {
        close(pfd);
        if (lsetxattr(probe_f, "security.selinux", kSysFileCtx, kCtxLen, 0) == 0) {
            unlink(probe_f);
            return 3; // data-xattr
        }
        *out_fail_stage = 4;
        *out_errno = errno;
        unlink(probe_f);
    } else {
        *out_fail_stage = 4;
        *out_errno = errno;
    }
    return 0;
}

bool check_target_mnt_ns_isolated(
    int32_t app_pid,
    int32_t ppid,
    char *out_app_ns_path,
    size_t out_sz) noexcept {
    char ppid_ns_path[64];
    char app_ns_id[64] = {0}, ppid_ns_id[64] = {0}, init_ns_id[64] = {0};
    std::snprintf(out_app_ns_path, out_sz, "/proc/%d/ns/mnt", app_pid);
    std::snprintf(ppid_ns_path, sizeof(ppid_ns_path), "/proc/%d/ns/mnt", ppid);

    ssize_t l_app  = readlink(out_app_ns_path, app_ns_id, sizeof(app_ns_id) - 1);
    ssize_t l_ppid = (ppid > 0) ? readlink(ppid_ns_path, ppid_ns_id, sizeof(ppid_ns_id) - 1) : -1;
    ssize_t l_init = readlink("/proc/1/ns/mnt", init_ns_id, sizeof(init_ns_id) - 1);

    return (l_app > 0) &&
           (l_init <= 0 || std::strcmp(app_ns_id, init_ns_id) != 0) &&
           (l_ppid <= 0 || std::strcmp(app_ns_id, ppid_ns_id) != 0);
}

uint32_t spawn_companion_live_vfs_thread(pid_t app_pid, std::vector<LiveVfsItem> items) {
    if (items.empty()) return 0;
    if (g_active_live_threads.load(std::memory_order_relaxed) >= 24) {
        for (const auto &it : items) {
            if (it.fd >= 0) close(it.fd);
        }
        return 0;
    }

    uint32_t count = static_cast<uint32_t>(items.size());
    auto *targs = new LiveVfsThreadArgs();
    targs->app_pid = app_pid;
    targs->items = std::move(items);

    g_active_live_threads.fetch_add(1, std::memory_order_relaxed);
    pthread_t tid;
    if (pthread_create(&tid, nullptr, companion_live_vfs_thread, targs) == 0) {
        pthread_detach(tid);
        return count;
    }

    g_active_live_threads.fetch_sub(1, std::memory_order_relaxed);
    for (const auto &it : targs->items) {
        if (it.fd >= 0) close(it.fd);
    }
    delete targs;
    return 0;
}

} // namespace mirage
