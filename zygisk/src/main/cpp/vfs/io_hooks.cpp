// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "vfs/io_hooks.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/memfd.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "core/config.hpp"
#include "core/logger.hpp"
#include "vfs/cpu_topology.hpp"
#include "vfs/fd_cloak.hpp"
#include "vfs/mem_sysinfo.hpp"
#include "vfs/proc_cloak.hpp"
#include "vfs/vfs_common.hpp"

namespace mirage {

namespace {

bool has_any_io_vfs_work() noexcept {
    return g_cfg.has_effective_vfs_work() ||
           (g_cfg.build.enabled && !g_cfg.build.prop_map.empty());
}

// 伪造与虚拟路径一致的内核文件系统魔数（防止反作弊检查 statfs/fstatfs.f_type 发现 tmpfs/memfd）
template <typename StatfsT>
void patch_virtual_statfs_magic(const std::string &norm, StatfsT *buf) noexcept {
    if (!buf || norm.empty()) return;
    if (norm.rfind("/proc/", 0) == 0) {
        buf->f_type = static_cast<decltype(buf->f_type)>(PROC_SUPER_MAGIC);
    } else if (norm.rfind("/sys/", 0) == 0) {
        buf->f_type = static_cast<decltype(buf->f_type)>(SYSFS_MAGIC);
    }
}

int open_cloaked_vfs_fd_norm(const std::string &norm) {
    if (norm.empty() || !has_any_io_vfs_work()) return -1;
    if (is_ns_mounted_path(norm)) {
        emit_probe("VFS_MOUNT_NS", norm, "Served by Kernel Bind-Mount");
        return -1;
    }

    ErrnoRestorer errno_guard;
    std::string content;
    int dyn_core_id = -1;
    if (!synthesize_vfs_node_on_demand(norm, &content, &dyn_core_id)) {
        return -1;
    }

    int fd = static_cast<int>(syscall(__NR_memfd_create, "", MFD_CLOEXEC));
    if (fd < 0) return -1;

    if (!content.empty()) {
        write_full(fd, content.data(), content.size());
        if (orig_lseek) orig_lseek(fd, 0, SEEK_SET); else lseek(fd, 0, SEEK_SET);
    }

    g_fd_cloak.register_fd(fd, norm, content.size(), dyn_core_id);
    std::string live_tag = (dyn_core_id >= 0 && !content.empty())
                               ? ("LiveFreq:" + content.substr(0, content.size() - 1))
                               : "Cloaked";
    emit_probe("VFS_OPEN", norm, live_tag);
    return fd;
}

int open_cloaked_vfs_fd(const char *raw_path) {
    if (__builtin_expect(!is_vfs_candidate_prefix(raw_path), 1)) return -1;
    return open_cloaked_vfs_fd_norm(normalize_vfs_path(raw_path));
}

void refresh_dynamic_freq_fd_on_rewind(int fd) {
    int core_id = -1;
    if (__builtin_expect(g_fd_cloak.get_dynamic_core_id(fd, &core_id), 0)) {
        ErrnoRestorer errno_guard;
        int live_freq = sample_live_core_freq_khz(core_id);
        if (live_freq <= 0) return;
        std::string next_freq = std::to_string(live_freq) + "\n";
        if (orig_lseek) orig_lseek(fd, 0, SEEK_SET);
        write_full(fd, next_freq.data(), next_freq.size());
        int tr = ftruncate(fd, static_cast<off_t>(next_freq.size()));
        (void)tr;
    }
}

} // namespace

bool synthesize_vfs_node_on_demand(const std::string &norm, std::string *out_content, int *out_dyn_core) {
    if (norm.empty() || !out_content) return false;
    if (!has_any_io_vfs_work()) return false;
    if (out_dyn_core) *out_dyn_core = -1;

    if ((g_cfg.vfs.enable_cpu || g_cfg.vfs.enable_vfs_nodes) &&
        synthesize_cpu_vfs_node(norm, out_content, out_dyn_core)) {
        return true;
    }
    if ((g_cfg.vfs.enable_mem || g_cfg.vfs.enable_vfs_nodes) &&
        synthesize_mem_soc_vfs_node(norm, out_content)) {
        return true;
    }
    if (norm.rfind("/proc/", 0) == 0 && sanitize_live_proc_file(norm, out_content)) {
        return true;
    }
    if (g_cfg.build.enabled && synthesize_build_prop_vfs_node(norm, out_content)) {
        return true;
    }
    return false;
}

// ---- 模块痕迹隐藏：过滤 /proc/self/maps ----
// 检测方常扫 /proc/self/maps 找陌生 so 或注入特征。这里在 open/openat 返回前
// 把整份 maps 读出来、丢掉含模块关键字的行，再以 memfd 形式返回一个只读副本。
// 任一环节失败都回落原始 fd，绝不阻断调用方。

bool is_maps_path(const char *path) noexcept {
    if (!path) return false;
    size_t len = std::strlen(path);
    if (len < 11) return false;
    if (std::strcmp(path + len - 5, "/maps") != 0) return false;
    return std::strstr(path, "/proc/") != nullptr;
}

bool line_should_hide(const std::string &line) noexcept {
    // 只针对本模块自身痕迹；别的库一律原样保留
    return line.find("mirage_forge") != std::string::npos ||
           line.find("libmirage") != std::string::npos;
}

int open_filtered_maps_fd(const char *path) noexcept {
    if (!orig_openat) return -1;

    int src = orig_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (src < 0) return -1;

    std::string out;
    std::string line;
    char buf[8192];
    ssize_t n;
    while ((n = ::read(src, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; ++i) {
            if (buf[i] == '\n') {
                if (!line_should_hide(line)) { out += line; out.push_back('\n'); }
                line.clear();
            } else {
                line.push_back(buf[i]);
            }
        }
    }
    if (!line.empty() && !line_should_hide(line)) out += line;
    if (orig_close) orig_close(src); else close(src);

    int memfd = static_cast<int>(syscall(SYS_memfd_create, "maps", MFD_CLOEXEC));
    if (memfd < 0) return -1;
    size_t off = 0;
    while (off < out.size()) {
        ssize_t w = ::write(memfd, out.data() + off, out.size() - off);
        if (w <= 0) { if (orig_close) orig_close(memfd); else close(memfd); return -1; }
        off += static_cast<size_t>(w);
    }
    if (orig_lseek) orig_lseek(memfd, 0, SEEK_SET); else lseek(memfd, 0, SEEK_SET);
    return memfd;
}

int hook_open(const char *pathname, int flags, mode_t mode) {
    if (__builtin_expect(g_cfg.ident.hide_maps && is_maps_path(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int hid = open_filtered_maps_fd(pathname);
            if (hid >= 0) return hid;
        }
    }
    if (__builtin_expect(is_vfs_candidate_prefix(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int fake_fd = open_cloaked_vfs_fd(pathname);
            if (fake_fd >= 0) return fake_fd;
        }
    }
    return orig_open ? orig_open(pathname, flags, mode) : -1;
}

int hook_open64(const char *pathname, int flags, mode_t mode) {
    if (__builtin_expect(g_cfg.ident.hide_maps && is_maps_path(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int hid = open_filtered_maps_fd(pathname);
            if (hid >= 0) return hid;
        }
    }
    if (__builtin_expect(is_vfs_candidate_prefix(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int fake_fd = open_cloaked_vfs_fd(pathname);
            if (fake_fd >= 0) return fake_fd;
        }
    }
    return orig_open64 ? orig_open64(pathname, flags, mode) : (orig_open ? orig_open(pathname, flags, mode) : -1);
}

int hook_open_2(const char *pathname, int flags) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int fake_fd = open_cloaked_vfs_fd(pathname);
            if (fake_fd >= 0) return fake_fd;
        }
    }
    return orig_open_2 ? orig_open_2(pathname, flags) : (orig_open ? orig_open(pathname, flags, 0) : -1);
}

int hook_openat(int dirfd, const char *pathname, int flags, mode_t mode) {
    if (__builtin_expect(g_cfg.ident.hide_maps && is_maps_path(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int hid = open_filtered_maps_fd(pathname);
            if (hid >= 0) return hid;
        }
    }
    if (__builtin_expect(is_vfs_candidate_prefix(pathname) || is_cpufreq_relative_candidate(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int fake_fd = open_cloaked_vfs_fd_norm(resolve_dirfd_path_fast(dirfd, pathname));
            if (fake_fd >= 0) return fake_fd;
        }
    }
    return orig_openat ? orig_openat(dirfd, pathname, flags, mode) : -1;
}

int hook_openat64(int dirfd, const char *pathname, int flags, mode_t mode) {
    if (__builtin_expect(g_cfg.ident.hide_maps && is_maps_path(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int hid = open_filtered_maps_fd(pathname);
            if (hid >= 0) return hid;
        }
    }
    if (__builtin_expect(is_vfs_candidate_prefix(pathname) || is_cpufreq_relative_candidate(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int fake_fd = open_cloaked_vfs_fd_norm(resolve_dirfd_path_fast(dirfd, pathname));
            if (fake_fd >= 0) return fake_fd;
        }
    }
    return orig_openat64 ? orig_openat64(dirfd, pathname, flags, mode) : (orig_openat ? orig_openat(dirfd, pathname, flags, mode) : -1);
}

int hook_openat_2(int dirfd, const char *pathname, int flags) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname) || is_cpufreq_relative_candidate(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int fake_fd = open_cloaked_vfs_fd_norm(resolve_dirfd_path_fast(dirfd, pathname));
            if (fake_fd >= 0) return fake_fd;
        }
    }
    return orig_openat_2 ? orig_openat_2(dirfd, pathname, flags) : (orig_openat ? orig_openat(dirfd, pathname, flags, 0) : -1);
}

int hook_openat64_2(int dirfd, const char *pathname, int flags) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname) || is_cpufreq_relative_candidate(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int fake_fd = open_cloaked_vfs_fd_norm(resolve_dirfd_path_fast(dirfd, pathname));
            if (fake_fd >= 0) return fake_fd;
        }
    }
    return orig_openat64_2 ? orig_openat64_2(dirfd, pathname, flags) : (orig_openat_2 ? orig_openat_2(dirfd, pathname, flags) : -1);
}

FILE *hook_fopen(const char *pathname, const char *mode) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            int fake_fd = open_cloaked_vfs_fd(pathname);
            if (fake_fd >= 0) {
                FILE *fp = fdopen(fake_fd, "r");
                if (fp) return fp;
                g_fd_cloak.unregister_fd(fake_fd);
                if (orig_close) orig_close(fake_fd); else close(fake_fd);
            }
        }
    }
    return orig_fopen ? orig_fopen(pathname, mode) : nullptr;
}

FILE *hook_fopen64(const char *pathname, const char *mode) {
    return hook_fopen(pathname, mode);
}

int hook_fclose(FILE *fp) {
    if (fp) {
        int fd = fileno(fp);
        if (fd >= 0) g_fd_cloak.unregister_fd(fd);
    }
    return orig_fclose ? orig_fclose(fp) : std::fclose(fp);
}

int hook_close(int fd) {
    g_fd_cloak.unregister_fd(fd);
    return orig_close ? orig_close(fd) : close(fd);
}

int hook_android_fdsan_close_with_tag(int fd, uint64_t tag) {
    g_fd_cloak.unregister_fd(fd);
    return orig_fdsan_close ? orig_fdsan_close(fd, tag) : (orig_close ? orig_close(fd) : close(fd));
}

off_t hook_lseek(int fd, off_t offset, int whence) {
    if (offset == 0 && whence == SEEK_SET) {
        refresh_dynamic_freq_fd_on_rewind(fd);
    }
    return orig_lseek ? orig_lseek(fd, offset, whence) : lseek(fd, offset, whence);
}

off64_t hook_lseek64(int fd, off64_t offset, int whence) {
    if (offset == 0 && whence == SEEK_SET) {
        refresh_dynamic_freq_fd_on_rewind(fd);
    }
    return orig_lseek64 ? orig_lseek64(fd, offset, whence) : lseek64(fd, offset, whence);
}

int hook_access(const char *pathname, int mode) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname), 0)) {
        ScopedHookGuard guard;
        std::string norm = normalize_vfs_path(pathname);
        if (guard && !is_ns_mounted_path(norm)) {
            std::string content;
            if (synthesize_vfs_node_on_demand(norm, &content)) return 0;
        }
    }
    return orig_access ? orig_access(pathname, mode) : -1;
}

int hook_faccessat(int dirfd, const char *pathname, int mode, int flags) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname) || is_cpufreq_relative_candidate(pathname), 0)) {
        ScopedHookGuard guard;
        std::string norm = resolve_dirfd_path_fast(dirfd, pathname);
        if (guard && !is_ns_mounted_path(norm)) {
            std::string content;
            if (synthesize_vfs_node_on_demand(norm, &content)) return 0;
        }
    }
    return orig_faccessat ? orig_faccessat(dirfd, pathname, mode, flags) : -1;
}

int hook_stat(const char *pathname, struct stat *statbuf) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname), 0)) {
        ScopedHookGuard guard;
        std::string norm = normalize_vfs_path(pathname);
        if (guard && statbuf && !is_ns_mounted_path(norm)) {
            std::string content;
            if (synthesize_vfs_node_on_demand(norm, &content)) {
                populate_virtual_stat(statbuf, norm, content.size());
                return 0;
            }
        }
    }
    return orig_stat ? orig_stat(pathname, statbuf) : -1;
}

int hook_stat64(const char *pathname, struct stat64 *statbuf) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname), 0)) {
        ScopedHookGuard guard;
        std::string norm = normalize_vfs_path(pathname);
        if (guard && statbuf && !is_ns_mounted_path(norm)) {
            std::string content;
            if (synthesize_vfs_node_on_demand(norm, &content)) {
                populate_virtual_stat(statbuf, norm, content.size());
                return 0;
            }
        }
    }
    return orig_stat64 ? orig_stat64(pathname, statbuf) : -1;
}

int hook_lstat(const char *pathname, struct stat *statbuf) {
    return hook_stat(pathname, statbuf);
}

int hook_lstat64(const char *pathname, struct stat64 *statbuf) {
    return hook_stat64(pathname, statbuf);
}

int hook_fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname) || is_cpufreq_relative_candidate(pathname), 0)) {
        ScopedHookGuard guard;
        std::string norm = resolve_dirfd_path_fast(dirfd, pathname);
        if (guard && statbuf && !is_ns_mounted_path(norm)) {
            std::string content;
            if (synthesize_vfs_node_on_demand(norm, &content)) {
                populate_virtual_stat(statbuf, norm, content.size());
                return 0;
            }
        }
    }
    return orig_fstatat ? orig_fstatat(dirfd, pathname, statbuf, flags) : -1;
}

int hook_fstatat64(int dirfd, const char *pathname, struct stat64 *statbuf, int flags) {
    if (__builtin_expect(is_vfs_candidate_prefix(pathname) || is_cpufreq_relative_candidate(pathname), 0)) {
        ScopedHookGuard guard;
        std::string norm = resolve_dirfd_path_fast(dirfd, pathname);
        if (guard && statbuf && !is_ns_mounted_path(norm)) {
            std::string content;
            if (synthesize_vfs_node_on_demand(norm, &content)) {
                populate_virtual_stat(statbuf, norm, content.size());
                return 0;
            }
        }
    }
    return orig_fstatat64 ? orig_fstatat64(dirfd, pathname, statbuf, flags) : -1;
}

int hook_fstat(int fd, struct stat *statbuf) {
    if (__builtin_expect(g_fd_cloak.get_cloaked_stat(fd, statbuf), 0)) {
        return 0;
    }
    return orig_fstat ? orig_fstat(fd, statbuf) : -1;
}

int hook_fstat64(int fd, struct stat64 *statbuf) {
    if (__builtin_expect(g_fd_cloak.get_cloaked_stat(fd, statbuf), 0)) {
        return 0;
    }
    return orig_fstat64 ? orig_fstat64(fd, statbuf) : -1;
}

int hook_statfs(const char *path, struct statfs *buf) {
    int ret = orig_statfs ? orig_statfs(path, buf) : statfs(path, buf);
    if (ret == 0 && buf && __builtin_expect(is_vfs_candidate_prefix(path), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            std::string norm = normalize_vfs_path(path);
            if (is_ns_mounted_path(norm) || norm == "/proc/cpuinfo" || norm == "/proc/meminfo") {
                patch_virtual_statfs_magic(norm, buf);
            }
        }
    }
    return ret;
}

int hook_statfs64(const char *path, struct statfs64 *buf) {
    int ret = orig_statfs64 ? orig_statfs64(path, buf) : statfs64(path, buf);
    if (ret == 0 && buf && __builtin_expect(is_vfs_candidate_prefix(path), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            std::string norm = normalize_vfs_path(path);
            if (is_ns_mounted_path(norm) || norm == "/proc/cpuinfo" || norm == "/proc/meminfo") {
                patch_virtual_statfs_magic(norm, buf);
            }
        }
    }
    return ret;
}

int hook_fstatfs(int fd, struct statfs *buf) {
    int ret = orig_fstatfs ? orig_fstatfs(fd, buf) : fstatfs(fd, buf);
    if (ret == 0 && buf && __builtin_expect(g_fd_cloak.is_tracked_fast(fd), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            char link_p[48];
            std::snprintf(link_p, sizeof(link_p), "/proc/self/fd/%d", fd);
            std::string fake_path;
            if (g_fd_cloak.resolve_proc_fd_link(link_p, &fake_path)) {
                patch_virtual_statfs_magic(fake_path, buf);
            }
        }
    }
    return ret;
}

int hook_fstatfs64(int fd, struct statfs64 *buf) {
    int ret = orig_fstatfs64 ? orig_fstatfs64(fd, buf) : fstatfs64(fd, buf);
    if (ret == 0 && buf && __builtin_expect(g_fd_cloak.is_tracked_fast(fd), 0)) {
        ScopedHookGuard guard;
        if (guard) {
            char link_p[48];
            std::snprintf(link_p, sizeof(link_p), "/proc/self/fd/%d", fd);
            std::string fake_path;
            if (g_fd_cloak.resolve_proc_fd_link(link_p, &fake_path)) {
                patch_virtual_statfs_magic(fake_path, buf);
            }
        }
    }
    return ret;
}

ssize_t hook_readlink(const char *pathname, char *buf, size_t bufsiz) {
    std::string cloaked_path;
    if (__builtin_expect(g_fd_cloak.resolve_proc_fd_link(pathname, &cloaked_path), 0) && buf && bufsiz > 0) {
        size_t copy_len = std::min(bufsiz, cloaked_path.size());
        std::memcpy(buf, cloaked_path.data(), copy_len);
        ScopedHookGuard guard;
        if (guard) emit_probe("FD_CLOAK", pathname, cloaked_path);
        return static_cast<ssize_t>(copy_len);
    }
    return orig_readlink ? orig_readlink(pathname, buf, bufsiz) : -1;
}

ssize_t hook_readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz) {
    std::string cloaked_path;
    if (__builtin_expect(g_fd_cloak.resolve_proc_fd_link(pathname, &cloaked_path), 0) && buf && bufsiz > 0) {
        size_t copy_len = std::min(bufsiz, cloaked_path.size());
        std::memcpy(buf, cloaked_path.data(), copy_len);
        ScopedHookGuard guard;
        if (guard) emit_probe("FD_CLOAK", pathname, cloaked_path);
        return static_cast<ssize_t>(copy_len);
    }
    return orig_readlinkat ? orig_readlinkat(dirfd, pathname, buf, bufsiz) : -1;
}

} // namespace mirage
