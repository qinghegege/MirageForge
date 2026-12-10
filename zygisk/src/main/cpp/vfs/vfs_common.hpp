// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_set>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef PROC_SUPER_MAGIC
#define PROC_SUPER_MAGIC 0x9fa0U
#endif

#ifndef SYSFS_MAGIC
#define SYSFS_MAGIC 0x62656572U
#endif

namespace mirage {

// 私有 Mount NS 生效状态与已挂载路径表（分别追踪 VFS 节点与系统属性区）
extern std::atomic<bool> g_vfs_ns_mounted;
extern std::atomic<bool> g_prop_ns_mounted;
extern std::unordered_set<std::string> g_ns_mounted_paths;
extern std::unordered_set<std::string> g_ns_mounted_prop_paths;

bool is_ns_mounted_path(const std::string &norm) noexcept;

// 原始 Bionic I/O & 文件系统元数据函数指针
extern int (*orig_open)(const char *pathname, int flags, mode_t mode);
extern int (*orig_open64)(const char *pathname, int flags, mode_t mode);
extern int (*orig_open_2)(const char *pathname, int flags);
extern int (*orig_openat)(int dirfd, const char *pathname, int flags, mode_t mode);
extern int (*orig_openat64)(int dirfd, const char *pathname, int flags, mode_t mode);
extern int (*orig_openat_2)(int dirfd, const char *pathname, int flags);
extern int (*orig_openat64_2)(int dirfd, const char *pathname, int flags);
extern FILE *(*orig_fopen)(const char *pathname, const char *mode);
extern FILE *(*orig_fopen64)(const char *pathname, const char *mode);
extern int (*orig_fclose)(FILE *fp);
extern int (*orig_close)(int fd);
extern int (*orig_fdsan_close)(int fd, uint64_t tag);
extern off_t (*orig_lseek)(int fd, off_t offset, int whence);
extern off64_t (*orig_lseek64)(int fd, off64_t offset, int whence);

extern int (*orig_access)(const char *pathname, int mode);
extern int (*orig_faccessat)(int dirfd, const char *pathname, int mode, int flags);
extern int (*orig_stat)(const char *pathname, struct stat *statbuf);
extern int (*orig_stat64)(const char *pathname, struct stat64 *statbuf);
extern int (*orig_lstat)(const char *pathname, struct stat *statbuf);
extern int (*orig_lstat64)(const char *pathname, struct stat64 *statbuf);
extern int (*orig_fstatat)(int dirfd, const char *pathname, struct stat *statbuf, int flags);
extern int (*orig_fstatat64)(int dirfd, const char *pathname, struct stat64 *statbuf, int flags);
extern int (*orig_fstat)(int fd, struct stat *statbuf);
extern int (*orig_fstat64)(int fd, struct stat64 *statbuf);

extern int (*orig_statfs)(const char *path, struct statfs *buf);
extern int (*orig_statfs64)(const char *path, struct statfs64 *buf);
extern int (*orig_fstatfs)(int fd, struct statfs *buf);
extern int (*orig_fstatfs64)(int fd, struct statfs64 *buf);

extern ssize_t (*orig_readlink)(const char *pathname, char *buf, size_t bufsiz);
extern ssize_t (*orig_readlinkat)(int dirfd, const char *pathname, char *buf, size_t bufsiz);
extern FILE *(*orig_popen)(const char *command, const char *type);
extern int (*orig_uname)(struct utsname *buf);
extern int (*orig_sysinfo)(struct sysinfo *info);
extern long (*orig_sysconf)(int name);

void init_vfs_symbols();

inline bool is_vfs_candidate_prefix(const char *p) noexcept {
    if (!p || p[0] != '/') return false;
    while (*p == '/') ++p;
    return (p[0] == 'p' || p[0] == 's' || p[0] == 'v' || p[0] == 'o');
}

inline bool is_cpufreq_relative_candidate(const char *rel) noexcept {
    if (!rel || rel[0] == '/' || rel[0] == '.') return false;
    char c = rel[0];
    return (c == 's' || c == 'c' || c == 'o' || c == 'r' || c == 'a' || c == 't' || c == 'm' || c == 'p');
}

std::string normalize_vfs_path(const char *raw_path);
std::string resolve_dirfd_path_fast(int dirfd, const char *pathname);

} // namespace mirage
