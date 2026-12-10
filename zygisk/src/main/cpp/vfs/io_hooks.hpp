// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/vfs.h>

namespace mirage {

bool synthesize_vfs_node_on_demand(const std::string &norm, std::string *out_content, int *out_dyn_core = nullptr);

int hook_open(const char *pathname, int flags, mode_t mode);
int hook_open64(const char *pathname, int flags, mode_t mode);
int hook_open_2(const char *pathname, int flags);
int hook_openat(int dirfd, const char *pathname, int flags, mode_t mode);
int hook_openat64(int dirfd, const char *pathname, int flags, mode_t mode);
int hook_openat_2(int dirfd, const char *pathname, int flags);
int hook_openat64_2(int dirfd, const char *pathname, int flags);

FILE *hook_fopen(const char *pathname, const char *mode);
FILE *hook_fopen64(const char *pathname, const char *mode);
int hook_fclose(FILE *fp);
int hook_close(int fd);
int hook_android_fdsan_close_with_tag(int fd, uint64_t tag);
off_t hook_lseek(int fd, off_t offset, int whence);
off64_t hook_lseek64(int fd, off64_t offset, int whence);

int hook_access(const char *pathname, int mode);
int hook_faccessat(int dirfd, const char *pathname, int mode, int flags);
int hook_stat(const char *pathname, struct stat *statbuf);
int hook_stat64(const char *pathname, struct stat64 *statbuf);
int hook_lstat(const char *pathname, struct stat *statbuf);
int hook_lstat64(const char *pathname, struct stat64 *statbuf);
int hook_fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags);
int hook_fstatat64(int dirfd, const char *pathname, struct stat64 *statbuf, int flags);
int hook_fstat(int fd, struct stat *statbuf);
int hook_fstat64(int fd, struct stat64 *statbuf);

int hook_statfs(const char *path, struct statfs *buf);
int hook_statfs64(const char *path, struct statfs64 *buf);
int hook_fstatfs(int fd, struct statfs *buf);
int hook_fstatfs64(int fd, struct statfs64 *buf);

ssize_t hook_readlink(const char *pathname, char *buf, size_t bufsiz);
ssize_t hook_readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz);

} // namespace mirage
