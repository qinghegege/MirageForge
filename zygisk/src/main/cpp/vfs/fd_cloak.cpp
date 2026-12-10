// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "vfs/fd_cloak.hpp"

#include <cstdlib>
#include <cstring>

namespace mirage {

FdCloakTracker g_fd_cloak;

void FdCloakTracker::lock() noexcept {
    while (spin_.test_and_set(std::memory_order_acquire)) {}
}

void FdCloakTracker::unlock() noexcept {
    spin_.clear(std::memory_order_release);
}

void FdCloakTracker::register_fd(int fd, const std::string &original_path, size_t content_size, int dyn_core_id) {
    if (fd < 0) return;
    lock();
    bool is_new = (table_.find(fd) == table_.end());
    table_[fd] = CloakedFdEntry{original_path, content_size, dyn_core_id};
    if (fd < kFastBitmapSize) {
        fast_bitmap_[fd].store(true, std::memory_order_release);
    }
    if (is_new) {
        active_count_.fetch_add(1, std::memory_order_release);
    }
    unlock();
}

void FdCloakTracker::unregister_fd(int fd) noexcept {
    if (__builtin_expect(!is_tracked_fast(fd), 1)) return;
    lock();
    auto it = table_.find(fd);
    if (it != table_.end()) {
        table_.erase(it);
        if (fd >= 0 && fd < kFastBitmapSize) {
            fast_bitmap_[fd].store(false, std::memory_order_release);
        }
        active_count_.fetch_sub(1, std::memory_order_release);
    }
    unlock();
}

bool FdCloakTracker::get_dynamic_core_id(int fd, int *out_core_id) noexcept {
    if (__builtin_expect(!is_tracked_fast(fd), 1)) return false;
    lock();
    auto it = table_.find(fd);
    bool ok = (it != table_.end() && it->second.dynamic_core_id >= 0);
    if (ok && out_core_id) *out_core_id = it->second.dynamic_core_id;
    unlock();
    return ok;
}

bool FdCloakTracker::resolve_proc_fd_link(const char *pathname, std::string *out_real_path) {
    if (__builtin_expect(active_count_.load(std::memory_order_relaxed) == 0, 1)) return false;
    if (!pathname) return false;
    const char *fd_seg = std::strstr(pathname, "/fd/");
    if (!fd_seg || std::strncmp(pathname, "/proc/", 6) != 0) return false;

    char *endptr = nullptr;
    long fd_num = std::strtol(fd_seg + 4, &endptr, 10);
    if (endptr == fd_seg + 4 || *endptr != '\0' || fd_num < 0) return false;

    int fd = static_cast<int>(fd_num);
    if (!is_tracked_fast(fd)) return false;

    lock();
    auto it = table_.find(fd);
    bool ok = (it != table_.end());
    if (ok && out_real_path) *out_real_path = it->second.fake_target_path;
    unlock();
    return ok;
}

bool FdCloakTracker::lookup_cloaked_meta(int fd, std::string *out_path, size_t *out_size) {
    lock();
    auto it = table_.find(fd);
    bool ok = (it != table_.end());
    if (ok) {
        if (out_path) *out_path = it->second.fake_target_path;
        if (out_size) *out_size = it->second.content_size;
    }
    unlock();
    return ok;
}

} // namespace mirage
