// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "prop/bionic_prop.hpp"

#include <cstddef>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unordered_map>
#include <unordered_set>
#include "core/config.hpp"
#include "core/logger.hpp"
#include "prop/cow_prop.hpp"

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif

namespace mirage {

const prop_info *(*orig_system_property_find)(const char *name) = nullptr;
void (*orig_system_property_read_callback)(const prop_info *pi, T_PropCallback callback, void *cookie) = nullptr;
int (*orig_system_property_read)(const prop_info *pi, char *name, char *value) = nullptr;
int (*orig_system_property_get)(const char *name, char *value) = nullptr;
int (*orig_system_property_foreach)(T_ForeachCallback propfn, void *cookie) = nullptr;
const prop_info *(*orig_system_property_find_nth)(unsigned n) = nullptr;

namespace {

struct alignas(4) BionicPropInfoCompat {
    uint32_t serial;              // 偏移 0..3
    char value[PROP_VALUE_MAX];   // 偏移 4..95 (PROP_VALUE_MAX == 92)
    char name[1];                 // 偏移 96..N
};

class ReadOnlyMmapPropArena {
public:
    static constexpr size_t kArenaSize = 65536;

    void ensure_mapped() {
        if (arena_base_) return;
        void *mem = mmap(nullptr, kArenaSize, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem != MAP_FAILED) {
            arena_base_ = static_cast<uint8_t *>(mem);
            arena_offset_ = 0;
            prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, arena_base_, kArenaSize, "SystemProperties");
        }
    }

    void insert_before_freeze(const std::string &name, const std::string &val) {
        ensure_mapped();
        if (!arena_base_ || by_name_.find(name) != by_name_.end()) return;

        size_t alloc_sz = (offsetof(BionicPropInfoCompat, name) + name.size() + 1 + 7) & ~static_cast<size_t>(7);
        if (arena_offset_ + alloc_sz > kArenaSize) return;

        auto *pi = reinterpret_cast<BionicPropInfoCompat *>(arena_base_ + arena_offset_);
        arena_offset_ += alloc_sz;

        __atomic_store_n(&pi->serial, 0x02000000u, __ATOMIC_RELAXED);
        std::strncpy(pi->value, val.c_str(), PROP_VALUE_MAX - 1);
        pi->value[PROP_VALUE_MAX - 1] = '\0';
        std::memcpy(pi->name, name.data(), name.size());
        pi->name[name.size()] = '\0';

        by_name_.emplace(name, pi);
        by_ptr_.emplace(pi, val);
    }

    void seal_readonly() {
        if (arena_base_) {
            mprotect(arena_base_, kArenaSize, PROT_READ);
        }
    }

    const prop_info *find_lockfree(const char *name, const std::string **out_val = nullptr) const noexcept {
        if (!name || !arena_base_) return nullptr;
        auto it = by_name_.find(name);
        if (it == by_name_.end()) return nullptr;
        if (out_val) {
            auto v_it = by_ptr_.find(it->second);
            if (v_it != by_ptr_.end()) *out_val = &v_it->second;
        }
        return reinterpret_cast<const prop_info *>(it->second);
    }

    bool is_synthetic_lockfree(const prop_info *pi, const char **out_name, const std::string **out_val) const noexcept {
        if (!pi || !arena_base_) return false;
        const auto *ptr = reinterpret_cast<const uint8_t *>(pi);
        if (__builtin_expect(ptr < arena_base_ || ptr >= arena_base_ + arena_offset_, 1)) {
            return false;
        }
        auto *compat = reinterpret_cast<BionicPropInfoCompat *>(const_cast<prop_info *>(pi));
        if (out_name) *out_name = compat->name;
        if (out_val) {
            auto it = by_ptr_.find(compat);
            if (it != by_ptr_.end()) *out_val = &it->second;
        }
        return true;
    }

private:
    uint8_t *arena_base_ = nullptr;
    size_t arena_offset_ = 0;
    std::unordered_map<std::string, BionicPropInfoCompat *> by_name_;
    std::unordered_map<BionicPropInfoCompat *, std::string> by_ptr_;
};

ReadOnlyMmapPropArena g_prop_arena;

const char *active_native_prop_probe_domain() noexcept {
    return (g_cfg.build.effective_prop_mode == PropSpoofMode::MOUNT_NS) ? "MOUNT_NS_PROP" : "COW_PROP";
}

bool is_interesting_unmapped_prop(const char *name) noexcept {
    if (!name) return false;
    return std::strncmp(name, "ro.", 3) == 0 ||
           std::strncmp(name, "persist.", 8) == 0 ||
           std::strncmp(name, "sys.", 4) == 0 ||
           std::strncmp(name, "gsm.", 4) == 0 ||
           std::strncmp(name, "ril.", 4) == 0 ||
           std::strncmp(name, "dalvik.vm.", 10) == 0;
}

bool is_hook_override_mode() noexcept {
    return (g_cfg.build.enabled || g_cfg.ident.enabled) &&
           (g_cfg.build.effective_prop_mode == PropSpoofMode::HOOK);
}

struct ReadCbCtx {
    void *user_cookie;
    T_PropCallback user_cb;
};

void internal_read_cb_bridge(void *cookie, const char *name, const char *value, uint32_t serial) {
    auto *ctx = static_cast<ReadCbCtx *>(cookie);
    if (!ctx || !ctx->user_cb) return;

    if (name) {
        if (is_native_prop_patched(name)) {
            if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                ScopedHookGuard guard;
                if (guard) emit_probe(active_native_prop_probe_domain(), name, value ? value : "");
            }
            ctx->user_cb(ctx->user_cookie, name, value, serial);
            return;
        }
        if (is_hook_override_mode()) {
            auto it = g_cfg.build.prop_map.find(name);
            if (it != g_cfg.build.prop_map.end()) {
                if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                    ScopedHookGuard guard;
                    if (guard) emit_probe("PROP_CB", name, it->second);
                }
                ctx->user_cb(ctx->user_cookie, name, it->second.c_str(), serial & ~1u);
                return;
            }
        }
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            ScopedHookGuard guard;
            if (guard && is_interesting_unmapped_prop(name)) {
                emit_probe("PROP_UNMAPPED", name, value ? value : "");
            }
        }
    }
    ctx->user_cb(ctx->user_cookie, name, value, serial);
}

struct ForeachBridgeCtx {
    T_ForeachCallback user_fn;
    void *user_cookie;
    std::unordered_set<std::string> seen_keys;
};

void internal_foreach_cb(const prop_info *pi, void *cookie) {
    auto *ctx = static_cast<ForeachBridgeCtx *>(cookie);
    if (!ctx || !ctx->user_fn || !pi) return;

    if (is_hook_override_mode() && orig_system_property_read_callback) {
        std::string key;
        auto key_extractor = [](void *c, const char *name, const char *, uint32_t) {
            if (name) *static_cast<std::string *>(c) = name;
        };
        orig_system_property_read_callback(pi, key_extractor, &key);
        if (!key.empty()) {
            ctx->seen_keys.insert(key);
            if (!is_native_prop_patched(key.c_str())) {
                if (const prop_info *syn = g_prop_arena.find_lockfree(key.c_str())) {
                    ctx->user_fn(syn, ctx->user_cookie);
                    return;
                }
            }
        }
    }
    ctx->user_fn(pi, ctx->user_cookie);
}

} // namespace

void init_bionic_prop_symbols() {
    if (orig_system_property_find) return;
    ErrnoRestorer errno_guard;
    orig_system_property_find = reinterpret_cast<decltype(orig_system_property_find)>(dlsym(RTLD_DEFAULT, "__system_property_find"));
    orig_system_property_read_callback = reinterpret_cast<decltype(orig_system_property_read_callback)>(dlsym(RTLD_DEFAULT, "__system_property_read_callback"));
    orig_system_property_read = reinterpret_cast<decltype(orig_system_property_read)>(dlsym(RTLD_DEFAULT, "__system_property_read"));
    orig_system_property_get = reinterpret_cast<decltype(orig_system_property_get)>(dlsym(RTLD_DEFAULT, "__system_property_get"));
    orig_system_property_foreach = reinterpret_cast<decltype(orig_system_property_foreach)>(dlsym(RTLD_DEFAULT, "__system_property_foreach"));
    orig_system_property_find_nth = reinterpret_cast<decltype(orig_system_property_find_nth)>(dlsym(RTLD_DEFAULT, "__system_property_find_nth"));
}

bool needs_prop_plt_hooks() noexcept {
    if (g_cfg.probe.enabled) return true;
    return (g_cfg.build.enabled || g_cfg.ident.enabled) &&
           (g_cfg.build.effective_prop_mode == PropSpoofMode::HOOK) &&
           !g_cfg.build.prop_map.empty();
}

void prepare_bionic_prop_map_defaults() {
    // 标识符层同样需要走默认值补全与 SDK 过滤（其属性行已并入 prop_map）
    if (!g_cfg.build.enabled && !g_cfg.ident.enabled) return;

    if (g_cfg.gl.max_refresh_rate >= 90) {
        std::string fps_s = std::to_string(g_cfg.gl.max_refresh_rate);
        auto set_if_absent = [&](const char *k) {
            if (g_cfg.build.prop_map.find(k) == g_cfg.build.prop_map.end()) {
                g_cfg.build.prop_map[k] = fps_s;
            }
        };
        set_if_absent("ro.vendor.display.default_fps");
        set_if_absent("persist.vendor.dfps.level");
        set_if_absent("persist.sys.peak_refresh_rate");
        set_if_absent("persist.sys.min_refresh_rate");
    }

    if (!g_cfg.build.force_spoof_sdk) {
        for (auto it = g_cfg.build.prop_map.begin(); it != g_cfg.build.prop_map.end(); ) {
            const std::string &k = it->first;
            if (k.find("build.version.sdk") != std::string::npos ||
                k.find("build.version.release") != std::string::npos ||
                k.find("first_api_level") != std::string::npos ||
                k.find("preview_sdk") != std::string::npos ||
                k.find("version.codename") != std::string::npos) {
                it = g_cfg.build.prop_map.erase(it);
            } else {
                ++it;
            }
        }
    }
}

void freeze_bionic_prop_arena() {
    if ((!g_cfg.build.enabled && !g_cfg.ident.enabled) ||
        g_cfg.build.effective_prop_mode != PropSpoofMode::HOOK ||
        g_cfg.build.prop_map.empty()) {
        return;
    }
    for (const auto &kv : g_cfg.build.prop_map) {
        if (is_native_prop_patched(kv.first.c_str())) continue;
        g_prop_arena.insert_before_freeze(kv.first, kv.second);
    }
    g_prop_arena.seal_readonly();
}

const prop_info *hook_system_property_find(const char *name) {
    if (name) {
        if (is_native_prop_patched(name)) {
            const prop_info *real_pi = orig_system_property_find ? orig_system_property_find(name) : nullptr;
            if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                ScopedHookGuard guard;
                if (guard && real_pi && orig_system_property_read_callback) {
                    std::string live_val;
                    auto reader = [](void *c, const char *, const char *v, uint32_t) {
                        if (v) *static_cast<std::string *>(c) = v;
                    };
                    orig_system_property_read_callback(real_pi, reader, &live_val);
                    emit_probe(active_native_prop_probe_domain(), name, live_val);
                }
            }
            return real_pi;
        }
        if (is_hook_override_mode()) {
            const std::string *syn_val = nullptr;
            if (const prop_info *syn = g_prop_arena.find_lockfree(name, &syn_val)) {
                if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                    ScopedHookGuard guard;
                    if (guard && syn_val) emit_probe("PROP_FIND", name, *syn_val);
                }
                return syn;
            }
        }
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            ScopedHookGuard guard;
            if (guard && is_interesting_unmapped_prop(name)) {
                emit_probe("PROP_UNMAPPED", name, "<find>");
            }
        }
    }
    return orig_system_property_find ? orig_system_property_find(name) : nullptr;
}

void hook_system_property_read_callback(const prop_info *pi, T_PropCallback callback, void *cookie) {
    if (!pi || !callback) return;

    if (is_hook_override_mode()) {
        const char *syn_name = nullptr;
        const std::string *syn_val = nullptr;
        if (g_prop_arena.is_synthetic_lockfree(pi, &syn_name, &syn_val) && syn_name && syn_val) {
            if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                ScopedHookGuard guard;
                if (guard) emit_probe("PROP_CB", syn_name, *syn_val);
            }
            callback(cookie, syn_name, syn_val->c_str(), 0x02000000u);
            return;
        }
    }

    if (orig_system_property_read_callback) {
        ReadCbCtx bridge{cookie, callback};
        orig_system_property_read_callback(pi, internal_read_cb_bridge, &bridge);
    }
}

int hook_system_property_read(const prop_info *pi, char *name, char *value) {
    if (!pi) return 0;

    if (is_hook_override_mode()) {
        const char *syn_name = nullptr;
        const std::string *syn_val = nullptr;
        if (g_prop_arena.is_synthetic_lockfree(pi, &syn_name, &syn_val) && syn_name && syn_val) {
            if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                ScopedHookGuard guard;
                if (guard) emit_probe("PROP_READ", syn_name, *syn_val);
            }
            if (name) {
                std::strncpy(name, syn_name, PROP_NAME_MAX - 1);
                name[PROP_NAME_MAX - 1] = '\0';
            }
            if (value) {
                std::strncpy(value, syn_val->c_str(), PROP_VALUE_MAX - 1);
                value[PROP_VALUE_MAX - 1] = '\0';
                return static_cast<int>(std::strlen(value));
            }
            return 0;
        }
    }

    if (!orig_system_property_read) return 0;
    int ret = orig_system_property_read(pi, name, value);
    if (name && value && is_hook_override_mode() && !is_native_prop_patched(name)) {
        auto it = g_cfg.build.prop_map.find(name);
        if (it != g_cfg.build.prop_map.end()) {
            if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                ScopedHookGuard guard;
                if (guard) emit_probe("PROP_READ", name, it->second);
            }
            std::strncpy(value, it->second.c_str(), PROP_VALUE_MAX - 1);
            value[PROP_VALUE_MAX - 1] = '\0';
            return static_cast<int>(std::strlen(value));
        }
    }
    return ret;
}

int hook_system_property_get(const char *name, char *value) {
    if (name && value) {
        if (is_native_prop_patched(name)) {
            int native_len = orig_system_property_get ? orig_system_property_get(name, value) : 0;
            if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                ScopedHookGuard guard;
                if (guard) emit_probe(active_native_prop_probe_domain(), name, native_len > 0 ? value : "<empty>");
            }
            return native_len;
        }
        if (is_hook_override_mode()) {
            auto it = g_cfg.build.prop_map.find(name);
            if (it != g_cfg.build.prop_map.end()) {
                if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                    ScopedHookGuard guard;
                    if (guard) emit_probe("PROP_GET", name, it->second);
                }
                std::strncpy(value, it->second.c_str(), PROP_VALUE_MAX - 1);
                value[PROP_VALUE_MAX - 1] = '\0';
                return static_cast<int>(std::strlen(value));
            }
        }
        int real_len = orig_system_property_get ? orig_system_property_get(name, value) : 0;
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            ScopedHookGuard guard;
            if (guard && is_interesting_unmapped_prop(name)) {
                emit_probe("PROP_UNMAPPED", name, real_len > 0 ? value : "<empty>");
            }
        }
        return real_len;
    }
    return orig_system_property_get ? orig_system_property_get(name, value) : 0;
}

int hook_system_property_foreach(T_ForeachCallback propfn, void *cookie) {
    if (!propfn) return -1;
    if (!is_hook_override_mode() || !orig_system_property_foreach) {
        return orig_system_property_foreach ? orig_system_property_foreach(propfn, cookie) : -1;
    }

    ForeachBridgeCtx bridge{propfn, cookie, {}};
    int res = orig_system_property_foreach(internal_foreach_cb, &bridge);

    for (const auto &kv : g_cfg.build.prop_map) {
        if (bridge.seen_keys.find(kv.first) == bridge.seen_keys.end()) {
            if (const prop_info *syn = g_prop_arena.find_lockfree(kv.first.c_str())) {
                propfn(syn, cookie);
            }
        }
    }
    if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        ScopedHookGuard guard;
        if (guard) emit_probe("PROP_FOREACH", "all_properties", std::to_string(g_cfg.build.prop_map.size()));
    }
    return res;
}

const prop_info *hook_system_property_find_nth(unsigned n) {
    const prop_info *real_pi = orig_system_property_find_nth ? orig_system_property_find_nth(n) : nullptr;
    if (real_pi && is_hook_override_mode() && orig_system_property_read_callback) {
        std::string key;
        auto key_extractor = [](void *c, const char *name, const char *, uint32_t) {
            if (name) *static_cast<std::string *>(c) = name;
        };
        orig_system_property_read_callback(real_pi, key_extractor, &key);
        if (!key.empty() && !is_native_prop_patched(key.c_str())) {
            if (const prop_info *syn = g_prop_arena.find_lockfree(key.c_str())) {
                return syn;
            }
        }
    }
    return real_pi;
}

} // namespace mirage
