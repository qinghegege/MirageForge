// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792

#include "java/mediadrm_hook.hpp"

#include <sys/types.h>
#include <atomic>
#include <string>

#include "core/config.hpp"
#include "core/logger.hpp"

namespace mirage {
namespace {

std::atomic<bool> g_drm_hooked{false};

using TGetString = jstring (*)(JNIEnv *, jobject, jlong, jstring);
TGetString orig_get_string_property = nullptr;

bool is_hex64_str(const std::string &v) noexcept {
    if (v.size() != 64) return false;
    for (char c : v) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

// Widevine 的 deviceUniqueId 是 64 位十六进制。
// 同一接口还会取 vendor / version / securityLevel 等字符串，
// 只有严格 64 hex 的值才替换，其余原样返回。
jstring hook_get_string_property(JNIEnv *env, jobject thiz, jlong ctx, jstring name) {
    if (!orig_get_string_property) return nullptr;
    jstring out = orig_get_string_property(env, thiz, ctx, name);
    if (!out) return out;
    if (env->ExceptionCheck()) return out;

    auto it = g_cfg.ident.val_map.find("DRM_ID");
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 64) return out;

    const char *c = env->GetStringUTFChars(out, nullptr);
    if (!c) return out;
    std::string current(c);
    env->ReleaseStringUTFChars(out, c);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return out;
    }
    if (!is_hex64_str(current)) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_SKIP", "getStringProperty", "len=" + std::to_string(current.size()));
        }
        return out;
    }

    jstring fake = env->NewStringUTF(it->second.c_str());
    if (env->ExceptionCheck() || !fake) {
        env->ExceptionClear();
        if (fake) env->DeleteLocalRef(fake);
        return out;
    }
    env->DeleteLocalRef(out);
    if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_DRM_ID", "MediaDrm.getStringProperty", it->second);
    }
    return fake;
}

} // namespace

bool needs_mediadrm_hook() noexcept {
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    if (it->second.find("drm_id") == std::string::npos) return false;
    auto v = g_cfg.ident.val_map.find("DRM_ID");
    return v != g_cfg.ident.val_map.end() && v->second.size() == 64;
}

bool install_mediadrm_hook(zygisk::Api *api, JNIEnv *env) {
    // 先说明「为什么装/不装」，否则失败时日志里什么都看不到
    if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        std::string why = "ok";
        if (!g_cfg.ident.enabled) {
            why = "ident_off";
        } else if (!g_cfg.ident.java_hook) {
            why = "hook_off";
        } else {
            auto en = g_cfg.ident.val_map.find("ENABLED");
            if (en == g_cfg.ident.val_map.end()) {
                why = "no_enabled_key";
            } else if (en->second.find("drm_id") == std::string::npos) {
                why = "drm_not_enabled";
            } else {
                auto v = g_cfg.ident.val_map.find("DRM_ID");
                if (v == g_cfg.ident.val_map.end()) {
                    why = "no_drm_value";
                } else if (v->second.size() != 64) {
                    why = "drm_len_" + std::to_string(v->second.size());
                }
            }
        }
        emit_probe("DRM_NEED", "state", why);
    }
    if (!api || !env || !needs_mediadrm_hook()) return false;
    if (g_drm_hooked.load(std::memory_order_acquire)) return true;

    // 主动加载类：hookJniNativeMethods 只对已注册的方法生效
    jclass cls = env->FindClass("android/media/MediaDrm");
    if (env->ExceptionCheck() || !cls) {
        env->ExceptionClear();
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_HOOK", "FindClass", "failed");
        }
        return false;
    }

    JNINativeMethod m = {
        "native_getStringProperty",
        "(JLjava/lang/String;)Ljava/lang/String;",
        reinterpret_cast<void *>(&hook_get_string_property),
    };
    api->hookJniNativeMethods(env, "android/media/MediaDrm", &m, 1);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(cls);
        return false;
    }
    if (m.fnPtr != nullptr && m.fnPtr != reinterpret_cast<void *>(&hook_get_string_property)) {
        orig_get_string_property = reinterpret_cast<TGetString>(m.fnPtr);
        g_drm_hooked.store(true, std::memory_order_release);
    }
    env->DeleteLocalRef(cls);

    if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("DRM_HOOK", "JNI", g_drm_hooked.load() ? "applied" : "not_found");
    }
    return g_drm_hooked.load();
}

} // namespace mirage
