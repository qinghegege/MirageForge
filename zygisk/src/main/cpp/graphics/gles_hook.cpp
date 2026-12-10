// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "graphics/gles_hook.hpp"

#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <list>
#include <mutex>
#include <string>
#include "core/config.hpp"
#include "core/logger.hpp"
#include "java/jvm_art.hpp"

#ifndef GL_VENDOR
#define GL_VENDOR                   0x1F00
#define GL_RENDERER                 0x1F01
#define GL_VERSION                  0x1F02
#define GL_SHADING_LANGUAGE_VERSION 0x8B8C
#endif

namespace mirage {

const GLubyte *(*orig_glGetString)(GLenum name) = nullptr;
__eglMustCastToProperFunctionPointerType (*orig_eglGetProcAddress)(const char *procname) = nullptr;
std::atomic<bool> g_java_gles_hooked{false};

namespace {

using PFN_jni_static_glGetString   = jstring (*)(JNIEnv *env, jclass clazz, jint name);
using PFN_jni_instance_glGetString = jstring (*)(JNIEnv *env, jobject thiz, jint name);

std::mutex g_gl_ver_cache_mtx;
std::list<std::string> g_gl_ver_cache;

PFN_jni_static_glGetString   orig_jni_GLES10_glGetString = nullptr;
PFN_jni_static_glGetString   orig_jni_GLES20_glGetString = nullptr;
PFN_jni_instance_glGetString orig_jni_GLImpl_glGetString = nullptr;

void ensure_gles_symbols_loaded() {
    auto cur_gl = __atomic_load_n(&orig_glGetString, __ATOMIC_ACQUIRE);
    if (cur_gl == hook_glGetString) {
        __atomic_store_n(&orig_glGetString, nullptr, __ATOMIC_RELEASE);
        cur_gl = nullptr;
    }
    auto cur_egl = __atomic_load_n(&orig_eglGetProcAddress, __ATOMIC_ACQUIRE);
    if (cur_egl == hook_eglGetProcAddress) {
        __atomic_store_n(&orig_eglGetProcAddress, nullptr, __ATOMIC_RELEASE);
        cur_egl = nullptr;
    }
    if (cur_gl && cur_egl) return;

    ErrnoRestorer errno_guard;
    init_raw_dlsym_symbols();

    const void *caller = reinterpret_cast<const void *>(&ensure_gles_symbols_loaded);
    if (!cur_gl) {
        void *gles_h = dlopen("libGLESv2.so", RTLD_NOW | RTLD_NOLOAD);
        void *fn = raw_dlsym_lookup(gles_h ? gles_h : RTLD_DEFAULT, "glGetString", caller);
        auto typed = reinterpret_cast<decltype(orig_glGetString)>(fn);
        if (typed && typed != hook_glGetString) {
            __atomic_store_n(&orig_glGetString, typed, __ATOMIC_RELEASE);
        }
    }
    if (!cur_egl) {
        void *egl_h = dlopen("libEGL.so", RTLD_NOW | RTLD_NOLOAD);
        void *fn = raw_dlsym_lookup(egl_h ? egl_h : RTLD_DEFAULT, "eglGetProcAddress", caller);
        auto typed = reinterpret_cast<decltype(orig_eglGetProcAddress)>(fn);
        if (typed && typed != hook_eglGetProcAddress) {
            __atomic_store_n(&orig_eglGetProcAddress, typed, __ATOMIC_RELEASE);
        }
    }
}

// 安全 GL_VERSION 合成：严格保留宿主机真实 OpenGL ES X.Y 主次版本号，仅替换驱动构建尾缀
const char *synthesize_safe_gl_version_cstr(const char *real_ver) {
    if (g_cfg.gl.gl_version.empty()) return real_ver;
    if (!real_ver || std::strncmp(real_ver, "OpenGL ES ", 10) != 0) {
        return g_cfg.gl.gl_version.c_str();
    }

    unsigned int real_maj = 0, real_min = 0;
    if (std::sscanf(real_ver + 10, "%u.%u", &real_maj, &real_min) != 2) {
        return g_cfg.gl.gl_version.c_str();
    }

    std::string suffix;
    const std::string &tgt = g_cfg.gl.gl_version;
    if (tgt.rfind("OpenGL ES ", 0) == 0) {
        size_t sp = tgt.find(' ', 10);
        if (sp != std::string::npos) {
            while (sp < tgt.size() && tgt[sp] == ' ') ++sp;
            if (sp < tgt.size()) suffix = tgt.substr(sp);
        }
    } else {
        suffix = tgt;
    }

    char head[32];
    std::snprintf(head, sizeof(head), "OpenGL ES %u.%u", real_maj, real_min);
    std::string combined = suffix.empty() ? std::string(head) : (std::string(head) + " " + suffix);

    std::lock_guard<std::mutex> lock(g_gl_ver_cache_mtx);
    for (const auto &item : g_gl_ver_cache) {
        if (item == combined) return item.c_str();
    }
    g_gl_ver_cache.push_back(std::move(combined));
    return g_gl_ver_cache.back().c_str();
}

const char *resolve_spoofed_gl_string(GLenum name, const char *real_str, const char *probe_tag) {
    if (!g_cfg.gl.enabled || !real_str) return real_str;

    switch (name) {
        case GL_VENDOR:
            if (!g_cfg.gl.gl_vendor.empty()) {
                ScopedHookGuard guard;
                if (guard) emit_probe(probe_tag, "GL_VENDOR", g_cfg.gl.gl_vendor);
                return g_cfg.gl.gl_vendor.c_str();
            }
            break;
        case GL_RENDERER:
            if (!g_cfg.gl.gl_renderer.empty()) {
                ScopedHookGuard guard;
                if (guard) emit_probe(probe_tag, "GL_RENDERER", g_cfg.gl.gl_renderer);
                return g_cfg.gl.gl_renderer.c_str();
            }
            break;
        case GL_VERSION:
            if (!g_cfg.gl.gl_version.empty()) {
                const char *safe_v = synthesize_safe_gl_version_cstr(real_str);
                ScopedHookGuard guard;
                if (guard && safe_v) emit_probe(probe_tag, "GL_VERSION", safe_v);
                return safe_v;
            }
            break;
        case GL_SHADING_LANGUAGE_VERSION:
            // 仅在 FULL 模式且用户显式配置了 GLSL 版本时覆写，默认保持宿主机真实值
            if (g_cfg.gl.gpu_mode == GpuSpoofMode::FULL && !g_cfg.gl.gl_glsl_version.empty()) {
                return g_cfg.gl.gl_glsl_version.c_str();
            }
            break;
        default:
            break;
    }
    return real_str;
}

jstring apply_jni_gl_string_spoof(JNIEnv *env, jint name, jstring real_jstr) {
    if (!env || !real_jstr || !g_cfg.gl.enabled || !g_cfg.gl.has_any_gles()) return real_jstr;
    if (name != static_cast<jint>(GL_VENDOR) &&
        name != static_cast<jint>(GL_RENDERER) &&
        name != static_cast<jint>(GL_VERSION) &&
        name != static_cast<jint>(GL_SHADING_LANGUAGE_VERSION)) {
        return real_jstr;
    }

    const char *real_c = env->GetStringUTFChars(real_jstr, nullptr);
    if (!real_c) return real_jstr;

    const char *spoofed = resolve_spoofed_gl_string(static_cast<GLenum>(name), real_c, "GLES_JNI");
    bool changed = (spoofed != nullptr && spoofed != real_c);
    env->ReleaseStringUTFChars(real_jstr, real_c);

    if (!changed) return real_jstr;

    jstring out = env->NewStringUTF(spoofed);
    if (env->ExceptionCheck() || !out) {
        env->ExceptionClear();
        return real_jstr;
    }
    env->DeleteLocalRef(real_jstr);
    return out;
}

jstring hook_jni_GLES10_glGetString(JNIEnv *env, jclass clazz, jint name) {
    if (!orig_jni_GLES10_glGetString) return nullptr;
    jstring real_jstr = orig_jni_GLES10_glGetString(env, clazz, name);
    return apply_jni_gl_string_spoof(env, name, real_jstr);
}

jstring hook_jni_GLES20_glGetString(JNIEnv *env, jclass clazz, jint name) {
    if (!orig_jni_GLES20_glGetString) return nullptr;
    jstring real_jstr = orig_jni_GLES20_glGetString(env, clazz, name);
    return apply_jni_gl_string_spoof(env, name, real_jstr);
}

jstring hook_jni_GLImpl_glGetString(JNIEnv *env, jobject thiz, jint name) {
    if (!orig_jni_GLImpl_glGetString) return nullptr;
    jstring real_jstr = orig_jni_GLImpl_glGetString(env, thiz, name);
    return apply_jni_gl_string_spoof(env, name, real_jstr);
}

} // namespace

void init_gles_symbols() {
    init_raw_dlsym_symbols();
    if (g_cfg.gl.enabled && g_cfg.gl.has_any_gles()) {
        ensure_gles_symbols_loaded();
    }
}

const GLubyte *hook_glGetString(GLenum name) {
    ensure_gles_symbols_loaded();
    auto fn = __atomic_load_n(&orig_glGetString, __ATOMIC_ACQUIRE);
    const GLubyte *real_raw = fn ? fn(name) : nullptr;
    if (!g_cfg.gl.enabled || !g_cfg.gl.has_any_gles() || !real_raw) {
        return real_raw;
    }

    try_lazy_spoof_display_modes();
    const char *spoofed = resolve_spoofed_gl_string(name, reinterpret_cast<const char *>(real_raw), "GLES");
    return reinterpret_cast<const GLubyte *>(spoofed);
}

__eglMustCastToProperFunctionPointerType hook_eglGetProcAddress(const char *procname) {
    ensure_gles_symbols_loaded();
    if (g_cfg.gl.enabled) {
        try_lazy_spoof_display_modes();
    }
    auto fn = __atomic_load_n(&orig_eglGetProcAddress, __ATOMIC_ACQUIRE);
    __eglMustCastToProperFunctionPointerType real_fn = fn ? fn(procname) : nullptr;
    if (procname && g_cfg.gl.enabled && g_cfg.gl.has_any_gles() &&
        std::strcmp(procname, "glGetString") == 0) {
        auto typed = reinterpret_cast<decltype(orig_glGetString)>(real_fn);
        if (typed && typed != hook_glGetString) {
            __atomic_store_n(&orig_glGetString, typed, __ATOMIC_RELEASE);
        }
        return reinterpret_cast<__eglMustCastToProperFunctionPointerType>(hook_glGetString);
    }
    return real_fn;
}

bool install_java_gles_hooks(zygisk::Api *api, JNIEnv *env) {
    if (!api || !env || !g_cfg.gl.enabled || !g_cfg.gl.has_any_gles()) return false;
    if (g_java_gles_hooked.load(std::memory_order_acquire)) return true;

    int hooked_cnt = 0;

    auto try_hook = [&](const char *cls_name, void *hook_fn, auto *orig_slot) {
        JNINativeMethod m = {
            "glGetString",
            "(I)Ljava/lang/String;",
            hook_fn,
        };
        api->hookJniNativeMethods(env, cls_name, &m, 1);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            return;
        }
        if (m.fnPtr != nullptr && m.fnPtr != hook_fn) {
            *orig_slot = reinterpret_cast<decltype(*orig_slot)>(m.fnPtr);
            ++hooked_cnt;
        }
    };

    try_hook("android/opengl/GLES10", reinterpret_cast<void *>(&hook_jni_GLES10_glGetString), &orig_jni_GLES10_glGetString);
    try_hook("android/opengl/GLES20", reinterpret_cast<void *>(&hook_jni_GLES20_glGetString), &orig_jni_GLES20_glGetString);
    try_hook("com/google/android/gles_jni/GLImpl", reinterpret_cast<void *>(&hook_jni_GLImpl_glGetString), &orig_jni_GLImpl_glGetString);

    if (hooked_cnt > 0) {
        g_java_gles_hooked.store(true, std::memory_order_release);
        emit_probe("GLES_JNI", "hookJniNativeMethods", "hooked=" + std::to_string(hooked_cnt));
        return true;
    }
    return false;
}

} // namespace mirage
