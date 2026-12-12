// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792

#include "java/mediadrm_hook.hpp"

#include <pthread.h>
#include <sys/types.h>
#include <unistd.h>
#include <atomic>
#include <cstring>
#include <string>

#include "core/config.hpp"
#include "core/logger.hpp"

namespace mirage {
namespace {

JavaVM *g_vm = nullptr;
std::atomic<bool> g_drm_requested{false};
std::atomic<bool> g_drm_hooked{false};

using TGetByteArray = jbyteArray (*)(JNIEnv *, jobject, jlong, jstring);
TGetByteArray orig_get_property_byte_array = nullptr;

bool hex_to_bytes(const std::string &hex, uint8_t *out, size_t out_len) {
    if (hex.size() != out_len * 2) return false;
    for (size_t i = 0; i < out_len; ++i) {
        int hi = 0, lo = 0;
        for (int k = 0; k < 2; ++k) {
            char c = hex[i * 2 + k];
            int v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return false;
            if (k == 0) hi = v; else lo = v;
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// 两个候选形态都要支持：不同 Android 版本对外的 JNI 注册名不同。
//   A: getPropertyByteArray(String)            3 参数（DoppId 在 Android 17 上用这个）
//   B: native_getPropertyByteArray(long, String) 4 参数（旧版 AOSP 声明）
using TGetBA3 = jbyteArray (*)(JNIEnv *, jobject, jstring);
TGetBA3 orig_get_ba3 = nullptr;

jbyteArray replace_if_device_id(JNIEnv *env, jbyteArray out, jstring name) {
    if (!out || env->ExceptionCheck()) return out;
    auto it = g_cfg.ident.val_map.find("DRM_ID");
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 64) return out;

    const char *prop = env->GetStringUTFChars(name, nullptr);
    bool is_target = prop && std::strcmp(prop, "deviceUniqueId") == 0;
    if (prop) env->ReleaseStringUTFChars(name, prop);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return out; }
    if (!is_target) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) emit_probe("DRM_SKIP", "property", "other");
        return out;
    }
    jsize len = env->GetArrayLength(out);
    if (len != 32) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) emit_probe("DRM_SKIP", "length", std::to_string(len));
        return out;
    }
    uint8_t fake[32];
    if (!hex_to_bytes(it->second, fake, sizeof(fake))) return out;

    jbyteArray repl = env->NewByteArray(32);
    if (env->ExceptionCheck() || !repl) {
        env->ExceptionClear();
        if (repl) env->DeleteLocalRef(repl);
        return out;
    }
    env->SetByteArrayRegion(repl, 0, 32, reinterpret_cast<const jbyte *>(fake));
    env->DeleteLocalRef(out);
    if (env->ExceptionCheck()) { env->ExceptionClear(); env->DeleteLocalRef(repl); return nullptr; }
    if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_DRM_ID", "getPropertyByteArray", it->second);
    }
    return repl;
}

jbyteArray hook_get_ba3(JNIEnv *env, jobject self, jstring name) {
    if (!orig_get_ba3) return nullptr;
    jbyteArray out = orig_get_ba3(env, self, name);
    return replace_if_device_id(env, out, name);
}

// Widevine 的 deviceUniqueId 通过 getPropertyByteArray 取，值是 32 字节。
// 只替换这一个属性：先看属性名，再看长度，两道都对上才动手。
jbyteArray hook_get_property_byte_array(JNIEnv *env, jobject thiz, jlong ctx, jstring name) {
    if (!orig_get_property_byte_array) return nullptr;
    jbyteArray out = orig_get_property_byte_array(env, thiz, ctx, name);
    if (!out || env->ExceptionCheck()) return out;

    auto it = g_cfg.ident.val_map.find("DRM_ID");
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 64) return out;

    const char *prop = env->GetStringUTFChars(name, nullptr);
    bool is_target = prop && std::strcmp(prop, "deviceUniqueId") == 0;
    if (prop) env->ReleaseStringUTFChars(name, prop);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return out;
    }
    if (!is_target) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_SKIP", "property", "not_deviceUniqueId");
        }
        return out;
    }

    jsize len = env->GetArrayLength(out);
    if (len != 32) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_SKIP", "length", std::to_string(len));
        }
        return out;
    }

    uint8_t fake[32];
    if (!hex_to_bytes(it->second, fake, sizeof(fake))) return out;

    jbyteArray repl = env->NewByteArray(32);
    if (env->ExceptionCheck() || !repl) {
        env->ExceptionClear();
        if (repl) env->DeleteLocalRef(repl);
        return out;
    }
    env->SetByteArrayRegion(repl, 0, 32, reinterpret_cast<const jbyte *>(fake));
    env->DeleteLocalRef(out);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(repl);
        return nullptr;
    }
    if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_DRM_ID", "MediaDrm.getPropertyByteArray", it->second);
    }
    return repl;
}

struct DelayedArg {
    zygisk::Api *api;
};

void *delayed_install(void *raw) {
    auto *arg = static_cast<DelayedArg *>(raw);
    zygisk::Api *api = arg->api;
    delete arg;

    // 等应用把 Application.onCreate 走完再碰 MediaDrm，
    // 否则会触发 DRM 服务初始化，把应用打崩。
    for (int attempt = 0; attempt < 6 && !g_drm_hooked.load(std::memory_order_acquire); ++attempt) {
        usleep(500 * 1000);

        if (!g_vm) continue;
        JNIEnv *env = nullptr;
        bool attached = (g_vm->AttachCurrentThread(&env, nullptr) == JNI_OK && env);
        if (!env) continue;

        jclass cls = env->FindClass("android/media/MediaDrm");
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            cls = nullptr;
        }
        if (!cls) {
            // 后台线程的 FindClass 走的是 bootstrap classloader，
            // 系统类有时解析不到；退回用应用自己的 ClassLoader 再试一次。
            jclass at = env->FindClass("android/app/ActivityThread");
            if (!env->ExceptionCheck() && at) {
                jmethodID cur = env->GetStaticMethodID(
                    at, "currentApplication", "()Landroid/app/Application;");
                jobject app = cur ? env->CallStaticObjectMethod(at, cur) : nullptr;
                if (env->ExceptionCheck()) env->ExceptionClear();
                if (app) {
                    jclass ctx = env->FindClass("android/content/Context");
                    jmethodID gcl = ctx ? env->GetMethodID(
                        ctx, "getClassLoader", "()Ljava/lang/ClassLoader;") : nullptr;
                    jobject cl = gcl ? env->CallObjectMethod(app, gcl) : nullptr;
                    if (env->ExceptionCheck()) env->ExceptionClear();
                    if (cl) {
                        jclass clc = env->FindClass("java/lang/ClassLoader");
                        jmethodID load = clc ? env->GetMethodID(
                            clc, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;") : nullptr;
                        jstring nm = env->NewStringUTF("android.media.MediaDrm");
                        if (load && nm) {
                            cls = static_cast<jclass>(env->CallObjectMethod(cl, load, nm));
                            if (env->ExceptionCheck()) { env->ExceptionClear(); cls = nullptr; }
                        }
                        if (nm) env->DeleteLocalRef(nm);
                        env->DeleteLocalRef(cl);
                    }
                    env->DeleteLocalRef(app);
                }
                env->DeleteLocalRef(at);
            } else if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
        }
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_FIND", "MediaDrm", cls ? "ok" : "fail");
        }
        if (!cls) continue;

        // 精确探测：这两个名字到底存不存在，不受枚举数量上限影响。
        // 存在的那个才可能被 hookJniNativeMethods 接管。
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            jmethodID p3 = env->GetMethodID(cls, "getPropertyByteArray",
                                            "(Ljava/lang/String;)[B");
            if (env->ExceptionCheck()) env->ExceptionClear();
            jmethodID p4 = env->GetMethodID(cls, "native_getPropertyByteArray",
                                            "(JLjava/lang/String;)[B");
            if (env->ExceptionCheck()) env->ExceptionClear();
            jmethodID p_ba = env->GetMethodID(cls, "getPropertyByteArray",
                                              "(Ljava/lang/String;)[B");
            if (env->ExceptionCheck()) env->ExceptionClear();
            emit_probe("DRM_PROBE", "getPropertyByteArray",
                       p3 ? "exists" : "absent");
            emit_probe("DRM_PROBE", "native_getPropertyByteArray",
                       p4 ? "exists" : "absent");
            emit_probe("DRM_PROBE", "sanity_methodID",
                       p_ba ? "exists" : "absent");
        }

        // 先把类里真实的 native 方法名列出来：方法名/签名对不上时
        // hookJniNativeMethods 会把入参原样退回（表现为 same_ptr），
        // 只有看到真名字才能确定该 hook 哪个。
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            jclass class_cls = env->FindClass("java/lang/Class");
            jmethodID get_declared = class_cls ? env->GetMethodID(
                class_cls, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;") : nullptr;
            jobjectArray arr = get_declared
                ? static_cast<jobjectArray>(env->CallObjectMethod(cls, get_declared)) : nullptr;
            if (env->ExceptionCheck()) { env->ExceptionClear(); arr = nullptr; }
            if (arr) {
                jclass method_cls = env->FindClass("java/lang/reflect/Method");
                jmethodID get_name = method_cls ? env->GetMethodID(
                    method_cls, "getName", "()Ljava/lang/String;") : nullptr;
                jmethodID is_native = method_cls ? env->GetMethodID(
                    method_cls, "getModifiers", "()I") : nullptr;
                jsize n = env->GetArrayLength(arr);
                int shown = 0;
                for (jsize i = 0; i < n && shown < 64; ++i) {
                    jobject mth = env->GetObjectArrayElement(arr, i);
                    if (!mth) continue;
                    jstring nm = get_name ? static_cast<jstring>(
                        env->CallObjectMethod(mth, get_name)) : nullptr;
                    if (nm && !env->ExceptionCheck()) {
                        const char *c = env->GetStringUTFChars(nm, nullptr);
                        if (c) {
                            // 只报告 native 方法：0x0100 = Modifier.NATIVE
                            jint mod = is_native ? env->CallIntMethod(mth, is_native) : 0;
                            if (env->ExceptionCheck()) env->ExceptionClear();
                            if (mod & 0x0100) {
                                emit_probe("DRM_METHODS", c, "native");
                                ++shown;
                            }
                            env->ReleaseStringUTFChars(nm, c);
                        }
                        env->DeleteLocalRef(nm);
                    } else if (env->ExceptionCheck()) {
                        env->ExceptionClear();
                    }
                    env->DeleteLocalRef(mth);
                }
                env->DeleteLocalRef(arr);
                if (method_cls) env->DeleteLocalRef(method_cls);
            }
            if (class_cls) env->DeleteLocalRef(class_cls);
        }

        // 候选 A：3 参数形态（getPropertyByteArray(String)）
        JNINativeMethod m3 = {
            const_cast<char *>("getPropertyByteArray"),
            const_cast<char *>("(Ljava/lang/String;)[B"),
            reinterpret_cast<void *>(&hook_get_ba3),
        };
        api->hookJniNativeMethods(env, "android/media/MediaDrm", &m3, 1);
        if (env->ExceptionCheck()) env->ExceptionClear();
        const bool ok3 = (m3.fnPtr != nullptr &&
                          m3.fnPtr != reinterpret_cast<void *>(&hook_get_ba3));
        if (ok3) orig_get_ba3 = reinterpret_cast<TGetBA3>(m3.fnPtr);

        // 候选 B：4 参数形态（native_getPropertyByteArray(long, String)）
        JNINativeMethod m4 = {
            const_cast<char *>("native_getPropertyByteArray"),
            const_cast<char *>("(JLjava/lang/String;)[B"),
            reinterpret_cast<void *>(&hook_get_property_byte_array),
        };
        api->hookJniNativeMethods(env, "android/media/MediaDrm", &m4, 1);
        if (env->ExceptionCheck()) env->ExceptionClear();
        const bool ok4 = (m4.fnPtr != nullptr &&
                          m4.fnPtr != reinterpret_cast<void *>(&hook_get_property_byte_array));
        if (ok4) orig_get_property_byte_array = reinterpret_cast<TGetByteArray>(m4.fnPtr);

        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_REG", "three_arg", ok3 ? "ok" : "no");
            emit_probe("DRM_REG", "four_arg", ok4 ? "ok" : "no");
        }
        if (ok3 || ok4) g_drm_hooked.store(true, std::memory_order_release);

        env->DeleteLocalRef(cls);

        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_HOOK", "delayed",
                       g_drm_hooked.load() ? "applied" : "retry");
        }
        if (attached) g_vm->DetachCurrentThread();
    }
    (void)api;
    return nullptr;
}

} // namespace

bool needs_mediadrm_hook() noexcept {
    // 同上：本机型无可用的 hook 点，保持关闭。Android 17+ 若把 getter 改成
    // native，可在此恢复判断后由延迟线程安装。
    return false;
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    if (it->second.find("drm_id") == std::string::npos) return false;
    auto v = g_cfg.ident.val_map.find("DRM_ID");
    return v != g_cfg.ident.val_map.end() && v->second.size() == 64;
}

bool request_mediadrm_hook(zygisk::Api *api, JNIEnv *env) {
    if (!api || !env || !needs_mediadrm_hook()) return false;
    if (!g_vm) env->GetJavaVM(&g_vm);
    if (g_drm_requested.exchange(true, std::memory_order_acq_rel)) return g_drm_hooked.load();

    auto *arg = new DelayedArg{api};
    pthread_t tid;
    if (pthread_create(&tid, nullptr, delayed_install, arg) != 0) {
        delete arg;
        g_drm_requested.store(false, std::memory_order_release);
        return false;
    }
    pthread_detach(tid);
    return true;
}

} // namespace mirage
