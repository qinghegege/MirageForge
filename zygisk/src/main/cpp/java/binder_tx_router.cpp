// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "java/binder_tx_router.hpp"

#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include "core/config.hpp"
#include "core/logger.hpp"

namespace mirage {

std::atomic<bool> g_binder_router_hooked{false};
std::atomic<bool> g_binder_mem_hooked{false};
std::atomic<bool> g_binder_pm_hooked{false};

namespace {

using PFN_BinderProxy_transactNative = jboolean (*)(
    JNIEnv *env, jobject thiz, jint code, jobject dataObj, jobject replyObj, jint flags);

PFN_BinderProxy_transactNative orig_BinderProxy_transactNative = nullptr;

// 动态反射的系统服务事务号（跨 Android 8~17 自动适配）
jint g_tx_get_memory_info    = -1;
jint g_tx_has_system_feature = -1;
jint g_tx_get_imei_for_slot  = -1;
jint g_tx_get_device_id      = -1;
jint g_tx_get_serial_for_pkg = -1;
jint g_tx_content_provider_call = -1;

// 通用 Parcel / BinderProxy JNI 引用
jclass    g_cls_parcel               = nullptr;
jmethodID g_mid_parcel_data_pos      = nullptr;
jmethodID g_mid_parcel_set_pos       = nullptr;
jmethodID g_mid_parcel_set_size      = nullptr;
jmethodID g_mid_parcel_read_int      = nullptr;
jmethodID g_mid_parcel_data_size     = nullptr;
jmethodID g_mid_parcel_read_ba       = nullptr;
jmethodID g_mid_parcel_write_ba      = nullptr;
jmethodID g_mid_parcel_marshall       = nullptr;
jmethodID g_mid_parcel_unmarshall     = nullptr;
jmethodID g_mid_parcel_read_str      = nullptr;
jmethodID g_mid_parcel_enforce_iface = nullptr;
jmethodID g_mid_parcel_write_no_ex   = nullptr;
jmethodID g_mid_parcel_write_int     = nullptr;
jmethodID g_mid_parcel_write_str     = nullptr;
jmethodID g_mid_parcel_read_bundle   = nullptr;
jmethodID g_mid_parcel_write_bundle  = nullptr;
jmethodID g_mid_bundle_get_str       = nullptr;
jmethodID g_mid_bundle_put_str       = nullptr;

jclass    g_cls_binder_proxy = nullptr;
jmethodID g_mid_bp_get_desc  = nullptr;
jstring   g_jstr_ipm_desc    = nullptr;
jstring   g_jstr_iphone_sub_info = nullptr;
jstring   g_jstr_icontent_provider = nullptr;

// Route 1: IActivityManager.getMemoryInfo 专用引用
jclass    g_cls_memory_info        = nullptr;
jmethodID g_mid_meminfo_ctor       = nullptr;
jmethodID g_mid_meminfo_read       = nullptr;
jmethodID g_mid_meminfo_write      = nullptr;
jfieldID  g_fid_meminfo_avail      = nullptr;
jfieldID  g_fid_meminfo_total      = nullptr;
jfieldID  g_fid_meminfo_thresh     = nullptr;
jfieldID  g_fid_meminfo_low        = nullptr;
jfieldID  g_fid_meminfo_advertised = nullptr;

bool binder_proxy_has_desc(JNIEnv *env, jobject binder_proxy, const char *expected) {
    auto desc_obj = static_cast<jstring>(env->CallObjectMethod(binder_proxy, g_mid_bp_get_desc));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
    }
    if (!desc_obj) return false;
    bool matched = false;
    const char *desc_c = env->GetStringUTFChars(desc_obj, nullptr);
    if (desc_c) {
        matched = (std::strcmp(desc_c, expected) == 0);
        env->ReleaseStringUTFChars(desc_obj, desc_c);
    }
    env->DeleteLocalRef(desc_obj);
    return matched;
}

std::string binder_proxy_desc(JNIEnv *env, jobject binder_proxy) {
    auto desc_obj = static_cast<jstring>(env->CallObjectMethod(binder_proxy, g_mid_bp_get_desc));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return std::string(); }
    if (!desc_obj) return std::string();
    std::string out;
    const char *c = env->GetStringUTFChars(desc_obj, nullptr);
    if (c) { out.assign(c); env->ReleaseStringUTFChars(desc_obj, c); }
    env->DeleteLocalRef(desc_obj);
    return out;
}

// 只在探针开启时记录没被识别的 Binder 接口，用于发现 GAID/GSF/OAID 的真实走法。
// 去重并限量，避免刷屏。
void probe_unknown_interface(JNIEnv *env, jobject binder_proxy) {
    static std::mutex mtx;
    static std::vector<std::string> seen;
    constexpr size_t kMaxSeen = 48;

    std::string d = binder_proxy_desc(env, binder_proxy);
    if (d.empty()) return;
    {
        std::lock_guard<std::mutex> lk(mtx);
        if (seen.size() >= kMaxSeen) return;
        for (const auto &x : seen) if (x == d) return;
        seen.push_back(d);
    }
    emit_probe("BINDER_DESC", d.size() > 64 ? d.substr(0, 64) : d, "");
}

// ============================================================================
// Route 1: IActivityManager.getMemoryInfo（真实已用内存扣减法）
// ============================================================================
void handle_am_get_memory_info_reply(JNIEnv *env, jobject replyObj) {
    if (!g_cls_memory_info || !replyObj) return;

    jint orig_pos = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return;
    }
    auto restore_pos = [&]() {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, orig_pos);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    jint ex_code = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck() || ex_code != 0) {
        restore_pos();
        return;
    }

    jint has_info = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck() || has_info == 0) {
        restore_pos();
        return;
    }

    jobject mem_info = env->NewObject(g_cls_memory_info, g_mid_meminfo_ctor);
    if (env->ExceptionCheck() || !mem_info) {
        restore_pos();
        return;
    }

    env->CallVoidMethod(mem_info, g_mid_meminfo_read, replyObj);
    if (env->ExceptionCheck()) {
        env->DeleteLocalRef(mem_info);
        restore_pos();
        return;
    }

    jlong real_total  = env->GetLongField(mem_info, g_fid_meminfo_total);
    jlong real_avail  = env->GetLongField(mem_info, g_fid_meminfo_avail);
    jlong real_thresh = env->GetLongField(mem_info, g_fid_meminfo_thresh);

    uint64_t phys_bytes = static_cast<uint64_t>(g_cfg.vfs.ram_gb) * 1024ULL * 1024ULL * 1024ULL;
    uint64_t target_total = (phys_bytes * 935ULL) / 1000ULL;

    uint64_t target_avail = (target_total * 58ULL) / 100ULL;
    if (real_total > 0 && real_avail >= 0 && real_avail <= real_total) {
        uint64_t real_total_u = static_cast<uint64_t>(real_total);
        uint64_t real_avail_u = static_cast<uint64_t>(real_avail);
        uint64_t real_used_u  = real_total_u - real_avail_u;

        if (target_total > real_total_u && target_total > real_used_u) {
            target_avail = target_total - real_used_u;
            uint64_t min_avail = (target_total * 38ULL) / 100ULL;
            uint64_t max_avail = (target_total * 78ULL) / 100ULL;
            if (target_avail < min_avail) target_avail = min_avail;
            if (target_avail > max_avail) target_avail = max_avail;
        } else {
            double avail_ratio = static_cast<double>(real_avail_u) / static_cast<double>(real_total_u);
            if (avail_ratio < 0.20) avail_ratio = 0.20;
            if (avail_ratio > 0.80) avail_ratio = 0.80;
            target_avail = static_cast<uint64_t>(static_cast<double>(target_total) * avail_ratio);
        }
    }

    uint64_t target_thresh = target_total / 16ULL;
    if (real_total > 0 && real_thresh > 0 && real_thresh < real_total) {
        double t_ratio = static_cast<double>(real_thresh) / static_cast<double>(real_total);
        if (t_ratio < 0.02) t_ratio = 0.02;
        if (t_ratio > 0.20) t_ratio = 0.20;
        target_thresh = static_cast<uint64_t>(static_cast<double>(target_total) * t_ratio);
    }

    env->SetLongField(mem_info, g_fid_meminfo_total, static_cast<jlong>(target_total));
    env->SetLongField(mem_info, g_fid_meminfo_avail, static_cast<jlong>(target_avail));
    env->SetLongField(mem_info, g_fid_meminfo_thresh, static_cast<jlong>(target_thresh));
    if (g_fid_meminfo_low) {
        env->SetBooleanField(mem_info, g_fid_meminfo_low,
                             target_avail <= target_thresh ? JNI_TRUE : JNI_FALSE);
    }
    if (g_fid_meminfo_advertised) {
        env->SetLongField(mem_info, g_fid_meminfo_advertised, static_cast<jlong>(phys_bytes));
    }

    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
    env->CallVoidMethod(replyObj, g_mid_parcel_write_int, static_cast<jint>(1));
    env->CallVoidMethod(mem_info, g_mid_meminfo_write, replyObj, static_cast<jint>(1));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("AM_MEMINFO", "ActivityManager.getMemoryInfo",
                   std::to_string(g_cfg.vfs.ram_gb) + "GB (avail=" +
                       std::to_string(target_avail / (1024ULL * 1024ULL)) + "MB)");
    }

    env->DeleteLocalRef(mem_info);
}

// ============================================================================
// Route 2: IPackageManager.hasSystemFeature(String name, int version)
// 严格按显式开启的 HDR 或已填写参数的 GLES/Vulkan FULL 放行，空配置绝不介入
// ============================================================================
bool should_override_pm_feature(const std::string &feat, jint ver) noexcept {
    if ((g_cfg.build.enabled || g_cfg.gl.enabled) &&
        g_cfg.gl.enable_hdr_spoof &&
        feat == "android.hardware.display.hdr") {
        return true;
    }
    if (g_cfg.gl.enabled && g_cfg.gl.gpu_mode == GpuSpoofMode::FULL) {
        if (g_cfg.gl.has_any_gles() && feat == "android.hardware.opengles.aep") {
            return true;
        }
        if (g_cfg.gl.has_any_vulkan()) {
            if (feat == "android.hardware.vulkan.level" && ver <= 1) return true;
            if (feat == "android.hardware.vulkan.compute" && ver <= 0) return true;
        }
    }
    return false;
}

void handle_pm_has_system_feature_reply(JNIEnv *env, jobject dataObj, jobject replyObj) {
    if (!dataObj || !replyObj || !g_jstr_ipm_desc || !g_mid_parcel_enforce_iface || !g_mid_parcel_read_str) {
        return;
    }

    jint orig_data_pos = env->CallIntMethod(dataObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return;
    }

    std::string feat_name;
    jint feat_ver = 0;
    bool parsed_req = false;

    env->CallVoidMethod(dataObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(dataObj, g_mid_parcel_enforce_iface, g_jstr_ipm_desc);
    if (!env->ExceptionCheck()) {
        auto feat_obj = static_cast<jstring>(env->CallObjectMethod(dataObj, g_mid_parcel_read_str));
        if (!env->ExceptionCheck() && feat_obj) {
            const char *cstr = env->GetStringUTFChars(feat_obj, nullptr);
            if (cstr) {
                feat_name = cstr;
                env->ReleaseStringUTFChars(feat_obj, cstr);
            }
            env->DeleteLocalRef(feat_obj);
            feat_ver = env->CallIntMethod(dataObj, g_mid_parcel_read_int);
            if (!env->ExceptionCheck() && !feat_name.empty()) {
                parsed_req = true;
            }
        }
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->CallVoidMethod(dataObj, g_mid_parcel_set_pos, orig_data_pos);
    if (env->ExceptionCheck()) env->ExceptionClear();

    if (!parsed_req || !should_override_pm_feature(feat_name, feat_ver)) {
        return;
    }

    jint orig_reply_pos = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return;
    }
    auto restore_reply = [&]() {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, orig_reply_pos);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    jint ex_code = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        restore_reply();
        return;
    }
    if (ex_code != 0) {
        // hasSystemFeature 返回 boolean，异常时必须原样放回，不能改写其语义。
        restore_reply();
        return;
    }

    jint cur_bool = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck() || cur_bool != 0) {
        restore_reply();
        return;
    }

    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
    env->CallVoidMethod(replyObj, g_mid_parcel_write_int, static_cast<jint>(1));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("PM_FEATURE", feat_name, "true (ver=" + std::to_string(feat_ver) + ")");
    }
}

// 标识符层：把 IPhoneSubInfo 返回的 IMEI 字符串换成伪装值。
// 只在原本就返回非空值时替换 —— 若系统本来返回 null（无权限/无卡），
// 硬改成有值反而会暴露异常行为。
// 在 Parcel 原始字节里定位 MAC 字符串并等长替换。
// MAC 固定 17 字符，UTF-16 与 UTF-8 两种编码都覆盖，替换后字节数不变，
// Parcel 内部的偏移与长度字段全部保持有效——这是处理 WifiInfo 这类
// 字段极多的 Parcelable 时唯一不会写坏结构的做法。
bool mac_at_utf16(const uint8_t *p, size_t avail) noexcept {
    if (avail < 34) return false;
    for (size_t i = 0; i < 17; ++i) {
        uint8_t lo = p[i * 2];
        uint8_t hi = p[i * 2 + 1];
        if (hi != 0) return false;
        if (i % 3 == 2) {
            if (lo != ':') return false;
        } else if (!((lo >= '0' && lo <= '9') || (lo >= 'a' && lo <= 'f') || (lo >= 'A' && lo <= 'F'))) {
            return false;
        }
    }
    return true;
}

bool mac_at_utf8(const uint8_t *p, size_t avail) noexcept {
    if (avail < 17) return false;
    for (size_t i = 0; i < 17; ++i) {
        uint8_t c = p[i];
        if (i % 3 == 2) {
            if (c != ':') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

void handle_wifi_mac_by_scan(JNIEnv *env, jobject replyObj, const char *val_key) {
    if (!replyObj || !g_mid_parcel_marshall || !g_mid_parcel_unmarshall) return;
    auto it = g_cfg.ident.val_map.find(val_key);
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 17) return;

    auto arr = static_cast<jbyteArray>(env->CallObjectMethod(replyObj, g_mid_parcel_marshall));
    if (env->ExceptionCheck() || !arr) {
        env->ExceptionClear();
        if (arr) env->DeleteLocalRef(arr);
        return;
    }
    jsize len = env->GetArrayLength(arr);
    if (len <= 0 || len > 512 * 1024) {
        env->DeleteLocalRef(arr);
        return;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(len));
    env->GetByteArrayRegion(arr, 0, len, reinterpret_cast<jbyte *>(buf.data()));
    env->DeleteLocalRef(arr);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return; }

    const std::string &fake = it->second;
    bool changed = false;
    for (size_t i = 0; i + 17 <= buf.size(); ++i) {
        if (i + 34 <= buf.size() && mac_at_utf16(buf.data() + i, buf.size() - i)) {
            for (size_t k = 0; k < 17; ++k) {
                buf[i + k * 2]     = static_cast<uint8_t>(fake[k]);
                buf[i + k * 2 + 1] = 0;
            }
            changed = true;
            i += 33;
            continue;
        }
        if (mac_at_utf8(buf.data() + i, buf.size() - i)) {
            for (size_t k = 0; k < 17; ++k) buf[i + k] = static_cast<uint8_t>(fake[k]);
            changed = true;
            i += 16;
        }
    }
    if (!changed) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("WIFI_SKIP", val_key, "no_mac_in_reply");
        }
        return;
    }

    auto out = env->NewByteArray(len);
    if (env->ExceptionCheck() || !out) {
        env->ExceptionClear();
        if (out) env->DeleteLocalRef(out);
        return;
    }
    env->SetByteArrayRegion(out, 0, len, reinterpret_cast<jbyte *>(buf.data()));
    env->CallVoidMethod(replyObj, g_mid_parcel_unmarshall, out, 0, len);
    env->DeleteLocalRef(out);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return;
    }
    if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_MAC_WLAN0", "WifiInfo", fake);
    }
}

bool is_mac_like(const std::string &v) noexcept {
    if (v.size() != 17) return false;
    for (size_t i = 0; i < v.size(); ++i) {
        char c = v[i];
        if (i % 3 == 2) {
            if (c != ':') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

// 蓝牙 MAC：IBluetooth.getAddress() 直接返回 String。
// 该接口还有 getName() 等同样返回 String 的方法，所以按「值形态是 MAC」判定，
// 名字、状态之类一律不动。
bool is_hex64(const std::string &v) noexcept {
    if (v.size() != 64) return false;
    for (char c : v) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

// Widevine 的 deviceUniqueId 是 64 位十六进制，MediaDrm.getPropertyString 最终走
// IMediaDrm 的 Binder 调用并返回字符串，因此可以在回包层直接换掉。
// 该接口还有 vendor/version 等字符串属性，按「值必须是 64 hex」过滤。
void handle_drm_string_reply(JNIEnv *env, jobject replyObj, const char *val_key) {
    if (!replyObj || !g_mid_parcel_read_str || !g_mid_parcel_write_str ||
        !g_mid_parcel_read_int || !g_mid_parcel_data_pos || !g_mid_parcel_set_pos) {
        return;
    }
    auto it = g_cfg.ident.val_map.find(val_key);
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 64) return;

    jint orig_pos = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
    auto restore = [&]() {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, orig_pos);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    jint ex_code = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck() || ex_code != 0) { restore(); return; }

    auto cur = static_cast<jstring>(env->CallObjectMethod(replyObj, g_mid_parcel_read_str));
    if (env->ExceptionCheck() || !cur) { restore(); return; }
    const char *c = env->GetStringUTFChars(cur, nullptr);
    std::string orig = c ? std::string(c) : std::string();
    if (c) env->ReleaseStringUTFChars(cur, c);
    env->DeleteLocalRef(cur);

    if (!is_hex64(orig)) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_SKIP", val_key, "shape=" + (orig.size() > 40 ? orig.substr(0, 40) : orig));
        }
        restore();
        return;
    }

    jstring fake = env->NewStringUTF(it->second.c_str());
    if (env->ExceptionCheck() || !fake) {
        env->ExceptionClear();
        if (fake) env->DeleteLocalRef(fake);
        restore();
        return;
    }
    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
    env->CallVoidMethod(replyObj, g_mid_parcel_write_str, fake);
    env->DeleteLocalRef(fake);
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_DRM_ID", "IMediaDrm", it->second);
    }
}

void handle_mac_string_reply(JNIEnv *env, jobject replyObj, const char *val_key) {
    if (!replyObj || !g_mid_parcel_read_str || !g_mid_parcel_write_str ||
        !g_mid_parcel_read_int || !g_mid_parcel_data_pos || !g_mid_parcel_set_pos) {
        return;
    }
    auto it = g_cfg.ident.val_map.find(val_key);
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 17) return;

    jint orig_pos = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
    auto restore = [&]() {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, orig_pos);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    jint ex_code = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck() || ex_code != 0) { restore(); return; }

    auto cur = static_cast<jstring>(env->CallObjectMethod(replyObj, g_mid_parcel_read_str));
    if (env->ExceptionCheck() || !cur) { restore(); return; }
    const char *c = env->GetStringUTFChars(cur, nullptr);
    std::string orig = c ? std::string(c) : std::string();
    if (c) env->ReleaseStringUTFChars(cur, c);
    env->DeleteLocalRef(cur);

    // IBluetooth 下不只有 getAddress()：
    //   getState() -> "ON" / "OFF" / "TURNING_ON"
    //   getName()  -> 设备名
    // 这些绝不能碰。判定规则是「只要有可打印字符且不是 MAC 形态就放行」，
    // 只有空白 / 不可打印（无权限时 getAddress 的返回值）才替换。
    bool has_content = false;
    for (char ch : orig) {
        if (ch >= 0x20 && ch <= 0x7e) {
            has_content = true;
            break;
        }
    }
    if (has_content && !is_mac_like(orig)) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            std::string hx;
            for (char ch : orig) { hx += "0123456789abcdef"[(ch >> 4) & 0xf]; hx += "0123456789abcdef"[ch & 0xf]; }
            emit_probe("BT_SKIP", val_key, "len=" + std::to_string(orig.size()) + " hex=" + hx);
        }
        restore();
        return;
    }

    jstring fake = env->NewStringUTF(it->second.c_str());
    if (env->ExceptionCheck() || !fake) {
        env->ExceptionClear();
        if (fake) env->DeleteLocalRef(fake);
        restore();
        return;
    }
    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
    env->CallVoidMethod(replyObj, g_mid_parcel_write_str, fake);
    env->DeleteLocalRef(fake);
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_MAC_BT", "IBluetooth", it->second);
    }
}

// Android 16 上 MediaDrm 的 getPropertyByteArray 不是 native 方法，
// 底层走 Binder（BpMediaDrm）。回包是 exception + byteArray，
// Widevine 的 deviceUniqueId 固定 32 字节，按长度判定后整体替换。
void handle_mediadrm_bytearray_reply(JNIEnv *env, jobject replyObj) {
    if (!replyObj || !g_mid_parcel_read_int || !g_mid_parcel_read_ba ||
        !g_mid_parcel_write_str || !g_mid_parcel_data_pos || !g_mid_parcel_set_pos) {
        return;
    }
    auto it = g_cfg.ident.val_map.find("DRM_ID");
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 64) return;

    jint orig_pos = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
    auto restore = [&]() {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, orig_pos);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    jint ex_code = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck() || ex_code != 0) { restore(); return; }

    auto arr = static_cast<jbyteArray>(env->CallObjectMethod(replyObj, g_mid_parcel_read_ba));
    if (env->ExceptionCheck() || !arr) { restore(); return; }
    jsize len = env->GetArrayLength(arr);
    if (len != 32) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("DRM_SKIP", "binder_len", std::to_string(len));
        }
        env->DeleteLocalRef(arr);
        restore();
        return;
    }

    uint8_t fake[32];
    for (size_t i = 0; i < 32; ++i) {
        char c1 = it->second[i * 2], c2 = it->second[i * 2 + 1];
        auto hv = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int h = hv(c1), l = hv(c2);
        if (h < 0 || l < 0) { env->DeleteLocalRef(arr); restore(); return; }
        fake[i] = static_cast<uint8_t>((h << 4) | l);
    }

    jbyteArray repl = env->NewByteArray(32);
    if (env->ExceptionCheck() || !repl) {
        env->ExceptionClear();
        if (repl) env->DeleteLocalRef(repl);
        env->DeleteLocalRef(arr);
        restore();
        return;
    }
    env->SetByteArrayRegion(repl, 0, 32, reinterpret_cast<const jbyte *>(fake));
    env->DeleteLocalRef(arr);

    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
    if (g_mid_parcel_write_ba) {
        env->CallVoidMethod(replyObj, g_mid_parcel_write_ba, repl, static_cast<jint>(0), static_cast<jint>(32));
    }
    env->DeleteLocalRef(repl);
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_DRM_ID", "IMediaDrm.byteArray", it->second);
    }
}

// GAID / App Set ID 的回包结构相同：
//   exception(int) + id(String) + flag(int)
// 只有确认「读完 String+int 后正好到达包尾」才改写，多一个字节都不碰。
bool is_uuid_like(const std::string &v) noexcept {
    if (v.size() != 36) return false;
    for (size_t i = 0; i < v.size(); ++i) {
        char c = v[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

void handle_id_parcelable_reply(JNIEnv *env, jobject replyObj, const char *val_key) {
    if (!replyObj || !g_mid_parcel_read_str || !g_mid_parcel_write_str ||
        !g_mid_parcel_read_int || !g_mid_parcel_write_int ||
        !g_mid_parcel_data_size || !g_mid_parcel_data_pos || !g_mid_parcel_set_pos) {
        return;
    }
    auto it = g_cfg.ident.val_map.find(val_key);
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 36) return;

    jint orig_pos = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
    auto restore = [&]() {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, orig_pos);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    jint ex_code = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck() || ex_code != 0) { restore(); return; }

    auto id_obj = static_cast<jstring>(env->CallObjectMethod(replyObj, g_mid_parcel_read_str));
    if (env->ExceptionCheck() || !id_obj) { restore(); return; }
    const char *id_c = env->GetStringUTFChars(id_obj, nullptr);
    std::string id_val = id_c ? std::string(id_c) : std::string();
    if (id_c) env->ReleaseStringUTFChars(id_obj, id_c);
    env->DeleteLocalRef(id_obj);

    jint flag = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck()) { restore(); return; }

    jint pos_after = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    jint total = env->CallIntMethod(replyObj, g_mid_parcel_data_size);
    if (env->ExceptionCheck()) { restore(); return; }
    // 只处理「结构到此为止」的回包，尾部还有字段就原样放回
    if (pos_after != total) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("ID_SKIP", val_key, "trailing=" + std::to_string(total - pos_after));
        }
        restore();
        return;
    }
    if (!is_uuid_like(id_val)) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("ID_SKIP", val_key, "shape=" + id_val);
        }
        restore();
        return;
    }

    jstring fake = env->NewStringUTF(it->second.c_str());
    if (env->ExceptionCheck() || !fake) {
        env->ExceptionClear();
        if (fake) env->DeleteLocalRef(fake);
        restore();
        return;
    }
    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
    env->CallVoidMethod(replyObj, g_mid_parcel_write_str, fake);
    env->CallVoidMethod(replyObj, g_mid_parcel_write_int, flag);
    env->DeleteLocalRef(fake);
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_PARCELABLE_ID", val_key, it->second);
    }
}

// ITelephony 里返回设备标识的方法只有极少数，其余方法返回 int/boolean/Bundle 等。
// 仅凭事务码伪造会误伤，因此同时校验请求参数形状：
//   getImeiForSlot / getMeidForSlot(int slotIndex, String pkg[, String featureId])
// 形状为 (int, String) 的调用才放行伪造。
constexpr jint kTxTelephonyImeiForSlot = 351;  // Android 16 实测

bool telephony_request_is_ident(JNIEnv *env, jobject dataObj) {
    if (!dataObj || !g_mid_parcel_read_str || !g_mid_parcel_read_int ||
        !g_mid_parcel_data_pos || !g_mid_parcel_set_pos) {
        return false;
    }
    jint saved = env->CallIntMethod(dataObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }

    env->CallVoidMethod(dataObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    auto token = static_cast<jstring>(env->CallObjectMethod(dataObj, g_mid_parcel_read_str));
    const bool has_token = (token != nullptr);
    if (token) env->DeleteLocalRef(token);
    jint slot = env->CallIntMethod(dataObj, g_mid_parcel_read_int);
    auto pkg = static_cast<jstring>(env->CallObjectMethod(dataObj, g_mid_parcel_read_str));
    bool ok = false;
    if (!env->ExceptionCheck() && pkg && slot >= 0 && slot <= 3) {
        const char *pc = env->GetStringUTFChars(pkg, nullptr);
        ok = (pc && pc[0] != '\0');
        if (pc) env->ReleaseStringUTFChars(pkg, pc);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (pkg) env->DeleteLocalRef(pkg);

    env->CallVoidMethod(dataObj, g_mid_parcel_set_pos, saved);
    if (env->ExceptionCheck()) env->ExceptionClear();

    if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("TEL_SHAPE", "data",
                   "saved=" + std::to_string(saved) +
                   " slot=" + std::to_string(slot) +
                   " pkg=" + (ok ? "ok" : "no") +
                   " token=" + std::string(has_token ? "y" : "n"));
    }
    return ok;
}

bool all_digits(const std::string &v) noexcept {
    if (v.empty()) return false;
    for (char c : v) if (c < '0' || c > '9') return false;
    return true;
}

bool all_alnum(const std::string &v) noexcept {
    if (v.empty()) return false;
    for (char c : v) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z'))) return false;
    }
    return true;
}

// allow_forge: 是否允许把「异常回包」伪造成成功。
// 只有确认该接口下所有 String 返回方法都是设备标识时才可为 true，
// 否则会把 getNetworkType / getCallState 之类的方法也变成字符串，直接搞坏调用方。
void handle_telephony_string_reply(JNIEnv *env, jobject replyObj, const char *val_key,
                                   bool allow_forge) {
    if (!replyObj || !g_mid_parcel_read_str || !g_mid_parcel_write_str) return;
    (void)val_key; // 事务码不可靠，最终按回包原值形态决定替换成 IMEI 还是 SERIAL

    jint orig_reply_pos = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return;
    }
    auto restore_reply = [&]() {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, orig_reply_pos);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    jint ex_code = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        restore_reply();
        return;
    }
    if (ex_code != 0) {
        if (!allow_forge) {
            // 该接口下有非字符串返回的方法，伪造会破坏其语义：原样放回。
            restore_reply();
            return;
        }
        // 权限墙：service 端抛 SecurityException，客户端读到异常就直接 rethrow，
        // 值永远不会下发。这里把异常包伪造成「成功 + 伪装值」。
        const char *forge_key = (val_key && val_key[0]) ? val_key : "IMEI";
        auto it_forge = g_cfg.ident.val_map.find(forge_key);
        if (it_forge == g_cfg.ident.val_map.end() || it_forge->second.empty()) {
            restore_reply();
            return;
        }
        // 先在回包之外把字符串造好：一旦这里失败，reply 仍是原始异常包，可以直接放回。
        jstring fake_val = env->NewStringUTF(it_forge->second.c_str());
        if (env->ExceptionCheck() || !fake_val) {
            env->ExceptionClear();
            if (fake_val) env->DeleteLocalRef(fake_val);
            restore_reply();
            return;
        }
        env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
        env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
        env->CallVoidMethod(replyObj, g_mid_parcel_write_str, fake_val);
        env->DeleteLocalRef(fake_val);
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("IDENT_FORGED", forge_key,
                       "ex=" + std::to_string(ex_code) + " -> " + it_forge->second);
        }
        return;
    }

    auto orig_val = static_cast<jstring>(env->CallObjectMethod(replyObj, g_mid_parcel_read_str));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        restore_reply();
        return;
    }
    if (!orig_val) {
        if (allow_forge) {
            // 无权限时 service 常返回 null 而不是抛异常，这种也要给出伪装值。
            const char *fk = (val_key && val_key[0]) ? val_key : "IMEI";
            auto itn = g_cfg.ident.val_map.find(fk);
            if (itn != g_cfg.ident.val_map.end() && !itn->second.empty()) {
                jstring fake = env->NewStringUTF(itn->second.c_str());
                if (!env->ExceptionCheck() && fake) {
                    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
                    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
                    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
                    env->CallVoidMethod(replyObj, g_mid_parcel_write_str, fake);
                    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
                    env->DeleteLocalRef(fake);
                    if (env->ExceptionCheck()) {
                        env->ExceptionClear();
                    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                        emit_probe("IDENT_NULL_FORGED", fk, itn->second);
                    }
                    return;
                }
                if (fake) env->DeleteLocalRef(fake);
                env->ExceptionClear();
            }
        }
        restore_reply(); // 原本为 null 且不允许伪造：不动
        return;
    }
    const char *orig_c = env->GetStringUTFChars(orig_val, nullptr);
    std::string orig = orig_c ? std::string(orig_c) : std::string();
    if (orig_c) env->ReleaseStringUTFChars(orig_val, orig_c);
    env->DeleteLocalRef(orig_val);

    // 形态决定替换目标，避免把 MSISDN / GID1 / ICCID 等一并改掉：
    //   15 位纯数字        -> IMEI
    //   8~20 位纯字母数字   -> 设备序列号
    const char *pick = nullptr;
    if (orig.size() == 15 && all_digits(orig)) {
        pick = "IMEI";
    } else if (orig.size() >= 8 && orig.size() <= 20 && all_alnum(orig)) {
        pick = "SERIAL";
    }
    if (!pick) {
        restore_reply();
        return;
    }
    auto it = g_cfg.ident.val_map.find(pick);
    if (it == g_cfg.ident.val_map.end() || it->second.empty()) {
        restore_reply();
        return;
    }

    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
    jstring new_val = env->NewStringUTF(it->second.c_str());
    if (new_val) {
        env->CallVoidMethod(replyObj, g_mid_parcel_write_str, new_val);
        env->DeleteLocalRef(new_val);
    }
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe(pick, "IPhoneSubInfo", it->second);
    }
}

// 前置声明：以下 handler 定义在文件后部，hook 入口需要先看到声明
void handle_settings_call_reply(JNIEnv *env, jobject replyObj);
void handle_telephony_string_reply(JNIEnv *env, jobject replyObj, const char *val_key,
                                   bool allow_forge);
void handle_am_get_memory_info_reply(JNIEnv *env, jobject replyObj);
void handle_pm_has_system_feature_reply(JNIEnv *env, jobject dataObj, jobject replyObj);

jboolean hook_BinderProxy_transactNative(
    JNIEnv *env, jobject thiz, jint code, jobject dataObj, jobject replyObj, jint flags) {
    if (!orig_BinderProxy_transactNative) return JNI_FALSE;
    jboolean ok = orig_BinderProxy_transactNative(env, thiz, code, dataObj, replyObj, flags);

    if (__builtin_expect(!ok || !env || !thiz || !replyObj, 0)) {
        return ok;
    }

    const bool hit_am = (g_tx_get_memory_info > 0 && code == g_tx_get_memory_info && needs_am_mem_binder_route());
    const bool hit_pm = (g_tx_has_system_feature > 0 && code == g_tx_has_system_feature && needs_pm_feature_binder_route());
    // 事务码不可靠（@hide 类解析不到 TRANSACTION_* 常量），统一按接口描述符 + 回包结构判定，
    // 结构不符时 handler 会原样回滚，不会破坏 Parcel。
    const bool hit_tel = needs_telephony_ident_route() || needs_serial_ident_route();
    const bool hit_aid = needs_android_id_route();
    const bool hit_gaid = needs_gaid_route();
    const bool hit_appset = needs_appset_route();
    const bool hit_bt = needs_mac_bt_route();
    const bool hit_wifi = needs_mac_wlan_route();
    const bool hit_drm = needs_drm_route();
    const bool hit_drm_ba = needs_mediadrm_binder_route();
    if (__builtin_expect(!hit_am && !hit_pm && !hit_tel && !hit_aid &&
                         !hit_gaid && !hit_appset && !hit_bt && !hit_wifi &&
                         !hit_drm && !hit_drm_ba, 1)) {
        return ok;
    }

    ScopedHookGuard guard;
    if (!guard || env->ExceptionCheck()) return ok;

    if (hit_aid) {
        const bool desc_ok = binder_proxy_has_desc(env, thiz, "android.content.IContentProvider");
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("AID_CALL", desc_ok ? "IContentProvider" : "other_desc",
                       "code=" + std::to_string(code));
        }
        if (desc_ok) {
            handle_settings_call_reply(env, replyObj);
            return ok;
        }
    }
    if (hit_tel) {
        // Android 10+ 的设备标识走向被拆开了：
        //   Build.getSerial()          -> IDeviceIdentifiersPolicyService.getSerialForPackage
        //   TelephonyManager.getImei() -> ITelephony.getImeiForSlot
        // IPhoneSubInfo 只是老路径，很多机型已经不走它。
        const bool d_sub = binder_proxy_has_desc(
            env, thiz, "com.android.internal.telephony.IPhoneSubInfo");
        const bool d_idp = binder_proxy_has_desc(
            env, thiz, "android.os.IDeviceIdentifiersPolicyService");
        const bool d_tel = binder_proxy_has_desc(
            env, thiz, "com.android.internal.telephony.ITelephony");

        if (d_tel) {
            if (__builtin_expect(g_cfg.probe.enabled, 0)) {
                emit_probe("TEL_CALL", "ITelephony", "code=" + std::to_string(code));
            }
            if (code == kTxTelephonyImeiForSlot) {
                // 形状校验仅作诊断记录：本机实测 351 就是 IMEI 入口，
                // 但不同 ROM 的 Parcel 布局可能不同，硬性拦截会让功能完全失效。
                (void)telephony_request_is_ident(env, dataObj);
                handle_telephony_string_reply(env, replyObj, "IMEI", /*allow_forge=*/true);
                return ok;
            }
        }
        // 分层保真：
        //   IDeviceIdentifiersPolicyService —— 单方法接口，异常伪造安全
        //   IPhoneSubInfo                  —— 只改正常回包，异常原样放回
        //   ITelephony                     —— 只观测，不动
        if (d_idp) {
            handle_telephony_string_reply(env, replyObj, "SERIAL", /*allow_forge=*/true);
            return ok;
        }
        if (d_sub) {
            handle_telephony_string_reply(env, replyObj, "IMEI", /*allow_forge=*/false);
            return ok;
        }
        // ITelephony 方法太多（多数不返回 String），异常包伪造会把别的方法搞坏，
        // 先只做观测，等拿到 code 再精确放行。
    }
    if (hit_bt && binder_proxy_has_desc(env, thiz, "android.bluetooth.IBluetooth")) {
        handle_mac_string_reply(env, replyObj, "MAC_BT");
        return ok;
    }
    if (hit_wifi && binder_proxy_has_desc(env, thiz, "android.net.wifi.IWifiManager")) {
        handle_wifi_mac_by_scan(env, replyObj, "MAC_WLAN0");
        return ok;
    }
    if (hit_drm_ba && binder_proxy_has_desc(env, thiz, "android.media.IMediaDrm")) {
        handle_mediadrm_bytearray_reply(env, replyObj);
        return ok;
    }
    if (hit_drm && binder_proxy_has_desc(env, thiz, "android.media.IMediaDrm")) {
        handle_drm_string_reply(env, replyObj, "DRM_ID");
        return ok;
    }
    if (hit_gaid && binder_proxy_has_desc(
            env, thiz, "com.google.android.gms.ads.identifier.internal.IAdvertisingIdService")) {
        handle_id_parcelable_reply(env, replyObj, "GAID");
        return ok;
    }
    if (hit_appset && binder_proxy_has_desc(
            env, thiz, "com.google.android.gms.appset.internal.IAppSetIdService")) {
        handle_id_parcelable_reply(env, replyObj, "APPSET_ID");
        return ok;
    }
    if (hit_am && binder_proxy_has_desc(env, thiz, "android.app.IActivityManager")) {
        handle_am_get_memory_info_reply(env, replyObj);
        return ok;
    }
    if (hit_pm && binder_proxy_has_desc(env, thiz, "android.content.pm.IPackageManager")) {
        handle_pm_has_system_feature_reply(env, dataObj, replyObj);
        return ok;
    }

    // 所有已知路由都未命中时才记录，用于发现 GSF / OAID / DRM 的真实接口
    if (__builtin_expect(g_cfg.probe.enabled, 0)) probe_unknown_interface(env, thiz);
    return ok;
}

jint resolve_stub_tx_code(JNIEnv *env, const char *stub_cls_name, const char *field_name) {
    jclass stub_cls = env->FindClass(stub_cls_name);
    if (env->ExceptionCheck() || !stub_cls) {
        env->ExceptionClear();
        return -1;
    }
    jfieldID fid = env->GetStaticFieldID(stub_cls, field_name, "I");
    if (env->ExceptionCheck() || !fid) {
        env->ExceptionClear();
        env->DeleteLocalRef(stub_cls);
        return -1;
    }
    jint code = env->GetStaticIntField(stub_cls, fid);
    env->DeleteLocalRef(stub_cls);
    if (env->ExceptionCheck() || code <= 0) {
        env->ExceptionClear();
        return -1;
    }
    return code;
}

bool init_binder_common_refs(JNIEnv *env) {
    if (g_cls_parcel && g_cls_binder_proxy) return true;

    jclass p_local  = env->FindClass("android/os/Parcel");
    jclass bp_local = env->FindClass("android/os/BinderProxy");
    if (env->ExceptionCheck() || !p_local || !bp_local) {
        env->ExceptionClear();
        if (p_local) env->DeleteLocalRef(p_local);
        if (bp_local) env->DeleteLocalRef(bp_local);
        return false;
    }

    g_cls_parcel       = static_cast<jclass>(env->NewGlobalRef(p_local));
    g_cls_binder_proxy = static_cast<jclass>(env->NewGlobalRef(bp_local));
    env->DeleteLocalRef(p_local);
    env->DeleteLocalRef(bp_local);
    if (!g_cls_parcel || !g_cls_binder_proxy) return false;

    g_mid_parcel_data_pos      = env->GetMethodID(g_cls_parcel, "dataPosition", "()I");
    g_mid_parcel_set_pos       = env->GetMethodID(g_cls_parcel, "setDataPosition", "(I)V");
    g_mid_parcel_set_size      = env->GetMethodID(g_cls_parcel, "setDataSize", "(I)V");
    g_mid_parcel_read_int      = env->GetMethodID(g_cls_parcel, "readInt", "()I");
    g_mid_parcel_read_str      = env->GetMethodID(g_cls_parcel, "readString", "()Ljava/lang/String;");
    g_mid_parcel_enforce_iface = env->GetMethodID(g_cls_parcel, "enforceInterface", "(Ljava/lang/String;)V");
    g_mid_parcel_write_no_ex   = env->GetMethodID(g_cls_parcel, "writeNoException", "()V");
    g_mid_parcel_write_int     = env->GetMethodID(g_cls_parcel, "writeInt", "(I)V");
    g_mid_parcel_data_size     = env->GetMethodID(g_cls_parcel, "dataSize", "()I");
    g_mid_parcel_read_ba       = env->GetMethodID(g_cls_parcel, "createByteArray", "()[B");
    g_mid_parcel_write_ba      = env->GetMethodID(g_cls_parcel, "writeByteArray", "([BII)V");
    g_mid_parcel_marshall      = env->GetMethodID(g_cls_parcel, "marshall", "()[B");
    g_mid_parcel_unmarshall    = env->GetMethodID(g_cls_parcel, "unmarshall", "([BII)V");
    g_mid_parcel_write_str     = env->GetMethodID(g_cls_parcel, "writeString", "(Ljava/lang/String;)V");

    jclass bundle_local = env->FindClass("android/os/Bundle");
    if (!env->ExceptionCheck() && bundle_local) {
        g_mid_parcel_read_bundle  = env->GetMethodID(g_cls_parcel, "readBundle", "(Ljava/lang/ClassLoader;)Landroid/os/Bundle;");
        g_mid_parcel_write_bundle = env->GetMethodID(g_cls_parcel, "writeBundle", "(Landroid/os/Bundle;)V");
        g_mid_bundle_get_str      = env->GetMethodID(bundle_local, "getString", "(Ljava/lang/String;)Ljava/lang/String;");
        g_mid_bundle_put_str      = env->GetMethodID(bundle_local, "putString", "(Ljava/lang/String;Ljava/lang/String;)V");
        env->DeleteLocalRef(bundle_local);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    g_mid_bp_get_desc          = env->GetMethodID(g_cls_binder_proxy, "getInterfaceDescriptor", "()Ljava/lang/String;");

    if (env->ExceptionCheck() ||
        !g_mid_parcel_data_pos || !g_mid_parcel_set_pos || !g_mid_parcel_set_size ||
        !g_mid_parcel_read_int || !g_mid_parcel_write_no_ex || !g_mid_parcel_write_int ||
        !g_mid_bp_get_desc) {
        env->ExceptionClear();
        return false;
    }
    return true;
}

bool init_am_meminfo_route(JNIEnv *env) {
    jint tx_code = resolve_stub_tx_code(env, "android/app/IActivityManager$Stub", "TRANSACTION_getMemoryInfo");
    if (tx_code <= 0) return false;

    jclass mi_local = env->FindClass("android/app/ActivityManager$MemoryInfo");
    if (env->ExceptionCheck() || !mi_local) {
        env->ExceptionClear();
        return false;
    }
    g_cls_memory_info = static_cast<jclass>(env->NewGlobalRef(mi_local));
    env->DeleteLocalRef(mi_local);
    if (!g_cls_memory_info) return false;

    g_mid_meminfo_ctor   = env->GetMethodID(g_cls_memory_info, "<init>", "()V");
    g_mid_meminfo_read   = env->GetMethodID(g_cls_memory_info, "readFromParcel", "(Landroid/os/Parcel;)V");
    g_mid_meminfo_write  = env->GetMethodID(g_cls_memory_info, "writeToParcel", "(Landroid/os/Parcel;I)V");
    g_fid_meminfo_avail  = env->GetFieldID(g_cls_memory_info, "availMem", "J");
    g_fid_meminfo_total  = env->GetFieldID(g_cls_memory_info, "totalMem", "J");
    g_fid_meminfo_thresh = env->GetFieldID(g_cls_memory_info, "threshold", "J");
    g_fid_meminfo_low    = env->GetFieldID(g_cls_memory_info, "lowMemory", "Z");
    if (env->ExceptionCheck() ||
        !g_mid_meminfo_ctor || !g_mid_meminfo_read || !g_mid_meminfo_write ||
        !g_fid_meminfo_avail || !g_fid_meminfo_total || !g_fid_meminfo_thresh) {
        env->ExceptionClear();
        return false;
    }

    g_fid_meminfo_advertised = env->GetFieldID(g_cls_memory_info, "advertisedMem", "J");
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        g_fid_meminfo_advertised = nullptr;
    }

    g_tx_get_memory_info = tx_code;
    return true;
}

bool init_pm_feature_route(JNIEnv *env) {
    if (!g_mid_parcel_enforce_iface || !g_mid_parcel_read_str) return false;
    jint tx_code = resolve_stub_tx_code(env, "android/content/pm/IPackageManager$Stub", "TRANSACTION_hasSystemFeature");
    if (tx_code <= 0) return false;

    if (!g_jstr_ipm_desc) {
        jstring local_s = env->NewStringUTF("android.content.pm.IPackageManager");
        if (env->ExceptionCheck() || !local_s) {
            env->ExceptionClear();
            return false;
        }
        g_jstr_ipm_desc = static_cast<jstring>(env->NewGlobalRef(local_s));
        env->DeleteLocalRef(local_s);
        if (!g_jstr_ipm_desc) return false;
    }

    g_tx_has_system_feature = tx_code;
    return true;
}

bool is_hex16(const char *s) noexcept {
    if (!s) return false;
    size_t n = 0;
    for (; s[n]; ++n) {
        if (n >= 16) return false;
        char c = s[n];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return n == 16;
}

// Settings.Secure.getString 走 NameValueCache -> ContentProvider.call("GET_secure")
// reply 是一个 Bundle，android_id 就在其中的 "value" 键。
// 只在结构完全符合预期（Bundle 内 value 是 16 位 hex）时才改写，否则原样放回，绝不破坏 Parcel。
void handle_settings_call_reply(JNIEnv *env, jobject replyObj) {
    if (!replyObj || !g_mid_parcel_read_bundle || !g_mid_parcel_write_bundle ||
        !g_mid_bundle_get_str || !g_mid_bundle_put_str) {
        return;
    }
    auto it = g_cfg.ident.val_map.find("ANDROID_ID");
    if (it == g_cfg.ident.val_map.end() || it->second.size() != 16) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) emit_probe("AID_SKIP", "no_value", "");
        return;
    }

    jint orig_pos = env->CallIntMethod(replyObj, g_mid_parcel_data_pos);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
    auto restore = [&]() {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, orig_pos);
        if (env->ExceptionCheck()) env->ExceptionClear();
    };

    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    jint ex_code = env->CallIntMethod(replyObj, g_mid_parcel_read_int);
    if (env->ExceptionCheck() || ex_code != 0) {
        if (__builtin_expect(g_cfg.probe.enabled, 0))
            emit_probe("AID_SKIP", "exception", std::to_string(ex_code));
        restore();
        return;
    }

    auto bundle = env->CallObjectMethod(replyObj, g_mid_parcel_read_bundle, nullptr);
    if (env->ExceptionCheck() || !bundle) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) emit_probe("AID_SKIP", "no_bundle", "");
        restore();
        return;
    }

    jstring key = env->NewStringUTF("value");
    if (env->ExceptionCheck() || !key) { env->ExceptionClear(); restore(); return; }
    auto cur = static_cast<jstring>(env->CallObjectMethod(bundle, g_mid_bundle_get_str, key));
    if (env->ExceptionCheck()) {
        env->ExceptionClear(); env->DeleteLocalRef(key); restore(); return;
    }
    if (!cur) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) emit_probe("AID_SKIP", "no_value_key", "");
        env->DeleteLocalRef(key); restore(); return;
    }
    const char *cstr = env->GetStringUTFChars(cur, nullptr);
    bool match = is_hex16(cstr);
    std::string dbg_val = cstr ? std::string(cstr) : std::string();
    if (cstr) env->ReleaseStringUTFChars(cur, cstr);
    if (!match) {
        if (__builtin_expect(g_cfg.probe.enabled, 0)) {
            emit_probe("AID_SKIP", "value_shape", dbg_val);
        }
        env->DeleteLocalRef(cur);
        env->DeleteLocalRef(key);
        restore();
        return;
    }
    env->DeleteLocalRef(cur);

    jstring fake = env->NewStringUTF(it->second.c_str());
    if (env->ExceptionCheck() || !fake) {
        env->ExceptionClear();
        if (fake) env->DeleteLocalRef(fake);
        env->DeleteLocalRef(key);
        restore();
        return;
    }
    env->CallVoidMethod(bundle, g_mid_bundle_put_str, key, fake);
    env->DeleteLocalRef(fake);
    env->DeleteLocalRef(key);

    if (env->ExceptionCheck()) {
        env->ExceptionClear(); restore(); return;
    }

    env->CallVoidMethod(replyObj, g_mid_parcel_set_size, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->CallVoidMethod(replyObj, g_mid_parcel_write_no_ex);
    env->CallVoidMethod(replyObj, g_mid_parcel_write_bundle, bundle);
    env->CallVoidMethod(replyObj, g_mid_parcel_set_pos, static_cast<jint>(0));
    env->DeleteLocalRef(bundle);

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    } else if (__builtin_expect(g_cfg.probe.enabled, 0)) {
        emit_probe("IDENT_ANDROID_ID", "Settings.Secure", it->second);
    }
}

// 标识符层：IPhoneSubInfo 的 IMEI / MEID 事务码（部分 ROM 只有其一）
bool init_telephony_ident_route(JNIEnv *env) {
    if (!g_mid_parcel_write_str || !g_mid_parcel_read_str) return false;
    // 说明：IPhoneSubInfo / IContentProvider 都是 @hide 类，FindClass 在 App ClassLoader
    // 下通常拿不到，所以不解析 TRANSACTION_* 常量，改为按 Binder 描述符匹配事务。
    if (!g_jstr_iphone_sub_info) {
        jstring local_s = env->NewStringUTF("com.android.internal.telephony.IPhoneSubInfo");
        if (env->ExceptionCheck() || !local_s) {
            env->ExceptionClear();
            return false;
        }
        g_jstr_iphone_sub_info = static_cast<jstring>(env->NewGlobalRef(local_s));
        env->DeleteLocalRef(local_s);
        if (!g_jstr_iphone_sub_info) return false;
    }
    return true;
}

bool init_content_provider_route(JNIEnv *env) {
    if (!g_mid_parcel_read_bundle || !g_mid_parcel_write_bundle) return false;
    if (!g_jstr_icontent_provider) {
        jstring ls = env->NewStringUTF("android.content.IContentProvider");
        if (env->ExceptionCheck() || !ls) { env->ExceptionClear(); return false; }
        g_jstr_icontent_provider = static_cast<jstring>(env->NewGlobalRef(ls));
        env->DeleteLocalRef(ls);
        if (!g_jstr_icontent_provider) return false;
    }
    return true;
}

} // namespace

bool needs_mediadrm_binder_route() noexcept {
    if (g_cfg.ident.prop_only) return false;
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    if (it->second.find("drm_id") == std::string::npos) return false;
    auto v = g_cfg.ident.val_map.find("DRM_ID");
    return v != g_cfg.ident.val_map.end() && v->second.size() == 64;
}

bool needs_drm_route() noexcept {
    if (g_cfg.ident.prop_only) return false;   // 仅属性面模式：不装任何 ident 钩子
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    return it->second.find("drm_id") != std::string::npos;
}

bool needs_mac_wlan_route() noexcept {
    if (g_cfg.ident.prop_only) return false;   // 仅属性面模式：不装任何 ident 钩子
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    return it->second.find("mac_wlan0") != std::string::npos;
}

bool needs_mac_bt_route() noexcept {
    if (g_cfg.ident.prop_only) return false;   // 仅属性面模式：不装任何 ident 钩子
    // 蓝牙 MAC 暂停启用。
    // IBluetooth 一个接口下混着 getAddress() / getState() / getName() / getAlias()
    // 等多个返回字符串的方法，按「值长什么样」改写必然误伤：实测 getState 的
    // "ON"/"OFF" 被换掉后目标应用启动即崩（5 秒内反复重启）。
    // 要恢复这一项，必须先拿到 getAddress 的准确事务码，只改那一个方法；
    // 在那之前这里一律返回 false，配置里就算写了 mac_bt 也不会生效。
    return false;
}

bool needs_gaid_route() noexcept {
    if (g_cfg.ident.prop_only) return false;   // 仅属性面模式：不装任何 ident 钩子
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    return it->second.find("gaid") != std::string::npos;
}

bool needs_appset_route() noexcept {
    if (g_cfg.ident.prop_only) return false;   // 仅属性面模式：不装任何 ident 钩子
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    return it->second.find("appset_id") != std::string::npos;
}

bool needs_android_id_route() noexcept {
    if (g_cfg.ident.prop_only) return false;   // 仅属性面模式：不装任何 ident 钩子
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    return it->second.find("android_id") != std::string::npos;
}

bool needs_am_mem_binder_route() noexcept {
    return g_cfg.vfs.enable_mem && g_cfg.vfs.ram_gb > 0;
}

bool needs_pm_feature_binder_route() noexcept {
    bool want_hdr = (g_cfg.build.enabled || g_cfg.gl.enabled) && g_cfg.gl.enable_hdr_spoof;
    bool want_gpu_full = g_cfg.gl.enabled &&
                         g_cfg.gl.gpu_mode == GpuSpoofMode::FULL &&
                         (g_cfg.gl.has_any_gles() || g_cfg.gl.has_any_vulkan());
    return want_hdr || want_gpu_full;
}

bool needs_telephony_ident_route() noexcept {
    if (g_cfg.ident.prop_only) return false;   // 仅属性面模式：不装任何 ident 钩子
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    return it->second.find("imei") != std::string::npos ||
           it->second.find("meid") != std::string::npos;
}

// Build.getSerial() 走 IPhoneSubInfo.getSerialForPackage，与 IMEI 同一条 Binder 路径
bool needs_serial_ident_route() noexcept {
    if (g_cfg.ident.prop_only) return false;   // 仅属性面模式：不装任何 ident 钩子
    if (!g_cfg.ident.enabled || !g_cfg.ident.java_hook) return false;
    auto it = g_cfg.ident.val_map.find("ENABLED");
    if (it == g_cfg.ident.val_map.end()) return false;
    return it->second.find("serial") != std::string::npos;
}

bool needs_binder_tx_router() noexcept {
    return needs_am_mem_binder_route() || needs_pm_feature_binder_route() ||
           needs_telephony_ident_route() || needs_serial_ident_route() ||
           needs_android_id_route() || needs_gaid_route() || needs_appset_route() ||
           needs_mac_bt_route() || needs_mac_wlan_route() || needs_drm_route() ||
           needs_mediadrm_binder_route();
}

bool install_binder_tx_router(zygisk::Api *api, JNIEnv *env) {
    if (!api || !env || !needs_binder_tx_router()) return false;
    if (g_binder_router_hooked.load(std::memory_order_acquire)) return true;

    if (!init_binder_common_refs(env)) return false;

    bool am_ready = needs_am_mem_binder_route() && init_am_meminfo_route(env);
    bool pm_ready = needs_pm_feature_binder_route() && init_pm_feature_route(env);
    bool tel_ready = (needs_telephony_ident_route() || needs_serial_ident_route()) &&
                     init_telephony_ident_route(env);
    bool aid_ready = needs_android_id_route() && init_content_provider_route(env);
    // GAID / AppSet ID 只靠接口描述符匹配，不需要额外初始化，但要参与放行判断，
    // 否则单独开这两项时 hook 不会被安装。
    const bool gaid_ready = needs_gaid_route();
    const bool appset_ready = needs_appset_route();
    const bool bt_ready = needs_mac_bt_route();
    const bool wifi_ready = needs_mac_wlan_route();
    const bool drm_ready = needs_drm_route();
    const bool drm_ba_ready = needs_mediadrm_binder_route();
    if (!am_ready && !pm_ready && !tel_ready && !aid_ready &&
        !gaid_ready && !appset_ready && !bt_ready && !wifi_ready && !drm_ready &&
        !drm_ba_ready) {
        return false;
    }

    JNINativeMethod method = {
        "transactNative",
        "(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z",
        reinterpret_cast<void *>(&hook_BinderProxy_transactNative),
    };
    api->hookJniNativeMethods(env, "android/os/BinderProxy", &method, 1);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
    }

    if (method.fnPtr != nullptr &&
        method.fnPtr != reinterpret_cast<void *>(&hook_BinderProxy_transactNative)) {
        orig_BinderProxy_transactNative = reinterpret_cast<PFN_BinderProxy_transactNative>(method.fnPtr);
        g_binder_router_hooked.store(true, std::memory_order_release);
        if (am_ready) g_binder_mem_hooked.store(true, std::memory_order_release);
        if (pm_ready) g_binder_pm_hooked.store(true, std::memory_order_release);

        emit_probe("BINDER_ROUTER", "BinderProxy.transactNative",
                   "am_mem=" + std::string(am_ready ? "1" : "0") +
                       "(tx=" + std::to_string(g_tx_get_memory_info) + ")" +
                       " pm_feat=" + std::string(pm_ready ? "1" : "0") +
                       "(tx=" + std::to_string(g_tx_has_system_feature) + ")" +
                       " ident_imei=" + std::string(tel_ready ? "1" : "0") +
                       "(tx=" + std::to_string(g_tx_get_imei_for_slot) + ")");
        return true;
    }
    return false;
}

} // namespace mirage
