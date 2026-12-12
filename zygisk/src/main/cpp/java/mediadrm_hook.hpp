// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: Widevine deviceUniqueId spoof
#pragma once

#include <sys/types.h>
#include <jni.h>

#include "zygisk.hpp"

namespace mirage {

bool needs_mediadrm_hook() noexcept;

// 安装 Widevine deviceUniqueId 拦截。
// 注意：内部不会在调用线程上做 FindClass，而是登记请求，由延迟线程在
// 应用完成启动后再安装——启动早期加载 android.media.MediaDrm 会触发
// DRM 服务初始化，实测会让目标应用启动即崩。
bool request_mediadrm_hook(zygisk::Api *api, JNIEnv *env);

} // namespace mirage
