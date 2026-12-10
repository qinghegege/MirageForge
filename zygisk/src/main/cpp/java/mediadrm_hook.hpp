// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: Widevine deviceUniqueId spoof (JNI layer)
#pragma once

#include <sys/types.h>
#include <jni.h>

#include "zygisk.hpp"

namespace mirage {

// 是否需要在本进程安装 MediaDrm hook
bool needs_mediadrm_hook() noexcept;

// 拦截 android.media.MediaDrm 的 native_getStringProperty。
// MediaDrm 的取值最终走 native Binder（BpMediaDrm），Java 层的 BinderProxy
// 钩子看不到，但 JNI 方法本身仍是 java 侧可见的，直接在 JNI 层换返回值。
bool install_mediadrm_hook(zygisk::Api *api, JNIEnv *env);

} // namespace mirage
