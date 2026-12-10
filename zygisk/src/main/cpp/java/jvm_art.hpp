// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <atomic>
#include <jni.h>

namespace mirage {

extern JavaVM *g_jvm;
extern std::atomic<bool> g_post_specialized;
extern std::atomic<bool> g_fps_spoof_applied;

void try_lazy_spoof_display_modes();
void reflect_java_build_fields(JNIEnv *env);

} // namespace mirage
