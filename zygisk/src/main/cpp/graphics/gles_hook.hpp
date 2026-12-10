// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <atomic>
#include <jni.h>
#include <sys/types.h>
#include "zygisk.hpp"

namespace mirage {

using GLenum  = unsigned int;
using GLubyte = unsigned char;
using GLuint  = unsigned int;
using __eglMustCastToProperFunctionPointerType = void (*)(void);

extern const GLubyte *(*orig_glGetString)(GLenum name);
extern __eglMustCastToProperFunctionPointerType (*orig_eglGetProcAddress)(const char *procname);
extern std::atomic<bool> g_java_gles_hooked;

void init_gles_symbols();

const GLubyte *hook_glGetString(GLenum name);
__eglMustCastToProperFunctionPointerType hook_eglGetProcAddress(const char *procname);

bool install_java_gles_hooks(zygisk::Api *api, JNIEnv *env);

} // namespace mirage
