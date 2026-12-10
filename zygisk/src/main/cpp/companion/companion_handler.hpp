// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <cstdint>

namespace mirage {

// SCM_RIGHTS 通道位图标志
constexpr uint8_t kChanBitVfs = 1u << 0;
constexpr uint8_t kChanBitLog = 1u << 1;

// Stage 5 Java/Binder 实效位图
constexpr uint8_t kJavaBitGles    = 1u << 0;
constexpr uint8_t kJavaBitMem     = 1u << 1;
constexpr uint8_t kJavaBitDisplay = 1u << 2;
constexpr uint8_t kJavaBitPmFeat  = 1u << 3;

void companion_handler(int fd);

} // namespace mirage
