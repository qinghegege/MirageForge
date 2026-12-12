// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#pragma once

#include <atomic>
#include <jni.h>
#include <sys/types.h>
#include "zygisk.hpp"

namespace mirage {

extern std::atomic<bool> g_binder_router_hooked;
extern std::atomic<bool> g_binder_mem_hooked;
extern std::atomic<bool> g_binder_pm_hooked;

bool needs_am_mem_binder_route() noexcept;
bool needs_pm_feature_binder_route() noexcept;
bool needs_telephony_ident_route() noexcept;
bool needs_serial_ident_route() noexcept;
bool needs_android_id_route() noexcept;
bool needs_gaid_route() noexcept;
bool needs_appset_route() noexcept;
bool needs_mac_bt_route() noexcept;
bool needs_mac_wlan_route() noexcept;
bool needs_drm_route() noexcept;
bool needs_mediadrm_binder_route() noexcept;
bool needs_binder_tx_router() noexcept;

bool install_binder_tx_router(zygisk::Api *api, JNIEnv *env);

} // namespace mirage
