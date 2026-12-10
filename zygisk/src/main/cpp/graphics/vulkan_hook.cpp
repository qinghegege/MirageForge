// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

#include "graphics/vulkan_hook.hpp"

#include <algorithm>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include "core/config.hpp"
#include "core/logger.hpp"

namespace mirage {

PFN_vkGetInstanceProcAddr          orig_vkGetInstanceProcAddr          = nullptr;
PFN_vkGetPhysicalDeviceProperties  orig_vkGetPhysicalDeviceProperties  = nullptr;
PFN_vkGetPhysicalDeviceProperties2 orig_vkGetPhysicalDeviceProperties2 = nullptr;

namespace {

constexpr uint32_t VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES = 1000196000U;

void ensure_vulkan_symbols_loaded() {
    auto cur_gipa  = __atomic_load_n(&orig_vkGetInstanceProcAddr, __ATOMIC_ACQUIRE);
    auto cur_gpdp  = __atomic_load_n(&orig_vkGetPhysicalDeviceProperties, __ATOMIC_ACQUIRE);
    auto cur_gpdp2 = __atomic_load_n(&orig_vkGetPhysicalDeviceProperties2, __ATOMIC_ACQUIRE);

    if (cur_gipa == hook_vkGetInstanceProcAddr) {
        __atomic_store_n(&orig_vkGetInstanceProcAddr, nullptr, __ATOMIC_RELEASE);
        cur_gipa = nullptr;
    }
    if (cur_gpdp == hook_vkGetPhysicalDeviceProperties) {
        __atomic_store_n(&orig_vkGetPhysicalDeviceProperties, nullptr, __ATOMIC_RELEASE);
        cur_gpdp = nullptr;
    }
    if (cur_gpdp2 == hook_vkGetPhysicalDeviceProperties2) {
        __atomic_store_n(&orig_vkGetPhysicalDeviceProperties2, nullptr, __ATOMIC_RELEASE);
        cur_gpdp2 = nullptr;
    }

    if (cur_gipa && cur_gpdp && cur_gpdp2) {
        return;
    }

    ErrnoRestorer errno_guard;
    init_raw_dlsym_symbols();

    void *vk_handle = dlopen("libvulkan.so", RTLD_NOW | RTLD_NOLOAD);
    if (!vk_handle) {
        vk_handle = RTLD_DEFAULT;
    }
    const void *caller = reinterpret_cast<const void *>(&ensure_vulkan_symbols_loaded);

    if (!cur_gipa) {
        auto fn = reinterpret_cast<PFN_vkGetInstanceProcAddr>(
            raw_dlsym_lookup(vk_handle, "vkGetInstanceProcAddr", caller));
        if (fn && fn != hook_vkGetInstanceProcAddr) {
            __atomic_store_n(&orig_vkGetInstanceProcAddr, fn, __ATOMIC_RELEASE);
        }
    }
    if (!cur_gpdp) {
        auto fn = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(
            raw_dlsym_lookup(vk_handle, "vkGetPhysicalDeviceProperties", caller));
        if (fn && fn != hook_vkGetPhysicalDeviceProperties) {
            __atomic_store_n(&orig_vkGetPhysicalDeviceProperties, fn, __ATOMIC_RELEASE);
        }
    }
    if (!cur_gpdp2) {
        auto fn = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
            raw_dlsym_lookup(vk_handle, "vkGetPhysicalDeviceProperties2", caller));
        if (!fn) {
            fn = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
                raw_dlsym_lookup(vk_handle, "vkGetPhysicalDeviceProperties2KHR", caller));
        }
        if (fn && fn != hook_vkGetPhysicalDeviceProperties2) {
            __atomic_store_n(&orig_vkGetPhysicalDeviceProperties2, fn, __ATOMIC_RELEASE);
        }
    }
}

// 未知或未配置的 vendor_id 返回 0（不覆写 driverID），绝不静默伪造高通 ID
uint32_t resolve_vk_driver_id(uint32_t vendor_id) noexcept {
    switch (vendor_id) {
        case 0x5143U: return 8U;  // VK_DRIVER_ID_QUALCOMM_PROPRIETARY
        case 0x13B5U: return 9U;  // VK_DRIVER_ID_ARM_PROPRIETARY
        case 0x1010U: return 7U;  // VK_DRIVER_ID_IMAGINATION_PROPRIETARY
        case 0x144DU: return 19U; // VK_DRIVER_ID_SAMSUNG_PROPRIETARY
        default:      return 0U;
    }
}

// 应用层边界 Vulkan 属性伪装（严守「未填即 0 改动」）：
// - SAFE 模式：仅在显式配置了 VULKAN:DEVICE_NAME 时覆写 deviceName，保留宿主机真实 ID/版本/驱动信息
// - FULL 模式：仅覆写已显式配置的字段，apiVersion 严格向下钳位防虚标崩溃
void spoof_vulkan_props_struct(VkPhysicalDevicePropertiesCompat *props) {
    if (!props || !g_cfg.gl.enabled || !g_cfg.gl.has_any_vulkan()) return;

    if (!g_cfg.gl.vk_device_name.empty()) {
        std::strncpy(props->deviceName, g_cfg.gl.vk_device_name.c_str(), VK_MAX_PHYSICAL_DEVICE_NAME_SIZE - 1);
        props->deviceName[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE - 1] = '\0';
    }

    if (g_cfg.gl.gpu_mode == GpuSpoofMode::FULL) {
        if (props->apiVersion != 0 && g_cfg.gl.vk_api_version_packed != 0) {
            props->apiVersion = std::min(props->apiVersion, g_cfg.gl.vk_api_version_packed);
        }
        if (g_cfg.gl.vk_vendor_id != 0) {
            props->vendorID = g_cfg.gl.vk_vendor_id;
        }
        if (g_cfg.gl.vk_device_id != 0) {
            props->deviceID = g_cfg.gl.vk_device_id;
        }
        if (g_cfg.gl.vk_driver_version_packed != 0) {
            props->driverVersion = g_cfg.gl.vk_driver_version_packed;
        }
    }

    ScopedHookGuard guard;
    if (guard) {
        emit_probe("VULKAN", "VkPhysicalDeviceProperties.deviceName",
                   std::string(props->deviceName) + " [" + gpu_mode_to_str(g_cfg.gl.gpu_mode) + "]");
    }
}

void spoof_vulkan_pnext_chain(void *pNext) {
    if (!pNext || !g_cfg.gl.enabled || g_cfg.gl.gpu_mode != GpuSpoofMode::FULL) return;
    auto *curr = static_cast<VkBaseOutStructureCompat *>(pNext);
    int depth = 0;
    while (curr && depth++ < 16) {
        if (curr->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES) {
            auto *drv = reinterpret_cast<VkPhysicalDeviceDriverPropertiesCompat *>(curr);
            uint32_t resolved_drv_id = resolve_vk_driver_id(g_cfg.gl.vk_vendor_id);
            if (resolved_drv_id != 0) {
                drv->driverID = resolved_drv_id;
            }
            if (!g_cfg.gl.vk_driver_name.empty()) {
                std::strncpy(drv->driverName, g_cfg.gl.vk_driver_name.c_str(), VK_MAX_DRIVER_NAME_SIZE - 1);
                drv->driverName[VK_MAX_DRIVER_NAME_SIZE - 1] = '\0';
            }
            if (!g_cfg.gl.vk_driver_info.empty()) {
                std::strncpy(drv->driverInfo, g_cfg.gl.vk_driver_info.c_str(), VK_MAX_DRIVER_INFO_SIZE - 1);
                drv->driverInfo[VK_MAX_DRIVER_INFO_SIZE - 1] = '\0';
            }
        }
        curr = curr->pNext;
    }
}

} // namespace

void init_vulkan_symbols() {
    init_raw_dlsym_symbols();
    if (!g_cfg.gl.enabled || !g_cfg.gl.has_any_vulkan()) return;
    ensure_vulkan_symbols_loaded();
}

void hook_vkGetPhysicalDeviceProperties(void *physicalDevice, VkPhysicalDevicePropertiesCompat *pProperties) {
    ensure_vulkan_symbols_loaded();
    auto fn = __atomic_load_n(&orig_vkGetPhysicalDeviceProperties, __ATOMIC_ACQUIRE);
    if (fn && fn != hook_vkGetPhysicalDeviceProperties) {
        fn(physicalDevice, pProperties);
        spoof_vulkan_props_struct(pProperties);
    }
}

void hook_vkGetPhysicalDeviceProperties2(void *physicalDevice, VkPhysicalDeviceProperties2Compat *pProperties) {
    ensure_vulkan_symbols_loaded();
    auto fn2 = __atomic_load_n(&orig_vkGetPhysicalDeviceProperties2, __ATOMIC_ACQUIRE);
    if (!fn2) {
        auto gipa = __atomic_load_n(&orig_vkGetInstanceProcAddr, __ATOMIC_ACQUIRE);
        if (gipa && gipa != hook_vkGetInstanceProcAddr) {
            auto resolved = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
                gipa(nullptr, "vkGetPhysicalDeviceProperties2"));
            if (resolved && resolved != hook_vkGetPhysicalDeviceProperties2) {
                __atomic_store_n(&orig_vkGetPhysicalDeviceProperties2, resolved, __ATOMIC_RELEASE);
                fn2 = resolved;
            }
        }
    }

    if (fn2 && fn2 != hook_vkGetPhysicalDeviceProperties2) {
        fn2(physicalDevice, pProperties);
        if (pProperties) {
            spoof_vulkan_props_struct(&pProperties->properties);
            spoof_vulkan_pnext_chain(pProperties->pNext);
        }
        return;
    }

    auto fn1 = __atomic_load_n(&orig_vkGetPhysicalDeviceProperties, __ATOMIC_ACQUIRE);
    if (fn1 && fn1 != hook_vkGetPhysicalDeviceProperties && pProperties) {
        fn1(physicalDevice, &pProperties->properties);
        spoof_vulkan_props_struct(&pProperties->properties);
        spoof_vulkan_pnext_chain(pProperties->pNext);
    }
}

PFN_vkVoidFunction hook_vkGetInstanceProcAddr(void *instance, const char *pName) {
    ensure_vulkan_symbols_loaded();
    auto gipa = __atomic_load_n(&orig_vkGetInstanceProcAddr, __ATOMIC_ACQUIRE);
    PFN_vkVoidFunction real_fn = (gipa && gipa != hook_vkGetInstanceProcAddr) ? gipa(instance, pName) : nullptr;
    if (!pName || !g_cfg.gl.enabled || !g_cfg.gl.has_any_vulkan()) return real_fn;

    if (std::strcmp(pName, "vkGetInstanceProcAddr") == 0) {
        return real_fn ? reinterpret_cast<PFN_vkVoidFunction>(hook_vkGetInstanceProcAddr) : nullptr;
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceProperties") == 0) {
        if (!real_fn) return nullptr;
        auto fn = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(real_fn);
        if (fn != hook_vkGetPhysicalDeviceProperties) {
            __atomic_store_n(&orig_vkGetPhysicalDeviceProperties, fn, __ATOMIC_RELEASE);
        }
        return reinterpret_cast<PFN_vkVoidFunction>(hook_vkGetPhysicalDeviceProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) {
        if (!real_fn) return nullptr;
        auto fn = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(real_fn);
        if (fn != hook_vkGetPhysicalDeviceProperties2) {
            __atomic_store_n(&orig_vkGetPhysicalDeviceProperties2, fn, __ATOMIC_RELEASE);
        }
        return reinterpret_cast<PFN_vkVoidFunction>(hook_vkGetPhysicalDeviceProperties2);
    }
    return real_fn;
}

} // namespace mirage
