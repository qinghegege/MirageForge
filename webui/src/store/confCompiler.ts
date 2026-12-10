// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

import {
  isAppOverridesEmpty,
  normalizeAppOverrides,
  sanitizeGpuMode,
  sanitizeProcessRules,
  sanitizeProcessScope,
  sanitizePropMode,
  sanitizeRefreshRate,
  type AppRoute,
  type DeviceTemplate,
} from './types';

export function encodeBase64Std(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function encodeBase64Url(text: string): string {
  return encodeBase64Std(text)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function cleanStr(v: unknown): string {
  return typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v);
}

function cleanInt(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0;
}

/**
 * 零侵入模板字段归一化：
 * 严格仅保证字段类型完整（缺失项归为 "" 或 0），绝不静默脑补任何默认假值或跨后端借值。
 */
export function normalizeTemplateFields(raw: Partial<DeviceTemplate>): DeviceTemplate {
  return {
    id: cleanStr(raw.id),
    name: cleanStr(raw.name),
    MODEL: cleanStr(raw.MODEL),
    BRAND: cleanStr(raw.BRAND),
    MANUFACTURER: cleanStr(raw.MANUFACTURER),
    DEVICE: cleanStr(raw.DEVICE),
    PRODUCT: cleanStr(raw.PRODUCT),
    BOARD: cleanStr(raw.BOARD),
    HARDWARE: cleanStr(raw.HARDWARE),
    BOOTLOADER: cleanStr(raw.BOOTLOADER),
    SOC_MANUFACTURER: cleanStr(raw.SOC_MANUFACTURER),
    SOC_MODEL: cleanStr(raw.SOC_MODEL),
    SUPPORTED_ABIS: cleanStr(raw.SUPPORTED_ABIS),
    BUILD_ID: cleanStr(raw.BUILD_ID),
    DISPLAY_ID: cleanStr(raw.DISPLAY_ID),
    INCREMENTAL: cleanStr(raw.INCREMENTAL),
    BUILD_HOST: cleanStr(raw.BUILD_HOST),
    BUILD_USER: cleanStr(raw.BUILD_USER),
    BUILD_TIME: cleanStr(raw.BUILD_TIME),
    RELEASE: cleanStr(raw.RELEASE),
    SDK_INT: cleanStr(raw.SDK_INT),
    SECURITY_PATCH: cleanStr(raw.SECURITY_PATCH),
    FINGERPRINT: cleanStr(raw.FINGERPRINT),
    GL_VENDOR: cleanStr(raw.GL_VENDOR),
    GL_RENDERER: cleanStr(raw.GL_RENDERER),
    GL_VERSION: cleanStr(raw.GL_VERSION),
    VK_DEVICE_NAME: cleanStr(raw.VK_DEVICE_NAME),
    VK_VENDOR_ID: cleanStr(raw.VK_VENDOR_ID),
    VK_DEVICE_ID: cleanStr(raw.VK_DEVICE_ID),
    VK_API_VERSION: cleanStr(raw.VK_API_VERSION),
    VK_DRIVER_VERSION: cleanStr(raw.VK_DRIVER_VERSION),
    VK_DRIVER_NAME: cleanStr(raw.VK_DRIVER_NAME),
    VK_DRIVER_INFO: cleanStr(raw.VK_DRIVER_INFO),
    OCL_DEVICE_NAME: cleanStr(raw.OCL_DEVICE_NAME),
    OCL_VENDOR: cleanStr(raw.OCL_VENDOR),
    OCL_PLATFORM_NAME: cleanStr(raw.OCL_PLATFORM_NAME),
    OCL_VERSION: cleanStr(raw.OCL_VERSION),
    OCL_DRIVER_VERSION: cleanStr(raw.OCL_DRIVER_VERSION),
    OCL_VENDOR_ID: cleanStr(raw.OCL_VENDOR_ID),
    OCL_COMPUTE_UNITS: cleanInt(raw.OCL_COMPUTE_UNITS),
    OCL_MAX_CLOCK_MHZ: cleanInt(raw.OCL_MAX_CLOCK_MHZ),
    MAX_REFRESH_RATE: sanitizeRefreshRate(raw.MAX_REFRESH_RATE),
    CPU_HARDWARE: cleanStr(raw.CPU_HARDWARE),
    CPU_CORES: cleanInt(raw.CPU_CORES),
    CPU_MAX_FREQ: cleanInt(raw.CPU_MAX_FREQ),
    CPU_CLUSTERS: cleanStr(raw.CPU_CLUSTERS),
    RAM_GB: cleanInt(raw.RAM_GB),
    DDR_TYPE: cleanStr(raw.DDR_TYPE),
    DDR_VENDOR: cleanStr(raw.DDR_VENDOR),
    SOC_ID: cleanStr(raw.SOC_ID),
    SOC_MACHINE: cleanStr(raw.SOC_MACHINE),
    KERNEL_RELEASE: cleanStr(raw.KERNEL_RELEASE),
    KERNEL_VERSION: cleanStr(raw.KERNEL_VERSION),
    CUSTOM_PROPS: cleanStr(raw.CUSTOM_PROPS),
  };
}

/** 兼容旧导出名，内部已改为零侵入归一化 */
export const normalizeTemplateVulkanFields = normalizeTemplateFields;

export function normalizeAppRoute(raw: Partial<AppRoute> & { tplId: string }): AppRoute {
  const build = raw.build !== false;
  const legacyVfs = raw.vfs !== false;
  const cpu = typeof raw.cpu === 'boolean' ? raw.cpu : legacyVfs;
  const mem = typeof raw.mem === 'boolean' ? raw.mem : legacyVfs;
  const vfsNodes = typeof raw.vfsNodes === 'boolean' ? raw.vfsNodes : legacyVfs;
  const vfs = cpu || mem || vfsNodes;
  const gl = raw.gl !== false;

  const resolvedMode = raw.propMode
    ? sanitizePropMode(raw.propMode)
    : raw.cowProp
    ? 'cow'
    : 'hook';
  const propMode = build ? resolvedMode : 'hook';
  const gpuMode = gl ? sanitizeGpuMode(raw.gpuMode) : 'safe';
  const processScope = sanitizeProcessScope(raw.processScope);
  const processRules = sanitizeProcessRules(raw.processRules);
  const overrides = normalizeAppOverrides(raw.overrides);
  const ident = Boolean(raw.ident);
  const identSeed = String(raw.identSeed || '').trim();
  const identCustom = String(raw.identCustom || '').trim();
  const identJavaHook = Boolean(raw.identJavaHook);
  const identPropOnly = Boolean(raw.identPropOnly);
  const identEnabled = String(raw.identEnabled || '').trim();

  const out: AppRoute = {
    tplId: String(raw.tplId),
    build,
    propMode,
    cowProp: build && propMode === 'cow',
    gl,
    gpuMode,
    vfs,
    cpu,
    mem,
    vfsNodes,
    probe: Boolean(raw.probe),
    ident,
    ...(identSeed ? { identSeed } : {}),
    ...(identCustom ? { identCustom } : {}),
    ...(identJavaHook ? { identJavaHook } : {}),
    ...(identPropOnly ? { identPropOnly } : {}),
    ...(identEnabled ? { identEnabled } : {}),
    sdkSpoof: Boolean(raw.sdkSpoof) && build,
    hdrSpoof: Boolean(raw.hdrSpoof) && (build || gl),
    refreshRate: build || gl ? sanitizeRefreshRate(raw.refreshRate) : 0,
    // 标识符层同样依赖私有挂载命名空间，即使不开 CPU/内存节点也要保留 mountNs
    mountNs: Boolean(raw.mountNs) && (vfs || ident),
    processScope,
  };
  if (processRules.length > 0) {
    out.processRules = processRules;
  }
  if (!isAppOverridesEmpty(overrides)) {
    out.overrides = overrides;
  }
  return out;
}

export function isRouteAnyEnabled(r: AppRoute): boolean {
  return Boolean(r.build || r.gl || r.cpu || r.mem || r.vfsNodes || r.probe || r.ident);
}

function parseFingerprintTypeTags(fp: string): [string, string] | null {
  const trimmed = fp.trim();
  const colonPos = trimmed.lastIndexOf(':');
  if (colonPos < 0) return null;
  const tail = trimmed.slice(colonPos + 1);
  const slash = tail.indexOf('/');
  if (slash <= 0) return null;
  const bt = tail.slice(0, slash).trim();
  const tg = tail.slice(slash + 1).trim();
  return bt && tg ? [bt, tg] : null;
}

/**
 * 与 Rust cli/src/compiler.rs 保持完全对齐的零侵入编译预览函数
 * （真机落盘统一由 Rust CLI 执行，此函数仅用于前端预览 / 兼容导出）
 */
export function compileModularConfInTs(rawTpl: DeviceTemplate, rawRoute: AppRoute): string {
  const tpl = normalizeTemplateFields(rawTpl);
  const route = normalizeAppRoute(rawRoute);
  const lines: string[] = [];
  const push = (k: string, v: string | number | undefined) => {
    const kt = k.trim();
    const vt = v === undefined ? '' : String(v).trim();
    if (kt && vt.length > 0) {
      lines.push(`${kt}=${vt}`);
    }
  };

  const propMode = route.build ? route.propMode : 'hook';
  const gpuMode = route.gl ? route.gpuMode : 'safe';
  const anyVfs = route.cpu || route.mem || route.vfsNodes;
  const effectiveFps = sanitizeRefreshRate(route.refreshRate);
  const enableHdr = (route.build || route.gl) && route.hdrSpoof;

  push('META:ENABLE_BUILD', route.build ? '1' : '0');
  push('META:PROP_MODE', propMode);
  push('META:ENABLE_COW_PROP', route.build && propMode === 'cow' ? '1' : '0');
  push('META:ENABLE_GL', route.gl ? '1' : '0');
  if (route.gl) push('META:GPU_MODE', gpuMode);
  push('META:ENABLE_HDR', enableHdr ? '1' : '0');
  push('META:ENABLE_VFS', anyVfs ? '1' : '0');
  push('META:ENABLE_CPU', route.cpu ? '1' : '0');
  push('META:ENABLE_MEM', route.mem ? '1' : '0');
  push('META:ENABLE_VFS_NODES', route.vfsNodes ? '1' : '0');
  push('META:ENABLE_MOUNT_NS', anyVfs && route.mountNs ? '1' : '0');
  push('META:ENABLE_PROBE', route.probe ? '1' : '0');
  push('META:FORCE_SPOOF_SDK', route.build && route.sdkSpoof ? '1' : '0');
  push('META:PROCESS_SCOPE', route.processScope);
  if (route.processScope === 'custom' && route.processRules) {
    push('META:PROCESS_RULES', route.processRules);
  }
  if ((route.build || route.gl) && effectiveFps >= 90) {
    push('META:REFRESH_RATE', effectiveFps);
  }

  if (route.gl) {
    push('GLES:VENDOR', tpl.GL_VENDOR);
    push('GLES:RENDERER', tpl.GL_RENDERER);
    push('GLES:VERSION', tpl.GL_VERSION);
    if (effectiveFps >= 90) push('GLES:REFRESH_RATE', effectiveFps);

    push('VULKAN:DEVICE_NAME', tpl.VK_DEVICE_NAME);
    push('VULKAN:VENDOR_ID', tpl.VK_VENDOR_ID);
    push('VULKAN:DEVICE_ID', tpl.VK_DEVICE_ID);
    push('VULKAN:API_VERSION', tpl.VK_API_VERSION);
    push('VULKAN:DRIVER_VERSION', tpl.VK_DRIVER_VERSION);
    push('VULKAN:DRIVER_NAME', tpl.VK_DRIVER_NAME);
    push('VULKAN:DRIVER_INFO', tpl.VK_DRIVER_INFO);

    push('OPENCL:DEVICE_NAME', tpl.OCL_DEVICE_NAME);
    push('OPENCL:VENDOR', tpl.OCL_VENDOR);
    push('OPENCL:PLATFORM_NAME', tpl.OCL_PLATFORM_NAME);
    push('OPENCL:VERSION', tpl.OCL_VERSION);
    push('OPENCL:DRIVER_VERSION', tpl.OCL_DRIVER_VERSION);
    push('OPENCL:VENDOR_ID', tpl.OCL_VENDOR_ID);
    if (tpl.OCL_COMPUTE_UNITS > 0) push('OPENCL:COMPUTE_UNITS', tpl.OCL_COMPUTE_UNITS);
    if (tpl.OCL_MAX_CLOCK_MHZ > 0) push('OPENCL:MAX_CLOCK_MHZ', tpl.OCL_MAX_CLOCK_MHZ);
  }

  const ramGb = route.overrides?.ramGb && route.overrides.ramGb > 0 ? route.overrides.ramGb : tpl.RAM_GB;
  const cpuCores = route.overrides?.cpuCores && route.overrides.cpuCores > 0 ? route.overrides.cpuCores : tpl.CPU_CORES;

  if (route.cpu || route.vfsNodes) {
    push('VFS:CPU_HARDWARE', tpl.CPU_HARDWARE);
    if (cpuCores > 0) push('VFS:CPU_CORES', cpuCores);
    if (tpl.CPU_MAX_FREQ > 0) push('VFS:CPU_MAX_FREQ', tpl.CPU_MAX_FREQ);
    push('VFS:CPU_CLUSTERS', tpl.CPU_CLUSTERS);
    push('VFS:SOC_ID', tpl.SOC_ID);
    push('VFS:SOC_MACHINE', tpl.SOC_MACHINE);
    push('VFS:KERNEL_RELEASE', tpl.KERNEL_RELEASE);
    push('VFS:KERNEL_VERSION', tpl.KERNEL_VERSION);
  }

  if (route.mem) {
    if (ramGb > 0) push('VFS:RAM_GB', ramGb);
    push('VFS:DDR_TYPE', tpl.DDR_TYPE);
    push('VFS:DDR_VENDOR', tpl.DDR_VENDOR);
  }

  if (route.build) {
    push('BUILD:MODEL', tpl.MODEL);
    push('BUILD:BRAND', tpl.BRAND);
    push('BUILD:MANUFACTURER', tpl.MANUFACTURER);
    push('BUILD:DEVICE', tpl.DEVICE);
    push('BUILD:PRODUCT', tpl.PRODUCT);
    push('BUILD:HARDWARE', tpl.HARDWARE);
    push('BUILD:BOARD', tpl.BOARD);
    push('BUILD:BOOTLOADER', tpl.BOOTLOADER);
    push('BUILD:SOC_MANUFACTURER', tpl.SOC_MANUFACTURER);
    push('BUILD:SOC_MODEL', tpl.SOC_MODEL);
    push('BUILD:ID', tpl.BUILD_ID);
    push('BUILD:DISPLAY', tpl.DISPLAY_ID);
    push('BUILD:HOST', tpl.BUILD_HOST);
    push('BUILD:USER', tpl.BUILD_USER);
    push('BUILD:FINGERPRINT', tpl.FINGERPRINT);

    const fpPair = parseFingerprintTypeTags(tpl.FINGERPRINT);
    if (fpPair) {
      push('BUILD:TYPE', fpPair[0]);
      push('BUILD:TAGS', fpPair[1]);
      push('ro.build.type', fpPair[0]);
      push('ro.build.tags', fpPair[1]);
    }

    const btMs = parseInt(tpl.BUILD_TIME.trim(), 10);
    if (Number.isFinite(btMs) && btMs > 0) {
      push('BUILD:TIME', btMs);
      push('ro.build.date.utc', Math.floor(btMs / 1000));
    }

    const abiList = tpl.SUPPORTED_ABIS.split(',').map((s) => s.trim()).filter(Boolean);
    if (abiList.length > 0) {
      const joined = abiList.join(',');
      const a64 = abiList.filter((a) => a.includes('64'));
      const a32 = abiList.filter((a) => !a.includes('64'));
      push('BUILD:SUPPORTED_ABIS', joined);
      push('ro.product.cpu.abi', abiList[0]);
      push('ro.product.cpu.abilist', joined);
      if (a64.length > 0) {
        push('BUILD:SUPPORTED_64_BIT_ABIS', a64.join(','));
        push('ro.product.cpu.abilist64', a64.join(','));
      }
      if (a32.length > 0) {
        push('BUILD:SUPPORTED_32_BIT_ABIS', a32.join(','));
        push('ro.product.cpu.abilist32', a32.join(','));
      }
    }

    push('VERSION:INCREMENTAL', tpl.INCREMENTAL);
    push('VERSION:SECURITY_PATCH', tpl.SECURITY_PATCH);
    if (route.sdkSpoof) {
      if (tpl.SDK_INT.trim()) {
        push('VERSION:CODENAME', 'REL');
        push('VERSION:PREVIEW_SDK_INT', '0');
        push('VERSION:SDK_INT', tpl.SDK_INT);
        push('VERSION:DEVICE_INITIAL_SDK_INT', tpl.SDK_INT);
      }
      push('VERSION:RELEASE', tpl.RELEASE);
    }

    for (const part of ['', 'system.', 'vendor.', 'odm.', 'product.', 'system_ext.']) {
      push(`ro.product.${part}model`, tpl.MODEL);
      push(`ro.product.${part}brand`, tpl.BRAND);
      push(`ro.product.${part}manufacturer`, tpl.MANUFACTURER);
      push(`ro.product.${part}device`, tpl.DEVICE);
      push(`ro.product.${part}name`, tpl.PRODUCT);
      push(`ro.${part}build.id`, tpl.BUILD_ID);
      push(`ro.${part}build.display.id`, tpl.DISPLAY_ID);
      push(`ro.${part}build.version.incremental`, tpl.INCREMENTAL);
      push(`ro.${part}build.fingerprint`, tpl.FINGERPRINT);
    }
    push('ro.product.build.id', tpl.BUILD_ID);
    push('ro.product.build.fingerprint', tpl.FINGERPRINT);
    push('ro.product.build.version.incremental', tpl.INCREMENTAL);
    push('ro.build.product', tpl.DEVICE);
    push('ro.product.board', tpl.BOARD);
    push('ro.board.platform', tpl.BOARD);
    push('ro.hardware', tpl.HARDWARE);
    push('ro.boot.hardware', tpl.HARDWARE);
    push('ro.bootloader', tpl.BOOTLOADER);
    push('ro.boot.bootloader', tpl.BOOTLOADER);
    push('ro.soc.manufacturer', tpl.SOC_MANUFACTURER);
    push('ro.soc.model', tpl.SOC_MODEL);
    push('ro.build.host', tpl.BUILD_HOST);
    push('ro.build.user', tpl.BUILD_USER);
    push('ro.build.version.security_patch', tpl.SECURITY_PATCH);
    push('ro.vendor.build.security_patch', tpl.SECURITY_PATCH);

    if (route.mem) {
      const ddrType = tpl.DDR_TYPE.trim();
      const ddrVendor = tpl.DDR_VENDOR.trim();
      if (ramGb > 0) {
        const ramStr = `${ramGb}GB`;
        push('ro.boot.ddr_size', ramStr);
        push('ro.boot.ramsize', ramStr);
        push('ro.boot.memsize', ramStr);
        push('ro.vendor.hw.ram', ramStr);
        push('ro.product.ram', ramStr);
        push('ro.config.ram_size', ramGb * 1024);
        push('ro.sys.ram_size', ramStr);
        push('persist.sys.ram_size', ramStr);
        if (ddrVendor && ddrType) {
          const ddrFull = `${ramStr},${ddrVendor},${ddrType}`;
          push('ro.boot.hardware.ddr', ddrFull);
          push('ro.boot.ddr_info', ddrFull);
          push('ro.hardware.ddr', ddrFull);
        }
      }
      if (ddrType) push('ro.boot.ddr_type', ddrType);
    }

    if (route.sdkSpoof) {
      for (const part of ['', 'system.', 'vendor.', 'odm.', 'product.', 'system_ext.']) {
        push(`ro.${part}build.version.release`, tpl.RELEASE);
        push(`ro.${part}build.version.sdk`, tpl.SDK_INT);
      }
    }

    // 自定义属性池：100% 原样保留用户手写的所有 key=value（含 =0）
    const appendCustomBlock = (block?: string) => {
      if (!block) return;
      for (const raw of block.split(/\r?\n/)) {
        const tr = raw.trim();
        if (!tr || tr.startsWith('#')) continue;
        const eq = tr.indexOf('=');
        if (eq > 0) {
          const k = tr.slice(0, eq).trim();
          if (!k || k.includes('lcd_density') || k.endsWith('.dpi')) continue;
          if (
            !route.sdkSpoof &&
            (k.includes('build.version.sdk') ||
              k.includes('build.version.release') ||
              k.includes('first_api_level') ||
              k.includes('preview_sdk') ||
              k.includes('version.codename'))
          ) {
            continue;
          }
          lines.push(tr);
        }
      }
    };

    appendCustomBlock(tpl.CUSTOM_PROPS);
    appendCustomBlock(route.overrides?.customProps);
  }

  return lines.join('\n') + '\n';
}
