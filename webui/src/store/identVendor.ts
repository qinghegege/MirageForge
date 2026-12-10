// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: vendor-aware identifier generators
//
// 目标：伪装出来的标识符必须和所选机型「同源」。
// 一个 OPPO Find X8 Pro 不该出现三星风格的 SM 序列号，
// 也不该用本地管理位 MAC（真实设备的 MAC 是全局唯一的）。

export interface VendorProfile {
  /** 序列号前缀；尽量贴真实格式 */
  serialPrefix: string;
  /** 序列号总长度 */
  serialLen: number;
  /** IMEI 的 TAC 前缀（前 6~8 位，标识厂商与机型段） */
  imeiTac: string;
  /** 常见 OUI，用于拼出看起来像真实网卡的 MAC */
  ouis: string[];
}

const GENERIC: VendorProfile = {
  serialPrefix: '9',
  serialLen: 12,
  imeiTac: '86123456',
  ouis: ['3C:5A:B4', 'A4:50:46', '94:65:9C'],
};

const PROFILES: Record<string, VendorProfile> = {
  oppo: {
    // OPPO/一加/realme 常见形态：12 位，字母数字混合
    serialPrefix: 'OP',
    serialLen: 12,
    imeiTac: '86071234',
    ouis: ['A4:3E:51', 'B4:CE:40', 'C8:6C:87', 'F4:9F:F3'],
  },
  oneplus: {
    serialPrefix: 'OP',
    serialLen: 12,
    imeiTac: '86071234',
    ouis: ['C0:EE:FB', '94:65:9C', 'AC:C1:EE'],
  },
  realme: {
    serialPrefix: 'RM',
    serialLen: 12,
    imeiTac: '86071234',
    ouis: ['A4:3E:51', 'F4:9F:F3'],
  },
  xiaomi: {
    // 小米序列号常见 8~10 位十六进制，纯数字+字母
    serialPrefix: '',
    serialLen: 10,
    imeiTac: '86201234',
    ouis: ['3C:BD:3E', '64:B4:73', 'F0:B4:29', '78:11:DC'],
  },
  redmi: {
    serialPrefix: '',
    serialLen: 10,
    imeiTac: '86201234',
    ouis: ['3C:BD:3E', '64:B4:73', 'F0:B4:29'],
  },
  samsung: {
    // 三星常见 R58M / R5CR 开头，共 11 位
    serialPrefix: 'R58M',
    serialLen: 11,
    imeiTac: '35123456',
    ouis: ['8C:77:12', 'A0:82:1F', '5C:0A:5B', 'E8:50:8B'],
  },
  google: {
    // Pixel 序列号 12 位十六进制
    serialPrefix: '1',
    serialLen: 12,
    imeiTac: '35678901',
    ouis: ['3C:28:6D', 'F4:F5:E8', '54:60:09'],
  },
  vivo: {
    serialPrefix: '10HE',
    serialLen: 12,
    imeiTac: '86123456',
    ouis: ['3C:5A:B4', 'A4:50:46'],
  },
  huawei: {
    serialPrefix: '8',
    serialLen: 16,
    imeiTac: '86345678',
    ouis: ['94:0E:6B', 'E0:24:7F', '4C:1F:CC'],
  },
  honor: {
    serialPrefix: '8',
    serialLen: 16,
    imeiTac: '86345678',
    ouis: ['94:0E:6B', 'E0:24:7F'],
  },
  motorola: {
    serialPrefix: 'ZY',
    serialLen: 12,
    imeiTac: '35567890',
    ouis: ['F8:E0:79', 'C0:EE:FB'],
  },
  nothing: {
    serialPrefix: 'A0',
    serialLen: 12,
    imeiTac: '35678901',
    ouis: ['3C:28:6D'],
  },
};

function normBrand(brand: string): string {
  return (brand || '').trim().toLowerCase().replace(/[^a-z]/g, '');
}

export function vendorProfile(brand: string): VendorProfile {
  const b = normBrand(brand);
  if (!b) return GENERIC;
  if (PROFILES[b]) return PROFILES[b];
  // 子品牌回退到母品牌
  if (b.includes('redmi') || b.includes('poco')) return PROFILES.xiaomi;
  if (b.includes('oneplus')) return PROFILES.oneplus;
  if (b.includes('realme')) return PROFILES.realme;
  if (b.includes('honor')) return PROFILES.honor;
  return GENERIC;
}

export function pickOui(brand: string, seedByte: number): string {
  const p = vendorProfile(brand);
  return p.ouis[seedByte % p.ouis.length];
}
