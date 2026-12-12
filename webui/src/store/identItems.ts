// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: identifier catalog + random generators (UI side only)

import { vendorProfile, pickOui } from './identVendor';

export type IdentKind = 'mount' | 'hook';

export interface IdentItem {
  key: string;
  label: string;
  hint: string;
  kind: IdentKind;
  /** false = 尚未落地，UI 置灰并标注待开发，且不会被写进配置 */
  ready: boolean;
  /** 待开发项的原因说明，鼠标/长按可看 */
  note?: string;
  /** brand 用于让生成值带上对应厂商特征（序列号格式 / IMEI TAC / MAC OUI） */
  gen: (brand: string) => string;
}

function randBytes(n: number): Uint8Array {
  const a = new Uint8Array(n);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(a);
  else for (let i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256);
  return a;
}
export function randHex(n: number): string {
  return Array.from(randBytes(Math.ceil(n / 2)))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, n);
}
export function randDigits(n: number): string {
  return Array.from(randBytes(n)).map((b) => String(b % 10)).join('');
}
export function randUuid(): string {
  const a = randBytes(16);
  a[6] = (a[6] & 0x0f) | 0x40;
  a[8] = (a[8] & 0x3f) | 0x80;
  const h = Array.from(a).map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
export function randMac(): string {
  const a = randBytes(6);
  a[0] = (a[0] & 0xfc) | 0x02;
  return Array.from(a).map((b) => b.toString(16).padStart(2, '0')).join(':');
}
export function randImei(): string {
  let body = randDigits(14);
  if (body[0] === '0') body = '3' + body.slice(1);
  let sum = 0;
  for (let i = body.length - 1, dbl = true; i >= 0; i--, dbl = !dbl) {
    let d = body.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return body + ((10 - (sum % 10)) % 10);
}

/** 按品牌生成序列号：前缀 + 定长字母数字 */
export function genSerial(brand: string): string {
  const p = vendorProfile(brand);
  const bodyLen = Math.max(4, p.serialLen - p.serialPrefix.length);
  const body = Array.from(randBytes(bodyLen))
    .map((b) => '0123456789ABCDEF'[b & 0x0f])
    .join('');
  return (p.serialPrefix + body).slice(0, p.serialLen);
}

/** 按品牌生成 IMEI：厂商 TAC + 6 位序列 + Luhn 校验位 */
export function genImei(brand: string): string {
  const tac = vendorProfile(brand).imeiTac.slice(0, 8).padEnd(8, '0');
  let body = tac + randDigits(6);
  if (body[0] === '0') body = '3' + body.slice(1);
  let sum = 0;
  for (let i = body.length - 1, dbl = true; i >= 0; i--, dbl = !dbl) {
    let d = body.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return body + ((10 - (sum % 10)) % 10);
}

/** 按品牌 OUI 生成「全局唯一」MAC（bit1 = 0，与真实网卡一致） */
export function genMacVendor(brand: string): string {
  const oui = pickOui(brand, randBytes(1)[0]);
  const tail = Array.from(randBytes(3))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(':');
  return `${oui.toLowerCase()}:${tail}`;
}

export const IDENT_ITEMS: IdentItem[] = [
  { key: 'SERIAL', label: '设备序列号', hint: '属性 ro.serialno', kind: 'mount', ready: true, gen: genSerial },
  { key: 'MAC_WLAN0', label: 'Wi-Fi MAC', hint: 'IWifiManager', kind: 'mount', ready: true, gen: genMacVendor },
  {
    key: 'MAC_BT', label: '蓝牙 MAC', hint: 'IBluetooth', kind: 'mount', ready: false,
    note: '该接口混有状态/名称等字符串方法，按值形态改写会误伤导致应用崩溃；需先取得 getAddress 事务码',
    gen: genMacVendor,
  },
  {
    key: 'BOOT_ID', label: 'Boot ID', hint: '/proc/…/boot_id', kind: 'mount', ready: false,
    note: '文件挂载会让目标应用启动白屏，需改为 read() 返回值改写',
    gen: randUuid,
  },
  { key: 'ANDROID_ID', label: 'Android ID', hint: 'Settings.Secure', kind: 'hook', ready: true, gen: () => randHex(16) },
  { key: 'GAID', label: '广告 ID (GAID)', hint: 'AdvertisingIdClient', kind: 'hook', ready: true, gen: randUuid },
  {
    key: 'APPSET_ID', label: 'App Set ID', hint: 'AppSetIdClient', kind: 'hook', ready: false,
    note: '改写逻辑已接入，尚未在设备上验证生效',
    gen: randUuid,
  },
  {
    key: 'GSF_ID', label: 'GSF ID', hint: 'Gservices', kind: 'hook', ready: false,
    note: '取值在 CursorWindow 共享内存中，需要 ART 层 hook',
    gen: () => randDigits(19),
  },
  {
    key: 'OAID', label: 'OAID', hint: '厂商 MSA', kind: 'hook', ready: false,
    note: '厂商私有接口未定位',
    gen: randUuid,
  },
  // MediaDrm 的取值走 native Binder，Java 层钩子看不到，
  // 但 JNI 方法 native_getStringProperty 本身在 java 侧可钩，直接在 JNI 层换值。
  // deviceUniqueId 走 MediaDrm.getPropertyByteArray（32 字节原始数据），
  // 由延迟线程安装的 JNI 钩子替换；应用启动后约 1~3 秒生效。
  { key: 'DRM_ID', label: 'DRM ID (Widevine)', hint: 'getPropertyByteArray', kind: 'hook', ready: true, gen: () => randHex(64) },
  { key: 'IMEI', label: 'IMEI', hint: 'TelephonyManager', kind: 'hook', ready: true, gen: genImei },
  {
    key: 'MEID', label: 'MEID', hint: 'TelephonyManager', kind: 'hook', ready: false,
    note: '与 IMEI 共用事务码，暂无法分离返回各自的值',
    gen: () => randHex(14).toUpperCase(),
  },
  {
    key: 'RANDID', label: '随机设备 ID', hint: 'SDK 自取', kind: 'hook', ready: false,
    note: '尚无对应拦截点',
    gen: () => randHex(16),
  },
];

export const IDENT_MOUNT_ITEMS = IDENT_ITEMS.filter((i) => i.kind === 'mount');
export const IDENT_HOOK_ITEMS = IDENT_ITEMS.filter((i) => i.kind === 'hook');

export function parseIdentState(enabledCsv: string, customText: string) {
  const on: Record<string, boolean> = {};
  const vals: Record<string, string> = {};
  const csv = (enabledCsv || '').trim();
  const set = new Set(
    // 默认只勾「零脏页组」，与 CLI 的 sanitize_ident_enabled 保持一致
    (csv ? csv.split(',') : IDENT_MOUNT_ITEMS.map((i) => i.key.toLowerCase()))
      .map((x) => x.trim().toLowerCase())
      .filter(Boolean)
  );
  const cmap: Record<string, string> = {};
  for (const line of (customText || '').split('\n')) {
    const eq = line.indexOf('=');
    if (eq > 0) cmap[line.slice(0, eq).trim().toUpperCase()] = line.slice(eq + 1).trim();
  }
  for (const it of IDENT_ITEMS) {
    on[it.key] = it.ready && set.has(it.key.toLowerCase());
    vals[it.key] = cmap[it.key] || '';
  }
  return { on, vals };
}

export function buildIdentState(
  on: Record<string, boolean>,
  vals: Record<string, string>,
  propOnly = false
) {
  // 只收 ready 项：未落地的标识符绝不写进配置，避免 so 侧白白装路由
  const pick = IDENT_ITEMS.filter((i) => i.ready && on[i.key]);
  const enabled = pick.map((i) => i.key.toLowerCase());
  const custom = pick
    .filter((i) => (vals[i.key] || '').trim())
    .map((i) => `${i.key}=${vals[i.key].trim()}`)
    .join('\n');
  // 只要 Hook 组里有任意一项开启，就必须装 Hook 引擎（Binder/Java 拦截）
  // 仅属性面模式：不装 hook，自然也不需要 javaHook
  const javaHook = !propOnly && pick.some((i) => i.kind === 'hook');
  return { enabled: enabled.join(','), custom, javaHook, propOnly };
}
