// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: identifier catalog + random generators (UI side only)

export type IdentKind = 'mount' | 'hook';

export interface IdentItem {
  key: string;
  label: string;
  hint: string;
  kind: IdentKind;
  gen: () => string;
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

export const IDENT_ITEMS: IdentItem[] = [
  { key: 'SERIAL', label: '设备序列号', hint: '属性 ro.serialno', kind: 'mount', gen: () => 'SM' + randHex(8).toUpperCase() },
  { key: 'MAC_WLAN0', label: 'Wi-Fi MAC', hint: '属性 + sysfs', kind: 'mount', gen: randMac },
  { key: 'MAC_BT', label: '蓝牙 MAC', hint: 'ro.boot.btmacaddr', kind: 'mount', gen: randMac },
  { key: 'BOOT_ID', label: 'Boot ID', hint: '/proc/…/boot_id', kind: 'mount', gen: randUuid },
  { key: 'ANDROID_ID', label: 'Android ID', hint: 'Settings.Secure', kind: 'hook', gen: () => randHex(16) },
  { key: 'GAID', label: '广告 ID (GAID)', hint: 'AdvertisingIdClient', kind: 'hook', gen: randUuid },
  { key: 'APPSET_ID', label: 'App Set ID', hint: 'AppSetIdClient', kind: 'hook', gen: randUuid },
  { key: 'GSF_ID', label: 'GSF ID', hint: 'Gservices', kind: 'hook', gen: () => randDigits(19) },
  { key: 'OAID', label: 'OAID', hint: '厂商 MSA', kind: 'hook', gen: randUuid },
  { key: 'DRM_ID', label: 'DRM ID (Widevine)', hint: 'MediaDrm', kind: 'hook', gen: () => randHex(64) },
  { key: 'IMEI', label: 'IMEI', hint: 'TelephonyManager', kind: 'hook', gen: randImei },
  { key: 'MEID', label: 'MEID', hint: 'TelephonyManager', kind: 'hook', gen: () => randHex(14).toUpperCase() },
  { key: 'RANDID', label: '随机设备 ID', hint: 'SDK 自取', kind: 'hook', gen: () => randHex(16) },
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
    on[it.key] = set.has(it.key.toLowerCase());
    vals[it.key] = cmap[it.key] || '';
  }
  return { on, vals };
}

export function buildIdentState(on: Record<string, boolean>, vals: Record<string, string>) {
  const enabled = IDENT_ITEMS.filter((i) => on[i.key]).map((i) => i.key.toLowerCase());
  const custom = IDENT_ITEMS.filter((i) => (vals[i.key] || '').trim())
    .map((i) => `${i.key}=${vals[i.key].trim()}`)
    .join('\n');
  // 只要 Hook 组里有任意一项开启，就必须装 Hook 引擎（Binder/Java 拦截）
  const javaHook = IDENT_HOOK_ITEMS.some((i) => on[i.key]);
  return { enabled: enabled.join(','), custom, javaHook };
}
