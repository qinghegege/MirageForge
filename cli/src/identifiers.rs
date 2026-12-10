// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge
//
// 标识符派生引擎（编译期）。
//
// 设计原则：
//   1. 全部标识符在 Rust 侧按 (seed, pkg, label) 确定性派生，conf 里落的是成品值，
//      Zygisk 侧只做「把值放到正确可见面」，不再重复实现密码学 —— 两侧不会漂移。
//   2. 每个值都带格式约束（Luhn / OUI / hex 长度 / UUIDv4 位），伪造值与模板机型自洽。
//   3. 未填即不输出：模板没给 SERIAL_PREFIX / IMEI_TAC / MAC_OUI 时按摘要自行生成合法值，
//      并在 conf 里以 IDENT:DERIVED_<K>=1 标注，绝不冒充「用户显式指定」。
//   4. 不产生任何磁盘写入 —— 纯函数，输出交给 compiler。

#![allow(dead_code)] // 校验器同时供 `ident verify` 与单测使用，非全路径覆盖时会报未使用

use crate::models::{base64_url_encode, DeviceTemplate};

/// 可伪装的标识符白名单（conf 中 IDENT:ENABLED 的合法取值）
pub const IDENT_KEYS: [&str; 17] = [
    "serial",
    "imei",
    "meid",
    "mac_wlan0",
    "mac_eth0",
    "mac_bt",
    "android_id",
    "boot_id",
    "gaid",
    "oaid",
    "subscriber_id",
    "sim_serial",
    "cmdline",
    // 广告 / 生态侧标识（同属 B 面，必须 hook 才能生效）
    "appset_id",
    "gsf_id",
    "drm_id",
    "randid",
];

/// 可见面（conf 中 META:IDENT_SURFACE 的合法取值）
pub const IDENT_SURFACES: [&str; 3] = ["prop", "vfs", "hook"];

// ============================================================================
// SHA-256（FIPS 180-4），零第三方依赖
// ============================================================================

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = H0;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// ============================================================================
// 十六进制 / 小工具
// ============================================================================

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if t.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

pub fn hex_encode(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 0x0f) as usize] as char);
    }
    s
}

fn is_hex_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// seed 必须是 16/24/32 字节的十六进制串，统一按 32 字节参与派生
pub fn sanitize_seed(raw: &str) -> String {
    let t = raw.trim();
    if !is_hex_token(t) {
        return String::new();
    }
    match t.len() {
        32 | 48 | 64 => t.to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// 轮换策略：off / boot / reinstall
pub fn sanitize_rotate(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "boot" => "boot".into(),
        "reinstall" => "reinstall".into(),
        _ => "off".into(),
    }
}

/// 可见面 CSV：仅保留 prop / vfs / hook，去重后按固定顺序输出
pub fn sanitize_surface(raw: &str) -> String {
    let mut kept: Vec<&str> = IDENT_SURFACES
        .iter()
        .copied()
        .filter(|s| raw.split(',').map(|x| x.trim()).any(|x| x.eq_ignore_ascii_case(s)))
        .collect();
    if kept.is_empty() {
        // 默认只开属性面：文件面挂载会改变 /sys、/proc 下的真实节点，
        // 部分 ROM（尤其 Android 15+）上更容易触发目标应用异常，需显式开启。
        kept = vec!["prop"];
    }
    kept.join(",")
}

/// 自定义标识符文本：只保留 `KEY=VALUE` 行，KEY 必须是已知标识符（大写）
pub fn sanitize_ident_custom(raw: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let key = k.trim().to_ascii_uppercase();
        let val = v.trim();
        if val.is_empty() || val.len() > 96 || !val.is_ascii() {
            continue;
        }
        if !IDENT_KEYS.iter().any(|id| id.to_ascii_uppercase() == key) {
            continue;
        }
        if !out.iter().any(|e| e.starts_with(&format!("{}=", key))) {
            out.push(format!("{}={}", key, val));
        }
    }
    out.join("\n")
}

fn custom_lookup(custom: &str, key: &str) -> Option<String> {
    if custom.is_empty() {
        return None;
    }
    let want = key.to_ascii_uppercase();
    for line in custom.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().to_ascii_uppercase() == want {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// 启用列表：白名单过滤；空输入 = 全选（开箱可用）
pub fn sanitize_ident_enabled(raw: &str) -> String {
    let mut kept: Vec<&str> = IDENT_KEYS
        .iter()
        .copied()
        .filter(|k| raw.split(',').map(|x| x.trim()).any(|x| x.eq_ignore_ascii_case(k)))
        .collect();
    if kept.is_empty() {
        // 默认只开「零脏页组」：这四项走私有 MountNS，不安装任何 JNI/Binder hook。
        // Hook 组（imei/meid/android_id/gaid/oaid/drm…）必须显式勾选，
        // 因为它们依赖 Binder/ART 拦截，风险高一档，默认不启用以保证开箱不崩。
        kept = vec!["serial", "mac_wlan0", "mac_bt", "boot_id"];
    }
    kept.join(",")
}

/// 自动托管用的确定性种子：同包名恒定，跨包名互异
pub fn auto_seed(pkg: &str) -> String {
    let mut buf = b"mirageforge:auto:v1:".to_vec();
    buf.extend_from_slice(pkg.trim().as_bytes());
    hex_encode(&sha256(&buf))
}

/// 从 /dev/urandom 生成 32 字节种子（设备端可用；失败返回空串，由调用方跳过）
pub fn random_seed_hex() -> String {
    use std::io::Read;
    let mut buf = [0u8; 32];
    match std::fs::File::open("/dev/urandom") {
        Ok(mut f) => match f.read_exact(&mut buf) {
            Ok(()) => hex_encode(&buf),
            Err(_) => String::new(),
        },
        Err(_) => String::new(),
    }
}

/// (seed, pkg, label) -> 32 字节摘要；seed 非法时返回 None
pub fn derive(seed_hex: &str, pkg: &str, label: &str) -> Option<[u8; 32]> {
    let seed = hex_decode(seed_hex)?;
    if seed.len() != 32 {
        return None;
    }
    let mut buf = Vec::with_capacity(seed.len() + pkg.len() + label.len() + 2);
    buf.extend_from_slice(&seed);
    buf.push(0x00);
    buf.extend_from_slice(pkg.as_bytes());
    buf.push(0x00);
    buf.extend_from_slice(label.as_bytes());
    Some(sha256(&buf))
}

fn take_u16(d: &[u8; 32], off: usize) -> u16 {
    ((d[off] as u16) << 8) | d[off + 1] as u16
}

// ============================================================================
// 校验器
// ============================================================================

/// 15 位 IMEI 的 Luhn 校验（对前 14 位计算，第 15 位为校验位）
pub fn luhn_check_digit(digits: &str) -> Option<char> {
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut sum: u32 = 0;
    // 校验位在末位：对已有的 n 位按「校验位在第 n+1 位」的规则计算
    let rev: Vec<u32> = digits.bytes().rev().map(|b| (b - b'0') as u32).collect();
    for (i, v) in rev.iter().enumerate() {
        // 倒数第 2 位（索引 0）需要 x2（因为校验位占了一位）
        let mut x = *v;
        if i % 2 == 0 {
            x *= 2;
            if x > 9 {
                x -= 9;
            }
        }
        sum += x;
    }
    Some(((10 - (sum % 10)) % 10).to_string().chars().next().unwrap())
}

pub fn validate_imei(s: &str) -> bool {
    let t = s.trim();
    if t.len() != 15 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match luhn_check_digit(&t[..14]) {
        Some(c) => t.as_bytes()[14] as char == c,
        None => false,
    }
}

pub fn validate_meid(s: &str) -> bool {
    let t = s.trim();
    t.len() == 14 && is_hex_token(t)
}

pub fn validate_mac(s: &str) -> bool {
    let t = s.trim();
    let parts: Vec<&str> = t.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn validate_android_id(s: &str) -> bool {
    let t = s.trim();
    t.len() == 16 && is_hex_token(t)
}

pub fn validate_uuid_v4(s: &str) -> bool {
    let t = s.trim();
    if t.len() != 36 {
        return false;
    }
    let b = t.as_bytes();
    for (i, c) in b.iter().enumerate() {
        let ok = match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        };
        if !ok {
            return false;
        }
    }
    // version 位必须是 4，variant 位必须是 8/9/a/b
    b[14] == b'4' && matches!(b[19].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b')
}

// ============================================================================
// 各标识符成型
// ============================================================================

/// 序列号：模板前缀（如 SM / R5C / XT） + 8 位大写 hex，总长截断到 16
pub fn fmt_serial(d: &[u8; 32], prefix: &str) -> String {
    let p: String = prefix
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect::<String>()
        .to_ascii_uppercase();
    let body: String = hex_encode(&d[0..4]).to_ascii_uppercase();
    let mut s = format!("{}{}", p, body);
    s.truncate(16);
    s
}

/// IMEI：TAC(8 位) + 5 位十进制 + Luhn 校验位
pub fn fmt_imei(d: &[u8; 32], tac: &str) -> String {
    let tac_clean: String = tac.trim().chars().filter(|c| c.is_ascii_digit()).collect();
    let tac8 = if tac_clean.len() >= 8 {
        tac_clean[..8].to_string()
    } else {
        // 未指定 TAC：首位取 3/8（报告厂商段），其余位由摘要派生
        let mut s = String::with_capacity(8);
        s.push(if d[0] & 1 == 0 { '3' } else { '8' });
        for i in 0..7 {
            s.push((b'0' + (d[i + 1] % 10)) as char);
        }
        s
    };

    // IMEI = TAC(8) + SNR(6) + Luhn 校验位(1) = 15 位
    let mut body = String::with_capacity(14);
    for i in 0..6 {
        body.push((b'0' + (d[i + 9] % 10)) as char);
    }
    let head = format!("{}{}", tac8, body);
    match luhn_check_digit(&head) {
        Some(c) => format!("{}{}", head, c),
        None => format!("{}0", head),
    }
}

/// MEID：14 位大写十六进制
pub fn fmt_meid(d: &[u8; 32]) -> String {
    hex_encode(&d[4..11]).to_ascii_uppercase()
}

/// MAC：OUI 3 字节 + 摘要 3 字节；首字节清 multicast、置 locally-administered
pub fn fmt_mac(d: &[u8; 32], oui: &str) -> String {
    let oui_clean: String = oui
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    let mut b = [0u8; 6];
    if oui_clean.len() >= 6 {
        if let Some(v) = hex_decode(&oui_clean[..6]) {
            b[0] = v[0];
            b[1] = v[1];
            b[2] = v[2];
        }
    } else {
        b[0] = d[12];
        b[1] = d[13];
        b[2] = d[14];
    }
    b[3] = d[15];
    b[4] = d[16];
    b[5] = d[17];
    if oui_clean.len() >= 6 {
        // 指定了厂商 OUI：首字节必须原样保留，否则 3C:BD:3E 会变成 3E:BD:3E，
        // 厂商特征当场丢失。真实网卡的 MAC 是全局唯一的（bit1 = 0），
        // 只有随机生成时才需要打上本地管理标记。
        b[0] &= 0xfe; // 仅清多播位，保留 U/L 位
    } else {
        // 未指定 OUI：生成一个合法可用的本地管理地址
        b[0] &= 0xfc;
        b[0] |= 0x02;
    }

    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

/// android_id：16 位小写 hex
pub fn fmt_android_id(d: &[u8; 32]) -> String {
    hex_encode(&d[18..26])
}

/// UUID v4（boot_id / gaid / oaid 共用格式）
pub fn fmt_uuid_v4(d: &[u8; 32]) -> String {
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[0..16]);
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant 10xx
    let h = hex_encode(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// GAID / OAID：小写 UUID 形态
pub fn fmt_gaid(d: &[u8; 32]) -> String {
    fmt_uuid_v4(d).to_ascii_lowercase()
}

/// 订阅者 ID（IMSI 形态）：MCC+MNC 3 位 + 10 位数字
pub fn fmt_subscriber_id(d: &[u8; 32]) -> String {
    let mcc = ["460", "310", "440", "234"]
        [(take_u16(d, 26) as usize) % 4]
        .to_string();
    let mut s = mcc;
    for i in 0..10 {
        s.push((b'0' + (d[i] % 10)) as char);
    }
    s
}

/// SIM 卡序列号（ICCID 形态，19 位数字，末位 Luhn）
pub fn fmt_sim_serial(d: &[u8; 32]) -> String {
    let mut s = String::with_capacity(19);
    s.push_str("8986");
    for i in 0..14 {
        s.push((b'0' + (d[i + 6] % 10)) as char);
    }
    match luhn_check_digit(&s) {
        Some(c) => {
            s.push(c);
            s
        }
        None => s,
    }
}

/// 伪 /proc/cmdline：保留宿主其余字段，只换掉 serial / mac 相关项
pub fn patch_cmdline(real: &str, serial: &str, mac_wlan0: &str, mac_bt: &str) -> String {
    let mut kept: Vec<String> = Vec::new();
    let mut saw_serial = false;
    for tok in real.split_whitespace() {
        if tok.starts_with("androidboot.serialno=") || tok.starts_with("androidboot.serial=") {
            if !saw_serial {
                kept.push(format!("androidboot.serialno={}", serial));
                saw_serial = true;
            }
            continue;
        }
        if tok.starts_with("androidboot.wifimacaddr=")
            || tok.starts_with("androidboot.wifi_mac=")
            || tok.starts_with("androidboot.macaddr=")
        {
            kept.push(format!("androidboot.wifimacaddr={}", mac_wlan0));
            continue;
        }
        if tok.starts_with("androidboot.btmacaddr=") || tok.starts_with("androidboot.bluetooth_mac=") {
            kept.push(format!("androidboot.btmacaddr={}", mac_bt));
            continue;
        }
        kept.push(tok.to_string());
    }
    if !saw_serial {
        kept.push(format!("androidboot.serialno={}", serial));
    }
    kept.join(" ")
}

// ============================================================================
// 编译入口：把模板 + 路由编译成 IDENT 段文本行
// ============================================================================

fn push(out: &mut Vec<String>, k: &str, v: &str) {
    if !v.trim().is_empty() {
        out.push(format!("{}={}", k, v.trim()));
    }
}

fn csv_contains(csv: &str, key: &str) -> bool {
    csv.split(',').map(|s| s.trim()).any(|s| s == key)
}

/// 生成 `<pkg>.conf` 的 IDENT 段。seed 非法或未启用时返回空 Vec（零侵入）。
pub fn compile_ident_lines(
    tpl: &DeviceTemplate,
    pkg: &str,
    enabled_csv: &str,
    seed_hex: &str,
    rotate: &str,
    surface_csv: &str,
    fallback: &str,
    host_cmdline: &str,
    custom_text: &str,
) -> Vec<String> {
    let seed = sanitize_seed(seed_hex);
    if seed.is_empty() || pkg.trim().is_empty() {
        return Vec::new();
    }
    if hex_decode(&seed).map(|b| b.len()) != Some(32) {
        return Vec::new();
    }

    // 规范化启用列表
    let enabled: Vec<&str> = IDENT_KEYS
        .iter()
        .copied()
        .filter(|k| csv_contains(enabled_csv, k))
        .collect();
    if enabled.is_empty() {
        return Vec::new();
    }

    // 每个标识符用不同 label 派生，互不可反推
    let dv = |label: &str| derive(&seed, pkg, label);
    let d_serial = dv("serial");
    let d_imei = dv("imei");
    let d_meid = dv("meid");
    // 三个网络接口各自独立派生：真机上 wlan0 / eth0 / hci0 的 MAC 本来就不同
    let d_mac_w = dv("mac_wlan0");
    let d_mac_e = dv("mac_eth0");
    let d_mac_b = dv("mac_bt");
    let d_and = dv("android_id");
    let d_boot = dv("boot_id");
    let d_gaid = dv("gaid");
    let d_oaid = dv("oaid");
    let d_sub = dv("subscriber_id");
    let d_sim = dv("sim_serial");
    let d_cmd = dv("cmdline");
    let d_appset = dv("appset_id");
    let d_gsf = dv("gsf_id");
    let d_drm = dv("drm_id");
    let d_rand = dv("randid");

    let serial = d_serial.map(|d| fmt_serial(&d, &tpl.ident_serial_prefix)).unwrap_or_default();
    let imei = d_imei.map(|d| fmt_imei(&d, &tpl.ident_imei_tac)).unwrap_or_default();
    let meid = d_meid.map(|d| fmt_meid(&d)).unwrap_or_default();
    let mac_wlan0 = d_mac_w.map(|d| fmt_mac(&d, &tpl.ident_mac_oui)).unwrap_or_default();
    let mac_eth0 = d_mac_e.map(|d| fmt_mac(&d, &tpl.ident_mac_oui)).unwrap_or_default();
    let mac_bt = d_mac_b.map(|d| fmt_mac(&d, &tpl.ident_mac_oui)).unwrap_or_default();
    let android_id = d_and.map(|d| fmt_android_id(&d)).unwrap_or_default();
    let boot_id = d_boot.map(|d| fmt_uuid_v4(&d)).unwrap_or_default();
    let gaid = d_gaid.map(|d| fmt_gaid(&d)).unwrap_or_default();
    let oaid = d_oaid.map(|d| fmt_gaid(&d)).unwrap_or_default();
    let subscriber_id = d_sub.map(|d| fmt_subscriber_id(&d)).unwrap_or_default();
    let sim_serial = d_sim.map(|d| fmt_sim_serial(&d)).unwrap_or_default();
    // 生态侧标识：App Set ID 是 UUID 形态；GSF ID 与 android_id 同为 16 位 hex；
    // Widevine deviceUniqueId 是 32 字节二进制（常见检测转 64 位 hex）；randid 供只认 16 hex 的 SDK。
    let appset_id = d_appset.map(|d| fmt_gaid(&d)).unwrap_or_default();
    let gsf_id = d_gsf.map(|d| fmt_android_id(&d)).unwrap_or_default();
    let drm_id = d_drm.map(|d| hex_encode(&d)).unwrap_or_default();
    let randid = d_rand.map(|d| fmt_android_id(&d)).unwrap_or_default();
    // 手动指定优先：用户在 conf/UI 里填的 KEY=VALUE 覆盖派生结果
    let ov = |k: &str, cur: String| custom_lookup(custom_text, k).unwrap_or(cur);
    let serial = ov("serial", serial);
    let imei = ov("imei", imei);
    let meid = ov("meid", meid);
    let mac_wlan0 = ov("mac_wlan0", mac_wlan0);
    let mac_eth0 = ov("mac_eth0", mac_eth0);
    let mac_bt = ov("mac_bt", mac_bt);
    let android_id = ov("android_id", android_id);
    let boot_id = ov("boot_id", boot_id);
    let gaid = ov("gaid", gaid);
    let oaid = ov("oaid", oaid);
    let subscriber_id = ov("subscriber_id", subscriber_id);
    let sim_serial = ov("sim_serial", sim_serial);
    // 这四项之前漏在覆盖链之外，导致用户在面板里手动填的值被静默忽略、
    // 永远回落到种子派生值（DRM ID 尤其明显：改一次不生效）。
    let appset_id = ov("appset_id", appset_id);
    let gsf_id = ov("gsf_id", gsf_id);
    let drm_id = ov("drm_id", drm_id);
    let randid = ov("randid", randid);

    let cmdline = d_cmd
        .map(|_| patch_cmdline(host_cmdline, &serial, &mac_wlan0, &mac_bt))
        .filter(|s| !s.is_empty());

    let mut lines: Vec<String> = Vec::with_capacity(48);
    lines.push("META:ENABLE_IDENT=1".into());
    push(&mut lines, "META:IDENT_SURFACE", surface_csv);
    push(&mut lines, "META:IDENT_FALLBACK", fallback);
    push(&mut lines, "META:IDENT_ROTATE", rotate);
    push(&mut lines, "IDENT:SEED_HEX", &seed);
    let en = enabled.join(",");
    push(&mut lines, "IDENT:ENABLED", &en);

    // 派生来源标注（未填模板字段 = 由摘要生成）
    if tpl.ident_serial_prefix.trim().is_empty() {
        push(&mut lines, "IDENT:DERIVED_SERIAL_PREFIX", "1");
    }
    if tpl.ident_imei_tac.trim().is_empty() {
        push(&mut lines, "IDENT:DERIVED_IMEI_TAC", "1");
    }
    if tpl.ident_mac_oui.trim().is_empty() {
        push(&mut lines, "IDENT:DERIVED_MAC_OUI", "1");
    }

    if csv_contains(&en, "serial") {
        push(&mut lines, "IDENT:SERIAL", &serial);
    }
    if csv_contains(&en, "imei") {
        push(&mut lines, "IDENT:IMEI", &imei);
    }
    if csv_contains(&en, "meid") {
        push(&mut lines, "IDENT:MEID", &meid);
    }
    if csv_contains(&en, "mac_wlan0") {
        push(&mut lines, "IDENT:MAC_WLAN0", &mac_wlan0);
    }
    if csv_contains(&en, "mac_eth0") {
        push(&mut lines, "IDENT:MAC_ETH0", &mac_eth0);
    }
    if csv_contains(&en, "mac_bt") {
        push(&mut lines, "IDENT:MAC_BT", &mac_bt);
    }
    if csv_contains(&en, "android_id") {
        push(&mut lines, "IDENT:ANDROID_ID", &android_id);
    }
    if csv_contains(&en, "boot_id") {
        push(&mut lines, "IDENT:BOOT_ID", &boot_id);
    }
    if csv_contains(&en, "gaid") {
        push(&mut lines, "IDENT:GAID", &gaid);
    }
    if csv_contains(&en, "oaid") {
        push(&mut lines, "IDENT:OAID", &oaid);
    }
    if csv_contains(&en, "subscriber_id") {
        push(&mut lines, "IDENT:SUBSCRIBER_ID", &subscriber_id);
    }
    if csv_contains(&en, "sim_serial") {
        push(&mut lines, "IDENT:SIM_SERIAL", &sim_serial);
    }
    if csv_contains(&en, "appset_id") {
        push(&mut lines, "IDENT:APPSET_ID", &appset_id);
    }
    if csv_contains(&en, "gsf_id") {
        push(&mut lines, "IDENT:GSF_ID", &gsf_id);
    }
    if csv_contains(&en, "drm_id") {
        push(&mut lines, "IDENT:DRM_ID", &drm_id);
    }
    if csv_contains(&en, "randid") {
        push(&mut lines, "IDENT:RANDID", &randid);
    }

    // ---- 属性可见面 ----
    // 安全约束：只覆写「真机上一定已存在」的键（ro.serialno / ro.boot.*），
    // 绝不注入自造键（如 ro.ident.*），否则属性区 trie 需要新插入节点，
    // 布局对不上会损坏整块属性区，表现为目标应用秒退/黑屏。
    if csv_contains(surface_csv, "prop") && !serial.is_empty() {
        for k in [
            "ro.serialno",
            "ro.boot.serialno",
            "ro.boot.baseband.serialno",
            "persist.sys.serialno",
            "ro.kernel.androidboot.serialno",
            "ro.boot.hardware.serial",
            // 部分 ROM 把序列号同时写进 chipec / chipecid，腾讯系检测会读这里。
            // 只改 ro.serialno 会在这些键上留下真值（实机上残留过完整序列号）。
            "ro.boot.chipec",
            "ro.boot.chipecid",
        ] {
            push(&mut lines, k, &serial);
        }
    }
    if csv_contains(surface_csv, "prop") && !mac_wlan0.is_empty() {
        for k in [
            "ro.boot.wifimacaddr",
            "ro.wifi.macaddr",
            "persist.vendor.wifi.mac",
            "ro.vendor.wifi.mac",
        ] {
            push(&mut lines, k, &mac_wlan0);
        }
    }
    if csv_contains(surface_csv, "prop") && !mac_bt.is_empty() {
        for k in [
            "ro.boot.btmacaddr",
            "ro.bluetooth.macaddr",
            "persist.vendor.bt.mac",
        ] {
            push(&mut lines, k, &mac_bt);
        }
    }
    if csv_contains(surface_csv, "prop") && !imei.is_empty() {
        for k in [
            "ro.ril.oem.imei",
            "ro.ril.oem.imei1",
            "persist.radio.imei",
            "gsm.sim.imei",
        ] {
            push(&mut lines, k, &imei);
        }
    }
    if csv_contains(surface_csv, "prop") && !meid.is_empty() {
        push(&mut lines, "ro.ril.oem.meid", &meid);
    }

    // ---- 文件可见面：VFS:IDENT_FILE_<n>=<路径>|<b64 原始内容> ----
    if csv_contains(surface_csv, "vfs") {
        let mut idx = 0usize;
        let mut push_file = |disk_path: &str, payload: &str, out: &mut Vec<String>, idx: &mut usize| {
            if payload.is_empty() {
                return;
            }
            let b64 = base64_url_encode(payload.as_bytes());
            out.push(format!("VFS:IDENT_FILE_{}={}|{}", idx, disk_path, b64));
            *idx += 1;
        };

        // /proc/cmdline 整体覆写风险高（部分库会解析 androidboot.*），默认不做
        let _ = cmdline;
        // Boot ID 不再走文件挂载：单文件 bind 也会让目标应用启动白屏，
        // 后续改用 read() 返回值改写。
        let _ = &boot_id;
        // MAC 地址改由 Binder 层（IWifiManager / IBluetooth）改写，
        // 不再挂载 sysfs 节点：挂载点越多，进程启动越容易被打断。
        let _ = (&mac_wlan0, &mac_eth0, &mac_bt);
    }

    lines
}

// ============================================================================
// 单元测试：SHA-256 标准向量 + 各格式校验器
// ============================================================================
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn imei_is_luhn_valid() {
        let seed = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let d = derive(seed, "com.example.app", "imei").unwrap();
        let imei = fmt_imei(&d, "");
        assert_eq!(imei.len(), 15, "imei={}", imei);
        assert!(validate_imei(&imei), "imei={}", imei);

        let d2 = derive(seed, "com.example.app", "imei").unwrap();
        assert_eq!(imei, fmt_imei(&d2, ""), "派生必须稳定");
    }

    #[test]
    fn formats_are_valid() {
        let seed = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
        let s = derive(seed, "pkg.x", "serial").unwrap();
        let serial = fmt_serial(&s, "sm");
        assert!(serial.starts_with("SM"), "{}", serial);
        assert!(serial.len() <= 16);

        let m = derive(seed, "pkg.x", "mac").unwrap();
        let mac = fmt_mac(&m, "a4:50:46");
        assert!(validate_mac(&mac), "{}", mac);
        // 指定厂商 OUI 时必须原样保留前 3 字节，只清多播位
        assert_eq!(&mac[..8], "a4:50:46", "OUI 应保留: {}", mac);
        // 未指定 OUI 时才生成本地管理地址（bit1 = 1）
        let rand_mac = fmt_mac(&m, "");
        let first = u8::from_str_radix(&rand_mac[..2], 16).unwrap();
        assert_eq!(first & 0x02, 0x02, "未指定 OUI 时应为本地管理地址: {}", rand_mac);

        let a = derive(seed, "pkg.x", "android_id").unwrap();
        assert!(validate_android_id(&fmt_android_id(&a)));

        let b = derive(seed, "pkg.x", "boot_id").unwrap();
        let uuid = fmt_uuid_v4(&b);
        assert_eq!(uuid.len(), 36);
        assert_eq!(&uuid[14..15], "4", "{}", uuid);

        let meid = fmt_meid(&derive(seed, "pkg.x", "meid").unwrap());
        assert!(validate_meid(&meid), "{}", meid);

        let sim = fmt_sim_serial(&derive(seed, "pkg.x", "sim_serial").unwrap());
        assert_eq!(sim.len(), 19);

        // 生态侧标识
        let appset = fmt_gaid(&derive(seed, "pkg.x", "appset_id").unwrap());
        assert!(validate_uuid_v4(&appset), "{}", appset);
        let gsf = fmt_android_id(&derive(seed, "pkg.x", "gsf_id").unwrap());
        assert!(validate_android_id(&gsf), "{}", gsf);
        let drm = hex_encode(&derive(seed, "pkg.x", "drm_id").unwrap());
        assert_eq!(drm.len(), 64, "Widevine deviceUniqueId 应为 32 字节 hex");
        let randid = fmt_android_id(&derive(seed, "pkg.x", "randid").unwrap());
        assert!(validate_android_id(&randid), "{}", randid);
        assert_ne!(randid, gsf, "同一应用内 gsf_id 与 randid 必须互异");
    }

    /// 跨语言锚点：与 zygisk-src/ident_format.cpp + ident_derive.h 的同一向量逐字节一致。
    /// C++ 侧复算命令见 zygisk-src/README.md「跨语言一致性」。
    #[test]
    fn cross_language_vector() {
        let seed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let d = derive(seed, "com.test.app", "mac_wlan0").expect("derive");
        assert_eq!(
            hex_encode(&d),
            "55845fd499dfc15b5cea316a7c4ef52c2dddb7069d4bf36ed3b309c1924509b7"
        );
        assert_eq!(fmt_mac(&d, "a4:50:46"), "a4:50:46:2c:2d:dd");
        assert_eq!(fmt_serial(&d, "SM"), "SM55845FD4");
        assert_eq!(hex_encode(&d[18..26]), "b7069d4bf36ed3b3");
    }

    #[test]
    fn per_package_isolation() {
        let seed = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let a = fmt_android_id(&derive(seed, "pkg.a", "android_id").unwrap());
        let b = fmt_android_id(&derive(seed, "pkg.b", "android_id").unwrap());
        assert_ne!(a, b, "不同应用必须拿到不同标识符");

        let a2 = fmt_android_id(&derive(seed, "pkg.a", "android_id").unwrap());
        assert_eq!(a, a2, "同应用多次派生必须稳定");
    }

    #[test]
    fn cmdline_patch_replaces_serial() {
        let real = "console=ttyMSM0 androidboot.serialno=OLDSERIAL androidboot.wifimacaddr=00:11:22:33:44:55 androidboot.hardware=qcom";
        let out = patch_cmdline(real, "NEWSERIAL", "aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:01");
        assert!(out.contains("androidboot.serialno=NEWSERIAL"));
        assert!(out.contains("androidboot.wifimacaddr=aa:bb:cc:dd:ee:ff"));
        assert!(out.contains("androidboot.hardware=qcom"));
        assert!(!out.contains("OLDSERIAL"));
    }
}
