//! 通用小工具：时间、Base64、随机数、哈希。
#![allow(dead_code)]

use sha1::{Digest, Sha1};
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;

/// 返回带本地时区偏移的 ISO 8601 时间字符串（秒精度，例如 2026-12-17T10:00:00+08:00）。
pub fn now_iso() -> String {
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    let off = now.offset();
    let total = off.whole_seconds();
    let sign = if total >= 0 { '+' } else { '-' };
    let abs = total.abs();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        sign,
        abs / 3600,
        (abs % 3600) / 60
    )
}

/// 当前 Unix 时间戳（毫秒）。
pub fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_encode(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(alphabet[(n >> 18) as usize & 63] as char);
        out.push(alphabet[(n >> 12) as usize & 63] as char);
        out.push(alphabet[(n >> 6) as usize & 63] as char);
        out.push(alphabet[n as usize & 63] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(alphabet[(n >> 18) as usize & 63] as char);
        out.push(alphabet[(n >> 12) as usize & 63] as char);
        if pad {
            out.push('=');
            out.push('=');
        }
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(alphabet[(n >> 18) as usize & 63] as char);
        out.push(alphabet[(n >> 12) as usize & 63] as char);
        out.push(alphabet[(n >> 6) as usize & 63] as char);
        if pad {
            out.push('=');
        }
    }
    out
}

/// RFC 4648 base64url，无填充（DoH `?dns=` 使用）。
pub fn b64url_nopad(data: &[u8]) -> String {
    b64_encode(data, B64_URL, false)
}

/// 标准 base64（HTTP Basic 认证使用）。
pub fn b64_standard(data: &[u8]) -> String {
    b64_encode(data, B64_STD, true)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if getrandom::fill(&mut buf).is_err() {
        // 极端情况下的兜底：用时间与地址熵填充
        let seed = now_millis() as u64 ^ (&buf as *const _ as u64);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((seed >> ((i % 8) * 8)) & 0xff) as u8 ^ (i as u8).wrapping_mul(31);
        }
    }
    buf
}

pub fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn random_hex(nbytes: usize) -> String {
    hex_encode(&random_bytes(nbytes))
}

/// 随机访问令牌（URL 安全字符）。
pub fn random_token() -> String {
    b64url_nopad(&random_bytes(32))
}

pub fn sha1_hex(data: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(data);
    let digest = hasher.finalize();
    hex_encode(&digest)
}

/// 把科学计数/普通浮点四舍五入到 1 位小数。
pub fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// 人类可读的简短时间（HH:MM:SS 或 MM-DD HH:MM）。
pub fn human_time(iso: Option<&str>) -> String {
    let Some(text) = iso else { return "—".into() };
    let Ok(dt) = OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339) else {
        return "—".into();
    };
    let local = dt.to_offset(
        OffsetDateTime::now_local()
            .map(|n| n.offset())
            .unwrap_or(time::UtcOffset::UTC),
    );
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    if local.date() == now.date() {
        format!(
            "{:02}:{:02}:{:02}",
            local.hour(),
            local.minute(),
            local.second()
        )
    } else {
        format!(
            "{:02}-{:02} {:02}:{:02}",
            u8::from(local.month()),
            local.day(),
            local.hour(),
            local.minute()
        )
    }
}
