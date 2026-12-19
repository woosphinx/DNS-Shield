//! 公网出口地理位置探测：判断当前网络是否位于中国大陆。
//!
//! 用于决定境外加密 DNS 是否可以系统级直连：
//! 中国大陆出口默认无法直连境外 DoH，必须改用本地 DNS 代理模式。
//! 探测不依赖系统当前 DNS（自行向公共 DNS 解析），也不走应用配置的代理，
//! 以本机真实直连出口为准；多个公开地理接口并行查询，取最先成功的结果并缓存。
#![allow(dead_code)]

use crate::dns;
use crate::util::now_iso;
use native_tls::TlsConnector;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct GeoHit {
    country_code: String,
    country: String,
    ip: String,
    source: &'static str,
}

fn dns_query_a(server: &str, host: &str, timeout: Duration) -> Vec<String> {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let (id, wire) = dns::build_dns_query(host, 1);
    if sock.send_to(&wire, server).is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1232];
    let Ok((n, _)) = sock.recv_from(&mut buf) else {
        return Vec::new();
    };
    match dns::parse_dns_response(&buf[..n], Some(&id)) {
        Ok(parsed) => parsed.ips,
        Err(_) => Vec::new(),
    }
}

fn resolve_ipv4(host: &str) -> Vec<String> {
    let mut ips: Vec<String> = Vec::new();
    for server in [
        "223.5.5.5:53",
        "114.114.114.114:53",
        "1.1.1.1:53",
        "8.8.8.8:53",
    ] {
        for ip in dns_query_a(server, host, Duration::from_millis(900)) {
            if ip.parse::<std::net::Ipv4Addr>().is_ok() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        if !ips.is_empty() {
            return ips;
        }
    }
    // 最后回退系统解析器（带超时保护）
    let (tx, rx) = mpsc::channel::<Vec<String>>();
    let target = host.to_string();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Ok(infos) = (target.as_str(), 0u16).to_socket_addrs() {
            for info in infos {
                if let IpAddr::V4(v4) = info.ip() {
                    let s = v4.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
        let _ = tx.send(out);
    });
    if let Ok(ips) = rx.recv_timeout(Duration::from_millis(1200)) {
        return ips;
    }
    Vec::new()
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("chunked 不完整".into());
        };
        let line = String::from_utf8_lossy(&body[pos..pos + rel]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| "chunked 长度非法".to_string())?;
        pos += rel + 2;
        if size == 0 {
            break;
        }
        if pos + size > body.len() {
            return Err("chunked 数据截断".into());
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size;
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn http_get(
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    timeout_ms: u64,
) -> Result<String, String> {
    let ips = resolve_ipv4(host);
    if ips.is_empty() {
        return Err(format!("无法解析 {}", host));
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut last_err = String::new();
    for ip in ips.into_iter().take(3) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let addr: SocketAddr = format!("{}:{}", ip, port)
            .parse()
            .map_err(|e| format!("地址非法：{}", e))?;
        let tcp = match TcpStream::connect_timeout(&addr, rem.min(Duration::from_millis(1400))) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("连接 {} 失败：{}", host, e);
                continue;
            }
        };
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            last_err = "请求超时".into();
            break;
        }
        let _ = tcp.set_read_timeout(Some(rem));
        let _ = tcp.set_write_timeout(Some(rem));
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: DNSShield/2.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path, host
        );
        let mut raw = Vec::new();
        let read_result: Result<(), String> = if use_tls {
            let connector = match TlsConnector::builder().build() {
                Ok(c) => c,
                Err(e) => return Err(format!("TLS 初始化失败：{}", e)),
            };
            let mut stream = match connector.connect(host, tcp) {
                Ok(s) => s,
                Err(e) => {
                    last_err = format!("TLS 握手失败：{}", e);
                    continue;
                }
            };
            if stream.write_all(request.as_bytes()).is_err() {
                last_err = "写入请求失败".into();
                continue;
            }
            let mut buf = [0u8; 4096];
            loop {
                if Instant::now() >= deadline {
                    break;
                }
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if raw.len() > 65536 {
                            break;
                        }
                    }
                    Err(e) => {
                        if raw.is_empty() {
                            last_err = format!("读取响应失败：{}", e);
                        }
                        break;
                    }
                }
            }
            Ok(())
        } else {
            let mut stream = tcp;
            if stream.write_all(request.as_bytes()).is_err() {
                last_err = "写入请求失败".into();
                continue;
            }
            let mut buf = [0u8; 4096];
            loop {
                if Instant::now() >= deadline {
                    break;
                }
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if raw.len() > 65536 {
                            break;
                        }
                    }
                    Err(e) => {
                        if raw.is_empty() {
                            last_err = format!("读取响应失败：{}", e);
                        }
                        break;
                    }
                }
            }
            Ok(())
        };
        if let Err(e) = read_result {
            last_err = e;
            continue;
        }
        if raw.is_empty() {
            last_err = "响应为空".into();
            continue;
        }
        let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            last_err = "响应格式异常".into();
            continue;
        };
        let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
        let status = headers
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status < 200 || status >= 300 {
            last_err = format!("HTTP {}", status);
            continue;
        }
        let chunked = headers
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked");
        let mut body = raw[header_end + 4..].to_vec();
        if chunked {
            match decode_chunked(&body) {
                Ok(decoded) => body = decoded,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            }
        }
        return Ok(String::from_utf8_lossy(&body).to_string());
    }
    Err(if last_err.is_empty() {
        "请求失败".into()
    } else {
        last_err
    })
}

fn valid_hit(cc: &str, country: &str, ip: &str, source: &'static str) -> Result<GeoHit, String> {
    let cc = cc.trim().to_ascii_uppercase();
    if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err("国家代码无效".into());
    }
    let ip = ip.trim().to_string();
    if ip.is_empty() {
        return Err("未返回 IP".into());
    }
    Ok(GeoHit {
        country_code: cc,
        country: if country.trim().is_empty() {
            "未知".into()
        } else {
            country.trim().to_string()
        },
        ip,
        source,
    })
}

fn fetch_geo(source: &'static str) -> Result<GeoHit, String> {
    match source {
        "ip-api" => {
            let text = http_get(
                "ip-api.com",
                80,
                false,
                "/json/?fields=status,message,country,countryCode,query",
                2800,
            )?;
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("JSON: {}", e))?;
            if v.get("status").and_then(|x| x.as_str()) != Some("success") {
                return Err(v
                    .get("message")
                    .and_then(|x| x.as_str())
                    .unwrap_or("查询失败")
                    .to_string());
            }
            valid_hit(
                v.get("countryCode").and_then(|x| x.as_str()).unwrap_or(""),
                v.get("country").and_then(|x| x.as_str()).unwrap_or(""),
                v.get("query").and_then(|x| x.as_str()).unwrap_or(""),
                source,
            )
        }
        "ip.sb" => {
            let text = http_get("api.ip.sb", 443, true, "/geoip", 2800)?;
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("JSON: {}", e))?;
            valid_hit(
                v.get("country_code").and_then(|x| x.as_str()).unwrap_or(""),
                v.get("country").and_then(|x| x.as_str()).unwrap_or(""),
                v.get("ip").and_then(|x| x.as_str()).unwrap_or(""),
                source,
            )
        }
        "ipwho.is" => {
            let text = http_get("ipwho.is", 443, true, "/", 2800)?;
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("JSON: {}", e))?;
            if v.get("success").and_then(|x| x.as_bool()) != Some(true) {
                return Err("查询失败".into());
            }
            valid_hit(
                v.get("country_code").and_then(|x| x.as_str()).unwrap_or(""),
                v.get("country").and_then(|x| x.as_str()).unwrap_or(""),
                v.get("ip").and_then(|x| x.as_str()).unwrap_or(""),
                source,
            )
        }
        "ipip.net" => {
            let text = http_get("myip.ipip.net", 443, true, "/", 2800)?;
            let ip = text
                .split("当前 IP：")
                .nth(1)
                .or_else(|| text.split("当前 IP:").nth(1))
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("")
                .trim()
                .to_string();
            if ip.is_empty() {
                return Err("未返回 IP".into());
            }
            if text.contains("中国")
                && !text.contains("香港")
                && !text.contains("澳门")
                && !text.contains("台湾")
            {
                Ok(GeoHit {
                    country_code: "CN".into(),
                    country: "中国".into(),
                    ip,
                    source,
                })
            } else {
                Err("非中国大陆结果".into())
            }
        }
        _ => Err("未知来源".into()),
    }
}

fn detect_live() -> Result<GeoHit, String> {
    let sources: [&'static str; 4] = ["ip-api", "ip.sb", "ipwho.is", "ipip.net"];
    let (tx, rx) = mpsc::channel::<(Result<GeoHit, String>, &'static str)>();
    for source in sources {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((fetch_geo(source), source));
        });
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_millis(3400);
    let mut last_err = String::new();
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match rx.recv_timeout(rem) {
            Ok((Ok(hit), _)) => return Ok(hit),
            Ok((Err(e), src)) => {
                if !last_err.is_empty() {
                    last_err.push_str("；");
                }
                last_err.push_str(&format!("{}: {}", src, e));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Err(if last_err.is_empty() {
        "所有地理查询接口均超时".into()
    } else {
        last_err
    })
}

static CACHE: OnceLock<Mutex<Option<(Instant, Value)>>> = OnceLock::new();

fn build_value(hit: Option<GeoHit>, error: Option<String>, cached: bool) -> Value {
    match hit {
        Some(h) => {
            let is_cn = h.country_code == "CN";
            json!({
                "ok": true,
                "is_mainland_china": is_cn,
                "country_code": h.country_code,
                "country": h.country,
                "ip": h.ip,
                "source": h.source,
                "checked_at": now_iso(),
                "cached": cached,
                "error": Value::Null,
            })
        }
        None => json!({
            "ok": false,
            "is_mainland_china": Value::Null,
            "country_code": Value::Null,
            "country": Value::Null,
            "ip": Value::Null,
            "source": Value::Null,
            "checked_at": now_iso(),
            "cached": cached,
            "error": error.unwrap_or_else(|| "无法判断当前公网出口所在地".into()),
        }),
    }
}

/// 探测当前公网出口位置；默认使用缓存（成功缓存 10 分钟，失败缓存 60 秒）。
pub fn detect(force: bool) -> Value {
    let mutex = CACHE.get_or_init(|| Mutex::new(None));
    if !force {
        if let Ok(guard) = mutex.lock() {
            if let Some((at, val)) = guard.as_ref() {
                let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                let ttl = if ok {
                    Duration::from_secs(90)
                } else {
                    Duration::from_secs(30)
                };
                if at.elapsed() < ttl {
                    let mut cloned = val.clone();
                    if let Some(obj) = cloned.as_object_mut() {
                        obj.insert("cached".into(), json!(true));
                    }
                    return cloned;
                }
            }
        }
    }
    let value = match detect_live() {
        Ok(hit) => build_value(Some(hit), None, false),
        Err(e) => build_value(
            None,
            Some(format!("无法判断当前公网出口所在地：{}", e)),
            false,
        ),
    };
    if let Ok(mut guard) = mutex.lock() {
        *guard = Some((Instant::now(), value.clone()));
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_region_detection_returns_country() {
        let v = detect(true);
        assert_eq!(
            v.get("ok").and_then(|x| x.as_bool()),
            Some(true),
            "region detect failed: {}",
            v
        );
        let cc = v.get("country_code").and_then(|x| x.as_str()).unwrap_or("");
        assert_eq!(cc.len(), 2);
        assert!(v
            .get("is_mainland_china")
            .and_then(|x| x.as_bool())
            .is_some());
    }
}
