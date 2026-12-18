//! 本地 HTTP CONNECT / SOCKS5 代理配置、握手与隧道。
#![allow(dead_code)]

use crate::probe::{err, ProbeError};
use crate::util::b64_standard;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub enabled: bool,
    #[serde(rename = "type")]
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    /// "proxy" = 经本地 HTTP / SOCKS5 代理；"transparent" = 透明代理 / TUN，无需本地端口，程序直接连接目标地址。
    #[serde(default)]
    pub mode: String,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            kind: "http".into(),
            host: "127.0.0.1".into(),
            port: 7890,
            username: String::new(),
            password: None,
            mode: "proxy".into(),
        }
    }
}

impl ProxyConfig {
    pub fn is_transparent(&self) -> bool {
        self.mode.eq_ignore_ascii_case("transparent")
    }

    pub fn mode_name(&self) -> &'static str {
        if self.is_transparent() { "transparent" } else { "proxy" }
    }

    pub fn public_json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "type": self.kind,
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "has_password": self.password.as_deref().map(|s| !s.is_empty()).unwrap_or(false),
            "mode": self.mode_name(),
            "transparent": self.is_transparent(),
        })
    }

    /// 配置是否可用于建立隧道（启用且地址端口合法）。透明代理模式不使用本地端口，返回 None。
    pub fn endpoint(&self) -> Option<ProxyEndpoint> {
        if self.is_transparent() || !self.enabled {
            return None;
        }
        if self.host.trim().is_empty() || self.port == 0 {
            return None;
        }
        Some(ProxyEndpoint {
            kind: self.kind.clone(),
            host: self.host.trim().to_string(),
            port: self.port,
            username: self.username.clone(),
            password: self.password.clone().filter(|s| !s.is_empty()),
        })
    }

    /// 用于比较“代理路由是否发生变化”。
    pub fn route_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.mode_name(),
            self.enabled,
            self.kind,
            self.host.trim().to_lowercase(),
            self.port,
            self.username,
            self.password.as_deref().unwrap_or(""),
            self.password.as_ref().map(|p| !p.is_empty()).unwrap_or(false)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
}

impl ProxyEndpoint {
    pub fn display(&self) -> String {
        format!("{}://{}:{}", self.kind, self.host, self.port)
    }
}

fn split_host_port(text: &str) -> Option<(String, Option<u16>)> {
    let t = text.trim();
    if t.starts_with('[') {
        // [::1]:7890 或 [::1]
        if let Some(end) = t.find(']') {
            let host = t[1..end].to_string();
            let rest = t[end + 1..].trim();
            if let Some(p) = rest.strip_prefix(':') {
                return Some((host, p.parse::<u16>().ok()));
            }
            return Some((host, None));
        }
    }
    if t.matches(':').count() == 1 {
        let (h, p) = t.split_once(':').unwrap();
        return Some((h.trim().to_string(), Some(p.trim().parse::<u16>().ok()?)));
    }
    Some((t.to_string(), None))
}

fn validate_host(host: &str) -> Result<(), String> {
    let h = host.trim();
    if h.is_empty() {
        return Err("代理地址不能为空".into());
    }
    if h.len() > 255 {
        return Err("代理地址太长了".into());
    }
    if h.chars().any(|c| c.is_whitespace() || c == '/' || c == '\\' || c == '@') {
        return Err("代理地址里有不支持的字符".into());
    }
    Ok(())
}

/// 根据保存的配置与请求载荷规范化出新的代理配置。
pub fn normalize_update(current: &ProxyConfig, payload: &Value) -> Result<ProxyConfig, String> {
    let mut next = current.clone();
    if let Some(v) = payload.get("mode").and_then(|v| v.as_str()) {
        let m = v.trim().to_lowercase();
        match m.as_str() {
            "transparent" | "tun" | "direct" => next.mode = "transparent".into(),
            "proxy" | "local" | "http" | "socks5" | "" => next.mode = "proxy".into(),
            other => return Err(format!("不支持的联网方式：{}", other)),
        }
    }
    if let Some(v) = payload.get("enabled") {
        next.enabled = v.as_bool().unwrap_or(false);
    }
    if next.is_transparent() {
        // 透明代理不需要本地端口，启用状态随模式自动视为打开。
        next.enabled = true;
    }
    if let Some(v) = payload.get("type").and_then(|v| v.as_str()) {
        let k = v.trim().to_lowercase();
        let k = match k.as_str() {
            "" => current.kind.clone(),
            "http" | "https" | "http_connect" | "connect" => "http".to_string(),
            "socks" | "socks5" | "socks5h" => "socks5".to_string(),
            other => return Err(format!("不支持这种代理类型：{}（只支持 http 和 socks5）", other)),
        };
        next.kind = k;
    }
    if let Some(v) = payload.get("host").and_then(|v| v.as_str()) {
        let raw = v.trim();
        if let Some((scheme, rest)) = raw.split_once("://") {
            let s = scheme.trim().to_lowercase();
            match s.as_str() {
                "http" | "https" => next.kind = "http".into(),
                "socks5" | "socks5h" | "socks" => next.kind = "socks5".into(),
                other => return Err(format!("不支持这种代理类型：{}（只支持 http 和 socks5）", other)),
            }
            let rest = rest.trim_end_matches('/');
            let Some((h, p)) = split_host_port(rest) else {
                return Err("看不懂这个代理地址".into());
            };
            next.host = h;
            if let Some(port) = p {
                if payload.get("port").is_none() || payload.get("port").and_then(|v| v.as_u64()).unwrap_or(0) == 0 {
                    next.port = port;
                }
            }
        } else {
            let Some((h, p)) = split_host_port(raw) else {
                return Err("看不懂这个代理地址".into());
            };
            next.host = h;
            if let Some(port) = p {
                if payload.get("port").is_none() || payload.get("port").and_then(|v| v.as_u64()).unwrap_or(0) == 0 {
                    next.port = port;
                }
            }
        }
    }
    if let Some(v) = payload.get("port") {
        if let Some(p) = v.as_u64() {
            if p == 0 {
                return Err("代理端口要在 1 到 65535 之间".into());
            }
            if p > 65535 {
                return Err("代理端口要在 1 到 65535 之间".into());
            }
            next.port = p as u16;
        } else if let Some(s) = v.as_str() {
            let p: u32 = s.trim().parse().map_err(|_| "代理端口要填数字".to_string())?;
            if p == 0 || p > 65535 {
                return Err("代理端口要在 1 到 65535 之间".into());
            }
            next.port = p as u16;
        }
    }
    if let Some(v) = payload.get("username").and_then(|v| v.as_str()) {
        next.username = v.trim().to_string();
    }
    if payload.get("clear_password").and_then(|v| v.as_bool()).unwrap_or(false) {
        next.password = None;
    } else if let Some(v) = payload.get("password").and_then(|v| v.as_str()) {
        if !v.is_empty() {
            next.password = Some(v.to_string());
        }
    }
    if next.username.is_empty() {
        next.password = None;
    }
    if !next.is_transparent() {
        validate_host(&next.host)?;
        if next.port == 0 {
            return Err("代理端口要在 1 到 65535 之间".into());
        }
        if next.kind != "http" && next.kind != "socks5" {
            return Err("不支持这种代理类型（只支持 http 和 socks5）".into());
        }
    }
    Ok(next)
}

fn remaining(deadline: Instant) -> Result<Duration, ProbeError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(err("proxy_timeout", Some("代理握手超时")));
    }
    let rem = deadline - now;
    Ok(rem.min(Duration::from_secs(30)))
}

fn set_timeouts(stream: &TcpStream, deadline: Instant) -> Result<(), ProbeError> {
    let rem = remaining(deadline)?;
    stream.set_read_timeout(Some(rem)).ok();
    stream.set_write_timeout(Some(rem)).ok();
    Ok(())
}

fn io_kind_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

fn read_exact_or_timeout(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Result<(), ProbeError> {
    let mut filled = 0;
    while filled < buf.len() {
        set_timeouts(stream, deadline)?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(err("proxy_protocol", Some("代理提前关闭了连接"))),
            Ok(n) => filled += n,
            Err(e) if io_kind_timeout(&e) => return Err(err("proxy_timeout", None)),
            Err(e) => return Err(err("proxy_protocol", Some(&format!("读取代理响应失败：{}", e)))),
        }
    }
    Ok(())
}

/// 通过指定代理向 target_host:target_port 建立 TCP 隧道。
pub fn connect_via_proxy(
    proxy: &ProxyEndpoint,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
) -> Result<TcpStream, ProbeError> {
    // 1. 连接代理端点
    let addrs: Vec<SocketAddr> = if let Ok(ip) = proxy.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, proxy.port)]
    } else {
        match (proxy.host.as_str(), proxy.port).to_socket_addrs() {
            Ok(it) => it.collect(),
            Err(e) => return Err(err("proxy_unreachable", Some(&format!("无法解析代理主机：{}", e)))),
        }
    };
    if addrs.is_empty() {
        return Err(err("proxy_unreachable", Some("无法解析代理主机")));
    }
    let mut stream_opt: Option<TcpStream> = None;
    let mut last: Option<std::io::Error> = None;
    for addr in addrs {
        let rem = remaining(deadline)?;
        match TcpStream::connect_timeout(&addr, rem) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let mut stream = match stream_opt {
        Some(s) => s,
        None => {
            let e = last;
            let timed_out = e.as_ref().map(io_kind_timeout).unwrap_or(false);
            let code = if timed_out { "proxy_timeout" } else { "proxy_unreachable" };
            let detail = format!(
                "无法连接本地代理 {}:{}：{}",
                proxy.host,
                proxy.port,
                e.map(|e| e.to_string()).unwrap_or_default()
            );
            return Err(err(code, Some(&detail)));
        }
    };
    stream.set_nodelay(true).ok();

    if proxy.kind == "socks5" {
        socks5_handshake(&mut stream, proxy, target_host, target_port, deadline)?;
    } else {
        http_connect_handshake(&mut stream, proxy, target_host, target_port, deadline)?;
    }
    Ok(stream)
}

fn http_connect_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyEndpoint,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
) -> Result<(), ProbeError> {
    let mut req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nProxy-Connection: Keep-Alive\r\n",
        target_host, target_port, target_host, target_port
    );
    if let Some(pw) = proxy.password.as_ref().filter(|_| !proxy.username.is_empty()) {
        let token = b64_standard(format!("{}:{}", proxy.username, pw).as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", token));
    }
    req.push_str("\r\n");
    set_timeouts(stream, deadline)?;
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| {
            if io_kind_timeout(&e) {
                err("proxy_timeout", None)
            } else {
                err("proxy_protocol", Some(&format!("向代理发送请求失败：{}", e)))
            }
        })?;
    // 读取响应头直到 \r\n\r\n
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 256];
    loop {
        set_timeouts(stream, deadline)?;
        match stream.read(&mut tmp) {
            Ok(0) => return Err(err("proxy_protocol", Some("代理提前关闭了连接"))),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if buf.len() > 16 * 1024 {
                    return Err(err("proxy_protocol", Some("代理响应头过长")));
                }
            }
            Err(e) if io_kind_timeout(&e) => return Err(err("proxy_timeout", None)),
            Err(e) => return Err(err("proxy_protocol", Some(&format!("读取代理响应失败：{}", e)))),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first = text.lines().next().unwrap_or("").trim();
    if !first.to_ascii_uppercase().starts_with("HTTP/") {
        return Err(err("proxy_protocol", Some(&format!("代理返回了非 HTTP 响应：{}", first))));
    }
    let mut parts = first.split_whitespace();
    let _ver = parts.next();
    let status: u16 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    match status {
        200..=299 => Ok(()),
        407 => Err(err("proxy_auth", Some("HTTP 代理返回 407（需要认证或用户名密码错误）"))),
        403 | 405 | 502 | 503 => Err(err(
            "proxy_reject",
            Some(&format!("HTTP 代理返回 {}（拒绝连接目标）", status)),
        )),
        _ => Err(err(
            "proxy_protocol",
            Some(&format!("HTTP 代理返回了异常状态：{}", if status == 0 { first } else { "" })),
        )),
    }
}

fn socks5_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyEndpoint,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
) -> Result<(), ProbeError> {
    let mut methods: Vec<u8> = vec![0x00];
    let has_auth = proxy.password.as_ref().map(|p| !p.is_empty()).unwrap_or(false) && !proxy.username.is_empty();
    if has_auth {
        methods.push(0x02);
    }
    let mut greet = vec![0x05, methods.len() as u8];
    greet.extend_from_slice(&methods);
    send_all(stream, &greet, deadline)?;
    let mut reply = [0u8; 2];
    read_exact_or_timeout(stream, &mut reply, deadline)?;
    if reply[0] != 0x05 {
        return Err(err("proxy_protocol", Some("代理响应不是 SOCKS5 协议")));
    }
    match reply[1] {
        0x00 => {}
        0x02 => {
            if !has_auth {
                return Err(err("proxy_auth", Some("代理要求用户名密码认证")));
            }
            let user = proxy.username.as_bytes();
            let pass = proxy.password.as_deref().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(err("proxy_auth", Some("代理用户名或密码过长")));
            }
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            send_all(stream, &auth, deadline)?;
            let mut ar = [0u8; 2];
            read_exact_or_timeout(stream, &mut ar, deadline)?;
            if ar[1] != 0x00 {
                return Err(err("proxy_auth", Some("SOCKS5 用户名密码认证失败")));
            }
        }
        0xFF => return Err(err("proxy_auth", Some("代理不接受任何可用认证方式"))),
        other => return Err(err("proxy_protocol", Some(&format!("SOCKS5 方法选择异常：0x{:02x}", other)))),
    }
    // CONNECT 请求
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let hb = target_host.as_bytes();
        if hb.len() > 255 {
            return Err(err("proxy_protocol", Some("目标主机名过长")));
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    send_all(stream, &req, deadline)?;

    let mut head = [0u8; 4];
    read_exact_or_timeout(stream, &mut head, deadline)?;
    if head[0] != 0x05 {
        return Err(err("proxy_protocol", Some("SOCKS5 应答版本异常")));
    }
    let rep = head[1];
    if rep != 0x00 {
        let detail = match rep {
            0x01 => "通用失败",
            0x02 => "规则不允许连接",
            0x03 => "网络不可达",
            0x04 => "主机不可达",
            0x05 => "连接被拒绝",
            0x06 => "TTL 超时",
            0x07 => "不支持的命令",
            0x08 => "不支持的地址类型",
            _ => "原因不明",
        };
        let code = if rep == 0x02 { "proxy_reject" } else { "proxy_reject" };
        return Err(err(code, Some(&format!("SOCKS5 代理拒绝连接：{}（0x{:02x}）", detail, rep))));
    }
    // 跳过 BND.ADDR + BND.PORT
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            read_exact_or_timeout(stream, &mut skip, deadline)?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            read_exact_or_timeout(stream, &mut skip, deadline)?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            read_exact_or_timeout(stream, &mut l, deadline)?;
            let mut skip = vec![0u8; l[0] as usize + 2];
            read_exact_or_timeout(stream, &mut skip, deadline)?;
        }
        _ => return Err(err("proxy_protocol", Some("SOCKS5 应答地址类型异常"))),
    }
    Ok(())
}

fn send_all(stream: &mut TcpStream, data: &[u8], deadline: Instant) -> Result<(), ProbeError> {
    set_timeouts(stream, deadline)?;
    stream.write_all(data).and_then(|_| stream.flush()).map_err(|e| {
        if io_kind_timeout(&e) {
            err("proxy_timeout", None)
        } else {
            err("proxy_protocol", Some(&format!("向代理发送数据失败：{}", e)))
        }
    })
}

/// 仅检测代理端口是否可连接（TCP 握手），返回延迟毫秒。
pub fn check_proxy_endpoint(proxy: &ProxyEndpoint, timeout: f64) -> Result<f64, ProbeError> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs_f64(timeout.max(0.2));
    let addrs: Vec<SocketAddr> = if let Ok(ip) = proxy.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, proxy.port)]
    } else {
        (proxy.host.as_str(), proxy.port)
            .to_socket_addrs()
            .map(|it| it.collect())
            .unwrap_or_default()
    };
    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, rem) {
            Ok(_) => return Ok((start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0),
            Err(e) => last_err = Some(e),
        }
    }
    if last_err.as_ref().map(io_kind_timeout).unwrap_or(true) {
        Err(err("proxy_timeout", Some(&format!("连接代理 {}:{} 超时", proxy.host, proxy.port))))
    } else {
        Err(err(
            "proxy_unreachable",
            Some(&format!(
                "无法连接本地代理 {}:{}：{}",
                proxy.host,
                proxy.port,
                last_err.map(|e| e.to_string()).unwrap_or_default()
            )),
        ))
    }
}

/// 常见本地代理端口（Clash Verge / v2rayN / Shadowsocks 等）。
const COMMON_PROXY_PORTS: &[u16] = &[
    7890, 7897, 7891, 10808, 10809, 1080, 1081, 1082, 2080, 2081, 8080, 8889, 9090, 20171, 20172,
];

fn probe_port(port: u16) -> Option<f64> {
    let start = Instant::now();
    let addr = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port);
    match TcpStream::connect_timeout(&addr, Duration::from_millis(350)) {
        Ok(_) => Some((start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0),
        Err(_) => None,
    }
}

/// 并发探测常见本地代理端口（仅 127.0.0.1 回环 TCP 连接检测）。
pub fn scan_local_proxy_ports() -> Vec<Value> {
    let handles: Vec<_> = COMMON_PROXY_PORTS
        .iter()
        .map(|&port| {
            std::thread::spawn(move || (port, probe_port(port)))
        })
        .collect();
    let mut found = Vec::new();
    for h in handles {
        if let Ok((port, Some(latency))) = h.join() {
            let kind = if port == 10809 || port == 8080 || port == 8090 || port == 7890 || port == 7897 || port == 8889 {
                "http"
            } else {
                "socks5"
            };
            found.push(json!({
                "host": "127.0.0.1",
                "port": port,
                "type": kind,
                "latency_ms": latency,
                "url": format!("{}://127.0.0.1:{}", kind, port),
            }));
        }
    }
    found.sort_by_key(|v| v["port"].as_u64().unwrap_or(0));
    found
}

/// 读取 Windows 系统代理（仅作参考，不自动使用）。
pub fn read_system_proxy() -> Value {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
    match key {
        Ok(k) => {
            let enable: u32 = k.get_value("ProxyEnable").unwrap_or(0);
            let server: String = k.get_value("ProxyServer").unwrap_or_default();
            let override_list: String = k.get_value("ProxyOverride").unwrap_or_default();
            if enable != 0 && !server.trim().is_empty() {
                json!({ "enabled": true, "server": server, "override": override_list })
            } else {
                json!({ "enabled": false, "server": server, "override": override_list })
            }
        }
        Err(_) => json!({ "enabled": false, "server": "", "override": "" }),
    }
}

fn mask_proxy_value(v: &str) -> String {
    // 脱敏 http://user:pass@host:port 中的密码
    if let Some(scheme_end) = v.find("://") {
        let (scheme, rest) = v.split_at(scheme_end + 3);
        if let Some(at) = rest.rfind('@') {
            let creds = &rest[..at];
            let host = &rest[at + 1..];
            if let Some(colon) = creds.find(':') {
                let user = &creds[..colon];
                return format!("{}{}:***@{}", scheme, user, host);
            }
        }
    }
    v.to_string()
}

/// 读取环境变量里的代理配置（仅作参考，本程序默认不使用）。
pub fn read_env_proxy() -> Value {
    let mut out = serde_json::Map::new();
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
        if let Ok(v) = std::env::var(name) {
            if !v.trim().is_empty() {
                out.insert(name.to_string(), Value::String(mask_proxy_value(v.trim())));
            }
        }
    }
    Value::Object(out)
}