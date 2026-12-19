//! 本地 HTTP CONNECT / SOCKS5 代理配置、握手与隧道。
#![allow(dead_code)]

use crate::probe::{err, ProbeError};
use crate::util::{b64_standard, now_iso};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::OnceLock;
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

    /// 当前配置对应的实际连接路线。透明代理和直连不能被混在同一个 None 里：
    /// 透明代理必须先验证发往目标的流量确实经过 TUN，否则必须失败，不能直接连接。
    pub fn route(&self) -> ProxyRoute {
        ProxyRoute::from_config(self)
    }

    pub fn mode_name(&self) -> &'static str {
        if self.is_transparent() {
            "transparent"
        } else {
            "proxy"
        }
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
            self.password
                .as_ref()
                .map(|p| !p.is_empty())
                .unwrap_or(false)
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

/// 实际出站路线。Direct 是明确直连；Local 是本地 HTTP/SOCKS5 代理；
/// Transparent 是透明代理/TUN，不需要本地端口，但每次连接前都必须确认系统路由经过 TUN。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ProxyRoute {
    #[default]
    Direct,
    Local(ProxyEndpoint),
    Transparent,
}

impl ProxyRoute {
    pub fn from_config(cfg: &ProxyConfig) -> Self {
        if cfg.is_transparent() {
            ProxyRoute::Transparent
        } else if let Some(ep) = cfg.endpoint() {
            ProxyRoute::Local(ep)
        } else {
            ProxyRoute::Direct
        }
    }

    pub fn is_transparent(&self) -> bool {
        matches!(self, ProxyRoute::Transparent)
    }

    pub fn is_local(&self) -> bool {
        matches!(self, ProxyRoute::Local(_))
    }

    pub fn endpoint(&self) -> Option<&ProxyEndpoint> {
        match self {
            ProxyRoute::Local(ep) => Some(ep),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            ProxyRoute::Direct => "direct",
            ProxyRoute::Local(_) => "local_proxy",
            ProxyRoute::Transparent => "transparent",
        }
    }

    pub fn display(&self) -> String {
        match self {
            ProxyRoute::Direct => "direct".into(),
            ProxyRoute::Local(ep) => ep.display(),
            ProxyRoute::Transparent => "transparent".into(),
        }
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
    if h.chars()
        .any(|c| c.is_whitespace() || c == '/' || c == '\\' || c == '@')
    {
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
            other => {
                return Err(format!(
                    "不支持这种代理类型：{}（只支持 http 和 socks5）",
                    other
                ))
            }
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
                other => {
                    return Err(format!(
                        "不支持这种代理类型：{}（只支持 http 和 socks5）",
                        other
                    ))
                }
            }
            let rest = rest.trim_end_matches('/');
            let Some((h, p)) = split_host_port(rest) else {
                return Err("看不懂这个代理地址".into());
            };
            next.host = h;
            if let Some(port) = p {
                if payload.get("port").is_none()
                    || payload.get("port").and_then(|v| v.as_u64()).unwrap_or(0) == 0
                {
                    next.port = port;
                }
            }
        } else {
            let Some((h, p)) = split_host_port(raw) else {
                return Err("看不懂这个代理地址".into());
            };
            next.host = h;
            if let Some(port) = p {
                if payload.get("port").is_none()
                    || payload.get("port").and_then(|v| v.as_u64()).unwrap_or(0) == 0
                {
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
            let p: u32 = s
                .trim()
                .parse()
                .map_err(|_| "代理端口要填数字".to_string())?;
            if p == 0 || p > 65535 {
                return Err("代理端口要在 1 到 65535 之间".into());
            }
            next.port = p as u16;
        }
    }
    if let Some(v) = payload.get("username").and_then(|v| v.as_str()) {
        next.username = v.trim().to_string();
    }
    if payload
        .get("clear_password")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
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
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

fn read_exact_or_timeout(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), ProbeError> {
    let mut filled = 0;
    while filled < buf.len() {
        set_timeouts(stream, deadline)?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(err("proxy_protocol", Some("代理提前关闭了连接"))),
            Ok(n) => filled += n,
            Err(e) if io_kind_timeout(&e) => return Err(err("proxy_timeout", None)),
            Err(e) => {
                return Err(err(
                    "proxy_protocol",
                    Some(&format!("读取代理响应失败：{}", e)),
                ))
            }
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
            Err(e) => {
                return Err(err(
                    "proxy_unreachable",
                    Some(&format!("无法解析代理主机：{}", e)),
                ))
            }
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
            let code = if timed_out {
                "proxy_timeout"
            } else {
                "proxy_unreachable"
            };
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

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

fn http_connect_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyEndpoint,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
) -> Result<(), ProbeError> {
    let target = authority(target_host, target_port);
    let mut req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: Keep-Alive\r\n",
        target, target
    );
    if let Some(pw) = proxy
        .password
        .as_ref()
        .filter(|_| !proxy.username.is_empty())
    {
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
                err(
                    "proxy_protocol",
                    Some(&format!("向代理发送请求失败：{}", e)),
                )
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
            Err(e) => {
                return Err(err(
                    "proxy_protocol",
                    Some(&format!("读取代理响应失败：{}", e)),
                ))
            }
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first = text.lines().next().unwrap_or("").trim();
    if !first.to_ascii_uppercase().starts_with("HTTP/") {
        return Err(err(
            "proxy_protocol",
            Some(&format!("代理返回了非 HTTP 响应：{}", first)),
        ));
    }
    let mut parts = first.split_whitespace();
    let _ver = parts.next();
    let status: u16 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    match status {
        200..=299 => Ok(()),
        407 => Err(err(
            "proxy_auth",
            Some("HTTP 代理返回 407（需要认证或用户名密码错误）"),
        )),
        403 | 405 | 502 | 503 => Err(err(
            "proxy_reject",
            Some(&format!("HTTP 代理返回 {}（拒绝连接目标）", status)),
        )),
        _ => Err(err(
            "proxy_protocol",
            Some(&format!(
                "HTTP 代理返回了异常状态：{}",
                if status == 0 { first } else { "" }
            )),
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
    let has_auth = proxy
        .password
        .as_ref()
        .map(|p| !p.is_empty())
        .unwrap_or(false)
        && !proxy.username.is_empty();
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
        other => {
            return Err(err(
                "proxy_protocol",
                Some(&format!("SOCKS5 方法选择异常：0x{:02x}", other)),
            ))
        }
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
        let code = if rep == 0x02 {
            "proxy_reject"
        } else {
            "proxy_reject"
        };
        return Err(err(
            code,
            Some(&format!("SOCKS5 代理拒绝连接：{}（0x{:02x}）", detail, rep)),
        ));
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
    stream
        .write_all(data)
        .and_then(|_| stream.flush())
        .map_err(|e| {
            if io_kind_timeout(&e) {
                err("proxy_timeout", None)
            } else {
                err(
                    "proxy_protocol",
                    Some(&format!("向代理发送数据失败：{}", e)),
                )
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
        Err(err(
            "proxy_timeout",
            Some(&format!("连接代理 {}:{} 超时", proxy.host, proxy.port)),
        ))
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
        .map(|&port| std::thread::spawn(move || (port, probe_port(port))))
        .collect();
    let mut found = Vec::new();
    for h in handles {
        if let Ok((port, Some(latency))) = h.join() {
            let kind = if port == 10809
                || port == 8080
                || port == 8090
                || port == 7890
                || port == 7897
                || port == 8889
            {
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
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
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
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        if let Ok(v) = std::env::var(name) {
            if !v.trim().is_empty() {
                out.insert(name.to_string(), Value::String(mask_proxy_value(v.trim())));
            }
        }
    }
    Value::Object(out)
}

// ------------------------------------------------------------------ 透明代理 / TUN 路径验证
//
// 透明代理模式没有本地代理端口，程序只能“直接 connect 目标 IP”，由 Windows 路由把流量
// 送进 TUN 网卡。因此不能把“DoH 连接成功”当成代理生效：必须先确认 TUN 网卡在运行、并且
// 发往目标 IP 的当前最佳路由确实经过 TUN 网卡。每次透明模式建连前都做路由检查，检查失败
// 直接返回错误，绝不退回到物理网卡直连。

#[derive(Clone, Debug, Default)]
struct AdapterRow {
    index: u32,
    name: String,
    description: String,
    status: String,
    virtual_adapter: bool,
}

impl AdapterRow {
    fn is_up(&self) -> bool {
        let s = self.status.trim();
        s.eq_ignore_ascii_case("up") || s.eq_ignore_ascii_case("connected")
    }

    fn is_tun(&self) -> bool {
        is_tun_adapter_name(&self.name, &self.description)
    }
}

#[derive(Clone, Debug)]
struct TransparentSnapshot {
    adapters: Vec<AdapterRow>,
    checked_at: Instant,
    checked_at_iso: String,
    error: Option<String>,
}

fn snapshot_cache() -> &'static parking_lot::Mutex<Option<TransparentSnapshot>> {
    static CACHE: OnceLock<parking_lot::Mutex<Option<TransparentSnapshot>>> = OnceLock::new();
    CACHE.get_or_init(|| parking_lot::Mutex::new(None))
}

fn snapshot_refresh_lock() -> &'static parking_lot::Mutex<()> {
    static LOCK: OnceLock<parking_lot::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| parking_lot::Mutex::new(()))
}

/// 根据网卡名称/描述识别常见的 TUN/TAP/Wintun 等透明代理虚拟网卡。
/// 明确排除 Teredo/ISATAP/Hyper-V 等不是代理出口的虚拟适配器。
pub(crate) fn is_tun_adapter_name(name: &str, description: &str) -> bool {
    let text = format!("{} {}", name, description).to_lowercase();
    const REJECT: &[&str] = &[
        "teredo",
        "isatap",
        "ip-https",
        "loopback",
        "pseudo",
        "bluetooth",
        "hyper-v",
        "vmware",
        "virtualbox",
        "vethernet",
        "kernel debug",
        "wan miniport",
    ];
    if REJECT.iter().any(|k| text.contains(k)) {
        return false;
    }
    const KEYS: &[&str] = &[
        "wintun",
        "tap-windows",
        "tap adapter",
        "tun2socks",
        "tunnel adapter",
        "wireguard",
        "clash",
        "mihomo",
        "sing-box",
        "singbox",
        "v2ray",
        "xray",
        "nekoray",
        "flclash",
        "tailscale",
        "zerotier",
        "protonvpn",
        "nordlynx",
        "openvpn",
        "tun",
    ];
    if KEYS.iter().any(|k| text.contains(k)) {
        return true;
    }
    // 一些 TUN 客户端会直接以 tun0 / utun3 / Tun 命名，做一次按分隔符分词判断。
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .any(|t| {
            t == "tun"
                || t == "utun"
                || t.starts_with("tun") && t.chars().skip(3).all(|c| c.is_ascii_digit())
        })
}

fn parse_adapter_rows(raw: &str) -> Result<Vec<AdapterRow>, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    let start = trimmed
        .find('{')
        .ok_or_else(|| "系统没有返回网卡信息".to_string())?;
    let value: Value =
        serde_json::from_str(&trimmed[start..]).map_err(|e| format!("解析网卡信息失败：{}", e))?;
    let mut items: Vec<&Value> = Vec::new();
    if let Some(arr) = value.get("adapters").and_then(|v| v.as_array()) {
        items.extend(arr.iter());
    } else if let Some(obj) = value.get("adapters").filter(|v| v.is_object()) {
        items.push(obj);
    }
    let mut out = Vec::new();
    for it in items {
        let index = it
            .get("ifIndex")
            .and_then(|v| v.as_u64().or_else(|| v.as_i64().map(|n| n.max(0) as u64)))
            .unwrap_or(0) as u32;
        let name = it
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let description = it
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let status = it
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let virtual_adapter = it.get("virtual").and_then(|v| v.as_bool()).unwrap_or(false);
        if index == 0 && name.is_empty() {
            continue;
        }
        out.push(AdapterRow {
            index,
            name,
            description,
            status,
            virtual_adapter,
        });
    }
    Ok(out)
}

fn refresh_transparent_snapshot_force() -> TransparentSnapshot {
    let _refresh_guard = snapshot_refresh_lock().lock();
    let script = r#"
$ErrorActionPreference='SilentlyContinue'
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{
    ifIndex = [int]$_.ifIndex
    name = [string]$_.Name
    description = [string]$_.InterfaceDescription
    status = [string]$_.Status
    virtual = [bool]$_.Virtual
  }
})
[pscustomobject]@{ adapters = $adapters } | ConvertTo-Json -Depth 4 -Compress
"#;
    let snapshot = match crate::system_backend::run_powershell(script, 5.0) {
        Ok(out) => match parse_adapter_rows(&out) {
            Ok(adapters) => TransparentSnapshot {
                adapters,
                checked_at: Instant::now(),
                checked_at_iso: now_iso(),
                error: None,
            },
            Err(e) => TransparentSnapshot {
                adapters: Vec::new(),
                checked_at: Instant::now(),
                checked_at_iso: now_iso(),
                error: Some(e),
            },
        },
        Err(e) => TransparentSnapshot {
            adapters: Vec::new(),
            checked_at: Instant::now(),
            checked_at_iso: now_iso(),
            error: Some(format!("读取系统网卡失败：{}", e)),
        },
    };
    *snapshot_cache().lock() = Some(snapshot.clone());
    snapshot
}

fn get_transparent_snapshot(max_age: Duration) -> TransparentSnapshot {
    {
        let cache = snapshot_cache().lock();
        if let Some(s) = cache.as_ref() {
            // 读取失败时只缓存很短时间，避免系统恢复后还长时间显示未验证。
            let ttl = if s.error.is_some() {
                Duration::from_secs(1)
            } else {
                max_age
            };
            if s.checked_at.elapsed() <= ttl {
                return s.clone();
            }
        }
    }
    refresh_transparent_snapshot_force()
}

/// 清空网卡缓存，下一次检查立即重新读取系统状态。
pub fn invalidate_transparent_snapshot() {
    *snapshot_cache().lock() = None;
}

#[cfg(windows)]
pub(crate) fn best_route_interface(ip: &str) -> Result<u32, String> {
    use windows::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_IN6_0, SOCKADDR_INET,
    };
    let addr: IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| format!("目标地址格式不对：{}", ip))?;
    let dest = match addr {
        IpAddr::V4(v4) => {
            let mut sa = SOCKADDR_INET::default();
            sa.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            sa
        }
        IpAddr::V6(v6) => {
            let mut sa = SOCKADDR_INET::default();
            sa.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
            sa
        }
    };
    let mut best: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    let mut source = SOCKADDR_INET::default();
    let ret = unsafe { GetBestRoute2(None, 0, None, &dest, 0, &mut best, &mut source) };
    if ret.0 != 0 {
        return Err(format!("查询路由失败（Windows 错误 {}）", ret.0));
    }
    Ok(best.InterfaceIndex)
}

#[cfg(not(windows))]
pub(crate) fn best_route_interface(_ip: &str) -> Result<u32, String> {
    Err("当前系统不支持 Windows 路由检查".into())
}

fn env_status_json(
    status: &str,
    reason: String,
    tun: Vec<Value>,
    routes: Vec<Value>,
    checked_at: &str,
) -> Value {
    json!({
        "status": status,
        "ok": status == "ok",
        "verified": false,
        "label": "代理路径未验证",
        "reason": reason,
        "tun_adapters": tun,
        "routes": routes,
        "checked_at": checked_at,
    })
}

fn evaluate_transparent_snapshot(
    snap: &TransparentSnapshot,
    target_ips: &[String],
    route_fn: &dyn Fn(&str) -> Result<u32, String>,
) -> Value {
    let checked_at = if snap.checked_at_iso.is_empty() {
        now_iso()
    } else {
        snap.checked_at_iso.clone()
    };
    if let Some(err) = &snap.error {
        return env_status_json(
            "unverified",
            format!("无法读取系统网卡和路由信息：{}", err),
            vec![],
            vec![],
            &checked_at,
        );
    }
    let active_tun: Vec<&AdapterRow> = snap
        .adapters
        .iter()
        .filter(|a| a.is_tun() && a.is_up())
        .collect();
    let tun_json: Vec<Value> = active_tun
        .iter()
        .map(|a| {
            json!({
                "index": a.index,
                "name": a.name,
                "description": a.description,
                "status": a.status,
                "virtual": a.virtual_adapter,
            })
        })
        .collect();

    let mut targets: Vec<String> = Vec::new();
    for ip in target_ips {
        let t = ip.trim();
        if !t.is_empty() && !targets.iter().any(|x| x == t) {
            targets.push(t.to_string());
        }
    }
    if targets.is_empty() {
        return env_status_json(
            "unverified",
            "没有可用于验证的 DoH 上游地址".into(),
            tun_json,
            vec![],
            &checked_at,
        );
    }

    let mut routes: Vec<Value> = Vec::new();
    let mut route_fail_reason: Option<String> = None;
    let mut route_error: Option<String> = None;
    for ip in &targets {
        match route_fn(ip) {
            Ok(idx) => {
                let adapter = snap.adapters.iter().find(|a| a.index == idx);
                let via_tun = adapter.map(|a| a.is_tun() && a.is_up()).unwrap_or(false);
                let adapter_name = adapter
                    .map(|a| a.name.clone())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| format!("未知网卡(index {})", idx));
                if !via_tun && route_fail_reason.is_none() {
                    route_fail_reason = Some(format!(
                        "发往 {} 的流量走的是 {}（index {}），没有经过 TUN 网卡",
                        ip, adapter_name, idx
                    ));
                }
                routes.push(json!({
                    "ip": ip,
                    "interface_index": idx,
                    "adapter": adapter_name,
                    "description": adapter.map(|a| a.description.clone()).unwrap_or_default(),
                    "via_tun": via_tun,
                }));
            }
            Err(e) => {
                if route_error.is_none() {
                    route_error = Some(format!("{}: {}", ip, e));
                }
                routes.push(json!({
                    "ip": ip,
                    "via_tun": Value::Null,
                    "error": e,
                }));
            }
        }
    }

    if active_tun.is_empty() {
        let mut reason = "未检测到运行中的 TUN / 透明代理网卡".to_string();
        if let Some(r) = &route_fail_reason {
            reason.push_str("；");
            reason.push_str(r);
        }
        return env_status_json("failed", reason, tun_json, routes, &checked_at);
    }
    if let Some(reason) = route_fail_reason {
        return env_status_json("failed", reason, tun_json, routes, &checked_at);
    }
    if let Some(e) = route_error {
        return env_status_json(
            "unverified",
            format!("无法确认发往 DoH 上游的当前路由：{}", e),
            tun_json,
            routes,
            &checked_at,
        );
    }
    let tun_names: Vec<String> = active_tun.iter().map(|a| a.name.clone()).collect();
    let reason = format!(
        "系统路由显示发往 DoH 上游（{}）的流量经过 TUN 网卡 {}",
        targets.join(" / "),
        tun_names.join(" / ")
    );
    env_status_json("ok", reason, tun_json, routes, &checked_at)
}

/// 读取最新系统网卡与路由，检查目标 DoH IP 的流量是否进入运行中的 TUN 网卡。
/// 返回 JSON：{ status: ok|failed|unverified, ok, reason, tun_adapters, routes, checked_at }。
pub fn check_transparent_environment(target_ips: &[String]) -> Value {
    let snap = refresh_transparent_snapshot_force();
    evaluate_transparent_snapshot(&snap, target_ips, &best_route_interface)
}

/// 检查访问某个目标地址的当前最佳路由是否经过运行中的 TUN 网卡。
/// 只用于诊断（如 IPv6 默认路由审计），不会返回“已验证”以外的假成功。
pub fn inspect_route_via_tun(target: &str) -> Value {
    let snap = get_transparent_snapshot(Duration::from_secs(2));
    if let Some(err) = &snap.error {
        return json!({
            "status": "unverified",
            "target": target,
            "via_tun": Value::Null,
            "reason": format!("无法读取系统网卡和路由信息：{}", err),
        });
    }
    match best_route_interface(target) {
        Ok(idx) => {
            let adapter = snap.adapters.iter().find(|a| a.index == idx);
            let via_tun = adapter.map(|a| a.is_tun() && a.is_up()).unwrap_or(false);
            let adapter_name = adapter
                .map(|a| a.name.clone())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| format!("未知网卡(index {})", idx));
            json!({
                "status": "ok",
                "target": target,
                "interface_index": idx,
                "adapter": adapter_name,
                "description": adapter.map(|a| a.description.clone()).unwrap_or_default(),
                "via_tun": via_tun,
                "reason": if via_tun {
                    format!("访问 {} 的最佳路由经过 TUN 网卡 {}", target, adapter_name)
                } else {
                    format!("访问 {} 的最佳路由走 {}（index {}），没有经过 TUN 网卡", target, adapter_name, idx)
                },
            })
        }
        Err(e) => json!({
            "status": "unverified",
            "target": target,
            "via_tun": Value::Null,
            "reason": format!("无法确认访问 {} 的路由：{}", target, e),
        }),
    }
}

/// 每次透明代理建连前的强制检查：目标 IP 当前最佳路由必须经过运行中的 TUN 网卡。
/// 无法确认时返回 proxy_path_unverified，调用方不得继续直连。
pub fn ensure_transparent_route(ip: &str) -> Result<String, ProbeError> {
    let snap = get_transparent_snapshot(Duration::from_secs(3));
    let targets = vec![ip.to_string()];
    let env = evaluate_transparent_snapshot(&snap, &targets, &best_route_interface);
    if env.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let adapter = env
            .get("routes")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|r| r.get("adapter"))
            .and_then(|v| v.as_str())
            .unwrap_or("TUN");
        Ok(format!("发往 {} 的流量经 TUN 网卡 {}", ip, adapter))
    } else {
        let reason = env
            .get("reason")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("无法确认 TUN 路由");
        Err(err(
            "proxy_path_unverified",
            Some(&format!("代理路径未验证：{}", reason)),
        ))
    }
}

/// 合并 TUN 环境检查与一次实际透明代理 DoH 探测，得到独立的“代理出口验证状态”。
/// 只有路由检查通过并且实际 DoH 探测成功才标记为 verified；其余情况一律显示「代理路径未验证」。
pub fn combine_transparent_status(env: &Value, probe: Option<&Value>) -> Value {
    let env_ok = env.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let env_status = env
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("unverified");
    let env_reason = env
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("无法确认透明代理路径")
        .to_string();
    let probe_ok = probe.and_then(|p| p.get("ok")).and_then(|v| v.as_bool());
    let probe_error = probe.and_then(|p| {
        p.get("error")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string())
            .or_else(|| {
                p.get("error_code")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
    });
    let latency = probe
        .and_then(|p| p.get("latency_ms"))
        .and_then(|v| v.as_f64());

    let (status, reason, verified) = if env_ok {
        match probe_ok {
            Some(true) => (
                "verified",
                format!("{}；实际加密查询已通过该路径成功", env_reason),
                true,
            ),
            Some(false) => {
                let detail = probe_error.clone().unwrap_or_else(|| "加密连接失败".into());
                let code = probe
                    .and_then(|p| p.get("error_code"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let st = if code == "proxy_path_unverified" {
                    "unverified"
                } else {
                    "failed"
                };
                (
                    st,
                    format!("TUN 路由存在，但经该路径访问 DoH 失败：{}", detail),
                    false,
                )
            }
            None => (
                "unverified",
                format!("{}；还没完成实际加密连接验证", env_reason),
                false,
            ),
        }
    } else {
        (env_status, env_reason, false)
    };

    json!({
        "mode": "transparent",
        "status": status,
        "verified": verified,
        "label": if verified { "代理路径已验证" } else { "代理路径未验证" },
        "verification_method": "windows_best_route_and_doh_probe",
        "reason": reason,
        "tun_adapters": env.get("tun_adapters").cloned().unwrap_or(json!([])),
        "routes": env.get("routes").cloned().unwrap_or(json!([])),
        "probe_ok": probe_ok,
        "probe_error": probe_error,
        "latency_ms": latency,
        "checked_at": now_iso(),
    })
}

pub fn not_applicable_status() -> Value {
    json!({
        "mode": "proxy",
        "status": "not_applicable",
        "verified": false,
        "label": "",
        "reason": "当前不是透明代理模式",
        "tun_adapters": [],
        "routes": [],
        "checked_at": Value::Null,
    })
}

pub fn unverified_status(reason: &str) -> Value {
    json!({
        "mode": "transparent",
        "status": "unverified",
        "verified": false,
        "label": "代理路径未验证",
        "reason": reason,
        "tun_adapters": [],
        "routes": [],
        "probe_ok": Value::Null,
        "probe_error": Value::Null,
        "latency_ms": Value::Null,
        "checked_at": now_iso(),
    })
}

/// 自动化测试入口：用模拟 TUN 快照验证透明代理出口判定，不触碰真实路由。
#[cfg(test)]
pub(crate) fn automation_transparent_status(
    tun_up: bool,
    route_via_tun: bool,
    probe_ok: bool,
) -> Value {
    let adapter = |index: u32, name: &str, description: &str, status: &str| AdapterRow {
        index,
        name: name.into(),
        description: description.into(),
        status: status.into(),
        virtual_adapter: name == "Mihomo",
    };
    let snap = TransparentSnapshot {
        adapters: vec![
            adapter(6, "WLAN", "Intel(R) Wi-Fi 6E AX210 160MHz", "Up"),
            adapter(
                30,
                "Mihomo",
                "Wintun Userspace Tunnel",
                if tun_up { "Up" } else { "Disconnected" },
            ),
        ],
        checked_at: Instant::now(),
        checked_at_iso: "2026-01-01T00:00:00+08:00".into(),
        error: None,
    };
    let env = evaluate_transparent_snapshot(&snap, &["1.1.1.1".to_string()], &|_| {
        if route_via_tun {
            Ok(30)
        } else {
            Ok(6)
        }
    });
    let probe = json!({
        "ok": probe_ok,
        "latency_ms": if probe_ok { json!(12.5) } else { Value::Null },
        "error_code": if probe_ok { Value::Null } else { Value::String("timeout".into()) },
        "error": if probe_ok { Value::Null } else { Value::String("模拟 DoH 超时".into()) },
    });
    combine_transparent_status(&env, Some(&probe))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(index: u32, name: &str, description: &str, status: &str) -> AdapterRow {
        AdapterRow {
            index,
            name: name.into(),
            description: description.into(),
            status: status.into(),
            virtual_adapter: name.contains("TUN") || name.contains("WLAN") == false,
        }
    }

    fn snapshot() -> TransparentSnapshot {
        TransparentSnapshot {
            adapters: vec![
                adapter(6, "WLAN", "Intel(R) Wi-Fi 6E AX210 160MHz", "Up"),
                adapter(30, "Mihomo", "Wintun Userspace Tunnel", "Up"),
                adapter(31, "旧 TUN", "Wintun Userspace Tunnel", "Disconnected"),
            ],
            checked_at: Instant::now(),
            checked_at_iso: "2026-01-01T00:00:00+08:00".into(),
            error: None,
        }
    }

    #[test]
    fn tun_name_detection_rejects_unrelated_virtual_adapters() {
        assert!(is_tun_adapter_name("Mihomo", "Wintun Userspace Tunnel"));
        assert!(is_tun_adapter_name("Clash", "TAP-Windows Adapter V9"));
        assert!(is_tun_adapter_name("tun0", "WireGuard Tunnel"));
        assert!(!is_tun_adapter_name(
            "WLAN",
            "Intel(R) Wi-Fi 6E AX210 160MHz"
        ));
        assert!(!is_tun_adapter_name(
            "Hyper-V",
            "Hyper-V Virtual Ethernet Adapter"
        ));
        assert!(!is_tun_adapter_name(
            "Teredo",
            "Microsoft Teredo Tunneling Adapter"
        ));
    }

    #[test]
    fn transparent_env_requires_active_tun_and_route_to_tun() {
        let snap = snapshot();
        let targets = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
        let ok = evaluate_transparent_snapshot(&snap, &targets, &|_| Ok(30));
        assert_eq!(ok["status"], "ok");
        assert_eq!(ok["ok"], true);
        assert_eq!(ok["routes"][0]["via_tun"], true);

        let bypass = evaluate_transparent_snapshot(&snap, &targets, &|_| Ok(6));
        assert_eq!(bypass["status"], "failed");
        assert_eq!(bypass["ok"], false);
        assert!(bypass["reason"].as_str().unwrap().contains("没有经过 TUN"));

        let one_bypass = evaluate_transparent_snapshot(&snap, &targets, &|ip| {
            if ip == "1.1.1.1" {
                Ok(30)
            } else {
                Ok(6)
            }
        });
        assert_eq!(one_bypass["status"], "failed");

        let unknown =
            evaluate_transparent_snapshot(&snap, &targets, &|_| Err("route api failed".into()));
        assert_eq!(unknown["status"], "unverified");
        assert_eq!(unknown["ok"], false);
    }

    #[test]
    fn disabled_tun_is_not_verified() {
        let snap = TransparentSnapshot {
            adapters: vec![
                adapter(6, "WLAN", "Intel(R) Wi-Fi 6E AX210 160MHz", "Up"),
                adapter(30, "Mihomo", "Wintun Userspace Tunnel", "Disconnected"),
            ],
            checked_at: Instant::now(),
            checked_at_iso: "2026-01-01T00:00:00+08:00".into(),
            error: None,
        };
        let env = evaluate_transparent_snapshot(&snap, &["1.1.1.1".into()], &|_| Ok(30));
        assert_eq!(env["status"], "failed");
        assert_eq!(env["ok"], false);
        assert!(env["reason"]
            .as_str()
            .unwrap()
            .contains("未检测到运行中的 TUN"));
    }

    #[test]
    fn egress_label_never_fakes_success() {
        let env_ok = json!({
            "status": "ok", "ok": true, "reason": "系统路由显示经过 TUN",
            "tun_adapters": [], "routes": [],
        });
        let probe_ok = json!({"ok": true, "latency_ms": 12.5});
        let verified = combine_transparent_status(&env_ok, Some(&probe_ok));
        assert_eq!(verified["verified"], true);
        assert_eq!(verified["label"], "代理路径已验证");

        let probe_fail = json!({"ok": false, "error_code": "timeout", "error": "连接超时"});
        let failed = combine_transparent_status(&env_ok, Some(&probe_fail));
        assert_eq!(failed["verified"], false);
        assert_eq!(failed["label"], "代理路径未验证");

        let not_checked = combine_transparent_status(&env_ok, None);
        assert_eq!(not_checked["verified"], false);
        assert_eq!(not_checked["label"], "代理路径未验证");

        let env_fail = json!({"status": "failed", "ok": false, "reason": "发往 1.1.1.1 的流量走的是 WLAN，没有经过 TUN 网卡"});
        let blocked = combine_transparent_status(&env_fail, Some(&probe_ok));
        assert_eq!(blocked["verified"], false);
        assert_eq!(blocked["status"], "failed");
        assert_eq!(blocked["label"], "代理路径未验证");
    }

    #[test]
    fn live_transparent_environment_check_is_structured_and_honest() {
        let env = check_transparent_environment(&["1.1.1.1".to_string()]);
        assert!(env.get("status").and_then(|v| v.as_str()).is_some());
        assert!(env.get("reason").and_then(|v| v.as_str()).is_some());
        assert!(env.get("routes").map(|v| v.is_array()).unwrap_or(false));
        assert_eq!(env.get("verified").and_then(|v| v.as_bool()), Some(false));
        // 未确认路径时绝不能标记 ok；如果本机确实有 TUN 接管 1.1.1.1，也不影响此断言。
        if env.get("status").and_then(|v| v.as_str()) != Some("ok") {
            assert_eq!(env.get("ok").and_then(|v| v.as_bool()), Some(false));
        }
    }

    #[test]
    fn proxy_route_separates_direct_local_and_transparent() {
        let mut cfg = ProxyConfig::default();
        assert_eq!(ProxyRoute::from_config(&cfg), ProxyRoute::Direct);
        cfg.enabled = true;
        assert_eq!(
            ProxyRoute::from_config(&cfg),
            ProxyRoute::Local(ProxyEndpoint {
                kind: "http".into(),
                host: "127.0.0.1".into(),
                port: 7890,
                username: String::new(),
                password: None,
            })
        );
        cfg.mode = "transparent".into();
        assert_eq!(ProxyRoute::from_config(&cfg), ProxyRoute::Transparent);
        assert!(ProxyRoute::Transparent.is_transparent());
        assert!(!ProxyRoute::Direct.is_transparent());
    }
}
