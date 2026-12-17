//! DoH（DNS over HTTPS，RFC 8484）测速与查询工具。
//!
//! 测速不依赖系统当前 DNS，也不读取 HTTP_PROXY 等环境变量：
//! 直接连接服务商公布的 DoH 节点 IP，使用对应主机名做 TLS SNI 与证书校验，
//! 通过 GET + `?dns=`（base64url 编码的 DNS 线格式查询）或 POST 完成一次真实的加密解析。
#![allow(dead_code)]

use crate::dns;
use crate::proxy::{self, ProxyEndpoint};
use crate::providers::Provider;
use crate::util::{b64url_nopad, now_iso, round1};
use native_tls::{HandshakeError, TlsConnector};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT: f64 = 4.0;
pub const USER_AGENT: &str = "DNSShield/1.0";

#[derive(Clone, Debug)]
pub struct ProbeError {
    pub code: String,
    pub error: String,
    pub advice: String,
    pub detail: Option<String>,
    pub stage: &'static str,
}

/// 错误码对应的中文原因与排查建议。
pub fn describe_code(code: &str) -> (String, String) {
    if let Some(rest) = code.strip_prefix("http_") {
        return (
            format!("对方服务器返回了 HTTP {}", rest),
            "这个 DNS 节点现在用不了，或者拒绝了请求，换一个服务商试试".into(),
        );
    }
    if let Some(rest) = code.strip_prefix("dns_rcode_") {
        return (
            format!("DNS 服务器返回错误码 {}", rest),
            "这个节点返回了 DNS 错误，换一个服务商试试".into(),
        );
    }
    let pair = match code {
        "timeout" => ("连接超时，现在网络连不上这个 DNS", "看看当前网络能不能访问这个节点。有些网络会拦 443 端口的加密 DNS，可以改用国内节点，或者配好本地代理再测速"),
        "refused" => ("节点拒绝了连接", "确认地址和端口是对的。如果用代理，检查一下代理设置"),
        "reset" => ("连接被重置，可能被网络干扰了", "当前网络可能在干扰这个节点的连接，换个服务商或者配本地代理再试"),
        "unreachable" => ("网络到不了对方", "检查电脑有没有联网、路由正不正常，然后再试"),
        "network" => ("网络连接失败", "检查电脑的网络连接后再试"),
        "tls_timeout" => ("加密握手超时，连接可能被干扰了", "当前网络可能干扰了加密连接，换个服务商或者配本地代理再试"),
        "tls_reset" => ("加密握手被重置，常见于网络封锁或干扰", "当前网络可能封了这个节点的 443 端口，换个节点或者配本地代理再试"),
        "tls" => ("加密握手失败，连接可能被干扰了", "当前网络可能干扰了加密握手，换个服务商或者配本地代理再试"),
        "tls_cert" => ("证书校验没通过，这个节点身份不可信", "节点的证书和域名对不上，或者被改过。先确认网络环境是安全的，再重试"),
        "proxy_unreachable" => ("连不上本地代理", "确认代理软件已经打开，地址和端口填对了"),
        "proxy_timeout" => ("代理握手超时", "看看代理软件是不是正常运行，或者换个代理节点再试"),
        "proxy_auth" => ("代理认证没通过（用户名或密码不对）", "检查代理设置里的用户名和密码，或者关掉代理认证"),
        "proxy_reject" => ("代理不让连这个目标", "检查代理软件的分流规则，或者换个节点再试"),
        "proxy_protocol" => ("代理的回应看不懂（代理类型和端口可能不匹配）", "确认代理类型（HTTP 还是 SOCKS5）和端口是对应的。比如 Clash Verge 的混合端口一般两种都支持"),
        "invalid" => ("对方返回的内容格式不对", "这个节点返回的内容解析不了，换一个服务商试试"),
        _ => ("出了点问题", "检查一下网络环境后再试"),
    };
    (pair.0.to_string(), pair.1.to_string())
}

fn stage_of(code: &str) -> &'static str {
    if code.starts_with("proxy_") {
        "proxy"
    } else if code.starts_with("tls") {
        "tls"
    } else if code.starts_with("http_") || code.starts_with("dns_rcode_") || code == "invalid" {
        "protocol"
    } else {
        "direct"
    }
}

pub fn err(code: &str, detail: Option<&str>) -> ProbeError {
    let (text, advice) = describe_code(code);
    ProbeError {
        code: code.to_string(),
        error: detail.map(|d| d.to_string()).unwrap_or(text),
        advice,
        detail: detail.map(|d| d.to_string()),
        stage: stage_of(code),
    }
}

impl ProbeError {
    pub fn to_json(&self) -> Value {
        json!({ "code": self.code, "error": self.error, "advice": self.advice })
    }
}

fn io_error_to_probe(e: &std::io::Error, prefix: &str) -> ProbeError {
    let code = match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "timeout",
        std::io::ErrorKind::ConnectionRefused => "refused",
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::BrokenPipe => "reset",
        _ => match e.raw_os_error() {
            Some(10060) | Some(10035) => "timeout",
            Some(10061) => "refused",
            Some(10054) | Some(10053) | Some(10058) => "reset",
            Some(10051) | Some(10064) | Some(10065) => "unreachable",
            _ => "network",
        },
    };
    let (text, _) = describe_code(code);
    err(code, Some(&format!("{}：{}（{}）", prefix, text, e)))
}

fn connect_tcp(ip: &str, port: u16, deadline: Instant) -> Result<TcpStream, ProbeError> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(err("timeout", None));
    }
    let addr = match ip.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => {
            // 主机名（代理或特殊场景）解析
            use std::net::ToSocketAddrs;
            match (ip, port).to_socket_addrs().ok().and_then(|it| it.into_iter().next()) {
                Some(a) => a,
                None => return Err(err("network", Some(&format!("无法解析地址：{}", ip)))),
            }
        }
    };
    match TcpStream::connect_timeout(&addr, rem) {
        Ok(s) => {
            s.set_nodelay(true).ok();
            Ok(s)
        }
        Err(e) => Err(io_error_to_probe(&e, "连接 DoH 节点失败")),
    }
}

fn classify_tls_error(e: &native_tls::Error) -> ProbeError {
    let text = e.to_string().to_lowercase();
    let code = if text.contains("certificate")
        || text.contains("cert")
        || text.contains("unknown ca")
        || text.contains("hostname")
        || text.contains("name mismatch")
        || text.contains("not trusted")
        || text.contains("expired")
    {
        "tls_cert"
    } else if text.contains("timed out") || text.contains("timeout") || text.contains("10060") || text.contains("would block") {
        "tls_timeout"
    } else if text.contains("reset")
        || text.contains("forcibly closed")
        || text.contains("10054")
        || text.contains("eof")
        || text.contains("closed")
        || text.contains("aborted")
    {
        "tls_reset"
    } else {
        "tls"
    };
    let (_, advice) = describe_code(code);
    ProbeError {
        code: code.to_string(),
        error: format!("{}", e),
        advice,
        detail: Some(e.to_string()),
        stage: "tls",
    }
}

fn set_stream_timeouts(stream: &TcpStream, deadline: Instant) {
    let rem = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(50));
    stream.set_read_timeout(Some(rem)).ok();
    stream.set_write_timeout(Some(rem)).ok();
}

enum Conn {
    Direct(TcpStream),
    Tls(native_tls::TlsStream<TcpStream>),
}

impl Conn {
    fn set_deadline(&self, deadline: Instant) {
        match self {
            Conn::Direct(s) => set_stream_timeouts(s, deadline),
            Conn::Tls(s) => set_stream_timeouts(s.get_ref(), deadline),
        }
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Direct(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Direct(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Direct(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

/// 建立到 DoH 节点的加密连接（可经本地代理）。返回连接与 TCP 建连耗时（秒）。
fn open_doh_conn(
    ip: &str,
    host: &str,
    port: u16,
    timeout: f64,
    proxy: Option<&ProxyEndpoint>,
    alpn_h2: bool,
) -> Result<Conn, ProbeError> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs_f64(timeout.max(0.2));
    let tcp = match proxy {
        Some(p) => proxy::connect_via_proxy(p, host, port, deadline)?,
        None => connect_tcp(ip, port, deadline)?,
    };
    set_stream_timeouts(&tcp, deadline);
    if Instant::now() >= deadline {
        return Err(err("timeout", Some("连接 DoH 节点超时")));
    }
    let connector = tls_connector(alpn_h2)?;
    let result = connector.connect(host, tcp);
    match result {
        Ok(tls) => {
            if alpn_h2 {
                match tls.negotiated_alpn() {
                    Ok(Some(proto)) if proto == b"h2" => {}
                    Ok(_) => return Err(err("invalid", Some("DoH 节点未协商 HTTP/2"))),
                    Err(e) => return Err(classify_tls_error(&e)),
                }
            }
            tls.get_ref().set_read_timeout(Some(Duration::from_secs_f64(timeout.max(0.2)))).ok();
            tls.get_ref().set_write_timeout(Some(Duration::from_secs_f64(timeout.max(0.2)))).ok();
            if Instant::now() >= deadline {
                return Err(err("tls_timeout", None));
            }
            Ok(Conn::Tls(tls))
        }
        Err(HandshakeError::Failure(e)) => Err(classify_tls_error(&e)),
        Err(HandshakeError::WouldBlock(_)) => Err(err("tls_timeout", None)),
    }
}

/// TLS 连接器只建一次并复用。每次连接都重新构建会重复初始化系统证书库，
/// 本地 DNS 转发每个查询都要建连接时这部分开销很明显。
fn tls_connector(alpn_h2: bool) -> Result<TlsConnector, ProbeError> {
    static PLAIN: OnceLock<Option<TlsConnector>> = OnceLock::new();
    static H2: OnceLock<Option<TlsConnector>> = OnceLock::new();
    let cell = if alpn_h2 { &H2 } else { &PLAIN };
    let cached = cell.get_or_init(|| {
        let mut builder = TlsConnector::builder();
        if alpn_h2 {
            builder.request_alpns(&["h2"]);
        }
        builder.build().ok()
    });
    cached
        .clone()
        .ok_or_else(|| err("tls", Some("初始化系统加密连接组件失败")))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    let lname = name.to_lowercase();
    for line in headers.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().to_lowercase() == lname {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("chunked 响应不完整".into());
        };
        let size_text = String::from_utf8_lossy(&body[pos..pos + line_end]);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| "chunked 长度非法".to_string())?;
        pos += line_end + 2;
        if size == 0 {
            break;
        }
        if pos + size + 2 > body.len() {
            return Err("chunked 响应不完整".into());
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2;
    }
    Ok(out)
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    /// 这条连接还能不能接着用（HTTP/1.1、服务端没说 close、响应体长度正好读完）。
    reusable: bool,
}

fn read_http_response(conn: &mut Conn, deadline: Instant, max_body: usize) -> Result<HttpResponse, ProbeError> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        if Instant::now() >= deadline {
            return Err(err("timeout", Some("读取 DoH 响应超时")));
        }
        conn.set_deadline(deadline);
        match conn.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(end) = find_header_end(&buf) {
                        header_end = Some(end);
                        let headers = String::from_utf8_lossy(&buf[..end]).to_string();
                        if let Some(cl) = header_value(&headers, "content-length") {
                            content_length = cl.trim().parse::<usize>().ok();
                        }
                        if let Some(te) = header_value(&headers, "transfer-encoding") {
                            chunked = te.to_lowercase().contains("chunked");
                        }
                        if let Some(cl) = content_length {
                            if buf.len() >= end + cl.min(max_body + 1) {
                                break;
                            }
                        }
                        if chunked && buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                            break;
                        }
                    }
                } else if let (Some(end), Some(cl)) = (header_end, content_length) {
                    if buf.len() >= end + cl {
                        break;
                    }
                } else if chunked && buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                    break;
                }
                if buf.len() > max_body + 64 * 1024 {
                    break;
                }
            }
            Err(e) => {
                if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                    if header_end.is_some() && !buf.is_empty() {
                        break;
                    }
                    return Err(err("timeout", Some("读取 DoH 响应超时")));
                }
                if header_end.is_some() {
                    break;
                }
                return Err(io_error_to_probe(&e, "读取 DoH 响应失败"));
            }
        }
    }
    let Some(end) = header_end else {
        return Err(err("invalid", Some("DoH 响应缺少 HTTP 响应头")));
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let status_line = head.lines().next().unwrap_or("").trim();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let raw_body = &buf[end..];
    let have_all = content_length.map(|cl| !chunked && buf.len() == end + cl).unwrap_or(false);
    let http11 = status_line.starts_with("HTTP/1.1");
    let server_close = header_value(&head, "connection")
        .map(|v| v.to_lowercase().contains("close"))
        .unwrap_or(false);
    let reusable = http11 && !server_close && have_all;
    let body = if chunked {
        decode_chunked(raw_body).unwrap_or_else(|_| raw_body.to_vec())
    } else {
        raw_body.to_vec()
    };
    Ok(HttpResponse { status, body, reusable })
}

fn hpack_int(out: &mut Vec<u8>, first: u8, prefix_bits: u8, value: usize) {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        out.push(first | value as u8);
    } else {
        out.push(first | max as u8);
        let mut v = value - max;
        while v >= 128 {
            out.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
}

fn hpack_str(out: &mut Vec<u8>, s: &str) {
    hpack_int(out, 0x00, 7, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn hpack_lit(out: &mut Vec<u8>, name_index: usize, name: &str, value: &str) {
    hpack_int(out, 0x00, 4, name_index);
    if name_index == 0 {
        hpack_str(out, name);
    }
    hpack_str(out, value);
}

fn h2_frame(out: &mut Vec<u8>, typ: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len();
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn h2_request_headers(method: &str, host: &str, path: &str, content_length: Option<usize>) -> Vec<u8> {
    let mut h = Vec::new();
    // :method GET=2 / POST=3，:scheme https=7
    hpack_int(&mut h, 0x80, 7, if method == "POST" { 3 } else { 2 });
    hpack_int(&mut h, 0x80, 7, 7);
    // :path=4，:authority=1
    hpack_lit(&mut h, 4, "", path);
    hpack_lit(&mut h, 1, "", host);
    hpack_lit(&mut h, 0, "accept", "application/dns-message");
    if content_length.is_some() {
        hpack_lit(&mut h, 0, "content-type", "application/dns-message");
        hpack_lit(&mut h, 0, "content-length", &content_length.unwrap_or(0).to_string());
    }
    hpack_lit(&mut h, 0, "user-agent", USER_AGENT);
    h
}

fn read_h2_frame(conn: &mut Conn, deadline: Instant) -> Result<(u8, u8, u32, Vec<u8>), ProbeError> {
    let mut hdr = [0u8; 9];
    conn.set_deadline(deadline);
    conn.read_exact(&mut hdr).map_err(|e| io_error_to_probe(&e, "读取 DoH 响应失败"))?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    if len > 2_000_000 {
        return Err(err("invalid", Some("HTTP/2 帧过大")));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        conn.set_deadline(deadline);
        conn.read_exact(&mut payload).map_err(|e| io_error_to_probe(&e, "读取 DoH 响应失败"))?;
    }
    let stream = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    Ok((hdr[3], hdr[4], stream, payload))
}

/// 最小化 HTTP/2 DoH 客户端（RFC 8484 GET/POST），用于只接受 HTTP/2 的节点（如 OneDNS）。
fn http2_exchange(
    ip: &str,
    host: &str,
    path: &str,
    method: &str,
    body: Option<&[u8]>,
    timeout: f64,
    proxy: Option<&ProxyEndpoint>,
    max_body: usize,
) -> Result<(u16, Vec<u8>, f64), ProbeError> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs_f64(timeout.max(0.2));
    let mut conn = open_doh_conn(ip, host, 443, timeout, proxy, true)?;
    let mut out = Vec::new();
    out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    h2_frame(&mut out, 4, 0, 0, &[]);
    let headers = h2_request_headers(method, host, path, body.map(|b| b.len()));
    let flags = if body.is_some() { 0x4 } else { 0x4 | 0x1 };
    h2_frame(&mut out, 1, flags, 1, &headers);
    if let Some(b) = body {
        h2_frame(&mut out, 0, 0x1, 1, b);
    }
    conn.set_deadline(deadline);
    conn.write_all(&out)
        .and_then(|_| conn.flush())
        .map_err(|e| io_error_to_probe(&e, "发送 DoH 请求失败"))?;

    let mut resp_body = Vec::new();
    let mut got_headers = false;
    loop {
        if Instant::now() >= deadline {
            return Err(err("timeout", Some("读取 DoH 响应超时")));
        }
        let (typ, flags, stream, payload) = read_h2_frame(&mut conn, deadline)?;
        match typ {
            4 => {
                if flags & 0x1 == 0 {
                    let mut ack = Vec::new();
                    h2_frame(&mut ack, 4, 0x1, 0, &[]);
                    conn.write_all(&ack)
                        .and_then(|_| conn.flush())
                        .map_err(|e| io_error_to_probe(&e, "发送 DoH 请求失败"))?;
                }
            }
            6 => {
                if flags & 0x1 == 0 && stream == 0 {
                    let mut ack = Vec::new();
                    h2_frame(&mut ack, 6, 0x1, 0, &payload);
                    conn.write_all(&ack)
                        .and_then(|_| conn.flush())
                        .map_err(|e| io_error_to_probe(&e, "发送 DoH 请求失败"))?;
                }
            }
            1 | 9 => {
                if stream == 1 {
                    got_headers = true;
                    if flags & 0x1 != 0 {
                        break;
                    }
                }
            }
            0 => {
                if stream == 1 {
                    let data = if flags & 0x8 != 0 && !payload.is_empty() {
                        let pad = payload[0] as usize;
                        let end = payload.len().saturating_sub(pad);
                        if end > 1 { &payload[1..end] } else { &[][..] }
                    } else {
                        &payload[..]
                    };
                    resp_body.extend_from_slice(data);
                    if flags & 0x1 != 0 || resp_body.len() > max_body {
                        break;
                    }
                }
            }
            3 => {
                if stream == 1 {
                    return Err(err("reset", Some("DoH 节点重置了 HTTP/2 流")));
                }
            }
            7 => break,
            _ => {}
        }
    }
    let status = if got_headers && !resp_body.is_empty() { 200 } else { 0 };
    let latency_ms = round1(start.elapsed().as_secs_f64() * 1000.0);
    Ok((status, resp_body, latency_ms))
}

fn http_get_exchange(
    ip: &str,
    host: &str,
    path: &str,
    query_wire: &[u8],
    timeout: f64,
    proxy: Option<&ProxyEndpoint>,
    max_body: usize,
) -> Result<(u16, Vec<u8>, f64), ProbeError> {
    let token = b64url_nopad(query_wire);
    let path = if path.is_empty() { "/dns-query" } else { path };
    if host.ends_with("onedns.net") {
        let full_path = format!("{}?dns={}", path, token);
        return http2_exchange(ip, host, &full_path, "GET", None, timeout, proxy, max_body);
    }
    let start = Instant::now();
    let deadline = start + Duration::from_secs_f64(timeout.max(0.2));
    let mut conn = open_doh_conn(ip, host, 443, timeout, proxy, false)?;
    let request = format!(
        "GET {path}?dns={token} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nUser-Agent: {ua}\r\nConnection: close\r\n\r\n",
        path = path,
        token = token,
        host = host,
        ua = USER_AGENT
    );
    conn.set_deadline(deadline);
    conn.write_all(request.as_bytes())
        .and_then(|_| conn.flush())
        .map_err(|e| io_error_to_probe(&e, "发送 DoH 请求失败"))?;
    let resp = read_http_response(&mut conn, deadline, max_body)?;
    let latency_ms = round1(start.elapsed().as_secs_f64() * 1000.0);
    Ok((resp.status, resp.body, latency_ms))
}

// ---------------------------------------------------------------- DoH 长连接复用
//
// 本地 DNS 转发以前每个查询都重新做一次 TCP + TLS 握手，遇到走代理还要再握手一遍，
// 一次域名解析光握手就多出几十到几百毫秒。这里按“上游 IP + 主机名 + 代理”缓存空闲的
// 已加密连接，同一个上游的查询直接续用同一条连接；连接被服务端关掉就丢掉重建。

struct PooledDoh {
    key: String,
    conn: Conn,
    last_used: Instant,
}

const POOL_IDLE_MAX: usize = 12;
const POOL_IDLE_TTL: Duration = Duration::from_secs(25);

fn doh_pool() -> &'static parking_lot::Mutex<Vec<PooledDoh>> {
    static POOL: OnceLock<parking_lot::Mutex<Vec<PooledDoh>>> = OnceLock::new();
    POOL.get_or_init(|| parking_lot::Mutex::new(Vec::new()))
}

fn doh_pool_key(ip: &str, host: &str, proxy: Option<&ProxyEndpoint>) -> String {
    match proxy {
        None => format!("d|{}|{}", host, ip),
        Some(p) => format!("p|{}|{}|{}|{}|{}|{}", host, ip, p.kind, p.host, p.port, p.username),
    }
}

fn take_pooled(key: &str) -> Option<Conn> {
    let now = Instant::now();
    let mut pool = doh_pool().lock();
    let idx = pool
        .iter()
        .rposition(|e| e.key == key && now.duration_since(e.last_used) < POOL_IDLE_TTL)?;
    Some(pool.swap_remove(idx).conn)
}

fn put_pooled(key: &str, conn: Conn) {
    let now = Instant::now();
    let mut pool = doh_pool().lock();
    pool.retain(|e| now.duration_since(e.last_used) < POOL_IDLE_TTL);
    while pool.len() >= POOL_IDLE_MAX {
        let oldest = pool
            .iter()
            .enumerate()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(i, _)| i)
            .unwrap_or(0);
        pool.swap_remove(oldest);
    }
    pool.push(PooledDoh {
        key: key.to_string(),
        conn,
        last_used: now,
    });
}

fn post_on_conn(
    conn: &mut Conn,
    host: &str,
    path: &str,
    wire: &[u8],
    timeout: f64,
    max_body: usize,
) -> Result<HttpResponse, ProbeError> {
    let deadline = Instant::now() + Duration::from_secs_f64(timeout.max(0.2));
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {len}\r\nUser-Agent: {ua}\r\nConnection: keep-alive\r\n\r\n",
        path = path,
        host = host,
        len = wire.len(),
        ua = USER_AGENT
    );
    conn.set_deadline(deadline);
    conn.write_all(head.as_bytes())
        .and_then(|_| conn.write_all(wire))
        .and_then(|_| conn.flush())
        .map_err(|e| io_error_to_probe(&e, "发送 DoH 请求失败"))?;
    read_http_response(conn, deadline, max_body)
}

fn http_post_exchange(
    ip: &str,
    host: &str,
    path: &str,
    wire: &[u8],
    timeout: f64,
    proxy: Option<&ProxyEndpoint>,
    max_body: usize,
) -> Result<(u16, Vec<u8>), ProbeError> {
    let path = if path.is_empty() { "/dns-query" } else { path };
    if host.ends_with("onedns.net") {
        let (status, body, _) = http2_exchange(ip, host, path, "POST", Some(wire), timeout, proxy, max_body)?;
        return Ok((status, body));
    }
    let key = doh_pool_key(ip, host, proxy);
    if let Some(mut conn) = take_pooled(&key) {
        if let Ok(resp) = post_on_conn(&mut conn, host, path, wire, timeout, max_body) {
            if resp.reusable {
                put_pooled(&key, conn);
            }
            return Ok((resp.status, resp.body));
        }
        // 复用的连接可能已经被服务端关了，丢掉它，下面重新建一条再试
    }
    let mut conn = open_doh_conn(ip, host, 443, timeout, proxy, false)?;
    let resp = post_on_conn(&mut conn, host, path, wire, timeout, max_body)?;
    if resp.reusable {
        put_pooled(&key, conn);
    }
    Ok((resp.status, resp.body))
}

/// 向指定 IP 上的 DoH 服务发起一次真实查询，返回耗时（毫秒）与结果。
pub fn probe_once(
    ip: &str,
    host: &str,
    path: &str,
    timeout: f64,
    proxy: Option<&ProxyEndpoint>,
) -> Result<f64, ProbeError> {
    // 使用必然存在的真实域名：部分 DoH（如 DNSPod）对随机不存在的子域直接返回 NXDOMAIN(rcode=3)，
// 会被误判为节点不可用；固定查询 example.com 可同时验证 TLS、HTTP 与真实解析链路。
    let name = "example.com";
    let (id, wire) = dns::build_dns_query(name, 1);
    let (status, body, latency_ms) = http_get_exchange(ip, host, path, &wire, timeout, proxy, 8192)?;
    if status != 200 {
        return Err(err(&format!("http_{}", status), None));
    }
    match dns::parse_dns_header(&body, &id) {
        Ok((rcode, _flags)) => {
            if rcode != 0 {
                return Err(err(&format!("dns_rcode_{}", rcode), None));
            }
            Ok(latency_ms)
        }
        Err(_) => Err(err("invalid", None)),
    }
}

/// 测速单个服务商：优先节点做两次采样取最低值；失败时改用备用节点重试一次。
pub fn probe_provider(provider: &Provider, timeout: f64, proxy: Option<&ProxyEndpoint>) -> Value {
    let checked_at = now_iso();
    let ips = provider.effective_probe_ips();
    let first_ip = ips.first().copied().unwrap_or("");
    let backup_ip = ips.get(1).copied();
    let mut samples: Vec<f64> = Vec::new();
    let mut error_codes: Vec<String> = Vec::new();
    let mut used_ip = first_ip.to_string();
    let mut attempts: u32 = 0;

    for _ in 0..2 {
        attempts += 1;
        match probe_once(first_ip, provider.probe_host, provider.probe_path, timeout, proxy) {
            Ok(ms) => samples.push(ms),
            Err(e) => error_codes.push(e.code),
        }
    }
    let mut ok = !samples.is_empty();
    if !ok {
        if let Some(backup) = backup_ip {
            attempts += 1;
            match probe_once(backup, provider.probe_host, provider.probe_path, timeout, proxy) {
                Ok(ms) => {
                    samples.push(ms);
                    used_ip = backup.to_string();
                    ok = true;
                }
                Err(e) => error_codes.push(e.code),
            }
        }
    }
    if ok {
        let best = samples.iter().cloned().fold(f64::INFINITY, f64::min);
        json!({
            "ok": true,
            "latency_ms": round1(best),
            "error": Value::Null,
            "error_code": Value::Null,
            "advice": Value::Null,
            "samples": samples,
            "attempts": attempts,
            "ip": used_ip,
            "checked_at": checked_at,
            "via_proxy": proxy.is_some(),
        })
    } else {
        let code = error_codes
            .iter()
            .find(|c| *c != "timeout")
            .cloned()
            .unwrap_or_else(|| error_codes.first().cloned().unwrap_or_else(|| "network".into()));
        let pe = err(&code, None);
        json!({
            "ok": false,
            "latency_ms": Value::Null,
            "error": pe.error,
            "error_code": pe.code,
            "advice": pe.advice,
            "samples": samples,
            "attempts": attempts,
            "ip": used_ip,
            "checked_at": checked_at,
            "via_proxy": proxy.is_some(),
        })
    }
}

fn failed_result(code: &str, checked_at: &str, proxy: bool) -> Value {
    let pe = err(code, None);
    json!({
        "ok": false,
        "latency_ms": Value::Null,
        "error": pe.error,
        "error_code": pe.code,
        "advice": pe.advice,
        "samples": [],
        "attempts": 0,
        "ip": Value::Null,
        "checked_at": checked_at,
        "via_proxy": proxy,
    })
}

/// 并发测试全部服务商，返回 {provider_id: result}。
pub fn probe_all(providers: &[&'static Provider], timeout: f64, proxy: Option<ProxyEndpoint>) -> Map<String, Value> {
    let checked_at = now_iso();
    let proxy = proxy.map(Arc::new);
    let mut handles = Vec::new();
    for p in providers.iter().copied() {
        let proxy = proxy.clone();
        let pid = p.id;
        let checked_at_thread = checked_at.clone();
        handles.push(std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                probe_provider(p, timeout, proxy.as_deref())
            }))
            .unwrap_or_else(|_| failed_result("network", &checked_at_thread, proxy.is_some()));
            (pid.to_string(), result)
        }));
    }
    let mut results = Map::new();
    for h in handles {
        if let Ok((id, v)) = h.join() {
            results.insert(id, v);
        }
    }
    results
}

/// 按测速结果排序：可用节点按延迟升序，不可用节点排在最后并保持默认顺序。
pub fn rank_provider_ids(providers: &[&'static Provider], results: &Map<String, Value>) -> Vec<String> {
    let is_ok = |p: &&'static Provider| -> bool {
        results
            .get(p.id)
            .map(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) && r.get("latency_ms").and_then(|v| v.as_f64()).is_some())
            .unwrap_or(false)
    };
    let mut ok: Vec<&'static Provider> = providers.iter().cloned().filter(is_ok).collect();
    ok.sort_by(|a, b| {
        let la = results.get(a.id).and_then(|r| r.get("latency_ms")).and_then(|v| v.as_f64()).unwrap_or(f64::INFINITY);
        let lb = results.get(b.id).and_then(|r| r.get("latency_ms")).and_then(|v| v.as_f64()).unwrap_or(f64::INFINITY);
        la.partial_cmp(&lb).unwrap_or(std::cmp::Ordering::Equal).then(a.order.cmp(&b.order))
    });
    let mut failed: Vec<&'static Provider> = providers.iter().cloned().filter(|p| !is_ok(p)).collect();
    failed.sort_by_key(|p| p.order);
    ok.iter().map(|p| p.id.to_string()).chain(failed.iter().map(|p| p.id.to_string())).collect()
}

pub fn fastest_available(providers: &[&'static Provider], results: &Map<String, Value>) -> Option<&'static Provider> {
    let ids = rank_provider_ids(providers, results);
    for id in ids {
        if let Some(p) = providers.iter().find(|p| p.id == id) {
            let ok = results.get(&id).and_then(|r| r.get("ok")).and_then(|v| v.as_bool()).unwrap_or(false);
            if ok {
                return Some(p);
            }
        }
    }
    None
}

/// 通过指定 DoH 节点查询 name 的 A 记录，供 DNS 泄露检测做出口比对。
pub fn doh_lookup_a(
    ip: &str,
    host: &str,
    path: &str,
    name: &str,
    timeout: f64,
    proxy: Option<&ProxyEndpoint>,
) -> Result<Vec<String>, ProbeError> {
    let (id, wire) = dns::build_dns_query(name, 1);
    let (status, body, _latency) = http_get_exchange(ip, host, path, &wire, timeout, proxy, 4096)?;
    if status != 200 {
        return Err(err(&format!("http_{}", status), None));
    }
    match dns::parse_dns_response(&body, Some(&id)) {
        Ok(parsed) => {
            if parsed.rcode != 0 {
                return Err(err(&format!("dns_rcode_{}", parsed.rcode), None));
            }
            Ok(parsed.ips)
        }
        Err(_) => Err(err("invalid", None)),
    }
}

/// 本地 DNS 代理转发：POST 原始 DNS 报文到上游 DoH（RFC 8484 POST），按节点顺序重试。
pub fn doh_post_any(
    provider: &Provider,
    wire: &[u8],
    timeout: f64,
    proxy: Option<&ProxyEndpoint>,
) -> Result<Vec<u8>, ProbeError> {
    let mut last_err = err("network", None);
    for ip in provider.effective_probe_ips() {
        match http_post_exchange(ip, provider.probe_host, provider.probe_path, wire, timeout, proxy, 8192) {
            Ok((status, body)) => {
                if status != 200 {
                    last_err = err(&format!("http_{}", status), None);
                    continue;
                }
                if body.len() >= 12 && body[0..2] == wire[0..2] {
                    return Ok(body);
                }
                last_err = err("invalid", None);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// 通过指定 DoH 节点做一次 POST 查询（测试连接等场景）。
pub fn doh_post_single(
    ip: &str,
    host: &str,
    path: &str,
    wire: &[u8],
    timeout: f64,
    proxy: Option<&ProxyEndpoint>,
) -> Result<Vec<u8>, ProbeError> {
    let (status, body) = http_post_exchange(ip, host, path, wire, timeout, proxy, 8192)?;
    if status != 200 {
        return Err(err(&format!("http_{}", status), None));
    }
    Ok(body)
}

pub fn round_latency(v: f64) -> f64 {
    round1(v)
}
