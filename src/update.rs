//! 启动自动检查更新、下载并替换当前程序。
//!
//! 更新源默认是 GitHub Releases 的最新版本；可用 `DNSSHIELD_UPDATE_API`
//! 覆盖 API 地址（测试时指向本地模拟服务），`DNSSHIELD_UPDATE_DISABLE=1` 关闭自动检查。

use crate::proxy::ProxyEndpoint;
use crate::util::now_iso;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use url::Url;

const DEFAULT_API: &str = "https://api.github.com/repos/woosphinx/DNS-Shield/releases/latest";

#[derive(Clone)]
struct Inner {
    stage: String,
    current: String,
    latest: Option<String>,
    download_url: Option<String>,
    error: Option<String>,
    checked_at: Option<String>,
}

static STATE: OnceLock<Mutex<Inner>> = OnceLock::new();

fn state() -> &'static Mutex<Inner> {
    STATE.get_or_init(|| {
        Mutex::new(Inner {
            stage: "idle".into(),
            current: crate::VERSION.to_string(),
            latest: None,
            download_url: None,
            error: None,
            checked_at: None,
        })
    })
}

fn snapshot() -> Value {
    let g = state().lock().clone();
    json!({
        "stage": g.stage,
        "current": g.current,
        "latest": g.latest,
        "error": g.error,
        "checked_at": g.checked_at,
    })
}

fn set_stage(stage: &str, error: Option<String>) {
    let mut g = state().lock();
    g.stage = stage.to_string();
    g.error = error;
}

pub fn status() -> Value {
    snapshot()
}

/// 后台检查更新，不阻塞启动和界面加载。
pub fn start_auto_check() {
    if std::env::var("DNSSHIELD_UPDATE_DISABLE").map(|v| v.trim() == "1").unwrap_or(false) {
        return;
    }
    cleanup_old();
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(1500));
        let _ = check_now();
    });
}

pub fn check_now() -> Value {
    {
        let mut g = state().lock();
        g.stage = "checking".into();
        g.error = None;
    }
    let api = std::env::var("DNSSHIELD_UPDATE_API")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_API.to_string());
    let headers = vec![
        ("Accept", "application/vnd.github+json".to_string()),
        ("User-Agent", format!("DNSShield/{}", crate::VERSION)),
    ];
    let resp = match http_get(&api, &headers, 15000, 2 * 1024 * 1024) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("检查更新失败：{}", e);
            set_stage("error", Some(msg.clone()));
            state().lock().checked_at = Some(now_iso());
            return json!({"ok": false, "error": msg, "update": snapshot()});
        }
    };
    if resp.status != 200 {
        let msg = format!("检查更新失败：GitHub 返回 HTTP {}", resp.status);
        set_stage("error", Some(msg.clone()));
        state().lock().checked_at = Some(now_iso());
        return json!({"ok": false, "error": msg, "update": snapshot()});
    }
    let body: Value = match serde_json::from_slice(&resp.body) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("检查更新失败：返回内容无法解析（{}）", e);
            set_stage("error", Some(msg.clone()));
            return json!({"ok": false, "error": msg, "update": snapshot()});
        }
    };
    let tag = body.get("tag_name").and_then(|v| v.as_str()).unwrap_or("").trim();
    let latest = tag.trim_start_matches(['v', 'V']).to_string();
    if latest.is_empty() {
        let msg = "检查更新失败：没有找到版本号".to_string();
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "error": msg, "update": snapshot()});
    }
    let mut download_url = None;
    if let Some(assets) = body.get("assets").and_then(|v| v.as_array()) {
        for a in assets {
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.eq_ignore_ascii_case("DNSShield.exe") {
                download_url = a.get("browser_download_url").and_then(|v| v.as_str()).map(|s| s.to_string());
                break;
            }
        }
    }
    let newer = version_cmp(&latest, crate::VERSION) > 0;
    {
        let mut g = state().lock();
        g.latest = Some(latest.clone());
        g.download_url = download_url.clone();
        g.checked_at = Some(now_iso());
        g.error = None;
        g.stage = if newer {
            if download_url.is_some() { "available".into() } else { "error".into() }
        } else {
            "up_to_date".into()
        };
        if newer && download_url.is_none() {
            g.error = Some("新版本发布包里没有找到 DNSShield.exe".into());
        }
    }
    json!({"ok": true, "update": snapshot()})
}

/// 下载新版本 exe，并替换正在运行的程序文件。替换后需要重启才生效。
pub fn download_and_install() -> Value {
    let (url, latest) = {
        let g = state().lock();
        (g.download_url.clone(), g.latest.clone().unwrap_or_default())
    };
    let Some(url) = url else {
        return json!({"ok": false, "error": "当前没有可下载的新版本，请先检查更新", "update": snapshot()});
    };
    set_stage("downloading", None);
    let headers = vec![
        ("Accept", "application/octet-stream".to_string()),
        ("User-Agent", format!("DNSShield/{}", crate::VERSION)),
    ];
    let resp = match http_get(&url, &headers, 90000, 64 * 1024 * 1024) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("下载失败：{}", e);
            set_stage("error", Some(msg.clone()));
            return json!({"ok": false, "error": msg, "update": snapshot()});
        }
    };
    if resp.status != 200 {
        let msg = format!("下载失败：服务器返回 HTTP {}", resp.status);
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "error": msg, "update": snapshot()});
    }
    if resp.body.len() < 200_000 || resp.body.get(0..2) != Some(&b"MZ"[..]) {
        let msg = "下载失败：文件不是有效的 Windows 程序".to_string();
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "error": msg, "update": snapshot()});
    }
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("找不到当前程序位置：{}", e);
            set_stage("error", Some(msg.clone()));
            return json!({"ok": false, "error": msg, "update": snapshot()});
        }
    };
    let new_path = PathBuf::from(format!("{}.new", exe.display()));
    if let Err(e) = std::fs::write(&new_path, &resp.body) {
        let msg = format!("保存新版本失败：{}", e);
        let _ = std::fs::remove_file(&new_path);
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "error": msg, "update": snapshot()});
    }
    if let Err(e) = replace_running_exe(&exe, &new_path) {
        let _ = std::fs::remove_file(&new_path);
        let msg = format!("替换程序失败：{}", e);
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "error": msg, "update": snapshot()});
    }
    {
        let mut g = state().lock();
        g.stage = "ready".into();
        g.error = None;
        g.latest = if latest.is_empty() { g.latest.clone() } else { Some(latest) };
    }
    json!({"ok": true, "update": snapshot()})
}

fn replace_running_exe(exe: &PathBuf, new_path: &PathBuf) -> Result<(), String> {
    let old = PathBuf::from(format!("{}.old", exe.display()));
    let _ = std::fs::remove_file(&old);
    // Windows 不允许覆盖正在运行的 exe，但允许把它改名；改名后把新文件放到原位置。
    std::fs::rename(exe, &old).map_err(|e| format!("无法重命名正在运行的程序：{}", e))?;
    match std::fs::copy(new_path, exe) {
        Ok(_) => {
            let _ = std::fs::remove_file(new_path);
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::rename(&old, exe);
            Err(format!("写入新程序失败：{}", e))
        }
    }
}

pub fn cleanup_old() {
    if let Ok(exe) = std::env::current_exe() {
        let old = PathBuf::from(format!("{}.old", exe.display()));
        let _ = std::fs::remove_file(old);
        let new_path = PathBuf::from(format!("{}.new", exe.display()));
        let _ = std::fs::remove_file(new_path);
    }
}

/// 退出当前进程后由新程序接手（延迟 1 秒启动，避开单实例互斥量）。
pub fn restart_and_exit() -> ! {
    let exe = std::env::current_exe().ok();
    #[cfg(windows)]
    if let Some(exe) = exe {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let cmd = format!("ping -n 2 127.0.0.1 >nul & start \"\" \"{}\"", exe.display());
        let _ = std::process::Command::new("cmd")
            .raw_arg(format!("/C {}", cmd))
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(not(windows))]
    if let Some(exe) = exe {
        let _ = std::process::Command::new(exe).spawn();
    }
    std::process::exit(0);
}

fn version_cmp(a: &str, b: &str) -> i32 {
    let parse = |s: &str| -> Vec<u64> {
        s.trim().trim_start_matches(['v', 'V']).split('.').map(|p| {
            p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0)
        }).collect()
    };
    let (va, vb) = (parse(a), parse(b));
    for i in 0..va.len().max(vb.len()) {
        let x = va.get(i).copied().unwrap_or(0);
        let y = vb.get(i).copied().unwrap_or(0);
        if x > y { return 1; }
        if x < y { return -1; }
    }
    0
}

/* ------------------------------------------------------------ 极简 HTTPS 客户端 */

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn http_get(raw_url: &str, headers: &[(&str, String)], timeout_ms: u64, max_bytes: usize) -> Result<HttpResponse, String> {
    http_get_with_proxy(raw_url, headers, timeout_ms, max_bytes, None)
}

/// 通用 HTTPS GET（支持重定向、chunked、系统/环境代理或指定本地代理）。
pub fn http_get_with_proxy(
    raw_url: &str,
    headers: &[(&str, String)],
    timeout_ms: u64,
    max_bytes: usize,
    proxy_ep: Option<&ProxyEndpoint>,
) -> Result<HttpResponse, String> {
    let mut url = Url::parse(raw_url).map_err(|e| format!("地址无效：{}", e))?;
    for _ in 0..6 {
        let resp = http_once(&url, headers, timeout_ms, max_bytes, proxy_ep)?;
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = find_header(&resp.headers, "location") {
                url = url.join(loc).map_err(|e| format!("跳转地址无效：{}", e))?;
                continue;
            }
        }
        return Ok(resp);
    }
    Err("重定向次数过多".into())
}

fn http_once(url: &Url, headers: &[(&str, String)], timeout_ms: u64, max_bytes: usize, proxy_ep: Option<&ProxyEndpoint>) -> Result<HttpResponse, String> {
    let host = url.host_str().ok_or("缺少主机名")?.to_string();
    let is_tls = url.scheme() == "https";
    if !is_tls && url.scheme() != "http" {
        return Err("只支持 http/https".into());
    }
    let port = url.port_or_known_default().unwrap_or(if is_tls { 443 } else { 80 });
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut path = url.path().to_string();
    if path.is_empty() { path.push('/'); }
    if let Some(q) = url.query() { path.push('?'); path.push_str(q); }
    let host_header = if url.port().is_some() { format!("{}:{}", host, port) } else { host.clone() };

    let (stream, _via_proxy) = connect_http_target(&host, port, is_tls, deadline, proxy_ep)?;
    let mut conn = if is_tls {
        let connector = native_tls::TlsConnector::builder()
            .build()
            .map_err(|e| format!("TLS 初始化失败：{}", e))?;
        let tls = connector.connect(&host, stream).map_err(|e| format!("TLS 握手失败：{}", e))?;
        Conn::Tls(tls)
    } else {
        Conn::Plain(stream)
    };
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: DNSShield/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        path, host_header, crate::VERSION
    );
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") { continue; }
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    req.push_str("\r\n");
    conn.write_all(req.as_bytes()).map_err(|e| format!("发送请求失败：{}", e))?;
    let _ = conn.flush();

    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        if Instant::now() > deadline {
            if raw.is_empty() {
                return Err("请求超时".into());
            }
            break;
        }
        match conn.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > max_bytes + 1024 * 1024 {
                    return Err("响应内容过大".into());
                }
                // 如果已经拿到完整 Content-Length，就不必再等连接关闭
                if let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..sep]).to_lowercase();
                    if let Some(line) = head.lines().find(|l| l.starts_with("content-length:")) {
                        if let Ok(len) = line.split(':').nth(1).unwrap_or("").trim().parse::<usize>() {
                            if raw.len() >= sep + 4 + len {
                                break;
                            }
                        }
                    }
                }
            }
            Err(e) => {
                if raw.is_empty() { return Err(format!("读取响应失败：{}", e)); }
                break;
            }
        }
    }
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("服务器响应格式不正确")?;
    let head = String::from_utf8_lossy(&raw[..sep]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or("服务器没有返回状态码")?;
    let mut hdrs = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body = raw[sep + 4..].to_vec();
    if find_header(&hdrs, "transfer-encoding").map(|v| v.to_lowercase().contains("chunked")).unwrap_or(false) {
        body = decode_chunked(&body)?;
    } else if let Some(cl) = find_header(&hdrs, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        if body.len() > cl { body.truncate(cl); }
    }
    if body.len() > max_bytes {
        return Err("响应内容过大".into());
    }
    Ok(HttpResponse { status, headers: hdrs, body })
}

fn connect_http_target(host: &str, port: u16, is_tls: bool, deadline: Instant, app_proxy: Option<&ProxyEndpoint>) -> Result<(TcpStream, bool), String> {
    if let Some(ep) = app_proxy {
        let stream = crate::proxy::connect_via_proxy(ep, host, port, deadline)
            .map_err(|e| format!("连接本地代理 {} 失败：{}", ep.display(), e.error))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        return Ok((stream, true));
    }
    let proxy = proxy_for(host);
    if let Some((phost, pport)) = proxy {
        let mut addrs: Vec<SocketAddr> = (phost.as_str(), pport).to_socket_addrs().map_err(|e| format!("无法解析代理 {}：{}", phost, e))?.collect();
        let proxy_addr = addrs.pop().ok_or("代理地址为空")?;
        let mut stream = TcpStream::connect_timeout(&proxy_addr, deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(5))).map_err(|e| format!("连接代理 {}:{} 失败：{}", phost, pport, e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        if is_tls {
            let connect_req = format!("CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nProxy-Connection: Keep-Alive\r\n\r\n", host, port, host, port);
            stream.write_all(connect_req.as_bytes()).map_err(|e| format!("代理握手失败：{}", e))?;
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while head.len() < 8192 {
                match stream.read(&mut b) {
                    Ok(0) => break,
                    Ok(_) => {
                        head.push(b[0]);
                        if head.ends_with(b"\r\n\r\n") { break; }
                    }
                    Err(e) => return Err(format!("代理握手失败：{}", e)),
                }
            }
            let text = String::from_utf8_lossy(&head);
            let first = text.lines().next().unwrap_or("");
            if !first.contains(" 200") {
                return Err(format!("代理拒绝连接：{}", first.trim()));
            }
        }
        return Ok((stream, true));
    }
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|e| format!("无法解析 {}：{}", host, e))?.collect();
    let mut last = String::new();
    for addr in addrs.into_iter().take(4) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() { break; }
        match TcpStream::connect_timeout(&addr, rem.min(Duration::from_secs(5))) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
                return Ok((s, false));
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("连接 {}:{} 失败：{}", host, port, last))
}

fn proxy_for(host: &str) -> Option<(String, u16)> {
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
        return None;
    }
    for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(v) = std::env::var(key) {
            if let Some(p) = parse_proxy_text(v.trim()) { return Some(p); }
        }
    }
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings") {
            let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
            if enabled != 0 {
                if let Ok(server) = key.get_value::<String, _>("ProxyServer") {
                    if let Some(p) = parse_proxy_text(&server) { return Some(p); }
                }
            }
        }
    }
    None
}

fn parse_proxy_text(text: &str) -> Option<(String, u16)> {
    let mut s = text.trim();
    if let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) {
        s = rest;
    }
    // Windows 代理格式可能是 "http=127.0.0.1:7890;https=127.0.0.1:7890"
    if s.contains('=') {
        for part in s.split(';') {
            let p = part.trim();
            if let Some((k, v)) = p.split_once('=') {
                if k.trim().eq_ignore_ascii_case("https") || k.trim().eq_ignore_ascii_case("http") {
                    s = v.trim();
                    if k.trim().eq_ignore_ascii_case("https") { break; }
                }
            }
        }
    }
    let s = s.split('/').next().unwrap_or("").trim();
    let (host, port_s) = s.rsplit_once(':')?;
    let port: u16 = port_s.trim().parse().ok()?;
    if host.trim().is_empty() || port == 0 { return None; }
    Some((host.trim().to_string(), port))
}

enum Conn {
    Plain(TcpStream),
    Tls(native_tls::TlsStream<TcpStream>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self { Conn::Plain(s) => s.read(buf), Conn::Tls(s) => s.read(buf) }
    }
}
impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self { Conn::Plain(s) => s.write(buf), Conn::Tls(s) => s.write(buf) }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self { Conn::Plain(s) => s.flush(), Conn::Tls(s) => s.flush() }
    }
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(line_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else { break; };
        let line = String::from_utf8_lossy(&body[pos..pos + line_end]);
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| "chunked 数据异常".to_string())?;
        pos += line_end + 2;
        if size == 0 { break; }
        if pos + size > body.len() { return Err("chunked 数据截断".into()); }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size;
        if body.get(pos..pos + 2) == Some(b"\r\n") { pos += 2; }
    }
    Ok(out)
}