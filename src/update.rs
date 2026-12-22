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
const RELEASES_URL: &str = "https://github.com/woosphinx/DNS-Shield/releases";
const RELEASE_URL_PREFIX: &str = "https://github.com/woosphinx/DNS-Shield/releases/";

#[derive(Clone)]
struct Inner {
    stage: String,
    current: String,
    latest: Option<String>,
    release_url: Option<String>,
    releases_url: String,
    download_url: Option<String>,
    downloadable: bool,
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
            release_url: None,
            releases_url: RELEASES_URL.to_string(),
            download_url: None,
            downloadable: false,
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
        "release_url": g.release_url,
        "releases_url": g.releases_url,
        "downloadable": g.downloadable,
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
/// `proxy_provider` 每次检查时读取当前应用内配置的本地代理，避免代理启动稍晚或修改后用到旧配置。
pub fn start_auto_check<F>(proxy_provider: F)
where
    F: Fn() -> Option<ProxyEndpoint> + Send + 'static,
{
    if std::env::var("DNSSHIELD_UPDATE_DISABLE")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
    {
        return;
    }
    cleanup_old();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1500));
        for attempt in 0..3 {
            if attempt > 0 {
                let wait = if attempt == 1 { 12 } else { 25 };
                std::thread::sleep(Duration::from_secs(wait));
            }
            let proxy = proxy_provider();
            let res = check_now(proxy.as_ref());
            if res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                break;
            }
        }
    });
}

fn valid_release_url(url: &str) -> bool {
    url.starts_with(RELEASE_URL_PREFIX) && !url.contains(char::is_whitespace)
}

pub fn check_now(proxy: Option<&ProxyEndpoint>) -> Value {
    let api = std::env::var("DNSSHIELD_UPDATE_API")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_API.to_string());
    check_api_url(&api, proxy)
}

fn check_api_url(api: &str, proxy: Option<&ProxyEndpoint>) -> Value {
    {
        let mut g = state().lock();
        g.stage = "checking".into();
        g.error = None;
    }
    let headers = vec![
        ("Accept", "application/vnd.github+json".to_string()),
        ("X-GitHub-Api-Version", "2022-11-28".to_string()),
        ("User-Agent", format!("DNSShield/{}", crate::VERSION)),
    ];
    let resp = match fetch_with_fallback(api, &headers, 15000, 2 * 1024 * 1024, proxy) {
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
            state().lock().checked_at = Some(now_iso());
            return json!({"ok": false, "error": msg, "update": snapshot()});
        }
    };
    let tag = body
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let latest = tag.trim_start_matches(['v', 'V']).to_string();
    if latest.is_empty() {
        let msg = "检查更新失败：没有找到版本号".to_string();
        set_stage("error", Some(msg.clone()));
        state().lock().checked_at = Some(now_iso());
        return json!({"ok": false, "error": msg, "update": snapshot()});
    }
    let release_url = body
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| valid_release_url(s))
        .map(|s| s.to_string());
    let mut download_url = None;
    if let Some(assets) = body.get("assets").and_then(|v| v.as_array()) {
        for a in assets {
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.eq_ignore_ascii_case("DNSShield.exe") {
                download_url = a
                    .get("browser_download_url")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.starts_with("https://"));
                break;
            }
        }
    }
    let cmp = version_cmp(&latest, crate::VERSION);
    let stage = if cmp > 0 {
        "available"
    } else if cmp == 0 {
        "up_to_date"
    } else {
        "local_newer"
    };
    {
        let mut g = state().lock();
        g.current = crate::VERSION.to_string();
        g.latest = Some(latest.clone());
        g.release_url = release_url;
        g.releases_url = RELEASES_URL.to_string();
        g.downloadable = cmp > 0 && download_url.is_some();
        g.download_url = download_url;
        g.checked_at = Some(now_iso());
        g.error = None;
        g.stage = stage.into();
    }
    json!({"ok": true, "update": snapshot()})
}

/// 下载新版本 exe，并替换正在运行的程序文件。替换后需要重启才生效。
/// 优先走应用内配置的本地代理，失败后再回退到系统代理或直连；任何一步失败都交给前端提示手动更新。
pub fn download_and_install(proxy: Option<&ProxyEndpoint>) -> Value {
    let (url, latest, current_stage) = {
        let g = state().lock();
        (
            g.download_url.clone(),
            g.latest.clone().unwrap_or_default(),
            g.stage.clone(),
        )
    };
    if current_stage == "ready" {
        return json!({"ok": true, "update": snapshot()});
    }
    let Some(url) = url else {
        let msg =
            "这个版本没有提供可自动安装的 DNSShield.exe，请打开 GitHub Releases 页面手动下载。"
                .to_string();
        {
            let mut g = state().lock();
            if g.latest.is_some() {
                g.stage = "available".into();
            }
            g.error = Some(msg.clone());
        }
        return json!({"ok": false, "manual": true, "error": msg, "update": snapshot()});
    };
    set_stage("downloading", None);
    let headers = vec![
        ("Accept", "application/octet-stream".to_string()),
        ("User-Agent", format!("DNSShield/{}", crate::VERSION)),
    ];
    let resp = match fetch_with_fallback(&url, &headers, 90000, 64 * 1024 * 1024, proxy) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("下载失败：{}", e);
            set_stage("error", Some(msg.clone()));
            return json!({"ok": false, "manual": true, "error": msg, "update": snapshot()});
        }
    };
    if resp.status != 200 {
        let msg = format!("下载失败：服务器返回 HTTP {}", resp.status);
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "manual": true, "error": msg, "update": snapshot()});
    }
    if resp.body.len() < 200_000 || resp.body.get(0..2) != Some(&b"MZ"[..]) {
        let msg = "下载失败：文件不是有效的 Windows 程序".to_string();
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "manual": true, "error": msg, "update": snapshot()});
    }
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("找不到当前程序位置：{}", e);
            set_stage("error", Some(msg.clone()));
            return json!({"ok": false, "manual": true, "error": msg, "update": snapshot()});
        }
    };
    let new_path = PathBuf::from(format!("{}.new", exe.display()));
    if let Err(e) = std::fs::write(&new_path, &resp.body) {
        let msg = format!("保存新版本失败：{}", e);
        let _ = std::fs::remove_file(&new_path);
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "manual": true, "error": msg, "update": snapshot()});
    }
    if let Err(e) = replace_running_exe(&exe, &new_path) {
        let _ = std::fs::remove_file(&new_path);
        let msg = format!("替换程序失败：{}", e);
        set_stage("error", Some(msg.clone()));
        return json!({"ok": false, "manual": true, "error": msg, "update": snapshot()});
    }
    {
        let mut g = state().lock();
        g.stage = "ready".into();
        g.error = None;
        g.latest = if latest.is_empty() {
            g.latest.clone()
        } else {
            Some(latest)
        };
    }
    json!({"ok": true, "update": snapshot()})
}

/// 用系统默认浏览器打开 GitHub Releases 页面。
pub fn open_releases() -> Value {
    let url = {
        let g = state().lock();
        g.release_url
            .clone()
            .filter(|u| valid_release_url(u))
            .unwrap_or_else(|| RELEASES_URL.to_string())
    };
    match open_external_url(&url) {
        Ok(()) => json!({"ok": true, "url": url}),
        Err(e) => json!({"ok": false, "error": e, "url": url}),
    }
}

#[cfg(windows)]
pub(crate) fn open_external_url(url: &str) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let r = ShellExecuteW(
            None,
            windows::core::w!("open"),
            PCWSTR(wide.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        if r.0 as isize > 32 {
            Ok(())
        } else {
            Err("系统没有成功打开浏览器".into())
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn open_external_url(url: &str) -> Result<(), String> {
    let (cmd, arg) = if cfg!(target_os = "macos") {
        ("open", url)
    } else {
        ("xdg-open", url)
    };
    std::process::Command::new(cmd)
        .arg(arg)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("无法打开浏览器：{}", e))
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
    let daemon_mode = std::env::var("DNSSHIELD_DAEMON_MODE")
        .map(|v| v == "1")
        .unwrap_or(false);
    let data_dir = std::env::var("DNSSHIELD_DATA_DIR").unwrap_or_default();
    #[cfg(windows)]
    if let Some(exe) = exe {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let extra = if daemon_mode {
            let mut s = String::from(" --daemon --no-elevate");
            if !data_dir.trim().is_empty() {
                s.push_str(&format!(" --data-dir \"{}\"", data_dir.trim()));
            }
            s
        } else {
            String::new()
        };
        let cmd = format!(
            "ping -n 2 127.0.0.1 >nul & start \"\" \"{}\"{}",
            exe.display(),
            extra
        );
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
        s.trim()
            .trim_start_matches(['v', 'V'])
            .split('.')
            .map(|p| {
                p.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0)
            })
            .collect()
    };
    let (va, vb) = (parse(a), parse(b));
    for i in 0..va.len().max(vb.len()) {
        let x = va.get(i).copied().unwrap_or(0);
        let y = vb.get(i).copied().unwrap_or(0);
        if x > y {
            return 1;
        }
        if x < y {
            return -1;
        }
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
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// 先尝试应用内配置的本地代理；失败后再回退到系统/环境变量代理或直连。
/// 回退只用于读取版本信息和下载安装包，不会影响用户选择的 DNS 上游路径。
fn fetch_with_fallback(
    raw_url: &str,
    headers: &[(&str, String)],
    timeout_ms: u64,
    max_bytes: usize,
    proxy_ep: Option<&ProxyEndpoint>,
) -> Result<HttpResponse, String> {
    let mut proxy_errors: Vec<String> = Vec::new();
    if let Some(ep) = proxy_ep {
        match http_get_with_proxy(raw_url, headers, timeout_ms, max_bytes, Some(ep)) {
            Ok(r) if r.status == 200 => return Ok(r),
            Ok(r) => proxy_errors.push(format!(
                "经本地代理 {} 返回 HTTP {}",
                ep.display(),
                r.status
            )),
            Err(e) => proxy_errors.push(format!("经本地代理 {} 失败：{}", ep.display(), e)),
        }
    }
    match http_get_with_proxy(raw_url, headers, timeout_ms, max_bytes, None) {
        Ok(r) => Ok(r),
        Err(e) => {
            if proxy_ep.is_some() {
                Err(format!(
                    "{}；直连/系统代理也失败：{}",
                    proxy_errors.join("；"),
                    e
                ))
            } else {
                Err(e)
            }
        }
    }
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

fn http_once(
    url: &Url,
    headers: &[(&str, String)],
    timeout_ms: u64,
    max_bytes: usize,
    proxy_ep: Option<&ProxyEndpoint>,
) -> Result<HttpResponse, String> {
    let host = url.host_str().ok_or("缺少主机名")?.to_string();
    let is_tls = url.scheme() == "https";
    if !is_tls && url.scheme() != "http" {
        return Err("只支持 http/https".into());
    }
    let port = url
        .port_or_known_default()
        .unwrap_or(if is_tls { 443 } else { 80 });
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    let host_header = if url.port().is_some() {
        format!("{}:{}", host, port)
    } else {
        host.clone()
    };

    let (stream, _via_proxy) = connect_http_target(&host, port, is_tls, deadline, proxy_ep)?;
    let mut conn = if is_tls {
        let connector = native_tls::TlsConnector::builder()
            .build()
            .map_err(|e| format!("TLS 初始化失败：{}", e))?;
        let tls = connector
            .connect(&host, stream)
            .map_err(|e| format!("TLS 握手失败：{}", e))?;
        Conn::Tls(tls)
    } else {
        Conn::Plain(stream)
    };
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: DNSShield/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        path, host_header, crate::VERSION
    );
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    req.push_str("\r\n");
    conn.write_all(req.as_bytes())
        .map_err(|e| format!("发送请求失败：{}", e))?;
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
                        if let Ok(len) =
                            line.split(':').nth(1).unwrap_or("").trim().parse::<usize>()
                        {
                            if raw.len() >= sep + 4 + len {
                                break;
                            }
                        }
                    }
                }
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(format!("读取响应失败：{}", e));
                }
                break;
            }
        }
    }
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("服务器响应格式不正确")?;
    let head = String::from_utf8_lossy(&raw[..sep]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("服务器没有返回状态码")?;
    let mut hdrs = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body = raw[sep + 4..].to_vec();
    if find_header(&hdrs, "transfer-encoding")
        .map(|v| v.to_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        body = decode_chunked(&body)?;
    } else if let Some(cl) =
        find_header(&hdrs, "content-length").and_then(|v| v.parse::<usize>().ok())
    {
        if body.len() > cl {
            body.truncate(cl);
        }
    }
    if body.len() > max_bytes {
        return Err("响应内容过大".into());
    }
    Ok(HttpResponse {
        status,
        headers: hdrs,
        body,
    })
}

fn connect_http_target(
    host: &str,
    port: u16,
    is_tls: bool,
    deadline: Instant,
    app_proxy: Option<&ProxyEndpoint>,
) -> Result<(TcpStream, bool), String> {
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1"
        || host.starts_with("127.");
    if !loopback {
        if let Some(ep) = app_proxy {
            let stream = crate::proxy::connect_via_proxy(ep, host, port, deadline)
                .map_err(|e| format!("连接本地代理 {} 失败：{}", ep.display(), e.error))?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            return Ok((stream, true));
        }
    }
    let proxy = proxy_for(host);
    if let Some((phost, pport)) = proxy {
        let mut addrs: Vec<SocketAddr> = (phost.as_str(), pport)
            .to_socket_addrs()
            .map_err(|e| format!("无法解析代理 {}：{}", phost, e))?
            .collect();
        let proxy_addr = addrs.pop().ok_or("代理地址为空")?;
        let mut stream = TcpStream::connect_timeout(
            &proxy_addr,
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(5)),
        )
        .map_err(|e| format!("连接代理 {}:{} 失败：{}", phost, pport, e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        if is_tls {
            let connect_req = format!(
                "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
                host, port, host, port
            );
            stream
                .write_all(connect_req.as_bytes())
                .map_err(|e| format!("代理握手失败：{}", e))?;
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while head.len() < 8192 {
                match stream.read(&mut b) {
                    Ok(0) => break,
                    Ok(_) => {
                        head.push(b[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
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
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("无法解析 {}：{}", host, e))?
        .collect();
    let mut last = String::new();
    for addr in addrs.into_iter().take(4) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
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
            if let Some(p) = parse_proxy_text(v.trim()) {
                return Some(p);
            }
        }
    }
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
        {
            let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
            if enabled != 0 {
                if let Ok(server) = key.get_value::<String, _>("ProxyServer") {
                    if let Some(p) = parse_proxy_text(&server) {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

fn parse_proxy_text(text: &str) -> Option<(String, u16)> {
    let mut s = text.trim();
    if let Some(rest) = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))
    {
        s = rest;
    }
    // Windows 代理格式可能是 "http=127.0.0.1:7890;https=127.0.0.1:7890"
    if s.contains('=') {
        for part in s.split(';') {
            let p = part.trim();
            if let Some((k, v)) = p.split_once('=') {
                if k.trim().eq_ignore_ascii_case("https") || k.trim().eq_ignore_ascii_case("http") {
                    s = v.trim();
                    if k.trim().eq_ignore_ascii_case("https") {
                        break;
                    }
                }
            }
        }
    }
    let s = s.split('/').next().unwrap_or("").trim();
    let (host, port_s) = s.rsplit_once(':')?;
    let port: u16 = port_s.trim().parse().ok()?;
    if host.trim().is_empty() || port == 0 {
        return None;
    }
    Some((host.trim().to_string(), port))
}

enum Conn {
    Plain(TcpStream),
    Tls(native_tls::TlsStream<TcpStream>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}
impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(line_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&body[pos..pos + line_end]);
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_hex, 16).map_err(|_| "chunked 数据异常".to_string())?;
        pos += line_end + 2;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset_state() {
        let mut g = state().lock();
        g.stage = "idle".into();
        g.current = crate::VERSION.to_string();
        g.latest = None;
        g.release_url = None;
        g.releases_url = RELEASES_URL.to_string();
        g.download_url = None;
        g.downloadable = false;
        g.error = None;
        g.checked_at = None;
    }

    fn mock_json_server(body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{}/latest", addr)
    }

    #[test]
    fn version_cmp_orders_versions() {
        assert_eq!(version_cmp("1.5.0", "1.4.0"), 1);
        assert_eq!(version_cmp("v1.5.0", "1.5.0"), 0);
        assert_eq!(version_cmp("1.2.0", "1.10.0"), -1);
        assert_eq!(version_cmp("2.0", "1.9.9"), 1);
    }

    #[test]
    fn release_url_validation_rejects_other_hosts() {
        assert!(valid_release_url(
            "https://github.com/woosphinx/DNS-Shield/releases/tag/v1.5.0"
        ));
        assert!(!valid_release_url("https://evil.example/releases"));
        assert!(!valid_release_url(
            "https://github.com/woosphinx/DNS-Shield/releases\njavascript:alert(1)"
        ));
    }

    #[test]
    fn fetch_fallback_skips_app_proxy_for_loopback() {
        let url = mock_json_server("{\"ok\":true}".to_string());
        // 即使给了一个不可用的本地代理，本机测试地址也不应该走代理。
        let dead_proxy = ProxyEndpoint {
            kind: "socks5".into(),
            host: "127.0.0.1".into(),
            port: 1,
            username: String::new(),
            password: None,
        };
        let resp = fetch_with_fallback(
            &url,
            &[("Accept", "application/json".to_string())],
            5000,
            1024 * 1024,
            Some(&dead_proxy),
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{\"ok\":true}");
    }

    #[test]
    fn check_and_download_state_machine() {
        let _guard = TEST_LOCK.lock();
        reset_state();

        // 1. 有新版本且提供 DNSShield.exe：可以自动下载。
        let url = mock_json_server(
            json!({
                "tag_name": "v99.0.0",
                "html_url": "https://github.com/woosphinx/DNS-Shield/releases/tag/v99.0.0",
                "assets": [{
                    "name": "DNSShield.exe",
                    "browser_download_url": "https://github.com/woosphinx/DNS-Shield/releases/download/v99.0.0/DNSShield.exe"
                }]
            })
            .to_string(),
        );
        let res = check_api_url(&url, None);
        assert_eq!(res["ok"], true);
        let u = &res["update"];
        assert_eq!(u["stage"], "available");
        assert_eq!(u["latest"], "99.0.0");
        assert_eq!(u["downloadable"], true);
        assert_eq!(
            u["release_url"],
            "https://github.com/woosphinx/DNS-Shield/releases/tag/v99.0.0"
        );
        assert_eq!(u["releases_url"], RELEASES_URL);

        // 2. 有新版本但没有 exe 资产：必须保持可手动更新状态，不能假装可以自动安装。
        let url = mock_json_server(
            json!({
                "tag_name": "v99.0.0",
                "html_url": "https://github.com/woosphinx/DNS-Shield/releases/tag/v99.0.0",
                "assets": [{"name": "DNSShield-v99.0.0-windows-x64.zip"}]
            })
            .to_string(),
        );
        let res = check_api_url(&url, None);
        assert_eq!(res["ok"], true);
        let u = &res["update"];
        assert_eq!(u["stage"], "available");
        assert_eq!(u["downloadable"], false);
        assert_eq!(u["error"], Value::Null);
        let dl = download_and_install(None);
        assert_eq!(dl["ok"], false);
        assert_eq!(dl["manual"], true);
        assert!(dl["error"].as_str().unwrap_or("").contains("Releases"));

        // 3. 版本一致：已是最新。
        let url = mock_json_server(
            json!({
                "tag_name": format!("v{}", crate::VERSION),
                "html_url": "https://github.com/woosphinx/DNS-Shield/releases/latest",
                "assets": []
            })
            .to_string(),
        );
        let res = check_api_url(&url, None);
        assert_eq!(res["update"]["stage"], "up_to_date");
        assert_eq!(res["update"]["downloadable"], false);

        // 4. GitHub 最新版本低于本地：明确报告本地较新，不引导降级。
        let url = mock_json_server(
            json!({
                "tag_name": "v0.1.0",
                "html_url": "https://github.com/woosphinx/DNS-Shield/releases/tag/v0.1.0",
                "assets": [{
                    "name": "DNSShield.exe",
                    "browser_download_url": "https://github.com/woosphinx/DNS-Shield/releases/download/v0.1.0/DNSShield.exe"
                }]
            })
            .to_string(),
        );
        let res = check_api_url(&url, None);
        assert_eq!(res["update"]["stage"], "local_newer");
        assert_eq!(res["update"]["downloadable"], false);

        reset_state();
    }
}
