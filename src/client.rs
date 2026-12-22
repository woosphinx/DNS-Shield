//! 后台核心进程（daemon）的发现、启动与本地 HTTP API 客户端。
//!
//! 后台核心长期常驻并持有本地 DNS 转发；桌面窗口只是连接它的前端。
//! 两者通过 runtime.json 里的随机端口和一次性令牌通信，不暴露到本机以外。

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct DaemonInfo {
    pub pid: u32,
    pub port: u16,
    pub token: String,
    pub url: String,
}

pub fn read_runtime(data_dir: &Path) -> Option<DaemonInfo> {
    let text = std::fs::read_to_string(crate::paths::runtime_file(data_dir)).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let pid = v.get("pid").and_then(|x| x.as_u64())? as u32;
    let port = v.get("port").and_then(|x| x.as_u64())? as u16;
    let token = v.get("token").and_then(|x| x.as_str())?.to_string();
    let url = v
        .get("url")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if port == 0 || token.is_empty() {
        return None;
    }
    Some(DaemonInfo {
        pid,
        port,
        token,
        url,
    })
}

pub fn write_runtime(data_dir: &Path, info: &DaemonInfo, simulated: bool) -> Result<(), String> {
    let rt = json!({
        "pid": info.pid,
        "port": info.port,
        "token": info.token,
        "url": info.url,
        "started_at": crate::util::now_iso(),
        "simulated": simulated,
        "role": "daemon",
    });
    std::fs::write(crate::paths::runtime_file(data_dir), rt.to_string())
        .map_err(|e| format!("写入 runtime.json 失败：{}", e))
}

fn http_request(
    port: u16,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<Value, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, connect_timeout)
        .map_err(|e| format!("连接本地控制台失败：{}", e))?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let body_bytes = body.map(|b| serde_json::to_vec(b).unwrap_or_default());
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n",
        method, path, port
    );
    if let Some(t) = token {
        req.push_str(&format!("X-DnsShield-Token: {}\r\n", t));
    }
    if let Some(bytes) = body_bytes.as_ref() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("发送请求失败：{}", e))?;
    if let Some(bytes) = body_bytes.as_ref() {
        stream
            .write_all(bytes)
            .map_err(|e| format!("发送请求体失败：{}", e))?;
    }
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("读取响应失败：{}", e))?;
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("本地控制台响应格式异常".into());
    };
    let head = String::from_utf8_lossy(&raw[..pos]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = &raw[pos + 4..];
    let value: Value = serde_json::from_slice(resp_body).unwrap_or_else(|_| {
        json!({
            "ok": false,
            "error": String::from_utf8_lossy(resp_body).trim().to_string(),
        })
    });
    if !(200..300).contains(&status) {
        let msg = value
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("本地控制台返回错误");
        return Err(format!("{}（HTTP {}）", msg, status));
    }
    Ok(value)
}

/// 快速健康检查：只确认端口上的确是 DNS Shield 后台核心。
pub fn health(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(600)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(900)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let text = String::from_utf8_lossy(&buf[..n]);
    text.starts_with("HTTP/1.1 200") && text.contains("DNS Shield")
}

/// 带令牌验证核心确实可用（避免 runtime.json 过期但端口被别的程序占用）。
pub fn is_alive(info: &DaemonInfo) -> bool {
    request_timeout(info, "GET", "/api/state", None, Duration::from_millis(900)).is_ok()
}

pub fn request(
    info: &DaemonInfo,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, String> {
    http_request(
        info.port,
        Some(&info.token),
        method,
        path,
        body,
        Duration::from_millis(800),
        Duration::from_secs(180),
    )
}

pub fn request_timeout(
    info: &DaemonInfo,
    method: &str,
    path: &str,
    body: Option<&Value>,
    connect_timeout: Duration,
) -> Result<Value, String> {
    http_request(
        info.port,
        Some(&info.token),
        method,
        path,
        body,
        connect_timeout,
        Duration::from_secs(10),
    )
}

pub fn state(info: &DaemonInfo) -> Result<Value, String> {
    request_timeout(info, "GET", "/api/state", None, Duration::from_millis(900))
}

/// 启动一个独立的后台核心进程，并等待它写出可用的 runtime.json。
pub fn ensure_daemon(
    data_dir: &Path,
    simulate: bool,
    preferred_port: Option<u16>,
) -> Result<DaemonInfo, String> {
    if let Some(info) = read_runtime(data_dir) {
        if is_alive(&info) {
            return Ok(info);
        }
    }
    spawn_daemon(data_dir, simulate, preferred_port)?;
    // 开机登录瞬间系统繁忙，PowerShell 读取网卡 / 写入 DNS 可能耗时二三十秒；
    // 超时太短会让自启动界面误判失败并退出（计划任务返回 1），所以这里留足 90 秒。
    wait_for_daemon(data_dir, Duration::from_secs(90))
        .ok_or_else(|| "后台核心启动超时，请检查是否有安全软件拦截或 53 端口被占用".to_string())
}

pub fn spawn_daemon(
    data_dir: &Path,
    simulate: bool,
    preferred_port: Option<u16>,
) -> Result<u32, String> {
    let exe = std::env::current_exe().map_err(|e| format!("读不到程序路径：{}", e))?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--daemon")
        .arg("--no-elevate")
        .arg("--data-dir")
        .arg(data_dir);
    if simulate {
        cmd.arg("--simulate");
    }
    if let Some(port) = preferred_port {
        cmd.arg("--port").arg(port.to_string());
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("启动后台核心失败：{}", e))?;
    Ok(child.id())
}

pub fn wait_for_daemon(data_dir: &Path, timeout: Duration) -> Option<DaemonInfo> {
    let started = Instant::now();
    loop {
        if let Some(info) = read_runtime(data_dir) {
            if is_alive(&info) {
                return Some(info);
            }
        }
        if started.elapsed() >= timeout {
            return None;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// 后台核心启动时清理旧运行时文件；退出时由主流程删除。
pub fn remove_runtime(data_dir: &Path) {
    let _ = std::fs::remove_file(crate::paths::runtime_file(data_dir));
}

#[allow(dead_code)]
pub fn runtime_path(data_dir: &Path) -> PathBuf {
    crate::paths::runtime_file(data_dir)
}
