//! 本地控制台 HTTP 服务（仅监听 127.0.0.1，随机端口 + 一次性令牌）。

use crate::core::Core;
use crate::util::now_iso;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const INDEX_HTML: &[u8] = include_bytes!("../web/index.html");
const STYLE_CSS: &[u8] = include_bytes!("../web/style.css");
const APP_JS: &[u8] = include_bytes!("../web/app.js");
const I18N_JS: &[u8] = include_bytes!("../web/i18n.js");
const FAVICON_SVG: &[u8] = include_bytes!("../web/favicon.svg");
const FAVICON_ICO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon.ico"));

pub type Callback = Box<dyn Fn() + Send + Sync>;

pub struct ServerHandle {
    pub port: u16,
    pub token: String,
    pub url: String,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

struct ServerCtx {
    core: Arc<Core>,
    token: String,
    port: u16,
    on_quit: Callback,
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        let lname = name.to_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == lname)
            .map(|(_, v)| v.as_str())
    }
    fn json_body(&self) -> Value {
        if self.body.is_empty() {
            return json!({});
        }
        serde_json::from_slice(&self.body).unwrap_or(json!({}))
    }
    fn query_param(&self, name: &str) -> Option<String> {
        for pair in self.query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == name {
                return Some(percent_decode(v));
            }
        }
        None
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn start(core: Arc<Core>, on_quit: Callback) -> Result<ServerHandle, String> {
    start_on(core, on_quit, None)
}

/// 启动本地控制台服务；`preferred_port` 为 `Some(port)` 时只绑定该端口（对应命令行 `--port`）。
pub fn start_on(
    core: Arc<Core>,
    on_quit: Callback,
    preferred_port: Option<u16>,
) -> Result<ServerHandle, String> {
    let mut listener_opt: Option<(TcpListener, u16)> = None;
    let mut last_err = String::new();
    if let Some(port) = preferred_port {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => listener_opt = Some((l, port)),
            Err(e) => return Err(format!("无法绑定指定端口 127.0.0.1:{}：{}", port, e)),
        }
    } else {
        if let Ok(l) = TcpListener::bind("127.0.0.1:0") {
            if let Ok(addr) = l.local_addr() {
                listener_opt = Some((l, addr.port()));
            }
        }
        if listener_opt.is_none() {
            for port in 8765u16..=8785 {
                match TcpListener::bind(("127.0.0.1", port)) {
                    Ok(l) => {
                        listener_opt = Some((l, port));
                        break;
                    }
                    Err(e) => last_err = e.to_string(),
                }
            }
        }
    }
    let Some((listener, port)) = listener_opt else {
        return Err(format!("无法启动本地控制台服务：{}", last_err));
    };
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let token = core.token.clone();
    let url = format!("http://127.0.0.1:{}/?token={}", port, token);
    let stop = Arc::new(AtomicBool::new(false));
    let ctx = Arc::new(ServerCtx {
        core,
        token: token.clone(),
        port,
        on_quit,
    });
    let stop_flag = stop.clone();
    let join = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let ctx = ctx.clone();
                    std::thread::spawn(move || handle_connection(ctx, stream));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(80)),
            }
        }
    });
    Ok(ServerHandle {
        port,
        token,
        url,
        stop,
        join: Some(join),
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn handle_connection(ctx: Arc<ServerCtx>, mut stream: TcpStream) {
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    header_end = pos;
                    break;
                }
                if buf.len() > 64 * 1024 {
                    send_json(
                        &mut stream,
                        431,
                        &json!({"ok": false, "error": "请求头过大"}),
                    );
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let head_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_uppercase();
    let target = parts.next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_lowercase(), v.trim().to_string()));
        }
    }
    let content_length: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    if content_length > 256 * 1024 {
        send_json(
            &mut stream,
            413,
            &json!({"ok": false, "error": "请求体过大"}),
        );
        return;
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    if body.len() > content_length {
        body.truncate(content_length);
    }
    let req = Request {
        method,
        path,
        query,
        headers,
        body,
    };
    let (status, content_type, resp_body, extra_cookie) = route(&ctx, &req);
    send_response(
        &mut stream,
        status,
        &content_type,
        &resp_body,
        extra_cookie.as_deref(),
    );
}

fn send_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    cookie: Option<&str>,
) {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    if let Some(c) = cookie {
        head.push_str(&format!("Set-Cookie: {}\r\n", c));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_json(stream: &mut TcpStream, status: u16, value: &Value) {
    let text = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    send_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &text,
        None,
    );
}

fn json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec())
}

fn is_valid_host(ctx: &ServerCtx, req: &Request) -> bool {
    let Some(host) = req.header("host") else {
        return true;
    };
    let h = host.trim().to_lowercase();
    let ports = [ctx.port.to_string()];
    let allowed: Vec<String> = ports
        .iter()
        .flat_map(|p| {
            vec![
                format!("127.0.0.1:{}", p),
                format!("localhost:{}", p),
                "127.0.0.1".to_string(),
                "localhost".to_string(),
            ]
        })
        .collect();
    allowed.contains(&h)
}

fn is_same_origin(ctx: &ServerCtx, req: &Request) -> bool {
    let Some(origin) = req.header("origin") else {
        return true;
    };
    let o = origin.trim().to_lowercase();
    o == format!("http://127.0.0.1:{}", ctx.port) || o == format!("http://localhost:{}", ctx.port)
}

fn token_from_request(ctx: &ServerCtx, req: &Request) -> Option<String> {
    if let Some(t) = req.header("x-dnsshield-token") {
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Some(cookie) = req.header("cookie") {
        for part in cookie.split(';') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix("dnsshield_token=") {
                return Some(v.to_string());
            }
        }
    }
    req.query_param("token")
}

fn route(ctx: &ServerCtx, req: &Request) -> (u16, String, Vec<u8>, Option<String>) {
    let json_ct = "application/json; charset=utf-8".to_string();
    if !is_valid_host(ctx, req) {
        return (
            403,
            json_ct,
            json_bytes(&json!({"ok": false, "error": "非法 Host 请求"})),
            None,
        );
    }

    // 静态资源与首页
    if req.method == "GET" || req.method == "HEAD" {
        match req.path.as_str() {
            "/" | "/index.html" => {
                let token_ok = token_from_request(ctx, req)
                    .map(|t| t == ctx.token)
                    .unwrap_or(false);
                if !token_ok {
                    return (
                        401,
                        "text/html; charset=utf-8".to_string(),
                        "<!doctype html><meta charset=\"utf-8\"><title>DNS Shield</title><p style=\"font-family:sans-serif;padding:40px\">401 这个本地页面已经失效了：请从系统托盘图标重新打开 DNS Shield 主界面。</p>".as_bytes().to_vec(),
                        None,
                    );
                }
                let cookie = format!(
                    "dnsshield_token={}; Path=/; HttpOnly; SameSite=Strict",
                    ctx.token
                );
                let body = if req.method == "HEAD" {
                    Vec::new()
                } else {
                    INDEX_HTML.to_vec()
                };
                return (
                    200,
                    "text/html; charset=utf-8".to_string(),
                    body,
                    Some(cookie),
                );
            }
            "/style.css" | "/app.js" | "/i18n.js" | "/favicon.svg" | "/favicon.ico" => {
                if req.path != "/favicon.ico" {
                    let token_ok = token_from_request(ctx, req)
                        .map(|t| t == ctx.token)
                        .unwrap_or(false);
                    if !token_ok {
                        return (
                            401,
                            json_ct,
                            json_bytes(
                                &json!({"ok": false, "error": "本地页面没通过验证，请从托盘重新打开主界面"}),
                            ),
                            None,
                        );
                    }
                }
                let (ct, data): (&str, &[u8]) = match req.path.as_str() {
                    "/style.css" => ("text/css; charset=utf-8", STYLE_CSS),
                    "/app.js" => ("application/javascript; charset=utf-8", APP_JS),
                    "/i18n.js" => ("application/javascript; charset=utf-8", I18N_JS),
                    "/favicon.svg" => ("image/svg+xml", FAVICON_SVG),
                    _ => ("image/x-icon", FAVICON_ICO),
                };
                let body = if req.method == "HEAD" {
                    Vec::new()
                } else {
                    data.to_vec()
                };
                return (200, ct.to_string(), body, None);
            }
            "/api/health" => {
                return (
                    200,
                    json_ct,
                    json_bytes(
                        &json!({"ok": true, "app": "DNS Shield", "version": crate::VERSION, "time": now_iso()}),
                    ),
                    None,
                );
            }
            _ => {}
        }
    }

    // API 路由统一鉴权
    if req.path.starts_with("/api/") {
        let token_ok = token_from_request(ctx, req)
            .map(|t| t == ctx.token)
            .unwrap_or(false);
        if !token_ok {
            return (
                401,
                json_ct,
                json_bytes(
                    &json!({"ok": false, "error": "本地页面没通过验证，请从托盘重新打开主界面"}),
                ),
                None,
            );
        }
        if req.method != "GET" && req.method != "HEAD" && !is_same_origin(ctx, req) {
            return (
                403,
                json_ct,
                json_bytes(&json!({"ok": false, "error": "拒绝跨站请求"})),
                None,
            );
        }
        return route_api(ctx, req, &json_ct);
    }

    (
        404,
        json_ct,
        json_bytes(&json!({"ok": false, "error": "未找到该路径"})),
        None,
    )
}

fn route_api(
    ctx: &ServerCtx,
    req: &Request,
    json_ct: &str,
) -> (u16, String, Vec<u8>, Option<String>) {
    let path = req.path.as_str();
    let method = req.method.as_str();
    let core = &ctx.core;
    match (method, path) {
        ("GET", "/api/state") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.get_public_state()),
            None,
        ),
        ("GET", "/api/region") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.region_info(false)),
            None,
        ),
        ("POST", "/api/region") => {
            let body = req.json_body();
            let force = body
                .get("refresh")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                200,
                json_ct.to_string(),
                json_bytes(&core.region_info(force)),
                None,
            )
        }
        ("POST", "/api/apply") => {
            let body = req.json_body();
            let pid = body
                .get("provider_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if pid.is_empty() {
                return (
                    200,
                    json_ct.to_string(),
                    json_bytes(&json!({"ok": false, "error": "缺少 provider_id"})),
                    None,
                );
            }
            (
                200,
                json_ct.to_string(),
                json_bytes(&core.apply_provider(pid)),
                None,
            )
        }
        ("POST", "/api/network/login") => (200, json_ct.to_string(), json_bytes(&match crate::update::open_external_url(crate::connectivity::LOGIN) { Ok(()) => json!({"ok":true}), Err(e) => json!({"ok":false,"error":e}) }), None),
        ("POST", "/api/restore") => (200, json_ct.to_string(), json_bytes(&core.restore()), None),
        ("POST", "/api/reset") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.reset_auto()),
            None,
        ),
        ("POST", "/api/test") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.run_speed_test()),
            None,
        ),
        ("POST", "/api/auto") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.auto_best()),
            None,
        ),
        ("POST", "/api/leakcheck") => {
            let body = req.json_body();
            let online = body.get("online").and_then(|v| v.as_bool()).unwrap_or(true);
            (
                200,
                json_ct.to_string(),
                json_bytes(&core.run_leak_check(online)),
                None,
            )
        }
        ("POST", "/api/refresh") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.refresh_system()),
            None,
        ),
        ("POST", "/api/quit") => {
            let (cb) = (&ctx.on_quit) as &Callback;
            cb();
            (
                200,
                json_ct.to_string(),
                json_bytes(&json!({"ok": true})),
                None,
            )
        }
        ("GET", "/api/proxy") => {
            let inner_state = core.get_public_state();
            let proxy = inner_state.get("proxy").cloned().unwrap_or(Value::Null);
            (
                200,
                json_ct.to_string(),
                json_bytes(&json!({"ok": true, "proxy": proxy})),
                None,
            )
        }
        ("POST", "/api/proxy") => {
            let body = req.json_body();
            (
                200,
                json_ct.to_string(),
                json_bytes(&core.update_proxy(&body)),
                None,
            )
        }
        ("POST", "/api/proxy/test") => {
            let body = req.json_body();
            (
                200,
                json_ct.to_string(),
                json_bytes(&core.test_proxy(&body)),
                None,
            )
        }
        ("POST", "/api/proxy/scan") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.scan_proxy()),
            None,
        ),
        ("POST", "/api/diagnose") => (200, json_ct.to_string(), json_bytes(&core.diagnose()), None),
        ("GET", "/api/local_proxy") | ("POST", "/api/local_proxy") => {
            if method == "POST" {
                let body = req.json_body();
                (
                    200,
                    json_ct.to_string(),
                    json_bytes(&core.set_local_proxy(&body)),
                    None,
                )
            } else {
                let st = core.get_public_state();
                let lp = st.get("local_proxy").cloned().unwrap_or(Value::Null);
                (
                    200,
                    json_ct.to_string(),
                    json_bytes(&json!({"ok": true, "local_proxy": lp})),
                    None,
                )
            }
        }
        ("GET", "/api/autostart") => {
            let st = core.autostart(true);
            (
                200,
                json_ct.to_string(),
                json_bytes(&json!({"ok": true, "autostart": st})),
                None,
            )
        }
        ("POST", "/api/autostart") => {
            let body = req.json_body();
            match body.get("enabled").and_then(|v| v.as_bool()) {
                Some(enabled) => (
                    200,
                    json_ct.to_string(),
                    json_bytes(&core.set_autostart(enabled)),
                    None,
                ),
                None => (
                    200,
                    json_ct.to_string(),
                    json_bytes(&json!({"ok": false, "error": "缺少 enabled 参数"})),
                    None,
                ),
            }
        }
        ("GET", "/api/webrtc_guard") => {
            let st = core.get_public_state();
            let wg = st.get("webrtc_guard").cloned().unwrap_or(Value::Null);
            (
                200,
                json_ct.to_string(),
                json_bytes(&json!({"ok": true, "webrtc_guard": wg})),
                None,
            )
        }
        ("POST", "/api/webrtc_guard") => {
            let body = req.json_body();
            match body.get("enabled").and_then(|v| v.as_bool()) {
                Some(enabled) => (
                    200,
                    json_ct.to_string(),
                    json_bytes(&core.set_webrtc_guard(enabled)),
                    None,
                ),
                None => (
                    200,
                    json_ct.to_string(),
                    json_bytes(&json!({"ok": false, "error": "缺少 enabled 参数"})),
                    None,
                ),
            }
        }
        ("POST", "/api/rules/update") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.update_rules()),
            None,
        ),
        ("POST", "/api/show_window") => (
            200,
            json_ct.to_string(),
            json_bytes(&core.show_window()),
            None,
        ),
        ("GET", "/api/update") => (
            200,
            json_ct.to_string(),
            json_bytes(&json!({"ok": true, "update": crate::update::status()})),
            None,
        ),
        ("POST", "/api/update/check") => {
            let proxy = core.rules_proxy_endpoint();
            (
                200,
                json_ct.to_string(),
                json_bytes(&crate::update::check_now(proxy.as_ref())),
                None,
            )
        }
        ("POST", "/api/update/download") => {
            let proxy = core.rules_proxy_endpoint();
            (
                200,
                json_ct.to_string(),
                json_bytes(&crate::update::download_and_install(proxy.as_ref())),
                None,
            )
        }
        ("POST", "/api/update/open-releases") => (
            200,
            json_ct.to_string(),
            json_bytes(&crate::update::open_releases()),
            None,
        ),
        ("POST", "/api/update/restart") => {
            let core_for_restart = core.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(350));
                // 升级重启不恢复明文 DNS：保留托管状态和快照，由新进程启动后接管；
                // 看门狗会等待新进程出现，只有新进程迟迟未接管时才兜底恢复。
                core_for_restart.prepare_restart();
                std::thread::sleep(std::time::Duration::from_millis(120));
                crate::update::restart_and_exit();
            });
            (
                200,
                json_ct.to_string(),
                json_bytes(&json!({"ok": true})),
                None,
            )
        }
        _ => (
            404,
            json_ct.to_string(),
            json_bytes(&json!({"ok": false, "error": "未找到该接口"})),
            None,
        ),
    }
}
