//! 桌面层：原生 WebView2 窗口 + 系统托盘 + 事件循环。

use crate::client::{self, DaemonInfo};
use crate::providers::{all_providers, get_provider};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon, WindowBuilder};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use wry::{WebContext, WebViewBuilder};

const ICON_RGBA_256: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon_256.rgba"));
const ICON_RGBA_32: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon_32.rgba"));

pub enum UserEvent {
    ShowWindow,
    Reload(String),
    TrayState(Value),
    DaemonUnavailable,
    Menu(String),
}

fn provider_name(state: &Value, provider_id: &str) -> String {
    state
        .get("providers")
        .and_then(|v| v.as_array())
        .and_then(|list| {
            list.iter()
                .find(|p| p.get("id").and_then(|x| x.as_str()) == Some(provider_id))
                .and_then(|p| p.get("name").and_then(|x| x.as_str()))
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| provider_id.to_string())
}

fn status_summary(state: &Value) -> String {
    let status = state.get("status").cloned().unwrap_or(Value::Null);
    let active = status.get("active_provider").and_then(|v| v.as_str());
    let mode = status.get("mode").and_then(|v| v.as_str()).unwrap_or("");
    let leak_protected = status
        .get("leak_protected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let encrypted = status
        .get("encrypted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let captive_fallback = status
        .get("captive_fallback")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let wait_kind = status
        .get("captive_fallback_kind")
        .and_then(|v| v.as_str())
        .unwrap_or("captive");
    if captive_fallback {
        return if wait_kind == "proxy" {
            "等待本地代理就绪 · 已临时改用自动 DNS".to_string()
        } else {
            "等待网络登录 · 已临时改用自动 DNS".to_string()
        };
    }
    match active {
        Some(pid) => {
            let name = provider_name(state, pid);
            if mode == "local" {
                format!("本地 DNS 转发 · 上游 {}", name)
            } else if leak_protected {
                format!("{} · 强制加密", name)
            } else if encrypted {
                format!("{} · 已加密（普通模式）", name)
            } else {
                format!("{} · 已写入，还没生效", name)
            }
        }
        None => "没有开启加密 DNS".to_string(),
    }
}

fn build_menu(state: &Value) -> Menu {
    let status = state.get("status").cloned().unwrap_or(Value::Null);
    let active_id = status
        .get("active_provider")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let managed = state
        .get("managed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let menu = Menu::new();

    let _ = menu.append(&MenuItem::with_id(
        "__status",
        format!("当前：{}", status_summary(state)),
        false,
        None,
    ));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id("open", "打开主界面", true, None));
    let _ = menu.append(&MenuItem::with_id(
        "auto_best",
        "测速并自动选最快",
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id("leakcheck", "DNS 泄露检测", true, None));
    let _ = menu.append(&PredefinedMenuItem::separator());

    // 国内 DNS 子菜单
    let mut cn_items: Vec<CheckMenuItem> = Vec::new();
    for p in all_providers().iter().filter(|p| p.region == "cn") {
        cn_items.push(CheckMenuItem::with_id(
            format!("apply:{}", p.id),
            p.name,
            true,
            managed && active_id == p.id,
            None,
        ));
    }
    let cn_refs: Vec<&dyn tray_icon::menu::IsMenuItem> = cn_items
        .iter()
        .map(|i| i as &dyn tray_icon::menu::IsMenuItem)
        .collect();
    if let Ok(sub) = Submenu::with_items("国内 DNS（中国大陆）", true, &cn_refs) {
        let _ = menu.append(&sub);
    }
    // 国外 DNS 子菜单
    let mut intl_items: Vec<CheckMenuItem> = Vec::new();
    for p in all_providers().iter().filter(|p| p.region == "intl") {
        intl_items.push(CheckMenuItem::with_id(
            format!("apply:{}", p.id),
            p.name,
            true,
            managed && active_id == p.id,
            None,
        ));
    }
    let intl_refs: Vec<&dyn tray_icon::menu::IsMenuItem> = intl_items
        .iter()
        .map(|i| i as &dyn tray_icon::menu::IsMenuItem)
        .collect();
    if let Ok(sub) = Submenu::with_items("国外 DNS（海外）", true, &intl_refs) {
        let _ = menu.append(&sub);
    }

    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id(
        "restore",
        "恢复原来的 DNS",
        managed,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        "reset",
        "改回自动获取 (DHCP)",
        true,
        None,
    ));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id(
        "__version",
        format!("DNS Shield v{}", crate::VERSION),
        false,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id("quit", "退出", true, None));
    menu
}

fn tray_icon_32() -> Option<tray_icon::Icon> {
    tray_icon::Icon::from_rgba(ICON_RGBA_32.to_vec(), 32, 32).ok()
}

// ------------------------------------------------------------------ 托盘操作的系统气泡提示

#[derive(Clone, Copy)]
enum NotifyLevel {
    Info,
    Success,
    Warn,
    Error,
}

static TRAY_NOTIFY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static TRAY_OP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(windows)]
fn find_tray_icon_window() -> Option<windows::Win32::Foundation::HWND> {
    use windows::core::BOOL;
    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowThreadProcessId,
    };

    struct Search {
        pid: u32,
        found: HWND,
    }
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let search = &mut *(lparam.0 as *mut Search);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == search.pid {
            let mut buf = [0u16; 64];
            let n = GetClassNameW(hwnd, &mut buf);
            if n > 0 {
                let name = String::from_utf16_lossy(&buf[..n as usize]);
                if name == "tray_icon_app" {
                    search.found = hwnd;
                    return BOOL(0); // 找到后停止枚举
                }
            }
        }
        BOOL(1)
    }
    let mut search = Search {
        pid: unsafe { GetCurrentProcessId() },
        found: HWND(std::ptr::null_mut()),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(&mut search as *mut Search as isize));
    }
    if !search.found.0.is_null() {
        Some(search.found)
    } else {
        None
    }
}

fn notify_tray(title: &str, body: &str, level: NotifyLevel) -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::{
            Shell_NotifyIconW, NIF_INFO, NIIF_ERROR, NIIF_INFO, NIIF_WARNING, NIM_MODIFY,
            NOTIFYICONDATAW,
        };
        let Some(hwnd) = find_tray_icon_window() else {
            return false;
        };
        let body = body.trim();
        let title_wide: Vec<u16> = title.encode_utf16().take(62).collect();
        let body_wide: Vec<u16> = body.encode_utf16().take(250).collect();
        for uid in 1u32..=32 {
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: uid,
                uFlags: NIF_INFO,
                ..Default::default()
            };
            let n1 = title_wide.len().min(nid.szInfoTitle.len() - 1);
            nid.szInfoTitle[..n1].copy_from_slice(&title_wide[..n1]);
            let n2 = body_wide.len().min(nid.szInfo.len() - 1);
            nid.szInfo[..n2].copy_from_slice(&body_wide[..n2]);
            nid.Anonymous.uTimeout = 8000;
            nid.dwInfoFlags = match level {
                NotifyLevel::Info | NotifyLevel::Success => NIIF_INFO,
                NotifyLevel::Warn => NIIF_WARNING,
                NotifyLevel::Error => NIIF_ERROR,
            };
            if unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) }.as_bool() {
                return true;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = (title, body, level);
        false
    }
}

/// 开始一个托盘操作：立即提示“正在…”，并在 delay 毫秒后（若操作尚未结束）提示下一阶段。
fn tray_op_start(title: &str, body: &str, next: Option<(&'static str, String, u64)>) -> u64 {
    let id = {
        let _guard = TRAY_NOTIFY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let id = TRAY_OP_ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        drop(_guard);
        notify_tray(title, body, NotifyLevel::Info);
        id
    };
    if let Some((next_title, next_body, delay_ms)) = next {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            let _guard = TRAY_NOTIFY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if TRAY_OP_ID.load(std::sync::atomic::Ordering::SeqCst) == id {
                notify_tray(next_title, &next_body, NotifyLevel::Info);
            }
        });
    }
    id
}

/// 结束当前托盘操作并显示最终结果，同时作废尚未触发的阶段提示。
fn tray_op_finish(title: &str, body: &str, level: NotifyLevel) {
    let _guard = TRAY_NOTIFY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    TRAY_OP_ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    notify_tray(title, body, level);
}

fn trim_msg(s: &str, max_chars: usize) -> String {
    let cleaned = s.trim().replace(['\r', '\n'], " ");
    if cleaned.chars().count() <= max_chars {
        cleaned
    } else {
        let mut out: String = cleaned.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn json_status_flags(state: Option<&Value>) -> (bool, bool) {
    let status = state.and_then(|s| s.get("status"));
    let encrypted = status
        .and_then(|s| s.get("encrypted"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let leak_protected = status
        .and_then(|s| s.get("leak_protected"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    (encrypted, leak_protected)
}

fn apply_result_notice(res: &Value, provider_name: &str) -> (String, String, NotifyLevel) {
    let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    if !ok {
        let err = res
            .get("error")
            .or_else(|| res.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("原因不明");
        return (
            "切换没成功".to_string(),
            trim_msg(err, 160),
            NotifyLevel::Error,
        );
    }
    let (encrypted, leak_protected) = json_status_flags(res.get("state"));
    let warnings = res
        .get("warnings")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    if leak_protected {
        let mut body = format!("{} · 强制加密，加密 DNS 已经生效", provider_name);
        if warnings > 0 {
            body.push_str(&format!("（{} 条提示，详见控制台）", warnings));
        }
        ("已连通".to_string(), body, NotifyLevel::Success)
    } else if encrypted {
        let mut body = format!("{} · 已加密（普通模式）", provider_name);
        if warnings > 0 {
            body.push_str(&format!("（{} 条提示，详见控制台）", warnings));
        }
        ("已连通".to_string(), body, NotifyLevel::Success)
    } else {
        (
            "切好了，但还没确认加密生效".to_string(),
            format!(
                "{} 已经写进系统 DNS，但还没确认加密查询生效，请打开主界面看看。",
                provider_name
            ),
            NotifyLevel::Warn,
        )
    }
}

fn bring_to_front(window: &tao::window::Window) {
    window.set_visible(true);
    window.set_minimized(false);
    #[cfg(windows)]
    unsafe {
        use tao::platform::windows::WindowExtWindows;
        use windows::Win32::UI::WindowsAndMessaging::{SetForegroundWindow, ShowWindow, SW_SHOW};
        let hwnd = windows::Win32::Foundation::HWND(window.hwnd() as *mut core::ffi::c_void);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
    }
    window.set_focus();
}

/// 窗口隐藏或最小化时，让 WebView2 停止可见渲染，并通知前端暂停轮询和动画。
/// 重新显示时恢复可见性并立即刷新一次界面，避免隐藏期间状态过期。
fn set_ui_suspended(webview: &wry::WebView, suspended: bool) {
    if suspended {
        let _ = webview
            .evaluate_script("window.__dnsshieldSetHidden && window.__dnsshieldSetHidden(true);");
        let _ = webview.set_visible(false);
    } else {
        let _ = webview.set_visible(true);
        let _ = webview
            .evaluate_script("window.__dnsshieldSetHidden && window.__dnsshieldSetHidden(false);");
    }
}

/// 桌面端现在只是 UI：所有状态和操作都通过本地 HTTP 接口交给独立的后台核心。
/// 关闭窗口或 UI 崩溃不会停止后台核心，本地 DNS 转发会继续运行。
pub fn run_desktop(
    initial_info: DaemonInfo,
    data_dir: PathBuf,
    log_file: String,
    tray_enabled: bool,
    start_hidden: bool,
    simulate: bool,
) -> Result<(), String> {
    // 任务栏图标分组使用应用自定义 AppUserModelID
    #[cfg(windows)]
    unsafe {
        let _ = windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(
            windows::core::w!("DnsShield.Desktop.1"),
        );
    }

    let mut builder = EventLoopBuilder::<UserEvent>::with_user_event();
    let event_loop = builder.build();
    let proxy = event_loop.create_proxy();
    let info_shared = Arc::new(parking_lot::Mutex::new(initial_info.clone()));
    let quitting = Arc::new(AtomicBool::new(false));
    let initial_url = initial_info.url.clone();

    // 托盘与菜单事件转发到事件循环
    {
        let proxy = proxy.clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
            let _ = proxy.send_event(UserEvent::Menu(event.id().0.clone()));
        })));
    }
    if tray_enabled {
        let proxy = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = proxy.send_event(UserEvent::ShowWindow);
            }
        }));
    }

    // UI 监督线程：轮询后台核心状态；核心重启或端口/令牌变化时重新加载页面。
    // 如果后台核心意外消失，UI 会尝试重新拉起它；UI 自己被关闭时后台核心不受影响。
    {
        let proxy = proxy.clone();
        let data_dir = data_dir.clone();
        let info_shared = info_shared.clone();
        let quitting = quitting.clone();
        std::thread::spawn(move || {
            let mut last_url = initial_url.clone();
            let mut failures = 0u32;
            let mut last_spawn: Option<std::time::Instant> = None;
            loop {
                if quitting.load(Ordering::Acquire) {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    continue;
                }
                let mut state_ok = false;
                if let Some(cand) = client::read_runtime(&data_dir) {
                    if let Ok(st) = client::state(&cand) {
                        *info_shared.lock() = cand.clone();
                        if cand.url != last_url {
                            last_url = cand.url.clone();
                            let _ = proxy.send_event(UserEvent::Reload(cand.url));
                        }
                        let _ = proxy.send_event(UserEvent::TrayState(st));
                        state_ok = true;
                    }
                }
                if state_ok {
                    failures = 0;
                } else {
                    failures += 1;
                    let _ = proxy.send_event(UserEvent::DaemonUnavailable);
                    if !quitting.load(Ordering::Acquire)
                        && failures >= 2
                        && (simulate || crate::is_admin())
                        && last_spawn
                            .map(|t| t.elapsed() >= std::time::Duration::from_secs(8))
                            .unwrap_or(true)
                    {
                        last_spawn = Some(std::time::Instant::now());
                        let _ = client::spawn_daemon(&data_dir, simulate, None);
                    }
                }
                for _ in 0..20 {
                    if quitting.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        });
    }

    let window_icon = Icon::from_rgba(ICON_RGBA_256.to_vec(), 256, 256).ok();
    let window = WindowBuilder::new()
        .with_title("DNS Shield")
        .with_inner_size(LogicalSize::new(1000.0, 700.0))
        .with_min_inner_size(LogicalSize::new(760.0, 560.0))
        .with_window_icon(window_icon)
        .with_visible(false)
        .build(&event_loop)
        .map_err(|e| format!("创建窗口失败：{}", e))?;

    // WebView2 的运行时缓存统一放到数据目录下的 webview2 里，多个版本共用一份。
    let mut web_context = WebContext::new(Some(data_dir.join("webview2")));
    let webview = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_url(&initial_info.url)
        .with_visible(true)
        .with_incognito(true)
        .with_devtools(false)
        .with_background_color((244, 247, 251, 255))
        .build(&window)
        .map_err(|e| format!("初始化 WebView2 失败：{}", e))?;

    // 托盘图标
    let initial_state = client::state(&initial_info).unwrap_or(Value::Null);
    let mut tray: Option<TrayIcon> = None;
    if tray_enabled {
        let menu = build_menu(&initial_state);
        let tooltip = format!("DNS Shield · {}", status_summary(&initial_state));
        let mut builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip(tooltip);
        if let Some(icon) = tray_icon_32() {
            builder = builder.with_icon(icon);
        }
        match builder.build() {
            Ok(t) => tray = Some(t),
            Err(e) => {
                crate::logging::log_line(
                    &log_file,
                    "WARN",
                    "tray",
                    &format!("创建托盘图标失败：{}", e),
                );
            }
        }
    }

    // 正常启动显示窗口；开机自启时只留在托盘，用户再次打开程序或点托盘图标时再显示
    let mut ui_suspended = start_hidden;
    if !start_hidden {
        bring_to_front(&window);
    } else {
        set_ui_suspended(&webview, true);
    }

    let log_file_for_loop = log_file.clone();
    event_loop.run(move |event, _target, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if tray_enabled {
                    // 点叉只隐藏 UI 到托盘；后台核心和本地 DNS 转发继续运行
                    window.set_visible(false);
                    if !ui_suspended {
                        ui_suspended = true;
                        set_ui_suspended(&webview, true);
                    }
                } else {
                    // 无托盘模式：只退出 UI，后台核心仍然常驻
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            } => {
                let should_suspend = window.is_minimized() || !window.is_visible();
                if should_suspend != ui_suspended {
                    ui_suspended = should_suspend;
                    set_ui_suspended(&webview, should_suspend);
                }
            }
            Event::WindowEvent {
                event: WindowEvent::Focused(true),
                ..
            } => {
                // 兼容外部 ShowWindow / 托盘唤起：窗口重新可见并获得焦点时恢复 WebView2 渲染。
                if ui_suspended && window.is_visible() && !window.is_minimized() {
                    ui_suspended = false;
                    set_ui_suspended(&webview, false);
                }
            }
            Event::UserEvent(ue) => match ue {
                UserEvent::ShowWindow => {
                    bring_to_front(&window);
                    if ui_suspended {
                        ui_suspended = false;
                        set_ui_suspended(&webview, false);
                    }
                }
                UserEvent::Reload(url) => {
                    let _ = webview.load_url(&url);
                }
                UserEvent::TrayState(st) => {
                    if let Some(t) = tray.as_ref() {
                        t.set_menu(Some(Box::new(build_menu(&st))));
                        let _ =
                            t.set_tooltip(Some(format!("DNS Shield · {}", status_summary(&st))));
                    }
                }
                UserEvent::DaemonUnavailable => {
                    if let Some(t) = tray.as_ref() {
                        let _ = t.set_tooltip(Some("DNS Shield · 后台核心重连中…"));
                    }
                }
                UserEvent::Menu(id) => match id.as_str() {
                    "open" => {
                        bring_to_front(&window);
                        if ui_suspended {
                            ui_suspended = false;
                            set_ui_suspended(&webview, false);
                        }
                    }
                    "quit" => {
                        // 主动退出：请求后台核心清理并恢复系统 DNS，然后 UI 退出
                        if quitting.swap(true, Ordering::AcqRel) { return; }
                        let quitting = quitting.clone();
                        let quit_dir = data_dir.clone();
                        let info = info_shared.lock().clone();
                        let log_file = log_file_for_loop.clone();
                        std::thread::spawn(move || {
                            let res = client::request(
                                &info,
                                "POST",
                                "/api/quit",
                                Some(&serde_json::json!({})),
                            );
                            crate::logging::log_line(
                                &log_file,
                                "INFO",
                                "ui",
                                &format!("退出请求：{:?}", res),
                            );
                            for _ in 0..120 {
                                std::thread::sleep(std::time::Duration::from_millis(250));
                                if !crate::paths::runtime_file(&quit_dir).exists() {
                                    std::process::exit(0);
                                }
                            }
                            quitting.store(false, Ordering::Release);
                            let _ = notify_tray("退出未确认", "请检查 DNS 恢复状态后重试。", NotifyLevel::Error);
                        });
                    }
                    "auto_best" => {
                        let _ = tray_op_start(
                            "正在测速",
                            "正在测各个 DNS 的延迟，顺便挑出最快的那个…",
                            Some((
                                "正在验证",
                                "正在切换到最快的 DNS，并确认加密查询能用…".to_string(),
                                1500,
                            )),
                        );
                        let info = info_shared.lock().clone();
                        let log_file = log_file_for_loop.clone();
                        std::thread::spawn(move || {
                            let res = client::request(
                                &info,
                                "POST",
                                "/api/auto",
                                Some(&serde_json::json!({})),
                            )
                            .unwrap_or_else(|e| serde_json::json!({"ok": false, "error": e}));
                            let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                            if ok {
                                let msg = res
                                    .get("message")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("已经切到最快的了");
                                let (encrypted, leak) = json_status_flags(res.get("state"));
                                if encrypted || leak {
                                    tray_op_finish("已连通", msg, NotifyLevel::Success);
                                } else {
                                    tray_op_finish(
                                        "切好了，但还没确认加密生效",
                                        &format!("{}；请打开主界面看看加密 DNS 的状态。", msg),
                                        NotifyLevel::Warn,
                                    );
                                }
                            } else {
                                let err = res
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("测速或切换没成功");
                                tray_op_finish(
                                    "测速或切换没成功",
                                    &trim_msg(err, 160),
                                    NotifyLevel::Error,
                                );
                            }
                            crate::logging::log_line(
                                &log_file,
                                "INFO",
                                "tray",
                                &format!(
                                    "测速并启用最快节点：{}",
                                    res.get("message")
                                        .or(res.get("error"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                ),
                            );
                        });
                    }
                    "leakcheck" => {
                        let _ = tray_op_start(
                            "正在检测",
                            "正在检查 DNS 有没有泄露…",
                            Some((
                                "正在验证",
                                "正在核对 DNS 出口、实际连接和系统设置…".to_string(),
                                1500,
                            )),
                        );
                        let info = info_shared.lock().clone();
                        std::thread::spawn(move || {
                            let res = client::request(
                                &info,
                                "POST",
                                "/api/leakcheck",
                                Some(&serde_json::json!({"online": true})),
                            )
                            .unwrap_or_else(|e| serde_json::json!({"ok": false, "error": e}));
                            let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                            if ok {
                                let report = res.get("report");
                                let verdict = report
                                    .and_then(|r| r.get("verdict"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("protected");
                                let title = report
                                    .and_then(|r| r.get("title"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("检测完成");
                                let summary = report
                                    .and_then(|r| r.get("summary"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let (n_title, level) = match verdict {
                                    "protected" => ("没发现 DNS 泄露", NotifyLevel::Success),
                                    "leaking" => ("发现 DNS 可能泄露", NotifyLevel::Error),
                                    _ => ("发现几项设置需要注意", NotifyLevel::Warn),
                                };
                                let body = if summary.trim().is_empty() {
                                    format!("{}；详情请打开主界面查看。", title)
                                } else {
                                    trim_msg(&format!("{}：{}", title, summary), 170)
                                };
                                tray_op_finish(n_title, &body, level);
                            } else {
                                let err = res
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("检测没跑完");
                                tray_op_finish(
                                    "检测没跑完",
                                    &trim_msg(err, 160),
                                    NotifyLevel::Error,
                                );
                            }
                        });
                    }
                    "restore" => {
                        let _ = tray_op_start(
                            "正在恢复",
                            "正在把 DNS 改回原来的样子…",
                            Some((
                                "正在验证",
                                "正在确认系统 DNS 是不是真的恢复好了…".to_string(),
                                1200,
                            )),
                        );
                        let info = info_shared.lock().clone();
                        std::thread::spawn(move || {
                            let res = client::request(
                                &info,
                                "POST",
                                "/api/restore",
                                Some(&serde_json::json!({})),
                            )
                            .unwrap_or_else(|e| serde_json::json!({"ok": false, "error": e}));
                            let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                            if ok {
                                tray_op_finish(
                                    "已恢复",
                                    "系统 DNS 已经改回原来的设置了。",
                                    NotifyLevel::Success,
                                );
                            } else {
                                let err = res
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("恢复没成功");
                                tray_op_finish(
                                    "恢复没成功",
                                    &trim_msg(err, 160),
                                    NotifyLevel::Error,
                                );
                            }
                        });
                    }
                    "reset" => {
                        let _ = tray_op_start(
                            "正在修改",
                            "正在把 DNS 改成自动获取…",
                            Some((
                                "正在验证",
                                "正在确认是不是已经改成自动获取了…".to_string(),
                                1200,
                            )),
                        );
                        let info = info_shared.lock().clone();
                        std::thread::spawn(move || {
                            let res = client::request(
                                &info,
                                "POST",
                                "/api/reset",
                                Some(&serde_json::json!({})),
                            )
                            .unwrap_or_else(|e| serde_json::json!({"ok": false, "error": e}));
                            let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                            if ok {
                                tray_op_finish(
                                    "已改好",
                                    "系统 DNS 已经改成自动获取 (DHCP) 了。",
                                    NotifyLevel::Success,
                                );
                            } else {
                                let err = res
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("没有改成自动获取");
                                tray_op_finish(
                                    "没有改成自动获取",
                                    &trim_msg(err, 160),
                                    NotifyLevel::Error,
                                );
                            }
                        });
                    }
                    other => {
                        if let Some(pid) = other.strip_prefix("apply:") {
                            let pid = pid.to_string();
                            let provider_name = get_provider(&pid)
                                .map(|p| p.name.to_string())
                                .unwrap_or_else(|| pid.clone());
                            let _ = tray_op_start(
                                "正在切换",
                                &format!("正在切换到 {}，稍等一下…", provider_name),
                                Some((
                                    "正在验证",
                                    format!("正在检查 {} 有没有生效…", provider_name),
                                    1500,
                                )),
                            );
                            let name_for_thread = provider_name.clone();
                            let info = info_shared.lock().clone();
                            let log_file = log_file_for_loop.clone();
                            std::thread::spawn(move || {
                                let res = client::request(
                                    &info,
                                    "POST",
                                    "/api/apply",
                                    Some(&serde_json::json!({"provider_id": pid})),
                                )
                                .unwrap_or_else(|e| serde_json::json!({"ok": false, "error": e}));
                                let (title, body, level) =
                                    apply_result_notice(&res, &name_for_thread);
                                tray_op_finish(&title, &body, level);
                                crate::logging::log_line(
                                    &log_file,
                                    "INFO",
                                    "tray",
                                    &format!(
                                        "托盘切换 {}：{} - {}",
                                        pid,
                                        title,
                                        res.get("error").and_then(|v| v.as_str()).unwrap_or(&body)
                                    ),
                                );
                            });
                        }
                    }
                },
            },
            _ => {}
        }
    });
}

#[cfg(all(test, windows))]
mod tray_notify_tests {
    use super::*;

    #[test]
    fn tray_balloon_can_be_sent() {
        let icon = tray_icon_32().expect("icon");
        let _tray = TrayIconBuilder::new()
            .with_icon(icon)
            .build()
            .expect("tray icon");
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(find_tray_icon_window().is_some(), "应能找到本进程托盘窗口");
        assert!(notify_tray(
            "托盘提示测试",
            "系统气泡通知通道可用",
            NotifyLevel::Info
        ));
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}
