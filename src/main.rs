//! DNS Shield —— Windows 级加密 DNS（DoH）控制台（Rust 重写版）。

// Release 版以 GUI 子系统启动：双击运行不再弹出黑色控制台窗口。
// 需要控制台输出的命令行参数（--serve / --help / --version / --verbose）会主动附加到父控制台。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
#[cfg(test)]
mod automation_tests;
mod autostart;
mod captive;
mod connectivity;
mod client;
mod core;
mod diagnose;
mod dns;
mod leakcheck;
mod localdns;
mod logging;
mod paths;
mod probe;
mod providers;
mod proxy;
mod ps_scripts;
mod region;
mod rules;
mod server;
mod store;
mod system_backend;
mod update;
mod util;
mod watchdog;
mod webrtc_guard;

use core::Core;
use std::time::Duration;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Default)]
struct Args {
    simulate: bool,
    no_elevate: bool,
    serve: bool,
    daemon: bool,
    no_tray: bool,
    no_window: bool,
    autostart: bool,
    verbose: bool,
    port: Option<u16>,
    data_dir: Option<std::path::PathBuf>,
    watchdog_pid: Option<u32>,
}

fn parse_args() -> Args {
    let mut args = Args::default();
    if std::env::var("DNSSHIELD_SIMULATE")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
    {
        args.simulate = true;
    }
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0usize;
    while i < raw.len() {
        let a = raw[i].as_str();
        match a {
            "--simulate" | "-s" => args.simulate = true,
            "--no-elevate" => args.no_elevate = true,
            "--daemon" => {
                args.daemon = true;
                args.no_tray = true;
                args.no_window = true;
            }
            "--serve" => {
                args.serve = true;
                args.no_tray = true;
                args.no_window = true;
                args.no_elevate = true;
            }
            "--no-tray" => args.no_tray = true,
            "--no-window" => args.no_window = true,
            // 开机自启用：由计划任务在登录时调用，在托盘后台启动，不自动弹窗口。
            "--autostart" => {
                args.autostart = true;
            }
            "--verbose" | "-v" => args.verbose = true,
            "--port" => {
                if let Some(v) = raw.get(i + 1).and_then(|s| s.trim().parse::<u16>().ok()) {
                    args.port = Some(v);
                    i += 1;
                }
            }
            "--data-dir" => {
                if let Some(v) = raw.get(i + 1) {
                    if !v.trim().is_empty() {
                        args.data_dir = Some(std::path::PathBuf::from(v.trim()));
                    }
                    i += 1;
                }
            }
            "--watchdog" => {
                if let Some(v) = raw.get(i + 1).and_then(|s| s.trim().parse::<u32>().ok()) {
                    args.watchdog_pid = Some(v);
                    i += 1;
                }
            }
            "--version" | "-V" => {
                println!("DNS Shield {}", VERSION);
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!("DNS Shield {} —— Windows 级加密 DNS（DoH）控制台", VERSION);
                println!("用法：DNSShield [--simulate] [--no-elevate] [--no-tray] [--serve] [--port N] [--data-dir PATH] [--verbose]");
                println!(
                    "  --simulate      模拟演示模式（内存模拟系统 DNS，不修改任何真实系统设置）"
                );
                println!("  --no-elevate    不请求管理员权限（只读查看 / 演示）");
                println!(
                    "  --no-tray       不创建系统托盘图标（关闭窗口只退出界面，后台核心继续运行）"
                );
                println!("  --no-window     启动后不自动打开控制台窗口");
                println!(
                    "  --daemon        仅启动后台核心（本地 DNS 转发与控制台），不创建窗口和托盘"
                );
                println!("  --autostart     开机自启时由计划任务调用：只在托盘后台启动，不弹窗口");
                println!("  --serve         仅启动本地控制台服务，不打开窗口（自动化测试用，默认随机端口）");
                println!("  --port N        指定本地控制台端口（配合 --serve 使用，缺省 8765–8785 自动选择）");
                println!("  --data-dir PATH 指定数据目录（默认 %APPDATA%\\DnsShield，也可用环境变量 DNSSHIELD_DATA_DIR）");
                println!("  --verbose       同时把日志输出到控制台（标准错误）");
                println!("环境变量：DNSSHIELD_SIMULATE=1 等同 --simulate；DNSSHIELD_LOG_STDERR=1 同时输出日志到标准错误");
                std::process::exit(0);
            }
            _ => {
                if let Some(v) = a.strip_prefix("--port=") {
                    args.port = v.trim().parse::<u16>().ok();
                } else if let Some(v) = a.strip_prefix("--data-dir=") {
                    if !v.trim().is_empty() {
                        args.data_dir = Some(std::path::PathBuf::from(v.trim()));
                    }
                }
            }
        }
        i += 1;
    }
    args
}

pub(crate) fn is_admin() -> bool {
    #[cfg(windows)]
    {
        system_backend::is_admin()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn relaunch_elevated() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_wide: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let arg_text = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let args_wide: Vec<u16> = arg_text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let r = ShellExecuteW(
            None,
            windows::core::w!("runas"),
            PCWSTR(exe_wide.as_ptr()),
            if arg_text.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(args_wide.as_ptr())
            },
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        r.0 as isize > 32
    }
}

#[cfg(windows)]
enum MutexState {
    Acquired(windows::Win32::Foundation::HANDLE),
    AlreadyRunning,
    Unknown,
}

#[cfg(windows)]
fn acquire_single_instance(name: &str) -> MutexState {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        match CreateMutexW(None, true, PCWSTR(wide.as_ptr())) {
            Ok(handle) => {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = CloseHandle(handle);
                    MutexState::AlreadyRunning
                } else {
                    MutexState::Acquired(handle)
                }
            }
            Err(_) => MutexState::Unknown,
        }
    }
}

/// 尝试通知已运行的实例显示主窗口。
fn wake_existing_instance(data_dir: &std::path::Path) -> bool {
    let rt_path = paths::runtime_file(data_dir);
    let Ok(text) = std::fs::read_to_string(&rt_path) else {
        return false;
    };
    let Ok(data) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let Some(port) = data.get("port").and_then(|v| v.as_u64()) else {
        return false;
    };
    let Some(token) = data.get("token").and_then(|v| v.as_str()) else {
        return false;
    };
    let addr = format!("127.0.0.1:{}", port);
    let Ok(addr_sa) = addr.parse::<std::net::SocketAddr>() else {
        return false;
    };
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr_sa, Duration::from_millis(800))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    let req = format!(
        "POST /api/show_window HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-DnsShield-Token: {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        port = port,
        token = token
    );
    use std::io::{Read, Write};
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let _ = stream.read(&mut buf);
    true
}

/// GUI 子系统程序在从终端启动且需要输出时，附加到父进程控制台。
#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console_if_needed() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let needs_console = raw.iter().any(|a| {
        matches!(
            a.as_str(),
            "--serve" | "--version" | "-V" | "--help" | "-h" | "--verbose" | "-v"
        ) || a.starts_with("--port=")
            || a.starts_with("--data-dir=")
    }) || std::env::var("DNSSHIELD_LOG_STDERR")
        .map(|v| v == "1")
        .unwrap_or(false);
    if !needs_console {
        return;
    }
    #[link(name = "kernel32", kind = "raw-dylib")]
    extern "system" {
        fn AttachConsole(dwProcessId: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(windows)]
fn show_existing_ui_window() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_SHOW,
    };
    let title: Vec<u16> = "DNS Shield"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let hwnd: HWND = match FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) {
            Ok(h) => h,
            Err(_) => return false,
        };
        if hwnd.0.is_null() {
            return false;
        }
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        true
    }
}

#[cfg(not(windows))]
fn show_existing_ui_window() -> bool {
    false
}

fn main() {
    #[cfg(all(windows, not(debug_assertions)))]
    attach_parent_console_if_needed();
    let args = parse_args();
    if args.verbose {
        logging::set_verbose(true);
    }
    let data_dir = args.data_dir.clone().unwrap_or_else(paths::data_dir);
    let _ = std::fs::create_dir_all(&data_dir);
    let log_path = paths::log_file(&data_dir);
    logging::init(&log_path);
    let log_file = log_path.to_string_lossy().to_string();

    // 看门狗模式：不创建窗口、不请求提权（由已提权的主进程启动，继承权限），只监控主进程并在异常退出后恢复 DNS。
    if let Some(pid) = args.watchdog_pid {
        watchdog::run_watchdog(pid, data_dir, log_file);
        return;
    }

    let daemon_role = args.daemon || args.serve;

    // 请求管理员权限（以便修改系统 DNS 设置或启动需要管理员权限的后台核心）。
    // UI 模式如果已有后台核心在运行，则普通权限即可打开界面。
    #[cfg(windows)]
    {
        if !args.no_elevate && !args.simulate && !is_admin() {
            let need_elevate = if daemon_role {
                true
            } else {
                !client::read_runtime(&data_dir)
                    .map(|info| client::is_alive(&info))
                    .unwrap_or(false)
            };
            if need_elevate {
                if relaunch_elevated() {
                    std::process::exit(0);
                } else {
                    logging::log_line(
                        &log_file,
                        "WARN",
                        "main",
                        "用户取消了管理员权限请求，继续以普通权限启动（只读/演示）",
                    );
                }
            }
        }
    }

    // 如果开机启动任务还指向旧目录，管理员启动时自动修正为当前程序位置。
    #[cfg(windows)]
    {
        if !args.autostart && !args.simulate && !args.serve && is_admin() {
            match autostart::repair_stale_task() {
                Ok(true) => logging::log_line(
                    &log_file,
                    "INFO",
                    "main",
                    "开机启动任务路径已自动更新为当前程序位置",
                ),
                Ok(false) => {}
                Err(e) => logging::log_line(
                    &log_file,
                    "WARN",
                    "main",
                    &format!("检查开机启动任务路径失败：{}", e),
                ),
            }
        }
    }

    let dir_hash =
        util::sha1_hex(data_dir.to_string_lossy().to_lowercase().as_bytes())[..12].to_string();

    // 后台核心进程：独立常驻，只负责本地 DNS 转发、系统 DNS 和本地控制台，不创建窗口。
    if daemon_role {
        let instance_name = format!("Local\\DnsShield.Daemon.{}", dir_hash);
        #[cfg(windows)]
        {
            match acquire_single_instance(&instance_name) {
                MutexState::Acquired(h) => {
                    let _keep = h;
                    run_daemon(data_dir, log_file, args);
                }
                MutexState::AlreadyRunning => {
                    logging::log_line(
                        &log_file,
                        "INFO",
                        "main",
                        "后台核心已经在运行，本次启动直接退出",
                    );
                }
                MutexState::Unknown => run_daemon(data_dir, log_file, args),
            }
        }
        #[cfg(not(windows))]
        run_daemon(data_dir, log_file, args);
        return;
    }

    // UI 单实例：已有界面进程时，把它的窗口唤到前台后退出。
    let ui_name = format!("Local\\DnsShield.Ui.{}", dir_hash);
    #[cfg(windows)]
    {
        match acquire_single_instance(&ui_name) {
            MutexState::Acquired(h) => {
                let _keep = h;
                start_ui(data_dir, log_file, args);
            }
            MutexState::AlreadyRunning => {
                if args.autostart {
                    // 开机自启动时界面可能已经手动打开，但后台核心未必还在；
                    // 这里再确保一次后台核心存在，避免只留下界面没有转发核心。
                    if let Err(e) = client::ensure_daemon(&data_dir, args.simulate, args.port) {
                        logging::log_line(
                            &log_file,
                            "ERROR",
                            "main",
                            &format!("开机自启动确认后台核心失败：{}", e),
                        );
                    }
                } else {
                    let shown = show_existing_ui_window();
                    logging::log_line(
                        &log_file,
                        "INFO",
                        "main",
                        if shown {
                            "已有 DNS Shield 界面在运行，已唤起它的窗口"
                        } else {
                            "已有 DNS Shield 界面在运行，本次启动退出"
                        },
                    );
                }
            }
            MutexState::Unknown => start_ui(data_dir, log_file, args),
        }
    }
    #[cfg(not(windows))]
    start_ui(data_dir, log_file, args);
}

fn start_ui(data_dir: std::path::PathBuf, log_file: String, args: Args) {
    // 确保独立后台核心在运行：未运行则拉起，并等待它写出可用的 runtime.json。
    let info = match client::ensure_daemon(&data_dir, args.simulate, args.port) {
        Ok(info) => info,
        Err(e) => {
            logging::log_line(&log_file, "ERROR", "main", &e);
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };
    logging::log_line(
        &log_file,
        "INFO",
        "main",
        &format!(
            "DNS Shield {} UI 已连接后台核心 pid={} port={}",
            VERSION, info.pid, info.port
        ),
    );
    let res = app::run_desktop(
        info,
        data_dir,
        log_file.clone(),
        !args.no_tray,
        args.autostart,
        args.simulate,
    );
    if let Err(e) = res {
        logging::log_line(
            &log_file,
            "ERROR",
            "window",
            &format!("桌面窗口启动失败：{}", e),
        );
        eprintln!(
            "桌面窗口启动失败：{}\n后台核心仍在运行；请检查 WebView2 运行时是否已安装。",
            e
        );
    }
}

fn run_daemon(data_dir: std::path::PathBuf, log_file: String, args: Args) {
    // 让自更新重启时知道要恢复成后台核心，而不是拉起 UI。
    std::env::set_var("DNSSHIELD_DAEMON_MODE", "1");
    std::env::set_var("DNSSHIELD_DATA_DIR", data_dir.to_string_lossy().as_ref());
    logging::log_line(
        &log_file,
        "INFO",
        "main",
        &format!(
            "DNS Shield {} 后台核心启动（simulate={}, serve={}）",
            VERSION, args.simulate, args.serve
        ),
    );
    let core = Core::new(data_dir.clone(), log_file.clone(), args.simulate);
    let core_for_quit = core.clone();
    let data_dir_for_quit = data_dir.clone();
    let on_quit: server::Callback = Box::new(move || {
        let core = core_for_quit.clone();
        let dir = data_dir_for_quit.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            if !core.shutdown_cleanup() {
                core.log("DNS 恢复未确认，已取消退出。请重试恢复。");
                return;
            }
            client::remove_runtime(&dir);
            std::process::exit(0);
        });
    });
    let preferred_port = args.port.or(if args.serve { Some(8765) } else { None });
    let handle = match server::start_on(core.clone(), on_quit, preferred_port) {
        Ok(h) => h,
        Err(e) => {
            logging::log_line(&log_file, "ERROR", "main", &e);
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };
    if args.serve {
        println!("DNS Shield {} 本地控制台已启动：{}", VERSION, handle.url);
    }
    let info = client::DaemonInfo {
        pid: std::process::id(),
        port: handle.port,
        token: handle.token.clone(),
        url: handle.url.clone(),
    };
    if let Err(e) = client::write_runtime(&data_dir, &info, core.simulated) {
        logging::log_line(&log_file, "ERROR", "main", &e);
        eprintln!("{}", e);
        std::process::exit(1);
    }
    logging::log_line(
        &log_file,
        "INFO",
        "server",
        &format!(
            "后台核心本地控制台已启动：http://127.0.0.1:{}/",
            handle.port
        ),
    );

    // 启动后后台检查 GitHub 最新版本；有新版本时前端会提示更新。
    let core_for_update = core.clone();
    update::start_auto_check(move || core_for_update.rules_proxy_endpoint());
    let core_rules = core.clone();
    rules::start_auto_update(move || core_rules.rules_proxy_endpoint());

    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
