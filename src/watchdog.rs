//! 独立看门狗：在 DNS Shield 进程异常退出（崩溃、被杀）后恢复系统 DNS。
//!
//! 设计目标：
//! - 本地 DNS 转发模式依赖系统 DNS 指向 127.0.0.1 / ::1；一旦主进程崩溃，系统会无法解析域名。
//!   看门狗进程只在主进程异常消失且状态文件仍显示本地转发启用时，恢复启用前的 DNS 快照。
//! - Windows 原生 DoH 模式在进程退出后系统仍可用加密 DNS，不把它的崩溃当成需要恢复明文的情况。
//! - 正常退出时主进程会先恢复 DNS 并清空状态，看门狗醒来后看到没有待处理状态会直接退出。
//! - 升级重启时状态里有 restarting=true：看门狗不会立即恢复明文，而是等待新进程接管；
//!   新进程迟迟没有出现才兜底恢复原始 DNS。

use crate::logging;
use crate::providers::{get_provider, Provider};
use crate::store::Store;
use crate::system_backend::{make_backend, SmhnrState};
use crate::util::now_iso;
use serde_json::json;
use std::path::Path;
use std::time::Duration;

pub fn notice_file(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("crash_recovery.json")
}

/// 读取并清除上次异常退出后的恢复提示（由主程序启动时调用）。
pub fn take_startup_notice(data_dir: &Path) -> Option<String> {
    let path = notice_file(data_dir);
    let text = std::fs::read_to_string(&path).ok()?;
    let _ = std::fs::remove_file(&path);
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v.get("message")
        .and_then(|m| m.as_str())
        .map(|s| s.to_string())
}

fn write_notice(data_dir: &Path, ok: bool, message: &str) {
    let v = json!({
        "time": now_iso(),
        "ok": ok,
        "message": message,
    });
    let _ = std::fs::write(notice_file(data_dir), v.to_string());
}

/// 确保当前主进程有一个看门狗在监控。重复调用是安全的（看门狗内部按父进程 PID 互斥）。
pub fn ensure_running(data_dir: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let pid = std::process::id();
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--watchdog")
            .arg(pid.to_string())
            .arg("--data-dir")
            .arg(data_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
        let _ = cmd.spawn();
    }
    #[cfg(not(windows))]
    let _ = data_dir;
}

#[cfg(windows)]
fn acquire_mutex(name: &str) -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        match CreateMutexW(None, true, PCWSTR(wide.as_ptr())) {
            Ok(handle) => {
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let _ = CloseHandle(handle);
                    None
                } else {
                    Some(handle)
                }
            }
            Err(_) => None,
        }
    }
}

#[cfg(windows)]
fn wait_process_exit(pid: u32) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
    };
    unsafe {
        if let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            let _ = WaitForSingleObject(handle, INFINITE);
            let _ = CloseHandle(handle);
        }
    }
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
    if pid == 0 {
        return false;
    }
    unsafe {
        match OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            Ok(handle) => {
                let _ = CloseHandle(handle);
                true
            }
            Err(_) => false,
        }
    }
}

#[cfg(not(windows))]
fn wait_process_exit(_pid: u32) {}

#[cfg(not(windows))]
fn process_alive(_pid: u32) -> bool {
    false
}

/// 读取 runtime.json，判断升级后的新进程是否已经启动。
fn new_instance_running(data_dir: &Path, old_pid: u32) -> bool {
    let runtime_path = crate::paths::runtime_file(data_dir);
    let Ok(text) = std::fs::read_to_string(&runtime_path) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let Some(pid) = v.get("pid").and_then(|p| p.as_u64()).map(|p| p as u32) else {
        return false;
    };
    pid != old_pid && process_alive(pid)
}

fn managed_servers_for(st: &crate::store::PersistentState) -> Vec<String> {
    let mut servers: Vec<String> = vec!["127.0.0.1".into(), "::1".into()];
    for pid in [
        st.managed_provider.as_deref(),
        st.active_provider.as_deref(),
    ] {
        if let Some(p) = pid.and_then(get_provider) {
            for s in p.all_servers() {
                if !servers.contains(&s.to_string()) {
                    servers.push(s.to_string());
                }
            }
        }
    }
    let _ = get_provider as fn(&str) -> Option<&'static Provider>;
    servers
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PostExitAction {
    /// 正常退出：主进程已清空状态，看门狗直接退出。
    CleanExit,
    /// Windows 原生 DoH：系统仍能独立使用加密 DNS，不自动回退明文。
    NativeDohNoFallback,
    /// 异常退出且本地 DNS 转发仍启用：恢复启用前保存的原始 DNS 快照。
    RestoreLocalDns,
}

/// 主进程退出后看门狗应执行的动作（独立纯函数，便于自动化测试）。
pub(crate) fn post_exit_action(st: &crate::store::PersistentState) -> PostExitAction {
    if !st.managed && st.snapshot.is_none() && st.local_proxy.is_none() {
        return PostExitAction::CleanExit;
    }
    let local_active = st
        .local_proxy
        .as_ref()
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !local_active {
        return PostExitAction::NativeDohNoFallback;
    }
    PostExitAction::RestoreLocalDns
}

fn restore_snapshot_for_watchdog(data_dir: &Path, log_file: &str) {
    let backend = make_backend(false);
    restore_snapshot_for_watchdog_with_backend(data_dir, log_file, backend.as_ref());
}

fn restore_snapshot_for_watchdog_with_backend(
    data_dir: &Path,
    log_file: &str,
    backend: &dyn crate::system_backend::SystemBackend,
) {
    let mut store = Store::load(data_dir);
    let st = store.state().clone();
    let wait_label = if st.captive_fallback_kind.as_deref() == Some("proxy") {
        "本地代理就绪"
    } else {
        "网络登录"
    };
    if st.captive_fallback {
        // 主进程在“等待网络登录 / 等待本地代理就绪”的回退状态下异常退出：
        // 系统 DNS 应继续保持自动获取（DHCP），并且保留本地转发配置，
        // 等用户重新打开 DNS Shield 后，在条件恢复时自动重新接管。
        match backend.reset_auto(st.snapshot.as_ref(), &st.touched_doh_servers) {
            Ok(r) if r.ok => {
                let mut store2 = Store::load(data_dir);
                {
                    let s = store2.state_mut();
                    s.restarting = false;
                    s.push_history(
                        "captive",
                        true,
                        &format!(
                            "异常退出期间保持自动 DNS（DHCP），等待{}后恢复本地 DNS 转发",
                            wait_label
                        ),
                    );
                }
                let _ = store2.save();
                let msg = format!(
                    "检测到上次 DNS Shield 异常退出时正在等待{}，已让网卡 DNS 保持自动获取（DHCP）。重新打开 DNS Shield 后，条件恢复时会自动重新启用本地 DNS 转发。",
                    wait_label
                );
                write_notice(data_dir, true, &msg);
                logging::log_line(log_file, "WARN", "watchdog", &msg);
                return;
            }
            Ok(r) => {
                let detail = r.error.unwrap_or_else(|| "原因不明".into());
                let msg = format!(
                    "检测到上次 DNS Shield 异常退出时正在等待{}，但确认自动获取（DHCP）失败（{}）。请打开 DNS Shield 或在 Windows 网络设置里把 DNS 改回自动获取。",
                    wait_label, detail
                );
                write_notice(data_dir, false, &msg);
                logging::log_line(log_file, "ERROR", "watchdog", &msg);
                return;
            }
            Err(e) => {
                let msg = format!(
                    "检测到上次 DNS Shield 异常退出时正在等待{}，但确认自动获取（DHCP）失败（{}）。请打开 DNS Shield 或在 Windows 网络设置里把 DNS 改回自动获取。",
                    wait_label, e
                );
                write_notice(data_dir, false, &msg);
                logging::log_line(log_file, "ERROR", "watchdog", &msg);
                return;
            }
        }
    }
    let snap = st.snapshot.clone();
    let mut servers = managed_servers_for(&st);
    if let Some(ip) = &st.managed_provider {
        if let Some(p) = get_provider(ip) {
            for s in p.all_servers() {
                if !servers.contains(&s.to_string()) {
                    servers.push(s.to_string());
                }
            }
        }
    }
    let (ok, detail) = match snap.as_ref() {
        Some(snapshot) => {
            let global_mode = snapshot
                .get("global_doh")
                .and_then(|v| v.as_str())
                .unwrap_or("enabled")
                .to_string();
            match backend.restore(snapshot, &servers, &global_mode) {
                Ok(r) if r.ok => {
                    let smhnr = snapshot
                        .get("smhnr")
                        .and_then(|v| {
                            Some(SmhnrState {
                                exists: v.get("exists").and_then(|x| x.as_bool()).unwrap_or(false),
                                value: v.get("value").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                            })
                        })
                        .unwrap_or(SmhnrState {
                            exists: false,
                            value: 0,
                        });
                    let _ = backend.write_smhnr(&smhnr);
                    (true, String::new())
                }
                Ok(r) => (false, r.error.unwrap_or_else(|| "原因不明".into())),
                Err(e) => (false, e),
            }
        }
        None => {
            // 没有快照时至少改回自动获取，避免系统 DNS 一直指向已经停止的 127.0.0.1。
            match backend.reset_auto(None, &st.touched_doh_servers) {
                Ok(r) if r.ok => (true, String::new()),
                Ok(r) => (false, r.error.unwrap_or_else(|| "原因不明".into())),
                Err(e) => (false, e),
            }
        }
    };
    if ok {
        let mut store2 = Store::load(data_dir);
        {
            let s = store2.state_mut();
            s.managed = false;
            s.managed_provider = None;
            s.active_provider = None;
            s.snapshot = None;
            s.applied_at = None;
            s.local_proxy = None;
            s.captive_fallback = false;
            s.captive_fallback_since = None;
            s.captive_fallback_reason = None;
            s.captive_fallback_kind = None;
            s.touched_doh_servers.clear();
            s.restarting = false;
            s.push_history(
                "restore",
                true,
                "异常退出后已由看门狗自动恢复系统原来的 DNS 设置",
            );
        }
        let _ = store2.save();
        let msg = "检测到上次 DNS Shield 异常退出，已自动恢复系统原来的 DNS 设置，避免系统 DNS 一直指向已停止的本地转发。";
        write_notice(data_dir, true, msg);
        logging::log_line(log_file, "WARN", "watchdog", msg);
    } else {
        let msg = format!(
            "检测到上次 DNS Shield 异常退出，但自动恢复系统 DNS 失败（{}）。请立即打开 DNS Shield 点「恢复自动 DNS」，或在 Windows 网络设置里把 DNS 改回自动获取。",
            detail
        );
        write_notice(data_dir, false, &msg);
        logging::log_line(log_file, "ERROR", "watchdog", &msg);
    }
}

#[cfg(test)]
pub(crate) fn automation_restore_with_backend(
    data_dir: &Path,
    log_file: &str,
    backend: &dyn crate::system_backend::SystemBackend,
) {
    restore_snapshot_for_watchdog_with_backend(data_dir, log_file, backend);
}

/// 看门狗主入口（由 main 在检测到 --watchdog 参数时调用）。
pub fn run_watchdog(parent_pid: u32, data_dir: std::path::PathBuf, log_file: String) {
    #[cfg(windows)]
    let _mutex = match acquire_mutex(&format!("Local\\DnsShield.Watchdog.{}", parent_pid)) {
        Some(h) => h,
        None => return,
    };

    logging::log_line(
        &log_file,
        "INFO",
        "watchdog",
        &format!("看门狗已启动，正在监控主进程 {}", parent_pid),
    );
    wait_process_exit(parent_pid);
    // 给主进程正常退出时的恢复流程留一点收尾时间。
    std::thread::sleep(Duration::from_millis(700));

    let mut store = Store::load(&data_dir);
    let restarting = store.state().restarting;
    if restarting {
        // 升级重启：等待新进程接管（最多 20 秒）；若新进程清除了 restarting 则说明已正常接管。
        for _ in 0..40 {
            if new_instance_running(&data_dir, parent_pid) {
                logging::log_line(
                    &log_file,
                    "INFO",
                    "watchdog",
                    "升级重启后的新进程已接管 DNS Shield，看门狗退出",
                );
                return;
            }
            store = Store::load(&data_dir);
            if !store.state().restarting {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        logging::log_line(
            &log_file,
            "WARN",
            "watchdog",
            "升级重启后 20 秒内没有检测到新进程接管，开始恢复系统原始 DNS",
        );
        let st = store.state().clone();
        if st.managed || st.snapshot.is_some() || st.local_proxy.is_some() {
            restore_snapshot_for_watchdog(&data_dir, &log_file);
        }
        return;
    }

    let st = store.state().clone();
    match post_exit_action(&st) {
        PostExitAction::CleanExit => {
            // 正常退出时状态已经被主进程清空，看门狗什么都不做。
            return;
        }
        PostExitAction::NativeDohNoFallback => {
            // Windows 原生 DoH 模式：主进程崩溃后系统仍在用加密 DNS，不应自动恢复成明文 DNS。
            logging::log_line(
                &log_file,
                "INFO",
                "watchdog",
                "主进程已退出；当前是系统级 DoH 模式，系统 DNS 仍可独立工作，不做明文回退",
            );
            return;
        }
        PostExitAction::RestoreLocalDns => {
            logging::log_line(
                &log_file,
                "WARN",
                "watchdog",
                "检测到主进程异常退出时本地 DNS 转发仍处于启用状态，开始恢复系统原始 DNS",
            );
            restore_snapshot_for_watchdog(&data_dir, &log_file);
        }
    }
}
