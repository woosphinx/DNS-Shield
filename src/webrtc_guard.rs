//! 浏览器 WebRTC 防泄露：通过 Chromium 系浏览器的企业策略禁止非代理 UDP。
//!
//! 只影响 Chrome、Edge、Brave；不会拦截其他程序的 UDP，也不改变系统网络路由。
//! 打开时备份原有策略值，关闭时恢复；备份文件放在数据目录，便于异常退出后继续恢复。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const BACKUP_FILE: &str = "webrtc_guard_backup.json";

struct Target {
    browser: &'static str,
    key: &'static str,
    value_name: &'static str,
    value_data: &'static str,
}

const TARGETS: &[Target] = &[
    Target {
        browser: "Chrome",
        key: r"SOFTWARE\Policies\Google\Chrome",
        value_name: "WebRtcIPHandling",
        value_data: "disable_non_proxied_udp",
    },
    Target {
        browser: "Edge",
        key: r"SOFTWARE\Policies\Microsoft\Edge",
        value_name: "WebRtcLocalhostIpHandling",
        // Edge 注册表策略使用的是底层值名，必须和 Chrome 一样用 snake_case；
        // 写成界面上的 DisableNonProxiedUdp 会被 Edge 当成无效值忽略。
        value_data: "disable_non_proxied_udp",
    },
    Target {
        browser: "Brave",
        key: r"SOFTWARE\Policies\BraveSoftware\Brave",
        value_name: "WebRtcIPHandling",
        value_data: "disable_non_proxied_udp",
    },
];

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BackupEntry {
    browser: String,
    key: String,
    value_name: String,
    existed: bool,
    value: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct Backup {
    entries: Vec<BackupEntry>,
    /// DNS Shield 创建的 Windows 防火墙规则名，关闭时按这个列表清理。
    #[serde(default)]
    firewall_rules: Vec<String>,
}

const RULE_PREFIX: &str = "DNS Shield WebRTC Guard";
/// 常见 STUN / TURN 端口。UDP 整体封禁后，再封住这些 TCP 端口，避免浏览器改走 TCP STUN 仍把公网 IP 带出去。
const STUN_TCP_PORTS: &str = "3478-3479,5349,19302-19305";

/// 找到已安装的 Chromium 系浏览器主程序，返回（浏览器名，路径）。
fn installed_browsers() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let pf86 =
        std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let candidates = [
        (
            "Chrome",
            format!(r"{pf}\Google\Chrome\Application\chrome.exe"),
        ),
        (
            "Chrome",
            format!(r"{pf86}\Google\Chrome\Application\chrome.exe"),
        ),
        (
            "Chrome",
            format!(r"{local}\Google\Chrome\Application\chrome.exe"),
        ),
        (
            "Edge",
            format!(r"{pf86}\Microsoft\Edge\Application\msedge.exe"),
        ),
        (
            "Edge",
            format!(r"{pf}\Microsoft\Edge\Application\msedge.exe"),
        ),
        (
            "Brave",
            format!(r"{pf}\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ),
        (
            "Brave",
            format!(r"{pf86}\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ),
    ];
    for (browser, path) in candidates {
        if !out.iter().any(|(_, p)| p.eq_ignore_ascii_case(&path)) && Path::new(&path).exists() {
            out.push((browser.to_string(), path));
        }
    }
    out
}

fn firewall_rule_names() -> Vec<String> {
    let mut names = Vec::new();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for (browser, _) in installed_browsers() {
        let n = counts.entry(browser.clone()).or_insert(0);
        *n += 1;
        let suffix = if *n == 1 {
            browser.clone()
        } else {
            format!("{} {}", browser, *n)
        };
        names.push(format!("{} - {} - UDP", RULE_PREFIX, suffix));
        names.push(format!("{} - {} - STUN TCP", RULE_PREFIX, suffix));
    }
    names
}

pub fn public_json(enabled: bool) -> Value {
    json!({
        "supported": cfg!(windows),
        "enabled": enabled,
        "browsers": ["Chrome", "Edge", "Brave"],
        "detail": if enabled {
            "已开启，重启 Chrome、Edge 或 Brave 后生效"
        } else {
            ""
        },
    })
}

fn backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join(BACKUP_FILE)
}

#[cfg(windows)]
fn run_reg(args: &[&str]) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("reg.exe");
    cmd.args(args);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.output()
        .map_err(|e| format!("无法调用系统注册表工具：{}", e))
}

/// 解析 `reg query` 的输出，返回字符串值；找不到值返回 None。
fn parse_query_value(stdout: &str, value_name: &str) -> Option<String> {
    let wanted = value_name.to_ascii_lowercase();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let name = match parts.next() {
            Some(v) => v,
            None => continue,
        };
        if name.to_ascii_lowercase() != wanted {
            continue;
        }
        let kind = match parts.next() {
            Some(v) => v,
            None => continue,
        };
        if !kind.to_ascii_uppercase().starts_with("REG_") {
            continue;
        }
        let rest = trimmed[name.len()..].trim_start();
        let rest = rest[kind.len()..].trim_start();
        return Some(rest.to_string());
    }
    None
}

#[cfg(windows)]
fn read_value(target: &Target) -> Option<String> {
    let key = format!("HKLM\\{}", target.key);
    let out = run_reg(&["query", &key, "/v", target.value_name, "/reg:64"]).ok()?;
    if !out.status.success() {
        return None;
    }
    parse_query_value(&String::from_utf8_lossy(&out.stdout), target.value_name)
}

#[cfg(not(windows))]
fn read_value(_target: &Target) -> Option<String> {
    None
}

#[cfg(windows)]
fn write_value(key: &str, value_name: &str, value_data: &str) -> Result<(), String> {
    let full_key = format!("HKLM\\{}", key);
    let out = run_reg(&[
        "add", &full_key, "/v", value_name, "/t", "REG_SZ", "/d", value_data, "/f", "/reg:64",
    ])?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if msg.is_empty() {
            Err("写入浏览器策略失败，请用管理员身份运行 DNS Shield 再试".into())
        } else {
            Err(format!("写入浏览器策略失败：{}", msg))
        }
    }
}

#[cfg(not(windows))]
fn write_value(_key: &str, _value_name: &str, _value_data: &str) -> Result<(), String> {
    Err("浏览器 WebRTC 防泄露只支持 Windows".into())
}

#[cfg(windows)]
fn delete_value(key: &str, value_name: &str) -> Result<(), String> {
    let full_key = format!("HKLM\\{}", key);
    let out = run_reg(&["delete", &full_key, "/v", value_name, "/f", "/reg:64"])?;
    if out.status.success() {
        Ok(())
    } else {
        // 值本来就不存在时删除会返回非 0，再查一次确认。
        let still_exists = run_reg(&["query", &full_key, "/v", value_name, "/reg:64"])
            .map(|o| o.status.success())
            .unwrap_or(false);
        if still_exists {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(format!("恢复浏览器策略失败：{}", msg))
        } else {
            Ok(())
        }
    }
}

#[cfg(not(windows))]
fn delete_value(_key: &str, _value_name: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn run_netsh(args: &[&str]) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("netsh.exe");
    cmd.args(args);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.output()
        .map_err(|e| format!("无法调用 Windows 防火墙工具：{}", e))
}

#[cfg(windows)]
fn firewall_rule_exists(name: &str) -> bool {
    run_netsh(&[
        "advfirewall",
        "firewall",
        "show",
        "rule",
        &format!("name={}", name),
    ])
    .map(|o| o.status.success())
    .unwrap_or(false)
}

#[cfg(windows)]
fn delete_firewall_rule(name: &str) -> Result<(), String> {
    let out = run_netsh(&[
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &format!("name={}", name),
    ])?;
    if out.status.success() {
        return Ok(());
    }
    if !firewall_rule_exists(name) {
        return Ok(());
    }
    let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(if msg.is_empty() {
        "删除 WebRTC 防泄露防火墙规则失败".into()
    } else {
        format!("删除 WebRTC 防泄露防火墙规则失败：{}", msg)
    })
}

#[cfg(windows)]
fn add_firewall_rule(
    name: &str,
    program: &str,
    protocol: &str,
    remote_port: Option<&str>,
) -> Result<(), String> {
    let name_arg = format!("name={}", name);
    let program_arg = format!("program={}", program);
    let protocol_arg = format!("protocol={}", protocol);
    let mut args: Vec<&str> = vec![
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &name_arg,
        "dir=out",
        "action=block",
        "enable=yes",
        "profile=any",
        &program_arg,
        &protocol_arg,
    ];
    let port_arg;
    if let Some(port) = remote_port {
        port_arg = format!("remoteport={}", port);
        args.push(&port_arg);
    }
    let out = run_netsh(&args)?;
    if out.status.success() {
        return Ok(());
    }
    let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(if msg.is_empty() {
        "写入 WebRTC 防泄露防火墙规则失败，请用管理员身份运行 DNS Shield 再试".into()
    } else {
        format!("写入 WebRTC 防泄露防火墙规则失败：{}", msg)
    })
}

#[cfg(not(windows))]
fn firewall_rule_exists(_name: &str) -> bool {
    false
}

#[cfg(not(windows))]
fn delete_firewall_rule(_name: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(not(windows))]
fn add_firewall_rule(
    _name: &str,
    _program: &str,
    _protocol: &str,
    _remote_port: Option<&str>,
) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn enable_firewall_rules() -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for (browser, program) in installed_browsers() {
        let n = counts.entry(browser.clone()).or_insert(0);
        *n += 1;
        let suffix = if *n == 1 {
            browser.clone()
        } else {
            format!("{} {}", browser, *n)
        };
        let udp_name = format!("{} - {} - UDP", RULE_PREFIX, suffix);
        let tcp_name = format!("{} - {} - STUN TCP", RULE_PREFIX, suffix);
        // 先清掉同名旧规则，确保浏览器升级或路径变化后规则仍然正确。
        let _ = delete_firewall_rule(&udp_name);
        let _ = delete_firewall_rule(&tcp_name);
        if let Err(e) = add_firewall_rule(&udp_name, &program, "udp", None) {
            let _ = delete_firewall_rule(&udp_name);
            let _ = delete_firewall_rule(&tcp_name);
            return Err(e);
        }
        names.push(udp_name);
        if let Err(e) = add_firewall_rule(&tcp_name, &program, "tcp", Some(STUN_TCP_PORTS)) {
            for n in &names {
                let _ = delete_firewall_rule(n);
            }
            return Err(e);
        }
        names.push(tcp_name);
    }
    Ok(names)
}

#[cfg(not(windows))]
fn enable_firewall_rules() -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

fn disable_firewall_rules(recorded: &[String]) -> Result<(), String> {
    let mut names = recorded.to_vec();
    for name in firewall_rule_names() {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let mut errors = Vec::new();
    for name in names {
        if let Err(e) = delete_firewall_rule(&name) {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

fn save_backup(data_dir: &Path, backup: &Backup) -> Result<(), String> {
    let _ = std::fs::create_dir_all(data_dir);
    let path = backup_path(data_dir);
    let text = serde_json::to_string_pretty(backup).map_err(|e| e.to_string())?;
    let tmp = data_dir.join(format!("{}.tmp-{}", BACKUP_FILE, std::process::id()));
    std::fs::write(&tmp, text.as_bytes()).map_err(|e| format!("保存备份失败：{}", e))?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("保存备份失败：{}", e)
    })
}

fn load_backup(data_dir: &Path) -> Option<Backup> {
    let text = std::fs::read_to_string(backup_path(data_dir)).ok()?;
    serde_json::from_str::<Backup>(&text).ok()
}

fn build_backup() -> Backup {
    Backup {
        entries: TARGETS
            .iter()
            .map(|t| {
                let current = read_value(t);
                BackupEntry {
                    browser: t.browser.to_string(),
                    key: t.key.to_string(),
                    value_name: t.value_name.to_string(),
                    existed: current.is_some(),
                    value: current,
                }
            })
            .collect(),
        firewall_rules: Vec::new(),
    }
}

fn restore_entries(entries: &[BackupEntry]) -> Result<(), String> {
    let mut errors = Vec::new();
    for entry in entries {
        let result = if entry.existed {
            write_value(
                &entry.key,
                &entry.value_name,
                entry.value.as_deref().unwrap_or(""),
            )
        } else {
            delete_value(&entry.key, &entry.value_name)
        };
        if let Err(e) = result {
            errors.push(format!("{}：{}", entry.browser, e));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

fn enable(data_dir: &Path) -> Result<(), String> {
    let mut backup = match load_backup(data_dir) {
        Some(b) => b,
        None => {
            let b = build_backup();
            save_backup(data_dir, &b)?;
            b
        }
    };
    let rules = match enable_firewall_rules() {
        Ok(r) => r,
        Err(e) => {
            let _ = restore_entries(&backup.entries);
            let _ = disable_firewall_rules(&backup.firewall_rules);
            let _ = std::fs::remove_file(backup_path(data_dir));
            return Err(e);
        }
    };
    for target in TARGETS {
        if let Err(e) = write_value(target.key, target.value_name, target.value_data) {
            let _ = restore_entries(&backup.entries);
            let _ = disable_firewall_rules(&rules);
            let _ = std::fs::remove_file(backup_path(data_dir));
            return Err(format!("{}：{}", target.browser, e));
        }
    }
    backup.firewall_rules = rules;
    // 保存一份新规则名，关闭时即使浏览器路径变化也能清干净。
    save_backup(data_dir, &backup)?;
    Ok(())
}

fn disable(data_dir: &Path) -> Result<(), String> {
    if let Some(backup) = load_backup(data_dir) {
        let policy_result = restore_entries(&backup.entries);
        let firewall_result = disable_firewall_rules(&backup.firewall_rules);
        if policy_result.is_ok() && firewall_result.is_ok() {
            let _ = std::fs::remove_file(backup_path(data_dir));
            return Ok(());
        }
        let mut errs = Vec::new();
        if let Err(e) = policy_result {
            errs.push(e);
        }
        if let Err(e) = firewall_result {
            errs.push(e);
        }
        return Err(errs.join("；"));
    }
    // 没有备份文件时，只删除当前值确实是 DNS Shield 写入的策略，避免误删别人设置的企业策略。
    let mut errors = Vec::new();
    for target in TARGETS {
        if read_value(target).as_deref() == Some(target.value_data) {
            if let Err(e) = delete_value(target.key, target.value_name) {
                errors.push(format!("{}：{}", target.browser, e));
            }
        }
    }
    if let Err(e) = disable_firewall_rules(&[]) {
        errors.push(e);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

/// 打开或关闭浏览器 WebRTC 防泄露策略。
pub fn set_enabled(enabled: bool, data_dir: &Path) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("浏览器 WebRTC 防泄露只支持 Windows".into());
    }
    if enabled {
        enable(data_dir)
    } else {
        disable(data_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reg_query_values() {
        let out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\r\n    WebRtcIPHandling    REG_SZ    default\r\n";
        assert_eq!(
            parse_query_value(out, "WebRtcIPHandling").as_deref(),
            Some("default")
        );
        assert_eq!(parse_query_value(out, "Other"), None);
        assert_eq!(
            parse_query_value(
                "    WebRtcIPHandling    REG_SZ    disable_non_proxied_udp\r\n",
                "webrtciphandling"
            )
            .as_deref(),
            Some("disable_non_proxied_udp")
        );
    }

    #[test]
    fn target_policies_match_browser_requirements() {
        let chrome = TARGETS.iter().find(|t| t.browser == "Chrome").unwrap();
        assert_eq!(chrome.value_name, "WebRtcIPHandling");
        assert_eq!(chrome.value_data, "disable_non_proxied_udp");
        let edge = TARGETS.iter().find(|t| t.browser == "Edge").unwrap();
        assert_eq!(edge.value_name, "WebRtcLocalhostIpHandling");
        assert_eq!(edge.value_data, "disable_non_proxied_udp");
        let brave = TARGETS.iter().find(|t| t.browser == "Brave").unwrap();
        assert_eq!(brave.value_name, "WebRtcIPHandling");
    }
}
