//! Windows 系统 DNS（DoH）配置后端与内存模拟后端。
//!
//! 真实后端通过系统自带的 Windows PowerShell 调用 DnsClient 模块与 netsh：
//! - Get/Set-DnsClientDohServerAddress：注册 DoH 模板，AutoUpgrade=True、AllowFallbackToUdp=False
//! - Set-DnsClientServerAddress（按 IPv4/IPv6 实例）：把活动网卡的 DNS 指向所选服务商
//! - netsh dns set global doh=auto：要求已知 DoH 服务器只使用 DoH（强制模式）
//! - 注册表策略 DisableSmartNameResolution：关闭智能多宿主名称解析（SMHNR），减少多网卡泄漏
//! - 恢复时按应用前保存的快照还原，并还原全局 DoH 策略与 SMHNR 策略
//!
//! 另外提供一个内存模拟后端，用于界面预览、自动化测试与截图（仅在设置环境变量或 --simulate 后启用）。
#![allow(dead_code)]

use crate::probe;
use crate::providers::Provider;
use crate::ps_scripts;
use crate::util::now_iso;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Windows 11 最低 build（21H2）。实际是否可用还会在运行时探测 PowerShell 里有没有
/// Add-DnsClientDohServerAddress 命令，因为早期 21H2 补丁状态不同可能缺这个命令。
pub const MIN_BUILD: u32 = 22000;
pub const SMHNR_KEY: &str = "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient";
pub const SMHNR_VALUE: &str = "DisableSmartNameResolution";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SmhnrState {
    pub exists: bool,
    pub value: u32,
}

impl SmhnrState {
    pub fn to_json(&self) -> Value {
        json!({ "exists": self.exists, "value": self.value })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DohEntry {
    pub server: String,
    pub template: String,
    pub allow_fallback: bool,
    pub auto_upgrade: bool,
}

impl DohEntry {
    pub fn to_json(&self) -> Value {
        json!({
            "server": self.server,
            "template": self.template,
            "allow_fallback": self.allow_fallback,
            "auto_upgrade": self.auto_upgrade,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Adapter {
    pub index: i32,
    pub name: String,
    pub description: String,
    pub media: String,
    /// 网卡当前 IPv4 DNS 服务器
    pub ipv4: Vec<String>,
    /// 网卡当前 IPv6 DNS 服务器
    pub ipv6: Vec<String>,
    /// 网卡自身的 IP 地址
    pub ips: Vec<String>,
    pub gateway: String,
    /// IPv6 默认路由（::/0）的下一跳
    pub gateway_v6: String,
    pub has_v4: bool,
    pub has_v6: bool,
    /// 该活动网卡是否存在 IPv6 默认路由（::/0）
    pub has_v6_route: bool,
    pub source_v4: String,
    pub source_v6: String,
    pub dhcp_v4: Vec<String>,
    pub dhcp_v6: Vec<String>,
    /// 网卡类型：physical / vpn / virtual / system
    pub kind: String,
    /// 网卡用途：wifi / ethernet / tun / vpn / hyperv / wsl / vm / bluetooth / pseudo / virtual / unknown
    pub role: String,
    /// 是否允许 DNS Shield 自动修改这张网卡的 DNS（仅物理 Wi-Fi / 以太网为 true）
    pub manageable: bool,
    pub virtual_adapter: bool,
}

impl Adapter {
    pub fn has_v6_ip(&self) -> bool {
        self.ips.iter().any(|ip| ip.contains(':'))
    }

    pub fn public_json(&self) -> Value {
        json!({
            "index": self.index,
            "name": self.name,
            "description": self.description,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "ips": self.ips,
            "gateway": self.gateway,
            "gateway_v6": self.gateway_v6,
            "has_v4": self.has_v4,
            "has_v6": self.has_v6,
            "has_v6_ip": self.has_v6_ip(),
            "has_v6_route": self.has_v6_route,
            "kind": self.kind,
            "role": self.role,
            "manageable": self.manageable,
            "virtual": self.virtual_adapter,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveSystem {
    pub adapters: Vec<Adapter>,
    pub doh_entries: Vec<DohEntry>,
    pub doh_mode: String,
    pub smhnr: SmhnrState,
}

impl LiveSystem {
    pub fn empty() -> Self {
        Self {
            adapters: Vec::new(),
            doh_entries: Vec::new(),
            doh_mode: "unknown".into(),
            smhnr: SmhnrState::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Capabilities {
    pub platform: String,
    pub build: u32,
    pub supported: bool,
    pub is_admin: bool,
    pub simulation: bool,
    pub windows_label: String,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ApplyResult {
    pub ok: bool,
    pub error: Option<String>,
    pub adapters: Vec<Value>,
    pub warnings: Vec<String>,
    pub doh_registered: Vec<String>,
    pub global_mode: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RestoreResult {
    pub ok: bool,
    pub error: Option<String>,
    pub adapters: Vec<Value>,
    pub warnings: Vec<String>,
    pub doh_restored: Vec<String>,
    pub doh_removed: Vec<String>,
}

pub trait SystemBackend: Send + Sync {
    fn simulated(&self) -> bool;
    fn capabilities(&self) -> Capabilities;
    fn read_system(&self) -> Result<LiveSystem, String>;
    fn apply_provider(&self, provider: &Provider, strict: bool) -> Result<ApplyResult, String>;
    /// ipv6_ready 为 false 时绝不把系统 IPv6 DNS 指向 ::1。
    fn apply_local_dns(&self, ipv6_ready: bool) -> Result<ApplyResult, String>;
    fn restore(
        &self,
        snapshot: &Value,
        managed_servers: &[String],
        global_mode: &str,
    ) -> Result<RestoreResult, String>;
    fn reset_auto(
        &self,
        snapshot: Option<&Value>,
        touched_doh: &[String],
    ) -> Result<RestoreResult, String>;
    fn write_smhnr(&self, state: &SmhnrState) -> Result<(), String>;
    fn simulate_speed_test(&self, _providers: &[&'static Provider]) -> Option<Map<String, Value>> {
        None
    }
}

// ------------------------------------------------------------------ 系统工具

pub fn is_admin() -> bool {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn windows_build() -> u32 {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
    {
        if let Ok(s) = key.get_value::<String, _>("CurrentBuildNumber") {
            if let Ok(n) = s.trim().parse::<u32>() {
                return n;
            }
        }
        if let Ok(n) = key.get_value::<u32, _>("CurrentBuildNumber") {
            return n;
        }
    }
    0
}

/// 读取 DisableSmartNameResolution 策略的当前值（不存在时 exists=False）。
pub fn read_smhnr_state() -> SmhnrState {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(SMHNR_KEY, KEY_READ) {
        Ok(key) => match key.get_value::<u32, _>(SMHNR_VALUE) {
            Ok(v) => SmhnrState {
                exists: true,
                value: v,
            },
            Err(_) => SmhnrState {
                exists: false,
                value: 0,
            },
        },
        Err(_) => SmhnrState {
            exists: false,
            value: 0,
        },
    }
}

/// 写入或还原 DisableSmartNameResolution 策略（不存在则删除该值）。
pub fn write_smhnr_state(state: &SmhnrState) -> Result<(), String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE};
    use winreg::RegKey;
    let result = (|| -> Result<(), String> {
        if state.exists {
            let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .create_subkey(SMHNR_KEY)
                .map_err(|e| format!("打开注册表策略键失败：{}", e))?;
            key.set_value(SMHNR_VALUE, &(state.value as u32))
                .map_err(|e| format!("写入注册表值失败：{}", e))?;
        } else {
            if let Ok(key) =
                RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(SMHNR_KEY, KEY_SET_VALUE)
            {
                let _ = key.delete_value(SMHNR_VALUE);
            }
        }
        Ok(())
    })();
    result
}

pub fn normalize_global_mode(mode: Option<&str>) -> String {
    let text = mode.unwrap_or("").trim().to_lowercase();
    if text == "auto" {
        "auto".into()
    } else if matches!(text.as_str(), "disabled" | "no" | "off" | "false") {
        "disabled".into()
    } else if text == "unknown" || text.is_empty() {
        if text == "unknown" {
            "unknown".into()
        } else {
            "enabled".into()
        }
    } else {
        "enabled".into()
    }
}

/// 解析 `netsh dns show global` 的输出（只需其中的 ASCII 关键字，兼容中英文系统）。
pub fn parse_global_doh_text(text: &str) -> String {
    for line in text.lines() {
        let lower = line.to_lowercase();
        let Some(pos) = lower.find("doh") else {
            continue;
        };
        let rest = &lower[pos + 3..];
        // 冒号可能是 ASCII ':'（1 字节）或全角 '：'（3 字节），必须按字符边界切分
        let Some(colon) = rest.find(|c: char| c == ':' || c == '：') else {
            continue;
        };
        let after = &rest[colon..];
        let sep_len = if after.starts_with('：') {
            '：'.len_utf8()
        } else {
            1
        };
        let value_part = after[sep_len..].trim();
        let word: String = value_part
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if word.is_empty() {
            continue;
        }
        // 仅接受明确的 auto / enabled / disabled / yes / no / on / off 关键字
        if word.starts_with("auto")
            || word.starts_with("enable")
            || word.starts_with("disable")
            || word == "yes"
            || word == "no"
            || word == "on"
            || word == "off"
        {
            return normalize_global_mode(Some(&word));
        }
    }
    "unknown".into()
}

/// 读取注册表 `EnableAutoDoh`：0=禁用，1=允许 DoH，2=强制 DoH（等价于 netsh doh=auto）。
/// 部分 Windows 版本的 `netsh dns show global` 在 auto 模式下也只显示 enabled，用它做补充判定。
fn read_enable_auto_doh() -> Option<u32> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
            KEY_READ,
        )
        .ok()?;
    key.get_value::<u32, _>("EnableAutoDoh").ok()
}

pub(crate) fn powershell_path() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let candidate = format!(
        "{}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        root
    );
    if std::path::Path::new(&candidate).exists() {
        candidate
    } else {
        "powershell.exe".into()
    }
}

pub(crate) fn base64_utf16le(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    crate::util::b64_standard(&bytes)
}

/// 通过 -EncodedCommand 运行 PowerShell 脚本并返回 UTF-8 文本输出。
/// 把 PowerShell 脚本写成带 BOM 的 UTF-8 临时文件，通过 `-File` 执行。
/// 不把脚本编码进命令行：Windows CreateProcess 命令行上限约 32K 字符，
/// reset_auto 等脚本包含完整 DoH 快照和签名后会超过上限，导致“文件名或扩展名太长 (os error 206)”。
fn write_temp_ps1(script: &str) -> Result<std::path::PathBuf, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "dnsshield-ps-{}-{}-{}.ps1",
        std::process::id(),
        stamp,
        seq
    ));
    let mut bytes = Vec::with_capacity(script.len() + 3);
    bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    bytes.extend_from_slice(script.as_bytes());
    std::fs::write(&path, bytes)
        .map_err(|e| format!("无法写入临时 PowerShell 脚本：{}", e))?;
    Ok(path)
}

pub fn run_powershell(script: &str, timeout_secs: f64) -> Result<String, String> {
    let path = write_temp_ps1(script)?;
    let mut cmd = Command::new(powershell_path());
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-OutputFormat",
        "Text",
        "-File",
    ]);
    cmd.arg(&path);
    let res = run_command_with_timeout(cmd, timeout_secs, "系统命令执行超时");
    let _ = std::fs::remove_file(&path);
    res
}

/// 和 run_powershell 一样，额外通过环境变量把参数传给脚本（避免在命令行里拼接路径）。
pub fn run_powershell_with_env(
    script: &str,
    envs: &[(&str, String)],
    timeout_secs: f64,
) -> Result<String, String> {
    let path = write_temp_ps1(script)?;
    let mut cmd = Command::new(powershell_path());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-OutputFormat",
        "Text",
        "-File",
    ]);
    cmd.arg(&path);
    let res = run_command_with_timeout(cmd, timeout_secs, "系统命令执行超时");
    let _ = std::fs::remove_file(&path);
    res
}

/// 运行时探测：系统是否真的带有设置 DoH 的 PowerShell 命令。
/// 结果缓存，整个进程只探测一次（PowerShell 启动要几百毫秒）。
pub fn has_doh_cmdlet() -> bool {
    static CACHE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHE.get_or_init(|| {
        let script = "if (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue) { 'yes' } else { 'no' }";
        match run_powershell(script, 15.0) {
            Ok(out) => out.to_lowercase().contains("yes"),
            Err(_) => false,
        }
    })
}

fn run_command_with_timeout(
    mut cmd: Command,
    timeout_secs: f64,
    timeout_msg: &str,
) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("无法启动 PowerShell：{}", e))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    // 用通道收输出并加等待上限：超时杀掉子进程后，如果管道仍被继承该句柄的
    // 子进程占用，直接 join 读线程会永久卡住，进而把整个调用方（包括状态接口）拖死。
    let (out_tx, out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (err_tx, err_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe.take() {
            let _ = s.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe.take() {
            let _ = s.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });
    let start = Instant::now();
    let limit = Duration::from_secs_f64(timeout_secs.max(1.0));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() > limit {
                    let _ = child.kill();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => break None,
        }
    };
    let stdout = out_rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default();
    let stderr = err_rx
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default();
    let Some(status) = status else {
        return Err(timeout_msg.to_string());
    };
    let out_text = String::from_utf8_lossy(&stdout).trim().to_string();
    if !status.success() {
        let err_text = String::from_utf8_lossy(&stderr);
        if out_text.is_empty() {
            return Err(format!(
                "PowerShell 退出码 {}：{}",
                status.code().unwrap_or(-1),
                err_text.trim()
            ));
        }
        return Err(format!(
            "PowerShell 退出码 {}：{}",
            status.code().unwrap_or(-1),
            if err_text.trim().is_empty() {
                out_text.as_str()
            } else {
                err_text.trim()
            }
        ));
    }
    Ok(out_text)
}

/// 从 PowerShell 输出中提取 JSON 对象。
pub fn parse_ps_json(text: &str) -> Result<Value, String> {
    let trimmed = text.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("系统命令没有返回任何数据".into());
    }
    let start = trimmed.find('{').ok_or_else(|| {
        format!(
            "系统返回数据格式异常：{}",
            trimmed.chars().take(160).collect::<String>()
        )
    })?;
    let end = trimmed
        .rfind('}')
        .ok_or_else(|| "系统返回数据格式异常：缺少 JSON 结尾".to_string())?;
    if end < start {
        return Err("系统返回数据格式异常".into());
    }
    let json_text = &trimmed[start..=end];
    let data: Value =
        serde_json::from_str(json_text).map_err(|e| format!("解析系统返回数据失败：{}", e))?;
    if !data.is_object() {
        return Err("系统返回数据结构异常".into());
    }
    Ok(data)
}

/// 生成安全的单行 JSON 载荷，避免破坏 PowerShell 的 here-string。
fn payload_json(payload: &Value) -> Result<String, String> {
    let text = serde_json::to_string(payload).map_err(|e| e.to_string())?;
    if text.contains("\n") || text.contains("\r") {
        return Err("内部参数包含非法字符".into());
    }
    Ok(text)
}

fn as_list(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(other) => vec![other.clone()],
    }
}

fn get_any<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            return Some(v);
        }
    }
    let lowered: HashMap<String, &Value> = obj.iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
    for k in keys {
        if let Some(v) = lowered.get(&k.to_lowercase()) {
            return Some(*v);
        }
    }
    None
}

fn value_to_string(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn dedupe_strings(values: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for v in values {
        let t = v.trim().to_string();
        if !t.is_empty() && seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

fn list_of_strings(v: Option<&Value>) -> Vec<String> {
    as_list(v)
        .into_iter()
        .map(|item| match item {
            Value::String(s) => s,
            other => value_to_string(Some(&other)),
        })
        .collect()
}

fn infer_adapter_meta(
    name: &str,
    description: &str,
    media: &str,
    raw_kind: &str,
    raw_role: &str,
    raw_manageable: Option<bool>,
) -> (String, String, bool) {
    let k = raw_kind.trim().to_lowercase();
    let r = raw_role.trim().to_lowercase();
    if !k.is_empty() && !r.is_empty() {
        if let Some(m) = raw_manageable {
            // 即使脚本给了标记，也强制只有 physical 的 wifi/ethernet 才可管理。
            let allowed = m && k == "physical" && (r == "wifi" || r == "ethernet");
            return (k, r, allowed);
        }
    }
    let text = format!("{} {}", name, description).to_lowercase();
    if text.contains("loopback")
        || text.contains("teredo")
        || text.contains("isatap")
        || text.contains("ip-https")
        || text.contains("pseudo")
        || text.contains("wan miniport")
    {
        return ("system".into(), "pseudo".into(), false);
    }
    let vpn_or_tun = [
        "clash",
        "mihomo",
        "sing-box",
        "singbox",
        "wintun",
        "wireguard",
        "meta tunnel",
        "utun",
        "openvpn",
        "ovpn",
        "tap-windows",
        "tap adapter",
        "tailscale",
        "zerotier",
        "anyconnect",
        "globalprotect",
        "fortinet",
        "fortissl",
        "sangfor",
        "easyconnect",
        "pulse secure",
        "softether",
        "neorouter",
        "radmin",
    ];
    if vpn_or_tun.iter().any(|w| text.contains(w))
        || text
            .split(|c: char| !c.is_alphanumeric())
            .any(|w| w == "vpn")
    {
        let tun = [
            "clash",
            "mihomo",
            "sing-box",
            "singbox",
            "wintun",
            "meta tunnel",
            "utun",
        ]
        .iter()
        .any(|w| text.contains(w));
        return (
            "vpn".into(),
            if tun { "tun".into() } else { "vpn".into() },
            false,
        );
    }
    if text.contains("bluetooth") {
        return ("virtual".into(), "bluetooth".into(), false);
    }
    if [
        "hyper-v",
        "vethernet",
        "wsl",
        "docker",
        "vmware",
        "vmnet",
        "virtualbox",
        "vbox",
        "qemu",
        "virbr",
    ]
    .iter()
    .any(|w| text.contains(w))
    {
        let role = if text.contains("wsl") {
            "wsl"
        } else if text.contains("hyper-v") || text.contains("vethernet") {
            "hyperv"
        } else {
            "vm"
        };
        return ("virtual".into(), role.into(), false);
    }
    let m = media.to_lowercase();
    if m.contains("802.11")
        || m.contains("wireless")
        || text.contains("wi-fi")
        || text.contains("wlan")
    {
        return ("physical".into(), "wifi".into(), true);
    }
    if m.contains("802.3") || m.contains("ethernet") {
        return ("physical".into(), "ethernet".into(), true);
    }
    ("virtual".into(), "unknown".into(), false)
}

/// 把 PowerShell 返回的原始快照转换成内部统一结构（大小写不敏感字段名）。
pub fn normalize_raw_snapshot(data: &Value) -> LiveSystem {
    let Some(obj) = data.as_object() else {
        return LiveSystem::empty();
    };
    let mut adapters = Vec::new();
    for item in as_list(get_any(obj, &["Adapters", "adapters"])) {
        let Some(a) = item.as_object() else { continue };
        let ipv4 = dedupe_strings(list_of_strings(get_any(a, &["IPv4", "ipv4"])));
        let ipv6 = dedupe_strings(list_of_strings(get_any(a, &["IPv6", "ipv6"])));
        let raw_ips = dedupe_strings(list_of_strings(get_any(a, &["IPs", "ips"])));
        let ips: Vec<String> = raw_ips
            .into_iter()
            .filter(|ip| {
                let l = ip.to_lowercase();
                !(ip.starts_with("169.254.")
                    || ip.starts_with("127.")
                    || l.starts_with("fe80")
                    || l == "::1")
            })
            .collect();
        let has_v4_ip = ips.iter().any(|ip| !ip.contains(':'));
        let has_v6_ip = ips.iter().any(|ip| ip.contains(':'));
        let has_v4 = !ipv4.is_empty() || has_v4_ip;
        let has_v6 = !ipv6.is_empty() || has_v6_ip;
        let source_v4 = {
            let s = value_to_string(get_any(a, &["SourceV4", "source_v4"])).to_lowercase();
            if s == "static" || s == "dhcp" {
                s
            } else if ipv4.is_empty() {
                "dhcp".into()
            } else {
                "dhcp".into()
            }
        };
        let source_v6 = {
            let s = value_to_string(get_any(a, &["SourceV6", "source_v6"])).to_lowercase();
            if s == "static" || s == "dhcp" {
                s
            } else {
                "dhcp".into()
            }
        };
        let name = value_to_string(get_any(a, &["Name", "name"]));
        let description = value_to_string(get_any(a, &["Description", "description"]));
        let media = value_to_string(get_any(a, &["Media", "media"]));
        let raw_kind = value_to_string(get_any(a, &["Kind", "kind"]));
        let raw_role = value_to_string(get_any(a, &["Role", "role"]));
        let raw_manageable = get_any(a, &["Manageable", "manageable"]).and_then(|v| v.as_bool());
        let raw_virtual = get_any(a, &["Virtual", "virtual", "virtual_adapter"])
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let (kind, role, manageable) = infer_adapter_meta(
            &name,
            &description,
            &media,
            &raw_kind,
            &raw_role,
            raw_manageable,
        );
        adapters.push(Adapter {
            index: get_any(a, &["Index", "index"])
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32,
            name,
            description,
            media,
            ipv4,
            ipv6,
            ips,
            gateway: value_to_string(get_any(a, &["Gateway", "gateway"])),
            gateway_v6: value_to_string(get_any(a, &["GatewayV6", "gateway_v6"])),
            has_v4,
            has_v6,
            has_v6_route: get_any(a, &["HasV6Route", "has_v6_route"])
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            source_v4,
            source_v6,
            dhcp_v4: dedupe_strings(list_of_strings(get_any(a, &["DhcpV4", "dhcp_v4"]))),
            dhcp_v6: dedupe_strings(list_of_strings(get_any(a, &["DhcpV6", "dhcp_v6"]))),
            virtual_adapter: raw_virtual || kind != "physical",
            kind,
            role,
            manageable,
        });
    }
    let mut doh_entries = Vec::new();
    for item in as_list(get_any(obj, &["DohEntries", "doh_entries"])) {
        let Some(e) = item.as_object() else { continue };
        doh_entries.push(DohEntry {
            server: value_to_string(get_any(e, &["ServerAddress", "server"])),
            template: value_to_string(get_any(e, &["DohTemplate", "template"])),
            allow_fallback: get_any(e, &["AllowFallbackToUdp", "allow_fallback"])
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            auto_upgrade: get_any(e, &["AutoUpgrade", "auto_upgrade"])
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        });
    }
    LiveSystem {
        adapters,
        doh_entries,
        doh_mode: "unknown".into(),
        smhnr: SmhnrState::default(),
    }
}

fn normalize_apply_result(data: &Value) -> ApplyResult {
    ApplyResult {
        ok: data.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
        error: data
            .get("error")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty()),
        adapters: as_list(data.get("adapters")),
        warnings: list_of_strings(data.get("warnings")),
        doh_registered: list_of_strings(data.get("doh_registered")),
        global_mode: data
            .get("global_mode")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty()),
    }
}

fn normalize_restore_result(data: &Value) -> RestoreResult {
    RestoreResult {
        ok: data.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
        error: data
            .get("error")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty()),
        adapters: as_list(data.get("adapters")),
        warnings: list_of_strings(data.get("warnings")),
        doh_restored: list_of_strings(data.get("doh_restored")),
        doh_removed: list_of_strings(data.get("doh_removed")),
    }
}

// ------------------------------------------------------------------ Windows 真实后端

pub struct WindowsBackend;

impl WindowsBackend {
    fn read_global_doh_mode() -> String {
        if !cfg!(windows) {
            return "unknown".into();
        }
        let mut cmd = Command::new("netsh");
        cmd.args(["dns", "show", "global"]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let parsed = match run_command_with_timeout(cmd, 12.0, "读取全局 DoH 策略超时") {
            Ok(text) => parse_global_doh_text(&text),
            Err(_) => "unknown".into(),
        };
        // netsh 显示为 enabled 或读取失败时，用注册表 EnableAutoDoh 区分「强制(auto)/允许(enabled)/禁用」
        if parsed == "unknown" || parsed == "enabled" {
            match read_enable_auto_doh() {
                Some(2) => "auto".into(),
                Some(0) if parsed == "unknown" => "disabled".into(),
                Some(1) if parsed == "unknown" => "enabled".into(),
                _ => parsed,
            }
        } else {
            parsed
        }
    }
}

impl SystemBackend for WindowsBackend {
    fn simulated(&self) -> bool {
        false
    }

    fn capabilities(&self) -> Capabilities {
        let is_win = cfg!(windows);
        let build = if is_win { windows_build() } else { 0 };
        let admin = is_admin();
        let doh_cmdlet = is_win && build >= MIN_BUILD && has_doh_cmdlet();
        let supported = is_win && build >= MIN_BUILD && doh_cmdlet;
        let win11_label = if build >= 22000 {
            format!("Windows 11（Build {}）", build)
        } else {
            format!("Windows（Build {}）", build)
        };
        let (windows_label, reason) = if !is_win {
            (
                "非 Windows 系统".to_string(),
                Some("非 Windows 系统".to_string()),
            )
        } else if build == 0 {
            (win11_label, Some("认不出这个 Windows 的版本号。DNS Shield 需要 Windows 11（Build 22000 及以上）才能设置系统级加密 DNS".to_string()))
        } else if build < 22000 {
            (win11_label, Some(format!("Windows 10 及更早的系统没有系统级加密 DNS（DoH），DNS Shield 支持 Windows 11（Build 22000 及以上，也就是 21H2 起的所有版本）。你现在是 Build {}，升级到 Windows 11 后才能用；系统 DNS 本身仍可在「代理与诊断」里用本地 DNS 转发来加密。", build)))
        } else if !doh_cmdlet {
            (win11_label, Some(format!("这台 Windows 11（Build {}）里找不到系统设置加密 DNS 要用的 PowerShell 命令 Add-DnsClientDohServerAddress，可能系统被精简过或缺少更新。请运行 Windows 更新后再试。", build)))
        } else {
            (win11_label, None)
        };
        Capabilities {
            platform: if is_win {
                "windows".into()
            } else {
                std::env::consts::OS.to_string()
            },
            build,
            supported,
            is_admin: admin,
            simulation: false,
            windows_label,
            reason,
        }
    }

    fn read_system(&self) -> Result<LiveSystem, String> {
        let output = run_powershell(
            &ps_scripts::SNAPSHOT_SCRIPT
                .replace("__ADAPTER_HELPERS__", ps_scripts::ADAPTER_HELPERS),
            45.0,
        )?;
        let data = parse_ps_json(&output)?;
        let mut live = normalize_raw_snapshot(&data);
        live.doh_mode = Self::read_global_doh_mode();
        live.smhnr = read_smhnr_state();
        Ok(live)
    }

    fn apply_provider(&self, provider: &Provider, strict: bool) -> Result<ApplyResult, String> {
        let doh: Vec<Value> = provider
            .all_servers()
            .into_iter()
            .map(|ip| json!({ "addr": ip, "template": provider.doh_url }))
            .collect();
        let payload = json!({
            "servers_v4": provider.servers_v4,
            "servers_v6": provider.servers_v6,
            "doh": doh,
            "strict": strict,
        });
        let script = ps_scripts::APPLY_TEMPLATE
            .replace("__ADAPTER_HELPERS__", ps_scripts::ADAPTER_HELPERS)
            .replace("__PAYLOAD__", &payload_json(&payload)?);
        let output = run_powershell(&script, 90.0)?;
        let data = parse_ps_json(&output)?;
        Ok(normalize_apply_result(&data))
    }

    fn apply_local_dns(&self, ipv6_ready: bool) -> Result<ApplyResult, String> {
        let servers_v6: Vec<&str> = if ipv6_ready { vec!["::1"] } else { Vec::new() };
        let payload = json!({ "servers_v4": ["127.0.0.1"], "servers_v6": servers_v6 });
        let script = ps_scripts::APPLY_LOCAL_TEMPLATE
            .replace("__ADAPTER_HELPERS__", ps_scripts::ADAPTER_HELPERS)
            .replace("__PAYLOAD__", &payload_json(&payload)?);
        let output = run_powershell(&script, 90.0)?;
        let data = parse_ps_json(&output)?;
        Ok(normalize_apply_result(&data))
    }

    fn restore(
        &self,
        snapshot: &Value,
        managed_servers: &[String],
        global_mode: &str,
    ) -> Result<RestoreResult, String> {
        let mut snapshot_adapters = Vec::new();
        for item in snapshot
            .get("adapters")
            .map(|v| as_list(Some(v)))
            .unwrap_or_default()
        {
            let Some(s) = item.as_object() else { continue };
            let old_v4 = list_of_strings(get_any(s, &["old_v4"]));
            let old_v6 = list_of_strings(get_any(s, &["old_v6"]));
            let source_v4 = match get_any(s, &["source_v4"]).and_then(|v| v.as_str()) {
                Some(v) if v == "static" || v == "dhcp" => v.to_string(),
                _ => {
                    if old_v4.is_empty() {
                        "dhcp".to_string()
                    } else {
                        "legacy".to_string()
                    }
                }
            };
            let source_v6 = match get_any(s, &["source_v6"]).and_then(|v| v.as_str()) {
                Some(v) if v == "static" || v == "dhcp" => v.to_string(),
                _ => {
                    if old_v6.is_empty() {
                        "dhcp".to_string()
                    } else {
                        "legacy".to_string()
                    }
                }
            };
            snapshot_adapters.push(json!({
                "index": get_any(s, &["index"]).and_then(|v| v.as_i64()).unwrap_or(0),
                "old_v4": old_v4,
                "old_v6": old_v6,
                "source_v4": source_v4,
                "source_v6": source_v6,
            }));
        }
        let mut doh_entries = Vec::new();
        let doh_snapshot_available = snapshot
            .get("doh_entries")
            .map(|v| v.is_array())
            .unwrap_or(false);
        if doh_snapshot_available {
            for item in snapshot
                .get("doh_entries")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let Some(o) = item.as_object() else { continue };
                let server = value_to_string(get_any(o, &["server", "ServerAddress"]));
                if server.trim().is_empty() {
                    continue;
                }
                doh_entries.push(json!({
                    "server": server,
                    "template": value_to_string(get_any(o, &["template", "DohTemplate"])),
                    "allow_fallback": get_any(o, &["allow_fallback", "AllowFallbackToUdp"]).and_then(|v| v.as_bool()).unwrap_or(false),
                    "auto_upgrade": get_any(o, &["auto_upgrade", "AutoUpgrade"]).and_then(|v| v.as_bool()).unwrap_or(false),
                }));
            }
        }
        let touched: Vec<String> = snapshot
            .get("touched_doh_servers")
            .or_else(|| snapshot.get("doh_touched"))
            .map(|v| list_of_strings(Some(v)))
            .unwrap_or_default();
        let payload = json!({
            "snapshot_adapters": snapshot_adapters,
            "managed_servers": managed_servers,
            "global_mode": normalize_global_mode(Some(global_mode)),
            "doh_snapshot_available": doh_snapshot_available,
            "doh_entries": doh_entries,
            "doh_touched": touched,
        });
        let script =
            ps_scripts::restore_template().replace("__PAYLOAD__", &payload_json(&payload)?);
        let output = run_powershell(&script, 90.0)?;
        let data = parse_ps_json(&output)?;
        Ok(normalize_restore_result(&data))
    }

    fn reset_auto(
        &self,
        snapshot: Option<&Value>,
        touched_doh: &[String],
    ) -> Result<RestoreResult, String> {
        let mut signature = Vec::new();
        for p in crate::providers::PROVIDERS {
            for ip in p.all_servers() {
                signature.push(json!({
                    "addr": ip,
                    "template": p.doh_url,
                    "builtin": p.is_windows_builtin(),
                }));
            }
        }
        let mut doh_entries = Vec::new();
        let mut doh_snapshot_available = false;
        if let Some(snap) = snapshot {
            if snap
                .get("doh_entries")
                .map(|v| v.is_array())
                .unwrap_or(false)
            {
                doh_snapshot_available = true;
                for item in snap
                    .get("doh_entries")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default()
                {
                    let Some(o) = item.as_object() else { continue };
                    let server = value_to_string(get_any(o, &["server", "ServerAddress"]));
                    if server.trim().is_empty() {
                        continue;
                    }
                    doh_entries.push(json!({
                        "server": server,
                        "template": value_to_string(get_any(o, &["template", "DohTemplate"])),
                        "allow_fallback": get_any(o, &["allow_fallback", "AllowFallbackToUdp"]).and_then(|v| v.as_bool()).unwrap_or(false),
                        "auto_upgrade": get_any(o, &["auto_upgrade", "AutoUpgrade"]).and_then(|v| v.as_bool()).unwrap_or(false),
                    }));
                }
            }
        }
        let payload = json!({
            "doh_snapshot_available": doh_snapshot_available,
            "doh_entries": doh_entries,
            "doh_touched": touched_doh,
            "signature": signature,
        });
        let script = ps_scripts::reset_template().replace("__PAYLOAD__", &payload_json(&payload)?);
        let output = run_powershell(&script, 90.0)?;
        let data = parse_ps_json(&output)?;
        Ok(normalize_restore_result(&data))
    }

    fn write_smhnr(&self, state: &SmhnrState) -> Result<(), String> {
        write_smhnr_state(state).map_err(|e| format!("多网卡防漏设置没写入成功：{}", e))
    }
}

// ------------------------------------------------------------------ 模拟后端

const SIM_BUILTIN_DOH: &[(&str, &str)] = &[
    ("149.112.112.112", "https://dns.quad9.net/dns-query"),
    ("9.9.9.9", "https://dns.quad9.net/dns-query"),
    ("8.8.8.8", "https://dns.google/dns-query"),
    ("8.8.4.4", "https://dns.google/dns-query"),
    ("1.1.1.1", "https://cloudflare-dns.com/dns-query"),
    ("1.0.0.1", "https://cloudflare-dns.com/dns-query"),
    ("2001:4860:4860::8844", "https://dns.google/dns-query"),
    ("2001:4860:4860::8888", "https://dns.google/dns-query"),
    (
        "2606:4700:4700::1001",
        "https://cloudflare-dns.com/dns-query",
    ),
    (
        "2606:4700:4700::1111",
        "https://cloudflare-dns.com/dns-query",
    ),
    ("2620:fe::9", "https://dns.quad9.net/dns-query"),
    ("2620:fe::fe", "https://dns.quad9.net/dns-query"),
];

const SIM_LATENCIES: &[(&str, f64)] = &[
    ("alidns", 18.4),
    ("dnspod", 26.8),
    ("cloudflare", 64.2),
    ("google", 79.5),
    ("quad9", 118.7),
    ("adguard", 156.3),
];

struct SimInner {
    adapters: Vec<Adapter>,
    doh_entries: Vec<DohEntry>,
    doh_mode: String,
    smhnr: SmhnrState,
}

pub struct SimulationBackend {
    inner: parking_lot::Mutex<SimInner>,
}

impl SimulationBackend {
    pub fn new() -> Self {
        let adapters = vec![Adapter {
            index: 6,
            name: "WLAN".into(),
            description: "Intel(R) Wi-Fi 6E AX210 160MHz".into(),
            media: "Native 802.11".into(),
            ipv4: vec!["114.114.114.114".into()],
            ipv6: vec![],
            ips: vec![
                "192.168.1.23".into(),
                "2408:8207:1a2b:3c4d:8e9f:10a1:b2c3:d4e5".into(),
                "fe80::1".into(),
            ],
            gateway: "192.168.1.1".into(),
            gateway_v6: "fe80::1".into(),
            has_v4: true,
            has_v6: true,
            has_v6_route: true,
            source_v4: "static".into(),
            source_v6: "dhcp".into(),
            dhcp_v4: vec!["192.168.1.1".into()],
            dhcp_v6: vec![],
            kind: "physical".into(),
            role: "wifi".into(),
            manageable: true,
            virtual_adapter: false,
        }];
        let doh_entries = SIM_BUILTIN_DOH
            .iter()
            .map(|(addr, tpl)| DohEntry {
                server: (*addr).into(),
                template: (*tpl).into(),
                allow_fallback: true,
                auto_upgrade: false,
            })
            .collect();
        Self {
            inner: parking_lot::Mutex::new(SimInner {
                adapters,
                doh_entries,
                doh_mode: "enabled".into(),
                smhnr: SmhnrState {
                    exists: false,
                    value: 0,
                },
            }),
        }
    }
}

impl SystemBackend for SimulationBackend {
    fn simulated(&self) -> bool {
        true
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            platform: "windows".into(),
            build: 26200,
            supported: true,
            is_admin: true,
            simulation: true,
            windows_label: "Windows 11（Build 26200）".into(),
            reason: None,
        }
    }

    fn read_system(&self) -> Result<LiveSystem, String> {
        let inner = self.inner.lock();
        Ok(LiveSystem {
            adapters: inner.adapters.clone(),
            doh_entries: inner.doh_entries.clone(),
            doh_mode: inner.doh_mode.clone(),
            smhnr: inner.smhnr.clone(),
        })
    }

    fn apply_provider(&self, provider: &Provider, strict: bool) -> Result<ApplyResult, String> {
        let mut inner = self.inner.lock();
        if inner.adapters.is_empty() {
            return Ok(ApplyResult {
                ok: false,
                error: Some("NO_ACTIVE_ADAPTER".into()),
                ..Default::default()
            });
        }
        let mut registered = Vec::new();
        for (addr, tpl) in provider
            .all_servers()
            .into_iter()
            .map(|ip| (ip, provider.doh_url))
        {
            if let Some(e) = inner.doh_entries.iter_mut().find(|e| e.server == addr) {
                e.template = tpl.to_string();
                e.allow_fallback = !strict;
                e.auto_upgrade = true;
            } else {
                inner.doh_entries.push(DohEntry {
                    server: addr.into(),
                    template: tpl.into(),
                    allow_fallback: !strict,
                    auto_upgrade: true,
                });
            }
            registered.push(addr.to_string());
        }
        inner.doh_mode = if strict {
            "auto".into()
        } else {
            "enabled".into()
        };
        let mut adapters_result = Vec::new();
        for a in inner.adapters.iter_mut() {
            let mut v4 = false;
            let mut v6 = false;
            if a.has_v4 {
                a.ipv4 = provider.servers_v4.iter().map(|s| s.to_string()).collect();
                v4 = true;
            }
            if a.has_v6 && !provider.servers_v6.is_empty() {
                a.ipv6 = provider.servers_v6.iter().map(|s| s.to_string()).collect();
                v6 = true;
            }
            adapters_result.push(json!({ "index": a.index, "name": a.name, "v4": v4, "v6": v6, "error": Value::Null }));
        }
        Ok(ApplyResult {
            ok: true,
            error: None,
            adapters: adapters_result,
            warnings: vec![],
            doh_registered: registered,
            global_mode: Some(inner.doh_mode.clone()),
        })
    }

    fn apply_local_dns(&self, ipv6_ready: bool) -> Result<ApplyResult, String> {
        let mut inner = self.inner.lock();
        if inner.adapters.is_empty() {
            return Ok(ApplyResult {
                ok: false,
                error: Some("NO_ACTIVE_ADAPTER".into()),
                ..Default::default()
            });
        }
        let mut adapters_result = Vec::new();
        let mut skipped_v6 = false;
        for a in inner.adapters.iter_mut() {
            let mut v4 = false;
            let mut v6 = false;
            if a.has_v4 {
                a.ipv4 = vec!["127.0.0.1".into()];
                v4 = true;
            }
            if a.has_v6 && ipv6_ready {
                a.ipv6 = vec!["::1".into()];
                v6 = true;
            } else if a.has_v6 && !ipv6_ready {
                if a.ipv6.iter().any(|ip| ip == "::1") {
                    a.ipv6.retain(|ip| ip != "::1");
                }
                skipped_v6 = true;
            }
            adapters_result.push(json!({ "index": a.index, "name": a.name, "v4": v4, "v6": v6, "error": Value::Null }));
        }
        Ok(ApplyResult {
            ok: true,
            error: None,
            adapters: adapters_result,
            warnings: if skipped_v6 {
                vec!["IPV6_LOCAL_DNS_NOT_CONFIGURED".into()]
            } else {
                vec![]
            },
            doh_registered: vec![],
            global_mode: None,
        })
    }

    fn restore(
        &self,
        snapshot: &Value,
        managed_servers: &[String],
        global_mode: &str,
    ) -> Result<RestoreResult, String> {
        let mut inner = self.inner.lock();
        let mut adapters_result = Vec::new();
        let mut handled: std::collections::HashSet<i32> = std::collections::HashSet::new();

        for item in snapshot
            .get("adapters")
            .map(|v| as_list(Some(v)))
            .unwrap_or_default()
        {
            let Some(s) = item.as_object() else { continue };
            let idx = get_any(s, &["index"]).and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let old_v4 = list_of_strings(get_any(s, &["old_v4"]));
            let old_v6 = list_of_strings(get_any(s, &["old_v6"]));
            let src4 = get_any(s, &["source_v4"])
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let src6 = get_any(s, &["source_v6"])
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            handled.insert(idx);
            if let Some(a) = inner.adapters.iter_mut().find(|a| a.index == idx) {
                let reset4 = src4 == "dhcp" || (src4.is_empty() && old_v4.is_empty());
                let reset6 = src6 == "dhcp" || (src6.is_empty() && old_v6.is_empty());
                a.ipv4 = if reset4 { a.dhcp_v4.clone() } else { old_v4 };
                a.ipv6 = if reset6 { a.dhcp_v6.clone() } else { old_v6 };
                adapters_result.push(json!({ "index": idx, "name": a.name, "action": "restored", "error": Value::Null }));
            }
        }
        // 快照中没有、但当前仍指向托管服务器的活动网卡
        let names_to_reset: Vec<(i32, String)> = inner
            .adapters
            .iter()
            .filter(|a| !handled.contains(&a.index))
            .filter(|a| {
                a.ipv4.iter().any(|ip| managed_servers.contains(ip))
                    || a.ipv6.iter().any(|ip| managed_servers.contains(ip))
            })
            .map(|a| (a.index, a.name.clone()))
            .collect();
        for (idx, name) in names_to_reset {
            if let Some(a) = inner.adapters.iter_mut().find(|a| a.index == idx) {
                a.ipv4 = a.dhcp_v4.clone();
                a.ipv6 = a.dhcp_v6.clone();
            }
            adapters_result.push(
                json!({ "index": idx, "name": name, "action": "reset", "error": Value::Null }),
            );
        }

        let mut doh_restored = Vec::new();
        let mut doh_removed = Vec::new();
        let doh_available = snapshot
            .get("doh_entries")
            .map(|v| v.is_array())
            .unwrap_or(false);
        if doh_available {
            let mut orig: Vec<DohEntry> = Vec::new();
            for item in snapshot
                .get("doh_entries")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let Some(o) = item.as_object() else { continue };
                let server = value_to_string(get_any(o, &["server"]));
                if server.trim().is_empty() {
                    continue;
                }
                orig.push(DohEntry {
                    server,
                    template: value_to_string(get_any(o, &["template"])),
                    allow_fallback: get_any(o, &["allow_fallback"])
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    auto_upgrade: get_any(o, &["auto_upgrade"])
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
            let touched: Vec<String> = snapshot
                .get("touched_doh_servers")
                .map(|v| list_of_strings(Some(v)))
                .unwrap_or_default();
            let mut kept = Vec::new();
            for cur in inner.doh_entries.drain(..) {
                if let Some(o) = orig.iter().find(|o| o.server == cur.server) {
                    if o.template != cur.template
                        || o.allow_fallback != cur.allow_fallback
                        || o.auto_upgrade != cur.auto_upgrade
                    {
                        doh_restored.push(cur.server.clone());
                    }
                    kept.push(o.clone());
                } else if touched.contains(&cur.server) {
                    doh_removed.push(cur.server.clone());
                } else {
                    kept.push(cur);
                }
            }
            for o in orig {
                if !kept.iter().any(|k| k.server == o.server) {
                    doh_restored.push(o.server.clone());
                    kept.push(o);
                }
            }
            inner.doh_entries = kept;
        }
        inner.doh_mode = normalize_global_mode(Some(global_mode));
        Ok(RestoreResult {
            ok: true,
            error: None,
            adapters: adapters_result,
            warnings: vec![],
            doh_restored,
            doh_removed,
        })
    }

    fn reset_auto(
        &self,
        snapshot: Option<&Value>,
        touched_doh: &[String],
    ) -> Result<RestoreResult, String> {
        let mut inner = self.inner.lock();
        let mut adapters_result = Vec::new();
        for a in inner.adapters.iter_mut() {
            a.ipv4 = a.dhcp_v4.clone();
            a.ipv6 = a.dhcp_v6.clone();
            adapters_result.push(json!({ "index": a.index, "name": a.name, "action": "reset", "error": Value::Null }));
        }
        let mut doh_restored = Vec::new();
        let mut doh_removed = Vec::new();
        let doh_available = snapshot
            .map(|s| s.get("doh_entries").map(|v| v.is_array()).unwrap_or(false))
            .unwrap_or(false);
        if doh_available {
            let snap = snapshot.unwrap();
            let mut orig: Vec<DohEntry> = Vec::new();
            for item in snap
                .get("doh_entries")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let Some(o) = item.as_object() else { continue };
                let server = value_to_string(get_any(o, &["server"]));
                if server.trim().is_empty() {
                    continue;
                }
                orig.push(DohEntry {
                    server,
                    template: value_to_string(get_any(o, &["template"])),
                    allow_fallback: get_any(o, &["allow_fallback"])
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    auto_upgrade: get_any(o, &["auto_upgrade"])
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
            let mut kept = Vec::new();
            for cur in inner.doh_entries.drain(..) {
                if let Some(o) = orig.iter().find(|o| o.server == cur.server) {
                    if o.template != cur.template
                        || o.allow_fallback != cur.allow_fallback
                        || o.auto_upgrade != cur.auto_upgrade
                    {
                        doh_restored.push(cur.server.clone());
                    }
                    kept.push(o.clone());
                } else if touched_doh.contains(&cur.server) {
                    doh_removed.push(cur.server.clone());
                } else {
                    kept.push(cur);
                }
            }
            for o in orig {
                if !kept.iter().any(|k| k.server == o.server) {
                    doh_restored.push(o.server.clone());
                    kept.push(o);
                }
            }
            inner.doh_entries = kept;
        } else {
            // 无快照：按服务商特征保守清理
            let mut kept = Vec::new();
            for cur in inner.doh_entries.drain(..) {
                if let Some(p) = crate::providers::provider_by_server_ip(&cur.server) {
                    if crate::providers::normalize_doh_url(&cur.template)
                        == crate::providers::normalize_doh_url(p.doh_url)
                    {
                        if p.is_windows_builtin() {
                            let mut e = cur;
                            if e.auto_upgrade || e.allow_fallback {
                                e.auto_upgrade = false;
                                e.allow_fallback = false;
                                doh_restored.push(e.server.clone());
                            }
                            kept.push(e);
                        } else {
                            doh_removed.push(cur.server.clone());
                        }
                        continue;
                    }
                }
                kept.push(cur);
            }
            inner.doh_entries = kept;
        }
        inner.doh_mode = "enabled".into();
        Ok(RestoreResult {
            ok: true,
            error: None,
            adapters: adapters_result,
            warnings: vec![],
            doh_restored,
            doh_removed,
        })
    }

    fn write_smhnr(&self, state: &SmhnrState) -> Result<(), String> {
        let mut inner = self.inner.lock();
        inner.smhnr = SmhnrState {
            exists: state.exists,
            value: state.value,
        };
        Ok(())
    }

    fn simulate_speed_test(&self, providers: &[&'static Provider]) -> Option<Map<String, Value>> {
        let tested_at = now_iso();
        let mut results = Map::new();
        for (idx, p) in providers.iter().enumerate() {
            let latency = SIM_LATENCIES
                .iter()
                .find(|(id, _)| *id == p.id)
                .map(|(_, v)| *v);
            match latency {
                Some(ms) => {
                    let samples = round1(ms + 2.1);
                    results.insert(
                        p.id.to_string(),
                        json!({
                            "ok": true,
                            "latency_ms": ms,
                            "error": Value::Null,
                            "error_code": Value::Null,
                            "advice": Value::Null,
                            "samples": [samples, ms],
                            "attempts": 2,
                            "ip": p.effective_probe_ips().first().copied().unwrap_or(""),
                            "checked_at": tested_at,
                            "via_proxy": false,
                        }),
                    );
                }
                None => {
                    let pe = probe::err("timeout", None);
                    results.insert(
                        p.id.to_string(),
                        json!({
                            "ok": false,
                            "latency_ms": Value::Null,
                            "error": pe.error,
                            "error_code": pe.code,
                            "advice": pe.advice,
                            "samples": [],
                            "attempts": 2,
                            "ip": p.effective_probe_ips().first().copied().unwrap_or(""),
                            "checked_at": tested_at,
                            "via_proxy": false,
                        }),
                    );
                }
            }
            let _ = idx;
        }
        Some(results)
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// 轻量级网络指纹：直接调用 Windows 原生 API（GetAdaptersAddresses + GetBestRoute2），
/// 不启动 PowerShell，用于每 2 秒轮询网卡、DNS、网关和默认出口接口是否变化。
#[cfg(windows)]
pub fn network_fingerprint() -> Result<String, String> {
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_MULTICAST, GET_ADAPTERS_ADDRESSES_FLAGS, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR};

    unsafe fn pwstr_text(p: windows::core::PWSTR) -> String {
        if p.is_null() {
            return String::new();
        }
        let ptr = p.0;
        let mut len = 0usize;
        while *ptr.add(len) != 0 && len < 512 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }

    unsafe fn sockaddr_ip(sa: *const SOCKADDR) -> Option<String> {
        if sa.is_null() {
            return None;
        }
        let family = std::ptr::read_unaligned(sa as *const u16);
        if family == AF_INET.0 {
            let p = &*(sa as *const windows::Win32::Networking::WinSock::SOCKADDR_IN);
            let raw = std::ptr::read_unaligned(std::ptr::addr_of!(p.sin_addr.S_un.S_addr));
            Some(std::net::Ipv4Addr::from(raw.to_ne_bytes()).to_string())
        } else if family == AF_INET6.0 {
            let p = &*(sa as *const windows::Win32::Networking::WinSock::SOCKADDR_IN6);
            Some(std::net::Ipv6Addr::from(p.sin6_addr.u.Byte).to_string())
        } else {
            None
        }
    }

    let flags = GET_ADAPTERS_ADDRESSES_FLAGS(
        GAA_FLAG_SKIP_ANYCAST.0 | GAA_FLAG_SKIP_MULTICAST.0 | GAA_FLAG_INCLUDE_GATEWAYS.0,
    );
    let mut size: u32 = 32 * 1024;
    // 用 u64 数组保证缓冲区至少有 8 字节对齐，避免把字节缓冲强转成结构体指针时的对齐问题。
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..4 {
        buf.resize(((size as usize) + 7) / 8, 0);
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if ret == 0 {
            ok = true;
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW.0 && size > 0 {
            continue;
        }
        return Err(format!("读取网络适配器信息失败（Windows 错误 {}）", ret));
    }
    if !ok {
        return Err("读取网络适配器信息失败：缓冲区大小不足".into());
    }
    let mut lines: Vec<String> = Vec::new();
    unsafe {
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            let a = &*p;
            let if_index = a.Anonymous1.Anonymous.IfIndex;
            // 24 = IF_TYPE_SOFTWARE_LOOPBACK，跳过回环
            if a.OperStatus == IfOperStatusUp && a.IfType != 24 {
                let mut dns: Vec<String> = Vec::new();
                let mut q = a.FirstDnsServerAddress;
                while !q.is_null() {
                    let row = &*q;
                    if let Some(ip) = sockaddr_ip(row.Address.lpSockaddr) {
                        dns.push(ip);
                    }
                    q = row.Next;
                }
                dns.sort();
                let mut ips: Vec<String> = Vec::new();
                let mut u = a.FirstUnicastAddress;
                while !u.is_null() {
                    let row = &*u;
                    if let Some(ip) = sockaddr_ip(row.Address.lpSockaddr) {
                        ips.push(ip);
                    }
                    u = row.Next;
                }
                ips.sort();
                let mut gws: Vec<String> = Vec::new();
                let mut g = a.FirstGatewayAddress;
                while !g.is_null() {
                    let row = &*g;
                    if let Some(ip) = sockaddr_ip(row.Address.lpSockaddr) {
                        gws.push(ip);
                    }
                    g = row.Next;
                }
                gws.sort();
                let name = pwstr_text(a.FriendlyName);
                let desc = pwstr_text(a.Description);
                lines.push(format!(
                    "adapter|idx={}|type={}|status={}|name={}|desc={}|ip={}|dns={}|gw={}",
                    if_index,
                    a.IfType,
                    a.OperStatus.0,
                    name,
                    desc,
                    ips.join(","),
                    dns.join(","),
                    gws.join(",")
                ));
            }
            p = a.Next;
        }
    }
    lines.sort();
    for target in ["1.1.1.1", "2606:4700:4700::1111"] {
        let if_idx = crate::proxy::best_route_interface(target).unwrap_or(0);
        lines.push(format!("route|{}|{}", target, if_idx));
    }
    Ok(lines.join("\n"))
}

#[cfg(not(windows))]
pub fn network_fingerprint() -> Result<String, String> {
    Err("当前系统不支持 Windows 网络适配器监控".into())
}

/// 根据参数与环境变量选择后端。
pub fn make_backend(simulate: bool) -> Box<dyn SystemBackend> {
    let env_sim = std::env::var("DNSSHIELD_SIMULATE")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    if simulate || env_sim {
        Box::new(SimulationBackend::new())
    } else {
        Box::new(WindowsBackend)
    }
}
#[cfg(test)]
mod global_doh_parse_tests {
    use super::{infer_adapter_meta, normalize_raw_snapshot, parse_global_doh_text};
    use serde_json::json;

    #[test]
    fn classifies_physical_and_virtual_adapters() {
        let wifi = infer_adapter_meta("WLAN", "Intel Wi-Fi 6E", "Native 802.11", "", "", None);
        assert_eq!(wifi, ("physical".into(), "wifi".into(), true));
        let eth = infer_adapter_meta("以太网", "Realtek PCIe GbE", "802.3", "", "", None);
        assert_eq!(eth, ("physical".into(), "ethernet".into(), true));

        for (name, desc, media, role) in [
            ("Mihomo", "Mihomo Tunnel", "", "tun"),
            ("Clash", "Clash TUN", "", "tun"),
            ("WireGuard Tunnel", "WireGuard Tunnel", "", "vpn"),
            (
                "vEthernet (WSL)",
                "Hyper-V Virtual Ethernet Adapter",
                "802.3",
                "wsl",
            ),
            (
                "VMware Network Adapter VMnet8",
                "VMware Virtual Ethernet Adapter",
                "802.3",
                "vm",
            ),
            (
                "蓝牙网络连接",
                "Bluetooth Device (Personal Area Network)",
                "802.3",
                "bluetooth",
            ),
        ] {
            let got = infer_adapter_meta(name, desc, media, "", "", None);
            assert_eq!(got.2, false, "{} should not be manageable", name);
            assert_eq!(got.1, role, "{} role mismatch", name);
        }
    }

    #[test]
    fn snapshot_classifies_old_and_new_adapters() {
        let data = json!({
            "Adapters": [
                {
                    "Index": 6, "Name": "WLAN", "Description": "Intel Wi-Fi", "Media": "Native 802.11",
                    "IPv4": ["127.0.0.1"], "IPv6": [], "IPs": ["192.168.3.1"], "HasV6Route": false
                },
                {
                    "Index": 20, "Name": "Mihomo", "Description": "Mihomo Tunnel", "Media": "",
                    "Kind": "vpn", "Role": "tun", "Manageable": true, "Virtual": true,
                    "IPv4": ["198.18.0.2"], "IPv6": [], "IPs": ["198.18.0.2"], "HasV6Route": false
                }
            ]
        });
        let live = normalize_raw_snapshot(&data);
        assert_eq!(live.adapters.len(), 2);
        assert!(live.adapters[0].manageable);
        assert_eq!(live.adapters[0].role, "wifi");
        // 即使脚本字段误标 Manageable=true，VPN/TUN 也必须强制不可管理。
        assert!(!live.adapters[1].manageable);
        assert_eq!(live.adapters[1].role, "tun");
    }

    #[cfg(windows)]
    #[test]
    fn network_fingerprint_live_is_available() {
        let fp = super::network_fingerprint().expect("network fingerprint should work on Windows");
        assert!(fp.contains("route|1.1.1.1|"));
        assert!(fp.contains("route|2606:4700:4700::1111|"));
    }

    #[test]
    fn parses_netsh_show_global_variants() {
        assert_eq!(
            parse_global_doh_text("    DoH settings                : enabled\r\n"),
            "enabled"
        );
        assert_eq!(
            parse_global_doh_text("    DoH settings                : disabled\r\n"),
            "disabled"
        );
        assert_eq!(
            parse_global_doh_text("    DoH settings                : auto\r\n"),
            "auto"
        );
        assert_eq!(
            parse_global_doh_text("Global DoH settings\r\n    DoH 设置 : auto\r\n"),
            "auto"
        );
        assert_eq!(
            parse_global_doh_text("    DoH 设置                    : enabled\r\n"),
            "enabled"
        );
        assert_eq!(
            parse_global_doh_text("    DoH settings                : unknown\r\n"),
            "unknown"
        );
        assert_eq!(parse_global_doh_text("无关输出"), "unknown");
    }

    #[cfg(windows)]
    #[test]
    fn run_powershell_handles_script_larger_than_command_line_limit() {
        // 回归测试：reset_auto 的完整脚本 + DoH 快照会超过 Windows 32K 命令行上限，
        // 必须通过临时 .ps1 文件执行，而不是 -EncodedCommand 塞进命令行。
        let filler = " ".repeat(40_000);
        let script = format!("Write-Output 'LARGE_SCRIPT_OK'; #{}", filler);
        let out = super::run_powershell(&script, 20.0).expect("large script should run");
        assert!(out.contains("LARGE_SCRIPT_OK"));
    }
}
