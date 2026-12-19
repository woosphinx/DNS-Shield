//! 数据目录与文件路径。
#![allow(dead_code)]

use std::path::PathBuf;

/// 数据目录：默认 `%APPDATA%\DnsShield`（与旧版一致；可用环境变量 `DNSSHIELD_DATA_DIR` 或 `--data-dir` 覆盖）。
pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("DNSSHIELD_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir.trim());
        }
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        if !roaming.trim().is_empty() {
            return PathBuf::from(roaming).join("DnsShield");
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("DNSShield");
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return PathBuf::from(&profile)
                .join("AppData")
                .join("Roaming")
                .join("DnsShield");
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("DNSShieldData")))
        .unwrap_or_else(|| PathBuf::from("DNSShieldData"))
}

pub fn log_file(dir: &std::path::Path) -> PathBuf {
    dir.join("logs").join("dnsshield.log")
}

pub fn state_file(dir: &std::path::Path) -> PathBuf {
    dir.join("state.json")
}

pub fn runtime_file(dir: &std::path::Path) -> PathBuf {
    dir.join("runtime.json")
}
