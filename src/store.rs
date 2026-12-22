//! 本地状态持久化（state.json，原子写入）。

use crate::proxy::ProxyConfig;
use crate::util::now_iso;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct HistoryItem {
    pub time: String,
    pub kind: String,
    pub ok: bool,
    pub text: String,
}

/// Last applied routes, independent of whether protection is currently enabled.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HomeRoutes {
    pub split: bool,
    pub single_id: Option<String>,
    pub domestic_id: Option<String>,
    pub foreign_id: Option<String>,
    pub unknown_policy: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistentState {
    pub home_routes: HomeRoutes,
    pub version: String,
    pub managed: bool,
    pub managed_provider: Option<String>,
    pub active_provider: Option<String>,
    pub applied_at: Option<String>,
    pub snapshot: Option<Value>,
    pub last_results: Map<String, Value>,
    pub last_test_at: Option<String>,
    pub last_test_context: Value,
    pub last_apply_warnings: Vec<String>,
    pub history: Vec<HistoryItem>,
    pub touched_doh_servers: Vec<String>,
    pub leak_report: Option<Value>,
    pub proxy: ProxyConfig,
    pub local_proxy: Option<Value>,
    pub diagnose: Option<Value>,
    /// 升级重启期间置为 true：旧进程退出时保留 DNS 配置，由新进程接管；看门狗不会把这次退出当成崩溃。
    pub restarting: bool,
    /// 是否开启浏览器 WebRTC 防泄露（写入 Chromium 系浏览器的企业策略）。
    pub webrtc_guard: bool,
    /// 当前网络疑似需要网页登录（Captive Portal）或暂时无法直连互联网时，
    /// 临时把系统 DNS 交回 DHCP 自动获取，等网络恢复后再自动重新启用本地 DNS 转发。
    /// 该状态保留 local_proxy 配置与原始快照，不等同于用户主动关闭保护。
    pub captive_fallback: bool,
    pub captive_fallback_since: Option<String>,
    pub captive_fallback_reason: Option<String>,
    /// 等待恢复的类型：`captive` 表示等待网络登录 / 互联网恢复，`proxy` 表示等待本地或透明代理就绪。
    pub captive_fallback_kind: Option<String>,
}

impl Default for PersistentState {
    fn default() -> Self {
        Self {
            home_routes: HomeRoutes::default(),
            version: crate::VERSION.to_string(),
            managed: false,
            managed_provider: None,
            active_provider: None,
            applied_at: None,
            snapshot: None,
            last_results: Map::new(),
            last_test_at: None,
            last_test_context: Value::Null,
            last_apply_warnings: Vec::new(),
            history: Vec::new(),
            touched_doh_servers: Vec::new(),
            leak_report: None,
            proxy: ProxyConfig::default(),
            local_proxy: None,
            diagnose: None,
            restarting: false,
            webrtc_guard: false,
            captive_fallback: false,
            captive_fallback_since: None,
            captive_fallback_reason: None,
            captive_fallback_kind: None,
        }
    }
}

impl PersistentState {
    pub fn remember_route(&mut self) {
        if !self.managed { return; }
        let home = &mut self.home_routes;
        let local = self.local_proxy.as_ref().filter(|p| p["enabled"] == true);
        home.split = local.is_some_and(|p| p["mode"] == "split");
        if let Some(p) = local.filter(|_| home.split) {
            home.foreign_id = p["provider_id"].as_str().map(String::from);
            home.domestic_id = p["domestic_provider_id"].as_str().map(String::from);
            home.unknown_policy = p["unknown_policy"].as_str().map(String::from);
        } else {
            home.single_id = self.managed_provider.clone();
        }
    }

    pub fn push_history(&mut self, kind: &str, ok: bool, text: &str) {
        self.history.push(HistoryItem {
            time: now_iso(),
            kind: kind.to_string(),
            ok,
            text: text.to_string(),
        });
        if self.history.len() > 30 {
            let cut = self.history.len() - 30;
            self.history.drain(0..cut);
        }
    }
}

pub struct Store {
    pub dir: PathBuf,
    pub path: PathBuf,
    state: PersistentState,
}

impl Store {
    pub fn load(dir: &Path) -> Store {
        let path = dir.join("state.json");
        let state = match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<PersistentState>(&text) {
                Ok(mut s) => {
                    s.remember_route();
                    if s.version.is_empty() {
                        s.version = crate::VERSION.to_string();
                    }
                    s
                }
                Err(_) => {
                    let backup = dir.join("state.corrupt.json");
                    let _ = std::fs::copy(&path, &backup);
                    PersistentState::default()
                }
            },
            Err(_) => PersistentState::default(),
        };
        Store {
            dir: dir.to_path_buf(),
            path,
            state,
        }
    }

    pub fn state(&self) -> &PersistentState {
        &self.state
    }

    pub fn state_mut(&mut self) -> &mut PersistentState {
        &mut self.state
    }

    pub fn save(&self) -> Result<(), String> {
        let text = serde_json::to_string_pretty(&self.state).map_err(|e| e.to_string())?;
        let tmp = self
            .dir
            .join(format!("state.json.tmp-{}", std::process::id()));
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| format!("保存状态失败：{}", e))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("保存状态失败：{}", e)
        })
    }
}

/// 把 JSON 对象里的某个字段读成字符串数组。
pub fn json_string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|i| i.as_str().map(|s| s.to_string()))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}
