//! 核心业务状态机：状态持久化、系统状态采集、应用 / 切换 / 恢复 / 测速 / 泄露检测 /
//! 代理配置 / 本地 DNS 代理模式 / 网络诊断。
#![allow(dead_code)]

use crate::autostart;
use crate::diagnose::{self, DiagnoseContext};
use crate::leakcheck::{self, LeakContext};
use crate::localdns::LocalDnsService;
use crate::probe;
use crate::providers::{all_providers, get_provider, normalize_doh_url, Provider, PROVIDERS};
use crate::proxy::{self, ProxyConfig, ProxyEndpoint};
use crate::store::{PersistentState, Store};
use crate::system_backend::{
    make_backend, Adapter, ApplyResult, Capabilities, DohEntry, LiveSystem, RestoreResult, SmhnrState, SystemBackend,
};
use crate::util::{human_time, now_iso, random_token, round1, sha1_hex};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

pub struct LocalRuntimeInfo {
    pub running: bool,
    pub simulated: bool,
    pub upstream_id: Option<String>,
    pub mode: Option<String>,
    pub domestic_upstream_id: Option<String>,
    pub error: Option<String>,
}

struct Inner {
    store: Store,
    live: LiveSystem,
    live_error: Option<String>,
    runtime: Value,
    revision: u64,
}

struct LocalSlot {
    service: Option<LocalDnsService>,
    sim_running: Option<&'static Provider>,
    sim_domestic: Option<&'static Provider>,
    sim_mode: Option<String>,
    sim_started_at: String,
    upstream_id: Option<String>,
    domestic_id: Option<String>,
    mode: Option<String>,
    last_error: Option<String>,
    restart_error: Option<String>,
}

pub type StateListener = Box<dyn Fn() + Send + Sync>;

pub struct Core {
    pub backend: Box<dyn SystemBackend>,
    inner: Mutex<Inner>,
    op_lock: Mutex<()>,
    local: Mutex<LocalSlot>,
    listeners: Mutex<Vec<StateListener>>,
    show_window_handler: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    pub data_dir: PathBuf,
    pub log_file: String,
    pub token: String,
    pub simulated: bool,
    /// 开机启动状态缓存（Value::Null 表示还没查过）。查询要起一次 PowerShell，不能每次轮询都查。
    autostart_cache: Mutex<Value>,
}

fn dedupe_strings<I: IntoIterator<Item = String>>(it: I) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in it {
        let t = v.trim().to_string();
        if !t.is_empty() && seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

fn adapter_all_servers(a: &Adapter) -> Vec<String> {
    let mut out = Vec::new();
    if a.has_v4 {
        out.extend(a.ipv4.iter().cloned());
    }
    if a.has_v6 {
        out.extend(a.ipv6.iter().cloned());
    }
    out
}

/// 根据系统当前状态与持久化状态计算运行态（是否真的加密生效、是否有旁路风险等）。
fn compute_runtime(live: &LiveSystem, state: &PersistentState, local: &LocalRuntimeInfo) -> Value {
    let adapters = &live.adapters;
    let smhnr_disabled = live.smhnr.exists && live.smhnr.value == 1;

    // 1. 根据网卡 DNS 识别直连模式下正在使用的服务商（优先已托管的服务商）
    let mut best: Option<(&'static Provider, usize, usize)> = None;
    for p in PROVIDERS {
        let mut matches = 0usize;
        let mut partial = 0usize;
        for a in adapters {
            if !a.has_v4 {
                continue;
            }
            let dns = &a.ipv4;
            if dns.is_empty() {
                continue;
            }
            if dns.iter().all(|ip| p.servers_v4.contains(&ip.as_str())) {
                matches += 1;
            } else if dns.iter().any(|ip| p.servers_v4.contains(&ip.as_str())) {
                partial += 1;
            }
        }
        if matches == 0 && partial == 0 {
            continue;
        }
        let better = match best {
            None => true,
            Some((bp, bm, bpar)) => {
                let hint_bp = state.managed_provider.as_deref() == Some(bp.id);
                let hint_p = state.managed_provider.as_deref() == Some(p.id);
                if hint_p != hint_bp {
                    hint_p
                } else {
                    (matches, partial) > (bm, bpar) || ((matches, partial) == (bm, bpar) && p.order < bp.order)
                }
            }
        };
        if better {
            best = Some((p, matches, partial));
        }
    }
    let direct_provider = best.map(|(p, _, _)| p);

    let mode_local = local.running;
    let upstream_provider: Option<&'static Provider> = if mode_local {
        local
            .upstream_id
            .as_deref()
            .and_then(get_provider)
            .or_else(|| state.managed_provider.as_deref().and_then(get_provider))
    } else {
        None
    };
    let provider: Option<&'static Provider> = if mode_local { upstream_provider } else { direct_provider };

    let active_dns_v4 = dedupe_strings(adapters.iter().flat_map(|a| a.ipv4.iter().cloned()).collect::<Vec<_>>());
    let active_dns_v6 = dedupe_strings(adapters.iter().flat_map(|a| a.ipv6.iter().cloned()).collect::<Vec<_>>());

    let mut doh_ok = false;
    let mut fallback_disabled = false;
    let mut encrypted = false;
    let mut strict = false;
    let mut v6_expected = adapters.iter().any(|a| a.has_v6);
    let mut v6_synced = false;
    let mut leak_protected = false;
    let mut warnings: Vec<String> = Vec::new();

    if mode_local {
        let mode = "local";
        let _ = mode;
        encrypted = local.running && upstream_provider.is_some();
        strict = false;
        doh_ok = encrypted;
        fallback_disabled = true;
        v6_synced = v6_expected
            && adapters
                .iter()
                .filter(|a| a.has_v6)
                .all(|a| !a.ipv6.is_empty() && a.ipv6.iter().all(|ip| ip == "::1"));
        leak_protected = encrypted && smhnr_disabled && (!v6_expected || v6_synced);
        if let Some(err) = &local.error {
            warnings.push(format!("上次开着的本地 DNS 转发没能自动恢复：{}。请重新开一下本地 DNS 转发，或者改回系统自动 DNS。", err));
        }
        if !fallback_disabled {
            warnings.push("本地 DNS 转发现在没有在运行，请重新开启，或者改回系统自动 DNS。".into());
        }
        for a in adapters {
            if a.has_v4 && !(a.ipv4.len() == 1 && a.ipv4[0] == "127.0.0.1") {
                let dns = if a.ipv4.is_empty() { "未设置".to_string() } else { a.ipv4.join(" / ") };
                warnings.push(format!(
                    "网卡 {}（index {}）的 IPv4 DNS 没指到本地转发（现在填的是 {}），查询可能从别的地方漏出去。请重新开启本地转发。",
                    a.name, a.index, dns
                ));
            }
        }
        if v6_expected && !v6_synced {
            warnings.push("有些网卡的 IPv6 DNS 没改到 ::1，走 IPv6 的查询可能绕过加密。".into());
        }
        if !smhnr_disabled {
            warnings.push("Windows 的多网卡防漏设置没生效，电脑连着多张网卡时可能会多发出一些查询。".into());
        }
    } else if let Some(p) = provider {
        let target_template = normalize_doh_url(p.doh_url);
        let servers_to_check: Vec<&str> = p.all_servers();
        doh_ok = !servers_to_check.is_empty()
            && servers_to_check.iter().all(|s| {
                live.doh_entries.iter().any(|e| {
                    e.server == *s && e.auto_upgrade && normalize_doh_url(&e.template) == target_template
                })
            });
        fallback_disabled = !servers_to_check.is_empty()
            && servers_to_check.iter().all(|s| {
                live.doh_entries.iter().any(|e| {
                    e.server == *s && !e.allow_fallback && normalize_doh_url(&e.template) == target_template
                })
            });
        let mode = live.doh_mode.as_str();
        encrypted = doh_ok && (mode == "auto" || mode == "enabled");
        strict = mode == "auto";
        v6_synced = v6_expected
            && adapters
                .iter()
                .filter(|a| a.has_v6)
                .all(|a| !a.ipv6.is_empty() && a.ipv6.iter().all(|ip| p.servers_v6.contains(&ip.as_str())));
        leak_protected = encrypted && strict && fallback_disabled && smhnr_disabled && (!v6_expected || v6_synced);

        if !doh_ok {
            warnings.push(format!(
                "DNS 已经指到 {} 了，但系统的加密规则没配对，查询可能还在走明文。请重新应用一次。",
                p.name
            ));
        }
        if mode != "auto" {
            warnings.push("系统的加密开关现在是“普通模式”，加密连不上时可能退回明文。请重新应用一次。".into());
        }
        if !fallback_disabled {
            warnings.push("还有 DNS 服务器允许在加密失败时退回明文，请重新应用一次。".into());
        }
        if !smhnr_disabled {
            warnings.push("Windows 的多网卡防漏设置没生效，电脑连着多张网卡时可能会多发出一些查询。".into());
        }
        for a in adapters {
            if a.has_v4 && !(a.ipv4.iter().all(|ip| p.servers_v4.contains(&ip.as_str())) && !a.ipv4.is_empty()) {
                let dns = if a.ipv4.is_empty() { "未设置".to_string() } else { a.ipv4.join(" / ") };
                warnings.push(format!(
                    "网卡 {}（index {}）的 IPv4 DNS 没指到 {}（现在填的是 {}），查询可能从别的地方漏出去。请重新应用一次。",
                    a.name, a.index, p.name, dns
                ));
            }
        }
        if v6_expected && !v6_synced {
            warnings.push(format!(
                "有些网卡的 IPv6 DNS 没改到 {}，走 IPv6 的查询可能绕过加密。",
                p.name
            ));
        }
    } else {
        // 未启用加密 DNS
        v6_synced = false;
    }

    // 2. 网络信息
    let chosen = adapters
        .iter()
        .find(|a| !a.gateway.trim().is_empty() && a.gateway != "0.0.0.0")
        .or_else(|| adapters.iter().find(|a| a.has_v4))
        .or_else(|| adapters.first());
    let network = match chosen {
        Some(a) => json!({
            "connected": true,
            "adapter_count": adapters.len(),
            "name": a.name,
            "description": a.description,
            "ipv4": a.ips,
            "gateway": a.gateway,
            "dns_v4": active_dns_v4,
            "dns_v6": active_dns_v6,
        }),
        None => json!({
            "connected": false,
            "adapter_count": 0,
            "name": "",
            "description": "",
            "ipv4": [],
            "gateway": "",
            "dns_v4": [],
            "dns_v6": [],
        }),
    };

    let active_provider_out = if mode_local {
        upstream_provider.map(|p| p.id.to_string())
    } else {
        direct_provider.map(|p| p.id.to_string())
    };

    json!({
        "dns_match": provider.is_some(),
        "doh_ok": doh_ok,
        "fallback_disabled": fallback_disabled,
        "encrypted": encrypted,
        "strict": strict,
        "leak_protected": leak_protected,
        "smhnr_disabled": smhnr_disabled,
        "v6_expected": v6_expected,
        "v6_synced": v6_synced,
        "active_dns_v4": active_dns_v4,
        "dns_v4": active_dns_v4,
        "active_dns_v6": active_dns_v6,
        "dns_v6": active_dns_v6,
        "warnings": warnings,
        "network": network,
        "adapters": adapters.iter().map(|a| a.public_json()).collect::<Vec<_>>(),
        "doh_mode": live.doh_mode,
        "smhnr": { "exists": live.smhnr.exists, "value": live.smhnr.value },
        "active_provider": active_provider_out,
        "mode": if mode_local { Value::String("local".into()) } else if direct_provider.is_some() { Value::String("direct".into()) } else { Value::Null },
    })
}

fn build_snapshot(live: &LiveSystem) -> Value {
    let adapters: Vec<Value> = live
        .adapters
        .iter()
        .map(|a| {
            json!({
                "index": a.index,
                "name": a.name,
                "old_v4": a.ipv4,
                "old_v6": a.ipv6,
                "source_v4": a.source_v4,
                "source_v6": a.source_v6,
            })
        })
        .collect();
    let doh_entries: Vec<Value> = live.doh_entries.iter().map(|e| e.to_json()).collect();
    json!({
        "adapters": adapters,
        "doh_entries": doh_entries,
        "global_doh": live.doh_mode,
        "smhnr": live.smhnr.to_json(),
        "created_at": now_iso(),
    })
}

fn compute_fingerprint(runtime: &Value, managed: bool) -> String {
    let key = json!({
        "managed": managed,
        "mode": runtime.get("mode").cloned().unwrap_or(Value::Null),
        "active": runtime.get("active_provider").cloned().unwrap_or(Value::Null),
        "dns_v4": runtime.get("active_dns_v4").cloned().unwrap_or(Value::Null),
        "dns_v6": runtime.get("active_dns_v6").cloned().unwrap_or(Value::Null),
        "encrypted": runtime.get("encrypted").cloned().unwrap_or(Value::Null),
        "strict": runtime.get("strict").cloned().unwrap_or(Value::Null),
        "doh_mode": runtime.get("doh_mode").cloned().unwrap_or(Value::Null),
        "smhnr": runtime.get("smhnr").cloned().unwrap_or(Value::Null),
        "leak_protected": runtime.get("leak_protected").cloned().unwrap_or(Value::Null),
        "adapters": runtime.get("adapters").cloned().unwrap_or(Value::Null),
    });
    let text = serde_json::to_string(&key).unwrap_or_default();
    sha1_hex(text.as_bytes()).chars().take(16).collect()
}

/// 把底层错误翻译为面向用户的中文说明。
pub fn friendly_error(raw: &str) -> String {
    let text = raw.trim();
    if text.is_empty() {
        return "系统操作没成功，请稍后再试".into();
    }
    if text == "NO_ACTIVE_ADAPTER" || text.contains("NO_ACTIVE_ADAPTER") {
        return "没找到正在联网的网卡，请先连上网再试".into();
    }
    if text == "GLOBAL_DOH_FAILED" || text.contains("GLOBAL_DOH_FAILED") {
        return "设置系统的加密 DNS 开关没成功，请确认系统版本和是否以管理员身份运行".into();
    }
    if text.contains("GLOBAL_DOH_RESTORE_FAILED") {
        return "系统的加密 DNS 开关没还原成功，请到「设置 → 网络和 Internet」里手动看一下".into();
    }
    if text == "RESTORE_FAILED" || text.contains("RESTORE_FAILED") {
        return "有些网卡的 DNS 没恢复成功，请用管理员身份再试一次，或者到系统网络设置里手动改回自动获取".into();
    }
    if let Some(rest) = text.strip_prefix("RESET_DNS_FAILED:") {
        return format!("有些网卡的 DNS 没改成自动获取：{}", rest.trim());
    }
    if let Some(rest) = text.strip_prefix("SET_DNS_FAILED:") {
        return format!("设置网卡 DNS 没成功：{}（可以试试以管理员身份运行）", rest.trim());
    }
    if text.contains("系统命令执行超时") {
        return "系统命令跑太久超时了，请稍后再试".into();
    }
    if text.contains("53 端口") {
        return text.to_string();
    }
    format!("系统操作没成功：{}", text)
}

fn translate_warnings(list: &[String], provider: &Provider) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in list {
        let t = w.trim();
        if t.is_empty() {
            continue;
        }
        let mapped = match t {
            "STRICT_MODE_UNSUPPORTED" => {
                "这个 Windows 版本不支持强制加密模式，已经改用普通加密（连不上时可能退回明文）".to_string()
            }
            _ => t.to_string(),
        };
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    if !provider.servers_v6.is_empty() && out.iter().any(|w| w.contains("IPv6")) {
        // 保持原样
    }
    out
}

impl Core {
    pub fn new(data_dir: PathBuf, log_file: String, simulate: bool) -> Arc<Core> {
        let backend = make_backend(simulate);
        let simulated = backend.simulated();
        let _ = std::fs::create_dir_all(&data_dir);
        let store = Store::load(&data_dir);
        let token = random_token();
        let core = Arc::new(Core {
            backend,
            inner: Mutex::new(Inner {
                store,
                live: LiveSystem::empty(),
                live_error: None,
                runtime: Value::Null,
                revision: 1,
            }),
            op_lock: Mutex::new(()),
            local: Mutex::new(LocalSlot {
                service: None,
                sim_running: None,
                sim_domestic: None,
                sim_mode: None,
                sim_started_at: String::new(),
                upstream_id: None,
                domestic_id: None,
                mode: None,
                last_error: None,
                restart_error: None,
            }),
            listeners: Mutex::new(Vec::new()),
            show_window_handler: Mutex::new(None),
            data_dir,
            log_file,
            token,
            simulated,
            autostart_cache: Mutex::new(Value::Null),
        });
        core.refresh_locked(true);
        crate::rules::init(&core.data_dir);
        core.try_restore_local_from_state();
        core
    }

    /// 供规则更新线程读取当前本地代理配置。
    pub fn rules_proxy_endpoint(&self) -> Option<ProxyEndpoint> {
        let inner = self.inner.lock();
        inner.store.state().proxy.endpoint()
    }

    /// 手动更新分流规则；成功后会清空本地 DNS 缓存，让新规则立即生效。
    pub fn update_rules(&self) -> Value {
        let proxy = self.rules_proxy_endpoint();
        let res = crate::rules::update_now(proxy);
        let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        if ok {
            {
                let slot = self.local.lock();
                if let Some(s) = slot.service.as_ref() {
                    s.clear_cache();
                }
            }
            self.notify();
        }
        if ok {
            json!({
                "ok": true,
                "message": res.get("message").cloned().unwrap_or(json!("分流规则已更新")),
                "rules": crate::rules::status(),
                "state": self.get_public_state(),
            })
        } else {
            json!({
                "ok": false,
                "error": res.get("error").cloned().unwrap_or(json!("更新分流规则失败")),
                "rules": crate::rules::status(),
                "state": self.get_public_state(),
            })
        }
    }

    pub fn add_listener(&self, f: StateListener) {
        self.listeners.lock().push(f);
    }

    pub fn set_show_window_handler(&self, f: Box<dyn Fn() + Send + Sync>) {
        *self.show_window_handler.lock() = Some(f);
    }

    pub fn show_window(&self) -> Value {
        if let Some(f) = self.show_window_handler.lock().as_ref() {
            f();
            json!({ "ok": true })
        } else {
            json!({ "ok": true })
        }
    }

    fn notify(&self) {
        let listeners = self.listeners.lock();
        for f in listeners.iter() {
            f();
        }
    }

    fn local_runtime_info(&self) -> LocalRuntimeInfo {
        let slot = self.local.lock();
        if let Some(p) = slot.sim_running {
            return LocalRuntimeInfo {
                running: true,
                simulated: true,
                upstream_id: Some(p.id.to_string()),
                mode: slot.sim_mode.clone().or_else(|| Some("single".to_string())),
                domestic_upstream_id: slot.sim_domestic.map(|d| d.id.to_string()),
                error: None,
            };
        }
        if let Some(s) = slot.service.as_ref() {
            return LocalRuntimeInfo {
                running: s.is_running(),
                simulated: false,
                upstream_id: slot.upstream_id.clone(),
                mode: slot.mode.clone().or_else(|| Some("single".to_string())),
                domestic_upstream_id: slot.domestic_id.clone(),
                error: None,
            };
        }
        LocalRuntimeInfo {
            running: false,
            simulated: self.simulated,
            upstream_id: None,
            mode: slot.mode.clone(),
            domestic_upstream_id: slot.domestic_id.clone(),
            error: slot.restart_error.clone().or_else(|| slot.last_error.clone()),
        }
    }

    fn refresh_locked(&self, save: bool) -> Value {
        let live_result = self.backend.read_system();
        let mut inner = self.inner.lock();
        let (live, live_error) = match live_result {
            Ok(l) => (l, None),
            Err(e) => (LiveSystem::empty(), Some(e)),
        };
        inner.live = live;
        inner.live_error = live_error;
        let info = {
            let slot = self.local.lock();
            if let Some(p) = slot.sim_running {
                LocalRuntimeInfo {
                    running: true,
                    simulated: true,
                    upstream_id: Some(p.id.to_string()),
                    mode: slot.sim_mode.clone().or_else(|| Some("single".to_string())),
                    domestic_upstream_id: slot.sim_domestic.map(|d| d.id.to_string()),
                    error: None,
                }
            } else if let Some(s) = slot.service.as_ref() {
                LocalRuntimeInfo {
                    running: s.is_running(),
                    simulated: false,
                    upstream_id: slot.upstream_id.clone(),
                    mode: slot.mode.clone().or_else(|| Some("single".to_string())),
                    domestic_upstream_id: slot.domestic_id.clone(),
                    error: None,
                }
            } else {
                LocalRuntimeInfo {
                    running: false,
                    simulated: self.simulated,
                    upstream_id: None,
                    mode: slot.mode.clone(),
                    domestic_upstream_id: slot.domestic_id.clone(),
                    error: slot.restart_error.clone().or_else(|| slot.last_error.clone()),
                }
            }
        };
        let runtime = compute_runtime(&inner.live, inner.store.state(), &info);
        inner.runtime = runtime.clone();
        let active_pid = runtime.get("active_provider").and_then(|v| v.as_str()).map(|s| s.to_string());
        {
            let st = inner.store.state_mut();
            st.active_provider = active_pid;
        }
        if save {
            if let Err(e) = inner.store.save() {
                self.log(&format!("保存状态失败：{}", e));
            }
        }
        runtime
    }

    pub fn log(&self, msg: &str) {
        crate::logging::log_line(&self.log_file, "INFO", "core", msg);
    }

    fn bump(inner: &mut Inner) {
        inner.revision += 1;
    }

    // ---------------------------------------------------------------- 公共状态

    pub fn capabilities(&self) -> Capabilities {
        self.backend.capabilities()
    }

    fn local_proxy_json(&self, state: &PersistentState, info: &LocalRuntimeInfo) -> Value {
        let slot = self.local.lock();
        let sim = self.simulated;
        let mut stats = json!({
            "queries": 0, "success": 0, "failed": 0, "domestic_queries": 0, "foreign_queries": 0, "ip_fallback_queries": 0,
            "last_error": null, "last_latency_ms": null, "started_at": null, "listen": [],
        });
        if let Some(s) = slot.service.as_ref() {
            stats = s.stats_json();
        } else if slot.sim_running.is_some() {
            let (dq, fq, iq) = if slot.sim_mode.as_deref() == Some("split") { (16, 7, 1) } else { (0, 24, 0) };
            stats = json!({
                "queries": 24, "success": 24, "failed": 0, "domestic_queries": dq, "foreign_queries": fq, "ip_fallback_queries": iq,
                "last_error": null, "last_latency_ms": 22.6,
                "started_at": if slot.sim_started_at.is_empty() { Value::Null } else { Value::String(slot.sim_started_at.clone()) },
                "listen": ["127.0.0.1:53", "[::1]:53"],
            });
        }
        let enabled_flag = state.local_proxy.as_ref().and_then(|v| v.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
        let mode = info
            .mode
            .clone()
            .or_else(|| state.local_proxy.as_ref().and_then(|v| v.get("mode")).and_then(|v| v.as_str()).map(|s| s.to_string()))
            .unwrap_or_else(|| "single".to_string());
        let upstream_out = if info.running {
            info.upstream_id.clone()
        } else if enabled_flag || info.error.is_some() {
            state
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("provider_id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| state.managed_provider.clone())
        } else {
            None
        };
        let domestic_out = if mode == "split" {
            info.domestic_upstream_id.clone().or_else(|| {
                state
                    .local_proxy
                    .as_ref()
                    .and_then(|v| v.get("domestic_provider_id"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
        } else {
            None
        };
        let upstream = upstream_out.as_deref().and_then(get_provider);
        let domestic = domestic_out.as_deref().and_then(get_provider);
        json!({
            "running": info.running,
            "simulated": sim,
            "mode": mode,
            "listen": stats.get("listen").cloned().unwrap_or(json!([])),
            "upstream_provider_id": upstream_out,
            "upstream_name": upstream.map(|p| p.name.to_string()),
            "foreign_provider_id": json!(if mode == "split" { upstream_out.clone() } else { None }),
            "foreign_name": if mode == "split" { upstream.map(|p| p.name.to_string()) } else { None },
            "domestic_provider_id": domestic_out,
            "domestic_name": domestic.map(|p| p.name.to_string()),
            "queries": stats.get("queries").cloned().unwrap_or(json!(0)),
            "success": stats.get("success").cloned().unwrap_or(json!(0)),
            "failed": stats.get("failed").cloned().unwrap_or(json!(0)),
            "domestic_queries": stats.get("domestic_queries").cloned().unwrap_or(json!(0)),
            "foreign_queries": stats.get("foreign_queries").cloned().unwrap_or(json!(0)),
            "ip_fallback_queries": stats.get("ip_fallback_queries").cloned().unwrap_or(json!(0)),
            "last_error": stats.get("last_error").cloned().unwrap_or(Value::Null),
            "last_latency_ms": stats.get("last_latency_ms").cloned().unwrap_or(Value::Null),
            "started_at": stats.get("started_at").cloned().unwrap_or(Value::Null),
            "error": info.error,
            "enabled": enabled_flag,
            "via": if state.proxy.is_transparent() {
                "transparent"
            } else if state.proxy.endpoint().is_some() {
                "local_proxy"
            } else {
                "direct"
            },
        })
    }

    pub fn public_state_locked(inner: &Inner, backend: &dyn SystemBackend, local_json: Value, autostart_json: Value, log_file: &str, data_dir: &str) -> Value {
        let state = inner.store.state();
        let runtime = inner.runtime.clone();
        let fp = compute_fingerprint(&runtime, state.managed);
        let providers: Vec<Value> = all_providers().iter().map(|p| p.public_json()).collect();
        let order_default: Vec<&str> = all_providers().iter().map(|p| p.id).collect();
        let borrowed: Vec<&'static Provider> = all_providers().iter().collect();
        let order_latency = probe::rank_provider_ids(&borrowed, &state.last_results);
        let leak_report = state.leak_report.as_ref().map(|r| {
            let mut rr = r.clone();
            let online = rr.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
            let same = rr.get("fingerprint").and_then(|v| v.as_str()).map(|f| f == fp).unwrap_or(false);
            rr["stale"] = Value::Bool(online && !same);
            rr
        });
        json!({
            "revision": inner.revision,
            "providers": providers,
            "order_default": order_default,
            "order_latency": order_latency,
            "status": runtime,
            "results": state.last_results,
            "results_at": state.last_test_at,
            "results_context": state.last_test_context,
            "history": state.history,
            "managed": state.managed,
            "applied_at": state.applied_at,
            "leak_report": leak_report,
            "capabilities": backend.capabilities(),
            "proxy": state.proxy.public_json(),
            "local_proxy": local_json,
            "rules": crate::rules::status(),
            "autostart": autostart_json,
            "diagnose": state.diagnose,
            "meta": {
                "version": crate::VERSION,
                "simulated": backend.simulated(),
                "live_error": inner.live_error,
                "data_dir": data_dir,
                "log_file": log_file,
            }
        })
    }

    pub fn get_public_state(&self) -> Value {
        let info = self.local_runtime_info();
        let autostart_json = self.autostart(false);
        let inner = self.inner.lock();
        let local_json = self.local_proxy_json(inner.store.state(), &info);
        let mut state = Self::public_state_locked(&inner, self.backend.as_ref(), local_json, autostart_json, &self.log_file, &self.data_dir.to_string_lossy());
        state["update"] = crate::update::status();
        state
    }

    /// 读开机启动状态。fresh=true 时强制重新向 Windows 查询（GET /api/autostart 用）。
    pub fn autostart(&self, fresh: bool) -> Value {
        let mut cache = self.autostart_cache.lock();
        let prev = cache.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        if fresh || cache.is_null() {
            *cache = if self.simulated { autostart::simulated(prev) } else { autostart::status() };
        }
        cache.clone()
    }

    /// 打开 / 关闭开机启动。演示模式下只改内存里的状态。
    pub fn set_autostart(&self, enabled: bool) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        if self.simulated {
            let st = autostart::simulated(enabled);
            *self.autostart_cache.lock() = st.clone();
            {
                let mut inner = self.inner.lock();
                Self::bump(&mut inner);
            }
            self.notify();
            return json!({ "ok": true, "autostart": st });
        }
        let applied = if enabled { autostart::enable() } else { autostart::disable() };
        match applied {
            Ok(()) => {
                let st = autostart::status();
                *self.autostart_cache.lock() = st.clone();
                {
                    let mut inner = self.inner.lock();
                    Self::bump(&mut inner);
                }
                self.log(&format!("开机启动已{}", if enabled { "打开" } else { "关闭" }));
                self.notify();
                json!({ "ok": true, "autostart": st })
            }
            Err(e) => json!({ "ok": false, "error": e }),
        }
    }

    fn busy() -> Value {
        json!({ "ok": false, "error": "现在有操作正在执行，稍等一下再试" })
    }

    // ---------------------------------------------------------------- 刷新

    pub fn refresh_system(&self) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        self.refresh_locked(true);
        self.notify();
        json!({ "ok": true, "state": self.get_public_state() })
    }

    // ---------------------------------------------------------------- 应用 / 切换

    fn caps_check(&self) -> Result<Capabilities, String> {
        let caps = self.backend.capabilities();
        if !caps.supported {
            return Err(caps
                .reason
                .clone()
                .unwrap_or_else(|| "这个 Windows 版本不支持系统级加密 DNS".into()));
        }
        if !caps.is_admin {
            return Err("修改系统 DNS 需要管理员权限，请右键 DNS Shield 选“以管理员身份运行”".into());
        }
        Ok(caps)
    }

    pub fn apply_provider(&self, provider_id: &str) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        self.apply_locked(provider_id)
    }

    fn apply_locked(&self, provider_id: &str) -> Value {
        if let Err(e) = self.caps_check() {
            return json!({ "ok": false, "error": e });
        }
        let Some(provider) = get_provider(provider_id) else {
            return json!({ "ok": false, "error": "未知的服务商" });
        };
        // 境外加密 DNS 在中国大陆默认网络下无法直连：先判断当前公网出口位置。
        // 大陆出口必须改用经过本地 HTTP/SOCKS5 代理的「本地 DNS 代理模式」；
        // 境外出口不做强制；无法判断时放行并在结果中给出警告。
        let mut region_warning: Option<String> = None;
        if provider.region == "intl" {
            let region = crate::region::detect(false);
            match region.get("is_mainland_china").and_then(|v| v.as_bool()) {
                Some(true) => {
                    let country = region.get("country").and_then(|v| v.as_str()).unwrap_or("中国大陆");
                    let ip = region.get("ip").and_then(|v| v.as_str()).unwrap_or("—");
                    let msg = format!(
                        "你现在在中国大陆（{}，IP {}）。境外加密 DNS（{}）在国内网络下直连不上，需要到「代理与诊断」里先配好本地 HTTP / SOCKS5 代理并启用，再到「本地 DNS 转发」里选它。如果你已经通过路由器或 VPN 能直接连境外，点右上角刷新后再试。",
                        country, ip, provider.name
                    );
                    return json!({
                        "ok": false,
                        "error": msg,
                        "requires_local_proxy": true,
                        "region": region,
                    });
                }
                Some(false) => {}
                None => {
                    region_warning = Some(
                        "查不到你现在是哪个地区的公网 IP；如果在中国大陆，境外加密 DNS 大概率连不上，建议改用本地 DNS 转发。"
                            .to_string(),
                    );
                }
            }
        }
        let live_before = match self.backend.read_system() {
            Ok(l) => l,
            Err(e) => return json!({ "ok": false, "error": format!("读取当前网络配置失败：{}", friendly_error(&e)) }),
        };
        if live_before.adapters.is_empty() {
            return json!({ "ok": false, "error": "没找到正在联网的网卡，请先连上网再试" });
        }

        // 如果当前处于本地 DNS 代理模式，先停止本地服务（保留最初快照）
        let prev_local_running = self.local_runtime_info().running;
        if prev_local_running {
            self.stop_local_service_only();
        }

        let (was_managed, mut snapshot, prev_provider, prev_touched) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let prev_id = if prev_local_running {
                st.managed_provider.clone()
            } else {
                st.active_provider.clone().or_else(|| st.managed_provider.clone())
            };
            (
                st.managed || prev_local_running,
                st.snapshot.clone(),
                prev_id.as_deref().and_then(get_provider),
                st.touched_doh_servers.clone(),
            )
        };
        if snapshot.is_none() {
            snapshot = Some(build_snapshot(&live_before));
        }
        // 本地代理模式切换过来的：快照里没有 DoH 信息时补充当前 DoH 视图（本地模式不改 DoH）
        let snapshot_value = snapshot.clone().unwrap_or_else(|| build_snapshot(&live_before));
        let prev_provider_for_rollback = if prev_local_running { None } else { prev_provider };

        let apply_res = self.backend.apply_provider(provider, true);
        let result: Result<ApplyResult, String> = apply_res;
        match result {
            Err(e) => {
                let msg = friendly_error(&e);
                let mut rollback_note = String::new();
                if was_managed && !prev_local_running {
                    if let Some(prev) = prev_provider_for_rollback {
                        if let Some(note) = self.try_rollback(prev, &live_before) {
                            rollback_note = note;
                        }
                    }
                }
                let full = if rollback_note.is_empty() {
                    format!("切换服务商没成功：{}", msg)
                } else {
                    format!("切换服务商没成功：{}（{}）", msg, rollback_note)
                };
                {
                    let mut inner = self.inner.lock();
                    let st = inner.store.state_mut();
                    st.push_history("apply", false, &full);
                    Self::bump(&mut inner);
                    let _ = inner.store.save();
                }
                self.refresh_locked(true);
                self.notify();
                return json!({ "ok": false, "error": full, "state": self.get_public_state() });
            }
            Ok(res) if !res.ok => {
                let raw = res.error.clone().unwrap_or_else(|| "原因不明".into());
                let msg = friendly_error(&raw);
                let mut rollback_note = String::new();
                if was_managed && !prev_local_running {
                    if let Some(prev) = prev_provider_for_rollback {
                        if let Some(note) = self.try_rollback(prev, &live_before) {
                            rollback_note = note;
                        }
                    }
                }
                let full = if rollback_note.is_empty() {
                    format!("切换服务商没成功：{}", msg)
                } else {
                    format!("切换服务商没成功：{}（{}）", msg, rollback_note)
                };
                self.log(&format!("应用 {} 失败：{} ({})", provider.id, msg, raw));
                {
                    let mut inner = self.inner.lock();
                    let st = inner.store.state_mut();
                    st.push_history("apply", false, &full);
                    Self::bump(&mut inner);
                    let _ = inner.store.save();
                }
                self.refresh_locked(true);
                self.notify();
                return json!({ "ok": false, "error": full, "state": self.get_public_state() });
            }
            Ok(res) => {
                let mut warnings = translate_warnings(&res.warnings, provider);
                if let Some(w) = region_warning {
                    if !warnings.contains(&w) {
                        warnings.push(w);
                    }
                }
                for ad in &res.adapters {
                    if let Some(err) = ad.get("error").and_then(|v| v.as_str()) {
                        if !err.trim().is_empty() {
                            let name = ad.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            let w = format!("网卡 {} 设置出错：{}", name, err);
                            if !warnings.contains(&w) {
                                warnings.push(w);
                            }
                        }
                    }
                }
                let smhnr = SmhnrState { exists: true, value: 1 };
                if let Err(e) = self.backend.write_smhnr(&smhnr) {
                    warnings.push(format!("多网卡防漏设置没写进去：{}", e));
                }
                let mut touched: HashSet<String> = prev_touched.into_iter().collect();
                for s in provider.all_servers() {
                    touched.insert(s.to_string());
                }
                let mut touched_vec: Vec<String> = touched.into_iter().collect();
                touched_vec.sort();
                {
                    let mut inner = self.inner.lock();
                    let st = inner.store.state_mut();
                    st.managed = true;
                    st.managed_provider = Some(provider.id.to_string());
                    st.snapshot = Some(snapshot_value);
                    st.applied_at = Some(now_iso());
                    st.touched_doh_servers = touched_vec;
                    st.local_proxy = None;
                    st.last_apply_warnings = warnings.clone();
                    // 系统 DNS 上下文已变化，旧测速结果不再对应当前环境，清空避免展示过期的「域名不存在」等错误
                    st.last_results.clear();
                    st.last_test_at = None;
                    st.last_test_context = Value::Null;
                }
                let runtime = self.refresh_locked(true);
                let ok_match = runtime.get("active_provider").and_then(|v| v.as_str()) == Some(provider.id);
                let encrypted = runtime.get("encrypted").and_then(|v| v.as_bool()).unwrap_or(false);
                if !ok_match || !encrypted {
                    let w = "系统 DNS 改了，但回头检查发现和预期对不上，请点刷新或者重新应用一次。".to_string();
                    if !warnings.contains(&w) {
                        warnings.push(w);
                    }
                }
                let (leak_protected, encrypted_now) = {
                    let inner = self.inner.lock();
                    (
                        inner.runtime.get("leak_protected").and_then(|v| v.as_bool()).unwrap_or(false),
                        inner.runtime.get("encrypted").and_then(|v| v.as_bool()).unwrap_or(false),
                    )
                };
                let status_text = if leak_protected {
                    "强制加密"
                } else if encrypted_now {
                    "已加密（普通模式）"
                } else {
                    "设置写进去了，但加密还没生效"
                };
                let history_text = format!("已启用 {} · {}", provider.name, status_text);
                {
                    let mut inner = self.inner.lock();
                    let st = inner.store.state_mut();
                    st.last_apply_warnings = warnings.clone();
                    st.push_history("apply", true, &history_text);
                    Self::bump(&mut inner);
                    let _ = inner.store.save();
                }
                self.log(&history_text);
                self.notify();
                json!({
                    "ok": true,
                    "provider_id": provider.id,
                    "warnings": warnings,
                    "state": self.get_public_state(),
                })
            }
        }
    }

    fn try_rollback(&self, prev: &'static Provider, _live_before: &LiveSystem) -> Option<String> {
        match self.backend.apply_provider(prev, true) {
            Ok(res) if res.ok => Some(format!("已回滚到 {}", prev.name)),
            Ok(res) => Some(format!(
                "没切回 {}：{}",
                prev.name,
                friendly_error(res.error.as_deref().unwrap_or("原因不明"))
            )),
            Err(e) => Some(format!("没切回 {}：{}", prev.name, friendly_error(&e))),
        }
    }

    // ---------------------------------------------------------------- 恢复 / 重置

    pub fn restore(&self) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        self.restore_locked()
    }

    fn restore_locked(&self) -> Value {
        if let Err(e) = self.caps_check() {
            return json!({ "ok": false, "error": e });
        }
        let local_running_now = self.local_runtime_info().running;
        let (managed, snapshot, managed_provider, active_provider, touched) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (
                st.managed,
                st.snapshot.clone(),
                st.managed_provider.clone(),
                st.active_provider.clone(),
                st.touched_doh_servers.clone(),
            )
        };
        let was_local_running = local_running_now;
        let _ = touched;
        if !managed && snapshot.is_none() && !was_local_running {
            return json!({ "ok": false, "error": "当前没有可以恢复的加密 DNS 设置" });
        }
        if was_local_running {
            self.stop_local_service_only();
        }
        let Some(snapshot) = snapshot else {
            return json!({
                "ok": false,
                "error": "找不到启用前的 DNS 备份，没法自动恢复。可以到 Windows 网络设置里手动改回自动获取 DNS。"
            });
        };
        let mut managed_servers: Vec<String> = Vec::new();
        for pid in [managed_provider.as_deref(), active_provider.as_deref()] {
            if let Some(p) = pid.and_then(get_provider) {
                for s in p.all_servers() {
                    if !managed_servers.contains(&s.to_string()) {
                        managed_servers.push(s.to_string());
                    }
                }
            }
        }
        if was_local_running {
            managed_servers.push("127.0.0.1".into());
            managed_servers.push("::1".into());
        }
        let global_mode = snapshot
            .get("global_doh")
            .and_then(|v| v.as_str())
            .unwrap_or("enabled")
            .to_string();
        let res = match self.backend.restore(&snapshot, &managed_servers, &global_mode) {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("恢复原来的 DNS 设置失败：{}", friendly_error(&e));
                self.record_history("restore", false, &msg);
                self.refresh_locked(true);
                self.notify();
                return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
            }
        };
        if !res.ok {
            let msg = format!(
                "恢复原来的 DNS 设置失败：{}",
                friendly_error(res.error.as_deref().unwrap_or("原因不明"))
            );
            self.record_history("restore", false, &msg);
            self.refresh_locked(true);
            self.notify();
            return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
        }
        let warnings = self.finish_restore_common(&snapshot, &res, "restore", "已恢复启用前的 DNS 设置");
        json!({ "ok": true, "warnings": warnings, "state": self.get_public_state() })
    }

    fn finish_restore_common(&self, snapshot: &Value, res: &RestoreResult, kind: &str, text: &str) -> Vec<String> {
        let mut warnings: Vec<String> = Vec::new();
        for w in &res.warnings {
            let t = w.trim();
            if t.is_empty() {
                continue;
            }
            if let Some(rest) = t.strip_prefix("adapter ") {
                let mapped = format!("有网卡已经不在了（{}），这几张直接跳过", rest);
                if !warnings.contains(&mapped) {
                    warnings.push(mapped);
                }
            } else if !warnings.contains(&t.to_string()) {
                warnings.push(t.to_string());
            }
        }
        let smhnr = snapshot
            .get("smhnr")
            .and_then(|v| {
                let exists = v.get("exists").and_then(|x| x.as_bool()).unwrap_or(false);
                let value = v.get("value").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                Some(SmhnrState { exists, value })
            })
            .unwrap_or(SmhnrState { exists: false, value: 0 });
        if let Err(e) = self.backend.write_smhnr(&smhnr) {
            let w = format!("多网卡防漏设置没还原成功：{}", e);
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.managed = false;
            st.managed_provider = None;
            st.active_provider = None;
            st.snapshot = None;
            st.applied_at = None;
            st.local_proxy = None;
            st.touched_doh_servers.clear();
            st.last_apply_warnings.clear();
            st.push_history(kind, true, text);
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        self.refresh_locked(true);
        self.notify();
        warnings
    }

    fn record_history(&self, kind: &str, ok: bool, text: &str) {
        let mut inner = self.inner.lock();
        let st = inner.store.state_mut();
        st.push_history(kind, ok, text);
        Self::bump(&mut inner);
        let _ = inner.store.save();
    }

    /// 重置为 Windows 自动（DHCP）DNS：不依赖快照，总是把活动网卡改回自动获取并清理 DoH 设置。
    pub fn reset_auto(&self) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        self.reset_auto_locked()
    }

    fn reset_auto_locked(&self) -> Value {
        if let Err(e) = self.caps_check() {
            return json!({ "ok": false, "error": e });
        }
        let was_local_running = self.local_runtime_info().running;
        let (snapshot, touched) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (st.snapshot.clone(), st.touched_doh_servers.clone())
        };
        if was_local_running {
            self.stop_local_service_only();
        }
        let res = match self.backend.reset_auto(snapshot.as_ref(), &touched) {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("改回自动获取失败：{}", friendly_error(&e));
                self.record_history("restore", false, &msg);
                self.refresh_locked(true);
                self.notify();
                return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
            }
        };
        if !res.ok {
            let msg = format!(
                "改回自动获取失败：{}",
                friendly_error(res.error.as_deref().unwrap_or("原因不明"))
            );
            self.record_history("restore", false, &msg);
            self.refresh_locked(true);
            self.notify();
            return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
        }
        let mut warnings: Vec<String> = Vec::new();
        for w in &res.warnings {
            let t = w.trim();
            if !t.is_empty() && !warnings.contains(&t.to_string()) {
                warnings.push(t.to_string());
            }
        }
        if let Err(e) = self.backend.write_smhnr(&SmhnrState { exists: false, value: 0 }) {
            warnings.push(format!("多网卡防漏设置没还原成功：{}", e));
        }
        let snapshot_doh = snapshot.clone();
        let _ = snapshot_doh;
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.managed = false;
            st.managed_provider = None;
            st.active_provider = None;
            st.snapshot = None;
            st.applied_at = None;
            st.local_proxy = None;
            st.touched_doh_servers.clear();
            st.last_apply_warnings.clear();
            st.push_history("restore", true, "已改回自动获取（DHCP）");
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        self.refresh_locked(true);
        self.notify();
        json!({ "ok": true, "warnings": warnings, "state": self.get_public_state() })
    }

    // ---------------------------------------------------------------- 测速

    pub fn run_speed_test(&self) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        self.speed_test_locked()
    }

    fn speed_test_locked(&self) -> Value {
        let providers: Vec<&'static Provider> = all_providers().iter().collect();
        let proxy_ep = {
            let inner = self.inner.lock();
            inner.store.state().proxy.endpoint()
        };
        let results: Map<String, Value> = if let Some(sim) = self.backend.simulate_speed_test(&providers) {
            sim
        } else {
            probe::probe_all(&providers, probe::DEFAULT_TIMEOUT, proxy_ep.clone())
        };
        let tested_at = now_iso();
        let ranked = probe::rank_provider_ids(&providers, &results);
        let fastest = probe::fastest_available(&providers, &results);
        let ok_count = results
            .values()
            .filter(|r| r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
            .count();
        let context = {
            let inner = self.inner.lock();
            let net = inner.runtime.get("network").cloned().unwrap_or(Value::Null);
            let mode = inner.runtime.get("doh_mode").cloned().unwrap_or(Value::Null);
            json!({
                "adapter": net.get("name").cloned().unwrap_or(Value::Null),
                "dns_v4": net.get("dns_v4").cloned().unwrap_or(json!([])),
                "mode": mode,
                "via_proxy": proxy_ep.as_ref().map(|p| p.display()),
            })
        };
        let history_text = match fastest {
            Some(p) => {
                let ms = results
                    .get(p.id)
                    .and_then(|r| r.get("latency_ms"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                format!(
                    "测速完成：{}/{} 个服务商能连上，最快的是 {}（{} ms）",
                    ok_count,
                    providers.len(),
                    p.name,
                    round1(ms)
                )
            }
            None => format!(
                "测速完成：{} 个服务商都连不上，请检查当前网络",
                providers.len()
            ),
        };
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.last_results = results.clone();
            st.last_test_at = Some(tested_at.clone());
            st.last_test_context = context;
            st.push_history("test", true, &history_text);
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        self.notify();
        json!({
            "ok": true,
            "results": results,
            "ranked": ranked,
            "fastest": fastest.map(|p| p.id),
            "ok_count": ok_count,
            "tested_at": tested_at,
            "history_text": history_text,
            "state": self.get_public_state(),
        })
    }

    /// 一键测速并启用最快节点。
    pub fn auto_best(&self) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        let test = self.speed_test_locked();
        if !test.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            return json!({ "ok": false, "error": test.get("error").cloned().unwrap_or(json!("测速没成功")) });
        }
        let Some(fastest_id) = test.get("fastest").and_then(|v| v.as_str()).map(|s| s.to_string()) else {
            return json!({ "ok": false, "error": "测速完成了，但当前网络下没有能连上的加密 DNS，请检查网络后再试" });
        };
        let region = crate::region::detect(false);
        let mainland = region.get("is_mainland_china").and_then(|v| v.as_bool()).unwrap_or(false);
        let results = test.get("results").cloned().unwrap_or(Value::Null);
        let mut chosen: Option<&'static Provider> = get_provider(&fastest_id);
        if mainland {
            if let Some(fp) = chosen {
                if fp.region == "intl" {
                    // 大陆出口下系统级境外 DoH 不可直连：自动模式只选可用的国内最快节点。
                    let ranked_ids: Vec<String> = test
                        .get("ranked")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                        .unwrap_or_default();
                    chosen = ranked_ids
                        .iter()
                        .filter_map(|id| get_provider(id))
                        .find(|p| {
                            p.region == "cn"
                                && results
                                    .get(p.id)
                                    .and_then(|r| r.get("ok"))
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false)
                        });
                    if chosen.is_none() {
                        return json!({
                            "ok": false,
                            "error": "你现在在中国大陆，能连上的都是境外加密 DNS，不通过代理没法直接用。请开启本地 DNS 转发后再选境外上游。",
                            "region": region,
                        });
                    }
                }
            }
        }
        let Some(p) = chosen else {
            return json!({ "ok": false, "error": "未知的服务商" });
        };
        let (already, leak_protected) = {
            let inner = self.inner.lock();
            let active = inner.runtime.get("active_provider").and_then(|v| v.as_str()) == Some(p.id);
            let leak = inner.runtime.get("leak_protected").and_then(|v| v.as_bool()).unwrap_or(false);
            (active, leak)
        };
        if already && leak_protected {
            let ms = test
                .get("results")
                .and_then(|r| r.get(p.id))
                .and_then(|r| r.get("latency_ms"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            return json!({
                "ok": true,
                "provider_id": p.id,
                "already_active": true,
                "message": format!("现在用的已经是最快的 {}（{} ms），不用换", p.name, round1(ms)),
                "warnings": [],
                "state": self.get_public_state(),
            });
        }
        let applied = self.apply_locked(p.id);
        if applied.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            let ms = test
                .get("results")
                .and_then(|r| r.get(p.id))
                .and_then(|r| r.get("latency_ms"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            json!({
                "ok": true,
                "provider_id": p.id,
                "already_active": false,
                "message": format!("已经换到最快的 {}（{} ms）", p.name, round1(ms)),
                "warnings": applied.get("warnings").cloned().unwrap_or(json!([])),
                "state": self.get_public_state(),
            })
        } else {
            json!({
                "ok": false,
                "error": applied.get("error").cloned().unwrap_or(json!("启用没成功")),
                "state": applied.get("state").cloned().unwrap_or(Value::Null),
            })
        }
    }

    // ---------------------------------------------------------------- 地区探测

    /// 当前公网出口位置（成功缓存 90 秒，失败缓存 30 秒）；force=true 强制重新探测。
    pub fn region_info(&self, force: bool) -> Value {
        crate::region::detect(force)
    }

    // ---------------------------------------------------------------- 泄露检测

    pub fn run_leak_check(&self, online: bool) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        self.refresh_locked(false);
        let local_info = self.local_runtime_info();
        let (runtime, live, live_error, managed, managed_provider, proxy_ep, upstream_local) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let upstream_local = if local_info.running {
                local_info.upstream_id.as_deref().and_then(get_provider)
            } else {
                None
            };
            (
                inner.runtime.clone(),
                inner.live.clone(),
                inner.live_error.clone(),
                st.managed,
                st.managed_provider.as_deref().and_then(get_provider),
                st.proxy.endpoint(),
                upstream_local,
            )
        };
        let active = runtime
            .get("active_provider")
            .and_then(|v| v.as_str())
            .and_then(get_provider);
        let ctx = LeakContext {
            runtime: &runtime,
            live: &live,
            active,
            managed_provider,
            upstream_local,
            simulated: self.simulated,
            live_error,
            proxy: proxy_ep,
            online,
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| leakcheck::run(&ctx)));
        let mut report = match result {
            Ok(r) => r,
            Err(_) => {
                let msg = "泄露检测没跑完：程序内部出错，请再试一次";
                self.record_history("test", false, msg);
                return json!({ "ok": false, "error": msg });
            }
        };
        let fp = compute_fingerprint(&runtime, managed);
        report["fingerprint"] = Value::String(fp);
        let summary_text = report
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("DNS 泄露检测")
            .to_string();
        let verdict = report.get("verdict").and_then(|v| v.as_str()).unwrap_or("protected").to_string();
        let ok = verdict == "protected";
        let hist = format!("泄露检测：{}", summary_text);
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.leak_report = Some(report.clone());
            st.push_history("test", ok, &hist);
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        self.notify();
        json!({ "ok": true, "report": report, "state": self.get_public_state() })
    }

    // ---------------------------------------------------------------- 代理配置

    pub fn update_proxy(&self, payload: &Value) -> Value {
        if self.local_runtime_info().running {
            return json!({
                "ok": false,
                "error": "本地 DNS 转发正在用这个代理，现在改不了。请先关掉本地 DNS 转发，再来修改或者停用代理。"
            });
        }
        let mut inner = self.inner.lock();
        let current = inner.store.state().proxy.clone();
        let next = match proxy::normalize_update(&current, payload) {
            Ok(n) => n,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let route_changed = next.route_key() != current.route_key();
        let proxy_public = next.public_json();
        let ep = next.endpoint();
        {
            let st = inner.store.state_mut();
            st.proxy = next;
            if route_changed {
                st.last_results.clear();
                st.last_test_at = None;
                st.last_test_context = Value::Null;
                if let Some(rep) = st.leak_report.as_mut() {
                    if rep.get("online").and_then(|v| v.as_bool()).unwrap_or(false) {
                        rep["stale"] = Value::Bool(true);
                    }
                }
            }
        }
        Self::bump(&mut inner);
        let save_err = inner.store.save().err();
        drop(inner);
        // 本地 DNS 代理若在运行，同步更新其代理配置
        {
            let slot = self.local.lock();
            if let Some(s) = slot.service.as_ref() {
                s.update_proxy(ep);
            }
        }
        if let Some(e) = save_err {
            return json!({ "ok": false, "error": e });
        }
        self.notify();
        json!({
            "ok": true,
            "proxy": proxy_public,
            "route_changed": route_changed,
            "message": if route_changed { "代理设置已保存。联网路线变了，之前的测速结果已经清空，建议重新测一次" } else { "代理设置已保存" },
            "state": self.get_public_state(),
        })
    }

    pub fn test_proxy(&self, payload: &Value) -> Value {
        let (cfg, default_provider_id) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (
                st.proxy.clone(),
                st.managed_provider
                    .clone()
                    .or_else(|| inner.runtime.get("active_provider").and_then(|v| v.as_str()).map(|s| s.to_string())),
            )
        };
        let requested = payload
            .get("provider_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or(default_provider_id)
            .unwrap_or_else(|| "alidns".to_string());
        let provider = match get_provider(&requested).or_else(|| get_provider("alidns")) {
            Some(p) => p,
            None => return json!({ "ok": false, "error": "未知的服务商" }),
        };
        if cfg.is_transparent() {
            if self.simulated {
                return json!({
                    "ok": true,
                    "reachable": true,
                    "latency_ms": 18.0,
                    "endpoint_latency_ms": Value::Null,
                    "error_code": Value::Null,
                    "error": Value::Null,
                    "advice": Value::Null,
                    "provider_id": provider.id,
                    "provider_name": provider.name,
                    "via_proxy": false,
                    "transparent": true,
                    "proxy": cfg.public_json(),
                });
            }
            let ip = provider.effective_probe_ips().first().copied().unwrap_or("").to_string();
            return match probe::probe_once(&ip, provider.probe_host, provider.probe_path, 4.0, None) {
                Ok(ms) => json!({
                    "ok": true,
                    "reachable": true,
                    "latency_ms": ms,
                    "endpoint_latency_ms": Value::Null,
                    "error_code": Value::Null,
                    "error": Value::Null,
                    "advice": Value::Null,
                    "provider_id": provider.id,
                    "provider_name": provider.name,
                    "via_proxy": false,
                    "transparent": true,
                    "proxy": cfg.public_json(),
                }),
                Err(e) => json!({
                    "ok": false,
                    "reachable": true,
                    "latency_ms": Value::Null,
                    "endpoint_latency_ms": Value::Null,
                    "error_code": e.code,
                    "error": e.error,
                    "advice": e.advice,
                    "provider_id": provider.id,
                    "provider_name": provider.name,
                    "via_proxy": false,
                    "transparent": true,
                    "proxy": cfg.public_json(),
                }),
            };
        }
        if cfg.host.trim().is_empty() || cfg.port == 0 {
            return json!({ "ok": false, "error": "请先填好代理地址和端口" });
        }
        let ep = ProxyEndpoint {
            kind: cfg.kind.clone(),
            host: cfg.host.trim().to_string(),
            port: cfg.port,
            username: cfg.username.clone(),
            password: cfg.password.clone().filter(|s| !s.is_empty()),
        };
        let endpoint_latency = match proxy::check_proxy_endpoint(&ep, 2.5) {
            Ok(ms) => ms,
            Err(e) => {
                return json!({
                    "ok": false,
                    "reachable": false,
                    "latency_ms": Value::Null,
                    "endpoint_latency_ms": Value::Null,
                    "error_code": e.code,
                    "error": e.error,
                    "advice": e.advice,
                    "provider_id": provider.id,
                    "provider_name": provider.name,
                    "proxy": cfg.public_json(),
                });
            }
        };
        let ip = provider.effective_probe_ips().first().copied().unwrap_or("").to_string();
        match probe::probe_once(&ip, provider.probe_host, provider.probe_path, 4.0, Some(&ep)) {
            Ok(ms) => json!({
                "ok": true,
                "reachable": true,
                "latency_ms": ms,
                "endpoint_latency_ms": endpoint_latency,
                "error_code": Value::Null,
                "error": Value::Null,
                "advice": Value::Null,
                "provider_id": provider.id,
                "provider_name": provider.name,
                "via_proxy": true,
                "proxy": cfg.public_json(),
            }),
            Err(e) => json!({
                "ok": false,
                "reachable": true,
                "latency_ms": Value::Null,
                "endpoint_latency_ms": endpoint_latency,
                "error_code": e.code,
                "error": e.error,
                "advice": e.advice,
                "provider_id": provider.id,
                "provider_name": provider.name,
                "via_proxy": true,
                "proxy": cfg.public_json(),
            }),
        }
    }

    pub fn scan_proxy(&self) -> Value {
        let found = if self.simulated {
            vec![json!({ "host": "127.0.0.1", "port": 7897, "type": "http", "latency_ms": 0.4, "url": "http://127.0.0.1:7897" })]
        } else {
            proxy::scan_local_proxy_ports()
        };
        json!({
            "ok": true,
            "found": found,
            "system_proxy": if self.simulated { json!({ "enabled": false, "server": "", "override": "" }) } else { proxy::read_system_proxy() },
            "env_proxy": proxy::read_env_proxy(),
            "scanned_at": now_iso(),
        })
    }

    pub fn diagnose(&self) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        self.refresh_locked(false);
        let local_info = self.local_runtime_info();
        let (runtime, managed, proxy_cfg, upstream_local) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let upstream_local = if local_info.running {
                local_info.upstream_id.as_deref().and_then(get_provider)
            } else {
                None
            };
            (inner.runtime.clone(), st.managed, st.proxy.clone(), upstream_local)
        };
        let active = runtime
            .get("active_provider")
            .and_then(|v| v.as_str())
            .and_then(get_provider);
        let ctx = DiagnoseContext {
            active,
            upstream_local,
            proxy_cfg: &proxy_cfg,
            simulated: self.simulated,
        };
        let diag = diagnose::run(&ctx);
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.diagnose = Some(diag.clone());
            let _ = managed;
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        self.notify();
        json!({ "ok": true, "diagnose": diag, "state": self.get_public_state() })
    }

    // ---------------------------------------------------------------- 本地 DNS 代理

    fn stop_local_service_only(&self) {
        let mut slot = self.local.lock();
        if let Some(s) = slot.service.take() {
            s.stop();
        }
        slot.sim_running = None;
        slot.sim_domestic = None;
        slot.sim_mode = None;
        slot.upstream_id = None;
        slot.domestic_id = None;
        slot.mode = None;
        slot.restart_error = None;
    }

    fn try_restore_local_from_state(&self) {
        let (enabled, provider_id, mode, domestic_id) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            match st.local_proxy.as_ref() {
                Some(v) => (
                    v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false),
                    v.get("provider_id").and_then(|x| x.as_str()).map(|s| s.to_string()),
                    v.get("mode").and_then(|x| x.as_str()).unwrap_or("single").to_string(),
                    v.get("domestic_provider_id").and_then(|x| x.as_str()).map(|s| s.to_string()),
                ),
                None => (false, None, "single".to_string(), None),
            }
        };
        if !enabled {
            return;
        }
        let Some(provider) = provider_id.as_deref().and_then(get_provider) else {
            return;
        };
        let is_split = mode == "split";
        let domestic = if is_split {
            domestic_id.as_deref().and_then(get_provider)
        } else {
            None
        };
        if is_split && domestic.is_none() {
            self.log("恢复本地 DNS 分流失败：没有找到国内上游");
            return;
        }
        if self.simulated {
            let mut slot = self.local.lock();
            slot.sim_running = Some(provider);
            slot.sim_domestic = domestic;
            slot.sim_mode = Some(mode.clone());
            slot.sim_started_at = now_iso();
            slot.upstream_id = Some(provider.id.to_string());
            slot.domestic_id = domestic.map(|p| p.id.to_string());
            slot.mode = Some(mode);
            slot.restart_error = None;
            drop(slot);
            self.refresh_locked(true);
            return;
        }
        let proxy_ep = {
            let inner = self.inner.lock();
            inner.store.state().proxy.endpoint()
        };
        let started = if let Some(dom) = domestic {
            LocalDnsService::start_split(dom, provider, proxy_ep)
        } else {
            LocalDnsService::start(provider, proxy_ep)
        };
        match started {
            Ok(svc) => {
                let mut slot = self.local.lock();
                slot.service = Some(svc);
                slot.upstream_id = Some(provider.id.to_string());
                slot.domestic_id = domestic.map(|p| p.id.to_string());
                slot.mode = Some(mode.clone());
                slot.restart_error = None;
                drop(slot);
                self.refresh_locked(true);
                if is_split {
                    let via_word = {
                        let inner = self.inner.lock();
                        if inner.store.state().proxy.is_transparent() { "透明代理" } else { "本地代理" }
                    };
                    self.log(&format!(
                        "已恢复本地 DNS 分流（国内 {} 直连，国外 {} 经{}）",
                        domestic.map(|p| p.name).unwrap_or("—"),
                        provider.name,
                        via_word
                    ));
                } else {
                    self.log(&format!("已恢复本地 DNS 代理（上游 {}）", provider.name));
                }
            }
            Err(e) => {
                self.log(&format!("恢复本地 DNS 代理失败：{}", e));
                {
                    let mut slot = self.local.lock();
                    slot.restart_error = Some(e.clone());
                }
                let mut inner = self.inner.lock();
                let was_managed = inner.store.state().managed;
                let st = inner.store.state_mut();
                if let Some(lp) = st.local_proxy.as_mut() {
                    if let Some(obj) = lp.as_object_mut() {
                        obj.insert("restart_error".into(), Value::String(e.clone()));
                    }
                }
                if !was_managed {
                    if let Some(obj) = st.local_proxy.as_mut().and_then(|v| v.as_object_mut()) {
                        obj.insert("enabled".into(), Value::Bool(false));
                    }
                }
                let _ = inner.store.save();
            }
        }
        self.refresh_locked(true);
    }

    pub fn set_local_proxy(&self, payload: &Value) -> Value {
        let Some(_guard) = self.op_lock.try_lock() else {
            return Self::busy();
        };
        let enable = payload.get("enable").and_then(|v| v.as_bool()).unwrap_or(false);
        if !enable {
            return self.local_proxy_disable_locked();
        }
        let provider_id = payload.get("provider_id").and_then(|v| v.as_str()).unwrap_or("");
        let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("single");
        if mode == "split" {
            let domestic_id = payload.get("domestic_provider_id").and_then(|v| v.as_str()).unwrap_or("");
            return self.local_proxy_enable_locked(provider_id, Some(domestic_id));
        }
        self.local_proxy_enable_locked(provider_id, None)
    }

    /// 分流模式下的国内上游：必须是国内服务商，并且直连 DoH 探测可用。
    fn validate_domestic_provider(&self, provider: &'static Provider) -> Result<(), String> {
        if provider.region != "cn" {
            return Err(format!(
                "分流里的国内上游必须选国内服务商，现在选的是「{}」。",
                provider.name
            ));
        }
        if self.simulated {
            return Ok(());
        }
        let probe_res = probe::probe_provider(provider, 4.0, None);
        let ok = probe_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        if !ok {
            let detail = probe_res
                .get("error")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("直连这个国内加密 DNS 失败");
            return Err(format!(
                "国内上游 {} 直连不通：{}。请检查当前网络，或者换一个国内服务商。",
                provider.name, detail
            ));
        }
        Ok(())
    }

    /// 校验本地 DNS 代理的启用前置条件：仅境外服务商 + 已启用本地代理 + 端点可达 + 经代理 DoH 可通。
    fn validate_local_proxy_for(&self, provider: &'static Provider) -> Result<Option<ProxyEndpoint>, String> {
        if provider.region != "intl" {
            return Err(format!(
                "本地 DNS 转发只用来访问境外 DNS，现在选的「{}」是国内服务商。国内服务商直接回「DNS 设置」页点启用就行，不用开本地转发。",
                provider.name
            ));
        }
        let cfg = {
            let inner = self.inner.lock();
            inner.store.state().proxy.clone()
        };
        if cfg.is_transparent() {
            if self.simulated {
                return Ok(None);
            }
            let probe_res = probe::probe_provider(provider, 4.0, None);
            let ok = probe_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if !ok {
                let detail = probe_res
                    .get("error")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("无法直连这个加密 DNS");
                let ip = provider.effective_probe_ips().first().copied().unwrap_or("");
                return Err(format!(
                    "当前选的是透明代理 / 直连模式，但程序直接连不上 {} 的加密 DNS：{}。请确认透明代理（TUN / 全局模式）已经接管发往 {}:443 的流量，节点也能访问该服务商。",
                    provider.name, detail, ip
                ));
            }
            return Ok(None);
        }
        let Some(ep) = cfg.endpoint() else {
            return Err(
                "开本地 DNS 转发之前，得先有能用的本地代理。请在上面「本地 HTTP / SOCKS5 代理」里填好地址和端口，打开「启用本地代理」并保存，再点「测试连接」确认能连上这个境外 DNS。"
                    .into(),
            );
        };
        if self.simulated {
            return Ok(Some(ep));
        }
        if let Err(e) = proxy::check_proxy_endpoint(&ep, 3.0) {
            return Err(format!(
                "连不上本地代理（{} {}:{}）：{}。请先打开你的代理软件（比如 Clash Verge、v2rayN），确认端口是对的，而且软件允许本地连接。",
                if ep.kind == "socks5" { "SOCKS5" } else { "HTTP" },
                ep.host,
                ep.port,
                e.error
            ));
        }
        let probe_res = probe::probe_provider(provider, 4.0, Some(&ep));
        let ok = probe_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        if !ok {
            let detail = probe_res
                .get("error")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("通过代理连不上这个加密 DNS");
            return Err(format!(
                "本地代理是通的，但通过它连不上 {} 的加密 DNS：{}。去代理软件里看看节点和分流规则能不能访问它，点上面的「测试连接」确认通了，再开本地 DNS 转发。",
                provider.name, detail
            ));
        }
        Ok(Some(ep))
    }

    fn local_proxy_state_json(provider: &'static Provider, domestic: Option<&'static Provider>, is_split: bool) -> Value {
        if is_split {
            json!({
                "enabled": true,
                "mode": "split",
                "provider_id": provider.id,
                "domestic_provider_id": domestic.map(|p| p.id),
                "restart_error": Value::Null,
            })
        } else {
            json!({
                "enabled": true,
                "mode": "single",
                "provider_id": provider.id,
                "restart_error": Value::Null,
            })
        }
    }

    fn local_proxy_enable_locked(&self, provider_id: &str, domestic_id: Option<&str>) -> Value {
        if let Err(e) = self.caps_check() {
            return json!({ "ok": false, "error": e });
        }
        let Some(provider) = get_provider(provider_id) else {
            return json!({ "ok": false, "error": "未知的服务商" });
        };
        let is_split = domestic_id.is_some();
        let domestic = if let Some(dom_id) = domestic_id {
            let Some(dom) = get_provider(dom_id) else {
                return json!({ "ok": false, "error": "未知的国内上游服务商" });
            };
            if let Err(e) = self.validate_domestic_provider(dom) {
                return json!({ "ok": false, "error": e });
            }
            Some(dom)
        } else {
            None
        };
        let via_transparent = {
            let inner = self.inner.lock();
            inner.store.state().proxy.is_transparent()
        };
        let route_word = if via_transparent { "透明代理" } else { "本地代理" };
        // 防呆：境外上游必须已配置并启用本地 HTTP/SOCKS5 代理，或选择透明代理模式；
        // 探测成功后才允许启用（或切换上游）。
        let proxy_ep = match self.validate_local_proxy_for(provider) {
            Ok(ep) => ep,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let info = self.local_runtime_info();
        // 已在运行：切换上游 / 模式（或重复启用）
        if info.running {
            let current_mode = info.mode.clone().unwrap_or_else(|| "single".to_string());
            let same = info.upstream_id.as_deref() == Some(provider.id)
                && current_mode == if is_split { "split" } else { "single" }
                && (!is_split || info.domestic_upstream_id.as_deref() == domestic.map(|p| p.id));
            if same {
                return json!({
                    "ok": true,
                    "message": if is_split {
                        format!("本地 DNS 分流已经在运行（国内 {} / 国外 {}）", domestic.map(|p| p.name).unwrap_or("—"), provider.name)
                    } else {
                        format!("本地 DNS 转发已经在运行（上游 {}）", provider.name)
                    },
                    "state": self.get_public_state(),
                });
            }
            if self.simulated {
                let mut slot = self.local.lock();
                slot.sim_running = Some(provider);
                slot.sim_domestic = domestic;
                slot.sim_mode = Some(if is_split { "split".into() } else { "single".into() });
                slot.upstream_id = Some(provider.id.to_string());
                slot.domestic_id = domestic.map(|p| p.id.to_string());
                slot.mode = Some(if is_split { "split".into() } else { "single".into() });
            } else {
                let mut slot = self.local.lock();
                if let Some(s) = slot.service.as_ref() {
                    if let Some(dom) = domestic {
                        s.update_split_config(dom, provider, proxy_ep);
                    } else {
                        s.update_config(provider, proxy_ep);
                    }
                }
                slot.upstream_id = Some(provider.id.to_string());
                slot.domestic_id = domestic.map(|p| p.id.to_string());
                slot.mode = Some(if is_split { "split".into() } else { "single".into() });
            }
            let message = if is_split {
                format!(
                    "本地 DNS 分流已切换（国内 {} 直连 / 国外 {} 经{}）",
                    domestic.map(|p| p.name).unwrap_or("—"),
                    provider.name,
                    route_word
                )
            } else {
                format!("本地 DNS 转发的上游已经换成 {}", provider.name)
            };
            {
                let mut inner = self.inner.lock();
                let st = inner.store.state_mut();
                st.managed_provider = Some(provider.id.to_string());
                st.local_proxy = Some(Self::local_proxy_state_json(provider, domestic, is_split));
                st.push_history("apply", true, &message);
                Self::bump(&mut inner);
                let _ = inner.store.save();
            }
            let runtime = self.refresh_locked(true);
            let warnings = runtime.get("warnings").cloned().unwrap_or(json!([]));
            self.notify();
            return json!({
                "ok": true,
                "message": message,
                "warnings": warnings,
                "state": self.get_public_state(),
            });
        }

        // 未运行：准备启动
        let live_before = match self.backend.read_system() {
            Ok(l) => l,
            Err(e) => return json!({ "ok": false, "error": format!("读取当前网络配置失败：{}", friendly_error(&e)) }),
        };
        if live_before.adapters.is_empty() {
            return json!({ "ok": false, "error": "没找到正在联网的网卡，请先连上网再试" });
        }
        // 1. 启动本地 DNS 服务（演示模式下仅记录状态）
        if self.simulated {
            let mut slot = self.local.lock();
            slot.sim_running = Some(provider);
            slot.sim_domestic = domestic;
            slot.sim_mode = Some(if is_split { "split".into() } else { "single".into() });
            slot.sim_started_at = now_iso();
            slot.upstream_id = Some(provider.id.to_string());
            slot.domestic_id = domestic.map(|p| p.id.to_string());
            slot.mode = Some(if is_split { "split".into() } else { "single".into() });
            slot.last_error = None;
            slot.restart_error = None;
        } else {
            let started = if let Some(dom) = domestic {
                LocalDnsService::start_split(dom, provider, proxy_ep)
            } else {
                LocalDnsService::start(provider, proxy_ep)
            };
            match started {
                Ok(svc) => {
                    let mut slot = self.local.lock();
                    slot.service = Some(svc);
                    slot.upstream_id = Some(provider.id.to_string());
                    slot.domestic_id = domestic.map(|p| p.id.to_string());
                    slot.mode = Some(if is_split { "split".into() } else { "single".into() });
                    slot.last_error = None;
                    slot.restart_error = None;
                }
                Err(e) => {
                    {
                        let mut slot = self.local.lock();
                        slot.last_error = Some(e.clone());
                    }
                    return json!({ "ok": false, "error": format!("本地 DNS 转发没启动成功：{}", e) });
                }
            }
        }

        // 2. 读取当前托管状态：若之前是直连模式，先按快照还原但保留快照
        let (was_managed, managed_provider, active_provider, mut snapshot) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (
                st.managed,
                st.managed_provider.clone(),
                st.active_provider.clone(),
                st.snapshot.clone(),
            )
        };
        let was_direct_managed = was_managed && snapshot.is_some() && {
            // 判断是否是直连托管：managed_provider 存在且网卡当前指向服务商（而不是 127.0.0.1）
            let points_to_local = live_before
                .adapters
                .iter()
                .any(|a| a.ipv4.iter().any(|ip| ip == "127.0.0.1"));
            !points_to_local
        };
        if was_direct_managed {
            let snap = snapshot.clone().unwrap();
            let mut servers: Vec<String> = Vec::new();
            for pid in [managed_provider.as_deref(), active_provider.as_deref()] {
                if let Some(p) = pid.and_then(get_provider) {
                    for s in p.all_servers() {
                        if !servers.contains(&s.to_string()) {
                            servers.push(s.to_string());
                        }
                    }
                }
            }
            let global_mode = snap.get("global_doh").and_then(|v| v.as_str()).unwrap_or("enabled").to_string();
            match self.backend.restore(&snap, &servers, &global_mode) {
                Ok(r) if r.ok => {}
                Ok(r) => {
                    self.stop_local_service_only();
                    let msg = format!(
                        "切到本地转发前，恢复原来的 DNS 设置失败：{}",
                        friendly_error(r.error.as_deref().unwrap_or("原因不明"))
                    );
                    return json!({ "ok": false, "error": msg });
                }
                Err(e) => {
                    self.stop_local_service_only();
                    return json!({
                        "ok": false,
                        "error": format!("切到本地转发前，恢复原来的 DNS 设置失败：{}", friendly_error(&e)),
                    });
                }
            }
        } else if snapshot.is_none() {
            snapshot = Some(build_snapshot(&live_before));
        }
        let snapshot_value = snapshot.unwrap_or_else(|| build_snapshot(&live_before));

        // 3. 把活动网卡 DNS 指向本机 127.0.0.1 / ::1
        let apply = self.backend.apply_local_dns();
        let apply_ok = matches!(&apply, Ok(r) if r.ok);
        if !apply_ok {
            // 失败：停止本地服务并尽量回滚
            let raw_err = match apply {
                Ok(r) => r.error.unwrap_or_else(|| "原因不明".into()),
                Err(e) => e,
            };
            if was_direct_managed {
                if let Some(prev) = managed_provider.as_deref().and_then(get_provider) {
                    let _ = self.backend.apply_provider(prev, true);
                }
            }
            self.stop_local_service_only();
            let msg = format!("设置网卡 DNS 没成功：{}", friendly_error(&raw_err));
            self.record_history("apply", false, &msg);
            self.refresh_locked(true);
            self.notify();
            return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
        }
        let mut warnings: Vec<String> = Vec::new();
        if let Ok(r) = &apply {
            for w in &r.warnings {
                let t = if w.trim() == "STRICT_MODE_UNSUPPORTED" {
                    "这个 Windows 版本不支持强制加密模式，已经改用普通加密（连不上时可能退回明文）".to_string()
                } else {
                    w.trim().to_string()
                };
                if !t.is_empty() && !warnings.contains(&t) {
                    warnings.push(t);
                }
            }
            for ad in &r.adapters {
                if let Some(err) = ad.get("error").and_then(|v| v.as_str()) {
                    if !err.trim().is_empty() {
                        let name = ad.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let w = format!("网卡 {} 设置出错：{}", name, err);
                        if !warnings.contains(&w) {
                            warnings.push(w);
                        }
                    }
                }
            }
        }
        // 4. SMHNR 加固
        if let Err(e) = self.backend.write_smhnr(&SmhnrState { exists: true, value: 1 }) {
            warnings.push(format!("多网卡防漏设置没写进去：{}", e));
        }
        // 5. 保存状态
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.managed = true;
            st.managed_provider = Some(provider.id.to_string());
            st.snapshot = Some(snapshot_value);
            st.applied_at = Some(now_iso());
            st.local_proxy = Some(Self::local_proxy_state_json(provider, domestic, is_split));
            st.last_apply_warnings = warnings.clone();
        }
        let runtime = self.refresh_locked(true);
        let mode_ok = runtime.get("mode").and_then(|v| v.as_str()) == Some("local");
        let encrypted = runtime.get("encrypted").and_then(|v| v.as_bool()).unwrap_or(false);
        if !mode_ok || !encrypted {
            let w = "系统 DNS 改了，但回头检查发现和预期对不上，请点刷新或者重新开启一次。".to_string();
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        let history_text = if is_split {
            format!(
                "已启用智能分流 · 国内 {} 直连 / 国外 {} 经{}",
                domestic.map(|p| p.name).unwrap_or("—"),
                provider.name,
                route_word
            )
        } else {
            format!("已启用 {} · 本地 DNS 转发", provider.name)
        };
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.last_apply_warnings = warnings.clone();
            st.push_history("apply", true, &history_text);
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        self.log(&history_text);
        self.notify();
        json!({
            "ok": true,
            "message": history_text,
            "provider_id": provider.id,
            "warnings": warnings,
            "state": self.get_public_state(),
        })
    }

    fn local_proxy_disable_locked(&self) -> Value {
        let running = self.local_runtime_info().running;
        let (managed, snapshot) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (st.managed, st.snapshot.clone())
        };
        if !running && !managed {
            return json!({
                "ok": true,
                "message": "本地 DNS 转发本来就没开，不用关",
                "warnings": [],
                "state": self.get_public_state(),
            });
        }
        if let Err(e) = self.caps_check() {
            return json!({ "ok": false, "error": e });
        }
        if running {
            self.stop_local_service_only();
        }
        let Some(snapshot) = snapshot else {
            // 没有快照：退回重置为自动 DHCP
            return self.reset_auto_locked();
        };
        let mut managed_servers: Vec<String> = vec!["127.0.0.1".into(), "::1".into()];
        if let Some(p) = managed_provider_from_state(self) {
            for s in p.all_servers() {
                if !managed_servers.contains(&s.to_string()) {
                    managed_servers.push(s.to_string());
                }
            }
        }
        let global_mode = snapshot.get("global_doh").and_then(|v| v.as_str()).unwrap_or("enabled").to_string();
        let res = match self.backend.restore(&snapshot, &managed_servers, &global_mode) {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("关闭本地 DNS 转发失败：{}", friendly_error(&e));
                self.record_history("restore", false, &msg);
                self.refresh_locked(true);
                self.notify();
                return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
            }
        };
        if !res.ok {
            let msg = format!(
                "关闭本地 DNS 转发失败：{}",
                friendly_error(res.error.as_deref().unwrap_or("原因不明"))
            );
            self.record_history("restore", false, &msg);
            self.refresh_locked(true);
            self.notify();
            return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
        }
        let warnings = self.finish_restore_common(&snapshot, &res, "restore", "已关闭本地 DNS 转发，原来的 DNS 设置也恢复了");
        json!({
            "ok": true,
            "message": "已关闭本地 DNS 转发，原来的 DNS 设置也恢复了",
            "warnings": warnings,
            "state": self.get_public_state(),
        })
    }

    /// 退出前清理：若本地 DNS 代理仍在运行，则恢复原 DNS 配置（避免系统 DNS 指向已停止的本地代理）。
    pub fn shutdown_cleanup(&self) {
        let info = self.local_runtime_info();
        if info.running {
            let _ = self.local_proxy_disable_locked();
        }
    }
}

fn managed_provider_from_state(core: &Core) -> Option<&'static Provider> {
    let inner = core.inner.lock();
    inner.store.state().managed_provider.as_deref().and_then(get_provider)
}

/// 供日志使用的时间显示。
pub fn pretty_time(iso: Option<&str>) -> String {
    human_time(iso)
}