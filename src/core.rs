//! 核心业务状态机：状态持久化、系统状态采集、应用 / 切换 / 恢复 / 测速 / 泄露检测 /
//! 代理配置 / 本地 DNS 代理模式 / 网络诊断。
#![allow(dead_code)]

use crate::autostart;
use crate::diagnose::{self, DiagnoseContext};
use crate::leakcheck::{self, LeakContext};
use crate::localdns::{Ipv6ListenStatus, LocalDnsService, UnknownPolicy};
use crate::probe;
use crate::providers::{all_providers, get_provider, normalize_doh_url, Provider, PROVIDERS};
use crate::proxy::{self, ProxyEndpoint, ProxyRoute};
use crate::store::{PersistentState, Store};
use crate::system_backend::{
    make_backend, Adapter, ApplyResult, Capabilities, DohEntry, LiveSystem, RestoreResult,
    SmhnrState, SystemBackend,
};
use crate::util::{human_time, now_iso, random_token, round1, sha1_hex};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

pub struct LocalRuntimeInfo {
    pub running: bool,
    pub simulated: bool,
    pub upstream_id: Option<String>,
    pub mode: Option<String>,
    pub domestic_upstream_id: Option<String>,
    pub unknown_policy: Option<String>,
    pub error: Option<String>,
    pub ipv6: Ipv6ListenStatus,
}

struct Inner {
    store: Store,
    live: LiveSystem,
    live_error: Option<String>,
    runtime: Value,
    revision: u64,
}

struct CaptiveWatch {
    fail_streak: u32,
    last_probe_ok: Option<bool>,
    last_checked_at: Option<String>,
    last_event: Option<String>,
    last_probe_at: Option<Instant>,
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
    unknown_policy: Option<String>,
    last_error: Option<String>,
    restart_error: Option<String>,
    /// 本地 DNS 服务运行过程中监听线程异常退出的说明（不是启动失败）。
    runtime_fault: Option<String>,
    /// 本地 DNS 监听异常后的自动重建尝试次数与上次尝试时间。
    auto_restart_attempts: u32,
    last_auto_restart: Option<std::time::Instant>,
    /// 本地 TCP 53 探活连续失败次数；连续失败达到阈值才重建，避免系统开机/唤醒繁忙时误杀健康服务。
    health_probe_failures: u32,
}

pub type StateListener = Box<dyn Fn() + Send + Sync>;

pub struct Core {
    pub backend: Box<dyn SystemBackend>,
    inner: Mutex<Inner>,
    op_lock: Mutex<()>,
    /// 实际写系统 DNS 的短锁：普通操作和紧急恢复共用，保证紧急恢复永远最后一个写入。
    sys_write_lock: Mutex<()>,
    /// 每次紧急恢复递增；普通操作持有旧 epoch 时必须在写入/提交前中止，避免覆盖“改回自动”。
    emergency_epoch: AtomicU64,
    /// 紧急恢复执行中；期间拒绝新的普通操作，后台监控也不自动改 DNS。
    emergency_active: AtomicBool,
    local: Mutex<LocalSlot>,
    listeners: Mutex<Vec<StateListener>>,
    show_window_handler: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    pub data_dir: PathBuf,
    pub log_file: String,
    pub token: String,
    pub simulated: bool,
    /// 开机启动状态缓存（Value::Null 表示还没查过）。查询要起一次 PowerShell，不能每次轮询都查。
    autostart_cache: Mutex<Value>,
    /// 透明代理 / TUN 出口验证状态缓存（与 DNS 加密状态分开保存）。
    transparent_egress: Mutex<Value>,
    /// 网络适配器动态监控状态（最近一次检查、变化原因与结果）。
    network_monitor: Mutex<Value>,
    /// 强制门户 / 无互联网探测（等待网络登录时自动改用 DHCP）；
    /// fail_streak 用于避免正常网络瞬断造成误判。
    captive_watch: Mutex<CaptiveWatch>,
    /// 上次异常退出后由看门狗恢复 DNS 的提示；启动时读取一次并显示给用户。
    startup_notice: Mutex<Option<String>>,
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

/// 正常轮询间隔是 2 秒。Windows 休眠/睡眠时：
/// - 如果 Instant 包含睡眠时间，tick_gap 会异常增大；
/// - 如果 Instant 暂停计数，wall_gap 会明显大于 tick_gap。
/// 两种情况下都应判定为休眠恢复并触发完整重检。
fn gap_indicates_resume(tick_gap: Duration, wall_gap: Duration) -> bool {
    tick_gap.as_secs() > 15 || wall_gap.as_secs() > tick_gap.as_secs().saturating_add(15)
}

/// 本地 DNS 转发临时退回 DHCP 等待恢复的类型。
/// `captive`：等待酒店 / 公共 Wi-Fi 登录或互联网恢复；
/// `proxy`：网络能上网，但配置的本地代理 / 透明代理还没启动好，等它可用后再接管 DNS。
fn local_wait_kind(kind: Option<&str>) -> &'static str {
    if kind == Some("proxy") {
        "proxy"
    } else {
        "captive"
    }
}

fn local_wait_message(kind: &str) -> String {
    if kind == "proxy" {
        "本地代理还没准备好，已临时把网卡 DNS 改回自动获取（DHCP）。等本地代理启动并能正常访问加密上游后，会自动重新启用本地 DNS 转发。".into()
    } else {
        "当前网络需要登录或暂时无法直接上网，已临时把网卡 DNS 改回自动获取（DHCP）。登录酒店 / 公共 Wi-Fi 或网络恢复后，会自动重新启用本地 DNS 转发。".into()
    }
}

/// 当前是否有已连接且带默认网关的可管理物理网卡（Wi-Fi / 以太网）。
/// 仅靠这个判断避免在没有连网时误触发回退；是否真的能上网再由 TLS 探测确认。
fn live_has_manageable_uplink(live: &LiveSystem) -> bool {
    live.adapters.iter().any(|a| {
        if !a.manageable {
            return false;
        }
        let has_gw = !a.gateway.trim().is_empty() && a.gateway.trim() != "0.0.0.0";
        let has_ip = a
            .ips
            .iter()
            .any(|ip| !ip.is_empty() && ip != "127.0.0.1" && !ip.starts_with("169.254."));
        has_gw && has_ip
    })
}

/// 是否还有可管理的活动网卡 DNS 指向本地转发（用于回退后修正残留的 127.0.0.1）。
fn managed_adapters_point_local(live: &LiveSystem) -> bool {
    live.adapters.iter().filter(|a| a.manageable).any(|a| {
        (a.has_v4 && a.ipv4.iter().any(|ip| ip == "127.0.0.1"))
            || (a.has_v6 && a.ipv6.iter().any(|ip| ip == "::1"))
    })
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
        for a in adapters.iter().filter(|a| a.manageable) {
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
                    (matches, partial) > (bm, bpar)
                        || ((matches, partial) == (bm, bpar) && p.order < bp.order)
                }
            }
        };
        if better {
            best = Some((p, matches, partial));
        }
    }
    let direct_provider = best.map(|(p, _, _)| p);

    // 本地转发是否被配置为启用：即使服务进程/监听线程挂了，只要状态里还记录本地转发启用，
    // 就必须继续按“本地 DNS 转发模式”展示保护失效，绝不能假装回到了未开启状态。
    let local_enabled_requested = state
        .local_proxy
        .as_ref()
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mode_local = local.running || local_enabled_requested;
    // 当前因为疑似酒店 / 公共 Wi-Fi 登录页或暂时断网，主动把系统 DNS 退回自动获取（DHCP）。
    // 此时保留本地转发配置，但不能显示成“保护失效”，更不能继续要求网卡 DNS 指向 127.0.0.1。
    let captive_fallback = state.captive_fallback && local_enabled_requested;
    let upstream_provider: Option<&'static Provider> = if mode_local {
        local
            .upstream_id
            .clone()
            .or_else(|| {
                state
                    .local_proxy
                    .as_ref()
                    .and_then(|v| v.get("provider_id"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .and_then(|id| get_provider(&id))
            .or_else(|| state.managed_provider.as_deref().and_then(get_provider))
    } else {
        None
    };
    let provider: Option<&'static Provider> = if mode_local {
        upstream_provider
    } else {
        direct_provider
    };

    let active_dns_v4 = dedupe_strings(
        adapters
            .iter()
            .flat_map(|a| a.ipv4.iter().cloned())
            .collect::<Vec<_>>(),
    );
    let active_dns_v6 = dedupe_strings(
        adapters
            .iter()
            .flat_map(|a| a.ipv6.iter().cloned())
            .collect::<Vec<_>>(),
    );

    let mut doh_ok = false;
    let mut fallback_disabled = false;
    let mut encrypted = false;
    let mut strict = false;
    // 只对可管理的物理网卡要求 IPv6 DNS 同步；虚拟/VPN 网卡的 DNS 不会被自动修改，单独给出警告。
    let mut v6_expected = adapters.iter().any(|a| a.manageable && a.has_v6);
    // 只要活动网卡上有 IPv6 地址、IPv6 DNS 或 IPv6 默认路由，就认为系统实际启用了 IPv6；
    // IPv6 监听失败/不可用不能算作“IPv6 已安全”。
    let v6_available = adapters
        .iter()
        .any(|a| a.has_v6 || a.has_v6_ip() || a.has_v6_route);
    let mut v6_synced = false;
    let mut leak_protected = false;
    let mut warnings: Vec<String> = Vec::new();

    if mode_local {
        let mode = "local";
        let _ = mode;
        let wait_kind = local_wait_kind(state.captive_fallback_kind.as_deref());
        if captive_fallback {
            // 临时回退到 DHCP：等待网络登录或等待本地代理就绪，不按保护失效处理。
            warnings.push(local_wait_message(wait_kind));
        } else {
        encrypted = local.running && upstream_provider.is_some();
        strict = false;
        doh_ok = encrypted;
        fallback_disabled = true;
        // 只有本地 IPv6 UDP/TCP 53 都启动成功，才允许把系统 IPv6 DNS 视为已同步到 ::1。
        v6_synced = v6_expected
            && local.ipv6.ready
            && adapters
                .iter()
                .filter(|a| a.manageable && a.has_v6)
                .all(|a| !a.ipv6.is_empty() && a.ipv6.iter().all(|ip| ip == "::1"));
        // 受管网卡的 IPv4 DNS 必须确实指向 127.0.0.1；只要有一张还指向外部/自动 DNS，
        // 查询就可能绕过本地转发，保护状态必须是失败而不是继续显示已保护。
        let v4_synced = adapters
            .iter()
            .filter(|a| a.manageable && a.has_v4)
            .all(|a| !a.ipv4.is_empty() && a.ipv4.iter().all(|ip| ip == "127.0.0.1"));
        leak_protected = encrypted && smhnr_disabled && v4_synced && (!v6_expected || v6_synced);
        if !local.running {
            let detail = local
                .error
                .as_deref()
                .unwrap_or("本地监听线程已经停止或没有启动");
            warnings.push(format!(
                "保护失效：本地 DNS 转发没有运行（{}）。系统 DNS 可能仍指向 127.0.0.1，域名查询会失败，但不会被改回明文 DNS。请重新开启本地转发，或点「恢复自动 DNS」。",
                detail
            ));
        }
        if upstream_provider.is_none() {
            warnings.push("保护失效：本地 DNS 转发没有可用的上游服务商，请重新选择并开启。".into());
        }
        for a in adapters.iter().filter(|a| a.manageable) {
            if a.has_v4 && !(a.ipv4.len() == 1 && a.ipv4[0] == "127.0.0.1") {
                let dns = if a.ipv4.is_empty() {
                    "未设置".to_string()
                } else {
                    a.ipv4.join(" / ")
                };
                warnings.push(format!(
                    "网卡 {}（index {}）的 IPv4 DNS 没指到本地转发（现在填的是 {}），查询可能从别的地方漏出去。请重新开启本地转发。",
                    a.name, a.index, dns
                ));
            }
        }
        if !local.ipv6.ready {
            let detail = local.ipv6.error_text();
            if v6_expected {
                warnings.push(format!(
                    "IPv6 本地 DNS 监听没有正常启动（{}）；为避免 IPv6 查询发不出去，系统 IPv6 DNS 没有配置为 ::1，走 IPv6 的查询可能绕过加密。",
                    detail
                ));
            }
            // 当前活动网卡没有启用 IPv6 时不涉及 IPv6 监听，也不据此发出警告。
        } else if v6_expected && !v6_synced {
            warnings.push("IPv6 本地 DNS 监听已启动，但有些网卡的 IPv6 DNS 没改到 ::1，走 IPv6 的查询可能绕过加密。".into());
        }
        if !smhnr_disabled {
            warnings.push(
                "Windows 的多网卡防漏设置没生效，电脑连着多张网卡时可能会多发出一些查询。".into(),
            );
        }
        }
    } else if let Some(p) = provider {
        let target_template = normalize_doh_url(p.doh_url);
        let servers_to_check: Vec<&str> = p.all_servers();
        doh_ok = !servers_to_check.is_empty()
            && servers_to_check.iter().all(|s| {
                live.doh_entries.iter().any(|e| {
                    e.server == *s
                        && e.auto_upgrade
                        && normalize_doh_url(&e.template) == target_template
                })
            });
        fallback_disabled = !servers_to_check.is_empty()
            && servers_to_check.iter().all(|s| {
                live.doh_entries.iter().any(|e| {
                    e.server == *s
                        && !e.allow_fallback
                        && normalize_doh_url(&e.template) == target_template
                })
            });
        let mode = live.doh_mode.as_str();
        // Fail Closed：Windows 原生 DoH 必须同时满足“系统 DoH 已启用/强制”且所有受管服务器
        // AllowFallbackToUdp=false。只要还允许退回 UDP，就不能算加密保护生效。
        encrypted = doh_ok && fallback_disabled && (mode == "auto" || mode == "enabled");
        strict = mode == "auto";
        v6_synced = v6_expected
            && adapters
                .iter()
                .filter(|a| a.manageable && a.has_v6)
                .all(|a| {
                    !a.ipv6.is_empty()
                        && a.ipv6.iter().all(|ip| p.servers_v6.contains(&ip.as_str()))
                });
        leak_protected = encrypted
            && strict
            && fallback_disabled
            && smhnr_disabled
            && (!v6_expected || v6_synced);

        if !doh_ok {
            warnings.push(format!(
                "DNS 已经指到 {} 了，但系统的加密规则没配对，查询可能还在走明文。请重新应用一次。",
                p.name
            ));
        }
        if mode != "auto" {
            warnings.push(
                "系统的加密开关现在是“普通模式”，加密连不上时可能退回明文。请重新应用一次。".into(),
            );
        }
        if !fallback_disabled {
            warnings.push("还有 DNS 服务器允许在加密失败时退回明文，请重新应用一次。".into());
        }
        if !smhnr_disabled {
            warnings.push(
                "Windows 的多网卡防漏设置没生效，电脑连着多张网卡时可能会多发出一些查询。".into(),
            );
        }
        for a in adapters.iter().filter(|a| a.manageable) {
            if a.has_v4
                && !(a.ipv4.iter().all(|ip| p.servers_v4.contains(&ip.as_str()))
                    && !a.ipv4.is_empty())
            {
                let dns = if a.ipv4.is_empty() {
                    "未设置".to_string()
                } else {
                    a.ipv4.join(" / ")
                };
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

    // 发现未受管理的活动网卡（VPN / Clash TUN / Hyper-V / WSL 等）时只警告，不尝试修改它们的 DNS。
    if !captive_fallback && (state.managed || local.running || direct_provider.is_some()) {
        for a in adapters.iter().filter(|a| !a.manageable) {
            let mut dns_bits: Vec<String> = Vec::new();
            if a.has_v4 {
                dns_bits.push(format!(
                    "IPv4 DNS {}",
                    if a.ipv4.is_empty() {
                        "未设置".to_string()
                    } else {
                        a.ipv4.join(" / ")
                    }
                ));
            }
            if a.has_v6 {
                dns_bits.push(format!(
                    "IPv6 DNS {}",
                    if a.ipv6.is_empty() {
                        "未设置".to_string()
                    } else {
                        a.ipv6.join(" / ")
                    }
                ));
            }
            let dns_note = if dns_bits.is_empty() {
                String::new()
            } else {
                format!("（当前{}）", dns_bits.join("，"))
            };
            warnings.push(format!(
                "检测到未受管理的活动{} {}（{}）{}。为避免破坏 VPN、代理或虚拟网络，DNS Shield 不会自动修改它的 DNS；请确认这个网络的 DNS 不会绕过加密保护。",
                adapter_role_label(a),
                a.name,
                a.role,
                dns_note
            ));
        }
    }

    // 2. 网络信息
    let chosen = adapters
        .iter()
        .filter(|a| a.manageable)
        .find(|a| !a.gateway.trim().is_empty() && a.gateway != "0.0.0.0")
        .or_else(|| adapters.iter().filter(|a| a.manageable).find(|a| a.has_v4))
        .or_else(|| adapters.iter().find(|a| a.manageable))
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

    let protection_configured = mode_local || provider.is_some();
    let protection_failed = protection_configured && !leak_protected && !captive_fallback;
    let protection_status = if captive_fallback {
        "captive"
    } else if leak_protected {
        "protected"
    } else if protection_failed {
        "failed"
    } else {
        "off"
    };
    let wait_kind = local_wait_kind(state.captive_fallback_kind.as_deref());
    let protection_reason = if captive_fallback {
        Value::String(local_wait_message(wait_kind))
    } else if protection_failed {
        Value::String(
            warnings
                .first()
                .cloned()
                .unwrap_or_else(|| "保护未完全生效，请检查 DNS 设置。".into()),
        )
    } else {
        Value::Null
    };

    json!({
        "dns_match": provider.is_some(),
        "doh_ok": doh_ok,
        "fallback_disabled": fallback_disabled,
        "encrypted": encrypted,
        "strict": strict,
        "leak_protected": leak_protected,
        "protection_configured": protection_configured,
        "protection_failed": protection_failed,
        "protection_status": protection_status,
        "protection_reason": protection_reason,
        "captive_fallback": captive_fallback,
        "captive_fallback_since": state.captive_fallback_since,
        "captive_fallback_reason": state.captive_fallback_reason,
        "captive_fallback_kind": if captive_fallback { Value::String(wait_kind.to_string()) } else { Value::Null },
        "smhnr_disabled": smhnr_disabled,
        "v6_expected": v6_expected,
        "v6_available": v6_available,
        "v6_synced": v6_synced,
        "v6_listen_ready": local.ipv6.ready,
        "v6_listen_udp": local.ipv6.udp,
        "v6_listen_tcp": local.ipv6.tcp,
        "v6_listen_errors": local.ipv6.errors.clone(),
        "v6_listen_error": if local.ipv6.errors.is_empty() {
            Value::Null
        } else {
            Value::String(local.ipv6.error_text())
        },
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
        .filter(|a| a.manageable)
        .map(|a| {
            json!({
                "index": a.index,
                "name": a.name,
                "kind": a.kind,
                "role": a.role,
                "manageable": a.manageable,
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
    if text == "NO_MANAGEABLE_ADAPTER" || text.contains("NO_MANAGEABLE_ADAPTER") {
        return "没找到可管理的物理网卡（Wi-Fi 或以太网）；VPN、代理 TUN 和虚拟网卡的 DNS 不会被自动修改".into();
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
        return format!(
            "设置网卡 DNS 没成功：{}（可以试试以管理员身份运行）",
            rest.trim()
        );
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
                "这个 Windows 版本不支持强制加密模式，已经改用普通加密（连不上时可能退回明文）"
                    .to_string()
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

fn adapter_role_label(a: &Adapter) -> String {
    match (a.kind.as_str(), a.role.as_str()) {
        ("physical", "wifi") => "Wi-Fi 网卡".into(),
        ("physical", "ethernet") => "以太网卡".into(),
        ("vpn", "tun") => "代理 TUN 网卡".into(),
        ("vpn", _) => "VPN 网卡".into(),
        ("virtual", "hyperv") => "Hyper-V 虚拟网卡".into(),
        ("virtual", "wsl") => "WSL 虚拟网卡".into(),
        ("virtual", "vm") => "虚拟机网卡".into(),
        ("virtual", "bluetooth") => "蓝牙网卡".into(),
        ("virtual", _) => "虚拟网卡".into(),
        ("system", _) => "系统网卡".into(),
        _ => "网卡".into(),
    }
}

/// 对比前后两份系统快照，生成便于排查的网络变化原因。
fn describe_network_diff(prev: &LiveSystem, cur: &LiveSystem) -> String {
    use std::collections::HashMap;
    let old: HashMap<i32, &Adapter> = prev.adapters.iter().map(|a| (a.index, a)).collect();
    let new: HashMap<i32, &Adapter> = cur.adapters.iter().map(|a| (a.index, a)).collect();
    let mut events: Vec<String> = Vec::new();
    let mut push = |s: String| {
        if !s.trim().is_empty() && !events.contains(&s) {
            events.push(s);
        }
    };
    let old_wifi = prev
        .adapters
        .iter()
        .any(|a| a.manageable && a.role == "wifi");
    let new_wifi = cur
        .adapters
        .iter()
        .any(|a| a.manageable && a.role == "wifi");
    let old_eth = prev
        .adapters
        .iter()
        .any(|a| a.manageable && a.role == "ethernet");
    let new_eth = cur
        .adapters
        .iter()
        .any(|a| a.manageable && a.role == "ethernet");
    if (old_wifi != new_wifi && old_eth != new_eth)
        || (old_wifi && !new_wifi && new_eth)
        || (old_eth && !new_eth && new_wifi)
    {
        push("Wi-Fi 与以太网切换".into());
    }
    for a in cur.adapters.iter().filter(|a| a.manageable) {
        if let Some(o) = old.get(&a.index) {
            if o.ipv4 != a.ipv4 || o.ipv6 != a.ipv6 {
                push(format!("{} 的 DNS 地址发生变化", a.name));
            } else if o.ips != a.ips || o.has_v4 != a.has_v4 || o.has_v6 != a.has_v6 {
                push(format!("{} 的 IP 地址或启用状态发生变化", a.name));
            }
        } else {
            push(format!("新增{} {}", adapter_role_label(a), a.name));
        }
    }
    for o in prev.adapters.iter().filter(|a| a.manageable) {
        if !new.contains_key(&o.index) {
            push(format!("{} 已离线", o.name));
        }
    }
    for a in &cur.adapters {
        if !a.manageable && !old.contains_key(&a.index) {
            if a.role == "tun" || a.role == "vpn" {
                push(format!("VPN/代理网卡 {} 已连接或上线", a.name));
            } else {
                push(format!(
                    "新增未受管理的{} {}",
                    adapter_role_label(a),
                    a.name
                ));
            }
        }
    }
    for o in &prev.adapters {
        if !o.manageable && !new.contains_key(&o.index) && (o.role == "tun" || o.role == "vpn") {
            push(format!("VPN/代理网卡 {} 已断开或下线", o.name));
        }
    }
    if events.is_empty() {
        "网络配置发生变化".into()
    } else {
        events.truncate(5);
        events.join("；")
    }
}

/// 把监控过程中新出现且可管理的物理网卡加入原始 DNS 快照，确保之后能正确恢复。
fn append_new_adapters_to_snapshot(snapshot: &mut Value, live: &LiveSystem) -> bool {
    let Some(arr) = snapshot.get_mut("adapters").and_then(|v| v.as_array_mut()) else {
        return false;
    };
    let mut seen: HashSet<i64> = arr
        .iter()
        .filter_map(|v| v.get("index").and_then(|x| x.as_i64()))
        .collect();
    let mut changed = false;
    for a in live.adapters.iter().filter(|a| a.manageable) {
        if seen.insert(a.index as i64) {
            arr.push(json!({
                "index": a.index,
                "name": a.name,
                "kind": a.kind,
                "role": a.role,
                "manageable": a.manageable,
                "old_v4": a.ipv4,
                "old_v6": a.ipv6,
                "source_v4": a.source_v4,
                "source_v6": a.source_v6,
            }));
            changed = true;
        }
    }
    changed
}

fn managed_adapters_need_local_apply(live: &LiveSystem, ipv6_ready: bool) -> bool {
    live.adapters.iter().filter(|a| a.manageable).any(|a| {
        let v4_bad = a.has_v4 && !(a.ipv4.len() == 1 && a.ipv4[0] == "127.0.0.1");
        let v6_bad = a.has_v6
            && if ipv6_ready {
                !(a.ipv6.len() == 1 && a.ipv6[0] == "::1")
            } else {
                a.ipv6.iter().any(|ip| ip == "::1")
            };
        v4_bad || v6_bad
    })
}

fn managed_adapters_need_provider_apply(live: &LiveSystem, p: &Provider) -> bool {
    live.adapters.iter().filter(|a| a.manageable).any(|a| {
        let v4_bad = a.has_v4
            && (a.ipv4.is_empty() || !a.ipv4.iter().all(|ip| p.servers_v4.contains(&ip.as_str())));
        let v6_bad = a.has_v6
            && (p.servers_v6.is_empty()
                || a.ipv6.is_empty()
                || !a.ipv6.iter().all(|ip| p.servers_v6.contains(&ip.as_str())));
        v4_bad || v6_bad
    })
}

fn build_public_state(
    revision: u64,
    state: &PersistentState,
    runtime: &Value,
    live_error: Option<&str>,
    backend: &dyn SystemBackend,
    local_json: Value,
    autostart_json: Value,
    log_file: &str,
    data_dir: &str,
) -> Value {
    let fp = compute_fingerprint(runtime, state.managed);
    let providers: Vec<Value> = all_providers().iter().map(|p| p.public_json()).collect();
    let order_default: Vec<&str> = all_providers().iter().map(|p| p.id).collect();
    let borrowed: Vec<&'static Provider> = all_providers().iter().collect();
    let order_latency = probe::rank_provider_ids(&borrowed, &state.last_results);
    let leak_report = state.leak_report.as_ref().map(|r| {
        let mut rr = r.clone();
        let online = rr.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
        let same = rr
            .get("fingerprint")
            .and_then(|v| v.as_str())
            .map(|f| f == fp)
            .unwrap_or(false);
        rr["stale"] = Value::Bool(online && !same);
        rr
    });
    json!({
        "revision": revision,
        "providers": providers,
        "order_default": order_default,
        "order_latency": order_latency,
        "status": runtime,
        "results": state.last_results,
        "results_at": state.last_test_at,
        "results_context": state.last_test_context,
        "history": state.history,
        "managed": state.managed,
        "captive_fallback": state.captive_fallback,
        "captive_fallback_since": state.captive_fallback_since,
        "captive_fallback_reason": state.captive_fallback_reason,
        "captive_fallback_kind": state.captive_fallback_kind,
        "applied_at": state.applied_at,
        "leak_report": leak_report,
        "capabilities": backend.capabilities(),
        "proxy": state.proxy.public_json(),
        "proxy_egress": runtime.get("proxy_egress").cloned().unwrap_or(Value::Null),
        "startup_notice": runtime.get("startup_notice").cloned().unwrap_or(Value::Null),
        "local_proxy": local_json,
        "rules": crate::rules::status(),
        "autostart": autostart_json,
        "webrtc_guard": crate::webrtc_guard::public_json(state.webrtc_guard),
        "diagnose": state.diagnose,
        "meta": {
            "version": crate::VERSION,
            "simulated": backend.simulated(),
            "live_error": live_error,
            "data_dir": data_dir,
            "log_file": log_file,
        }
    })
}

fn route_unverified_status(mode: &str, label: &str, reason: &str) -> Value {
    json!({
        "mode": mode,
        "status": "unverified",
        "verified": false,
        "label": label,
        "reason": reason,
        "tun_adapters": [],
        "routes": [],
        "probe_ok": false,
        "probe_error": reason,
        "latency_ms": Value::Null,
        "checked_at": now_iso(),
    })
}

fn route_verified_status(mode: &str, label: &str, latency_ms: Value) -> Value {
    json!({
        "mode": mode,
        "status": "verified",
        "verified": true,
        "label": label,
        "reason": "",
        "tun_adapters": [],
        "routes": [],
        "probe_ok": true,
        "probe_error": Value::Null,
        "latency_ms": latency_ms,
        "checked_at": now_iso(),
    })
}

/// 普通操作的并发票据：持有 op_lock，并记住开始时的紧急恢复 epoch。
struct OpTicket<'a> {
    _guard: parking_lot::MutexGuard<'a, ()>,
    epoch: u64,
}

/// 紧急恢复生命周期守卫：结束时只在没有更新一轮紧急恢复的情况下清除 active 标记。
struct EmergencyGuard<'a> {
    core: &'a Core,
    epoch: u64,
}

impl Drop for EmergencyGuard<'_> {
    fn drop(&mut self) {
        if self.core.emergency_epoch.load(Ordering::Acquire) == self.epoch {
            self.core.emergency_active.store(false, Ordering::Release);
        }
    }
}

impl Core {
    fn begin_op(&self) -> Result<OpTicket<'_>, Value> {
        if self.emergency_active.load(Ordering::Acquire) {
            return Err(Self::emergency_busy());
        }
        let Some(guard) = self.op_lock.try_lock() else {
            return Err(Self::busy());
        };
        let epoch = self.emergency_epoch.load(Ordering::Acquire);
        if self.emergency_active.load(Ordering::Acquire)
            || self.emergency_epoch.load(Ordering::Acquire) != epoch
        {
            return Err(Self::emergency_busy());
        }
        Ok(OpTicket {
            _guard: guard,
            epoch,
        })
    }

    fn begin_emergency(&self, label: &str) -> (u64, EmergencyGuard<'_>) {
        let epoch = self.emergency_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.emergency_active.store(true, Ordering::Release);
        self.log(&format!(
            "紧急恢复：{}（抢占其他操作，优先恢复网络）",
            label
        ));
        (epoch, EmergencyGuard { core: self, epoch })
    }

    fn superseded(&self, epoch: u64) -> bool {
        self.emergency_epoch.load(Ordering::Acquire) != epoch
    }

    /// 普通操作写系统 DNS 前先拿短锁并复核 epoch；紧急恢复开始后旧操作不得再写系统。
    fn write_guard(&self, epoch: u64) -> Option<parking_lot::MutexGuard<'_, ()>> {
        let guard = self.sys_write_lock.lock();
        if self.superseded(epoch) {
            None
        } else {
            Some(guard)
        }
    }

    /// 紧急恢复专用：只发停止信号并后台收尾，绝不等待卡在上游请求里的工作线程。
    fn stop_local_service_for_emergency(&self) {
        let svc = {
            let mut slot = self.local.lock();
            slot.sim_running = None;
            slot.sim_domestic = None;
            slot.sim_mode = None;
            slot.upstream_id = None;
            slot.domestic_id = None;
            slot.mode = None;
            slot.unknown_policy = None;
            slot.restart_error = None;
            slot.runtime_fault = None;
            slot.service.take()
        };
        if let Some(s) = svc {
            s.signal_stop();
            std::thread::spawn(move || s.stop());
        }
    }

    pub fn new(data_dir: PathBuf, log_file: String, simulate: bool) -> Arc<Core> {
        let backend = make_backend(simulate);
        let simulated = backend.simulated();
        let _ = std::fs::create_dir_all(&data_dir);
        let store = Store::load(&data_dir);
        let token = random_token();
        let initial_local_enabled = store
            .state()
            .local_proxy
            .as_ref()
            .and_then(|v| v.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let transparent_initial = if store.state().proxy.is_transparent() {
            proxy::unverified_status("等待检查透明代理 / TUN 路径")
        } else if initial_local_enabled {
            match store.state().proxy.route() {
                ProxyRoute::Local(_) => {
                    route_unverified_status("local_proxy", "代理路径未验证", "等待检查本地代理路径")
                }
                _ => route_unverified_status("direct", "加密上游未验证", "等待检查加密上游连接"),
            }
        } else {
            proxy::not_applicable_status()
        };
        let startup_notice = if simulate {
            None
        } else {
            crate::watchdog::take_startup_notice(&data_dir)
        };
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
            sys_write_lock: Mutex::new(()),
            emergency_epoch: AtomicU64::new(0),
            emergency_active: AtomicBool::new(false),
            local: Mutex::new(LocalSlot {
                service: None,
                sim_running: None,
                sim_domestic: None,
                sim_mode: None,
                sim_started_at: String::new(),
                upstream_id: None,
                domestic_id: None,
                mode: None,
                unknown_policy: None,
                last_error: None,
                restart_error: None,
                runtime_fault: None,
                auto_restart_attempts: 0,
                last_auto_restart: None,
                health_probe_failures: 0,
            }),
            listeners: Mutex::new(Vec::new()),
            show_window_handler: Mutex::new(None),
            data_dir,
            log_file,
            token,
            simulated,
            autostart_cache: Mutex::new(Value::Null),
            transparent_egress: Mutex::new(transparent_initial),
            network_monitor: Mutex::new(json!({
                "active": false,
                "last_event": Value::Null,
                "last_checked_at": Value::Null,
                "last_result": Value::Null,
                "last_changes": 0u64,
                "local_service_alive": Value::Null,
                "last_full_check_at": Value::Null,
            })),
            startup_notice: Mutex::new(startup_notice),
            captive_watch: Mutex::new(CaptiveWatch {
                fail_streak: 0,
                last_probe_ok: None,
                last_checked_at: None,
                last_event: None,
                last_probe_at: None,
            }),
        });
        // 上次退出前开着 WebRTC 防泄露时，启动后重新写一遍策略：
        // 既能修复旧版本写错的 Edge 策略值，也能防止策略被其他软件清理后界面却仍显示已开启。
        if !simulated && core.inner.lock().store.state().webrtc_guard {
            if let Err(e) = crate::webrtc_guard::set_enabled(true, &core.data_dir) {
                core.log(&format!("重新写入 WebRTC 防泄露策略失败：{}", e));
            }
        }
        core.refresh_locked(true);
        crate::rules::init(&core.data_dir);
        core.try_restore_local_from_state();
        // 升级重启完成：新进程已经接管（或尝试接管），清除 restarting 标记。
        {
            let mut inner = core.inner.lock();
            if inner.store.state().restarting {
                inner.store.state_mut().restarting = false;
                let _ = inner.store.save();
            }
        }
        // 只要仍有托管/本地转发状态，就确保看门狗在运行（重复启动由看门狗内部互斥保护）。
        if !simulated {
            let active = {
                let inner = core.inner.lock();
                let st = inner.store.state();
                st.managed || st.local_proxy.as_ref().is_some()
            };
            if active {
                crate::watchdog::ensure_running(&core.data_dir);
            }
        }
        // 开机启动状态要跑一次 PowerShell，放到后台预热，不阻塞窗口显示和状态接口。
        {
            let core_bg = core.clone();
            std::thread::spawn(move || {
                let st = if core_bg.simulated {
                    crate::autostart::simulated(false)
                } else {
                    crate::autostart::status()
                };
                *core_bg.autostart_cache.lock() = st;
            });
        }
        // 保护状态监控：每 3 秒检查一次路由/上游健康与本地 DNS 服务存活；
        // 系统级 DoH 模式另外每 9 秒重新读取并核验 Windows 实际 DoH 配置（AllowFallbackToUdp 等）。
        {
            let core_bg = core.clone();
            std::thread::spawn(move || {
                let mut tick: u64 = 0;
                loop {
                    core_bg.monitor_transparent_egress();
                    core_bg.check_local_service_health();
                    tick = tick.wrapping_add(1);
                    if tick % 2 == 0 {
                        core_bg.check_captive_fallback();
                    }
                    if tick % 5 == 0 {
                        core_bg.monitor_native_protection();
                    }
                    std::thread::sleep(std::time::Duration::from_secs(3));
                }
            });
        }
        // 网络适配器动态监控：检测网卡上下线、DNS 变化、Wi-Fi/以太网切换、VPN/虚拟网卡变化与休眠恢复。
        {
            let core_bg = core.clone();
            std::thread::spawn(move || core_bg.network_monitor_loop());
        }
        core
    }

    /// 透明代理状态检查使用的上游：优先当前境外上游，没有就用 Cloudflare 作为探测目标。
    fn transparent_target_provider(&self) -> &'static Provider {
        // 本地转发正在运行时，探测目标必须和实际使用的上游一致（单上游/分流国外上游）；
        // 否则会出现“实际查 A、监控探 B”的误判。
        let pid = {
            let slot = self.local.lock();
            if let Some(p) = slot.sim_running {
                Some(p.id.to_string())
            } else if slot.service.is_some() {
                slot.upstream_id.clone()
            } else {
                None
            }
        };
        let pid = pid.or_else(|| {
            let inner = self.inner.lock();
            let st = inner.store.state();
            st.local_proxy
                .as_ref()
                .and_then(|v| v.get("provider_id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| st.managed_provider.clone())
                .or_else(|| {
                    inner
                        .runtime
                        .get("active_provider")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
        });
        pid.as_deref()
            .and_then(get_provider)
            .or_else(|| get_provider("cloudflare"))
            .unwrap_or_else(|| get_provider("alidns").expect("内置服务商缺失"))
    }

    /// 执行一次透明代理/TUN 路径检查（环境检查 + 经由 TUN 的实际 DoH 探测）。
    /// 返回 (探测结果, 代理出口验证状态)；任何无法确认的情况都不会标记为已验证。
    fn verify_transparent_now(&self, provider: &'static Provider, timeout: f64) -> (Value, Value) {
        if self.simulated {
            let reason = "演示模式无法验证真实 TUN 路由";
            let status = proxy::unverified_status(reason);
            let pe = probe::err(
                "proxy_path_unverified",
                Some(&format!("代理路径未验证：{}", reason)),
            );
            let probe_res = json!({
                "ok": false,
                "latency_ms": Value::Null,
                "error_code": pe.code,
                "error": pe.error,
                "advice": pe.advice,
                "samples": [],
                "attempts": 0,
                "ip": provider.effective_probe_ips().first().copied().unwrap_or(""),
                "checked_at": now_iso(),
                "via_proxy": false,
                "route": "transparent",
                "transparent": true,
            });
            return (probe_res, status);
        }
        let targets: Vec<String> = provider
            .effective_probe_ips()
            .iter()
            .map(|s| s.to_string())
            .collect();
        let env = proxy::check_transparent_environment(&targets);
        if env.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            let probe_res = probe::probe_provider(provider, timeout, &ProxyRoute::Transparent);
            let status = proxy::combine_transparent_status(&env, Some(&probe_res));
            (probe_res, status)
        } else {
            let reason = env
                .get("reason")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("无法确认 TUN 路由");
            let pe = probe::err(
                "proxy_path_unverified",
                Some(&format!("代理路径未验证：{}", reason)),
            );
            let probe_res = json!({
                "ok": false,
                "latency_ms": Value::Null,
                "error_code": pe.code,
                "error": pe.error,
                "advice": pe.advice,
                "samples": [],
                "attempts": 0,
                "ip": provider.effective_probe_ips().first().copied().unwrap_or(""),
                "checked_at": now_iso(),
                "via_proxy": false,
                "route": "transparent",
                "transparent": true,
            });
            let status = proxy::combine_transparent_status(&env, None);
            (probe_res, status)
        }
    }

    fn set_transparent_egress(&self, status: Value) {
        *self.transparent_egress.lock() = status;
    }

    /// 检查本地 DNS 转发当前使用的路线是否真的可用/可验证。
    /// - 透明代理：复用 TUN 环境 + 实际 DoH 探测验证；
    /// - HTTP/SOCKS5 本地代理：必须经由该代理完成一次真实 DoH 探测；
    /// - Direct：必须能直连完成一次真实 DoH 探测。
    /// 任何探测失败都返回 verified=false，绝不因为“配置了代理”就当作已验证。
    fn verify_local_route_now(
        &self,
        provider: &'static Provider,
        timeout: f64,
        route: ProxyRoute,
    ) -> Value {
        if self.simulated {
            return route_unverified_status(
                "direct",
                "加密上游未验证",
                "演示模式无法验证真实网络路径",
            );
        }
        match &route {
            ProxyRoute::Transparent => self.verify_transparent_now(provider, timeout).1,
            ProxyRoute::Local(ep) => {
                let probe_res = probe::probe_provider(provider, timeout.max(1.2), &route);
                let ok = probe_res
                    .get("ok")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if ok {
                    route_verified_status(
                        "local_proxy",
                        "本地代理路径已验证",
                        probe_res.get("latency_ms").cloned().unwrap_or(Value::Null),
                    )
                } else {
                    let code = probe_res
                        .get("error_code")
                        .and_then(|v| v.as_str())
                        .unwrap_or("network");
                    let detail = probe_res
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("加密 DNS 探测失败");
                    let reason = format!(
                        "无法经由本地代理 {} 完成到 {} 的加密 DNS 探测（{}：{}）",
                        ep.display(),
                        provider.name,
                        code,
                        detail
                    );
                    route_unverified_status("local_proxy", "代理路径未验证", &reason)
                }
            }
            ProxyRoute::Direct => {
                let probe_res = probe::probe_provider(provider, timeout.max(1.2), &route);
                let ok = probe_res
                    .get("ok")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if ok {
                    route_verified_status(
                        "direct",
                        "加密上游连接已验证",
                        probe_res.get("latency_ms").cloned().unwrap_or(Value::Null),
                    )
                } else {
                    let code = probe_res
                        .get("error_code")
                        .and_then(|v| v.as_str())
                        .unwrap_or("network");
                    let detail = probe_res
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("加密 DNS 探测失败");
                    let reason = format!(
                        "无法直连 {} 完成加密 DNS 探测（{}：{}）",
                        provider.name, code, detail
                    );
                    route_unverified_status("direct", "加密上游不可用", &reason)
                }
            }
        }
    }

    /// 本地 DNS 转发接管系统 DNS 前，确认配置的本地代理 / 透明代理已经可用。
    /// Direct 直连模式不需要等代理；Local 会实际通过代理做一次 DoH 探测，
    /// 避免开机时 Clash Verge 等代理尚未启动就把网卡 DNS 指到 127.0.0.1 导致网页打不开。
    fn local_proxy_takeover_ready(
        &self,
        provider: &'static Provider,
        route: &ProxyRoute,
        timeout: f64,
    ) -> Result<(), String> {
        if matches!(route, ProxyRoute::Direct) {
            return Ok(());
        }
        let status = self.verify_local_route_now(provider, timeout, route.clone());
        let verified = status
            .get("verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if verified {
            // 这次探测刚验证了代理路径可用，直接同步到代理出口状态缓存。
            // 这样自动恢复本地 DNS 后立刻显示“已保护”，不会先短暂显示“保护失效”
            // 再等后台监控线程下一轮探测才恢复。
            {
                let mut cur = self.transparent_egress.lock();
                if *cur != status {
                    *cur = status;
                }
            }
            Ok(())
        } else {
            Err(status
                .get("reason")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("本地代理尚未启动或还连不上加密上游")
                .to_string())
        }
    }

    /// 后台定时调用：检查透明代理 / 本地代理 / 直连上游的实际可用性，并更新保护状态。
    fn captive_fallback_active(&self) -> bool {
        let inner = self.inner.lock();
        let st = inner.store.state();
        let local_enabled = st
            .local_proxy
            .as_ref()
            .and_then(|v| v.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        local_enabled && st.captive_fallback
    }

    fn note_captive_probe(&self, online: bool, event: &str) {
        let mut w = self.captive_watch.lock();
        w.last_probe_ok = Some(online);
        w.last_checked_at = Some(now_iso());
        w.last_event = Some(event.to_string());
        w.last_probe_at = Some(Instant::now());
        if online {
            w.fail_streak = 0;
        }
    }

    /// 临时把系统 DNS 从 127.0.0.1 交回 DHCP 自动获取，保留本地转发配置与快照。
    /// `kind="captive"` 用于酒店 / 公共 Wi-Fi 登录页或断网；`kind="proxy"` 用于网络正常
    /// 但本地代理 / 透明代理还没启动好。两者都会在条件恢复后自动重新接管 DNS。
    /// 调用方必须持有 op_lock（启动阶段除外），且不在紧急恢复中。
    fn engage_captive_fallback_locked(
        &self,
        kind: &str,
        reason: &str,
        epoch: u64,
    ) -> Result<(), String> {
        if self.simulated {
            return Ok(());
        }
        let kind = local_wait_kind(Some(kind));
        let (enabled, already, old_kind, old_reason, snapshot, touched) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                enabled,
                st.captive_fallback,
                st.captive_fallback_kind.clone(),
                st.captive_fallback_reason.clone(),
                st.snapshot.clone(),
                st.touched_doh_servers.clone(),
            )
        };
        if !enabled {
            return Ok(());
        }
        if already {
            // 已经处于等待状态时，如果网卡还残留 127.0.0.1，再按 DHCP 清一次。
            let need_reset = {
                let inner = self.inner.lock();
                managed_adapters_point_local(&inner.live)
            };
            if need_reset {
                let res = {
                    let write = self
                        .write_guard(epoch)
                        .ok_or_else(|| "操作已被其他恢复动作中断".to_string())?;
                    let r = self.backend.reset_auto(snapshot.as_ref(), &touched);
                    drop(write);
                    r
                };
                match res {
                    Ok(r) if r.ok => {}
                    Ok(r) => {
                        return Err(friendly_error(
                            r.error.as_deref().unwrap_or("原因不明"),
                        ))
                    }
                    Err(e) => return Err(friendly_error(&e)),
                }
                self.stop_local_service_only();
            }
            let reason_missing = old_reason
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true);
            // 只在等待类型真正变化（网络登录 -> 本地代理）或缺少说明时记录一次，
            // 同一种等待的探测失败细节变化不重复刷日志和历史。
            let changed = old_kind.as_deref() != Some(kind) || reason_missing;
            if changed {
                let history_text = if kind == "proxy" {
                    format!(
                        "本地代理尚未就绪（{}），已临时改用自动 DNS（DHCP），等待本地代理可用后自动重新启用本地 DNS 转发",
                        reason
                    )
                } else {
                    format!(
                        "检测到需要登录的网络或暂时无法直连互联网（{}），已临时改用自动 DNS（DHCP），等待网络恢复后自动重新启用本地 DNS 转发",
                        reason
                    )
                };
                {
                    let mut inner = self.inner.lock();
                    let st = inner.store.state_mut();
                    st.captive_fallback = true;
                    st.captive_fallback_kind = Some(kind.to_string());
                    st.captive_fallback_reason = Some(reason.to_string());
                    if st.captive_fallback_since.is_none() {
                        st.captive_fallback_since = Some(now_iso());
                    }
                    st.push_history("captive", true, &history_text);
                    Self::bump(&mut inner);
                    let _ = inner.store.save();
                }
                self.log(&history_text);
            }
            return Ok(());
        }
        let res = {
            let write = self
                .write_guard(epoch)
                .ok_or_else(|| "操作已被其他恢复动作中断".to_string())?;
            let r = self.backend.reset_auto(snapshot.as_ref(), &touched);
            drop(write);
            r
        };
        match res {
            Ok(r) if r.ok => {}
            Ok(r) => {
                return Err(friendly_error(
                    r.error.as_deref().unwrap_or("原因不明"),
                ))
            }
            Err(e) => return Err(friendly_error(&e)),
        }
        // 网卡 DNS 已经改回自动获取，本机 53 端口不再需要为系统解析服务；停掉监听线程，
        // 避免在等待期间白占资源，同时让状态明确显示为“等待网络登录 / 等待代理就绪”。
        self.stop_local_service_only();
        let since = now_iso();
        let history_text = if kind == "proxy" {
            format!(
                "本地代理尚未就绪（{}），已临时改用自动 DNS（DHCP），等待本地代理可用后自动重新启用本地 DNS 转发",
                reason
            )
        } else {
            format!(
                "检测到需要登录的网络或暂时无法直连互联网（{}），已临时改用自动 DNS（DHCP），等待网络恢复后自动重新启用本地 DNS 转发",
                reason
            )
        };
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.captive_fallback = true;
            st.captive_fallback_kind = Some(kind.to_string());
            st.captive_fallback_since = Some(since);
            st.captive_fallback_reason = Some(reason.to_string());
            st.push_history("captive", true, &history_text);
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        self.log(&history_text);
        Ok(())
    }

    /// 网络恢复后重新启动本地 DNS 转发并把系统 DNS 指回 127.0.0.1。
    /// 调用方必须持有 op_lock，且不在紧急恢复中。返回 true 表示已成功恢复。
    fn recover_captive_fallback_locked(&self, epoch: u64) -> bool {
        if self.simulated {
            return true;
        }
        if !self.captive_fallback_active() {
            return true;
        }
        if self.superseded(epoch) || self.emergency_active.load(Ordering::Acquire) {
            return false;
        }
        self.try_restore_local_from_state_with_options(true, true);
        let (cleared, wait_kind) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (
                !st.captive_fallback,
                st.captive_fallback_kind
                    .as_deref()
                    .map(|s| s.to_string()),
            )
        };
        if !cleared {
            // 仍在等待（通常是从等待网络登录切换成等待本地代理就绪，或代理仍未起来）。
            // 切换原因时 engage 已经记录过日志，这里不再每 5 秒重复刷日志。
            self.stop_local_service_only();
            if local_wait_kind(wait_kind.as_deref()) != "proxy" {
                self.log("网络已经恢复，但重新启用本地 DNS 转发失败，继续保持自动 DNS（DHCP）等待下次重试");
            }
        }
        cleared
    }

    /// 后台监测：正常本地转发期间定期确认是否还能直连互联网；一旦发现酒店 / 公共 Wi-Fi
    /// 登录页或断网，自动临时改用 DHCP；等待登录期间则定期探测，网络恢复后自动重新接管 DNS。
    fn check_captive_fallback(&self) {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        let (local_enabled, was_captive, has_uplink) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                enabled,
                st.captive_fallback,
                live_has_manageable_uplink(&inner.live),
            )
        };
        if !local_enabled {
            self.captive_watch.lock().fail_streak = 0;
            return;
        }
        if !has_uplink {
            let mut w = self.captive_watch.lock();
            w.fail_streak = 0;
            w.last_event = Some("no_uplink".into());
            return;
        }
        {
            // 正常联网时每 12 秒左右确认一次即可；等待登录或刚失败过时每 6 秒重试，
            // 既保证登录后尽快恢复本地 DNS，也避免后台频繁握手占用资源。
            let mut w = self.captive_watch.lock();
            let interval = if was_captive || w.fail_streak > 0 {
                Duration::from_secs(5)
            } else {
                Duration::from_secs(12)
            };
            if let Some(last) = w.last_probe_at {
                if last.elapsed() < interval {
                    return;
                }
            }
            w.last_probe_at = Some(Instant::now());
        }
        // 探测直接按 IP 做 TLS 握手，不读取系统 DNS、不走代理，也不会被酒店登录页伪造证书骗过。
        let online = crate::captive::direct_internet_available();
        let (still_enabled, still_captive, still_uplink) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                enabled,
                st.captive_fallback,
                live_has_manageable_uplink(&inner.live),
            )
        };
        if !still_enabled {
            self.captive_watch.lock().fail_streak = 0;
            return;
        }
        if !still_uplink {
            let mut w = self.captive_watch.lock();
            w.fail_streak = 0;
            w.last_event = Some("no_uplink".into());
            return;
        }
        if online {
            self.note_captive_probe(true, if still_captive { "recovered" } else { "online" });
        } else if !still_captive {
            let mut w = self.captive_watch.lock();
            w.fail_streak = w.fail_streak.saturating_add(1);
            w.last_probe_ok = Some(false);
            w.last_checked_at = Some(now_iso());
            w.last_event = Some("probe_failed".into());
        } else {
            let mut w = self.captive_watch.lock();
            w.last_probe_ok = Some(false);
            w.last_checked_at = Some(now_iso());
            w.last_event = Some("waiting_login".into());
        }

        if still_captive {
            if !online {
                return;
            }
            let Some(_guard) = self.op_lock.try_lock() else {
                return;
            };
            let epoch = self.emergency_epoch.load(Ordering::Acquire);
            if self.superseded(epoch) || self.emergency_active.load(Ordering::Acquire) {
                return;
            }
            if !self.captive_fallback_active() {
                return;
            }
            if self.recover_captive_fallback_locked(epoch) {
                self.update_network_monitor_state(
                    None,
                    "等待条件已恢复，已自动重新启用本地 DNS 转发",
                );
                let _ = self.refresh_locked(true);
                self.notify();
            }
            return;
        }

        if online {
            return;
        }
        let streak = self.captive_watch.lock().fail_streak;
        if streak < 2 {
            return;
        }
        let Some(_guard) = self.op_lock.try_lock() else {
            return;
        };
        let epoch = self.emergency_epoch.load(Ordering::Acquire);
        if self.superseded(epoch) || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        let (still_enabled, still_captive, still_uplink) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                enabled,
                st.captive_fallback,
                live_has_manageable_uplink(&inner.live),
            )
        };
        if !still_enabled || still_captive || !still_uplink {
            return;
        }
        match self.engage_captive_fallback_locked(
            "captive",
            "后台检测到当前网络需要登录或暂时无法直连互联网",
            epoch,
        ) {
            Ok(()) => {
                self.update_network_monitor_state(
                    None,
                    "检测到需要登录的网络或暂时无法上网，已临时改用自动 DNS（DHCP）",
                );
                let _ = self.refresh_locked(true);
                self.notify();
            }
            Err(e) => {
                self.log(&format!("自动回退到自动 DNS 失败：{}", e));
            }
        }
    }

    fn monitor_transparent_egress(&self) {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        {
            let inner = self.inner.lock();
            if inner.store.state().captive_fallback {
                return;
            }
        }
        let (is_transparent, local_active, route) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let local_enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (st.proxy.is_transparent(), local_enabled, st.proxy.route())
        };
        let local_active = local_active || {
            let slot = self.local.lock();
            slot.service.is_some() || slot.sim_running.is_some()
        };
        let status = if is_transparent {
            let provider = self.transparent_target_provider();
            self.verify_transparent_now(provider, 2.5).1
        } else if local_active {
            let provider = self.transparent_target_provider();
            self.verify_local_route_now(provider, 2.2, route)
        } else {
            proxy::not_applicable_status()
        };
        let changed = {
            let mut cur = self.transparent_egress.lock();
            let changed = *cur != status;
            if changed {
                *cur = status;
            }
            changed
        };
        if changed {
            let _ = self.refresh_locked(false);
            self.notify();
        }
    }

    /// 本地 DNS 监听连续自动重建的最大尝试次数；超过后按 Fail-Safe 恢复自动 DNS，避免 127.0.0.1 长期黑洞。
    const MAX_LOCAL_AUTO_RESTART_ATTEMPTS: u32 = 3;

    fn local_service_healthy(&self) -> bool {
        if self.simulated {
            return self.local.lock().sim_running.is_some();
        }
        let healthy = {
            let slot = self.local.lock();
            match slot.service.as_ref() {
                Some(s) => s.is_running() && s.probe_ipv4_tcp(),
                None => false,
            }
        };
        healthy
    }

    /// 自动重建本地 DNS 转发（调用方必须已持有 op_lock，且不在紧急恢复中）。
    /// 返回 true 表示重建后探活成功；连续失败达到上限时返回 false，由调用方执行 Fail-Safe。
    fn auto_restart_local_service_locked(&self, reason: &str) -> bool {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return false;
        }
        let enabled = {
            let inner = self.inner.lock();
            inner
                .store
                .state()
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        if !enabled {
            return false;
        }
        if self.local_service_healthy() {
            let mut slot = self.local.lock();
            slot.auto_restart_attempts = 0;
            slot.last_auto_restart = None;
            slot.health_probe_failures = 0;
            return true;
        }
        // 不管旧服务是线程退出还是仅 TCP 探活失败，都先摘下来再重建，避免覆盖赋值时持锁 stop。
        let old = {
            let mut slot = self.local.lock();
            slot.service.take()
        };
        if let Some(s) = old {
            s.stop();
        }
        let (attempts, should_wait) = {
            let slot = self.local.lock();
            let attempts = slot.auto_restart_attempts;
            let should_wait = slot
                .last_auto_restart
                .map(|t| t.elapsed() < Duration::from_secs(2 * attempts as u64))
                .unwrap_or(false);
            (attempts, should_wait)
        };
        if attempts >= Self::MAX_LOCAL_AUTO_RESTART_ATTEMPTS || should_wait {
            return false;
        }
        {
            let mut slot = self.local.lock();
            slot.auto_restart_attempts = attempts + 1;
            slot.last_auto_restart = Some(std::time::Instant::now());
            slot.runtime_fault = Some("本地 DNS 转发服务异常退出，正在自动重建".into());
        }
        self.log(&format!(
            "{}：正在自动重建本地 DNS 转发（第 {} 次尝试）",
            reason,
            attempts + 1
        ));
        self.try_restore_local_from_state_with_mode(true);
        let healthy = self.local_service_healthy();
        if healthy {
            self.log("本地 DNS 转发已自动重建并恢复监听");
        } else {
            let err = {
                let slot = self.local.lock();
                slot.restart_error
                    .clone()
                    .or_else(|| slot.runtime_fault.clone())
                    .unwrap_or_else(|| "未知原因".into())
            };
            self.log(&format!(
                "本地 DNS 自动重建第 {} 次失败：{}",
                attempts + 1,
                err
            ));
        }
        healthy
    }

    /// 检测本地 DNS 服务的监听线程是否异常退出；异常退出时尝试自动重建，
    /// 连续失败则按 Fail-Safe 改回自动 DNS，避免系统 DNS 一直指向已停止的 127.0.0.1。
    fn check_local_service_health(&self) {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        if self.captive_fallback_active() {
            // 等待网络登录期间本地转发本来就被主动停止，不能当成故障反复重建或触发 Fail-Safe。
            return;
        }
        let mut probe_only_failure = false;
        let dead = {
            let mut slot = self.local.lock();
            let mut dead = false;
            if let Some(s) = slot.service.as_ref() {
                if !s.is_running() {
                    dead = true;
                    slot.runtime_fault = Some("本地 DNS 转发服务异常退出：监听线程已停止".into());
                } else if !s.probe_ipv4_tcp() {
                    // 开机 / 唤醒时系统可能短暂繁忙，单次 loopback TCP 探活超时不能直接判定
                    // 服务死亡；连续两次失败才重建，避免把健康的本地 DNS 转发误杀。
                    slot.health_probe_failures = slot.health_probe_failures.saturating_add(1);
                    if slot.health_probe_failures >= 2 {
                        dead = true;
                        slot.runtime_fault = Some(
                            "本地 DNS 转发服务异常退出：本机 TCP 53 连续两次探活失败".into(),
                        );
                    } else {
                        probe_only_failure = true;
                    }
                } else {
                    slot.health_probe_failures = 0;
                }
            }
            if dead {
                slot.health_probe_failures = 0;
                slot.service = None;
            }
            dead
        };
        if probe_only_failure {
            return;
        }
        let alive = self.local_service_healthy();
        {
            let mut nm = self.network_monitor.lock();
            nm["local_service_alive"] = Value::Bool(alive);
        }
        if !dead {
            return;
        }
        self.log("检测到本地 DNS 转发服务异常退出，准备自动重建（不会改用明文 DNS）");
        let mut need_fail_safe = false;
        {
            let Some(_guard) = self.op_lock.try_lock() else {
                let _ = self.refresh_locked(false);
                self.notify();
                return;
            };
            let epoch = self.emergency_epoch.load(Ordering::Acquire);
            if self.superseded(epoch) || self.emergency_active.load(Ordering::Acquire) {
                let _ = self.refresh_locked(false);
                self.notify();
                return;
            }
            let healthy = self.auto_restart_local_service_locked("系统健康检查发现本地 DNS 停止");
            if !healthy {
                let attempts = self.local.lock().auto_restart_attempts;
                if attempts >= Self::MAX_LOCAL_AUTO_RESTART_ATTEMPTS {
                    need_fail_safe = true;
                }
            }
        }
        let _ = self.refresh_locked(false);
        self.notify();
        if need_fail_safe {
            self.log(
                "本地 DNS 转发连续自动重建失败，为避免系统 DNS 一直指向 127.0.0.1，现在按 Fail-Safe 改回自动获取（DHCP）",
            );
            let _ = self.reset_auto();
        }
    }

    /// 系统级 DoH 模式：定期重新读取 Windows 实际 DoH 配置，核验 AllowFallbackToUdp、全局模式和网卡 DNS。
    /// 发现配置被外部改动（例如被改成允许回退明文）时立即更新保护状态并通知界面。
    fn monitor_native_protection(&self) {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        let (managed, local_active) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let local_enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (st.managed, local_enabled)
        };
        if !managed || local_active {
            return;
        }
        let before = {
            let inner = self.inner.lock();
            json!({
                "protection_status": inner.runtime.get("protection_status").cloned().unwrap_or(Value::Null),
                "leak_protected": inner.runtime.get("leak_protected").cloned().unwrap_or(Value::Null),
                "encrypted": inner.runtime.get("encrypted").cloned().unwrap_or(Value::Null),
                "fallback_disabled": inner.runtime.get("fallback_disabled").cloned().unwrap_or(Value::Null),
                "doh_ok": inner.runtime.get("doh_ok").cloned().unwrap_or(Value::Null),
                "doh_mode": inner.runtime.get("doh_mode").cloned().unwrap_or(Value::Null),
                "warnings": inner.runtime.get("warnings").cloned().unwrap_or(Value::Null),
            })
        };
        let after = self.refresh_locked(false);
        let after_sig = json!({
            "protection_status": after.get("protection_status").cloned().unwrap_or(Value::Null),
            "leak_protected": after.get("leak_protected").cloned().unwrap_or(Value::Null),
            "encrypted": after.get("encrypted").cloned().unwrap_or(Value::Null),
            "fallback_disabled": after.get("fallback_disabled").cloned().unwrap_or(Value::Null),
            "doh_ok": after.get("doh_ok").cloned().unwrap_or(Value::Null),
            "doh_mode": after.get("doh_mode").cloned().unwrap_or(Value::Null),
            "warnings": after.get("warnings").cloned().unwrap_or(Value::Null),
        });
        {
            let mut nm = self.network_monitor.lock();
            nm["last_full_check_at"] = Value::String(now_iso());
        }
        if before != after_sig {
            self.notify();
        }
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
                unknown_policy: slot.unknown_policy.clone(),
                error: None,
                ipv6: Ipv6ListenStatus {
                    ready: true,
                    udp: true,
                    tcp: true,
                    errors: vec![],
                },
            };
        }
        if let Some(s) = slot.service.as_ref() {
            return LocalRuntimeInfo {
                running: s.is_running(),
                simulated: false,
                upstream_id: slot.upstream_id.clone(),
                mode: slot.mode.clone().or_else(|| Some("single".to_string())),
                domestic_upstream_id: slot.domestic_id.clone(),
                unknown_policy: slot.unknown_policy.clone(),
                error: None,
                ipv6: s.ipv6_status(),
            };
        }
        LocalRuntimeInfo {
            running: false,
            simulated: self.simulated,
            upstream_id: None,
            mode: slot.mode.clone(),
            domestic_upstream_id: slot.domestic_id.clone(),
            unknown_policy: slot.unknown_policy.clone(),
            error: slot
                .restart_error
                .clone()
                .or_else(|| slot.runtime_fault.clone())
                .or_else(|| slot.last_error.clone()),
            ipv6: Ipv6ListenStatus::default(),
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
                    unknown_policy: slot.unknown_policy.clone(),
                    error: None,
                    ipv6: Ipv6ListenStatus {
                        ready: true,
                        udp: true,
                        tcp: true,
                        errors: vec![],
                    },
                }
            } else if let Some(s) = slot.service.as_ref() {
                LocalRuntimeInfo {
                    running: s.is_running(),
                    simulated: false,
                    upstream_id: slot.upstream_id.clone(),
                    mode: slot.mode.clone().or_else(|| Some("single".to_string())),
                    domestic_upstream_id: slot.domestic_id.clone(),
                    unknown_policy: slot.unknown_policy.clone(),
                    error: None,
                    ipv6: s.ipv6_status(),
                }
            } else {
                LocalRuntimeInfo {
                    running: false,
                    simulated: self.simulated,
                    upstream_id: None,
                    mode: slot.mode.clone(),
                    domestic_upstream_id: slot.domestic_id.clone(),
                    unknown_policy: slot.unknown_policy.clone(),
                    error: slot
                        .restart_error
                        .clone()
                        .or_else(|| slot.runtime_fault.clone())
                        .or_else(|| slot.last_error.clone()),
                    ipv6: Ipv6ListenStatus::default(),
                }
            }
        };
        let mut runtime = compute_runtime(&inner.live, inner.store.state(), &info);
        let is_transparent = inner.store.state().proxy.is_transparent();
        let route = inner.store.state().proxy.route();
        let mode_local = runtime.get("mode").and_then(|v| v.as_str()) == Some("local");
        let egress = if is_transparent {
            let cur = self.transparent_egress.lock().clone();
            if cur.get("mode").and_then(|v| v.as_str()) == Some("transparent") {
                cur
            } else {
                proxy::unverified_status("等待检查透明代理 / TUN 路径")
            }
        } else if mode_local {
            let cur = self.transparent_egress.lock().clone();
            match &route {
                ProxyRoute::Local(_) => {
                    if cur.get("mode").and_then(|v| v.as_str()) == Some("local_proxy") {
                        cur
                    } else {
                        route_unverified_status(
                            "local_proxy",
                            "代理路径未验证",
                            "等待检查本地代理路径",
                        )
                    }
                }
                _ => {
                    if cur.get("mode").and_then(|v| v.as_str()) == Some("direct") {
                        cur
                    } else {
                        route_unverified_status("direct", "加密上游未验证", "等待检查加密上游连接")
                    }
                }
            }
        } else {
            proxy::not_applicable_status()
        };
        let egress_verified = egress
            .get("verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        runtime["proxy_egress"] = egress.clone();
        runtime["proxy_egress_verified"] = Value::Bool(egress_verified);
        // 明确拆开“DNS 加密状态”和“代理出口验证状态”，避免把 DoH 可连接误当成代理已生效。
        runtime["dns_encrypted"] = runtime
            .get("encrypted")
            .cloned()
            .unwrap_or(Value::Bool(false));
        if mode_local && runtime["encrypted"].as_bool().unwrap_or(false) && !egress_verified {
            runtime["leak_protected"] = Value::Bool(false);
            let reason = egress
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("无法确认加密请求是否经过预期的代理/网络路径");
            let egress_mode = egress.get("mode").and_then(|v| v.as_str()).unwrap_or("");
            let msg = if is_transparent {
                format!(
                    "代理路径未验证：{}。为避免流量绕过透明代理，DNS Shield 不会直接连接境外 DNS；原上游失败时只会尝试一次加密的阿里 DoH 应急直连。",
                    reason
                )
            } else if egress_mode == "local_proxy" {
                format!(
                    "代理路径未验证：{}。本地代理连接失败或无法通过它访问加密上游；不会改用明文 DNS，原上游失败时会尝试一次加密的阿里 DoH 应急直连，仍失败才返回 SERVFAIL。",
                    reason
                )
            } else {
                format!(
                    "加密上游未验证：{}。本地转发不会改用明文 DNS，原上游失败时会尝试一次加密的阿里 DoH 应急直连，仍失败才返回 SERVFAIL。",
                    reason
                )
            };
            if let Some(arr) = runtime.get_mut("warnings").and_then(|v| v.as_array_mut()) {
                if !arr.iter().any(|v| v.as_str() == Some(msg.as_str())) {
                    arr.push(Value::String(msg));
                }
            }
        }
        // 本地 DNS 正在使用阿里 DoH 应急兜底时，必须让用户在界面上明确看到，不能静默切换。
        let emergency_route = if mode_local {
            let slot = self.local.lock();
            slot.service
                .as_ref()
                .map(|s| {
                    s.stats_json().get("last_route").and_then(|v| v.as_str()) == Some("emergency")
                })
                .unwrap_or(false)
        } else {
            false
        };
        runtime["emergency_upstream_active"] = Value::Bool(emergency_route);
        if emergency_route {
            runtime["emergency_upstream"] = Value::String("alidns".into());
            let msg = "原定加密上游暂时不可用，已自动使用阿里 DoH 加密直连作为应急兜底；网络恢复后会自动切回原上游。";
            if let Some(arr) = runtime.get_mut("warnings").and_then(|v| v.as_array_mut()) {
                if !arr.iter().any(|v| v.as_str() == Some(msg)) {
                    arr.push(Value::String(msg.into()));
                }
            }
            if runtime
                .get("protection_reason")
                .map(|v| v.is_null())
                .unwrap_or(true)
            {
                runtime["protection_reason"] = Value::String(msg.into());
            }
        }
        // 根据最终（含代理/上游验证结果）的 leak_protected 重新汇总保护状态。
        let configured = runtime
            .get("protection_configured")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let protected = runtime
            .get("leak_protected")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let captive = runtime
            .get("captive_fallback")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let failed = configured && !protected && !captive;
        runtime["protection_failed"] = Value::Bool(failed);
        runtime["protection_status"] = Value::String(
            if captive {
                "captive"
            } else if protected {
                "protected"
            } else if failed {
                "failed"
            } else {
                "off"
            }
            .into(),
        );
        if failed
            && runtime
                .get("protection_reason")
                .map(|v| v.is_null())
                .unwrap_or(true)
        {
            runtime["protection_reason"] = Value::String(
                runtime
                    .get("warnings")
                    .and_then(|w| w.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("保护未完全生效，请检查 DNS 设置。")
                    .to_string(),
            );
        }
        if let Some(notice) = self.startup_notice.lock().clone() {
            runtime["startup_notice"] = Value::String(notice.clone());
            if let Some(arr) = runtime.get_mut("warnings").and_then(|v| v.as_array_mut()) {
                if !arr.iter().any(|v| v.as_str() == Some(notice.as_str())) {
                    arr.push(Value::String(notice));
                }
            }
        }
        inner.runtime = runtime.clone();
        let active_pid = runtime
            .get("active_provider")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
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

    // ---------------------------------------------------------------- 网络适配器动态监控

    fn current_network_fingerprint(&self) -> Option<String> {
        if self.simulated {
            return None;
        }
        crate::system_backend::network_fingerprint().ok()
    }

    fn update_network_monitor_state(&self, event: Option<&str>, result: &str) {
        let mut nm = self.network_monitor.lock();
        nm["active"] = Value::Bool(true);
        nm["last_checked_at"] = Value::String(now_iso());
        nm["last_result"] = Value::String(result.to_string());
        if let Some(ev) = event {
            nm["last_event"] = Value::String(ev.to_string());
            let n = nm.get("last_changes").and_then(|v| v.as_u64()).unwrap_or(0);
            nm["last_changes"] = json!(n + 1);
        }
    }

    /// 后台监控循环：每 2 秒取一次轻量网络指纹（原生 API，不启动 PowerShell）。
    /// 指纹变化时分类原因并触发重新检查；系统休眠恢复（墙上时钟跳变远大于单调时钟）时强制重检。
    fn network_monitor_loop(self: Arc<Self>) {
        self.update_network_monitor_state(None, "网络适配器监控已启动");
        // 服务启动/重启后立即做一次完整重新检查（只刷新状态与警告，不主动改动系统网络）。
        let _ = self.handle_network_event("DNS Shield 服务启动/重启，重新检查网络适配器", false);
        let mut last_fp = self.current_network_fingerprint();
        let mut last_wall = SystemTime::now();
        let mut last_tick = Instant::now();
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let now_wall = SystemTime::now();
            let now_tick = Instant::now();
            let wall_gap = now_wall.duration_since(last_wall).unwrap_or_default();
            let tick_gap = now_tick.duration_since(last_tick);
            // 正常轮询间隔是 2 秒。Windows 休眠/睡眠时：
            // - 如果 Instant 包含睡眠时间，tick_gap 会异常增大；
            // - 如果 Instant 暂停计数，wall_gap 会明显大于 tick_gap。
            // 两种情况下都触发一次完整重检。
            let resumed = gap_indicates_resume(tick_gap, wall_gap);
            last_wall = now_wall;
            last_tick = now_tick;

            if resumed {
                self.log("检测到系统从休眠/睡眠恢复，重新检查网络适配器");
                if self.handle_network_event("系统从休眠/睡眠恢复，重新检查网络适配器", true)
                {
                    last_fp = self.current_network_fingerprint();
                }
                continue;
            }
            if self.simulated {
                continue;
            }
            let fp = self.current_network_fingerprint();
            let changed = match (&last_fp, &fp) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            if !changed {
                if fp.is_some() {
                    last_fp = fp;
                }
                continue;
            }
            // 用完整快照对比上一次已知状态，生成具体原因（新网卡 / DNS 变化 / 切换 / VPN 等）。
            let reason = match self.backend.read_system() {
                Ok(cur) => {
                    let prev = self.inner.lock().live.clone();
                    describe_network_diff(&prev, &cur)
                }
                Err(_) => "网络配置发生变化".to_string(),
            };
            if self.handle_network_event(&reason, true) {
                last_fp = self.current_network_fingerprint();
            }
        }
    }

    /// 处理一次网络变化/恢复事件。返回 false 表示另一个操作正在占用 op_lock，稍后重试。
    fn handle_network_event(&self, reason: &str, auto_apply: bool) -> bool {
        if self.emergency_active.load(Ordering::Acquire) {
            return false;
        }
        let Some(_guard) = self.op_lock.try_lock() else {
            return false;
        };
        let epoch = self.emergency_epoch.load(Ordering::Acquire);
        if self.superseded(epoch) || self.emergency_active.load(Ordering::Acquire) {
            return false;
        }
        self.log(&format!("网络适配器变化：{}", reason));
        crate::proxy::invalidate_transparent_snapshot();
        if self.simulated {
            let _ = self.refresh_locked(false);
            self.update_network_monitor_state(Some(reason), "已重新检查（演示模式）");
            self.notify();
            return true;
        }
        let (managed, local_enabled, provider_id, mut snapshot, touched, captive_fallback, wait_kind_raw) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let local_enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                st.managed,
                local_enabled,
                st.managed_provider.clone(),
                st.snapshot.clone(),
                st.touched_doh_servers.clone(),
                st.captive_fallback,
                st.captive_fallback_kind.clone(),
            )
        };
        let wait_kind = local_wait_kind(wait_kind_raw.as_deref());
        let live_before = self.backend.read_system().ok();
        if local_enabled
            && !captive_fallback
            && !self.simulated
            && !self.local_service_healthy()
        {
            // 休眠/休眠恢复后监听可能已经失效：先自动重建，再把网卡 DNS 同步回本地转发。
            // 等待网络登录期间服务是主动停掉的，不在此自动重建。
            self.auto_restart_local_service_locked(reason);
        }
        let _ = &live_before;
        let mut result_text = "已重新检查网络适配器".to_string();
        let mut snapshot_changed = false;

        if auto_apply && (managed || local_enabled) {
            if let Some(live) = live_before.as_ref() {
                if let Some(snap) = snapshot.as_mut() {
                    snapshot_changed = append_new_adapters_to_snapshot(snap, live);
                }
                if local_enabled {
                    let local_info = self.local_runtime_info();
                    if captive_fallback {
                        // 已经处于“等待网络登录 / 等待本地代理就绪”的回退状态：不再把 DNS 指回 127.0.0.1。
                        // 如果某张网卡还残留 127.0.0.1，重新按 DHCP 自动获取清掉。
                        let waiting_label = if wait_kind == "proxy" {
                            "等待本地代理就绪"
                        } else {
                            "等待网络登录"
                        };
                        if managed_adapters_point_local(live) {
                            let res = {
                                let Some(_wg) = self.write_guard(epoch) else {
                                    return false;
                                };
                                self.backend.reset_auto(snapshot.as_ref(), &touched)
                            };
                            if !matches!(&res, Ok(r) if r.ok) {
                                let why = match res {
                                    Ok(r) => r.error.unwrap_or_else(|| "原因不明".into()),
                                    Err(e) => e,
                                };
                                result_text = format!(
                                    "{}期间修正网卡 DNS 失败：{}",
                                    waiting_label,
                                    friendly_error(&why)
                                );
                            } else {
                                result_text = format!(
                                    "当前处于{}状态，网卡 DNS 保持自动获取（DHCP）",
                                    waiting_label
                                );
                            }
                        } else {
                            result_text = format!(
                                "当前处于{}状态，网卡 DNS 保持自动获取（DHCP）",
                                waiting_label
                            );
                        }
                        self.log(&format!("{}：{}", reason, result_text));
                    } else if !local_info.running {
                        result_text =
                            "检测到本地 DNS 转发未运行，未自动改动网卡 DNS，请重新开启或恢复"
                                .into();
                        self.log(&format!("{}：{}", reason, result_text));
                    } else {
                        let needs_apply =
                            managed_adapters_need_local_apply(live, local_info.ipv6.ready);
                        let has_uplink = live_has_manageable_uplink(live);
                        if has_uplink && !crate::captive::direct_internet_available() {
                            // 新连上的 Wi-Fi / 休眠唤醒后处于酒店、机场等需要网页登录的网络：
                            // 先把 DNS 交回 DHCP，让 Windows 和浏览器能打开登录页。
                            self.note_captive_probe(false, "network_event");
                            match self.engage_captive_fallback_locked(
                                "captive",
                                reason,
                                epoch,
                            ) {
                                Ok(()) => {
                                    result_text = format!(
                                        "{}：检测到当前网络需要登录或暂时无法直连互联网，已临时改用自动 DNS（DHCP）",
                                        reason
                                    );
                                    self.log(&result_text);
                                }
                                Err(e) => {
                                    result_text = format!(
                                        "检测到需要登录的网络，但自动改回 DHCP 失败：{}",
                                        e
                                    );
                                    self.log(&format!("{}：{}", reason, result_text));
                                }
                            }
                        } else if !has_uplink {
                            result_text = if needs_apply {
                                "当前没有已连接的物理网络，暂不改动网卡 DNS，等待网络连接".into()
                            } else {
                                "已重新检查网络适配器，当前没有已连接的物理网络".into()
                            };
                            self.log(&format!("{}：{}", reason, result_text));
                        } else {
                            let route = {
                                let inner = self.inner.lock();
                                inner.store.state().proxy.route()
                            };
                            let provider = self.transparent_target_provider();
                            if let Err(proxy_reason) =
                                self.local_proxy_takeover_ready(provider, &route, 1.8)
                            {
                                // 新网络已经能上网，但配置的本地代理 / 透明代理还没就绪：
                                // 不能把网卡 DNS 指到 127.0.0.1，否则代理启动前网页会打不开。
                                self.note_captive_probe(true, "network_event_proxy_not_ready");
                                let wait_reason =
                                    format!("{}：本地代理尚未就绪（{}）", reason, proxy_reason);
                                match self.engage_captive_fallback_locked(
                                    "proxy",
                                    &wait_reason,
                                    epoch,
                                ) {
                                    Ok(()) => {
                                        result_text = format!(
                                            "{}：检测到本地代理尚未就绪，已临时改用自动 DNS（DHCP），代理可用后会自动恢复",
                                            reason
                                        );
                                        self.log(&result_text);
                                    }
                                    Err(e) => {
                                        result_text = format!(
                                            "{}：本地代理尚未就绪，且自动改回 DHCP 失败：{}",
                                            reason, e
                                        );
                                        self.log(&result_text);
                                    }
                                }
                            } else {
                                self.note_captive_probe(true, "network_event");
                                if needs_apply {
                                    let res = {
                                        let Some(_wg) = self.write_guard(epoch) else {
                                            return false;
                                        };
                                        self.backend.apply_local_dns(local_info.ipv6.ready)
                                    };
                                    if self.superseded(epoch) {
                                        return false;
                                    }
                                    match res {
                                        Ok(r) if r.ok => {
                                            snapshot_changed = true;
                                            result_text =
                                                "已重新检查并把受管理网卡的 DNS 同步到本地转发"
                                                    .into();
                                            self.log(&format!("{}：{}", reason, result_text));
                                        }
                                        Ok(r) => {
                                            let why =
                                                r.error.unwrap_or_else(|| "原因不明".into());
                                            result_text = format!(
                                                "重新检查完成，但同步网卡 DNS 失败：{}",
                                                friendly_error(&why)
                                            );
                                            self.log(&format!("{}：{}", reason, result_text));
                                        }
                                        Err(e) => {
                                            result_text = format!(
                                                "重新检查完成，但同步网卡 DNS 失败：{}",
                                                friendly_error(&e)
                                            );
                                            self.log(&format!("{}：{}", reason, result_text));
                                        }
                                    }
                                } else {
                                    result_text =
                                        "已重新检查网络适配器，受管理网卡 DNS 正常".into();
                                    self.log(&format!("{}：{}", reason, result_text));
                                }
                            }
                        }
                    }
                } else {
                    // 系统级 DoH（直连模式）保持原有逻辑。
                    let needs_apply = provider_id
                        .as_deref()
                        .and_then(get_provider)
                        .map(|p| managed_adapters_need_provider_apply(live, p))
                        .unwrap_or(false);
                    if needs_apply {
                        let res = {
                            let Some(_wg) = self.write_guard(epoch) else {
                                return false;
                            };
                            if let Some(p) = provider_id.as_deref().and_then(get_provider) {
                                self.backend.apply_provider(p, true)
                            } else {
                                Ok(ApplyResult {
                                    ok: true,
                                    ..Default::default()
                                })
                            }
                        };
                        if self.superseded(epoch) {
                            return false;
                        }
                        match res {
                            Ok(r) if r.ok => {
                                snapshot_changed = true;
                                result_text = format!(
                                    "已重新检查并把受管理网卡的 DNS 同步到 {}",
                                    provider_id
                                        .as_deref()
                                        .and_then(get_provider)
                                        .map(|p| p.name)
                                        .unwrap_or("当前服务商")
                                );
                                self.log(&format!("{}：{}", reason, result_text));
                            }
                            Ok(r) => {
                                let why = r.error.unwrap_or_else(|| "原因不明".into());
                                result_text = format!(
                                    "重新检查完成，但同步网卡 DNS 失败：{}",
                                    friendly_error(&why)
                                );
                                self.log(&format!("{}：{}", reason, result_text));
                            }
                            Err(e) => {
                                result_text = format!(
                                    "重新检查完成，但同步网卡 DNS 失败：{}",
                                    friendly_error(&e)
                                );
                                self.log(&format!("{}：{}", reason, result_text));
                            }
                        }
                    } else {
                        result_text = "已重新检查网络适配器，受管理网卡 DNS 正常".into();
                        self.log(&format!("{}：{}", reason, result_text));
                    }
                }
            }
        } else if auto_apply {
            // 未启用托管：只刷新状态、重新评估警告，不改系统配置。
            result_text = "已重新检查网络适配器（当前未启用 DNS Shield 托管）".into();
        } else {
            result_text = "已完成启动/重启后的网络适配器检查".into();
        }

        if snapshot_changed {
            let Some(_wg) = self.write_guard(epoch) else {
                return false;
            };
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.snapshot = snapshot;
            let _ = inner.store.save();
        }
        if self.superseded(epoch) {
            return false;
        }
        let _ = self.refresh_locked(true);
        self.update_network_monitor_state(Some(reason), &result_text);
        self.notify();
        true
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
            "queries": 0, "success": 0, "failed": 0, "domestic_queries": 0, "foreign_queries": 0, "ip_fallback_queries": 0, "privacy_queries": 0, "emergency_queries": 0, "last_route": "",
            "last_error": null, "last_latency_ms": null, "started_at": null, "listen": [],
            "ipv6": { "ready": false, "udp": false, "tcp": false, "errors": [] },
        });
        if let Some(s) = slot.service.as_ref() {
            stats = s.stats_json();
        } else if slot.sim_running.is_some() {
            let (dq, fq, iq) = if slot.sim_mode.as_deref() == Some("split") {
                (16, 7, 1)
            } else {
                (0, 24, 0)
            };
            stats = json!({
                "queries": 24, "success": 24, "failed": 0, "domestic_queries": dq, "foreign_queries": fq, "ip_fallback_queries": iq, "privacy_queries": 0, "emergency_queries": 0, "last_route": "foreign",
                "last_error": null, "last_latency_ms": 22.6,
                "started_at": if slot.sim_started_at.is_empty() { Value::Null } else { Value::String(slot.sim_started_at.clone()) },
                "listen": ["127.0.0.1:53", "[::1]:53"],
                "ipv6": { "ready": true, "udp": true, "tcp": true, "errors": [] },
            });
        }
        let enabled_flag = state
            .local_proxy
            .as_ref()
            .and_then(|v| v.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mode = info
            .mode
            .clone()
            .or_else(|| {
                state
                    .local_proxy
                    .as_ref()
                    .and_then(|v| v.get("mode"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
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
        let unknown_policy = if mode == "split" {
            info.unknown_policy
                .as_deref()
                .and_then(UnknownPolicy::from_str)
                .or_else(|| {
                    state
                        .local_proxy
                        .as_ref()
                        .and_then(|v| v.get("unknown_policy"))
                        .and_then(|v| v.as_str())
                        .and_then(UnknownPolicy::from_str)
                })
                .unwrap_or_default()
        } else {
            UnknownPolicy::default()
        };
        json!({
            "running": info.running,
            "simulated": sim,
            "mode": mode,
            "unknown_policy": unknown_policy.as_str(),
            "unknown_policy_label": unknown_policy.label(),
            "listen": stats.get("listen").cloned().unwrap_or(json!([])),
            "ipv6_listen": stats.get("ipv6").cloned().unwrap_or(json!({ "ready": false, "udp": false, "tcp": false, "errors": [] })),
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
            "privacy_queries": stats.get("privacy_queries").cloned().unwrap_or(json!(0)),
            "last_error": stats.get("last_error").cloned().unwrap_or(Value::Null),
            "last_latency_ms": stats.get("last_latency_ms").cloned().unwrap_or(Value::Null),
            "started_at": stats.get("started_at").cloned().unwrap_or(Value::Null),
            "error": info.error,
            "enabled": enabled_flag,
            "captive_fallback": state.captive_fallback,
            "captive_fallback_since": state.captive_fallback_since,
            "captive_fallback_reason": state.captive_fallback_reason,
            "captive_fallback_kind": state.captive_fallback_kind,
            "via": if state.proxy.is_transparent() {
                "transparent"
            } else if state.proxy.endpoint().is_some() {
                "local_proxy"
            } else {
                "direct"
            },
        })
    }

    pub fn public_state_locked(
        inner: &Inner,
        backend: &dyn SystemBackend,
        local_json: Value,
        autostart_json: Value,
        log_file: &str,
        data_dir: &str,
    ) -> Value {
        build_public_state(
            inner.revision,
            inner.store.state(),
            &inner.runtime,
            inner.live_error.as_deref(),
            backend,
            local_json,
            autostart_json,
            log_file,
            data_dir,
        )
    }

    fn snapshot_inner(&self) -> (u64, PersistentState, Value, Option<String>) {
        let inner = self.inner.lock();
        (
            inner.revision,
            inner.store.state().clone(),
            inner.runtime.clone(),
            inner.live_error.clone(),
        )
    }

    pub fn get_public_state(&self) -> Value {
        let info = self.local_runtime_info();
        let autostart_json = self.autostart(false);
        // 先把核心状态拷出来再释放锁，后面的规则/更新状态、本地统计、开机启动缓存各自取锁，
        // 避免慢操作或其它模块阻塞时把全局状态锁一起拖死。
        let (revision, state_clone, runtime, live_error) = self.snapshot_inner();
        let local_json = self.local_proxy_json(&state_clone, &info);
        let mut state = build_public_state(
            revision,
            &state_clone,
            &runtime,
            live_error.as_deref(),
            self.backend.as_ref(),
            local_json,
            autostart_json,
            &self.log_file,
            &self.data_dir.to_string_lossy(),
        );
        state["update"] = crate::update::status();
        state["network_monitor"] = self.network_monitor.lock().clone();
        state
    }

    /// 读开机启动状态。fresh=true 时强制重新向 Windows 查询（GET /api/autostart 用）。
    /// 普通状态轮询只读缓存，不在这里同步起 PowerShell，避免 Windows 命令卡住时整个界面像死机。
    pub fn autostart(&self, fresh: bool) -> Value {
        if fresh {
            let prev = self
                .autostart_cache
                .lock()
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let st = if self.simulated {
                autostart::simulated(prev)
            } else {
                autostart::status()
            };
            *self.autostart_cache.lock() = st.clone();
            return st;
        }
        let cache = self.autostart_cache.lock();
        if !cache.is_null() {
            return cache.clone();
        }
        drop(cache);
        if self.simulated {
            return autostart::simulated(false);
        }
        autostart::loading_state()
    }

    /// 打开 / 关闭开机启动。演示模式下只改内存里的状态。
    pub fn set_autostart(&self, enabled: bool) -> Value {
        let ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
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
        let applied = if enabled {
            autostart::enable()
        } else {
            autostart::disable()
        };
        match applied {
            Ok(()) => {
                let st = autostart::status();
                *self.autostart_cache.lock() = st.clone();
                {
                    let mut inner = self.inner.lock();
                    Self::bump(&mut inner);
                }
                self.log(&format!(
                    "开机启动已{}",
                    if enabled { "打开" } else { "关闭" }
                ));
                self.notify();
                json!({ "ok": true, "autostart": st })
            }
            Err(e) => json!({ "ok": false, "error": e }),
        }
    }

    /// 打开 / 关闭浏览器 WebRTC 防泄露。演示模式下只改内存里的状态。
    pub fn set_webrtc_guard(&self, enabled: bool) -> Value {
        let _ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
        };
        if !self.simulated {
            if let Err(e) = crate::webrtc_guard::set_enabled(enabled, &self.data_dir) {
                return json!({ "ok": false, "error": e });
            }
        }
        let save_result = {
            let mut inner = self.inner.lock();
            inner.store.state_mut().webrtc_guard = enabled;
            let res = inner.store.save();
            if res.is_ok() {
                Self::bump(&mut inner);
            }
            res
        };
        if let Err(e) = save_result {
            // 保存失败时把浏览器策略恢复原状，避免界面状态和系统实际设置不一致。
            if !self.simulated {
                let _ = crate::webrtc_guard::set_enabled(!enabled, &self.data_dir);
            }
            return json!({ "ok": false, "error": format!("保存设置失败：{}", e) });
        }
        self.log(&format!(
            "浏览器 WebRTC 防泄露已{}",
            if enabled { "打开" } else { "关闭" }
        ));
        self.notify();
        json!({ "ok": true, "webrtc_guard": crate::webrtc_guard::public_json(enabled) })
    }

    fn busy() -> Value {
        json!({ "ok": false, "error": "现在有操作正在执行，稍等一下再试" })
    }

    fn emergency_busy() -> Value {
        json!({ "ok": false, "error": "正在执行紧急恢复，请稍等片刻" })
    }

    fn cancelled_by_emergency() -> Value {
        json!({ "ok": false, "cancelled": true, "error": "已由紧急恢复中止，正在优先改回自动 DNS" })
    }

    // ---------------------------------------------------------------- 刷新

    pub fn refresh_system(&self) -> Value {
        let ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
        };
        if self.superseded(ticket.epoch) {
            return Self::cancelled_by_emergency();
        }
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
            return Err(
                "修改系统 DNS 需要管理员权限，请右键 DNS Shield 选“以管理员身份运行”".into(),
            );
        }
        Ok(caps)
    }

    pub fn apply_provider(&self, provider_id: &str) -> Value {
        let ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
        };
        self.apply_locked(provider_id, ticket.epoch)
    }

    fn apply_locked(&self, provider_id: &str, epoch: u64) -> Value {
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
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
                    let country = region
                        .get("country")
                        .and_then(|v| v.as_str())
                        .unwrap_or("中国大陆");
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
            Err(e) => {
                return json!({ "ok": false, "error": format!("读取当前网络配置失败：{}", friendly_error(&e)) })
            }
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
                st.active_provider
                    .clone()
                    .or_else(|| st.managed_provider.clone())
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
        let snapshot_value = snapshot
            .clone()
            .unwrap_or_else(|| build_snapshot(&live_before));
        let prev_provider_for_rollback = if prev_local_running {
            None
        } else {
            prev_provider
        };

        let apply_res = {
            let Some(_write) = self.write_guard(epoch) else {
                return Self::cancelled_by_emergency();
            };
            self.backend.apply_provider(provider, true)
        };
        if self.superseded(epoch) {
            // 写入期间用户触发了紧急恢复：不能回滚、不能写状态，让紧急恢复成为最后一次写入。
            return Self::cancelled_by_emergency();
        }
        let result: Result<ApplyResult, String> = apply_res;
        match result {
            Err(e) => {
                let msg = friendly_error(&e);
                let mut rollback_note = String::new();
                if was_managed && !prev_local_running {
                    if let Some(prev) = prev_provider_for_rollback {
                        if let Some(note) = self.try_rollback(prev, &live_before, epoch) {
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
                        if let Some(note) = self.try_rollback(prev, &live_before, epoch) {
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
                // 从写注册表到状态落盘一直持有系统写锁，紧急恢复要么在此之前抢占并中止本操作，
                // 要么等本段结束后再执行并成为最终写入者。
                let Some(_commit) = self.write_guard(epoch) else {
                    return Self::cancelled_by_emergency();
                };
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
                let smhnr = SmhnrState {
                    exists: true,
                    value: 1,
                };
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
                    st.captive_fallback = false;
                    st.captive_fallback_since = None;
                    st.captive_fallback_reason = None;
            st.captive_fallback_kind = None;
                    st.last_apply_warnings = warnings.clone();
                    // 系统 DNS 上下文已变化，旧测速结果不再对应当前环境，清空避免展示过期的「域名不存在」等错误
                    st.last_results.clear();
                    st.last_test_at = None;
                    st.last_test_context = Value::Null;
                }
                drop(_commit);
                let runtime = self.refresh_locked(true);
                if self.superseded(epoch) {
                    return Self::cancelled_by_emergency();
                }
                if !self.simulated {
                    crate::watchdog::ensure_running(&self.data_dir);
                }
                let ok_match =
                    runtime.get("active_provider").and_then(|v| v.as_str()) == Some(provider.id);
                let encrypted = runtime
                    .get("encrypted")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !ok_match || !encrypted {
                    let w = "系统 DNS 改了，但回头检查发现和预期对不上，请点刷新或者重新应用一次。"
                        .to_string();
                    if !warnings.contains(&w) {
                        warnings.push(w);
                    }
                }
                let (leak_protected, encrypted_now) = {
                    let inner = self.inner.lock();
                    (
                        inner
                            .runtime
                            .get("leak_protected")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        inner
                            .runtime
                            .get("encrypted")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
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

    fn try_rollback(
        &self,
        prev: &'static Provider,
        _live_before: &LiveSystem,
        epoch: u64,
    ) -> Option<String> {
        if self.superseded(epoch) {
            return None;
        }
        let Some(_write) = self.write_guard(epoch) else {
            return None;
        };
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

    /// 恢复启用前的 DNS：同样走最高优先级，先抢占并停止阻塞中的本地 DNS，再恢复系统设置。
    pub fn restore(&self) -> Value {
        let (_epoch, _eg) = self.begin_emergency("恢复启用前的 DNS 设置");
        self.restore_emergency_locked()
    }

    fn restore_emergency_locked(&self) -> Value {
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
            self.stop_local_service_for_emergency();
        }
        let Some(snapshot) = snapshot else {
            return json!({
                "ok": false,
                "error": "找不到启用前的 DNS 备份，没法自动恢复。请直接点「改回自动获取（DHCP）」把网卡 DNS 改回自动。"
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
        let write = self.sys_write_lock.lock();
        let res = match self
            .backend
            .restore(&snapshot, &managed_servers, &global_mode)
        {
            Ok(r) => r,
            Err(e) => {
                drop(write);
                let msg = format!("恢复原来的 DNS 设置失败：{}", friendly_error(&e));
                self.record_history("restore", false, &msg);
                self.refresh_locked(true);
                self.notify();
                return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
            }
        };
        if !res.ok {
            drop(write);
            let msg = format!(
                "恢复原来的 DNS 设置失败：{}",
                friendly_error(res.error.as_deref().unwrap_or("原因不明"))
            );
            self.record_history("restore", false, &msg);
            self.refresh_locked(true);
            self.notify();
            return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
        }
        let warnings =
            self.finish_restore_common(&snapshot, &res, "restore", "已恢复启用前的 DNS 设置");
        drop(write);
        self.refresh_locked(true);
        self.notify();
        json!({ "ok": true, "warnings": warnings, "state": self.get_public_state() })
    }

    fn finish_restore_common(
        &self,
        snapshot: &Value,
        res: &RestoreResult,
        kind: &str,
        text: &str,
    ) -> Vec<String> {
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
            .unwrap_or(SmhnrState {
                exists: false,
                value: 0,
            });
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
            st.captive_fallback = false;
            st.captive_fallback_since = None;
            st.captive_fallback_reason = None;
            st.captive_fallback_kind = None;
            st.touched_doh_servers.clear();
            st.last_apply_warnings.clear();
            st.push_history(kind, true, text);
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        warnings
    }

    fn record_history(&self, kind: &str, ok: bool, text: &str) {
        let mut inner = self.inner.lock();
        let st = inner.store.state_mut();
        st.push_history(kind, ok, text);
        Self::bump(&mut inner);
        let _ = inner.store.save();
    }

    /// 重置为 Windows 自动（DHCP）DNS：最高优先级 fail-safe。
    /// 不依赖快照，也不排队等 op_lock：先抢占并停止本地 DNS、中止普通操作，
    /// 然后在系统写锁保护下第一时间把所有在用网卡改回自动获取。网络通畅优先于加密。
    pub fn reset_auto(&self) -> Value {
        self.reset_auto_locked()
    }

    fn reset_auto_locked(&self) -> Value {
        let (_epoch, _eg) = self.begin_emergency("改回自动获取（DHCP）");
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
            // 不等待卡在上游请求里的工作线程，先落系统 DNS。
            self.stop_local_service_for_emergency();
        }
        let write = self.sys_write_lock.lock();
        let res = match self.backend.reset_auto(snapshot.as_ref(), &touched) {
            Ok(r) => r,
            Err(e) => {
                drop(write);
                let msg = format!("改回自动获取失败：{}", friendly_error(&e));
                self.record_history("restore", false, &msg);
                self.refresh_locked(true);
                self.notify();
                return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
            }
        };
        if !res.ok {
            drop(write);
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
        if let Err(e) = self.backend.write_smhnr(&SmhnrState {
            exists: false,
            value: 0,
        }) {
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
            st.captive_fallback = false;
            st.captive_fallback_since = None;
            st.captive_fallback_reason = None;
            st.captive_fallback_kind = None;
            st.touched_doh_servers.clear();
            st.last_apply_warnings.clear();
            st.push_history("restore", true, "已改回自动获取（DHCP）");
            Self::bump(&mut inner);
            let _ = inner.store.save();
        }
        drop(write);
        self.refresh_locked(true);
        self.notify();
        json!({ "ok": true, "warnings": warnings, "state": self.get_public_state() })
    }

    // ---------------------------------------------------------------- 测速

    pub fn run_speed_test(&self) -> Value {
        let ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
        };
        self.speed_test_locked(ticket.epoch)
    }

    fn speed_test_locked(&self, epoch: u64) -> Value {
        let providers: Vec<&'static Provider> = all_providers().iter().collect();
        let route = {
            let inner = self.inner.lock();
            inner.store.state().proxy.route()
        };
        let proxy_ep = route.endpoint().cloned();
        let results: Map<String, Value> =
            if let Some(sim) = self.backend.simulate_speed_test(&providers) {
                sim
            } else {
                probe::probe_all(&providers, probe::DEFAULT_TIMEOUT, route.clone())
            };
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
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
            let mode = inner
                .runtime
                .get("doh_mode")
                .cloned()
                .unwrap_or(Value::Null);
            json!({
                "adapter": net.get("name").cloned().unwrap_or(Value::Null),
                "dns_v4": net.get("dns_v4").cloned().unwrap_or(json!([])),
                "mode": mode,
                "via_proxy": proxy_ep.as_ref().map(|p| p.display()),
                "route": route.name(),
                "transparent": route.is_transparent(),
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
        let ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
        };
        let epoch = ticket.epoch;
        let test = self.speed_test_locked(epoch);
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
        if !test.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            return json!({ "ok": false, "error": test.get("error").cloned().unwrap_or(json!("测速没成功")) });
        }
        let Some(fastest_id) = test
            .get("fastest")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        else {
            return json!({ "ok": false, "error": "测速完成了，但当前网络下没有能连上的加密 DNS，请检查网络后再试" });
        };
        let region = crate::region::detect(false);
        let mainland = region
            .get("is_mainland_china")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let results = test.get("results").cloned().unwrap_or(Value::Null);
        let mut chosen: Option<&'static Provider> = get_provider(&fastest_id);
        if mainland {
            if let Some(fp) = chosen {
                if fp.region == "intl" {
                    // 大陆出口下系统级境外 DoH 不可直连：自动模式只选可用的国内最快节点。
                    let ranked_ids: Vec<String> = test
                        .get("ranked")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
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
            let active = inner
                .runtime
                .get("active_provider")
                .and_then(|v| v.as_str())
                == Some(p.id);
            let leak = inner
                .runtime
                .get("leak_protected")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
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
        let applied = self.apply_locked(p.id, epoch);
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
        let ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
        };
        let epoch = ticket.epoch;
        let transparent_configured = {
            let inner = self.inner.lock();
            inner.store.state().proxy.is_transparent()
        };
        if transparent_configured && !self.simulated {
            let provider = self.transparent_target_provider();
            let (_probe_res, status) = self.verify_transparent_now(provider, 3.0);
            self.set_transparent_egress(status);
        }
        self.refresh_locked(false);
        let local_info = self.local_runtime_info();
        let (runtime, live, live_error, managed, managed_provider, proxy_route, upstream_local) = {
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
                st.proxy.route(),
                upstream_local,
            )
        };
        let active = runtime
            .get("active_provider")
            .and_then(|v| v.as_str())
            .and_then(get_provider);
        let domestic_local = if local_info.running {
            local_info
                .domestic_upstream_id
                .as_deref()
                .and_then(get_provider)
        } else {
            None
        };
        let local_split = local_info.mode.as_deref() == Some("split");
        let local_unknown_policy = local_info
            .unknown_policy
            .clone()
            .unwrap_or_else(|| "domestic".to_string());
        let ctx = LeakContext {
            runtime: &runtime,
            live: &live,
            active,
            managed_provider,
            upstream_local,
            domestic_local,
            local_running: local_info.running,
            local_split,
            unknown_policy: local_unknown_policy,
            managed,
            simulated: self.simulated,
            live_error,
            route: proxy_route,
            online,
        };
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| leakcheck::run(&ctx)));
        let mut report = match result {
            Ok(r) => r,
            Err(_) => {
                let msg = "泄露检测没跑完：程序内部出错，请再试一次";
                self.record_history("test", false, msg);
                return json!({ "ok": false, "error": msg });
            }
        };
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
        let fp = compute_fingerprint(&runtime, managed);
        report["fingerprint"] = Value::String(fp);
        let summary_text = report
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("DNS 泄露检测")
            .to_string();
        let verdict = report
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("protected")
            .to_string();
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
        let route = next.route();
        let now_transparent = route.is_transparent();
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
        // 本地 DNS 代理若在运行，同步更新其路线
        {
            let slot = self.local.lock();
            if let Some(s) = slot.service.as_ref() {
                s.update_proxy(route.clone());
            }
        }
        if let Some(e) = save_err {
            return json!({ "ok": false, "error": e });
        }
        proxy::invalidate_transparent_snapshot();
        let mut egress = if now_transparent {
            if self.simulated {
                proxy::unverified_status("演示模式无法验证真实 TUN 路由")
            } else {
                let provider = self.transparent_target_provider();
                let (_probe_res, status) = self.verify_transparent_now(provider, 3.5);
                status
            }
        } else {
            proxy::not_applicable_status()
        };
        self.set_transparent_egress(egress.clone());
        let _ = self.refresh_locked(false);
        self.notify();
        let mut message = if route_changed {
            "代理设置已保存。联网路线变了，之前的测速结果已经清空，建议重新测一次".to_string()
        } else {
            "代理设置已保存".to_string()
        };
        if now_transparent
            && !egress
                .get("verified")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        {
            let reason = egress
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("无法确认 TUN 路径");
            message.push_str(&format!("；代理路径未验证：{}", reason));
        }
        json!({
            "ok": true,
            "proxy": proxy_public,
            "proxy_egress": egress,
            "route_changed": route_changed,
            "message": message,
            "state": self.get_public_state(),
        })
    }

    pub fn test_proxy(&self, payload: &Value) -> Value {
        let (cfg, default_provider_id) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (
                st.proxy.clone(),
                st.managed_provider.clone().or_else(|| {
                    inner
                        .runtime
                        .get("active_provider")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                }),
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
            proxy::invalidate_transparent_snapshot();
            let intl_provider = if provider.region == "intl" {
                provider
            } else {
                get_provider("cloudflare").unwrap_or(provider)
            };
            let (path_probe, status) = self.verify_transparent_now(intl_provider, 4.0);
            self.set_transparent_egress(status.clone());
            let _ = self.refresh_locked(false);
            self.notify();

            let selected_probe = if provider.id == intl_provider.id {
                path_probe.clone()
            } else if self.simulated {
                json!({ "ok": false, "latency_ms": Value::Null, "error": "演示模式无法验证真实连接", "error_code": "proxy_path_unverified", "advice": Value::Null, "via_proxy": false, "route": "direct" })
            } else {
                probe::probe_provider(provider, 4.0, &ProxyRoute::Direct)
            };
            let selected_ok = selected_probe
                .get("ok")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let path_verified = status
                .get("verified")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let reason = status
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("无法确认 TUN 路由");
            let error_text = if !path_verified {
                if reason.starts_with("代理路径未验证") {
                    reason.to_string()
                } else {
                    format!("代理路径未验证：{}", reason)
                }
            } else {
                selected_probe
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let error_code = if !path_verified {
                Value::String("proxy_path_unverified".into())
            } else {
                selected_probe
                    .get("error_code")
                    .cloned()
                    .unwrap_or(Value::Null)
            };
            let advice = if !path_verified {
                path_probe
                    .get("advice")
                    .cloned()
                    .unwrap_or(json!("确认透明代理 / TUN 已开启并接管发往境外 DNS 的流量"))
            } else {
                selected_probe.get("advice").cloned().unwrap_or(Value::Null)
            };
            return json!({
                "ok": path_verified && selected_ok,
                "reachable": selected_ok,
                "latency_ms": selected_probe.get("latency_ms").cloned().unwrap_or(Value::Null),
                "endpoint_latency_ms": Value::Null,
                "error_code": error_code,
                "error": if path_verified && selected_ok { Value::Null } else { Value::String(error_text) },
                "advice": advice,
                "provider_id": provider.id,
                "provider_name": provider.name,
                "via_proxy": false,
                "route": "transparent",
                "transparent": true,
                "dns_encrypted": selected_ok,
                "dns_encryption_label": if selected_ok { "加密连接成功" } else { "加密连接失败" },
                "proxy_egress": status.clone(),
                "proxy_egress_verified": path_verified,
                "proxy_path_status": status.get("status").cloned().unwrap_or(Value::Null),
                "proxy_path_label": status.get("label").cloned().unwrap_or(json!("代理路径未验证")),
                "proxy_path_reason": status.get("reason").cloned().unwrap_or(Value::Null),
                "proxy": cfg.public_json(),
            });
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
        let ip = provider
            .effective_probe_ips()
            .first()
            .copied()
            .unwrap_or("")
            .to_string();
        match probe::probe_once(
            &ip,
            provider.probe_host,
            provider.probe_path,
            4.0,
            &ProxyRoute::Local(ep.clone()),
        ) {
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
            vec![
                json!({ "host": "127.0.0.1", "port": 7897, "type": "http", "latency_ms": 0.4, "url": "http://127.0.0.1:7897" }),
            ]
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
        let ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
        };
        let epoch = ticket.epoch;
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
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
            (
                inner.runtime.clone(),
                st.managed,
                st.proxy.clone(),
                upstream_local,
            )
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
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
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
        let svc = {
            let mut slot = self.local.lock();
            slot.sim_running = None;
            slot.sim_domestic = None;
            slot.sim_mode = None;
            slot.upstream_id = None;
            slot.domestic_id = None;
            slot.mode = None;
            slot.unknown_policy = None;
            slot.restart_error = None;
            slot.runtime_fault = None;
            slot.auto_restart_attempts = 0;
            slot.last_auto_restart = None;
            slot.health_probe_failures = 0;
            slot.service.take()
        };
        // 先释放 local 锁再等线程退出，保证关闭/退出过程中状态接口仍能响应。
        if let Some(s) = svc {
            s.stop();
        }
    }

    fn try_restore_local_from_state(&self) {
        self.try_restore_local_from_state_with_options(false, false);
    }

    fn try_restore_local_from_state_with_mode(&self, auto_restart: bool) {
        self.try_restore_local_from_state_with_options(auto_restart, false);
    }

    /// 从持久化状态恢复本地 DNS 转发。
    /// `auto_restart=true` 表示这是监听异常后的自动重建：失败时保留“启用”状态，
    /// 让健康检查可以继续重试并最终触发 Fail-Safe 恢复网络，而不是悄悄把开关关掉。
    /// `allow_in_captive=true` 表示网络已恢复，需要从“等待网络登录”的 DHCP 状态重新接管 DNS。
    fn try_restore_local_from_state_with_options(
        &self,
        auto_restart: bool,
        allow_in_captive: bool,
    ) {
        let (enabled, provider_id, mode, domestic_id, unknown_policy_raw, captive_fallback) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            match st.local_proxy.as_ref() {
                Some(v) => (
                    v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false),
                    v.get("provider_id")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                    v.get("mode")
                        .and_then(|x| x.as_str())
                        .unwrap_or("single")
                        .to_string(),
                    v.get("domestic_provider_id")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                    v.get("unknown_policy")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string()),
                    st.captive_fallback,
                ),
                None => (false, None, "single".to_string(), None, None, false),
            }
        };
        let unknown_policy = UnknownPolicy::parse(unknown_policy_raw.as_deref());
        if !enabled {
            return;
        }
        if captive_fallback && !allow_in_captive {
            let (kind, reason) = {
                let inner = self.inner.lock();
                let st = inner.store.state();
                (
                    local_wait_kind(st.captive_fallback_kind.as_deref()),
                    st.captive_fallback_reason.clone().unwrap_or_default(),
                )
            };
            let label = if kind == "proxy" {
                "等待本地代理就绪"
            } else {
                "等待网络登录"
            };
            self.log(&format!(
                "当前处于{}状态：暂不接管系统 DNS，保持自动获取（DHCP），条件恢复后会自动重试（{}）",
                label, reason
            ));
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
            slot.unknown_policy = if is_split {
                Some(unknown_policy.as_str().to_string())
            } else {
                None
            };
            slot.restart_error = None;
            drop(slot);
            self.refresh_locked(true);
            return;
        }
        // 真正接管系统 DNS 之前，先确认当前网络能直连互联网。
        // 酒店 / 机场 / 公共 Wi-Fi 的登录页会拦截流量，此时把网卡 DNS 设成 127.0.0.1
        // 会让系统连登录页都打不开；这时直接保持 DHCP 自动获取，等登录成功后再接管。
        let mut skip_apply_no_uplink = false;
        if !allow_in_captive {
            let has_uplink = {
                let inner = self.inner.lock();
                live_has_manageable_uplink(&inner.live)
            };
            if has_uplink {
                if crate::captive::direct_internet_available() {
                    self.note_captive_probe(true, "before_local_apply");
                } else {
                    self.note_captive_probe(false, "before_local_apply");
                    let epoch = self.emergency_epoch.load(Ordering::Acquire);
                    match self.engage_captive_fallback_locked(
                        "captive",
                        "启动 / 恢复本地 DNS 转发时检测到当前网络需要登录或暂时无法直连互联网",
                        epoch,
                    ) {
                        Ok(()) => self.log("当前网络无法直连互联网，暂不把网卡 DNS 指向 127.0.0.1，已保持自动获取（DHCP）"),
                        Err(e) => self.log(&format!(
                            "检测到需要登录的网络，但自动改回 DHCP 失败：{}",
                            e
                        )),
                    }
                    self.refresh_locked(true);
                    return;
                }
            } else {
                skip_apply_no_uplink = true;
            }
        }
        let route = {
            let inner = self.inner.lock();
            inner.store.state().proxy.route()
        };
        // 直连上游不需要等代理；只要配置了本地代理或透明代理，真正接管系统 DNS 前
        // 必须先确认代理端口已启动且能通过它完成一次加密 DNS 探测。开机时 Clash Verge
        // 等代理软件往往比 DNS Shield 晚几秒启动，否则会把网卡 DNS 指到 127.0.0.1
        // 后造成“网页打不开、界面提示保护失效”。代理没就绪就暂用 DHCP，并在后台自动重试。
        if !skip_apply_no_uplink {
            if let Err(proxy_reason) = self.local_proxy_takeover_ready(provider, &route, 1.8) {
                // 判断在本次探测前是否已经在等待本地代理：是的话说明只是后台定时重试，
                // 不重复刷日志、也不重复做耗时的系统状态刷新（避免等待期间周期性占用 CPU）。
                let already_proxy_wait = {
                    let inner = self.inner.lock();
                    let st = inner.store.state();
                    st.captive_fallback
                        && local_wait_kind(st.captive_fallback_kind.as_deref()) == "proxy"
                };
                let epoch = self.emergency_epoch.load(Ordering::Acquire);
                let wait_reason =
                    format!("启动 / 恢复本地 DNS 转发时本地代理尚未就绪（{}）", proxy_reason);
                match self.engage_captive_fallback_locked("proxy", &wait_reason, epoch) {
                    Ok(()) => {
                        if !already_proxy_wait {
                            self.log(
                                "本地代理尚未就绪，暂不把网卡 DNS 指向 127.0.0.1，保持自动获取（DHCP），代理可用后会自动重新启用本地 DNS 转发",
                            );
                        }
                    }
                    Err(e) => {
                        self.log(&format!(
                            "检测到本地代理尚未就绪，但自动改回 DHCP 失败：{}",
                            e
                        ));
                        self.refresh_locked(true);
                    }
                }
                if !already_proxy_wait {
                    self.refresh_locked(true);
                }
                return;
            }
        }
        let started = if let Some(dom) = domestic {
            LocalDnsService::start_split(dom, provider, route, unknown_policy)
        } else {
            LocalDnsService::start(provider, route)
        };
        match started {
            Ok(svc) => {
                let ipv6_status = svc.ipv6_status();
                let ipv6_ready = ipv6_status.ready;
                let mut slot = self.local.lock();
                slot.service = Some(svc);
                slot.upstream_id = Some(provider.id.to_string());
                slot.domestic_id = domestic.map(|p| p.id.to_string());
                slot.mode = Some(mode.clone());
                slot.unknown_policy = if is_split {
                    Some(unknown_policy.as_str().to_string())
                } else {
                    None
                };
                slot.restart_error = None;
                slot.runtime_fault = None;
                slot.auto_restart_attempts = 0;
                slot.last_auto_restart = None;
                slot.health_probe_failures = 0;
                drop(slot);
                self.refresh_locked(true);
                // 上次异常退出/被结束后，用户可能手动把网卡改回了自动获取；
                // 既然状态里记录着本地转发处于启用状态，恢复时要把网卡 DNS 也重新指回本机。
                // 只有 IPv6 UDP/TCP 53 都监听成功时，才允许把 IPv6 DNS 指向 ::1。
                if !ipv6_ready {
                    self.log(&format!(
                        "IPv6 本地 DNS 未就绪，系统 IPv6 DNS 不指向 ::1：{}",
                        ipv6_status.error_text()
                    ));
                }
                if skip_apply_no_uplink {
                    self.log("当前没有已连接的物理网络，本地 DNS 服务已启动，等网络连接后再接管系统 DNS");
                    self.refresh_locked(true);
                    return;
                }
                let apply_res = self.backend.apply_local_dns(ipv6_ready);
                let apply_ok = matches!(&apply_res, Ok(r) if r.ok);
                if !apply_ok {
                    let why = match apply_res {
                        Ok(r) => r
                            .error
                            .or_else(|| r.warnings.first().cloned())
                            .unwrap_or_else(|| "原因不明".into()),
                        Err(e) => e,
                    };
                    self.log(&format!(
                        "恢复本地 DNS 后，重新设置网卡 DNS 失败：{}",
                        friendly_error(&why)
                    ));
                    if allow_in_captive {
                        // 重新接管失败：保持 DHCP 自动获取，避免把系统 DNS 留在半接管状态。
                        self.stop_local_service_only();
                        self.refresh_locked(true);
                        return;
                    }
                } else if allow_in_captive {
                    let mut recovered_text = "网络已恢复，已自动重新启用本地 DNS 转发";
                    let cleared = {
                        let mut inner = self.inner.lock();
                        let st = inner.store.state_mut();
                        if st.captive_fallback {
                            if local_wait_kind(st.captive_fallback_kind.as_deref()) == "proxy" {
                                recovered_text = "本地代理已就绪，已自动重新启用本地 DNS 转发";
                            }
                            st.captive_fallback = false;
                            st.captive_fallback_since = None;
                            st.captive_fallback_reason = None;
                            st.captive_fallback_kind = None;
                            st.push_history("captive", true, recovered_text);
                            Self::bump(&mut inner);
                            let _ = inner.store.save();
                            true
                        } else {
                            false
                        }
                    };
                    if cleared {
                        self.note_captive_probe(true, "recovered");
                        self.log(recovered_text);
                    }
                }
                if is_split {
                    let via_word = {
                        let inner = self.inner.lock();
                        if inner.store.state().proxy.is_transparent() {
                            "透明代理"
                        } else {
                            "本地代理"
                        }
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
                if !was_managed && !auto_restart {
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
        let ticket = match self.begin_op() {
            Ok(t) => t,
            Err(v) => return v,
        };
        let epoch = ticket.epoch;
        let enable = payload
            .get("enable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !enable {
            return self.local_proxy_disable_locked(epoch);
        }
        let provider_id = payload
            .get("provider_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mode = payload
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("single");
        if mode == "split" {
            let domestic_id = payload
                .get("domestic_provider_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let unknown_policy = match payload.get("unknown_policy").and_then(|v| v.as_str()) {
                Some(raw) if !raw.trim().is_empty() => match UnknownPolicy::from_str(raw) {
                    Some(p) => p,
                    None => {
                        return json!({
                            "ok": false,
                            "error": "未知域名策略无效，只能是 domestic（国内优先）、foreign（国外优先）或 privacy（隐私优先）"
                        })
                    }
                },
                _ => UnknownPolicy::default(),
            };
            return self.local_proxy_enable_locked(
                provider_id,
                Some(domestic_id),
                unknown_policy,
                epoch,
            );
        }
        self.local_proxy_enable_locked(provider_id, None, UnknownPolicy::default(), epoch)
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
        let probe_res = probe::probe_provider(provider, 4.0, &ProxyRoute::Direct);
        let ok = probe_res
            .get("ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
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
    /// 透明代理模式必须通过 TUN 路由检查与实际 DoH 探测，否则显示「代理路径未验证」并拒绝开启，避免直连泄漏。
    fn validate_local_proxy_for(&self, provider: &'static Provider) -> Result<ProxyRoute, String> {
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
                self.set_transparent_egress(proxy::unverified_status(
                    "演示模式无法验证真实 TUN 路由",
                ));
                return Ok(ProxyRoute::Transparent);
            }
            proxy::invalidate_transparent_snapshot();
            let (probe_res, status) = self.verify_transparent_now(provider, 4.0);
            self.set_transparent_egress(status.clone());
            let ok = probe_res
                .get("ok")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let path_verified = status
                .get("verified")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !ok || !path_verified {
                let reason = status
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        probe_res
                            .get("error")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or("无法确认发往境外 DNS 的流量经过 TUN");
                let ip = provider
                    .effective_probe_ips()
                    .first()
                    .copied()
                    .unwrap_or("");
                return Err(format!(
                    "代理路径未验证：{}。当前选的是透明代理 / TUN 模式，但系统路由或实际加密查询没有通过预期的代理出口；请确认透明代理（TUN / 全局模式）已经接管发往 {}:443 的流量，并且节点可以访问 {}。为避免泄漏，DNS Shield 不会在代理路径未验证时直接连接境外 DNS。",
                    reason, ip, provider.name
                ));
            }
            return Ok(ProxyRoute::Transparent);
        }
        let Some(ep) = cfg.endpoint() else {
            return Err(
                "开本地 DNS 转发之前，得先有能用的本地代理。请在上面「本地 HTTP / SOCKS5 代理」里填好地址和端口，打开「启用本地代理」并保存，再点「测试连接」确认能连上这个境外 DNS。"
                    .into(),
            );
        };
        if self.simulated {
            return Ok(ProxyRoute::Local(ep));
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
        let route = ProxyRoute::Local(ep.clone());
        let probe_res = probe::probe_provider(provider, 4.0, &route);
        let ok = probe_res
            .get("ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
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
        Ok(route)
    }

    fn local_proxy_state_json(
        provider: &'static Provider,
        domestic: Option<&'static Provider>,
        is_split: bool,
        unknown_policy: UnknownPolicy,
    ) -> Value {
        if is_split {
            json!({
                "enabled": true,
                "mode": "split",
                "provider_id": provider.id,
                "domestic_provider_id": domestic.map(|p| p.id),
                "unknown_policy": unknown_policy.as_str(),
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

    fn local_proxy_enable_locked(
        &self,
        provider_id: &str,
        domestic_id: Option<&str>,
        unknown_policy: UnknownPolicy,
        epoch: u64,
    ) -> Value {
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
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
        let route_word = if via_transparent {
            "透明代理"
        } else {
            "本地代理"
        };
        // 防呆：境外上游必须已配置并启用本地 HTTP/SOCKS5 代理，或选择透明代理模式；
        // 探测成功后才允许启用（或切换上游）。
        let route = match self.validate_local_proxy_for(provider) {
            Ok(route) => route,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let info = self.local_runtime_info();
        // 已在运行：切换上游 / 模式（或重复启用）
        if info.running {
            let current_mode = info.mode.clone().unwrap_or_else(|| "single".to_string());
            let current_policy = info
                .unknown_policy
                .as_deref()
                .and_then(UnknownPolicy::from_str);
            let same = info.upstream_id.as_deref() == Some(provider.id)
                && current_mode == if is_split { "split" } else { "single" }
                && (!is_split
                    || (info.domestic_upstream_id.as_deref() == domestic.map(|p| p.id)
                        && current_policy == Some(unknown_policy)));
            if same {
                return json!({
                    "ok": true,
                    "message": if is_split {
                        format!(
                            "本地 DNS 分流已经在运行（国内 {} / 国外 {}，未知域名：{}）",
                            domestic.map(|p| p.name).unwrap_or("—"),
                            provider.name,
                            unknown_policy.label()
                        )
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
                slot.sim_mode = Some(if is_split {
                    "split".into()
                } else {
                    "single".into()
                });
                slot.upstream_id = Some(provider.id.to_string());
                slot.domestic_id = domestic.map(|p| p.id.to_string());
                slot.mode = Some(if is_split {
                    "split".into()
                } else {
                    "single".into()
                });
                slot.unknown_policy = if is_split {
                    Some(unknown_policy.as_str().to_string())
                } else {
                    None
                };
            } else {
                let mut slot = self.local.lock();
                if let Some(s) = slot.service.as_ref() {
                    if let Some(dom) = domestic {
                        s.update_split_config(dom, provider, route.clone(), unknown_policy);
                    } else {
                        s.update_config(provider, route.clone());
                    }
                }
                slot.upstream_id = Some(provider.id.to_string());
                slot.domestic_id = domestic.map(|p| p.id.to_string());
                slot.mode = Some(if is_split {
                    "split".into()
                } else {
                    "single".into()
                });
                slot.unknown_policy = if is_split {
                    Some(unknown_policy.as_str().to_string())
                } else {
                    None
                };
                slot.runtime_fault = None;
            }
            let message = if is_split {
                format!(
                    "本地 DNS 分流已切换（国内 {} 直连 / 国外 {} 经{} / 未知域名：{}）",
                    domestic.map(|p| p.name).unwrap_or("—"),
                    provider.name,
                    route_word,
                    unknown_policy.label()
                )
            } else {
                format!("本地 DNS 转发的上游已经换成 {}", provider.name)
            };
            {
                let mut inner = self.inner.lock();
                let st = inner.store.state_mut();
                st.managed_provider = Some(provider.id.to_string());
                st.local_proxy = Some(Self::local_proxy_state_json(
                    provider,
                    domestic,
                    is_split,
                    unknown_policy,
                ));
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
            Err(e) => {
                return json!({ "ok": false, "error": format!("读取当前网络配置失败：{}", friendly_error(&e)) })
            }
        };
        if live_before.adapters.is_empty() {
            return json!({ "ok": false, "error": "没找到正在联网的网卡，请先连上网再试" });
        }
        // 1. 启动本地 DNS 服务（演示模式下仅记录状态）
        let mut ipv6_ready_for_apply = self.simulated;
        if self.simulated {
            let mut slot = self.local.lock();
            slot.sim_running = Some(provider);
            slot.sim_domestic = domestic;
            slot.sim_mode = Some(if is_split {
                "split".into()
            } else {
                "single".into()
            });
            slot.sim_started_at = now_iso();
            slot.upstream_id = Some(provider.id.to_string());
            slot.domestic_id = domestic.map(|p| p.id.to_string());
            slot.mode = Some(if is_split {
                "split".into()
            } else {
                "single".into()
            });
            slot.unknown_policy = if is_split {
                Some(unknown_policy.as_str().to_string())
            } else {
                None
            };
            slot.last_error = None;
            slot.restart_error = None;
            slot.runtime_fault = None;
        } else {
            let started = if let Some(dom) = domestic {
                LocalDnsService::start_split(dom, provider, route.clone(), unknown_policy)
            } else {
                LocalDnsService::start(provider, route.clone())
            };
            match started {
                Ok(svc) => {
                    let ipv6_status = svc.ipv6_status();
                    ipv6_ready_for_apply = ipv6_status.ready;
                    let mut slot = self.local.lock();
                    slot.service = Some(svc);
                    slot.upstream_id = Some(provider.id.to_string());
                    slot.domestic_id = domestic.map(|p| p.id.to_string());
                    slot.mode = Some(if is_split {
                        "split".into()
                    } else {
                        "single".into()
                    });
                    slot.unknown_policy = if is_split {
                        Some(unknown_policy.as_str().to_string())
                    } else {
                        None
                    };
                    slot.last_error = None;
                    slot.restart_error = None;
                    slot.runtime_fault = None;
                    drop(slot);
                    if !ipv6_status.ready {
                        self.log(&format!(
                            "IPv6 本地 DNS 未就绪，系统 IPv6 DNS 不指向 ::1：{}",
                            ipv6_status.error_text()
                        ));
                    }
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
            let global_mode = snap
                .get("global_doh")
                .and_then(|v| v.as_str())
                .unwrap_or("enabled")
                .to_string();
            let restore_guard = match self.write_guard(epoch) {
                Some(g) => g,
                None => {
                    self.stop_local_service_only();
                    return Self::cancelled_by_emergency();
                }
            };
            let restore_res = self.backend.restore(&snap, &servers, &global_mode);
            drop(restore_guard);
            match restore_res {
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
            if self.superseded(epoch) {
                self.stop_local_service_only();
                return Self::cancelled_by_emergency();
            }
        } else if snapshot.is_none() {
            snapshot = Some(build_snapshot(&live_before));
        }
        let snapshot_value = snapshot.unwrap_or_else(|| build_snapshot(&live_before));

        // 在真正改系统 DNS 之前，先把“本地转发已启用 + 原始 DNS 快照”落盘并启动看门狗：
        // 如果进程在改动 DNS 的瞬间崩溃，看门狗也能依据状态文件把系统 DNS 恢复回原始设置。
        let prev_state_snapshot = {
            let inner = self.inner.lock();
            inner.store.state().clone()
        };
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            st.managed = true;
            st.managed_provider = Some(provider.id.to_string());
            st.snapshot = Some(snapshot_value.clone());
            st.applied_at = Some(now_iso());
            st.local_proxy = Some(Self::local_proxy_state_json(
                provider,
                domestic,
                is_split,
                unknown_policy,
            ));
            st.captive_fallback = false;
            st.captive_fallback_since = None;
            st.captive_fallback_reason = None;
            st.captive_fallback_kind = None;
            st.restarting = false;
            let _ = inner.store.save();
        }
        if !self.simulated {
            crate::watchdog::ensure_running(&self.data_dir);
        }

        if self.superseded(epoch) {
            self.stop_local_service_only();
            return Self::cancelled_by_emergency();
        }
        let Some(_write_apply) = self.write_guard(epoch) else {
            self.stop_local_service_only();
            return Self::cancelled_by_emergency();
        };
        // 3. 把活动网卡 DNS 指向本机 127.0.0.1；只有 IPv6 UDP/TCP 53 都监听成功才写入 ::1
        let apply = self.backend.apply_local_dns(ipv6_ready_for_apply);
        let apply_ok = matches!(&apply, Ok(r) if r.ok);
        if !apply_ok {
            // 失败：恢复应用前的持久化状态，停止本地服务并尽量回滚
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
            {
                let mut inner = self.inner.lock();
                *inner.store.state_mut() = prev_state_snapshot;
                let _ = inner.store.save();
            }
            let msg = format!("设置网卡 DNS 没成功：{}", friendly_error(&raw_err));
            drop(_write_apply);
            self.record_history("apply", false, &msg);
            self.refresh_locked(true);
            self.notify();
            return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
        }
        let mut warnings: Vec<String> = Vec::new();
        if let Ok(r) = &apply {
            for w in &r.warnings {
                let t = if w.trim() == "STRICT_MODE_UNSUPPORTED" {
                    "这个 Windows 版本不支持强制加密模式，已经改用普通加密（连不上时可能退回明文）"
                        .to_string()
                } else if w.trim() == "IPV6_LOCAL_DNS_NOT_CONFIGURED" {
                    "IPv6 本地 DNS 监听未全部成功，未把活动网卡的 IPv6 DNS 指向 ::1。".to_string()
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
        // IPv6 UDP/TCP 53 监听失败必须明确报告，不能只藏在日志里。
        let ipv6_info = self.local_runtime_info().ipv6;
        if !ipv6_info.ready {
            let w = format!(
                "IPv6 本地 DNS UDP/TCP 53 监听未全部成功：{}。系统 IPv6 DNS 没有配置为 ::1。",
                ipv6_info.error_text()
            );
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        // 4. SMHNR 加固
        if let Err(e) = self.backend.write_smhnr(&SmhnrState {
            exists: true,
            value: 1,
        }) {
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
            st.local_proxy = Some(Self::local_proxy_state_json(
                provider,
                domestic,
                is_split,
                unknown_policy,
            ));
            st.captive_fallback = false;
            st.captive_fallback_since = None;
            st.captive_fallback_reason = None;
            st.captive_fallback_kind = None;
            st.last_apply_warnings = warnings.clone();
        }
        drop(_write_apply);
        let runtime = self.refresh_locked(true);
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
        let mode_ok = runtime.get("mode").and_then(|v| v.as_str()) == Some("local");
        let encrypted = runtime
            .get("encrypted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !mode_ok || !encrypted {
            let w =
                "系统 DNS 改了，但回头检查发现和预期对不上，请点刷新或者重新开启一次。".to_string();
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

    fn local_proxy_disable_locked(&self, epoch: u64) -> Value {
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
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
        let global_mode = snapshot
            .get("global_doh")
            .and_then(|v| v.as_str())
            .unwrap_or("enabled")
            .to_string();
        let _write = match self.write_guard(epoch) {
            Some(g) => g,
            None => return Self::cancelled_by_emergency(),
        };
        let res = match self
            .backend
            .restore(&snapshot, &managed_servers, &global_mode)
        {
            Ok(r) => r,
            Err(e) => {
                drop(_write);
                let msg = format!("关闭本地 DNS 转发失败：{}", friendly_error(&e));
                self.record_history("restore", false, &msg);
                self.refresh_locked(true);
                self.notify();
                return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
            }
        };
        if !res.ok {
            drop(_write);
            let msg = format!(
                "关闭本地 DNS 转发失败：{}",
                friendly_error(res.error.as_deref().unwrap_or("原因不明"))
            );
            self.record_history("restore", false, &msg);
            self.refresh_locked(true);
            self.notify();
            return json!({ "ok": false, "error": msg, "state": self.get_public_state() });
        }
        let warnings = self.finish_restore_common(
            &snapshot,
            &res,
            "restore",
            "已关闭本地 DNS 转发，原来的 DNS 设置也恢复了",
        );
        drop(_write);
        if self.superseded(epoch) {
            return Self::cancelled_by_emergency();
        }
        self.refresh_locked(true);
        self.notify();
        json!({
            "ok": true,
            "message": "已关闭本地 DNS 转发，原来的 DNS 设置也恢复了",
            "warnings": warnings,
            "state": self.get_public_state(),
        })
    }

    /// 退出前清理：若本地 DNS 代理仍在运行，则恢复原 DNS 配置（避免系统 DNS 指向已停止的本地代理）。
    /// 升级重启前调用：保留当前托管/本地转发状态与快照，并标记 restarting，
    /// 让看门狗把这次退出当成升级而不是崩溃，避免升级窗口里恢复明文 DNS。
    pub fn prepare_restart(&self) {
        let (managed, local_enabled) = {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            let managed = st.managed || st.local_proxy.is_some();
            let local_enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            st.restarting = true;
            let _ = inner.store.save();
            (managed, local_enabled)
        };
        if !self.simulated && (managed || local_enabled) {
            crate::watchdog::ensure_running(&self.data_dir);
            self.log("准备升级重启：保留当前 DNS 保护状态，等待新进程接管");
        }
    }

    /// 退出前清理：若本地 DNS 代理仍在运行，则恢复原 DNS 配置（避免系统 DNS 指向已停止的本地代理）。
    pub fn shutdown_cleanup(&self) {
        // 不只看本地服务是否还在运行：即使本地服务已经停掉，只要网卡 DNS 仍被本程序接管
        // （例如关闭到一半或异常状态），退出时也要恢复原始 DNS，避免把系统留在 127.0.0.1。
        let epoch = self.emergency_epoch.load(Ordering::Acquire);
        let _ = self.local_proxy_disable_locked(epoch);
    }
}

fn managed_provider_from_state(core: &Core) -> Option<&'static Provider> {
    let inner = core.inner.lock();
    inner
        .store
        .state()
        .managed_provider
        .as_deref()
        .and_then(get_provider)
}

/// 供日志使用的时间显示。
pub fn pretty_time(iso: Option<&str>) -> String {
    human_time(iso)
}

#[cfg(test)]
pub(crate) fn automation_gap_resumes(tick_gap: Duration, wall_gap: Duration) -> bool {
    gap_indicates_resume(tick_gap, wall_gap)
}

#[cfg(test)]
pub(crate) fn automation_compute_runtime(
    live: &LiveSystem,
    state: &PersistentState,
    local: &LocalRuntimeInfo,
) -> Value {
    compute_runtime(live, state, local)
}

#[cfg(test)]
pub(crate) fn automation_describe_diff(prev: &LiveSystem, cur: &LiveSystem) -> String {
    describe_network_diff(prev, cur)
}

#[cfg(test)]
pub(crate) fn automation_append_new_adapters(snapshot: &mut Value, live: &LiveSystem) -> bool {
    append_new_adapters_to_snapshot(snapshot, live)
}

#[cfg(test)]
pub(crate) fn automation_adapters_need_apply(live: &LiveSystem, ipv6_ready: bool) -> bool {
    managed_adapters_need_local_apply(live, ipv6_ready)
}

#[cfg(test)]
mod network_monitor_tests {
    use super::*;

    fn physical(name: &str, role: &str, idx: i32, dns4: &[&str]) -> Adapter {
        Adapter {
            index: idx,
            name: name.into(),
            description: if role == "wifi" {
                "Intel Wi-Fi".into()
            } else {
                "Realtek GbE".into()
            },
            media: if role == "wifi" {
                "Native 802.11".into()
            } else {
                "802.3".into()
            },
            ipv4: dns4.iter().map(|s| s.to_string()).collect(),
            has_v4: true,
            ips: vec!["192.168.3.10".into()],
            gateway: "192.168.3.1".into(),
            kind: "physical".into(),
            role: role.into(),
            manageable: true,
            virtual_adapter: false,
            ..Default::default()
        }
    }

    fn tun(name: &str, idx: i32) -> Adapter {
        Adapter {
            index: idx,
            name: name.into(),
            description: "Mihomo Tunnel".into(),
            ipv4: vec!["198.18.0.2".into()],
            ipv6: vec!["198.18.0.2".into()],
            has_v4: true,
            has_v6: true,
            ips: vec!["198.18.0.2".into()],
            kind: "vpn".into(),
            role: "tun".into(),
            manageable: false,
            virtual_adapter: true,
            ..Default::default()
        }
    }

    #[test]
    fn describes_wifi_ethernet_switch_and_vpn_events() {
        let wifi = physical("WLAN", "wifi", 6, &["127.0.0.1"]);
        let eth = physical("以太网", "ethernet", 15, &["127.0.0.1"]);
        let mut prev = LiveSystem::empty();
        prev.adapters = vec![wifi];
        let mut cur = LiveSystem::empty();
        cur.adapters = vec![eth.clone()];
        let text = describe_network_diff(&prev, &cur);
        assert!(text.contains("Wi-Fi 与以太网切换"), "{}", text);
        assert!(text.contains("WLAN 已离线"), "{}", text);
        assert!(text.contains("新增以太网卡"), "{}", text);

        let mut cur_vpn = LiveSystem::empty();
        cur_vpn.adapters = vec![eth, tun("Mihomo", 20)];
        let text = describe_network_diff(&prev, &cur_vpn);
        assert!(
            text.contains("VPN/代理网卡 Mihomo 已连接或上线"),
            "{}",
            text
        );

        let prev_eth = cur_vpn.clone();
        let changed = eth_dns(&prev_eth);
        let text = describe_network_diff(&prev_eth, &changed);
        assert!(text.contains("DNS 地址发生变化"), "{}", text);
    }

    fn eth_dns(live: &LiveSystem) -> LiveSystem {
        let mut next = live.clone();
        if let Some(a) = next.adapters.iter_mut().find(|a| a.name == "以太网") {
            a.ipv4 = vec!["8.8.8.8".into()];
        }
        next
    }

    #[test]
    fn virtual_adapters_are_ignored_for_sync_but_warned() {
        let mut live = LiveSystem::empty();
        live.adapters = vec![
            physical("WLAN", "wifi", 6, &["127.0.0.1"]),
            tun("Mihomo", 20),
        ];
        let mut info = LocalRuntimeInfo {
            running: true,
            simulated: false,
            upstream_id: Some("alidns".into()),
            mode: Some("single".into()),
            domestic_upstream_id: None,
            unknown_policy: None,
            error: None,
            ipv6: Ipv6ListenStatus {
                ready: true,
                udp: true,
                tcp: true,
                errors: vec![],
            },
        };
        let state = PersistentState::default();
        let runtime = compute_runtime(&live, &state, &info);
        assert_eq!(runtime["v6_expected"], Value::Bool(false));
        assert_eq!(runtime["v6_synced"], Value::Bool(false));
        let warnings = runtime["warnings"].as_array().unwrap();
        assert!(warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("Mihomo")));
        assert!(warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("未受管理")));

        // 只有受管理的 WLAN 参与“是否需要重新同步 DNS”的判断。
        assert!(!managed_adapters_need_local_apply(&live, true));
        live.adapters[0].ipv4 = vec!["8.8.8.8".into()];
        assert!(managed_adapters_need_local_apply(&live, true));

        // 快照只包含可管理的物理网卡。
        let snap = build_snapshot(&live);
        let arr = snap["adapters"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["name"], "WLAN");

        // 新出现的物理网卡写入快照，虚拟/VPN 网卡不写入。
        let mut snap2 = snap.clone();
        let mut next_live = live.clone();
        next_live
            .adapters
            .push(physical("以太网", "ethernet", 15, &["192.168.1.1"]));
        assert!(append_new_adapters_to_snapshot(&mut snap2, &next_live));
        let names: Vec<String> = snap2["adapters"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["name"].as_str().map(|s| s.to_string()))
            .collect();
        assert_eq!(names, vec!["WLAN".to_string(), "以太网".to_string()]);

        // 即使本地 IPv6 监听未就绪，也不应因虚拟网卡 DNS 反复触发重应用逻辑。
        info.ipv6.ready = true;
        let mut v6live = LiveSystem::empty();
        let mut wifi_v6 = physical("WLAN", "wifi", 6, &["127.0.0.1"]);
        wifi_v6.has_v6 = true;
        wifi_v6.ipv6 = vec!["::1".into()];
        v6live.adapters = vec![wifi_v6, tun("Mihomo", 20)];
        let rt = compute_runtime(&v6live, &state, &info);
        assert_eq!(rt["v6_expected"], Value::Bool(true));
        assert_eq!(rt["v6_synced"], Value::Bool(true));
    }

    fn default_local_info() -> LocalRuntimeInfo {
        LocalRuntimeInfo {
            running: true,
            simulated: false,
            upstream_id: Some("cloudflare".into()),
            mode: Some("single".into()),
            domestic_upstream_id: None,
            unknown_policy: None,
            error: None,
            ipv6: Ipv6ListenStatus {
                ready: true,
                udp: true,
                tcp: true,
                errors: vec![],
            },
        }
    }

    fn native_doh_live(
        provider: &'static Provider,
        allow_fallback: bool,
        mode: &str,
    ) -> LiveSystem {
        let mut live = LiveSystem::empty();
        live.adapters = vec![physical("WLAN", "wifi", 6, &["1.1.1.1"])];
        live.doh_entries = provider
            .all_servers()
            .into_iter()
            .map(|s| DohEntry {
                server: s.to_string(),
                template: provider.doh_url.to_string(),
                allow_fallback,
                auto_upgrade: true,
            })
            .collect();
        live.doh_mode = mode.to_string();
        live.smhnr = SmhnrState {
            exists: true,
            value: 1,
        };
        live
    }

    fn native_local_info() -> LocalRuntimeInfo {
        LocalRuntimeInfo {
            running: false,
            simulated: false,
            upstream_id: None,
            mode: None,
            domestic_upstream_id: None,
            unknown_policy: None,
            error: None,
            ipv6: Ipv6ListenStatus::default(),
        }
    }

    #[test]
    fn native_doh_allow_fallback_is_protection_failed_not_protected() {
        let provider = get_provider("cloudflare").unwrap();
        let live = native_doh_live(provider, true, "auto");
        let rt = compute_runtime(&live, &PersistentState::default(), &native_local_info());
        assert_eq!(rt["doh_ok"], Value::Bool(true));
        assert_eq!(rt["fallback_disabled"], Value::Bool(false));
        assert_eq!(
            rt["encrypted"],
            Value::Bool(false),
            "允许回退 UDP 时不能算加密已生效"
        );
        assert_eq!(rt["leak_protected"], Value::Bool(false));
        assert_eq!(rt["protection_failed"], Value::Bool(true));
        assert_eq!(rt["protection_status"], Value::String("failed".into()));

        // 关闭回退 + 强制模式 + 多网卡防漏齐全时才算真正保护成功。
        let good = native_doh_live(provider, false, "auto");
        let rt_good = compute_runtime(&good, &PersistentState::default(), &native_local_info());
        assert_eq!(rt_good["encrypted"], Value::Bool(true));
        assert_eq!(rt_good["fallback_disabled"], Value::Bool(true));
        assert_eq!(rt_good["leak_protected"], Value::Bool(true));
        assert_eq!(
            rt_good["protection_status"],
            Value::String("protected".into())
        );
    }

    #[test]
    fn local_service_exit_keeps_local_mode_and_reports_protection_failed() {
        let mut live = LiveSystem::empty();
        live.adapters = vec![physical("WLAN", "wifi", 6, &["127.0.0.1"])];
        live.smhnr = SmhnrState {
            exists: true,
            value: 1,
        };
        let mut state = PersistentState::default();
        state.managed = true;
        state.local_proxy = Some(json!({
            "enabled": true,
            "mode": "split",
            "provider_id": "cloudflare",
            "domestic_provider_id": "alidns",
            "unknown_policy": "privacy"
        }));
        let info = LocalRuntimeInfo {
            running: false,
            simulated: false,
            upstream_id: None,
            mode: Some("split".into()),
            domestic_upstream_id: Some("alidns".into()),
            unknown_policy: Some("privacy".into()),
            error: Some("本地 DNS 转发服务异常退出：监听线程已停止".into()),
            ipv6: Ipv6ListenStatus::default(),
        };
        let rt = compute_runtime(&live, &state, &info);
        assert_eq!(
            rt["mode"],
            Value::String("local".into()),
            "服务异常退出后仍必须显示为本地转发模式"
        );
        assert_eq!(rt["active_provider"], Value::String("cloudflare".into()));
        assert_eq!(rt["encrypted"], Value::Bool(false));
        assert_eq!(rt["leak_protected"], Value::Bool(false));
        assert_eq!(rt["protection_failed"], Value::Bool(true));
        assert_eq!(rt["protection_status"], Value::String("failed".into()));
        let warnings = rt["warnings"].as_array().unwrap();
        assert!(warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("保护失效")));
        assert!(warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("不会被改回明文 DNS")));
    }

    #[test]
    fn live_uplink_detection_ignores_tun_and_link_local_only() {
        let mut live = LiveSystem::empty();
        live.adapters = vec![tun("Mihomo", 20)];
        assert!(!live_has_manageable_uplink(&live));

        let mut wifi = physical("WLAN", "wifi", 6, &["192.168.43.1"]);
        wifi.gateway = "0.0.0.0".into();
        live.adapters = vec![wifi.clone()];
        assert!(!live_has_manageable_uplink(&live));

        wifi.gateway = "192.168.43.1".into();
        wifi.ips = vec!["169.254.1.2".into()];
        live.adapters = vec![wifi.clone()];
        assert!(!live_has_manageable_uplink(&live));

        wifi.ips = vec!["192.168.43.100".into()];
        live.adapters = vec![wifi];
        assert!(live_has_manageable_uplink(&live));
        assert!(!managed_adapters_point_local(&live));
        live.adapters[0].ipv4 = vec!["127.0.0.1".into()];
        assert!(managed_adapters_point_local(&live));
    }

    #[test]
    fn captive_fallback_is_waiting_state_not_protection_failure() {
        // 酒店 Wi-Fi 下网卡 DNS 已交回 DHCP 自动获取（例如 192.168.43.1），本地服务按设计停止。
        let mut live = LiveSystem::empty();
        live.adapters = vec![physical("WLAN", "wifi", 6, &["192.168.43.1"])];
        live.smhnr = SmhnrState {
            exists: true,
            value: 1,
        };
        let mut state = PersistentState::default();
        state.managed = true;
        state.captive_fallback = true;
        state.captive_fallback_since = Some("2026-12-21T10:00:00+08:00".into());
        state.captive_fallback_reason = Some("detected portal".into());
        state.local_proxy = Some(json!({
            "enabled": true,
            "mode": "split",
            "provider_id": "cloudflare",
            "domestic_provider_id": "alidns",
            "unknown_policy": "foreign"
        }));
        let info = LocalRuntimeInfo {
            running: false,
            simulated: false,
            upstream_id: None,
            mode: Some("split".into()),
            domestic_upstream_id: Some("alidns".into()),
            unknown_policy: Some("foreign".into()),
            error: None,
            ipv6: Ipv6ListenStatus::default(),
        };
        let rt = compute_runtime(&live, &state, &info);
        assert_eq!(rt["mode"], Value::String("local".into()));
        assert_eq!(rt["protection_configured"], Value::Bool(true));
        assert_eq!(rt["captive_fallback"], Value::Bool(true));
        assert_eq!(rt["protection_failed"], Value::Bool(false));
        assert_eq!(rt["protection_status"], Value::String("captive".into()));
        assert_eq!(rt["leak_protected"], Value::Bool(false));
        let warnings = rt["warnings"].as_array().unwrap();
        assert!(warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("已临时把网卡 DNS 改回自动获取")));
        assert!(!warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("保护失效")));
    }

    #[test]
    fn proxy_wait_is_waiting_state_not_protection_failure() {
        // 开机时网络正常，但 Clash Verge 等本地代理尚未启动：网卡 DNS 保持 DHCP，
        // 界面必须显示“等待代理就绪”，不能显示保护失效或未开启。
        let mut live = LiveSystem::empty();
        let mut wifi = physical("WLAN", "wifi", 6, &["192.168.43.1"]);
        wifi.gateway = "192.168.43.254".into();
        wifi.ips = vec!["192.168.43.100".into()];
        live.adapters = vec![wifi];
        live.smhnr = SmhnrState {
            exists: true,
            value: 1,
        };
        let mut state = PersistentState::default();
        state.managed = true;
        state.captive_fallback = true;
        state.captive_fallback_kind = Some("proxy".into());
        state.captive_fallback_since = Some("2026-12-22T16:30:45+08:00".into());
        state.captive_fallback_reason = Some("本地代理 127.0.0.1:7890 尚未就绪".into());
        state.local_proxy = Some(json!({
            "enabled": true,
            "mode": "split",
            "provider_id": "google",
            "domestic_provider_id": "adguardprivate",
            "unknown_policy": "foreign"
        }));
        let info = LocalRuntimeInfo {
            running: false,
            simulated: false,
            upstream_id: None,
            mode: Some("split".into()),
            domestic_upstream_id: Some("adguardprivate".into()),
            unknown_policy: Some("foreign".into()),
            error: None,
            ipv6: Ipv6ListenStatus::default(),
        };
        let rt = compute_runtime(&live, &state, &info);
        assert_eq!(rt["mode"], Value::String("local".into()));
        assert_eq!(rt["protection_configured"], Value::Bool(true));
        assert_eq!(rt["captive_fallback"], Value::Bool(true));
        assert_eq!(rt["captive_fallback_kind"], Value::String("proxy".into()));
        assert_eq!(rt["protection_failed"], Value::Bool(false));
        assert_eq!(rt["protection_status"], Value::String("captive".into()));
        assert_eq!(rt["leak_protected"], Value::Bool(false));
        let warnings = rt["warnings"].as_array().unwrap();
        assert!(warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("本地代理还没准备好")));
        assert!(!warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("保护失效")));
    }

    #[test]
    fn local_runtime_without_v6_listener_is_not_counted_as_v6_safe() {
        let provider = get_provider("cloudflare").unwrap();
        let mut live = LiveSystem::empty();
        let mut wifi = physical("WLAN", "wifi", 6, &["127.0.0.1"]);
        wifi.has_v6 = true;
        wifi.ipv6 = vec!["::1".into()];
        live.adapters = vec![wifi];
        live.smhnr = SmhnrState {
            exists: true,
            value: 1,
        };
        let state = PersistentState::default();
        let mut info = default_local_info();
        info.ipv6 = Ipv6ListenStatus {
            ready: false,
            udp: false,
            tcp: false,
            errors: vec!["IPv6 UDP 53 监听启动失败".into()],
        };
        let rt = compute_runtime(&live, &state, &info);
        assert_eq!(rt["v6_expected"], Value::Bool(true));
        assert_eq!(rt["v6_synced"], Value::Bool(false));
        assert_eq!(rt["leak_protected"], Value::Bool(false));
        assert_eq!(rt["protection_failed"], Value::Bool(true));
        let _ = provider;
    }

    #[test]
    fn emergency_reset_preempts_op_lock_and_cancels_old_operation() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dnsshield_emergency_test_{}_{}",
            std::process::id(),
            stamp
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("test.log").to_string_lossy().to_string();
        let core = Core::new(dir.clone(), log_file, true);

        // 模拟一个长操作正占着 op_lock（例如测速/诊断/应用配置卡在网络请求上）
        let ticket = core.begin_op().expect("普通操作应拿到 op_lock");
        let old_epoch = ticket.epoch;

        // 紧急恢复不排队等 op_lock，直接抢占并完成改回自动
        let start = Instant::now();
        let res = core.reset_auto();
        assert_eq!(res["ok"], Value::Bool(true), "reset_auto: {res}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "紧急恢复不应等待被卡住的普通操作"
        );
        assert!(
            core.superseded(old_epoch),
            "旧操作必须被标记为过期，之后不得再覆盖自动 DNS"
        );
        assert!(
            core.write_guard(old_epoch).is_none(),
            "旧操作已不能拿到系统写锁"
        );

        // 旧操作释放后，新操作可以正常重新启用
        drop(ticket);
        let applied = core.apply_provider("alidns");
        assert_eq!(applied["ok"], Value::Bool(true), "apply: {applied}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
