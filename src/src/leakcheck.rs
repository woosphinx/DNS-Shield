//! DNS 泄露检测：拆成两个彼此独立的维度。
//!
//! A. 本机配置检测：活动网卡 IPv4 DNS（系统启用 IPv6 时同时检查 IPv6 DNS）、
//!    Windows 原生 DoH、AllowFallbackToUdp、DNS Shield 本地 DNS 服务监听状态、
//!    未受管理的网卡、未受保护的 DNS 配置。未启用 IPv6 时不涉及 IPv6 检查。
//! B. DNS 出口检测：DNS 上游服务商、实际递归解析器 IP、解析器网络/地区、是否符合预期、
//!    DNS 出口地区是否与代理/当前出口地区不一致。
//!
//! 重要区分：回显服务观察到的是“递归解析器来源 IP”，不是浏览器访问网站时的公网出口 IP。
//! 普通用户无法搭建自有权威 DNS 测试服务，因此不再要求配置或展示该检测项。
#![allow(dead_code)]

use crate::probe;
use crate::providers::{all_providers, egress_v4_cidrs, normalize_doh_url, Provider};
use crate::proxy::{self, ProxyRoute};
use crate::rules::{self, Route};
use crate::system_backend::LiveSystem;
use crate::util::{now_iso, random_hex, round1};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const ONLINE_ECHO_NAME: &str = "whoami.akamai.net";
pub const AUTHORITATIVE_DOMAIN_ENV: &str = "DNSSHIELD_AUTHORITATIVE_DOMAIN";
pub const AUTHORITATIVE_API_ENV: &str = "DNSSHIELD_AUTHORITATIVE_API";

const STATUS_SAFE: &str = "safe";
const STATUS_WARN: &str = "warn";
const STATUS_FAIL: &str = "fail";
const STATUS_UNKNOWN: &str = "unknown";

fn status_label(status: &str) -> &'static str {
    match status {
        STATUS_SAFE => "安全",
        STATUS_WARN => "警告",
        STATUS_FAIL => "失败",
        STATUS_UNKNOWN => "未知",
        _ => "未知",
    }
}

fn item(text: impl Into<String>, status: &str) -> Value {
    json!({ "text": text.into(), "status": status })
}

fn dedupe(values: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in values {
        let t = v.trim().to_string();
        if !t.is_empty() && seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

fn check(
    check_id: &str,
    title: &str,
    status: &str,
    summary: &str,
    advice: &str,
    items: Vec<Value>,
    detail: Option<Value>,
) -> Value {
    let mut obj = json!({
        "id": check_id,
        "title": title,
        "status": status,
        "status_label": status_label(status),
        "summary": summary,
        "advice": advice,
        "items": items,
    });
    if let Some(d) = detail {
        obj["detail"] = d;
    }
    obj
}

fn count_statuses(checks: &[Value]) -> (usize, usize, usize, usize) {
    let (mut safe, mut warn, mut fail, mut unknown) = (0usize, 0usize, 0usize, 0usize);
    for c in checks {
        match c.get("status").and_then(|v| v.as_str()).unwrap_or("") {
            STATUS_SAFE => safe += 1,
            STATUS_WARN => warn += 1,
            STATUS_FAIL => fail += 1,
            STATUS_UNKNOWN => unknown += 1,
            _ => unknown += 1,
        }
    }
    (safe, warn, fail, unknown)
}

fn status_from_counts(safe: usize, warn: usize, fail: usize, unknown: usize) -> &'static str {
    if fail > 0 {
        STATUS_FAIL
    } else if warn > 0 {
        STATUS_WARN
    } else if unknown > 0 || safe == 0 {
        STATUS_UNKNOWN
    } else {
        STATUS_SAFE
    }
}

fn dimension(id: &str, title: &str, description: &str, checks: Vec<Value>) -> Value {
    let (safe, warn, fail, unknown) = count_statuses(&checks);
    let status = status_from_counts(safe, warn, fail, unknown);
    let summary = checks
        .iter()
        .find(|c| c.get("status").and_then(|v| v.as_str()) == Some(status))
        .map(|c| {
            let t = c.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let s = c.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            format!("{}：{}", t, s)
        })
        .unwrap_or_else(|| "没有可执行的检查项。".to_string());
    json!({
        "id": id,
        "title": title,
        "description": description,
        "status": status,
        "status_label": status_label(status),
        "summary": summary,
        "safe_count": safe,
        "warn_count": warn,
        "fail_count": fail,
        "unknown_count": unknown,
        "counts": { "safe": safe, "warn": warn, "fail": fail, "unknown": unknown },
        "checks": checks,
    })
}

fn fmt_servers(values: &[String]) -> String {
    let items = dedupe(values);
    if items.is_empty() {
        "未设置".into()
    } else {
        items.join(" / ")
    }
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn runtime_str<'a>(runtime: &'a Value, key: &str) -> &'a str {
    runtime.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn runtime_bool(runtime: &Value, key: &str) -> bool {
    runtime.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

/// 当前系统是否真的启用了 IPv6。
/// 没有启用 IPv6 时，泄露检测不生成任何 IPv6 检查项，避免给普通用户制造焦虑；
/// 也不要求用户为了通过检测而强制启用 IPv6。
fn runtime_uses_ipv6(runtime: &Value) -> bool {
    if runtime_bool(runtime, "v6_expected") || runtime_bool(runtime, "v6_available") {
        return true;
    }
    let has_v6_dns = runtime
        .get("active_dns_v6")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .any(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))
        })
        .unwrap_or(false);
    if has_v6_dns {
        return true;
    }
    runtime
        .get("adapters")
        .and_then(|v| v.as_array())
        .map(|adapters| {
            adapters.iter().any(|a| {
                a.get("has_v6").and_then(|v| v.as_bool()).unwrap_or(false)
                    || a.get("has_v6_ip")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    || a.get("has_v6_route")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    || !str_list(a.get("ipv6")).is_empty()
            })
        })
        .unwrap_or(false)
}

fn adapter_manageable(a: &Value) -> bool {
    a.get("manageable")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

fn adapter_role_label(a: &Value) -> String {
    let kind = a.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let role = a.get("role").and_then(|v| v.as_str()).unwrap_or("");
    match (kind, role) {
        ("physical", "wifi") => "Wi-Fi".into(),
        ("physical", "ethernet") => "以太网".into(),
        ("vpn", "tun") => "代理 TUN".into(),
        ("vpn", _) => "VPN".into(),
        ("virtual", "hyperv") => "Hyper-V".into(),
        ("virtual", "wsl") => "WSL".into(),
        ("virtual", "vm") => "虚拟机".into(),
        ("virtual", "bluetooth") => "蓝牙".into(),
        ("virtual", _) => "虚拟网卡".into(),
        ("system", _) => "系统网卡".into(),
        _ => "未受管理网卡".into(),
    }
}

/// 检测上下文（由 core 在持有状态锁时组装后传入）。
pub struct LeakContext<'a> {
    pub runtime: &'a Value,
    pub live: &'a LiveSystem,
    pub active: Option<&'static Provider>,
    pub managed_provider: Option<&'static Provider>,
    pub upstream_local: Option<&'static Provider>,
    pub domestic_local: Option<&'static Provider>,
    pub local_running: bool,
    pub local_split: bool,
    pub unknown_policy: String,
    pub managed: bool,
    pub simulated: bool,
    pub live_error: Option<String>,
    pub route: ProxyRoute,
    pub online: bool,
}

pub fn run(ctx: &LeakContext) -> Value {
    let runtime = ctx.runtime;
    let mode = runtime_str(runtime, "mode");
    let is_local = mode == "local";

    let local_checks = build_local_checks(ctx, is_local);
    let local_dim = dimension(
        "local",
        "本机配置检测",
        "检查活动网卡 IPv4 DNS（系统启用 IPv6 时同时检查 IPv6 DNS）、Windows 原生 DoH、AllowFallbackToUdp、本地 DNS 服务监听、未受管理的网卡和未受保护的 DNS 配置。未启用 IPv6 时不涉及 IPv6 检查。",
        local_checks,
    );

    let (egress_checks, dns_egress) = build_egress_checks(ctx, is_local);
    let egress_dim = dimension(
        "egress",
        "DNS 出口检测",
        "分别展示 DNS 上游服务商、实际递归解析器 IP、解析器网络/地区、是否符合预期，以及 DNS 出口与代理/当前出口地区是否一致。递归解析器 IP 不是浏览器访问网站时的公网出口 IP。",
        egress_checks,
    );

    let all_checks: Vec<Value> = [&local_dim, &egress_dim]
        .iter()
        .flat_map(|d| {
            d.get("checks")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
        })
        .collect();
    let (safe, warn, fail, unknown) = count_statuses(&all_checks);
    let dimensions = vec![local_dim.clone(), egress_dim.clone()];

    let active_for_probes: Option<&'static Provider> = if is_local {
        ctx.upstream_local.or(ctx.active)
    } else {
        ctx.active
    };

    let (verdict, title, summary) = if fail > 0 {
        let t = format!("检测到 {} 项失败，可能正在发生 DNS 泄露", fail);
        let extra = if warn > 0 {
            format!("另有 {} 项警告，具体看下面的列表。", warn)
        } else {
            String::new()
        };
        ("leaking", t, extra)
    } else if warn > 0 {
        let t = format!("检测到 {} 项警告", warn);
        let extra = if unknown > 0 {
            format!("另外还有 {} 项未知，无法确认的部分不代表安全。", unknown)
        } else {
            format!("下面列出了这 {} 项问题，处理完再检测一次会更放心。", warn)
        };
        ("attention", t, extra)
    } else if unknown > 0 {
        let names: Vec<String> = all_checks
            .iter()
            .filter(|c| c.get("status").and_then(|v| v.as_str()) == Some(STATUS_UNKNOWN))
            .filter_map(|c| {
                c.get("title")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .take(4)
            .collect();
        (
            "unknown",
            "部分检测无法验证，不能判定为安全".to_string(),
            format!(
                "有 {} 项无法完成验证：{}。未完成验证不等于安全，请查看下面各项说明。",
                unknown,
                names.join("、")
            ),
        )
    } else {
        let name = active_for_probes.map(|p| p.name.to_string());
        let summary = match name {
            Some(n) if !is_local => format!(
                "现在查询由 {} 加密转发，本机配置和 DNS 出口都检查过了，没有发现 DNS 走明文或者被绕开的情况。",
                n
            ),
            Some(n) if is_local => format!(
                "现在查询由本地 DNS 转发交给 {} 加密转发，本机配置和 DNS 出口都检查过了，没有发现 DNS 走明文或者被绕开的情况。",
                n
            ),
            _ => "没有发现 DNS 请求走明文或者被绕开。".into(),
        };
        ("protected", "没发现 DNS 泄露".to_string(), summary)
    };

    json!({
        "checked_at": now_iso(),
        "verdict": verdict,
        "title": title,
        "summary": summary,
        "counts": {
            "safe": safe, "warn": warn, "fail": fail, "unknown": unknown,
            "pass": safe, "skip": unknown,
        },
        "safe_count": safe,
        "warn_count": warn,
        "fail_count": fail,
        "unknown_count": unknown,
        "pass_count": safe,
        "skip_count": unknown,
        "checks": all_checks,
        "dimensions": dimensions,
        "local_config": local_dim,
        "dns_egress": dns_egress,
        "provider_id": active_for_probes.map(|p| p.id.to_string()),
        "provider_name": active_for_probes.map(|p| p.name.to_string()),
        "simulated": ctx.simulated,
        "online": ctx.online && !ctx.simulated,
        "live_error": ctx.live_error,
    })
}

// ============================================================ A. 本机配置检测

fn allowed_dns(
    runtime: &Value,
    is_local: bool,
    active: Option<&'static Provider>,
) -> (Vec<String>, Vec<String>, String) {
    if is_local {
        // 只有本地 IPv6 UDP/TCP 53 都监听成功，::1 才是有效的 IPv6 DNS 目标；
        // 监听失败时不允许把系统 IPv6 DNS 视为已正确同步到 ::1。
        let v6_ready = runtime_bool(runtime, "v6_listen_ready");
        let allowed6 = if v6_ready {
            vec!["::1".into()]
        } else {
            Vec::new()
        };
        (vec!["127.0.0.1".into()], allowed6, "本地 DNS 转发".into())
    } else if let Some(p) = active {
        (
            p.servers_v4.iter().map(|s| s.to_string()).collect(),
            p.servers_v6.iter().map(|s| s.to_string()).collect(),
            p.name.to_string(),
        )
    } else {
        (
            Vec::new(),
            Vec::new(),
            "当前选定的 DNS 服务商（尚未选择）".into(),
        )
    }
}

fn build_local_checks(ctx: &LeakContext, is_local: bool) -> Vec<Value> {
    let runtime = ctx.runtime;
    let mut checks: Vec<Value> = Vec::new();

    if let Some(err) = &ctx.live_error {
        checks.push(check(
            "system_read",
            "读取系统网络状态",
            STATUS_FAIL,
            &format!("读取系统网络配置失败：{}", err),
            "点右上角刷新，或者重开一下程序。还不行的话，看看系统的 PowerShell 能不能正常用。",
            vec![],
            None,
        ));
    }

    checks.push(check_encrypted(
        runtime,
        ctx.active,
        ctx.upstream_local,
        is_local,
    ));
    let v6_enabled = runtime_uses_ipv6(runtime);
    checks.push(check_adapters_family(runtime, ctx.active, is_local, false));
    if v6_enabled {
        checks.push(check_adapters_family(runtime, ctx.active, is_local, true));
    }
    checks.push(check_doh_config(ctx.live, ctx.active, runtime, is_local));
    checks.push(check_allow_fallback(ctx.live, runtime, is_local));
    checks.push(check_local_listener(
        runtime,
        is_local,
        ctx.local_running,
        ctx.simulated,
    ));
    checks.push(check_strict_mode(runtime, is_local));
    checks.push(check_smhnr(runtime));
    if v6_enabled {
        checks.push(check_ipv6_bypass(runtime, ctx, is_local));
    }
    checks.push(check_unmanaged_adapters(
        runtime,
        ctx.active,
        is_local,
        ctx.managed,
        runtime_bool(runtime, "encrypted"),
    ));
    checks.push(check_unprotected_dns(
        ctx,
        is_local,
        runtime_bool(runtime, "encrypted"),
    ));
    if is_local && ctx.route.is_transparent() {
        checks.push(check_proxy_egress(runtime, ctx.simulated));
    }
    checks
}

fn check_encrypted(
    runtime: &Value,
    active: Option<&'static Provider>,
    upstream_local: Option<&'static Provider>,
    is_local: bool,
) -> Value {
    let advice_enable =
        "到「DNS 设置」里选一个服务商，点「启用」。如果电脑还没联网，先连上网再试。";
    if is_local {
        let running = runtime_bool(runtime, "encrypted");
        if !running {
            return check(
                "encrypted",
                "加密 DNS 有没有生效",
                STATUS_FAIL,
                "本地 DNS 转发没有在运行，现在系统发出去的域名查询没法加密。",
                "到「代理与诊断」重新开启本地 DNS 转发，或者改回系统自动 DNS。",
                vec![item("本地 DNS 转发服务未运行或未通过自检", "bad")],
                None,
            );
        }
        return match upstream_local.or(active) {
            Some(p) => check(
                "encrypted",
                "加密 DNS 有没有生效",
                STATUS_SAFE,
                &format!(
                    "本地 DNS 转发正在运行，系统把查询发给本机，再由程序通过 {} 加密转发出去。",
                    p.name
                ),
                "",
                vec![
                    item(
                        format!(
                            "系统 DNS：{}",
                            fmt_servers(&str_list(runtime.get("active_dns_v4")))
                        ),
                        "ok",
                    ),
                    item(format!("加密上游：{}", p.name), "ok"),
                ],
                None,
            ),
            None => check(
                "encrypted",
                "加密 DNS 有没有生效",
                STATUS_FAIL,
                "本地 DNS 转发还没有选上游服务商。",
                "到「代理与诊断」重新开启本地 DNS 转发，并选一个上游。",
                vec![],
                None,
            ),
        };
    }
    let dns_now = fmt_servers(&str_list(runtime.get("active_dns_v4")));
    let encrypted = runtime_bool(runtime, "encrypted");
    let Some(p) = active else {
        let summary = if dns_now != "未设置" {
            format!("现在系统用的 DNS 是 {}，走的是明文。加密 DNS 没开，你查的域名别人能看见，也可能被改。", dns_now)
        } else {
            "没有检测到系统在用加密 DNS，域名查询是明文发出去的，别人可能看到或者改掉结果。".into()
        };
        return check(
            "encrypted",
            "加密 DNS 有没有生效",
            STATUS_FAIL,
            &summary,
            advice_enable,
            vec![],
            None,
        );
    };
    if !encrypted {
        return check(
            "encrypted",
            "加密 DNS 有没有生效",
            STATUS_FAIL,
            &format!("系统 DNS 已经指到 {} 了，但加密设置没生效，查询还是可能走明文。", p.name),
            "回「DNS 设置」再点一次「重新应用」。还不行的话，确认系统是 Windows 11（Build 22000 及以上，也就是 21H2 起的所有版本）。",
            vec![item(format!("当前 DNS：{}", dns_now), "bad")],
            None,
        );
    }
    let mode = runtime_str(runtime, "doh_mode");
    let mode_text = if mode == "auto" {
        "强制加密（连不上时不会退回明文）"
    } else {
        "普通加密（连不上时可能退回明文）"
    };
    check(
        "encrypted",
        "加密 DNS 有没有生效",
        STATUS_SAFE,
        &format!("已经通过 {} 加密查询，目前是{}。", p.name, mode_text),
        "",
        vec![item(format!("{}", p.doh_display()), "ok")],
        None,
    )
}

fn check_adapters_family(
    runtime: &Value,
    active: Option<&'static Provider>,
    is_local: bool,
    v6: bool,
) -> Value {
    let family = if v6 { "IPv6" } else { "IPv4" };
    let check_id = if v6 { "adapters_v6" } else { "adapters_v4" };
    let title = format!("所有活动网卡的 {} DNS", family);
    let adapters = runtime
        .get("adapters")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if adapters.is_empty() {
        return check(
            check_id,
            &title,
            STATUS_UNKNOWN,
            &format!("没有读取到正在联网的网卡，无法核对 {} DNS 配置。", family),
            "确认网络已经连上，然后点右上角刷新再检测一次。",
            vec![],
            Some(json!({ "family": family, "checked": 0 })),
        );
    }
    let (allowed4, allowed6, label) = allowed_dns(runtime, is_local, active);
    let allowed = if v6 { &allowed6 } else { &allowed4 };
    let mut items: Vec<Value> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    let mut inspected = 0usize;
    let mut v6_listener_failed = false;
    if v6 && is_local && !runtime_bool(runtime, "v6_listen_ready") {
        v6_listener_failed = true;
    }
    for a in &adapters {
        // 虚拟/VPN 等未受管理网卡由 unmanaged_adapters / unprotected_dns 单独给出警告，
        // 这里只核对会被 DNS Shield 自动管理的物理 Wi-Fi / 以太网。
        if !adapter_manageable(a) {
            continue;
        }
        let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("未知网卡");
        let has = a
            .get(if v6 { "has_v6" } else { "has_v4" })
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !has {
            continue;
        }
        inspected += 1;
        let dns = str_list(a.get(if v6 { "ipv6" } else { "ipv4" }));
        if dns.is_empty() {
            let msg = format!("{} · {}：未设置（可能由 DHCP 自动下发）", name, family);
            items.push(item(msg.clone(), "bad"));
            problems.push(format!(
                "网卡 {} 未设置 {} DNS（可能由 DHCP 自动下发）",
                name, family
            ));
            continue;
        }
        let bad: Vec<String> = dedupe(&dns)
            .into_iter()
            .filter(|ip| !allowed.contains(ip))
            .collect();
        let text = format!("{} · {} → {}", name, family, fmt_servers(&dns));
        if !bad.is_empty() {
            items.push(item(
                format!("{}（不符合预期：{}）", text, bad.join(" / ")),
                "bad",
            ));
            problems.push(format!(
                "网卡 {} 的 {} DNS 包含非 {} 服务器：{}",
                name,
                family,
                label,
                bad.join(" / ")
            ));
        } else {
            items.push(item(text, "ok"));
        }
    }
    if inspected == 0 {
        let unmanaged_family: Vec<String> = adapters
            .iter()
            .filter(|a| {
                !adapter_manageable(a)
                    && a.get(if v6 { "has_v6" } else { "has_v4" })
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
            })
            .map(|a| {
                format!(
                    "{}（{}）",
                    a.get("name").and_then(|v| v.as_str()).unwrap_or("未知网卡"),
                    adapter_role_label(a)
                )
            })
            .collect();
        if !unmanaged_family.is_empty() {
            let summary = if v6 {
                format!(
                    "当前启用 IPv6 的活动网卡只有未受管理的虚拟/VPN 网卡（{}）。DNS Shield 不会修改它们的 DNS，无法确认 IPv6 查询是否绕过保护，因此不能判定 IPv6 DNS 安全。",
                    unmanaged_family.join("、")
                )
            } else {
                format!(
                    "当前联网的活动网卡只有未受管理的虚拟/VPN 网卡（{}）。DNS Shield 不会修改它们的 DNS，无法确认 IPv4 DNS 是否受保护。",
                    unmanaged_family.join("、")
                )
            };
            return check(
                check_id,
                &title,
                STATUS_WARN,
                &summary,
                "请到 VPN / 代理 / 虚拟网络自己的设置里确认 DNS 不会绕过加密保护；DNS Shield 不会自动修改这些网卡的 DNS。",
                vec![item(format!("未受管理的活动网卡：{}", unmanaged_family.join("、")), "info")],
                Some(json!({
                    "family": family,
                    "checked": 0,
                    "unmanaged": unmanaged_family,
                    "note": "仅存在未受管理的虚拟/VPN 网卡，未将其判定为安全",
                })),
            );
        }
        if v6 {
            // 没有检测到 IPv6 地址/DNS/默认路由时，不涉及 IPv6 检查；
            // 不强制用户启用 IPv6，也不把“未启用 IPv6”当成风险。
            return check(
                check_id,
                &title,
                STATUS_SAFE,
                "当前活动网卡没有启用 IPv6，不涉及 IPv6 DNS 检查。",
                "",
                vec![item("IPv6 未启用：不涉及该检查", "info")],
                Some(json!({
                    "family": family,
                    "checked": 0,
                    "applicable": false,
                    "ipv6_enabled": false,
                    "note": "系统未启用 IPv6，不涉及 IPv6 DNS 检查",
                })),
            );
        }
        return check(
            check_id,
            &title,
            STATUS_SAFE,
            &format!(
                "活动网卡没有启用 {}，不存在从 {} DNS 绕出去的问题。",
                family, family
            ),
            "",
            vec![],
            Some(json!({ "family": family, "checked": 0, "note": "活动网卡未使用该协议" })),
        );
    }
    if v6_listener_failed {
        let err = runtime_str(runtime, "v6_listen_error");
        let summary = if err.trim().is_empty() {
            "IPv6 本地 DNS 的 UDP/TCP 53 监听没有全部成功，不能把系统 IPv6 DNS 配置为 ::1，IPv6 查询可能绕过加密。".to_string()
        } else {
            format!(
                "IPv6 本地 DNS 的 UDP/TCP 53 监听没有全部成功（{}），不能把系统 IPv6 DNS 配置为 ::1，IPv6 查询可能绕过加密。",
                err.trim()
            )
        };
        let mut detail_items = items;
        for a in adapters {
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("未知网卡");
            let has = a.get("has_v6").and_then(|v| v.as_bool()).unwrap_or(false);
            if has && adapter_manageable(&a) {
                let dns = str_list(a.get("ipv6"));
                detail_items.push(item(
                    format!("{} · IPv6 DNS → {}", name, fmt_servers(&dns)),
                    if dns == vec!["::1".to_string()] {
                        "bad"
                    } else {
                        "info"
                    },
                ));
            }
        }
        return check(
            check_id,
            &title,
            STATUS_FAIL,
            &summary,
            "先确认系统没有禁用 IPv6 或占用 [::1]:53；如果确实不用 IPv6，可在系统里关闭 IPv6，但不要在不支持 IPv6 本地监听时保留 ::1 作为 DNS。",
            detail_items,
            Some(json!({
                "family": family,
                "checked": inspected,
                "v6_listen_ready": false,
                "v6_listen_error": err,
                "problems": problems,
            })),
        );
    }
    if !problems.is_empty() {
        let summary = format!(
            "有 {} 处活动网卡的 {} DNS 没有指向 {}，查询可能从这些地方走明文漏出去。",
            problems.len(),
            family,
            label
        );
        let advice = if is_local {
            "点「重新启用本地代理」把全部网卡同步一遍。如果电脑上有 VPN 或虚拟网卡，去它的设置里关掉自带的 DNS，再检测一次。"
        } else {
            "点「重新应用」把全部网卡同步一遍。如果电脑上有 VPN 或虚拟网卡，去它的设置里关掉自带的 DNS，再检测一次。"
        };
        return check(
            check_id,
            &title,
            STATUS_FAIL,
            &summary,
            advice,
            items,
            Some(json!({
                "family": family,
                "checked": inspected,
                "allowed": allowed,
                "problems": problems,
            })),
        );
    }
    check(
        check_id,
        &title,
        STATUS_SAFE,
        &format!(
            "正在联网的 {} 张网卡，{} DNS 都指到了 {}。",
            inspected, family, label
        ),
        "",
        items,
        Some(json!({ "family": family, "checked": inspected, "allowed": allowed })),
    )
}

fn entry_items(entries: &[crate::system_backend::DohEntry]) -> Vec<Value> {
    entries
        .iter()
        .map(|e| {
            let tpl = e.template.strip_prefix("https://").unwrap_or(&e.template);
            item(
                format!(
                    "{}：{}（自动加密={}，允许回退 UDP={}）",
                    e.server, tpl, e.auto_upgrade, e.allow_fallback
                ),
                if e.allow_fallback { "bad" } else { "info" },
            )
        })
        .collect()
}

fn check_doh_config(
    live: &LiveSystem,
    active: Option<&'static Provider>,
    runtime: &Value,
    is_local: bool,
) -> Value {
    let title = "Windows 原生 DoH 配置";
    if is_local {
        let items = entry_items(&live.doh_entries);
        return check(
            "doh_templates",
            title,
            STATUS_SAFE,
            &format!(
                "本地 DNS 转发模式下，系统网卡的 DNS 指向本机，Windows 原生 DoH 配置不参与实际查询（当前登记 {} 条系统 DoH 规则）。",
                live.doh_entries.len()
            ),
            "",
            items,
            Some(json!({ "local_mode": true, "entries": live.doh_entries.iter().map(|e| e.to_json()).collect::<Vec<_>>() })),
        );
    }
    if !runtime_bool(runtime, "encrypted") || active.is_none() {
        return check(
            "doh_templates",
            title,
            STATUS_FAIL,
            "加密 DNS 没有生效，Windows 原生 DoH 配置没有处于保护状态。",
            "到「DNS 设置」里选一个服务商并重新应用，让系统写入并启用原生 DoH 配置。",
            entry_items(&live.doh_entries),
            Some(
                json!({ "entries": live.doh_entries.iter().map(|e| e.to_json()).collect::<Vec<_>>() }),
            ),
        );
    }
    let p = active.unwrap();
    let mut servers_in_use: Vec<String> = Vec::new();
    for a in &live.adapters {
        if a.has_v4 {
            servers_in_use.extend(a.ipv4.iter().cloned());
        }
        if a.has_v6 {
            servers_in_use.extend(a.ipv6.iter().cloned());
        }
    }
    let servers_in_use = dedupe(&servers_in_use);
    if servers_in_use.is_empty() {
        return check(
            "doh_templates",
            title,
            STATUS_UNKNOWN,
            "网卡上现在一个 DNS 服务器都没有，无法核对 Windows 原生 DoH 配置。",
            "点「重新应用」把全部网卡的 DNS 重新设一遍。",
            vec![],
            None,
        );
    }
    let target_template = normalize_doh_url(p.doh_url);
    let mut problems: Vec<String> = Vec::new();
    let mut items: Vec<Value> = Vec::new();
    for server in &servers_in_use {
        let entry = live.doh_entries.iter().find(|e| &e.server == server);
        let Some(e) = entry else {
            items.push(item(
                format!("{}：没有登记 Windows 原生 DoH 加密地址", server),
                "bad",
            ));
            problems.push(format!(
                "{} 没有登记加密地址，Windows 不会对它用加密 DNS",
                server
            ));
            continue;
        };
        let mut flags: Vec<&str> = Vec::new();
        if normalize_doh_url(&e.template) != target_template {
            problems.push(format!("{}：加密地址和当前选的服务商对不上", server));
            flags.push("地址和服务商对不上");
        }
        if !e.auto_upgrade {
            problems.push(format!("{}：没有允许自动改用加密 DNS", server));
            flags.push("没开自动加密");
        }
        let tpl = e
            .template
            .strip_prefix("https://")
            .unwrap_or(&e.template)
            .to_string();
        if flags.is_empty() {
            items.push(item(
                format!("{}：{}（原生 DoH 已配置）", server, tpl),
                "ok",
            ));
        } else {
            items.push(item(
                format!("{}：{}，{}", server, tpl, flags.join("，")),
                "bad",
            ));
        }
    }
    if !problems.is_empty() {
        return check(
            "doh_templates",
            title,
            STATUS_FAIL,
            &format!("检查到 {} 个问题：有 DNS 服务器的 Windows 原生 DoH 加密地址没配对，或者没有启用自动加密。", problems.len()),
            "点「重新应用」重新写一遍加密规则。别自己改网卡的 DNS，也别关掉系统的加密 DNS 开关。",
            items,
            Some(json!({ "problems": problems, "target_template": target_template })),
        );
    }
    check(
        "doh_templates",
        title,
        STATUS_SAFE,
        &format!(
            "正在用的 {} 个 DNS 服务器都登记了 {} 的 Windows 原生 DoH 加密地址，并启用了自动加密。",
            servers_in_use.len(),
            p.name
        ),
        "",
        items,
        Some(json!({ "servers": servers_in_use, "target_template": target_template })),
    )
}

fn check_allow_fallback(live: &LiveSystem, runtime: &Value, is_local: bool) -> Value {
    let title = "AllowFallbackToUdp 配置";
    if live.doh_entries.is_empty() {
        if is_local {
            return check(
                "allow_fallback",
                title,
                STATUS_SAFE,
                "本地 DNS 转发不依赖 Windows 原生 DoH，没有 AllowFallbackToUdp 规则需要检查。",
                "",
                vec![],
                Some(json!({ "entries": 0, "local_mode": true })),
            );
        }
        if !runtime_bool(runtime, "encrypted") {
            return check(
                "allow_fallback",
                title,
                STATUS_FAIL,
                "系统没有登记 Windows 原生 DoH 规则，加密 DNS 没有生效，AllowFallbackToUdp 也没有处于受保护配置。",
                "到「DNS 设置」重新应用一个服务商。",
                vec![],
                Some(json!({ "entries": 0 })),
            );
        }
        return check(
            "allow_fallback",
            title,
            STATUS_UNKNOWN,
            "系统没有登记 Windows 原生 DoH 规则，无法核对 AllowFallbackToUdp 是否关闭。",
            "点「重新应用」让程序重新写入系统 DoH 规则，再检测一次。",
            vec![],
            Some(json!({ "entries": 0 })),
        );
    }
    let fallback_entries: Vec<String> = live
        .doh_entries
        .iter()
        .filter(|e| e.allow_fallback)
        .map(|e| e.server.clone())
        .collect();
    let items: Vec<Value> = live
        .doh_entries
        .iter()
        .map(|e| {
            if e.allow_fallback {
                item(
                    format!("{}：AllowFallbackToUdp = true（允许回退明文）", e.server),
                    "bad",
                )
            } else {
                item(
                    format!("{}：AllowFallbackToUdp = false（禁止回退明文）", e.server),
                    "ok",
                )
            }
        })
        .collect();
    if !fallback_entries.is_empty() {
        if is_local {
            return check(
                "allow_fallback",
                title,
                STATUS_WARN,
                &format!(
                    "系统里有 {} 条 Windows 原生 DoH 规则允许 AllowFallbackToUdp；本地转发模式当前不经过这些规则，但配置本身不够稳妥。",
                    fallback_entries.len()
                ),
                "点「重新应用」或清理旧的系统 DoH 规则，避免以后切回系统级模式时退回明文。",
                items,
                Some(json!({ "fallback_servers": fallback_entries })),
            );
        }
        return check(
            "allow_fallback",
            title,
            STATUS_FAIL,
            &format!(
                "有 {} 个系统 DoH 规则开着 AllowFallbackToUdp：加密查询失败时 Windows 会退回明文 DNS。",
                fallback_entries.len()
            ),
            "点「重新应用」重新写入规则，确保 AllowFallbackToUdp 关闭。",
            items,
            Some(json!({ "fallback_servers": fallback_entries })),
        );
    }
    check(
        "allow_fallback",
        title,
        STATUS_SAFE,
        &format!(
            "正在使用的 {} 条 Windows 原生 DoH 规则都关闭了 AllowFallbackToUdp。",
            live.doh_entries.len()
        ),
        "",
        items,
        Some(json!({ "fallback_servers": [] })),
    )
}

#[cfg(windows)]
#[link(name = "dnsapi", kind = "raw-dylib")]
extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

fn flush_dns_cache() {
    #[cfg(windows)]
    unsafe {
        DnsFlushResolverCache();
    }
}

/// 对本地 53 端口发起一次真实 DNS 查询（根域名 NS），用于分别验证 UDP 53 / TCP 53
/// 是否能收到合法 DNS 响应。即使上游失败返回 SERVFAIL，也说明本地监听和响应链路是通的。
fn probe_local_dns(addr: SocketAddr, tcp: bool, timeout: Duration) -> Result<(), String> {
    let (id, query) = crate::dns::build_dns_query("", 2);
    if tcp {
        let mut stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_millis(900)))
            .map_err(|e| format!("TCP 连接失败：{}", e))?;
        stream.set_read_timeout(Some(timeout)).ok();
        stream.set_write_timeout(Some(timeout)).ok();
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
        frame.extend_from_slice(&query);
        stream
            .write_all(&frame)
            .map_err(|e| format!("TCP 写入失败：{}", e))?;
        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .map_err(|e| format!("TCP 没有收到 DNS 响应长度：{}", e))?;
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 4096 {
            return Err(format!("TCP 响应长度异常：{}", len));
        }
        let mut body = vec![0u8; len];
        stream
            .read_exact(&mut body)
            .map_err(|e| format!("TCP 响应不完整：{}", e))?;
        crate::dns::parse_dns_header(&body, &id).map_err(|e| format!("TCP 响应无效：{}", e))?;
        return Ok(());
    }
    let bind_addr: SocketAddr = if addr.is_ipv6() {
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
    } else {
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0))
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP 本地套接字创建失败：{}", e))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.send_to(&query, addr)
        .map_err(|e| format!("UDP 发送失败：{}", e))?;
    let mut buf = [0u8; 2048];
    let (n, from) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("UDP 没有收到 DNS 响应：{}", e))?;
    if from != addr {
        return Err(format!("UDP 响应来源异常：{}", from));
    }
    crate::dns::parse_dns_header(&buf[..n], &id).map_err(|e| format!("UDP 响应无效：{}", e))?;
    Ok(())
}

fn probe_result_text(res: &Result<(), String>) -> String {
    match res {
        Ok(()) => "通过（真实 DNS 查询有合法响应）".into(),
        Err(e) => format!("失败（{}）", e),
    }
}

fn check_local_listener(
    runtime: &Value,
    is_local: bool,
    local_running: bool,
    simulated: bool,
) -> Value {
    let title = "DNS Shield 本地 DNS 服务监听状态";
    if !is_local {
        return check(
            "local_listener",
            title,
            STATUS_SAFE,
            "当前使用系统级 DoH，没有启用本地 DNS 转发服务，不涉及本机 53 端口监听。",
            "",
            vec![item("当前模式：系统级 DoH", "info")],
            Some(json!({ "local_mode": false })),
        );
    }
    if simulated {
        return check(
            "local_listener",
            title,
            STATUS_UNKNOWN,
            "演示模式无法检查真实的本地 53 端口监听状态。",
            "请在真实环境下重新检测。",
            vec![],
            Some(json!({ "local_mode": true, "simulated": true })),
        );
    }
    if !local_running || !runtime_bool(runtime, "encrypted") {
        return check(
            "local_listener",
            title,
            STATUS_FAIL,
            "本地 DNS 转发服务没有在运行或未通过自检，127.0.0.1:53 可能没有监听。",
            "到「代理与诊断」重新开启本地 DNS 转发，或者改回系统自动 DNS。",
            vec![item("本地 DNS 转发服务未运行", "bad")],
            Some(
                json!({ "local_mode": true, "local_running": local_running, "encrypted": runtime_bool(runtime, "encrypted") }),
            ),
        );
    }

    let timeout = Duration::from_millis(2000);
    let v4_addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let v4_udp = probe_local_dns(v4_addr, false, timeout);
    let v4_tcp = probe_local_dns(v4_addr, true, timeout);
    let v4_ok = v4_udp.is_ok() && v4_tcp.is_ok();
    let v6_enabled = runtime_uses_ipv6(runtime);
    let v4_items = vec![
        item(
            format!("127.0.0.1:53 UDP 53：{}", probe_result_text(&v4_udp)),
            if v4_udp.is_ok() { "ok" } else { "bad" },
        ),
        item(
            format!("127.0.0.1:53 TCP 53：{}", probe_result_text(&v4_tcp)),
            if v4_tcp.is_ok() { "ok" } else { "bad" },
        ),
    ];
    if !v6_enabled {
        let detail = json!({
            "local_mode": true,
            "ipv6_enabled": false,
            "listen_v4_udp": v4_udp.is_ok(),
            "listen_v4_tcp": v4_tcp.is_ok(),
            "listen_v4": v4_ok,
        });
        if !v4_ok {
            return check(
                "local_listener",
                title,
                STATUS_FAIL,
                "本地 DNS 转发服务显示在运行，但 127.0.0.1:53 的 UDP 53 或 TCP 53 实际测试没有通过，系统查询可能发不出去。",
                "在「代理与诊断」关闭后重新开启本地 DNS 转发。",
                v4_items,
                Some(detail),
            );
        }
        return check(
            "local_listener",
            title,
            STATUS_SAFE,
            "DNS Shield 本地 DNS 服务正在运行，127.0.0.1:53 的 UDP 53、TCP 53 都通过了实际 DNS 查询测试。",
            "",
            v4_items,
            Some(detail),
        );
    }

    let v6_addr: SocketAddr = "[::1]:53".parse().unwrap();
    let v6_udp = probe_local_dns(v6_addr, false, timeout);
    let v6_tcp = probe_local_dns(v6_addr, true, timeout);
    let v6_live = v6_udp.is_ok() && v6_tcp.is_ok();
    let v6_reported = runtime_bool(runtime, "v6_listen_ready");
    let v6_expected = runtime_bool(runtime, "v6_expected");
    let v6_err = runtime_str(runtime, "v6_listen_error").trim().to_string();

    let mut items = v4_items;
    items.push(item(
        format!("[::1]:53 UDP 53：{}", probe_result_text(&v6_udp)),
        if v6_udp.is_ok() { "ok" } else { "bad" },
    ));
    items.push(item(
        format!("[::1]:53 TCP 53：{}", probe_result_text(&v6_tcp)),
        if v6_tcp.is_ok() { "ok" } else { "bad" },
    ));
    items.push(item(
        format!(
            "IPv6 监听启动报告：UDP={}，TCP={}，就绪={}",
            runtime_bool(runtime, "v6_listen_udp"),
            runtime_bool(runtime, "v6_listen_tcp"),
            v6_reported
        ),
        if v6_reported { "ok" } else { "bad" },
    ));
    let detail = json!({
        "local_mode": true,
        "listen_v4_udp": v4_udp.is_ok(),
        "listen_v4_tcp": v4_tcp.is_ok(),
        "listen_v4": v4_ok,
        "listen_v6_udp": v6_udp.is_ok(),
        "listen_v6_tcp": v6_tcp.is_ok(),
        "listen_v6": v6_live,
        "v6_listen_ready_reported": v6_reported,
        "v6_listen_error": if v6_err.is_empty() { Value::Null } else { Value::String(v6_err.clone()) },
    });

    if !v4_ok {
        let mut out_items = items;
        if !v6_err.is_empty() {
            out_items.push(item(format!("IPv6 启动错误：{}", v6_err), "bad"));
        }
        return check(
            "local_listener",
            title,
            STATUS_FAIL,
            "本地 DNS 转发服务显示在运行，但 127.0.0.1:53 的 UDP 53 或 TCP 53 实际测试没有通过，系统查询可能发不出去。",
            "在「代理与诊断」关闭后重新开启本地 DNS 转发。",
            out_items,
            Some(detail),
        );
    }
    if v6_live && v6_reported {
        return check(
            "local_listener",
            title,
            STATUS_SAFE,
            "DNS Shield 本地 DNS 服务正在运行，127.0.0.1:53 和 [::1]:53 的 UDP 53、TCP 53 都通过了实际 DNS 查询测试。",
            "",
            items,
            Some(detail),
        );
    }
    let mut out_items = items;
    if !v6_err.is_empty() {
        out_items.push(item(format!("IPv6 启动错误：{}", v6_err), "bad"));
    } else if !v6_reported {
        out_items.push(item(
            "IPv6 启动错误：UDP/TCP 53 未全部成功，未启用 IPv6 本地 DNS 监听",
            "bad",
        ));
    }
    if !v6_live {
        out_items.push(item("说明：IPv6 本地监听必须 UDP 53 与 TCP 53 都成功；只有一项成功不会把系统 IPv6 DNS 指向 ::1。", "info"));
    }
    if v6_expected {
        check(
            "local_listener",
            title,
            STATUS_FAIL,
            "IPv6 本地 DNS 监听没有通过验证：UDP 53 / TCP 53 未全部成功。系统 IPv6 DNS 不应配置为 ::1，IPv6 查询可能绕过加密。",
            "先确认系统没有禁用 IPv6 或占用 [::1]:53，再重新开启本地 DNS 转发；监听失败时不要把 IPv6 DNS 手动改成 ::1。",
            out_items,
            Some(detail),
        )
    } else {
        check(
            "local_listener",
            title,
            STATUS_UNKNOWN,
            "IPv4 本地 DNS 正常，但 [::1]:53 的 IPv6 UDP 53 / TCP 53 未通过验证或监听未就绪；当前网卡未启用 IPv6，系统 IPv6 DNS 不应配置为 ::1，也不能据此判定 IPv6 DNS 已安全。",
            "如果平时不用 IPv6，可以保持现状；如果启用了 IPv6，请重新开启本地 DNS 转发并确认 UDP/TCP 53 都监听成功。",
            out_items,
            Some(detail),
        )
    }
}

fn check_strict_mode(runtime: &Value, is_local: bool) -> Value {
    let title = "加密连不上时会不会退回明文";
    if is_local {
        return check(
            "strict_mode",
            title,
            STATUS_SAFE,
            "本地 DNS 转发模式下由 DNS Shield 决定上游加密查询；国外上游失败时直接返回 SERVFAIL，不走系统全局 DoH 的回退设置。",
            "",
            vec![item("当前模式：本地 DNS 转发", "info")],
            None,
        );
    }
    match runtime_str(runtime, "doh_mode") {
        "auto" => check(
            "strict_mode",
            title,
            STATUS_SAFE,
            "系统开的是强制加密：只要选了加密 DNS，就只用加密查询，连不上也不会偷偷改走明文。",
            "",
            vec![],
            None,
        ),
        "enabled" => check(
            "strict_mode",
            title,
            STATUS_WARN,
            "系统现在只是“允许加密”。加密查询失败时，Windows 可能退回明文查询。",
            "点「重新应用」切到强制加密。如果系统不支持，就多留意网络是不是稳定。",
            vec![],
            None,
        ),
        "disabled" => check(
            "strict_mode",
            title,
            STATUS_FAIL,
            "系统的加密 DNS 被关掉了，查询会直接走明文。",
            "到「DNS 设置」里重新应用任意一个服务商，把系统的加密 DNS 开关重新打开。",
            vec![],
            None,
        ),
        _ => check(
            "strict_mode",
            title,
            STATUS_UNKNOWN,
            "读不到系统的加密 DNS 设置，没法确定失败时会不会退回明文。",
            "点右上角刷新，或者重开一下程序再检测。",
            vec![],
            None,
        ),
    }
}

fn check_smhnr(runtime: &Value) -> Value {
    if runtime_bool(runtime, "smhnr_disabled") {
        check(
            "smhnr",
            "多张网卡会不会同时乱发查询",
            STATUS_SAFE,
            "已经关掉了 Windows 的“智能多宿主解析”，电脑连着多张网卡或者 VPN 时，不会同时把查询发给别的 DNS。",
            "",
            vec![],
            None,
        )
    } else {
        check(
            "smhnr",
            "多张网卡会不会同时乱发查询",
            STATUS_WARN,
            "Windows 的“智能多宿主解析”还开着。连着多张网卡或者 VPN 时，可能同时把查询发给别的 DNS。",
            "点「重新应用」把这个设置关掉（需要管理员权限）。",
            vec![],
            None,
        )
    }
}

fn check_ipv6_bypass(runtime: &Value, ctx: &LeakContext, is_local: bool) -> Value {
    let title = "IPv6 会不会绕开加密或代理";
    if ctx.live_error.is_some() {
        return check(
            "ipv6",
            title,
            STATUS_UNKNOWN,
            "读取系统网络状态失败，无法判断当前网络是否启用了 IPv6，因此无法验证 IPv6 是否会绕开加密或代理。",
            "点右上角刷新，或者重开一下程序再检测。",
            vec![],
            Some(json!({ "live_error": true })),
        );
    }
    let adapters = runtime
        .get("adapters")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if adapters.is_empty() {
        return check(
            "ipv6",
            title,
            STATUS_UNKNOWN,
            "没有读取到活动网卡，无法判断 IPv6 是否启用及是否会绕过加密或代理。",
            "确认网络已连接后刷新再检测。",
            vec![],
            Some(json!({ "adapters": 0 })),
        );
    }
    let v6_expected = runtime_bool(runtime, "v6_expected");
    let v6_available = runtime_bool(runtime, "v6_available")
        || v6_expected
        || adapters.iter().any(|a| {
            a.get("has_v6_ip")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || a.get("has_v6_route")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
        });
    if !v6_expected && !v6_available {
        return check(
            "ipv6",
            title,
            STATUS_SAFE,
            "当前活动网卡没有启用 IPv6，不涉及 IPv6 绕过检查。",
            "",
            vec![item("IPv6 未启用：不涉及该检查", "info")],
            Some(json!({
                "applicable": false,
                "ipv6_enabled": false,
                "v6_expected": false,
                "v6_available": false,
                "note": "系统未启用 IPv6，不涉及 IPv6 检查",
            })),
        );
    }
    if !v6_expected && v6_available {
        let managed_v6 = adapters.iter().any(|a| {
            adapter_manageable(a)
                && (a.get("has_v6").and_then(|v| v.as_bool()).unwrap_or(false)
                    || a.get("has_v6_ip")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    || a.get("has_v6_route")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false))
        });
        let unmanaged_v6: Vec<String> = adapters
            .iter()
            .filter(|a| {
                !adapter_manageable(a)
                    && (a.get("has_v6").and_then(|v| v.as_bool()).unwrap_or(false)
                        || a.get("has_v6_ip")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                        || a.get("has_v6_route")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false))
            })
            .map(|a| {
                format!(
                    "{}（{}）",
                    a.get("name").and_then(|v| v.as_str()).unwrap_or("未知网卡"),
                    adapter_role_label(a)
                )
            })
            .collect();
        if !managed_v6 && !unmanaged_v6.is_empty() {
            return check(
                "ipv6",
                title,
                STATUS_WARN,
                &format!(
                    "IPv6 只出现在未受管理的虚拟/VPN 网卡上（{}）。DNS Shield 不会修改这些网卡的 DNS，IPv6 查询是否绕过代理或加密保护取决于该虚拟网络，不能判定为 IPv6 已安全。",
                    unmanaged_v6.join("、")
                ),
                "请到 VPN / 代理 / 虚拟网络自己的设置里确认 IPv6 DNS 和路由是否受保护；如不使用 IPv6，可在该虚拟网络中关闭 IPv6。",
                vec![item(
                    format!("未受管理的 IPv6 活动网卡：{}", unmanaged_v6.join("、")),
                    "info",
                )],
                Some(json!({ "v6_expected": false, "v6_available": true, "unmanaged_v6": unmanaged_v6 })),
            );
        }
        return check(
            "ipv6",
            title,
            STATUS_FAIL,
            "检测到 IPv6 地址或 IPv6 默认路由，但没有发现受 DNS Shield 管理的 IPv6 DNS，IPv6 查询可能绕过加密。",
            "点「重新应用」或重新开启本地 DNS 转发，把 IPv6 DNS 一并接管；如果不用 IPv6，可在系统网络设置里关闭 IPv6。",
            vec![item("IPv6 已启用，但未检测到受管的 IPv6 DNS", "bad")],
            Some(json!({ "v6_expected": false, "v6_available": true })),
        );
    }

    let mut items: Vec<Value> = Vec::new();
    let mut dns_fail = false;
    let target = if is_local {
        "本地 IPv6 DNS（::1）".to_string()
    } else {
        format!("{}（IPv6 DNS）", runtime_str(runtime, "active_provider"))
    };
    let listen_ready = runtime_bool(runtime, "v6_listen_ready");
    let listen_err = runtime_str(runtime, "v6_listen_error").trim().to_string();
    if is_local && !listen_ready {
        dns_fail = true;
        items.push(item(
            format!(
                "IPv6 本地 DNS 监听未全部成功：{}；系统 IPv6 DNS 不应指向 ::1",
                if listen_err.is_empty() {
                    "UDP 53 / TCP 53 未全部就绪"
                } else {
                    &listen_err
                }
            ),
            "bad",
        ));
    }
    if runtime_bool(runtime, "v6_synced") {
        items.push(item(format!("IPv6 DNS 目标：{}", target), "ok"));
    } else {
        dns_fail = true;
        items.push(item(
            if is_local && !listen_ready {
                "部分网卡的 IPv6 DNS 还没有指向 ::1（监听未就绪时不会强制写入 ::1）".to_string()
            } else {
                "有些支持 IPv6 的网卡，IPv6 DNS 没有同步到预期目标".to_string()
            },
            "bad",
        ));
    }

    // 检查活动网卡上的 IPv6 默认路由（::/0），并结合当前代理路线判断是否可能绕过代理。
    let v6_default_routes: Vec<(String, String, String)> = adapters
        .iter()
        .filter(|a| {
            a.get("has_v6_route")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        })
        .map(|a| {
            (
                a.get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("未知网卡")
                    .to_string(),
                a.get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                a.get("gateway_v6")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            )
        })
        .collect();
    let mut route_status = STATUS_SAFE;
    let mut route_summary = String::new();
    let mut route_detail = json!({
        "has_v6_default_route": !v6_default_routes.is_empty(),
        "default_route_adapters": v6_default_routes.iter().map(|(n, _, g)| json!({ "adapter": n, "gateway_v6": g })).collect::<Vec<_>>(),
        "proxy_route": ctx.route.name(),
    });

    if v6_default_routes.is_empty() {
        items.push(item(
            "未检测到 IPv6 默认路由（::/0），不存在从 IPv6 默认路由绕过代理的路径",
            "info",
        ));
    } else {
        for (name, _, gw) in &v6_default_routes {
            items.push(item(
                format!(
                    "IPv6 默认路由（::/0）→ {}（下一跳 {}）",
                    name,
                    if gw.is_empty() { "未知" } else { gw }
                ),
                "info",
            ));
        }
        if ctx.route.is_transparent() {
            let non_tun: Vec<&(String, String, String)> = v6_default_routes
                .iter()
                .filter(|(n, d, _)| !proxy::is_tun_adapter_name(n, d))
                .collect();
            if ctx.simulated {
                route_status = STATUS_UNKNOWN;
                route_summary = "演示模式无法验证 IPv6 默认路由是否经过真实 TUN 网卡。".into();
                items.push(item("透明代理 IPv6 路由：演示模式未验证", "info"));
            } else if !non_tun.is_empty() {
                route_status = STATUS_FAIL;
                route_summary =
                    format!(
                    "有 {} 张非 TUN 活动网卡存在 IPv6 默认路由（{}），IPv6 流量可能绕过透明代理。",
                    non_tun.len(),
                    non_tun.iter().map(|(n, _, _)| n.as_str()).collect::<Vec<_>>().join(" / ")
                );
                items.push(item(
                    format!("非 TUN 网卡存在 IPv6 默认路由：{}", route_summary),
                    "bad",
                ));
            } else {
                // 默认路由只出现在 TUN 网卡上，再验证访问境外 IPv6 目标的最佳路由确实走 TUN。
                let probe = proxy::inspect_route_via_tun("2606:4700:4700::1111");
                let st = probe
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unverified");
                let via_tun = probe.get("via_tun").and_then(|v| v.as_bool());
                let reason = probe
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("无法确认 IPv6 TUN 路由")
                    .to_string();
                match (st, via_tun) {
                    ("ok", Some(true)) => {
                        route_status = STATUS_SAFE;
                        route_summary = reason.clone();
                        items.push(item(format!("IPv6 透明代理路径：{}", reason), "ok"));
                    }
                    ("ok", Some(false)) => {
                        route_status = STATUS_FAIL;
                        route_summary = reason.clone();
                        items.push(item(
                            format!("IPv6 默认路由可能绕过透明代理：{}", reason),
                            "bad",
                        ));
                    }
                    _ => {
                        route_status = STATUS_UNKNOWN;
                        route_summary = reason.clone();
                        items.push(item(
                            format!("IPv6 默认路由经 TUN 无法确认：{}", reason),
                            "info",
                        ));
                    }
                }
                route_detail["route_check"] = probe;
            }
        } else if matches!(&ctx.route, ProxyRoute::Local(_)) {
            // 本地 HTTP/SOCKS5 代理是应用层代理，不接管系统路由；存在 IPv6 默认路由意味着未配置代理的应用可能直连 IPv6。
            route_status = STATUS_WARN;
            route_summary = "本地 HTTP/SOCKS5 代理不接管系统 IPv6 默认路由；未配置代理的应用可能通过 IPv6 绕过代理直连（不影响 DNS 查询本身走 ::1 加密转发）。".into();
            items.push(item(route_summary.clone(), "info"));
        } else {
            route_status = STATUS_SAFE;
            route_summary = "当前是直连模式，没有代理路径需要检查 IPv6 默认路由绕过。".into();
            items.push(item(route_summary.clone(), "info"));
        }
    }

    let (status, summary, advice) = if dns_fail {
        (
            STATUS_FAIL,
            if is_local && !listen_ready {
                format!(
                    "IPv6 本地 DNS 监听未全部成功（{}），系统 IPv6 DNS 不应配置为 ::1，IPv6 查询可能绕过加密。",
                    if listen_err.is_empty() { "UDP/TCP 53 未就绪" } else { &listen_err }
                )
            } else {
                "部分网卡的 IPv6 DNS 没有同步到预期目标，走 IPv6 的查询可能绕过加密。".to_string()
            },
            "本地模式先确认 [::1]:53 的 UDP/TCP 监听都成功再重新启用；直连模式点「重新应用」同步 IPv6 DNS。平时不用 IPv6 也可以在系统网络设置里关掉。",
        )
    } else if route_status == STATUS_FAIL {
        (
            STATUS_FAIL,
            route_summary.clone(),
            "透明代理模式下，IPv6 默认路由必须由 TUN 接管；检查代理软件的 IPv6/TUN 设置，或在系统里关闭 IPv6，避免 IPv6 流量绕过代理。",
        )
    } else if route_status == STATUS_UNKNOWN {
        (
            STATUS_UNKNOWN,
            format!(
                "IPv6 DNS 已同步，但无法验证 IPv6 默认路由是否绕过代理：{}",
                route_summary
            ),
            "确认透明代理 / TUN 的 IPv6 路由接管状态；无法验证时不能当作 IPv6 已受保护。",
        )
    } else if route_status == STATUS_WARN {
        (
            STATUS_WARN,
            route_summary.clone(),
            "如果希望所有流量都走代理，请使用透明代理/TUN 接管 IPv6，或在系统里关闭 IPv6；本地 HTTP/SOCKS5 代理只覆盖配置了代理的应用。",
        )
    } else {
        (
            STATUS_SAFE,
            "IPv6 DNS 已同步到受保护的上游，当前未发现 IPv6 默认路由绕过加密或代理的问题。"
                .to_string(),
            "",
        )
    };
    route_detail["route_status"] = Value::String(route_status.to_string());
    route_detail["route_summary"] = Value::String(route_summary);
    check(
        "ipv6",
        title,
        status,
        &summary,
        advice,
        items,
        Some(json!({
            "v6_expected": v6_expected,
            "v6_available": v6_available,
            "v6_synced": runtime_bool(runtime, "v6_synced"),
            "v6_listen_ready": listen_ready,
            "route": route_detail,
        })),
    )
}

fn check_unmanaged_adapters(
    runtime: &Value,
    active: Option<&'static Provider>,
    is_local: bool,
    managed: bool,
    encrypted: bool,
) -> Value {
    let title = "有没有未受管理的网络适配器";
    let adapters = runtime
        .get("adapters")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if adapters.is_empty() {
        return check(
            "unmanaged_adapters",
            title,
            STATUS_UNKNOWN,
            "没有读取到活动网卡，无法判断是否存在未受管理的网络适配器。",
            "确认网络已连接后刷新再检测。",
            vec![],
            Some(json!({ "managed": managed, "encrypted": encrypted, "adapters": 0 })),
        );
    }
    let (allowed4, allowed6, label) = allowed_dns(runtime, is_local, active);
    // critical：可管理物理网卡 DNS 不符合预期，或 DNS Shield 未接管；
    // virtual_warn：未受管理的虚拟/VPN/系统网卡，只警告，不计为物理网卡配置失败。
    let mut critical: Vec<String> = Vec::new();
    let mut virtual_warn: Vec<String> = Vec::new();
    let mut items: Vec<Value> = Vec::new();
    let dns_shield_active = managed && (encrypted || is_local);
    if !dns_shield_active {
        critical.push("DNS Shield 尚未接管系统 DNS".into());
        items.push(item("DNS Shield 尚未接管系统 DNS", "bad"));
    }
    let mut managed_count = 0usize;
    for a in &adapters {
        let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("未知网卡");
        let has4 = a.get("has_v4").and_then(|v| v.as_bool()).unwrap_or(false);
        let has6 = a.get("has_v6").and_then(|v| v.as_bool()).unwrap_or(false);
        let dns4 = str_list(a.get("ipv4"));
        let dns6 = str_list(a.get("ipv6"));
        if !adapter_manageable(a) {
            if has4 || has6 {
                let role = adapter_role_label(a);
                let mut parts: Vec<String> = Vec::new();
                if has4 {
                    parts.push(format!("IPv4 DNS → {}", fmt_servers(&dns4)));
                }
                if has6 {
                    parts.push(format!("IPv6 DNS → {}", fmt_servers(&dns6)));
                }
                let detail = parts.join("，");
                items.push(item(
                    format!(
                        "{}（{}）：未受管理，DNS Shield 不会修改它的 DNS（{}）",
                        name, role, detail
                    ),
                    "info",
                ));
                virtual_warn.push(format!("{}（{}）：{}", name, role, detail));
            }
            continue;
        }
        managed_count += 1;
        let mut bad_parts: Vec<String> = Vec::new();
        if has4 {
            let bad: Vec<String> = dedupe(&dns4)
                .into_iter()
                .filter(|ip| !allowed4.contains(ip))
                .collect();
            if dns4.is_empty() {
                bad_parts.push("IPv4 DNS 未设置".into());
            } else if !bad.is_empty() {
                bad_parts.push(format!("IPv4 指向 {}", bad.join(" / ")));
            }
        }
        if has6 {
            let bad: Vec<String> = dedupe(&dns6)
                .into_iter()
                .filter(|ip| !allowed6.contains(ip))
                .collect();
            if dns6.is_empty() {
                bad_parts.push("IPv6 DNS 未设置".into());
            } else if !bad.is_empty() {
                bad_parts.push(format!("IPv6 指向 {}", bad.join(" / ")));
            }
        }
        if bad_parts.is_empty() && has4 || bad_parts.is_empty() && has6 {
            items.push(item(format!("{}：已受管理（DNS → {}）", name, label), "ok"));
        } else if !bad_parts.is_empty() {
            items.push(item(
                format!("{}：未受管理（{}）", name, bad_parts.join("；")),
                "bad",
            ));
            critical.push(format!("{}：{}", name, bad_parts.join("；")));
        }
    }
    if !critical.is_empty() {
        return check(
            "unmanaged_adapters",
            title,
            STATUS_FAIL,
            &format!(
                "发现 {} 处未受 DNS Shield 管理的网络或 DNS 配置，查询可能不经过加密通道。",
                critical.len()
            ),
            if is_local {
                "点「重新启用本地代理」把可管理的物理网卡同步到 127.0.0.1 / ::1。VPN、代理 TUN 和虚拟网卡不会被自动修改，请到它们自己的设置里确认 DNS。"
            } else {
                "点「重新应用」把可管理的物理网卡同步到当前服务商。VPN、代理 TUN 和虚拟网卡不会被自动修改，请到它们自己的设置里确认 DNS。"
            },
            items,
            Some(json!({
                "managed": managed,
                "encrypted": encrypted,
                "unmanaged": critical,
                "unmanaged_virtual": virtual_warn,
                "allowed_v4": allowed4,
                "allowed_v6": allowed6
            })),
        );
    }
    if !virtual_warn.is_empty() {
        return check(
            "unmanaged_adapters",
            title,
            STATUS_WARN,
            &format!(
                "发现 {} 张未受管理的活动网卡（虚拟/VPN/系统）。DNS Shield 不会自动修改这些网卡的 DNS，请确认它们不会绕过加密保护。",
                virtual_warn.len()
            ),
            "这是为了避免破坏 Clash / VPN / Hyper-V / WSL 等虚拟网络环境。请到对应软件里确认 DNS 设置；如果不使用该网络，可以断开或禁用它。",
            items,
            Some(json!({
                "managed": managed,
                "encrypted": encrypted,
                "unmanaged": [],
                "unmanaged_virtual": virtual_warn,
                "managed_adapters": managed_count,
                "allowed_v4": allowed4,
                "allowed_v6": allowed6
            })),
        );
    }
    if managed_count == 0 {
        return check(
            "unmanaged_adapters",
            title,
            STATUS_WARN,
            "当前没有可被 DNS Shield 管理的物理活动网卡，无法确认联网流量使用的 DNS 是否受保护。",
            "连接 Wi-Fi 或以太网后再检测；如果正在使用 VPN/代理，请到它自己的设置里确认 DNS。",
            items,
            Some(json!({ "managed": managed, "encrypted": encrypted, "managed_adapters": 0 })),
        );
    }
    check(
        "unmanaged_adapters",
        title,
        STATUS_SAFE,
        &format!(
            "正在联网的 {} 张可管理网卡都由 DNS Shield 管理，DNS 指向 {}。",
            managed_count, label
        ),
        "",
        items,
        Some(
            json!({ "managed": managed, "encrypted": encrypted, "unmanaged": [], "managed_adapters": managed_count }),
        ),
    )
}

fn check_unprotected_dns(ctx: &LeakContext, is_local: bool, encrypted: bool) -> Value {
    let title = "有没有未受保护的 DNS 配置";
    let runtime = ctx.runtime;
    let adapters = runtime
        .get("adapters")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let (allowed4, allowed6, label) = allowed_dns(runtime, is_local, ctx.active);
    let mut hard: Vec<String> = Vec::new();
    let mut soft: Vec<String> = Vec::new();
    let mut items: Vec<Value> = Vec::new();

    if adapters.is_empty() {
        items.push(item(
            "没有读取到活动网卡，无法确认 DNS 配置是否受保护",
            "info",
        ));
    }
    for a in &adapters {
        let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("未知网卡");
        let has4 = a.get("has_v4").and_then(|v| v.as_bool()).unwrap_or(false);
        let has6 = a.get("has_v6").and_then(|v| v.as_bool()).unwrap_or(false);
        let dns4 = str_list(a.get("ipv4"));
        let dns6 = str_list(a.get("ipv6"));
        if !adapter_manageable(a) {
            if has4 || has6 {
                let mut parts: Vec<String> = Vec::new();
                if has4 {
                    parts.push(format!("IPv4 → {}", fmt_servers(&dns4)));
                }
                if has6 {
                    parts.push(format!("IPv6 → {}", fmt_servers(&dns6)));
                }
                soft.push(format!(
                    "未受管理的{} {}（{}）的 DNS 不会被自动修改，当前 {}",
                    adapter_role_label(a),
                    name,
                    a.get("role").and_then(|v| v.as_str()).unwrap_or("virtual"),
                    parts.join("，")
                ));
            }
            continue;
        }
        if has4 {
            let all_ok = !dns4.is_empty() && dedupe(&dns4).iter().all(|ip| allowed4.contains(ip));
            if !all_ok {
                hard.push(format!(
                    "网卡 {} 的 IPv4 DNS 未受保护：{}",
                    name,
                    fmt_servers(&dns4)
                ));
            }
        }
        if has6 {
            let all_ok = !dns6.is_empty() && dedupe(&dns6).iter().all(|ip| allowed6.contains(ip));
            if !all_ok {
                hard.push(format!(
                    "网卡 {} 的 IPv6 DNS 未受保护：{}",
                    name,
                    fmt_servers(&dns6)
                ));
            }
        }
    }
    if !encrypted && !is_local {
        hard.push("加密 DNS 未生效，当前系统 DNS 查询可能直接走明文".into());
    }
    if is_local {
        if !ctx.local_running || !encrypted {
            hard.push("本地 DNS 转发服务未运行，系统查询无人加密转发".into());
        }
        if runtime_bool(runtime, "v6_expected") && !runtime_bool(runtime, "v6_listen_ready") {
            let e = runtime_str(runtime, "v6_listen_error").trim();
            hard.push(if e.is_empty() {
                "IPv6 本地 DNS 的 UDP/TCP 53 监听未全部成功，系统 IPv6 DNS 不能指向 ::1".into()
            } else {
                format!(
                    "IPv6 本地 DNS 的 UDP/TCP 53 监听未全部成功（{}），系统 IPv6 DNS 不能指向 ::1",
                    e
                )
            });
        }
        if ctx.route.is_transparent() {
            let verified = runtime
                .get("proxy_egress")
                .and_then(|v| v.get("verified"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !verified {
                hard.push("透明代理路径未验证，境外加密 DNS 查询无法确认经过 TUN".into());
            }
        }
    } else {
        for e in &ctx.live.doh_entries {
            if e.allow_fallback {
                hard.push(format!(
                    "{} 允许 AllowFallbackToUdp，加密失败会退回明文",
                    e.server
                ));
            }
        }
        match runtime_str(runtime, "doh_mode") {
            "enabled" => soft.push("Windows 加密 DNS 处于“允许加密”，失败时可能退回明文".into()),
            "disabled" => hard.push("Windows 全局加密 DNS 开关已关闭".into()),
            "unknown" => soft.push("读不到 Windows 全局加密 DNS 设置".into()),
            _ => {}
        }
    }

    for p in &hard {
        items.push(item(p.clone(), "bad"));
    }
    for p in &soft {
        items.push(item(p.clone(), "info"));
    }
    let status = if !hard.is_empty() {
        STATUS_FAIL
    } else if !soft.is_empty() {
        STATUS_WARN
    } else if adapters.is_empty() {
        STATUS_UNKNOWN
    } else {
        STATUS_SAFE
    };
    let summary = match status {
        STATUS_FAIL => format!("发现 {} 处未受保护的 DNS 配置。", hard.len()),
        STATUS_WARN => format!(
            "发现 {} 处需要留意的 DNS 配置，但还没有确认查询已经走明文。",
            soft.len()
        ),
        STATUS_UNKNOWN => "没有读取到活动网卡，无法确认是否存在未受保护的 DNS 配置。".into(),
        _ => format!(
            "没有发现未受保护的 DNS 配置，活动网卡的 DNS 都指向 {}。",
            label
        ),
    };
    check(
        "unprotected_dns",
        title,
        status,
        &summary,
        if status == STATUS_SAFE || status == STATUS_UNKNOWN {
            ""
        } else {
            "点对应的「重新应用」或「重新启用本地代理」；有 VPN/代理自带 DNS 的先关掉，透明代理需先确认 TUN 路径验证通过。"
        },
        items,
        Some(json!({ "hard_issues": hard, "soft_issues": soft })),
    )
}

fn check_proxy_egress(runtime: &Value, simulated: bool) -> Value {
    let eg = runtime.get("proxy_egress").cloned().unwrap_or(Value::Null);
    let verified = eg
        .get("verified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let label = eg
        .get("label")
        .and_then(|v| v.as_str())
        .unwrap_or("代理路径未验证");
    let reason = eg
        .get("reason")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("无法确认发往境外 DNS 的流量经过 TUN");
    let mut items: Vec<Value> = Vec::new();
    if let Some(routes) = eg.get("routes").and_then(|v| v.as_array()) {
        for r in routes {
            let ip = r.get("ip").and_then(|v| v.as_str()).unwrap_or("");
            let adapter = r.get("adapter").and_then(|v| v.as_str()).unwrap_or("未知");
            let via = r.get("via_tun").and_then(|v| v.as_bool());
            if !ip.is_empty() {
                match via {
                    Some(true) => items.push(item(format!("{} → TUN 网卡 {}", ip, adapter), "ok")),
                    Some(false) => {
                        items.push(item(format!("{} → 非 TUN 网卡 {}", ip, adapter), "bad"))
                    }
                    None => items.push(item(format!("{} → 路由无法确认", ip), "info")),
                }
            }
        }
    }
    if simulated {
        return check(
            "proxy_egress",
            "代理出口路径有没有验证",
            STATUS_UNKNOWN,
            &format!("演示模式无法验证真实代理出口：{}：{}", label, reason),
            "演示模式不会伪造代理出口验证；请在实际环境下确认透明代理 / TUN 已运行。",
            items,
            Some(eg),
        );
    }
    if verified {
        check(
            "proxy_egress",
            "代理出口路径有没有验证",
            STATUS_SAFE,
            &format!("{}：{}", label, reason),
            "",
            items,
            Some(eg),
        )
    } else {
        check(
            "proxy_egress",
            "代理出口路径有没有验证",
            STATUS_FAIL,
            &format!("{}：{}", label, reason),
            "先确认透明代理 / TUN 正在运行，并且系统路由确实把发往境外 DNS 的流量送进 TUN 网卡。DNS Shield 在无法确认代理路径时会直接报错，不会退回到本地直连。",
            items,
            Some(eg),
        )
    }
}

// ============================================================ 解析器归属

#[derive(Clone, Debug)]
struct ResolverClass {
    ip: String,
    owner_id: Option<&'static str>,
    owner_name: Option<&'static str>,
    region_cn: Option<bool>,
    region_label: String,
    source: &'static str,
}

fn ip_in_v4_cidrs(ip: &str, cidrs: &[&str]) -> bool {
    let Ok(IpAddr::V4(addr)) = ip.parse::<IpAddr>() else {
        return false;
    };
    let a = u32::from(addr);
    cidrs.iter().any(|cidr| {
        let Some((net, prefix)) = cidr.split_once('/') else {
            return false;
        };
        let Ok(net_ip) = net.parse::<IpAddr>() else {
            return false;
        };
        let IpAddr::V4(net_v4) = net_ip else {
            return false;
        };
        let Ok(bits) = prefix.parse::<u32>() else {
            return false;
        };
        if bits > 32 {
            return false;
        }
        let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
        (a & mask) == (u32::from(net_v4) & mask)
    })
}

fn classify_resolver_ip(ip: &str) -> ResolverClass {
    let base = ResolverClass {
        ip: ip.to_string(),
        owner_id: None,
        owner_name: None,
        region_cn: None,
        region_label: "未知".into(),
        source: "unknown",
    };
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return base;
    };
    for p in all_providers() {
        let in_cidr = matches!(addr, IpAddr::V4(_)) && ip_in_v4_cidrs(ip, egress_v4_cidrs(p.id));
        let is_server =
            p.servers_v4.iter().any(|s| *s == ip) || p.servers_v6.iter().any(|s| *s == ip);
        if in_cidr || is_server {
            return ResolverClass {
                ip: ip.to_string(),
                owner_id: Some(p.id),
                owner_name: Some(p.name),
                region_cn: Some(p.region == "cn"),
                region_label: format!(
                    "{}（{}）",
                    p.name,
                    if p.region == "cn" {
                        "中国大陆"
                    } else {
                        "境外"
                    }
                ),
                source: "provider_ranges",
            };
        }
    }
    let rs = rules::current();
    if rs.has_cn_data() {
        let cn = rs.is_cn_ip(addr);
        return ResolverClass {
            ip: ip.to_string(),
            owner_id: None,
            owner_name: None,
            region_cn: Some(cn),
            region_label: if cn {
                "中国大陆（GeoIP）".into()
            } else {
                "中国大陆以外（GeoIP）".into()
            },
            source: "geoip",
        };
    }
    base
}

fn resolver_class_json(c: &ResolverClass) -> Value {
    json!({
        "ip": c.ip,
        "owner_id": c.owner_id,
        "owner_name": c.owner_name,
        "region_cn": c.region_cn,
        "region_label": c.region_label,
        "source": c.source,
    })
}

fn expected_providers_for_domain<'a>(
    ctx: &LeakContext<'a>,
    is_local: bool,
    domain: &str,
) -> Vec<&'static Provider> {
    if !is_local {
        return ctx.active.into_iter().collect();
    }
    let foreign = ctx.upstream_local.or(ctx.active);
    if !ctx.local_split {
        return foreign.into_iter().collect();
    }
    let domestic = ctx.domestic_local.or(foreign);
    match rules::current().classify(domain) {
        Route::Domestic => domestic.into_iter().collect(),
        Route::Foreign => foreign.into_iter().collect(),
        Route::Unknown => match ctx.unknown_policy.as_str() {
            "foreign" | "privacy" => foreign.into_iter().collect(),
            _ => domestic.into_iter().collect(),
        },
    }
}

// ============================================================ B. DNS 链路检测

#[derive(Clone, Debug)]
struct AuthoritativeConfig {
    base_domain: String,
    api_url: String,
}

fn authoritative_config() -> Option<AuthoritativeConfig> {
    let domain = std::env::var(AUTHORITATIVE_DOMAIN_ENV)
        .ok()?
        .trim()
        .trim_end_matches('.')
        .to_string();
    let api_url = std::env::var(AUTHORITATIVE_API_ENV)
        .ok()?
        .trim()
        .to_string();
    if domain.is_empty() || api_url.is_empty() {
        None
    } else {
        Some(AuthoritativeConfig {
            base_domain: domain,
            api_url,
        })
    }
}

fn random_link_name(base_domain: &str, suffix: &str) -> String {
    let token = random_hex(8);
    let base = base_domain.trim().trim_end_matches('.');
    format!("l{}-{}.{}", token, suffix, base)
}

fn decode_chunked_body(raw: &[u8]) -> Option<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel = raw.get(pos..)?.windows(2).position(|w| w == b"\r\n")?;
        let line = String::from_utf8_lossy(&raw[pos..pos + rel]);
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).ok()?;
        pos += rel + 2;
        if size == 0 {
            break;
        }
        let chunk = raw.get(pos..pos + size)?;
        out.extend_from_slice(chunk);
        pos += size;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Some(String::from_utf8_lossy(&out).to_string())
}

fn http_get_text(url: &str, timeout: Duration) -> Result<String, String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("观察接口地址非法：{}", e))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "观察接口地址缺少主机名".to_string())?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .ok_or_else(|| format!("无法解析观察接口主机 {}", host))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("连接观察接口失败：{}", e))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let mut path = parsed.path().to_string();
    if let Some(q) = parsed.query() {
        path.push('?');
        path.push_str(q);
    }
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: DNSShield-LeakCheck\r\nConnection: close\r\n\r\n",
        path, host
    );
    let raw = if parsed.scheme() == "https" {
        let connector =
            native_tls::TlsConnector::new().map_err(|e| format!("初始化 TLS 失败：{}", e))?;
        let mut tls = connector
            .connect(&host, stream)
            .map_err(|e| format!("TLS 连接观察接口失败：{}", e))?;
        tls.write_all(req.as_bytes())
            .map_err(|e| format!("发送观察请求失败：{}", e))?;
        let _ = tls.flush();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf)
            .map_err(|e| format!("读取观察响应失败：{}", e))?;
        buf
    } else {
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("发送观察请求失败：{}", e))?;
        let _ = stream.flush();
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .map_err(|e| format!("读取观察响应失败：{}", e))?;
        buf
    };
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "观察接口响应不完整".to_string())?;
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(format!("观察接口返回 HTTP {}", status));
    }
    let body = &raw[head_end + 4..];
    if head.to_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body(body).ok_or_else(|| "观察接口 chunked 响应无法解析".to_string())
    } else {
        Ok(String::from_utf8_lossy(body).to_string())
    }
}

fn extract_observation_ips(val: &Value) -> Result<Vec<String>, String> {
    let mut ips: Vec<String> = Vec::new();
    let mut recognized = false;
    if let Some(arr) = val.get("resolvers").and_then(|v| v.as_array()) {
        recognized = true;
        for x in arr {
            if let Some(s) = x.as_str() {
                ips.push(s.to_string());
            } else if let Some(s) = x.get("ip").and_then(|v| v.as_str()) {
                ips.push(s.to_string());
            }
        }
    }
    if let Some(arr) = val.get("observations").and_then(|v| v.as_array()) {
        recognized = true;
        for x in arr {
            if let Some(s) = x.get("ip").and_then(|v| v.as_str()).or_else(|| x.as_str()) {
                ips.push(s.to_string());
            }
        }
    }
    if let Some(arr) = val.get("ips").and_then(|v| v.as_array()) {
        recognized = true;
        for x in arr {
            if let Some(s) = x.as_str() {
                ips.push(s.to_string());
            }
        }
    }
    if !recognized {
        return Err("观察接口返回的 JSON 缺少 resolvers / observations / ips 字段".into());
    }
    Ok(dedupe(&ips))
}

fn fetch_authoritative_observations(
    cfg: &AuthoritativeConfig,
    fqdn: &str,
) -> Result<Vec<String>, String> {
    let mut u =
        url::Url::parse(&cfg.api_url).map_err(|e| format!("权威 DNS 观察接口地址非法：{}", e))?;
    u.query_pairs_mut().append_pair("name", fqdn);
    let text = http_get_text(u.as_str(), Duration::from_secs(3))?;
    let val: Value =
        serde_json::from_str(&text).map_err(|e| format!("观察接口返回的 JSON 无法解析：{}", e))?;
    extract_observation_ips(&val)
}

fn evaluate_link_resolvers(
    resolver_ips: &[String],
    expected: &[&'static Provider],
) -> (String, Vec<String>, Vec<String>, Vec<String>, String) {
    let expected_names = if expected.is_empty() {
        "未确定预期上游".to_string()
    } else {
        expected
            .iter()
            .map(|p| p.name)
            .collect::<Vec<_>>()
            .join(" / ")
    };
    if resolver_ips.is_empty() {
        return (
            STATUS_UNKNOWN.to_string(),
            vec![],
            vec![],
            vec![],
            "权威 DNS 没有记录到递归解析器来源 IP，无法确认查询最终经过哪个 DNS 解析器。"
                .to_string(),
        );
    }
    if expected.is_empty() {
        return (
            STATUS_UNKNOWN.to_string(),
            vec![],
            vec![],
            dedupe(resolver_ips),
            "没有可对照的预期上游服务商，无法判断递归解析器是否符合预期。".to_string(),
        );
    }
    let mut matching: Vec<String> = Vec::new();
    let mut unexpected: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    for ip in dedupe(resolver_ips) {
        let c = classify_resolver_ip(&ip);
        if let Some(owner) = c.owner_id {
            if expected.iter().any(|p| p.id == owner) {
                matching.push(ip);
            } else {
                unexpected.push(ip);
            }
            continue;
        }
        match c.region_cn {
            Some(obs_cn) if expected.iter().all(|p| (p.region == "cn") != obs_cn) => {
                unexpected.push(ip)
            }
            _ => unknown.push(ip),
        }
    }
    let (status, summary) = if !unexpected.is_empty() {
        (
            STATUS_FAIL.to_string(),
            format!(
                "权威 DNS 观察到的递归解析器 IP（{}）不符合预期上游 {}：查询没有全部经过预期解析器。",
                unexpected.join(" / "),
                expected_names
            ),
        )
    } else if matching.is_empty() && unknown.is_empty() {
        (
            STATUS_UNKNOWN.to_string(),
            "没有可判定的递归解析器记录。".to_string(),
        )
    } else if !unknown.is_empty() {
        (
            STATUS_UNKNOWN.to_string(),
            format!(
                "权威 DNS 观察到的递归解析器 IP 中，{} 可以确认属于预期上游 {}，但 {} 无法可靠归属，不能判定为安全。",
                matching.join(" / "),
                expected_names,
                unknown.join(" / ")
            ),
        )
    } else {
        (
            STATUS_SAFE.to_string(),
            format!(
                "权威 DNS 观察到的递归解析器 IP（{}）全部属于预期上游 {}，没有发现查询被其他解析器接走。",
                matching.join(" / "),
                expected_names
            ),
        )
    };
    (status, matching, unexpected, unknown, summary)
}

fn mode_plan(ctx: &LeakContext, is_local: bool) -> Vec<Value> {
    let runtime = ctx.runtime;
    let active_mode = if is_local {
        if ctx.local_split {
            format!(
                "local_split_{}",
                if ctx.unknown_policy.is_empty() {
                    "domestic"
                } else {
                    ctx.unknown_policy.as_str()
                }
            )
        } else {
            "local_single".to_string()
        }
    } else if runtime_str(runtime, "mode") == "direct" {
        "system_direct_doh".to_string()
    } else {
        "unencrypted".to_string()
    };
    let foreign = ctx.upstream_local.or(ctx.active);
    let domestic = ctx.domestic_local.or(foreign);
    let mut plan = Vec::new();
    for (mode, label, expected) in [
        ("system_direct_doh", "系统级 DoH", ctx.active),
        ("local_single", "本地 DNS 转发（单上游）", foreign),
        (
            "local_split_domestic",
            "本地 DNS 转发（智能分流 · 未知域名国内优先）",
            domestic,
        ),
        (
            "local_split_foreign",
            "本地 DNS 转发（智能分流 · 未知域名国外优先）",
            foreign,
        ),
        (
            "local_split_privacy",
            "本地 DNS 转发（智能分流 · 未知域名隐私优先）",
            foreign,
        ),
    ] {
        plan.push(json!({
            "mode": mode,
            "label": label,
            "expected_provider_id": expected.map(|p| p.id),
            "expected_provider_name": expected.map(|p| p.name),
            "executed": active_mode == mode,
        }));
    }
    plan
}

fn link_unavailable_checks(reason: &str, detail: Value) -> (Vec<Value>, Value) {
    let title_service = "自有权威 DNS 测试服务";
    let mut checks = Vec::new();
    checks.push(check(
        "link_service",
        title_service,
        STATUS_UNKNOWN,
        reason,
        "部署自有权威 DNS 测试域和记录查询接口，并设置环境变量 DNSSHIELD_AUTHORITATIVE_DOMAIN 与 DNSSHIELD_AUTHORITATIVE_API 后再检测。",
        vec![
            item("B. DNS 链路检测目前只完成了检测接口和客户端逻辑，没有可用的自有权威 DNS 测试服务。", "info"),
            item("B 项尚未完成，不能用 A 项本地配置检查代替完整外部 DNS 泄露检测。", "info"),
        ],
        Some(detail.clone()),
    ));
    for (id, title, tip) in [
        (
            "link_ipv4",
            "IPv4 DNS 链路实测",
            "未执行：没有可用的自有权威 DNS 测试服务，无法记录 IPv4 查询经过的递归解析器来源 IP。",
        ),
        (
            "link_ipv6",
            "IPv6 DNS 链路实测",
            "未执行：没有可用的自有权威 DNS 测试服务，无法记录 IPv6 查询经过的递归解析器来源 IP。",
        ),
        (
            "link_modes",
            "不同 DNS 工作模式的链路实测",
            "未执行：没有可用的自有权威 DNS 测试服务，无法按当前 DNS 工作模式核对实际递归解析器。",
        ),
    ] {
        checks.push(check(
            id,
            title,
            STATUS_UNKNOWN,
            tip,
            "",
            vec![item("状态：未知（尚未完成）", "info")],
            Some(detail.clone()),
        ));
    }
    (checks, detail)
}

fn build_link_checks(ctx: &LeakContext, is_local: bool) -> (Vec<Value>, Value) {
    let mode_label = if is_local {
        if ctx.local_split {
            format!(
                "本地 DNS 转发（智能分流，未知域名策略 {}）",
                if ctx.unknown_policy.is_empty() {
                    "domestic"
                } else {
                    ctx.unknown_policy.as_str()
                }
            )
        } else {
            "本地 DNS 转发（单上游）".to_string()
        }
    } else if runtime_str(ctx.runtime, "mode") == "direct" {
        "系统级 DoH".to_string()
    } else {
        "未启用加密 DNS".to_string()
    };
    let plan = mode_plan(ctx, is_local);
    let meta_base = json!({
        "available": false,
        "configured": false,
        "completed": false,
        "mode": mode_label,
        "mode_plan": plan,
        "families": ["ipv4", "ipv6"],
        "required_env": [AUTHORITATIVE_DOMAIN_ENV, AUTHORITATIVE_API_ENV],
        "note": "B 项用于验证系统解析器实际经过的递归 DNS 链路；若没有自有权威 DNS 测试服务，必须标记为未知，不能默认安全。",
    });
    if ctx.simulated {
        return link_unavailable_checks(
            "演示模式不执行真实的外部权威 DNS 链路检测，B 项尚未完成。",
            meta_base,
        );
    }
    if !ctx.online {
        return link_unavailable_checks(
            "本次检测没有联网，无法执行外部权威 DNS 链路检测。",
            meta_base,
        );
    }
    let Some(cfg) = authoritative_config() else {
        return link_unavailable_checks(
            "尚未配置自有权威 DNS 测试服务（未设置 DNSSHIELD_AUTHORITATIVE_DOMAIN / DNSSHIELD_AUTHORITATIVE_API），随机子域名链路检测尚未完成。",
            meta_base,
        );
    };

    let expected = expected_providers_for_domain(ctx, is_local, &cfg.base_domain);
    let expected_ids: Vec<&str> = expected.iter().map(|p| p.id).collect();
    let expected_names: Vec<&str> = expected.iter().map(|p| p.name).collect();
    let mut checks: Vec<Value> = Vec::new();
    let mut family_results: Vec<Value> = Vec::new();
    let mut service_ok = true;

    for (family, qtype, want_v6, suffix) in
        [("ipv4", "A", false, "a"), ("ipv6", "AAAA", true, "aaaa")]
    {
        let query_name = random_link_name(&cfg.base_domain, suffix);
        flush_dns_cache();
        let (system_ips, system_error) = resolve_system_family(&query_name, want_v6, 4.0);
        std::thread::sleep(Duration::from_millis(250));
        match fetch_authoritative_observations(&cfg, &query_name) {
            Ok(observed) => {
                log::info!(
                    "dns leak link test family={} mode={} expected={} observed_count={}",
                    family,
                    mode_label,
                    expected_ids.join(","),
                    observed.len()
                );
                let (status, matching, unexpected, unknown_ips, summary) =
                    evaluate_link_resolvers(&observed, &expected);
                let mut items: Vec<Value> = Vec::new();
                items.push(item(format!("测试子域名（随机）：{}", query_name), "info"));
                items.push(item(
                    format!(
                        "预期上游服务商：{}",
                        if expected_names.is_empty() {
                            "未确定".into()
                        } else {
                            expected_names.join(" / ")
                        }
                    ),
                    "info",
                ));
                if system_ips.is_empty() {
                    let reason = system_error
                        .clone()
                        .unwrap_or_else(|| "没有返回解析结果".into());
                    items.push(item(
                        format!("Windows 系统解析器{}：{}", qtype, reason),
                        "info",
                    ));
                } else {
                    items.push(item(
                        format!(
                            "Windows 系统解析器{}返回：{}",
                            qtype,
                            system_ips.join(" / ")
                        ),
                        "ok",
                    ));
                }
                for ip in &matching {
                    items.push(item(
                        format!("权威 DNS 观察到的递归解析器 IP：{}（属于预期上游）", ip),
                        "ok",
                    ));
                }
                for ip in &unexpected {
                    items.push(item(
                        format!("权威 DNS 观察到的递归解析器 IP：{}（不属于预期上游）", ip),
                        "bad",
                    ));
                }
                for ip in &unknown_ips {
                    items.push(item(
                        format!("权威 DNS 观察到的递归解析器 IP：{}（无法可靠归属）", ip),
                        "info",
                    ));
                }
                if observed.is_empty() {
                    items.push(item("权威 DNS 没有记录到任何递归解析器来源 IP", "info"));
                }
                let advice = if status == STATUS_FAIL {
                    "检查是否有 VPN、代理或路由器把系统 DNS 转到别的解析器；确认当前 DNS 工作模式和预期上游后重新检测。"
                } else if status == STATUS_UNKNOWN {
                    "确认自有权威 DNS 测试域、观察接口和当前网络可用；无法验证的链路不会被判定为安全。"
                } else {
                    ""
                };
                let detail = json!({
                    "family": family,
                    "qtype": qtype,
                    "query_name": query_name,
                    "expected_provider_ids": expected_ids,
                    "expected_provider_names": expected_names,
                    "system_ips": system_ips,
                    "system_error": system_error,
                    "observer_resolver_ips": observed,
                    "matching": matching,
                    "unexpected": unexpected,
                    "unknown": unknown_ips,
                });
                checks.push(check(
                    &format!("link_{}", family),
                    &format!("{} DNS 链路实测", qtype),
                    &status,
                    &summary,
                    advice,
                    items,
                    Some(detail.clone()),
                ));
                family_results.push(json!({
                    "family": family,
                    "qtype": qtype,
                    "status": status,
                    "status_label": status_label(&status),
                    "summary": summary,
                    "detail": detail,
                }));
            }
            Err(e) => {
                service_ok = false;
                log::warn!(
                    "dns leak link test family={} mode={} observer_error={}",
                    family,
                    mode_label,
                    e
                );
                checks.push(check(
                    &format!("link_{}", family),
                    &format!("{} DNS 链路实测", qtype),
                    STATUS_UNKNOWN,
                    &format!("未能从权威 DNS 观察接口读取 {} 的递归解析器记录：{}", query_name, e),
                    "确认自有权威 DNS 观察接口可以访问后重新检测；无法读取记录时不能判定为安全。",
                    vec![item(format!("测试子域名（随机）：{}", query_name), "info"), item(format!("观察接口错误：{}", e), "bad")],
                    Some(json!({ "family": family, "qtype": qtype, "query_name": query_name, "error": e })),
                ));
                family_results.push(json!({
                    "family": family,
                    "qtype": qtype,
                    "status": STATUS_UNKNOWN,
                    "status_label": status_label(STATUS_UNKNOWN),
                    "summary": format!("观察接口错误：{}", e),
                    "error": e,
                }));
            }
        }
    }

    let service_status = if service_ok {
        STATUS_SAFE
    } else {
        STATUS_UNKNOWN
    };
    checks.insert(
        0,
        check(
            "link_service",
            "自有权威 DNS 测试服务",
            service_status,
            if service_ok {
                "已配置自有权威 DNS 测试服务，并完成随机子域名查询与权威记录核对。"
            } else {
                "已配置自有权威 DNS 测试服务，但本次至少有一个协议族未能从观察接口读取记录。"
            },
            if service_ok { "" } else { "检查自有权威 DNS 测试域、观察接口和当前网络后重新检测。" },
            vec![item(format!("测试域：{}", cfg.base_domain), "info"), item("观察接口：已配置（不显示具体地址）", "info")],
            Some(json!({ "available": true, "configured": true, "completed": service_ok, "base_domain": cfg.base_domain })),
        ),
    );

    let statuses: Vec<&str> = family_results
        .iter()
        .filter_map(|r| r.get("status").and_then(|v| v.as_str()))
        .collect();
    let mode_status = if statuses.iter().any(|s| *s == STATUS_FAIL) {
        STATUS_FAIL
    } else if !service_ok || statuses.iter().any(|s| *s != STATUS_SAFE) {
        STATUS_UNKNOWN
    } else {
        STATUS_SAFE
    };
    let plan_items: Vec<Value> = plan
        .iter()
        .map(|m| {
            let label = m.get("label").and_then(|v| v.as_str()).unwrap_or("");
            let expected = m
                .get("expected_provider_name")
                .and_then(|v| v.as_str())
                .unwrap_or("未确定");
            let executed = m.get("executed").and_then(|v| v.as_bool()).unwrap_or(false);
            if executed {
                item(
                    format!("{}：本次实测当前模式，预期上游 {}", label, expected),
                    "ok",
                )
            } else {
                item(
                    format!("{}：未切换系统 DNS 实测，预期上游 {}", label, expected),
                    "info",
                )
            }
        })
        .collect();
    let mode_summary = match mode_status {
        STATUS_SAFE => format!("当前 DNS 工作模式（{}）的 IPv4 / IPv6 链路均已实测并与预期上游一致；其他模式没有切换系统 DNS 实测。", mode_label),
        STATUS_FAIL => format!("当前 DNS 工作模式（{}）的链路实测发现解析器与预期上游不一致。", mode_label),
        _ => format!("当前 DNS 工作模式（{}）的链路实测未全部通过或无法确认；无法确认的协议族不会被判定为安全。", mode_label),
    };
    checks.push(check(
        "link_modes",
        "不同 DNS 工作模式的链路实测",
        mode_status,
        &mode_summary,
        if mode_status == STATUS_SAFE {
            ""
        } else {
            "确认当前生效模式和上游配置；到「DNS 设置」或「代理与诊断」核对后再检测。"
        },
        plan_items,
        Some(json!({ "mode": mode_label, "mode_plan": plan, "families": family_results })),
    ));

    let external_meta = json!({
        "available": true,
        "configured": true,
        "completed": service_ok,
        "mode": mode_label,
        "family_results": family_results,
        "mode_plan": plan,
        "note": "权威 DNS 观察到的是递归解析器来源 IP，不是浏览器访问网站时的公网出口 IP；B 项只覆盖系统解析器实际发出的查询链路。",
    });
    (checks, external_meta)
}

// ============================================================ 系统解析器

/// 通过系统解析器（Windows DNS 客户端）解析指定协议族，带超时保护。
pub fn resolve_system_family(
    name: &str,
    want_v6: bool,
    timeout: f64,
) -> (Vec<String>, Option<String>) {
    let (tx, rx) = mpsc::channel::<Result<Vec<String>, String>>();
    let target = name.to_string();
    std::thread::spawn(move || {
        let result = (|| -> Result<Vec<String>, String> {
            let infos = (target.as_str(), 0u16)
                .to_socket_addrs()
                .map_err(|e| format!("解析失败: {}", e))?;
            let mut seen = HashSet::new();
            let mut ips = Vec::new();
            for info in infos {
                match (info.ip(), want_v6) {
                    (IpAddr::V6(v6), true) => {
                        let s = v6.to_string();
                        if seen.insert(s.clone()) {
                            ips.push(s);
                        }
                    }
                    (IpAddr::V4(v4), false) => {
                        let s = v4.to_string();
                        if seen.insert(s.clone()) {
                            ips.push(s);
                        }
                    }
                    _ => {}
                }
            }
            Ok(ips)
        })();
        let _ = tx.send(result);
    });
    match rx.recv_timeout(Duration::from_secs_f64(timeout.max(0.5))) {
        Ok(Ok(ips)) => (ips, None),
        Ok(Err(e)) => (Vec::new(), Some(e)),
        Err(_) => (
            Vec::new(),
            Some(format!("系统解析超时（超过 {:.0} 秒）", timeout)),
        ),
    }
}

/// 通过系统解析器解析 IPv4，带超时保护。
pub fn resolve_system_ips(name: &str, timeout: f64) -> (Vec<String>, Option<String>) {
    resolve_system_family(name, false, timeout)
}

// ============================================================ C. DNS 出口检测

struct EgressObservation {
    simulated: bool,
    online: bool,
    system_ips: Vec<String>,
    system_error: Option<String>,
    expected: Option<&'static Provider>,
    doh_ips: Vec<String>,
    doh_error: Option<String>,
}

fn build_egress_checks(ctx: &LeakContext, is_local: bool) -> (Vec<Value>, Value) {
    let expected_echo: Option<&'static Provider> =
        expected_providers_for_domain(ctx, is_local, ONLINE_ECHO_NAME)
            .into_iter()
            .next();
    let mut obs = EgressObservation {
        simulated: ctx.simulated,
        online: ctx.online && !ctx.simulated,
        system_ips: Vec::new(),
        system_error: None,
        expected: expected_echo,
        doh_ips: Vec::new(),
        doh_error: None,
    };
    if obs.online {
        flush_dns_cache();
        let (sys_ips, sys_err) = resolve_system_ips(ONLINE_ECHO_NAME, 5.0);
        obs.system_ips = dedupe(&sys_ips);
        obs.system_error = sys_err;
        if let Some(p) = expected_echo {
            let probe_ip = p.effective_probe_ips().first().copied().unwrap_or("");
            let route = if is_local {
                ctx.route.clone()
            } else {
                ProxyRoute::Direct
            };
            match probe::doh_lookup_a(
                probe_ip,
                p.probe_host,
                p.probe_path,
                ONLINE_ECHO_NAME,
                3.0,
                &route,
            ) {
                Ok(ips) => obs.doh_ips = dedupe(&ips),
                Err(e) => obs.doh_error = Some(format!("{}: {}", e.code, e.error)),
            }
        }
    }

    let provider_check = check_dns_provider(ctx, is_local);
    let resolver_check = check_resolver_ip(ctx, is_local, &obs);
    let network_check = check_resolver_network(&obs);
    let region_check = check_egress_region(ctx, is_local, &obs);

    let egress_info = json!({
        "provider": provider_check.get("detail").cloned().unwrap_or(Value::Null),
        "resolver": resolver_check.get("detail").cloned().unwrap_or(Value::Null),
        "resolver_network": network_check.get("detail").cloned().unwrap_or(Value::Null),
        "region_compare": region_check.get("detail").cloned().unwrap_or(Value::Null),
        "note": "权威 DNS 服务器或回显服务观察到的是递归解析器来源 IP，不是浏览器访问网站时的公网出口 IP，两者不能混为一谈。",
    });
    let checks = vec![provider_check, resolver_check, network_check, region_check];
    (checks, egress_info)
}

fn check_dns_provider(ctx: &LeakContext, is_local: bool) -> Value {
    let runtime = ctx.runtime;
    let mode = if is_local {
        if ctx.local_split {
            "local_split"
        } else {
            "local_single"
        }
    } else if runtime_str(runtime, "mode") == "direct" {
        "system_doh"
    } else {
        "none"
    };
    let mut items: Vec<Value> = Vec::new();
    items.push(item(
        format!(
            "工作模式：{}",
            match mode {
                "local_split" => "本地 DNS 转发（智能分流）",
                "local_single" => "本地 DNS 转发（单上游）",
                "system_doh" => "系统级 DoH",
                _ => "未启用加密 DNS",
            }
        ),
        "info",
    ));
    if is_local {
        if let Some(p) = ctx.upstream_local.or(ctx.active) {
            items.push(item(
                format!("境外 / 主要上游：{}（{}）", p.name, p.doh_display()),
                "ok",
            ));
        } else {
            items.push(item("本地 DNS 转发没有选定上游服务商", "bad"));
        }
        if ctx.local_split {
            if let Some(d) = ctx.domestic_local {
                items.push(item(
                    format!("国内上游：{}（{}）", d.name, d.doh_display()),
                    "ok",
                ));
            } else {
                items.push(item("智能分流未选定国内上游", "info"));
            }
            if let Some(p) = ctx.upstream_local.or(ctx.active) {
                let policy = match ctx.unknown_policy.as_str() {
                    "foreign" => "未知域名国外优先",
                    "privacy" => "未知域名隐私优先（不向国内 DNS 发送）",
                    _ => "未知域名国内优先",
                };
                items.push(item(
                    format!("未知域名策略：{}；域名分流基准：{}", policy, p.name),
                    "info",
                ));
            }
        }
    } else if let Some(p) = ctx.active {
        items.push(item(
            format!("DNS 上游服务商：{}（{}）", p.name, p.doh_display()),
            "ok",
        ));
        if !runtime_bool(runtime, "encrypted") {
            items.push(item(
                "加密 DNS 尚未生效，实际查询可能没有使用该服务商",
                "bad",
            ));
        }
    } else {
        items.push(item("没有开启或选中 DNS 上游服务商", "bad"));
    }
    let status = if is_local {
        if ctx.upstream_local.or(ctx.active).is_some() && runtime_bool(runtime, "encrypted") {
            STATUS_SAFE
        } else {
            STATUS_UNKNOWN
        }
    } else if ctx.active.is_some() && runtime_bool(runtime, "encrypted") {
        STATUS_SAFE
    } else {
        STATUS_UNKNOWN
    };
    let summary: String = match status {
        STATUS_SAFE => "已确认当前 DNS 上游服务商。".to_string(),
        _ => "当前 DNS 上游服务商尚未确认或加密通道未生效。".to_string(),
    };
    let detail = json!({
        "mode": mode,
        "provider_id": if is_local { ctx.upstream_local.or(ctx.active).map(|p| p.id) } else { ctx.active.map(|p| p.id) },
        "provider_name": if is_local { ctx.upstream_local.or(ctx.active).map(|p| p.name) } else { ctx.active.map(|p| p.name) },
        "domestic_provider_id": if is_local && ctx.local_split { ctx.domestic_local.map(|p| p.id) } else { None },
        "domestic_provider_name": if is_local && ctx.local_split { ctx.domestic_local.map(|p| p.name) } else { None },
        "unknown_policy": if is_local && ctx.local_split { Some(ctx.unknown_policy.clone()) } else { None },
    });
    check(
        "dns_provider",
        "DNS 上游服务商",
        status,
        &summary,
        if status == STATUS_SAFE {
            ""
        } else {
            "到「DNS 设置」或「代理与诊断」确认上游服务商已启用。"
        },
        items,
        Some(detail),
    )
}

fn same_v4_subnet(a: &str, b: &str) -> bool {
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) => {
            let ao = a.octets();
            let bo = b.octets();
            ao[0] == bo[0] && ao[1] == bo[1] && ao[2] == bo[2]
        }
        _ => false,
    }
}

fn check_resolver_ip(_ctx: &LeakContext, _is_local: bool, obs: &EgressObservation) -> Value {
    let title = "实际递归 DNS 解析器 IP";
    let note_item = item(
        "说明：下面是递归解析器访问回显域名时的来源 IP，不是浏览器访问网站时的公网出口 IP。",
        "info",
    );
    if obs.simulated {
        return check(
            "resolver_ip",
            title,
            STATUS_UNKNOWN,
            "演示模式不会伪造递归解析器 IP 查询结果。",
            "请在真实网络环境下重新检测。",
            vec![note_item],
            Some(json!({ "simulated": true, "is_browser_public_ip": false })),
        );
    }
    if !obs.online {
        return check(
            "resolver_ip",
            title,
            STATUS_UNKNOWN,
            "本次检测没有联网，无法观察实际递归解析器 IP。",
            "连上网后重新检测。",
            vec![note_item],
            Some(json!({ "online": false, "is_browser_public_ip": false })),
        );
    }
    if obs.system_ips.is_empty() {
        let reason = obs
            .system_error
            .clone()
            .unwrap_or_else(|| "没有返回解析结果".into());
        return check(
            "resolver_ip",
            title,
            STATUS_UNKNOWN,
            &format!(
                "系统解析器解析 {} 失败（{}），无法确认实际递归解析器 IP。",
                ONLINE_ECHO_NAME, reason
            ),
            "先确认电脑能正常上网，再检测一次；系统自己都解析不了域名时，无法验证 DNS 出口。",
            vec![note_item],
            Some(json!({
                "echo_name": ONLINE_ECHO_NAME,
                "system_resolver_ips": [],
                "system_error": reason,
                "observed_by": "akamai_whoami_public_echo",
                "is_browser_public_ip": false,
            })),
        );
    }
    let sys_text = obs.system_ips.join(" / ");
    let mut items: Vec<Value> = vec![
        item(
            format!("系统解析路径（回显观察到的递归解析器 IP）：{}", sys_text),
            "ok",
        ),
        note_item,
    ];
    let Some(p) = obs.expected else {
        return check(
            "resolver_ip",
            title,
            STATUS_UNKNOWN,
            &format!("已观察到系统解析路径的递归解析器 IP（{}），但没有可对照的预期上游服务商，无法判断是否符合预期。", sys_text),
            "先启用一个加密 DNS 上游，再检测一次。",
            items,
            Some(json!({
                "echo_name": ONLINE_ECHO_NAME,
                "observed_by": "akamai_whoami_public_echo",
                "system_resolver_ips": obs.system_ips,
                "expected_provider_id": null,
                "expected_provider_name": null,
                "expected_resolver_ips": obs.doh_ips,
                "expected_error": obs.doh_error,
                "matches": null,
                "is_browser_public_ip": false,
            })),
        );
    };
    if let Some(err) = &obs.doh_error {
        return check(
            "resolver_ip",
            title,
            STATUS_UNKNOWN,
            &format!("已观察到系统解析路径的递归解析器 IP（{}），但通过预期上游 {} 查询失败（{}），无法判断是否符合预期。", sys_text, p.name, err),
            "确认预期上游的加密 DNS 当前可连通，再检测一次；缺少对照结果时不能判定为安全。",
            items,
            Some(json!({
                "echo_name": ONLINE_ECHO_NAME,
                "observed_by": "akamai_whoami_public_echo",
                "system_resolver_ips": obs.system_ips,
                "expected_provider_id": p.id,
                "expected_provider_name": p.name,
                "expected_resolver_ips": [],
                "expected_error": err,
                "matches": null,
                "is_browser_public_ip": false,
            })),
        );
    }
    if obs.doh_ips.is_empty() {
        return check(
            "resolver_ip",
            title,
            STATUS_UNKNOWN,
            &format!("已观察到系统解析路径的递归解析器 IP（{}），但预期上游 {} 没有返回可用的解析器 IP，无法判断是否符合预期。", sys_text, p.name),
            "确认预期上游的加密 DNS 能正常返回结果，再检测一次。",
            items,
            Some(json!({
                "echo_name": ONLINE_ECHO_NAME,
                "observed_by": "akamai_whoami_public_echo",
                "system_resolver_ips": obs.system_ips,
                "expected_provider_id": p.id,
                "expected_provider_name": p.name,
                "expected_resolver_ips": [],
                "matches": null,
                "is_browser_public_ip": false,
            })),
        );
    }
    let doh_text = obs.doh_ips.join(" / ");
    items.push(item(
        format!(
            "预期上游 {}（回显观察到的递归解析器 IP）：{}",
            p.name, doh_text
        ),
        "ok",
    ));
    let same = obs.system_ips.iter().any(|ip| obs.doh_ips.contains(ip));
    let same_subnet = !same
        && obs
            .system_ips
            .iter()
            .any(|s| obs.doh_ips.iter().any(|d| same_v4_subnet(s, d)));
    let same_org = {
        let ranges = egress_v4_cidrs(p.id);
        !ranges.is_empty()
            && obs.system_ips.iter().all(|ip| ip_in_v4_cidrs(ip, ranges))
            && obs.doh_ips.iter().all(|ip| ip_in_v4_cidrs(ip, ranges))
    };
    let matched = same || same_subnet || same_org;
    let (status, summary) = if matched {
        if same {
            (
                STATUS_SAFE,
                format!(
                    "系统解析路径观察到的递归解析器 IP（{}）与经 {} 查询时观察到的递归解析器 IP（{}）一致，符合预期。",
                    sys_text, p.name, doh_text
                ),
            )
        } else if same_org {
            (
                STATUS_SAFE,
                format!(
                    "系统解析路径与 {} 查询观察到的递归解析器 IP（{} / {}）同属 {} 的网络，只是节点不同，符合预期。",
                    p.name, sys_text, doh_text, p.name
                ),
            )
        } else {
            (
                STATUS_SAFE,
                format!(
                    "系统解析路径与 {} 查询观察到的递归解析器 IP（{} / {}）在同一 /24 网段，符合预期。",
                    p.name, sys_text, doh_text
                ),
            )
        }
    } else {
        (
            STATUS_FAIL,
            format!(
                "系统解析路径观察到的递归解析器 IP（{}）与预期上游 {} 观察到的 IP（{}）不一致，系统查询可能没有走预期上游。",
                sys_text, p.name, doh_text
            ),
        )
    };
    for (text, st) in [
        (
            format!("是否符合预期：{}", if matched { "是" } else { "否" }),
            if matched { "ok" } else { "bad" },
        ),
        (
            format!("实际递归解析器 IP：{}", sys_text),
            if matched { "ok" } else { "bad" },
        ),
    ] {
        items.push(item(text, st));
    }
    check(
        "resolver_ip",
        title,
        status,
        &summary,
        if matched {
            ""
        } else {
            "检查是否有 VPN、路由器或其他网卡的 DNS 在回答系统查询；确认「DNS 设置」或本地转发的上游后重新检测。"
        },
        items,
        Some(json!({
            "echo_name": ONLINE_ECHO_NAME,
            "observed_by": "akamai_whoami_public_echo",
            "system_resolver_ips": obs.system_ips,
            "expected_provider_id": p.id,
            "expected_provider_name": p.name,
            "expected_resolver_ips": obs.doh_ips,
            "matches": matched,
            "same_subnet": same_subnet,
            "same_org": same_org,
            "is_browser_public_ip": false,
            "note": "这里比较的是递归解析器来源 IP，不是浏览器访问网站的公网出口 IP。",
        })),
    )
}

fn check_resolver_network(obs: &EgressObservation) -> Value {
    let title = "递归解析器所属网络或地区";
    if obs.simulated {
        return check(
            "resolver_network",
            title,
            STATUS_UNKNOWN,
            "演示模式无法识别真实递归解析器的网络或地区。",
            "",
            vec![],
            Some(json!({ "simulated": true })),
        );
    }
    let all_ips = dedupe(&[obs.system_ips.clone(), obs.doh_ips.clone()].concat());
    if all_ips.is_empty() {
        return check(
            "resolver_network",
            title,
            STATUS_UNKNOWN,
            "没有观察到可归属的递归解析器 IP，无法识别其所属网络或地区。",
            "",
            vec![],
            Some(json!({ "resolvers": [] })),
        );
    }
    let classes: Vec<ResolverClass> = all_ips.iter().map(|ip| classify_resolver_ip(ip)).collect();
    let mut items: Vec<Value> = Vec::new();
    let mut unresolved = 0usize;
    for c in &classes {
        let known = c.owner_id.is_some() || c.region_cn.is_some();
        if !known {
            unresolved += 1;
        }
        items.push(item(
            format!(
                "{} → {}（识别方式：{}）",
                c.ip,
                c.region_label,
                match c.source {
                    "provider_ranges" => "已知服务商网段",
                    "geoip" => "内置 GeoIP 判断中国大陆/境外",
                    _ => "无法可靠识别",
                }
            ),
            if known { "ok" } else { "info" },
        ));
    }
    items.push(item("说明：这里显示的是递归解析器的网络归属或粗略地区，不是网站看到的用户公网 IP；无法可靠识别时标为未知。", "info"));
    let status = if unresolved == 0 {
        STATUS_SAFE
    } else {
        STATUS_UNKNOWN
    };
    let summary = if unresolved == 0 {
        format!("已识别 {} 个递归解析器 IP 的网络/地区归属。", classes.len())
    } else {
        format!(
            "有 {} 个递归解析器 IP 无法可靠识别网络/地区，不能把它们当作已验证。",
            unresolved
        )
    };
    check(
        "resolver_network",
        title,
        status,
        &summary,
        if unresolved == 0 {
            ""
        } else {
            "内置规则只覆盖已知服务商网段和中国大陆/境外 GeoIP；无法识别的网络不会默认判定为安全。"
        },
        items,
        Some(json!({ "resolvers": classes.iter().map(resolver_class_json).collect::<Vec<_>>() })),
    )
}

fn parse_cloudflare_trace(text: &str) -> (Option<String>, Option<String>) {
    let mut ip: Option<String> = None;
    let mut loc: Option<String> = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("loc=") {
            loc = Some(v.trim().to_uppercase());
        }
    }
    (ip, loc)
}

fn egress_consistency(resolver_regions: &[Option<bool>], exit_is_cn: bool) -> &'static str {
    if resolver_regions.iter().any(|r| r.is_none()) {
        return "unknown";
    }
    if resolver_regions
        .iter()
        .any(|r| r.map(|cn| cn != exit_is_cn).unwrap_or(false))
    {
        "mismatch"
    } else if exit_is_cn {
        "consistent_cn"
    } else {
        "consistent_outside"
    }
}

fn check_egress_region(ctx: &LeakContext, is_local: bool, obs: &EgressObservation) -> Value {
    let title = "DNS 出口与代理出口地区是否一致";
    if obs.simulated {
        return check(
            "egress_region",
            title,
            STATUS_UNKNOWN,
            "演示模式不会访问外部回显接口，无法比较 DNS 出口地区与代理/当前出口地区。",
            "",
            vec![],
            Some(json!({ "simulated": true })),
        );
    }
    if !obs.online {
        return check(
            "egress_region",
            title,
            STATUS_UNKNOWN,
            "本次检测没有联网，无法比较 DNS 出口地区与代理/当前出口地区。",
            "",
            vec![],
            Some(json!({ "online": false })),
        );
    }
    let resolver_ips = dedupe(&[obs.system_ips.clone(), obs.doh_ips.clone()].concat());
    if resolver_ips.is_empty() {
        return check(
            "egress_region",
            title,
            STATUS_UNKNOWN,
            "没有观察到递归解析器 IP，无法比较 DNS 出口地区与代理/当前出口地区。",
            "",
            vec![],
            Some(json!({ "resolvers": [] })),
        );
    }
    let route = if is_local {
        ctx.route.clone()
    } else {
        ProxyRoute::Direct
    };
    let route_label = match &route {
        ProxyRoute::Local(_) => "本地代理出口",
        ProxyRoute::Transparent => "透明代理出口",
        ProxyRoute::Direct => "当前网络出口",
    };
    let classes: Vec<ResolverClass> = resolver_ips
        .iter()
        .map(|ip| classify_resolver_ip(ip))
        .collect();
    // 直接使用国内加密 DNS（例如系统级 DoH 的阿里 AliDNS / DNSPod）时，
    // 不需要访问境外回显接口来判断代理出口地区；境外接口在本地网络下可能被阻断，
    // 但 DNS 本身工作正常，不能因此把已受保护的状态判成未知。
    if matches!(route, ProxyRoute::Direct)
        && !classes.is_empty()
        && classes.iter().all(|c| c.region_cn == Some(true))
    {
        let mut items: Vec<Value> = classes
            .iter()
            .map(|c| {
                item(
                    format!("DNS 递归解析器 {} → {}", c.ip, c.region_label),
                    "ok",
                )
            })
            .collect();
        items.push(item(
            "当前未通过代理出口，DNS 解析器位于中国大陆，无需比较境外代理出口地区。",
            "info",
        ));
        return check(
            "egress_region",
            title,
            STATUS_SAFE,
            "当前使用中国大陆境内的 DNS 解析器，且未经过代理出口，地区一致。",
            "",
            items,
            Some(json!({
                "route": route.name(),
                "resolvers": classes.iter().map(resolver_class_json).collect::<Vec<_>>(),
                "comparison": "consistent_direct_cn",
            })),
        );
    }
    let trace =
        probe::https_get_text_via_route("1.1.1.1", "1.1.1.1", "/cdn-cgi/trace", 3.0, &route);
    let (exit_ip, exit_loc) = match &trace {
        Ok(text) => parse_cloudflare_trace(text),
        Err(e) => {
            return check(
                "egress_region",
                title,
                STATUS_UNKNOWN,
                &format!(
                    "无法获取{}的出口地区（{}: {}），因此不能比较 DNS 出口地区与出口地区是否一致。",
                    route_label, e.code, e.error
                ),
                "确认当前网络或代理可用后再检测；无法比较地区时不会默认判定为安全。",
                vec![item(
                    format!("无法读取 Cloudflare trace：{}", e.error),
                    "info",
                )],
                Some(json!({
                    "route": route.name(),
                    "error_code": e.code,
                    "error": e.error,
                    "resolver_ips": resolver_ips,
                    "comparison": "unknown",
                })),
            );
        }
    };
    let Some(loc) = exit_loc else {
        return check(
            "egress_region",
            title,
            STATUS_UNKNOWN,
            &format!(
                "{}回显结果缺少地区代码，无法比较 DNS 出口地区与出口地区是否一致。",
                route_label
            ),
            "",
            vec![],
            Some(
                json!({ "route": route.name(), "exit_ip": exit_ip, "resolver_ips": resolver_ips, "comparison": "unknown" }),
            ),
        );
    };
    let exit_is_cn = loc == "CN";
    let mut items: Vec<Value> = Vec::new();
    items.push(item(
        format!(
            "{} IP：{}（地区代码 {}，来源 Cloudflare trace；不是递归解析器 IP）",
            route_label,
            exit_ip.clone().unwrap_or_else(|| "未知".into()),
            loc
        ),
        "info",
    ));
    for c in &classes {
        items.push(item(
            format!("DNS 递归解析器 {} → {}", c.ip, c.region_label),
            if c.region_cn.is_some() { "ok" } else { "info" },
        ));
    }
    items.push(item(
        "说明：DNS 出口看的是递归解析器 IP，代理出口看的是访问外网时的公网 IP，两者不能混为一谈。",
        "info",
    ));
    if classes.iter().any(|c| c.region_cn.is_none()) {
        return check(
            "egress_region",
            title,
            STATUS_UNKNOWN,
            "部分递归解析器地区无法可靠识别，不能比较 DNS 出口地区与代理出口地区是否一致。",
            "内置 GeoIP 无法识别该解析器 IP 的地区，因此不默认判定为一致。",
            items,
            Some(json!({
                "route": route.name(),
                "exit": { "ip": exit_ip, "country_code": loc, "is_cn": exit_is_cn, "source": "cloudflare_trace" },
                "resolvers": classes.iter().map(resolver_class_json).collect::<Vec<_>>(),
                "comparison": "unknown",
            })),
        );
    }
    let regions: Vec<Option<bool>> = classes.iter().map(|c| c.region_cn).collect();
    let comparison = egress_consistency(&regions, exit_is_cn);
    let (status, summary) = if comparison == "mismatch" {
        let mismatched: Vec<&ResolverClass> = classes
            .iter()
            .filter(|c| c.region_cn.map(|cn| cn != exit_is_cn).unwrap_or(false))
            .collect();
        (
            STATUS_WARN,
            format!(
                "DNS 出口地区与{}地区不一致：递归解析器位于{}，而出口地区代码是 {}。",
                route_label,
                mismatched
                    .iter()
                    .map(|c| c.region_label.clone())
                    .collect::<Vec<_>>()
                    .join("、"),
                loc
            ),
        )
    } else if exit_is_cn {
        (
            STATUS_SAFE,
            format!(
                "DNS 递归解析器与{}都在中国大陆（出口地区代码 CN）。",
                route_label
            ),
        )
    } else {
        (
            STATUS_SAFE,
            format!(
                "DNS 递归解析器与{}都在中国大陆以外（出口地区代码 {}），地区一致。",
                route_label, loc
            ),
        )
    };
    check(
        "egress_region",
        title,
        status,
        &summary,
        if status == STATUS_WARN {
            "如果希望 DNS 出口与代理出口地区一致，检查代理节点、分流规则和 DNS 上游。"
        } else {
            ""
        },
        items,
        Some(json!({
            "route": route.name(),
            "exit": { "ip": exit_ip, "country_code": loc, "is_cn": exit_is_cn, "source": "cloudflare_trace" },
            "resolvers": classes.iter().map(resolver_class_json).collect::<Vec<_>>(),
            "comparison": comparison,
            "note": "DNS 出口由递归解析器 IP 判断，代理出口由访问外网时的公网 IP 判断，两者不能混为一谈。",
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::get_provider;

    #[test]
    fn status_labels_cover_four_states() {
        assert_eq!(status_label(STATUS_SAFE), "安全");
        assert_eq!(status_label(STATUS_WARN), "警告");
        assert_eq!(status_label(STATUS_FAIL), "失败");
        assert_eq!(status_label(STATUS_UNKNOWN), "未知");
        assert_eq!(status_label("pass"), "未知");
    }

    #[test]
    fn dimension_status_never_defaults_to_safe() {
        assert_eq!(status_from_counts(0, 0, 0, 0), STATUS_UNKNOWN);
        assert_eq!(status_from_counts(1, 0, 0, 1), STATUS_UNKNOWN);
        assert_eq!(status_from_counts(0, 1, 0, 1), STATUS_WARN);
        assert_eq!(status_from_counts(1, 1, 1, 1), STATUS_FAIL);
        assert_eq!(status_from_counts(2, 0, 0, 0), STATUS_SAFE);
    }

    #[test]
    fn google_different_egress_ips_are_same_org() {
        let ranges = egress_v4_cidrs("google");
        assert!(ip_in_v4_cidrs("172.253.211.16", ranges));
        assert!(ip_in_v4_cidrs("172.217.43.155", ranges));
        assert!(!ip_in_v4_cidrs("221.5.88.88", ranges));
    }

    #[test]
    fn cloudflare_ranges_are_recognized() {
        let ranges = egress_v4_cidrs("cloudflare");
        assert!(ip_in_v4_cidrs("1.1.1.1", ranges));
        assert!(ip_in_v4_cidrs("172.71.10.20", ranges));
        assert!(!ip_in_v4_cidrs("8.8.8.8", ranges));
    }

    #[test]
    fn classify_known_provider_resolver() {
        let c = classify_resolver_ip("172.253.211.16");
        assert_eq!(c.owner_id, Some("google"));
        assert_eq!(c.region_cn, Some(false));
    }

    #[test]
    fn authoritative_probe_names_are_random_and_in_base_domain() {
        let a = random_link_name("leak.example.com", "a");
        let b = random_link_name("leak.example.com", "a");
        assert_ne!(a, b);
        assert!(a.ends_with(".leak.example.com"));
        assert!(a.contains("-a."));
        assert!(a.starts_with('l'));
    }

    #[test]
    fn link_evaluation_pass_fail_unknown() {
        let google = get_provider("google").unwrap();
        let cloudflare = get_provider("cloudflare").unwrap();

        let (st, matching, bad, unk, _) =
            evaluate_link_resolvers(&["172.253.211.16".into()], &[google]);
        assert_eq!(st, STATUS_SAFE);
        assert_eq!(matching.len(), 1);
        assert!(bad.is_empty() && unk.is_empty());

        let (st, _, bad, _, _) = evaluate_link_resolvers(&["1.1.1.1".into()], &[google]);
        assert_eq!(st, STATUS_FAIL);
        assert_eq!(bad, vec!["1.1.1.1".to_string()]);

        let (st, _, _, unk, _) = evaluate_link_resolvers(&["203.0.113.77".into()], &[google]);
        assert_eq!(st, STATUS_UNKNOWN);
        assert_eq!(unk.len(), 1);

        let (st, _, _, _, _) = evaluate_link_resolvers(&[], &[google]);
        assert_eq!(st, STATUS_UNKNOWN);

        let (st, _, _, _, _) = evaluate_link_resolvers(&["172.253.211.16".into()], &[cloudflare]);
        assert_eq!(st, STATUS_FAIL);

        // 部分命中、部分未知：不能判定安全。
        let (st, _, _, _, _) =
            evaluate_link_resolvers(&["172.253.211.16".into(), "203.0.113.77".into()], &[google]);
        assert_eq!(st, STATUS_UNKNOWN);
    }

    #[test]
    fn extract_observations_supports_common_shapes() {
        let a =
            extract_observation_ips(&json!({"resolvers": ["1.1.1.1", "172.253.211.16"]})).unwrap();
        assert_eq!(a, vec!["1.1.1.1".to_string(), "172.253.211.16".to_string()]);
        let b = extract_observation_ips(
            &json!({"observations": [{"ip": "9.9.9.9"}, {"ip": "9.9.9.9"}]}),
        )
        .unwrap();
        assert_eq!(b, vec!["9.9.9.9".to_string()]);
        assert!(extract_observation_ips(&json!({"unexpected": 1})).is_err());
    }

    #[test]
    fn cloudflare_trace_parsing() {
        let (ip, loc) = parse_cloudflare_trace("fl=1\nip=203.0.113.9\nloc=US\n");
        assert_eq!(ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(loc.as_deref(), Some("US"));
        let (ip, loc) = parse_cloudflare_trace("garbage");
        assert!(ip.is_none() && loc.is_none());
    }

    #[test]
    fn authoritative_client_queries_name_and_parses_resolvers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(
                req.starts_with("GET /observe?"),
                "unexpected request: {}",
                req
            );
            assert!(
                req.contains("name=abc.leak.example.com"),
                "missing name query: {}",
                req
            );
            let body = r#"{"observations":[{"ip":"172.253.211.16"},{"ip":"172.253.211.16"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });
        let cfg = AuthoritativeConfig {
            base_domain: "leak.example.com".into(),
            api_url: format!("http://{}/observe", addr),
        };
        let ips = fetch_authoritative_observations(&cfg, "abc.leak.example.com").unwrap();
        assert_eq!(ips, vec!["172.253.211.16".to_string()]);
        server.join().unwrap();
    }

    fn context_for<'a>(
        runtime: &'a Value,
        live: &'a LiveSystem,
        route: ProxyRoute,
    ) -> LeakContext<'a> {
        LeakContext {
            runtime,
            live,
            active: None,
            managed_provider: None,
            upstream_local: None,
            domestic_local: None,
            local_running: true,
            local_split: false,
            unknown_policy: "domestic-first".into(),
            managed: true,
            simulated: false,
            live_error: None,
            route,
            online: false,
        }
    }

    fn fake_dns_reply(query: &[u8]) -> Vec<u8> {
        let mut r = query.to_vec();
        if r.len() >= 4 {
            r[2] = 0x81;
            r[3] = 0x80;
        }
        r
    }

    #[test]
    fn local_dns_probe_tests_udp_and_tcp_independently() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let udp_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = udp.recv_from(&mut buf).unwrap();
            udp.send_to(&fake_dns_reply(&buf[..n]), peer).unwrap();
        });
        assert!(probe_local_dns(udp_addr, false, Duration::from_millis(500)).is_ok());
        // 同一个端口没有 TCP 监听，TCP 53 测试必须独立失败，不能因 UDP 成功就算通过。
        assert!(probe_local_dns(udp_addr, true, Duration::from_millis(200)).is_err());
        udp_thread.join().unwrap();

        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let tcp_thread = std::thread::spawn(move || {
            let (mut stream, _) = tcp.accept().unwrap();
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).unwrap();
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut q = vec![0u8; len];
            stream.read_exact(&mut q).unwrap();
            let reply = fake_dns_reply(&q);
            stream
                .write_all(&(reply.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        });
        assert!(probe_local_dns(tcp_addr, true, Duration::from_millis(500)).is_ok());
        assert!(probe_local_dns(tcp_addr, false, Duration::from_millis(150)).is_err());
        tcp_thread.join().unwrap();
    }

    #[test]
    fn ipv6_unavailable_is_not_a_warning_and_not_checked() {
        let runtime = json!({
            "mode": "local",
            "v6_expected": false,
            "v6_available": false,
            "v6_synced": false,
            "v6_listen_ready": false,
            "adapters": [{ "name": "WLAN", "has_v4": true, "has_v6": false, "ipv4": ["127.0.0.1"], "ipv6": [] }],
        });
        let live = LiveSystem::empty();
        let ctx = context_for(&runtime, &live, ProxyRoute::Direct);
        let bypass = check_ipv6_bypass(&runtime, &ctx, true);
        assert_eq!(bypass["status"], STATUS_SAFE);
        assert!(bypass["summary"]
            .as_str()
            .unwrap()
            .contains("不涉及 IPv6 绕过检查"));

        let family = check_adapters_family(&runtime, None, true, true);
        assert_eq!(family["status"], STATUS_SAFE);
        assert_eq!(family["detail"]["applicable"].as_bool(), Some(false));

        // 构建完整的本机检查列表时，未启用 IPv6 不应出现任何 IPv6 检查项。
        let checks = build_local_checks(&ctx, true);
        assert!(checks.iter().all(|c| {
            let id = c.get("id").and_then(|v| v.as_str()).unwrap_or("");
            id != "adapters_v6" && id != "ipv6"
        }));
    }

    #[test]
    fn ipv6_listener_failure_reported_and_never_counts_as_synced() {
        let runtime = json!({
            "mode": "local",
            "v6_expected": true,
            "v6_available": true,
            "v6_synced": false,
            "v6_listen_ready": false,
            "v6_listen_error": "IPv6 TCP 53 监听启动失败：拒绝访问",
            "adapters": [{
                "name": "WLAN", "description": "Realtek Wi-Fi", "has_v4": true, "has_v6": true,
                "ipv4": ["127.0.0.1"], "ipv6": ["2408:8207::10"], "has_v6_ip": true,
                "has_v6_route": false, "gateway_v6": ""
            }],
        });
        let live = LiveSystem::empty();
        let ctx = context_for(&runtime, &live, ProxyRoute::Direct);
        let family = check_adapters_family(&runtime, None, true, true);
        assert_eq!(family["status"], STATUS_FAIL);
        assert!(family["summary"].as_str().unwrap().contains("TCP 53"));
        assert!(family["summary"].as_str().unwrap().contains("::1"));

        let bypass = check_ipv6_bypass(&runtime, &ctx, true);
        assert_eq!(bypass["status"], STATUS_FAIL);
        assert!(bypass["summary"].as_str().unwrap().contains("TCP 53"));
        assert_eq!(bypass["detail"]["v6_listen_ready"], false);
    }

    #[test]
    fn transparent_proxy_flags_non_tun_ipv6_default_route() {
        let runtime = json!({
            "mode": "local",
            "v6_expected": true,
            "v6_available": true,
            "v6_synced": true,
            "v6_listen_ready": true,
            "adapters": [{
                "name": "以太网", "description": "Realtek PCIe GbE", "has_v4": true, "has_v6": true,
                "ipv4": ["127.0.0.1"], "ipv6": ["::1"], "has_v6_ip": true,
                "has_v6_route": true, "gateway_v6": "fe80::1"
            }],
        });
        let live = LiveSystem::empty();
        let ctx = context_for(&runtime, &live, ProxyRoute::Transparent);
        let r = check_ipv6_bypass(&runtime, &ctx, true);
        assert_eq!(r["status"], STATUS_FAIL);
        assert!(r["summary"].as_str().unwrap().contains("绕过透明代理"));
        assert_eq!(
            r["detail"]["route"]["default_route_adapters"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn virtual_adapters_warn_without_blocking_managed_physical_dns() {
        let runtime = json!({
            "mode": "local",
            "v6_expected": false,
            "v6_available": false,
            "v6_synced": false,
            "v6_listen_ready": false,
            "adapters": [
                {
                    "name": "WLAN", "description": "Intel Wi-Fi", "kind": "physical", "role": "wifi",
                    "manageable": true, "has_v4": true, "has_v6": false,
                    "ipv4": ["127.0.0.1"], "ipv6": []
                },
                {
                    "name": "Mihomo", "description": "Mihomo Tunnel", "kind": "vpn", "role": "tun",
                    "manageable": false, "has_v4": true, "has_v6": false,
                    "ipv4": ["198.18.0.2"], "ipv6": []
                }
            ],
        });
        let live = LiveSystem::empty();
        let ctx = context_for(&runtime, &live, ProxyRoute::Direct);

        let unmanaged = check_unmanaged_adapters(&runtime, None, true, true, true);
        assert_eq!(unmanaged["status"], STATUS_WARN);
        assert_eq!(
            unmanaged["detail"]["unmanaged"].as_array().unwrap().len(),
            0
        );
        assert_eq!(
            unmanaged["detail"]["unmanaged_virtual"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(unmanaged["summary"]
            .as_str()
            .unwrap()
            .contains("不会自动修改"));

        let unprotected = check_unprotected_dns(&ctx, true, true);
        assert_eq!(unprotected["status"], STATUS_WARN);
        assert_eq!(
            unprotected["detail"]["hard_issues"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert!(unprotected["detail"]["soft_issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("Mihomo")));

        // 可管理物理网卡的 DNS 检查不应被虚拟/VPN 网卡污染。
        let v4 = check_adapters_family(&runtime, None, true, false);
        assert_eq!(v4["status"], STATUS_SAFE);

        // 如果物理网卡自身 DNS 不符合预期，仍然必须判定失败。
        let bad_physical = json!({
            "mode": "local",
            "adapters": [{
                "name": "WLAN", "kind": "physical", "role": "wifi", "manageable": true,
                "has_v4": true, "has_v6": false, "ipv4": ["8.8.8.8"], "ipv6": []
            }],
        });
        let u2 = check_unmanaged_adapters(&bad_physical, None, true, true, true);
        assert_eq!(u2["status"], STATUS_FAIL);
        let bad_live = LiveSystem::empty();
        let ctx2 = context_for(&bad_physical, &bad_live, ProxyRoute::Direct);
        let p2 = check_unprotected_dns(&ctx2, true, true);
        assert_eq!(p2["status"], STATUS_FAIL);
    }

    #[test]
    fn only_unmanaged_adapters_never_reported_safe() {
        let runtime = json!({
            "mode": "local",
            "v6_expected": false,
            "v6_available": false,
            "adapters": [{
                "name": "vethernet (WSL)", "kind": "virtual", "role": "wsl", "manageable": false,
                "has_v4": true, "has_v6": false, "ipv4": ["172.20.0.1"], "ipv6": []
            }],
        });
        let family = check_adapters_family(&runtime, None, true, false);
        assert_eq!(family["status"], STATUS_WARN);
        assert!(family["summary"].as_str().unwrap().contains("未受管理"));
        let unmanaged = check_unmanaged_adapters(&runtime, None, true, true, true);
        assert_eq!(unmanaged["status"], STATUS_WARN);
    }

    #[test]
    fn ipv6_only_on_unmanaged_tun_is_warn_not_fail() {
        let runtime = json!({
            "mode": "local",
            "v6_expected": false,
            "v6_available": true,
            "v6_synced": false,
            "v6_listen_ready": true,
            "adapters": [{
                "name": "Mihomo", "description": "Mihomo Tunnel", "kind": "vpn", "role": "tun",
                "manageable": false, "has_v4": true, "has_v6": true,
                "ipv4": ["198.18.0.2"], "ipv6": ["198.18.0.2"],
                "has_v6_ip": true, "has_v6_route": true, "gateway_v6": "::"
            }],
        });
        let live = LiveSystem::empty();
        let ctx = context_for(&runtime, &live, ProxyRoute::Transparent);
        let r = check_ipv6_bypass(&runtime, &ctx, true);
        assert_eq!(r["status"], STATUS_WARN);
        assert!(r["summary"].as_str().unwrap().contains("未受管理"));
        let fam = check_adapters_family(&runtime, None, true, true);
        assert_eq!(fam["status"], STATUS_WARN);
    }

    #[test]
    fn egress_consistency_treats_both_outside_as_consistent() {
        assert_eq!(
            egress_consistency(&[Some(false), Some(false)], false),
            "consistent_outside"
        );
        assert_eq!(egress_consistency(&[Some(true)], true), "consistent_cn");
        assert_eq!(egress_consistency(&[Some(true)], false), "mismatch");
        assert_eq!(egress_consistency(&[Some(false)], true), "mismatch");
        // 任一解析器地区无法识别时不能被当作一致。
        assert_eq!(egress_consistency(&[Some(false), None], false), "unknown");
        assert_eq!(egress_consistency(&[None], false), "unknown");
    }

    #[test]
    fn live_trace_via_local_socks5_optional() {
        let Ok(port) = std::env::var("DNSSHIELD_TEST_PROXY_PORT") else {
            return;
        };
        let Ok(port) = port.trim().parse::<u16>() else {
            return;
        };
        let cfg = crate::proxy::ProxyConfig {
            enabled: true,
            kind: "socks5".into(),
            host: "127.0.0.1".into(),
            port,
            username: String::new(),
            password: None,
            mode: "proxy".into(),
        };
        let route = cfg.route();
        let text =
            probe::https_get_text_via_route("1.1.1.1", "1.1.1.1", "/cdn-cgi/trace", 8.0, &route)
                .expect("通过本地 SOCKS5 代理读取 Cloudflare trace 失败");
        assert!(text.contains("ip="), "trace 响应缺少 ip 字段：{}", text);
    }
}
