//! DNS 泄露检测：结合本机 DNS 配置审计与真实查询实测，评估是否存在 DNS 泄露风险。
#![allow(dead_code)]

use crate::probe;
use crate::providers::{normalize_doh_url, Provider};
use crate::proxy::ProxyEndpoint;
use crate::system_backend::LiveSystem;
use crate::util::{now_iso, round1};
use serde_json::{json, Value};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc;
use std::time::Duration;

pub const ONLINE_ECHO_NAME: &str = "whoami.akamai.net";

fn status_label(status: &str) -> &'static str {
    match status {
        "pass" => "通过",
        "warn" => "隐患",
        "fail" => "风险",
        _ => "跳过",
    }
}

fn dedupe(values: &[String]) -> Vec<String> {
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

fn check(
    check_id: &str,
    title: &str,
    status: &str,
    summary: &str,
    advice: &str,
    items: Vec<String>,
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

/// 检测上下文（由 core 在持有状态锁时组装后传入）。
pub struct LeakContext<'a> {
    pub runtime: &'a Value,
    pub live: &'a LiveSystem,
    pub active: Option<&'static Provider>,
    pub managed_provider: Option<&'static Provider>,
    pub upstream_local: Option<&'static Provider>,
    pub simulated: bool,
    pub live_error: Option<String>,
    pub proxy: Option<ProxyEndpoint>,
    pub online: bool,
}

pub fn run(ctx: &LeakContext) -> Value {
    let runtime = ctx.runtime;
    let active = ctx.active;
    let live_error = ctx.live_error.clone();
    let mode = runtime_str(runtime, "mode");
    let is_local = mode == "local";
    let active_for_probes: Option<&'static Provider> = if is_local { ctx.upstream_local.or(active) } else { active };

    let mut checks: Vec<Value> = Vec::new();

    if let Some(err) = &live_error {
        checks.push(check(
            "system_read",
            "读取系统网络状态",
            "fail",
            &format!("读取系统网络配置失败：{}", err),
            "点右上角刷新，或者重开一下程序。还不行的话，看看系统的 PowerShell 能不能正常用。",
            vec![],
            None,
        ));
    }

    checks.push(check_encrypted(runtime, active, ctx.upstream_local, is_local));
    checks.push(check_adapters(runtime, active, is_local));
    if is_local {
        checks.push(check(
            "doh_templates",
            "DoH 模板与禁止明文回退",
            "skip",
            "本地 DNS 转发模式下，系统里不写加密 DNS 规则，所有查询都由本地程序加密转发，所以这项不用查。",
            "",
            vec![],
            None,
        ));
    } else {
        checks.push(check_templates(ctx.live, active, runtime));
    }
    if is_local {
        checks.push(check(
            "strict_mode",
            "全局 DoH 强制模式",
            "skip",
            "本地 DNS 转发自己会把查询加密发出去，不靠系统的全局加密开关，所以这项不用查。",
            "",
            vec![],
            None,
        ));
    } else {
        checks.push(check_strict(runtime));
    }
    checks.push(check_smhnr(runtime, is_local));
    checks.push(check_ipv6(runtime, active, is_local));
    let proxy_for_probe = if is_local { ctx.proxy.as_ref() } else { None };
    checks.push(check_doh_probe(active_for_probes, ctx.simulated, runtime, is_local, proxy_for_probe));
    checks.push(check_egress(
        active_for_probes,
        ctx.online,
        ctx.simulated,
        runtime,
        ctx.proxy.as_ref(),
        is_local || mode == "direct",
        active.is_some() || is_local,
    ));

    let mut pass_count = 0;
    let mut warn_count = 0;
    let mut fail_count = 0;
    let mut skip_count = 0;
    for c in &checks {
        match c.get("status").and_then(|v| v.as_str()).unwrap_or("") {
            "pass" => pass_count += 1,
            "warn" => warn_count += 1,
            "fail" => fail_count += 1,
            "skip" => skip_count += 1,
            _ => {}
        }
    }

    let (verdict, title, summary) = if fail_count > 0 {
        let title = format!("有 {} 个地方可能会泄露 DNS 请求", fail_count);
        let summary = if warn_count > 0 {
            format!("另外还有 {} 项需要注意，具体看下面的列表。", warn_count)
        } else {
            String::new()
        };
        ("leaking", title, summary)
    } else if warn_count > 0 {
        let title = format!("有 {} 项设置不够稳妥", warn_count);
        let summary = format!("下面列出了这 {} 项问题，处理完再检测一次会更放心。", warn_count);
        ("attention", title, summary)
    } else if pass_count > 0 && skip_count <= 2 {
        let name = active_for_probes.map(|p| p.name.to_string());
        let summary = match name {
            Some(n) if !is_local => format!(
                "现在查询由 {} 加密转发，各网卡、系统加密设置有检查到的地方都没发现问题，没有发现 DNS 走明文或者被绕开的情况。",
                n
            ),
            Some(n) if is_local => format!(
                "现在查询由本地 DNS 转发交给 {} 加密转发，各网卡和实际连接都检查过了，没有发现 DNS 走明文或者被绕开的情况。",
                n
            ),
            _ => "没有发现 DNS 请求走明文或者被绕开。".into(),
        };
        ("protected", "没发现 DNS 泄露".to_string(), summary)
    } else {
        ("protected", "没发现 DNS 泄露".to_string(), "没有发现 DNS 请求走明文或者被绕开。".into())
    };

    json!({
        "checked_at": now_iso(),
        "verdict": verdict,
        "title": title,
        "summary": summary,
        "counts": { "pass": pass_count, "warn": warn_count, "fail": fail_count, "skip": skip_count },
        "pass_count": pass_count,
        "warn_count": warn_count,
        "fail_count": fail_count,
        "skip_count": skip_count,
        "checks": checks,
        "provider_id": active_for_probes.map(|p| p.id.to_string()),
        "provider_name": active_for_probes.map(|p| p.name.to_string()),
        "simulated": ctx.simulated,
        "online": ctx.online && !ctx.simulated,
        "live_error": live_error,
    })
}

fn check_encrypted(runtime: &Value, active: Option<&'static Provider>, upstream_local: Option<&'static Provider>, is_local: bool) -> Value {
    let advice_enable = "到「DNS 设置」里选一个服务商，点「启用」。如果电脑还没联网，先连上网再试。";
    if is_local {
        let running = runtime_bool(runtime, "encrypted");
        return match upstream_local.or(active) {
            _ if !running => check(
                "encrypted",
                "加密 DNS 有没有生效",
                "fail",
                "本地 DNS 转发没有在运行，现在系统发出去的域名查询没法加密。",
                "到「代理与诊断」重新开启本地 DNS 转发，或者改回系统自动 DNS。",
                vec![],
                None,
            ),
            Some(p) => check(
                "encrypted",
                "加密 DNS 有没有生效",
                "pass",
                &format!("本地 DNS 转发正在运行，系统把查询发给本机，再由程序通过 {} 加密转发出去。", p.name),
                "",
                vec![format!("系统 DNS：{}", fmt_servers(&str_list(runtime.get("active_dns_v4"))))],
                None,
            ),
            None => check(
                "encrypted",
                "加密 DNS 有没有生效",
                "fail",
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
        return check("encrypted", "加密 DNS 有没有生效", "fail", &summary, advice_enable, vec![], None);
    };
    if !encrypted {
        let text = format!(
            "系统 DNS 已经指到 {} 了，但加密设置没生效，查询还是可能走明文。",
            p.name
        );
        return check(
            "encrypted",
            "加密 DNS 有没有生效",
            "fail",
            &text,
            "回「DNS 设置」再点一次「重新应用」。还不行的话，确认系统是 Windows 11（Build 22000 及以上，也就是 21H2 起的所有版本）。",
            vec![format!("当前 DNS：{}", dns_now)],
            None,
        );
    }
    let mode = runtime_str(runtime, "doh_mode");
    let mode_text = if mode == "auto" { "强制加密（连不上时不会退回明文）" } else { "普通加密（连不上时可能退回明文）" };
    check(
        "encrypted",
        "加密 DNS 有没有生效",
        "pass",
        &format!(
            "已经通过 {} 加密查询，目前是{}。",
            p.name, mode_text
        ),
        "",
        vec![format!(" · {}", p.doh_display())],
        None,
    )
}

fn adapter_field<'a>(a: &'a Value, key: &str) -> Option<&'a Value> {
    a.get(key)
}

fn check_adapters(runtime: &Value, active: Option<&'static Provider>, is_local: bool) -> Value {
    let skip = "加密 DNS 没开，这块就不查了。";
    if !runtime_bool(runtime, "encrypted") {
        return check("adapters", "每张网卡的 DNS 是不是都改过来了", "skip", skip, "", vec![], None);
    }
    let adapters = runtime.get("adapters").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let Some(p) = active else {
        return check(
            "adapters",
            "每张网卡的 DNS 是不是都改过来了",
            "skip",
            skip,
            "",
            vec![],
            None,
        );
    };
    if adapters.is_empty() {
        return check(
            "adapters",
            "每张网卡的 DNS 是不是都改过来了",
            "fail",
            "没找到正在联网的网卡，没法确认 DNS 请求是从哪张网卡出去的。",
            "确认网络已经连上，然后再检测一次。",
            vec![],
            None,
        );
    }
    let (allowed4, allowed6, label): (Vec<&str>, Vec<&str>, &str) = if is_local {
        (vec!["127.0.0.1"], vec!["::1"], "本地 DNS 代理")
    } else {
        (p.servers_v4.to_vec(), p.servers_v6.to_vec(), p.name)
    };
    let mut problems: Vec<String> = Vec::new();
    let mut items: Vec<String> = Vec::new();
    for a in &adapters {
        let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let has_v4 = a.get("has_v4").and_then(|v| v.as_bool()).unwrap_or(false);
        let has_v6 = a.get("has_v6").and_then(|v| v.as_bool()).unwrap_or(false);
        let dns4 = str_list(a.get("ipv4"));
        let dns6 = str_list(a.get("ipv6"));
        if has_v4 {
            let value = fmt_servers(&dns4);
            let bad4: Vec<String> = dedupe(&dns4).into_iter().filter(|ip| !allowed4.contains(&ip.as_str())).collect();
            if dns4.is_empty() {
                items.push(format!("{} · IPv4：未设置（可能由 DHCP 下发）", name));
                problems.push(format!("网卡 {} 未设置 IPv4 DNS（可能由 DHCP 自动下发）", name));
            } else if !bad4.is_empty() {
                items.push(format!("{} · IPv4 → {}", name, value));
                problems.push(format!("网卡 {} 的 IPv4 DNS 包含非 {} 服务器：{}", name, label, bad4.join(" / ")));
            } else {
                items.push(format!("{} · IPv4 → {}", name, value));
            }
        }
        if has_v6 && !(is_local && true) {
            let value = fmt_servers(&dns6);
            let bad6: Vec<String> = dedupe(&dns6).into_iter().filter(|ip| !allowed6.contains(&ip.as_str())).collect();
            if dns6.is_empty() {
                if !is_local || p.servers_v6.len() > 0 || is_local {
                    let is_local_v6 = is_local;
                    if is_local_v6 {
                        // 本地模式下 IPv6 DNS 允许为空（仅 IPv6 旁路提示），保持与直连一致：空视为未同步
                    }
                }
                items.push(format!("{} · IPv6：没设置（可能从 IPv6 漏出去）", name));
                problems.push(format!("网卡 {} 未设置 IPv6 DNS（IPv6 解析可能走 DHCP 下发的服务器）", name));
            } else if !bad6.is_empty() {
                items.push(format!("{} · IPv6 → {}", name, value));
                problems.push(format!("网卡 {} 的 IPv6 DNS 包含非 {} 服务器：{}", name, label, bad6.join(" / ")));
            } else {
                items.push(format!("{} · IPv6 → {}", name, value));
            }
        }
    }
    if !problems.is_empty() {
        let summary = format!(
            "有 {} 处网卡的 DNS 没指到 {}，查询可能从这些地方走明文漏出去。",
            problems.len(),
            label
        );
        let advice = if is_local {
            "点「重新启用本地代理」把全部网卡同步一遍。如果电脑上有 VPN 或虚拟网卡，去它的设置里关掉自带的 DNS，再检测一次。"
        } else {
            "点「重新应用」把全部网卡同步一遍。如果电脑上有 VPN 或虚拟网卡，去它的设置里关掉自带的 DNS，再检测一次。"
        };
        return check(
            "adapters",
            "每张网卡的 DNS 是不是都改过来了",
            "fail",
            &summary,
            advice,
            items,
            Some(json!({ "problems": problems })),
        );
    }
    let summary = if is_local {
        format!(
            "正在联网的 {} 张网卡，DNS 都指到了本机的本地 DNS 转发。",
            adapters.len()
        )
    } else {
        format!(
            "正在联网的 {} 张网卡，IPv4 和 IPv6 的 DNS 都指到了 {}。",
            adapters.len(),
            p.name
        )
    };
    check("adapters", "每张网卡的 DNS 是不是都改过来了", "pass", &summary, "", items, None)
}

fn check_templates(live: &LiveSystem, active: Option<&'static Provider>, runtime: &Value) -> Value {
    let skip = "加密 DNS 没开，这块就不查了。";
    if !runtime_bool(runtime, "encrypted") || active.is_none() {
        return check("doh_templates", "系统里的加密 DNS 规则对不对", "skip", skip, "", vec![], None);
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
            "系统里的加密 DNS 规则对不对",
            "warn",
            "网卡上现在一个 DNS 服务器都没有，没法检查加密规则。",
            "点「重新应用」把全部网卡的 DNS 重新设一遍。",
            vec![],
            None,
        );
    }
    let target_template = normalize_doh_url(p.doh_url);
    let mut problems: Vec<String> = Vec::new();
    let mut items: Vec<String> = Vec::new();
    for server in &servers_in_use {
        let entry = live.doh_entries.iter().find(|e| &e.server == server);
        let Some(e) = entry else {
            items.push(format!("{}：没有登记加密地址", server));
            problems.push(format!("{} 没有登记加密地址，Windows 不会对它用加密 DNS", server));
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
        if e.allow_fallback {
            problems.push(format!("{}：允许连不上时退回明文", server));
            flags.push("允许退回明文");
        }
        let tpl = e.template.strip_prefix("https://").unwrap_or(&e.template).to_string();
        if flags.is_empty() {
            items.push(format!("{}：{} · 禁止 UDP 回退", server, tpl));
        } else {
            items.push(format!("{}：{}，{}", server, tpl, flags.join("，")));
        }
    }
    if !problems.is_empty() {
        let summary = format!(
            "检查到 {} 个问题：有 DNS 服务器的加密地址没配对，或者允许在加密失败时退回明文。",
            problems.len()
        );
        return check(
            "doh_templates",
            "系统里的加密 DNS 规则对不对",
            "fail",
            &summary,
            "点「重新应用」重新写一遍加密规则。别自己改网卡的 DNS，也别关掉系统的加密 DNS 开关。",
            items,
            Some(json!({ "problems": problems })),
        );
    }
    let summary = format!(
        "正在用的 {} 个 DNS 服务器都登记了 {} 的加密地址，也关掉了退回明文的选项。",
        servers_in_use.len(),
        p.name
    );
    check("doh_templates", "系统里的加密 DNS 规则对不对", "pass", &summary, "", items, None)
}

fn check_strict(runtime: &Value) -> Value {
    let skip = "加密 DNS 没开，这块就不查了。";
    if !runtime_bool(runtime, "encrypted") {
        return check("strict_mode", "加密连不上时会不会退回明文", "skip", skip, "", vec![], None);
    }
    match runtime_str(runtime, "doh_mode") {
        "auto" => check(
            "strict_mode",
            "加密连不上时会不会退回明文",
            "pass",
            "系统开的是强制加密：只要选了加密 DNS，就只用加密查询，连不上也不会偷偷改走明文。",
            "",
            vec![],
            None,
        ),
        "enabled" => check(
            "strict_mode",
            "加密连不上时会不会退回明文",
            "warn",
            "系统现在只是“允许加密”。加密查询失败时，Windows 可能退回明文查询。",
            "点「重新应用」切到强制加密。如果系统不支持，就多留意网络是不是稳定。",
            vec![],
            None,
        ),
        "disabled" => check(
            "strict_mode",
            "加密连不上时会不会退回明文",
            "fail",
            "系统的加密 DNS 被关掉了，查询会直接走明文。",
            "到「DNS 设置」里重新应用任意一个服务商，把系统的加密 DNS 开关重新打开。",
            vec![],
            None,
        ),
        _ => check(
            "strict_mode",
            "加密连不上时会不会退回明文",
            "warn",
            "读不到系统的加密 DNS 设置，没法确定失败时会不会退回明文。",
            "点右上角刷新，或者重开一下程序再检测。",
            vec![],
            None,
        ),
    }
}

fn check_smhnr(runtime: &Value, is_local: bool) -> Value {
    let skip = "加密 DNS 没开，这块就不查了。";
    if !runtime_bool(runtime, "encrypted") && !is_local {
        return check("smhnr", "多张网卡会不会同时乱发查询", "skip", skip, "", vec![], None);
    }
    if runtime_bool(runtime, "smhnr_disabled") {
        check(
            "smhnr",
            "多张网卡会不会同时乱发查询",
            "pass",
            "已经关掉了 Windows 的“智能多宿主解析”，电脑连着多张网卡或者 VPN 时，不会同时把查询发给别的 DNS。",
            "",
            vec![],
            None,
        )
    } else {
        check(
            "smhnr",
            "多张网卡会不会同时乱发查询",
            "warn",
            "Windows 的“智能多宿主解析”还开着。连着多张网卡或者 VPN 时，可能同时把查询发给别的 DNS。",
            "点「重新应用」把这个设置关掉（需要管理员权限）。",
            vec![],
            None,
        )
    }
}

fn check_ipv6(runtime: &Value, active: Option<&'static Provider>, is_local: bool) -> Value {
    let skip = "加密 DNS 没开，这块就不查了。";
    if !runtime_bool(runtime, "encrypted") {
        return check("ipv6", "IPv6 会不会绕开加密", "skip", skip, "", vec![], None);
    }
    if !runtime_bool(runtime, "v6_expected") {
        return check(
            "ipv6",
            "IPv6 会不会绕开加密",
            "pass",
            "当前网络没开 IPv6，不存在从 IPv6 绕过去的问题。",
            "",
            vec![],
            None,
        );
    }
    let target = if is_local {
        "本地 DNS 代理".to_string()
    } else {
        active.map(|p| p.name.to_string()).unwrap_or_default()
    };
    if runtime_bool(runtime, "v6_synced") {
        check(
            "ipv6",
            "IPv6 会不会绕开加密",
            "pass",
            &format!("支持 IPv6 的网卡，IPv6 DNS 也已经改成了 {}。", target),
            "",
            vec![],
            None,
        )
    } else {
        check(
            "ipv6",
            "IPv6 会不会绕开加密",
            "fail",
            "有些网卡的 IPv6 DNS 没改过来，走 IPv6 的查询可能会绕过加密。",
            "点「重新应用」把 IPv6 DNS 也同步一遍。如果平时不用 IPv6，也可以直接在系统网络设置里关掉。",
            vec![],
            None,
        )
    }
}

fn check_doh_probe(
    active: Option<&'static Provider>,
    simulated: bool,
    runtime: &Value,
    is_local: bool,
    proxy: Option<&ProxyEndpoint>,
) -> Value {
    let skip = if is_local {
        "本地 DNS 转发还没选上游，这次就不实际连了。"
    } else {
        "加密 DNS 没开，这次就不实际连了。"
    };
    if !runtime_bool(runtime, "encrypted") {
        return check("doh_probe", "实际连一次加密 DNS", "skip", skip, "", vec![], None);
    }
    let Some(p) = active else {
        return check("doh_probe", "实际连一次加密 DNS", "skip", skip, "", vec![], None);
    };
    if simulated {
        let latency: Option<f64> = match p.id {
            "alidns" => Some(18.4),
            "dnspod" => Some(26.8),
            "cloudflare" => Some(64.2),
            "google" => Some(79.5),
            "quad9" => Some(118.7),
            "adguard" => Some(156.3),
            _ => None,
        };
        return match latency {
            Some(ms) => {
                let s = format!("（演示模式）模拟经由 {} 加密查询了一次，延迟大约 {} ms。", p.name, ms);
                check(
                    "doh_probe",
                    "实际连一次加密 DNS",
                    "pass",
                    &s,
                    "",
                    vec![format!(" · HTTPS 443 正常")],
                    Some(json!({ "provider": p.id, "latency_ms": ms, "simulated": true })),
                )
            }
            None => {
                let pe = probe::err("timeout", None);
                let s = format!(
                    "（演示模式）连不上 {} 的加密 DNS：{}。加密用不了的时候，查询可能直接失败，也可能退回明文。",
                    p.name, pe.error
                );
                check(
                    "doh_probe",
                    "实际连一次加密 DNS",
                    "fail",
                    &s,
                    "看看现在网络是不是拦了 443 端口或者加密 DNS；去「测速」页换一个当前网络能连上的服务商，再重新应用。",
                    vec![],
                    Some(json!({ "provider": p.id, "error_code": pe.code, "error": pe.error, "simulated": true })),
                )
            }
        };
    }
    let result = probe::probe_provider(p, 3.0, proxy);
    let route_prefix = match proxy {
        Some(px) => format!("经本地代理 {} ", px.display()),
        None => String::new(),
    };
    if result.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let ms = result.get("latency_ms").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let server_ip = result.get("ip").and_then(|v| v.as_str()).unwrap_or("");
        let summary = format!(
            "{}实际经由 {} 加密查询了一次，能连上，延迟大约 {} ms。",
            route_prefix,
            p.name,
            round1(ms)
        );
        let mut items = vec![format!(" · HTTPS 443 正常")];
        if !server_ip.is_empty() {
            items.insert(0, format!("DoH 节点 {} · HTTPS 443 正常", server_ip));
            items.remove(1);
        }
        if let Some(px) = proxy {
            items.push(format!(" · 探测路由 {}", px.display()));
        }
        check(
            "doh_probe",
            "实际连一次加密 DNS",
            "pass",
            &summary,
            "",
            items,
            Some(json!({ "provider": p.id, "latency_ms": ms, "ip": server_ip, "via_proxy": proxy.map(|px| px.display()) })),
        )
    } else {
        let code = result.get("error_code").and_then(|v| v.as_str()).unwrap_or("timeout");
        let error_text = result.get("error").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let summary = format!(
            "{}连不上 {} 的加密 DNS：{}。加密用不了的时候，查询可能直接失败，也可能退回明文。",
            route_prefix, p.name, error_text
        );
        let advice = if proxy.is_some() {
            "本地 DNS 转发和这次测试走的是同一个本地代理。去代理软件里看看，当前节点或者分流规则能不能访问这个境外 DNS；也可以在「代理与诊断」里测试连接，或者换一个上游服务商。"
        } else if is_local {
            "本地 DNS 转发访问境外 DNS 前，得先开本地 HTTP / SOCKS5 代理。检查一下代理配置，再重新检测。"
        } else {
            "检查当前网络是否拦截 443 端口或 DoH；在「测速排行」中改选一个当前网络可用的服务商并重新应用。"
        };
        check(
            "doh_probe",
            "实际连一次加密 DNS",
            "fail",
            &summary,
            advice,
            vec![],
            Some(json!({ "provider": p.id, "error_code": code, "error": error_text, "via_proxy": proxy.map(|px| px.display()) })),
        )
    }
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

/// 通过系统解析器（Windows DNS 客户端）解析域名，带超时保护。
pub fn resolve_system_ips(name: &str, timeout: f64) -> (Vec<String>, Option<String>) {
    let (tx, rx) = mpsc::channel::<Result<Vec<String>, String>>();
    let target = name.to_string();
    std::thread::spawn(move || {
        let result = (|| -> Result<Vec<String>, String> {
            let infos = (target.as_str(), 0u16)
                .to_socket_addrs()
                .map_err(|e| format!("{}: {}", "解析失败", e))?;
            let mut seen = std::collections::HashSet::new();
            let mut ips = Vec::new();
            for info in infos {
                if let IpAddr::V4(v4) = info.ip() {
                    let s = v4.to_string();
                    if seen.insert(s.clone()) {
                        ips.push(s);
                    }
                }
            }
            Ok(ips)
        })();
        let _ = tx.send(result);
    });
    match rx.recv_timeout(Duration::from_secs_f64(timeout.max(0.5))) {
        Ok(Ok(ips)) => (ips, None),
        Ok(Err(e)) => (Vec::new(), Some(e)),
        Err(_) => (Vec::new(), Some(format!("系统解析超时（超过 {:.0} 秒）", timeout))),
    }
}

/// 判断 IPv4 地址是否落在任意一个 CIDR 网段内（用于识别服务商自有网段）。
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

fn check_egress(
    active: Option<&'static Provider>,
    online: bool,
    simulated: bool,
    runtime: &Value,
    proxy: Option<&ProxyEndpoint>,
    has_encryption: bool,
    has_provider: bool,
) -> Value {
    let skip_off = "加密 DNS 没开，这块就不查了。";
    if !has_provider || !has_encryption || !runtime_bool(runtime, "encrypted") {
        return check("egress", "实际出口是不是所选服务商", "skip", skip_off, "", vec![], None);
    }
    if simulated {
        return check("egress", "实际出口是不是所选服务商", "skip", "演示模式下不去网上核对出口。", "", vec![], None);
    }
    if !online {
        return check("egress", "实际出口是不是所选服务商", "skip", "这次检测没有联网核对出口。", "", vec![], None);
    }
    let Some(p) = active else {
        return check("egress", "实际出口是不是所选服务商", "skip", skip_off, "", vec![], None);
    };
    if !runtime_bool(runtime, "encrypted") {
        return check("egress", "实际出口是不是所选服务商", "skip", "加密 DNS 还没生效，这次就不核对出口了。", "", vec![], None);
    }
    flush_dns_cache();
    let (system_ips, sys_error) = resolve_system_ips(ONLINE_ECHO_NAME, 5.0);
    if system_ips.is_empty() {
        let reason = sys_error.unwrap_or_else(|| "没有返回解析结果".into());
        let summary = format!(
            "系统 DNS 解析不了 {}（{}），这次没法核对查询到底是谁回答的。",
            ONLINE_ECHO_NAME, reason
        );
        return check(
            "egress",
            "实际出口是不是所选服务商",
            "warn",
            &summary,
            "先确认电脑能正常上网，再检测一次。如果系统自己都解析不了域名，看看 DNS 配置是不是有问题。",
            vec![],
            None,
        );
    }
    let probe_ip = p.effective_probe_ips().first().copied().unwrap_or("");
    match probe::doh_lookup_a(probe_ip, p.probe_host, p.probe_path, ONLINE_ECHO_NAME, 3.0, proxy) {
        Ok(doh_ips) if !doh_ips.is_empty() => {
            let sys_sorted: Vec<String> = dedupe(&system_ips);
            let doh_sorted: Vec<String> = dedupe(&doh_ips);
            let same = sys_sorted.iter().any(|ip| doh_sorted.contains(ip));
            // 同一 DoH 服务商可能因 Windows DNS 客户端与直连探测走的入口/节点不同而返回相邻的出口 IP
            // （例如 AliDNS 的 116.253.27.3 与 116.253.27.4）；同 /24 网段视为同一服务商出口，避免误报泄露。
            let same_subnet = !same
                && sys_sorted.iter().any(|s| {
                    doh_sorted.iter().any(|d| match (s.parse::<IpAddr>(), d.parse::<IpAddr>()) {
                        (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) => {
                            let ao = a.octets();
                            let bo = b.octets();
                            ao[0] == bo[0] && ao[1] == bo[1] && ao[2] == bo[2]
                        }
                        _ => false,
                    })
                });
            let same_org = {
                let ranges = crate::providers::egress_v4_cidrs(p.id);
                !ranges.is_empty()
                    && sys_sorted.iter().all(|ip| ip_in_v4_cidrs(ip, ranges))
                    && doh_sorted.iter().all(|ip| ip_in_v4_cidrs(ip, ranges))
            };
            let sys_text = sys_sorted.join(" / ");
            let doh_text = doh_sorted.join(" / ");
            if same || same_subnet || same_org {
                let summary = if same {
                    format!(
                        "系统查域名得到的出口 IP 是 {}，和 {} 加密查询的出口一样，说明查询确实是所选服务商回答的。",
                        sys_text, p.name
                    )
                } else if same_org {
                    format!(
                        "系统查域名的出口（{}）和 {} 加密查询的出口（{}）都属于 {} 自己的网络，只是节点不同，说明查询确实是所选服务商回答的。",
                        sys_text, p.name, doh_text, p.name
                    )
                } else {
                    let prefix = sys_sorted
                        .iter()
                        .find_map(|s| match s.parse::<IpAddr>() {
                            Ok(IpAddr::V4(v4)) => {
                                let o = v4.octets();
                                Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
                            }
                            _ => None,
                        })
                        .unwrap_or_default();
                    format!(
                        "系统查域名的出口（{}）和 {} 加密查询的出口（{}）在同一个网段 {}，可以确认是所选服务商回答的。",
                        sys_text, p.name, doh_text, prefix
                    )
                };
                check(
                    "egress",
                    "实际出口是不是所选服务商",
                    "pass",
                    &summary,
                    "",
                    vec![
                        format!("系统解析出口：{}", sys_text),
                        format!(" · {} 加密查询出口：{}", p.name, doh_text),
                    ],
                    Some(json!({ "echo_name": ONLINE_ECHO_NAME, "system_ips": sys_sorted, "doh_ips": doh_sorted, "same_subnet": same_subnet, "same_org": same_org })),
                )
            } else {
                check(
                    "egress",
                    "实际出口是不是所选服务商",
                    "fail",
                    &format!(
                        "系统解析出口（{}）和 {} 加密查询的出口（{}）对不上：可能有 VPN、路由器或者其他网卡的 DNS 在回答系统查询。",
                        sys_text, p.name, doh_text
                    ),
                    "把 VPN 或代理自带的独立 DNS 关掉，或者断开其他网络后再测一次；如果正在使用本地 DNS 转发 + 代理，请确认代理没有把 DNS 请求转到别的服务器，等几秒再测一次。",
                    vec![
                        format!("系统解析出口：{}", sys_text),
                        format!(" · {} 加密查询出口：{}", p.name, doh_text),
                    ],
                    Some(json!({ "echo_name": ONLINE_ECHO_NAME, "system_ips": sys_sorted, "doh_ips": doh_sorted })),
                )
            }
        }
        Ok(_) => {
            let summary = format!(
                "没能从 {} 的加密 DNS 拿到出口地址（没有 A 记录），这次没法核对出口。",
                p.name
            );
            check(
                "egress",
                "实际出口是不是所选服务商",
                "warn",
                &summary,
                "确认电脑能正常上网后再测一次。如果一直不行，换一个服务商重新应用再试。",
                vec![],
                None,
            )
        }
        Err(e) => {
            let summary = format!(
                "没能从 {} 的加密 DNS 拿到出口地址（{}: {}），这次没法核对出口。",
                p.name, e.code, e.error
            );
            check(
                "egress",
                "实际出口是不是所选服务商",
                "warn",
                &summary,
                "确认电脑能正常上网后再测一次。如果一直不行，换一个服务商重新应用再试。",
                vec![],
                Some(json!({ "error_code": e.code, "error": e.error })),
            )
        }
    }
}

#[cfg(test)]
mod egress_tests {
    use super::*;

    #[test]
    fn google_different_egress_ips_are_same_org() {
        let ranges = crate::providers::egress_v4_cidrs("google");
        assert!(ip_in_v4_cidrs("172.253.211.16", ranges));
        assert!(ip_in_v4_cidrs("172.217.43.155", ranges));
        assert!(!ip_in_v4_cidrs("221.5.88.88", ranges));
    }

    #[test]
    fn cloudflare_ranges_are_recognized() {
        let ranges = crate::providers::egress_v4_cidrs("cloudflare");
        assert!(ip_in_v4_cidrs("1.1.1.1", ranges));
        assert!(ip_in_v4_cidrs("172.71.10.20", ranges));
        assert!(!ip_in_v4_cidrs("8.8.8.8", ranges));
    }
}