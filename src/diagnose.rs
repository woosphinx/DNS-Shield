//! 网络诊断：域名解析 / DoH 节点直连与经代理的可达性检测。
#![allow(dead_code)]

use crate::probe;
use crate::providers::{get_provider, Provider};
use crate::proxy::{self, ProxyConfig, ProxyRoute};
use crate::system_backend::SimulationBackend;
use crate::util::{now_iso, round1};
use serde_json::{json, Value};

pub struct DiagnoseContext<'a> {
    pub active: Option<&'static Provider>,
    pub upstream_local: Option<&'static Provider>,
    pub proxy_cfg: &'a ProxyConfig,
    pub simulated: bool,
}

fn probe_result_json(
    ip: &str,
    host: &str,
    path: &str,
    route: &ProxyRoute,
    simulated: bool,
    provider_id: &str,
) -> Value {
    if simulated {
        let latency = match provider_id {
            "alidns" => Some(18.4),
            "dnspod" => Some(26.8),
            "cloudflare" => Some(64.2),
            "google" => Some(79.5),
            "quad9" => Some(118.7),
            "adguard" => Some(156.3),
            _ => None,
        };
        return match latency {
            Some(ms) => json!({
                "ok": true, "latency_ms": ms, "error_code": Value::Null, "error": Value::Null, "advice": Value::Null, "ip": ip,
            }),
            None => {
                let pe = probe::err("timeout", None);
                json!({
                    "ok": false, "latency_ms": Value::Null, "error_code": pe.code, "error": pe.error, "advice": pe.advice, "ip": ip,
                })
            }
        };
    }
    match probe::probe_once(ip, host, path, 4.0, route) {
        Ok(ms) => json!({
            "ok": true, "latency_ms": ms, "error_code": Value::Null, "error": Value::Null, "advice": Value::Null, "ip": ip,
        }),
        Err(e) => json!({
            "ok": false, "latency_ms": Value::Null, "error_code": e.code, "error": e.error, "advice": e.advice, "ip": ip,
        }),
    }
}

fn row_model(pid: &str) -> Option<&'static Provider> {
    get_provider(pid)
}

pub fn run(ctx: &DiagnoseContext) -> Value {
    let is_transparent = ctx.proxy_cfg.is_transparent();
    let proxy_route = ctx.proxy_cfg.route();
    let proxy_ep = proxy_route.endpoint().cloned();

    // 1. 代理端点检测（透明代理没有本地端口，出口验证由代理页/泄露检测单独显示）
    let proxy_endpoint = if is_transparent {
        json!({
            "enabled": true, "configured": true, "reachable": false, "transparent": true,
            "host": "", "port": 0, "type": "transparent",
            "error_code": "proxy_path_unverified",
            "error": "代理路径未验证",
            "advice": "透明代理模式没有本地端口；请确认 TUN / 透明代理已经接管发往境外 DNS 的流量。",
        })
    } else {
        match &proxy_ep {
            Some(ep) => match proxy::check_proxy_endpoint(ep, 2.5) {
                Ok(ms) => json!({
                    "enabled": true, "configured": true, "reachable": true, "latency_ms": ms,
                    "host": ep.host, "port": ep.port, "type": ep.kind,
                    "error_code": Value::Null, "error": Value::Null, "advice": Value::Null,
                }),
                Err(e) => json!({
                    "enabled": true, "configured": true, "reachable": false, "latency_ms": Value::Null,
                    "host": ep.host, "port": ep.port, "type": ep.kind,
                    "error_code": e.code, "error": e.error, "advice": e.advice,
                }),
            },
            None => {
                let configured = !ctx.proxy_cfg.host.trim().is_empty() && ctx.proxy_cfg.port != 0;
                let pe = probe::err("proxy_unreachable", None);
                json!({
                    "enabled": false, "configured": configured, "reachable": false, "latency_ms": Value::Null,
                    "host": ctx.proxy_cfg.host, "port": ctx.proxy_cfg.port, "type": ctx.proxy_cfg.kind,
                    "error_code": if ctx.proxy_cfg.enabled { Value::String(pe.code.clone()) } else { Value::Null },
                    "error": if ctx.proxy_cfg.enabled { Value::String("代理设置没填完整（地址或端口不对）".into()) } else { Value::Null },
                    "advice": if ctx.proxy_cfg.enabled { Value::String(pe.advice) } else { Value::Null },
                })
            }
        }
    };

    // 2. 选择探测目标：当前上游 + AliDNS + Cloudflare（去重）
    let mut target_ids: Vec<&'static str> = Vec::new();
    if let Some(p) = ctx.active.or(ctx.upstream_local) {
        target_ids.push(p.id);
    }
    for fixed in ["alidns", "cloudflare"] {
        if !target_ids.contains(&fixed) {
            target_ids.push(fixed);
        }
    }
    let mut rows = Vec::new();
    for pid in target_ids {
        let Some(p) = row_model(pid) else { continue };
        let ip = p
            .effective_probe_ips()
            .first()
            .copied()
            .unwrap_or("")
            .to_string();
        let direct_route = if is_transparent {
            ProxyRoute::Transparent
        } else {
            ProxyRoute::Direct
        };
        let direct = probe_result_json(
            &ip,
            p.probe_host,
            p.probe_path,
            &direct_route,
            ctx.simulated,
            p.id,
        );
        let via_proxy = match &proxy_ep {
            Some(ep) if json_bool(&proxy_endpoint, "reachable") => probe_result_json(
                &ip,
                p.probe_host,
                p.probe_path,
                &ProxyRoute::Local(ep.clone()),
                ctx.simulated,
                p.id,
            ),
            _ => Value::Null,
        };
        let is_current = ctx
            .active
            .or(ctx.upstream_local)
            .map(|c| c.id == p.id)
            .unwrap_or(false);
        rows.push(json!({
            "id": p.id,
            "name": p.name,
            "host": p.doh_display(),
            "ip": ip,
            "current": is_current,
            "direct": direct,
            "proxy": via_proxy,
        }));
    }

    // 3. 汇总
    let direct_total = rows.len();
    let direct_ok = rows
        .iter()
        .filter(|r| json_bool(&r["direct"], "ok"))
        .count();
    let proxy_rows: Vec<&Value> = rows.iter().filter(|r| r["proxy"].is_object()).collect();
    let proxy_total = proxy_rows.len();
    let proxy_ok = proxy_rows
        .iter()
        .filter(|r| json_bool(&r["proxy"], "ok"))
        .count();

    // 4. 生成排查建议
    let mut advice: Vec<String> = Vec::new();
    let proxy_reachable = json_bool(&proxy_endpoint, "reachable");
    let proxy_enabled = ctx.proxy_cfg.enabled && !is_transparent;
    if is_transparent {
        if direct_total > 0 && direct_ok == direct_total {
            advice.push("透明代理 / TUN 路径检查通过，所选 DNS 经透明代理访问正常。".into());
        } else {
            let any_unverified = rows
                .iter()
                .any(|r| r["direct"]["error_code"].as_str() == Some("proxy_path_unverified"));
            if any_unverified {
                advice.push("代理路径未验证：系统路由没有确认经过 TUN 网卡，或 TUN 路径不可用。请确认透明代理 / TUN 已开启并接管发往境外 DNS 的流量；DNS Shield 不会在代理路径未验证时直接连接境外 DNS。".into());
            } else {
                advice.push("透明代理路径存在，但部分 DNS 访问失败：检查代理节点能否访问对应 DNS，或者换一个节点。".into());
            }
        }
    }

    let cn_direct_ok = rows
        .iter()
        .any(|r| (r["id"] == "alidns" || r["id"] == "dnspod") && json_bool(&r["direct"], "ok"));
    let intl_rows: Vec<&Value> = rows
        .iter()
        .filter(|r| r["id"] != "alidns" && r["id"] != "dnspod")
        .collect();
    let intl_direct_ok = intl_rows.iter().any(|r| json_bool(&r["direct"], "ok"));
    let intl_direct_fail = intl_rows.iter().any(|r| {
        let code = r["direct"]["error_code"].as_str().unwrap_or("");
        matches!(code, "timeout" | "tls_reset" | "tls_timeout" | "reset")
    });

    if !is_transparent
        && direct_total > 0
        && direct_ok == direct_total
        && (!proxy_enabled || proxy_ok == proxy_total)
    {
        advice.push("当前网络直连各个 DNS 都正常，没发现需要额外检查的地方。".into());
    }
    if !is_transparent && cn_direct_ok && !intl_direct_ok && intl_direct_fail {
        advice.push("直连国内的 DNS 没问题，但国外的节点超时或者加密握手被重置。这通常是当前网络把国外的 443 端口拦了，不是程序坏了，也不是 DNS 地址填错了。配好并打开本地代理再试就行。".into());
    }
    if !proxy_enabled {
        let timeout_all = rows
            .iter()
            .all(|r| r["direct"]["error_code"].as_str().unwrap_or("") == "timeout");
        if timeout_all {
            advice.push("直连全部都超时了：先确认电脑有没有联网，或者这个网络是不是不让用 443 端口的加密 DNS。".into());
        }
    }
    if proxy_enabled && !proxy_reachable {
        let code = proxy_endpoint["error_code"].as_str().unwrap_or("");
        if code == "proxy_timeout" {
            advice.push("连代理端口超时了：确认代理软件已经打开，端口填对了（比如 Clash Verge 的混合端口一般是 7897）。".into());
        } else {
            advice.push("连不上本地代理：确认代理软件已经打开，地址和端口有没有填错。".into());
        }
    }
    if proxy_reachable && !proxy_enabled {
        advice.push(format!(
            "发现本地代理端口 {}（{}:{}）能连上，但代理开关还没打开。如果想通过代理访问国外的 DNS，请在上面把「启用本地代理」打开。",
            proxy_endpoint["port"], proxy_endpoint["host"], proxy_endpoint["port"]
        ));
    }
    if proxy_reachable && proxy_enabled {
        let mut saw_auth = false;
        let mut saw_reject = false;
        for r in &rows {
            if let Some(code) = r["proxy"]["error_code"].as_str() {
                if code == "proxy_auth" {
                    saw_auth = true;
                }
                if code == "proxy_reject" || code == "proxy_protocol" {
                    saw_reject = true;
                }
            }
        }
        if saw_auth {
            advice.push("代理认证没通过：检查一下代理设置里的用户名和密码对不对。".into());
        }
        if saw_reject {
            advice.push("代理不让连目标节点：检查代理软件的分流规则，或者换个节点。如果提示协议不对，确认一下代理类型（HTTP 还是 SOCKS5）和端口是不是匹配。".into());
        }
        let intl_proxy_ok = intl_rows.iter().any(|r| json_bool(&r["proxy"], "ok"));
        if !intl_direct_ok && intl_proxy_ok {
            advice.push("通过代理可以正常访问国外的 DNS（直连连不上）：建议用「本地 DNS 转发」，把上游选成国外的服务商。".into());
        }
        if proxy_total > 0 && proxy_ok == 0 && proxy_reachable {
            let codes: Vec<&str> = rows
                .iter()
                .filter_map(|r| r["proxy"]["error_code"].as_str())
                .collect();
            if !codes.is_empty() && !saw_auth && !saw_reject {
                advice.push(format!(
                    "代理端口能连上，但通过代理访问 DNS 也失败了（{}）：看看代理节点本身能不能用，或者换一个代理节点再试。",
                    codes[0]
                ));
            }
        }
    }
    if ctx.upstream_local.is_some() && !proxy_enabled && !intl_direct_ok {
        advice.push("本地 DNS 转发现在用的是国外上游，但本地代理没开，国外的上游可能连不上。把本地代理打开，或者换成国内的服务商。".into());
    }

    let found_ports = if ctx.simulated {
        vec![
            json!({ "host": "127.0.0.1", "port": 7897, "type": "http", "latency_ms": 0.4, "url": "http://127.0.0.1:7897" }),
        ]
    } else {
        proxy::scan_local_proxy_ports()
    };

    json!({
        "checked_at": now_iso(),
        "rows": rows,
        "summary": {
            "direct_ok": direct_ok,
            "direct_total": direct_total,
            "proxy_ok": proxy_ok,
            "proxy_total": proxy_total,
        },
        "advice": advice,
        "proxy_endpoint": proxy_endpoint,
        "found_ports": found_ports,
        "system_proxy": if ctx.simulated { json!({ "enabled": false, "server": "", "override": "" }) } else { proxy::read_system_proxy() },
        "env_proxy": proxy::read_env_proxy(),
    })
}

fn json_bool(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

pub fn _unused(_: &SimulationBackend, _: f64) -> f64 {
    round1(0.0)
}
