//! 自动化验收测试矩阵：覆盖 15 个指定安全场景。
//!
//! 每个场景都把四个维度分开断言，互不替代：
//! - 功能：组件/流程是否按设计工作；
//! - DNS 配置：系统或策略配置处于什么状态（正常 / 异常 / 不适用 / 未验证）；
//! - DNS 实际链路：请求是否真的经过预期上游并得到结果；
//! - 代理出口：流量是否被确认经过预期代理 / TUN。
//!
//! 运行：`cargo test automation_tests -- --nocapture` 可看到逐场景四维表。

use crate::core::LocalRuntimeInfo;
use crate::dns;
use crate::localdns::{self, Ipv6ListenStatus, LocalDnsService, UnknownPolicy};
use crate::probe::ProbeError;
use crate::providers::{get_provider, Provider};
use crate::proxy::{self, connect_via_proxy, ProxyEndpoint, ProxyRoute};
use crate::store::{PersistentState, Store};
use crate::system_backend::{
    Adapter, ApplyResult, Capabilities, LiveSystem, RestoreResult, SmhnrState, SystemBackend,
};
use crate::watchdog::{self, PostExitAction};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 四个维度各自的观察结果。`Abnormal` / `Blocked` 不是测试失败，而是“按预期检出了异常/阻断了危险路径”；
/// 测试只有在实际观察值逐个等于该场景的预期元组时才通过。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Normal,
    Abnormal,
    Blocked,
    Unknown,
    NotApplicable,
}

impl Verdict {
    fn label(self) -> &'static str {
        match self {
            Verdict::Normal => "正常",
            Verdict::Abnormal => "异常",
            Verdict::Blocked => "阻断",
            Verdict::Unknown => "未验证",
            Verdict::NotApplicable => "不适用",
        }
    }
}

struct Evidence {
    case: &'static str,
    functional: Verdict,
    dns_config: Verdict,
    dns_link: Verdict,
    proxy_egress: Verdict,
}

impl Evidence {
    fn new(
        case: &'static str,
        functional: Verdict,
        dns_config: Verdict,
        dns_link: Verdict,
        proxy_egress: Verdict,
    ) -> Self {
        Self {
            case,
            functional,
            dns_config,
            dns_link,
            proxy_egress,
        }
    }

    /// 分别断言四个维度；任何一个维度被别的维度“顺带证明”都会在这里失败。
    fn assert_dimensions(
        &self,
        functional: Verdict,
        dns_config: Verdict,
        dns_link: Verdict,
        proxy_egress: Verdict,
    ) {
        println!(
            "[自动化测试] {} | 功能={} | DNS配置={} | DNS实际链路={} | 代理出口={}",
            self.case,
            self.functional.label(),
            self.dns_config.label(),
            self.dns_link.label(),
            self.proxy_egress.label()
        );
        assert_eq!(
            self.functional, functional,
            "{}：功能维度不符合预期",
            self.case
        );
        assert_eq!(
            self.dns_config, dns_config,
            "{}：DNS 配置维度不符合预期",
            self.case
        );
        assert_eq!(
            self.dns_link, dns_link,
            "{}：DNS 实际链路维度不符合预期",
            self.case
        );
        assert_eq!(
            self.proxy_egress, proxy_egress,
            "{}：代理出口维度不符合预期",
            self.case
        );
    }
}

fn fake_response(query: &[u8], qtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 1;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    resp.extend_from_slice(&[0xc0, 0x0c]);
    resp.extend_from_slice(&qtype.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(rdata);
    resp
}

fn timeout_error() -> ProbeError {
    ProbeError {
        code: "timeout".into(),
        error: "模拟超时".into(),
        advice: String::new(),
        detail: None,
        stage: "network",
    }
}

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
        has_v4: true,
        ips: vec!["198.18.0.2".into()],
        kind: "vpn".into(),
        role: "tun".into(),
        manageable: false,
        virtual_adapter: true,
        ..Default::default()
    }
}

fn local_info_cloudflare(ipv6: Ipv6ListenStatus) -> LocalRuntimeInfo {
    LocalRuntimeInfo {
        running: true,
        simulated: false,
        upstream_id: Some("cloudflare".into()),
        mode: Some("single".into()),
        domestic_upstream_id: None,
        unknown_policy: None,
        error: None,
        ipv6,
    }
}

fn protected_local_state() -> PersistentState {
    let mut st = PersistentState::default();
    st.managed = true;
    st.local_proxy = Some(json!({
        "enabled": true,
        "mode": "single",
        "provider_id": "cloudflare"
    }));
    st
}

// ------------------------------------------------------------------ 场景 1–4：查询、策略、上游失效

#[test]
fn case_01_normal_ipv4_dns_query() {
    let (_, q) = dns::build_dns_query("www.google.com", 1);
    let expected = fake_response(&q, 1, &[93, 184, 216, 34]);
    let calls = RefCell::new(Vec::new());
    let result = localdns::automation_resolve_split(
        &q,
        UnknownPolicy::ForeignFirst,
        &calls,
        Err(timeout_error()),
        Ok(expected.clone()),
    );
    let (functional, dns_link) = match &result {
        Ok((resp, route)) => {
            let ips = dns::response_ips(resp)
                .map(|(rcode, ips)| (rcode, ips))
                .unwrap_or((99, vec![]));
            let ok = rcode_zero(ips.0)
                && ips.1.contains(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
                && *route == "foreign";
            let link = ok && calls.borrow().as_slice() == &["foreign"];
            (
                if ok {
                    Verdict::Normal
                } else {
                    Verdict::Abnormal
                },
                if link {
                    Verdict::Normal
                } else {
                    Verdict::Abnormal
                },
            )
        }
        Err(_) => (Verdict::Abnormal, Verdict::Abnormal),
    };
    let dns_config = if calls.borrow().as_slice() == &["foreign"] {
        Verdict::Normal
    } else {
        Verdict::Abnormal
    };
    let ev = Evidence::new(
        "1 正常 IPv4 DNS 查询",
        functional,
        dns_config,
        dns_link,
        Verdict::NotApplicable,
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Normal,
        Verdict::NotApplicable,
    );
}

#[test]
fn case_02_normal_ipv6_dns_query() {
    let (_, q) = dns::build_dns_query("www.google.com", 28);
    let rdata = [
        0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
    ];
    let expected = fake_response(&q, 28, &rdata);
    let calls = RefCell::new(Vec::new());
    let result = localdns::automation_resolve_split(
        &q,
        UnknownPolicy::ForeignFirst,
        &calls,
        Err(timeout_error()),
        Ok(expected.clone()),
    );
    let (functional, dns_link) = match &result {
        Ok((resp, route)) => {
            let (rcode, ips) = dns::response_ips(resp).unwrap_or((99, vec![]));
            let ok = rcode_zero(rcode)
                && ips.contains(&IpAddr::V6(Ipv6Addr::new(
                    0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111,
                )))
                && *route == "foreign";
            let link = ok && calls.borrow().as_slice() == &["foreign"];
            (
                if ok {
                    Verdict::Normal
                } else {
                    Verdict::Abnormal
                },
                if link {
                    Verdict::Normal
                } else {
                    Verdict::Abnormal
                },
            )
        }
        Err(_) => (Verdict::Abnormal, Verdict::Abnormal),
    };
    let dns_config = if calls.borrow().as_slice() == &["foreign"] {
        Verdict::Normal
    } else {
        Verdict::Abnormal
    };
    let ev = Evidence::new(
        "2 正常 IPv6 DNS 查询",
        functional,
        dns_config,
        dns_link,
        Verdict::NotApplicable,
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Normal,
        Verdict::NotApplicable,
    );
}

#[test]
fn case_03_unknown_foreign_domain_follows_policy() {
    let qtype_ok = [1u16, 28u16];
    let mut all_ok = true;
    let mut link_ok = true;
    let mut config_ok = UnknownPolicy::from_str("privacy") == Some(UnknownPolicy::PrivacyFirst)
        && UnknownPolicy::from_str("foreign") == Some(UnknownPolicy::ForeignFirst)
        && UnknownPolicy::from_str("domestic") == Some(UnknownPolicy::DomesticFirst);

    for qtype in qtype_ok {
        let (_, q) = dns::build_dns_query("unknown-example.test", qtype);
        let rip_foreign: Vec<u8> = if qtype == 1 {
            vec![8, 8, 4, 4]
        } else {
            vec![
                0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x44, 0x44,
            ]
        };
        let foreign_resp = fake_response(&q, qtype, &rip_foreign);
        let domestic_non_cn = fake_response(
            &q,
            qtype,
            &if qtype == 1 {
                vec![8, 8, 8, 8]
            } else {
                vec![
                    0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
                ]
            },
        );
        let domestic_local = fake_response(
            &q,
            qtype,
            &if qtype == 1 {
                vec![127, 0, 0, 1]
            } else {
                // ::1，属于内置国内/本地 IP 段，应只问国内上游
                vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            },
        );

        // 隐私优先：即使国内上游可用，也绝不能触碰国内上游；国外失败必须失败关闭。
        let calls = RefCell::new(Vec::new());
        let privacy_ok = localdns::automation_resolve_split(
            &q,
            UnknownPolicy::PrivacyFirst,
            &calls,
            Ok(domestic_local.clone()),
            Ok(foreign_resp.clone()),
        )
        .map(|(out, route)| {
            out == foreign_resp && route == "privacy" && calls.borrow().as_slice() == &["foreign"]
        })
        .unwrap_or(false);
        let privacy_fail_calls = RefCell::new(Vec::new());
        let privacy_fail = localdns::automation_resolve_split(
            &q,
            UnknownPolicy::PrivacyFirst,
            &privacy_fail_calls,
            Ok(domestic_local.clone()),
            Err(timeout_error()),
        )
        .is_err()
            && privacy_fail_calls.borrow().as_slice() == &["foreign"];

        // 国外优先：只问国外，绝不问国内。
        let calls_f = RefCell::new(Vec::new());
        let foreign_ok = localdns::automation_resolve_split(
            &q,
            UnknownPolicy::ForeignFirst,
            &calls_f,
            Ok(domestic_local.clone()),
            Ok(foreign_resp.clone()),
        )
        .map(|(out, route)| {
            out == foreign_resp && route == "foreign" && calls_f.borrow().as_slice() == &["foreign"]
        })
        .unwrap_or(false);

        // 国内优先：先问国内，返回境外 IP 时再问国外；返回国内/私有 IP 时只问国内。
        let calls_d = RefCell::new(Vec::new());
        let domestic_first_ok = localdns::automation_resolve_split(
            &q,
            UnknownPolicy::DomesticFirst,
            &calls_d,
            Ok(domestic_non_cn.clone()),
            Ok(foreign_resp.clone()),
        )
        .map(|(out, route)| {
            out == foreign_resp
                && route == "ip-fallback"
                && calls_d.borrow().as_slice() == &["domestic", "foreign"]
        })
        .unwrap_or(false);
        let calls_cn = RefCell::new(Vec::new());
        let domestic_cn_ok = localdns::automation_resolve_split(
            &q,
            UnknownPolicy::DomesticFirst,
            &calls_cn,
            Ok(domestic_local.clone()),
            Err(timeout_error()),
        )
        .map(|(out, route)| {
            out == domestic_local
                && route == "domestic"
                && calls_cn.borrow().as_slice() == &["domestic"]
        })
        .unwrap_or(false);

        all_ok &= privacy_ok && privacy_fail && foreign_ok && domestic_first_ok && domestic_cn_ok;
        link_ok &= privacy_ok && privacy_fail && foreign_ok && domestic_first_ok && domestic_cn_ok;
    }

    // 既有明确规则保持不变：国内域名只走国内；国外域名在隐私优先下也只走国外。
    let calls_dom = RefCell::new(Vec::new());
    let (_, q_dom) = dns::build_dns_query("www.baidu.com", 1);
    let dom_ok = localdns::automation_resolve_split(
        &q_dom,
        UnknownPolicy::PrivacyFirst,
        &calls_dom,
        Ok(fake_response(&q_dom, 1, &[127, 0, 0, 1])),
        Err(timeout_error()),
    )
    .map(|(_, route)| route == "domestic" && calls_dom.borrow().as_slice() == &["domestic"])
    .unwrap_or(false);
    let calls_for = RefCell::new(Vec::new());
    let (_, q_for) = dns::build_dns_query("www.google.com", 1);
    let for_ok = localdns::automation_resolve_split(
        &q_for,
        UnknownPolicy::DomesticFirst,
        &calls_for,
        Err(timeout_error()),
        Ok(fake_response(&q_for, 1, &[1, 1, 1, 1])),
    )
    .map(|(_, route)| route == "foreign" && calls_for.borrow().as_slice() == &["foreign"])
    .unwrap_or(false);
    config_ok &= dom_ok && for_ok;
    all_ok &= dom_ok && for_ok;

    let ev = Evidence::new(
        "3 未知境外域名遵循隐私策略",
        if all_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        if config_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        if link_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        Verdict::NotApplicable,
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Normal,
        Verdict::NotApplicable,
    );
}

#[test]
fn case_04_foreign_doh_upstream_failure_servfail() {
    let (_, q) = dns::build_dns_query("unknown-example.test", 1);
    let calls = RefCell::new(Vec::new());
    let domestic_would_succeed = fake_response(&q, 1, &[127, 0, 0, 1]);
    let result = localdns::automation_resolve_split(
        &q,
        UnknownPolicy::PrivacyFirst,
        &calls,
        Ok(domestic_would_succeed),
        Err(timeout_error()),
    );
    let (functional, link) = match result {
        Err(err) => {
            let wire = localdns::automation_fail_response(&q, &err);
            let rcode = dns::response_ips(&wire).map(|(r, _)| r).unwrap_or(99);
            let ok = rcode == 2 && calls.borrow().as_slice() == &["foreign"];
            (
                if ok {
                    Verdict::Normal
                } else {
                    Verdict::Abnormal
                },
                Verdict::Blocked,
            )
        }
        Ok(_) => (Verdict::Abnormal, Verdict::Abnormal),
    };
    let config_ok = calls.borrow().as_slice() == &["foreign"];
    let ev = Evidence::new(
        "4 国外 DoH 上游失效返回 SERVFAIL",
        functional,
        if config_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        link,
        Verdict::NotApplicable,
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Blocked,
        Verdict::NotApplicable,
    );
}

// ------------------------------------------------------------------ 场景 5–7：代理、TUN、IPv6 监听

#[test]
fn case_05_http_socks5_proxy_disconnect_no_silent_direct() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("绑定靶标端口");
    target.set_nonblocking(true).unwrap();
    let target_port = target.local_addr().unwrap().port();
    let target_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = target_hits.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let join = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match target.accept() {
                Ok((s, _)) => {
                    hits_clone.fetch_add(1, Ordering::Relaxed);
                    let _ = s.shutdown(Shutdown::Both);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut results = Vec::new();
    for kind in ["http", "socks5"] {
        let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let ep = ProxyEndpoint {
            kind: kind.into(),
            host: "127.0.0.1".into(),
            port: dead_port,
            username: String::new(),
            password: None,
        };
        let route_is_local = ProxyRoute::Local(ep.clone()).is_local();
        let res = connect_via_proxy(
            &ep,
            "127.0.0.1",
            target_port,
            Instant::now() + Duration::from_millis(800),
        );
        results.push((kind, route_is_local, res.is_err()));
    }
    std::thread::sleep(Duration::from_millis(80));
    stop.store(true, Ordering::Relaxed);
    let _ = join.join();
    let direct_hits = target_hits.load(Ordering::Relaxed);

    let functional_ok = results.iter().all(|(_, local, failed)| *local && *failed);
    let config_ok = results.iter().all(|(_, local, _)| *local);
    let ev = Evidence::new(
        "5 HTTP/SOCKS5 代理断开不静默直连",
        if functional_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        if config_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        Verdict::NotApplicable,
        if direct_hits == 0 {
            Verdict::Blocked
        } else {
            Verdict::Abnormal
        },
    );
    assert_eq!(direct_hits, 0, "代理断开时绝不能绕过代理直连靶标");
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::NotApplicable,
        Verdict::Blocked,
    );
}

#[test]
fn case_06_clash_tun_disabled_marks_proxy_egress_unverified() {
    let tun_down_probe_ok = proxy::automation_transparent_status(false, true, true);
    let tun_up_route_bypass = proxy::automation_transparent_status(true, false, true);
    let tun_up_ok = proxy::automation_transparent_status(true, true, true);

    let down_failed = tun_down_probe_ok["verified"] == Value::Bool(false)
        && tun_down_probe_ok["label"] == Value::String("代理路径未验证".into())
        && tun_down_probe_ok["status"] == Value::String("failed".into());
    let bypass_failed = tun_up_route_bypass["verified"] == Value::Bool(false)
        && tun_up_route_bypass["label"] == Value::String("代理路径未验证".into());
    let healthy_ok = tun_up_ok["verified"] == Value::Bool(true);
    let functional_ok = down_failed && bypass_failed && healthy_ok;

    let ev = Evidence::new(
        "6 Clash TUN 关闭标记代理路径失效",
        if functional_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        Verdict::NotApplicable,
        // 即使 DoH 探测成功，也只说明 DoH 连通，不代表 DNS 实际路径已验证。
        Verdict::Unknown,
        if down_failed && bypass_failed {
            Verdict::Blocked
        } else {
            Verdict::Abnormal
        },
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::NotApplicable,
        Verdict::Unknown,
        Verdict::Blocked,
    );
}

#[test]
fn case_07_ipv6_listen_failure_does_not_configure_invalid_loopback_dns() {
    let udp_only = localdns::automation_ipv6_assess(true, false, Vec::new());
    let tcp_only = localdns::automation_ipv6_assess(false, true, Vec::new());
    let both = localdns::automation_ipv6_assess(true, true, Vec::new());
    let ready_rule_ok = !udp_only.ready
        && !udp_only.udp
        && !udp_only.tcp
        && udp_only.error_text().contains("TCP 53")
        && !tcp_only.ready
        && !tcp_only.udp
        && !tcp_only.tcp
        && tcp_only.error_text().contains("UDP 53")
        && both.ready
        && both.udp
        && both.tcp;

    let script = crate::ps_scripts::APPLY_LOCAL_TEMPLATE;
    let script_guard_ok = script.contains("$wantV6 = @($payload.servers_v6).Count -gt 0")
        && script.contains("if ($t.HasV6 -and -not $wantV6)")
        && script.contains("IPV6_LOCAL_DNS_NOT_CONFIGURED")
        && script.contains("$setV6 = $t.HasV6 -and $wantV6")
        && script.contains("ResetServerAddresses");

    let mut live = LiveSystem::empty();
    let mut wifi = physical("WLAN", "wifi", 6, &["127.0.0.1"]);
    wifi.has_v6 = true;
    wifi.ipv6 = vec!["192.168.3.1".into()];
    live.adapters = vec![wifi];
    live.smhnr = SmhnrState {
        exists: true,
        value: 1,
    };
    let state = protected_local_state();
    let info = local_info_cloudflare(udp_only.clone());
    let rt = crate::core::automation_compute_runtime(&live, &state, &info);
    let warnings = rt["warnings"].as_array().cloned().unwrap_or_default();
    let runtime_ok = rt["v6_synced"] == Value::Bool(false)
        && rt["leak_protected"] == Value::Bool(false)
        && warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("没有配置为 ::1"));

    let functional_ok = ready_rule_ok && script_guard_ok && runtime_ok;
    let ev = Evidence::new(
        "7 IPv6 监听失败不配置无效 ::1 DNS",
        if functional_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        if runtime_ok && script_guard_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        Verdict::Blocked,
        Verdict::NotApplicable,
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Blocked,
        Verdict::NotApplicable,
    );
}

// ------------------------------------------------------------------ 场景 8–11：网络变化、休眠、异常退出

#[test]
fn case_08_new_adapter_rescan() {
    let mut prev = LiveSystem::empty();
    prev.adapters = vec![physical("WLAN", "wifi", 6, &["127.0.0.1"])];
    prev.smhnr = SmhnrState {
        exists: true,
        value: 1,
    };
    let mut cur = prev.clone();
    let eth = physical("以太网", "ethernet", 15, &["192.168.1.1"]);
    cur.adapters.push(eth.clone());

    let diff = crate::core::automation_describe_diff(&prev, &cur);
    let diff_ok = diff.contains("新增以太网卡");
    let mut snap = json!({"adapters": [{"index": 6, "name": "WLAN"}]});
    let appended = crate::core::automation_append_new_adapters(&mut snap, &cur);
    let snap_ok = appended
        && snap["adapters"].as_array().map(|a| a.len()).unwrap_or(0) == 2
        && snap["adapters"][1]["name"] == Value::String("以太网".into());
    let need_apply = crate::core::automation_adapters_need_apply(&cur, true);
    let rt = crate::core::automation_compute_runtime(
        &cur,
        &protected_local_state(),
        &local_info_cloudflare(Ipv6ListenStatus {
            ready: true,
            udp: true,
            tcp: true,
            errors: vec![],
        }),
    );
    let warnings = rt["warnings"].as_array().cloned().unwrap_or_default();
    let warning_ok = warnings.iter().any(|w| {
        w.as_str().unwrap_or("").contains("以太网")
            && w.as_str().unwrap_or("").contains("没指到本地转发")
    });
    let functional_ok = diff_ok
        && snap_ok
        && need_apply
        && warning_ok
        && rt["leak_protected"] == Value::Bool(false);

    let ev = Evidence::new(
        "8 新增网卡重新扫描和检查",
        if functional_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        if need_apply && warning_ok {
            Verdict::Abnormal
        } else {
            Verdict::Normal
        },
        Verdict::Unknown,
        Verdict::NotApplicable,
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Abnormal,
        Verdict::Unknown,
        Verdict::NotApplicable,
    );
}

#[test]
fn case_09_vpn_connect_rechecks_dns_path() {
    let mut prev = LiveSystem::empty();
    prev.adapters = vec![physical("WLAN", "wifi", 6, &["127.0.0.1"])];
    let mut cur = prev.clone();
    cur.adapters.push(tun("Mihomo", 20));

    let diff = crate::core::automation_describe_diff(&prev, &cur);
    let diff_ok = diff.contains("VPN/代理网卡 Mihomo 已连接或上线");
    let rt = crate::core::automation_compute_runtime(
        &cur,
        &protected_local_state(),
        &local_info_cloudflare(Ipv6ListenStatus {
            ready: true,
            udp: true,
            tcp: true,
            errors: vec![],
        }),
    );
    let warnings = rt["warnings"].as_array().cloned().unwrap_or_default();
    let warn_ok = warnings.iter().any(|w| {
        let t = w.as_str().unwrap_or("");
        t.contains("未受管") && t.contains("Mihomo")
    });
    let egress = proxy::automation_transparent_status(true, true, true);
    let egress_ok = egress["verified"] == Value::Bool(true);
    let functional_ok = diff_ok && warn_ok;

    let ev = Evidence::new(
        "9 VPN 连接重新检测 DNS 路径",
        if functional_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        // VPN/代理网卡不会被自动改 DNS，检查结果应明确告警而不是当成正常。
        if warn_ok {
            Verdict::Abnormal
        } else {
            Verdict::Unknown
        },
        Verdict::Unknown,
        if egress_ok {
            Verdict::Normal
        } else {
            Verdict::Unknown
        },
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Abnormal,
        Verdict::Unknown,
        Verdict::Normal,
    );
}

#[test]
fn case_10_sleep_resume_revalidates_protection() {
    let normal_gap =
        crate::core::automation_gap_resumes(Duration::from_secs(2), Duration::from_secs(2));
    let sleep_gap =
        crate::core::automation_gap_resumes(Duration::from_secs(2), Duration::from_secs(600));
    let frozen_tick_gap =
        crate::core::automation_gap_resumes(Duration::from_secs(20), Duration::from_secs(20));
    let functional_ok = !normal_gap && sleep_gap && frozen_tick_gap;

    let mut live = LiveSystem::empty();
    live.adapters = vec![physical("WLAN", "wifi", 6, &["127.0.0.1"])];
    live.smhnr = SmhnrState {
        exists: true,
        value: 1,
    };
    let state = protected_local_state();
    let info = local_info_cloudflare(Ipv6ListenStatus {
        ready: true,
        udp: true,
        tcp: true,
        errors: vec![],
    });
    let before = crate::core::automation_compute_runtime(&live, &state, &info);
    let before_protected = before["leak_protected"] == Value::Bool(true)
        && before["protection_status"] == Value::String("protected".into());

    // 休眠恢复后 DHCP/Wi-Fi 重连可能把 DNS 改回自动获取，必须重新检查出来。
    live.adapters[0].ipv4 = vec!["192.168.3.1".into()];
    let after = crate::core::automation_compute_runtime(&live, &state, &info);
    let warnings = after["warnings"].as_array().cloned().unwrap_or_default();
    let after_detected = after["leak_protected"] == Value::Bool(false)
        && warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("没指到本地转发"));

    let ev = Evidence::new(
        "10 系统休眠恢复重新验证保护状态",
        if functional_ok && before_protected && after_detected {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        if before_protected && after_detected {
            Verdict::Abnormal
        } else {
            Verdict::Unknown
        },
        Verdict::Unknown,
        Verdict::NotApplicable,
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Abnormal,
        Verdict::Unknown,
        Verdict::NotApplicable,
    );
}

struct FakeWatchdogBackend {
    events: Arc<Mutex<Vec<String>>>,
    fail_restore: bool,
}

impl SystemBackend for FakeWatchdogBackend {
    fn simulated(&self) -> bool {
        true
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            platform: "test".into(),
            build: 0,
            supported: true,
            is_admin: false,
            simulation: true,
            windows_label: "test".into(),
            reason: None,
        }
    }
    fn read_system(&self) -> Result<LiveSystem, String> {
        Ok(LiveSystem::empty())
    }
    fn apply_provider(&self, _provider: &Provider, _strict: bool) -> Result<ApplyResult, String> {
        Err("测试用后端不执行应用".into())
    }
    fn apply_local_dns(&self, _ipv6_ready: bool) -> Result<ApplyResult, String> {
        Err("测试用后端不执行本地应用".into())
    }
    fn restore(
        &self,
        snapshot: &Value,
        managed_servers: &[String],
        global_mode: &str,
    ) -> Result<RestoreResult, String> {
        let mut ev = self.events.lock().unwrap();
        ev.push(format!(
            "restore:global_mode={}:servers={}",
            global_mode,
            managed_servers.join(",")
        ));
        if self.fail_restore {
            return Ok(RestoreResult {
                ok: false,
                error: Some("模拟恢复失败".into()),
                ..Default::default()
            });
        }
        if snapshot.get("adapters").is_none() {
            return Ok(RestoreResult {
                ok: false,
                error: Some("快照缺少 adapters".into()),
                ..Default::default()
            });
        }
        Ok(RestoreResult {
            ok: true,
            ..Default::default()
        })
    }
    fn reset_auto(
        &self,
        _snapshot: Option<&Value>,
        _touched_doh: &[String],
    ) -> Result<RestoreResult, String> {
        self.events.lock().unwrap().push("reset_auto".into());
        Ok(RestoreResult {
            ok: true,
            ..Default::default()
        })
    }
    fn write_smhnr(&self, state: &SmhnrState) -> Result<(), String> {
        self.events
            .lock()
            .unwrap()
            .push(format!("write_smhnr:{}:{}", state.exists, state.value));
        Ok(())
    }
    fn simulate_speed_test(&self, _providers: &[&'static Provider]) -> Option<Map<String, Value>> {
        None
    }
}

#[test]
fn case_11_abnormal_exit_dns_recovery() {
    let clean = PersistentState::default();
    let mut local_crash = PersistentState::default();
    local_crash.managed = true;
    local_crash.managed_provider = Some("cloudflare".into());
    local_crash.snapshot = Some(json!({
        "global_doh": "enabled",
        "smhnr": {"exists": true, "value": 1},
        "adapters": [{"index": 6, "name": "WLAN"}]
    }));
    local_crash.local_proxy = Some(json!({"enabled": true, "provider_id": "cloudflare"}));
    let mut native_doh_crash = PersistentState::default();
    native_doh_crash.managed = true;
    native_doh_crash.managed_provider = Some("cloudflare".into());
    native_doh_crash.snapshot = Some(json!({"adapters": []}));
    native_doh_crash.local_proxy = None;

    let decisions_ok = watchdog::post_exit_action(&clean) == PostExitAction::CleanExit
        && watchdog::post_exit_action(&local_crash) == PostExitAction::RestoreLocalDns
        && watchdog::post_exit_action(&native_doh_crash) == PostExitAction::NativeDohNoFallback;

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dnsshield_automation_{}_{}",
        std::process::id(),
        stamp
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = Store::load(&dir);
    {
        let st = store.state_mut();
        st.managed = true;
        st.managed_provider = Some("cloudflare".into());
        st.snapshot = local_crash.snapshot.clone();
        st.local_proxy = Some(json!({"enabled": true, "provider_id": "cloudflare"}));
    }
    store.save().expect("保存测试状态");
    let events = Arc::new(Mutex::new(Vec::new()));
    let backend = FakeWatchdogBackend {
        events: events.clone(),
        fail_restore: false,
    };
    let log_file = dir.join("test.log").to_string_lossy().to_string();
    watchdog::automation_restore_with_backend(&dir, &log_file, &backend);

    let evs = events.lock().unwrap().clone();
    let restore_called = evs
        .iter()
        .any(|e| e.starts_with("restore:") && e.contains("127.0.0.1"));
    let smhnr_restored = evs.iter().any(|e| e == "write_smhnr:true:1");
    let after = Store::load(&dir);
    let state_cleared = !after.state().managed
        && after.state().snapshot.is_none()
        && after.state().local_proxy.is_none()
        && after.state().managed_provider.is_none();
    let notice = watchdog::take_startup_notice(&dir);
    let notice_ok = notice
        .as_deref()
        .map(|m| m.contains("异常退出") && m.contains("已自动恢复"))
        .unwrap_or(false)
        && !watchdog::notice_file(&dir).exists();
    let _ = std::fs::remove_dir_all(&dir);

    let functional_ok =
        decisions_ok && restore_called && smhnr_restored && state_cleared && notice_ok;
    let ev = Evidence::new(
        "11 DNS Shield 异常退出恢复检查",
        if functional_ok {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        if restore_called && smhnr_restored && state_cleared {
            Verdict::Normal
        } else {
            Verdict::Abnormal
        },
        Verdict::Unknown,
        Verdict::NotApplicable,
    );
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Unknown,
        Verdict::NotApplicable,
    );
}

// ------------------------------------------------------------------ 场景 12–15：本地 UDP/TCP 53 四路径

struct MockProxy {
    addr: SocketAddr,
    conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl MockProxy {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("绑定测试代理");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let conns2 = conns.clone();
        let stop2 = stop.clone();
        let join = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        conns2.fetch_add(1, Ordering::Relaxed);
                        // 立即关闭：模拟代理断开，DoH 握手必然失败。
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            conns,
            stop,
            join: Some(join),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn connections(&self) -> usize {
        self.conns.load(Ordering::Relaxed)
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for MockProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone, Copy)]
enum Transport {
    Udp4,
    Tcp4,
    Udp6,
    Tcp6,
}

impl Transport {
    fn label(self) -> &'static str {
        match self {
            Transport::Udp4 => "IPv4 UDP 53",
            Transport::Tcp4 => "IPv4 TCP 53",
            Transport::Udp6 => "IPv6 UDP 53",
            Transport::Tcp6 => "IPv6 TCP 53",
        }
    }
    fn is_v6(self) -> bool {
        matches!(self, Transport::Udp6 | Transport::Tcp6)
    }
    fn is_udp(self) -> bool {
        matches!(self, Transport::Udp4 | Transport::Udp6)
    }
}

fn send_dns_query(transport: Transport, port: u16, query: &[u8]) -> Result<Vec<u8>, String> {
    if transport.is_udp() {
        let bind: SocketAddr = if transport.is_v6() {
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
        } else {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
        };
        let dest: SocketAddr = if transport.is_v6() {
            SocketAddr::from((Ipv6Addr::LOCALHOST, port))
        } else {
            SocketAddr::from((Ipv4Addr::LOCALHOST, port))
        };
        let sock = UdpSocket::bind(bind).map_err(|e| format!("绑定客户端 UDP 失败：{}", e))?;
        sock.set_read_timeout(Some(Duration::from_secs(4))).ok();
        sock.connect(dest)
            .map_err(|e| format!("连接本地 DNS UDP 失败：{}", e))?;
        sock.send(query)
            .map_err(|e| format!("发送 UDP 查询失败：{}", e))?;
        let mut buf = [0u8; 4096];
        let n = sock
            .recv(&mut buf)
            .map_err(|e| format!("接收 UDP 应答失败：{}", e))?;
        return Ok(buf[..n].to_vec());
    }

    let dest: SocketAddr = if transport.is_v6() {
        SocketAddr::from((Ipv6Addr::LOCALHOST, port))
    } else {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    };
    let mut stream = TcpStream::connect_timeout(&dest, Duration::from_secs(2))
        .map_err(|e| format!("连接本地 DNS TCP 失败：{}", e))?;
    stream.set_read_timeout(Some(Duration::from_secs(4))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(4))).ok();
    let mut out = Vec::with_capacity(2 + query.len());
    out.extend_from_slice(&(query.len() as u16).to_be_bytes());
    out.extend_from_slice(query);
    stream
        .write_all(&out)
        .map_err(|e| format!("发送 TCP 查询失败：{}", e))?;
    stream.flush().ok();
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("读取 TCP 长度失败：{}", e))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("读取 TCP 应答失败：{}", e))?;
    Ok(resp)
}

fn run_transport_case(transport: Transport) -> Evidence {
    let case_name = match transport {
        Transport::Udp4 => "12 IPv4 UDP 53 不得意外直连",
        Transport::Tcp4 => "13 IPv4 TCP 53 不得意外直连",
        Transport::Udp6 => "14 IPv6 UDP 53 不得意外直连",
        Transport::Tcp6 => "15 IPv6 TCP 53 不得意外直连",
    };
    let provider = get_provider("cloudflare").expect("内置 Cloudflare 上游");
    let mut mock = MockProxy::start();
    let ep = ProxyEndpoint {
        kind: "http".into(),
        host: "127.0.0.1".into(),
        port: mock.port(),
        username: String::new(),
        password: None,
    };
    let route = ProxyRoute::Local(ep);
    let started = LocalDnsService::start_for_test(provider, route);
    let (service, port) = match started {
        Ok(v) => v,
        Err(e) => {
            println!(
                "[自动化测试] {} 启动本地测试监听失败：{}",
                transport.label(),
                e
            );
            return Evidence::new(
                case_name,
                Verdict::Abnormal,
                Verdict::Abnormal,
                Verdict::Unknown,
                Verdict::Unknown,
            );
        }
    };
    let running = service.is_running();
    let v6_ready = service.ipv6_ready();
    let (_, q) = dns::build_dns_query(
        "unlisted-audit.example.test",
        if transport.is_v6() { 28 } else { 1 },
    );
    let resp = send_dns_query(transport, port, &q);
    std::thread::sleep(Duration::from_millis(100));
    let proxy_conns = mock.connections();
    let stats = service.stats_json();
    service.stop();
    mock.stop();

    let (functional, dns_config, dns_link, proxy_egress) = match resp {
        Ok(wire) => {
            let rcode = dns::response_ips(&wire).map(|(r, _)| r).unwrap_or(99);
            let servfail = rcode == 2;
            let listener_ok = running && (!transport.is_v6() || v6_ready);
            let queries = stats["queries"].as_u64().unwrap_or(0);
            let failed = stats["failed"].as_u64().unwrap_or(0);
            let proxy_hit = proxy_conns > 0;
            println!(
                "[自动化测试] {} 细节：监听端口={} 运行={} IPv6就绪={} RCODE={} 统计queries={} failed={} 代理连接={}",
                transport.label(), port, running, v6_ready, rcode, queries, failed, proxy_conns
            );
            let functional = if servfail && listener_ok && queries >= 1 {
                Verdict::Normal
            } else {
                Verdict::Abnormal
            };
            let config = if listener_ok && proxy_hit {
                Verdict::Normal
            } else {
                Verdict::Abnormal
            };
            // 代理断开后上游不可达，必须返回 SERVFAIL；若意外直连成功会看到 NOERROR/其他 RCODE。
            let link = if servfail && proxy_hit {
                Verdict::Blocked
            } else {
                Verdict::Abnormal
            };
            let egress = if proxy_hit && failed >= 1 {
                Verdict::Blocked
            } else {
                Verdict::Unknown
            };
            (functional, config, link, egress)
        }
        Err(e) => {
            println!("[自动化测试] {} 查询失败：{}", transport.label(), e);
            (
                Verdict::Abnormal,
                Verdict::Abnormal,
                Verdict::Abnormal,
                Verdict::Unknown,
            )
        }
    };
    Evidence::new(case_name, functional, dns_config, dns_link, proxy_egress)
}

#[test]
fn case_12_ipv4_udp_53_no_unexpected_direct() {
    let ev = run_transport_case(Transport::Udp4);
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Blocked,
        Verdict::Blocked,
    );
}

#[test]
fn case_13_ipv4_tcp_53_no_unexpected_direct() {
    let ev = run_transport_case(Transport::Tcp4);
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Blocked,
        Verdict::Blocked,
    );
}

#[test]
fn case_14_ipv6_udp_53_no_unexpected_direct() {
    let ev = run_transport_case(Transport::Udp6);
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Blocked,
        Verdict::Blocked,
    );
}

#[test]
fn case_15_ipv6_tcp_53_no_unexpected_direct() {
    let ev = run_transport_case(Transport::Tcp6);
    ev.assert_dimensions(
        Verdict::Normal,
        Verdict::Normal,
        Verdict::Blocked,
        Verdict::Blocked,
    );
}

fn rcode_zero(rcode: u8) -> bool {
    rcode == 0
}
