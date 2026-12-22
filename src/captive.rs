//! 网络连通性 / 强制门户（Captive Portal）探测。
//!
//! 判断当前是否真的能直连互联网，不依赖系统 DNS（因为系统 DNS 可能正指向 127.0.0.1），
//! 也不经过本地代理 / TUN：直接按 IP 连接公共 DoH 服务并完成带证书校验的 TLS 握手。
//! 酒店、机场、咖啡厅等需要网页登录的网络会拦截或重定向流量，无法伪造受信任的证书，
//! 因此 TLS 握手会失败；正常网络则会在很短时间内握手成功。
//!
//! 只有确认能直连互联网时才继续接管 DNS；否则临时把网卡 DNS 交给 DHCP / 自动获取，
//! 让 Windows 和浏览器有机会打开登录页，等网络恢复后自动重新启用本地 DNS 转发。

use native_tls::TlsConnector;
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// 用于验证真实外网连通性的公共 DoH 端点：`(IP, 证书主机名, 端口)`。
/// 优先国内可直连的阿里 / DNSPod，再尝试 Cloudflare / Google。
const TLS_PROBES: &[(&str, &str, u16)] = &[
    ("223.5.5.5", "dns.alidns.com", 443),
    ("223.6.6.6", "dns.alidns.com", 443),
    ("1.12.12.12", "doh.pub", 443),
    ("1.1.1.1", "cloudflare-dns.com", 443),
];

const CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(1200);
const OVERALL_TIMEOUT: Duration = Duration::from_millis(1500);

fn tls_endpoint_reachable(ip: &str, host: &str, port: u16) -> bool {
    let Ok(addr) = format!("{}:{}", ip, port).parse::<SocketAddr>() else {
        return false;
    };
    let Ok(stream) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let Ok(connector) = TlsConnector::builder().build() else {
        return false;
    };
    connector.connect(host, stream).is_ok()
}

/// 直接解析到公网 IP 并完成证书校验的 TLS 握手，返回是否存在可用的互联网出口。
/// 不读取系统 DNS，因此不受当前网卡 DNS = 127.0.0.1 的影响。
pub fn direct_internet_available() -> bool {
    let (tx, rx) = mpsc::channel::<bool>();
    for &(ip, host, port) in TLS_PROBES {
        let tx = tx.clone();
        let _ = thread::Builder::new()
            .name("dns-shield-net-probe".into())
            .spawn(move || {
                let ok = tls_endpoint_reachable(ip, host, port);
                if ok {
                    let _ = tx.send(true);
                }
            });
    }
    drop(tx);
    matches!(rx.recv_timeout(OVERALL_TIMEOUT), Ok(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_list_uses_public_ip_literals_and_hostnames() {
        assert!(!TLS_PROBES.is_empty());
        for &(ip, host, port) in TLS_PROBES {
            assert!(ip.parse::<std::net::IpAddr>().is_ok(), "{} should be an IP", ip);
            assert!(!host.is_empty());
            assert_eq!(port, 443);
        }
    }

    #[test]
    #[ignore]
    fn live_direct_probe_works_on_connected_machine() {
        assert!(direct_internet_available());
    }
}