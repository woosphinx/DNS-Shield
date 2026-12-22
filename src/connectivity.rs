//! HTTP is only a login hint. Never launch a URL returned by a network.
use crate::system_backend::Adapter;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

pub const LOGIN: &str = "http://www.msftconnecttest.com/connecttest.txt";
const HOST: &str = "www.msftconnecttest.com";
const TIMEOUT: Duration = Duration::from_millis(900);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Http {
    Expected,
    Intercepted,
    Unknown,
}

fn classify(data: &str) -> Http {
    let Some((head, body)) = data.split_once("\r\n\r\n") else {
        return Http::Unknown;
    };
    let code = head.split_whitespace().nth(1);
    if code == Some("200") && body.trim() == "Microsoft Connect Test" {
        return Http::Expected;
    }
    let redirect = matches!(code, Some("301" | "302" | "303" | "307" | "308"))
        && head
            .lines()
            .any(|line| line.to_ascii_lowercase().starts_with("location:"));
    let html = body.to_ascii_lowercase();
    if redirect
        || code == Some("511")
        || (code == Some("200")
            && (html.contains("<form") || html.contains("http-equiv=\"refresh\"")))
    {
        Http::Intercepted
    } else {
        Http::Unknown
    }
}

// Query only the fixed test name through DHCP. Never send a user query here.
pub fn probe(a: &Adapter) -> Option<Http> {
    let src = a.ips.iter().find_map(|ip| ip.parse::<Ipv4Addr>().ok())?;
    let dns = a
        .dhcp_v4
        .iter()
        .find_map(|ip| ip.parse::<Ipv4Addr>().ok())?;
    if dns.is_loopback() || dns.is_unspecified() || dns.is_multicast() {
        return None;
    }
    let sock = UdpSocket::bind((src, 0)).ok()?;
    sock.set_read_timeout(Some(TIMEOUT)).ok()?;
    sock.connect((dns, 53)).ok()?;
    let (id, q) = crate::dns::build_dns_query(HOST, 1);
    sock.send(&q).ok()?;
    let mut buf = [0u8; 2048];
    let n = sock.recv(&mut buf).ok()?;
    let answer = &buf[..n];
    if answer.get(..2)? != id || crate::dns::extract_question(answer)? != (HOST.to_owned(), 1) {
        return None;
    }
    let (code, ips) = crate::dns::response_ips(answer).ok()?;
    if code != 0 {
        return None;
    }
    let ip = ips.into_iter().find(|ip| {
        ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
    })?;
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, 80), TIMEOUT).ok()?;
    if stream.local_addr().ok()?.ip() != src {
        return None;
    }
    stream.set_write_timeout(Some(TIMEOUT)).ok()?;
    stream.write_all(b"GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\nConnection: close\r\n\r\n").ok()?;
    let deadline = std::time::Instant::now() + TIMEOUT;
    let mut data = Vec::new();
    while data.len() < 8192 {
        let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        stream.set_read_timeout(Some(left)).ok()?;
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
        }
    }
    Some(classify(&String::from_utf8_lossy(&data)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_login_signals_count() {
        for (response, want) in [
            (
                "HTTP/1.1 200 OK\r\n\r\nMicrosoft Connect Test",
                Http::Expected,
            ),
            (
                "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n",
                Http::Intercepted,
            ),
            ("HTTP/1.0 511 Auth\r\n\r\n", Http::Intercepted),
            (
                "HTTP/1.1 200 OK\r\n\r\n<FORM action='/login'>",
                Http::Intercepted,
            ),
            ("HTTP/1.1 503 Service Unavailable\r\n\r\n", Http::Unknown),
            ("HTTP/1.1 200 OK\r\n\r\nblocked", Http::Unknown),
            ("", Http::Unknown),
        ] {
            assert_eq!(classify(response), want);
        }
    }
}

/// A single successful TLS connection is insufficient during sign-in.
pub fn ready_for_resume(successes: &mut u8, online: bool) -> bool {
    *successes = if online {
        successes.saturating_add(1)
    } else {
        0
    };
    *successes >= 2
}

#[test]
fn failed_probe_restarts_login_confirmation() {
    let mut successes = 0;
    for (online, ready) in [
        (false, false),
        (true, false),
        (false, false),
        (true, false),
        (true, true),
    ] {
        assert_eq!(ready_for_resume(&mut successes, online), ready);
    }
}
