//! 本地 DNS 代理：在 127.0.0.1:53（以及可用的 [::1]:53）上接收系统普通 DNS 查询，
//! 通过 RFC 8484 POST 转发到上游服务商的 DoH 接口（可经本地代理），对上层完全透明。
//!
//! 支持两种模式：
//! - single：所有查询发给一个境外上游（走本地代理）
//! - split：国内域名走国内 DoH（直连），国外域名走国外 DoH（走本地代理），未知域名先问国内，
//!   根据返回的 IP 是否属于中国大陆决定直接返回还是改用国外上游重查。
#![allow(dead_code)]

use crate::dns;
use crate::probe::{self, ProbeError};
use crate::providers::Provider;
use crate::proxy::ProxyEndpoint;
use crate::rules::{self, Route};
use crate::util::{now_iso, round1};
use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Stats {
    queries: u64,
    success: u64,
    failed: u64,
    domestic: u64,
    foreign: u64,
    ip_fallback: u64,
    last_error: Option<String>,
    last_latency_ms: Option<f64>,
}

impl Stats {
    fn bump_route(&mut self, route: &str) {
        match route {
            "domestic" => self.domestic += 1,
            "foreign" => self.foreign += 1,
            "ip-fallback" => self.ip_fallback += 1,
            _ => {}
        }
    }
}

struct CacheEntry {
    /// 上游返回的应答（原样保留，命中时只把最前面 2 字节的事务 ID 换成当前查询的）
    resp: Vec<u8>,
    expires: Instant,
    route: &'static str,
}

/// 并发处理 UDP 查询的固定工作线程数。以前是每个查询临时开一个线程，查询一多线程数
/// 跟着涨；现在用固定数量的线程从队列里取活。
const UDP_WORKERS: usize = 16;
const UDP_QUEUE_MAX: usize = 1024;
const CACHE_MAX: usize = 512;

struct UdpJob {
    query: Vec<u8>,
    peer: SocketAddr,
    sock: Arc<UdpSocket>,
}

struct Shared {
    stop: AtomicBool,
    mode: RwLock<String>,
    /// single 模式的上游，或 split 模式下的国外上游。
    provider: RwLock<Option<&'static Provider>>,
    /// split 模式下的国内上游（直连，不走代理）。
    domestic_provider: RwLock<Option<&'static Provider>>,
    proxy: RwLock<Option<ProxyEndpoint>>,
    stats: Mutex<Stats>,
    listens: Mutex<Vec<String>>,
    started_at: Mutex<String>,
    /// 上游应答缓存：key 是查询报文去掉最前面 2 字节事务 ID 后的内容。
    cache: Mutex<HashMap<Vec<u8>, CacheEntry>>,
}

pub struct LocalDnsService {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl LocalDnsService {
    /// 启动本地 DNS 代理（单上游模式）；首次绑定 127.0.0.1:53 失败时返回中文错误说明。
    pub fn start(provider: &'static Provider, proxy: Option<ProxyEndpoint>) -> Result<LocalDnsService, String> {
        Self::start_service("single", provider, None, proxy)
    }

    /// 启动本地 DNS 分流模式：国内上游直连，国外上游经本地代理。
    pub fn start_split(
        domestic: &'static Provider,
        foreign: &'static Provider,
        proxy: Option<ProxyEndpoint>,
    ) -> Result<LocalDnsService, String> {
        Self::start_service("split", foreign, Some(domestic), proxy)
    }

    fn start_service(
        mode: &str,
        provider: &'static Provider,
        domestic: Option<&'static Provider>,
        proxy: Option<ProxyEndpoint>,
    ) -> Result<LocalDnsService, String> {
        let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 53)))
            .map_err(|e| format!("本机 53 端口被占用了（可能是别的 DNS 软件在用），没法开本地转发：{}", e))?;
        let tcp = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 53)))
            .map_err(|e| format!("本机 53 端口被占用了（可能是别的 DNS 软件在用），没法开本地转发：{}", e))?;
        udp.set_read_timeout(Some(Duration::from_millis(300))).ok();
        tcp.set_nonblocking(true).ok();

        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            mode: RwLock::new(mode.to_string()),
            provider: RwLock::new(Some(provider)),
            domestic_provider: RwLock::new(domestic),
            proxy: RwLock::new(proxy),
            stats: Mutex::new(Stats::default()),
            listens: Mutex::new(vec!["127.0.0.1:53".to_string()]),
            started_at: Mutex::new(now_iso()),
            cache: Mutex::new(HashMap::new()),
        });
        let mut threads = Vec::new();

        // 固定的 UDP 工作线程池
        let (job_tx, job_rx) = crossbeam_channel::bounded::<UdpJob>(UDP_QUEUE_MAX);
        for _ in 0..UDP_WORKERS {
            let sh = shared.clone();
            let rx = job_rx.clone();
            threads.push(std::thread::spawn(move || loop {
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(job) => {
                        if let Some(resp) = handle_query(&sh, &job.query) {
                            let _ = job.sock.send_to(&resp, job.peer);
                        }
                    }
                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                        if sh.stop.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                }
            }));
        }

        // IPv4 UDP
        {
            let udp = Arc::new(udp);
            let sh = shared.clone();
            let tx = job_tx.clone();
            threads.push(std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !sh.stop.load(Ordering::Relaxed) {
                    let (len, peer) = match udp.recv_from(&mut buf) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    // 队列满说明瞬间查询量已经超过处理能力，直接丢掉让客户端自己重发
                    let _ = tx.try_send(UdpJob {
                        query: buf[..len].to_vec(),
                        peer,
                        sock: udp.clone(),
                    });
                }
            }));
        }
        // IPv4 TCP
        {
            let sh = shared.clone();
            threads.push(std::thread::spawn(move || {
                while !sh.stop.load(Ordering::Relaxed) {
                    match tcp.accept() {
                        Ok((stream, _peer)) => {
                            let sh2 = sh.clone();
                            std::thread::spawn(move || handle_tcp_conn(sh2, stream));
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(30));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(60)),
                    }
                }
            }));
        }
        // IPv6（[::1]:53 尽力而为，失败不影响 IPv4 服务）
        if let Ok(udp6) = UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 53))) {
            if let Ok(tcp6) = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 53))) {
                udp6.set_read_timeout(Some(Duration::from_millis(300))).ok();
                tcp6.set_nonblocking(true).ok();
                shared.listens.lock().push("[::1]:53".to_string());
                {
                    let udp6 = Arc::new(udp6);
                    let sh = shared.clone();
                    let tx6 = job_tx.clone();
                    threads.push(std::thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        while !sh.stop.load(Ordering::Relaxed) {
                            let (len, peer) = match udp6.recv_from(&mut buf) {
                                Ok(v) => v,
                                Err(_) => continue,
                            };
                            let _ = tx6.try_send(UdpJob {
                                query: buf[..len].to_vec(),
                                peer,
                                sock: udp6.clone(),
                            });
                        }
                    }));
                }
                {
                    let sh = shared.clone();
                    threads.push(std::thread::spawn(move || {
                        while !sh.stop.load(Ordering::Relaxed) {
                            match tcp6.accept() {
                                Ok((stream, _)) => {
                                    let sh2 = sh.clone();
                                    std::thread::spawn(move || handle_tcp_conn(sh2, stream));
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(30));
                                }
                                Err(_) => std::thread::sleep(Duration::from_millis(60)),
                            }
                        }
                    }));
                }
            }
        }
        Ok(LocalDnsService {
            shared,
            threads: Mutex::new(threads),
        })
    }

    pub fn update_config(&self, provider: &'static Provider, proxy: Option<ProxyEndpoint>) {
        *self.shared.mode.write() = "single".to_string();
        *self.shared.provider.write() = Some(provider);
        *self.shared.domestic_provider.write() = None;
        *self.shared.proxy.write() = proxy;
        // 换了上游或线路，旧缓存不能再用
        self.shared.cache.lock().clear();
    }

    pub fn update_split_config(
        &self,
        domestic: &'static Provider,
        foreign: &'static Provider,
        proxy: Option<ProxyEndpoint>,
    ) {
        *self.shared.mode.write() = "split".to_string();
        *self.shared.provider.write() = Some(foreign);
        *self.shared.domestic_provider.write() = Some(domestic);
        *self.shared.proxy.write() = proxy;
        self.shared.cache.lock().clear();
    }

    pub fn update_proxy(&self, proxy: Option<ProxyEndpoint>) {
        *self.shared.proxy.write() = proxy;
        self.shared.cache.lock().clear();
    }

    pub fn clear_cache(&self) {
        self.shared.cache.lock().clear();
    }

    pub fn stop(&self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        let mut guard = self.threads.lock();
        for h in guard.drain(..) {
            let _ = h.join();
        }
    }

    pub fn stats_json(&self) -> Value {
        let s = self.shared.stats.lock();
        json!({
            "queries": s.queries,
            "success": s.success,
            "failed": s.failed,
            "domestic_queries": s.domestic,
            "foreign_queries": s.foreign,
            "ip_fallback_queries": s.ip_fallback,
            "last_error": s.last_error,
            "last_latency_ms": s.last_latency_ms,
            "started_at": *self.shared.started_at.lock(),
            "listen": *self.shared.listens.lock(),
        })
    }

    pub fn is_running(&self) -> bool {
        !self.shared.stop.load(Ordering::Relaxed)
    }
}

impl Drop for LocalDnsService {
    fn drop(&mut self) {
        if !self.shared.stop.load(Ordering::Relaxed) {
            self.stop();
        }
    }
}

fn remember_and_ok(shared: &Arc<Shared>, cache_key: Vec<u8>, resp: Vec<u8>, route: &'static str, start: Instant) -> Vec<u8> {
    if let Some(ttl) = dns::min_answer_ttl(&resp) {
        // TTL 太短没意义，太长又怕换了线路还拿着旧结果，夹在 5 秒到 10 分钟之间
        let ttl = ttl.clamp(5, 600) as u64;
        let mut cache = shared.cache.lock();
        if cache.len() >= CACHE_MAX {
            cache.retain(|_, e| e.expires > start);
            if cache.len() >= CACHE_MAX {
                cache.clear();
            }
        }
        cache.insert(
            cache_key,
            CacheEntry {
                resp: resp.clone(),
                expires: Instant::now() + Duration::from_secs(ttl),
                route,
            },
        );
    }
    let mut stats = shared.stats.lock();
    stats.success += 1;
    stats.bump_route(route);
    stats.last_latency_ms = Some(round1(start.elapsed().as_secs_f64() * 1000.0));
    stats.last_error = None;
    resp
}

fn fail_response(shared: &Arc<Shared>, query: &[u8], err: &ProbeError) -> Vec<u8> {
    let mut stats = shared.stats.lock();
    stats.failed += 1;
    stats.last_error = Some(format!("{}：{}", err.code, err.error));
    drop(stats);
    dns::servfail_response(query)
}

fn handle_split(
    query: &[u8],
    domestic: &'static Provider,
    foreign: &'static Provider,
    proxy: Option<&ProxyEndpoint>,
) -> Result<(Vec<u8>, &'static str), ProbeError> {
    let rule_set = rules::current();
    let domain = dns::extract_question(query).map(|(d, _)| d).unwrap_or_default();
    let route = rule_set.classify(&domain);
    match route {
        Route::Domestic => {
            let resp = probe::doh_post_any(domestic, query, 5.0, None)?;
            Ok((resp, "domestic"))
        }
        Route::Foreign => {
            let resp = probe::doh_post_any(foreign, query, 5.0, proxy)?;
            Ok((resp, "foreign"))
        }
        Route::Unknown => {
            if !rule_set.has_cn_data() {
                // 只有内置兜底域名、没有中国 IP 库时，未知域名不做 IP 判断，避免把国内站点误送国外。
                let resp = probe::doh_post_any(domestic, query, 5.0, None)?;
                return Ok((resp, "domestic"));
            }
            let dom_result = probe::doh_post_any(domestic, query, 5.0, None);
            match dom_result {
                Ok(resp) => {
                    if rule_set.answer_looks_domestic(&resp) {
                        return Ok((resp, "domestic"));
                    }
                    match probe::doh_post_any(foreign, query, 5.0, proxy) {
                        Ok(fresp) => Ok((fresp, "ip-fallback")),
                        Err(ferr) => {
                            // 国内返回 NXDOMAIN / 空结果时，把原结果还给客户端；否则宁可失败也不返回可疑 IP。
                            let benign = dns::response_ips(&resp)
                                .map(|(rcode, ips)| rcode != 0 || ips.is_empty())
                                .unwrap_or(true);
                            if benign {
                                Ok((resp, "domestic"))
                            } else {
                                Err(ferr)
                            }
                        }
                    }
                }
                Err(dom_err) => match probe::doh_post_any(foreign, query, 5.0, proxy) {
                    Ok(fresp) => Ok((fresp, "ip-fallback")),
                    Err(ferr) => Err(ProbeError {
                        code: "both_failed".into(),
                        error: format!("国内上游失败（{}）；国外上游也失败（{}）", dom_err.error, ferr.error),
                        advice: "检查本机网络和本地代理是否可用".into(),
                        detail: None,
                        stage: "network",
                    }),
                },
            }
        }
    }
}

fn handle_query(shared: &Arc<Shared>, query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let start = Instant::now();
    let cache_key: Vec<u8> = query[2..].iter().map(|b| b.to_ascii_lowercase()).collect();
    {
        let mut stats = shared.stats.lock();
        stats.queries += 1;
    }
    // 先看缓存：同一个域名在 TTL 内再问，直接把上次的应答改个事务 ID 还回去
    let hit = {
        let cache = shared.cache.lock();
        cache
            .get(&cache_key)
            .filter(|e| e.expires > start)
            .map(|e| (e.resp.clone(), e.route))
    };
    if let Some((mut resp, route)) = hit {
        if resp.len() >= 2 {
            resp[0] = query[0];
            resp[1] = query[1];
        }
        let elapsed = round1(start.elapsed().as_secs_f64() * 1000.0);
        let mut stats = shared.stats.lock();
        stats.success += 1;
        stats.bump_route(route);
        stats.last_error = None;
        stats.last_latency_ms = Some(elapsed);
        return Some(resp);
    }
    let mode = shared.mode.read().clone();
    let provider = *shared.provider.read();
    let domestic = *shared.domestic_provider.read();
    let proxy = shared.proxy.read().clone();

    let Some(provider) = provider else {
        let mut stats = shared.stats.lock();
        stats.failed += 1;
        stats.last_error = Some("还没选上游服务商".into());
        drop(stats);
        return Some(dns::servfail_response(query));
    };

    let result = if mode == "split" {
        match domestic {
            Some(dom) => handle_split(query, dom, provider, proxy.as_ref()),
            None => probe::doh_post_any(provider, query, 5.0, proxy.as_ref()).map(|r| (r, "foreign")),
        }
    } else {
        probe::doh_post_any(provider, query, 5.0, proxy.as_ref()).map(|r| (r, "foreign"))
    };

    match result {
        Ok((resp, route)) => Some(remember_and_ok(shared, cache_key, resp, route, start)),
        Err(e) => Some(fail_response(shared, query, &e)),
    }
}

fn handle_tcp_conn(shared: Arc<Shared>, mut stream: TcpStream) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 4096 {
            return;
        }
        let mut query = vec![0u8; len];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        let Some(resp) = handle_query(&shared, &query) else {
            return;
        };
        let mut out = Vec::with_capacity(2 + resp.len());
        out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        out.extend_from_slice(&resp);
        if stream.write_all(&out).is_err() {
            return;
        }
        let _ = stream.flush();
    }
}