//! 本地 DNS 代理：在 127.0.0.1:53（以及可用的 [::1]:53）上接收系统普通 DNS 查询，
//! 通过 RFC 8484 POST 转发到上游服务商的 DoH 接口（可经本地代理），对上层完全透明。
#![allow(dead_code)]

use crate::dns;
use crate::probe;
use crate::providers::Provider;
use crate::proxy::ProxyEndpoint;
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
    last_error: Option<String>,
    last_latency_ms: Option<f64>,
}

struct CacheEntry {
    /// 上游返回的应答（原样保留，命中时只把最前面 2 字节的事务 ID 换成当前查询的）
    resp: Vec<u8>,
    expires: Instant,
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
    provider: RwLock<Option<&'static Provider>>,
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
    /// 启动本地 DNS 代理；首次绑定 127.0.0.1:53 失败时返回中文错误说明。
    pub fn start(provider: &'static Provider, proxy: Option<ProxyEndpoint>) -> Result<LocalDnsService, String> {
        let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 53)))
            .map_err(|e| format!("本机 53 端口被占用了（可能是别的 DNS 软件在用），没法开本地转发：{}", e))?;
        let tcp = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 53)))
            .map_err(|e| format!("本机 53 端口被占用了（可能是别的 DNS 软件在用），没法开本地转发：{}", e))?;
        udp.set_read_timeout(Some(Duration::from_millis(300))).ok();
        tcp.set_nonblocking(true).ok();

        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            provider: RwLock::new(Some(provider)),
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
        *self.shared.provider.write() = Some(provider);
        *self.shared.proxy.write() = proxy;
        // 换了上游或线路，旧缓存不能再用
        self.shared.cache.lock().clear();
    }

    pub fn update_proxy(&self, proxy: Option<ProxyEndpoint>) {
        *self.shared.proxy.write() = proxy;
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
            .map(|e| e.resp.clone())
    };
    if let Some(mut resp) = hit {
        if resp.len() >= 2 {
            resp[0] = query[0];
            resp[1] = query[1];
        }
        let elapsed = round1(start.elapsed().as_secs_f64() * 1000.0);
        let mut stats = shared.stats.lock();
        stats.success += 1;
        stats.last_error = None;
        stats.last_latency_ms = Some(elapsed);
        return Some(resp);
    }
    let provider = *shared.provider.read();
    let proxy = shared.proxy.read().clone();

    let Some(provider) = provider else {
        let mut stats = shared.stats.lock();
        stats.failed += 1;
        stats.last_error = Some("还没选上游服务商".into());
        drop(stats);
        return Some(dns::servfail_response(query));
    };
    match probe::doh_post_any(provider, query, 5.0, proxy.as_ref()) {
        Ok(resp) => {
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
                    },
                );
            }
            let mut stats = shared.stats.lock();
            stats.success += 1;
            stats.last_latency_ms = Some(round1(start.elapsed().as_secs_f64() * 1000.0));
            stats.last_error = None;
            Some(resp)
        }
        Err(e) => {
            let mut stats = shared.stats.lock();
            stats.failed += 1;
            stats.last_error = Some(format!("{}：{}", e.code, e.error));
            drop(stats);
            Some(dns::servfail_response(query))
        }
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