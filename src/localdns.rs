//! 本地 DNS 代理：在 127.0.0.1:53（以及可用的 [::1]:53）上接收系统普通 DNS 查询，
//! 通过 RFC 8484 POST 转发到上游服务商的 DoH 接口（可经本地代理），对上层完全透明。
//!
//! 支持两种模式：
//! - single：所有查询发给一个境外上游（走本地代理）
//! - split：国内域名走国内 DoH（直连），国外域名走国外 DoH（走本地代理）；未知域名按
//!   `UnknownPolicy` 处理：国内优先（先问国内，再按返回 IP 判断）、国外优先（直接问国外）、
//!   隐私优先（绝不先问国内，国外失败时不把未知域名交给国内做首次探测）。
//!
//! 最终 fail-safe：原上游不可用时，如果容灾开关开启，会尝试一次加密直连的阿里 DoH 作为应急上游，
//! 绝不回退到明文 DNS；阿里 DoH 也不可用时仍返回 SERVFAIL。最近一次成功路径会记录在统计里，
//! 方便界面明确提示「正在使用应急上游」，不静默切换。
#![allow(dead_code)]

use crate::dns;
use crate::probe::{self, ProbeError};
use crate::providers::{get_provider, Provider};
use crate::proxy::ProxyRoute;
use crate::rules::{self, Route};
use crate::util::{now_iso, round1};
use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// 未知域名（未命中任何国内/国外域名规则）的处理策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum UnknownPolicy {
    /// 国内优先：先问国内上游；有中国 IP 数据时，若返回的 IP 不像国内结果，再改用国外上游。
    DomesticFirst,
    /// 国外优先：未知域名直接问国外上游，不经过国内上游。
    #[default]
    ForeignFirst,
    /// 隐私优先：未知域名绝不发给国内上游，直接问指定的国外加密 DNS；国外失败直接 SERVFAIL。
    PrivacyFirst,
}

impl UnknownPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            UnknownPolicy::DomesticFirst => "domestic",
            UnknownPolicy::ForeignFirst => "foreign",
            UnknownPolicy::PrivacyFirst => "privacy",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            UnknownPolicy::DomesticFirst => "国内优先",
            UnknownPolicy::ForeignFirst => "国外优先",
            UnknownPolicy::PrivacyFirst => "隐私优先",
        }
    }

    /// 解析配置值；也兼容 `domestic_first` / `foreign_first` / `privacy_first` 写法。
    pub fn from_str(raw: &str) -> Option<UnknownPolicy> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "domestic" | "domestic_first" | "domestic-first" => Some(UnknownPolicy::DomesticFirst),
            "foreign" | "foreign_first" | "foreign-first" => Some(UnknownPolicy::ForeignFirst),
            "privacy" | "privacy_first" | "privacy-first" => Some(UnknownPolicy::PrivacyFirst),
            _ => None,
        }
    }

    pub fn parse(raw: Option<&str>) -> UnknownPolicy {
        raw.and_then(UnknownPolicy::from_str).unwrap_or_default()
    }
}

#[derive(Default)]
struct Stats {
    queries: u64,
    success: u64,
    failed: u64,
    domestic: u64,
    foreign: u64,
    ip_fallback: u64,
    privacy: u64,
    emergency: u64,
    last_error: Option<String>,
    last_latency_ms: Option<f64>,
    /// 最近一次成功解析实际使用的路线；用于界面明确显示是否正在走高可用应急上游。
    last_route: Option<&'static str>,
}

impl Stats {
    fn bump_route(&mut self, route: &str) {
        match route {
            "domestic" => self.domestic += 1,
            "foreign" => self.foreign += 1,
            "ip-fallback" => self.ip_fallback += 1,
            "privacy" => self.privacy += 1,
            "emergency" => self.emergency += 1,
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
    /// 只持弱引用：停止监听线程后套接字能立刻释放，不会被卡在上游请求里的工作线程拖住。
    sock: Weak<UdpSocket>,
}

/// IPv6 本地 DNS 监听结果。只有 UDP 与 TCP 53 都绑定成功时 ready 才为 true；
/// 任一协议失败都会保留错误说明，不能把 IPv6 当成已安全启动。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ipv6ListenStatus {
    pub ready: bool,
    pub udp: bool,
    pub tcp: bool,
    pub errors: Vec<String>,
}

impl Ipv6ListenStatus {
    pub fn to_json(&self) -> Value {
        json!({
            "ready": self.ready,
            "udp": self.udp,
            "tcp": self.tcp,
            "errors": self.errors,
        })
    }

    pub fn error_text(&self) -> String {
        if self.errors.is_empty() {
            "IPv6 本地 DNS 监听未就绪（UDP/TCP 53 未全部成功）".to_string()
        } else {
            self.errors.join("；")
        }
    }
}

fn assess_ipv6_listen(
    udp_bound: bool,
    tcp_bound: bool,
    mut errors: Vec<String>,
) -> Ipv6ListenStatus {
    let ready = udp_bound && tcp_bound;
    if !ready {
        if udp_bound && !tcp_bound {
            errors.push(
                "IPv6 UDP 53 曾绑定成功，但 IPv6 TCP 53 失败，已停止 IPv6 本地 DNS 监听".into(),
            );
        } else if !udp_bound && tcp_bound {
            errors.push(
                "IPv6 TCP 53 曾绑定成功，但 IPv6 UDP 53 失败，已停止 IPv6 本地 DNS 监听".into(),
            );
        }
        return Ipv6ListenStatus {
            ready: false,
            udp: false,
            tcp: false,
            errors,
        };
    }
    Ipv6ListenStatus {
        ready: true,
        udp: true,
        tcp: true,
        errors,
    }
}

struct Shared {
    stop: AtomicBool,
    /// 服务启动时创建的线程总数，以及目前仍存活的线程数；用于识别本地 DNS 服务异常退出。
    expected_threads: std::sync::atomic::AtomicUsize,
    alive_threads: std::sync::atomic::AtomicUsize,
    mode: RwLock<String>,
    /// single 模式的上游，或 split 模式下的国外上游。
    provider: RwLock<Option<&'static Provider>>,
    /// split 模式下的国内上游（直连，不走代理）。
    domestic_provider: RwLock<Option<&'static Provider>>,
    /// 境外查询的连接路线：Direct / 本地 HTTP/SOCKS5 代理 / 透明代理（TUN 路由验证）。国内上游始终 Direct。
    proxy: RwLock<ProxyRoute>,
    unknown_policy: RwLock<UnknownPolicy>,
    /// 原上游不可用时是否允许尝试加密直连的阿里 DoH 作为应急兜底（绝不回退明文）。
    emergency_fallback: AtomicBool,
    stats: Mutex<Stats>,
    listens: Mutex<Vec<String>>,
    started_at: Mutex<String>,
    ipv6_listen: Mutex<Ipv6ListenStatus>,
    /// 上游应答缓存：key 是查询报文去掉最前面 2 字节事务 ID 后的内容。
    cache: Mutex<HashMap<Vec<u8>, CacheEntry>>,
    /// 已记录“上游使用情况”的节流表，避免每个查询都刷日志；内容不含域名。
    upstream_logged: Mutex<HashMap<(&'static str, u16), Instant>>,
}

struct AliveGuard(Arc<Shared>);
impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.alive_threads.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct LocalDnsService {
    shared: Arc<Shared>,
    /// 监听线程很快退出，stop 时同步 join 以保证端口及时释放。
    listeners: Mutex<Vec<JoinHandle<()>>>,
    /// 工作线程可能正卡在上游 DoH 请求里；停止时只发信号并分离，不阻塞界面/恢复自动 DNS。
    workers: Mutex<Vec<JoinHandle<()>>>,
}

const EMERGENCY_PROVIDER_ID: &str = "alidns";

impl LocalDnsService {
    /// 启动本地 DNS 代理（单上游模式）；首次绑定 127.0.0.1:53 失败时返回中文错误说明。
    pub fn start(
        provider: &'static Provider,
        route: ProxyRoute,
    ) -> Result<LocalDnsService, String> {
        Self::start_service(
            "single",
            provider,
            None,
            route,
            UnknownPolicy::DomesticFirst,
            true,
        )
    }

    /// 启动本地 DNS 分流模式：国内上游直连，国外上游按指定路线；未知域名按指定策略处理。
    pub fn start_split(
        domestic: &'static Provider,
        foreign: &'static Provider,
        route: ProxyRoute,
        unknown_policy: UnknownPolicy,
    ) -> Result<LocalDnsService, String> {
        Self::start_service(
            "split",
            foreign,
            Some(domestic),
            route,
            unknown_policy,
            true,
        )
    }

    fn start_service(
        mode: &str,
        provider: &'static Provider,
        domestic: Option<&'static Provider>,
        route: ProxyRoute,
        unknown_policy: UnknownPolicy,
        emergency_fallback: bool,
    ) -> Result<LocalDnsService, String> {
        Self::start_service_on(
            mode,
            provider,
            domestic,
            route,
            unknown_policy,
            53,
            emergency_fallback,
        )
        .map(|(svc, _)| svc)
    }

    /// 自动化测试入口：使用系统临时端口启动真实监听，不占用 53 端口，并关闭外部应急兜底，
    /// 保证测试只验证隔离环境里的严格分流行为。
    #[cfg(test)]
    pub(crate) fn start_for_test(
        provider: &'static Provider,
        route: ProxyRoute,
    ) -> Result<(LocalDnsService, u16), String> {
        Self::start_service_on(
            "single",
            provider,
            None,
            route,
            UnknownPolicy::DomesticFirst,
            0,
            false,
        )
    }

    fn start_service_on(
        mode: &str,
        provider: &'static Provider,
        domestic: Option<&'static Provider>,
        route: ProxyRoute,
        unknown_policy: UnknownPolicy,
        requested_port: u16,
        emergency_fallback: bool,
    ) -> Result<(LocalDnsService, u16), String> {
        let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, requested_port)))
            .map_err(|e| {
                format!(
                    "本机 53 端口被占用了（可能是别的 DNS 软件在用），没法开本地转发：{}",
                    e
                )
            })?;
        let bind_port = udp.local_addr().map(|a| a.port()).unwrap_or(requested_port);
        let tcp =
            TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, bind_port))).map_err(|e| {
                format!(
                    "本机 53 端口被占用了（可能是别的 DNS 软件在用），没法开本地转发：{}",
                    e
                )
            })?;
        udp.set_read_timeout(Some(Duration::from_millis(120))).ok();
        tcp.set_nonblocking(true).ok();

        // IPv6 监听必须 UDP 与 TCP 53 全部成功才算就绪；任一失败都会停止 IPv6 监听并保留错误，
        // 绝不能只凭其中一项成功就把系统 IPv6 DNS 指向 ::1。
        let mut v6_errors: Vec<String> = Vec::new();
        let mut v6_udp = match UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, bind_port))) {
            Ok(sock) => Some(sock),
            Err(e) => {
                v6_errors.push(format!("IPv6 UDP 53 监听启动失败：{}", e));
                None
            }
        };
        let mut v6_tcp = match TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, bind_port)))
        {
            Ok(listener) => Some(listener),
            Err(e) => {
                v6_errors.push(format!("IPv6 TCP 53 监听启动失败：{}", e));
                None
            }
        };
        let ipv6_status = assess_ipv6_listen(v6_udp.is_some(), v6_tcp.is_some(), v6_errors);
        if !ipv6_status.ready {
            // 只有一个协议绑定成功也不能继续提供半残的 IPv6 DNS 服务，统一释放。
            v6_udp = None;
            v6_tcp = None;
        }

        let mut listens = vec![format!("127.0.0.1:{}", bind_port)];
        if ipv6_status.ready {
            listens.push(format!("[::1]:{}", bind_port));
        }
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            expected_threads: std::sync::atomic::AtomicUsize::new(0),
            alive_threads: std::sync::atomic::AtomicUsize::new(0),
            mode: RwLock::new(mode.to_string()),
            provider: RwLock::new(Some(provider)),
            domestic_provider: RwLock::new(domestic),
            proxy: RwLock::new(route),
            unknown_policy: RwLock::new(unknown_policy),
            emergency_fallback: AtomicBool::new(emergency_fallback),
            stats: Mutex::new(Stats::default()),
            listens: Mutex::new(listens),
            started_at: Mutex::new(now_iso()),
            ipv6_listen: Mutex::new(ipv6_status.clone()),
            cache: Mutex::new(HashMap::new()),
            upstream_logged: Mutex::new(HashMap::new()),
        });
        if !ipv6_status.ready {
            crate::logging::log_line(
                "",
                "WARN",
                "localdns",
                &format!(
                    "IPv6 本地 DNS 未启动（系统 IPv6 DNS 不应指向 ::1）：{}",
                    ipv6_status.error_text()
                ),
            );
        }
        let mut workers = Vec::new();
        let mut listeners = Vec::new();

        // 固定的 UDP 工作线程池
        let (job_tx, job_rx) = crossbeam_channel::bounded::<UdpJob>(UDP_QUEUE_MAX);
        for _ in 0..UDP_WORKERS {
            let sh = shared.clone();
            let rx = job_rx.clone();
            shared.alive_threads.fetch_add(1, Ordering::AcqRel);
            workers.push(std::thread::spawn(move || {
                let _alive = AliveGuard(sh.clone());
                loop {
                    match rx.recv_timeout(Duration::from_millis(200)) {
                        Ok(job) => {
                            // 停止时不再处理排队中的旧查询，直接退出，避免队列里几百个超时任务
                            // 把关闭操作和退出操作拖住好几分钟。
                            if sh.stop.load(Ordering::Relaxed) {
                                break;
                            }
                            if let Some(resp) = handle_query(&sh, &job.query) {
                                // 监听线程退出后弱引用会失效，此时套接字已释放，不能再发送。
                                if let Some(sock) = job.sock.upgrade() {
                                    let _ = sock.send_to(&resp, job.peer);
                                }
                            }
                            if sh.stop.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                            if sh.stop.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
            }));
        }

        // IPv4 UDP
        {
            let udp = Arc::new(udp);
            let sh = shared.clone();
            let tx = job_tx.clone();
            shared.alive_threads.fetch_add(1, Ordering::AcqRel);
            listeners.push(std::thread::spawn(move || {
                let _alive = AliveGuard(sh.clone());
                let mut buf = [0u8; 4096];
                let mut consecutive_errors = 0u32;
                while !sh.stop.load(Ordering::Relaxed) {
                    let (len, peer) = match udp.recv_from(&mut buf) {
                        Ok(v) => {
                            consecutive_errors = 0;
                            v
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue
                        }
                        Err(_) => {
                            consecutive_errors += 1;
                            if consecutive_errors >= 20 {
                                // 监听套接字已经不可用：退出线程，让 is_running() 能发现服务异常。
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                            continue;
                        }
                    };
                    // 队列满说明瞬间查询量已经超过处理能力，直接丢掉让客户端自己重发
                    let _ = tx.try_send(UdpJob {
                        query: buf[..len].to_vec(),
                        peer,
                        sock: Arc::downgrade(&udp),
                    });
                }
            }));
        }
        // IPv4 TCP
        {
            let sh = shared.clone();
            shared.alive_threads.fetch_add(1, Ordering::AcqRel);
            listeners.push(std::thread::spawn(move || {
                let _alive = AliveGuard(sh.clone());
                let mut consecutive_errors = 0u32;
                while !sh.stop.load(Ordering::Relaxed) {
                    match tcp.accept() {
                        Ok((stream, _peer)) => {
                            consecutive_errors = 0;
                            let sh2 = sh.clone();
                            std::thread::spawn(move || handle_tcp_conn(sh2, stream));
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(30));
                        }
                        Err(_) => {
                            consecutive_errors += 1;
                            if consecutive_errors >= 20 {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(60));
                        }
                    }
                }
            }));
        }
        // IPv6（只有 UDP/TCP 都绑定成功才会进入这里）
        if let (Some(udp6), Some(tcp6)) = (v6_udp, v6_tcp) {
            udp6.set_read_timeout(Some(Duration::from_millis(120))).ok();
            tcp6.set_nonblocking(true).ok();
            {
                let udp6 = Arc::new(udp6);
                let sh = shared.clone();
                let tx6 = job_tx.clone();
                shared.alive_threads.fetch_add(1, Ordering::AcqRel);
                listeners.push(std::thread::spawn(move || {
                    let _alive = AliveGuard(sh.clone());
                    let mut buf = [0u8; 4096];
                    let mut consecutive_errors = 0u32;
                    while !sh.stop.load(Ordering::Relaxed) {
                        let (len, peer) = match udp6.recv_from(&mut buf) {
                            Ok(v) => {
                                consecutive_errors = 0;
                                v
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::TimedOut
                                        | std::io::ErrorKind::Interrupted
                                ) =>
                            {
                                continue
                            }
                            Err(_) => {
                                consecutive_errors += 1;
                                if consecutive_errors >= 20 {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(50));
                                continue;
                            }
                        };
                        let _ = tx6.try_send(UdpJob {
                            query: buf[..len].to_vec(),
                            peer,
                            sock: Arc::downgrade(&udp6),
                        });
                    }
                }));
            }
            {
                let sh = shared.clone();
                shared.alive_threads.fetch_add(1, Ordering::AcqRel);
                listeners.push(std::thread::spawn(move || {
                    let _alive = AliveGuard(sh.clone());
                    let mut consecutive_errors = 0u32;
                    while !sh.stop.load(Ordering::Relaxed) {
                        match tcp6.accept() {
                            Ok((stream, _)) => {
                                consecutive_errors = 0;
                                let sh2 = sh.clone();
                                std::thread::spawn(move || handle_tcp_conn(sh2, stream));
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(30));
                            }
                            Err(_) => {
                                consecutive_errors += 1;
                                if consecutive_errors >= 20 {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(60));
                            }
                        }
                    }
                }));
            }
        }
        shared
            .expected_threads
            .store(workers.len() + listeners.len(), Ordering::Release);
        Ok((
            LocalDnsService {
                shared,
                listeners: Mutex::new(listeners),
                workers: Mutex::new(workers),
            },
            bind_port,
        ))
    }

    pub fn update_config(&self, provider: &'static Provider, route: ProxyRoute) {
        *self.shared.mode.write() = "single".to_string();
        *self.shared.provider.write() = Some(provider);
        *self.shared.domestic_provider.write() = None;
        *self.shared.unknown_policy.write() = UnknownPolicy::default();
        *self.shared.proxy.write() = route;
        // 换了上游或线路，旧缓存不能再用
        self.shared.cache.lock().clear();
    }

    pub fn update_split_config(
        &self,
        domestic: &'static Provider,
        foreign: &'static Provider,
        route: ProxyRoute,
        unknown_policy: UnknownPolicy,
    ) {
        *self.shared.mode.write() = "split".to_string();
        *self.shared.provider.write() = Some(foreign);
        *self.shared.domestic_provider.write() = Some(domestic);
        *self.shared.unknown_policy.write() = unknown_policy;
        *self.shared.proxy.write() = route;
        self.shared.cache.lock().clear();
    }

    pub fn update_proxy(&self, route: ProxyRoute) {
        *self.shared.proxy.write() = route;
        self.shared.cache.lock().clear();
    }

    pub fn clear_cache(&self) {
        self.shared.cache.lock().clear();
    }

    /// 只发出停止信号，不等待线程退出；用于紧急恢复自动 DNS 的最高优先级抢占。
    pub fn signal_stop(&self) {
        self.shared.stop.store(true, Ordering::Release);
    }

    /// 停止服务：同步等待监听线程退出（最多约 120ms），工作线程被分离并在上游请求返回后自行退出。
    /// 这样关闭本地转发、恢复自动 DNS 不会再被排队/卡住的 DoH 查询拖住。
    pub fn stop(&self) {
        self.signal_stop();
        let handles: Vec<JoinHandle<()>> = self.listeners.lock().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        // 工作线程只持有 Weak<UdpSocket>，监听线程退出后端口已经释放；这里只分离，不阻塞调用方。
        self.workers.lock().clear();
    }

    pub fn ipv6_status(&self) -> Ipv6ListenStatus {
        self.shared.ipv6_listen.lock().clone()
    }

    pub fn ipv6_ready(&self) -> bool {
        self.shared.ipv6_listen.lock().ready
    }

    pub fn stats_json(&self) -> Value {
        let s = self.shared.stats.lock();
        let ipv6 = self.shared.ipv6_listen.lock().clone();
        json!({
            "queries": s.queries,
            "success": s.success,
            "failed": s.failed,
            "domestic_queries": s.domestic,
            "foreign_queries": s.foreign,
            "ip_fallback_queries": s.ip_fallback,
            "privacy_queries": s.privacy,
            "emergency_queries": s.emergency,
            "last_route": s.last_route.unwrap_or(""),
            "last_error": s.last_error,
            "last_latency_ms": s.last_latency_ms,
            "started_at": *self.shared.started_at.lock(),
            "listen": *self.shared.listens.lock(),
            "ipv6": {
                "ready": ipv6.ready,
                "udp": ipv6.udp,
                "tcp": ipv6.tcp,
                "errors": ipv6.errors,
            },
        })
    }

    pub fn is_running(&self) -> bool {
        if self.shared.stop.load(Ordering::Acquire) {
            return false;
        }
        let expected = self.shared.expected_threads.load(Ordering::Acquire);
        expected > 0 && self.shared.alive_threads.load(Ordering::Acquire) == expected
    }

    /// 本机 127.0.0.1 DNS TCP 监听是否仍能接受连接。
    /// 用于系统休眠/睡眠恢复后的主动探活：线程还活着不代表套接字一定可用。
    pub fn probe_ipv4_tcp(&self) -> bool {
        if !self.is_running() {
            return false;
        }
        let addr = self
            .shared
            .listens
            .lock()
            .first()
            .and_then(|s| s.parse::<SocketAddr>().ok());
        let Some(addr) = addr else {
            return false;
        };
        TcpStream::connect_timeout(&addr, Duration::from_millis(900)).is_ok()
    }
}

impl Drop for LocalDnsService {
    fn drop(&mut self) {
        if !self.shared.stop.load(Ordering::Relaxed) {
            self.stop();
        }
    }
}

fn remember_and_ok(
    shared: &Arc<Shared>,
    cache_key: Vec<u8>,
    resp: Vec<u8>,
    route: &'static str,
    start: Instant,
) -> Vec<u8> {
    if let Some(ttl) = dns::min_answer_ttl(&resp).filter(|ttl| *ttl > 0) {
        // 尊重短 TTL 和禁止缓存的应答，最长缓存 10 分钟
        let ttl = ttl.min(600) as u64;
        let mut cache = shared.cache.lock();
        if cache.len() >= CACHE_MAX {
            cache.retain(|_, e| e.expires > start);
            if cache.len() >= CACHE_MAX {
                if let Some(key) = cache.iter().min_by_key(|(_, e)| e.expires).map(|(k, _)| k.clone()) {
                    cache.remove(&key);
                }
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
    stats.last_route = Some(route);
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

fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        28 => "AAAA",
        _ => "其他",
    }
}

/// 日志只记录上游和查询类型，不记录完整域名、客户端地址等敏感信息。
fn upstream_log_message(provider: &Provider, qtype: u16) -> String {
    format!(
        "DNS 查询转发：上游={}（{}），类型={}",
        provider.id,
        provider.name,
        qtype_name(qtype)
    )
}

fn log_upstream_attempt(shared: &Arc<Shared>, provider: &'static Provider, qtype: u16) {
    let key = (provider.id, qtype);
    let now = Instant::now();
    {
        let mut logged = shared.upstream_logged.lock();
        if let Some(last) = logged.get(&key) {
            if now.duration_since(*last) < Duration::from_secs(60) {
                return;
            }
        }
        logged.insert(key, now);
    }
    crate::logging::log_line(
        "",
        "INFO",
        "localdns",
        &upstream_log_message(provider, qtype),
    );
}

fn log_emergency_attempt(shared: &Arc<Shared>, qtype: u16) {
    let key = ("emergency:alidns", qtype);
    let now = Instant::now();
    {
        let mut logged = shared.upstream_logged.lock();
        if let Some(last) = logged.get(&key) {
            if now.duration_since(*last) < Duration::from_secs(60) {
                return;
            }
        }
        logged.insert(key, now);
    }
    crate::logging::log_line(
        "",
        "WARN",
        "localdns",
        &format!(
            "DNS 应急兜底：原上游不可用，临时改用 {}（{}，加密直连），类型={}",
            EMERGENCY_PROVIDER_ID,
            get_provider(EMERGENCY_PROVIDER_ID)
                .map(|p| p.name)
                .unwrap_or("阿里 AliDNS"),
            qtype_name(qtype)
        ),
    );
}

/// 原上游失败后的最终兜底决策：优先使用应急加密上游；应急也失败时保留原错误（调用方返回 SERVFAIL）。
/// 绝不回退到明文 DNS，也不在正常成功路径上打扰应急上游。
fn finalize_with_emergency<FE>(
    primary: Result<(Vec<u8>, &'static str), ProbeError>,
    emergency: FE,
) -> Result<(Vec<u8>, &'static str), ProbeError>
where
    FE: FnOnce() -> Option<Vec<u8>>,
{
    match primary {
        Ok(v) => Ok(v),
        Err(primary_err) => match emergency() {
            Some(resp) => Ok((resp, "emergency")),
            None => Err(primary_err),
        },
    }
}

fn allow_emergency_fallback(shared: &Arc<Shared>, primary: &Provider, route: &ProxyRoute) -> bool {
    if !shared.emergency_fallback.load(Ordering::Acquire) {
        return false;
    }
    // 本来就是阿里 DoH 直连时失败，不再原地重试同一个上游。
    !(primary.id == EMERGENCY_PROVIDER_ID && matches!(route, ProxyRoute::Direct))
}

/// 单次 split 查询的核心分发逻辑。把上游调用抽象成闭包，便于单元测试验证实际命中的目标上游。
fn resolve_split_with<FD, FF>(
    rule_set: &rules::RuleSet,
    query: &[u8],
    policy: UnknownPolicy,
    mut ask_domestic: FD,
    mut ask_foreign: FF,
) -> Result<(Vec<u8>, &'static str), ProbeError>
where
    FD: FnMut(&[u8]) -> Result<Vec<u8>, ProbeError>,
    FF: FnMut(&[u8]) -> Result<Vec<u8>, ProbeError>,
{
    let domain = dns::extract_question(query)
        .map(|(d, _)| d)
        .unwrap_or_default();
    match rule_set.classify(&domain) {
        Route::Domestic => {
            let resp = ask_domestic(query)?;
            Ok((resp, "domestic"))
        }
        Route::Foreign => {
            let resp = ask_foreign(query)?;
            Ok((resp, "foreign"))
        }
        Route::Unknown => match policy {
            UnknownPolicy::DomesticFirst => {
                if !rule_set.has_cn_data() {
                    // 只有内置兜底域名、没有中国 IP 库时，未知域名不做 IP 判断，避免把国内站点误送国外。
                    let resp = ask_domestic(query)?;
                    return Ok((resp, "domestic"));
                }
                match ask_domestic(query) {
                    Ok(resp) => {
                        if rule_set.answer_looks_domestic(&resp) {
                            return Ok((resp, "domestic"));
                        }
                        match ask_foreign(query) {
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
                    Err(dom_err) => match ask_foreign(query) {
                        Ok(fresp) => Ok((fresp, "ip-fallback")),
                        Err(ferr) => Err(ProbeError {
                            code: "both_failed".into(),
                            error: format!(
                                "国内上游失败（{}）；国外上游也失败（{}）",
                                dom_err.error, ferr.error
                            ),
                            advice: "检查本机网络和本地代理是否可用".into(),
                            detail: None,
                            stage: "network",
                        }),
                    },
                }
            }
            // 未知域名直接交给国外上游，不经过国内 DNS；失败返回 Err，由调用方回 SERVFAIL。
            UnknownPolicy::ForeignFirst => {
                let resp = ask_foreign(query)?;
                Ok((resp, "foreign"))
            }
            // 隐私优先：绝不能向国内 DNS 发送未知域名；国外上游不可用时直接失败，不回退国内。
            UnknownPolicy::PrivacyFirst => {
                let resp = ask_foreign(query)?;
                Ok((resp, "privacy"))
            }
        },
    }
}

fn handle_split(
    shared: &Arc<Shared>,
    query: &[u8],
    domestic: &'static Provider,
    foreign: &'static Provider,
    route: &ProxyRoute,
    policy: UnknownPolicy,
) -> Result<(Vec<u8>, &'static str), ProbeError> {
    let rule_set = rules::current();
    let qtype = dns::extract_question(query).map(|(_, q)| q).unwrap_or(0);
    resolve_split_with(
        &rule_set,
        query,
        policy,
        |q| {
            log_upstream_attempt(shared, domestic, qtype);
            // 国内上游明确直连；透明代理只用于境外查询。
            probe::doh_post_any(domestic, q, 5.0, &ProxyRoute::Direct)
        },
        |q| {
            log_upstream_attempt(shared, foreign, qtype);
            probe::doh_post_any(foreign, q, 5.0, route)
        },
    )
}

fn handle_query(shared: &Arc<Shared>, query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let start = Instant::now();
    let cache_key: Vec<u8> = query[2..].to_vec();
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
        stats.last_route = Some(route);
        stats.last_error = None;
        stats.last_latency_ms = Some(elapsed);
        return Some(resp);
    }
    let mode = shared.mode.read().clone();
    let provider = *shared.provider.read();
    let domestic = *shared.domestic_provider.read();
    let route = shared.proxy.read().clone();
    let policy = *shared.unknown_policy.read();
    let qtype = dns::extract_question(query).map(|(_, q)| q).unwrap_or(0);

    let Some(provider) = provider else {
        let mut stats = shared.stats.lock();
        stats.failed += 1;
        stats.last_error = Some("还没选上游服务商".into());
        drop(stats);
        return Some(dns::servfail_response(query));
    };

    let result = if mode == "split" {
        match domestic {
            Some(dom) => handle_split(shared, query, dom, provider, &route, policy),
            None => {
                log_upstream_attempt(shared, provider, qtype);
                probe::doh_post_any(provider, query, 5.0, &route).map(|r| (r, "foreign"))
            }
        }
    } else {
        log_upstream_attempt(shared, provider, qtype);
        probe::doh_post_any(provider, query, 5.0, &route).map(|r| (r, "foreign"))
    };
    // 网络通畅优先于继续坚持原上游：原上游失败时尝试一次阿里 DoH 加密直连作为应急兜底。
    // 这里只发生在原上游明确失败之后，不会把正常请求预先发给国内上游；仍然绝不使用明文 DNS。
    let result = finalize_with_emergency(result, || {
        if (mode == "split" && policy == UnknownPolicy::PrivacyFirst)
            || !allow_emergency_fallback(shared, provider, &route) {
            return None;
        }
        if shared.stop.load(Ordering::Relaxed) {
            return None;
        }
        let ali = get_provider(EMERGENCY_PROVIDER_ID)?;
        log_emergency_attempt(shared, qtype);
        probe::doh_post_any(ali, query, 2.5, &ProxyRoute::Direct).ok()
    });

    match result {
        Ok((resp, route)) => Some(remember_and_ok(shared, cache_key, resp, route, start)),
        Err(e) => Some(fail_response(shared, query, &e)),
    }
}

fn handle_tcp_conn(shared: Arc<Shared>, mut stream: TcpStream) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            return;
        }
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

#[cfg(test)]
pub(crate) fn automation_resolve_split(
    query: &[u8],
    policy: UnknownPolicy,
    calls: &std::cell::RefCell<Vec<&'static str>>,
    domestic_resp: Result<Vec<u8>, ProbeError>,
    foreign_resp: Result<Vec<u8>, ProbeError>,
) -> Result<(Vec<u8>, &'static str), ProbeError> {
    let set = rules::RuleSet::fallback().test_with_cn_data();
    resolve_split_with(
        &set,
        query,
        policy,
        |_| {
            calls.borrow_mut().push("domestic");
            domestic_resp.clone()
        },
        |_| {
            calls.borrow_mut().push("foreign");
            foreign_resp.clone()
        },
    )
}

#[cfg(test)]
pub(crate) fn automation_fail_response(query: &[u8], err: &ProbeError) -> Vec<u8> {
    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        expected_threads: std::sync::atomic::AtomicUsize::new(0),
        alive_threads: std::sync::atomic::AtomicUsize::new(0),
        mode: RwLock::new("single".to_string()),
        provider: RwLock::new(None),
        domestic_provider: RwLock::new(None),
        proxy: RwLock::new(ProxyRoute::Direct),
        unknown_policy: RwLock::new(UnknownPolicy::PrivacyFirst),
        emergency_fallback: AtomicBool::new(false),
        stats: Mutex::new(Stats::default()),
        listens: Mutex::new(Vec::new()),
        started_at: Mutex::new(now_iso()),
        ipv6_listen: Mutex::new(Ipv6ListenStatus::default()),
        cache: Mutex::new(HashMap::new()),
        upstream_logged: Mutex::new(HashMap::new()),
    });
    fail_response(&shared, query, err)
}

#[cfg(test)]
pub(crate) fn automation_ipv6_assess(
    udp: bool,
    tcp: bool,
    errors: Vec<String>,
) -> Ipv6ListenStatus {
    assess_ipv6_listen(udp, tcp, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::get_provider;
    use std::cell::RefCell;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn fake_response(query: &[u8], qtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut resp = query.to_vec();
        // QR=1, RD=1, RA=1，RCODE=0
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0;
        resp[7] = 1; // ANCOUNT=1
        resp[8] = 0;
        resp[9] = 0;
        resp[10] = 0;
        resp[11] = 0;
        resp.extend_from_slice(&[0xc0, 0x0c]); // 指向问题区的域名
        resp.extend_from_slice(&qtype.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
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

    fn run_with(
        set: &rules::RuleSet,
        query: &[u8],
        policy: UnknownPolicy,
        calls: &RefCell<Vec<&'static str>>,
        domestic_resp: Result<Vec<u8>, ProbeError>,
        foreign_resp: Result<Vec<u8>, ProbeError>,
    ) -> Result<(Vec<u8>, &'static str), ProbeError> {
        resolve_split_with(
            set,
            query,
            policy,
            |_| {
                calls.borrow_mut().push("domestic");
                domestic_resp.clone()
            },
            |_| {
                calls.borrow_mut().push("foreign");
                foreign_resp.clone()
            },
        )
    }

    #[test]
    fn explicit_domestic_and_foreign_rules_unchanged() {
        let set = rules::RuleSet::fallback();
        let (_, q_dom) = dns::build_dns_query("www.baidu.com", 1);
        let dom_resp = fake_response(&q_dom, 1, &[203, 0, 113, 10]);
        let calls = RefCell::new(Vec::new());
        let (resp, route) = run_with(
            &set,
            &q_dom,
            UnknownPolicy::PrivacyFirst,
            &calls,
            Ok(dom_resp.clone()),
            Err(timeout_error()),
        )
        .expect("国内规则应命中");
        assert_eq!(route, "domestic");
        assert_eq!(resp, dom_resp);
        assert_eq!(*calls.borrow(), vec!["domestic"]);

        let (_, q_for) = dns::build_dns_query("www.google.com", 28);
        let for_resp = fake_response(
            &q_for,
            28,
            &[
                0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
            ],
        );
        let calls = RefCell::new(Vec::new());
        let (resp, route) = run_with(
            &set,
            &q_for,
            UnknownPolicy::DomesticFirst,
            &calls,
            Err(timeout_error()),
            Ok(for_resp.clone()),
        )
        .expect("国外规则应命中");
        assert_eq!(route, "foreign");
        assert_eq!(resp, for_resp);
        assert_eq!(*calls.borrow(), vec!["foreign"]);
    }

    #[test]
    fn domestic_first_unknown_queries_domestic_then_foreign_on_non_cn_ip() {
        let set = rules::RuleSet::fallback().test_with_cn_data();

        // IPv4 未知域名：国内返回境外 IP -> 再用国外上游重查
        let (_, q_a) = dns::build_dns_query("unknown-example.test", 1);
        let dom_non_cn = fake_response(&q_a, 1, &[8, 8, 8, 8]);
        let for_a = fake_response(&q_a, 1, &[1, 1, 1, 1]);
        let calls = RefCell::new(Vec::new());
        let (resp, route) = run_with(
            &set,
            &q_a,
            UnknownPolicy::DomesticFirst,
            &calls,
            Ok(dom_non_cn),
            Ok(for_a.clone()),
        )
        .unwrap();
        assert_eq!(route, "ip-fallback");
        assert_eq!(resp, for_a);
        assert_eq!(*calls.borrow(), vec!["domestic", "foreign"]);

        // IPv6 未知域名同样遵循国内优先 + 非 CN 回退国外
        let (_, q_aaaa) = dns::build_dns_query("unknown-example.test", 28);
        let dom_non_cn_v6 = fake_response(
            &q_aaaa,
            28,
            &[
                0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
            ],
        );
        let for_aaaa = fake_response(
            &q_aaaa,
            28,
            &[
                0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
        );
        let calls = RefCell::new(Vec::new());
        let (resp, route) = run_with(
            &set,
            &q_aaaa,
            UnknownPolicy::DomesticFirst,
            &calls,
            Ok(dom_non_cn_v6),
            Ok(for_aaaa.clone()),
        )
        .unwrap();
        assert_eq!(route, "ip-fallback");
        assert_eq!(resp, for_aaaa);
        assert_eq!(*calls.borrow(), vec!["domestic", "foreign"]);

        // 国内返回中国/私有 IP 时只问国内
        let dom_cn = fake_response(&q_a, 1, &[127, 0, 0, 1]);
        let calls = RefCell::new(Vec::new());
        let (resp, route) = run_with(
            &set,
            &q_a,
            UnknownPolicy::DomesticFirst,
            &calls,
            Ok(dom_cn.clone()),
            Err(timeout_error()),
        )
        .unwrap();
        assert_eq!(route, "domestic");
        assert_eq!(resp, dom_cn);
        assert_eq!(*calls.borrow(), vec!["domestic"]);

        // 国内上游失败时回退国外（原有行为保留）
        let calls = RefCell::new(Vec::new());
        let (_, route) = run_with(
            &set,
            &q_a,
            UnknownPolicy::DomesticFirst,
            &calls,
            Err(timeout_error()),
            Ok(for_a),
        )
        .unwrap();
        assert_eq!(route, "ip-fallback");
        assert_eq!(*calls.borrow(), vec!["domestic", "foreign"]);
    }

    #[test]
    fn foreign_first_unknown_uses_foreign_only_for_ipv4_and_ipv6() {
        let set = rules::RuleSet::fallback().test_with_cn_data();
        for qtype in [1u16, 28u16] {
            let (_, q) = dns::build_dns_query("unknown-example.test", qtype);
            let resp = if qtype == 1 {
                fake_response(&q, 1, &[1, 1, 1, 1])
            } else {
                fake_response(
                    &q,
                    28,
                    &[
                        0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
                    ],
                )
            };
            let calls = RefCell::new(Vec::new());
            let (out, route) = run_with(
                &set,
                &q,
                UnknownPolicy::ForeignFirst,
                &calls,
                Ok(fake_response(
                    &q,
                    if qtype == 1 { 1 } else { 28 },
                    &[127, 0, 0, 1],
                )),
                Ok(resp.clone()),
            )
            .unwrap();
            assert_eq!(route, "foreign");
            assert_eq!(out, resp);
            assert_eq!(*calls.borrow(), vec!["foreign"], "qtype={}", qtype);
        }
    }

    #[test]
    fn privacy_first_unknown_never_contacts_domestic_and_fails_closed() {
        let set = rules::RuleSet::fallback().test_with_cn_data();

        // 国外可用：只问国外，绝不问国内
        let (_, q_a) = dns::build_dns_query("unknown-example.test", 1);
        let for_a = fake_response(&q_a, 1, &[1, 1, 1, 1]);
        let calls = RefCell::new(Vec::new());
        let (resp, route) = run_with(
            &set,
            &q_a,
            UnknownPolicy::PrivacyFirst,
            &calls,
            Ok(fake_response(&q_a, 1, &[127, 0, 0, 1])),
            Ok(for_a.clone()),
        )
        .unwrap();
        assert_eq!(route, "privacy");
        assert_eq!(resp, for_a);
        assert_eq!(*calls.borrow(), vec!["foreign"]);

        // IPv4 / IPv6 国外不可用：直接失败（调用方返回 SERVFAIL），不得回退国内
        for qtype in [1u16, 28u16] {
            let (_, q) = dns::build_dns_query("unknown-example.test", qtype);
            let calls = RefCell::new(Vec::new());
            let err = run_with(
                &set,
                &q,
                UnknownPolicy::PrivacyFirst,
                &calls,
                Ok(fake_response(&q, qtype, &[127, 0, 0, 1])),
                Err(timeout_error()),
            )
            .expect_err("隐私优先国外失败应返回错误");
            assert_eq!(err.code, "timeout");
            assert_eq!(
                *calls.borrow(),
                vec!["foreign"],
                "qtype={} 不得调用国内上游",
                qtype
            );

            // 与生产路径一致：上游错误 -> SERVFAIL
            let domestic_p = get_provider("alidns").unwrap();
            let foreign_p = get_provider("cloudflare").unwrap();
            let shared = Arc::new(Shared {
                stop: AtomicBool::new(false),
                expected_threads: std::sync::atomic::AtomicUsize::new(1),
                alive_threads: std::sync::atomic::AtomicUsize::new(1),
                mode: RwLock::new("split".into()),
                provider: RwLock::new(Some(foreign_p)),
                domestic_provider: RwLock::new(Some(domestic_p)),
                proxy: RwLock::new(ProxyRoute::Direct),
                unknown_policy: RwLock::new(UnknownPolicy::PrivacyFirst),
                emergency_fallback: AtomicBool::new(false),
                stats: Mutex::new(Stats::default()),
                listens: Mutex::new(Vec::new()),
                started_at: Mutex::new(String::new()),
                ipv6_listen: Mutex::new(Ipv6ListenStatus::default()),
                cache: Mutex::new(HashMap::new()),
                upstream_logged: Mutex::new(HashMap::new()),
            });
            let wire = fail_response(&shared, &q, &err);
            let (rcode, ips) = dns::response_ips(&wire).unwrap();
            assert_eq!(rcode, 2, "国外失败应返回 SERVFAIL");
            assert!(ips.is_empty());
        }
    }

    #[test]
    fn unknown_policy_parse_and_labels() {
        assert_eq!(UnknownPolicy::parse(None), UnknownPolicy::ForeignFirst);
        assert_eq!(
            UnknownPolicy::from_str("domestic"),
            Some(UnknownPolicy::DomesticFirst)
        );
        assert_eq!(
            UnknownPolicy::from_str("foreign_first"),
            Some(UnknownPolicy::ForeignFirst)
        );
        assert_eq!(
            UnknownPolicy::from_str("privacy-first"),
            Some(UnknownPolicy::PrivacyFirst)
        );
        assert_eq!(UnknownPolicy::from_str("bogus"), None);
        assert_eq!(UnknownPolicy::DomesticFirst.as_str(), "domestic");
        assert_eq!(UnknownPolicy::ForeignFirst.as_str(), "foreign");
        assert_eq!(UnknownPolicy::PrivacyFirst.as_str(), "privacy");
    }

    #[test]
    fn upstream_log_contains_provider_but_not_domain() {
        let p = get_provider("alidns").unwrap();
        let msg = upstream_log_message(p, 1);
        assert!(msg.contains("alidns"));
        assert!(msg.contains("A"));
        assert!(!msg.contains("unknown-example.test"));
        let msg6 = upstream_log_message(p, 28);
        assert!(msg6.contains("AAAA"));
        let _ = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let _ = IpAddr::V6(Ipv6Addr::LOCALHOST);
    }

    #[test]
    fn ipv6_listen_requires_both_udp_and_tcp_and_keeps_errors() {
        let ok = assess_ipv6_listen(true, true, vec![]);
        assert!(ok.ready && ok.udp && ok.tcp && ok.errors.is_empty());

        let tcp_fail =
            assess_ipv6_listen(true, false, vec!["IPv6 TCP 53 监听启动失败：denied".into()]);
        assert!(!tcp_fail.ready && !tcp_fail.udp && !tcp_fail.tcp);
        assert!(tcp_fail.error_text().contains("TCP 53"));
        assert!(tcp_fail.error_text().contains("已停止 IPv6 本地 DNS 监听"));

        let udp_fail =
            assess_ipv6_listen(false, true, vec!["IPv6 UDP 53 监听启动失败：denied".into()]);
        assert!(!udp_fail.ready && !udp_fail.udp && !udp_fail.tcp);
        assert!(udp_fail.error_text().contains("UDP 53"));

        let both_fail = assess_ipv6_listen(false, false, vec!["UDP err".into(), "TCP err".into()]);
        assert!(!both_fail.ready);
        assert_eq!(both_fail.errors.len(), 2);
    }

    #[test]
    fn emergency_fallback_only_on_primary_failure_and_never_plaintext() {
        let (_, q) = dns::build_dns_query("unknown-example.test", 1);
        let primary_resp = fake_response(&q, 1, &[1, 1, 1, 1]);
        let emergency_resp = fake_response(&q, 1, &[223, 5, 5, 5]);

        let mut called = false;
        let ok = finalize_with_emergency(Ok((primary_resp.clone(), "foreign")), || {
            called = true;
            Some(emergency_resp.clone())
        })
        .expect("正常主路径应成功");
        assert_eq!(ok.0, primary_resp);
        assert_eq!(ok.1, "foreign");
        assert!(!called, "主上游成功时不应触发应急兜底");

        let fell_back =
            finalize_with_emergency(Err(timeout_error()), || Some(emergency_resp.clone()))
                .expect("主上游失败后应使用阿里 DoH 应急结果");
        assert_eq!(fell_back.0, emergency_resp);
        assert_eq!(fell_back.1, "emergency");

        let both_failed = finalize_with_emergency(Err(timeout_error()), || None)
            .expect_err("原上游和应急上游都失败时必须报错，由调用方返回 SERVFAIL");
        assert_eq!(both_failed.code, "timeout");

        let foreign = get_provider("cloudflare").unwrap();
        let ali = get_provider(EMERGENCY_PROVIDER_ID).unwrap();
        let make_shared = |enabled: bool| {
            Arc::new(Shared {
                stop: AtomicBool::new(false),
                expected_threads: std::sync::atomic::AtomicUsize::new(1),
                alive_threads: std::sync::atomic::AtomicUsize::new(1),
                mode: RwLock::new("single".into()),
                provider: RwLock::new(Some(foreign)),
                domestic_provider: RwLock::new(None),
                proxy: RwLock::new(ProxyRoute::Direct),
                unknown_policy: RwLock::new(UnknownPolicy::DomesticFirst),
                emergency_fallback: AtomicBool::new(enabled),
                stats: Mutex::new(Stats::default()),
                listens: Mutex::new(Vec::new()),
                started_at: Mutex::new(String::new()),
                ipv6_listen: Mutex::new(Ipv6ListenStatus::default()),
                cache: Mutex::new(HashMap::new()),
                upstream_logged: Mutex::new(HashMap::new()),
            })
        };
        let shared = make_shared(true);
        assert!(allow_emergency_fallback(
            &shared,
            foreign,
            &ProxyRoute::Direct
        ));
        assert!(
            !allow_emergency_fallback(&shared, ali, &ProxyRoute::Direct),
            "本来就是阿里直连时失败不应原地重试同一个上游"
        );
        let shared_off = make_shared(false);
        assert!(!allow_emergency_fallback(
            &shared_off,
            foreign,
            &ProxyRoute::Direct
        ));
        let local_route = ProxyRoute::Local(crate::proxy::ProxyEndpoint {
            kind: "http".into(),
            host: "127.0.0.1".into(),
            port: 7890,
            username: String::new(),
            password: None,
        });
        assert!(allow_emergency_fallback(&shared, ali, &local_route));
    }

    #[test]
    fn stop_signals_listeners_and_returns_without_waiting_for_workers() {
        let provider = get_provider("alidns").unwrap();
        let (service, _port) = LocalDnsService::start_for_test(provider, ProxyRoute::Direct)
            .expect("临时端口启动本地监听");
        assert!(service.is_running());
        service.signal_stop();
        assert!(!service.is_running());
        let start = Instant::now();
        service.stop();
        assert!(
            start.elapsed() < Duration::from_millis(800),
            "停止监听不应等待卡住的工作线程"
        );
        assert!(!service.is_running());
    }

    #[test]
    fn tcp_probe_verifies_local_listener_and_detects_stop() {
        let provider = get_provider("alidns").unwrap();
        let (service, _port) = LocalDnsService::start_for_test(provider, ProxyRoute::Direct)
            .expect("临时端口启动本地监听");
        assert!(service.is_running());
        assert!(
            service.probe_ipv4_tcp(),
            "本地 DNS 正常监听时 TCP 探活应通过"
        );
        service.stop();
        assert!(!service.is_running());
        assert!(
            !service.probe_ipv4_tcp(),
            "监听停止后 TCP 探活必须失败，供健康检查触发自动重建"
        );
    }
}
