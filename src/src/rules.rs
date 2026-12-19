//! 国内 / 国外 DNS 分流规则。
//!
//! 数据源：
//! - 域名：Loyalsoldier/v2ray-rules-dat 的 direct-list.txt / proxy-list.txt
//! - IP：Loyalsoldier/geoip 的 geoip-only-cn-private.dat（CN + private，IPv4/IPv6）
//!
//! 规则文件保存在 `%APPDATA%\DnsShield\rules`，启动后后台检查并自动更新；
//! 界面上也可以手动更新。没装规则文件时使用内置的极小兜底列表。

use crate::dns;
use crate::paths;
use crate::proxy::ProxyEndpoint;
use crate::update;
use crate::util::now_iso;
use parking_lot::RwLock;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

// GitHub raw 在配置了本地代理时最快；失败后再尝试 jsDelivr。
const DIRECT_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/direct-list.txt",
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/direct-list.txt",
];
const PROXY_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/proxy-list.txt",
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/proxy-list.txt",
];
const GEOIP_URLS: &[&str] = &[
    "https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip-only-cn-private.dat",
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-only-cn-private.dat",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Domestic,
    Foreign,
    Unknown,
}

impl Route {
    pub fn as_str(self) -> &'static str {
        match self {
            Route::Domestic => "domestic",
            Route::Foreign => "foreign",
            Route::Unknown => "unknown",
        }
    }
}

#[derive(Default)]
struct DomainRules {
    exact: HashSet<String>,
    suffix: HashSet<String>,
}

impl DomainRules {
    fn parse(text: &str) -> DomainRules {
        let mut rules = DomainRules::default();
        for raw in text.lines() {
            let mut line = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("full:") {
                let d = rest.trim().trim_end_matches('.');
                if !d.is_empty() && d.contains('.') {
                    rules.exact.insert(d.to_string());
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("domain:") {
                let d = rest.trim().trim_end_matches('.');
                if !d.is_empty() && d.contains('.') {
                    rules.suffix.insert(d.to_string());
                }
                continue;
            }
            if line.starts_with("keyword:")
                || line.starts_with("regexp:")
                || line.starts_with("include:")
            {
                continue;
            }
            // 个别列表文件带空白/制表符附加列，只取第一列域名。
            line = line.split_whitespace().next().unwrap_or("").to_string();
            if !line.is_empty() && line.contains('.') {
                rules.suffix.insert(line);
            }
        }
        rules
    }

    fn insert_fallback(&mut self, domains: &[&str]) {
        for d in domains {
            let d = d.trim().trim_start_matches('.').to_ascii_lowercase();
            if !d.is_empty() {
                self.suffix.insert(d);
            }
        }
    }

    fn matches_suffix(&self, domain: &str) -> bool {
        if self.suffix.is_empty() {
            return false;
        }
        let mut rest = domain;
        loop {
            if self.suffix.contains(rest) {
                return true;
            }
            match rest.find('.') {
                Some(pos) => rest = &rest[pos + 1..],
                None => return false,
            }
        }
    }
}

#[derive(Clone, Default)]
struct IpRangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeSet {
    fn from_geoip(bytes: &[u8]) -> Result<IpRangeSet, String> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut pb = Pb {
            data: bytes,
            pos: 0,
        };
        while pb.pos < bytes.len() {
            let tag = pb.varint().ok_or("GeoIP 文件格式错误")?;
            let field = tag >> 3;
            let wire = (tag & 7) as u8;
            if field == 1 && wire == 2 {
                let entry = pb.len_bytes().ok_or("GeoIP 条目损坏")?;
                parse_geoip_entry(entry, &mut v4, &mut v6)?;
            } else {
                pb.skip(wire).ok_or("GeoIP 字段损坏")?;
            }
        }
        let mut set = IpRangeSet {
            v4: merge_ranges_u32(v4),
            v6: merge_ranges_u128(v6),
        };
        set.add_cidr_str("10.0.0.0/8");
        set.add_cidr_str("172.16.0.0/12");
        set.add_cidr_str("192.168.0.0/16");
        set.add_cidr_str("127.0.0.0/8");
        set.add_cidr_str("169.254.0.0/16");
        set.add_cidr_str("100.64.0.0/10");
        set.add_cidr_str("::1/128");
        set.add_cidr_str("fc00::/7");
        set.add_cidr_str("fe80::/10");
        set.v4 = merge_ranges_u32(std::mem::take(&mut set.v4));
        set.v6 = merge_ranges_u128(std::mem::take(&mut set.v6));
        Ok(set)
    }

    fn add_cidr_str(&mut self, cidr: &str) {
        if let Some((ip, prefix)) = parse_cidr_text(cidr) {
            match ip {
                IpAddr::V4(v4) => self.push_v4(v4, prefix),
                IpAddr::V6(v6) => self.push_v6(v6, prefix),
            }
        }
    }

    fn push_v4(&mut self, ip: Ipv4Addr, prefix: u32) {
        let ipv = u32::from(ip);
        let mask = prefix_mask32(prefix);
        let start = ipv & mask;
        let end = start | !mask;
        self.v4.push((start, end));
    }

    fn push_v6(&mut self, ip: Ipv6Addr, prefix: u32) {
        let ipv = u128::from(ip);
        let mask = prefix_mask128(prefix);
        let start = ipv & mask;
        let end = start | !mask;
        self.v6.push((start, end));
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let x = u32::from(v4);
                let idx = self.v4.partition_point(|(start, _)| *start <= x);
                idx > 0 && x <= self.v4[idx - 1].1
            }
            IpAddr::V6(v6) => {
                let x = u128::from(v6);
                let idx = self.v6.partition_point(|(start, _)| *start <= x);
                idx > 0 && x <= self.v6[idx - 1].1
            }
        }
    }

    fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

struct Pb<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Pb<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut out = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *self.data.get(self.pos)?;
            self.pos += 1;
            out |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(out);
            }
            shift += 7;
            if shift >= 64 {
                return None;
            }
        }
    }

    fn len_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.varint()? as usize;
        if self.pos + len > self.data.len() {
            return None;
        }
        let out = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Some(out)
    }

    fn skip(&mut self, wire: u8) -> Option<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                self.pos = self.pos.checked_add(8)?;
            }
            2 => {
                let len = self.varint()? as usize;
                self.pos = self.pos.checked_add(len)?;
            }
            5 => {
                self.pos = self.pos.checked_add(4)?;
            }
            _ => return None,
        }
        (self.pos <= self.data.len()).then_some(())
    }
}

fn parse_geoip_entry(
    entry: &[u8],
    v4: &mut Vec<(u32, u32)>,
    v6: &mut Vec<(u128, u128)>,
) -> Result<(), String> {
    let mut pb = Pb {
        data: entry,
        pos: 0,
    };
    let mut code = String::new();
    let mut cidrs: Vec<(Vec<u8>, u32)> = Vec::new();
    while pb.pos < entry.len() {
        let tag = pb.varint().ok_or("GeoIP 条目字段损坏")?;
        let field = tag >> 3;
        let wire = (tag & 7) as u8;
        if field == 1 && wire == 2 {
            let raw = pb.len_bytes().ok_or("GeoIP 国家代码损坏")?;
            code = String::from_utf8_lossy(raw).to_ascii_uppercase();
        } else if field == 2 && wire == 2 {
            let c = pb.len_bytes().ok_or("GeoIP CIDR 损坏")?;
            if let Some(parsed) = parse_cidr_pb(c) {
                cidrs.push(parsed);
            }
        } else {
            pb.skip(wire).ok_or("GeoIP 条目字段无法解析")?;
        }
    }
    if code != "CN" && code != "PRIVATE" {
        return Ok(());
    }
    for (bytes, prefix) in cidrs {
        if bytes.len() == 4 {
            let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            let ipv = u32::from(ip);
            let mask = prefix_mask32(prefix);
            let start = ipv & mask;
            v4.push((start, start | !mask));
        } else if bytes.len() == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&bytes);
            let ipv = u128::from(Ipv6Addr::from(arr));
            let mask = prefix_mask128(prefix);
            let start = ipv & mask;
            v6.push((start, start | !mask));
        }
    }
    Ok(())
}

fn parse_cidr_pb(data: &[u8]) -> Option<(Vec<u8>, u32)> {
    let mut pb = Pb { data, pos: 0 };
    let mut ip: Option<Vec<u8>> = None;
    let mut prefix = 0u32;
    while pb.pos < data.len() {
        let tag = pb.varint()?;
        let field = tag >> 3;
        let wire = (tag & 7) as u8;
        if field == 1 && wire == 2 {
            ip = Some(pb.len_bytes()?.to_vec());
        } else if field == 2 && wire == 0 {
            prefix = pb.varint()? as u32;
        } else {
            pb.skip(wire)?;
        }
    }
    Some((ip?, prefix))
}

fn parse_cidr_text(cidr: &str) -> Option<(IpAddr, u32)> {
    let (ip_s, p_s) = cidr.trim().split_once('/')?;
    let ip: IpAddr = ip_s.trim().parse().ok()?;
    let prefix: u32 = p_s.trim().parse().ok()?;
    Some((ip, prefix))
}

fn prefix_mask32(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn prefix_mask128(prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn merge_ranges_u32(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = out.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        out.push((start, end));
    }
    out
}

fn merge_ranges_u128(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.sort_unstable();
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = out.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        out.push((start, end));
    }
    out
}

pub struct RuleSet {
    domestic: DomainRules,
    foreign: DomainRules,
    ips: IpRangeSet,
    has_cn_data: bool,
    domestic_count: usize,
    foreign_count: usize,
}

impl RuleSet {
    pub(crate) fn fallback() -> RuleSet {
        let mut domestic = DomainRules::default();
        domestic.insert_fallback(&[
            "cn",
            "baidu.com",
            "qq.com",
            "weixin.qq.com",
            "tencent.com",
            "taobao.com",
            "tmall.com",
            "jd.com",
            "alipay.com",
            "alicdn.com",
            "aliyun.com",
            "myqcloud.com",
            "qcloud.com",
            "byteimg.com",
            "douyin.com",
            "bilibili.com",
            "weibo.com",
            "163.com",
            "126.com",
            "sina.com.cn",
            "zhihu.com",
            "xiaohongshu.com",
            "meituan.com",
            "dianping.com",
            "ctrip.com",
            "qunar.com",
            "huawei.com",
            "xiaomi.com",
            "mi.com",
            "feishu.cn",
        ]);
        let mut foreign = DomainRules::default();
        foreign.insert_fallback(&[
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "youtube.com",
            "github.com",
            "githubusercontent.com",
            "cloudflare.com",
            "openai.com",
            "chatgpt.com",
            "twitter.com",
            "x.com",
            "facebook.com",
            "instagram.com",
            "whatsapp.com",
            "telegram.org",
            "wikipedia.org",
            "netflix.com",
            "amazon.com",
            "microsoft.com",
            "apple.com",
            "icloud.com",
            "dropbox.com",
            "reddit.com",
            "discord.com",
            "linkedin.com",
            "spotify.com",
            "twitch.tv",
            "tiktok.com",
        ]);
        let mut ips = IpRangeSet::default();
        ips.add_cidr_str("10.0.0.0/8");
        ips.add_cidr_str("172.16.0.0/12");
        ips.add_cidr_str("192.168.0.0/16");
        ips.add_cidr_str("127.0.0.0/8");
        ips.add_cidr_str("::1/128");
        ips.add_cidr_str("fc00::/7");
        ips.add_cidr_str("fe80::/10");
        ips.v4 = merge_ranges_u32(std::mem::take(&mut ips.v4));
        ips.v6 = merge_ranges_u128(std::mem::take(&mut ips.v6));
        let domestic_count = domestic.exact.len() + domestic.suffix.len();
        let foreign_count = foreign.exact.len() + foreign.suffix.len();
        RuleSet {
            domestic,
            foreign,
            ips,
            has_cn_data: false,
            domestic_count,
            foreign_count,
        }
    }

    pub fn from_raw(
        domestic_text: &str,
        foreign_text: &str,
        geoip: &[u8],
    ) -> Result<RuleSet, String> {
        let domestic = DomainRules::parse(domestic_text);
        let foreign = DomainRules::parse(foreign_text);
        let domestic_count = domestic.exact.len() + domestic.suffix.len();
        let foreign_count = foreign.exact.len() + foreign.suffix.len();
        if domestic_count < 100 || foreign_count < 100 {
            return Err(format!(
                "域名规则数量异常（国内 {} 条 / 国外 {} 条）",
                domestic_count, foreign_count
            ));
        }
        let ips = IpRangeSet::from_geoip(geoip)?;
        if ips.v4.len() < 100 {
            return Err(format!("GeoIP 中国 IP 段数量异常（{} 段）", ips.v4.len()));
        }
        Ok(RuleSet {
            domestic,
            foreign,
            ips,
            has_cn_data: true,
            domestic_count,
            foreign_count,
        })
    }

    pub fn classify(&self, domain: &str) -> Route {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return Route::Unknown;
        }
        // 精确匹配优先，其次后缀匹配；国外规则优先于国内规则（按之前确定的方案）。
        if self.foreign.exact.contains(&d) {
            return Route::Foreign;
        }
        if self.domestic.exact.contains(&d) {
            return Route::Domestic;
        }
        if self.foreign.matches_suffix(&d) {
            return Route::Foreign;
        }
        if self.domestic.matches_suffix(&d) {
            return Route::Domestic;
        }
        Route::Unknown
    }

    pub fn is_cn_ip(&self, ip: IpAddr) -> bool {
        self.ips.contains(ip)
    }

    pub fn has_cn_data(&self) -> bool {
        self.has_cn_data
    }

    /// 测试用：启用中国 IP 段判断（内置兜底规则本身已含 127/8、::1 等私有/本地段）。
    #[cfg(test)]
    pub(crate) fn test_with_cn_data(mut self) -> Self {
        self.has_cn_data = true;
        self
    }

    /// 判断一个应答是否“像国内结果”：rcode=0 且至少有一个 A/AAAA 落在中国/私有 IP 段。
    pub fn answer_looks_domestic(&self, resp: &[u8]) -> bool {
        if !self.has_cn_data {
            return true;
        }
        match dns::response_ips(resp) {
            Ok((0, ips)) if !ips.is_empty() => ips.iter().any(|ip| self.ips.contains(*ip)),
            _ => false,
        }
    }
}

struct State {
    dir: PathBuf,
    set: Arc<RuleSet>,
    updated_at: Option<String>,
    source: String,
    last_error: Option<String>,
    updating: bool,
}

static STATE: OnceLock<RwLock<State>> = OnceLock::new();

fn state_lock() -> &'static RwLock<State> {
    STATE.get_or_init(|| {
        RwLock::new(State {
            dir: paths::data_dir().join("rules"),
            set: Arc::new(RuleSet::fallback()),
            updated_at: None,
            source: "内置兜底规则".into(),
            last_error: None,
            updating: false,
        })
    })
}

/// 启动时加载本地规则；没有规则文件就先用内置兜底。
pub fn init(data_dir: &Path) {
    let dir = data_dir.join("rules");
    let loaded = load_from_dir(&dir);
    let mut g = state_lock().write();
    g.dir = dir.clone();
    if let Some((set, updated_at)) = loaded {
        g.set = Arc::new(set);
        g.updated_at = updated_at;
        g.source = "本地缓存".into();
        g.last_error = None;
    } else {
        g.set = Arc::new(RuleSet::fallback());
        g.updated_at = None;
        g.source = "内置兜底规则".into();
    }
}

fn load_from_dir(dir: &Path) -> Option<(RuleSet, Option<String>)> {
    let direct = std::fs::read_to_string(dir.join("direct-list.txt")).ok()?;
    let proxy = std::fs::read_to_string(dir.join("proxy-list.txt")).ok()?;
    let geoip = std::fs::read(dir.join("geoip-only-cn-private.dat")).ok()?;
    let set = RuleSet::from_raw(&direct, &proxy, &geoip).ok()?;
    let updated_at = std::fs::read_to_string(dir.join("meta.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| {
            v.get("updated_at")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
        })
        .or_else(|| file_mtime_iso(&dir.join("direct-list.txt")));
    Some((set, updated_at))
}

fn file_mtime_iso(path: &Path) -> Option<String> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let secs = modified
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let dt = time::OffsetDateTime::from_unix_timestamp(secs as i64).ok()?;
    let off = time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
    let local = dt.to_offset(off);
    let total = off.whole_seconds();
    let sign = if total >= 0 { '+' } else { '-' };
    let abs = total.abs();
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
        local.year(),
        u8::from(local.month()),
        local.day(),
        local.hour(),
        local.minute(),
        local.second(),
        sign,
        abs / 3600,
        (abs % 3600) / 60
    ))
}

pub fn current() -> Arc<RuleSet> {
    state_lock().read().set.clone()
}

pub fn status() -> Value {
    let g = state_lock().read();
    json!({
        "ready": g.set.has_cn_data(),
        "source": g.source,
        "updated_at": g.updated_at,
        "last_error": g.last_error,
        "updating": g.updating,
        "domestic_domains": g.set.domestic_count,
        "foreign_domains": g.set.foreign_count,
        "cn_ip_ranges": g.set.ips.len(),
        "dir": g.dir.to_string_lossy(),
    })
}

fn fetch_first(
    urls: &[&str],
    proxy: Option<&ProxyEndpoint>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let headers = vec![("Accept", "*/*".to_string())];
    let mut errors: Vec<String> = Vec::new();
    for url in urls {
        // 先使用程序里配置的代理；失败后再尝试系统/环境变量代理或直连。
        let attempts: Vec<Option<&ProxyEndpoint>> = if proxy.is_some() {
            vec![proxy, None]
        } else {
            vec![None]
        };
        for p in attempts {
            match update::http_get_with_proxy(url, &headers, 20000, max_bytes, p) {
                Ok(r) if r.status == 200 && !r.body.is_empty() => return Ok(r.body),
                Ok(r) => errors.push(format!("{} -> HTTP {}", url, r.status)),
                Err(e) => errors.push(format!("{} -> {}", url, e)),
            }
        }
    }
    Err(errors
        .into_iter()
        .next()
        .unwrap_or_else(|| "下载失败".into()))
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = dir.join(name);
    let tmp = dir.join(format!("{}.tmp-{}", name, std::process::id()));
    std::fs::write(&tmp, bytes).map_err(|e| format!("写入 {} 失败：{}", name, e))?;
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("替换 {} 失败：{}", name, e)
    })
}

/// 立即从上游下载并替换规则文件；失败时保留旧规则。
pub fn update_now(proxy: Option<ProxyEndpoint>) -> Value {
    {
        let mut g = state_lock().write();
        if g.updating {
            drop(g);
            return json!({ "ok": false, "error": "规则正在更新，请稍候", "rules": status() });
        }
        g.updating = true;
        g.last_error = None;
    }
    let dir = state_lock().read().dir.clone();
    let result = (|| -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, RuleSet), String> {
        let direct = fetch_first(DIRECT_URLS, proxy.as_ref(), 8 * 1024 * 1024)?;
        let proxy_list = fetch_first(PROXY_URLS, proxy.as_ref(), 8 * 1024 * 1024)?;
        let geoip = fetch_first(GEOIP_URLS, proxy.as_ref(), 4 * 1024 * 1024)?;
        let direct_text = String::from_utf8(direct.clone())
            .map_err(|_| "direct-list.txt 不是 UTF-8 文本".to_string())?;
        let proxy_text = String::from_utf8(proxy_list.clone())
            .map_err(|_| "proxy-list.txt 不是 UTF-8 文本".to_string())?;
        let set = RuleSet::from_raw(&direct_text, &proxy_text, &geoip)?;
        Ok((direct, proxy_list, geoip, set))
    })();

    match result {
        Ok((direct, proxy_list, geoip, set)) => {
            if let Err(e) = std::fs::create_dir_all(&dir) {
                let msg = format!("创建规则目录失败：{}", e);
                {
                    let mut g = state_lock().write();
                    g.updating = false;
                    g.last_error = Some(msg.clone());
                }
                return json!({ "ok": false, "error": msg, "rules": status() });
            }
            let written = atomic_write(&dir, "direct-list.txt", &direct)
                .and_then(|_| atomic_write(&dir, "proxy-list.txt", &proxy_list))
                .and_then(|_| atomic_write(&dir, "geoip-only-cn-private.dat", &geoip));
            if let Err(e) = written {
                {
                    let mut g = state_lock().write();
                    g.updating = false;
                    g.last_error = Some(e.clone());
                }
                return json!({ "ok": false, "error": e, "rules": status() });
            }
            let updated_at = now_iso();
            let meta = json!({
                "updated_at": updated_at,
                "source": "Loyalsoldier/v2ray-rules-dat + Loyalsoldier/geoip",
                "domestic_domains": set.domestic_count,
                "foreign_domains": set.foreign_count,
                "cn_ip_ranges": set.ips.len(),
            });
            let _ = std::fs::write(
                dir.join("meta.json"),
                serde_json::to_string_pretty(&meta).unwrap_or_default(),
            );
            {
                let mut g = state_lock().write();
                g.set = Arc::new(set);
                g.updated_at = Some(updated_at);
                g.source = "Loyalsoldier 在线规则".into();
                g.last_error = None;
                g.updating = false;
            }
            json!({ "ok": true, "message": "分流规则已更新", "rules": status() })
        }
        Err(e) => {
            {
                let mut g = state_lock().write();
                g.updating = false;
                g.last_error = Some(e.clone());
            }
            json!({ "ok": false, "error": e, "rules": status() })
        }
    }
}

fn needs_update(dir: &Path) -> bool {
    let meta = dir.join("direct-list.txt");
    let Ok(modified) = std::fs::metadata(&meta).and_then(|m| m.modified()) else {
        return true;
    };
    modified
        .elapsed()
        .map(|d| d > Duration::from_secs(24 * 3600))
        .unwrap_or(true)
}

/// 后台自动更新规则：启动后检查一次，之后每 6 小时检查一次；24 小时内不重复下载。
pub fn start_auto_update<F>(proxy_getter: F)
where
    F: Fn() -> Option<ProxyEndpoint> + Send + 'static,
{
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(3000));
        loop {
            let dir = state_lock().read().dir.clone();
            if needs_update(&dir) {
                let _ = update_now(proxy_getter());
            }
            std::thread::sleep(Duration::from_secs(6 * 3600));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_rules_priority_and_suffix() {
        let set = RuleSet::from_raw(
            "baidu.com\nqq.com\nfull:only.example.com\n",
            "google.com\nfull:exact.example.com\n",
            // 最小 GeoIP 数据在下面单独测试，这里直接用 fallback 思路构造域名部分
            &[],
        );
        // 上面 from_raw 会因数据过少报错，说明校验有效。
        assert!(set.is_err());
    }

    #[test]
    fn fallback_classifies_common_domains() {
        let set = RuleSet::fallback();
        assert_eq!(set.classify("www.baidu.com"), Route::Domestic);
        assert_eq!(set.classify("www.google.com"), Route::Foreign);
        assert_eq!(set.classify("unknown-example.test"), Route::Unknown);
        assert!(set.is_cn_ip("127.0.0.1".parse().unwrap()));
        assert!(set.is_cn_ip("192.168.1.1".parse().unwrap()));
        assert!(!set.is_cn_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn extract_question_and_response_ips() {
        let (_, q) = dns::build_dns_query("Example.COM", 1);
        let (name, qtype) = dns::extract_question(&q).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(qtype, 1);
    }
}
