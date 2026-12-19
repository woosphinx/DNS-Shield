//! 内置的加密 DNS（DoH）服务商清单。
//!
//! 所有条目均为公开的 DoH 服务，包含：
//! - 系统网卡需要配置的 DNS 服务器 IP（IPv4 与 IPv6）
//! - Windows 11 需要的 DoH 模板地址
//! - 测速时直接连接的 DoH 节点 IP 与 TLS 主机名（用于 SNI 证书校验）

use serde_json::{json, Value};

#[derive(Clone, Copy, Debug)]
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    pub short: &'static str,
    pub org: &'static str,
    pub region: &'static str,
    pub region_label: &'static str,
    pub summary: &'static str,
    pub description: &'static str,
    pub servers_v4: &'static [&'static str],
    pub servers_v6: &'static [&'static str],
    pub doh_url: &'static str,
    pub probe_host: &'static str,
    pub probe_path: &'static str,
    pub probe_ips: &'static [&'static str],
    pub brand: &'static str,
    pub brand2: &'static str,
    pub monogram: &'static str,
    pub tags: &'static [&'static str],
    pub order: u32,
}

impl Provider {
    /// 全部 DNS 服务器地址（IPv4 在前，IPv6 在后）。
    pub fn all_servers(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self.servers_v4.to_vec();
        out.extend_from_slice(self.servers_v6);
        out
    }

    /// 去掉 https:// 前缀的 DoH 地址展示串。
    pub fn doh_display(&self) -> String {
        self.doh_url
            .strip_prefix("https://")
            .unwrap_or(self.doh_url)
            .to_string()
    }

    /// 测速时实际连接的节点 IP 列表；未单独指定时使用 IPv4 服务器地址。
    pub fn effective_probe_ips(&self) -> Vec<&'static str> {
        if self.probe_ips.is_empty() {
            self.servers_v4.to_vec()
        } else {
            self.probe_ips.to_vec()
        }
    }

    /// Windows 内置 DoH 模板对应的服务商（重置为自动时只恢复默认开关，不删除条目）。
    pub fn is_windows_builtin(&self) -> bool {
        matches!(self.id, "cloudflare" | "google" | "quad9")
    }

    /// 返回给前端使用的安全字段（不暴露探测实现细节）。
    pub fn public_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "short": self.short,
            "org": self.org,
            "region": self.region,
            "region_label": self.region_label,
            "summary": self.summary,
            "description": self.description,
            "servers_v4": self.servers_v4,
            "servers_v6": self.servers_v6,
            "doh_url": self.doh_url,
            "doh_display": self.doh_display(),
            "brand": self.brand,
            "brand2": self.brand2,
            "monogram": self.monogram,
            "tags": self.tags,
        })
    }
}

pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "alidns",
        name: "阿里 AliDNS",
        short: "AliDNS",
        org: "阿里巴巴",
        region: "cn",
        region_label: "国内",
        summary: "阿里家的公共 DNS，国内节点多，平时用着挺快",
        description: "阿里巴巴提供的公共 DNS。国内各地都有节点，查国内网站和视频、购物网站的地址时调度比较准，支持加密查询，也不会偷偷改你的解析结果。",
        servers_v4: &["223.5.5.5", "223.6.6.6"],
        servers_v6: &["2400:3200::1", "2400:3200:baba::1"],
        doh_url: "https://dns.alidns.com/dns-query",
        probe_host: "dns.alidns.com",
        probe_path: "/dns-query",
        probe_ips: &[],
        brand: "#FF6A00",
        brand2: "#FFB347",
        monogram: "Ali",
        tags: &["国内", "不过滤广告", "速度快"],
        order: 1,
    },
    Provider {
        id: "dnspod",
        name: "腾讯 DNSPod",
        short: "DNSPod",
        org: "腾讯云",
        region: "cn",
        region_label: "国内",
        summary: "腾讯云的公共 DNS，国内覆盖广，刷微信、用腾讯系应用比较顺",
        description: "腾讯云提供的公共 DNS，会根据你所在的地区自动分到较近的节点。官方承诺不篡改解析结果，访问国内站点和微信里的链接比较稳。",
        // Windows 11 严格 DoH 使用的是「DNS 服务器 IP + DoH 模板」：
        // 119.29.29.29/119.28.28.28 只提供传统 53 端口解析，443 端口并不提供 DoH（连接会超时）；
        // 腾讯官方 Windows 11 DoH 接入说明指定 1.12.12.12 / 120.53.53.53 作为 DoH 服务器地址。
        servers_v4: &["1.12.12.12", "120.53.53.53"],
        servers_v6: &["2402:4e00::", "2402:4e00:1::"],
        doh_url: "https://doh.pub/dns-query",
        probe_host: "doh.pub",
        probe_path: "/dns-query",
        probe_ips: &["120.53.53.53", "1.12.12.12"],
        brand: "#2F7DFF",
        brand2: "#5CD6FF",
        monogram: "DP",
        tags: &["国内", "不过滤广告", "稳定"],
        order: 2,
    },
    Provider {
        id: "dns360",
        name: "360 安全DNS",
        short: "360 DNS",
        org: "360 数字安全",
        region: "cn",
        region_label: "国内",
        summary: "360 的公共安全 DNS，电信、移动、联通都有节点",
        description: "360 提供的公共 DNS，三家运营商的线路都有接入，支持加密查询，也会拦截一部分已知的恶意域名。",
        // 三个运营商节点均在 443 端口提供同一张 doh.360.cn 证书与 DoH 服务。
        servers_v4: &["101.226.4.6", "218.30.118.6", "123.125.81.6"],
        servers_v6: &[],
        doh_url: "https://doh.360.cn/dns-query",
        probe_host: "doh.360.cn",
        probe_path: "/dns-query",
        probe_ips: &["101.226.4.6", "218.30.118.6", "123.125.81.6"],
        brand: "#16A34A",
        brand2: "#4ADE80",
        monogram: "360",
        tags: &["国内", "拦截恶意域名", "三网节点"],
        order: 3,
    },
    Provider {
        id: "onedns",
        name: "OneDNS 纯净版",
        short: "OneDNS",
        org: "微步在线",
        region: "cn",
        region_label: "国内",
        summary: "微步在线的公共 DNS，不插广告、不弹拦截页",
        description: "微步在线推出的 OneDNS 纯净版，主打不插广告、不弹拦截页面，查询结果比较干净。它的加密服务用的是 HTTP/2，本程序已经按 Windows 的要求配好了对应地址。",
        // doh-pure.onedns.net 当前解析到 106.75.165.71，443 端口只提供 HTTP/2 DoH；
        // 官方传统 DNS 地址 117.50.10.10 / 52.80.52.52 不提供 443 DoH，不能用于 Windows 严格模式。
        servers_v4: &["106.75.165.71"],
        servers_v6: &[],
        doh_url: "https://doh-pure.onedns.net/dns-query",
        probe_host: "doh-pure.onedns.net",
        probe_path: "/dns-query",
        probe_ips: &["106.75.165.71"],
        brand: "#2563EB",
        brand2: "#60A5FA",
        monogram: "1D",
        tags: &["国内", "不过滤广告", "隐私"],
        order: 4,
    },
    Provider {
        id: "adguardprivate",
        name: "AdGuard Private（宁屏）",
        short: "AdGuard Private",
        org: "宁屏",
        region: "cn",
        region_label: "国内",
        summary: "宁屏运营的去广告 DNS，会拦广告和跟踪器",
        description: "宁屏提供的 AdGuard Private 国内公共 DNS。默认会过滤广告、统计跟踪脚本和已知的恶意域名，适合不想看广告的人。支持 Windows 11 的系统级加密 DNS。",
        // 当前 public.adguardprivate.com 的 DoH 443 节点为 121.40.203.130 / 120.26.96.167，
        // 证书与模板域名匹配；官方文档旧 IP 111.229.178.206 证书已不匹配，不能写入严格 DoH 配置。
        servers_v4: &["121.40.203.130", "120.26.96.167"],
        servers_v6: &[],
        doh_url: "https://public.adguardprivate.com/dns-query",
        probe_host: "public.adguardprivate.com",
        probe_path: "/dns-query",
        probe_ips: &["121.40.203.130", "120.26.96.167"],
        brand: "#0F766E",
        brand2: "#2DD4BF",
        monogram: "AP",
        tags: &["国内", "去广告", "防跟踪"],
        order: 5,
    },
    Provider {
        id: "cloudflare",
        name: "Cloudflare",
        short: "Cloudflare",
        org: "Cloudflare",
        region: "intl",
        region_label: "国外",
        summary: "国外老牌公共 DNS，节点遍布全球，速度快、口碑好",
        description: "Cloudflare 的 1.1.1.1 公共 DNS，全球很多地方都有节点，官方承诺只保留很短时间的查询日志。在国外或者能直连它的时候很好用；在中国大陆通常连不上，需要配本地 DNS 转发。",
        servers_v4: &["1.1.1.1", "1.0.0.1"],
        servers_v6: &["2606:4700:4700::1111", "2606:4700:4700::1001"],
        doh_url: "https://cloudflare-dns.com/dns-query",
        probe_host: "cloudflare-dns.com",
        probe_path: "/dns-query",
        probe_ips: &[],
        brand: "#F38020",
        brand2: "#FDB813",
        monogram: "CF",
        tags: &["国外", "隐私", "稳定"],
        order: 6,
    },
    Provider {
        id: "google",
        name: "Google Public DNS",
        short: "Google",
        org: "Google",
        region: "intl",
        region_label: "国外",
        summary: "Google 的公共 DNS，全球都有节点，解析准",
        description: "Google Public DNS，用的人多、底子稳，解析结果准确。适合在国外或者能直接访问 Google 的网络里用；在中国大陆一般需要走代理或者开本地 DNS 转发。",
        servers_v4: &["8.8.8.8", "8.8.4.4"],
        servers_v6: &["2001:4860:4860::8888", "2001:4860:4860::8844"],
        doh_url: "https://dns.google/dns-query",
        probe_host: "dns.google",
        probe_path: "/dns-query",
        probe_ips: &[],
        brand: "#4285F4",
        brand2: "#34A853",
        monogram: "G",
        tags: &["国外", "解析准", "稳定"],
        order: 7,
    },
    Provider {
        id: "quad9",
        name: "Quad9",
        short: "Quad9",
        org: "Quad9 Foundation",
        region: "intl",
        region_label: "国外",
        summary: "瑞士非营利机构运营，会拦病毒和钓鱼网站",
        description: "Quad9 由瑞士的一家非营利机构运营，默认会拦截已知的恶意软件和钓鱼域名，官方表示不记录用户的 IP 地址。对安全比较在意的人可以选它。",
        servers_v4: &["9.9.9.9", "149.112.112.112"],
        servers_v6: &["2620:fe::fe", "2620:fe::9"],
        doh_url: "https://dns.quad9.net/dns-query",
        probe_host: "dns.quad9.net",
        probe_path: "/dns-query",
        probe_ips: &[],
        brand: "#2F6BFF",
        brand2: "#22D3EE",
        monogram: "Q9",
        tags: &["国外", "拦截恶意域名", "隐私"],
        order: 8,
    },
    Provider {
        id: "adguard",
        name: "AdGuard DNS",
        short: "AdGuard",
        org: "AdGuard",
        region: "intl",
        region_label: "国外",
        summary: "自带广告和跟踪器过滤，查询全程加密",
        description: "AdGuard 提供的公共 DNS，默认打开去广告和防跟踪规则。除了加密查询，还能顺手挡掉一部分广告，适合嫌网页广告多的人。",
        servers_v4: &["94.140.14.14", "94.140.15.15"],
        servers_v6: &["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        doh_url: "https://dns.adguard-dns.com/dns-query",
        probe_host: "dns.adguard-dns.com",
        probe_path: "/dns-query",
        probe_ips: &[],
        brand: "#68BC71",
        brand2: "#2FBF71",
        monogram: "AG",
        tags: &["国外", "去广告", "防跟踪"],
        order: 9,
    },
    Provider {
        id: "opendns",
        name: "OpenDNS",
        short: "Cisco",
        org: "Cisco",
        region: "intl",
        region_label: "国外",
        summary: "思科旗下的老牌公共 DNS，用了很多年，稳",
        description: "思科运营的 OpenDNS，是很早就有的公共 DNS 服务，设施成熟，接入也简单。在国外网络下当作通用加密 DNS 用没问题；国内一般连不上。",
        servers_v4: &["208.67.222.222", "208.67.220.220"],
        servers_v6: &["2620:119:35::35", "2620:119:53::53"],
        doh_url: "https://doh.opendns.com/dns-query",
        probe_host: "doh.opendns.com",
        probe_path: "/dns-query",
        probe_ips: &["208.67.222.222", "146.112.41.2"],
        brand: "#0EA5A4",
        brand2: "#38BDF8",
        monogram: "OD",
        tags: &["国外", "老牌", "稳定"],
        order: 10,
    },
];

/// 服务商自己持有的 IPv4 网段（用于泄露检测判断出口 IP 是否属于同一家）。
/// 大型公共 DNS 会按负载/就近原则从多个网段回应 whoami 查询，
/// 只要系统解析和 DoH 探测的出口 IP 都落在该服务商网段内，就说明是同一家回答的。
pub fn egress_v4_cidrs(provider_id: &str) -> &'static [&'static str] {
    match provider_id {
        // Google 公共 DNS 的解析出口（AS15169 常用网段）
        "google" => &[
            "8.8.8.0/24",
            "8.8.4.0/24",
            "64.233.160.0/19",
            "66.102.0.0/20",
            "66.249.64.0/19",
            "72.14.192.0/18",
            "74.125.0.0/16",
            "108.170.192.0/18",
            "142.250.0.0/15",
            "172.217.0.0/16",
            "172.253.0.0/16",
            "173.194.0.0/16",
            "209.85.128.0/17",
            "216.58.192.0/19",
            "216.239.32.0/19",
        ],
        // Cloudflare 公共 DNS 的解析出口
        "cloudflare" => &[
            "1.0.0.0/24",
            "1.1.1.0/24",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "108.162.192.0/18",
            "131.0.72.0/22",
            "141.101.64.0/18",
            "162.158.0.0/15",
            "172.64.0.0/13",
            "173.245.48.0/20",
            "188.114.96.0/20",
            "190.93.240.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
        ],
        "quad9" => &["9.9.9.0/24", "149.112.112.0/24"],
        "adguard" => &["94.140.14.0/24", "94.140.15.0/24"],
        "opendns" => &["208.67.220.0/24", "208.67.222.0/24", "146.112.0.0/16"],
        _ => &[],
    }
}

pub fn get_provider(provider_id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == provider_id)
}

pub fn all_providers() -> &'static [Provider] {
    PROVIDERS
}

pub fn providers_by_region(region: &str) -> Vec<&'static Provider> {
    PROVIDERS.iter().filter(|p| p.region == region).collect()
}

/// 用于比较模板是否一致：忽略大小写、协议前缀与末尾斜杠。
pub fn normalize_doh_url(url: &str) -> String {
    let mut s = url.trim().to_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    s.trim_end_matches('/').to_string()
}

/// 返回 (服务器 IP, DoH 模板) 列表。
pub fn iter_provider_servers(provider: &Provider) -> Vec<(&'static str, &'static str)> {
    provider
        .all_servers()
        .into_iter()
        .map(|ip| (ip, provider.doh_url))
        .collect()
}

/// 在全部服务商中查找某个 IP 属于哪个服务商（用于内置模板清理）。
pub fn provider_by_server_ip(ip: &str) -> Option<&'static Provider> {
    PROVIDERS
        .iter()
        .find(|p| p.all_servers().iter().any(|s| *s == ip))
}
