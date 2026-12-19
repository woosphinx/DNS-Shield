//! DNS 报文构造与解析（RFC 1035 线格式的最小实现）。
#![allow(dead_code)]

use crate::util::random_hex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 构造一个标准 DNS 查询报文（RD=1，单问题），返回 (事务 ID 高/低字节, 报文)。
pub fn build_dns_query(name: &str, qtype: u16) -> ([u8; 2], Vec<u8>) {
    let mut id_bytes = [0u8; 2];
    let hex = random_hex(2);
    if hex.len() == 4 {
        if let (Ok(a), Ok(b)) = (
            u8::from_str_radix(&hex[0..2], 16),
            u8::from_str_radix(&hex[2..4], 16),
        ) {
            id_bytes = [a, b];
        }
    }
    let mut qname = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        qname.push(bytes.len().min(63) as u8);
        qname.extend_from_slice(&bytes[..bytes.len().min(63)]);
    }
    qname.push(0);

    let mut wire = Vec::with_capacity(12 + qname.len() + 4);
    wire.extend_from_slice(&id_bytes);
    wire.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    wire.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    wire.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    wire.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    wire.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    wire.extend_from_slice(&qname);
    wire.extend_from_slice(&qtype.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    (id_bytes, wire)
}

/// 读取 u16 大端。
fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// 跳过 DNS 报文中的域名（兼容压缩指针），返回其后的偏移。
pub fn skip_dns_name(data: &[u8], mut offset: usize) -> Result<usize, String> {
    let mut jumps = 0;
    let mut advanced = false;
    let mut end = offset;
    loop {
        if offset >= data.len() {
            return Err("DNS 名称字段异常".into());
        }
        let len = data[offset] as usize;
        if len == 0 {
            if !advanced {
                end = offset + 1;
            }
            return Ok(end);
        }
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= data.len() {
                return Err("DNS 名称字段异常".into());
            }
            if !advanced {
                end = offset + 2;
                advanced = true;
            }
            jumps += 1;
            if jumps > 128 {
                return Err("DNS 名称字段异常".into());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | data[offset + 1] as usize;
            offset = ptr;
            continue;
        }
        offset += 1 + len;
        if offset > data.len() {
            return Err("DNS 名称字段异常".into());
        }
    }
}

pub struct ParsedDns {
    pub rcode: u8,
    pub ips: Vec<String>,
    pub flags: u16,
}

/// 解析 DNS 应答报文中的 IPv4 A 记录与 RCODE；报文异常时返回 Err。
pub fn parse_dns_response(body: &[u8], expected_id: Option<&[u8]>) -> Result<ParsedDns, String> {
    if body.len() < 12 {
        return Err("DNS 响应过短".into());
    }
    if let Some(exp) = expected_id {
        if body[0..2] != *exp {
            return Err("DNS 事务 ID 不匹配".into());
        }
    }
    let flags = u16::from_be_bytes([body[2], body[3]]);
    if flags & 0x8000 == 0 {
        return Err("不是 DNS 响应报文".into());
    }
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([body[4], body[5]]) as usize;
    let ancount = u16::from_be_bytes([body[6], body[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(body, offset)?;
        offset += 4;
        if offset > body.len() {
            return Err("DNS 应答记录被截断".into());
        }
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(body, offset)?;
        if offset + 10 > body.len() {
            return Err("DNS 应答记录被截断".into());
        }
        let rtype = u16_at(body, offset).unwrap_or(0);
        let rclass = u16_at(body, offset + 2).unwrap_or(0);
        let rdlength = u16_at(body, offset + 8).unwrap_or(0) as usize;
        offset += 10;
        if offset + rdlength > body.len() {
            return Err("DNS 应答数据被截断".into());
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(
                body[offset],
                body[offset + 1],
                body[offset + 2],
                body[offset + 3],
            );
            ips.push(ip.to_string());
        }
        offset += rdlength;
    }
    Ok(ParsedDns { rcode, ips, flags })
}

/// 取应答里每条记录 TTL 的最小值（秒），只给本地 DNS 缓存估算过期时间用。
/// 不是正常应答（非响应、被截断、rcode 非 0、没有记录）时返回 None，这种应答不缓存。
pub fn min_answer_ttl(body: &[u8]) -> Option<u32> {
    if body.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([body[2], body[3]]);
    if flags & 0x8000 == 0 || flags & 0x0200 != 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([body[4], body[5]]) as usize;
    let ancount = u16::from_be_bytes([body[6], body[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(body, offset).ok()?;
        offset += 4;
        if offset > body.len() {
            return None;
        }
    }
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        offset = skip_dns_name(body, offset).ok()?;
        if offset + 10 > body.len() {
            return None;
        }
        let ttl = u32::from_be_bytes([
            body[offset + 4],
            body[offset + 5],
            body[offset + 6],
            body[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([body[offset + 8], body[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > body.len() {
            return None;
        }
        offset += rdlength;
        if ttl < min_ttl {
            min_ttl = ttl;
        }
    }
    if min_ttl == u32::MAX {
        None
    } else {
        Some(min_ttl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_ttl_reads_answer_records() {
        // 头部：响应、RD、RA、rcode=0；1 个问题，2 条 A 记录
        let mut b = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        // 问题：example.com A IN
        b.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        b.extend_from_slice(&[0, 1, 0, 1]);
        // 记录 1：压缩指针指向问题，A，TTL=300，4 字节地址
        b.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        b.extend_from_slice(&300u32.to_be_bytes());
        b.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        // 记录 2：CNAME 名，A，TTL=60
        b.extend_from_slice(&[1, b'x', 0xC0, 0x0C, 0, 1, 0, 1]);
        b.extend_from_slice(&60u32.to_be_bytes());
        b.extend_from_slice(&[0, 4, 5, 6, 7, 8]);
        assert_eq!(min_answer_ttl(&b), Some(60));
    }

    #[test]
    fn min_ttl_skips_non_answers() {
        // 没有记录
        let mut empty = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        empty.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
        assert_eq!(min_answer_ttl(&empty), None);
        // NXDOMAIN 不缓存
        let mut nx = empty.clone();
        nx[3] = 0x83;
        nx[7] = 0x01;
        assert_eq!(min_answer_ttl(&nx), None);
        // 查询报文（不是响应）不缓存
        let mut q = empty.clone();
        q[2] = 0x01;
        assert_eq!(min_answer_ttl(&q), None);
    }
}

/// 仅校验报文合法性（不要求具体记录），返回 (事务 ID 是否匹配, rcode, flags)。
pub fn parse_dns_header(body: &[u8], expected_id: &[u8]) -> Result<(u8, u16), String> {
    if body.len() < 12 {
        return Err("DoH 响应格式异常".into());
    }
    if body[0..2] != *expected_id {
        return Err("DoH 响应格式异常".into());
    }
    let flags = u16::from_be_bytes([body[2], body[3]]);
    if flags & 0x8000 == 0 {
        return Err("DoH 响应格式异常".into());
    }
    let rcode = (flags & 0x000F) as u8;
    Ok((rcode, flags))
}

/// 读取 DNS 报文中的第一个问题，返回 (小写域名, QTYPE)。
pub fn extract_question(query: &[u8]) -> Option<(String, u16)> {
    if query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    if qdcount == 0 {
        return None;
    }
    let mut offset = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut jumps = 0usize;
    let mut end: Option<usize> = None;
    loop {
        if offset >= query.len() {
            return None;
        }
        let len = query[offset] as usize;
        if len == 0 {
            if end.is_none() {
                end = Some(offset + 1);
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= query.len() {
                return None;
            }
            if end.is_none() {
                end = Some(offset + 2);
            }
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            offset = (((len & 0x3F) as usize) << 8) | query[offset + 1] as usize;
            continue;
        }
        if len > 63 || offset + 1 + len > query.len() {
            return None;
        }
        labels.push(
            String::from_utf8_lossy(&query[offset + 1..offset + 1 + len]).to_ascii_lowercase(),
        );
        offset += 1 + len;
    }
    let qend = end?;
    if qend + 4 > query.len() {
        return None;
    }
    let qtype = u16_at(query, qend)?;
    Some((labels.join("."), qtype))
}

/// 读取应答报文中的 RCODE 与全部 A / AAAA 地址（用于判断解析结果是否落到中国大陆 IP）。
pub fn response_ips(body: &[u8]) -> Result<(u8, Vec<IpAddr>), String> {
    if body.len() < 12 {
        return Err("DNS 响应过短".into());
    }
    let flags = u16::from_be_bytes([body[2], body[3]]);
    if flags & 0x8000 == 0 {
        return Err("不是 DNS 响应报文".into());
    }
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([body[4], body[5]]) as usize;
    let ancount = u16::from_be_bytes([body[6], body[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(body, offset)?;
        offset += 4;
        if offset > body.len() {
            return Err("DNS 应答记录被截断".into());
        }
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(body, offset)?;
        if offset + 10 > body.len() {
            return Err("DNS 应答记录被截断".into());
        }
        let rtype = u16_at(body, offset).unwrap_or(0);
        let rclass = u16_at(body, offset + 2).unwrap_or(0);
        let rdlength = u16_at(body, offset + 8).unwrap_or(0) as usize;
        offset += 10;
        if offset + rdlength > body.len() {
            return Err("DNS 应答数据被截断".into());
        }
        if rclass == 1 && rtype == 1 && rdlength == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                body[offset],
                body[offset + 1],
                body[offset + 2],
                body[offset + 3],
            )));
        } else if rclass == 1 && rtype == 28 && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[offset..offset + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        offset += rdlength;
    }
    Ok((rcode, ips))
}

/// 构造一个 SERVFAIL（RCODE=2）应答，用于本地 DNS 代理在上游失败时回应客户端。
pub fn servfail_response(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let mut resp = Vec::with_capacity(query.len().min(512));
    resp.extend_from_slice(&query[..12]);
    // QR=1, 复制 opcode 与 RD，RA=1, RCODE=2
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    let flags: u16 = 0x8000 | (req_flags & 0x7900) | 0x0080 | 0x0002;
    resp[2] = (flags >> 8) as u8;
    resp[3] = (flags & 0xff) as u8;
    resp[4] = query[4];
    resp[5] = query[5];
    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    // 保留问题区
    if query.len() > 12 {
        resp.extend_from_slice(&query[12..]);
    }
    resp
}
