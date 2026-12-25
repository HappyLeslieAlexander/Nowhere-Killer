// Copyright (C) 2026
// SPDX-License-Identifier: GPL-3.0-only

//! Link, IP, defragmentation, TCP and UDP decoding.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(bytes) => write!(f, "{}", Ipv4Addr::from(*bytes)),
            Self::V6(bytes) => write!(f, "{}", Ipv6Addr::from(*bytes)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(_) => write!(f, "{}:{}", self.ip, self.port),
            IpAddr::V6(_) => write!(f, "[{}]:{}", self.ip, self.port),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub proto: u8,
    pub lo: Endpoint,
    pub hi: Endpoint,
}

impl FlowKey {
    pub fn new(proto: u8, a: Endpoint, b: Endpoint) -> Self {
        if a <= b {
            Self {
                proto,
                lo: a,
                hi: b,
            }
        } else {
            Self {
                proto,
                lo: b,
                hi: a,
            }
        }
    }
}

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

pub struct TcpPacket<'a> {
    pub src: Endpoint,
    pub dst: Endpoint,
    pub seq: u32,
    pub flags: u8,
    pub payload: Cow<'a, [u8]>,
}

impl TcpPacket<'_> {
    pub fn syn(&self) -> bool {
        self.flags & 0x02 != 0
    }
    pub fn ack(&self) -> bool {
        self.flags & 0x10 != 0
    }
}

pub struct UdpPacket<'a> {
    pub src: Endpoint,
    pub dst: Endpoint,
    pub payload: Cow<'a, [u8]>,
}

pub enum Transport<'a> {
    Tcp(TcpPacket<'a>),
    Udp(UdpPacket<'a>),
}

pub struct Packet<'a> {
    pub ts: f64,
    pub transport: Transport<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    Ethernet,
    RawIp,
    Null,
    Loop,
    Sll,
    Sll2,
    Ip4,
    Ip6,
}

impl LinkType {
    pub fn from_pcap(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Null),
            1 => Some(Self::Ethernet),
            12 | 101 => Some(Self::RawIp),
            108 => Some(Self::Loop),
            113 => Some(Self::Sll),
            276 => Some(Self::Sll2),
            228 => Some(Self::Ip4),
            229 => Some(Self::Ip6),
            _ => None,
        }
    }
}

struct FragmentBuffer {
    parts: Vec<(usize, Vec<u8>)>,
    total: Option<usize>,
    updated: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FragmentKey {
    v6: bool,
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    proto: u8,
}

pub struct Defragmenter {
    fragments: HashMap<FragmentKey, FragmentBuffer>,
    inserts: u64,
}

impl Defragmenter {
    pub fn new() -> Self {
        Self {
            fragments: HashMap::new(),
            inserts: 0,
        }
    }

    fn push(
        &mut self,
        key: FragmentKey,
        offset: usize,
        more: bool,
        payload: &[u8],
        ts: f64,
    ) -> Option<(u8, Vec<u8>)> {
        let end = offset.checked_add(payload.len())?;
        if end > 65_535 || payload.is_empty() {
            return None;
        }
        self.inserts = self.inserts.wrapping_add(1);
        if self.inserts % 512 == 0 {
            let cutoff = ts - 30.0;
            self.fragments.retain(|_, buffer| buffer.updated >= cutoff);
            if self.fragments.len() > 16_384 {
                self.fragments.clear();
            }
        }
        let buffer = self.fragments.entry(key).or_insert_with(|| FragmentBuffer {
            parts: Vec::new(),
            total: None,
            updated: ts,
        });
        buffer.updated = ts;
        if !more {
            match buffer.total {
                Some(existing) if existing != end => return None,
                _ => buffer.total = Some(end),
            }
        }
        buffer.parts.push((offset, payload.to_vec()));
        let total = buffer.total?;
        let mut parts = buffer.parts.clone();
        parts.sort_by_key(|(offset, _)| *offset);
        let mut assembled = vec![0u8; total];
        let mut covered = vec![false; total];
        for (offset, data) in &parts {
            if *offset >= total {
                continue;
            }
            let take = data.len().min(total - *offset);
            assembled[*offset..*offset + take].copy_from_slice(&data[..take]);
            covered[*offset..*offset + take].fill(true);
        }
        if covered.iter().all(|covered| *covered) {
            self.fragments.remove(&key);
            Some((key.proto, assembled))
        } else {
            None
        }
    }
}

pub fn decode_packet<'a>(
    link: LinkType,
    data: &'a [u8],
    ts: f64,
    defrag: &mut Defragmenter,
) -> Option<Packet<'a>> {
    match link {
        LinkType::Ethernet => decode_ethernet(data, ts, defrag),
        LinkType::RawIp => match data.first()? >> 4 {
            4 => decode_ipv4(data, ts, defrag),
            6 => decode_ipv6(data, ts, defrag),
            _ => None,
        },
        LinkType::Null => decode_null(data, false, ts, defrag),
        LinkType::Loop => decode_null(data, true, ts, defrag),
        LinkType::Sll => decode_sll(data, ts, defrag),
        LinkType::Sll2 => decode_sll2(data, ts, defrag),
        LinkType::Ip4 => decode_ipv4(data, ts, defrag),
        LinkType::Ip6 => decode_ipv6(data, ts, defrag),
    }
}

fn decode_ethernet<'a>(data: &'a [u8], ts: f64, defrag: &mut Defragmenter) -> Option<Packet<'a>> {
    if data.len() < 14 {
        return None;
    }
    let mut ether_type = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;
    while matches!(ether_type, 0x8100 | 0x88a8 | 0x9100) {
        if data.len() < offset + 4 {
            return None;
        }
        ether_type = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        offset += 4;
    }
    decode_ethertype(ether_type, &data[offset..], ts, defrag)
}

fn decode_ethertype<'a>(
    mut ether_type: u16,
    mut payload: &'a [u8],
    ts: f64,
    defrag: &mut Defragmenter,
) -> Option<Packet<'a>> {
    while matches!(ether_type, 0x8100 | 0x88a8 | 0x9100) {
        if payload.len() < 4 {
            return None;
        }
        ether_type = u16::from_be_bytes([payload[2], payload[3]]);
        payload = &payload[4..];
    }
    match ether_type {
        0x0800 => decode_ipv4(payload, ts, defrag),
        0x86dd => decode_ipv6(payload, ts, defrag),
        _ => None,
    }
}

fn decode_null<'a>(
    data: &'a [u8],
    network_order: bool,
    ts: f64,
    defrag: &mut Defragmenter,
) -> Option<Packet<'a>> {
    if data.len() < 4 {
        return None;
    }
    let raw = if network_order {
        u32::from_be_bytes([data[0], data[1], data[2], data[3]])
    } else {
        u32::from_ne_bytes([data[0], data[1], data[2], data[3]])
    };
    let family = if matches!(raw, 2 | 24 | 28 | 30) {
        raw
    } else {
        let swapped = raw.swap_bytes();
        if matches!(swapped, 2 | 24 | 28 | 30) {
            swapped
        } else {
            raw
        }
    };
    match family {
        2 => decode_ipv4(&data[4..], ts, defrag),
        24 | 28 | 30 => decode_ipv6(&data[4..], ts, defrag),
        _ => None,
    }
}

fn decode_sll<'a>(data: &'a [u8], ts: f64, defrag: &mut Defragmenter) -> Option<Packet<'a>> {
    if data.len() < 16 {
        return None;
    }
    let protocol = u16::from_be_bytes([data[14], data[15]]);
    decode_ethertype(protocol, &data[16..], ts, defrag)
}

fn decode_sll2<'a>(data: &'a [u8], ts: f64, defrag: &mut Defragmenter) -> Option<Packet<'a>> {
    if data.len() < 20 {
        return None;
    }
    let protocol = u16::from_be_bytes([data[0], data[1]]);
    decode_ethertype(protocol, &data[20..], ts, defrag)
}

fn decode_ipv4<'a>(data: &'a [u8], ts: f64, defrag: &mut Defragmenter) -> Option<Packet<'a>> {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < 20 || data.len() < header_len {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let end = if total_len == 0 {
        data.len()
    } else {
        total_len.min(data.len())
    };
    if end < header_len {
        return None;
    }
    let src = IpAddr::V4([data[12], data[13], data[14], data[15]]);
    let dst = IpAddr::V4([data[16], data[17], data[18], data[19]]);
    let proto = data[9];
    let fragment = u16::from_be_bytes([data[6], data[7]]);
    let more = fragment & 0x2000 != 0;
    let offset = usize::from(fragment & 0x1fff) * 8;
    let id = u32::from(u16::from_be_bytes([data[4], data[5]]));
    let payload = &data[header_len..end];
    if offset == 0 && !more {
        return parse_transport(proto, src, dst, Cow::Borrowed(payload), ts);
    }
    let key = FragmentKey {
        v6: false,
        src,
        dst,
        id,
        proto,
    };
    let (proto, assembled) = defrag.push(key, offset, more, payload, ts)?;
    parse_transport(proto, src, dst, Cow::Owned(assembled), ts)
}

fn decode_ipv6<'a>(data: &'a [u8], ts: f64, defrag: &mut Defragmenter) -> Option<Packet<'a>> {
    if data.len() < 40 || data[0] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let end = if payload_len == 0 {
        data.len()
    } else {
        (40 + payload_len).min(data.len())
    };
    if end < 40 {
        return None;
    }
    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&data[24..40]);
    let src = IpAddr::V6(src_bytes);
    let dst = IpAddr::V6(dst_bytes);
    let mut next = data[6];
    let mut pos = 40usize;
    loop {
        match next {
            0 | 43 | 60 => {
                if pos + 2 > end {
                    return None;
                }
                let next_header = data[pos];
                let ext_len = (usize::from(data[pos + 1]) + 1) * 8;
                if pos + ext_len > end {
                    return None;
                }
                next = next_header;
                pos += ext_len;
            }
            44 => {
                if pos + 8 > end {
                    return None;
                }
                let next_header = data[pos];
                let frag = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
                let more = frag & 1 != 0;
                let offset = usize::from(frag >> 3) * 8;
                let id = u32::from_be_bytes([
                    data[pos + 4],
                    data[pos + 5],
                    data[pos + 6],
                    data[pos + 7],
                ]);
                pos += 8;
                if offset == 0 && !more {
                    next = next_header;
                    continue;
                }
                let key = FragmentKey {
                    v6: true,
                    src,
                    dst,
                    id,
                    proto: next_header,
                };
                let (proto, assembled) = defrag.push(key, offset, more, &data[pos..end], ts)?;
                return parse_transport(proto, src, dst, Cow::Owned(assembled), ts);
            }
            51 => {
                if pos + 2 > end {
                    return None;
                }
                let next_header = data[pos];
                let ext_len = (usize::from(data[pos + 1]) + 2) * 4;
                if pos + ext_len > end {
                    return None;
                }
                next = next_header;
                pos += ext_len;
            }
            59 => return None,
            _ => {
                if pos > end {
                    return None;
                }
                return parse_transport(next, src, dst, Cow::Borrowed(&data[pos..end]), ts);
            }
        }
    }
}

fn parse_transport(
    proto: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    payload: Cow<'_, [u8]>,
    ts: f64,
) -> Option<Packet<'_>> {
    match proto {
        IPPROTO_TCP => parse_tcp(src_ip, dst_ip, payload, ts),
        IPPROTO_UDP => parse_udp(src_ip, dst_ip, payload, ts),
        _ => None,
    }
}

fn parse_tcp(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    payload: Cow<'_, [u8]>,
    ts: f64,
) -> Option<Packet<'_>> {
    if payload.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let header_len = usize::from(payload[12] >> 4) * 4;
    if header_len < 20 || payload.len() < header_len {
        return None;
    }
    let flags = payload[13];
    let data = match payload {
        Cow::Borrowed(bytes) => Cow::Borrowed(&bytes[header_len..]),
        Cow::Owned(bytes) => Cow::Owned(bytes[header_len..].to_vec()),
    };
    Some(Packet {
        ts,
        transport: Transport::Tcp(TcpPacket {
            src: Endpoint {
                ip: src_ip,
                port: src_port,
            },
            dst: Endpoint {
                ip: dst_ip,
                port: dst_port,
            },
            seq,
            flags,
            payload: data,
        }),
    })
}

fn parse_udp(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    payload: Cow<'_, [u8]>,
    ts: f64,
) -> Option<Packet<'_>> {
    if payload.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let udp_len = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
    let end = if udp_len == 0 {
        payload.len()
    } else {
        udp_len.min(payload.len()).max(8)
    };
    let data = match payload {
        Cow::Borrowed(bytes) => Cow::Borrowed(&bytes[8..end]),
        Cow::Owned(bytes) => Cow::Owned(bytes[8..end].to_vec()),
    };
    Some(Packet {
        ts,
        transport: Transport::Udp(UdpPacket {
            src: Endpoint {
                ip: src_ip,
                port: src_port,
            },
            dst: Endpoint {
                ip: dst_ip,
                port: dst_port,
            },
            payload: data,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_udp_over_loopback() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&2u32.to_ne_bytes());
        bytes.extend_from_slice(&[
            0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1,
        ]);
        bytes.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 12, 0, 0]);
        bytes.extend_from_slice(b"test");
        let mut defrag = Defragmenter::new();
        let packet = decode_packet(LinkType::Null, &bytes, 1.0, &mut defrag).unwrap();
        match packet.transport {
            Transport::Udp(udp) => {
                assert_eq!(udp.src.port, 0x1234);
                assert_eq!(udp.dst.port, 0x5678);
                assert_eq!(&*udp.payload, b"test");
            }
            _ => panic!("not UDP"),
        }
    }

    #[test]
    fn reassembles_ipv4_fragments() {
        let mut first = vec![
            0x45, 0, 0, 28, 0, 1, 0x20, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        first.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 12, 0, 0]);
        let mut second = vec![
            0x45, 0, 0, 24, 0, 1, 0x00, 1, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        second.extend_from_slice(b"test");
        let mut defrag = Defragmenter::new();
        assert!(decode_packet(LinkType::RawIp, &first, 1.0, &mut defrag).is_none());
        let packet = decode_packet(LinkType::RawIp, &second, 1.1, &mut defrag).unwrap();
        match packet.transport {
            Transport::Udp(udp) => {
                assert_eq!(udp.src.port, 0x1234);
                assert_eq!(udp.dst.port, 0x5678);
                assert_eq!(&*udp.payload, b"test");
            }
            _ => panic!("not UDP"),
        }
        assert!(defrag.fragments.is_empty());
    }
}
