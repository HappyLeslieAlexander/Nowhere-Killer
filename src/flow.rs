// Copyright (C) 2026
// SPDX-License-Identifier: GPL-3.0-only

//! Flow tracking, directional TCP prefix reassembly, and detection state.

use std::collections::HashMap;

use crate::detect::{analyze_quic, analyze_tcp, DetectionCore};
use crate::packet::{
    decode_packet, Endpoint, FlowKey, Packet, Transport, IPPROTO_TCP, IPPROTO_UDP,
};

const FLOW_BYTES: usize = 2048;
const SEGMENTS_PER_SIDE: usize = 12;
const UDP_DATAGRAMS: usize = 12;

#[derive(Clone, Debug)]
pub struct FindingEvent {
    pub ts: f64,
    pub client: Endpoint,
    pub server: Endpoint,
    pub protocol: &'static str,
    pub core: DetectionCore,
}

#[derive(Default)]
struct TcpSide {
    isn: Option<u32>,
    segments: Vec<(u32, Vec<u8>)>,
    payload_records: Vec<(u32, usize)>,
    stored_bytes: usize,
}

impl TcpSide {
    fn push(&mut self, seq: u32, payload: &[u8]) -> bool {
        if payload.is_empty() {
            return false;
        }
        if self
            .segments
            .iter()
            .any(|(known_seq, data)| *known_seq == seq && data.len() >= payload.len())
        {
            return false;
        }
        let mut changed = false;
        if self.payload_records.len() < SEGMENTS_PER_SIDE {
            self.payload_records.push((seq, payload.len()));
            changed = true;
        }
        if self.segments.len() < SEGMENTS_PER_SIDE && self.stored_bytes < FLOW_BYTES {
            let take = payload.len().min(FLOW_BYTES - self.stored_bytes);
            self.segments.push((seq, payload[..take].to_vec()));
            self.stored_bytes += take;
            changed = true;
        }
        changed
    }

    fn ordered_payload_lengths(&self) -> Vec<usize> {
        let Some((first_seq, _)) = self.payload_records.first().copied() else {
            return Vec::new();
        };
        let anchor = self.isn.map(|isn| isn.wrapping_add(1)).unwrap_or(first_seq);
        let mut records = self
            .payload_records
            .iter()
            .map(|(seq, len)| (i64::from(seq.wrapping_sub(anchor) as i32), *len))
            .collect::<Vec<_>>();
        records.sort_by_key(|(offset, _)| *offset);
        records.into_iter().map(|(_, len)| len).collect()
    }

    fn prefix(&self) -> Vec<u8> {
        if self.segments.is_empty() {
            return Vec::new();
        }
        let base = if let Some(isn) = self.isn {
            isn.wrapping_add(1)
        } else {
            self.segments[0].0
        };
        let mut offsets: Vec<(i64, &[u8])> = self
            .segments
            .iter()
            .map(|(seq, data)| (i64::from(seq.wrapping_sub(base) as i32), data.as_slice()))
            .collect();
        if self.isn.is_none() {
            let min_offset = offsets.iter().map(|(offset, _)| *offset).min().unwrap_or(0);
            if min_offset < 0 {
                for (offset, _) in &mut offsets {
                    *offset -= min_offset;
                }
            }
        }
        offsets.sort_by_key(|(offset, _)| *offset);
        let mut out = Vec::new();
        let mut cursor = 0usize;
        for (offset, data) in offsets {
            if offset < 0 {
                let skip = usize::try_from(-offset).unwrap_or(usize::MAX);
                if skip >= data.len() || cursor != 0 {
                    continue;
                }
                let take = (data.len() - skip).min(FLOW_BYTES);
                out.extend_from_slice(&data[skip..skip + take]);
                cursor = take;
                continue;
            }
            let offset = offset as usize;
            if offset > cursor {
                break;
            }
            let skip = cursor - offset;
            if skip >= data.len() {
                continue;
            }
            let take = (data.len() - skip).min(FLOW_BYTES - out.len());
            if take == 0 {
                break;
            }
            out.extend_from_slice(&data[skip..skip + take]);
            cursor += take;
            if out.len() >= FLOW_BYTES {
                break;
            }
        }
        out
    }
}

#[derive(Default)]
struct TcpState {
    sides: [TcpSide; 2],
}

#[derive(Default)]
struct UdpState {
    first_client_payload: Option<Vec<u8>>,
    first_server_payload: Option<Vec<u8>>,
    datagrams: Vec<(bool, usize)>,
}

struct Flow {
    key: FlowKey,
    client: Option<Endpoint>,
    server: Option<Endpoint>,
    tcp: TcpState,
    udp: UdpState,
    last_ts: f64,
    emitted_rank: u8,
}

impl Flow {
    fn new(key: FlowKey, ts: f64) -> Self {
        Self {
            key,
            client: None,
            server: None,
            tcp: TcpState::default(),
            udp: UdpState::default(),
            last_ts: ts,
            emitted_rank: 0,
        }
    }

    fn side_index(&self, endpoint: Endpoint) -> usize {
        if endpoint == self.key.lo {
            0
        } else {
            1
        }
    }
}

pub struct FlowTracker {
    flows: HashMap<FlowKey, Flow>,
    max_flows: usize,
}

impl FlowTracker {
    pub fn new(max_flows: usize) -> Self {
        Self {
            flows: HashMap::new(),
            max_flows: max_flows.max(1024),
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn push(&mut self, packet: Packet<'_>) -> Option<FindingEvent> {
        let ts = packet.ts;
        match packet.transport {
            Transport::Tcp(tcp) => {
                let key = FlowKey::new(IPPROTO_TCP, tcp.src, tcp.dst);
                if !self.flows.contains_key(&key) {
                    self.make_room(ts);
                }
                let flow = self.flows.entry(key).or_insert_with(|| Flow::new(key, ts));
                flow.last_ts = ts;

                if tcp.syn() && !tcp.ack() {
                    if flow.client.is_none() {
                        flow.client = Some(tcp.src);
                        flow.server = Some(tcp.dst);
                    }
                } else if tcp.syn() && tcp.ack() && (flow.client.is_none() || flow.server.is_none())
                {
                    flow.server = Some(tcp.src);
                    flow.client = Some(tcp.dst);
                } else if flow.client.is_none() && !tcp.payload.is_empty() {
                    flow.client = Some(tcp.src);
                    flow.server = Some(tcp.dst);
                }

                let index = flow.side_index(tcp.src);
                let side = &mut flow.tcp.sides[index];
                if tcp.syn() {
                    side.isn = Some(tcp.seq);
                }
                let data_seq = if tcp.syn() {
                    tcp.seq.wrapping_add(1)
                } else {
                    tcp.seq
                };
                let changed = side.push(data_seq, &tcp.payload);
                if !changed {
                    return None;
                }
                Self::evaluate(flow, ts)
            }
            Transport::Udp(udp) => {
                let key = FlowKey::new(IPPROTO_UDP, udp.src, udp.dst);
                if !self.flows.contains_key(&key) {
                    self.make_room(ts);
                }
                let flow = self.flows.entry(key).or_insert_with(|| Flow::new(key, ts));
                flow.last_ts = ts;
                if flow.client.is_none() {
                    flow.client = Some(udp.src);
                    flow.server = Some(udp.dst);
                }
                let from_client = flow.client == Some(udp.src);
                let mut changed = false;
                if flow.udp.datagrams.len() < UDP_DATAGRAMS {
                    flow.udp.datagrams.push((from_client, udp.payload.len()));
                    changed = true;
                }
                if from_client {
                    if flow.udp.first_client_payload.is_none() {
                        flow.udp.first_client_payload =
                            Some(udp.payload[..udp.payload.len().min(FLOW_BYTES)].to_vec());
                        changed = true;
                    }
                } else if flow.udp.first_server_payload.is_none() {
                    flow.udp.first_server_payload =
                        Some(udp.payload[..udp.payload.len().min(256)].to_vec());
                    changed = true;
                }
                if !changed {
                    return None;
                }
                Self::evaluate(flow, ts)
            }
        }
    }

    /// Classify every live flow at end-of-file and emit any verdict that was
    /// not already sent (normally empty, but guards against sparse captures).
    pub fn finish(&mut self) -> Vec<FindingEvent> {
        let mut events = Vec::new();
        for flow in self.flows.values_mut() {
            let ts = flow.last_ts;
            if let Some(event) = Self::evaluate(flow, ts) {
                events.push(event);
            }
        }
        events
    }

    fn evaluate(flow: &mut Flow, ts: f64) -> Option<FindingEvent> {
        if flow.emitted_rank >= 3 {
            return None;
        }
        let client = flow.client?;
        let server = flow.server?;
        let core = match flow.key.proto {
            IPPROTO_TCP => {
                let client_index = flow.side_index(client);
                let server_index = flow.side_index(server);
                let client_side = &flow.tcp.sides[client_index];
                let server_side = &flow.tcp.sides[server_index];
                let client_prefix = client_side.prefix();
                let server_prefix = server_side.prefix();
                let client_lens = client_side.ordered_payload_lengths();
                let server_lens = server_side.ordered_payload_lengths();
                analyze_tcp(&client_prefix, &server_prefix, &client_lens, &server_lens)?
            }
            IPPROTO_UDP => {
                let first_client = flow.udp.first_client_payload.as_deref()?;
                let first_server = flow.udp.first_server_payload.as_deref().unwrap_or(&[]);
                analyze_quic(first_client, first_server, &flow.udp.datagrams)?
            }
            _ => return None,
        };
        let rank = core.confidence().rank();
        if rank <= flow.emitted_rank {
            return None;
        }
        flow.emitted_rank = rank;
        Some(FindingEvent {
            ts,
            client,
            server,
            protocol: if flow.key.proto == IPPROTO_TCP {
                "tcp"
            } else {
                "udp"
            },
            core,
        })
    }

    fn make_room(&mut self, ts: f64) {
        if self.flows.len() < self.max_flows {
            return;
        }
        // Drop flows that have been idle for a while first.
        let cutoff = ts - 600.0;
        self.flows.retain(|_, flow| flow.last_ts >= cutoff);
        if self.flows.len() < self.max_flows {
            return;
        }
        let mut ages: Vec<(f64, FlowKey)> = self
            .flows
            .iter()
            .map(|(key, flow)| (flow.last_ts, *key))
            .collect();
        ages.sort_by(|left, right| left.0.total_cmp(&right.0));
        let remove_count = (self.max_flows / 8).max(1).min(ages.len());
        for (_, key) in ages.into_iter().take(remove_count) {
            self.flows.remove(&key);
        }
    }
}

/// Convenience wrapper used by the capture loop.
pub fn decode_and_push(
    tracker: &mut FlowTracker,
    link: crate::packet::LinkType,
    data: &[u8],
    ts: f64,
    defrag: &mut crate::packet::Defragmenter,
) -> Option<FindingEvent> {
    let packet = decode_packet(link, data, ts, defrag)?;
    tracker.push(packet)
}
