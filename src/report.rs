// Copyright (C) 2026
// SPDX-License-Identifier: GPL-3.0-only

//! Passive detection reports in text or JSONL format.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, BufWriter, Write};

use serde::Serialize;

use crate::detect::Confidence;
use crate::flow::FindingEvent;
use crate::packet::Endpoint;

#[derive(Default, Serialize)]
struct ConfidenceCounts {
    low: u64,
    medium: u64,
    high: u64,
}

#[derive(Serialize)]
struct JsonEvent<'a> {
    ts: f64,
    client: &'a str,
    server: &'a str,
    protocol: &'a str,
    transport: &'a str,
    morph: bool,
    confidence: &'a str,
    score: u8,
    signals: &'a [&'a str],
    alpn: Option<&'a [String]>,
    sni: Option<&'a str>,
    ja3: Option<&'a str>,
    update: bool,
}

#[derive(Serialize)]
struct JsonSummary<'a> {
    packets: u64,
    truncated_packets: u64,
    flows_seen: usize,
    detections: u64,
    events: u64,
    transports: &'a BTreeMap<&'a str, u64>,
    by_transport_confidence: &'a BTreeMap<&'a str, ConfidenceCounts>,
    servers: usize,
}

pub struct Reporter {
    min_confidence: Confidence,
    json: bool,
    out: BufWriter<io::Stdout>,
    best: HashMap<(&'static str, Endpoint, Endpoint), (&'static str, Confidence)>,
    servers: HashSet<String>,
    events: u64,
}

impl Reporter {
    pub fn new(min_confidence: Confidence, json: bool) -> Self {
        Self {
            min_confidence,
            json,
            out: BufWriter::new(io::stdout()),
            best: HashMap::new(),
            servers: HashSet::new(),
            events: 0,
        }
    }

    pub fn report(&mut self, event: FindingEvent) -> io::Result<()> {
        let confidence = event.core.confidence();
        if confidence < self.min_confidence {
            return Ok(());
        }
        self.events += 1;
        let entry = self
            .best
            .entry((event.protocol, event.client, event.server));
        let update = matches!(entry, std::collections::hash_map::Entry::Occupied(_));
        let best = entry.or_insert((event.core.transport, confidence));
        if confidence > best.1 {
            *best = (event.core.transport, confidence);
        }
        let server = event.server.to_string();
        self.servers.insert(server.clone());

        let client = event.client.to_string();
        if self.json {
            let json = JsonEvent {
                ts: event.ts,
                client: &client,
                server: &server,
                protocol: event.protocol,
                transport: event.core.transport,
                morph: event.core.morph,
                confidence: confidence.as_str(),
                score: event.core.score,
                signals: &event.core.signals,
                alpn: (!event.core.alpn.is_empty()).then_some(event.core.alpn.as_slice()),
                sni: event.core.sni.as_deref(),
                ja3: event.core.ja3.as_deref(),
                update,
            };
            serde_json::to_writer(&mut self.out, &json)?;
            writeln!(self.out)?;
        } else {
            writeln!(
                self.out,
                "[{} {:>3}] {} {} -> {}{}",
                confidence.as_str().to_ascii_uppercase(),
                event.core.score,
                event.core.transport,
                client,
                server,
                if update { "  (update)" } else { "" }
            )?;
            writeln!(self.out, "  signals: {}", event.core.signals.join(", "))?;
            if !event.core.alpn.is_empty() {
                writeln!(self.out, "  alpn: {}", event.core.alpn.join(","))?;
            }
            if let Some(sni) = &event.core.sni {
                writeln!(self.out, "  sni: {sni}")?;
            }
            if let Some(ja3) = &event.core.ja3 {
                writeln!(self.out, "  ja3: {ja3}")?;
            }
        }
        self.out.flush()
    }

    pub fn finish(
        mut self,
        packets: u64,
        truncated_packets: u64,
        flows_seen: usize,
    ) -> io::Result<()> {
        let mut by_transport_confidence = BTreeMap::new();
        for &(transport, confidence) in self.best.values() {
            let counts: &mut ConfidenceCounts =
                by_transport_confidence.entry(transport).or_default();
            match confidence {
                Confidence::Low => counts.low += 1,
                Confidence::Medium => counts.medium += 1,
                Confidence::High => counts.high += 1,
            }
        }
        let transports = by_transport_confidence
            .iter()
            .map(|(&transport, c)| (transport, c.low + c.medium + c.high))
            .collect();
        if self.json {
            let summary = JsonSummary {
                packets,
                truncated_packets,
                flows_seen,
                detections: self.best.len() as u64,
                events: self.events,
                transports: &transports,
                by_transport_confidence: &by_transport_confidence,
                servers: self.servers.len(),
            };
            writeln!(io::stderr().lock(), "{}", serde_json::to_string(&summary)?)?;
        } else {
            writeln!(
                self.out,
                "summary: packets={} flows_seen={} detections={} events={} servers={} truncated_packets={}",
                packets,
                flows_seen,
                self.best.len(),
                self.events,
                self.servers.len(),
                truncated_packets
            )?;
            for (transport, c) in by_transport_confidence {
                writeln!(
                    self.out,
                    "  {transport}: high={} medium={} low={}",
                    c.high, c.medium, c.low
                )?;
            }
        }
        self.out.flush()
    }
}
