// Copyright (C) 2026
// SPDX-License-Identifier: GPL-3.0-only

//! CLI integration tests. Capture files are synthesized at runtime so the
//! repository does not need to carry recorded traffic samples.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_nowhere-killer");
const CLIENT_IP: [u8; 4] = [10, 0, 0, 1];
const SERVER_IP: [u8; 4] = [10, 0, 0, 2];
const CLIENT_PORT: u16 = 40_000;
const SERVER_PORT: u16 = 443;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("nowhere-killer-{}-{name}", std::process::id()))
}

fn pcap_bytes(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&101u32.to_le_bytes()); // LINKTYPE_RAW
    for (index, packet) in packets.iter().enumerate() {
        out.extend_from_slice(&(1_700_000_000u32 + index as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(packet);
    }
    out
}

fn write_temp_pcap(name: &str, bytes: &[u8]) -> PathBuf {
    let path = temp_path(&format!("{name}.pcap"));
    fs::write(&path, bytes).expect("write synthetic pcap");
    path
}

fn ipv4_packet(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    packet.extend_from_slice(payload);
    packet
}

fn tcp_segment(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = 0x50;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&65_535u16.to_be_bytes());
    segment.extend_from_slice(payload);
    segment
}

fn udp_segment(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = vec![0u8; 8];
    segment[0..2].copy_from_slice(&src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
    segment[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    segment.extend_from_slice(payload);
    segment
}

fn tcp_flow_pcap(client_payloads: &[Vec<u8>], server_payloads: &[Vec<u8>]) -> Vec<u8> {
    let mut packets = Vec::new();
    let syn = tcp_segment(CLIENT_PORT, SERVER_PORT, 1_000, 0, 0x02, &[]);
    packets.push(ipv4_packet(6, CLIENT_IP, SERVER_IP, &syn));
    let syn_ack = tcp_segment(SERVER_PORT, CLIENT_PORT, 5_000, 1_001, 0x12, &[]);
    packets.push(ipv4_packet(6, SERVER_IP, CLIENT_IP, &syn_ack));

    let mut client_seq = 1_001u32;
    for payload in client_payloads {
        let segment = tcp_segment(CLIENT_PORT, SERVER_PORT, client_seq, 5_001, 0x18, payload);
        packets.push(ipv4_packet(6, CLIENT_IP, SERVER_IP, &segment));
        client_seq = client_seq.wrapping_add(payload.len() as u32);
    }
    let mut server_seq = 5_001u32;
    for payload in server_payloads {
        let segment = tcp_segment(SERVER_PORT, CLIENT_PORT, server_seq, 1_001, 0x18, payload);
        packets.push(ipv4_packet(6, SERVER_IP, CLIENT_IP, &segment));
        server_seq = server_seq.wrapping_add(payload.len() as u32);
    }

    pcap_bytes(&packets)
}

fn tcp_events_pcap(events: &[(bool, Vec<u8>)]) -> Vec<u8> {
    let mut packets = vec![
        ipv4_packet(
            6,
            CLIENT_IP,
            SERVER_IP,
            &tcp_segment(CLIENT_PORT, SERVER_PORT, 1_000, 0, 0x02, &[]),
        ),
        ipv4_packet(
            6,
            SERVER_IP,
            CLIENT_IP,
            &tcp_segment(SERVER_PORT, CLIENT_PORT, 5_000, 1_001, 0x12, &[]),
        ),
    ];
    let mut client_seq = 1_001u32;
    let mut server_seq = 5_001u32;
    for (from_client, payload) in events {
        if *from_client {
            let segment = tcp_segment(
                CLIENT_PORT,
                SERVER_PORT,
                client_seq,
                server_seq,
                0x18,
                payload,
            );
            packets.push(ipv4_packet(6, CLIENT_IP, SERVER_IP, &segment));
            client_seq = client_seq.wrapping_add(payload.len() as u32);
        } else {
            let segment = tcp_segment(
                SERVER_PORT,
                CLIENT_PORT,
                server_seq,
                client_seq,
                0x18,
                payload,
            );
            packets.push(ipv4_packet(6, SERVER_IP, CLIENT_IP, &segment));
            server_seq = server_seq.wrapping_add(payload.len() as u32);
        }
    }
    pcap_bytes(&packets)
}

fn udp_flow_pcap(exchanges: &[(bool, Vec<u8>)]) -> Vec<u8> {
    let mut packets = Vec::new();
    for (from_client, payload) in exchanges {
        let segment = if *from_client {
            udp_segment(CLIENT_PORT, SERVER_PORT, payload)
        } else {
            udp_segment(SERVER_PORT, CLIENT_PORT, payload)
        };
        let (src, dst) = if *from_client {
            (CLIENT_IP, SERVER_IP)
        } else {
            (SERVER_IP, CLIENT_IP)
        };
        packets.push(ipv4_packet(17, src, dst, &segment));
    }
    pcap_bytes(&packets)
}

const NW3_ALPN: &[u8] = b"\x00\x10\x00\x06\x00\x04\x03nw3";
const TLS13_ONLY: &[u8] = b"\x00\x2b\x00\x03\x02\x03\x04";

fn synthetic_client_hello() -> Vec<u8> {
    hello_with_extensions(&[TLS13_ONLY, NW3_ALPN].concat())
}

fn hello_with_extensions(extensions: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);

    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn opaque_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| {
            if index == 0 {
                0xe7
            } else {
                (index as u8).wrapping_mul(37).wrapping_add(11)
            }
        })
        .collect()
}

fn fade_prelude() -> Vec<u8> {
    let mut prelude = vec![0u8; 64];
    prelude[..10].copy_from_slice(b"FadeTest!!");
    for (index, byte) in prelude[10..24].iter_mut().enumerate() {
        *byte = match index % 3 {
            0 => 0x01 + (index as u8 % 8),
            1 => 0x7f - (index as u8 % 16),
            _ => b'A' + (index as u8 % 26),
        };
    }
    for (index, byte) in prelude[24..64].iter_mut().enumerate() {
        let mut value = (index as u8).wrapping_mul(53).wrapping_add(7);
        if index % 3 == 0 {
            value |= 0x80;
        }
        *byte = value;
    }
    prelude
}

fn morph_tcp_events(prelude: Vec<u8>, include_flow: bool) -> Vec<(bool, Vec<u8>)> {
    let mut events = vec![
        (true, prelude),
        (true, vec![0x33; 12]),
        (true, opaque_bytes(208)),
        (false, opaque_bytes(127)),
        (false, opaque_bytes(6)),
        (false, opaque_bytes(536)),
    ];
    if include_flow {
        events.push((true, opaque_bytes(6)));
        events.push((true, opaque_bytes(74)));
        events.push((true, opaque_bytes(38)));
        events.push((true, opaque_bytes(30)));
        events.push((false, opaque_bytes(184)));
        events.push((false, opaque_bytes(23)));
        events.push((false, opaque_bytes(24)));
    }
    events
}

fn morph_tcp_pcap() -> Vec<u8> {
    tcp_events_pcap(&morph_tcp_events(fade_prelude(), true))
}

fn morph_tcp_partial_pcap() -> Vec<u8> {
    tcp_events_pcap(&morph_tcp_events(fade_prelude(), false))
}

fn morph_tcp_full8_pcap() -> Vec<u8> {
    tcp_events_pcap(&morph_tcp_events(opaque_bytes(64), true))
}

fn morph_quic_pcap() -> Vec<u8> {
    udp_flow_pcap(&[
        (true, vec![0x5a; 1212]),
        (false, vec![0x5b; 120]),
        (true, vec![0x5c; 1212]),
        (false, vec![0x5d; 1212]),
        (false, vec![0x5e; 150]),
        (true, vec![0x5f; 1212]),
        (true, vec![0x60; 1332]),
        (false, vec![0x61; 301]),
        (false, vec![0x62; 1332]),
        (true, vec![0x63; 150]),
    ])
}

fn morph_quic_partial_pcap() -> Vec<u8> {
    udp_flow_pcap(&[
        (true, vec![0x5a; 1212]),
        (false, vec![0x5b; 120]),
        (true, vec![0x5c; 1212]),
        (false, vec![0x5d; 1212]),
        (false, vec![0x5e; 150]),
    ])
}

fn scan_events(name: &str, pcap: &[u8], extra: &[&str]) -> Vec<Value> {
    let output = scan_output(name, pcap, extra);
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSONL detection"))
        .collect()
}

fn scan_output(name: &str, pcap: &[u8], extra: &[&str]) -> std::process::Output {
    let path = write_temp_pcap(name, pcap);
    let output = Command::new(BIN)
        .arg("scan")
        .arg(&path)
        .arg("--json")
        .args(extra)
        .output()
        .expect("run nowhere-killer");
    let _ = fs::remove_file(&path);
    assert!(
        output.status.success(),
        "status={:?}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn summary_counts_upgrades_once_and_reports_capture_truncation() {
    let mut pcap = morph_quic_pcap();
    // Append a pcap record with one captured byte out of 100 original bytes.
    for field in [1_700_000_100u32, 0, 1, 100] {
        pcap.extend_from_slice(&field.to_le_bytes());
    }
    pcap.push(0);
    let output = scan_output("confidence-summary", &pcap, &["--min-confidence", "low"]);
    let summary: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(summary["truncated_packets"], 1);
    assert_eq!(summary["detections"], 1);
    assert_eq!(summary["events"], 3);
    assert_eq!(
        summary["by_transport_confidence"]["morph-quic"],
        serde_json::json!({"high":1,"medium":0,"low":0})
    );
}

fn has_signal(event: &Value, signal: &str) -> bool {
    event["signals"]
        .as_array()
        .is_some_and(|signals| signals.iter().any(|value| value == signal))
}

#[test]
fn detects_native_tcp_alpn() {
    let pcap = tcp_flow_pcap(&[synthetic_client_hello()], &[]);
    let events = scan_events("tls-tcp", &pcap, &[]);
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event["protocol"], "tcp");
    assert_eq!(event["transport"], "tls-tcp");
    assert_eq!(event["morph"], false);
    assert_eq!(event["confidence"], "high");
    assert_eq!(event["alpn"], serde_json::json!(["nw3"]));
    assert!(has_signal(event, "tls.clienthello.alpn_nw3"));
    assert!(has_signal(event, "tls.vector_client_profile"));
}

#[test]
fn native_tls_requires_well_framed_alpn_evidence() {
    let hello = synthetic_client_hello();
    let n = hello.len();
    // The final extension is ALPN, containing one three-byte identifier.
    for (name, offset, value) in [
        ("extension-block-too-short", n - 18, 16),
        ("extension-block-too-long", n - 18, 18),
        ("alpn-list-too-long", n - 5, 5),
    ] {
        let mut malformed = hello.clone();
        malformed[offset] = value;
        assert!(
            scan_events(name, &tcp_flow_pcap(&[malformed], &[]), &[]).is_empty(),
            "{name}"
        );
    }
}

#[test]
fn nonstandard_nw3_offers_are_review_only() {
    for (name, extensions) in [
        ("no-versions", NW3_ALPN.to_vec()),
        (
            "mixed-versions",
            [NW3_ALPN, b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"].concat(),
        ),
        (
            "early-data",
            [TLS13_ONLY, NW3_ALPN, b"\x00\x2a\x00\x00"].concat(),
        ),
        (
            "mixed-alpn",
            [TLS13_ONLY, b"\x00\x10\x00\x08\x00\x06\x03nw3\x01\xff"].concat(),
        ),
    ] {
        let pcap = tcp_flow_pcap(&[hello_with_extensions(&extensions)], &[]);
        assert!(scan_events(name, &pcap, &[]).is_empty(), "{name}");
        let events = scan_events(name, &pcap, &["--min-confidence", "medium"]);
        assert_eq!(events.len(), 1, "{name}");
        assert!(has_signal(&events[0], "tls.nonstandard_client_profile"));
    }
}

#[test]
fn malformed_extensions_and_unrelated_alpn_are_not_reported() {
    for (name, extensions) in [
        ("duplicate-alpn", [TLS13_ONLY, NW3_ALPN, NW3_ALPN].concat()),
        (
            "bad-versions",
            [NW3_ALPN, b"\x00\x2b\x00\x03\x04\x03\x04"].concat(),
        ),
        (
            "http2",
            [TLS13_ONLY, b"\x00\x10\x00\x05\x00\x03\x02h2"].concat(),
        ),
    ] {
        let pcap = tcp_flow_pcap(&[hello_with_extensions(&extensions)], &[]);
        assert!(
            scan_events(name, &pcap, &["--min-confidence", "low"]).is_empty(),
            "{name}"
        );
    }
}

#[test]
fn native_tls_hello_spanning_many_records() {
    let hello = synthetic_client_hello();
    let mut records = Vec::new();
    for &byte in &hello[5..] {
        records.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x01, byte]);
    }
    let events = scan_events("many-records", &tcp_flow_pcap(&[records], &[]), &[]);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["transport"], "tls-tcp");
}

#[test]
fn native_tls_can_end_mid_record_but_not_mid_hello() {
    let mut record = synthetic_client_hello();
    // The captured prefix stops before the next handshake message in this record.
    let declared_len = (record.len() - 5 + 4) as u16;
    record[3..5].copy_from_slice(&declared_len.to_be_bytes());
    let complete = tcp_flow_pcap(&[record.clone()], &[]);
    record.pop();
    let incomplete = tcp_flow_pcap(&[record], &[]);
    assert!(scan_events("incomplete-hello", &incomplete, &[]).is_empty());
    let events = scan_events("complete-hello", &complete, &[]);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["transport"], "tls-tcp");
}

#[test]
fn detects_morph_tcp_fade_prelude() {
    let events = scan_events("morph-tcp", &morph_tcp_pcap(), &[]);
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event["protocol"], "tcp");
    assert_eq!(event["transport"], "morph-tcp");
    assert_eq!(event["morph"], true);
    assert_eq!(event["confidence"], "high");
    assert!(has_signal(event, "morph.fade_prelude"));
    assert!(has_signal(event, "morph.fade_likelihood_strong"));
    assert!(has_signal(event, "morph.tcp_split_64_12"));
    assert!(has_signal(event, "morph.server_first_opaque"));
    assert!(has_signal(event, "morph.tls_server_hello_shape"));
    assert!(has_signal(event, "morph.tls_server_flight_shape"));
    assert!(has_signal(event, "morph.client_finished_auth_chain"));
    assert_eq!(event["update"], false);
}

#[test]
fn detects_morph_tcp_full8_with_record_grammar() {
    let events = scan_events("morph-tcp-full8", &morph_tcp_full8_pcap(), &[]);
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event["transport"], "morph-tcp");
    assert_eq!(event["confidence"], "high");
    for signal in [
        "morph.tcp_split_64_12",
        "morph.tls_server_hello_shape",
        "morph.tls_server_flight_shape",
        "morph.client_finished_auth_chain",
        "morph.client_flowstart_record",
        "morph.server_setup_result_record",
        "morph.nowhere_record_grammar",
        "morph.full8_handshake_shape",
    ] {
        assert!(has_signal(event, signal), "missing {signal}: {event}");
    }
}

#[test]
fn morph_tcp_without_record_grammar_stays_medium() {
    let events = scan_events(
        "morph-tcp-partial",
        &morph_tcp_partial_pcap(),
        &["--min-confidence", "medium"],
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["transport"], "morph-tcp");
    assert_eq!(events[0]["confidence"], "medium");
}

#[test]
fn detects_morph_quic_full_handshake_tail() {
    let events = scan_events("morph-quic", &morph_quic_pcap(), &[]);
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event["protocol"], "udp");
    assert_eq!(event["transport"], "morph-quic");
    assert_eq!(event["morph"], true);
    assert_eq!(event["confidence"], "high");
    assert!(has_signal(event, "morph.quic.initial_1212"));
    assert!(has_signal(event, "morph.quic.retry_120"));
    assert!(has_signal(event, "morph.quic.reinitial_1212"));
    assert!(has_signal(event, "morph.quic.server_initial_1212"));
    assert!(has_signal(event, "morph.quic.server_flight_shifted"));
    assert!(has_signal(event, "morph.quic.client_handshake_1212"));
    assert!(has_signal(event, "morph.quic.client_handshake_flight"));
    assert!(has_signal(event, "morph.quic.client_handshake_finish"));
}

#[test]
fn morph_quic_without_tail_stays_medium() {
    let events = scan_events(
        "morph-quic-partial",
        &morph_quic_partial_pcap(),
        &["--min-confidence", "medium"],
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["transport"], "morph-quic");
    assert_eq!(events[0]["confidence"], "medium");
}

#[test]
fn ordinary_http_is_not_reported() {
    let pcap = tcp_flow_pcap(
        &[b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec()],
        &[b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_vec()],
    );
    let events = scan_events("http-negative", &pcap, &["--min-confidence", "low"]);
    assert!(events.is_empty(), "unexpected detections: {events:?}");
}

#[cfg(unix)]
#[test]
fn json_event_write_failure_fails_scan() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let path = write_temp_pcap(
        "stdout-error",
        &tcp_flow_pcap(&[synthetic_client_hello()], &[]),
    );
    let (writer, reader) = UnixStream::pair().unwrap();
    drop(reader);
    let output = Command::new(BIN)
        .arg("scan")
        .arg(&path)
        .arg("--json")
        .stdout(OwnedFd::from(writer))
        .output()
        .expect("run nowhere-killer");
    fs::remove_file(path).unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("nowhere-killer:"));
}

#[test]
fn near_match_tcp_without_server_setup_is_not_high() {
    let mut trace = morph_tcp_events(fade_prelude(), true);
    trace.retain(|(client, data)| *client || data.len() != 23);
    assert!(scan_events("no-server-setup", &tcp_events_pcap(&trace), &[]).is_empty());
}

#[test]
fn near_match_udp_with_wrong_direction_is_not_high() {
    let trace = udp_flow_pcap(&[
        (true, vec![0x5a; 1212]),
        (false, vec![0x5b; 120]),
        (true, vec![0x5c; 1212]),
        (false, vec![0x5d; 1212]),
        (false, vec![0x5e; 150]),
        (false, vec![0x5f; 1212]),
        (true, vec![0x60; 1332]),
        (true, vec![0x63; 150]),
    ]);
    assert!(scan_events("wrong-direction", &trace, &[]).is_empty());
}
