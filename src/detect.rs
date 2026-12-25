// Copyright (C) 2026
// SPDX-License-Identifier: GPL-3.0-only

//! Nowhere NW3 traffic signatures, including Morph wire masking.

use crate::tls::{looks_like_tls_record, parse_tls_record_client_hello, ClientHelloInfo};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn from_score(score: u8) -> Option<Self> {
        match score {
            80..=100 => Some(Self::High),
            60..=79 => Some(Self::Medium),
            35..=59 => Some(Self::Low),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" | "mid" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DetectionCore {
    pub score: u8,
    pub transport: &'static str,
    pub morph: bool,
    pub signals: Vec<&'static str>,
    pub alpn: Vec<String>,
    pub sni: Option<String>,
    pub ja3: Option<String>,
}

impl DetectionCore {
    pub fn confidence(&self) -> Confidence {
        Confidence::from_score(self.score).unwrap_or(Confidence::Low)
    }
}

pub fn analyze_tcp(
    client_prefix: &[u8],
    server_prefix: &[u8],
    client_lens: &[usize],
    server_lens: &[usize],
) -> Option<DetectionCore> {
    if let Some(info) = parse_tls_record_client_hello(client_prefix) {
        return from_tls(info, "tls-tcp", "tls.clienthello.alpn_nw3");
    }

    // A partial or malformed TLS header is not positive evidence of Morph.
    if looks_like_tls_record(client_prefix) || client_prefix.len() < 76 {
        return None;
    }
    let prelude = &client_prefix[..64];
    let fade = is_fade_prelude(prelude);
    let low7 = is_low7_prelude(prelude);
    let split_64_12 =
        client_lens.first().copied() == Some(64) && client_lens.get(1).copied() == Some(12);
    let server_opaque = looks_like_opaque_server(server_prefix);
    let server_hello_like = server_opaque
        && server_lens
            .first()
            .is_some_and(|len| (110..=160).contains(len));
    // On loopback the rustls ServerHello, ChangeCipherSpec and encrypted
    // flight usually arrive as three writes. Nagle may coalesce the last two,
    // or all three, so accept those shapes as well.
    let server_tls_flight = match server_lens {
        [first, rest @ ..] if (60..=320).contains(first) => {
            rest.len() == 1 && rest[0] >= 200 || rest.len() >= 2 && rest[0] <= 32 && rest[1] >= 160
        }
        [only] if *only >= 400 => true,
        _ => false,
    };
    let client_grammar = client_record_grammar(client_lens);
    let server_setup = server_opaque
        && (server_hello_like || server_tls_flight)
        && server_has_setup_record(server_lens);

    let mut score = 0u16;
    let mut signals = Vec::new();
    if fade {
        score += 25;
        signals.push("morph.fade_prelude");
        if fade_profile_llr(prelude).is_some_and(|llr| llr >= 15.0) {
            score += 5;
            signals.push("morph.fade_likelihood_strong");
        }
    } else if low7 {
        score += 25;
        signals.push("morph.low7_prelude");
    }
    if split_64_12 {
        score += 8;
        signals.push("morph.tcp_split_64_12");
    }
    if server_opaque {
        score += 7;
        signals.push("morph.server_first_opaque");
    }
    if server_hello_like {
        score += 15;
        signals.push("morph.tls_server_hello_shape");
    }
    if server_opaque && server_tls_flight {
        score += 10;
        signals.push("morph.tls_server_flight_shape");
    }
    if (fade || low7) && server_opaque {
        score += 5;
        signals.push("morph.prelude_confirmed_by_server");
    }
    if client_grammar.finished_auth {
        score += 25;
        signals.push("morph.client_finished_auth_chain");
    } else if client_grammar.finished_auth_coalesced {
        score += 15;
        signals.push("morph.client_finished_auth_coalesced");
    }
    if client_grammar.flow_start {
        score += 5;
        signals.push("morph.client_flowstart_record");
    }
    if server_setup {
        score += 15;
        signals.push("morph.server_setup_result_record");
    }
    let grammar_complete = (client_grammar.finished_auth || client_grammar.finished_auth_coalesced)
        && client_grammar.flow_start
        && server_setup;
    if grammar_complete {
        score += 5;
        signals.push("morph.nowhere_record_grammar");
        if !fade && !low7 && split_64_12 && is_random_block(prelude) {
            signals.push("morph.full8_handshake_shape");
        }
    }

    let high_evidence = grammar_complete && server_tls_flight && (fade || low7 || split_64_12);
    let score = score.min(if high_evidence { 100 } else { 79 }) as u8;
    Confidence::from_score(score)?;
    Some(DetectionCore {
        score,
        transport: "morph-tcp",
        morph: true,
        signals,
        alpn: Vec::new(),
        sni: None,
        ja3: None,
    })
}

fn from_tls(
    info: ClientHelloInfo,
    transport: &'static str,
    alpn_signal: &'static str,
) -> Option<DetectionCore> {
    if !info.alpn.iter().any(|identifier| identifier == "nw3") {
        return None;
    }
    // Both native carriers share Vector's ClientTls configuration.
    let matches_vector = info.alpn.len() == 1
        && info.legacy_version == 0x0303
        && info.tls13_only
        && !info.extensions.contains(&0x002a);
    let mut signals = vec![alpn_signal];
    signals.push(if matches_vector {
        "tls.vector_client_profile"
    } else {
        "tls.nonstandard_client_profile"
    });
    Some(DetectionCore {
        score: if matches_vector { 100 } else { 60 },
        transport,
        morph: false,
        signals,
        alpn: info.alpn,
        sni: info.sni,
        ja3: info.ja3,
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct ClientRecordGrammar {
    finished_auth: bool,
    finished_auth_coalesced: bool,
    flow_start: bool,
}

/// Recover the post-handshake Nowhere record grammar from preserved TLS
/// record lengths. `Finished` is 58 bytes under SHA-256 suites and 74 under
/// SHA-384 suites. The following AuthFrame record is always 38 bytes, and the
/// first FlowStart record is 28..=280 bytes depending on the target encoding.
fn client_record_grammar(lens: &[usize]) -> ClientRecordGrammar {
    let mut grammar = ClientRecordGrammar::default();
    for (index, &len) in lens.iter().enumerate() {
        if matches!(len, 58 | 74) && lens.get(index + 1) == Some(&38) {
            grammar.finished_auth = true;
            if lens
                .get(index + 2)
                .is_some_and(|next| (28..=280).contains(next))
            {
                grammar.flow_start = true;
            }
        } else if matches!(len, 96 | 112) {
            // Finished and AuthFrame coalesced into one TCP segment.
            grammar.finished_auth_coalesced = true;
            if lens
                .get(index + 1)
                .is_some_and(|next| (28..=280).contains(next))
            {
                grammar.flow_start = true;
            }
        }
    }
    grammar
}

/// SetupResult is a one-byte plaintext record: 23 bytes after TLS 1.3
/// framing. When immediately followed by close_notify the two records may
/// coalesce into 47 bytes.
fn server_has_setup_record(lens: &[usize]) -> bool {
    lens.iter()
        .skip(1)
        .take(10)
        .any(|len| matches!(*len, 23 | 47))
}

/// Log-likelihood ratio of the generated Fade prefix relative to uniform
/// random bytes, maximized over the 25 valid (a, b) parameter pairs:
///   a in 8..=12, b in 16..=32
///   [0, a)   uniform printable ASCII (95 values)
///   [a, b)   uniform 7-bit values (128 values)
///   [b, 32)  uniform 8-bit values (256 values)
///
/// The authenticated tail (offsets 32..64) is overwritten in its low seven
/// bits and retains uniform full-byte high bits, so it contributes no
/// likelihood evidence.
fn fade_profile_llr(prelude: &[u8]) -> Option<f32> {
    if prelude.len() < 32 {
        return None;
    }
    let printable_ratio = (256.0f32 / 95.0).ln();
    let low7_ratio = 2.0f32.ln();
    let mut best = f32::NEG_INFINITY;
    for a in 8..=12usize {
        if !prelude[..a].iter().all(|byte| printable(*byte)) {
            continue;
        }
        for b in 16..=32usize {
            if b <= a || prelude[a..b].iter().any(|byte| *byte >= 0x80) {
                continue;
            }
            let llr = a as f32 * printable_ratio + (b - a) as f32 * low7_ratio;
            if llr > best {
                best = llr;
            }
        }
    }
    best.is_finite().then_some(best)
}

pub fn analyze_quic(
    first_client_payload: &[u8],
    server_first_payload: &[u8],
    datagrams: &[(bool, usize)],
) -> Option<DetectionCore> {
    // Native QUIC: decrypt the Initial and read the ALPN list.
    if let Some(info) = crate::quic::inspect_initial(first_client_payload) {
        return from_tls(info, "quic", "quic.initial.alpn_nw3");
    }
    if crate::quic::looks_like_quic_initial(first_client_payload) {
        return None;
    }

    let mut score = 0u16;
    let mut signals = Vec::new();
    let first = datagrams.first().copied();
    let second = datagrams.get(1).copied();
    let third = datagrams.get(2).copied();
    let fourth = datagrams.get(3).copied();
    let fifth = datagrams.get(4).copied();
    let sixth = datagrams.get(5).copied();
    let seventh = datagrams.get(6).copied();

    let initial = first_client_payload.len() == 1212 && first == Some((true, 1212));
    let retry = second == Some((false, 120)) && server_first_payload.len() == 120;
    let reinitial = third == Some((true, 1212));
    let server_initial = fourth == Some((false, 1212));
    let server_flight = matches!(fifth, Some((false, 130..=210)));
    let handshake = sixth == Some((true, 1212));
    let client_flight = matches!(seventh, Some((true, 1100..=1500)));
    if initial {
        score += 15;
        signals.push("morph.quic.initial_1212");
    }
    if second.is_some_and(|(from_client, len)| !from_client && (40..=200).contains(&len))
        && !server_first_payload.is_empty()
    {
        if retry {
            score += 15;
            signals.push("morph.quic.retry_120");
        } else {
            score += 5;
            signals.push("morph.quic.short_server_reply");
        }
    }
    if reinitial {
        score += 10;
        signals.push("morph.quic.reinitial_1212");
    }
    if server_initial {
        score += 15;
        signals.push("morph.quic.server_initial_1212");
    }
    if server_flight {
        score += 10;
        signals.push("morph.quic.server_flight_shifted");
    }
    if handshake {
        score += 5;
        signals.push("morph.quic.client_handshake_1212");
    }
    if client_flight {
        score += 5;
        signals.push("morph.quic.client_handshake_flight");
    }
    // Server flight packets can interleave with the client's final short
    // handshake packet, so accept it within the next few datagrams.
    let finish = datagrams
        .iter()
        .skip(7)
        .take(4)
        .any(|(from_client, len)| *from_client && (100..=300).contains(len));
    if finish {
        score += 10;
        signals.push("morph.quic.client_handshake_finish");
    }

    let complete = initial
        && retry
        && reinitial
        && server_initial
        && server_flight
        && handshake
        && client_flight
        && finish;
    let score = score.min(if complete { 100 } else { 79 }) as u8;
    Confidence::from_score(score)?;
    Some(DetectionCore {
        score,
        transport: "morph-quic",
        morph: true,
        signals,
        alpn: Vec::new(),
        sni: None,
        ja3: None,
    })
}

fn printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

fn control(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

/// Default Nowhere `NOW_MORPH_TCP_PRELUDE=fade` layout:
///   8..=12 printable bytes, then low-seven-bit bytes through at least
///   offset 16, then random bytes; the auth payload overwrites only the low
///   seven bits of the tail, so offsets 32..64 retain full-byte entropy.
fn is_fade_prelude(prelude: &[u8]) -> bool {
    if prelude.len() < 64 {
        return false;
    }
    if !prelude[..8].iter().all(|byte| printable(*byte)) {
        return false;
    }
    if !prelude[..16].iter().all(|byte| *byte < 0x80) {
        return false;
    }
    let printable_prefix = prelude[..32]
        .iter()
        .filter(|byte| printable(**byte))
        .count();
    if printable_prefix > 30 {
        return false;
    }
    if !prelude[8..32].iter().any(|byte| !printable(*byte)) {
        return false;
    }
    let high_tail = prelude[32..64].iter().filter(|byte| **byte >= 0x80).count();
    high_tail >= 8
}

/// `NOW_MORPH_TCP_PRELUDE=low7`: all 64 prelude bytes have a clear high bit.
/// Random 7-bit data is statistically unlike a textual protocol header.
fn is_low7_prelude(prelude: &[u8]) -> bool {
    if prelude.len() < 64 || prelude.iter().any(|byte| *byte >= 0x80) {
        return false;
    }
    let controls = prelude.iter().filter(|byte| control(**byte)).count();
    let printable_count = prelude.iter().filter(|byte| printable(**byte)).count();
    let mut seen = [false; 128];
    let mut unique = 0usize;
    for byte in &prelude[..64] {
        if !seen[usize::from(*byte)] {
            seen[usize::from(*byte)] = true;
            unique += 1;
        }
    }
    controls >= 7 && printable_count <= 56 && unique >= 40
}

fn is_random_block(block: &[u8]) -> bool {
    if block.is_empty() {
        return false;
    }
    let printable_count = block.iter().filter(|byte| printable(**byte)).count();
    let high_count = block.iter().filter(|byte| **byte >= 0x80).count();
    let mut seen = [false; 256];
    let mut unique = 0usize;
    for byte in block {
        if !seen[usize::from(*byte)] {
            seen[usize::from(*byte)] = true;
            unique += 1;
        }
    }
    let len = block.len();
    printable_count * 100 <= len * 55 && high_count >= len / 8 && unique >= len * 5 / 8
}

fn looks_like_opaque_server(bytes: &[u8]) -> bool {
    if bytes.len() < 32 {
        return false;
    }
    if matches!(bytes[0], 0x14..=0x17) && bytes[1] == 0x03 {
        return false;
    }
    let sample = &bytes[..bytes.len().min(64)];
    let printable_count = sample.iter().filter(|byte| printable(**byte)).count();
    let high_count = sample.iter().filter(|byte| **byte >= 0x80).count();
    printable_count * 100 <= sample.len() * 70 && high_count >= sample.len() / 8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fade_prelude() -> [u8; 64] {
        let mut prelude = [0u8; 64];
        // Deterministic approximate fade layout: printable prefix, low-7
        // control region, and full-byte pseudorandom tail.
        prelude[..8].copy_from_slice(b"FadeTest");
        for (index, byte) in prelude[8..32].iter_mut().enumerate() {
            *byte = ((index.wrapping_mul(73) + 13) & 0x5f) as u8;
        }
        let mut state = 0x9e37_79b9u32;
        for byte in &mut prelude[32..] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        prelude
    }

    #[test]
    fn detects_fade_prelude() {
        let prelude = fade_prelude();
        assert!(is_fade_prelude(&prelude));
        assert!(!is_low7_prelude(&prelude));
        assert!(fade_profile_llr(&prelude).unwrap() >= 15.0);
    }

    #[test]
    fn rejects_tls_client_hello_as_morph() {
        let mut tls = vec![0x16, 0x03, 0x01, 0x00, 0x40];
        tls.resize(64, 0);
        assert!(!is_fade_prelude(&tls));
        assert!(!is_low7_prelude(&tls));
    }

    #[test]
    fn detects_random_block_and_opaque_server() {
        let prelude = fade_prelude();
        assert!(is_random_block(&prelude));
        let server: Vec<u8> = prelude.iter().rev().copied().collect();
        assert!(looks_like_opaque_server(&server));
        assert!(!looks_like_opaque_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
        ));
        assert!(!looks_like_opaque_server(&[
            0x16, 0x03, 0x03, 0, 0x10, 1, 2, 3, 4
        ]));
    }

    #[test]
    fn recognises_client_record_grammar() {
        let grammar = client_record_grammar(&[64, 12, 208, 6, 74, 38, 30]);
        assert!(grammar.finished_auth);
        assert!(!grammar.finished_auth_coalesced);
        assert!(grammar.flow_start);

        let sha256 = client_record_grammar(&[208, 6, 58, 38, 42]);
        assert!(sha256.finished_auth);
        assert!(sha256.flow_start);

        let coalesced = client_record_grammar(&[64, 12, 208, 6, 112, 30]);
        assert!(!coalesced.finished_auth);
        assert!(coalesced.finished_auth_coalesced);
        assert!(coalesced.flow_start);
    }

    #[test]
    fn recognises_setup_result_record() {
        assert!(server_has_setup_record(&[127, 6, 536, 184, 23, 24]));
        assert!(server_has_setup_record(&[127, 6, 536, 47]));
        assert!(!server_has_setup_record(&[127, 6, 536, 184, 24]));
        assert!(!server_has_setup_record(&[127, 6, 536, 184, 22]));
    }
}
