// Copyright (C) 2026
// SPDX-License-Identifier: GPL-3.0-only

//! TLS ClientHello inspection for native (unmasked) Nowhere handshakes.

use std::fmt::Write as _;

use md5::{Digest, Md5};

#[derive(Clone, Debug, Default)]
pub struct ClientHelloInfo {
    pub alpn: Vec<String>,
    pub sni: Option<String>,
    pub ja3: Option<String>,
    pub legacy_version: u16,
    pub tls13_only: bool,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub groups: Vec<u16>,
    pub point_formats: Vec<u8>,
}

/// Returns true when the bytes begin like a TLS record header.
pub fn looks_like_tls_record(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && matches!(bytes[0], 0x14..=0x17) && bytes[1] == 0x03 && bytes[2] <= 0x04
}

/// Parse a ClientHello from one or more TLS handshake records.
pub fn parse_tls_record_client_hello(prefix: &[u8]) -> Option<ClientHelloInfo> {
    if !looks_like_tls_record(prefix) || prefix[0] != 0x16 {
        return None;
    }
    let mut records = prefix;
    let mut handshake = Vec::with_capacity(512);
    while records.len() >= 5 {
        if records[0] != 0x16 || !looks_like_tls_record(records) {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([records[3], records[4]]));
        if !(1..=16_384).contains(&len) {
            return None;
        }
        // The last captured record may be partial but still contain the entire hello.
        let end = (5 + len).min(records.len());
        handshake.extend_from_slice(&records[5..end]);
        records = &records[end..];
        if handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                break;
            }
            let needed = 4
                + (usize::from(handshake[1]) << 16)
                + (usize::from(handshake[2]) << 8)
                + usize::from(handshake[3]);
            if handshake.len() >= needed {
                return parse_client_hello_handshake(&handshake[..needed]);
            }
        }
    }
    None
}

/// Parse a bare TLS ClientHello handshake message (used by TLS and QUIC).
pub fn parse_client_hello_handshake(handshake: &[u8]) -> Option<ClientHelloInfo> {
    if handshake.len() < 4 || handshake[0] != 0x01 {
        return None;
    }
    let body_len = (usize::from(handshake[1]) << 16)
        | (usize::from(handshake[2]) << 8)
        | usize::from(handshake[3]);
    if handshake.len() < body_len + 4 {
        return None;
    }
    let body = &handshake[4..4 + body_len];
    if body.len() < 38 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut pos = 34usize;
    let session_len = usize::from(*body.get(pos)?);
    pos += 1;
    if session_len > 32 || body.len() < pos + session_len {
        return None;
    }
    pos += session_len;
    if body.len() < pos + 2 {
        return None;
    }
    let cipher_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if cipher_len < 2 || cipher_len % 2 != 0 || body.len() < pos + cipher_len {
        return None;
    }
    let mut cipher_suites = Vec::with_capacity(cipher_len / 2);
    for pair in body[pos..pos + cipher_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    pos += cipher_len;
    let compression_len = usize::from(*body.get(pos)?);
    pos += 1;
    if compression_len == 0 || body.len() < pos + compression_len {
        return None;
    }
    pos += compression_len;
    if body.len() < pos + 2 {
        return None;
    }
    let extensions_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if extensions_len != body.len() - pos {
        return None;
    }
    let mut info = ClientHelloInfo {
        legacy_version,
        cipher_suites,
        ..Default::default()
    };
    let mut extension_types = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut groups = Vec::new();
    let mut point_formats = Vec::new();
    while pos < body.len() {
        if body.len() - pos < 4 {
            return None;
        }
        let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + len > body.len() || !seen.insert(kind) {
            return None;
        }
        let ext = &body[pos..pos + len];
        pos += len;
        extension_types.push(kind);
        match kind {
            0x0000 => {
                if let Some(name) = parse_sni(ext) {
                    info.sni = Some(name);
                }
            }
            0x000a => {
                groups = parse_u16_list(ext);
            }
            0x000b => {
                if let Some(first) = ext.first() {
                    point_formats = ext[1..].iter().copied().take(usize::from(*first)).collect();
                }
            }
            0x0010 => {
                info.alpn = parse_alpn(ext)?;
            }
            0x002b => {
                let (&len, versions) = ext.split_first()?;
                if len == 0 || len % 2 != 0 || usize::from(len) != versions.len() {
                    return None;
                }
                info.tls13_only = versions == [3, 4];
            }
            _ => {}
        }
    }
    info.extensions = extension_types;
    info.groups = groups;
    info.point_formats = point_formats;
    info.ja3 = Some(build_ja3(&info));
    Some(info)
}

fn parse_u16_list(ext: &[u8]) -> Vec<u16> {
    if ext.len() < 2 {
        return Vec::new();
    }
    let len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
    let end = (2 + len).min(ext.len());
    ext[2..end]
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

fn parse_sni(ext: &[u8]) -> Option<String> {
    if ext.len() < 5 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
    if list_len < 3 || ext.len() < 2 + list_len {
        return None;
    }
    let name_type = ext[2];
    let name_len = usize::from(u16::from_be_bytes([ext[3], ext[4]]));
    if name_type != 0 || ext.len() < 5 + name_len {
        return None;
    }
    String::from_utf8(ext[5..5 + name_len].to_vec()).ok()
}

fn parse_alpn(ext: &[u8]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    if ext.len() < 4 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
    if list_len != ext.len() - 2 {
        return None;
    }
    let mut pos = 2usize;
    while pos < ext.len() {
        let len = usize::from(ext[pos]);
        pos += 1;
        if len == 0 || pos + len > ext.len() {
            return None;
        }
        // ALPN identifiers are opaque bytes. Keep binary entries in the list
        // so a mixed offer cannot appear to consist solely of ASCII "nw3".
        out.push(String::from_utf8_lossy(&ext[pos..pos + len]).into_owned());
        pos += len;
    }
    Some(out)
}

fn build_ja3(info: &ClientHelloInfo) -> String {
    let ciphers = info
        .cipher_suites
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let extensions = info
        .extensions
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let groups = info
        .groups
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let formats = info
        .point_formats
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let raw = format!(
        "{},{},{},{},{}",
        info.legacy_version, ciphers, extensions, groups, formats
    );
    let digest = Md5::digest(raw.as_bytes());
    let mut out = String::with_capacity(32);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_client_hello() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        let mut extensions = Vec::new();
        let mut sni = Vec::new();
        sni.extend_from_slice(&[0x00, 0x00]);
        let name = b"relay.example";
        let mut sni_data = Vec::new();
        sni_data.extend_from_slice(&(name.len() as u16 + 3).to_be_bytes());
        sni_data.push(0);
        sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(name);
        sni.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        sni.extend_from_slice(&sni_data);
        extensions.extend_from_slice(&sni);
        let mut alpn = Vec::new();
        alpn.extend_from_slice(&[0x00, 0x10]);
        let mut alpn_data = Vec::new();
        let mut list = Vec::new();
        list.push(3);
        list.extend_from_slice(b"nw3");
        alpn_data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        alpn_data.extend_from_slice(&list);
        alpn.extend_from_slice(&(alpn_data.len() as u16).to_be_bytes());
        alpn.extend_from_slice(&alpn_data);
        extensions.extend_from_slice(&alpn);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn extracts_alpn_and_sni_from_client_hello() {
        let record = synthetic_client_hello();
        let info = parse_tls_record_client_hello(&record).unwrap();
        assert_eq!(info.alpn, vec!["nw3"]);
        assert_eq!(info.sni.as_deref(), Some("relay.example"));
        assert!(info.ja3.is_some());
    }
}
