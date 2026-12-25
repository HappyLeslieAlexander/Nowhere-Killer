// Copyright (C) 2026
// SPDX-License-Identifier: GPL-3.0-only

//! QUIC Initial packet inspection. The fixed Initial salt lets a passive
//! observer decrypt the ClientHello and read its ALPN list.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::tls::{parse_client_hello_handshake, ClientHelloInfo};

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
const V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Debug)]
struct InitialHeader<'a> {
    first: u8,
    version: u32,
    dcid: &'a [u8],
    pn_offset: usize,
    packet_end: usize,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    if *pos + len > buf.len() {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &buf[*pos + 1..*pos + len] {
        value = (value << 8) | u64::from(*byte);
    }
    *pos += len;
    Some(value)
}

fn parse_initial_header(packet: &[u8]) -> Option<InitialHeader<'_>> {
    if packet.len() < 7 || packet[0] & 0x80 == 0 || packet[0] & 0x40 == 0 {
        return None;
    }
    if packet[0] & 0x30 != 0 {
        return None; // not an Initial packet
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if !matches!(version, QUIC_V1 | QUIC_V2) {
        return None;
    }
    let mut pos = 5usize;
    let dcid_len = usize::from(*packet.get(pos)?);
    pos += 1;
    if dcid_len > 20 || packet.len() < pos + dcid_len {
        return None;
    }
    let dcid = &packet[pos..pos + dcid_len];
    pos += dcid_len;
    let scid_len = usize::from(*packet.get(pos)?);
    pos += 1;
    if scid_len > 20 || packet.len() < pos + scid_len {
        return None;
    }
    pos += scid_len;
    let token_len = read_varint(packet, &mut pos)?;
    let token_len = usize::try_from(token_len).ok()?;
    if packet.len() < pos + token_len {
        return None;
    }
    pos += token_len;
    let packet_len = read_varint(packet, &mut pos)?;
    let packet_len = usize::try_from(packet_len).ok()?;
    let packet_end = pos.checked_add(packet_len)?;
    if packet_end > packet.len() || packet_len < 20 {
        return None;
    }
    Some(InitialHeader {
        first: packet[0],
        version,
        dcid,
        pn_offset: pos,
        packet_end,
    })
}

/// Structural check used to distinguish native QUIC from a Morph-encrypted
/// opaque datagram.
pub fn looks_like_quic_initial(packet: &[u8]) -> bool {
    parse_initial_header(packet).is_some()
}

/// Try to decrypt a client Initial packet and parse its ClientHello.
pub fn inspect_initial(packet: &[u8]) -> Option<ClientHelloInfo> {
    let header_info = parse_initial_header(packet)?;
    if header_info.pn_offset + 4 + 16 > header_info.packet_end {
        return None;
    }
    let (salt, labels): (&[u8], (&str, &str, &str)) = match header_info.version {
        QUIC_V1 => (&V1_SALT, ("quic key", "quic iv", "quic hp")),
        QUIC_V2 => (&V2_SALT, ("quicv2 key", "quicv2 iv", "quicv2 hp")),
        _ => return None,
    };
    let (initial_prk, _) = Hkdf::<Sha256>::extract(Some(salt), header_info.dcid);
    let client_secret = expand_label(&initial_prk, b"client in", 32)?;
    let key = expand_label(&client_secret, labels.0.as_bytes(), 16)?;
    let iv = expand_label(&client_secret, labels.1.as_bytes(), 12)?;
    let hp_key = expand_label(&client_secret, labels.2.as_bytes(), 16)?;

    let pn_offset = header_info.pn_offset;
    let sample_offset = pn_offset + 4;
    if sample_offset + 16 > header_info.packet_end {
        return None;
    }
    let hp_cipher = Aes128::new_from_slice(&hp_key[..16]).ok()?;
    let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(
        &packet[sample_offset..sample_offset + 16],
    );
    hp_cipher.encrypt_block(&mut block);
    let mask = &block[..5];

    let first_unmasked = header_info.first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first_unmasked & 0x03) + 1;
    if pn_offset + pn_len > header_info.packet_end {
        return None;
    }
    let mut pn_bytes = [0u8; 4];
    pn_bytes[..pn_len].copy_from_slice(&packet[pn_offset..pn_offset + pn_len]);
    for index in 0..pn_len {
        pn_bytes[index] ^= mask[index + 1];
    }
    let mut truncated = 0u64;
    for byte in &pn_bytes[..pn_len] {
        truncated = (truncated << 8) | u64::from(*byte);
    }
    let pn = reconstruct_pn(truncated, pn_len, 0);

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&iv[..12]);
    for index in 0..8 {
        nonce_bytes[4 + index] ^= ((pn >> (56 - index * 8)) & 0xff) as u8;
    }

    let mut aad = packet[..pn_offset].to_vec();
    aad[0] = first_unmasked;
    aad.extend_from_slice(&pn_bytes[..pn_len]);
    let ciphertext_end = header_info.packet_end;
    let ciphertext = &packet[pn_offset + pn_len..ciphertext_end];
    let cipher = Aes128Gcm::new_from_slice(&key[..16]).ok()?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .ok()?;

    let crypto = extract_crypto_frames(&plaintext)?;
    parse_client_hello_handshake(&crypto)
}

fn expand_label(prk: &[u8], label: &[u8], len: usize) -> Option<[u8; 32]> {
    if len > 32 {
        return None;
    }
    let hkdf = Hkdf::<Sha256>::from_prk(prk).ok()?;
    let full_label_len = 6usize + label.len();
    if full_label_len > 255 {
        return None;
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut out = [0u8; 32];
    hkdf.expand(&info, &mut out[..len]).ok()?;
    Some(out)
}

fn reconstruct_pn(truncated: u64, pn_len: usize, largest_pn: u64) -> u64 {
    let expected = largest_pn.wrapping_add(1);
    let pn_win = 1u64 << (pn_len * 8);
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let mut pn = (expected & !pn_mask) | truncated;
    if pn + pn_hwin <= expected && pn < (1u64 << 62) - pn_win {
        pn += pn_win;
    } else if pn > expected + pn_hwin && pn >= pn_win {
        pn -= pn_win;
    }
    pn
}

fn skip_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    read_varint(buf, pos)
}

fn extract_crypto_frames(plaintext: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut chunks: Vec<(usize, Vec<u8>)> = Vec::new();
    while pos < plaintext.len() {
        let frame_type = plaintext[pos];
        pos += 1;
        match frame_type {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                skip_varint(plaintext, &mut pos)?;
                skip_varint(plaintext, &mut pos)?;
                let range_count = skip_varint(plaintext, &mut pos)?;
                skip_varint(plaintext, &mut pos)?;
                for _ in 0..range_count {
                    skip_varint(plaintext, &mut pos)?;
                    skip_varint(plaintext, &mut pos)?;
                }
                if frame_type == 0x03 {
                    skip_varint(plaintext, &mut pos)?;
                    skip_varint(plaintext, &mut pos)?;
                    skip_varint(plaintext, &mut pos)?;
                }
            }
            0x06 => {
                let offset = usize::try_from(read_varint(plaintext, &mut pos)?).ok()?;
                let length = usize::try_from(read_varint(plaintext, &mut pos)?).ok()?;
                if offset > 16_384 || length > 16_384 || pos + length > plaintext.len() {
                    return None;
                }
                chunks.push((offset, plaintext[pos..pos + length].to_vec()));
                pos += length;
            }
            0x1c | 0x1d => {
                skip_varint(plaintext, &mut pos)?;
                if frame_type == 0x1c {
                    skip_varint(plaintext, &mut pos)?;
                }
                let reason_len = usize::try_from(read_varint(plaintext, &mut pos)?).ok()?;
                if pos + reason_len > plaintext.len() {
                    return None;
                }
                break;
            }
            _ => break,
        }
    }
    if chunks.is_empty() {
        return None;
    }
    chunks.sort_by_key(|(offset, _)| *offset);
    let mut stream = Vec::new();
    for (offset, data) in chunks {
        if offset > stream.len() {
            return None;
        }
        let skip = stream.len().saturating_sub(offset).min(data.len());
        if skip < data.len() {
            stream.extend_from_slice(&data[skip..]);
        }
    }
    Some(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_label_is_well_formed() {
        let prk = [7u8; 32];
        let value = expand_label(&prk, b"client in", 32).unwrap();
        assert_ne!(value, [0u8; 32]);
    }

    #[test]
    fn rejects_short_packets() {
        assert!(inspect_initial(&[]).is_none());
        assert!(inspect_initial(&[0xc0; 10]).is_none());
        assert!(!looks_like_quic_initial(&[0x6d; 64]));
    }

    #[test]
    fn pn_reconstruction_handles_truncation() {
        assert_eq!(reconstruct_pn(0, 1, 0), 0);
        assert_eq!(reconstruct_pn(1, 1, 0), 1);
        assert_eq!(reconstruct_pn(0, 1, 0xff), 0x100);
        assert_eq!(reconstruct_pn(0x0100, 2, 0x100), 0x100);
    }
}
