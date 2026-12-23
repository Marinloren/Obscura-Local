//! TLS record and ClientHello parsing, plus the packet-level modifications
//! used by the DPI strategies.
//!
//! The parser is deliberately defensive: every index is bounds-checked and a
//! truncated or non-TLS payload yields `None` instead of panicking.

use crate::dpi::packet::{self, Ipv4, Tcp};

/// TLS content type for a handshake record.
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
/// Handshake message type for ClientHello.
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// TLS extension type for the server_name (SNI) extension.
const EXT_SERVER_NAME: u16 = 0x0000;

/// A parsed TLS record carrying a ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    /// Server Name Indication, when present.
    pub sni: Option<String>,
    /// Offset of the SNI name inside the TCP payload.
    pub sni_offset: Option<usize>,
    /// Length of the SNI name in bytes.
    pub sni_len: Option<usize>,
    /// Offset of the TLS record inside the TCP payload.
    pub record_offset: usize,
    /// Length of the whole TLS record (header included).
    pub record_len: usize,
    /// Offset of the ClientHello body inside the TCP payload.
    pub body_offset: usize,
    /// Length of the ClientHello body.
    pub body_len: usize,
}

/// Parse a TCP payload that is expected to start with a TLS handshake record.
///
/// Returns `None` when the payload is not TLS, is truncated, or does not carry
/// a ClientHello.
pub fn parse_client_hello(payload: &[u8]) -> Option<ClientHello> {
    if payload.len() < 5 {
        return None;
    }
    if payload[0] != CONTENT_TYPE_HANDSHAKE {
        return None;
    }
    // Only TLS 1.0..1.3 record versions are accepted (0x0300..0x0304).
    let version = u16::from_be_bytes([payload[1], payload[2]]);
    if !(0x0300..=0x0304).contains(&version) {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_end = 5 + record_len;
    if payload.len() < record_end {
        return None;
    }

    // Handshake header inside the record.
    let record = &payload[5..record_end];
    if record.len() < 4 || record[0] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | record[3] as usize;
    if record.len() < 4 + hs_len {
        return None;
    }

    let body_offset = 5 + 4;
    let body = &payload[body_offset..body_offset + hs_len];
    let (sni, sni_offset, sni_len) = match parse_server_name(body) {
        Some((name, offset, len)) => (Some(name), Some(offset), Some(len)),
        None => (None, None, None),
    };

    Some(ClientHello {
        sni,
        sni_offset: sni_offset.map(|offset| body_offset + offset),
        sni_len,
        record_offset: 0,
        record_len,
        body_offset,
        body_len: hs_len,
    })
}

/// Extract the SNI from a ClientHello body: the name, its offset inside the
/// body and its length.
fn parse_server_name(body: &[u8]) -> Option<(String, usize, usize)> {
    // version(2) + random(32)
    if body.len() < 34 {
        return None;
    }
    let mut pos = 34;

    // session_id: 1 byte length + data
    if body.len() <= pos {
        return None;
    }
    let session_len = body[pos] as usize;
    pos += 1 + session_len;

    // cipher_suites: 2 byte length + data
    if body.len() < pos + 2 {
        return None;
    }
    let cipher_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cipher_len;

    // compression_methods: 1 byte length + data
    if body.len() <= pos {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;

    // extensions: 2 byte length + data
    if body.len() < pos + 2 {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_total;
    if ext_end > body.len() {
        return None;
    }

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return None;
        }
        if ext_type == EXT_SERVER_NAME {
            let data_start = pos;
            return parse_sni_extension(&body[pos..pos + ext_len]).map(|(name, offset, len)| {
                (name, data_start + offset, len)
            });
        }
        pos += ext_len;
    }
    None
}

/// Parse the server_name extension payload.
fn parse_sni_extension(data: &[u8]) -> Option<(String, usize, usize)> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if list_len + 2 > data.len() {
        return None;
    }
    let mut pos = 2;
    let end = 2 + list_len;
    while pos + 3 <= end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            return None;
        }
        if name_type == 0 {
            return String::from_utf8(data[pos..pos + name_len].to_vec())
                .ok()
                .map(|name| (name, pos, name_len));
        }
        pos += name_len;
    }
    None
}

/// Choose a byte offset inside the TLS record at which the ClientHello can be
/// split into two TCP segments.
///
/// The split point is placed *inside* the SNI host name (around its middle),
/// so that neither segment contains the complete server name. Stateless DPI
/// middleboxes that inspect each TCP segment separately therefore do not see
/// the blocked host; the server reassembles both segments as usual.
pub fn split_position(ch: &ClientHello) -> Option<usize> {
    // The record header is 5 bytes; the handshake header is 4 bytes.
    let min = 5 + 4;
    if ch.record_len <= min {
        return None;
    }
    let limit = ch.record_len.saturating_sub(1);

    if let (Some(offset), Some(len)) = (ch.sni_offset, ch.sni_len) {
        // Split inside the name, at least one byte in and at least one byte
        // before the end so both segments carry a part of the name.
        let inside = offset + (len / 2).max(1);
        if inside > offset && inside < offset + len && inside <= limit {
            return Some(inside);
        }
    }

    // No SNI: split after the random block, as a best-effort fallback.
    let candidate = min + 40;
    Some(candidate.min(limit))
}

/// Split a TCP segment carrying a TLS record into two segments at `position`
/// (a byte offset inside the TCP payload).
///
/// Both segments keep the original sequence/acknowledgement numbers and get
/// fresh checksums. Returns `None` when the packet cannot be split.
pub fn split_segment(packet: &[u8], position: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let ip = packet::parse_ipv4(packet)?;
    let ip_header_len = (ip.ihl as usize) * 4;
    let tcp = packet::parse_tcp(packet, ip_header_len)?;
    let payload_offset = packet::tcp_payload_offset(&ip, &tcp);
    if payload_offset >= packet.len() {
        return None;
    }
    let payload = &packet[payload_offset..];
    if position == 0 || position >= payload.len() {
        return None;
    }

    let first = build_segment(packet, &ip, &tcp, &payload[..position], tcp.seq, true);
    let second = build_segment(
        packet,
        &ip,
        &tcp,
        &payload[position..],
        tcp.seq.wrapping_add(position as u32),
        false,
    );
    Some((first?, second?))
}

/// Build one TCP segment reusing the headers of `original`.
fn build_segment(
    original: &[u8],
    ip: &Ipv4,
    tcp: &Tcp,
    payload: &[u8],
    seq: u32,
    psh: bool,
) -> Option<Vec<u8>> {
    let ip_header_len = (ip.ihl as usize) * 4;
    let tcp_header_len = (tcp.data_offset as usize) * 4;
    let mut out = Vec::with_capacity(ip_header_len + tcp_header_len + payload.len());
    out.extend_from_slice(&original[..ip_header_len]);
    out.extend_from_slice(&original[ip_header_len..ip_header_len + tcp_header_len]);
    out.extend_from_slice(payload);

    // IP total length.
    let total = (ip_header_len + tcp_header_len + payload.len()) as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    out[10] = 0;
    out[11] = 0;

    // TCP sequence number and PSH flag.
    out[ip_header_len + 4..ip_header_len + 8].copy_from_slice(&seq.to_be_bytes());
    let mut flags = tcp.flags as u8;
    if psh {
        flags |= Tcp::PSH as u8;
    } else {
        flags &= !(Tcp::PSH as u8);
    }
    out[ip_header_len + 13] = flags;

    packet::recalc_checksums(&mut out);
    Some(out)
}

/// Return a copy of the packet with a low TTL, used by the fake-packet
/// strategy: the packet is dropped by the first router, which desynchronises
/// the DPI state machine.
pub fn fake_ttl(packet: &[u8], ttl: u8) -> Option<Vec<u8>> {
    packet::parse_ipv4(packet)?;
    let mut out = packet.to_vec();
    out[8] = ttl;
    out[10] = 0;
    out[11] = 0;
    packet::recalc_checksums(&mut out);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a TCP payload carrying a ClientHello for `sni`.
    fn client_hello_payload(sni: Option<&str>) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id length
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // 2 cipher suites
        body.push(1); // compression length
        body.push(0); // null compression
        let mut extensions = Vec::new();
        if let Some(name) = sni {
            let mut sni_list = Vec::new();
            sni_list.push(0u8); // host_name
            sni_list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            sni_list.extend_from_slice(name.as_bytes());
            let mut sni_data = Vec::new();
            sni_data.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
            sni_data.extend_from_slice(&sni_list);
            extensions.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&sni_data);
        }
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![HANDSHAKE_CLIENT_HELLO];
        handshake.extend_from_slice(&[(body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8]);
        handshake.extend_from_slice(&body);

        let mut payload = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x03];
        payload.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        payload.extend_from_slice(&handshake);
        payload
    }

    #[test]
    fn parses_sni() {
        let payload = client_hello_payload(Some("www.youtube.com"));
        let ch = parse_client_hello(&payload).expect("client hello");
        assert_eq!(ch.sni.as_deref(), Some("www.youtube.com"));
        assert_eq!(ch.record_offset, 0);
        assert!(ch.record_len > 0);
        let offset = ch.sni_offset.expect("sni offset");
        assert_eq!(
            &payload[offset..offset + ch.sni_len.unwrap()],
            b"www.youtube.com"
        );
    }

    #[test]
    fn parses_without_sni() {
        let payload = client_hello_payload(None);
        let ch = parse_client_hello(&payload).expect("client hello");
        assert_eq!(ch.sni, None);
        assert_eq!(ch.sni_offset, None);
    }

    /// Real ClientHello captured from a Windows TLS client for www.youtube.com.
    fn real_client_hello() -> Vec<u8> {
        let hex: String = [
            "16030300bb010000b703036b2bca66f968b50d10e96cd41396d87ba59f06a92b",
            "aea9669c4eb26085cd6db600002ac02cc02bc030c02f009f009ec024c023c028",
            "c027c00ac009c014c013009d009c003d003c0035002f000a0100006400000014",
            "001200000f7777772e796f75747562652e636f6d000a00080006001d00170018",
            "000b00020100000d001a00180804080508060401050102010403050302030202",
            "06010603002300000010000b000908687474702f312e3100170000ff01000100",
        ]
        .concat();
        (0..hex.len() / 2)
            .map(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn real_client_hello_splits_inside_sni() {
        let payload = real_client_hello();
        let ch = parse_client_hello(&payload).expect("real client hello");
        assert_eq!(ch.sni.as_deref(), Some("www.youtube.com"));
        assert_eq!(ch.sni_offset, Some(101));

        let position = split_position(&ch).expect("position");
        // The split must land inside the host name so neither segment holds
        // the complete "www.youtube.com".
        assert!(position > 101 && position < 101 + 15, "position {position}");
        assert!(!payload[..position].windows(15).any(|w| w == b"www.youtube.com"));
        assert!(!payload[position..].windows(15).any(|w| w == b"www.youtube.com"));
    }

    #[test]
    fn rejects_non_tls() {
        assert!(parse_client_hello(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn rejects_truncated() {
        let payload = client_hello_payload(Some("example.com"));
        assert!(parse_client_hello(&payload[..payload.len() - 5]).is_none());
    }

    #[test]
    fn split_position_is_within_record() {
        let payload = client_hello_payload(Some("example.com"));
        let ch = parse_client_hello(&payload).expect("client hello");
        let position = split_position(&ch).expect("position");
        assert!(position < ch.record_len);
        assert!(position >= 9);
        let offset = ch.sni_offset.expect("sni offset");
        assert!(position > offset && position < offset + ch.sni_len.unwrap());
    }

    #[test]
    fn splits_tcp_segment() {
        // Build a full IPv4+TCP packet around a ClientHello.
        let tls = client_hello_payload(Some("example.com"));
        let mut packet = vec![0u8; 40 + tls.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + 20 + tls.len()) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[127, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        packet[20..22].copy_from_slice(&52000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..28].copy_from_slice(&1000u32.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = (Tcp::PSH | Tcp::ACK) as u8;
        packet[40..].copy_from_slice(&tls);

        let position = split_position(&parse_client_hello(&tls).expect("ch")).expect("pos");
        let (first, second) = split_segment(&packet, position).expect("split");

        // The two segments must together carry the whole payload.
        let first_payload = &first[40..];
        let second_payload = &second[40..];
        assert_eq!(first_payload.len() + second_payload.len(), tls.len());
        assert_eq!(first_payload, &tls[..position]);
        assert_eq!(second_payload, &tls[position..]);

        // The second segment continues the sequence.
        let ip = packet::parse_ipv4(&second).expect("ip");
        let tcp = packet::parse_tcp(&second, (ip.ihl as usize) * 4).expect("tcp");
        assert_eq!(tcp.seq, 1000 + position as u32);

        // Only the first segment keeps PSH; the ACK flag is preserved in both.
        let first_tcp = packet::parse_tcp(&first, 20).expect("tcp");
        assert_eq!(first_tcp.flags, Tcp::PSH | Tcp::ACK);
        assert_eq!(tcp.flags, Tcp::ACK);
        // The flags byte must not spill over into the window field.
        assert_eq!(first_tcp.window, 0);

        // Neither segment carries the complete host name.
        let name = b"example.com";
        assert!(!first_payload.windows(name.len()).any(|w| w == name));
        assert!(!second_payload.windows(name.len()).any(|w| w == name));
    }

    #[test]
    fn fake_ttl_lowers_ttl() {
        let tls = client_hello_payload(Some("example.com"));
        let mut packet = vec![0u8; 40 + tls.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + 20 + tls.len()) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[40..].copy_from_slice(&tls);

        let fake = fake_ttl(&packet, 1).expect("fake");
        assert_eq!(fake[8], 1);
        // A valid IPv4 header checksum folded into the header yields zero.
        assert_eq!(packet::checksum(&fake[..20]), 0);
    }
}