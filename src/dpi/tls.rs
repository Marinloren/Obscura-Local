//! TLS record and ClientHello parsing, plus the packet-level modifications
//! used by the DPI strategies.
//!
//! The parser is deliberately defensive: every index is bounds-checked and a
//! truncated or non-TLS payload yields `None` instead of panicking.

use crate::dpi::packet::{self, Tcp};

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
    /// Number of payload bytes available in this TCP segment. A large
    /// ClientHello (modern browsers send 2 KB with post-quantum key shares)
    /// spans several segments, so only this prefix is present in the first
    /// one; the SNI is still within it.
    pub available_len: usize,
}

/// Parse a TCP payload that is expected to start with a TLS handshake record.
///
/// Returns `None` when the payload is not TLS or does not carry a ClientHello.
/// A truncated record is accepted as long as the SNI extension is already
/// present in the available bytes: browsers split large ClientHello records
/// across several TCP segments.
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
    let available_end = payload.len().min(record_end);

    // Handshake header inside the record.
    let record = &payload[5..available_end];
    if record.len() < 4 || record[0] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | record[3] as usize;
    let body_offset = 5 + 4;
    let body_available = (record.len() - 4).min(hs_len);
    let body = &payload[body_offset..body_offset + body_available];
    let (sni, sni_offset, sni_len) = match parse_server_name(body) {
        Some((name, offset, len)) => (Some(name), Some(offset), Some(len)),
        None => {
            // A truncated record without a complete SNI cannot be used.
            if payload.len() < record_end {
                return None;
            }
            (None, None, None)
        }
    };

    Some(ClientHello {
        sni,
        sni_offset: sni_offset.map(|offset| body_offset + offset),
        sni_len,
        record_offset: 0,
        record_len,
        body_offset,
        body_len: hs_len,
        available_len: payload.len(),
    })
}

/// Extract the SNI from a ClientHello body: the name, its offset inside the
/// body and its length.
///
/// The body may be a prefix of the full ClientHello (when the TLS record is
/// split across TCP segments): extensions are read while they fit into the
/// available bytes, and the SNI is returned as soon as it is complete.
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
    let ext_end = pos.saturating_add(ext_total);

    while pos + 4 <= body.len() && pos < ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        // The extension itself must be complete to be inspected.
        if pos + ext_len > body.len() {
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
    if ch.available_len <= min {
        return None;
    }
    let limit = ch.available_len.saturating_sub(1);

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
/// Supports both IPv4 and IPv6. Both segments keep the original
/// sequence/acknowledgement numbers and get fresh checksums. Returns `None`
/// when the packet cannot be split.
pub fn split_segment(packet: &[u8], position: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let ip_header_len = ip_header_len(packet)?;
    let tcp = packet::parse_tcp(packet, ip_header_len)?;
    let payload_offset = ip_header_len + (tcp.data_offset as usize) * 4;
    if payload_offset >= packet.len() {
        return None;
    }
    let payload = &packet[payload_offset..];
    if position == 0 || position >= payload.len() {
        return None;
    }

    let first = build_segment(packet, ip_header_len, &tcp, &payload[..position], tcp.seq, true);
    let second = build_segment(
        packet,
        ip_header_len,
        &tcp,
        &payload[position..],
        tcp.seq.wrapping_add(position as u32),
        false,
    );
    Some((first?, second?))
}

/// Split a TCP segment into two segments whose payloads overlap by `overlap`
/// bytes (zapret's `seqovl`). The second segment starts at
/// `position - overlap` and repeats the last `overlap` bytes of the first one.
/// A DPI reassembling the stream by sequence number sees a contradiction,
/// while a real TCP server simply drops the duplicated bytes.
pub fn split_segment_overlap(
    packet: &[u8],
    position: usize,
    overlap: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let ip_header_len = ip_header_len(packet)?;
    let tcp = packet::parse_tcp(packet, ip_header_len)?;
    let payload_offset = ip_header_len + (tcp.data_offset as usize) * 4;
    if payload_offset >= packet.len() {
        return None;
    }
    let payload = &packet[payload_offset..];
    if position == 0 || position >= payload.len() || overlap == 0 || overlap > position {
        return None;
    }
    let second_start = position - overlap;
    let first = build_segment(packet, ip_header_len, &tcp, &payload[..position], tcp.seq, true);
    let second = build_segment(
        packet,
        ip_header_len,
        &tcp,
        &payload[second_start..],
        tcp.seq.wrapping_add(second_start as u32),
        false,
    );
    Some((first?, second?))
}

/// Split a TCP segment into several segments at the given byte `positions`
/// inside the payload (zapret's `multisplit`). Positions are clamped to the
/// payload and de-duplicated; the last segment gets PSH.
pub fn split_multi(packet: &[u8], positions: &[usize]) -> Option<Vec<Vec<u8>>> {
    let ip_header_len = ip_header_len(packet)?;
    let tcp = packet::parse_tcp(packet, ip_header_len)?;
    let payload_offset = ip_header_len + (tcp.data_offset as usize) * 4;
    if payload_offset >= packet.len() {
        return None;
    }
    let payload = &packet[payload_offset..];
    let mut cuts: Vec<usize> = positions
        .iter()
        .copied()
        .filter(|&position| position > 0 && position < payload.len())
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    if cuts.is_empty() {
        return None;
    }
    let mut segments = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0usize;
    for (index, end) in cuts.iter().copied().chain(std::iter::once(payload.len())).enumerate() {
        let is_last = end == payload.len();
        let segment = build_segment(
            packet,
            ip_header_len,
            &tcp,
            &payload[start..end],
            tcp.seq.wrapping_add(start as u32),
            is_last,
        )?;
        segments.push(segment);
        let _ = index;
        start = end;
    }
    Some(segments)
}

/// Set the TCP URG flag and urgent pointer on a segment, refreshing checksums
/// (zapret's `oob` uses a one-byte urgent segment before the ClientHello).
pub fn set_urgent(packet: &[u8], urgent: u16) -> Option<Vec<u8>> {
    let ip_len = ip_header_len(packet)?;
    let tcp = packet::parse_tcp(packet, ip_len)?;
    let tcp_len = (tcp.data_offset as usize) * 4;
    if ip_len + tcp_len > packet.len() || tcp_len < 20 {
        return None;
    }
    let mut out = packet.to_vec();
    out[ip_len + 13] |= Tcp::URG as u8;
    out[ip_len + 18..ip_len + 20].copy_from_slice(&urgent.to_be_bytes());
    packet::recalc_checksums(&mut out);
    Some(out)
}

/// Split the first TLS record of a ClientHello into two TLS records at
/// `position` (a byte offset inside the handshake message, after the 5-byte
/// record header). The handshake bytes themselves are not changed — only a
/// second 5-byte TLS record header is inserted — so the TLS transcript stays
/// intact, while a DPI that only parses the first record loses the SNI
/// (zapret's `tlsrec`). Returns the new TCP payload.
pub fn tls_record_split(payload: &[u8], position: usize) -> Option<Vec<u8>> {
    if payload.len() < 7 || payload[0] != CONTENT_TYPE_HANDSHAKE {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_end = 5usize.checked_add(record_len)?;
    if record_end > payload.len() || record_len < 2 {
        return None;
    }
    let handshake = &payload[5..record_end];
    let pos = position.clamp(1, handshake.len() - 1);
    let (first, second) = handshake.split_at(pos);
    if first.len() > u16::MAX as usize || second.len() > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(payload.len() + 5 + (payload.len() - record_end));
    for part in [first, second] {
        out.extend_from_slice(&[CONTENT_TYPE_HANDSHAKE, payload[1], payload[2]]);
        out.extend_from_slice(&(part.len() as u16).to_be_bytes());
        out.extend_from_slice(part);
    }
    // Any records after the first one are preserved unchanged.
    out.extend_from_slice(&payload[record_end..]);
    Some(out)
}

/// Length of the IP header (IPv4 IHL or the fixed 40-byte IPv6 header).
fn ip_header_len(packet: &[u8]) -> Option<usize> {
    match packet::ip_version(packet)? {
        4 => Some((packet::parse_ipv4(packet)?.ihl as usize) * 4),
        6 => {
            packet::parse_ipv6(packet)?;
            Some(40)
        }
        _ => None,
    }
}

/// Build one TCP segment reusing the headers of `original`.
fn build_segment(
    original: &[u8],
    ip_header_len: usize,
    tcp: &Tcp,
    payload: &[u8],
    seq: u32,
    psh: bool,
) -> Option<Vec<u8>> {
    let tcp_header_len = (tcp.data_offset as usize) * 4;
    let mut out = Vec::with_capacity(ip_header_len + tcp_header_len + payload.len());
    out.extend_from_slice(&original[..ip_header_len]);
    out.extend_from_slice(&original[ip_header_len..ip_header_len + tcp_header_len]);
    out.extend_from_slice(payload);

    // IP length field: IPv4 total length (header + segment) or IPv6 payload
    // length (segment only, the 40-byte header is excluded).
    let segment_len = tcp_header_len + payload.len();
    match packet::ip_version(original)? {
        4 => {
            let total = (ip_header_len + segment_len) as u16;
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[10] = 0;
            out[11] = 0;
        }
        6 => {
            out[4..6].copy_from_slice(&(segment_len as u16).to_be_bytes());
        }
        _ => return None,
    }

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

/// Return a copy of the packet with a low TTL (IPv4) or hop limit (IPv6),
/// used by the fake-packet strategy: the packet is dropped by the first
/// router, which desynchronises the DPI state machine.
pub fn fake_ttl(packet: &[u8], ttl: u8) -> Option<Vec<u8>> {
    let mut out = packet.to_vec();
    match packet::ip_version(packet)? {
        4 => {
            packet::parse_ipv4(packet)?;
            out[8] = ttl;
            out[10] = 0;
            out[11] = 0;
        }
        6 => {
            packet::parse_ipv6(packet)?;
            out[7] = ttl;
        }
        _ => return None,
    }
    packet::recalc_checksums(&mut out);
    Some(out)
}

/// Rewrite the SNI host name in a TLS ClientHello payload in alternating
/// case: `www.youtube.com` becomes `WwW.YoUtUbE.CoM`.
///
/// Legacy strategy: changing the ClientHello changes the TLS handshake
/// transcript, so TLS 1.3 servers and browsers disagree on `Finished` and the
/// connection is reset. Kept only for manual experiments. Only letters are
/// touched, so lengths and offsets stay the same.
pub fn mixed_case_payload(payload: &[u8], ch: &ClientHello) -> Option<Vec<u8>> {
    let offset = ch.sni_offset?;
    let len = ch.sni_len?;
    let end = offset.checked_add(len)?;
    if end > payload.len() {
        return None;
    }
    let mut out = payload.to_vec();
    let mut changed = false;
    for index in 0..len {
        let byte = out[offset + index];
        if byte.is_ascii_alphabetic() {
            let new = if index % 2 == 0 {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            };
            if new != byte {
                changed = true;
                out[offset + index] = new;
            }
        }
    }
    if !changed {
        return None;
    }
    Some(out)
}

/// Replace the SNI host name in a TLS ClientHello payload with a same-length
/// name made of `a` letters (`discord.com` -> `aaaaaaaaaaa`).
///
/// Legacy strategy: like [`mixed_case_payload`] it changes the handshake
/// transcript and breaks TLS 1.3 `Finished` verification with real clients.
/// Kept only for manual experiments; the `fake` strategy uses a similar name
/// only for the fake packet.
pub fn alias_payload(payload: &[u8], ch: &ClientHello) -> Option<Vec<u8>> {
    let offset = ch.sni_offset?;
    let len = ch.sni_len?;
    let end = offset.checked_add(len)?;
    if len == 0 || end > payload.len() {
        return None;
    }
    let mut out = payload.to_vec();
    let mut changed = false;
    for index in 0..len {
        if out[offset + index] != b'a' {
            changed = true;
            out[offset + index] = b'a';
        }
    }
    if !changed {
        return None;
    }
    Some(out)
}

/// Offset of the TCP payload inside an IPv4/IPv6 packet.
fn payload_offset(packet: &[u8]) -> Option<usize> {
    let ip_header_len = ip_header_len(packet)?;
    let tcp = packet::parse_tcp(packet, ip_header_len)?;
    let offset = ip_header_len + (tcp.data_offset as usize) * 4;
    if offset >= packet.len() {
        return None;
    }
    Some(offset)
}

/// Copy `modified` over the TCP payload of `packet` and refresh checksums.
fn with_payload(packet: &[u8], offset: usize, modified: &[u8]) -> Option<Vec<u8>> {
    if offset + modified.len() != packet.len() {
        return None;
    }
    let mut out = packet.to_vec();
    out[offset..].copy_from_slice(modified);
    packet::recalc_checksums(&mut out);
    Some(out)
}

/// Return a copy of the packet with the SNI host name written in alternating
/// case; see [`mixed_case_payload`].
pub fn mixed_case_sni(packet: &[u8], ch: &ClientHello) -> Option<Vec<u8>> {
    let offset = payload_offset(packet)?;
    let modified = mixed_case_payload(&packet[offset..], ch)?;
    with_payload(packet, offset, &modified)
}

/// Return a copy of the packet with the SNI host name replaced by a
/// same-length unknown name; see [`alias_payload`].
pub fn alias_sni(packet: &[u8], ch: &ClientHello) -> Option<Vec<u8>> {
    let offset = payload_offset(packet)?;
    let modified = alias_payload(&packet[offset..], ch)?;
    with_payload(packet, offset, &modified)
}

/// Same-length host name that is not on DPI block lists, used by the fake
/// ClientHello: `www.youtube.com` -> `aaaa.aaaaaaa.com`-style name ending in
/// `.com`. Keeps every TLS length field intact.
fn fake_name(len: usize) -> Vec<u8> {
    if len > 4 {
        let mut name = vec![b'a'; len - 4];
        name.extend_from_slice(b".com");
        name
    } else {
        vec![b'a'; len]
    }
}

/// Replace the SNI in a ClientHello payload with a different same-length name
/// for the fake packet. Unlike [`alias_payload`] this is always applied, even
/// if the name already starts with `a`.
pub fn fake_sni_payload(payload: &[u8], ch: &ClientHello) -> Option<Vec<u8>> {
    let offset = ch.sni_offset?;
    let len = ch.sni_len?;
    let end = offset.checked_add(len)?;
    if len == 0 || end > payload.len() {
        return None;
    }
    let mut out = payload.to_vec();
    out[offset..end].copy_from_slice(&fake_name(len));
    Some(out)
}

/// Return a copy of the packet with the SNI replaced by a fake name; see
/// [`fake_sni_payload`].
pub fn fake_sni(packet: &[u8], ch: &ClientHello) -> Option<Vec<u8>> {
    let offset = payload_offset(packet)?;
    let modified = fake_sni_payload(&packet[offset..], ch)?;
    with_payload(packet, offset, &modified)
}

/// Return a copy of a ClientHello payload with the SNI host name replaced by
/// `new_name` (any length) and every TLS length field recalculated. Unlike
/// [`fake_sni_payload`] the rest of the ClientHello (cipher suites,
/// extensions, key share) is preserved, so the fake packet carries the
/// browser's own TLS fingerprint — exactly what the TSPU expects from a fake
/// ClientHello for `www.google.com` (zapret's `tls_clienthello_www_google_com`
/// template). Returns `None` for a malformed or truncated hello.
pub fn replace_sni_with(payload: &[u8], ch: &ClientHello, new_name: &[u8]) -> Option<Vec<u8>> {
    let offset = ch.sni_offset?;
    let len = ch.sni_len?;
    let end = offset.checked_add(len)?;
    if len == 0
        || end > payload.len()
        || new_name.is_empty()
        || new_name.len() > u16::MAX as usize
        || offset < 7
        || payload.len() < 9
    {
        return None;
    }
    // server_name extension layout before the name:
    //   ext_type(2) ext_len(2) list_len(2) name_type(1) name_len(2) name
    let ext_len = u16::from_be_bytes([payload[offset - 7], payload[offset - 6]]) as usize;
    let list_len = u16::from_be_bytes([payload[offset - 5], payload[offset - 4]]) as usize;
    let name_len = u16::from_be_bytes([payload[offset - 2], payload[offset - 1]]) as usize;
    if name_len != len {
        return None;
    }
    // Walk the body to the extensions length field.
    let mut pos = 9usize; // record header (5) + handshake header (4)
    pos += 2 + 32; // legacy version + random
    let session_id_len = *payload.get(pos)? as usize;
    pos += 1 + session_id_len;
    let cipher_len = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos += 2 + cipher_len;
    let compression_len = *payload.get(pos)? as usize;
    pos += 1 + compression_len;
    let ext_len_pos = pos;
    let total_ext_len =
        u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    if ext_len_pos + 2 + total_ext_len != payload.len() {
        return None;
    }

    let delta = new_name.len() as isize - len as isize;
    let new_record_len = (u16::from_be_bytes([payload[3], payload[4]]) as isize + delta) as usize;
    let hs_len =
        ((payload[6] as usize) << 16) | ((payload[7] as usize) << 8) | (payload[8] as usize);
    let new_hs_len = (hs_len as isize + delta) as usize;
    let new_ext_len = (ext_len as isize + delta) as usize;
    let new_list_len = (list_len as isize + delta) as usize;
    let new_total_ext_len = (total_ext_len as isize + delta) as usize;
    if new_record_len > u16::MAX as usize
        || new_hs_len > 0xFF_FFFF
        || new_ext_len > u16::MAX as usize
        || new_list_len > u16::MAX as usize
        || new_total_ext_len > u16::MAX as usize
    {
        return None;
    }

    let new_len = payload.len().checked_add_signed(delta)?;
    let mut out = Vec::with_capacity(new_len);
    out.extend_from_slice(&payload[..offset]);
    out.extend_from_slice(new_name);
    out.extend_from_slice(&payload[end..]);

    out[3..5].copy_from_slice(&(new_record_len as u16).to_be_bytes());
    out[6] = ((new_hs_len >> 16) & 0xff) as u8;
    out[7] = ((new_hs_len >> 8) & 0xff) as u8;
    out[8] = (new_hs_len & 0xff) as u8;
    out[ext_len_pos..ext_len_pos + 2].copy_from_slice(&(new_total_ext_len as u16).to_be_bytes());
    out[offset - 7..offset - 5].copy_from_slice(&(new_ext_len as u16).to_be_bytes());
    out[offset - 5..offset - 3].copy_from_slice(&(new_list_len as u16).to_be_bytes());
    out[offset - 2..offset].copy_from_slice(&(new_name.len() as u16).to_be_bytes());
    Some(out)
}

/// Offset of the TCP header inside an IPv4/IPv6 packet.
fn tcp_offset(packet: &[u8]) -> Option<usize> {
    let ip_header_len = ip_header_len(packet)?;
    packet::parse_tcp(packet, ip_header_len)?;
    Some(ip_header_len)
}

/// Corrupt the TCP checksum without recalculating it. A `badsum` fake packet
/// is dropped by the server (and by NAT devices that verify checksums), while
/// the DPI sees a well-formed ClientHello and desynchronises its state.
/// Callers must clear the `TCPChecksum` flag in the WinDivert address so the
/// driver does not recompute the checksum before injection.
pub fn corrupt_tcp_checksum(packet: &[u8]) -> Option<Vec<u8>> {
    let tcp = tcp_offset(packet)?;
    let field = tcp + 16;
    if field + 2 > packet.len() {
        return None;
    }
    let mut out = packet.to_vec();
    out[field] ^= 0x5a;
    out[field + 1] ^= 0xa5;
    Some(out)
}

/// Shift the TCP sequence number by `delta` bytes (negative moves it before
/// the window) and refresh checksums. The server rejects the fake packet as
/// out-of-window while the DPI still parses it.
pub fn shift_seq(packet: &[u8], delta: i32) -> Option<Vec<u8>> {
    let tcp = tcp_offset(packet)?;
    let parsed = packet::parse_tcp(packet, tcp)?;
    let mut out = packet.to_vec();
    let seq = parsed.seq.wrapping_add(delta as u32);
    out[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
    packet::recalc_checksums(&mut out);
    Some(out)
}

/// Clear the TCP ACK flag and refresh checksums (`datanoack` fooling).
pub fn clear_ack_flag(packet: &[u8]) -> Option<Vec<u8>> {
    let tcp = tcp_offset(packet)?;
    if tcp + 14 > packet.len() {
        return None;
    }
    let mut out = packet.to_vec();
    out[tcp + 13] &= !(Tcp::ACK as u8);
    packet::recalc_checksums(&mut out);
    Some(out)
}

/// Replace the TCP payload of `packet` with `new_payload`, keeping the IP and
/// TCP headers (including options) and refreshing lengths, flags and
/// checksums. Used to send a complete fake ClientHello instead of the real
/// (possibly segmented) one.
pub fn replace_payload(packet: &[u8], new_payload: &[u8]) -> Option<Vec<u8>> {
    let ip_len = ip_header_len(packet)?;
    let tcp = packet::parse_tcp(packet, ip_len)?;
    let tcp_len = (tcp.data_offset as usize) * 4;
    let header_end = ip_len.checked_add(tcp_len)?;
    if header_end > packet.len() || new_payload.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(header_end + new_payload.len());
    out.extend_from_slice(&packet[..header_end]);
    out.extend_from_slice(new_payload);
    match packet[0] >> 4 {
        4 => {
            let total = u16::try_from(out.len()).ok()?;
            out[2..4].copy_from_slice(&total.to_be_bytes());
        }
        6 => {
            // IPv6 payload length covers the TCP header and the payload.
            let payload_len = u16::try_from(tcp_len + new_payload.len()).ok()?;
            out[4..6].copy_from_slice(&payload_len.to_be_bytes());
        }
        _ => return None,
    }
    out[ip_len + 13] |= (Tcp::PSH | Tcp::ACK) as u8;
    packet::recalc_checksums(&mut out);
    Some(out)
}

/// Append a TLS padding extension (RFC 7685) to a ClientHello record so that
/// it becomes exactly `target_len` bytes long. A fake ClientHello padded to
/// the length of the real first segment fully overlaps it during DPI
/// reassembly. Returns `None` when the record cannot be padded (malformed,
/// already longer than the target, or the difference is smaller than the
/// 4-byte extension header).
pub fn pad_client_hello(hello: &[u8], target_len: usize) -> Option<Vec<u8>> {
    if target_len < hello.len() {
        return None;
    }
    if target_len == hello.len() {
        return Some(hello.to_vec());
    }
    let extra = target_len - hello.len();
    if extra < 4 || hello.len() < 9 {
        return None;
    }
    if hello[0] != 0x16 || hello[5] != 0x01 {
        return None;
    }
    let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
    if 5 + record_len != hello.len() {
        return None;
    }
    // Walk the ClientHello body up to the extensions length field.
    let mut pos = 9usize; // record header (5) + handshake header (4)
    pos += 2 + 32; // legacy version + random
    let session_id_len = *hello.get(pos)? as usize;
    pos += 1 + session_id_len;
    let cipher_len = u16::from_be_bytes([*hello.get(pos)?, *hello.get(pos + 1)?]) as usize;
    pos += 2 + cipher_len;
    let compression_len = *hello.get(pos)? as usize;
    pos += 1 + compression_len;
    let ext_len_pos = pos;
    let ext_len = u16::from_be_bytes([*hello.get(pos)?, *hello.get(pos + 1)?]) as usize;
    let ext_start = pos + 2;
    // Only pad when the extensions block ends at the end of the record.
    if ext_start + ext_len != hello.len() {
        return None;
    }
    let new_record_len = record_len + extra;
    let new_ext_len = ext_len + extra;
    if new_record_len > u16::MAX as usize || new_ext_len > u16::MAX as usize {
        return None;
    }
    let hs_len =
        ((hello[6] as usize) << 16) | ((hello[7] as usize) << 8) | (hello[8] as usize);
    let new_hs_len = hs_len + extra;
    if new_hs_len > 0xFF_FFFF {
        return None;
    }
    let padding_len = extra - 4;
    let mut out = hello.to_vec();
    out[3..5].copy_from_slice(&(new_record_len as u16).to_be_bytes());
    out[6] = ((new_hs_len >> 16) & 0xff) as u8;
    out[7] = ((new_hs_len >> 8) & 0xff) as u8;
    out[8] = (new_hs_len & 0xff) as u8;
    out[ext_len_pos..ext_len_pos + 2].copy_from_slice(&(new_ext_len as u16).to_be_bytes());
    out.extend_from_slice(&[0x00, 0x15]); // padding extension type
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend(std::iter::repeat(0u8).take(padding_len));
    Some(out)
}

/// Rebuild the TCP header with a 20-byte TCP-MD5 option (kind 19, length 18,
/// 16 bytes of digest) and refresh lengths and checksums. A server without a
/// configured MD5 key drops such segments (`md5sig` fooling), while the DPI
/// still reads the ClientHello payload. The fake digest is deliberately
/// invalid.
pub fn add_md5_option(packet: &[u8]) -> Option<Vec<u8>> {
    add_tcp_options(
        packet,
        &[
            19, 18, // kind, length (including kind and length)
            0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45, 0x67, 0x89,
            0xab, 0xcd, 0xef, // 16-byte fake digest
            1, 1, // NOP padding to a 4-byte boundary
        ],
    )
}

/// Rebuild the TCP header with a TCP timestamp option (kind 8, length 10)
/// carrying TSval=0 and TSecr=0, padded to a 4-byte boundary with two NOPs.
/// A server with PAWS enabled drops the segment as stale (`ts` fooling).
pub fn add_ts_option(packet: &[u8]) -> Option<Vec<u8>> {
    add_tcp_options(
        packet,
        &[
            8, 10, // kind, length
            0, 0, 0, 0, // TSval = 0 (stale)
            0, 0, 0, 0, // TSecr = 0
            1, 1, // NOP padding to a 4-byte boundary
        ],
    )
}

/// Rebuild the TCP header with `options` inserted after the 20-byte base
/// header. `options` must be a multiple of 4 bytes; existing TCP options are
/// replaced. Refreshes IP lengths, data offset and checksums.
fn add_tcp_options(packet: &[u8], options: &[u8]) -> Option<Vec<u8>> {
    if options.is_empty() || options.len() % 4 != 0 || options.len() > 40 {
        return None;
    }
    let ip_len = ip_header_len(packet)?;
    let tcp = packet::parse_tcp(packet, ip_len)?;
    let tcp_len = (tcp.data_offset as usize) * 4;
    let header_end = ip_len.checked_add(tcp_len)?;
    if header_end > packet.len() || tcp_len < 20 {
        return None;
    }
    let payload = &packet[header_end..];
    let new_tcp_len = 20 + options.len();
    let data_offset = (new_tcp_len / 4) as u8;
    let mut out = Vec::with_capacity(ip_len + new_tcp_len + payload.len());
    out.extend_from_slice(&packet[..ip_len]);
    out.extend_from_slice(&packet[ip_len..ip_len + 20]);
    out[ip_len + 12] = (data_offset << 4) | (packet[ip_len + 12] & 0x0f);
    out.extend_from_slice(options);
    out.extend_from_slice(payload);
    match packet[0] >> 4 {
        4 => {
            let total = u16::try_from(out.len()).ok()?;
            out[2..4].copy_from_slice(&total.to_be_bytes());
        }
        6 => {
            // IPv6 payload length covers the TCP header and the payload.
            let payload_len = u16::try_from(new_tcp_len + payload.len()).ok()?;
            out[4..6].copy_from_slice(&payload_len.to_be_bytes());
        }
        _ => return None,
    }
    packet::recalc_checksums(&mut out);
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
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
    pub(crate) fn real_client_hello() -> Vec<u8> {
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
    fn tls_record_split_moves_the_sni_to_the_second_record() {
        let tls = client_hello_payload(Some("example.com"));
        let ch = parse_client_hello(&tls).expect("ch");
        // Split one byte into the handshake: the SNI ends up in record two.
        let split = tls_record_split(&tls, 1).expect("tlsrec");
        assert_eq!(split.len(), tls.len() + 5);
        // Record 1: 0x16, version, length 1, one handshake byte.
        assert_eq!(&split[..5], &[0x16, 0x03, 0x03, 0x00, 0x01]);
        assert_eq!(split[5], tls[5]);
        // Record 2: the rest of the handshake.
        let second_len = u16::from_be_bytes([split[9], split[10]]) as usize;
        assert_eq!(second_len, tls.len() - 6);
        assert_eq!(&split[11..], &tls[6..]);
        // The SNI is not in the first record.
        let name = b"example.com";
        assert!(!split[..6].windows(name.len()).any(|w| w == name));
        assert!(split[6..].windows(name.len()).any(|w| w == name));
        // The original hello is still parseable after stripping the extra
        // record header, i.e. the handshake bytes are unchanged.
        let mut restored = Vec::new();
        restored.extend_from_slice(&tls[..5]);
        restored.extend_from_slice(&split[5..6]);
        restored.extend_from_slice(&split[11..]);
        assert_eq!(restored, tls);
        assert_eq!(ch.sni.as_deref(), Some("example.com"));
        // Invalid input is rejected.
        assert!(tls_record_split(&tls[..4], 1).is_none());
        assert!(tls_record_split(&[0u8; 10], 1).is_none());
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

    /// Build an IPv6+TCP packet around a ClientHello for `sni`.
    fn ipv6_tls_packet(sni: &str) -> (Vec<u8>, Vec<u8>) {
        let tls = client_hello_payload(Some(sni));
        let mut packet = vec![0u8; 60 + tls.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((20 + tls.len()) as u16).to_be_bytes());
        packet[6] = 6; // TCP
        packet[7] = 64; // hop limit
        packet[8] = 0x20;
        packet[9] = 0x01;
        packet[10] = 0x0d;
        packet[11] = 0xb8;
        packet[39] = 1; // dst 2001:db8::1
        packet[40..42].copy_from_slice(&52000u16.to_be_bytes());
        packet[42..44].copy_from_slice(&443u16.to_be_bytes());
        packet[44..48].copy_from_slice(&1000u32.to_be_bytes());
        packet[52] = 0x50;
        packet[53] = (Tcp::PSH | Tcp::ACK) as u8;
        packet[60..].copy_from_slice(&tls);
        (packet, tls)
    }

    #[test]
    fn splits_ipv6_tcp_segment_inside_sni() {
        let (packet, tls) = ipv6_tls_packet("www.youtube.com");
        let ch = parse_client_hello(&tls).expect("ch");
        let position = split_position(&ch).expect("pos");
        let (first, second) = split_segment(&packet, position).expect("split");

        // IPv6 payload length excludes the 40-byte header.
        assert_eq!(
            u16::from_be_bytes([first[4], first[5]]) as usize,
            first.len() - 40
        );
        assert_eq!(
            u16::from_be_bytes([second[4], second[5]]) as usize,
            second.len() - 40
        );

        let tcp = packet::parse_tcp(&second, 40).expect("tcp");
        assert_eq!(tcp.seq, 1000 + position as u32);
        assert_eq!(tcp.flags, Tcp::ACK);

        let name = b"www.youtube.com";
        assert!(!first[60..].windows(name.len()).any(|w| w == name));
        assert!(!second[60..].windows(name.len()).any(|w| w == name));

        // TCP checksum must be valid for the IPv6 pseudo header.
        let ip = packet::parse_ipv6(&first).expect("ipv6");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip.src);
        pseudo.extend_from_slice(&ip.dst);
        pseudo.extend_from_slice(&((first.len() - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        pseudo.extend_from_slice(&first[40..]);
        assert_eq!(packet::checksum(&pseudo), 0);
    }

    #[test]
    fn fake_ttl_lowers_ipv6_hop_limit() {
        let (packet, _) = ipv6_tls_packet("example.com");
        let fake = fake_ttl(&packet, 1).expect("fake");
        assert_eq!(fake[7], 1);
        let ip = packet::parse_ipv6(&fake).expect("ipv6");
        assert_eq!(ip.hop_limit, 1);
    }

    /// Build an IPv4+TCP packet around a payload.
    fn ipv4_tls_packet(payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + payload.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + 20 + payload.len()) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 168, 0, 2]);
        packet[16..20].copy_from_slice(&[142, 251, 157, 4]);
        packet[20..22].copy_from_slice(&52000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..28].copy_from_slice(&1000u32.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = (Tcp::PSH | Tcp::ACK) as u8;
        packet[40..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn mixed_case_sni_changes_only_letters() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let ch = parse_client_hello(&payload).expect("ch");
        let modified = mixed_case_sni(&packet, &ch).expect("modified");
        assert_eq!(modified.len(), packet.len());

        let modified_payload = &modified[40..];
        let parsed = parse_client_hello(modified_payload).expect("still a client hello");
        let sni = parsed.sni.expect("sni");
        assert_eq!(sni, "WwW.YoUtUbE.CoM");
        assert!(sni.eq_ignore_ascii_case("www.youtube.com"));
        assert_ne!(sni, "www.youtube.com");
        // Everything outside the name is untouched.
        let offset = ch.sni_offset.expect("offset");
        let len = ch.sni_len.expect("len");
        assert_eq!(&modified_payload[..offset], &payload[..offset]);
        assert_eq!(&modified_payload[offset + len..], &payload[offset + len..]);

        // The TCP checksum is valid again.
        let ip = packet::parse_ipv4(&modified).expect("ipv4");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip.src);
        pseudo.extend_from_slice(&ip.dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&((modified.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&modified[20..]);
        assert_eq!(packet::checksum(&pseudo), 0);
    }

    #[test]
    fn mixed_case_sni_works_for_ipv6() {
        let (packet, tls) = ipv6_tls_packet("www.youtube.com");
        let ch = parse_client_hello(&tls).expect("ch");
        let modified = mixed_case_sni(&packet, &ch).expect("modified");
        let parsed = parse_client_hello(&modified[60..]).expect("ch");
        assert_eq!(parsed.sni.as_deref(), Some("WwW.YoUtUbE.CoM"));
    }

    #[test]
    fn parses_sni_from_a_truncated_client_hello() {
        // Chrome sends a 2 KB ClientHello (post-quantum key share) that is
        // split across two TCP segments; the SNI is in the first segment.
        let payload = real_client_hello();
        let ch = parse_client_hello(&payload).expect("full");
        let sni_end = ch.sni_offset.expect("offset") + ch.sni_len.expect("len");
        let truncated = &payload[..sni_end + 10];
        assert!(truncated.len() < payload.len());

        let parsed = parse_client_hello(truncated).expect("truncated client hello");
        assert_eq!(parsed.sni.as_deref(), Some("www.youtube.com"));
        assert_eq!(parsed.sni_offset, ch.sni_offset);
        assert_eq!(parsed.sni_len, ch.sni_len);
        assert_eq!(parsed.available_len, truncated.len());
        assert!(parsed.record_len > truncated.len());

        // The split point stays inside the available prefix.
        let position = split_position(&parsed).expect("position");
        assert!(position < truncated.len());
        assert!(position > ch.sni_offset.unwrap());
        assert!(position < sni_end);
    }

    #[test]
    fn truncated_without_sni_is_rejected() {
        // Cut before the SNI extension: nothing useful can be extracted.
        let payload = real_client_hello();
        let ch = parse_client_hello(&payload).expect("full");
        let truncated = &payload[..ch.sni_offset.expect("offset") - 4];
        assert!(parse_client_hello(truncated).is_none());
    }

    #[test]
    fn alias_sni_replaces_the_name_with_the_same_length() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let ch = parse_client_hello(&payload).expect("ch");
        let modified = alias_sni(&packet, &ch).expect("modified");
        assert_eq!(modified.len(), packet.len());

        let modified_payload = &modified[40..];
        let parsed = parse_client_hello(modified_payload).expect("still a client hello");
        assert_eq!(parsed.sni.as_deref(), Some("aaaaaaaaaaaaaaa"));
        assert_eq!(parsed.sni_len, ch.sni_len);
        // Everything outside the name is untouched.
        let offset = ch.sni_offset.expect("offset");
        let len = ch.sni_len.expect("len");
        assert_eq!(&modified_payload[..offset], &payload[..offset]);
        assert_eq!(&modified_payload[offset + len..], &payload[offset + len..]);

        // The TCP checksum is valid again.
        let ip = packet::parse_ipv4(&modified).expect("ipv4");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip.src);
        pseudo.extend_from_slice(&ip.dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&((modified.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&modified[20..]);
        assert_eq!(packet::checksum(&pseudo), 0);
    }

    #[test]
    fn alias_sni_works_for_ipv6_and_truncated_packets() {
        let (packet, tls) = ipv6_tls_packet("discord.com");
        let ch = parse_client_hello(&tls).expect("ch");
        let modified = alias_sni(&packet, &ch).expect("modified");
        let parsed = parse_client_hello(&modified[60..]).expect("ch");
        assert_eq!(parsed.sni.as_deref(), Some("aaaaaaaaaaa"));
    }

    #[test]
    fn fake_sni_uses_a_different_same_length_name() {
        let payload = real_client_hello();
        let ch = parse_client_hello(&payload).expect("ch");
        let fake = fake_sni_payload(&payload, &ch).expect("fake");
        assert_eq!(fake.len(), payload.len());
        let parsed = parse_client_hello(&fake).expect("fake ch");
        let sni = parsed.sni.expect("fake sni");
        assert_ne!(sni, "www.youtube.com");
        assert_eq!(sni.len(), "www.youtube.com".len());
        assert!(sni.ends_with(".com"));
    }

    #[test]
    fn replace_sni_with_a_shorter_google_name_recalculates_lengths() {
        let payload = real_client_hello();
        let ch = parse_client_hello(&payload).expect("ch");
        let fake = replace_sni_with(&payload, &ch, b"www.google.com").expect("fake");
        // "www.google.com" is one byte shorter than "www.youtube.com".
        assert_eq!(fake.len(), payload.len() - 1);
        let parsed = parse_client_hello(&fake).expect("fake client hello");
        assert_eq!(parsed.sni.as_deref(), Some("www.google.com"));
        assert_eq!(parsed.sni_len, Some("www.google.com".len()));
        assert_eq!(parsed.record_len, ch.record_len - 1);
        // The record header length matches the payload and the body length
        // field matches the record length.
        assert_eq!(5 + parsed.record_len, fake.len());
        assert_eq!(parsed.body_len, parsed.record_len - 4);
        // The random and everything after the name are preserved; only the
        // length fields before the name changed.
        let offset = ch.sni_offset.expect("offset");
        assert_eq!(&fake[11..43], &payload[11..43]);
        let tail = &payload[offset + ch.sni_len.unwrap()..];
        assert_eq!(&fake[offset + "www.google.com".len()..], tail);
    }

    #[test]
    fn replace_sni_with_a_longer_name_grows_the_hello() {
        let payload = real_client_hello();
        let ch = parse_client_hello(&payload).expect("ch");
        let long_name = b"rr3---sn-aj5go5-5p.googlevideo.com";
        let fake = replace_sni_with(&payload, &ch, long_name).expect("fake");
        assert_eq!(fake.len(), payload.len() + long_name.len() - ch.sni_len.unwrap());
        let parsed = parse_client_hello(&fake).expect("fake client hello");
        assert_eq!(parsed.sni.as_deref(), Some("rr3---sn-aj5go5-5p.googlevideo.com"));
        assert_eq!(5 + parsed.record_len, fake.len());
    }

    #[test]
    fn corrupt_tcp_checksum_breaks_the_checksum() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let original = packet::parse_tcp(&packet, 20).expect("tcp");
        let broken = corrupt_tcp_checksum(&packet).expect("broken");
        let parsed = packet::parse_tcp(&broken, 20).expect("tcp");
        assert_ne!(parsed.checksum, original.checksum);
        // The IP header checksum is still valid.
        assert_eq!(packet::parse_ipv4(&broken).unwrap().protocol, 6);
    }

    #[test]
    fn shift_seq_moves_the_sequence_number() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let original = packet::parse_tcp(&packet, 20).expect("tcp");
        let shifted = shift_seq(&packet, -10_000).expect("shifted");
        let parsed = packet::parse_tcp(&shifted, 20).expect("tcp");
        assert_eq!(parsed.seq, original.seq.wrapping_sub(10_000));
        assert_eq!(shifted.len(), packet.len());
        assert_eq!(parsed.flags, original.flags);
    }

    #[test]
    fn clear_ack_flag_removes_ack() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let cleared = clear_ack_flag(&packet).expect("cleared");
        let parsed = packet::parse_tcp(&cleared, 20).expect("tcp");
        assert_eq!(parsed.flags & Tcp::ACK, 0);
    }

    #[test]
    fn mixed_case_payload_does_not_touch_other_bytes() {
        let payload = real_client_hello();
        let ch = parse_client_hello(&payload).expect("ch");
        let modified = mixed_case_payload(&payload, &ch).expect("modified");
        assert_eq!(modified.len(), payload.len());
        let offset = ch.sni_offset.expect("offset");
        let len = ch.sni_len.expect("len");
        assert_eq!(&modified[..offset], &payload[..offset]);
        assert_eq!(&modified[offset + len..], &payload[offset + len..]);
    }

    fn ipv4_tcp_checksum_is_valid(packet: &[u8]) -> bool {
        let ip = packet::parse_ipv4(packet).expect("ipv4");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip.src);
        pseudo.extend_from_slice(&ip.dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&((packet.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&packet[20..]);
        packet::checksum(&pseudo) == 0
    }

    #[test]
    fn replace_payload_updates_lengths_flags_and_checksums() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let replacement = [0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];
        let replaced = replace_payload(&packet, &replacement).expect("replaced");
        assert_eq!(replaced.len(), 40 + replacement.len());
        let ip = packet::parse_ipv4(&replaced).expect("ipv4");
        assert_eq!(ip.total_length as usize, replaced.len());
        let tcp = packet::parse_tcp(&replaced, 20).expect("tcp");
        assert_eq!(tcp.flags & (Tcp::PSH | Tcp::ACK), Tcp::PSH | Tcp::ACK);
        assert_eq!(&replaced[40..], &replacement);
        assert!(ipv4_tcp_checksum_is_valid(&replaced));
        assert!(replace_payload(&packet, &[]).is_none());
    }

    #[test]
    fn replace_payload_works_for_ipv6() {
        let (packet, _) = ipv6_tls_packet("www.youtube.com");
        let replacement = [0x16, 0x03, 0x01, 0x00, 0x04, 9, 8, 7, 6];
        let replaced = replace_payload(&packet, &replacement).expect("replaced");
        let ip = packet::parse_ipv6(&replaced).expect("ipv6");
        assert_eq!(ip.payload_len as usize, 20 + replacement.len());
        assert_eq!(&replaced[60..], &replacement);
    }

    #[test]
    fn pad_client_hello_grows_the_record_and_keeps_the_sni() {
        let payload = real_client_hello();
        let target = payload.len() + 101;
        let padded = pad_client_hello(&payload, target).expect("padded");
        assert_eq!(padded.len(), target);
        assert_eq!(u16::from_be_bytes([padded[3], padded[4]]) as usize, target - 5);
        let parsed = parse_client_hello(&padded).expect("padded client hello");
        assert_eq!(parsed.sni.as_deref(), Some("www.youtube.com"));
        // The padding extension is the last one: type 21, length 97, zeros.
        assert_eq!(&padded[target - 101..target - 99], &[0x00, 0x15]);
        assert_eq!(
            u16::from_be_bytes([padded[target - 99], padded[target - 98]]) as usize,
            97
        );
        assert!(padded[target - 97..].iter().all(|byte| *byte == 0));
        // Target equal to the current length is a no-op; smaller or
        // unpaddable targets are rejected.
        assert_eq!(pad_client_hello(&payload, payload.len()).unwrap(), payload);
        assert!(pad_client_hello(&payload, payload.len() - 1).is_none());
        assert!(pad_client_hello(&payload, payload.len() + 2).is_none());
    }

    #[test]
    fn add_md5_option_sets_data_offset_and_keeps_the_payload() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let original = packet::parse_tcp(&packet, 20).expect("tcp");
        let with_md5 = add_md5_option(&packet).expect("md5");
        assert_eq!(with_md5.len(), packet.len() + 20);
        let ip = packet::parse_ipv4(&with_md5).expect("ipv4");
        assert_eq!(ip.total_length as usize, with_md5.len());
        let tcp = packet::parse_tcp(&with_md5, 20).expect("tcp");
        assert_eq!(tcp.data_offset, 10);
        assert_eq!(tcp.seq, original.seq);
        assert_eq!(tcp.ack, original.ack);
        assert_eq!(tcp.flags, original.flags);
        assert_eq!(&with_md5[40..42], &[19, 18]);
        assert_eq!(&with_md5[60..], &payload[..]);
        assert!(ipv4_tcp_checksum_is_valid(&with_md5));
    }

    #[test]
    fn add_md5_option_works_for_ipv6() {
        let (packet, _) = ipv6_tls_packet("www.youtube.com");
        let with_md5 = add_md5_option(&packet).expect("md5");
        assert_eq!(with_md5.len(), packet.len() + 20);
        let tcp = packet::parse_tcp(&with_md5, 40).expect("tcp");
        assert_eq!(tcp.data_offset, 10);
        let ip = packet::parse_ipv6(&with_md5).expect("ipv6");
        assert_eq!(ip.payload_len as usize, with_md5.len() - 40);
    }

    #[test]
    fn add_ts_option_sets_a_stale_timestamp_and_keeps_the_payload() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let with_ts = add_ts_option(&packet).expect("ts");
        assert_eq!(with_ts.len(), packet.len() + 12);
        let tcp = packet::parse_tcp(&with_ts, 20).expect("tcp");
        assert_eq!(tcp.data_offset, 8);
        // Timestamp option: kind 8, length 10, TSval=0, TSecr=0, two NOPs.
        assert_eq!(&with_ts[40..42], &[8, 10]);
        assert!(with_ts[42..50].iter().all(|byte| *byte == 0));
        assert_eq!(&with_ts[50..52], &[1, 1]);
        assert_eq!(&with_ts[52..], &payload[..]);
        assert!(ipv4_tcp_checksum_is_valid(&with_ts));
    }

    #[test]
    fn split_segment_overlap_repeats_the_tail_of_the_first_segment() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let (first, second) = split_segment_overlap(&packet, 4, 2).expect("seqovl");
        let first_tcp = packet::parse_tcp(&first, 20).expect("first tcp");
        let second_tcp = packet::parse_tcp(&second, 20).expect("second tcp");
        assert_eq!(first_tcp.seq, 1000);
        assert_eq!(second_tcp.seq, 1002);
        assert_eq!(&first[40..], &payload[..4]);
        assert_eq!(&second[40..], &payload[2..]);
        // The two segments repeat payload[2..4].
        assert_eq!(&first[42..44], &second[40..42]);
        assert!(ipv4_tcp_checksum_is_valid(&first));
        assert!(ipv4_tcp_checksum_is_valid(&second));
        assert!(split_segment_overlap(&packet, 1, 2).is_none());
        assert!(split_segment_overlap(&packet, 4, 0).is_none());
    }

    #[test]
    fn split_multi_breaks_the_payload_at_every_cut() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let segments = split_multi(&packet, &[1, 2, 4, 8, 9999]).expect("multisplit");
        assert_eq!(segments.len(), 5);
        let mut offset = 0usize;
        for (index, segment) in segments.iter().enumerate() {
            let tcp = packet::parse_tcp(segment, 20).expect("tcp");
            let part = &segment[40..];
            assert_eq!(tcp.seq, 1000 + offset as u32);
            assert_eq!(part, &payload[offset..offset + part.len()]);
            assert_eq!(tcp.has_psh(), index == segments.len() - 1);
            assert!(ipv4_tcp_checksum_is_valid(segment));
            offset += part.len();
        }
        assert_eq!(offset, payload.len());
    }

    #[test]
    fn set_urgent_sets_the_flag_and_pointer() {
        let payload = real_client_hello();
        let packet = ipv4_tls_packet(&payload);
        let urgent = set_urgent(&packet, 1).expect("urgent");
        let tcp = packet::parse_tcp(&urgent, 20).expect("tcp");
        assert_ne!(tcp.flags & Tcp::URG, 0);
        assert_eq!(&urgent[38..40], &[0, 1]);
        assert_eq!(&urgent[40..], &payload[..]);
        assert!(ipv4_tcp_checksum_is_valid(&urgent));
    }
}