//! IPv4/IPv6 + TCP header parsing and checksum recalculation.
//!
//! The DPI engine works on raw packets captured by WinDivert. Everything here
//! is pure and unit-tested: no driver, no privileges required.

/// Parsed IPv4 header fields we need to modify a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4 {
    /// Header length in 32-bit words.
    pub ihl: u8,
    /// Time to live.
    pub ttl: u8,
    /// IP protocol number (6 = TCP).
    pub protocol: u8,
    /// Total IP length (header + payload).
    pub total_length: u16,
    /// Source address, network byte order.
    pub src: [u8; 4],
    /// Destination address, network byte order.
    pub dst: [u8; 4],
}

/// Parsed IPv6 header fields we need to modify a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6 {
    /// Payload length (header excluded).
    pub payload_len: u16,
    /// Next header (6 = TCP, 17 = UDP).
    pub next_header: u8,
    /// Hop limit (the IPv6 equivalent of TTL).
    pub hop_limit: u8,
    /// Source address, network byte order.
    pub src: [u8; 16],
    /// Destination address, network byte order.
    pub dst: [u8; 16],
}

/// Parsed TCP header fields we need to modify a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    /// Header length in 32-bit words.
    pub data_offset: u8,
    pub flags: u16,
    pub window: u16,
    pub checksum: u16,
}

#[allow(dead_code)]
impl Tcp {
    pub const FIN: u16 = 0x001;
    pub const SYN: u16 = 0x002;
    pub const PSH: u16 = 0x008;
    pub const ACK: u16 = 0x010;
    pub const URG: u16 = 0x020;

    pub fn has_psh(self) -> bool {
        self.flags & Self::PSH != 0
    }
}

/// Parse an IPv4 header. Returns `None` for non-IPv4 or truncated packets.
pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = packet[0] & 0x0f;
    if ihl < 5 || (ihl as usize) * 4 > packet.len() {
        return None;
    }
    Some(Ipv4 {
        ihl,
        ttl: packet[8],
        protocol: packet[9],
        total_length: u16::from_be_bytes([packet[2], packet[3]]),
        src: [packet[12], packet[13], packet[14], packet[15]],
        dst: [packet[16], packet[17], packet[18], packet[19]],
    })
}

/// Parse an IPv6 header. Returns `None` for non-IPv6 or truncated packets.
pub fn parse_ipv6(packet: &[u8]) -> Option<Ipv6> {
    if packet.len() < 40 {
        return None;
    }
    if packet[0] >> 4 != 6 {
        return None;
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    dst.copy_from_slice(&packet[24..40]);
    Some(Ipv6 {
        payload_len: u16::from_be_bytes([packet[4], packet[5]]),
        next_header: packet[6],
        hop_limit: packet[7],
        src,
        dst,
    })
}

/// IP version of a raw packet (4 or 6), if the packet is non-empty.
pub fn ip_version(packet: &[u8]) -> Option<u8> {
    packet.first().map(|byte| byte >> 4)
}

/// Parse a TCP header that starts at `offset` inside the packet.
pub fn parse_tcp(packet: &[u8], offset: usize) -> Option<Tcp> {
    if packet.len() < offset + 20 {
        return None;
    }
    let data_offset = packet[offset + 12] >> 4;
    if (data_offset as usize) * 4 < 20 || offset + (data_offset as usize) * 4 > packet.len() {
        return None;
    }
    Some(Tcp {
        src_port: u16::from_be_bytes([packet[offset], packet[offset + 1]]),
        dst_port: u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
        seq: u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]),
        ack: u32::from_be_bytes([
            packet[offset + 8],
            packet[offset + 9],
            packet[offset + 10],
            packet[offset + 11],
        ]),
        data_offset,
        flags: packet[offset + 13] as u16,
        window: u16::from_be_bytes([packet[offset + 14], packet[offset + 15]]),
        checksum: u16::from_be_bytes([packet[offset + 16], packet[offset + 17]]),
    })
}

/// Offset of the TCP payload inside the packet.
#[allow(dead_code)]
pub fn tcp_payload_offset(ip: &Ipv4, tcp: &Tcp) -> usize {
    (ip.ihl as usize) * 4 + (tcp.data_offset as usize) * 4
}

/// Parsed UDP header fields we need to recognise voice/video flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Udp {
    pub src_port: u16,
    pub dst_port: u16,
    /// UDP length (header + payload), network byte order.
    pub length: u16,
}

/// Parse a UDP header that starts at `offset` inside the packet.
pub fn parse_udp(packet: &[u8], offset: usize) -> Option<Udp> {
    if packet.len() < offset + 8 {
        return None;
    }
    Some(Udp {
        src_port: u16::from_be_bytes([packet[offset], packet[offset + 1]]),
        dst_port: u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
        length: u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]),
    })
}

/// One's complement 16-bit checksum, as used by IPv4 and TCP.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let rest = chunks.remainder();
    if !rest.is_empty() {
        sum += (rest[0] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !sum as u16
}

/// Recalculate the IP and TCP checksums of a modified packet in place.
///
/// Supports IPv4 (header + TCP checksum) and IPv6 (TCP checksum over the
/// IPv6 pseudo header). Packets of any other version are left untouched.
pub fn recalc_checksums(packet: &mut [u8]) {
    match ip_version(packet) {
        Some(4) => recalc_ipv4(packet),
        Some(6) => recalc_ipv6(packet),
        _ => {}
    }
}

fn recalc_ipv4(packet: &mut [u8]) {
    let ip = match parse_ipv4(packet) {
        Some(ip) => ip,
        None => return,
    };
    let header_len = (ip.ihl as usize) * 4;
    if header_len > packet.len() {
        return;
    }

    // IPv4 header checksum.
    let offset = 10; // checksum field position
    packet[offset] = 0;
    packet[offset + 1] = 0;
    let sum = checksum(&packet[..header_len]);
    packet[offset..offset + 2].copy_from_slice(&sum.to_be_bytes());

    // TCP checksum over the pseudo header plus the segment. The field must
    // be zeroed before summing and only written afterwards.
    let tcp_offset = header_len;
    if packet.len() < tcp_offset + 20 {
        return;
    }
    let field = tcp_offset + 16;
    packet[field] = 0;
    packet[field + 1] = 0;
    let tcp_len = packet.len() - tcp_offset;
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&ip.src);
    pseudo.extend_from_slice(&ip.dst);
    pseudo.push(0);
    pseudo.push(ip.protocol);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&packet[tcp_offset..]);

    let tcp_checksum = checksum(&pseudo);
    packet[field..field + 2].copy_from_slice(&tcp_checksum.to_be_bytes());
}

fn recalc_ipv6(packet: &mut [u8]) {
    let ip = match parse_ipv6(packet) {
        Some(ip) => ip,
        None => return,
    };
    // IPv6 has no header checksum; only the TCP checksum is updated.
    if ip.next_header != 6 {
        return;
    }
    let tcp_offset = 40;
    if packet.len() < tcp_offset + 20 {
        return;
    }
    let field = tcp_offset + 16;
    packet[field] = 0;
    packet[field + 1] = 0;
    let tcp_len = packet.len() - tcp_offset;
    let mut pseudo = Vec::with_capacity(40 + tcp_len);
    pseudo.extend_from_slice(&ip.src);
    pseudo.extend_from_slice(&ip.dst);
    pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, ip.next_header]);
    pseudo.extend_from_slice(&packet[tcp_offset..]);

    let tcp_checksum = checksum(&pseudo);
    packet[field..field + 2].copy_from_slice(&tcp_checksum.to_be_bytes());
}

/// Total length of the IP payload for a packet of `packet_len` bytes.
#[allow(dead_code)]
pub fn ip_payload_len(packet: &[u8]) -> Option<usize> {
    let ip = parse_ipv4(packet)?;
    let total = ip.total_length as usize;
    if total < (ip.ihl as usize) * 4 || total > packet.len() {
        return None;
    }
    Some(total - (ip.ihl as usize) * 4)
}

/// Split an IP packet carrying TCP or UDP into IP fragments, so a DPI that does
/// not reassemble IP fragments never sees the ClientHello SNI (TCP) or the
/// DTLS/STUN handshake (UDP). The server reassembles the fragments into the
/// original transport segment, so the TLS/DTLS transcript is unchanged and the
/// handshake keeps working.
///
/// `frag_payload` is the number of payload bytes per fragment, rounded down to
/// a multiple of 8 (fragment offsets count 8-byte units). Returns `None` when
/// the packet is not IPv4/IPv6+TCP/UDP, is too short, or already fits in one
/// fragment. The first fragment carries the IP header and the first bytes of
/// the transport segment; the rest carry the remaining bytes at the proper
/// offset.
pub fn ip_fragments(packet: &[u8], frag_payload: usize) -> Option<Vec<Vec<u8>>> {
    match ip_version(packet)? {
        4 => ipv4_fragments(packet, frag_payload),
        6 => ipv6_fragments(packet, frag_payload),
        _ => None,
    }
}

fn ipv4_fragments(packet: &[u8], frag_payload: usize) -> Option<Vec<Vec<u8>>> {
    let ip = parse_ipv4(packet)?;
    if ip.protocol != 6 && ip.protocol != 17 {
        return None;
    }
    let header_len = (ip.ihl as usize) * 4;
    if header_len < 20 || header_len > packet.len() {
        return None;
    }
    let total = (ip.total_length as usize).min(packet.len());
    if total <= header_len {
        return None;
    }
    let payload = &packet[header_len..total];
    let frag = (frag_payload / 8) * 8;
    if frag < 8 || payload.len() <= frag {
        return None;
    }
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + frag).min(payload.len());
        let chunk = &payload[offset..end];
        let mut fragment = Vec::with_capacity(header_len + chunk.len());
        fragment.extend_from_slice(&packet[..header_len]);
        let total_len = u16::try_from(header_len + chunk.len()).ok()?;
        fragment[2..4].copy_from_slice(&total_len.to_be_bytes());
        // MF (more fragments) on every fragment except the last; the offset is
        // counted in 8-byte units.
        let more = if end < payload.len() { 0x2000u16 } else { 0 };
        let frag_offset = (u16::try_from(offset / 8).ok()? & 0x1fff) | more;
        fragment[6..8].copy_from_slice(&frag_offset.to_be_bytes());
        // Recalculate the IPv4 header checksum for the fragment.
        fragment[10] = 0;
        fragment[11] = 0;
        let sum = checksum(&fragment[..header_len]);
        fragment[10..12].copy_from_slice(&sum.to_be_bytes());
        fragment.extend_from_slice(chunk);
        fragments.push(fragment);
        offset = end;
    }
    Some(fragments)
}

fn ipv6_fragments(packet: &[u8], frag_payload: usize) -> Option<Vec<Vec<u8>>> {
    let ip = parse_ipv6(packet)?;
    if (ip.next_header != 6 && ip.next_header != 17) || packet.len() < 40 {
        return None;
    }
    let payload_end = (40 + ip.payload_len as usize).min(packet.len());
    if payload_end <= 40 {
        return None;
    }
    let payload = &packet[40..payload_end];
    let frag = (frag_payload / 8) * 8;
    if frag < 8 || payload.len() <= frag {
        return None;
    }
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    // One identification value shared by every fragment of the packet.
    let identification: u32 = 0x4f42_5355;
    while offset < payload.len() {
        let end = (offset + frag).min(payload.len());
        let chunk = &payload[offset..end];
        let mut fragment = Vec::with_capacity(48 + chunk.len());
        fragment.extend_from_slice(&packet[..40]);
        let payload_len = u16::try_from(8 + chunk.len()).ok()?;
        fragment[4..6].copy_from_slice(&payload_len.to_be_bytes());
        fragment[6] = 44; // Fragment extension header.
        // Fragment header: next header (TCP or UDP), reserved, offset + M flag, id.
        fragment.push(ip.next_header);
        fragment.push(0);
        let more = if end < payload.len() { 1u16 } else { 0 };
        let frag_offset = u16::try_from(offset / 8).ok()? & 0x1fff;
        fragment.extend_from_slice(&((frag_offset << 3) | more).to_be_bytes());
        fragment.extend_from_slice(&identification.to_be_bytes());
        fragment.extend_from_slice(chunk);
        fragments.push(fragment);
        offset = end;
    }
    Some(fragments)
}

/// Build a fake UDP datagram from `packet`: the same IP header and UDP ports,
/// but the payload is replaced with `payload` (a benign QUIC Initial). Used by
/// the UDP desync: the fake is sent first so a stateful DPI classifies the flow
/// as QUIC, while the real server ignores it as an invalid datagram. Lengths
/// and checksums (IPv4 header and UDP pseudo header) are recalculated.
pub fn fake_udp_packet(packet: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    match ip_version(packet)? {
        4 => {
            let ip = parse_ipv4(packet)?;
            if ip.protocol != 17 {
                return None;
            }
            let header_len = (ip.ihl as usize) * 4;
            if header_len < 20 || packet.len() < header_len + 8 {
                return None;
            }
            let udp_len = u16::try_from(8 + payload.len()).ok()?;
            let total = u16::try_from(header_len + 8 + payload.len()).ok()?;
            let mut fake = Vec::with_capacity(header_len + 8 + payload.len());
            fake.extend_from_slice(&packet[..header_len]);
            fake.extend_from_slice(&packet[header_len..header_len + 8]);
            fake.extend_from_slice(payload);
            fake[2..4].copy_from_slice(&total.to_be_bytes());
            fake[header_len + 4..header_len + 6].copy_from_slice(&udp_len.to_be_bytes());
            fake[header_len + 6] = 0;
            fake[header_len + 7] = 0;
            let mut pseudo = Vec::with_capacity(12 + 8 + payload.len());
            pseudo.extend_from_slice(&ip.src);
            pseudo.extend_from_slice(&ip.dst);
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&udp_len.to_be_bytes());
            pseudo.extend_from_slice(&fake[header_len..]);
            let mut sum = checksum(&pseudo);
            if sum == 0 {
                // A zero UDP checksum means "no checksum" in IPv4.
                sum = 0xffff;
            }
            fake[header_len + 6..header_len + 8].copy_from_slice(&sum.to_be_bytes());
            fake[10] = 0;
            fake[11] = 0;
            let ip_sum = checksum(&fake[..header_len]);
            fake[10..12].copy_from_slice(&ip_sum.to_be_bytes());
            Some(fake)
        }
        6 => {
            let ip = parse_ipv6(packet)?;
            if ip.next_header != 17 || packet.len() < 48 {
                return None;
            }
            let udp_len = u16::try_from(8 + payload.len()).ok()?;
            let mut fake = Vec::with_capacity(40 + 8 + payload.len());
            fake.extend_from_slice(&packet[..40]);
            fake.extend_from_slice(&packet[40..48]);
            fake.extend_from_slice(payload);
            fake[4..6].copy_from_slice(&udp_len.to_be_bytes());
            fake[44..46].copy_from_slice(&udp_len.to_be_bytes());
            fake[46] = 0;
            fake[47] = 0;
            let mut pseudo = Vec::with_capacity(40 + 8 + payload.len());
            pseudo.extend_from_slice(&ip.src);
            pseudo.extend_from_slice(&ip.dst);
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 17]);
            pseudo.extend_from_slice(&fake[40..]);
            let mut sum = checksum(&pseudo);
            if sum == 0 {
                // In IPv6 UDP a zero checksum is invalid: use all ones instead.
                sum = 0xffff;
            }
            fake[46..48].copy_from_slice(&sum.to_be_bytes());
            Some(fake)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal IPv4+TCP packet with a payload.
    fn build_packet(payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + payload.len()];
        // IPv4 header.
        packet[0] = 0x45; // version 4, ihl 5
        packet[2..4].copy_from_slice(&((20 + 20 + payload.len()) as u16).to_be_bytes());
        packet[8] = 64; // ttl
        packet[9] = 6; // protocol TCP
        packet[12..16].copy_from_slice(&[127, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        // TCP header.
        packet[20..22].copy_from_slice(&443u16.to_be_bytes()); // src port
        packet[22..24].copy_from_slice(&52000u16.to_be_bytes()); // dst port
        packet[24..28].copy_from_slice(&1000u32.to_be_bytes()); // seq
        packet[28..32].copy_from_slice(&0u32.to_be_bytes()); // ack
        packet[32] = 0x50; // data offset 5
        packet[33] = (Tcp::PSH | Tcp::ACK) as u8;
        packet[34..36].copy_from_slice(&0u16.to_be_bytes()); // window
        packet[36..38].copy_from_slice(&0u16.to_be_bytes()); // checksum
        packet[38..40].copy_from_slice(&0u16.to_be_bytes()); // urgent pointer
        packet[40..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn parses_ipv4_header() {
        let packet = build_packet(b"hello");
        let ip = parse_ipv4(&packet).expect("ipv4");
        assert_eq!(ip.ihl, 5);
        assert_eq!(ip.ttl, 64);
        assert_eq!(ip.protocol, 6);
        assert_eq!(ip.total_length, 45);
        assert_eq!(ip.dst, [93, 184, 216, 34]);
    }

    #[test]
    fn parses_tcp_header() {
        let packet = build_packet(b"hello");
        let ip = parse_ipv4(&packet).expect("ipv4");
        let tcp = parse_tcp(&packet, (ip.ihl as usize) * 4).expect("tcp");
        assert_eq!(tcp.src_port, 443);
        assert_eq!(tcp.dst_port, 52000);
        assert_eq!(tcp.seq, 1000);
        assert!(tcp.has_psh());
    }

    #[test]
    fn rejects_non_ipv4() {
        let mut packet = build_packet(b"x");
        packet[0] = 0x65; // IPv6
        assert!(parse_ipv4(&packet).is_none());
    }

    #[test]
    fn checksum_is_zero_when_field_is_correct() {
        // RFC 1071 property: including the correct checksum yields zero.
        let mut header = [
            0x45, 0x00, 0x00, 0x7c, 0x00, 0x00, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let sum = checksum(&header);
        assert_ne!(sum, 0);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(checksum(&header), 0);
    }

    #[test]
    fn recalc_fixes_modified_checksums() {
        let mut packet = build_packet(b"hello world");
        // Corrupt both checksums.
        packet[10] ^= 0xff;
        packet[36] ^= 0xff;
        recalc_checksums(&mut packet);

        // Re-parse and verify the checksums are now consistent: a correct
        // checksum folded into its own data yields zero (RFC 1071).
        let ip = parse_ipv4(&packet).expect("ipv4");
        assert_eq!(checksum(&packet[..20]), 0);

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip.src);
        pseudo.extend_from_slice(&ip.dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&((packet.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&packet[20..]);
        assert_eq!(checksum(&pseudo), 0);
    }

    #[test]
    fn payload_len_matches() {
        let packet = build_packet(b"abcdef");
        assert_eq!(ip_payload_len(&packet), Some(20 + 6));
    }

    #[test]
    fn ipv4_fragments_split_tcp_segment_and_reassemble() {
        // 20-byte TCP header + 100 bytes of payload; 32-byte fragment payload
        // gives 4 fragments: 32 + 32 + 32 + 24.
        let payload: Vec<u8> = (0..100u8).collect();
        let packet = build_packet(&payload);
        let fragments = ip_fragments(&packet, 32).expect("fragments");
        assert_eq!(fragments.len(), 4);
        let mut reassembled = Vec::new();
        for (index, fragment) in fragments.iter().enumerate() {
            let ip = parse_ipv4(fragment).expect("ipv4 fragment");
            let header_len = (ip.ihl as usize) * 4;
            assert_eq!(header_len, 20);
            assert_eq!(checksum(&fragment[..header_len]), 0, "fragment checksum");
            let flags_offset = u16::from_be_bytes([fragment[6], fragment[7]]);
            let more = flags_offset & 0x2000 != 0;
            let offset = (flags_offset & 0x1fff) as usize * 8;
            assert_eq!(more, index + 1 < fragments.len());
            assert_eq!(offset, index * 32);
            assert_eq!(ip.total_length as usize, fragment.len());
            reassembled.extend_from_slice(&fragment[header_len..]);
        }
        // The reassembled payload is the original TCP header + payload.
        assert_eq!(reassembled, packet[20..]);
    }

    #[test]
    fn ipv4_fragments_refuse_a_single_fragment() {
        let packet = build_packet(b"short");
        // The TCP header alone (20 bytes) is shorter than the fragment size.
        assert!(ip_fragments(&packet, 32).is_none());
        // A non-multiple-of-8 fragment size is rounded down.
        let fragments = ip_fragments(&packet, 23).expect("fragments");
        let first_payload = parse_ipv4(&fragments[0]).unwrap().total_length as usize - 20;
        assert_eq!(first_payload, 16);
    }

    #[test]
    fn ipv6_fragments_insert_fragment_header() {
        let payload: Vec<u8> = (0..60u8).collect();
        let packet = build_ipv6_packet(&payload);
        // TCP header (20) + 60 bytes payload = 80 bytes; 32-byte fragments give 3.
        let fragments = ip_fragments(&packet, 32).expect("fragments");
        assert_eq!(fragments.len(), 3);
        let mut reassembled = Vec::new();
        for (index, fragment) in fragments.iter().enumerate() {
            let ip = parse_ipv6(fragment).expect("ipv6 fragment");
            assert_eq!(ip.next_header, 44, "fragment extension header");
            assert_eq!(ip.payload_len as usize, fragment.len() - 40);
            // Fragment header starts at offset 40: next header TCP, offset + M.
            assert_eq!(fragment[40], 6);
            let offset_m = u16::from_be_bytes([fragment[42], fragment[43]]);
            let more = offset_m & 1 != 0;
            let offset = (offset_m >> 3) as usize * 8;
            assert_eq!(more, index + 1 < fragments.len());
            assert_eq!(offset, index * 32);
            reassembled.extend_from_slice(&fragment[48..]);
        }
        assert_eq!(reassembled, packet[40..]);
    }

    /// Build a minimal IPv4+UDP packet with a payload.
    fn build_udp_packet(payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 28 + payload.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17; // UDP
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[142, 251, 157, 4]);
        packet[20..22].copy_from_slice(&50000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&50001u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn ipv4_fragments_support_udp() {
        // 8-byte UDP header + 40 bytes payload; 16-byte fragments give 3.
        let payload: Vec<u8> = (0..40u8).collect();
        let packet = build_udp_packet(&payload);
        let fragments = ip_fragments(&packet, 16).expect("fragments");
        assert_eq!(fragments.len(), 3);
        let mut reassembled = Vec::new();
        for fragment in &fragments {
            let ip = parse_ipv4(fragment).expect("ipv4 fragment");
            assert_eq!(ip.protocol, 17, "UDP protocol must be preserved");
            let header_len = (ip.ihl as usize) * 4;
            assert_eq!(checksum(&fragment[..header_len]), 0);
            reassembled.extend_from_slice(&fragment[header_len..]);
        }
        assert_eq!(reassembled, packet[20..]);
    }

    #[test]
    fn ipv6_fragments_support_udp() {
        // IPv6 + UDP: payload_len 8 (UDP header) + 40 payload = 48; 16-byte
        // fragments give 3, and the fragment header must carry next header 17.
        let mut packet = vec![0u8; 48 + 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&48u16.to_be_bytes());
        packet[6] = 17; // UDP
        packet[7] = 64;
        packet[40..42].copy_from_slice(&50000u16.to_be_bytes());
        packet[42..44].copy_from_slice(&50001u16.to_be_bytes());
        packet[44..46].copy_from_slice(&48u16.to_be_bytes());
        for (i, b) in packet[48..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let fragments = ip_fragments(&packet, 16).expect("fragments");
        assert_eq!(fragments.len(), 3);
        let mut reassembled = Vec::new();
        for fragment in &fragments {
            let ip = parse_ipv6(fragment).expect("ipv6 fragment");
            assert_eq!(ip.next_header, 44);
            assert_eq!(fragment[40], 17, "fragment header keeps UDP next header");
            reassembled.extend_from_slice(&fragment[48..]);
        }
        assert_eq!(reassembled, packet[40..]);
    }

    #[test]
    fn fake_udp_packet_keeps_ports_and_replaces_payload() {
        let original = build_udp_packet(&[0x16, 0xfe, 0xfd, 0x00, 0x11, 0x22]);
        let fake_payload = vec![0xc3u8; 1200];
        let fake = fake_udp_packet(&original, &fake_payload).expect("fake udp packet");
        let ip = parse_ipv4(&fake).expect("ipv4");
        assert_eq!(ip.protocol, 17);
        assert_eq!(ip.total_length as usize, fake.len());
        assert_eq!(ip.src, [10, 0, 0, 1]);
        assert_eq!(ip.dst, [142, 251, 157, 4]);
        assert_eq!(checksum(&fake[..20]), 0, "IPv4 header checksum is valid");
        let udp = parse_udp(&fake, 20).expect("udp");
        assert_eq!(udp.src_port, 50000);
        assert_eq!(udp.dst_port, 50001);
        assert_eq!(udp.length as usize, 8 + fake_payload.len());
        assert_eq!(&fake[28..], &fake_payload[..]);
        // The UDP checksum over the pseudo header must verify.
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip.src);
        pseudo.extend_from_slice(&ip.dst);
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&udp.length.to_be_bytes());
        pseudo.extend_from_slice(&fake[20..]);
        assert_eq!(checksum(&pseudo), 0, "UDP checksum is valid");
    }

    #[test]
    fn fake_udp_packet_supports_ipv6() {
        let mut original = vec![0u8; 40 + 8 + 16];
        original[0] = 0x60;
        original[4..6].copy_from_slice(&24u16.to_be_bytes());
        original[6] = 17;
        original[7] = 64;
        original[8] = 0x20;
        original[9] = 0x01;
        original[24] = 0x20;
        original[25] = 0x01;
        original[40..42].copy_from_slice(&50000u16.to_be_bytes());
        original[42..44].copy_from_slice(&50001u16.to_be_bytes());
        original[44..46].copy_from_slice(&24u16.to_be_bytes());
        let payload = vec![0xab; 64];
        let fake = fake_udp_packet(&original, &payload).expect("fake ipv6 udp packet");
        let ip = parse_ipv6(&fake).expect("ipv6");
        assert_eq!(ip.next_header, 17);
        assert_eq!(ip.payload_len as usize, 8 + payload.len());
        assert_eq!(&fake[48..], &payload[..]);
        let udp = parse_udp(&fake, 40).expect("udp");
        assert_eq!(udp.src_port, 50000);
        assert_eq!(udp.dst_port, 50001);
        assert_eq!(udp.length as usize, 8 + payload.len());
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip.src);
        pseudo.extend_from_slice(&ip.dst);
        pseudo.extend_from_slice(&(udp.length as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&fake[40..]);
        assert_eq!(checksum(&pseudo), 0, "IPv6 UDP checksum is valid");
    }

    #[test]
    fn fake_udp_packet_refuses_tcp() {
        let tcp = build_packet(b"hello");
        assert!(fake_udp_packet(&tcp, &[0u8; 16]).is_none());
    }

    /// Build a minimal IPv6+TCP packet with a payload.
    fn build_ipv6_packet(payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 60 + payload.len()];
        packet[0] = 0x60; // version 6
        packet[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        packet[6] = 6; // next header TCP
        packet[7] = 64; // hop limit
        // src = 2001:db8::1, dst = 2001:db8::2
        packet[8] = 0x20;
        packet[9] = 0x01;
        packet[10] = 0x0d;
        packet[11] = 0xb8;
        packet[23] = 1;
        packet[24] = 0x20;
        packet[25] = 0x01;
        packet[26] = 0x0d;
        packet[27] = 0xb8;
        packet[39] = 2;
        // TCP header.
        packet[40..42].copy_from_slice(&443u16.to_be_bytes());
        packet[42..44].copy_from_slice(&52000u16.to_be_bytes());
        packet[44..48].copy_from_slice(&1000u32.to_be_bytes());
        packet[52] = 0x50;
        packet[53] = (Tcp::PSH | Tcp::ACK) as u8;
        packet[60..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn parses_ipv6_header() {
        let packet = build_ipv6_packet(b"hello");
        let ip = parse_ipv6(&packet).expect("ipv6");
        assert_eq!(ip.payload_len, 25);
        assert_eq!(ip.next_header, 6);
        assert_eq!(ip.hop_limit, 64);
        assert_eq!(ip.src[0..2], [0x20, 0x01]);
        assert_eq!(ip.dst[15], 2);
        assert_eq!(ip_version(&packet), Some(6));
        assert!(parse_ipv4(&packet).is_none());
    }

    #[test]
    fn recalc_fixes_ipv6_tcp_checksum() {
        let mut packet = build_ipv6_packet(b"hello world");
        packet[56] ^= 0xff; // corrupt TCP checksum
        recalc_checksums(&mut packet);

        let ip = parse_ipv6(&packet).expect("ipv6");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip.src);
        pseudo.extend_from_slice(&ip.dst);
        pseudo.extend_from_slice(&((packet.len() - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        pseudo.extend_from_slice(&packet[40..]);
        assert_eq!(checksum(&pseudo), 0);
    }
}