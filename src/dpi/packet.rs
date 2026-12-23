//! IPv4/TCP header parsing and checksum recalculation.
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
pub fn tcp_payload_offset(ip: &Ipv4, tcp: &Tcp) -> usize {
    (ip.ihl as usize) * 4 + (tcp.data_offset as usize) * 4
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

/// Recalculate the IPv4 and TCP checksums of a modified packet in place.
///
/// The packet must start with a valid IPv4 header followed by a TCP segment.
pub fn recalc_checksums(packet: &mut [u8]) {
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
}