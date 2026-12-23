//! Minimal DNS wire-format parser and builder helpers.
//!
//! The parser is intentionally read-only and defensive: it never panics on
//! malformed input and it bounds every loop so a hostile packet cannot stall
//! the proxy.

use anyhow::{bail, Result};
use std::net::IpAddr;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;

pub const CLASS_IN: u16 = 1;

/// Maximum number of pointer hops while decoding a domain name.
const MAX_NAME_HOPS: usize = 32;

#[derive(Clone, Copy, Debug, Default)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qd: u16,
    pub an: u16,
    pub ns: u16,
    pub ar: u16,
}

impl Header {
    pub fn qr(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    pub fn opcode(&self) -> u16 {
        (self.flags >> 11) & 0x0f
    }

    pub fn tc(&self) -> bool {
        self.flags & 0x0200 != 0
    }

    pub fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }
}

#[derive(Clone, Debug)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    pub fn question(&self) -> Option<&Question> {
        self.questions.first()
    }

    /// Addresses carried by A/AAAA records in the answer section.
    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for record in &self.answers {
            match record.rtype {
                TYPE_A if record.data.len() == 4 => {
                    let ip = u32::from_be_bytes([
                        record.data[0],
                        record.data[1],
                        record.data[2],
                        record.data[3],
                    ]);
                    out.push(IpAddr::from(std::net::Ipv4Addr::from(ip)));
                }
                TYPE_AAAA if record.data.len() == 16 => {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&record.data);
                    out.push(IpAddr::from(bytes));
                }
                _ => {}
            }
        }
        out
    }

    /// Smallest TTL among answer records, or the SOA minimum TTL for negative
    /// responses.
    pub fn cache_ttl(&self) -> Option<u32> {
        if !self.answers.is_empty() {
            return self.answers.iter().map(|r| r.ttl).min();
        }
        if self.header.rcode() == 3 {
            if let Some(soa) = self.authority.iter().find(|r| r.rtype == TYPE_SOA) {
                if let Some(minimum) = parse_soa_minimum(&soa.data) {
                    return Some(minimum.min(3600));
                }
            }
        }
        None
    }
}

pub fn type_name(rtype: u16) -> &'static str {
    match rtype {
        TYPE_A => "A",
        TYPE_NS => "NS",
        TYPE_CNAME => "CNAME",
        TYPE_SOA => "SOA",
        TYPE_PTR => "PTR",
        TYPE_TXT => "TXT",
        TYPE_AAAA => "AAAA",
        _ => "TYPE",
    }
}

/// Parse a complete DNS message. Rejects truncated or structurally broken input.
pub fn parse(buf: &[u8]) -> Result<Message> {
    if buf.len() < 12 {
        bail!("DNS message shorter than header");
    }
    let header = Header {
        id: u16::from_be_bytes([buf[0], buf[1]]),
        flags: u16::from_be_bytes([buf[2], buf[3]]),
        qd: u16::from_be_bytes([buf[4], buf[5]]),
        an: u16::from_be_bytes([buf[6], buf[7]]),
        ns: u16::from_be_bytes([buf[8], buf[9]]),
        ar: u16::from_be_bytes([buf[10], buf[11]]),
    };
    let mut reader = Reader::new(buf);
    reader.position = 12;
    let mut message = Message {
        header: header.clone(),
        ..Default::default()
    };
    for _ in 0..header.qd {
        let name = reader.name()?;
        let qtype = reader.u16()?;
        let qclass = reader.u16()?;
        message
            .questions
            .push(Question { name, qtype, qclass });
    }
    let answers = header.an as usize;
    let authority = header.ns as usize;
    let additional = header.ar as usize;
    if answers + authority + additional > 512 {
        bail!("too many resource records");
    }
    for _ in 0..answers {
        message.answers.push(reader.record()?);
    }
    for _ in 0..authority {
        message.authority.push(reader.record()?);
    }
    for _ in 0..additional {
        message.additional.push(reader.record()?);
    }
    Ok(message)
}

/// Validate that a response is a sane reply to a specific query.
pub fn validate_response(query: &[u8], response: &[u8]) -> Result<()> {
    let query_msg = parse(query)?;
    let answer = parse(response)?;
    if !answer.header.qr() {
        bail!("response has QR=0");
    }
    if answer.header.id != query_msg.header.id {
        bail!("transaction ID mismatch");
    }
    let expected = query_msg
        .question()
        .ok_or_else(|| anyhow::anyhow!("query without question"))?;
    let got = answer
        .question()
        .ok_or_else(|| anyhow::anyhow!("response without question section"))?;
    if !expected.name.eq_ignore_ascii_case(&got.name)
        || expected.qtype != got.qtype
        || expected.qclass != got.qclass
    {
        bail!("response question does not match the query");
    }
    validate_answer_names(&expected.name, &answer)?;
    Ok(())
}

/// Reject answers whose records belong to names unrelated to the query.
///
/// A legitimate answer either repeats the queried name or follows its CNAME
/// chain. A record owned by some other name is a sign of a forged or confused
/// response and is rejected.
fn validate_answer_names(query_name: &str, answer: &Message) -> Result<()> {
    if answer.answers.is_empty() {
        return Ok(());
    }
    // Collect the set of names the answer may legitimately use: the queried
    // name plus every CNAME target reachable from it within the answer.
    let mut allowed: Vec<String> = vec![query_name.to_ascii_lowercase()];
    let mut changed = true;
    while changed {
        changed = false;
        for record in &answer.answers {
            if record.rtype == TYPE_CNAME {
                if let Some(target) = decode_cname_target(&record.data) {
                    let target = target.to_ascii_lowercase();
                    let owner = record.name.to_ascii_lowercase();
                    if allowed.contains(&owner) && !allowed.contains(&target) {
                        allowed.push(target);
                        changed = true;
                    }
                }
            }
        }
    }
    for record in &answer.answers {
        let owner = record.name.to_ascii_lowercase();
        if !allowed.contains(&owner) {
            bail!("answer record for unrelated name '{}'", record.name);
        }
    }
    Ok(())
}

/// Decode a single domain name from CNAME rdata.
fn decode_cname_target(data: &[u8]) -> Option<String> {
    let mut reader = Reader::new(data);
    reader.position = 0;
    reader.name().ok()
}

/// Build a SERVFAIL reply that echoes the original query.
pub fn servfail(query: &[u8]) -> Vec<u8> {
    error_reply(query, 2)
}

/// Build a REFUSED reply that echoes the original query.
pub fn refused(query: &[u8]) -> Vec<u8> {
    error_reply(query, 5)
}

fn error_reply(query: &[u8], rcode: u16) -> Vec<u8> {
    if query.len() < 12 {
        let flags = 0x8000u16 | 0x0080 | rcode;
        return vec![
            0,
            0,
            (flags >> 8) as u8,
            flags as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
    }
    let mut out = query.to_vec();
    let flags = u16::from_be_bytes([out[2], out[3]]);
    let updated = (flags | 0x8000 | 0x0080 | 0x0100) & 0xfff0 | rcode;
    out[2..4].copy_from_slice(&updated.to_be_bytes());
    out[6..12].fill(0);
    out
}

/// Cache key: the question section with the transaction ID and flags cleared.
pub fn cache_key(query: &[u8]) -> Vec<u8> {
    let mut key = query.to_vec();
    if key.len() < 12 {
        return key;
    }
    key[0] = 0;
    key[1] = 0;
    key[2] = 0;
    key[3] = 0;
    key.truncate(question_end(query).unwrap_or(key.len()));
    key
}

fn question_end(query: &[u8]) -> Option<usize> {
    if query.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([query[4], query[5]]) as usize;
    if qd != 1 {
        return Some(12);
    }
    let mut reader = Reader::new(query);
    reader.position = 12;
    let _ = reader.name().ok()?;
    let _ = reader.u16().ok()?;
    let _ = reader.u16().ok()?;
    Some(reader.position)
}

pub fn patch_id(response: &mut [u8], query: &[u8]) {
    if response.len() >= 2 && query.len() >= 2 {
        response[..2].copy_from_slice(&query[..2]);
    }
}

/// Encode a domain name as a sequence of length-prefixed labels.
pub fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
    out
}

fn parse_soa_minimum(data: &[u8]) -> Option<u32> {
    let mut i = 0usize;
    for _ in 0..2 {
        loop {
            if i >= data.len() {
                return None;
            }
            let len = data[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            if len & 0xc0 != 0 {
                i += 1;
                break;
            }
            i += len;
        }
    }
    data.get(i + 16..i + 20)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// A bounded cursor over DNS wire data. Shared with the DNSSEC validator so
/// it can decode names embedded inside RRSIG and CNAME rdata.
pub struct Reader<'a> {
    buf: &'a [u8],
    pub position: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, position: 0 }
    }

    fn u16(&mut self) -> Result<u16> {
        if self.position + 2 > self.buf.len() {
            bail!("unexpected end of DNS message");
        }
        let value = u16::from_be_bytes([
            self.buf[self.position],
            self.buf[self.position + 1],
        ]);
        self.position += 2;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32> {
        if self.position + 4 > self.buf.len() {
            bail!("unexpected end of DNS message");
        }
        let value = u32::from_be_bytes([
            self.buf[self.position],
            self.buf[self.position + 1],
            self.buf[self.position + 2],
            self.buf[self.position + 3],
        ]);
        self.position += 4;
        Ok(value)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.position + len > self.buf.len() {
            bail!("unexpected end of DNS resource data");
        }
        let slice = &self.buf[self.position..self.position + len];
        self.position += len;
        Ok(slice)
    }

    /// Decode a domain name, following compression pointers with a hop limit.
    pub fn name(&mut self) -> Result<String> {
        let mut labels: Vec<String> = Vec::new();
        let mut hops = 0usize;
        let mut position = self.position;
        // Where reading continues once a compression pointer has been followed.
        let mut resume = self.position;
        let mut jumped = false;
        loop {
            if position >= self.buf.len() {
                bail!("unterminated DNS name");
            }
            let len = self.buf[position] as usize;
            if len == 0 {
                self.position = if jumped { resume } else { position + 1 };
                break;
            }
            if len & 0xc0 == 0xc0 {
                if position + 1 >= self.buf.len() {
                    bail!("truncated compression pointer");
                }
                let offset = (((len & 0x3f) as usize) << 8) | self.buf[position + 1] as usize;
                if offset >= self.buf.len() {
                    bail!("compression pointer out of bounds");
                }
                resume = position + 2;
                position = offset;
                jumped = true;
                hops += 1;
                if hops > MAX_NAME_HOPS {
                    bail!("DNS name compression loop");
                }
                continue;
            }
            if len & 0xc0 != 0 {
                bail!("invalid label type");
            }
            position += 1;
            if position + len > self.buf.len() {
                bail!("label runs past the end of the message");
            }
            let label =
                String::from_utf8_lossy(&self.buf[position..position + len]).into_owned();
            labels.push(label);
            position += len;
            if !jumped {
                resume = position;
            }
        }
        if labels.is_empty() {
            return Ok(".".to_string());
        }
        Ok(labels.join("."))
    }

    fn record(&mut self) -> Result<Record> {
        let name = self.name()?;
        let rtype = self.u16()?;
        let rclass = self.u16()?;
        let ttl = self.u32()?;
        let length = self.u16()? as usize;
        let data = self.take(length)?.to_vec();
        Ok(Record {
            name,
            rtype,
            rclass,
            ttl,
            data,
        })
    }
}

/// Build a simple query packet, used by resolver health checks and the CLI.
pub fn build_query(id: u16, name: &str, rtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_name(name));
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

/// Build a query carrying an EDNS0 OPT record with the DNSSEC OK (DO) bit.
///
/// Recursive resolvers only include RRSIG records in the answer when the
/// request asks for DNSSEC data via EDNS0 with DO=1.
pub fn build_query_do(id: u16, name: &str, rtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT: one OPT record
    out.extend_from_slice(&encode_name(name));
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    // EDNS0 OPT pseudo-record.
    out.push(0); // root owner name
    out.extend_from_slice(&41u16.to_be_bytes()); // TYPE OPT
    out.extend_from_slice(&4096u16.to_be_bytes()); // UDP payload size
    // TTL: extended RCODE (0), version (0), flags with DO (0x8000).
    out.extend_from_slice(&0x0000_8000u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> Vec<u8> {
        build_query(0x1234, "example.com", TYPE_A)
    }

    fn response(id: u16, rcode: u16, answers: u16) -> Vec<u8> {
        let mut out = query();
        out[0] = (id >> 8) as u8;
        out[1] = id as u8;
        let flags = 0x8000 | 0x0080 | rcode;
        out[2] = (flags >> 8) as u8;
        out[3] = flags as u8;
        out[6] = (answers >> 8) as u8;
        out[7] = answers as u8;
        out.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
        ]);
        out.extend_from_slice(&[93, 184, 216, 34]);
        out
    }

    #[test]
    fn parses_query_questions() {
        let message = parse(&query()).expect("query parses");
        assert_eq!(message.question().unwrap().name, "example.com");
        assert_eq!(message.question().unwrap().qtype, TYPE_A);
        assert!(!message.header.qr());
    }

    #[test]
    fn dnssec_query_sets_do_bit() {
        let packet = build_query_do(0x1234, "example.com", TYPE_A);
        // Header: ARCOUNT is the last 16-bit field before the question.
        let arcount = u16::from_be_bytes([packet[10], packet[11]]);
        assert_eq!(arcount, 1, "query must carry one OPT record");
        // OPT record: root name (0x00), type 41, class 4096, TTL 0x00008000.
        let tail = &packet[packet.len() - 11..];
        assert_eq!(tail[0], 0);
        assert_eq!(&tail[1..3], &41u16.to_be_bytes());
        assert_eq!(&tail[3..5], &4096u16.to_be_bytes());
        assert_eq!(&tail[5..9], &0x0000_8000u32.to_be_bytes());
        assert_eq!(&tail[9..11], &0u16.to_be_bytes());
    }

    #[test]
    fn parses_compressed_answer() {
        let message = parse(&response(0x1234, 0, 1)).expect("response parses");
        assert!(message.header.qr());
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].name, "example.com");
        assert_eq!(message.answers[0].ttl, 60);
        assert_eq!(message.addresses(), vec![IpAddr::from([93, 184, 216, 34])]);
        assert_eq!(message.cache_ttl(), Some(60));
    }

    #[test]
    fn rejects_pointer_loop() {
        let mut packet = vec![0u8; 14];
        packet[4] = 0;
        packet[5] = 1;
        packet[12] = 0xc0;
        packet[13] = 12;
        assert!(parse(&packet).is_err());
    }

    #[test]
    fn rejects_truncated_label() {
        let mut packet = query();
        packet.truncate(packet.len() - 3);
        assert!(parse(&packet).is_err());
    }

    #[test]
    fn rejects_out_of_bounds_pointer() {
        let mut packet = query();
        packet[12] = 0xc0;
        packet[13] = 0xff;
        assert!(parse(&packet).is_err());
    }

    #[test]
    fn validate_response_checks_question_and_id() {
        let query = query();
        let mut good = response(0x1234, 0, 1);
        assert!(validate_response(&query, &good).is_ok());
        good[0] = 0x99;
        assert!(validate_response(&query, &good).is_err());
        let mut wrong_name = response(0x1234, 0, 1);
        wrong_name[12] = 0x07;
        wrong_name[13] = b'x';
        assert!(validate_response(&query, &wrong_name).is_err());
        let mut not_a_response = response(0x1234, 0, 1);
        not_a_response[2] &= 0x7f;
        assert!(validate_response(&query, &not_a_response).is_err());
    }

    #[test]
    fn rejects_answer_for_unrelated_name() {
        // Build a response whose answer record is owned by a different name.
        let mut packet = vec![0u8; 12];
        packet[4] = 0;
        packet[5] = 1;
        packet.extend_from_slice(&encode_name("example.com"));
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // qtype A, qclass IN
        // Answer section: one record owned by "evil.com".
        packet[2] = 0x80;
        packet[3] = 0x80;
        packet[6] = 0;
        packet[7] = 1;
        packet.extend_from_slice(&encode_name("evil.com"));
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04]);
        packet.extend_from_slice(&[1, 2, 3, 4]);

        let query = {
            let mut q = vec![0u8; 12];
            q[4] = 0;
            q[5] = 1;
            q.extend_from_slice(&encode_name("example.com"));
            q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            q
        };
        let error = validate_response(&query, &packet).unwrap_err();
        assert!(error.to_string().contains("unrelated name"), "{error}");
    }

    #[test]
    fn error_replies_keep_question() {
        let failure = servfail(&query());
        let message = parse(&failure).expect("servfail parses");
        assert_eq!(message.header.rcode(), 2);
        assert_eq!(message.answers.len(), 0);
        assert_eq!(message.question().unwrap().name, "example.com");
        assert_eq!(parse(&refused(&query())).unwrap().header.rcode(), 5);
        assert_eq!(servfail(&[1, 2, 3]).len(), 12);
    }

    #[test]
    fn cache_key_ignores_id_and_flags() {
        let a = cache_key(&query());
        let mut other = query();
        other[0] = 0xab;
        other[1] = 0xcd;
        other[2] |= 0x01;
        assert_eq!(a, cache_key(&other));
        let aaa = cache_key(&build_query(1, "example.com", TYPE_AAAA));
        assert_ne!(a, aaa);
        assert_eq!(&a[..4], &[0, 0, 0, 0]);
        assert!(a.len() <= query().len());
    }

    #[test]
    fn encode_name_roundtrips() {
        let encoded = encode_name("example.com");
        assert_eq!(encoded[0], 7);
        assert_eq!(*encoded.last().unwrap(), 0);
        let mut packet = vec![0u8; 12];
        packet[4] = 0;
        packet[5] = 1;
        let mut tail = encode_name("www.example.org");
        tail.extend_from_slice(&[0x00, 0x1c, 0x00, 0x01]);
        packet.extend_from_slice(&tail);
        let message = parse(&packet).expect("parses");
        assert_eq!(message.question().unwrap().name, "www.example.org");
        assert_eq!(message.question().unwrap().qtype, TYPE_AAAA);
    }
}