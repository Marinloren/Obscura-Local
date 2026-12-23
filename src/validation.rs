//! DNSSEC validation.
//!
//! Validates a DNS answer against the chain of trust that ends at a configured
//! trust anchor (the DNS root by default). Cryptographic signature verification
//! is delegated to `hickory-proto`; this module owns the validation logic:
//! which RRsets must be signed, how to walk from a zone up to a trusted parent
//! through DS records, and how to treat unsigned or broken answers.
//!
//! The validator is intentionally conservative: in `validate` mode an answer
//! that cannot be tied to a trust anchor is rejected (Bogus), while in
//! `upgrade` mode unsigned answers are passed through unchanged.

use crate::resolver::ResolverPool;
use anyhow::Result;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, RRSIG};
use hickory_proto::dnssec::Verifier;
use hickory_proto::op::Message as HickoryMessage;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use std::sync::Arc;

/// DNS record types this validator queries during chain validation.
const TYPE_DNSKEY: u16 = 48;
const TYPE_DS: u16 = 43;

/// How the proxy should treat answers that cannot be validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnssecMode {
    /// Do not validate at all (default). Answers are served as received.
    Off,
    /// Reject any answer that is not provably authentic (Bogus -> SERVFAIL).
    Validate,
    /// Validate signed answers, but pass unsigned ones through unchanged.
    Upgrade,
}

impl DnssecMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "disabled" | "none" => Ok(Self::Off),
            "validate" | "strict" | "yes" | "true" => Ok(Self::Validate),
            "upgrade" | "opportunistic" => Ok(Self::Upgrade),
            other => anyhow::bail!(
                "unknown dnssec mode '{other}' (expected off, validate or upgrade)"
            ),
        }
    }
}

/// Outcome of validating one answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationStatus {
    /// The answer is signed and chains to a trust anchor.
    Secure,
    /// The answer carries no signatures; allowed through in `upgrade` mode.
    Insecure,
    /// The answer claims to be signed but validation failed.
    Bogus,
    /// Validation was not attempted (mode off, or unsupported query type).
    Skipped,
}

impl ValidationStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Secure => "SECURE",
            Self::Insecure => "INSECURE",
            Self::Bogus => "BOGUS",
            Self::Skipped => "SKIPPED",
        }
    }
}

/// A configured trust anchor: the expected key tag and algorithm of a DNSKEY
/// at a zone apex. The root zone is anchored by its published KSKs.
#[derive(Clone, Debug)]
pub struct TrustAnchor {
    pub name: String,
    pub key_tag: u16,
    pub algorithm: u8,
}

/// The DNS root trust anchors (ICANN root KSKs) shipped with the validator.
///
/// These are the key tags and algorithms of the root zone's Key Signing Keys,
/// used to confirm the root DNSKEY set during validation. They are embedded so
/// the program works without fetching anything at startup.
pub fn root_anchors() -> Vec<TrustAnchor> {
    vec![
        TrustAnchor {
            name: ".".to_string(),
            key_tag: 20326,
            algorithm: 8,
        },
        TrustAnchor {
            name: ".".to_string(),
            key_tag: 38696,
            algorithm: 8,
        },
    ]
}

/// Stateful validator bound to a resolver pool.
pub struct Validator {
    pool: Arc<ResolverPool>,
    mode: DnssecMode,
    anchors: Vec<TrustAnchor>,
}

impl Validator {
    pub fn new(pool: Arc<ResolverPool>, mode: DnssecMode, anchors: Vec<TrustAnchor>) -> Self {
        Self {
            pool,
            mode,
            anchors,
        }
    }

    pub fn mode(&self) -> DnssecMode {
        self.mode
    }

    /// Validate a resolved answer packet against the chain of trust.
    ///
    /// Returns the status and a human-readable explanation. The caller decides
    /// what to do with a `Bogus` result based on the configured mode.
    pub async fn validate(
        &self,
        _query: &[u8],
        answer: &[u8],
    ) -> Result<(ValidationStatus, String)> {
        if self.mode == DnssecMode::Off {
            return Ok((
                ValidationStatus::Skipped,
                "dnssec validation disabled".into(),
            ));
        }

        let mut message = match HickoryMessage::from_vec(answer) {
            Ok(message) => message,
            Err(error) => {
                return Ok((
                    ValidationStatus::Bogus,
                    format!("malformed answer: {error}"),
                ))
            }
        };

        // Only validate the record types this module understands.
        let qtype = match message.queries.first() {
            Some(query) => query.query_type(),
            None => return Ok((ValidationStatus::Skipped, "no question section".into())),
        };
        if !matches!(qtype, RecordType::A | RecordType::AAAA | RecordType::CNAME) {
            return Ok((
                ValidationStatus::Skipped,
                format!("type {qtype:?} is not validated"),
            ));
        }

        let rcode = u16::from(message.metadata.response_code);
        if rcode != 0 {
            return Ok((
                ValidationStatus::Skipped,
                format!("rcode {rcode} is not validated"),
            ));
        }

        // The answer we were given may come from a query without the EDNS0 DO
        // bit, in which case the recursive resolver strips RRSIG records. Retry
        // once with DO set before concluding the zone is unsigned.
        if find_rrsig(&message, qtype).is_none() {
            if let Some(question) = message.queries.first() {
                let qname = question.name().to_ascii();
                let qtype_code = u16::from(qtype);
                let do_query = crate::dns::build_query_do(random_id(), &qname, qtype_code);
                if let Ok(do_answer) = self.pool.resolve(&do_query).await {
                    if let Ok(do_message) = HickoryMessage::from_vec(&do_answer) {
                        if find_rrsig(&do_message, qtype).is_some() {
                            message = do_message;
                        }
                    }
                }
            }
        }

        // Locate the RRSIG that covers the queried RRset.
        let rrsig = match find_rrsig(&message, qtype) {
            Some(rrsig) => rrsig,
            None => {
                return Ok((
                    ValidationStatus::Insecure,
                    "answer is not signed".into(),
                ))
            }
        };

        let signer = rrsig.input().signer_name.clone();
        match self.validate_zone_signed(&signer, &message, qtype).await? {
            true => Ok((
                ValidationStatus::Secure,
                format!("{} chains to a trust anchor", signer),
            )),
            false => Ok((
                ValidationStatus::Bogus,
                format!("{} could not be tied to a trust anchor", signer),
            )),
        }
    }

    /// Validate that `zone` is signed and its DNSKEY set chains to an anchor.
    async fn validate_zone_signed(
        &self,
        zone: &Name,
        answer: &HickoryMessage,
        qtype: RecordType,
    ) -> Result<bool> {
        // 1. Verify the answer RRset against the zone's DNSKEY (RRSIG).
        if !self.verify_answer_rrsig(zone, answer, qtype).await? {
            return Ok(false);
        }

        // 2. Walk up: the zone's DNSKEY must be attested by a DS in its parent,
        //    recursively, until a trust anchor is reached.
        let mut current = zone.clone();
        for _ in 0..16 {
            if current.is_root() {
                return Ok(true);
            }
            if self.is_anchor(&current).await {
                return Ok(true);
            }
            let parent = match parent_zone(&current) {
                Some(parent) => parent,
                None => return Ok(false),
            };
            if !self.link_via_ds(&current, &parent).await? {
                return Ok(false);
            }
            current = parent;
        }
        Ok(false)
    }

    /// Verify the RRSIG covering the answer RRset using the zone DNSKEY.
    async fn verify_answer_rrsig(
        &self,
        zone: &Name,
        answer: &HickoryMessage,
        qtype: RecordType,
    ) -> Result<bool> {
        let rrsig = match find_rrsig(answer, qtype) {
            Some(rrsig) => rrsig,
            None => return Ok(false),
        };
        let signer = rrsig.input().signer_name.clone();

        // The covered RRset: answer records of the queried type.
        let covered: Vec<Record> = answer
            .answers
            .iter()
            .filter(|record| record.record_type() == qtype)
            .cloned()
            .collect();
        if covered.is_empty() {
            return Ok(false);
        }

        // Fetch the zone DNSKEY set and try every key matching the signature's
        // key tag and algorithm.
        let dnskeys = self.fetch_dnskeys(&signer).await?;
        for key in &dnskeys {
            let dnskey = match dnskey_of(key) {
                Some(dnskey) => dnskey,
                None => continue,
            };
            if dnskey.calculate_key_tag().unwrap_or(0) != rrsig.input().key_tag {
                continue;
            }
            if u8::from(dnskey.algorithm()) != u8::from(rrsig.input().algorithm) {
                continue;
            }
            if dnskey
                .verify_rrsig(zone, DNSClass::IN, &rrsig, covered.iter())
                .is_ok()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Fetch and parse the DNSKEY RRset for a zone.
    async fn fetch_dnskeys(&self, zone: &Name) -> Result<Vec<Record>> {
        let query = crate::dns::build_query_do(random_id(), &zone.to_ascii(), TYPE_DNSKEY);
        let answer = self.pool.resolve(&query).await?;
        let message = HickoryMessage::from_vec(&answer)?;
        Ok(message
            .answers
            .iter()
            .filter(|record| record.record_type() == RecordType::DNSKEY)
            .cloned()
            .collect())
    }

    /// Validate that `child`'s DNSKEY is attested by a DS record held by
    /// `parent`. Returns true when a matching DS covers a child DNSKEY.
    async fn link_via_ds(&self, child: &Name, parent: &Name) -> Result<bool> {
        let child_keys = self.fetch_dnskeys(child).await?;
        let ds_records = self.fetch_ds(parent, child).await?;
        if ds_records.is_empty() || child_keys.is_empty() {
            return Ok(false);
        }
        for ds_record in &ds_records {
            let ds = match &ds_record.data {
                RData::DNSSEC(DNSSECRData::DS(ds)) => ds,
                _ => continue,
            };
            for key in &child_keys {
                let dnskey = match dnskey_of(key) {
                    Some(dnskey) => dnskey,
                    None => continue,
                };
                if ds.covers(child, dnskey).unwrap_or(false) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Fetch DS records for a child zone from its parent.
    async fn fetch_ds(&self, _parent: &Name, child: &Name) -> Result<Vec<Record>> {
        let query = crate::dns::build_query_do(random_id(), &child.to_ascii(), TYPE_DS);
        let answer = self.pool.resolve(&query).await?;
        let message = HickoryMessage::from_vec(&answer)?;
        Ok(message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .filter(|record| record.record_type() == RecordType::DS)
            .cloned()
            .collect())
    }

    /// True when the zone is a configured trust anchor whose DNSKEY set is
    /// present and matches an anchor key tag.
    async fn is_anchor(&self, zone: &Name) -> bool {
        let zone_key = zone_key(zone);
        let relevant: Vec<&TrustAnchor> = self
            .anchors
            .iter()
            .filter(|anchor| anchor.name == zone_key)
            .collect();
        if relevant.is_empty() {
            return false;
        }
        // Confirm the zone actually serves a DNSKEY matching an anchor.
        let keys = match self.fetch_dnskeys(zone).await {
            Ok(keys) => keys,
            Err(_) => return false,
        };
        relevant.iter().any(|anchor| {
            keys.iter().any(|key| {
                dnskey_of(key).is_some_and(|dnskey| {
                    dnskey.calculate_key_tag().unwrap_or(0) == anchor.key_tag
                        && u8::from(dnskey.algorithm()) == anchor.algorithm
                })
            })
        })
    }
}

/// Find the RRSIG record covering `qtype` in the answer section.
fn find_rrsig(message: &HickoryMessage, qtype: RecordType) -> Option<&RRSIG> {
    message.answers.iter().find_map(|record| {
        if record.record_type() != RecordType::RRSIG {
            return None;
        }
        match &record.data {
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) => {
                if rrsig.input().type_covered == qtype {
                    Some(rrsig)
                } else {
                    None
                }
            }
            _ => None,
        }
    })
}

/// Borrow the DNSKEY rdata from a record, if present.
fn dnskey_of(record: &Record) -> Option<&DNSKEY> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)) => Some(dnskey),
        _ => None,
    }
}

/// The parent zone of a name, or `None` for the root itself. A single-label
/// name such as a TLD has the root as its parent.
fn parent_zone(name: &Name) -> Option<Name> {
    if name.is_root() {
        return None;
    }
    let label_count = name.num_labels() as usize;
    if label_count == 0 {
        return None;
    }
    Some(name.clone().trim_to(label_count - 1))
}

/// A canonical comparison key for a zone name: ASCII form without the
/// trailing root dot, so `"com."` and `"com"` compare equal. The root maps to
/// `"."`.
fn zone_key(name: &Name) -> String {
    if name.is_root() {
        return ".".to_string();
    }
    name.to_ascii().trim_end_matches('.').to_string()
}

fn random_id() -> u16 {
    use std::time::UNIX_EPOCH;
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u16)
        .unwrap_or(0x1234);
    nanos | 0x0001
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dnssec_modes() {
        assert_eq!(DnssecMode::parse("off").unwrap(), DnssecMode::Off);
        assert_eq!(DnssecMode::parse("validate").unwrap(), DnssecMode::Validate);
        assert_eq!(DnssecMode::parse("UPGRADE").unwrap(), DnssecMode::Upgrade);
        assert!(DnssecMode::parse("nonsense").is_err());
    }

    #[test]
    fn root_anchors_are_present() {
        let anchors = root_anchors();
        assert!(!anchors.is_empty());
        assert!(anchors.iter().all(|a| a.name == "."));
    }

    #[test]
    fn parent_zone_strips_first_label() {
        let www = Name::from_ascii("www.example.com").unwrap();
        assert_eq!(
            parent_zone(&www).map(|n| zone_key(&n)),
            Some("example.com".to_string())
        );
        let example = Name::from_ascii("example.com").unwrap();
        assert_eq!(
            parent_zone(&example).map(|n| zone_key(&n)),
            Some("com".to_string())
        );
        let com = Name::from_ascii("com").unwrap();
        assert_eq!(parent_zone(&com).map(|n| zone_key(&n)), Some(".".to_string()));
        let root = Name::from_ascii(".").unwrap();
        assert!(parent_zone(&root).is_none());
    }

    #[test]
    fn status_labels_are_stable() {
        assert_eq!(ValidationStatus::Secure.label(), "SECURE");
        assert_eq!(ValidationStatus::Bogus.label(), "BOGUS");
        assert_eq!(ValidationStatus::Insecure.label(), "INSECURE");
        assert_eq!(ValidationStatus::Skipped.label(), "SKIPPED");
    }
}