//! Local DPI circumvention engine.
//!
//! This module implements the "path B" approach: instead of routing traffic
//! through an external node, it desynchronises the TLS handshake from the
//! deep packet inspection (DPI) middlebox by splitting or disguising the
//! ClientHello at the packet level. The design is local-only and therefore
//! cannot bypass IP-based blocking; it targets SNI/DPI filtering only.
//!
//! Layers:
//! - [`packet`]: IPv4/TCP header parsing and checksum recalculation.
//! - [`tls`]: TLS record and ClientHello parsing, SNI extraction.
//! - [`strategy`]: the set of desynchronisation strategies.
//! - [`engine`]: orchestration, statistics and the auto-probe selector.
//! - [`windivert`]: Windows packet backend (only on Windows).

pub mod engine;
pub mod packet;
pub mod probe;
pub mod strategy;
pub mod tls;

#[cfg(windows)]
pub mod windivert;