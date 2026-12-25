//! TLS probes used by the per-host strategy detector.
//!
//! Each probe performs a real TLS handshake against `host:443` with a
//! ClientHello modified the same way the packet engine modifies it, while
//! `rustls` still verifies the server certificate against the original host
//! name. A strategy is considered working only when the handshake completes
//! and the certificate is valid for the original host.
//!
//! Probe sockets bind to an ephemeral local port and register it in
//! [`ProbePorts`]. The packet engine passes packets from those ports
//! untouched, so a probe can complete while the engine keeps processing its
//! queue (the engine itself is what the probe is testing).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use socket2::{Domain, Protocol, Socket, Type};
use webpki_roots::TLS_SERVER_ROOTS;

use crate::dpi::strategy::StrategyKind;
use crate::dpi::tls;

/// Local ports of in-flight probes, shared with the packet engine.
pub type ProbePorts = Arc<Mutex<HashSet<u16>>>;

/// Create an empty probe port registry.
pub fn new_probe_ports() -> ProbePorts {
    Arc::new(Mutex::new(HashSet::new()))
}

/// Removes the local port from the registry when the probe ends.
struct PortGuard {
    ports: ProbePorts,
    port: u16,
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        if let Ok(mut ports) = self.ports.lock() {
            ports.remove(&self.port);
        }
    }
}

/// Connect to `addr` from a socket bound to a fresh ephemeral port that is
/// registered in `ports` for the lifetime of the returned guard.
fn connect_probe(
    addr: SocketAddr,
    timeout: Duration,
    ports: &ProbePorts,
) -> Option<(TcpStream, PortGuard)> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).ok()?;
    let bind: SocketAddr = if addr.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    socket.bind(&bind.into()).ok()?;
    let port = socket.local_addr().ok()?.as_socket()?.port();
    if let Ok(mut set) = ports.lock() {
        set.insert(port);
    }
    let guard = PortGuard {
        ports: Arc::clone(ports),
        port,
    };
    if socket.connect_timeout(&addr.into(), timeout).is_err() {
        return None;
    }
    let stream: TcpStream = socket.into();
    Some((stream, guard))
}

/// Certificate verifier that checks the chain and the signature normally but
/// always validates the certificate against the *original* host name, even
/// when the ClientHello carries a modified SNI.
#[derive(Debug)]
struct OriginalNameVerifier {
    inner: Arc<WebPkiServerVerifier>,
    original: ServerName<'static>,
}

impl ServerCertVerifier for OriginalNameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.original,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Alternating-case form of a host name, matching [`tls::mixed_case_payload`].
fn mixed_case_host(host: &str) -> String {
    host.chars()
        .enumerate()
        .map(|(index, ch)| {
            if index % 2 == 0 {
                ch.to_ascii_uppercase()
            } else {
                ch.to_ascii_lowercase()
            }
        })
        .collect()
}

/// How a probe ClientHello is modified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    /// Send the ClientHello untouched (direct path).
    None,
    /// Alternate the case of the SNI host name.
    Case,
    /// Replace the SNI host name with a same-length unknown name.
    Alias,
    /// Split the ClientHello inside the SNI across two TCP segments.
    Split,
}

impl From<StrategyKind> for ProbeKind {
    fn from(kind: StrategyKind) -> Self {
        match kind {
            StrategyKind::Case => ProbeKind::Case,
            StrategyKind::Alias => ProbeKind::Alias,
            StrategyKind::Split => ProbeKind::Split,
            _ => ProbeKind::None,
        }
    }
}

/// Run a TLS handshake against `host:443` with the given ClientHello
/// modification. Returns true when the handshake completes and the server
/// certificate is valid for `host`.
pub fn probe(host: &str, kind: ProbeKind, timeout: Duration, ports: &ProbePorts) -> bool {
    let host = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .trim();
    if host.is_empty() {
        return false;
    }
    let Ok(original) = ServerName::try_from(host.to_string()) else {
        return false;
    };
    // For case/alias the modified SNI must be part of the handshake
    // transcript, so it is given to rustls as the server name. The
    // certificate is still validated against the original host below.
    let probe_name = match kind {
        ProbeKind::Case => match ServerName::try_from(mixed_case_host(host)) {
            Ok(name) => name,
            Err(_) => return false,
        },
        ProbeKind::Alias => match ServerName::try_from("a".repeat(host.len())) {
            Ok(name) => name,
            Err(_) => return false,
        },
        ProbeKind::None | ProbeKind::Split => original.clone(),
    };

    let mut roots = RootCertStore::empty();
    roots.extend(TLS_SERVER_ROOTS.iter().cloned());
    // The ring provider is the only one enabled in Cargo.toml; the
    // deprecation notice is about post-quantum support, which probes do not
    // need.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(verifier) =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()
    else {
        return false;
    };
    let Ok(builder) = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
    else {
        return false;
    };
    let config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(OriginalNameVerifier {
            inner: verifier,
            original: original.clone(),
        }))
        .with_no_client_auth();
    let Ok(mut conn) = ClientConnection::new(Arc::new(config), probe_name) else {
        return false;
    };

    // Capture the ClientHello rustls wants to send.
    let mut hello = Vec::new();
    let mut guard = 0;
    while conn.wants_write() && guard < 8 {
        if conn.write_tls(&mut hello).is_err() {
            return false;
        }
        guard += 1;
    }
    if hello.is_empty() {
        return false;
    }
    let parsed = tls::parse_client_hello(&hello);

    let addrs: Vec<_> = match (host, 443u16).to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(_) => return false,
    };
    if addrs.is_empty() {
        return false;
    }
    let mut stream = None;
    for addr in addrs {
        if let Some(pair) = connect_probe(addr, timeout, ports) {
            stream = Some(pair);
            break;
        }
    }
    let Some((mut stream, _port_guard)) = stream else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);

    if kind == ProbeKind::Split {
        let Some(position) = parsed.as_ref().and_then(tls::split_position) else {
            return false;
        };
        if position == 0 || position >= hello.len() {
            return false;
        }
        if stream.write_all(&hello[..position]).is_err() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
        if stream.write_all(&hello[position..]).is_err() {
            return false;
        }
    } else if stream.write_all(&hello).is_err() {
        return false;
    }

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 16384];
    while Instant::now() < deadline {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                // `Read for &[u8]` advances the slice itself, so `read_tls`
                // consumes the bytes we just fed it.
                let mut cursor: &[u8] = &buf[..n];
                while !cursor.is_empty() {
                    let used = match conn.read_tls(&mut cursor) {
                        Ok(used) => used,
                        Err(_) => return false,
                    };
                    if used == 0 {
                        break;
                    }
                    match conn.process_new_packets() {
                        Ok(_) => {
                            // TLS 1.3: the client must send its Finished
                            // message before the handshake is complete.
                            if !flush_tls(&mut conn, &mut stream) {
                                return false;
                            }
                            if !conn.is_handshaking() {
                                return true;
                            }
                        }
                        Err(_) => return false,
                    }
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => return false,
        }
    }
    !conn.is_handshaking()
}

/// Send any bytes rustls queued (for example the TLS 1.3 client Finished).
fn flush_tls(conn: &mut ClientConnection, stream: &mut TcpStream) -> bool {
    let mut out = Vec::new();
    let mut guard = 0;
    while conn.wants_write() && guard < 8 {
        if conn.write_tls(&mut out).is_err() {
            return false;
        }
        guard += 1;
    }
    if out.is_empty() {
        return true;
    }
    stream.write_all(&out).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_invalid_hosts() {
        let ports = new_probe_ports();
        assert!(!probe("", ProbeKind::None, Duration::from_millis(50), &ports));
        assert!(!probe(" ", ProbeKind::Case, Duration::from_millis(50), &ports));
        assert!(!probe(
            "bad host name",
            ProbeKind::Alias,
            Duration::from_millis(50),
            &ports
        ));
        assert!(ports.lock().unwrap().is_empty());
    }

    #[test]
    fn maps_strategy_kinds_to_probe_kinds() {
        assert_eq!(ProbeKind::from(StrategyKind::Case), ProbeKind::Case);
        assert_eq!(ProbeKind::from(StrategyKind::Alias), ProbeKind::Alias);
        assert_eq!(ProbeKind::from(StrategyKind::Split), ProbeKind::Split);
        assert_eq!(ProbeKind::from(StrategyKind::None), ProbeKind::None);
    }

    #[test]
    fn probe_ports_are_released_after_a_failed_connection() {
        let ports = new_probe_ports();
        // Port 9 (discard) on localhost usually refuses or times out quickly.
        let addr = SocketAddr::from(([127, 0, 0, 1], 9));
        let _ = connect_probe(addr, Duration::from_millis(50), &ports);
        assert!(
            ports.lock().unwrap().is_empty(),
            "the probe port must be removed when the connection ends"
        );
    }

    /// Live network check (run with `cargo test live_probe -- --ignored
    /// --nocapture`). Verifies that the probe really distinguishes direct
    /// hosts from blocked ones and picks the expected technique.
    #[test]
    #[ignore]
    fn live_probe_detects_strategies() {
        let timeout = Duration::from_secs(3);
        let ports = new_probe_ports();
        let checks = [
            ("www.google.com", ProbeKind::None, true),
            ("www.youtube.com", ProbeKind::None, false),
            ("www.youtube.com", ProbeKind::Case, true),
            ("www.youtube.com", ProbeKind::Alias, true),
            ("discord.com", ProbeKind::None, false),
            ("discord.com", ProbeKind::Case, false),
            ("discord.com", ProbeKind::Alias, true),
            ("gateway.discord.gg", ProbeKind::Alias, true),
            ("cdn.discordapp.com", ProbeKind::Alias, true),
        ];
        for (host, kind, expected) in checks {
            let got = probe(host, kind, timeout, &ports);
            println!("{host:22} {kind:?}: {got}");
            assert_eq!(got, expected, "{host} with {kind:?}");
        }
        assert!(ports.lock().unwrap().is_empty());
    }
}
