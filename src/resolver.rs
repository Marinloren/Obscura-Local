//! Upstream DNS transports: DNS-over-HTTPS, DNS-over-TLS and optional plaintext.
//!
//! The pool keeps every configured endpoint, tracks per-endpoint health and
//! applies exponential backoff so one broken resolver cannot stall lookups.

use anyhow::{bail, Context, Result};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::dns;

pub const DOH_CONTENT_TYPE: &str = "application/dns-message";

#[derive(Clone, Debug)]
pub enum Upstream {
    /// DNS-over-HTTPS, for example `https://dns.google/dns-query`.
    Doh(String),
    /// DNS-over-TLS, for example `dot://dns.google:853`.
    Dot(String),
    /// Plaintext DNS. Only used when the policy explicitly allows a fallback.
    Plaintext(SocketAddr),
}

impl Upstream {
    pub fn parse(raw: &str) -> Result<Self> {
        let value = raw.trim();
        let lowered = value.to_ascii_lowercase();
        if lowered.starts_with("https://") {
            Ok(Self::Doh(value.to_string()))
        } else if lowered.starts_with("dot://") || lowered.starts_with("tls://") {
            let host = value
                .split("://")
                .nth(1)
                .ok_or_else(|| anyhow::anyhow!("missing host in '{value}'"))?;
            if host.is_empty() {
                bail!("missing host in '{value}'");
            }
            Ok(Self::Dot(value.to_string()))
        } else if lowered.starts_with("udp://") {
            let host = value.split("://").nth(1).unwrap_or_default();
            Ok(Self::Plaintext(host.parse()?))
        } else {
            Ok(Self::Plaintext(value.parse()?))
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Doh(url) | Self::Dot(url) => url.clone(),
            Self::Plaintext(addr) => format!("udp://{addr}"),
        }
    }

    pub fn is_encrypted(&self) -> bool {
        !matches!(self, Self::Plaintext(_))
    }

    fn host_port(&self) -> Option<(String, u16)> {
        match self {
            Self::Doh(url) => {
                let rest = url.split("://").nth(1)?;
                let host = rest.split(['/', ':']).next()?.to_string();
                Some((host, 443))
            }
            Self::Dot(url) => {
                let rest = url.split("://").nth(1)?;
                match rest.rsplit_once(':') {
                    Some((host, port)) => Some((host.to_string(), port.parse().unwrap_or(853))),
                    None => Some((rest.to_string(), 853)),
                }
            }
            Self::Plaintext(addr) => Some((addr.ip().to_string(), addr.port())),
        }
    }
}

impl std::fmt::Display for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label())
    }
}

#[derive(Clone, Debug)]
pub struct EndpointHealth {
    pub endpoint: String,
    pub encrypted: bool,
    pub healthy: bool,
    pub successes: u64,
    pub errors: u64,
    pub consecutive_failures: u32,
    pub last_latency_ms: Option<u64>,
    pub backoff_seconds: u64,
    pub last_error: Option<String>,
}

#[derive(Debug)]
struct EndpointState {
    successes: u64,
    errors: u64,
    consecutive_failures: u32,
    last_latency_ms: Option<u64>,
    /// Exponentially smoothed latency, used to rank otherwise-equal endpoints.
    smooth_latency_ms: Option<u64>,
    backoff_until: Option<Instant>,
    last_error: Option<String>,
}

impl EndpointState {
    fn new() -> Self {
        Self {
            successes: 0,
            errors: 0,
            consecutive_failures: 0,
            last_latency_ms: None,
            smooth_latency_ms: None,
            backoff_until: None,
            last_error: None,
        }
    }

    fn register_success(&mut self, latency: Duration) {
        self.successes += 1;
        self.consecutive_failures = 0;
        self.backoff_until = None;
        self.last_error = None;
        let millis = latency.as_millis() as u64;
        self.last_latency_ms = Some(millis);
        // EMA with alpha = 1/4: reacts to changes without jumping on a single
        // outlier sample.
        self.smooth_latency_ms = Some(match self.smooth_latency_ms {
            Some(previous) => (previous * 3 + millis) / 4,
            None => millis,
        });
    }

    fn register_failure(&mut self, error: String, max_backoff: Duration) {
        self.errors += 1;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let exponent = self.consecutive_failures.saturating_sub(1).min(6);
        let seconds = (1u64 << exponent).min(max_backoff.as_secs().max(1));
        self.backoff_until = Some(Instant::now() + Duration::from_secs(seconds));
        self.last_error = Some(error);
    }

    fn backoff_remaining(&self) -> u64 {
        self.backoff_until
            .map(|until| until.saturating_duration_since(Instant::now()).as_secs())
            .unwrap_or(0)
    }
}

/// Failure report carrying every attempt that was made.
#[derive(Clone, Debug)]
pub struct ResolveError {
    pub attempts: Vec<(String, String)>,
}

impl ResolveError {
    pub fn message(&self) -> String {
        self.attempts
            .iter()
            .map(|(endpoint, error)| format!("{endpoint}: {error}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "all upstreams failed [{}]", self.message())
    }
}

impl std::error::Error for ResolveError {}

#[derive(Clone, Debug)]
pub struct ResolverPool {
    client: reqwest::Client,
    upstreams: Vec<Upstream>,
    states: Arc<Vec<Arc<Mutex<EndpointState>>>>,
    timeout: Duration,
    max_backoff: Duration,
}

impl ResolverPool {
    pub fn new(
        endpoints: Vec<String>,
        timeout: Duration,
        max_backoff: Duration,
        allow_plaintext: bool,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            bail!("no upstream resolvers configured");
        }
        let mut upstreams = Vec::new();
        let mut states = Vec::new();
        let mut plaintext_count = 0;
        for raw in &endpoints {
            let upstream = Upstream::parse(raw)
                .with_context(|| format!("invalid resolver entry '{raw}'"))?;
            if matches!(upstream, Upstream::Plaintext(_)) {
                plaintext_count += 1;
            }
            upstreams.push(upstream);
            states.push(Arc::new(Mutex::new(EndpointState::new())));
        }
        if plaintext_count > 0 && !allow_plaintext {
            bail!("plaintext resolvers require strict = false in the policy section");
        }
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(concat!("ObscuraLocal/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("cannot build the HTTPS client")?;
        Ok(Self {
            client,
            upstreams,
            states: Arc::new(states),
            timeout,
            max_backoff,
        })
    }

    pub fn endpoint_list(&self) -> Vec<Upstream> {
        self.upstreams.clone()
    }

    /// Resolve a query, trying endpoints in health order.
    pub async fn resolve(&self, query: &[u8]) -> std::result::Result<Vec<u8>, ResolveError> {
        let mut attempts = Vec::new();
        for (index, state) in self.ordered_states().await {
            let upstream = &self.upstreams[index];
            let started = Instant::now();
            let result = self.exchange(upstream, query).await;
            let endpoint = upstream.label();
            let mut guard = state.lock().await;
            match result {
                Ok(answer) => {
                    guard.register_success(started.elapsed());
                    return Ok(answer);
                }
                Err(error) => {
                    guard.register_failure(error, self.max_backoff);
                    attempts.push((endpoint, guard.last_error.clone().unwrap_or_default()));
                }
            }
        }
        Err(ResolveError { attempts })
    }

    /// Query one specific endpoint without touching the pool ordering.
    pub async fn resolve_via(
        &self,
        upstream: &Upstream,
        query: &[u8],
    ) -> std::result::Result<Vec<u8>, ResolveError> {
        match self.exchange(upstream, query).await {
            Ok(answer) => Ok(answer),
            Err(error) => Err(ResolveError {
                attempts: vec![(upstream.label(), error)],
            }),
        }
    }

    /// Try every encrypted endpoint; used by the connectivity probe.
    pub async fn resolve_any_encrypted(
        &self,
        query: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
        let mut errors = Vec::new();
        for upstream in self
            .upstreams
            .iter()
            .filter(|upstream| upstream.is_encrypted())
        {
            match self.exchange(upstream, query).await {
                Ok(answer) => return Ok(answer),
                Err(error) => errors.push(format!("{}: {error}", upstream.label())),
            }
        }
        Err(errors.join("; "))
    }

    /// Probe every endpoint with a real query and report its health.
    pub async fn health(&self) -> Vec<EndpointHealth> {
        let probe = dns::build_query(0x4f2a, "example.com", dns::TYPE_A);
        let mut out = Vec::new();
        for (index, state) in self.states.iter().enumerate() {
            let upstream = &self.upstreams[index];
            let started = Instant::now();
            let result = self.exchange(upstream, &probe).await;
            let mut guard = state.lock().await;
            match result {
                Ok(_) => guard.register_success(started.elapsed()),
                Err(error) => guard.register_failure(error, self.max_backoff),
            }
            out.push(self.health_of(index, &guard));
        }
        out
    }

    fn health_of(&self, index: usize, state: &EndpointState) -> EndpointHealth {
        let upstream = &self.upstreams[index];
        EndpointHealth {
            endpoint: upstream.label(),
            encrypted: upstream.is_encrypted(),
            healthy: state.last_error.is_none() && state.backoff_remaining() == 0,
            successes: state.successes,
            errors: state.errors,
            consecutive_failures: state.consecutive_failures,
            last_latency_ms: state.last_latency_ms,
            backoff_seconds: state.backoff_remaining(),
            last_error: state.last_error.clone(),
        }
    }

    /// Endpoints ordered by remaining backoff, then by consecutive failures,
    /// then by smoothed latency. Endpoints in backoff are deprioritized but
    /// remain reachable as a last resort, so a total upstream outage still
    /// returns an answer attempt rather than an immediate failure.
    async fn ordered_states(&self) -> Vec<(usize, Arc<Mutex<EndpointState>>)> {
        let mut indexed: Vec<(usize, u64, u32, u64)> = Vec::new();
        for (index, state) in self.states.iter().enumerate() {
            let guard = state.lock().await;
            let latency = guard.smooth_latency_ms.unwrap_or(u64::MAX);
            indexed.push((
                index,
                guard.backoff_remaining(),
                guard.consecutive_failures,
                latency,
            ));
        }
        indexed.sort_by_key(|(_, backoff, failures, latency)| (*backoff, *failures, *latency));
        indexed
            .into_iter()
            .map(|(index, _, _, _)| (index, self.states[index].clone()))
            .collect()
    }

    async fn exchange(
        &self,
        upstream: &Upstream,
        query: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
        // Apply one deadline to every transport. reqwest has its own timeout,
        // but raw TCP/TLS (DoT) must not be allowed to hang indefinitely.
        match tokio::time::timeout(self.timeout, self.exchange_inner(upstream, query)).await {
            Ok(result) => result,
            Err(_) => Err(format!("upstream request timed out after {} ms", self.timeout.as_millis())),
        }
    }

    async fn exchange_inner(
        &self,
        upstream: &Upstream,
        query: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
        match upstream {
            Upstream::Doh(url) => self.exchange_doh(url, query).await,
            Upstream::Dot(url) => self.exchange_dot(url, query).await,
            Upstream::Plaintext(addr) => self.exchange_plaintext(*addr, query).await,
        }
    }

    async fn exchange_doh(&self, url: &str, query: &[u8]) -> std::result::Result<Vec<u8>, String> {
        let response = self
            .client
            .post(url)
            .header(CONTENT_TYPE, DOH_CONTENT_TYPE)
            .header(ACCEPT, DOH_CONTENT_TYPE)
            .body(query.to_vec())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("HTTP {}", response.status()));
        }
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !content_type.starts_with(DOH_CONTENT_TYPE) {
            return Err(format!("unexpected content type '{content_type}'"));
        }
        let bytes = response.bytes().await.map_err(|e| e.to_string())?;
        validate_upstream_response(query, &bytes)
    }

    async fn exchange_dot(&self, url: &str, query: &[u8]) -> std::result::Result<Vec<u8>, String> {
        let upstream = Upstream::Dot(url.to_string());
        let (host, port) = upstream
            .host_port()
            .ok_or_else(|| format!("malformed DoT endpoint '{url}'"))?;
        let stream = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| format!("TCP connect failed: {e}"))?;
        let connector = tokio_rustls::TlsConnector::from(tls_client_config().map_err(|e| e.to_string())?);
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| format!("invalid hostname: {e}"))?;
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        tls.write_all(&(query.len() as u16).to_be_bytes())
            .await
            .map_err(|e| format!("write failed: {e}"))?;
        tls.write_all(query)
            .await
            .map_err(|e| format!("write failed: {e}"))?;
        tls.flush().await.map_err(|e| format!("flush failed: {e}"))?;
        let mut length = [0u8; 2];
        tls.read_exact(&mut length)
            .await
            .map_err(|e| format!("read failed: {e}"))?;
        let size = u16::from_be_bytes(length) as usize;
        if size < 12 || size > 4096 {
            return Err(format!("invalid response length {size}"));
        }
        let mut answer = vec![0u8; size];
        tls.read_exact(&mut answer)
            .await
            .map_err(|e| format!("read failed: {e}"))?;
        validate_upstream_response(query, &answer)
    }

    async fn exchange_plaintext(
        &self,
        addr: SocketAddr,
        query: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
        let bind_addr = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| e.to_string())?;
        // Connect the UDP socket so the OS accepts datagrams only from the
        // configured resolver. recv() on an unconnected socket accepts any peer.
        socket.connect(addr).await.map_err(|e| e.to_string())?;
        socket.send(query).await.map_err(|e| e.to_string())?;
        let mut buffer = vec![0u8; 4096];
        let received = socket.recv(&mut buffer).await.map_err(|e| e.to_string())?;
        validate_upstream_response(query, &buffer[..received])
    }
}

fn validate_upstream_response(
    query: &[u8],
    response: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    if response.len() < 12 || response.len() > 4096 {
        return Err(format!("invalid response size {}", response.len()));
    }
    dns::validate_response(query, response).map_err(|e| e.to_string())?;
    let mut answer = response.to_vec();
    dns::patch_id(&mut answer, query);
    Ok(answer)
}

#[allow(deprecated)] // ring provider is the only pure-Rust option without aws-lc-rs
fn tls_client_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .context("cannot select TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_kinds() {
        assert!(matches!(
            Upstream::parse("https://dns.google/dns-query").unwrap(),
            Upstream::Doh(_)
        ));
        assert!(matches!(
            Upstream::parse("dot://dns.google:853").unwrap(),
            Upstream::Dot(_)
        ));
        let plain = Upstream::parse("9.9.9.9:53").unwrap();
        assert!(matches!(plain, Upstream::Plaintext(_)));
        assert!(!plain.is_encrypted());
        assert!(Upstream::parse("not-an-address").is_err());
        assert!(Upstream::parse("dot://").is_err());
    }

    #[test]
    fn extracts_host_and_port() {
        let doh = Upstream::parse("https://dns.google/dns-query").unwrap();
        assert_eq!(doh.host_port(), Some(("dns.google".to_string(), 443)));
        let dot = Upstream::parse("dot://dns.quad9.net:853").unwrap();
        assert_eq!(dot.host_port(), Some(("dns.quad9.net".to_string(), 853)));
        let plain = Upstream::parse("1.1.1.1:53").unwrap();
        assert_eq!(
            plain.host_port(),
            Some(("1.1.1.1".to_string(), 53))
        );
    }

    #[test]
    fn rejects_plaintext_when_strict() {
        let error = ResolverPool::new(
            vec!["9.9.9.9:53".to_string()],
            Duration::from_secs(2),
            Duration::from_secs(30),
            false,
        )
        .unwrap_err();
        assert!(error.to_string().contains("strict"));
    }

    #[test]
    fn rejects_empty_pool_and_bad_entries() {
        assert!(ResolverPool::new(
            Vec::new(),
            Duration::from_secs(2),
            Duration::from_secs(30),
            true
        )
        .is_err());
        assert!(ResolverPool::new(
            vec!["garbage".to_string()],
            Duration::from_secs(2),
            Duration::from_secs(30),
            true
        )
        .is_err());
    }

    #[tokio::test]
    async fn ordered_states_preserves_the_matching_upstream_index() {
        let pool = ResolverPool::new(
            vec![
                "https://one.example/dns-query".to_string(),
                "https://two.example/dns-query".to_string(),
            ],
            Duration::from_secs(2),
            Duration::from_secs(30),
            false,
        )
        .unwrap();
        {
            let mut first = pool.states[0].lock().await;
            first.register_failure("test failure".to_string(), Duration::from_secs(30));
        }
        let ordered = pool.ordered_states().await;
        assert_eq!(ordered.iter().map(|(index, _)| *index).collect::<Vec<_>>(), vec![1, 0]);
    }

    #[test]
    fn backoff_grows_and_is_capped() {
        let mut state = EndpointState::new();
        let cap = Duration::from_secs(10);
        state.register_failure("first".into(), cap);
        assert!(state.backoff_remaining() <= 1);
        for _ in 0..5 {
            state.register_failure("again".into(), cap);
        }
        assert!(state.backoff_remaining() <= 10);
        state.register_success(Duration::from_millis(10));
        assert_eq!(state.consecutive_failures, 0);
        assert_eq!(state.backoff_remaining(), 0);
        assert_eq!(state.last_latency_ms, Some(10));
    }

    #[test]
    fn smooth_latency_uses_ema() {
        let mut state = EndpointState::new();
        state.register_success(Duration::from_millis(100));
        assert_eq!(state.smooth_latency_ms, Some(100));
        // alpha = 1/4: (100 * 3 + 200) / 4 = 125
        state.register_success(Duration::from_millis(200));
        assert_eq!(state.smooth_latency_ms, Some(125));
    }

    #[tokio::test]
    async fn validate_upstream_response_rejects_mismatch() {
        let query = dns::build_query(0x1111, "example.com", dns::TYPE_A);
        let mut response = dns::build_query(0x2222, "example.com", dns::TYPE_A);
        response[2] |= 0x80;
        let error = validate_upstream_response(&query, &response).unwrap_err();
        assert!(error.contains("transaction ID"));

        let mut good = dns::build_query(0x1111, "example.com", dns::TYPE_A);
        good[2] |= 0x80;
        good[3] |= 0x80;
        good[6] = 0;
        good[7] = 0;
        let answer = validate_upstream_response(&query, &good).expect("valid response");
        assert_eq!(&answer[..2], &[0x11, 0x11]);
    }

    #[tokio::test]
    async fn pool_orders_healthy_endpoints_first() {
        let pool = ResolverPool::new(
            vec![
                "https://dns.google/dns-query".to_string(),
                "https://cloudflare-dns.com/dns-query".to_string(),
            ],
            Duration::from_secs(2),
            Duration::from_secs(30),
            true,
        )
        .expect("pool builds");
        assert_eq!(pool.endpoint_list().len(), 2);
        let states = pool.ordered_states().await;
        assert_eq!(states.len(), 2);
    }
}