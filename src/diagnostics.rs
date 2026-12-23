//! Diagnostics: DNS filtering detection, connectivity and leak checks.

use crate::dns;
use crate::resolver::ResolverPool;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Outcome of a domain check, following the project's diagnostic categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    DnsOk,
    Nxdomain,
    SinkholeSuspected,
    ResolverUnreachable,
    FilteringSuspected,
    Inconclusive,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::DnsOk => "DNS_OK",
            Verdict::Nxdomain => "NXDOMAIN",
            Verdict::SinkholeSuspected => "SINKHOLE_SUSPECTED",
            Verdict::ResolverUnreachable => "RESOLVER_UNREACHABLE",
            Verdict::FilteringSuspected => "FILTERING_SUSPECTED",
            Verdict::Inconclusive => "INCONCLUSIVE",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Verdict::DnsOk => "Имя разрешено согласованно всеми резолверами",
            Verdict::Nxdomain => "Резолверы сообщают, что имя не существует",
            Verdict::SinkholeSuspected => "Ответ указывает на служебный или заглушочный адрес",
            Verdict::ResolverUnreachable => "Ни один резолвер не ответил",
            Verdict::FilteringSuspected => "Резолверы дают несовместимые ответы",
            Verdict::Inconclusive => "Недостаточно данных для вывода",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResolverOutcome {
    pub endpoint: String,
    pub rcode: u16,
    pub addresses: Vec<IpAddr>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

impl ResolverOutcome {
    pub fn status(&self) -> String {
        if self.error.is_some() {
            return "ERROR".to_string();
        }
        match self.rcode {
            0 => "NOERROR".to_string(),
            2 => "SERVFAIL".to_string(),
            3 => "NXDOMAIN".to_string(),
            5 => "REFUSED".to_string(),
            other => format!("RCODE{other}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DomainReport {
    pub name: String,
    pub qtype: u16,
    pub verdict: Verdict,
    pub addresses: Vec<IpAddr>,
    pub outcomes: Vec<ResolverOutcome>,
    pub notes: Vec<String>,
}

impl DomainReport {
    pub fn address_list(&self) -> String {
        if self.addresses.is_empty() {
            "—".to_string()
        } else {
            self.addresses
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeState {
    Ok,
    Failed,
}

#[derive(Clone, Debug)]
pub struct Probe {
    pub name: String,
    pub state: ProbeState,
    pub detail: String,
    pub latency_ms: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct ConnectivityReport {
    pub probes: Vec<Probe>,
}

/// Result of comparing resolver answers for sinkhole / filtering signals.
///
/// A single resolver returning a bogus address can be a misconfiguration, but
/// when some resolvers answer with placeholders while others return real
/// addresses, the disagreement is strong evidence of DNS-level filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SinkholeAnalysis {
    /// Resolvers that returned only placeholder (bogus) addresses.
    placeholder_only: usize,
    /// Resolvers that returned at least one non-placeholder address.
    with_real_addresses: usize,
}

fn analyze_sinkhole(reachable: &[&ResolverOutcome]) -> SinkholeAnalysis {
    let mut placeholder_only = 0;
    let mut with_real = 0;
    for outcome in reachable {
        if outcome.addresses.is_empty() {
            continue;
        }
        if outcome.addresses.iter().all(|ip| is_placeholder(*ip)) {
            placeholder_only += 1;
        } else {
            with_real += 1;
        }
    }
    SinkholeAnalysis {
        placeholder_only,
        with_real_addresses: with_real,
    }
}

/// Addresses that indicate a sinkhole or a placeholder answer.
fn is_placeholder(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || octets[0] == 0
                // Documentation-only ranges, not whole /16 networks.
                || octets[0..3] == [192, 0, 2]
                || octets[0..3] == [198, 51, 100]
                || octets[0..3] == [203, 0, 113]
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}

pub struct Diagnostics {
    pool: ResolverPool,
    probe_timeout: Duration,
}

impl Diagnostics {
    pub fn new(pool: ResolverPool, probe_timeout: Duration) -> Self {
        Self {
            pool,
            probe_timeout,
        }
    }

    /// Query every resolver for one name and classify the result.
    pub async fn check_domain(&self, name: &str, qtype: u16) -> DomainReport {
        let mut report = DomainReport {
            name: name.to_string(),
            qtype,
            verdict: Verdict::Inconclusive,
            addresses: Vec::new(),
            outcomes: Vec::new(),
            notes: Vec::new(),
        };
        for endpoint in self.pool.endpoint_list() {
            let query = dns::build_query(random_id(), name, qtype);
            let started = Instant::now();
            let outcome = match self.pool.resolve_via(&endpoint, &query).await {
                Ok(answer) => match dns::parse(&answer) {
                    Ok(message) => ResolverOutcome {
                        endpoint: endpoint.label(),
                        rcode: message.header.rcode(),
                        addresses: message.addresses(),
                        latency_ms: started.elapsed().as_millis() as u64,
                        error: None,
                    },
                    Err(error) => ResolverOutcome {
                        endpoint: endpoint.label(),
                        rcode: 0,
                        addresses: Vec::new(),
                        latency_ms: started.elapsed().as_millis() as u64,
                        error: Some(format!("malformed answer: {error}")),
                    },
                },
                Err(error) => ResolverOutcome {
                    endpoint: endpoint.label(),
                    rcode: 0,
                    addresses: Vec::new(),
                    latency_ms: started.elapsed().as_millis() as u64,
                    error: Some(error.to_string()),
                },
            };
            report.outcomes.push(outcome);
        }

        let reachable: Vec<&ResolverOutcome> = report
            .outcomes
            .iter()
            .filter(|o| o.error.is_none())
            .collect();

        if reachable.is_empty() {
            report.verdict = Verdict::ResolverUnreachable;
            report.notes.push(
                "Все резолверы недоступны: проверьте блокировку HTTPS/DoT или сеть.".to_string(),
            );
            return report;
        }

        let nxdomain = reachable.iter().filter(|o| o.rcode == 3).count();
        let noerror = reachable.iter().filter(|o| o.rcode == 0).count();
        let mut all_addresses: Vec<IpAddr> = Vec::new();
        for outcome in &reachable {
            for address in &outcome.addresses {
                if !all_addresses.contains(address) {
                    all_addresses.push(*address);
                }
            }
        }
        report.addresses = all_addresses.clone();

        let placeholder = all_addresses.iter().any(|ip| is_placeholder(*ip));
        let sinkhole = analyze_sinkhole(&reachable);
        let distinct_sets: Vec<&Vec<IpAddr>> = {
            let mut sets: Vec<&Vec<IpAddr>> = Vec::new();
            for outcome in &reachable {
                if !outcome.addresses.is_empty() && !sets.contains(&&outcome.addresses) {
                    sets.push(&outcome.addresses);
                }
            }
            sets
        };

        if noerror == 0 && nxdomain == 0 {
            report.verdict = Verdict::Inconclusive;
            report
                .notes
                .push("Резолверы вернули SERVFAIL или REFUSED.".to_string());
        } else if nxdomain > 0 && noerror > 0 {
            report.verdict = Verdict::FilteringSuspected;
            report.notes.push(format!(
                "Несогласованные ответы: {noerror} резолверов разрешвили имя, {nxdomain} ответили NXDOMAIN."
            ));
        } else if nxdomain == reachable.len() {
            report.verdict = Verdict::Nxdomain;
            report.notes.push(
                "Имя не существует согласно ответам резолверов; это не доказывает блокировку."
                    .to_string(),
            );
        } else if sinkhole.placeholder_only > 0 && sinkhole.with_real_addresses > 0 {
            // Strongest sinkhole signal: independent resolvers disagree on
            // whether the name resolves to a real address at all.
            report.verdict = Verdict::SinkholeSuspected;
            report.notes.push(format!(
                "Конфликт ответов: {} резолвер(ов) вернули только служебные адреса, {} — реальные. Вероятна фильтрация на части резолверов.",
                sinkhole.placeholder_only, sinkhole.with_real_addresses
            ));
        } else if placeholder {
            report.verdict = Verdict::SinkholeSuspected;
            report.notes.push(format!(
                "Получены служебные адреса: {}.",
                all_addresses
                    .iter()
                    .filter(|ip| is_placeholder(**ip))
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else if distinct_sets.len() > 1 {
            report.verdict = Verdict::Inconclusive;
            report.notes.push(
                "Резолверы вернули разные наборы адресов; обычно это CDN, а не фильтрация."
                    .to_string(),
            );
        } else {
            report.verdict = Verdict::DnsOk;
        }

        // A resolvable name can still be unreachable when blocking happens by IP.
        if !all_addresses.is_empty() {
            let reachable_ip = self.probe_addresses(&all_addresses).await;
            match reachable_ip {
                Some(ip) => report
                    .notes
                    .push(format!("TCP/443 до {ip} доступен — блокировка по IP не наблюдается.")),
                None => report.notes.push(
                    "Ни один разрешённый адрес не отвечает на TCP/443: вероятна блокировка по IP."
                        .to_string(),
                ),
            }
        }
        report
    }

    /// Basic reachability probes: IPv4, IPv6, DoH and plaintext DNS.
    pub async fn connectivity(&self) -> ConnectivityReport {
        let mut probes = Vec::new();
        probes.push(self.probe_tcp("IPv4 (1.1.1.1:443)", "1.1.1.1", 443).await);
        probes.push(self.probe_tcp("IPv6 ([2001:4860:4860::8888]:443)", "2001:4860:4860::8888", 443).await);
        probes.push(self.probe_doh().await);
        probes.push(self.probe_plaintext_dns().await);
        ConnectivityReport { probes }
    }

    async fn probe_tcp(&self, name: &str, host: &str, port: u16) -> Probe {
        let started = Instant::now();
        let target: SocketAddr = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => SocketAddr::new(IpAddr::V4(v4), port),
            Ok(IpAddr::V6(v6)) => SocketAddr::new(IpAddr::V6(v6), port),
            Err(_) => {
                return Probe {
                    name: name.to_string(),
                    state: ProbeState::Failed,
                    detail: "некорректный адрес".to_string(),
                    latency_ms: None,
                }
            }
        };
        match tokio::time::timeout(self.probe_timeout, TcpStream::connect(target)).await {
            Ok(Ok(_)) => Probe {
                name: name.to_string(),
                state: ProbeState::Ok,
                detail: format!("соединение установлено с {target}"),
                latency_ms: Some(started.elapsed().as_millis() as u64),
            },
            Ok(Err(error)) => Probe {
                name: name.to_string(),
                state: ProbeState::Failed,
                detail: error.to_string(),
                latency_ms: Some(started.elapsed().as_millis() as u64),
            },
            Err(_) => Probe {
                name: name.to_string(),
                state: ProbeState::Failed,
                detail: "таймаут".to_string(),
                latency_ms: Some(started.elapsed().as_millis() as u64),
            },
        }
    }

    async fn probe_doh(&self) -> Probe {
        let started = Instant::now();
        let query = dns::build_query(random_id(), "example.com", dns::TYPE_A);
        match self.pool.resolve_any_encrypted(&query).await {
            Ok(_) => Probe {
                name: "DoH/DoT апстрим".to_string(),
                state: ProbeState::Ok,
                detail: "зашифрованный DNS отвечает".to_string(),
                latency_ms: Some(started.elapsed().as_millis() as u64),
            },
            Err(error) => Probe {
                name: "DoH/DoT апстрим".to_string(),
                state: ProbeState::Failed,
                detail: error,
                latency_ms: Some(started.elapsed().as_millis() as u64),
            },
        }
    }

    /// Sends a plaintext query to a public resolver. A reply means the network
    /// does not block port 53, so applications using the system resolver could
    /// still leak.
    async fn probe_plaintext_dns(&self) -> Probe {
        let started = Instant::now();
        let query = dns::build_query(random_id(), "example.com", dns::TYPE_A);
        match self.plaintext_roundtrip(&query, "1.1.1.1:53").await {
            Ok(_) => Probe {
                name: "Незашифрованный DNS (порт 53)".to_string(),
                state: ProbeState::Ok,
                detail: "порт 53 открыт: при системном DNS возможна утечка".to_string(),
                latency_ms: Some(started.elapsed().as_millis() as u64),
            },
            Err(error) => Probe {
                name: "Незашифрованный DNS (порт 53)".to_string(),
                state: ProbeState::Failed,
                detail: format!("порт 53 недоступен: {error}"),
                latency_ms: Some(started.elapsed().as_millis() as u64),
            },
        }
    }

    async fn plaintext_roundtrip(
        &self,
        query: &[u8],
        target: &str,
    ) -> Result<Vec<u8>, String> {
        let addr: SocketAddr = target.parse().map_err(|e: std::net::AddrParseError| e.to_string())?;
        let local_bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = tokio::net::UdpSocket::bind(local_bind)
            .await
            .map_err(|e| e.to_string())?;
        // Filter unsolicited UDP datagrams from peers other than the probe target.
        socket.connect(addr).await.map_err(|e| e.to_string())?;
        socket.send(query).await.map_err(|e| e.to_string())?;
        let mut buffer = vec![0u8; 4096];
        let received = tokio::time::timeout(self.probe_timeout, socket.recv(&mut buffer))
            .await
            .map_err(|_| "таймаут".to_string())?
            .map_err(|e| e.to_string())?;
        dns::validate_response(query, &buffer[..received]).map_err(|e| e.to_string())?;
        Ok(buffer[..received].to_vec())
    }

    async fn probe_addresses(&self, addresses: &[IpAddr]) -> Option<IpAddr> {
        for address in addresses.iter().take(4) {
            let port = 443;
            let target = SocketAddr::new(*address, port);
            if tokio::time::timeout(self.probe_timeout, TcpStream::connect(target))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false)
            {
                return Some(*address);
            }
        }
        None
    }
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
    fn detects_placeholder_addresses() {
        assert!(is_placeholder("0.0.0.0".parse().unwrap()));
        assert!(is_placeholder("127.0.0.1".parse().unwrap()));
        assert!(is_placeholder("169.254.10.4".parse().unwrap()));
        assert!(is_placeholder("192.0.2.33".parse().unwrap()));
        assert!(is_placeholder("::1".parse().unwrap()));
        assert!(!is_placeholder("93.184.216.34".parse().unwrap()));
        assert!(!is_placeholder("10.0.0.1".parse().unwrap()));
        assert!(!is_placeholder("192.0.1.1".parse().unwrap()));
        assert!(!is_placeholder("fc00::1".parse().unwrap()));
        assert!(!is_placeholder("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn verdict_labels_are_stable() {
        assert_eq!(Verdict::DnsOk.label(), "DNS_OK");
        assert_eq!(Verdict::FilteringSuspected.label(), "FILTERING_SUSPECTED");
        assert!(!Verdict::DnsOk.description().is_empty());
    }

    #[test]
    fn random_ids_are_non_zero() {
        assert_ne!(random_id(), 0);
    }

    fn outcome_with(addresses: &[&str]) -> ResolverOutcome {
        ResolverOutcome {
            endpoint: "test".to_string(),
            rcode: 0,
            addresses: addresses.iter().map(|ip| ip.parse().unwrap()).collect(),
            latency_ms: 1,
            error: None,
        }
    }

    #[test]
    fn sinkhole_analysis_detects_disagreement() {
        let bogus = outcome_with(&["0.0.0.0"]);
        let real = outcome_with(&["93.184.216.34"]);
        let reachable: Vec<&ResolverOutcome> = vec![&bogus, &real];
        let analysis = analyze_sinkhole(&reachable);
        assert_eq!(analysis.placeholder_only, 1);
        assert_eq!(analysis.with_real_addresses, 1);
    }

    #[test]
    fn sinkhole_analysis_all_placeholder() {
        let bogus = outcome_with(&["127.0.0.1"]);
        let reachable: Vec<&ResolverOutcome> = vec![&bogus];
        let analysis = analyze_sinkhole(&reachable);
        assert_eq!(analysis.placeholder_only, 1);
        assert_eq!(analysis.with_real_addresses, 0);
    }

    #[test]
    fn sinkhole_analysis_clean() {
        let real = outcome_with(&["8.8.8.8", "93.184.216.34"]);
        let reachable: Vec<&ResolverOutcome> = vec![&real];
        let analysis = analyze_sinkhole(&reachable);
        assert_eq!(analysis.placeholder_only, 0);
        assert_eq!(analysis.with_real_addresses, 1);
    }

    #[test]
    fn sinkhole_analysis_ignores_empty_answers() {
        let empty = outcome_with(&[]);
        let real = outcome_with(&["8.8.8.8"]);
        let reachable: Vec<&ResolverOutcome> = vec![&empty, &real];
        let analysis = analyze_sinkhole(&reachable);
        assert_eq!(analysis.placeholder_only, 0);
        assert_eq!(analysis.with_real_addresses, 1);
    }
}