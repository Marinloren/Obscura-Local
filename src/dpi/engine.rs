//! DPI engine: orchestration, statistics and the auto-probe selector.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::config::{Config, DpiConfig};
use crate::dpi::packet;
use crate::dpi::strategy::{Strategy, StrategyKind};
use crate::dpi::tls;
use crate::logging::Logger;

/// A captured packet plus the opaque backend address needed to send it back.
#[derive(Clone, Debug)]
pub struct Packet {
    pub data: Vec<u8>,
    pub addr: Vec<u8>,
}

/// Packet backend abstraction. Implemented by the WinDivert backend on
/// Windows; a null backend is used for tests and unsupported platforms.
///
/// All methods take `&self` so the engine can hold the backend in an `Arc`
/// and shut it down from another thread while `recv` is blocked.
pub trait Backend: Send + Sync {
    /// Receive the next packet. Returns `None` when the backend is shut down.
    fn recv(&self) -> Option<Packet>;
    /// Send a packet back through the backend.
    fn send(&self, packet: &Packet) -> Result<()>;
    /// Unblock a pending `recv` call.
    fn shutdown(&self);
}

/// Parameters the engine works with.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub strategy: Strategy,
    pub ports: Vec<u16>,
    pub hosts: Vec<String>,
    pub fake_ttl: u8,
    pub split_position: usize,
    /// Drop outgoing QUIC (UDP 443) so browsers fall back to TCP, where the
    /// ClientHello desynchronisation works.
    pub block_quic: bool,
}

impl EngineConfig {
    pub fn from(config: &DpiConfig, strategy: Strategy) -> Self {
        Self {
            strategy,
            ports: config.ports.clone(),
            hosts: config.hosts.clone(),
            fake_ttl: config.fake_ttl,
            split_position: config.split_position,
            block_quic: config.block_quic,
        }
    }

    /// WinDivert filter string for the configured ports.
    pub fn filter(&self) -> String {
        let tcp = if self.ports.is_empty() {
            "tcp".to_string()
        } else {
            let ports: Vec<String> = self
                .ports
                .iter()
                .map(|port| format!("tcp.DstPort == {port}"))
                .collect();
            format!("tcp and ({})", ports.join(" or "))
        };
        if self.block_quic {
            format!("outbound and (({tcp}) or (udp and udp.DstPort == 443))")
        } else {
            format!("outbound and {tcp}")
        }
    }
}

/// Counters shown in the UI and logs.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub packets_seen: u64,
    pub packets_modified: u64,
    pub packets_passed: u64,
    pub errors: u64,
    /// TLS ClientHello packets recognised by the parser.
    pub client_hellos: u64,
    /// Outgoing QUIC (UDP 443) packets dropped to force a TCP fallback.
    pub quic_blocked: u64,
}

/// Public status snapshot used by the GUI and the CLI.
#[derive(Clone, Debug)]
pub struct DpiStatus {
    pub running: bool,
    /// Whether packets are being modified right now (smart mode can pause it).
    pub active: bool,
    /// Result of the last direct (bypass-off) probe of `probe_host`.
    pub direct_available: bool,
    pub strategy: String,
    pub available: bool,
    pub error: Option<String>,
    pub stats: Stats,
}

/// The running DPI engine.
pub struct Engine {
    config: EngineConfig,
    backend: Arc<dyn Backend>,
    stats: Arc<Mutex<Stats>>,
    stop: Arc<AtomicBool>,
    /// When false the engine only counts packets and passes them through.
    active: Arc<AtomicBool>,
}

impl Engine {
    pub fn new(
        config: EngineConfig,
        backend: Arc<dyn Backend>,
        stats: Arc<Mutex<Stats>>,
        stop: Arc<AtomicBool>,
        active: Arc<AtomicBool>,
    ) -> Self {
        Self {
            config,
            backend,
            stats,
            stop,
            active,
        }
    }

    /// Process packets until stopped or the backend is shut down.
    pub fn run(&mut self) {
        while !self.stop.load(Ordering::SeqCst) {
            let Some(packet) = self.backend.recv() else {
                break;
            };
            self.process(&packet);
        }
    }

    fn process(&self, packet: &Packet) {
        self.bump(|stats| stats.packets_seen += 1);

        // In smart mode the engine can be paused: packets are only counted.
        if !self.active.load(Ordering::SeqCst) {
            self.pass(packet);
            return;
        }

        let Some(version) = packet::ip_version(&packet.data) else {
            self.pass(packet);
            return;
        };
        // IPv4 and IPv6 headers carry the protocol/next-header in different
        // places; both are supported because browsers prefer IPv6.
        let (header_len, protocol) = match version {
            4 => match packet::parse_ipv4(&packet.data) {
                Some(ip) => ((ip.ihl as usize) * 4, ip.protocol),
                None => {
                    self.pass(packet);
                    return;
                }
            },
            6 => match packet::parse_ipv6(&packet.data) {
                Some(ip) => (40, ip.next_header),
                None => {
                    self.pass(packet);
                    return;
                }
            },
            _ => {
                self.pass(packet);
                return;
            }
        };

        // QUIC runs over UDP 443. Blocking it makes browsers fall back to
        // TCP/TLS, which the ClientHello desynchronisation can handle.
        if protocol == 17 {
            let dst_port = packet
                .data
                .get(header_len + 2..header_len + 4)
                .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
            if self.config.block_quic && dst_port == Some(443) {
                self.bump(|stats| stats.quic_blocked += 1);
                return; // drop: do not re-inject
            }
            self.pass(packet);
            return;
        }
        if protocol != 6 {
            self.pass(packet);
            return;
        }

        let Some(tcp) = packet::parse_tcp(&packet.data, header_len) else {
            self.pass(packet);
            return;
        };
        if !self.config.ports.is_empty() && !self.config.ports.contains(&tcp.dst_port) {
            self.pass(packet);
            return;
        }

        let payload_offset = header_len + (tcp.data_offset as usize) * 4;
        if payload_offset >= packet.data.len() {
            self.pass(packet);
            return;
        }
        let payload = &packet.data[payload_offset..];

        // Only TLS ClientHello packets are candidates for modification.
        let Some(client_hello) = tls::parse_client_hello(payload) else {
            self.pass(packet);
            return;
        };
        self.bump(|stats| stats.client_hellos += 1);
        if !self.host_allowed(&client_hello) {
            self.pass(packet);
            return;
        }
        if !self.config.strategy.is_active() {
            self.pass(packet);
            return;
        }

        match self.config.strategy.kind {
            StrategyKind::Split => {
                // Position 0 means automatic: split inside the SNI host name.
                let position = if self.config.strategy.position == 0 {
                    tls::split_position(&client_hello)
                        .unwrap_or(self.config.split_position)
                } else {
                    self.config.strategy.position
                }
                .min(payload.len().saturating_sub(1));
                match tls::split_segment(&packet.data, position) {
                    Some((first, second)) => {
                        let first_ok = self
                            .backend
                            .send(&Packet {
                                data: first,
                                addr: packet.addr.clone(),
                            })
                            .is_ok();
                        if !first_ok {
                            // The original packet was consumed: put it back so
                            // the connection does not stall, and report it.
                            self.bump(|stats| stats.errors += 1);
                            self.pass(packet);
                            return;
                        }
                        if self
                            .backend
                            .send(&Packet {
                                data: second,
                                addr: packet.addr.clone(),
                            })
                            .is_err()
                        {
                            self.bump(|stats| stats.errors += 1);
                        }
                        self.bump(|stats| stats.packets_modified += 1);
                    }
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::Case => match tls::mixed_case_sni(&packet.data, &client_hello) {
                Some(modified) => {
                    match self.backend.send(&Packet {
                        data: modified,
                        addr: packet.addr.clone(),
                    }) {
                        Ok(()) => self.bump(|stats| stats.packets_modified += 1),
                        Err(_) => {
                            // The modified copy was not sent: keep the original.
                            self.bump(|stats| stats.errors += 1);
                            self.pass(packet);
                        }
                    }
                }
                None => {
                    self.bump(|stats| stats.errors += 1);
                    self.pass(packet);
                }
            },
            StrategyKind::Fake => {
                // Send the fake low-TTL packet first, then the real one.
                if let Some(fake) = tls::fake_ttl(&packet.data, self.config.fake_ttl) {
                    if self
                        .backend
                        .send(&Packet {
                            data: fake,
                            addr: packet.addr.clone(),
                        })
                        .is_err()
                    {
                        self.bump(|stats| stats.errors += 1);
                    }
                }
                self.pass(packet);
                self.bump(|stats| stats.packets_modified += 1);
            }
            StrategyKind::Auto | StrategyKind::None => self.pass(packet),
        }
    }

    /// Whether the strategy should apply to this ClientHello.
    fn host_allowed(&self, client_hello: &tls::ClientHello) -> bool {
        if self.config.hosts.is_empty() {
            return true;
        }
        match &client_hello.sni {
            Some(sni) => self
                .config
                .hosts
                .iter()
                .any(|host| sni.eq_ignore_ascii_case(host)),
            None => false,
        }
    }

    fn pass(&self, packet: &Packet) {
        let _ = self.backend.send(packet);
        self.bump(|stats| stats.packets_passed += 1);
    }

    fn bump(&self, update: impl FnOnce(&mut Stats)) {
        if let Ok(mut stats) = self.stats.lock() {
            update(&mut stats);
        }
    }
}

/// A backend that does nothing; used when the platform is unsupported or in
/// tests.
#[allow(dead_code)]
pub struct NullBackend;

impl Backend for NullBackend {
    fn recv(&self) -> Option<Packet> {
        None
    }
    fn send(&self, _packet: &Packet) -> Result<()> {
        Ok(())
    }
    fn shutdown(&self) {}
}

/// Controller that owns the engine thread.
pub struct DpiController {
    running: Arc<AtomicBool>,
    active: Arc<AtomicBool>,
    direct_available: Arc<AtomicBool>,
    stats: Arc<Mutex<Stats>>,
    backend: Option<Arc<dyn Backend>>,
    handle: Option<JoinHandle<()>>,
    monitor_handle: Option<JoinHandle<()>>,
    strategy: Strategy,
    last_error: Option<String>,
}

impl DpiController {
    /// Start the engine with the configured strategy.
    ///
    /// * `auto` / `manual` — probe strategies when configured and modify
    ///   packets right away.
    /// * `smart` — first check whether `probe_host` is reachable directly.
    ///   If it is, the engine starts paused and only counts packets; if it is
    ///   not, the bypass is enabled and a working strategy is picked. A
    ///   monitor thread re-checks the direct path periodically and switches
    ///   the bypass on or off automatically.
    pub fn start(config: &Config, log: Logger) -> Result<Self> {
        let dpi = &config.dpi;
        let smart = dpi.mode.eq_ignore_ascii_case("smart");
        let active = Arc::new(AtomicBool::new(true));
        let direct_available = Arc::new(AtomicBool::new(false));
        let strategy;
        // Open the backend first so missing administrator rights or the DLL
        // are reported immediately, before any network probing.
        let mut backend = Some(create_backend(dpi)?);

        if smart {
            let direct = probe_host(&dpi.probe_host, Duration::from_millis(dpi.probe_timeout_ms));
            direct_available.store(direct, Ordering::SeqCst);
            if direct {
                log.info(format!(
                    "DPI: {} доступен напрямую — обход не требуется (smart)",
                    dpi.probe_host
                ));
                let configured = Strategy::parse(&dpi.strategy)?;
                strategy = if matches!(configured.kind, StrategyKind::Auto | StrategyKind::None) {
                    Strategy::new(StrategyKind::Split)
                } else {
                    configured
                };
                active.store(false, Ordering::SeqCst);
            } else {
                log.info(format!(
                    "DPI: {} недоступен напрямую — включаю обход (smart)",
                    dpi.probe_host
                ));
                backend = None;
                strategy = resolve_strategy(dpi, &log)?;
                active.store(true, Ordering::SeqCst);
            }
        } else {
            backend = None;
            strategy = resolve_strategy(dpi, &log)?;
        }

        let backend = match backend {
            Some(backend) => backend,
            None => create_backend(dpi)?,
        };
        let stats = Arc::new(Mutex::new(Stats::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut engine = Engine::new(
            EngineConfig::from(dpi, strategy),
            Arc::clone(&backend),
            Arc::clone(&stats),
            Arc::clone(&stop),
            Arc::clone(&active),
        );
        let handle = std::thread::Builder::new()
            .name("dpi-engine".to_string())
            .spawn(move || engine.run())
            .context("cannot spawn the DPI engine thread")?;

        let monitor_handle = if smart {
            spawn_monitor(
                dpi,
                Arc::clone(&active),
                Arc::clone(&direct_available),
                Arc::clone(&stop),
                log.clone(),
            )
        } else {
            None
        };

        log.info(format!(
            "DPI engine started: {}",
            strategy.describe()
        ));
        Ok(Self {
            running: stop,
            active,
            direct_available,
            stats,
            backend: Some(backend),
            handle: Some(handle),
            monitor_handle,
            strategy,
            last_error: None,
        })
    }

    /// Stop the engine and wait for the thread to finish.
    pub fn stop(&mut self) {
        self.running.store(true, Ordering::SeqCst);
        if let Some(backend) = self.backend.take() {
            backend.shutdown();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        // The monitor notices the stop flag within 500 ms; detaching avoids
        // blocking the UI while it may still be finishing a probe.
        self.monitor_handle = None;
    }

    pub fn is_running(&self) -> bool {
        self.handle
            .as_ref()
            .map(|handle| !handle.is_finished())
            .unwrap_or(false)
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    pub fn status(&self) -> DpiStatus {
        let stats = self.stats.lock().map(|stats| stats.clone()).unwrap_or_default();
        DpiStatus {
            running: self.is_running(),
            active: self.active.load(Ordering::SeqCst),
            direct_available: self.direct_available.load(Ordering::SeqCst),
            strategy: self.strategy.describe(),
            available: backend_available(),
            error: self.last_error.clone(),
            stats,
        }
    }
}

/// Periodically re-check the path and toggle the bypass (smart mode).
///
/// While the bypass is active the probe goes through the engine, so traffic
/// is not interrupted: a successful probe confirms the bypass still works.
/// Only when that probe fails (or when the bypass is already off) is the
/// direct path measured and the bypass switched off or on.
fn spawn_monitor(
    dpi: &DpiConfig,
    active: Arc<AtomicBool>,
    direct_available: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    log: Logger,
) -> Option<JoinHandle<()>> {
    let host = dpi.probe_host.clone();
    let timeout = Duration::from_millis(dpi.probe_timeout_ms);
    let interval_ms = dpi.check_interval_seconds.max(5) * 1000;
    std::thread::Builder::new()
        .name("dpi-monitor".to_string())
        .spawn(move || loop {
            let mut slept = 0u64;
            while slept < interval_ms {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
                slept += 500;
            }
            if stop.load(Ordering::SeqCst) {
                return;
            }

            if active.load(Ordering::SeqCst) {
                // Bypass is on: the probe goes through the engine and checks
                // that the strategy still works end-to-end.
                if probe_host(&host, timeout) {
                    direct_available.store(false, Ordering::SeqCst);
                    continue;
                }
                // The bypass probe failed; measure the direct path briefly.
                active.store(false, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(250));
                let direct_now = probe_host(&host, timeout);
                direct_available.store(direct_now, Ordering::SeqCst);
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                if direct_now {
                    log.info(format!(
                        "DPI: {host} снова доступен напрямую — обход выключен"
                    ));
                    active.store(false, Ordering::SeqCst);
                } else {
                    log.warn(format!(
                        "DPI: {host} недоступен и через обход — проверьте сеть или блокировку по IP"
                    ));
                    active.store(true, Ordering::SeqCst);
                }
            } else {
                // Bypass is off: the probe measures the direct path.
                let direct_now = probe_host(&host, timeout);
                direct_available.store(direct_now, Ordering::SeqCst);
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                if !direct_now {
                    log.info(format!(
                        "DPI: {host} недоступен напрямую — обход включён"
                    ));
                    active.store(true, Ordering::SeqCst);
                }
            }
        })
        .ok()
}

impl Drop for DpiController {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Resolve the strategy to use, running the auto-probe when needed.
fn resolve_strategy(dpi: &DpiConfig, log: &Logger) -> Result<Strategy> {
    let requested = Strategy::parse(&dpi.strategy)?;
    if dpi.mode.eq_ignore_ascii_case("auto") || requested.kind == StrategyKind::Auto {
        log.info("DPI: auto mode, probing strategies");
        return auto_select(dpi, log);
    }
    Ok(requested)
}

/// Try each strategy from [`Strategy::auto_order`] until one works.
///
/// When no strategy passes the probe (for example the probe host is blocked
/// by IP or unreachable), the first candidate is kept as a fallback: the
/// engine still applies it, so the user gets a working desynchronisation
/// attempt instead of a hard failure.
fn auto_select(dpi: &DpiConfig, log: &Logger) -> Result<Strategy> {
    let candidates = Strategy::auto_order();
    for candidate in &candidates {
        match try_strategy(dpi, *candidate, log) {
            Ok(true) => return Ok(*candidate),
            Ok(false) => continue,
            Err(error) => {
                // Backend errors (no admin rights, missing WinDivert) are
                // fatal: no strategy can work without a packet backend.
                log.warn(format!("DPI: strategy {} failed: {error}", candidate.describe()));
                return Err(error);
            }
        }
    }
    let fallback = candidates[0];
    log.warn(format!(
        "DPI: ни одна стратегия не прошла проверку через {}, использую {}",
        dpi.probe_host,
        fallback.describe()
    ));
    Ok(fallback)
}

/// Run the engine with `strategy` in the background and probe the host.
fn try_strategy(dpi: &DpiConfig, strategy: Strategy, log: &Logger) -> Result<bool> {
    let backend = create_backend(dpi)?;
    let stats = Arc::new(Mutex::new(Stats::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicBool::new(true));
    let mut engine = Engine::new(
        EngineConfig::from(dpi, strategy),
        Arc::clone(&backend),
        Arc::clone(&stats),
        Arc::clone(&stop),
        active,
    );
    let handle = std::thread::spawn(move || engine.run());

    let ok = probe_host(&dpi.probe_host, Duration::from_millis(dpi.probe_timeout_ms));
    stop.store(true, Ordering::SeqCst);
    backend.shutdown();
    let _ = handle.join();

    if ok {
        log.info(format!("DPI: стратегия {} работает", strategy.describe()));
    }
    Ok(ok)
}

/// Probe a host by performing a real HTTPS request through the local network
/// stack. Any HTTP response counts as success; a network error counts as a
/// failure. Runs in a dedicated thread with its own runtime.
pub fn probe_host(host: &str, timeout: Duration) -> bool {
    // Accept hosts like "https://www.youtube.com/" or " www.youtube.com ".
    let host = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .trim()
        .to_string();
    if host.is_empty() {
        return false;
    }
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => return false,
        };
        runtime.block_on(async move {
            let client = match reqwest::Client::builder().timeout(timeout).build() {
                Ok(client) => client,
                Err(_) => return false,
            };
            match client.get(format!("https://{host}/")).send().await {
                Ok(_) => true,
                Err(_) => false,
            }
        })
    })
    .join()
    .unwrap_or(false)
}

/// Whether a packet backend can be created on this platform.
pub fn backend_available() -> bool {
    #[cfg(windows)]
    {
        crate::dpi::windivert::available()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Create the platform packet backend.
fn create_backend(dpi: &DpiConfig) -> Result<Arc<dyn Backend>> {
    #[cfg(windows)]
    {
        let backend = crate::dpi::windivert::WinDivertBackend::open(&EngineConfig::from(dpi, Strategy::new(StrategyKind::None)).filter())
            .context("WinDivert недоступен: нужны права администратора и файл WinDivert.dll рядом с приложением")?;
        return Ok(Arc::new(backend));
    }
    #[cfg(not(windows))]
    {
        let _ = dpi;
        anyhow::bail!("обход DPI поддерживается только на Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DpiConfig;

    fn config() -> DpiConfig {
        DpiConfig {
            ports: vec![443],
            ..Default::default()
        }
    }

    #[test]
    fn filter_lists_ports() {
        let engine = EngineConfig::from(&config(), Strategy::new(StrategyKind::Split));
        assert_eq!(
            engine.filter(),
            "outbound and ((tcp and (tcp.DstPort == 443)) or (udp and udp.DstPort == 443))"
        );
    }

    #[test]
    fn filter_without_ports_covers_all_tcp() {
        let mut dpi = config();
        dpi.ports.clear();
        dpi.block_quic = false;
        let engine = EngineConfig::from(&dpi, Strategy::new(StrategyKind::Split));
        assert_eq!(engine.filter(), "outbound and tcp");
    }

    #[test]
    fn filter_blocks_quic_udp_443() {
        let engine = EngineConfig::from(&config(), Strategy::new(StrategyKind::Split));
        assert!(engine.filter().contains("udp and udp.DstPort == 443"));
    }

    #[test]
    fn null_backend_recv_returns_none() {
        assert!(NullBackend.recv().is_none());
    }

    #[test]
    fn engine_config_carries_strategy() {
        let strategy = Strategy::parse("split:64").unwrap();
        let engine = EngineConfig::from(&config(), strategy);
        assert_eq!(engine.strategy.position, 64);
    }

    /// Backend that records every packet the engine sends back.
    struct RecordingBackend {
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl Backend for RecordingBackend {
        fn recv(&self) -> Option<Packet> {
            None
        }

        fn send(&self, packet: &Packet) -> Result<()> {
            self.sent.lock().unwrap().push(packet.data.clone());
            Ok(())
        }

        fn shutdown(&self) {}
    }

    fn ipv4_packet(payload: &[u8]) -> Vec<u8> {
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
        packet[33] = (packet::Tcp::PSH | packet::Tcp::ACK) as u8;
        packet[40..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn case_strategy_rewrites_sni_and_replaces_the_original() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = Arc::new(RecordingBackend {
            sent: Mutex::new(Vec::new()),
        });
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Case)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        );
        engine.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });

        let sent = backend.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "the original must be replaced by the modified copy");
        assert_eq!(sent[0].len(), original.len());
        let parsed = tls::parse_client_hello(&sent[0][40..]).expect("still a client hello");
        assert_eq!(parsed.sni.as_deref(), Some("WwW.YoUtUbE.CoM"));
        let stats = stats.lock().unwrap();
        assert_eq!(stats.client_hellos, 1);
        assert_eq!(stats.packets_modified, 1);
        assert_eq!(stats.packets_passed, 0);
        assert_eq!(stats.errors, 0);
    }

    #[test]
    fn case_strategy_keeps_hosts_outside_the_list_untouched() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = Arc::new(RecordingBackend {
            sent: Mutex::new(Vec::new()),
        });
        let mut dpi = config();
        dpi.hosts = vec!["example.com".to_string()];
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Case)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
        );
        engine.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0], original, "packet for a host outside the list must pass unchanged");
    }
}