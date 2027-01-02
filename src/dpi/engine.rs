//! DPI engine: orchestration, statistics and the auto-probe selector.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::config::{Config, DpiConfig};
use crate::dpi::packet;
use crate::dpi::probe::{self, ProbePorts};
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
    /// Release the underlying packet capture handle immediately. Called after
    /// the engine thread has been joined, so background probe threads that
    /// still hold an `Arc<dyn Backend>` can no longer keep the capture alive.
    fn close(&self) {}
}

/// Parameters the engine works with.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub strategy: Strategy,
    /// Custom candidate strategies tried first by the auto selector, in order
    /// (Flowseal/zapret style profiles from `dpi.strategy_candidates`).
    pub strategy_candidates: Vec<Strategy>,
    pub ports: Vec<u16>,
    pub hosts: Vec<String>,
    pub fake_ttl: u8,
    pub split_position: usize,
    /// Drop outgoing QUIC (UDP 443) so browsers fall back to TCP, where the
    /// ClientHello desynchronisation works.
    pub block_quic: bool,
    /// Pick a strategy per SNI host by probing it (smart and auto modes).
    pub per_host: bool,
    /// UDP destination ports to intercept for voice/video apps (Discord, etc.).
    pub udp_ports: Vec<u16>,
    /// Detect a stalled UDP path (outbound traffic with no reply) and report it
    /// in the log. UDP is never dropped for a stalled flow: games and voice
    /// have no TCP fallback.
    pub auto_block_stalled_udp: bool,
    /// UDP destination ports used by games (Steam, Xbox, Source, Unreal, ...).
    /// Treated like voice ports for stalled-path detection, but a lower-priority
    /// set: with `auto_detect_udp` on, any other UDP port is detected too.
    pub game_ports: Vec<u16>,
    /// Capture all UDP traffic (both directions) so game and voice flows on any
    /// port are seen and a blocked path can be detected without a port list.
    pub auto_detect_udp: bool,
    /// Send fake QUIC Initial packets before a voice DTLS/STUN handshake, so a
    /// stateful DPI classifies the flow as QUIC and lets the real handshake
    /// through (zapret's `--dpi-desync=fake` for Discord/STUN).
    pub udp_fake: bool,
    /// Fragment outgoing voice/game UDP (DTLS ClientHello, first packet of a
    /// flow) into IP fragments so a DPI that does not reassemble IP fragments
    /// never sees the DTLS handshake.
    pub udp_ipfrag: bool,
}

impl EngineConfig {
    pub fn from(config: &DpiConfig, strategy: Strategy) -> Self {
        Self {
            strategy,
            strategy_candidates: config
                .strategy_candidates
                .iter()
                .filter_map(|raw| Strategy::parse(raw).ok())
                .filter(|strategy| {
                    !matches!(strategy.kind, StrategyKind::Auto | StrategyKind::None)
                })
                .collect(),
            ports: config.ports.clone(),
            hosts: config.hosts.clone(),
            fake_ttl: config.fake_ttl,
            split_position: config.split_position,
            block_quic: config.block_quic,
            per_host: !config.mode.eq_ignore_ascii_case("manual"),
            udp_ports: config.udp_ports.clone(),
            auto_block_stalled_udp: config.auto_block_stalled_udp,
            game_ports: config.game_ports.clone(),
            auto_detect_udp: config.auto_detect_udp,
            udp_fake: config.udp_fake,
            udp_ipfrag: config.udp_ipfrag,
        }
    }

    /// WinDivert filter string for the configured ports.
    ///
    /// Captures outbound TCP (the ClientHello desynchronisation target) plus
    /// outbound QUIC (UDP 443, dropped to force a TCP fallback) and outbound
    /// voice UDP ports. When stalled-UDP diagnostics are on it also captures the
    /// matching *inbound* UDP replies (source port in the voice range) so the
    /// engine can tell a stalled voice path from a working one.
    ///
    /// With `auto_detect_udp` on, all UDP traffic in both directions is captured
    /// so game and voice flows on any port are seen and a stalled path can be
    /// reported without a port list; the explicit port lists then only tune the
    /// detection thresholds.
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
        // Auto-detect mode: capture every UDP packet in both directions. The
        // engine passes through everything it does not act on, so this only
        // adds observation of game/voice flows on arbitrary ports.
        if self.auto_detect_udp {
            return format!("(outbound and {tcp}) or (outbound and udp) or (inbound and udp)");
        }
        // Outbound UDP clauses: QUIC (443) when blocking, plus voice/game ports.
        let mut udp_out_parts = Vec::new();
        if self.block_quic {
            udp_out_parts.push("udp.DstPort == 443".to_string());
        }
        let mut tracked = self.udp_ports.clone();
        tracked.extend_from_slice(&self.game_ports);
        tracked.sort_unstable();
        tracked.dedup();
        if !tracked.is_empty() {
            udp_out_parts.push(udp_port_range_clause("udp.DstPort", &tracked));
        }
        // Backward-compatible simple forms when there are no tracked ports.
        if udp_out_parts.is_empty() {
            return format!("outbound and {tcp}");
        }
        if udp_out_parts.len() == 1 && self.block_quic && tracked.is_empty() {
            return format!("outbound and (({tcp}) or (udp and udp.DstPort == 443))");
        }
        let udp_out = if udp_out_parts.len() == 1 {
            format!("udp and {}", udp_out_parts[0])
        } else {
            format!("udp and ({})", udp_out_parts.join(" or "))
        };
        let mut filter = format!("outbound and (({tcp}) or ({udp_out}))");
        // Capture inbound replies so stalled-UDP detection can see them.
        if self.auto_block_stalled_udp && !tracked.is_empty() {
            let inbound = udp_port_range_clause("udp.SrcPort", &tracked);
            filter.push_str(&format!(" or (inbound and udp and {inbound})"));
        }
        filter
    }
}

/// Build a WinDivert range clause for a UDP port field. A single port becomes
/// `field == N`; a contiguous run becomes `field >= lo and field <= hi`; a
/// sparse set becomes an `or` of equalities.
fn udp_port_range_clause(field: &str, ports: &[u16]) -> String {
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    match sorted.as_slice() {
        [single] => format!("{field} == {single}"),
        _ => {
            // Collapse contiguous runs to keep the filter short.
            let mut clause = String::new();
            let mut run_start = sorted[0];
            let mut prev = sorted[0];
            for &port in &sorted[1..] {
                if port == prev + 1 {
                    prev = port;
                    continue;
                }
                push_run(&mut clause, field, run_start, prev);
                run_start = port;
                prev = port;
            }
            push_run(&mut clause, field, run_start, prev);
            // A sparse set becomes an `or` of runs; wrap it so the clause stays
            // correct when embedded in a larger `and`/`or` expression.
            if clause.contains(" or ") {
                format!("({clause})")
            } else {
                clause
            }
        }
    }
}

fn push_run(clause: &mut String, field: &str, start: u16, end: u16) {
    if !clause.is_empty() {
        clause.push_str(" or ");
    }
    if start == end {
        clause.push_str(&format!("{field} == {start}"));
    } else {
        clause.push_str(&format!("{field} >= {start} and {field} <= {end}"));
    }
}

/// Whether `port` is a well-known UDP service that must never be tracked or
/// auto-blocked (DNS, DHCP, NTP, NetBIOS, STUN/TURN/mDNS, IPsec/IKE, OpenVPN,
/// SIP). Port 19302 is deliberately NOT excluded: it lies inside the Cloudflare
/// edge range Discord voice uses (19294-19344), and a voice flow on it must be
/// tracked like any other.
fn is_well_known_udp_port(port: u16) -> bool {
    WELL_KNOWN_UDP_PORTS.contains(&port)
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
    /// UDP flows detected as stalled (outbound traffic with no reply). They are
    /// only reported in the log: UDP is never dropped for them.
    pub udp_stalled: u64,
    /// Hosts re-probed with the expanded strategy set after a stalled
    /// connection (ClientHello retransmissions with no server answer).
    pub stall_reprobes: u64,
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

/// State of the per-host strategy detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostState {
    /// A probe is running in the background; packets for the host are held.
    Probing,
    /// The strategy chosen for this host.
    Ready(Strategy),
}

/// A UDP flow (remote address:port) seen outbound while waiting for a reply.
/// Used to detect a stalled voice/game path: outbound packets keep going but
/// no inbound reply ever arrives. A stalled flow is only reported in the log,
/// never dropped: games and voice have no TCP fallback.
#[derive(Clone, Debug)]
struct UdpFlow {
    /// When the first outbound packet of the flow was seen.
    first_out: Instant,
    /// When the most recent outbound packet was seen.
    last_out: Instant,
    /// Number of outbound packets seen.
    outbound_count: u32,
    /// True once an inbound reply from the remote was observed.
    responded: bool,
    /// True once a stalled flow was reported. The warning is logged once and
    /// the flow keeps being tracked until an inbound reply arrives.
    warned: bool,
    /// True when the flow is voice/video: a configured Discord voice port or a
    /// DTLS/STUN/RTP payload. Used to choose the log message and never to drop
    /// the flow (voice has no TCP fallback).
    voice: bool,
}

/// Retransmission tracking for a ClientHello whose host already has a strategy.
/// A browser that retransmits the same ClientHello (same sequence number) is a
/// sign the server never answered — the connection is stalled (typical for a
/// blocked video host). After enough retransmissions the host is re-probed with
/// an expanded strategy set.
#[derive(Clone, Debug)]
struct TcpStall {
    /// TCP sequence number of the ClientHello being tracked.
    seq: u32,
    /// When this sequence number was first seen.
    first_seen: Instant,
    /// How many times the same sequence number has been retransmitted.
    retransmissions: u32,
}

/// Shared state of the running engine. Kept behind an `Arc` so a probe thread
/// can wake the engine and flush the packets held for its host as soon as the
/// decision is ready.
struct EngineInner {
    config: EngineConfig,
    backend: Arc<dyn Backend>,
    stats: Arc<Mutex<Stats>>,
    /// When false the engine only counts packets and passes them through.
    active: Arc<AtomicBool>,
    logger: Logger,
    /// Local ports of in-flight TLS probes mapped to the strategy the engine
    /// must apply to their ClientHello (`None` = pass untouched).
    probe_ports: ProbePorts,
    /// Strategy chosen for each SNI host (lower-case) in per-host mode.
    host_cache: Arc<Mutex<HashMap<String, HostState>>>,
    /// ClientHello packets held while the strategy for their host is probed.
    pending: Mutex<Vec<(String, Packet)>>,
    /// Last held ClientHello per host. Kept after the fast fallback was sent,
    /// so a late background success can replay it with the confirmed strategy
    /// and rescue the connection the browser is still waiting for.
    last_held: Mutex<HashMap<String, Packet>>,
    /// Last strong strategy (one that desynchronises the real ClientHello)
    /// that worked in per-host mode; tried first for new hosts and reused as
    /// the fallback. Plain fakes are never stored here.
    preferred: Mutex<Option<Strategy>>,
    /// Shared stop flag: background probes check it so a stopped engine does
    /// not send anything or log late results.
    stop: Arc<AtomicBool>,
    /// File where learned host strategies are persisted between runs.
    cache_path: Mutex<Option<PathBuf>>,
    /// Outbound UDP flows awaiting a reply, keyed by "remote_ip:remote_port".
    /// Drives stalled-UDP diagnostics and the fake cutoff.
    udp_flows: Mutex<HashMap<String, UdpFlow>>,
    /// ClientHello retransmission tracking, keyed by "host|src_port". Used to
    /// detect a stalled connection (server not answering) and re-probe it.
    tcp_stall: Mutex<HashMap<String, TcpStall>>,
    /// Hosts escalated to the expanded strategy set, with the time of the last
    /// escalation. A host can be re-escalated after the cooldown, and a
    /// confirmed strategy clears the entry so a later stall probes again.
    escalated: Mutex<HashMap<String, Instant>>,
    /// Strategies that already failed (stalled) for a host or its base domain.
    /// Rotation skips them so a stalled host moves through the profile instead
    /// of retrying the same technique forever (Flowseal/zapret style cycling).
    rotation_failed: Mutex<HashMap<String, Vec<Strategy>>>,
    /// Strategy applied to real traffic per host, with the time it was first
    /// applied. A strategy that keeps the connection stable (no stall) for the
    /// passive-confirmation window is confirmed and cached, even when the active
    /// probe could not verify it (the probe's own ClientHello may be blocked).
    applied: Mutex<HashMap<String, (Strategy, Instant)>>,
    /// Strategies confirmed for a host (active probe or a stable traffic
    /// window). A confirmed strategy is sticky: a single stalled connection
    /// must not rotate it away, otherwise the host cycles through the whole
    /// profile every few seconds and every rotation breaks the connections
    /// that were already working.
    confirmed: Mutex<HashMap<String, Strategy>>,
    /// Stalled connections counted for a confirmed host since the last clean
    /// traffic window: (time of the last stall, number of stalled
    /// connections). The host rotates only after repeated stalls without any
    /// stable window in between.
    stall_evidence: Mutex<HashMap<String, (Instant, u32)>>,
}

/// The running DPI engine.
pub struct Engine {
    inner: Arc<EngineInner>,
    stop: Arc<AtomicBool>,
}

impl Engine {
    pub fn new(
        config: EngineConfig,
        backend: Arc<dyn Backend>,
        stats: Arc<Mutex<Stats>>,
        stop: Arc<AtomicBool>,
        active: Arc<AtomicBool>,
        logger: Logger,
        probe_ports: ProbePorts,
    ) -> Self {
        let inner = Arc::new(EngineInner {
            config,
            backend,
            stats,
            active,
            logger,
            probe_ports,
            host_cache: Arc::new(Mutex::new(HashMap::new())),
            pending: Mutex::new(Vec::new()),
            last_held: Mutex::new(HashMap::new()),
            preferred: Mutex::new(None),
            stop: Arc::clone(&stop),
            cache_path: Mutex::new(None),
            udp_flows: Mutex::new(HashMap::new()),
            tcp_stall: Mutex::new(HashMap::new()),
            escalated: Mutex::new(HashMap::new()),
            rotation_failed: Mutex::new(HashMap::new()),
            applied: Mutex::new(HashMap::new()),
            confirmed: Mutex::new(HashMap::new()),
            stall_evidence: Mutex::new(HashMap::new()),
        });
        Self { inner, stop }
    }

    /// Use `path` to persist learned per-host strategies.
    pub fn set_cache_path(&self, path: PathBuf) {
        if let Ok(mut slot) = self.inner.cache_path.lock() {
            *slot = Some(path);
        }
    }

    /// Preload previously learned strategies (host or base domain -> strategy)
    /// so the first ClientHello after a restart is handled without a probe.
    pub fn preload_host_cache(&self, entries: &[(String, Strategy)]) {
        if let Ok(mut cache) = self.inner.host_cache.lock() {
            for (host, strategy) in entries {
                if strategy.kind != StrategyKind::None {
                    cache.insert(host.clone(), HostState::Ready(*strategy));
                }
            }
        }
    }

    /// Process packets until stopped or the backend is shut down.
    pub fn run(&mut self) {
        while !self.stop.load(Ordering::SeqCst) {
            let Some(packet) = self.inner.backend.recv() else {
                break;
            };
            self.inner.flush_pending();
            self.inner.process(&packet);
        }
    }
}

impl EngineInner {
    /// Strategy for this ClientHello, or `None` when the host is being probed
    /// and the packet has been held until the decision is made.
    ///
    /// In per-host mode the first ClientHello for a new SNI starts a
    /// background TLS probe (direct path, then disorder, fake and split
    /// variants in parallel); the result is cached for the host. The engine
    /// loop keeps running, and the probe's own ClientHello is marked by its
    /// local port in `probe_ports`, so the engine applies the tested strategy
    /// to exactly the bytes the probe sends.
    fn effective_strategy(
        self: &Arc<Self>,
        client_hello: &tls::ClientHello,
        packet: &Packet,
    ) -> Option<Strategy> {
        if !self.config.per_host {
            return Some(self.config.strategy);
        }
        let Some(sni) = &client_hello.sni else {
            return Some(self.config.strategy);
        };
        let key = sni.to_ascii_lowercase();
        let state = self
            .host_cache
            .lock()
            .ok()
            .and_then(|cache| cache.get(&key).copied());
        match state {
            Some(HostState::Ready(strategy)) => Some(strategy),
            Some(HostState::Probing) => {
                self.hold(&key, packet);
                None
            }
            None => {
                // Reuse a strategy proven for the base domain before probing:
                // all rr*.googlevideo.com hosts, for example, share the strategy
                // found for googlevideo.com instead of probing each video host.
                // If the base domain probe is still running, wait for it instead
                // of starting a parallel probe for every sibling host (dozens of
                // TLS connections to the same CDN node make Google throttle the
                // video and YouTube loads only every other time).
                let base = base_domain(&key);
                let mut shared = None;
                let mut base_probing = false;
                if let Some(base) = &base {
                    if let Ok(cache) = self.host_cache.lock() {
                        match cache.get(base) {
                            Some(HostState::Ready(strategy))
                                if strategy.kind != StrategyKind::None =>
                            {
                                shared = Some(*strategy);
                            }
                            Some(HostState::Probing) => base_probing = true,
                            _ => {}
                        }
                    }
                }
                if let Some(strategy) = shared {
                    if let Ok(mut cache) = self.host_cache.lock() {
                        cache.insert(key, HostState::Ready(strategy));
                    }
                    return Some(strategy);
                }
                if base_probing {
                    if let Ok(mut cache) = self.host_cache.lock() {
                        cache.insert(key.clone(), HostState::Probing);
                    }
                    self.hold(&key, packet);
                    return None;
                }
                // No cached strategy for this host or its base domain: probe.
                if let Ok(mut cache) = self.host_cache.lock() {
                    cache.insert(key.clone(), HostState::Probing);
                    // Also mark the base domain as probing so sibling subdomains
                    // (e.g. all rr*.googlevideo.com) wait for this probe instead
                    // of starting their own in parallel.
                    if let Some(base) = base_domain(&key) {
                        cache
                            .entry(base)
                            .or_insert(HostState::Probing);
                    }
                }
                self.hold(&key, packet);
                self.spawn_probe(key, sni.clone());
                None
            }
        }
    }

    /// Hold a packet until the strategy for its host is known. A browser
    /// retransmission of the same ClientHello (same host and source port)
    /// replaces the held copy instead of being sent twice.
    fn hold(&self, key: &str, packet: &Packet) {
        if let Ok(mut last) = self.last_held.lock() {
            if last.len() >= 64 && !last.contains_key(key) {
                if let Some(oldest) = last.keys().next().cloned() {
                    last.remove(&oldest);
                }
            }
            last.insert(key.to_string(), packet.clone());
        }
        let flow = packet_flow_port(&packet.data);
        if let Ok(mut pending) = self.pending.lock() {
            if let Some(flow) = flow {
                if let Some(entry) = pending.iter_mut().find(|(held_key, held)| {
                    held_key == key && packet_flow_port(&held.data) == Some(flow)
                }) {
                    *entry = (key.to_string(), packet.clone());
                    return;
                }
            }
            // Bound the queue: the browser retransmits the ClientHello anyway.
            if pending.len() >= 64 {
                pending.remove(0);
            }
            pending.push((key.to_string(), packet.clone()));
        }
    }

    /// Remember an active strategy for the host and its base domain, and
    /// persist the learned cache so the next run skips probing.
    ///
    /// Returns `true` when this is a new confirmation for the host (the host
    /// had no confirmed strategy or a different one). Repeated confirmations
    /// of the same strategy are not logged or propagated again: a passive
    /// confirmation repeats every few seconds while the host keeps working
    /// and must not rewrite the base domain or reset the rotation history.
    fn remember(&self, key: &str, strategy: Strategy) -> bool {
        if strategy.kind == StrategyKind::None {
            return false;
        }
        let is_new = self
            .confirmed
            .lock()
            .map(|mut confirmed| {
                if confirmed.get(key) == Some(&strategy) {
                    false
                } else {
                    confirmed.insert(key.to_string(), strategy);
                    true
                }
            })
            .unwrap_or(true);
        let mut changed = is_new;
        if let Ok(mut cache) = self.host_cache.lock() {
            // Save for the exact host.
            let host_changed =
                !matches!(cache.get(key), Some(HostState::Ready(prev)) if *prev == strategy);
            if host_changed {
                cache.insert(key.to_string(), HostState::Ready(strategy));
                changed = true;
            }
            // Also save for the base domain so sibling subdomains reuse it.
            // A repeated confirmation does not overwrite a base entry that
            // already has a concrete strategy (another sibling may have been
            // confirmed with its own one).
            if let Some(base) = base_domain(key) {
                let base_ready = matches!(cache.get(&base), Some(HostState::Ready(_)));
                if is_new || !base_ready {
                    cache.insert(base, HostState::Ready(strategy));
                }
            }
        }
        // A confirmed strategy clears the escalation state so a later stall can
        // probe again instead of being stuck with the failed entry.
        if let Ok(mut escalated) = self.escalated.lock() {
            escalated.remove(key);
            if let Some(base) = base_domain(key) {
                escalated.remove(&base);
            }
        }
        // A new confirmation starts a clean stall history. The failure list is
        // kept: a strategy that already failed for this host stays skipped in
        // the rotation order instead of being retried right after a stall.
        if is_new {
            if let Ok(mut evidence) = self.stall_evidence.lock() {
                evidence.remove(key);
            }
        }
        if changed {
            self.persist_cache();
        }
        is_new
    }

    /// Record the strategy applied to a host's real traffic, with the time it
    /// was first applied. Re-applying the same strategy keeps the original
    /// timer; switching to a different strategy resets it. A stalled host is
    /// removed by [`rotate_host`](Self::rotate_host) so a failing strategy
    /// is never passively confirmed.
    fn note_applied(&self, key: &str, strategy: Strategy) {
        if strategy.kind == StrategyKind::None || strategy.kind == StrategyKind::Auto {
            return;
        }
        if let Ok(mut applied) = self.applied.lock() {
            let same = matches!(applied.get(key), Some((prev, _)) if *prev == strategy);
            if !same {
                applied.insert(key.to_string(), (strategy, Instant::now()));
            }
        }
    }

    /// Confirm strategies that have kept a host's connection stable for
    /// [`PASSIVE_CONFIRM_SECS`]. The active probe may never confirm a strategy
    /// (its own ClientHello can be fingerprint-blocked by the DPI), so real
    /// browser traffic is the reliable signal: a host whose ClientHello is not
    /// retransmitted after the strategy is applied has a working path.
    fn sweep_passive_confirmations(&self, now: Instant) {
        let window = Duration::from_secs(PASSIVE_CONFIRM_SECS);
        let due: Vec<(String, Strategy)> = {
            let mut applied = match self.applied.lock() {
                Ok(applied) => applied,
                Err(_) => return,
            };
            let mut due = Vec::new();
            applied.retain(|host, (strategy, first)| {
                if now.saturating_duration_since(*first) >= window {
                    due.push((host.clone(), *strategy));
                    false
                } else {
                    true
                }
            });
            due
        };
        for (host, strategy) in due {
            if strategy.kind == StrategyKind::None {
                continue;
            }
            let is_new = self.remember(&host, strategy);
            // A full clean window after the last stall proves the strategy
            // works: reset the stall evidence so a flaky-but-working path
            // (one stalled connection every few seconds apart) never rotates
            // the confirmed strategy away.
            let clean_window = self
                .stall_evidence
                .lock()
                .ok()
                .map(|evidence| match evidence.get(&host) {
                    Some((last_stall, _)) => {
                        now.saturating_duration_since(*last_stall) >= window
                    }
                    None => true,
                })
                .unwrap_or(true);
            if clean_window {
                if let Ok(mut evidence) = self.stall_evidence.lock() {
                    evidence.remove(&host);
                }
            }
            if !is_new {
                continue;
            }
            if is_reusable_fallback(strategy.kind) {
                if let Ok(mut preferred) = self.preferred.lock() {
                    *preferred = Some(strategy);
                }
            }
            self.logger.info(format!(
                "DPI: {host} — стратегия подтверждена трафиком (соединение стабильно {} с): {}",
                window.as_secs(),
                strategy.describe()
            ));
        }
    }

    /// Background loop that periodically sweeps passive confirmations until the
    /// engine is stopped. Sleeps in short slices so `stop()` does not have to
    /// wait for the full sweep interval.
    fn confirm_loop(self: &Arc<Self>, stop: Arc<AtomicBool>) {
        let interval = Duration::from_secs(2);
        let step = Duration::from_millis(100);
        let mut slept = Duration::ZERO;
        while !stop.load(Ordering::SeqCst) {
            std::thread::sleep(step);
            if stop.load(Ordering::SeqCst) {
                break;
            }
            slept += step;
            if slept >= interval {
                slept = Duration::ZERO;
                self.sweep_passive_confirmations(Instant::now());
            }
        }
    }

    /// Write all confirmed host/base-domain strategies to the cache file.
    fn persist_cache(&self) {
        let path = self
            .cache_path
            .lock()
            .ok()
            .and_then(|slot| slot.clone());
        let Some(path) = path else {
            return;
        };
        let entries = self
            .host_cache
            .lock()
            .ok()
            .map(|cache| {
                cache
                    .iter()
                    .filter_map(|(host, state)| match state {
                        HostState::Ready(strategy)
                            if strategy.kind != StrategyKind::None
                                && strategy.kind != StrategyKind::Auto =>
                        {
                            Some((host.clone(), *strategy))
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if let Err(error) = save_strategy_cache(&path, &entries) {
            self.logger.warn(format!(
                "DPI: не удалось сохранить кэш стратегий {}: {error}",
                path.display()
            ));
        }
    }

    /// Run the TLS probe for one host in the background and cache the result.
    fn spawn_probe(self: &Arc<Self>, key: String, sni: String) {
        let inner = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("dpi-probe".to_string())
            .spawn(move || {
                let failed = inner.failed_snapshot(&key);
                let detection = detect_host_strategy(&sni, &inner, &failed);
                if inner.stop.load(Ordering::SeqCst) {
                    if let Some(late) = &detection.late {
                        late.stop_workers.store(true, Ordering::SeqCst);
                    }
                    return;
                }
                let strategy = detection.strategy;
                if detection.confirmed && strategy.kind != StrategyKind::None {
                    // Only a strategy that desynchronises the real packet is
                    // worth propagating to other hosts. A plain fake confirmed
                    // for one host (for example an image CDN) must not be tried
                    // first — or reused as a fallback — for a blocked video
                    // host, where it would leave the real ClientHello intact.
                    let confirmed_now = inner.remember(&key, strategy);
                    if confirmed_now && is_reusable_fallback(strategy.kind) {
                        if let Ok(mut preferred) = inner.preferred.lock() {
                            *preferred = Some(strategy);
                        }
                    }
                }
                inner.store_host_decision(&key, strategy);
                // Send the held ClientHello right away instead of waiting for
                // the next packet (the browser retransmission may be a second
                // away, and WinDivert does not hold packets forever).
                inner.flush_pending();
                // When no candidate passed within the fast budget, keep
                // listening: the first strategy that passes later upgrades the
                // host entry and its base domain.
                if let Some(late) = detection.late {
                    let inner = Arc::clone(&inner);
                    let _ = std::thread::Builder::new()
                        .name("dpi-probe-late".to_string())
                        .spawn(move || {
                            // Poll the late result with a timeout so the thread
                            // notices a stop request instead of waiting for the
                            // background probe to finish.
                            let strategy = loop {
                                if inner.stop.load(Ordering::SeqCst) {
                                    late.stop_workers.store(true, Ordering::SeqCst);
                                    return;
                                }
                                match late.receiver.recv_timeout(Duration::from_millis(100)) {
                                    Ok(strategy) => break strategy,
                                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                        late.stop_workers.store(true, Ordering::SeqCst);
                                        return;
                                    }
                                }
                            };
                            // A late winner is enough: stop the remaining
                            // workers before they open more probe connections.
                            late.stop_workers.store(true, Ordering::SeqCst);
                            if inner.stop.load(Ordering::SeqCst) {
                                return;
                            }
                            if strategy.kind == StrategyKind::None {
                                return;
                            }
                            inner.logger.info(format!(
                                "DPI: {sni} — выбрана стратегия: {} (фоновая проба)",
                                strategy.describe()
                            ));
                            let confirmed_now = inner.remember(&key, strategy);
                            if confirmed_now && is_reusable_fallback(strategy.kind) {
                                if let Ok(mut preferred) = inner.preferred.lock() {
                                    *preferred = Some(strategy);
                                }
                            }
                            inner.store_host_decision(&key, strategy);
                            // The fast fallback was already sent and the
                            // browser may still wait for the handshake: replay
                            // the last held ClientHello with the confirmed
                            // strategy. TCP treats the duplicate as a
                            // retransmission, so this is safe.
                            let replay = inner
                                .last_held
                                .lock()
                                .ok()
                                .and_then(|held| held.get(&key).cloned());
                            if let Some(packet) = replay {
                                inner.logger.info(format!(
                                    "DPI: {sni} — повторно отправляю ClientHello с подтверждённой стратегией"
                                ));
                                inner.apply(strategy, &packet);
                            }
                        });
                }
            });
    }

    /// Store the decision for a host. When its base domain is still waiting on
    /// this probe, share the decision with it so sibling subdomains are
    /// released instead of starting their own parallel probes.
    fn store_host_decision(&self, key: &str, strategy: Strategy) {
        if let Ok(mut cache) = self.host_cache.lock() {
            cache.insert(key.to_string(), HostState::Ready(strategy));
            if let Some(base) = base_domain(key) {
                let base_ready = matches!(cache.get(&base), Some(HostState::Ready(_)));
                if !base_ready {
                    cache.insert(base, HostState::Ready(strategy));
                }
            }
        }
    }

    /// Send packets that waited for their host's probe decision, once it is
    /// known.
    fn flush_pending(&self) {
        let ready: Vec<(Packet, Strategy)> = {
            let Ok(mut pending) = self.pending.lock() else {
                return;
            };
            let Ok(mut cache) = self.host_cache.lock() else {
                return;
            };
            let mut ready = Vec::new();
            let mut rest = Vec::with_capacity(pending.len());
            for (key, packet) in pending.drain(..) {
                let strategy = match cache.get(&key) {
                    Some(HostState::Ready(strategy)) => Some(*strategy),
                    _ => base_domain(&key).and_then(|base| match cache.get(&base) {
                        Some(HostState::Ready(strategy)) => Some(*strategy),
                        _ => None,
                    }),
                };
                match strategy {
                    Some(strategy) => {
                        let already_ready = matches!(cache.get(&key), Some(HostState::Ready(_)));
                        if !already_ready {
                            cache.insert(key.clone(), HostState::Ready(strategy));
                        }
                        ready.push((packet, strategy));
                    }
                    None => rest.push((key, packet)),
                }
            }
            *pending = rest;
            ready
        };
        for (packet, strategy) in ready {
            if strategy.kind == StrategyKind::None {
                self.pass(&packet);
            } else {
                self.apply(strategy, &packet);
            }
        }
    }

    /// Strategy registered for a probe's local port, if any.
    fn probe_strategy(&self, port: u16) -> Option<Strategy> {
        self.probe_ports
            .lock()
            .ok()
            .and_then(|ports| ports.get(&port).copied())
    }

    fn process(self: &Arc<Self>, packet: &Packet) {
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

        // UDP: QUIC (443) is dropped to force a TCP fallback; voice/game ports
        // are tracked for a blocked-path (no reply) auto-fallback.
        if protocol == 17 {
            if self.handle_udp(packet, header_len) {
                return; // dropped
            }
            self.pass(packet);
            return;
        }
        if protocol != 6 {
            self.pass(packet);
            return;
        }
        // The WinDivert filter only captures outbound TCP, so every TCP packet
        // reaching here is an outgoing segment to desynchronise.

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

        // Probe ClientHello: apply the strategy registered for its local port
        // (or pass untouched for the direct probe) instead of running host
        // detection recursively. Probe packets are not counted as user
        // ClientHellos.
        if let Some(strategy) = self.probe_strategy(tcp.src_port) {
            if strategy.kind == StrategyKind::None {
                self.pass(packet);
            } else {
                self.apply(strategy, packet);
            }
            return;
        }

        self.bump(|stats| stats.client_hellos += 1);
        if !self.host_allowed(&client_hello) {
            self.pass(packet);
            return;
        }
        // In per-host mode a new host is probed in the background and this
        // packet is held until the decision is ready (see `flush_pending`).
        let Some(mut strategy) = self.effective_strategy(&client_hello, packet) else {
            return;
        };
        // A host whose ClientHello keeps being retransmitted is stalled: the
        // server never answered (typical for a blocked video host). An
        // unconfirmed strategy is rotated to the next profile candidate right
        // away, like switching Flowseal/zapret profiles. A strategy confirmed
        // by real traffic is sticky: a single stalled connection does not
        // rotate it, otherwise the host would cycle through the whole profile
        // and break the connections that were already working. The stall check
        // runs before the `None` early return too: a host cached as directly
        // reachable can become blocked later and must be re-probed as well.
        if self.config.per_host {
            if let Some(sni) = &client_hello.sni {
                let key = sni.to_ascii_lowercase();
                if self.note_tcp_stall(&key, &tcp, Instant::now()) {
                    match self.rotate_host(&key, sni, strategy) {
                        Some(next) => strategy = next,
                        None => {
                            // The confirmed strategy is kept: restart the
                            // passive confirmation window from this stall so
                            // the stalled connection is not mistaken for a
                            // stable one by an older confirmation timer.
                            if let Ok(mut applied) = self.applied.lock() {
                                applied.remove(&key);
                            }
                        }
                    }
                }
            }
        }
        if strategy.kind == StrategyKind::None {
            self.pass(packet);
            return;
        }
        // Record the strategy applied to real traffic so a connection that stays
        // stable can passively confirm it (see `sweep_passive_confirmations`).
        if let Some(sni) = &client_hello.sni {
            self.note_applied(&sni.to_ascii_lowercase(), strategy);
        }
        self.apply(strategy, packet);
    }

    /// Track ClientHello retransmissions for a host that already has a strategy.
    /// Returns `true` once the same sequence number has been retransmitted
    /// enough times to conclude the server is not answering (the connection is
    /// stalled). Keyed by host and source port so parallel connections to the
    /// same host are tracked independently.
    fn note_tcp_stall(&self, key: &str, tcp: &packet::Tcp, now: Instant) -> bool {
        let stall_key = format!("{key}|{}", tcp.src_port);
        let mut stalls = match self.tcp_stall.lock() {
            Ok(stalls) => stalls,
            Err(_) => return false,
        };
        // Bound the table: drop the oldest entries when it grows too large.
        if stalls.len() >= 256 && !stalls.contains_key(&stall_key) {
            if let Some(oldest) = stalls.keys().next().cloned() {
                stalls.remove(&oldest);
            }
        }
        // A fresh entry is the first sighting of this sequence number, not a
        // retransmission; only count subsequent sightings of the same seq.
        let existed = stalls.contains_key(&stall_key);
        let entry = stalls.entry(stall_key).or_insert(TcpStall {
            seq: tcp.seq,
            first_seen: now,
            retransmissions: 0,
        });
        if existed {
            if entry.seq == tcp.seq {
                entry.retransmissions = entry.retransmissions.saturating_add(1);
                // Report the stall once per connection. Further retransmissions
                // of the same sequence number must not rotate the host again
                // before the new strategy has had a chance to get a reply.
                return entry.retransmissions == TCP_STALL_RETRANSMISSIONS;
            } else {
                // A different sequence number means a new connection: reset.
                entry.seq = tcp.seq;
                entry.first_seen = now;
                entry.retransmissions = 0;
            }
        }
        false
    }

    /// True when this host was rotated/escalated recently (within the cooldown),
    /// so a single stall does not skip through the whole profile at once. After
    /// the cooldown a new stall rotates again.
    fn is_escalated(&self, key: &str) -> bool {
        self.escalated
            .lock()
            .map(|map| {
                map.get(key)
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(ESCALATION_COOLDOWN_SECS))
            })
            .unwrap_or(false)
    }

    /// Snapshot of strategies that already failed for this host, including
    /// failures recorded for its base domain (shared between sibling hosts).
    fn failed_snapshot(&self, key: &str) -> Vec<Strategy> {
        let Ok(failed) = self.rotation_failed.lock() else {
            return Vec::new();
        };
        let mut result = failed.get(key).cloned().unwrap_or_default();
        if let Some(base) = base_domain(key) {
            if let Some(base_failed) = failed.get(&base) {
                for strategy in base_failed {
                    if !result.contains(strategy) {
                        result.push(*strategy);
                    }
                }
            }
        }
        result
    }

    /// Rotate a stalled host to the next strategy of its profile (Flowseal/
    /// zapret-style cycling). The failed strategy is remembered and skipped,
    /// the next candidate is applied immediately to the retransmitted
    /// ClientHello, and the decision is propagated to the base domain and cached
    /// sibling hosts using the same failed strategy (all rr*.googlevideo.com
    /// hosts rotate together).
    ///
    /// Returns `None` while the per-host cooldown is active, and when the
    /// current strategy was confirmed by real traffic: a confirmed strategy is
    /// kept through a single stalled connection and rotates only after several
    /// stalled connections in a row without a stable window between them.
    fn rotate_host(&self, key: &str, sni: &str, current: Strategy) -> Option<Strategy> {
        if self.is_escalated(key) {
            return None;
        }
        let confirmed = self
            .confirmed
            .lock()
            .map(|confirmed| confirmed.get(key) == Some(&current))
            .unwrap_or(false);
        if confirmed {
            let now = Instant::now();
            let count = self
                .stall_evidence
                .lock()
                .map(|mut evidence| {
                    let entry = evidence.entry(key.to_string()).or_insert((now, 0));
                    if now.saturating_duration_since(entry.0)
                        > Duration::from_secs(STALL_EVIDENCE_WINDOW_SECS)
                    {
                        entry.1 = 0;
                    }
                    entry.0 = now;
                    entry.1 = entry.1.saturating_add(1);
                    entry.1
                })
                .unwrap_or(STALLS_BEFORE_ROTATE_CONFIRMED);
            if count < STALLS_BEFORE_ROTATE_CONFIRMED {
                self.logger.info(format!(
                    "DPI: {key} — зависло соединение при подтверждённой стратегии {}, остаюсь на ней ({}/{})",
                    current.describe(),
                    count,
                    STALLS_BEFORE_ROTATE_CONFIRMED
                ));
                return None;
            }
        }
        if let Ok(mut map) = self.escalated.lock() {
            map.insert(key.to_string(), Instant::now());
        }
        let mut failed = self.failed_snapshot(key);
        if !failed.contains(&current) {
            failed.push(current);
        }
        let candidates = host_probe_candidates(sni, true, &self.config.strategy_candidates);
        let next = next_rotation_candidate(&candidates, current, &mut failed);
        if let Ok(mut map) = self.rotation_failed.lock() {
            map.insert(key.to_string(), failed.clone());
            if let Some(base) = base_domain(key) {
                map.insert(base, failed);
            }
        }
        // The failed strategy must not be passively confirmed as working.
        if let Ok(mut applied) = self.applied.lock() {
            applied.remove(key);
        }
        if let Ok(mut confirmed) = self.confirmed.lock() {
            confirmed.remove(key);
        }
        if let Ok(mut evidence) = self.stall_evidence.lock() {
            evidence.remove(key);
        }
        // Siblings that use the same strategy rotate too, except those whose
        // own strategy was already confirmed by real traffic: rotating them
        // would break their working connections.
        let confirmed_hosts: Vec<String> = self
            .confirmed
            .lock()
            .ok()
            .map(|confirmed| {
                confirmed
                    .iter()
                    .filter(|(_, strategy)| **strategy == current)
                    .map(|(host, _)| host.clone())
                    .collect()
            })
            .unwrap_or_default();
        let base = base_domain(key);
        if let Ok(mut cache) = self.host_cache.lock() {
            cache.insert(key.to_string(), HostState::Ready(next));
            if let Some(base) = &base {
                let suffix = format!(".{base}");
                for (host, state) in cache.iter_mut() {
                    if let HostState::Ready(strategy) = state {
                        if *strategy == current
                            && (host == base || host.ends_with(&suffix))
                            && !confirmed_hosts.contains(host)
                        {
                            *state = HostState::Ready(next);
                        }
                    }
                }
            }
        }
        self.bump(|stats| stats.stall_reprobes += 1);
        let reason = if confirmed {
            "подтверждённая стратегия перестала отвечать"
        } else {
            "сервер не ответил на ClientHello"
        };
        self.logger.warn(format!(
            "DPI: {key} — стратегия {} не сработала ({reason}), переключаюсь на {}",
            current.describe(),
            next.describe()
        ));
        Some(next)
    }

    /// Handle a UDP packet. Returns `true` when the packet was handled and must
    /// not be passed as-is: QUIC is dropped and a voice/game DTLS/STUN handshake
    /// may be sent as IP fragments or preceded by fake QUIC packets. Outbound
    /// flows are tracked for diagnostics and the fake cutoff; a flow that gets no
    /// reply is only reported in the log, never dropped: games and voice have no
    /// TCP fallback, so dropping UDP kills the connection outright.
    fn handle_udp(&self, packet: &Packet, header_len: usize) -> bool {
        let outbound = packet_is_outbound(&packet.addr).unwrap_or(true);
        let Some(udp) = packet::parse_udp(&packet.data, header_len) else {
            return false;
        };
        let payload_offset = header_len + 8;
        let payload = packet.data.get(payload_offset..).unwrap_or(&[]);
        if outbound {
            // QUIC runs over UDP 443: drop it so browsers fall back to TCP/TLS.
            if self.config.block_quic && udp.dst_port == 443 {
                self.bump(|stats| stats.quic_blocked += 1);
                return true;
            }
            // Skip loopback (the local DNS proxy and other local services),
            // multicast/broadcast (LAN discovery, mDNS: no unicast reply is
            // ever expected) and well-known service ports.
            let trackable = udp_remote(packet, true).is_some_and(|(ip, _)| {
                !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_unspecified()
                    && !is_broadcast_like(ip)
                    && !is_well_known_udp_port(udp.dst_port)
            });
            if trackable {
                let key = udp_remote(packet, true)
                    .map(|(ip, port)| format!("{ip}:{port}"))
                    .unwrap_or_else(|| format!("?:{}", udp.dst_port));
                // A voice flow is recognised both by the configured Discord
                // port ranges and by its payload (DTLS/STUN/RTP). Discord uses
                // voice ports far outside 50000-50099, and a flow on such a
                // port must still be treated as voice.
                let voice = self.is_voice_port(udp.dst_port) || is_voice_payload(payload);
                let first = !self.udp_flow_seen(&key);
                if voice && first {
                    self.logger.info(format!(
                        "DPI: UDP поток {} → порт {} ({}, {} байт), жду ответ",
                        key,
                        udp.dst_port,
                        udp_packet_kind(payload),
                        payload.len()
                    ));
                }
                // Number of this outbound packet in the flow: the fake desync
                // is only applied to the first packets, like zapret's
                // `--dpi-desync-cutoff`.
                let packet_number = self.udp_flow_count(&key) + 1;
                // Register the flow BEFORE any desync: a modified packet
                // returns early, and if the flow were not recorded every
                // following packet would look like the first one and be
                // desynced too.
                self.note_udp_outbound(&key, udp.dst_port, voice, Instant::now());
                // Voice handshake (DTLS ClientHello / STUN IP discovery):
                // the TSPU blocks the first packets of a voice flow to the
                // Cloudflare edge (104.29.x.x:19294-19344). Two ways around:
                //  * fake: a benign QUIC Initial is sent first, so the
                //    stateful DPI classifies the flow as QUIC and lets the
                //    real handshake through (zapret's Discord fix);
                //  * ipfrag: split the handshake into IP fragments a DPI
                //    without IP reassembly cannot see.
                if is_udp_handshake(payload) {
                    let faked = self.config.udp_fake
                        && packet_number <= UDP_FAKE_CUTOFF
                        && self.send_udp_fakes(packet);
                    if faked {
                        self.pass(packet);
                        return true;
                    }
                    if self.config.udp_ipfrag {
                        if let Some(fragments) =
                            packet::ip_fragments(&packet.data, UDP_FRAG_PAYLOAD)
                        {
                            self.send_fragments(packet, &fragments);
                            return true;
                        }
                    }
                }
            }
            return false;
        }
        // Inbound: an answer from the remote marks that flow as alive.
        if let Some((ip, port)) = udp_remote(packet, false) {
            let key = format!("{ip}:{port}");
            if self.note_udp_inbound(&key) && self.is_tracked_port(port) {
                self.logger.info(format!(
                    "DPI: UDP поток {} — получен ответ ({}, {} байт), путь рабочий",
                    key,
                    udp_packet_kind(payload),
                    payload.len()
                ));
            }
        }
        false
    }

    /// Whether an outbound flow for this endpoint has already been tracked.
    fn udp_flow_seen(&self, key: &str) -> bool {
        self.udp_flows
            .lock()
            .map(|flows| flows.contains_key(key))
            .unwrap_or(false)
    }

    /// How many outbound packets were already seen for this flow (0 if new).
    fn udp_flow_count(&self, key: &str) -> u32 {
        self.udp_flows
            .lock()
            .ok()
            .and_then(|flows| flows.get(key).map(|flow| flow.outbound_count))
            .unwrap_or(0)
    }

    /// Whether `port` is one of the explicitly configured voice UDP ports.
    fn is_voice_port(&self, port: u16) -> bool {
        self.config.udp_ports.contains(&port)
    }

    /// Whether `port` is one of the explicitly configured game UDP ports.
    fn is_game_port(&self, port: u16) -> bool {
        self.config.game_ports.contains(&port)
    }

    /// Whether `port` is in either explicit list (voice or game). Explicit ports
    /// use the fast stall threshold; other ports use the conservative one.
    fn is_tracked_port(&self, port: u16) -> bool {
        self.is_voice_port(port) || self.is_game_port(port)
    }

    /// Record an outbound UDP packet and, when stalled-path detection is on,
    /// report flows that get no reply. A stalled flow is never dropped: games
    /// and voice have no TCP fallback, so dropping UDP only kills the
    /// connection (that is what made games fail to connect and Discord voice
    /// jump to 5000 ms after the handshake). Explicit voice/game ports use
    /// [`UDP_STALL_TIMEOUT_SECS`] and two packets; auto-detected ports use
    /// [`UDP_AUTO_TIMEOUT_SECS`] and more packets, so transient loss on an
    /// unknown port is not mistaken for a block.
    fn note_udp_outbound(&self, key: &str, dst_port: u16, voice_payload: bool, now: Instant) {
        let mut voice_warned = Vec::new();
        let mut game_warned = Vec::new();
        {
            let mut flows = match self.udp_flows.lock() {
                Ok(flows) => flows,
                Err(_) => return,
            };
            if flows.len() >= UDP_FLOW_LIMIT && !flows.contains_key(key) {
                // Evict the least recently active flow (not an arbitrary
                // HashMap key): a long-running flow must not be forgotten
                // mid-way just because many short ones arrived.
                if let Some(oldest) = flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last_out)
                    .map(|(flow_key, _)| flow_key.clone())
                {
                    flows.remove(&oldest);
                }
            }
            let entry = flows.entry(key.to_string()).or_insert(UdpFlow {
                first_out: now,
                last_out: now,
                outbound_count: 0,
                responded: false,
                warned: false,
                voice: false,
            });
            entry.last_out = now;
            entry.outbound_count = entry.outbound_count.saturating_add(1);
            if voice_payload || self.is_voice_port(dst_port) {
                entry.voice = true;
            }
            if !self.config.auto_block_stalled_udp {
                return;
            }
            for (flow_key, flow) in flows.iter_mut() {
                if flow.responded || flow.warned {
                    continue;
                }
                let port = flow_key
                    .rsplit(':')
                    .next()
                    .and_then(|p| p.parse::<u16>().ok());
                let Some(port) = port else { continue };
                let explicit = self.is_tracked_port(port);
                let (min_packets, timeout) = if explicit {
                    (2, UDP_STALL_TIMEOUT_SECS)
                } else {
                    (UDP_AUTO_MIN_PACKETS, UDP_AUTO_TIMEOUT_SECS)
                };
                if flow.outbound_count < min_packets {
                    continue;
                }
                if now.saturating_duration_since(flow.first_out) >= Duration::from_secs(timeout) {
                    flow.warned = true;
                    if flow.voice {
                        voice_warned.push(flow_key.clone());
                    } else {
                        game_warned.push(flow_key.clone());
                    }
                }
            }
        }
        let stalled = voice_warned.len() + game_warned.len();
        if stalled > 0 {
            self.bump(|stats| stats.udp_stalled += stalled as u64);
        }
        if !voice_warned.is_empty() {
            self.logger.warn(format!(
                "DPI: голосовой UDP-поток(ы) {} — нет ответа (блокировка), UDP не дропаю (у голоса нет TCP-фолбэка), продолжаю попытки обхода",
                voice_warned.join(", ")
            ));
        }
        if !game_warned.is_empty() {
            self.logger.warn(format!(
                "DPI: UDP-поток(ы) {} — нет ответа (блокировка), UDP не дропаю: у игр и приложений нет TCP-фолбэка, дроп только убил бы соединение",
                game_warned.join(", ")
            ));
        }
    }

    /// Mark a flow as answered by an inbound reply so it is never blocked.
    /// Returns `true` when this was the first reply for the flow.
    fn note_udp_inbound(&self, key: &str) -> bool {
        if let Ok(mut flows) = self.udp_flows.lock() {
            if let Some(flow) = flows.get_mut(key) {
                let first = !flow.responded;
                flow.responded = true;
                return first;
            }
        }
        false
    }

    /// Apply a concrete strategy to a TLS ClientHello packet.
    fn apply(&self, strategy: Strategy, packet: &Packet) {
        let Some(version) = packet::ip_version(&packet.data) else {
            self.pass(packet);
            return;
        };
        let header_len = match version {
            4 => match packet::parse_ipv4(&packet.data) {
                Some(ip) => (ip.ihl as usize) * 4,
                None => {
                    self.pass(packet);
                    return;
                }
            },
            6 => 40,
            _ => {
                self.pass(packet);
                return;
            }
        };
        let Some(tcp) = packet::parse_tcp(&packet.data, header_len) else {
            self.pass(packet);
            return;
        };
        let payload_offset = header_len + (tcp.data_offset as usize) * 4;
        if payload_offset >= packet.data.len() {
            self.pass(packet);
            return;
        }
        let payload = &packet.data[payload_offset..];
        let Some(client_hello) = tls::parse_client_hello(payload) else {
            self.pass(packet);
            return;
        };

        match strategy.kind {
            StrategyKind::Split
            | StrategyKind::Split1
            | StrategyKind::Disorder
            | StrategyKind::Disorder1 => {
                let disorder = matches!(
                    strategy.kind,
                    StrategyKind::Disorder | StrategyKind::Disorder1
                );
                // Position 0 means automatic: split inside the SNI host name.
                let position = match strategy.kind {
                    StrategyKind::Split1 | StrategyKind::Disorder1 => 1,
                    _ if strategy.position == 0 => tls::split_position(&client_hello)
                        .unwrap_or(self.config.split_position),
                    _ => strategy.position,
                }
                .min(payload.len().saturating_sub(1));
                match tls::split_segment(&packet.data, position) {
                    Some((first, second)) => self.send_segments(packet, first, second, disorder),
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::Case | StrategyKind::Alias => {
                let modified = if strategy.kind == StrategyKind::Case {
                    tls::mixed_case_sni(&packet.data, &client_hello)
                } else {
                    tls::alias_sni(&packet.data, &client_hello)
                };
                match modified {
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
                }
            }
            StrategyKind::Fake => {
                // Fake ClientHello with a Google SNI and a low TTL, then the
                // real packet untouched. The fake reaches the DPI but dies on
                // the way to the server.
                let ttl = if strategy.ttl == 0 {
                    self.config.fake_ttl
                } else {
                    strategy.ttl
                };
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::fake_ttl(&data, ttl));
                self.send_fake(packet, fake, false);
                self.pass(packet);
                self.bump(|stats| stats.packets_modified += 1);
            }
            StrategyKind::FakeBadsum => {
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::corrupt_tcp_checksum(&data));
                // Clear the TCPChecksum flag so WinDivert injects the packet
                // with the corrupted checksum instead of recomputing it.
                self.send_fake(packet, fake, true);
                self.pass(packet);
                self.bump(|stats| stats.packets_modified += 1);
            }
            StrategyKind::FakeBadseq => {
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::shift_seq(&data, BADSEQ_SHIFT));
                self.send_fake(packet, fake, false);
                self.pass(packet);
                self.bump(|stats| stats.packets_modified += 1);
            }
            StrategyKind::FakeDataNoAck => {
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::clear_ack_flag(&data));
                self.send_fake(packet, fake, false);
                self.pass(packet);
                self.bump(|stats| stats.packets_modified += 1);
            }
            StrategyKind::FakeMd5Sig => {
                // Invalid TCP-MD5 option: a real server drops the segment, the
                // DPI parses the Google ClientHello (md5sig fooling).
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::add_md5_option(&data));
                self.send_fake(packet, fake, false);
                self.pass(packet);
                self.bump(|stats| stats.packets_modified += 1);
            }
            StrategyKind::FakeSplit | StrategyKind::FakeDisorder => {
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::corrupt_tcp_checksum(&data));
                self.send_fake(packet, fake, true);
                let disorder = strategy.kind == StrategyKind::FakeDisorder;
                let position = if strategy.position == 0 {
                    tls::split_position(&client_hello).unwrap_or(self.config.split_position)
                } else {
                    strategy.position
                }
                .min(payload.len().saturating_sub(1));
                match tls::split_segment(&packet.data, position) {
                    Some((first, second)) => self.send_segments(packet, first, second, disorder),
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::FakeMd5SigSplit | StrategyKind::FakeMd5SigDisorder => {
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::add_md5_option(&data));
                self.send_fake(packet, fake, false);
                let disorder = strategy.kind == StrategyKind::FakeMd5SigDisorder;
                // zapret's `fake,split2` / `fake,disorder2`: split after two
                // TLS record bytes unless an explicit position is configured.
                let position = if strategy.position == 0 {
                    2
                } else {
                    strategy.position
                }
                .min(payload.len().saturating_sub(1));
                match tls::split_segment(&packet.data, position) {
                    Some((first, second)) => self.send_segments(packet, first, second, disorder),
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::FakeBadseqSplit | StrategyKind::FakeBadseqDisorder => {
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::shift_seq(&data, BADSEQ_SHIFT));
                self.send_fake(packet, fake, false);
                let disorder = strategy.kind == StrategyKind::FakeBadseqDisorder;
                let position = if strategy.position == 0 {
                    2
                } else {
                    strategy.position
                }
                .min(payload.len().saturating_sub(1));
                match tls::split_segment(&packet.data, position) {
                    Some((first, second)) => self.send_segments(packet, first, second, disorder),
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::TlsRec => {
                // Re-frame the ClientHello handshake into two TLS records.
                // The handshake bytes (and thus the TLS transcript) are
                // unchanged; only a 5-byte record header is inserted.
                let position = if strategy.position == 0 {
                    1
                } else {
                    strategy.position
                };
                let modified = tls::tls_record_split(payload, position)
                    .and_then(|split| tls::replace_payload(&packet.data, &split));
                match modified {
                    Some(data) => {
                        match self.backend.send(&Packet {
                            data,
                            addr: packet.addr.clone(),
                        }) {
                            Ok(()) => self.bump(|stats| stats.packets_modified += 1),
                            Err(_) => {
                                self.bump(|stats| stats.errors += 1);
                                self.pass(packet);
                            }
                        }
                    }
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::FakeTs | StrategyKind::FakeTsSplit | StrategyKind::FakeTsDisorder => {
                // Stale TCP timestamp option: servers with PAWS drop the
                // fake, the DPI still reads the Google ClientHello.
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::add_ts_option(&data));
                self.send_fake(packet, fake, false);
                if strategy.kind == StrategyKind::FakeTs {
                    self.pass(packet);
                    self.bump(|stats| stats.packets_modified += 1);
                } else {
                    let disorder = strategy.kind == StrategyKind::FakeTsDisorder;
                    let position = if strategy.position == 0 {
                        2
                    } else {
                        strategy.position
                    }
                    .min(payload.len().saturating_sub(1));
                    match tls::split_segment(&packet.data, position) {
                        Some((first, second)) => {
                            self.send_segments(packet, first, second, disorder)
                        }
                        None => {
                            self.bump(|stats| stats.errors += 1);
                            self.pass(packet);
                        }
                    }
                }
            }
            StrategyKind::FakeTlsRec => {
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::corrupt_tcp_checksum(&data));
                self.send_fake(packet, fake, true);
                let position = if strategy.position == 0 {
                    1
                } else {
                    strategy.position
                };
                let modified = tls::tls_record_split(payload, position)
                    .and_then(|split| tls::replace_payload(&packet.data, &split));
                match modified {
                    Some(data) => match self.backend.send(&Packet {
                        data,
                        addr: packet.addr.clone(),
                    }) {
                        Ok(()) => self.bump(|stats| stats.packets_modified += 1),
                        Err(_) => {
                            self.bump(|stats| stats.errors += 1);
                            self.pass(packet);
                        }
                    },
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::FakeTtlSplit | StrategyKind::FakeTtlDisorder => {
                // Fake with a low TTL (the DPI sees it, the server never does)
                // followed by a split or disorder of the real ClientHello.
                let ttl = if strategy.ttl == 0 {
                    self.config.fake_ttl
                } else {
                    strategy.ttl
                };
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::fake_ttl(&data, ttl));
                self.send_fake(packet, fake, false);
                let disorder = strategy.kind == StrategyKind::FakeTtlDisorder;
                let position = if strategy.position == 0 {
                    2
                } else {
                    strategy.position
                }
                .min(payload.len().saturating_sub(1));
                match tls::split_segment(&packet.data, position) {
                    Some((first, second)) => self.send_segments(packet, first, second, disorder),
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::FakeBadseqTlsRec => {
                // badseq fake followed by a TLS record re-frame of the real
                // ClientHello: combines two independent desync mechanisms.
                let fake = self
                    .fake_packet(packet, &client_hello, payload)
                    .and_then(|data| tls::shift_seq(&data, BADSEQ_SHIFT));
                self.send_fake(packet, fake, false);
                let position = if strategy.position == 0 {
                    1
                } else {
                    strategy.position
                };
                let modified = tls::tls_record_split(payload, position)
                    .and_then(|split| tls::replace_payload(&packet.data, &split));
                match modified {
                    Some(data) => match self.backend.send(&Packet {
                        data,
                        addr: packet.addr.clone(),
                    }) {
                        Ok(()) => self.bump(|stats| stats.packets_modified += 1),
                        Err(_) => {
                            self.bump(|stats| stats.errors += 1);
                            self.pass(packet);
                        }
                    },
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::SeqOvl | StrategyKind::SeqOvlDisorder => {
                let disorder = strategy.kind == StrategyKind::SeqOvlDisorder;
                let position = if strategy.position == 0 {
                    2
                } else {
                    strategy.position
                }
                .min(payload.len().saturating_sub(1));
                match tls::split_segment_overlap(&packet.data, position, 1) {
                    Some((first, second)) => self.send_segments(packet, first, second, disorder),
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::MultiSplit => {
                // Cut the ClientHello at exponentially growing offsets; each
                // segment is sent separately in order.
                let mut positions = Vec::new();
                let mut cut = 1usize;
                while cut < payload.len() && cut <= 512 {
                    positions.push(cut);
                    cut *= 2;
                }
                match tls::split_multi(&packet.data, &positions) {
                    Some(segments) => self.send_many(packet, &segments),
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::Oob => {
                // First byte as an urgent segment, then the rest.
                match tls::split_segment(&packet.data, 1) {
                    Some((first, second)) => {
                        let first = tls::set_urgent(&first, 1).unwrap_or(first);
                        self.send_many(packet, &[first, second]);
                    }
                    None => {
                        self.bump(|stats| stats.errors += 1);
                        self.pass(packet);
                    }
                }
            }
            StrategyKind::IpFrag => {
                // Split the packet into IP fragments: a DPI that does not
                // reassemble IP fragments never sees the ClientHello SNI, while
                // the server reassembles the original TCP segment. The position
                // is the fragment payload size in bytes (0 = default 24).
                let frag = if strategy.position == 0 {
                    24
                } else {
                    strategy.position
                };
                match packet::ip_fragments(&packet.data, frag) {
                    Some(fragments) => self.send_fragments(packet, &fragments),
                    None => self.pass(packet),
                }
            }
            StrategyKind::Auto | StrategyKind::None => self.pass(packet),
        }
    }

    /// Build a fake ClientHello packet for `packet`: a real TLS ClientHello
    /// for `www.google.com` (Google GGC nodes and the TSPU only accept fake
    /// ClientHellos with a Google SNI), padded to the length of the real first
    /// segment so it fully overlaps the real payload during DPI reassembly.
    ///
    /// The preferred source is the browser's own ClientHello with its SNI
    /// replaced by `www.google.com`: it keeps the browser's TLS fingerprint
    /// (cipher suites, extensions, key share), exactly like zapret's
    /// `tls_clienthello_www_google_com` template. For a segmented ClientHello
    /// (only the first segment is available) a complete rustls ClientHello
    /// for `www.google.com` is used instead. Falls back to a same-length fake
    /// SNI if neither can be built.
    fn fake_packet(
        &self,
        packet: &Packet,
        client_hello: &tls::ClientHello,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let payload_len = payload.len();
        let complete = 5 + client_hello.record_len <= payload_len;
        let browser_fake = if complete {
            tls::replace_sni_with(payload, client_hello, b"www.google.com")
        } else {
            None
        };
        let fake = match browser_fake {
            Some(fake) => fake,
            None => {
                let hello = probe::fake_client_hello();
                if hello.is_empty() {
                    return tls::fake_sni(&packet.data, client_hello);
                }
                hello.to_vec()
            }
        };
        let padded = if fake.len() < payload_len {
            tls::pad_client_hello(&fake, payload_len).unwrap_or(fake)
        } else {
            fake
        };
        tls::replace_payload(&packet.data, &padded)
    }

    /// Send the two halves of a split ClientHello, in reverse order for
    /// disorder strategies.
    fn send_segments(&self, packet: &Packet, first: Vec<u8>, second: Vec<u8>, disorder: bool) {
        let (head, tail) = if disorder {
            (second, first)
        } else {
            (first, second)
        };
        let head_ok = self
            .backend
            .send(&Packet {
                data: head,
                addr: packet.addr.clone(),
            })
            .is_ok();
        if !head_ok {
            // The original packet was consumed: put it back so the connection
            // does not stall, and report it.
            self.bump(|stats| stats.errors += 1);
            self.pass(packet);
            return;
        }
        if self
            .backend
            .send(&Packet {
                data: tail,
                addr: packet.addr.clone(),
            })
            .is_err()
        {
            self.bump(|stats| stats.errors += 1);
        }
        self.bump(|stats| stats.packets_modified += 1);
    }

    /// Send a pre-built list of segments in order (multisplit, oob).
    fn send_many(&self, packet: &Packet, segments: &[Vec<u8>]) {
        if segments.is_empty() {
            self.bump(|stats| stats.errors += 1);
            self.pass(packet);
            return;
        }
        for (index, segment) in segments.iter().enumerate() {
            if self
                .backend
                .send(&Packet {
                    data: segment.clone(),
                    addr: packet.addr.clone(),
                })
                .is_err()
            {
                self.bump(|stats| stats.errors += 1);
                if index == 0 {
                    // Nothing was sent yet: keep the original packet.
                    self.pass(packet);
                }
                return;
            }
        }
        self.bump(|stats| stats.packets_modified += 1);
    }

    /// Send fake QUIC Initial packets before a real voice handshake packet
    /// (zapret's `--dpi-desync=fake --dpi-desync-repeats=6`): the fake keeps
    /// the flow's IP header and UDP ports but carries a benign QUIC payload,
    /// so a stateful DPI classifies the flow as QUIC and lets the real
    /// DTLS/STUN handshake through. The voice server ignores the fake. Checksum
    /// flags are cleared: the packet is injected exactly as built (checksums
    /// already recalculated). Returns `true` when the fakes were injected.
    fn send_udp_fakes(&self, packet: &Packet) -> bool {
        let Some(fake) = packet::fake_udp_packet(&packet.data, &quic_initial_fake()) else {
            self.bump(|stats| stats.errors += 1);
            return false;
        };
        let mut addr = packet.addr.clone();
        clear_checksum_flags(&mut addr);
        for _ in 0..UDP_FAKE_REPEATS {
            if self
                .backend
                .send(&Packet {
                    data: fake.clone(),
                    addr: addr.clone(),
                })
                .is_err()
            {
                self.bump(|stats| stats.errors += 1);
                return false;
            }
        }
        true
    }

    /// Send IP fragments built from the original packet. The IPv4 header
    /// checksum is already recalculated per fragment (IPv6 has none), so the
    /// WinDivert checksum flags are cleared: the driver must inject each
    /// fragment as-is instead of recomputing a TCP checksum over a partial
    /// segment.
    fn send_fragments(&self, packet: &Packet, fragments: &[Vec<u8>]) {
        if fragments.is_empty() {
            self.bump(|stats| stats.errors += 1);
            self.pass(packet);
            return;
        }
        let mut addr = packet.addr.clone();
        clear_checksum_flags(&mut addr);
        for (index, fragment) in fragments.iter().enumerate() {
            if self
                .backend
                .send(&Packet {
                    data: fragment.clone(),
                    addr: addr.clone(),
                })
                .is_err()
            {
                self.bump(|stats| stats.errors += 1);
                if index == 0 {
                    // Nothing was sent yet: keep the original packet.
                    self.pass(packet);
                }
                return;
            }
        }
        self.bump(|stats| stats.packets_modified += 1);
    }

    /// Inject a fake packet if it was built, repeated [`FAKE_REPEATS`] times
    /// like zapret's `--dpi-desync-repeats` so the DPI definitely processes a
    /// fake before the real ClientHello arrives. With `clear_checksum` the
    /// WinDivert `TCPChecksum` flag is cleared so a deliberately corrupted
    /// checksum is sent as-is.
    fn send_fake(&self, packet: &Packet, fake: Option<Vec<u8>>, clear_checksum: bool) {
        let Some(fake) = fake else {
            self.bump(|stats| stats.errors += 1);
            return;
        };
        let mut addr = packet.addr.clone();
        if clear_checksum {
            clear_tcp_checksum_flag(&mut addr);
        }
        for _ in 0..FAKE_REPEATS {
            if self
                .backend
                .send(&Packet {
                    data: fake.clone(),
                    addr: addr.clone(),
                })
                .is_err()
            {
                self.bump(|stats| stats.errors += 1);
                return;
            }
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

/// Number of fake packets sent before the real ClientHello. zapret uses
/// `--dpi-desync-repeats=11` for the TSPU: the DPI must see a fake before the
/// real ClientHello arrives, and a burst of 11 makes that reliable.
const FAKE_REPEATS: usize = 11;

/// Sequence-number shift for `badseq` fooling. zapret uses a shift far
/// outside any TCP receive window (-0x10000000): a smaller shift such as
/// -10000 can fall inside a large window (Google GGC servers use big windows),
/// so the server accepts the fake segment and the real ClientHello is lost.
const BADSEQ_SHIFT: i32 = -0x1000_0000;

/// How many times the same ClientHello sequence number must be retransmitted
/// before the host is treated as stalled and re-probed. Browsers retransmit at
/// roughly 0.2 s, 0.4 s, 0.8 s, so three retransmissions (~1.5 s of silence) is
/// a safe signal that the server is not answering rather than merely slow.
const TCP_STALL_RETRANSMISSIONS: u32 = 3;

/// How many stalled connections a confirmed strategy must produce (without a
/// stable traffic window between them) before the host rotates away from it.
/// One stalled connection is normal on a throttled path; rotating on every
/// stall made a host cycle through the whole profile every few seconds.
const STALLS_BEFORE_ROTATE_CONFIRMED: u32 = 3;

/// Seconds after the last stall during which the stall evidence of a confirmed
/// host is still counted. A host that keeps a stable window (no stall) for
/// longer than this resets the counter, so a flaky-but-working strategy never
/// rotates away.
const STALL_EVIDENCE_WINDOW_SECS: u64 = 120;

/// Seconds an outbound voice UDP flow may go without a reply before it is
/// reported as stalled in the log. It is never dropped: voice has no TCP
/// fallback.
const UDP_STALL_TIMEOUT_SECS: u64 = 4;

/// Auto-detected UDP flows (ports outside the explicit voice/game lists) use a
/// more conservative threshold than known voice/game ports, so a transient loss
/// on an unknown port is not mistaken for a blocked path. Detection is
/// diagnostic only; UDP is never dropped for a stalled flow.
const UDP_AUTO_TIMEOUT_SECS: u64 = 6;
const UDP_AUTO_MIN_PACKETS: u32 = 4;

/// Well-known UDP service ports that are never tracked or auto-blocked: DNS,
/// DHCP, NTP, NetBIOS, STUN/TURN, mDNS, IPsec/IKE, OpenVPN and SIP. Dropping
/// these would break unrelated system services, and "no reply" is normal for
/// some of them. Standard STUN/TURN ports are included because games and
/// WebRTC depend on them; 19302 is NOT here because it belongs to the Discord
/// voice range on Cloudflare edge (19294-19344).
const WELL_KNOWN_UDP_PORTS: &[u16] = &[
    53, 67, 68, 123, 137, 138, 139, 500, 1701, 1900, 3478, 3479, 4500, 5060, 5061, 5349, 5353,
    1194,
];

/// Seconds a strategy applied to real traffic must keep the connection stable
/// (no ClientHello retransmission / stall) before it is passively confirmed and
/// cached. The active probe may never confirm a strategy (its own ClientHello
/// can be fingerprint-blocked), so real browser traffic is the reliable signal.
const PASSIVE_CONFIRM_SECS: u64 = 8;

/// Minimum seconds between two strategy rotations of the same host. A
/// confirmed strategy clears the timer; a short cooldown lets a new stalled
/// connection rotate to the next profile candidate instead of waiting half a
/// minute, while still preventing one burst of stalls from skipping the whole
/// profile at once.
const ESCALATION_COOLDOWN_SECS: u64 = 5;

/// Maximum number of TLS probes running at once for one host. Trying every
/// candidate in parallel opens dozens of connections to the same CDN node,
/// which makes Google throttle the host (YouTube "loads every other time").
/// A small worker pool keeps the burst bounded while trying candidates in
/// profile order.
const MAX_PARALLEL_PROBES: usize = 6;

/// After the first successful probe, wait a short grace period for a
/// higher-priority candidate (earlier in the profile) to succeed too, so the
/// selector prefers zapret's top strategy over a lucky lower-priority one.
const PROBE_PREFERENCE_GRACE: Duration = Duration::from_millis(120);

/// Payload bytes per IP fragment for a voice/game UDP packet. Small fragments
/// split the DTLS handshake into pieces a DPI without IP reassembly cannot see;
/// 24 bytes is rounded down to the 8-byte fragment offset unit.
const UDP_FRAG_PAYLOAD: usize = 24;

/// Number of fake UDP packets sent before a real voice handshake packet.
/// zapret's Discord fix uses `--dpi-desync=fake --dpi-desync-repeats=6`: the
/// DPI must see the fake (a benign QUIC Initial) before the DTLS/STUN
/// handshake arrives, so the flow is classified as QUIC and not blocked.
const UDP_FAKE_REPEATS: usize = 6;

/// How many outbound packets of a flow still get the fake. zapret limits the
/// desync to the first packets (`--dpi-desync-cutoff=n4`): after the flow is
/// classified, the rest of the voice session (SRTP media) goes untouched.
const UDP_FAKE_CUTOFF: u32 = 6;

/// Size of the fake QUIC Initial datagram: the RFC 9000 minimum Initial size,
/// so it looks like a real browser QUIC handshake to a stateful DPI.
const UDP_FAKE_SIZE: usize = 1200;

/// Maximum number of tracked UDP flows. Steam and games can open hundreds of
/// short flows at once (relay probing), so the table is sized for that and the
/// least recently active flow is evicted when it fills up.
const UDP_FLOW_LIMIT: usize = 512;

/// True for an IPv4 address that looks like a subnet broadcast (last octet
/// 255) or the limited broadcast 255.255.255.255. Such flows never get a
/// unicast reply, so tracking them would only produce false "no reply" blocks.
fn is_broadcast_like(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.octets()[3] == 255,
        std::net::IpAddr::V6(_) => false,
    }
}

/// Classify a UDP payload for diagnostics: DTLS handshake, STUN, RTP or plain
/// UDP. Used to see how far the Discord voice handshake gets.
fn udp_packet_kind(payload: &[u8]) -> &'static str {
    if payload.len() >= 2 && payload[0] == 0x16 && payload[1] == 0xfe {
        "DTLS"
    } else if payload.len() >= 2 && payload[1] == 0x01 && (payload[0] == 0x00 || payload[0] == 0x01) {
        "STUN"
    } else if payload.len() >= 2 && payload[0] & 0xc0 == 0x80 {
        "RTP"
    } else {
        "UDP"
    }
}

/// Whether an outbound UDP packet is a voice handshake that needs the desync:
/// only the DTLS handshake records (content type 0x16, version 0xfe) and the
/// STUN binding requests Discord uses for IP discovery. Game payloads and
/// media (RTP/SRTP) are left untouched: a 1300-byte game datagram must not be
/// split into ~55 IP fragments or get fake packets before it.
fn is_udp_handshake(payload: &[u8]) -> bool {
    if payload.len() < 2 {
        return false;
    }
    let dtls = payload[0] == 0x16 && payload[1] == 0xfe;
    let stun = (payload[0] == 0x00 || payload[0] == 0x01) && payload[1] == 0x01;
    dtls || stun
}

/// Whether a UDP payload looks like voice/video media or its handshake:
/// DTLS, STUN or RTP (version 2). Discord voice uses ports far outside the
/// configured 50000-50099 range, so the payload is the reliable signal that a
/// flow is voice and must never be treated as a game flow.
fn is_voice_payload(payload: &[u8]) -> bool {
    if payload.len() < 2 {
        return false;
    }
    let dtls = payload[0] == 0x16 && payload[1] == 0xfe;
    let stun = (payload[0] == 0x00 || payload[0] == 0x01) && payload[1] == 0x01;
    let rtp = payload[0] & 0xc0 == 0x80 && payload.len() >= 12;
    dtls || stun || rtp
}

/// A QUIC v1 Initial-looking datagram used as the fake payload for the UDP
/// desync. A stateful DPI (TSPU) classifies the flow by its first packet: the
/// fake looks like an ordinary browser QUIC handshake (not a blocked service),
/// so the DPI stops watching and the real DTLS/STUN handshake passes. The
/// voice server ignores the fake as an invalid datagram. The ciphertext is
/// pseudo-random (never decrypts), only the long header is well-formed.
fn quic_initial_fake() -> Vec<u8> {
    let mut packet = vec![0u8; UDP_FAKE_SIZE];
    packet[0] = 0xc3; // long header, fixed bit, Initial, 4-byte packet number
    packet[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]); // QUIC v1
    packet[5] = 8; // DCID length
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let mut state = seed;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u8
    };
    for byte in &mut packet[6..14] {
        *byte = next();
    }
    packet[14] = 0; // SCID length
    packet[15] = 0; // token length
    // Length: 2-byte varint covering packet number + encrypted payload.
    let rest = (UDP_FAKE_SIZE - 18) as u16;
    packet[16..18].copy_from_slice(&(0x4000u16 | rest).to_be_bytes());
    for byte in &mut packet[18..] {
        *byte = next();
    }
    packet
}

/// Clear the `TCPChecksum` bit in a WinDivert address.
///
/// `WINDIVERT_ADDRESS` starts with an 8-byte timestamp followed by a 64-bit
/// bitfield: `Layer:8`, `Event:8`, `Sniffed:1`, `Outbound:1`, `Loopback:1`,
/// `Impostor:1`, `IPv6:1`, `IPChecksum:1`, `TCPChecksum:1`, `UDPChecksum:1`.
/// With the flag cleared, `WinDivertSend` injects the packet without
/// recalculating the TCP checksum, which is what the `badsum` fooling needs.
fn clear_tcp_checksum_flag(addr: &mut [u8]) {
    if addr.len() < 16 {
        return;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&addr[8..16]);
    let flags = u64::from_ne_bytes(bytes) & !(1u64 << 22);
    addr[8..16].copy_from_slice(&flags.to_ne_bytes());
}

/// Clear the `IPChecksum`, `TCPChecksum` and `UDPChecksum` bits in a WinDivert
/// address (bits 21, 22 and 23 of the packed flags at offset 8). Used when the
/// packet is injected exactly as built, such as IP fragments whose IPv4 header
/// checksum was already recalculated.
fn clear_checksum_flags(addr: &mut [u8]) {
    if addr.len() < 16 {
        return;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&addr[8..16]);
    let flags = u64::from_ne_bytes(bytes) & !((1u64 << 21) | (1u64 << 22) | (1u64 << 23));
    addr[8..16].copy_from_slice(&flags.to_ne_bytes());
}

/// Local source port of a TCP packet, used to recognise ClientHello
/// retransmissions of the same connection while its host is being probed.
fn packet_flow_port(data: &[u8]) -> Option<u16> {
    let version = packet::ip_version(data)?;
    let header_len = match version {
        4 => (packet::parse_ipv4(data)?.ihl as usize) * 4,
        6 => 40,
        _ => return None,
    };
    Some(packet::parse_tcp(data, header_len)?.src_port)
}

/// The `Outbound` bit of the WinDivert address bitfield.
///
/// `WINDIVERT_ADDRESS` starts with an 8-byte timestamp followed by a 64-bit
/// bitfield laid out (least-significant bit first) as: `Layer:8`, `Event:8`,
/// `Sniffed:1`, `Outbound:1`, `Loopback:1`, `Impostor:1`, `IPv6:1`,
/// `IPChecksum:1`, `TCPChecksum:1`, `UDPChecksum:1`. `Outbound` is therefore
/// bit 17 (the same layout `clear_tcp_checksum_flag` relies on for
/// `TCPChecksum` at bit 22). Returns `None` for a truncated address.
fn packet_is_outbound(addr: &[u8]) -> Option<bool> {
    if addr.len() < 16 {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&addr[8..16]);
    let flags = u64::from_ne_bytes(bytes);
    Some((flags >> 17) & 1 == 1)
}

/// Remote (peer) IP and UDP port of a packet: the destination for outbound
/// packets, the source for inbound ones. Used to pair a voice packet with its
/// reply when detecting a blocked UDP path.
fn udp_remote(packet: &Packet, outbound: bool) -> Option<(std::net::IpAddr, u16)> {
    let version = packet::ip_version(&packet.data)?;
    let (header_len, protocol) = match version {
        4 => {
            let ip = packet::parse_ipv4(&packet.data)?;
            ((ip.ihl as usize) * 4, ip.protocol)
        }
        6 => (40, packet::parse_ipv6(&packet.data)?.next_header),
        _ => return None,
    };
    if protocol != 17 {
        return None;
    }
    let udp = packet::parse_udp(&packet.data, header_len)?;
    let ip = match version {
        4 => {
            let ip = packet::parse_ipv4(&packet.data)?;
            std::net::IpAddr::from(if outbound { ip.dst } else { ip.src })
        }
        _ => {
            let ip = packet::parse_ipv6(&packet.data)?;
            std::net::IpAddr::from(if outbound { ip.dst } else { ip.src })
        }
    };
    let port = if outbound { udp.dst_port } else { udp.src_port };
    Some((ip, port))
}

/// Base domain used to share a per-host strategy between sibling subdomains
/// (`rr2---sn-...googlevideo.com` -> `googlevideo.com`). Returns `None` for
/// two-label hosts and for bare public suffixes like `co.uk`.
fn base_domain(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 3 {
        return None;
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    const TWO_LEVEL_SUFFIXES: &[&str] = &[
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp",
        "or.jp", "com.br", "com.cn", "com.tr", "co.kr", "co.in", "com.mx", "com.ua", "co.za",
        "com.sg", "com.hk", "com.tw",
    ];
    if TWO_LEVEL_SUFFIXES.contains(&last_two.as_str()) {
        if labels.len() < 4 {
            return None;
        }
        return Some(format!("{}.{}", labels[labels.len() - 3], last_two));
    }
    Some(last_two)
}

/// Save learned host strategies (host or base domain -> strategy) as a TOML
/// map. Failures are reported to the caller (and logged), never fatal.
pub fn save_strategy_cache(path: &Path, entries: &[(String, Strategy)]) -> Result<()> {
    let mut map = BTreeMap::new();
    for (host, strategy) in entries {
        map.insert(host.clone(), strategy.to_text());
    }
    let body = toml::to_string(&map).context("cannot serialize strategy cache")?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    std::fs::write(path, body)
        .with_context(|| format!("cannot write strategy cache {}", path.display()))
}

/// Load learned host strategies from disk. Missing or malformed entries are
/// ignored, so a broken cache never prevents the bypass from starting.
pub fn load_strategy_cache(path: &Path) -> Vec<(String, Strategy)> {
    let Ok(body) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(map) = toml::from_str::<BTreeMap<String, String>>(&body) else {
        return Vec::new();
    };
    map.into_iter()
        .filter_map(|(host, text)| {
            Strategy::parse(&text)
                .ok()
                .filter(|strategy| strategy.kind != StrategyKind::None)
                .map(|strategy| (host.to_ascii_lowercase(), strategy))
        })
        .collect()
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

/// Controller that owns the engine thread and its background helpers.
pub struct DpiController {
    running: Arc<AtomicBool>,
    active: Arc<AtomicBool>,
    direct_available: Arc<AtomicBool>,
    stats: Arc<Mutex<Stats>>,
    backend: Option<Arc<dyn Backend>>,
    handle: Option<JoinHandle<()>>,
    confirm_handle: Option<JoinHandle<()>>,
    monitor_handle: Option<JoinHandle<()>>,
    strategy: Strategy,
    last_error: Option<String>,
}

impl DpiController {
    /// Start the engine.
    ///
    /// * `smart` and `auto` — per-host detection: every new SNI is probed
    ///   once (direct path, then disorder/fake/split variants) and the first
    ///   working strategy is cached for that host. Hosts reachable directly
    ///   are left untouched, so the bypass works for any blocked service
    ///   independently.
    /// * `manual` — use the configured strategy as-is (or pick one globally
    ///   with `auto` by probing `probe_host`).
    /// Start the engine and store learned host strategies in `cache_path`
    /// (if any), so the next run applies them immediately.
    pub fn start_with_cache(
        config: &Config,
        log: Logger,
        cache_path: Option<PathBuf>,
    ) -> Result<Self> {
        let dpi = &config.dpi;
        let smart = dpi.mode.eq_ignore_ascii_case("smart");
        let manual = dpi.mode.eq_ignore_ascii_case("manual");
        let active = Arc::new(AtomicBool::new(true));
        let direct_available = Arc::new(AtomicBool::new(false));
        let probe_ports = probe::new_probe_ports();

        // In smart mode measure the direct path before the backend is opened:
        // once WinDivert captures packets, a probe could not reach the network
        // on its own.
        if smart {
            let direct = probe_host(&dpi.probe_host, Duration::from_millis(dpi.probe_timeout_ms));
            direct_available.store(direct, Ordering::SeqCst);
            log.info(format!(
                "DPI: {} {} (smart: автоподбор по домену)",
                dpi.probe_host,
                if direct {
                    "доступен напрямую"
                } else {
                    "недоступен напрямую"
                }
            ));
        }

        // Open the backend now so missing administrator rights or the DLL are
        // reported immediately.
        let backend = create_backend(dpi)?;

        let strategy = if manual {
            resolve_strategy(dpi, &log)?
        } else {
            Strategy::new(StrategyKind::Auto)
        };

        let stats = Arc::new(Mutex::new(Stats::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut engine = Engine::new(
            EngineConfig::from(dpi, strategy),
            Arc::clone(&backend),
            Arc::clone(&stats),
            Arc::clone(&stop),
            Arc::clone(&active),
            log.clone(),
            Arc::clone(&probe_ports),
        );
        if let Some(path) = &cache_path {
            engine.set_cache_path(path.clone());
            let learned = load_strategy_cache(path);
            if !learned.is_empty() {
                log.info(format!(
                    "DPI: загружено выученных стратегий из кэша: {} ({})",
                    learned.len(),
                    path.display()
                ));
            }
            engine.preload_host_cache(&learned);
        }
        let inner_for_confirm = Arc::clone(&engine.inner);
        let handle = std::thread::Builder::new()
            .name("dpi-engine".to_string())
            .spawn(move || engine.run())
            .context("cannot spawn the DPI engine thread")?;
        // Passive confirmation: a strategy that keeps a host's connection stable
        // is confirmed from real traffic even when the active probe cannot verify
        // it (the probe's own ClientHello may be fingerprint-blocked by the DPI).
        let stop_confirm = Arc::clone(&stop);
        let confirm_handle = std::thread::Builder::new()
            .name("dpi-confirm".to_string())
            .spawn(move || inner_for_confirm.confirm_loop(stop_confirm))
            .ok();

        let monitor_handle = if smart {
            spawn_monitor(
                dpi,
                Arc::clone(&direct_available),
                Arc::clone(&stop),
                log.clone(),
                probe_ports,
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
            confirm_handle,
            monitor_handle,
            strategy,
            last_error: None,
        })
    }

    /// Stop the engine and wait for its threads to finish.
    ///
    /// The engine thread is woken via `WinDivertShutdown`; if it does not exit
    /// promptly the capture handle is closed, which also unblocks `recv`. The
    /// confirmation loop wakes every 100 ms. The monitor may be in the middle
    /// of a TLS probe (up to `probe_timeout_ms`), so it is given a short grace
    /// period and then detached: it checks the stop flag before using any
    /// result.
    pub fn stop(&mut self) {
        self.running.store(true, Ordering::SeqCst);
        let backend = self.backend.take();
        if let Some(backend) = &backend {
            backend.shutdown();
        }
        if let Some(handle) = self.handle.take() {
            // Give the engine thread a moment to notice the shutdown; closing
            // the handle guarantees `recv` returns even if the shutdown call
            // was a no-op.
            let deadline = Instant::now() + Duration::from_millis(500);
            while !handle.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if !handle.is_finished() {
                if let Some(backend) = &backend {
                    backend.close();
                }
            }
            let _ = handle.join();
        }
        // Close the capture handle after the engine thread is joined. Probe
        // threads may still hold an Arc to the backend for a few seconds, so
        // dropping our Arc alone would keep WinDivert attached; `close` makes
        // the capture stop immediately.
        if let Some(backend) = backend {
            backend.close();
        }
        if let Some(handle) = self.confirm_handle.take() {
            let deadline = Instant::now() + Duration::from_millis(500);
            while !handle.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
        if let Some(handle) = self.monitor_handle.take() {
            let deadline = Instant::now() + Duration::from_millis(500);
            while !handle.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
            // Otherwise the monitor is still inside a probe: it checks the
            // stop flag before acting and exits on its own.
        }
    }

    /// Whether any engine background thread is still alive. Used by the exit
    /// path to verify that the bypass really released everything.
    pub fn has_live_threads(&self) -> bool {
        let alive = |handle: &Option<JoinHandle<()>>| {
            handle.as_ref().is_some_and(|handle| !handle.is_finished())
        };
        alive(&self.handle) || alive(&self.confirm_handle) || alive(&self.monitor_handle)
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

/// Periodically re-check whether `probe_host` is reachable directly and
/// update the status flag. The engine itself stays active: per-host detection
/// decides what to do for every SNI, so a reachable probe host does not
/// disable the bypass for other blocked services.
fn spawn_monitor(
    dpi: &DpiConfig,
    direct_available: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    log: Logger,
    probe_ports: ProbePorts,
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
                std::thread::sleep(Duration::from_millis(100));
                slept += 100;
            }
            if stop.load(Ordering::SeqCst) {
                return;
            }
            // The probe's packets are marked by their local port with the
            // `None` strategy, so the engine passes them untouched: this
            // measures the real direct path even while the bypass is active.
            let direct_now = probe::probe(
                &host,
                Strategy::new(StrategyKind::None),
                timeout,
                &probe_ports,
            );
            let previous = direct_available.swap(direct_now, Ordering::SeqCst);
            if previous != direct_now {
                log.info(format!(
                    "DPI: {host} {}",
                    if direct_now {
                        "снова доступен напрямую"
                    } else {
                        "недоступен напрямую — обход по домену включён"
                    }
                ));
            }
        })
        .ok()
}

impl Drop for DpiController {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Resolve the strategy to use in manual mode, running the global auto-probe
/// when the configured strategy is `auto`.
fn resolve_strategy(dpi: &DpiConfig, log: &Logger) -> Result<Strategy> {
    let requested = Strategy::parse(&dpi.strategy)?;
    if requested.kind == StrategyKind::Auto {
        log.info("DPI: auto mode, probing strategies");
        return auto_select(dpi, log);
    }
    Ok(requested)
}

/// Candidate techniques for a single host, tried in parallel after the direct
/// path failed. None of them changes the ClientHello bytes, so a successful
/// probe proves that the real handshake transcript stays intact.
fn auto_probe_candidates() -> Vec<Strategy> {
    let position = |kind: StrategyKind, position: usize| Strategy {
        kind,
        position,
        ttl: 0,
    };
    let mut candidates = vec![
        // zapret's top recommendation for YouTube/googlevideo: a fake Google
        // ClientHello with badseq fooling, followed by a split or disorder
        // after 1–2 TLS record bytes (split-pos 1 or 2 works, deeper does not).
        position(StrategyKind::FakeBadseqSplit, 1),
        position(StrategyKind::FakeBadseqSplit, 2),
        position(StrategyKind::FakeBadseqDisorder, 1),
        position(StrategyKind::FakeBadseqDisorder, 2),
        // zapret's tlsrec: re-frame the handshake into two TLS records so a
        // DPI that only parses the first record loses the SNI.
        position(StrategyKind::TlsRec, 1),
        position(StrategyKind::TlsRec, 2),
        // Second-echelon techniques for networks where the TSPU assembles
        // the TCP stream by sequence number or rejects single splits.
        position(StrategyKind::SeqOvl, 2),
        position(StrategyKind::SeqOvlDisorder, 2),
        Strategy::new(StrategyKind::MultiSplit),
        Strategy::new(StrategyKind::Oob),
        position(StrategyKind::FakeTsSplit, 2),
        position(StrategyKind::FakeTsDisorder, 2),
        Strategy::new(StrategyKind::FakeTs),
        Strategy::new(StrategyKind::FakeTlsRec),
        position(StrategyKind::FakeTtlSplit, 2),
        position(StrategyKind::FakeTtlDisorder, 2),
        Strategy::new(StrategyKind::FakeBadseqTlsRec),
        Strategy::new(StrategyKind::FakeMd5SigSplit),
        Strategy::new(StrategyKind::FakeMd5SigDisorder),
        position(StrategyKind::FakeSplit, 2),
        position(StrategyKind::FakeDisorder, 2),
        Strategy::new(StrategyKind::FakeBadseq),
        Strategy::new(StrategyKind::FakeBadsum),
        Strategy::new(StrategyKind::FakeMd5Sig),
        // Fake ClientHello without the ACK flag: some DPI trackers only count
        // packets with ACK set when matching a flow, so an un-ACKed fake can
        // desynchronise their state.
        Strategy::new(StrategyKind::FakeDataNoAck),
        position(StrategyKind::Split, 2),
        Strategy::new(StrategyKind::Split1),
        position(StrategyKind::Disorder, 2),
        Strategy::new(StrategyKind::Disorder1),
        // Automatic position inside the SNI host name.
        Strategy::new(StrategyKind::Split),
        Strategy::new(StrategyKind::Disorder),
        // The zapret YouTube combination with the automatic SNI position, and
        // md5sig/ts fakes paired with a split or disorder at position 1.
        position(StrategyKind::FakeBadseqSplit, 0),
        position(StrategyKind::FakeBadseqDisorder, 0),
        position(StrategyKind::FakeMd5SigSplit, 1),
        position(StrategyKind::FakeMd5SigDisorder, 1),
        position(StrategyKind::FakeTsSplit, 1),
        position(StrategyKind::FakeTsDisorder, 1),
        position(StrategyKind::FakeSplit, 1),
        position(StrategyKind::FakeDisorder, 1),
    ];
    // IP fragmentation: a DPI that does not reassemble IP fragments never sees
    // the SNI, while the server reassembles the original TCP segment. The
    // position is the fragment payload size.
    for position in [24usize, 16, 32] {
        candidates.push(Strategy {
            kind: StrategyKind::IpFrag,
            position,
            ttl: 0,
        });
    }
    // Low-TTL fakes help when the DPI sits closer than the server, but Google
    // GGC nodes are often close to the ISP and a TTL fake may reach the
    // server, so they are tried last.
    for ttl in [4u8, 5, 6, 8] {
        candidates.push(Strategy {
            kind: StrategyKind::Fake,
            position: 0,
            ttl,
        });
    }
    candidates
}

/// Expanded candidate set used when re-probing a host whose connection stalled
/// (the first pass already exhausted the fast budget and confirmed nothing). It
/// is a superset of [`auto_probe_candidates`] plus deeper split positions, more
/// segment-overlap variants and a wider TTL sweep, so a technique the fast pass
/// never reached gets a chance.
fn escalated_probe_candidates() -> Vec<Strategy> {
    let position = |kind: StrategyKind, position: usize| Strategy {
        kind,
        position,
        ttl: 0,
    };
    let mut candidates = auto_probe_candidates();
    candidates.extend([
        // Deeper split / disorder positions inside the TLS record.
        position(StrategyKind::FakeBadseqSplit, 3),
        position(StrategyKind::FakeBadseqSplit, 5),
        position(StrategyKind::FakeBadseqDisorder, 3),
        position(StrategyKind::FakeBadseqDisorder, 5),
        position(StrategyKind::TlsRec, 3),
        position(StrategyKind::TlsRec, 5),
        // Segment-overlap variants at other overlap offsets.
        position(StrategyKind::SeqOvl, 1),
        position(StrategyKind::SeqOvl, 3),
        position(StrategyKind::SeqOvlDisorder, 1),
        position(StrategyKind::SeqOvlDisorder, 3),
        // Plain split / disorder at deeper positions.
        position(StrategyKind::Split, 1),
        position(StrategyKind::Split, 3),
        position(StrategyKind::Split, 5),
        position(StrategyKind::Disorder, 1),
        position(StrategyKind::Disorder, 3),
        position(StrategyKind::Disorder, 5),
        // Fake + split / disorder with md5sig and ts fooling at position 1.
        position(StrategyKind::FakeSplit, 1),
        position(StrategyKind::FakeDisorder, 1),
        position(StrategyKind::FakeMd5SigSplit, 1),
        position(StrategyKind::FakeMd5SigDisorder, 1),
        position(StrategyKind::FakeTsSplit, 1),
        position(StrategyKind::FakeTsDisorder, 1),
        position(StrategyKind::FakeTtlSplit, 1),
        position(StrategyKind::FakeTtlDisorder, 1),
        position(StrategyKind::FakeBadseqTlsRec, 2),
    ]);
    // A wider TTL sweep for the plain fake, covering both very low and higher
    // TTLs than the base set.
    for ttl in [2u8, 3, 10, 16] {
        candidates.push(Strategy {
            kind: StrategyKind::Fake,
            position: 0,
            ttl,
        });
    }
    // More IP fragment sizes: very small fragments split even the TCP header
    // from the TLS record header, larger ones keep more of the record.
    for position in [8usize, 48, 64] {
        candidates.push(Strategy {
            kind: StrategyKind::IpFrag,
            position,
            ttl: 0,
        });
    }
    candidates
}

/// Hosts served by Google's video CDN (YouTube). The TSPU throttles
/// googlevideo.com; zapret/Flowseal's YouTube profile tries `fake,badseq,split2`
/// and `fake,badseq,disorder2` first.
fn is_youtube_host(host: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "googlevideo.com",
        "youtube.com",
        "youtu.be",
        "youtube-nocookie.com",
        "ytimg.com",
        "ggpht.com",
        "gvt1.com",
        "gvt2.com",
    ];
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    SUFFIXES
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

/// Discord domains (the voice channel itself is UDP; this profile covers the
/// TCP/WebSocket/TLS endpoints that can be throttled by SNI).
fn is_discord_host(host: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "discordcdn.com",
    ];
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    SUFFIXES
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

/// Flowseal/zapret-style YouTube/googlevideo profile order.
fn youtube_probe_candidates() -> Vec<Strategy> {
    let position = |kind: StrategyKind, position: usize| Strategy {
        kind,
        position,
        ttl: 0,
    };
    vec![
        position(StrategyKind::FakeBadseqSplit, 1),
        position(StrategyKind::FakeBadseqSplit, 2),
        position(StrategyKind::FakeBadseqDisorder, 1),
        position(StrategyKind::FakeBadseqDisorder, 2),
        position(StrategyKind::FakeMd5SigSplit, 2),
        position(StrategyKind::FakeMd5SigDisorder, 2),
        position(StrategyKind::FakeTsSplit, 2),
        position(StrategyKind::FakeTsDisorder, 2),
        position(StrategyKind::TlsRec, 1),
        position(StrategyKind::TlsRec, 2),
        Strategy::new(StrategyKind::FakeTlsRec),
        position(StrategyKind::FakeTtlSplit, 2),
        position(StrategyKind::FakeTtlDisorder, 2),
        position(StrategyKind::SeqOvl, 2),
        position(StrategyKind::SeqOvlDisorder, 2),
        Strategy::new(StrategyKind::MultiSplit),
        Strategy::new(StrategyKind::Oob),
        position(StrategyKind::FakeSplit, 2),
        position(StrategyKind::FakeDisorder, 2),
        position(StrategyKind::Split, 2),
        position(StrategyKind::Disorder, 2),
        Strategy::new(StrategyKind::Split),
        Strategy::new(StrategyKind::Disorder),
    ]
}

/// Flowseal/zapret-style Discord profile order: plain split/disorder first,
/// then fake+split, tlsrec and the overlap/urgent variants.
fn discord_probe_candidates() -> Vec<Strategy> {
    let position = |kind: StrategyKind, position: usize| Strategy {
        kind,
        position,
        ttl: 0,
    };
    vec![
        position(StrategyKind::Split, 2),
        position(StrategyKind::Disorder, 2),
        position(StrategyKind::FakeBadseqSplit, 2),
        position(StrategyKind::FakeBadseqDisorder, 2),
        Strategy::new(StrategyKind::TlsRec),
        Strategy::new(StrategyKind::FakeSplit),
        Strategy::new(StrategyKind::FakeDisorder),
        position(StrategyKind::FakeMd5SigSplit, 2),
        position(StrategyKind::FakeMd5SigDisorder, 2),
        Strategy::new(StrategyKind::MultiSplit),
        Strategy::new(StrategyKind::Oob),
        position(StrategyKind::SeqOvl, 2),
        position(StrategyKind::SeqOvlDisorder, 2),
        Strategy::new(StrategyKind::Split),
        Strategy::new(StrategyKind::Disorder),
    ]
}

fn extend_candidates(candidates: &mut Vec<Strategy>, items: Vec<Strategy>) {
    for strategy in items {
        if matches!(strategy.kind, StrategyKind::Auto | StrategyKind::None) {
            continue;
        }
        if !candidates.contains(&strategy) {
            candidates.push(strategy);
        }
    }
}

/// Ordered candidate list for a host (Flowseal/zapret-style profile): custom
/// user strategies first, then the service profile (YouTube/googlevideo,
/// Discord), then the generic technique set. `escalate` selects the expanded
/// generic set used for rotation after the fast pass was exhausted.
fn host_probe_candidates(host: &str, escalate: bool, custom: &[Strategy]) -> Vec<Strategy> {
    let mut candidates = Vec::new();
    extend_candidates(&mut candidates, custom.to_vec());
    if is_youtube_host(host) {
        extend_candidates(&mut candidates, youtube_probe_candidates());
    } else if is_discord_host(host) {
        extend_candidates(&mut candidates, discord_probe_candidates());
    }
    extend_candidates(
        &mut candidates,
        if escalate {
            escalated_probe_candidates()
        } else {
            auto_probe_candidates()
        },
    );
    candidates
}

/// Pick the next strategy after `current` failed: the first candidate after it
/// in the profile order that has not failed yet. When every candidate failed,
/// the failure list is cleared and the cycle starts over (Flowseal-style
/// profile rotation). `current` is never returned again in the same cycle.
fn next_rotation_candidate(
    candidates: &[Strategy],
    current: Strategy,
    failed: &mut Vec<Strategy>,
) -> Strategy {
    if candidates.is_empty() {
        return current;
    }
    let start = candidates
        .iter()
        .position(|candidate| *candidate == current)
        .map(|index| index + 1)
        .unwrap_or(0);
    for offset in 0..candidates.len() {
        let candidate = candidates[(start + offset) % candidates.len()];
        if !failed.contains(&candidate) {
            return candidate;
        }
    }
    failed.clear();
    for offset in 0..candidates.len() {
        let candidate = candidates[(start + offset) % candidates.len()];
        if candidate != current {
            return candidate;
        }
    }
    current
}

fn candidate_rank(candidates: &[Strategy], strategy: Strategy) -> usize {
    candidates
        .iter()
        .position(|candidate| *candidate == strategy)
        .unwrap_or(usize::MAX)
}

/// Running candidate probe whose result may arrive after the fast budget.
struct LateProbe {
    receiver: std::sync::mpsc::Receiver<Strategy>,
    /// Set when the decision is made or the engine stops, so worker threads
    /// stop pulling further candidates instead of probing the whole profile.
    stop_workers: Arc<AtomicBool>,
}

/// Result of the fast per-host detection.
struct Detection {
    strategy: Strategy,
    /// True when the direct path or a candidate passed the probe.
    confirmed: bool,
    /// When no candidate passed within the fast budget, the probe workers keep
    /// running and the first success is delivered here.
    late: Option<LateProbe>,
}

/// Pick a strategy for one SNI host by probing it.
///
/// First the direct path is tested (250 ms): hosts that are not blocked are
/// left untouched. Then the ordered profile candidates are tried by a small
/// worker pool (bounded parallel connections instead of dozens at once) in
/// profile order. The first one that completes a valid TLS handshake is
/// cached and used for every ClientHello to this host; a short preference
/// grace lets a higher-priority profile strategy win when it also succeeds.
/// If nothing passes within the fast budget (750 ms), the best fallback is
/// used and the held ClientHello is released, while the workers continue in
/// the background: a late success upgrades the host entry and replays the
/// held ClientHello with the confirmed strategy.
///
/// Strategies that already failed for this host are skipped. The host is
/// resolved once and the addresses are shared by every candidate probe.
fn detect_host_strategy(sni: &str, inner: &EngineInner, failed: &[Strategy]) -> Detection {
    // Worst-case hold: DIRECT_TIMEOUT + FAST_BUDGET ≈ 1.0 s.
    const DIRECT_TIMEOUT: Duration = Duration::from_millis(250);
    const FAST_BUDGET: Duration = Duration::from_millis(750);
    // The background probe keeps listening much longer: throttled Google GGC
    // nodes may complete the handshake only after a few seconds.
    const PROBE_TIMEOUT: Duration = Duration::from_millis(5000);
    let ports = &inner.probe_ports;
    let preferred = inner.preferred.lock().ok().and_then(|value| *value);
    let mut candidates = Vec::new();
    // A strategy learned for another host is tried first only for generic
    // hosts. For YouTube/Discord the service profile order is authoritative:
    // a preferred strategy confirmed elsewhere must not override zapret's
    // profile order (the log showed www.youtube.com repeatedly trying a
    // strategy that was only confirmed by a sibling's accidental window).
    if !is_youtube_host(sni) && !is_discord_host(sni) {
        if let Some(strategy) = preferred {
            if !failed.contains(&strategy)
                && !matches!(strategy.kind, StrategyKind::Auto | StrategyKind::None)
            {
                candidates.push(strategy);
            }
        }
    }
    for candidate in host_probe_candidates(sni, false, &inner.config.strategy_candidates) {
        if !failed.contains(&candidate) && !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    if candidates.is_empty() {
        // Every candidate failed for this host: start the profile over.
        candidates = host_probe_candidates(sni, false, &inner.config.strategy_candidates);
    }
    let fallback = candidates
        .iter()
        .copied()
        .find(|strategy| is_reusable_fallback(strategy.kind) && !failed.contains(strategy))
        .or_else(|| {
            let preferred = fallback_strategy(inner);
            if failed.contains(&preferred) {
                None
            } else {
                Some(preferred)
            }
        })
        .unwrap_or_else(default_fallback_strategy);
    let addrs = Arc::new(probe::resolve_host(sni));
    if addrs.is_empty() {
        inner.logger.warn(format!(
            "DPI: {sni} — не удалось разрешить хост, применяю {}",
            fallback.describe()
        ));
        return Detection {
            strategy: fallback,
            confirmed: false,
            late: None,
        };
    }
    let direct = Strategy::new(StrategyKind::None);
    let direct_skipped = failed.contains(&direct);
    let direct_outcome = if direct_skipped {
        None
    } else {
        Some(probe::probe_addrs(sni, &addrs, direct, DIRECT_TIMEOUT, ports))
    };
    if let Some(outcome) = direct_outcome {
        if outcome.is_success() {
            inner.logger.info(format!("DPI: {sni} — прямой доступ, без обхода"));
            return Detection {
                strategy: direct,
                confirmed: true,
                late: None,
            };
        }
    }
    let direct_desc = direct_outcome
        .map(|outcome| outcome.describe())
        .unwrap_or("прямой путь уже не сработал");
    let candidate_count = candidates.len();
    let queue: Arc<Mutex<VecDeque<Strategy>>> =
        Arc::new(Mutex::new(candidates.iter().copied().collect()));
    let stop_workers = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = std::sync::mpsc::channel();
    let worker_count = candidate_count.min(MAX_PARALLEL_PROBES).max(1);
    for _ in 0..worker_count {
        let sender = sender.clone();
        let host = sni.to_string();
        let ports = Arc::clone(ports);
        let addrs = Arc::clone(&addrs);
        let queue = Arc::clone(&queue);
        let stop_workers = Arc::clone(&stop_workers);
        let _ = std::thread::Builder::new()
            .name("dpi-probe-candidate".to_string())
            .spawn(move || loop {
                if stop_workers.load(Ordering::SeqCst) {
                    break;
                }
                let next = queue.lock().ok().and_then(|mut queue| queue.pop_front());
                let Some(strategy) = next else {
                    break;
                };
                if probe::probe_addrs(&host, &addrs, strategy, PROBE_TIMEOUT, &ports).is_success()
                {
                    let _ = sender.send(strategy);
                    break;
                }
            });
    }
    drop(sender);
    match receiver.recv_timeout(FAST_BUDGET) {
        Ok(first) => {
            // Prefer the highest-priority candidate from the profile if it also
            // succeeds within the short grace window, instead of caching a
            // lower-priority strategy only because it answered first.
            let mut best = first;
            let mut best_rank = candidate_rank(&candidates, best);
            let grace_end = Instant::now() + PROBE_PREFERENCE_GRACE;
            while best_rank > 0 {
                let remaining = grace_end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match receiver.recv_timeout(remaining) {
                    Ok(strategy) => {
                        let rank = candidate_rank(&candidates, strategy);
                        if rank < best_rank {
                            best = strategy;
                            best_rank = rank;
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            stop_workers.store(true, Ordering::SeqCst);
            inner.logger.info(format!(
                "DPI: {sni} — выбрана стратегия: {}",
                best.describe()
            ));
            Detection {
                strategy: best,
                confirmed: true,
                late: None,
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            stop_workers.store(true, Ordering::SeqCst);
            inner.logger.warn(format!(
                "DPI: {sni} — ни одна из {} стратегий не прошла проверку (адресов: {}, прямой тест: {}), применяю {}",
                candidate_count,
                addrs.len(),
                direct_desc,
                fallback.describe()
            ));
            Detection {
                strategy: fallback,
                confirmed: false,
                late: None,
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            inner.logger.warn(format!(
                "DPI: {sni} — за {} мс ни одна из {} стратегий не подтверждена (адресов: {}, прямой тест: {}), применяю {} (проба продолжается в фоне)",
                FAST_BUDGET.as_millis(),
                candidate_count,
                addrs.len(),
                direct_desc,
                fallback.describe()
            ));
            Detection {
                strategy: fallback,
                confirmed: false,
                late: Some(LateProbe {
                    receiver,
                    stop_workers,
                }),
            }
        }
    }
}

fn default_fallback_strategy() -> Strategy {
    Strategy {
        kind: StrategyKind::FakeBadseqSplit,
        position: 1,
        ttl: 0,
    }
}

/// Strategy used when no probe passed. It must actually desynchronise the
/// real ClientHello: a plain fake (or anything that passes the original
/// packet through untouched) leaves the real SNI visible to the DPI, so the
/// flow is blocked exactly as before. Reuse the strategy that worked for a
/// previous host only when it modifies the real packet; otherwise fall back
/// to zapret's best YouTube/googlevideo combination (`fake,split2` with
/// badseq fooling). This stops a weak strategy learned for one host (for
/// example a TTL fake for an image CDN) from being applied to a blocked
/// video host.
fn fallback_strategy(inner: &EngineInner) -> Strategy {
    let default = default_fallback_strategy();
    match inner.preferred.lock().ok().and_then(|preferred| *preferred) {
        Some(strategy) if is_reusable_fallback(strategy.kind) => strategy,
        _ => default,
    }
}

/// True when a strategy is worth reusing as a fallback: it must desynchronise
/// the real ClientHello (split, disorder, reframe, overlap, urgent,
/// multi-split) rather than only inject a decoy and pass the original through
/// untouched, which leaves the real SNI visible to the DPI. `Case` and `Alias`
/// do change the real bytes but rewrite the handshake transcript and break
/// TLS 1.3, so they are never a valid fallback either.
fn is_reusable_fallback(kind: StrategyKind) -> bool {
    matches!(
        kind,
        StrategyKind::Split
            | StrategyKind::Split1
            | StrategyKind::Disorder
            | StrategyKind::Disorder1
            | StrategyKind::FakeSplit
            | StrategyKind::FakeDisorder
            | StrategyKind::FakeMd5SigSplit
            | StrategyKind::FakeMd5SigDisorder
            | StrategyKind::FakeBadseqSplit
            | StrategyKind::FakeBadseqDisorder
            | StrategyKind::FakeTsSplit
            | StrategyKind::FakeTsDisorder
            | StrategyKind::FakeTlsRec
            | StrategyKind::FakeTtlSplit
            | StrategyKind::FakeTtlDisorder
            | StrategyKind::FakeBadseqTlsRec
            | StrategyKind::TlsRec
            | StrategyKind::SeqOvl
            | StrategyKind::SeqOvlDisorder
            | StrategyKind::MultiSplit
            | StrategyKind::Oob
            | StrategyKind::IpFrag
    )
}

/// Try each strategy from the host's ordered profile (custom list, service
/// profile, generic set) until one works.
///
/// When no strategy passes the probe (for example the probe host is blocked
/// by IP or unreachable), the first candidate is kept as a fallback: the
/// engine still applies it, so the user gets a working desynchronisation
/// attempt instead of a hard failure.
fn auto_select(dpi: &DpiConfig, log: &Logger) -> Result<Strategy> {
    let custom: Vec<Strategy> = dpi
        .strategy_candidates
        .iter()
        .filter_map(|raw| Strategy::parse(raw).ok())
        .collect();
    let candidates = host_probe_candidates(&dpi.probe_host, false, &custom);
    if candidates.is_empty() {
        let fallback = default_fallback_strategy();
        log.warn(format!(
            "DPI: нет доступных стратегий для {}, использую {}",
            dpi.probe_host,
            fallback.describe()
        ));
        return Ok(fallback);
    }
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
    let mut engine_config = EngineConfig::from(dpi, strategy);
    // The global auto-selector compares concrete strategies, so it must not
    // run per-host detection on top of them.
    engine_config.per_host = false;
    let mut engine = Engine::new(
        engine_config,
        Arc::clone(&backend),
        Arc::clone(&stats),
        Arc::clone(&stop),
        active,
        log.clone(),
        // The engine gets its own registry and does not know about the probe
        // below, so the probe's ClientHello is treated as normal traffic and
        // receives the configured strategy.
        probe::new_probe_ports(),
    );
    let handle = std::thread::spawn(move || engine.run());

    let probe_ports = probe::new_probe_ports();
    let ok = probe::probe(
        &dpi.probe_host,
        Strategy::new(StrategyKind::None),
        Duration::from_millis(1500),
        &probe_ports,
    );
    stop.store(true, Ordering::SeqCst);
    backend.shutdown();
    let _ = handle.join();
    backend.close();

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
            // Unit tests must not touch the network: manual mode skips the
            // per-host TLS probes.
            mode: "manual".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn filter_lists_ports() {
        let mut dpi = config();
        dpi.udp_ports.clear(); // Test backward-compatible format.
        dpi.game_ports.clear();
        dpi.auto_detect_udp = false;
        let engine = EngineConfig::from(&dpi, Strategy::new(StrategyKind::Split));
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
        dpi.udp_ports.clear(); // Test backward-compatible format.
        dpi.game_ports.clear();
        dpi.auto_detect_udp = false;
        let engine = EngineConfig::from(&dpi, Strategy::new(StrategyKind::Split));
        assert_eq!(engine.filter(), "outbound and tcp");
    }

    #[test]
    fn filter_blocks_quic_udp_443() {
        let mut dpi = config();
        dpi.udp_ports.clear(); // Test backward-compatible format.
        dpi.game_ports.clear();
        dpi.auto_detect_udp = false;
        let engine = EngineConfig::from(&dpi, Strategy::new(StrategyKind::Split));
        assert!(engine.filter().contains("udp and udp.DstPort == 443"));
    }

    #[test]
    fn filter_auto_detect_captures_all_udp_both_directions() {
        let mut dpi = config();
        dpi.auto_detect_udp = true;
        let filter = EngineConfig::from(&dpi, Strategy::new(StrategyKind::Fake)).filter();
        assert!(filter.contains("outbound and tcp"), "{filter}");
        assert!(filter.contains("outbound and udp"), "{filter}");
        assert!(filter.contains("inbound and udp"), "{filter}");
    }

    #[test]
    fn filter_captures_inbound_voice_udp_when_auto_block() {
        let mut dpi = config();
        dpi.udp_ports = vec![50000, 50001, 50002];
        dpi.game_ports.clear();
        dpi.auto_block_stalled_udp = true;
        dpi.auto_detect_udp = false;
        let filter = EngineConfig::from(&dpi, Strategy::new(StrategyKind::Fake)).filter();
        assert!(
            filter.contains("udp.DstPort >= 50000 and udp.DstPort <= 50002"),
            "{filter}"
        );
        assert!(
            filter.contains("inbound and udp and udp.SrcPort >= 50000 and udp.SrcPort <= 50002"),
            "{filter}"
        );
    }

    #[test]
    fn filter_omits_inbound_capture_when_auto_block_disabled() {
        let mut dpi = config();
        dpi.udp_ports = vec![50000, 50001];
        dpi.auto_block_stalled_udp = false;
        dpi.auto_detect_udp = false;
        let filter = EngineConfig::from(&dpi, Strategy::new(StrategyKind::Fake)).filter();
        assert!(!filter.contains("inbound"), "{filter}");
    }

    #[test]
    fn packet_is_outbound_reads_direction_bit() {
        assert_eq!(packet_is_outbound(&addr_with_direction(true)), Some(true));
        assert_eq!(packet_is_outbound(&addr_with_direction(false)), Some(false));
        assert_eq!(packet_is_outbound(&[0u8; 8]), None);
    }

    #[test]
    fn udp_port_range_clause_forms() {
        assert_eq!(
            udp_port_range_clause("udp.DstPort", &[443u16]),
            "udp.DstPort == 443"
        );
        assert_eq!(
            udp_port_range_clause("udp.DstPort", &[50000u16, 50001, 50002]),
            "udp.DstPort >= 50000 and udp.DstPort <= 50002"
        );
        assert_eq!(
            udp_port_range_clause("udp.DstPort", &[100u16, 200]),
            "(udp.DstPort == 100 or udp.DstPort == 200)"
        );
    }

    #[test]
    fn quic_udp_443_is_dropped() {
        let backend = RecordingBackend::new();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        engine.inner.process(&Packet {
            data: udp_packet(52000, 443, b"\x00\x01\x02\x03"),
            addr: addr_with_direction(true),
        });
        assert!(backend.sent_packets().is_empty(), "QUIC must be dropped");
        assert_eq!(stats.lock().unwrap().quic_blocked, 1);
    }

    #[test]
    fn stalled_voice_udp_port_is_not_dropped() {
        let backend = RecordingBackend::new();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        // Two outbound voice packets ten seconds apart with no reply: the flow
        // is stalled and reported, but voice has no TCP fallback, so the
        // endpoint must NOT be dropped: dropping it would kill the voice chat.
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(10);
        engine
            .inner
            .note_udp_outbound("104.29.154.0:19321", 19321, false, t0);
        engine
            .inner
            .note_udp_outbound("104.29.154.0:19321", 19321, false, t1);
        assert_eq!(stats.lock().unwrap().udp_stalled, 1);

        // A further outbound packet to the stalled voice endpoint is still sent.
        let packet = udp_packet(52000, 19321, &[0x80, 0x60, 0x00, 0x01, 0xde, 0xad]);
        engine.inner.process(&Packet {
            data: packet.clone(),
            addr: addr_with_direction(true),
        });
        assert_eq!(backend.sent_packets(), vec![packet]);
    }

    #[test]
    fn voice_udp_reply_marks_flow_answered() {
        let backend = RecordingBackend::new();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(10);
        engine
            .inner
            .note_udp_outbound("142.251.157.4:50001", 50001, false, t0);
        // An inbound reply marks the flow answered, so it is never reported as
        // stalled even though the next packet is far past the timeout.
        engine.inner.note_udp_inbound("142.251.157.4:50001");
        engine
            .inner
            .note_udp_outbound("142.251.157.4:50001", 50001, false, t1);
        assert_eq!(stats.lock().unwrap().udp_stalled, 0);
        let flows = engine.inner.udp_flows.lock().unwrap();
        assert!(flows.get("142.251.157.4:50001").unwrap().responded);
    }

    #[test]
    fn game_udp_stalled_is_reported_but_not_dropped() {
        let backend = RecordingBackend::new();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        // Port 60000 is in neither the voice nor the game list: it is an
        // auto-detected flow and uses the conservative threshold (4 packets,
        // 6 s). Fewer packets than that are never reported.
        let t0 = Instant::now();
        engine
            .inner
            .note_udp_outbound("203.0.113.7:60000", 60000, false, t0);
        engine
            .inner
            .note_udp_outbound("203.0.113.7:60000", 60000, false, t0 + Duration::from_secs(2));
        engine
            .inner
            .note_udp_outbound("203.0.113.7:60000", 60000, false, t0 + Duration::from_secs(4));
        assert_eq!(stats.lock().unwrap().udp_stalled, 0, "3 packets must not report");
        // The fourth packet past the timeout reports the stalled flow, but the
        // packet itself must still be sent: games have no TCP fallback.
        engine
            .inner
            .note_udp_outbound("203.0.113.7:60000", 60000, false, t0 + Duration::from_secs(7));
        assert_eq!(stats.lock().unwrap().udp_stalled, 1);
        let packet = udp_packet(52000, 60000, &[0x55, 0xaa, 0x01, 0x02]);
        engine.inner.process(&Packet {
            data: packet.clone(),
            addr: addr_with_direction(true),
        });
        assert_eq!(backend.sent_packets(), vec![packet], "game UDP must pass");
    }

    #[test]
    fn stalled_udp_report_is_per_endpoint() {
        let backend = RecordingBackend::new();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(10);
        // One game server on port 27015 answers, another on the same port is dead.
        engine
            .inner
            .note_udp_outbound("198.51.100.10:27015", 27015, false, t0);
        engine.inner.note_udp_inbound("198.51.100.10:27015");
        engine
            .inner
            .note_udp_outbound("198.51.100.10:27015", 27015, false, t1);
        engine
            .inner
            .note_udp_outbound("203.0.113.20:27015", 27015, false, t0);
        for _ in 0..4 {
            engine
                .inner
                .note_udp_outbound("203.0.113.20:27015", 27015, false, t1);
        }
        assert_eq!(
            stats.lock().unwrap().udp_stalled,
            1,
            "only the dead endpoint is reported"
        );
        let flows = engine.inner.udp_flows.lock().unwrap();
        assert!(flows.get("203.0.113.20:27015").unwrap().warned);
        assert!(!flows.get("198.51.100.10:27015").unwrap().warned);
    }

    #[test]
    fn well_known_udp_port_is_not_tracked() {
        let backend = RecordingBackend::new();
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        // A DNS query (port 53) is a well-known service: handle_udp must pass it
        // through without tracking, so it can never be auto-blocked.
        let packet = Packet {
            data: udp_packet(52000, 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"),
            addr: addr_with_direction(true),
        };
        assert!(!engine.inner.handle_udp(&packet, 20));
        assert!(engine.inner.udp_flows.lock().unwrap().is_empty());
        assert!(!engine.inner.udp_flow_seen("142.251.157.4:53"));
    }

    #[test]
    fn stun_port_is_well_known_and_not_tracked() {
        let backend = RecordingBackend::new();
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        // Standard STUN/TURN (3478) must never be tracked or auto-blocked:
        // games and WebRTC depend on it.
        let packet = Packet {
            data: udp_packet(52000, 3478, b"\x00\x01\x00\x00"),
            addr: addr_with_direction(true),
        };
        assert!(!engine.inner.handle_udp(&packet, 20));
        assert!(engine.inner.udp_flows.lock().unwrap().is_empty());
        assert!(!engine.inner.udp_flow_seen("142.251.157.4:3478"));
    }

    #[test]
    fn discord_cloudflare_voice_range_is_tracked() {
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadseqSplit), &backend);
        // 19302 lies inside the Cloudflare edge range Discord voice uses
        // (19294-19344): it must be a tracked voice port, not "well-known".
        for port in [19294, 19302, 19321, 19344] {
            assert!(engine.inner.is_voice_port(port), "{port} must be a voice port");
            assert!(!is_well_known_udp_port(port), "{port} must not be well-known");
        }
        assert!(!engine.inner.is_voice_port(19293));
        assert!(!engine.inner.is_voice_port(19345));
        assert!(is_well_known_udp_port(3478));
    }

    #[test]
    fn passive_confirmation_caches_stable_strategy() {
        let backend = RecordingBackend::new();
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let strategy = Strategy {
            kind: StrategyKind::FakeBadseqSplit,
            position: 1,
            ttl: 0,
        };
        let t0 = Instant::now();
        engine.inner.note_applied("rr3---sn-test.googlevideo.com", strategy);
        // Before the confirmation window elapses nothing is cached yet.
        engine.inner.sweep_passive_confirmations(t0 + Duration::from_secs(1));
        assert!(engine.inner.host_cache.lock().unwrap().is_empty());
        // After the window the strategy is confirmed for the host and its base
        // domain, exactly like an active-probe success.
        engine.inner.sweep_passive_confirmations(t0 + Duration::from_secs(10));
        let cache = engine.inner.host_cache.lock().unwrap();
        assert_eq!(
            cache.get("rr3---sn-test.googlevideo.com"),
            Some(&HostState::Ready(strategy))
        );
        assert_eq!(
            cache.get("googlevideo.com"),
            Some(&HostState::Ready(strategy))
        );
    }

    #[test]
    fn tcp_stall_detected_after_retransmissions() {
        let backend = RecordingBackend::new();
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Fake)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let now = Instant::now();
        let tcp = packet::Tcp {
            src_port: 52000,
            dst_port: 443,
            seq: 1000,
            ack: 0,
            data_offset: 5,
            flags: packet::Tcp::PSH | packet::Tcp::ACK,
            window: 65535,
            checksum: 0,
        };
        // First transmission and the first two retransmissions are not yet a
        // stall: the server may still be slow.
        assert!(!engine.inner.note_tcp_stall("rr---sn google", &tcp, now));
        assert!(!engine.inner.note_tcp_stall("rr---sn google", &tcp, now));
        assert!(!engine.inner.note_tcp_stall("rr---sn google", &tcp, now));
        // The third retransmission of the same sequence number is.
        assert!(engine.inner.note_tcp_stall("rr---sn google", &tcp, now));
        // The stall is reported once per connection: another retransmission of
        // the same sequence number must not rotate the host again immediately.
        assert!(!engine.inner.note_tcp_stall("rr---sn google", &tcp, now));
        // A different sequence number (new connection) resets the counter.
        let next = packet::Tcp {
            seq: 2000,
            ..tcp
        };
        assert!(!engine.inner.note_tcp_stall("rr---sn-google", &next, now));
    }

    #[test]
    fn host_profiles_order_candidates_by_service() {
        let youtube = host_probe_candidates("rr3---sn-aj5goc-5x.googlevideo.com", false, &[]);
        assert_eq!(
            youtube[0],
            Strategy {
                kind: StrategyKind::FakeBadseqSplit,
                position: 1,
                ttl: 0,
            },
            "YouTube profile starts with zapret's fake,badseq,split1"
        );
        let discord = host_probe_candidates("gateway.discord.com", false, &[]);
        assert_eq!(
            discord[0],
            Strategy {
                kind: StrategyKind::Split,
                position: 2,
                ttl: 0,
            },
            "Discord profile starts with split2"
        );
        let other = host_probe_candidates("example.com", false, &[]);
        assert_eq!(other, auto_probe_candidates());

        // Custom candidates are tried first and are not duplicated.
        let custom = Strategy {
            kind: StrategyKind::Split,
            position: 7,
            ttl: 0,
        };
        let with_custom = host_probe_candidates("www.youtube.com", false, &[custom]);
        assert_eq!(with_custom[0], custom);
        assert_eq!(with_custom.iter().filter(|strategy| **strategy == custom).count(), 1);

        // The rotation set is the expanded superset of the fast profile.
        let rotation = host_probe_candidates("www.youtube.com", true, &[]);
        for candidate in &youtube {
            assert!(rotation.contains(candidate), "rotation must contain {candidate:?}");
        }
    }

    #[test]
    fn rotation_skips_failed_candidates_and_cycles() {
        let candidates = vec![
            Strategy {
                kind: StrategyKind::Split,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::Disorder,
                position: 2,
                ttl: 0,
            },
            Strategy {
                kind: StrategyKind::TlsRec,
                position: 2,
                ttl: 0,
            },
        ];
        let mut failed = vec![candidates[1]];
        let next = next_rotation_candidate(&candidates, candidates[0], &mut failed);
        assert_eq!(next, candidates[2], "a failed candidate is skipped");

        failed.extend([candidates[2], candidates[0]]);
        let cycled = next_rotation_candidate(&candidates, candidates[0], &mut failed);
        assert_eq!(cycled, candidates[1], "the cycle starts over after all failed");
        assert!(failed.is_empty(), "the failure list is cleared for the new cycle");
    }

    #[test]
    fn stalled_host_rotates_to_next_profile_candidate() {
        let payload = tls::tests::real_client_hello();
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let initial = Strategy {
            kind: StrategyKind::FakeBadseqSplit,
            position: 1,
            ttl: 0,
        };
        let next = Strategy {
            kind: StrategyKind::FakeBadseqSplit,
            position: 2,
            ttl: 0,
        };
        {
            let mut cache = engine.inner.host_cache.lock().unwrap();
            cache.insert("www.youtube.com".to_string(), HostState::Ready(initial));
            cache.insert("youtube.com".to_string(), HostState::Ready(initial));
        }
        let packet = Packet {
            data: ipv4_packet(&payload),
            addr: vec![0u8; 64],
        };
        // First transmission plus TCP_STALL_RETRANSMISSIONS retransmissions.
        for _ in 0..(1 + TCP_STALL_RETRANSMISSIONS) {
            engine.inner.process(&packet);
        }
        assert_eq!(stats.lock().unwrap().stall_reprobes, 1);
        let cache = engine.inner.host_cache.lock().unwrap();
        assert_eq!(
            cache.get("www.youtube.com"),
            Some(&HostState::Ready(next)),
            "the stalled host switches to the next candidate"
        );
        assert_eq!(
            cache.get("youtube.com"),
            Some(&HostState::Ready(next)),
            "the base domain rotates together with the host"
        );
    }

    #[test]
    fn confirmed_strategy_survives_a_single_stall() {
        let payload = tls::tests::real_client_hello();
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let confirmed = Strategy {
            kind: StrategyKind::FakeBadseqSplit,
            position: 1,
            ttl: 0,
        };
        engine.inner.host_cache.lock().unwrap().insert(
            "www.youtube.com".to_string(),
            HostState::Ready(confirmed),
        );
        engine
            .inner
            .confirmed
            .lock()
            .unwrap()
            .insert("www.youtube.com".to_string(), confirmed);
        let packet = Packet {
            data: ipv4_packet(&payload),
            addr: vec![0u8; 64],
        };
        // One stalled connection (first transmission + retransmissions) must
        // not rotate a strategy that was confirmed by real traffic: the log
        // showed the host cycling through the whole profile every few seconds.
        for _ in 0..(1 + TCP_STALL_RETRANSMISSIONS) {
            engine.inner.process(&packet);
        }
        assert_eq!(stats.lock().unwrap().stall_reprobes, 0);
        assert_eq!(
            engine.inner.host_cache.lock().unwrap().get("www.youtube.com"),
            Some(&HostState::Ready(confirmed)),
            "a confirmed strategy stays after one stalled connection"
        );
        // Repeated stalled connections without a stable window in between do
        // rotate it: the strategy has really stopped working.
        for connection in 0..STALLS_BEFORE_ROTATE_CONFIRMED {
            let mut stalled = packet.clone();
            // A new connection has a new source port and sequence number.
            let header = 20usize;
            stalled.data[header..header + 2].copy_from_slice(&(52100 + connection as u16).to_be_bytes());
            let seq_offset = header + 4;
            let seq = u32::from_be_bytes([
                stalled.data[seq_offset],
                stalled.data[seq_offset + 1],
                stalled.data[seq_offset + 2],
                stalled.data[seq_offset + 3],
            ]);
            stalled.data[seq_offset..seq_offset + 4]
                .copy_from_slice(&(seq.wrapping_add(100_000 * (connection as u32 + 1))).to_be_bytes());
            for _ in 0..(1 + TCP_STALL_RETRANSMISSIONS) {
                engine.inner.process(&stalled);
            }
        }
        assert_eq!(
            stats.lock().unwrap().stall_reprobes,
            1,
            "a confirmed strategy rotates after repeated stalled connections"
        );
        let cache = engine.inner.host_cache.lock().unwrap();
        match cache.get("www.youtube.com") {
            Some(HostState::Ready(strategy)) => assert_ne!(
                *strategy, confirmed,
                "the host must move to the next profile candidate"
            ),
            other => panic!("expected a concrete strategy, got {other:?}"),
        }
    }

    #[test]
    fn stalled_direct_host_is_rotated_to_a_real_strategy() {
        let payload = tls::tests::real_client_hello();
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        engine.inner.host_cache.lock().unwrap().insert(
            "www.youtube.com".to_string(),
            HostState::Ready(Strategy::new(StrategyKind::None)),
        );
        let packet = Packet {
            data: ipv4_packet(&payload),
            addr: vec![0u8; 64],
        };
        // First transmission plus TCP_STALL_RETRANSMISSIONS retransmissions.
        for _ in 0..(1 + TCP_STALL_RETRANSMISSIONS) {
            engine.inner.process(&packet);
        }
        assert_eq!(stats.lock().unwrap().stall_reprobes, 1);
        let cache = engine.inner.host_cache.lock().unwrap();
        match cache.get("www.youtube.com") {
            Some(HostState::Ready(strategy)) => assert_ne!(
                strategy.kind,
                StrategyKind::None,
                "a stalled direct host must get a real bypass strategy"
            ),
            other => panic!("expected a concrete strategy, got {other:?}"),
        }
        drop(cache);
        assert!(!backend.sent_packets().is_empty());
    }

    #[test]
    fn escalated_candidates_superset_of_auto() {
        let auto = auto_probe_candidates();
        let escalated = escalated_probe_candidates();
        for candidate in &auto {
            assert!(
                escalated.contains(candidate),
                "escalated set must contain {candidate:?}"
            );
        }
        assert!(escalated.len() > auto.len());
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

    /// Backend that records every packet the engine sends back, together with
    /// its address bytes.
    struct RecordingBackend {
        sent: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    }

    impl RecordingBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                sent: Mutex::new(Vec::new()),
            })
        }

        fn sent_packets(&self) -> Vec<Vec<u8>> {
            self.sent
                .lock()
                .unwrap()
                .iter()
                .map(|(data, _)| data.clone())
                .collect()
        }
    }

    impl Backend for RecordingBackend {
        fn recv(&self) -> Option<Packet> {
            None
        }

        fn send(&self, packet: &Packet) -> Result<()> {
            self.sent
                .lock()
                .unwrap()
                .push((packet.data.clone(), packet.addr.clone()));
            Ok(())
        }

        fn shutdown(&self) {}
    }

    /// Create an engine in manual mode with the given strategy.
    fn engine_with(strategy: Strategy, backend: &Arc<RecordingBackend>) -> Engine {
        Engine::new(
            EngineConfig::from(&config(), strategy),
            Arc::clone(backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        )
    }

    /// Create an engine in manual mode with explicit UDP desync settings.
    fn engine_with_udp(
        strategy: Strategy,
        backend: &Arc<RecordingBackend>,
        udp_fake: bool,
        udp_ipfrag: bool,
    ) -> Engine {
        let mut dpi = config();
        dpi.udp_fake = udp_fake;
        dpi.udp_ipfrag = udp_ipfrag;
        Engine::new(
            EngineConfig::from(&dpi, strategy),
            Arc::clone(backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        )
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

    /// Build a WINDIVERT_ADDRESS byte blob with the Outbound bit (bit 17 of the
    /// packed flags at offset 8) set or cleared, mirroring what the real
    /// WinDivert driver reports for the packet direction.
    fn addr_with_direction(outbound: bool) -> Vec<u8> {
        let mut addr = vec![0u8; 64];
        let flags: u64 = if outbound { 1u64 << 17 } else { 0 };
        addr[8..16].copy_from_slice(&flags.to_ne_bytes());
        addr
    }

    /// Build an outbound IPv4/UDP packet from `src_port` to `dst_port`.
    fn udp_packet(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 28 + payload.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17; // UDP
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[142, 251, 157, 4]);
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn case_strategy_rewrites_sni_and_replaces_the_original() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Case)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });

        let sent = backend.sent_packets();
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
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.hosts = vec!["example.com".to_string()];
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Case)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0], original, "packet for a host outside the list must pass unchanged");
    }

    #[test]
    fn alias_strategy_replaces_sni_with_a_same_length_name() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let stats = Arc::new(Mutex::new(Stats::default()));
        let mut dpi = config();
        dpi.mode = "manual".to_string();
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Alias)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::clone(&stats),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });

        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].len(), original.len());
        let parsed = tls::parse_client_hello(&sent[0][40..]).expect("still a client hello");
        assert_eq!(parsed.sni.as_deref(), Some("aaaaaaaaaaaaaaa"));
        assert_eq!(parsed.sni_len, Some(15));
        let stats = stats.lock().unwrap();
        assert_eq!(stats.packets_modified, 1);
        assert_eq!(stats.errors, 0);
    }

    #[test]
    fn per_host_mode_uses_the_cached_decision() {
        let payload = tls::tests::real_client_hello();
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        assert!(engine.inner.config.per_host);
        // Pre-seed the cache so the test does not depend on the network.
        engine
            .inner
            .host_cache
            .lock()
            .unwrap()
            .insert(
                "www.youtube.com".to_string(),
                HostState::Ready(Strategy::new(StrategyKind::FakeBadsum)),
            );
        let packet = Packet {
            data: ipv4_packet(&payload),
            addr: vec![0u8; 64],
        };
        let kind = engine.inner.effective_strategy(
            &tls::parse_client_hello(&payload).expect("client hello"),
            &packet,
        );
        assert_eq!(kind, Some(Strategy::new(StrategyKind::FakeBadsum)));
    }

    #[test]
    fn manual_mode_uses_the_configured_strategy() {
        let payload = tls::tests::real_client_hello();
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "manual".to_string();
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Case)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        assert!(!engine.inner.config.per_host);
        let packet = Packet {
            data: ipv4_packet(&payload),
            addr: vec![0u8; 64],
        };
        let kind = engine.inner.effective_strategy(
            &tls::parse_client_hello(&payload).expect("client hello"),
            &packet,
        );
        assert_eq!(kind, Some(Strategy::new(StrategyKind::Case)));
    }

    #[test]
    fn probe_packets_pass_untouched() {
        // A packet whose source port belongs to an in-flight probe must pass
        // unmodified, even if it carries a ClientHello.
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let probe_ports = probe::new_probe_ports();
        // ipv4_packet uses source port 52000.
        probe_ports
            .lock()
            .unwrap()
            .insert(52000, Strategy::new(StrategyKind::None));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::Alias)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe_ports,
        );
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0], original, "probe packets must not be modified");
    }

    #[test]
    fn probe_port_applies_its_registered_strategy() {
        // A probe packet must get the strategy registered for its local port,
        // not the configured one.
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let probe_ports = probe::new_probe_ports();
        probe_ports
            .lock()
            .unwrap()
            .insert(52000, Strategy::new(StrategyKind::Disorder));
        let engine = Engine::new(
            EngineConfig::from(&config(), Strategy::new(StrategyKind::None)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe_ports,
        );
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 2, "disorder splits the ClientHello into two segments");
        let first = packet::parse_tcp(&sent[0], 20).expect("tcp");
        let second = packet::parse_tcp(&sent[1], 20).expect("tcp");
        assert!(first.seq > second.seq, "the second segment must be sent first");
    }

    #[test]
    fn disorder_sends_segments_in_reverse_order() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::Disorder), &backend);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 2);
        let first = packet::parse_tcp(&sent[0], 20).expect("tcp");
        let second = packet::parse_tcp(&sent[1], 20).expect("tcp");
        assert!(first.seq > second.seq);
        assert_eq!(first.seq, second.seq + (sent[1].len() - 40) as u32);
        // Both segments together carry the original ClientHello.
        let mut joined = Vec::new();
        joined.extend_from_slice(&sent[1][40..]);
        joined.extend_from_slice(&sent[0][40..]);
        assert_eq!(joined, payload);
    }

    #[test]
    fn fake_sends_a_fake_client_hello_before_the_original() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let strategy = Strategy {
            kind: StrategyKind::Fake,
            position: 0,
            ttl: 5,
        };
        let engine = engine_with(strategy, &backend);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), FAKE_REPEATS + 1);
        assert_eq!(sent[FAKE_REPEATS], original, "the real packet follows the fake ones");
        assert_eq!(sent[0][8], 5, "the fake packet carries the configured TTL");
        let fake_hello = tls::parse_client_hello(&sent[0][40..]).expect("fake client hello");
        assert_eq!(fake_hello.sni.as_deref(), Some("www.google.com"));
    }

    #[test]
    fn fake_badsum_sends_a_google_client_hello_with_a_bad_checksum() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadsum), &backend);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), FAKE_REPEATS + 1);
        assert_eq!(sent[FAKE_REPEATS], original);
        let fake_hello = tls::parse_client_hello(&sent[0][40..]).expect("fake client hello");
        assert_eq!(fake_hello.sni.as_deref(), Some("www.google.com"));
        let original_tcp = packet::parse_tcp(&original, 20).expect("tcp");
        let fake_tcp = packet::parse_tcp(&sent[0], 20).expect("tcp");
        assert_eq!(fake_tcp.seq, original_tcp.seq, "the fake overlaps the real sequence range");
        assert_ne!(fake_tcp.checksum, original_tcp.checksum);
    }

    #[test]
    fn fake_md5sig_adds_the_md5_option_to_the_fake() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeMd5Sig), &backend);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), FAKE_REPEATS + 1);
        assert_eq!(sent[FAKE_REPEATS], original);
        let fake_tcp = packet::parse_tcp(&sent[0], 20).expect("tcp");
        assert_eq!(fake_tcp.data_offset, 10, "the fake carries a 20-byte MD5 option");
        assert_eq!(&sent[0][40..42], &[19, 18]);
        let fake_hello = tls::parse_client_hello(&sent[0][60..]).expect("fake client hello");
        assert_eq!(fake_hello.sni.as_deref(), Some("www.google.com"));
        assert_eq!(sent[0].len(), 20 + 40 + fake_hello.available_len);
    }

    #[test]
    fn fake_is_padded_to_the_real_segment_length() {
        // A browser-like ClientHello for a long googlevideo host: replacing
        // its SNI with www.google.com shortens the hello, so it is padded
        // back to the length of the real first segment and fully overlaps it.
        let base = tls::tests::real_client_hello();
        let ch = tls::parse_client_hello(&base).expect("ch");
        let long = tls::replace_sni_with(&base, &ch, b"rr3---sn-aj5go5-5p.googlevideo.com")
            .expect("long hello");
        let payload = tls::pad_client_hello(&long, 900).expect("padded");
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadsum), &backend);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), FAKE_REPEATS + 1);
        assert_eq!(sent[0].len(), original.len());
        let fake_hello = tls::parse_client_hello(&sent[0][40..]).expect("fake client hello");
        assert_eq!(fake_hello.sni.as_deref(), Some("www.google.com"));
        assert_eq!(fake_hello.available_len, 900);
        assert_eq!(sent[FAKE_REPEATS], original);
    }

    #[test]
    fn fake_keeps_the_browser_fingerprint() {
        // The fake is the browser's own ClientHello with the SNI replaced by
        // www.google.com: cipher suites and extensions stay identical.
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadseq), &backend);
        engine.inner.process(&Packet {
            data: original,
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        let fake = &sent[0][40..];
        let fake_hello = tls::parse_client_hello(fake).expect("fake client hello");
        assert_eq!(fake_hello.sni.as_deref(), Some("www.google.com"));
        // The original random and cipher suite bytes are preserved.
        assert_eq!(&fake[11..43], &payload[11..43], "random must be preserved");
        let original_ch = tls::parse_client_hello(&payload).expect("original");
        assert_eq!(fake_hello.body_len, original_ch.body_len - 1);
    }

    #[test]
    fn tlsrec_sends_two_tls_records_in_one_packet() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(
            Strategy {
                kind: StrategyKind::TlsRec,
                position: 1,
                ttl: 0,
            },
            &backend,
        );
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 1, "tlsrec sends a single re-framed packet");
        assert_eq!(sent[0].len(), original.len() + 5, "one extra TLS record header");
        let ip = packet::parse_ipv4(&sent[0]).expect("ipv4");
        assert_eq!(ip.total_length as usize, sent[0].len());
        // The second TLS record header sits right after the first record.
        assert_eq!(&sent[0][40..45], &[0x16, 0x03, 0x03, 0x00, 0x01]);
        assert_eq!(&sent[0][46..49], &[0x16, 0x03, 0x03]);
        let second_len = u16::from_be_bytes([sent[0][49], sent[0][50]]) as usize;
        assert_eq!(second_len, payload.len() - 6);
        // The SNI is not in the first record.
        let name = b"www.youtube.com";
        assert!(!sent[0][40..46].windows(name.len()).any(|w| w == name));
        assert!(sent[0][51..].windows(name.len()).any(|w| w == name));
    }

    #[test]
    fn fake_md5sig_split_sends_fake_then_two_segments() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeMd5SigSplit), &backend);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), FAKE_REPEATS + 2, "fakes + two real segments");
        let fake_tcp = packet::parse_tcp(&sent[0], 20).expect("tcp");
        assert_eq!(fake_tcp.data_offset, 10);
        let first = packet::parse_tcp(&sent[FAKE_REPEATS], 20).expect("tcp");
        let second = packet::parse_tcp(&sent[FAKE_REPEATS + 1], 20).expect("tcp");
        assert_eq!(first.seq, 1000);
        assert_eq!(second.seq, 1002, "default position is two TLS record bytes");
        assert_eq!(&sent[FAKE_REPEATS][40..], &payload[..2]);
        assert_eq!(&sent[FAKE_REPEATS + 1][40..], &payload[2..]);
    }

    #[test]
    fn base_domain_groups_subdomains() {
        assert_eq!(
            base_domain("rr2---sn-aj5goc-5x.googlevideo.com").as_deref(),
            Some("googlevideo.com")
        );
        assert_eq!(base_domain("www.youtube.com").as_deref(), Some("youtube.com"));
        assert_eq!(base_domain("updates.discord.com").as_deref(), Some("discord.com"));
        assert_eq!(base_domain("discord.com"), None);
        assert_eq!(base_domain("example.co.uk"), None);
        assert_eq!(base_domain("www.example.co.uk").as_deref(), Some("example.co.uk"));
    }

    #[test]
    fn base_domain_cache_is_shared_between_subdomains() {
        let payload = tls::tests::real_client_hello();
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        // The strategy proven for one youtube host must be reused for all its
        // siblings (accounts.youtube.com, rr*.googlevideo.com is the same
        // mechanism for the googlevideo.com base domain) without another probe.
        engine.inner.host_cache.lock().unwrap().insert(
            "youtube.com".to_string(),
            HostState::Ready(Strategy::new(StrategyKind::FakeMd5SigSplit)),
        );
        let ch = tls::parse_client_hello(&payload).expect("client hello");
        let packet = Packet {
            data: ipv4_packet(&payload),
            addr: vec![0u8; 64],
        };
        let strategy = engine.inner.effective_strategy(&ch, &packet);
        assert_eq!(strategy, Some(Strategy::new(StrategyKind::FakeMd5SigSplit)));
        assert!(engine.inner.pending.lock().unwrap().is_empty());
        let cache = engine.inner.host_cache.lock().unwrap();
        assert_eq!(
            cache.get("www.youtube.com"),
            Some(&HostState::Ready(Strategy::new(StrategyKind::FakeMd5SigSplit)))
        );
    }

    #[test]
    fn hold_replaces_a_retransmission_of_the_same_connection() {
        let payload = tls::tests::real_client_hello();
        let packet = Packet {
            data: ipv4_packet(&payload),
            addr: vec![0u8; 64],
        };
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        engine.inner.hold("www.youtube.com", &packet);
        engine.inner.hold("www.youtube.com", &packet);
        assert_eq!(engine.inner.pending.lock().unwrap().len(), 1);
        // The last held packet is kept for a possible late-probe replay.
        assert!(engine
            .inner
            .last_held
            .lock()
            .unwrap()
            .contains_key("www.youtube.com"));

        // A second connection (different source port) is held separately.
        let mut other = packet.clone();
        other.data[20..22].copy_from_slice(&52001u16.to_be_bytes());
        engine.inner.hold("www.youtube.com", &other);
        assert_eq!(engine.inner.pending.lock().unwrap().len(), 2);
    }

    #[test]
    fn auto_probe_candidates_cover_google_fake_and_split2() {
        let candidates = auto_probe_candidates();
        assert!(candidates.contains(&Strategy::new(StrategyKind::FakeMd5Sig)));
        assert!(candidates.contains(&Strategy::new(StrategyKind::FakeMd5SigSplit)));
        assert!(candidates.contains(&Strategy::new(StrategyKind::FakeMd5SigDisorder)));
        assert!(candidates.contains(&Strategy {
            kind: StrategyKind::FakeBadseqSplit,
            position: 2,
            ttl: 0,
        }));
        assert!(candidates.contains(&Strategy {
            kind: StrategyKind::FakeBadseqDisorder,
            position: 2,
            ttl: 0,
        }));
        assert!(candidates.contains(&Strategy {
            kind: StrategyKind::Split,
            position: 2,
            ttl: 0,
        }));
        assert!(candidates.contains(&Strategy {
            kind: StrategyKind::Disorder,
            position: 2,
            ttl: 0,
        }));
        assert!(candidates.contains(&Strategy {
            kind: StrategyKind::TlsRec,
            position: 1,
            ttl: 0,
        }));
        assert!(candidates.contains(&Strategy {
            kind: StrategyKind::TlsRec,
            position: 2,
            ttl: 0,
        }));
        assert!(candidates.contains(&Strategy {
            kind: StrategyKind::SeqOvl,
            position: 2,
            ttl: 0,
        }));
        assert!(candidates.contains(&Strategy {
            kind: StrategyKind::SeqOvlDisorder,
            position: 2,
            ttl: 0,
        }));
        assert!(candidates.contains(&Strategy::new(StrategyKind::MultiSplit)));
        assert!(candidates.contains(&Strategy::new(StrategyKind::Oob)));
        assert!(candidates.contains(&Strategy::new(StrategyKind::FakeTs)));
        assert!(candidates.contains(&Strategy::new(StrategyKind::FakeTlsRec)));
        assert!(candidates.iter().all(|strategy| strategy.is_active()));
        assert!(candidates
            .iter()
            .all(|strategy| !matches!(strategy.kind, StrategyKind::Case | StrategyKind::Alias)));
    }

    #[test]
    fn fake_badsum_corrupts_the_checksum_and_clears_the_flag() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadsum), &backend);
        let mut addr = vec![0u8; 64];
        // Outbound | IPChecksum | TCPChecksum bits, as set by WinDivert.
        let flags = (1u64 << 17) | (1u64 << 21) | (1u64 << 22);
        addr[8..16].copy_from_slice(&flags.to_ne_bytes());
        engine.inner.process(&Packet {
            data: original.clone(),
            addr,
        });
        let recorded = backend.sent.lock().unwrap();
        assert_eq!(recorded.len(), FAKE_REPEATS + 1);
        let original_tcp = packet::parse_tcp(&original, 20).expect("tcp");
        for (fake, fake_addr) in &recorded[..FAKE_REPEATS] {
            let fake_tcp = packet::parse_tcp(fake, 20).expect("tcp");
            assert_ne!(fake_tcp.checksum, original_tcp.checksum);
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&fake_addr[8..16]);
            let flags = u64::from_ne_bytes(bytes);
            assert_eq!(flags & (1u64 << 22), 0, "TCPChecksum flag must be cleared");
            assert_ne!(flags & (1u64 << 17), 0, "Outbound must be preserved");
            assert_ne!(flags & (1u64 << 21), 0, "IPChecksum must be preserved");
        }
        assert_eq!(recorded[FAKE_REPEATS].0, original);
    }

    #[test]
    fn fake_disorder_sends_fake_then_disordered_segments() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeDisorder), &backend);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), FAKE_REPEATS + 2, "fakes + two disordered segments");
        let first = packet::parse_tcp(&sent[FAKE_REPEATS], 20).expect("tcp");
        let second = packet::parse_tcp(&sent[FAKE_REPEATS + 1], 20).expect("tcp");
        assert!(first.seq > second.seq);
    }

    #[test]
    fn flush_pending_sends_held_packets_when_the_decision_is_ready() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let packet = Packet {
            data: original,
            addr: vec![0u8; 64],
        };
        engine.inner.hold("www.youtube.com", &packet);
        assert!(backend.sent_packets().is_empty());
        engine
            .inner
            .host_cache
            .lock()
            .unwrap()
            .insert(
                "www.youtube.com".to_string(),
                HostState::Ready(Strategy::new(StrategyKind::Disorder)),
            );
        engine.inner.flush_pending();
        assert_eq!(backend.sent_packets().len(), 2, "the held packet was split");
        assert!(engine.inner.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn badseq_shift_moves_the_fake_far_outside_the_window() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadseq), &backend);
        engine.inner.process(&Packet {
            data: original,
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        let fake_tcp = packet::parse_tcp(&sent[0], 20).expect("tcp");
        assert_eq!(fake_tcp.seq, 1000u32.wrapping_add(BADSEQ_SHIFT as u32));
        assert!(BADSEQ_SHIFT <= -0x1000_0000);
    }

    #[test]
    fn seqovl_sends_overlapping_segments() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(
            Strategy {
                kind: StrategyKind::SeqOvl,
                position: 2,
                ttl: 0,
            },
            &backend,
        );
        engine.inner.process(&Packet {
            data: original,
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 2);
        let first = packet::parse_tcp(&sent[0], 20).expect("tcp");
        let second = packet::parse_tcp(&sent[1], 20).expect("tcp");
        assert_eq!(first.seq, 1000);
        assert_eq!(second.seq, 1001, "the second segment overlaps by one byte");
        assert_eq!(&sent[0][40..], &payload[..2]);
        assert_eq!(&sent[1][40..], &payload[1..]);
    }

    #[test]
    fn multisplit_sends_several_segments_in_order() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::MultiSplit), &backend);
        engine.inner.process(&Packet {
            data: original,
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert!(sent.len() >= 5, "exponential cuts produce many segments");
        let mut joined = Vec::new();
        let mut expected_seq = 1000u32;
        for segment in &sent {
            let tcp = packet::parse_tcp(segment, 20).expect("tcp");
            assert_eq!(tcp.seq, expected_seq);
            joined.extend_from_slice(&segment[40..]);
            expected_seq += (segment.len() - 40) as u32;
        }
        assert_eq!(joined, payload);
    }

    #[test]
    fn oob_marks_the_first_byte_as_urgent() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::Oob), &backend);
        engine.inner.process(&Packet {
            data: original,
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 2);
        let first = packet::parse_tcp(&sent[0], 20).expect("tcp");
        assert_ne!(first.flags & packet::Tcp::URG, 0);
        assert_eq!(&sent[0][40..], &payload[..1]);
        assert_eq!(&sent[1][40..], &payload[1..]);
    }

    #[test]
    fn fake_ts_split_adds_a_timestamp_option_to_the_fake() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(
            Strategy {
                kind: StrategyKind::FakeTsSplit,
                position: 2,
                ttl: 0,
            },
            &backend,
        );
        engine.inner.process(&Packet {
            data: original,
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), FAKE_REPEATS + 2);
        let fake_tcp = packet::parse_tcp(&sent[0], 20).expect("tcp");
        assert_eq!(fake_tcp.data_offset, 8);
        assert_eq!(&sent[0][40..42], &[8, 10]);
        let fake_hello = tls::parse_client_hello(&sent[0][52..]).expect("fake client hello");
        assert_eq!(fake_hello.sni.as_deref(), Some("www.google.com"));
        let first = packet::parse_tcp(&sent[FAKE_REPEATS], 20).expect("tcp");
        let second = packet::parse_tcp(&sent[FAKE_REPEATS + 1], 20).expect("tcp");
        assert_eq!(first.seq, 1000);
        assert_eq!(second.seq, 1002);
    }

    #[test]
    fn fake_tlsrec_sends_a_fake_then_two_tls_records() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeTlsRec), &backend);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), FAKE_REPEATS + 1);
        let fake_hello = tls::parse_client_hello(&sent[0][40..]).expect("fake client hello");
        assert_eq!(fake_hello.sni.as_deref(), Some("www.google.com"));
        assert_eq!(sent[FAKE_REPEATS].len(), original.len() + 5);
        assert_eq!(&sent[FAKE_REPEATS][40..45], &[0x16, 0x03, 0x03, 0x00, 0x01]);
    }

    #[test]
    fn strategy_cache_round_trips() {
        let path = std::env::temp_dir().join(format!(
            "obscura-dpi-cache-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let entries = vec![
            (
                "googlevideo.com".to_string(),
                Strategy {
                    kind: StrategyKind::FakeBadseqSplit,
                    position: 1,
                    ttl: 0,
                },
            ),
            (
                "discord.com".to_string(),
                Strategy {
                    kind: StrategyKind::SeqOvl,
                    position: 2,
                    ttl: 0,
                },
            ),
            (
                "example.com".to_string(),
                Strategy {
                    kind: StrategyKind::Fake,
                    position: 0,
                    ttl: 5,
                },
            ),
        ];
        save_strategy_cache(&path, &entries).expect("save cache");
        let mut loaded = load_strategy_cache(&path);
        let _ = std::fs::remove_file(&path);
        // The cache is a sorted TOML map, so compare sorted entries.
        let mut expected = entries.clone();
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        loaded.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(loaded, expected);
        assert!(load_strategy_cache(&path).is_empty());
    }

    #[test]
    fn preloaded_cache_is_used_without_probing() {
        let payload = tls::tests::real_client_hello();
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let learned = Strategy {
            kind: StrategyKind::SeqOvl,
            position: 2,
            ttl: 0,
        };
        engine.preload_host_cache(&[("youtube.com".to_string(), learned)]);
        let packet = Packet {
            data: ipv4_packet(&payload),
            addr: vec![0u8; 64],
        };
        let strategy = engine.inner.effective_strategy(
            &tls::parse_client_hello(&payload).expect("client hello"),
            &packet,
        );
        assert_eq!(strategy, Some(learned));
    }

    #[test]
    fn fallback_ignores_a_weak_preferred_strategy() {
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.mode = "smart".to_string();
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::Auto)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        // A plain TTL fake learned for an unrelated host (an image CDN) must
        // not become the fallback: it passes the real ClientHello through
        // untouched, so a blocked video host would stay blocked.
        let weak = Strategy {
            kind: StrategyKind::Fake,
            position: 0,
            ttl: 6,
        };
        *engine.inner.preferred.lock().unwrap() = Some(weak);
        let fallback = fallback_strategy(&engine.inner);
        assert_eq!(fallback.kind, StrategyKind::FakeBadseqSplit);
        assert_eq!(fallback.position, 1);

        // A strategy that splits the real packet is reusable across hosts.
        let strong = Strategy {
            kind: StrategyKind::FakeBadseqSplit,
            position: 2,
            ttl: 0,
        };
        *engine.inner.preferred.lock().unwrap() = Some(strong);
        assert_eq!(fallback_strategy(&engine.inner), strong);
    }

    #[test]
    fn reusable_fallback_covers_splits_and_excludes_fakes_and_rewrites() {
        for kind in [
            StrategyKind::Split,
            StrategyKind::Split1,
            StrategyKind::Disorder,
            StrategyKind::Disorder1,
            StrategyKind::FakeSplit,
            StrategyKind::FakeDisorder,
            StrategyKind::FakeBadseqSplit,
            StrategyKind::FakeBadseqDisorder,
            StrategyKind::FakeMd5SigSplit,
            StrategyKind::FakeMd5SigDisorder,
            StrategyKind::FakeTsSplit,
            StrategyKind::FakeTsDisorder,
            StrategyKind::FakeTlsRec,
            StrategyKind::FakeTtlSplit,
            StrategyKind::FakeTtlDisorder,
            StrategyKind::FakeBadseqTlsRec,
            StrategyKind::TlsRec,
            StrategyKind::SeqOvl,
            StrategyKind::SeqOvlDisorder,
            StrategyKind::MultiSplit,
            StrategyKind::Oob,
            StrategyKind::IpFrag,
        ] {
            assert!(
                is_reusable_fallback(kind),
                "{kind:?} must be a reusable fallback"
            );
        }
        for kind in [
            StrategyKind::Fake,
            StrategyKind::FakeBadseq,
            StrategyKind::FakeBadsum,
            StrategyKind::FakeMd5Sig,
            StrategyKind::FakeTs,
            StrategyKind::FakeDataNoAck,
            StrategyKind::Case,
            StrategyKind::Alias,
            StrategyKind::None,
            StrategyKind::Auto,
        ] {
            assert!(
                !is_reusable_fallback(kind),
                "{kind:?} must not be a reusable fallback"
            );
        }
    }

    #[test]
    fn clear_tcp_checksum_flag_clears_only_the_tcp_checksum_bit() {
        let mut addr = vec![0u8; 64];
        let flags = (1u64 << 17) | (1u64 << 21) | (1u64 << 22);
        addr[8..16].copy_from_slice(&flags.to_ne_bytes());
        clear_tcp_checksum_flag(&mut addr);
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&addr[8..16]);
        let flags = u64::from_ne_bytes(bytes);
        assert_eq!(flags, (1u64 << 17) | (1u64 << 21));
    }

    #[test]
    fn clear_checksum_flags_clears_ip_tcp_and_udp_bits() {
        let mut addr = vec![0u8; 64];
        let flags = (1u64 << 17) | (1u64 << 21) | (1u64 << 22) | (1u64 << 23);
        addr[8..16].copy_from_slice(&flags.to_ne_bytes());
        clear_checksum_flags(&mut addr);
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&addr[8..16]);
        assert_eq!(u64::from_ne_bytes(bytes), 1u64 << 17);
    }

    #[test]
    fn ip_frag_sends_ip_fragments_that_reassemble_to_the_original() {
        let payload = tls::tests::real_client_hello();
        let original = ipv4_packet(&payload);
        let backend = RecordingBackend::new();
        let engine = engine_with(
            Strategy {
                kind: StrategyKind::IpFrag,
                position: 24,
                ttl: 0,
            },
            &backend,
        );
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: vec![0u8; 64],
        });
        let entries = backend.sent.lock().unwrap().clone();
        assert!(
            entries.len() >= 2,
            "the ClientHello must be split into IP fragments"
        );
        let mut reassembled = Vec::new();
        for (fragment, addr) in &entries {
            assert_ne!(fragment, &original, "the original packet must not be sent");
            let ip = packet::parse_ipv4(fragment).expect("ipv4 fragment");
            let header_len = (ip.ihl as usize) * 4;
            assert_eq!(ip.total_length as usize, fragment.len());
            // The checksum flags are cleared so WinDivert injects the fragment
            // as built (IPv4 header checksum already recalculated).
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&addr[8..16]);
            let flags = u64::from_ne_bytes(bytes);
            assert_eq!(flags & ((1u64 << 21) | (1u64 << 22) | (1u64 << 23)), 0);
            reassembled.extend_from_slice(&fragment[header_len..]);
        }
        // The fragments reassemble into the original TCP segment.
        assert_eq!(reassembled, original[20..]);
    }

    #[test]
    fn remember_clears_escalation_state() {
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadseqSplit), &backend);
        engine
            .inner
            .escalated
            .lock()
            .unwrap()
            .insert("rr3---sn-test.googlevideo.com".to_string(), Instant::now());
        assert!(engine.inner.is_escalated("rr3---sn-test.googlevideo.com"));
        engine.inner.remember(
            "rr3---sn-test.googlevideo.com",
            Strategy {
                kind: StrategyKind::FakeBadseqSplit,
                position: 1,
                ttl: 0,
            },
        );
        assert!(!engine.inner.is_escalated("rr3---sn-test.googlevideo.com"));
    }

    #[test]
    fn udp_packet_kind_classifies_dtls_stun_rtp() {
        // DTLS 1.2 ClientHello record: content type 22 (handshake), version 0xfe 0xfd.
        assert_eq!(udp_packet_kind(&[0x16, 0xfe, 0xfd, 0x00]), "DTLS");
        // STUN Binding Request / Success Response.
        assert_eq!(udp_packet_kind(&[0x00, 0x01, 0x00, 0x00]), "STUN");
        assert_eq!(udp_packet_kind(&[0x01, 0x01, 0x00, 0x00]), "STUN");
        // RTP version 2 (first two bits 10).
        assert_eq!(udp_packet_kind(&[0x80, 0x60, 0x00, 0x01]), "RTP");
        assert_eq!(udp_packet_kind(&[0xde, 0xad, 0xbe, 0xef]), "UDP");
    }

    #[test]
    fn udp_handshake_is_dtls_or_stun_only() {
        let dtls = [0x16, 0xfe, 0xfd, 0x00];
        let stun = [0x00, 0x01, 0x00, 0x00];
        let rtp = [0x80, 0x60, 0x00, 0x01];
        assert!(is_udp_handshake(&dtls), "DTLS handshake");
        assert!(is_udp_handshake(&stun), "STUN IP discovery");
        assert!(!is_udp_handshake(&rtp), "media packet is left alone");
        assert!(!is_udp_handshake(&[0x16]), "truncated payload");
        assert!(!is_udp_handshake(&[0x55; 1300]), "game payload is left alone");
    }

    #[test]
    fn quic_initial_fake_is_a_well_formed_initial() {
        let fake = quic_initial_fake();
        assert_eq!(fake.len(), UDP_FAKE_SIZE);
        // Long header (0xc0 mask), Initial type (0x30), fixed bit.
        assert_eq!(fake[0] & 0xf0, 0xc0, "long header + fixed bit");
        assert_eq!(fake[0] & 0x30, 0x00, "Initial packet type");
        assert_eq!(&fake[1..5], &[0x00, 0x00, 0x00, 0x01], "QUIC v1");
        assert_eq!(fake[5], 8, "8-byte DCID");
        assert_eq!(fake[14], 0, "empty SCID");
        assert_eq!(fake[15], 0, "empty token");
        // 2-byte varint length covers packet number + payload up to the end.
        let length = u16::from_be_bytes([fake[16], fake[17]]) & 0x3fff;
        assert_eq!(length as usize, fake.len() - 18);
    }

    #[test]
    fn udp_game_packet_is_tracked_and_not_fragmented() {
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadseqSplit), &backend);
        // A 1300-byte game payload on a game port: must pass untouched (not
        // split into ~55 IP fragments) and the flow must be registered, so the
        // next packet is not treated as a new flow again.
        let payload = vec![0x55u8; 1300];
        let packet = udp_packet(52000, 27016, &payload);
        engine.inner.process(&Packet {
            data: packet.clone(),
            addr: addr_with_direction(true),
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 1, "the game packet must not be fragmented");
        assert_eq!(sent[0], packet);
        assert!(
            engine.inner.udp_flow_seen("142.251.157.4:27016"),
            "the game flow must be tracked"
        );
    }

    #[test]
    fn udp_multicast_and_broadcast_are_not_tracked() {
        let backend = RecordingBackend::new();
        let engine = engine_with(Strategy::new(StrategyKind::FakeBadseqSplit), &backend);
        for (dst, label) in [
            ([239, 192, 152, 143], "multicast"),
            ([172, 22, 239, 255], "broadcast"),
        ] {
            let mut packet = udp_packet(52000, 27036, &[0x55u8; 64]);
            packet[16..20].copy_from_slice(&dst);
            engine.inner.process(&Packet {
                data: packet.clone(),
                addr: addr_with_direction(true),
            });
            let key = format!("{}.{}.{}.{}:27036", dst[0], dst[1], dst[2], dst[3]);
            assert!(
                !engine.inner.udp_flow_seen(&key),
                "{label} address must not be tracked"
            );
        }
        // No packet was dropped or modified either.
        assert_eq!(backend.sent_packets().len(), 2);
    }

    #[test]
    fn udp_dtls_client_hello_is_sent_as_ip_fragments() {
        let backend = RecordingBackend::new();
        let engine = engine_with_udp(
            Strategy::new(StrategyKind::FakeBadseqSplit),
            &backend,
            false,
            true,
        );
        // A DTLS ClientHello-like payload (first bytes 0x16 0xfe 0xfd) to the
        // Discord voice port range: it must be IP-fragmented, not passed as-is.
        let mut payload = vec![0x16u8, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        payload.extend_from_slice(&[0x01u8; 60]);
        let original = udp_packet(52000, 50001, &payload);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: addr_with_direction(true),
        });
        let sent = backend.sent_packets();
        assert!(
            sent.len() >= 2,
            "the DTLS packet must be split into IP fragments, got {} packets",
            sent.len()
        );
        let mut reassembled = Vec::new();
        for fragment in &sent {
            assert_ne!(fragment, &original, "the original packet must not be sent");
            let ip = packet::parse_ipv4(fragment).expect("ipv4 fragment");
            assert_eq!(ip.protocol, 17, "UDP protocol is preserved");
            let header_len = (ip.ihl as usize) * 4;
            reassembled.extend_from_slice(&fragment[header_len..]);
        }
        assert_eq!(reassembled, original[20..], "fragments reassemble to the original");
    }

    #[test]
    fn udp_media_packet_after_the_first_is_not_fragmented() {
        let backend = RecordingBackend::new();
        let engine = engine_with_udp(
            Strategy::new(StrategyKind::FakeBadseqSplit),
            &backend,
            false,
            true,
        );
        // The first packet (STUN/IP discovery, 40 bytes) is fragmented.
        let mut discovery = vec![0x00u8, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        discovery.extend_from_slice(&[0x11u8; 32]);
        let discovery = udp_packet(52000, 50002, &discovery);
        engine.inner.process(&Packet {
            data: discovery.clone(),
            addr: addr_with_direction(true),
        });
        let after_first = backend.sent_packets().len();
        assert!(after_first >= 2, "the first flow packet must be fragmented");
        // A following RTP media packet is passed through untouched.
        let media = udp_packet(52000, 50002, &[0x80, 0x60, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef]);
        engine.inner.process(&Packet {
            data: media.clone(),
            addr: addr_with_direction(true),
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), after_first + 1);
        assert_eq!(sent.last().unwrap(), &media, "media packet passes untouched");
    }

    #[test]
    fn udp_dtls_handshake_gets_fake_quic_initial_first() {
        let backend = RecordingBackend::new();
        let engine = engine_with_udp(
            Strategy::new(StrategyKind::FakeBadseqSplit),
            &backend,
            true,
            false,
        );
        // A DTLS ClientHello to the Cloudflare edge voice range (19321): the
        // engine must send UDP_FAKE_REPEATS fake QUIC Initial datagrams with
        // the same IP header and UDP ports, then the real DTLS packet.
        let mut payload = vec![0x16u8, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00];
        payload.extend_from_slice(&[0x01u8; 60]);
        let original = udp_packet(52000, 19321, &payload);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: addr_with_direction(true),
        });
        let entries = backend.sent.lock().unwrap().clone();
        assert_eq!(
            entries.len(),
            UDP_FAKE_REPEATS + 1,
            "fakes then the real handshake"
        );
        for (fake, addr) in &entries[..UDP_FAKE_REPEATS] {
            assert_ne!(fake, &original, "the fake must not be the original");
            let ip = packet::parse_ipv4(fake).expect("fake is IPv4");
            assert_eq!(ip.protocol, 17, "fake stays UDP");
            assert_eq!(ip.total_length as usize, fake.len());
            let header_len = (ip.ihl as usize) * 4;
            let udp = packet::parse_udp(fake, header_len).expect("fake has UDP header");
            assert_eq!(udp.src_port, 52000, "fake keeps the source port");
            assert_eq!(udp.dst_port, 19321, "fake keeps the destination port");
            let fake_payload = &fake[header_len + 8..];
            assert_eq!(fake_payload.len(), UDP_FAKE_SIZE);
            assert_eq!(fake_payload[0] & 0xf0, 0xc0, "fake is a QUIC long header");
            assert_eq!(fake_payload[0] & 0x30, 0x00, "fake is a QUIC Initial");
            assert_eq!(&fake_payload[1..5], &[0x00, 0x00, 0x00, 0x01], "QUIC v1");
            // Checksum flags are cleared so WinDivert injects the fake as built.
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&addr[8..16]);
            let flags = u64::from_ne_bytes(bytes);
            assert_eq!(flags & ((1u64 << 21) | (1u64 << 22) | (1u64 << 23)), 0);
        }
        assert_eq!(
            entries.last().unwrap().0,
            original,
            "the real DTLS handshake is sent last, unchanged"
        );
    }

    #[test]
    fn udp_stun_discovery_gets_fake_and_media_does_not() {
        let backend = RecordingBackend::new();
        let engine = engine_with_udp(
            Strategy::new(StrategyKind::FakeBadseqSplit),
            &backend,
            true,
            false,
        );
        // STUN IP-discovery request on 50002: gets fakes.
        let mut discovery = vec![0x00u8, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        discovery.extend_from_slice(&[0x11u8; 32]);
        let discovery = udp_packet(52000, 50002, &discovery);
        engine.inner.process(&Packet {
            data: discovery.clone(),
            addr: addr_with_direction(true),
        });
        assert_eq!(
            backend.sent_packets().len(),
            UDP_FAKE_REPEATS + 1,
            "STUN discovery gets fakes"
        );
        // Following RTP media packets must NOT get fakes: they go untouched.
        for _ in 0..3 {
            let media = udp_packet(52000, 50002, &[0x80, 0x60, 0x00, 0x01, 0xde, 0xad]);
            engine.inner.process(&Packet {
                data: media.clone(),
                addr: addr_with_direction(true),
            });
        }
        let sent = backend.sent_packets();
        assert_eq!(
            sent.len(),
            UDP_FAKE_REPEATS + 1 + 3,
            "RTP media passes without fakes"
        );
    }

    #[test]
    fn udp_game_payload_gets_no_fakes() {
        let backend = RecordingBackend::new();
        let engine = engine_with_udp(
            Strategy::new(StrategyKind::FakeBadseqSplit),
            &backend,
            true,
            false,
        );
        // A 1300-byte game datagram (not DTLS/STUN): no fake, no fragments.
        let payload = vec![0x55u8; 1300];
        let packet = udp_packet(52000, 27016, &payload);
        engine.inner.process(&Packet {
            data: packet.clone(),
            addr: addr_with_direction(true),
        });
        let sent = backend.sent_packets();
        assert_eq!(sent.len(), 1, "game payload must be sent as-is");
        assert_eq!(sent[0], packet);
    }

    #[test]
    fn udp_fakes_stop_after_cutoff() {
        let backend = RecordingBackend::new();
        let engine = engine_with_udp(
            Strategy::new(StrategyKind::FakeBadseqSplit),
            &backend,
            true,
            false,
        );
        // Every handshake packet of the first UDP_FAKE_CUTOFF packets gets the
        // fakes (like zapret's --dpi-desync-cutoff=n4), then the flow is
        // considered classified and packets go through without fakes.
        let mut payload = vec![0x16u8, 0xfe, 0xfd, 0x00];
        payload.extend_from_slice(&[0x01u8; 60]);
        let total = UDP_FAKE_CUTOFF as usize + 1;
        for _ in 0..total {
            let packet = udp_packet(52000, 19321, &payload);
            engine.inner.process(&Packet {
                data: packet,
                addr: addr_with_direction(true),
            });
        }
        let sent = backend.sent_packets();
        assert_eq!(
            sent.len(),
            UDP_FAKE_CUTOFF as usize * (UDP_FAKE_REPEATS + 1) + 1,
            "fakes only for the first UDP_FAKE_CUTOFF packets"
        );
        assert_eq!(
            sent.last().unwrap().len(),
            28 + payload.len(),
            "the last packet is the real handshake without fakes"
        );
    }

    #[test]
    fn voice_payload_classification() {
        assert!(is_voice_payload(&[0x16, 0xfe, 0xfd, 0x00]), "DTLS");
        assert!(is_voice_payload(&[0x00, 0x01, 0x00, 0x00]), "STUN");
        assert!(
            is_voice_payload(&[0x80, 0x60, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]),
            "RTP"
        );
        assert!(!is_voice_payload(&[0x55; 16]), "plain game data");
        assert!(!is_voice_payload(&[0x16]), "too short");
    }

    #[test]
    fn voice_on_unlisted_port_is_recognised_by_payload() {
        let backend = RecordingBackend::new();
        let engine = engine_with_udp(
            Strategy::new(StrategyKind::FakeBadseqSplit),
            &backend,
            false,
            false,
        );
        // Port 52000 is outside the configured 50000-50099 range, but a STUN
        // packet still marks the flow as voice, so it is never treated as a
        // game flow.
        let mut discovery = vec![0x00u8, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        discovery.extend_from_slice(&[0x11u8; 32]);
        let packet = udp_packet(52000, 52000, &discovery);
        engine.inner.process(&Packet {
            data: packet,
            addr: addr_with_direction(true),
        });
        let flows = engine.inner.udp_flows.lock().unwrap();
        let flow = flows.get("142.251.157.4:52000").expect("flow tracked");
        assert!(flow.voice, "STUN payload marks the flow as voice");
    }

    #[test]
    fn udp_fake_works_when_stalled_detection_is_off() {
        let backend = RecordingBackend::new();
        let mut dpi = config();
        dpi.udp_fake = true;
        dpi.udp_ipfrag = false;
        dpi.auto_block_stalled_udp = false;
        let engine = Engine::new(
            EngineConfig::from(&dpi, Strategy::new(StrategyKind::FakeBadseqSplit)),
            Arc::clone(&backend) as Arc<dyn Backend>,
            Arc::new(Mutex::new(Stats::default())),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Logger::new(16),
            probe::new_probe_ports(),
        );
        let mut payload = vec![0x16u8, 0xfe, 0xfd, 0x00];
        payload.extend_from_slice(&[0x01u8; 60]);
        let original = udp_packet(52000, 19321, &payload);
        engine.inner.process(&Packet {
            data: original.clone(),
            addr: addr_with_direction(true),
        });
        let sent = backend.sent_packets();
        assert_eq!(
            sent.len(),
            UDP_FAKE_REPEATS + 1,
            "the voice fake must work independently of stalled detection"
        );
        assert_eq!(sent.last().unwrap(), &original);
    }
}