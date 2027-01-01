//! Local DNS service: UDP and TCP listeners in front of the resolver pool.

use crate::cache::Cache;
use crate::config::Config;
use crate::dns;
use crate::logging::Logger;
use crate::resolver::ResolverPool;
use crate::validation;
use anyhow::Result;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex, Semaphore};

const MAX_DATAGRAM: usize = 4096;

/// Outcome of the startup phase: the bound address or the reason binding failed.
pub type StartResult = std::result::Result<SocketAddr, String>;

/// Counters exposed to the control panel and the CLI.
#[derive(Debug, Default)]
pub struct Metrics {
    pub queries: AtomicU64,
    pub udp: AtomicU64,
    pub tcp: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub refused: AtomicU64,
    pub invalid: AtomicU64,
    pub active: AtomicU64,
    pub cache_entries: AtomicU64,
    pub cache_evictions: AtomicU64,
    pub dnssec_secure: AtomicU64,
    pub dnssec_bogus: AtomicU64,
    pub dnssec_insecure: AtomicU64,
    started_unix: AtomicU64,
}

impl Metrics {
    pub fn mark_started(&self) {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.started_unix.store(seconds, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let started = self.started_unix.load(Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        MetricsSnapshot {
            queries: self.queries.load(Ordering::Relaxed),
            udp: self.udp.load(Ordering::Relaxed),
            tcp: self.tcp.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            invalid: self.invalid.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            cache_entries: self.cache_entries.load(Ordering::Relaxed),
            cache_evictions: self.cache_evictions.load(Ordering::Relaxed),
            dnssec_secure: self.dnssec_secure.load(Ordering::Relaxed),
            dnssec_bogus: self.dnssec_bogus.load(Ordering::Relaxed),
            dnssec_insecure: self.dnssec_insecure.load(Ordering::Relaxed),
            uptime_seconds: (started > 0).then(|| now.saturating_sub(started)),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MetricsSnapshot {
    pub queries: u64,
    pub udp: u64,
    pub tcp: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub upstream_errors: u64,
    pub refused: u64,
    pub invalid: u64,
    pub active: u64,
    pub cache_entries: u64,
    pub cache_evictions: u64,
    // DNSSEC outcome counters, surfaced for the GUI/dashboard.
    #[allow(dead_code)]
    pub dnssec_secure: u64,
    #[allow(dead_code)]
    pub dnssec_bogus: u64,
    #[allow(dead_code)]
    pub dnssec_insecure: u64,
    pub uptime_seconds: Option<u64>,
}

impl MetricsSnapshot {
    pub fn hit_ratio(&self) -> f64 {
        let total = self.cache_hits + self.cache_misses;
        if total == 0 {
            0.0
        } else {
            self.cache_hits as f64 * 100.0 / total as f64
        }
    }
}

/// Shared state handed to every connection task.
#[derive(Clone)]
struct Service {
    resolver: Arc<ResolverPool>,
    cache: Arc<Mutex<Cache>>,
    metrics: Arc<Metrics>,
    log: Logger,
    permits: Arc<Semaphore>,
    log_queries: bool,
    validator: Arc<validation::Validator>,
}

impl Service {
    /// Resolve one query, serving it from the cache when possible.
    async fn handle(&self, query: Vec<u8>) -> Vec<u8> {
        self.metrics.queries.fetch_add(1, Ordering::Relaxed);

        let message = match dns::parse(&query) {
            Ok(message) => message,
            Err(error) => {
                self.metrics.invalid.fetch_add(1, Ordering::Relaxed);
                self.log
                    .warn(format!("malformed query rejected: {error}"));
                return dns::refused(&query);
            }
        };
        if message.header.opcode() != 0 || message.questions.len() != 1 {
            self.metrics.refused.fetch_add(1, Ordering::Relaxed);
            return dns::refused(&query);
        }

        let key = dns::cache_key(&query);
        {
            let mut cache = self.cache.lock().await;
            if let Some(hit) = cache.get(&key, Instant::now()) {
                self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .cache_entries
                    .store(cache.len() as u64, Ordering::Relaxed);
                if self.log_queries {
                    if let Some(question) = message.question() {
                        self.log.info(format!(
                            "{} {} -> cache hit",
                            question.name,
                            dns::type_name(question.qtype)
                        ));
                    }
                }
                let mut answer = hit;
                dns::patch_id(&mut answer, &query);
                return answer;
            }
        }
        self.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);

        match self.resolver.resolve(&query).await {
            Ok(answer) => {
                // DNSSEC: reject answers that fail validation when the policy
                // requires authenticity. Validation errors are logged but do
                // not block the answer.
                let dnssec_label = match self.validator.validate(&query, &answer).await {
                    Ok((validation::ValidationStatus::Secure, _)) => {
                        self.metrics.dnssec_secure.fetch_add(1, Ordering::Relaxed);
                        "secure"
                    }
                    Ok((validation::ValidationStatus::Insecure, _)) => {
                        self.metrics.dnssec_insecure.fetch_add(1, Ordering::Relaxed);
                        "insecure"
                    }
                    Ok((validation::ValidationStatus::Bogus, reason)) => {
                        self.metrics.dnssec_bogus.fetch_add(1, Ordering::Relaxed);
                        if self.validator.mode() == validation::DnssecMode::Validate {
                            self.log
                                .warn(format!("DNSSEC validation failed, returning SERVFAIL: {reason}"));
                            return dns::servfail(&query);
                        }
                        self.log
                            .warn(format!("DNSSEC validation failed (upgrade mode): {reason}"));
                        "bogus"
                    }
                    Ok((validation::ValidationStatus::Skipped, _)) => "skipped",
                    Err(error) => {
                        self.log
                            .warn(format!("DNSSEC validation error: {error}"));
                        "error"
                    }
                };
                let parsed = dns::parse(&answer).ok();
                let rcode = parsed.as_ref().map(|m| m.header.rcode()).unwrap_or(0);
                let negative = matches!(rcode, 3 | 5);
                if let Some(seconds) = parsed.as_ref().and_then(|m| m.cache_ttl()) {
                    let mut cache = self.cache.lock().await;
                    cache.insert(key, answer.clone(), Some(seconds), negative);
                    self.metrics
                        .cache_entries
                        .store(cache.len() as u64, Ordering::Relaxed);
                }
                if let Some(parsed) = parsed.as_ref() {
                    if parsed.header.tc() {
                        self.log.warn(
                            "upstream answer is truncated (TC=1); the client should retry over TCP",
                        );
                    }
                }
                if self.log_queries {
                    if let Some(question) = parsed.as_ref().and_then(|m| m.question()) {
                        self.log.info(format!(
                            "{} {} -> rcode {} ({} records, dnssec {})",
                            question.name,
                            dns::type_name(question.qtype),
                            rcode,
                            parsed.as_ref().map(|m| m.answers.len()).unwrap_or(0),
                            dnssec_label
                        ));
                    }
                }
                answer
            }
            Err(error) => {
                self.metrics
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                self.log.warn(format!("upstream failure: {error}"));
                // Every upstream failed. If a recently-expired answer is still
                // cached, serve it so the client keeps working while offline.
                let stale = {
                    let mut cache = self.cache.lock().await;
                    cache.get_stale(&key, Instant::now())
                };
                match stale {
                    Some(mut answer) => {
                        self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                        dns::patch_id(&mut answer, &query);
                        self.log
                            .warn("serving stale cached answer because upstreams are unreachable");
                        answer
                    }
                    None => dns::servfail(&query),
                }
            }
        }
    }
}

/// Run the DNS service until `stop` is triggered.
///
/// The startup outcome is published on `ready`: the bound address on success,
/// or the binding error so the caller can report it immediately.
pub async fn run(
    config: &Config,
    log: Logger,
    mut stop: watch::Receiver<bool>,
    ready: watch::Sender<StartResult>,
    metrics: Arc<Metrics>,
) -> Result<()> {
    let addr = config.socket_addr()?;
    // The DNS port is usually taken by the OS resolver (mDNS) or a browser;
    // fall back to the next free port so the DPI bypass keeps working.
    let (addr, udp, tcp) = bind_listeners(config, addr, &log).await?;
    let resolver = Arc::new(ResolverPool::new(
        config.resolver.endpoints.clone(),
        config.request_timeout(),
        config.max_backoff(),
        !config.policy.strict,
    )?);
    let mut cache = Cache::new(
        config.server.max_cache_entries,
        config.cache_ttl(),
        config.negative_ttl(),
    );
    // Keep expired answers available for a while so the proxy can keep serving
    // from cache when every upstream is unreachable (for example, offline).
    cache.set_stale_grace(Duration::from_secs(300));
    let cache = Arc::new(Mutex::new(cache));
    metrics.mark_started();
    let dnssec_mode = validation::DnssecMode::parse(&config.dnssec.mode)?;
    let validator = Arc::new(validation::Validator::new(
        resolver.clone(),
        dnssec_mode,
        validation::root_anchors(),
    ));
    let service = Service {
        resolver,
        cache,
        metrics: metrics.clone(),
        log: log.clone(),
        permits: Arc::new(Semaphore::new(config.server.max_parallel.max(1))),
        log_queries: config.server.log_queries,
        validator,
    };

    let bound = udp
        .as_ref()
        .map(|socket| socket.local_addr())
        .or_else(|| tcp.as_ref().map(|listener| listener.local_addr()))
        .transpose()?
        .unwrap_or(addr);
    let _ = ready.send(Ok(bound));
    log.info(format!(
        "DNS service listening on {bound} (udp={}, tcp={}, strict={})",
        udp.is_some(),
        tcp.is_some(),
        config.policy.strict
    ));

    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut prune = tokio::time::interval(Duration::from_secs(30));
    prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    log.info("DNS service stopping");
                    break;
                }
            }
            _ = prune.tick() => {
                let mut cache = service.cache.lock().await;
                cache.prune(Instant::now());
                service.metrics.cache_entries.store(cache.len() as u64, Ordering::Relaxed);
                service
                    .metrics
                    .cache_evictions
                    .store(cache.stats().evictions, Ordering::Relaxed);
            }
            received = recv_datagram(udp.as_ref(), &mut buffer) => {
                if let Some((socket, len, peer)) = received {
                    let query = buffer[..len].to_vec();
                    let service = service.clone();
                    let permit = match Arc::clone(&service.permits).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            service.metrics.refused.fetch_add(1, Ordering::Relaxed);
                            let response = dns::refused(&query);
                            let _ = socket.send_to(&response, peer).await;
                            continue;
                        }
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        service.metrics.active.fetch_add(1, Ordering::Relaxed);
                        service.metrics.udp.fetch_add(1, Ordering::Relaxed);
                        let answer = service.handle(query).await;
                        service.metrics.active.fetch_sub(1, Ordering::Relaxed);
                        if let Err(error) = socket.send_to(&answer, peer).await {
                            service.log.warn(format!("cannot reply to {peer}: {error}"));
                        }
                    });
                }
            }
            accepted = accept_connection(tcp.as_ref()) => {
                if let Some((stream, peer)) = accepted {
                    let service = service.clone();
                    let permit = match Arc::clone(&service.permits).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            service.metrics.refused.fetch_add(1, Ordering::Relaxed);
                            drop(stream);
                            continue;
                        }
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        service.metrics.active.fetch_add(1, Ordering::Relaxed);
                        service.metrics.tcp.fetch_add(1, Ordering::Relaxed);
                        if let Err(error) = serve_connection(stream, &service).await {
                            service.log.warn(format!("TCP session with {peer} failed: {error}"));
                        }
                        service.metrics.active.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }
    }
    Ok(())
}

/// Bind the UDP and TCP listeners for the configured address. When the DNS
/// port is taken (mDNS, a browser, Hyper-V exclusion) the next free port is
/// tried, so the DPI bypass keeps working even when the DNS service cannot
/// bind the configured port. The bound address is returned so the caller can
/// log it and the UI can point the system resolver at it.
async fn bind_listeners(
    config: &Config,
    addr: SocketAddr,
    log: &Logger,
) -> Result<(SocketAddr, Option<Arc<UdpSocket>>, Option<Arc<TcpListener>>)> {
    let mut candidate = addr;
    // Try the configured port first, then the next few ports. The DNS port is
    // often held by the OS resolver (mDNS) or a browser; falling back keeps
    // the proxy (and the DPI bypass) alive instead of failing hard.
    let mut last_error: Option<std::io::Error> = None;
    for _ in 0..8 {
        if config.server.udp_enabled {
            match UdpSocket::bind(candidate).await {
                Ok(socket) => {
                    if candidate != addr {
                        log.info(format!(
                            "DNS port {} занят, слушаю на {}: udp",
                            addr.port(),
                            candidate.port()
                        ));
                    }
                    return Ok((candidate, Some(Arc::new(socket)), None));
                }
                Err(error) => last_error = Some(error),
            }
        }
        if config.server.tcp_enabled {
            match TcpListener::bind(candidate).await {
                Ok(listener) => {
                    if candidate != addr {
                        log.info(format!(
                            "DNS port {} занят, слушаю на {}: tcp",
                            addr.port(),
                            candidate.port()
                        ));
                    }
                    return Ok((candidate, None, Some(Arc::new(listener))));
                }
                Err(error) => last_error = Some(error),
            }
        }
        let next_port = match candidate.port().checked_add(1) {
            Some(port) => port,
            None => break,
        };
        candidate.set_port(next_port);
    }
    // Nothing bound: report the original error for the configured address.
    Err(anyhow::anyhow!(
        "cannot bind UDP/TCP on {}: {}",
        addr,
        explain_bind_error(addr, &last_error.unwrap_or_else(|| std::io::Error::other("unknown error")))
    ))
}

/// Turn a raw bind error into something the user can act on.
///
/// On Windows a bind to a port already in use can surface as WSAEACCES (10013)
/// instead of WSAEADDRINUSE, and ports reserved by Hyper-V/WinNAT are refused
/// for non-elevated processes. Both cases are reported explicitly.
fn explain_bind_error(addr: SocketAddr, error: &std::io::Error) -> String {
    let detail = error.to_string();
    let code = error.raw_os_error();
    let port = addr.port();

    #[cfg(windows)]
    {
        // 10013 = WSAEACCES, 10048 = WSAEADDRINUSE, 10049 = WSAEADDRNOTAVAIL.
        match code {
            Some(10013) => {
                return format!(
                    "{detail}. Порт {port} недоступен: он занят другим процессом, \
                     зарезервирован Hyper-V/WinNAT или требует прав администратора. \
                     Проверьте: netstat -ano | findstr :{port} и \
                     netsh interface ipv4 show excludedportrange protocol=udp. \
                     Укажите другой порт в конфиге или запустите от администратора."
                );
            }
            Some(10048) => {
                return format!(
                    "{detail}. Порт {port} уже занят другим процессом. \
                     Найдите его: netstat -ano | findstr :{port}, \
                     либо укажите другой порт."
                );
            }
            Some(10049) => {
                return format!(
                    "{detail}. Адрес {addr} не принадлежит этой машине. \
                     Проверьте значение server.bind в конфиге."
                );
            }
            _ => {}
        }
    }

    #[cfg(not(windows))]
    {
        // Privileged ports below 1024 need root on Unix.
        if addr.port() < 1024 {
            return format!(
                "{detail}. Порт {port} является привилегированным: \
                 запустите сервис от root или назначьте процессу возможность \
                 bound-on-low-port (например, setcap 'cap_net_bind_service=+ep')."
            );
        }
    }

    detail
}

async fn recv_datagram(
    socket: Option<&Arc<UdpSocket>>,
    buffer: &mut [u8],
) -> Option<(Arc<UdpSocket>, usize, SocketAddr)> {
    let socket = socket?;
    match socket.recv_from(buffer).await {
        Ok((len, peer)) => Some((socket.clone(), len, peer)),
        Err(_) => None,
    }
}

async fn accept_connection(listener: Option<&Arc<TcpListener>>) -> Option<(TcpStream, SocketAddr)> {
    let listener = listener?;
    match listener.accept().await {
        Ok((stream, peer)) => Some((stream, peer)),
        Err(_) => None,
    }
}

async fn serve_connection(mut stream: TcpStream, service: &Service) -> Result<()> {
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await?;
    let size = u16::from_be_bytes(length) as usize;
    if size < 12 || size > MAX_DATAGRAM {
        return Ok(());
    }
    let mut query = vec![0u8; size];
    stream.read_exact(&mut query).await?;
    let answer = service.handle(query).await;
    if answer.len() <= u16::MAX as usize {
        stream
            .write_all(&(answer.len() as u16).to_be_bytes())
            .await?;
        stream.write_all(&answer).await?;
        stream.flush().await.ok();
    }
    Ok(())
}

/// Completion flag shared by the DNS service task and its controller.
type DoneFlag = Arc<(StdMutex<bool>, Condvar)>;

/// Control surface used by the GUI and the CLI.
#[derive(Clone)]
pub struct Running {
    pub metrics: Arc<Metrics>,
    status_rx: watch::Receiver<StartResult>,
    stop_tx: watch::Sender<bool>,
    done: DoneFlag,
}

impl Running {
    /// Start the service on an existing tokio runtime.
    pub fn spawn(runtime: &tokio::runtime::Runtime, config: &Config, log: Logger) -> Result<Self> {
        let (stop_tx, stop_rx) = watch::channel(false);
        let (status_tx, status_rx) = watch::channel::<StartResult>(Err("starting".to_string()));
        let metrics = Arc::new(Metrics::default());
        let shared = metrics.clone();
        let config = config.clone();
        let log = log.clone();
        let done: DoneFlag = Arc::new((StdMutex::new(false), Condvar::new()));
        let done_task = Arc::clone(&done);
        runtime.spawn(async move {
            if let Err(error) = run(&config, log.clone(), stop_rx, status_tx, shared).await {
                log.error(format!("DNS service stopped: {error}"));
            }
            if let Ok(mut finished) = done_task.0.lock() {
                *finished = true;
            }
            done_task.1.notify_all();
        });
        Ok(Self {
            metrics,
            status_rx,
            stop_tx,
            done,
        })
    }

    /// Latest startup outcome: the bound address, or the binding error.
    pub fn status(&self) -> StartResult {
        self.status_rx.borrow().clone()
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Stop the service and wait until its task has finished, or the timeout
    /// expires. Returns `true` when the task reported completion.
    pub fn stop_and_wait(&self, timeout: Duration) -> bool {
        self.stop();
        let (lock, ready) = &*self.done;
        let Ok(finished) = lock.lock() else {
            return false;
        };
        let Ok((finished, _)) = ready.wait_timeout_while(finished, timeout, |done| !*done)
        else {
            return false;
        };
        *finished
    }

    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_stop_and_wait_confirms_task_completion() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let mut config = Config::default();
        config.server.bind = "127.0.0.1:0".to_string();
        config.server.tcp_enabled = false;
        let running = Running::spawn(&runtime, &config, Logger::new(8)).expect("spawn");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && running.status().is_err() {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            running.status().is_ok(),
            "service must bind: {:?}",
            running.status()
        );
        assert!(
            running.stop_and_wait(Duration::from_secs(2)),
            "stop_and_wait must observe the task finishing"
        );
    }
}