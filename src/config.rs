//! TOML configuration with defaults, validation and discovery.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_ENDPOINTS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
    "https://dns.quad9.net/dns-query",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub policy: PolicyConfig,
    pub resolver: ResolverConfig,
    pub system_dns: SystemDnsConfig,
    pub dnssec: DnssecConfig,
    pub dpi: DpiConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Address the local proxy listens on, for example `127.0.0.1:5353`.
    pub bind: String,
    pub udp_enabled: bool,
    pub tcp_enabled: bool,
    pub request_timeout_ms: u64,
    pub max_parallel: usize,
    /// Upper bound applied to every upstream TTL.
    pub cache_ttl_seconds: u64,
    /// Lifetime used for NXDOMAIN and other negative answers.
    pub negative_ttl_seconds: u64,
    pub max_cache_entries: usize,
    /// Write every resolved name to the event log.
    pub log_queries: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    /// Never fall back to plaintext DNS. When false, plaintext entries in the
    /// resolver list are accepted as a last resort.
    pub strict: bool,
    pub max_backoff_seconds: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ResolverConfig {
    /// DoH, DoT or (with `strict = false`) plaintext resolvers.
    pub endpoints: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemDnsConfig {
    /// Restore the previous system DNS settings when the proxy stops.
    pub restore_on_exit: bool,
    /// How often the watchdog verifies the proxy is still alive.
    pub watchdog_interval_seconds: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DnssecConfig {
    /// DNSSEC validation mode: `off`, `validate` or `upgrade`.
    ///
    /// `off` serves answers as received. `validate` rejects any answer that is
    /// not provably authentic (Bogus -> SERVFAIL). `upgrade` validates signed
    /// answers but passes unsigned ones through unchanged.
    pub mode: String,
}

impl Default for DnssecConfig {
    fn default() -> Self {
        Self {
            mode: "off".to_string(),
        }
    }
}

/// Local DPI circumvention settings.
///
/// The engine desynchronises the TLS ClientHello from DPI middleboxes by
/// splitting or disguising packets. It is local-only: it cannot bypass
/// IP-based blocking and requires administrator privileges on Windows.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DpiConfig {
    /// Start the engine automatically when the proxy starts.
    pub enabled: bool,
    /// `smart` and `auto` pick a strategy per SNI host automatically: hosts
    /// reachable directly are left untouched, blocked ones get the first
    /// working technique (fake with a Google ClientHello, split2/disorder2
    /// and their combinations). `manual` uses the configured strategy as-is.
    pub mode: String,
    /// Strategy for manual mode: `auto`, `disorder`, `disorder2`, `split`,
    /// `split2`, `tlsrec`, `fake`, `fake-badsum`, `fake-badseq`, `fake-md5sig`,
    /// `fake-split`, `fake-disorder`, `none`, optionally with a parameter
    /// (`split:64`, `fake:2`, `tlsrec:2`).
    pub strategy: String,
    /// Custom candidate order for automatic strategy selection (Flowseal/zapret
    /// style profiles): concrete strategies tried first, in this order, before
    /// the built-in per-service profile (`fake-badseq-split:2`, `tlsrec:2`, ...).
    /// Empty means the built-in order.
    pub strategy_candidates: Vec<String>,
    /// Destination ports to inspect. Empty means every TCP port, so browsers,
    /// games and other apps that use TLS on non-standard ports are covered.
    pub ports: Vec<u16>,
    /// Only modify ClientHello packets whose SNI matches one of these hosts.
    /// Empty means every host.
    pub hosts: Vec<String>,
    /// TTL used by the fake-packet strategy.
    pub fake_ttl: u8,
    /// Default split offset inside the TLS record.
    pub split_position: usize,
    /// Host used by the auto-probe to decide whether a strategy works and by
    /// the smart monitor to decide whether the bypass is needed.
    pub probe_host: String,
    pub probe_timeout_ms: u64,
    /// How often the smart monitor re-checks the direct path, seconds.
    pub check_interval_seconds: u64,
    /// Drop outgoing QUIC (UDP 443) so browsers fall back to TCP, where the
    /// ClientHello desynchronisation works.
    pub block_quic: bool,
    /// UDP destination ports to intercept for voice/video apps (Discord, etc.).
    /// Defaults cover the Cloudflare edge range Discord voice uses
    /// (19294-19344) and the older range (50000-50099). Voice on any other
    /// port is still recognised by its DTLS/STUN/RTP payload. Empty means no
    /// extra UDP ports beyond QUIC blocking.
    pub udp_ports: Vec<u16>,
    /// Detect a stalled UDP path (voice/game traffic sent with no reply) and
    /// report it in the log. The flow is never dropped: games and voice have no
    /// TCP fallback, and dropping UDP kills the connection instead of helping.
    /// A working UDP path is never reported.
    pub auto_block_stalled_udp: bool,
    /// UDP destination ports used by games (Steam, Xbox, Source/Source2, Unreal,
    /// Minecraft Bedrock, Blizzard, ...). Tracked with the fast stall threshold;
    /// with `auto_detect_udp` on, any other UDP port is detected too.
    pub game_ports: Vec<u16>,
    /// Capture all UDP traffic (both directions) so game and voice flows on any
    /// port are seen and a blocked path can be detected without a port list.
    /// When off, only `udp_ports`/`game_ports` and QUIC are captured.
    pub auto_detect_udp: bool,
    /// Send fake QUIC Initial packets before the voice DTLS/STUN handshake, so
    /// a stateful DPI (TSPU) classifies the voice flow as ordinary QUIC and
    /// lets the real handshake through. This is the zapret Discord fix
    /// (`--dpi-desync=fake --dpi-desync-repeats=6 --filter-l7=discord,stun`):
    /// only recognised handshake packets get fakes, media (RTP/SRTP) and game
    /// payloads go untouched. Works for Discord voice and any DTLS/STUN voice.
    pub udp_fake: bool,
    /// Fragment outgoing voice UDP handshake packets (DTLS ClientHello and the
    /// STUN IP-discovery request) into IP fragments, so a DPI that does not
    /// reassemble IP fragments never sees the handshake. The server reassembles
    /// the original UDP datagram unchanged. Used when `udp_fake` is off: on
    /// Cloudflare edge (Discord voice) IP fragments are often dropped by DDoS
    /// protection, so the fake is the primary technique.
    pub udp_ipfrag: bool,
}

impl Default for DpiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: "smart".to_string(),
            strategy: "auto".to_string(),
            strategy_candidates: Vec::new(),
            ports: Vec::new(),
            hosts: Vec::new(),
            fake_ttl: 1,
            split_position: 48,
            probe_host: "www.youtube.com".to_string(),
            probe_timeout_ms: 8000,
            check_interval_seconds: 30,
            block_quic: true,
            // Discord voice: 19294-19344 (Cloudflare edge, 104.29.x.x) and
            // 50000-50099 (older range). Intercept both.
            udp_ports: (19294..=19344).chain(50000..=50099).collect(),
            auto_block_stalled_udp: true,
            // Common game UDP ports; auto_detect_udp covers everything else.
            game_ports: default_game_ports(),
            auto_detect_udp: true,
            udp_fake: true,
            udp_ipfrag: false,
        }
    }
}

/// Default UDP ports used by popular games and game platforms. These get the
/// fast stalled-path threshold; with `auto_detect_udp` on, any other UDP port is
/// detected too, so this list is a starting point rather than a limitation.
fn default_game_ports() -> Vec<u16> {
    let mut ports = Vec::new();
    // Xbox Live.
    ports.push(3074);
    // STUN/TURN (Steam voice, many games).
    ports.push(3478);
    ports.push(3479);
    // Steam Remote Play.
    ports.push(4379);
    ports.push(4380);
    // Blizzard / Quake / legacy Source.
    ports.extend(6112..=6119);
    // Unreal Engine.
    ports.extend(7777..=7788);
    // Minecraft Bedrock.
    ports.push(19132);
    ports.push(19133);
    // Legacy Source engine.
    ports.extend(26000..=26005);
    // Steam client, Source/Source2 dedicated servers, Steam voice.
    ports.extend(27000..=27100);
    ports
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:5353".to_string(),
            udp_enabled: true,
            tcp_enabled: true,
            request_timeout_ms: 5000,
            max_parallel: 64,
            cache_ttl_seconds: 120,
            negative_ttl_seconds: 30,
            max_cache_entries: 1024,
            log_queries: false,
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            strict: true,
            max_backoff_seconds: 60,
        }
    }
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            endpoints: DEFAULT_ENDPOINTS.iter().map(|s| s.to_string()).collect(),
        }
    }
}

impl Default for SystemDnsConfig {
    fn default() -> Self {
        Self {
            restore_on_exit: true,
            watchdog_interval_seconds: 5,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            policy: PolicyConfig::default(),
            resolver: ResolverConfig::default(),
            system_dns: SystemDnsConfig::default(),
            dnssec: DnssecConfig::default(),
            dpi: DpiConfig::default(),
        }
    }
}

impl Config {
    /// Load a configuration file, creating a default one when it is missing.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            let config = Self::default();
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = config.save(path);
            return Ok(config);
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let config: Config = toml::from_str(&raw)
            .with_context(|| format!("invalid configuration in {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
        let body = toml::to_string_pretty(self)?;
        fs::write(path, body).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(())
    }

    /// Candidate locations, in the order they are probed at startup.
    pub fn discovery_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Ok(cwd) = std::env::current_dir() {
            paths.push(cwd.join("config").join("obscura.toml"));
            paths.push(cwd.join("obscura.toml"));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                paths.push(dir.join("config").join("obscura.toml"));
                paths.push(dir.join("obscura.toml"));
            }
        }
        if let Some(data) = data_dir() {
            paths.push(data.join("config.toml"));
        }
        paths
    }

    /// First existing candidate, otherwise the preferred writable location.
    pub fn resolve_path(explicit: Option<&Path>) -> PathBuf {
        if let Some(path) = explicit {
            return path.to_path_buf();
        }
        for candidate in Self::discovery_paths() {
            if candidate.exists() {
                return candidate;
            }
        }
        Self::discovery_paths()
            .into_iter()
            .next()
            .unwrap_or_else(|| PathBuf::from("obscura.toml"))
    }

    pub fn validate(&self) -> Result<()> {
        self.socket_addr()?;
        if !self.server.udp_enabled && !self.server.tcp_enabled {
            bail!("both UDP and TCP listeners are disabled");
        }
        if self.resolver.endpoints.is_empty() {
            bail!("at least one resolver endpoint is required");
        }
        for endpoint in &self.resolver.endpoints {
            if endpoint.trim().is_empty() {
                bail!("resolver endpoints cannot be empty");
            }
        }
        if self.server.request_timeout_ms < 200 || self.server.request_timeout_ms > 60_000 {
            bail!("request_timeout_ms must be between 200 and 60000");
        }
        if self.server.max_parallel == 0 || self.server.max_parallel > 4096 {
            bail!("max_parallel must be between 1 and 4096");
        }
        if self.server.max_cache_entries == 0 || self.server.max_cache_entries > 100_000 {
            bail!("max_cache_entries must be between 1 and 100000");
        }
        if self.server.cache_ttl_seconds > 86_400 {
            bail!("cache_ttl_seconds must not exceed 86400");
        }
        if self.policy.max_backoff_seconds == 0 || self.policy.max_backoff_seconds > 3600 {
            bail!("max_backoff_seconds must be between 1 and 3600");
        }
        if self.system_dns.watchdog_interval_seconds == 0 {
            bail!("watchdog_interval_seconds must be greater than zero");
        }
        crate::validation::DnssecMode::parse(&self.dnssec.mode)?;
        crate::dpi::strategy::Strategy::parse(&self.dpi.strategy)?;
        for raw in &self.dpi.strategy_candidates {
            let strategy = crate::dpi::strategy::Strategy::parse(raw)
                .with_context(|| format!("invalid dpi strategy_candidates entry '{raw}'"))?;
            if matches!(
                strategy.kind,
                crate::dpi::strategy::StrategyKind::Auto
                    | crate::dpi::strategy::StrategyKind::None
            ) {
                bail!("dpi strategy_candidates entries must be concrete strategies (got '{raw}')");
            }
        }
        if !matches!(
            self.dpi.mode.to_ascii_lowercase().as_str(),
            "auto" | "manual" | "smart"
        ) {
            bail!("dpi mode must be 'smart', 'auto' or 'manual'");
        }
        if self.dpi.check_interval_seconds < 5 || self.dpi.check_interval_seconds > 3600 {
            bail!("dpi check_interval_seconds must be between 5 and 3600");
        }
        if self.dpi.ports.iter().any(|port| *port == 0) {
            bail!("dpi ports must be between 1 and 65535");
        }
        if self.dpi.fake_ttl == 0 {
            bail!("dpi fake_ttl must be greater than zero");
        }
        if self.dpi.probe_timeout_ms < 500 || self.dpi.probe_timeout_ms > 60_000 {
            bail!("dpi probe_timeout_ms must be between 500 and 60000");
        }
        Ok(())
    }

    pub fn socket_addr(&self) -> Result<SocketAddr> {
        let addr: SocketAddr = self
            .server
            .bind
            .trim()
            .parse()
            .with_context(|| format!("invalid bind address '{}'", self.server.bind))?;
        Ok(addr)
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.server.request_timeout_ms)
    }

    pub fn cache_ttl(&self) -> Duration {
        Duration::from_secs(self.server.cache_ttl_seconds)
    }

    pub fn negative_ttl(&self) -> Duration {
        Duration::from_secs(self.server.negative_ttl_seconds.max(1))
    }

    pub fn max_backoff(&self) -> Duration {
        Duration::from_secs(self.policy.max_backoff_seconds)
    }

    /// True when the listener is reachable only from this machine.
    pub fn is_loopback(&self) -> Result<bool> {
        Ok(self.socket_addr()?.ip().is_loopback())
    }
}

fn data_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|value| Path::new(&value).join("ObscuraLocal"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(|value| Path::new(&value).join(".config").join("obscura-local"))
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config = Config::default();
        config.validate().expect("defaults validate");
        assert!(config.policy.strict);
        assert!(config.is_loopback().expect("loopback"));
        assert_eq!(config.request_timeout(), Duration::from_millis(5000));
    }

    #[test]
    fn roundtrips_through_toml() {
        let mut config = Config::default();
        config.server.bind = "127.0.0.1:53".to_string();
        config.resolver.endpoints.push("dot://dns.google:853".to_string());
        let text = toml::to_string_pretty(&config).expect("serialize");
        let parsed: Config = toml::from_str(&text).expect("deserialize");
        assert_eq!(parsed.server.bind, "127.0.0.1:53");
        assert_eq!(parsed.resolver.endpoints.len(), 4);
    }

    #[test]
    fn old_configs_load_with_new_fields() {
        let legacy = r#"
[server]
bind = "127.0.0.1:5353"
request_timeout_ms = 3000
max_parallel = 8
cache_ttl_seconds = 30
max_cache_entries = 64

[policy]
strict = true

[resolver]
endpoints = ["https://dns.google/dns-query"]
"#;
        let config: Config = toml::from_str(legacy).expect("legacy config parses");
        assert!(config.server.udp_enabled);
        assert_eq!(config.server.negative_ttl_seconds, 30);
        assert!(config.system_dns.restore_on_exit);
    }

    #[test]
    fn rejects_invalid_values() {
        let mut config = Config::default();
        config.server.bind = "not-an-address".to_string();
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.resolver.endpoints.clear();
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.server.udp_enabled = false;
        config.server.tcp_enabled = false;
        assert!(config.validate().is_err());
    }

    #[test]
    fn validates_dpi_strategy_candidates() {
        let mut config = Config::default();
        config.dpi.strategy_candidates = vec!["fake-badseq-split:1".to_string(), "tlsrec:2".to_string()];
        config.validate().expect("concrete candidates validate");

        config.dpi.strategy_candidates = vec!["auto".to_string()];
        assert!(config.validate().is_err(), "auto is not a concrete candidate");

        config.dpi.strategy_candidates = vec!["bogus".to_string()];
        assert!(config.validate().is_err(), "unknown candidate must be rejected");
    }

    #[test]
    fn discovery_prefers_existing_file() {
        let dir = std::env::temp_dir().join("obscura-discovery-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("obscura.toml");
        Config::default().save(&path).expect("save config");
        assert_eq!(Config::resolve_path(Some(&path)), path);
        let _ = fs::remove_dir_all(&dir);
    }
}