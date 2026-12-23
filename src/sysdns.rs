//! System DNS integration: snapshot, apply, restore and a crash-safe watchdog.
//!
//! The module shells out to the platform's own configuration tools
//! (`Set-DnsClientServerAddress` on Windows, `nmcli` on Linux) and stores the
//! previous settings on disk so they can be restored after a crash.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::dns;
use crate::logging::Logger;

const SNAPSHOT_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterfaceDns {
    pub name: String,
    pub family: u8,
    pub addresses: Vec<String>,
    /// Original NetworkManager setting; absent on Windows and old snapshots.
    #[serde(default)]
    pub ignore_auto_dns: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u32,
    pub taken_at: u64,
    pub applied_address: String,
    /// Full `ip:port` the proxy was bound to. Used to detect whether the
    /// snapshot belongs to a still-running instance. Empty in old snapshots.
    #[serde(default)]
    pub applied_bind: String,
    pub interfaces: Vec<InterfaceDns>,
}

#[derive(Clone, Debug)]
pub struct ApplyResult {
    pub changed: Vec<String>,
    pub skipped: Vec<String>,
}

/// Whether the current system DNS settings route lookups through the local
/// proxy, bypass it, or mix both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeakState {
    /// Every configured DNS server is the local proxy.
    Protected,
    /// Some servers point at the proxy and some bypass it.
    Mixed,
    /// No configured DNS server points at the proxy.
    Leaking,
    /// System DNS settings could not be read.
    Unknown,
}

impl LeakState {
    pub fn label(self) -> &'static str {
        match self {
            LeakState::Protected => "PROTECTED",
            LeakState::Mixed => "MIXED",
            LeakState::Leaking => "LEAKING",
            LeakState::Unknown => "UNKNOWN",
        }
    }
}

/// Result of comparing the system DNS servers against the local proxy address.
#[derive(Clone, Debug)]
pub struct LeakReport {
    pub state: LeakState,
    /// Configured servers that point at the local proxy.
    pub local: Vec<String>,
    /// Configured servers that bypass the proxy (plaintext or third-party DoH).
    pub external: Vec<String>,
    /// Interfaces whose DNS could not be read or that have no DNS set.
    pub detail: String,
}

/// Reads, applies and restores system DNS settings.
pub struct SystemDns {
    state_file: PathBuf,
    log: Logger,
}

impl SystemDns {
    pub fn new(state_file: PathBuf, log: Logger) -> Self {
        Self { state_file, log }
    }

    pub fn state_path(&self) -> &Path {
        &self.state_file
    }

    pub fn is_supported(&self) -> bool {
        cfg!(any(windows, target_os = "linux"))
    }

    /// True when the process can modify system settings.
    pub fn has_privileges(&self) -> bool {
        #[cfg(windows)]
        {
            Command::new("net")
                .arg("session")
                .output()
                .map(|output| output.status.success())
                .unwrap_or(false)
        }
        #[cfg(unix)]
        {
            unsafe { libc_geteuid() == 0 }
        }
        #[cfg(not(any(windows, unix)))]
        {
            false
        }
    }

    /// Current DNS servers of every interface that has any configured.
    pub fn read_current(&self) -> Result<Vec<InterfaceDns>> {
        #[cfg(windows)]
        {
            self.read_current_windows()
        }
        #[cfg(target_os = "linux")]
        {
            self.read_current_linux()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            bail!("system DNS management is not supported on this platform")
        }
    }

    /// Compare the currently configured system DNS servers with the local proxy
    /// address to detect DNS leaks (lookups that bypass the proxy).
    ///
    /// `proxy` is the IP the local DNS server listens on (for example
    /// `127.0.0.1`). A server equal to `proxy` counts as protected; any other
    /// server (public DNS, ISP resolver) counts as a leak.
    pub fn leak_report(&self, proxy: IpAddr) -> LeakReport {
        let interfaces = match self.read_current() {
            Ok(interfaces) => interfaces,
            Err(error) => {
                return LeakReport {
                    state: LeakState::Unknown,
                    local: Vec::new(),
                    external: Vec::new(),
                    detail: format!("cannot read system DNS: {error}"),
                }
            }
        };
        classify_leak(&interfaces, proxy)
    }

    #[cfg(windows)]
    fn read_current_windows(&self) -> Result<Vec<InterfaceDns>> {
        // PowerShell exposes AddressFamily as 2 (IPv4) and 23 (IPv6), not
        // the IP version numbers used by this module. Normalize at the edge.
        let script = "Get-DnsClientServerAddress | ForEach-Object { \
            $a = ($_.ServerAddresses | Where-Object { $_ }) -join ','; \
            if ($a) { $f = if ($_.AddressFamily -eq 2) { 4 } elseif ($_.AddressFamily -eq 23) { 6 } else { 0 }; \
                if ($f -ne 0) { \"$($_.InterfaceAlias)|$f|$a\" } } }";
        let output = run_powershell(script)?;
        let mut interfaces = Vec::new();
        for line in output.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split('|');
            let name = parts.next().unwrap_or_default().to_string();
            let family = parts
                .next()
                .and_then(|value| value.trim().parse::<u8>().ok())
                .unwrap_or(0);
            let addresses = parts
                .next()
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if name.is_empty() || addresses.is_empty() {
                continue;
            }
            interfaces.push(InterfaceDns {
                name,
                family,
                addresses,
                ignore_auto_dns: None,
            });
        }
        Ok(interfaces)
    }

    #[cfg(target_os = "linux")]
    fn read_current_linux(&self) -> Result<Vec<InterfaceDns>> {
        let connections = run_command("nmcli", &["-t", "-f", "NAME,TYPE", "con", "show", "--active"])?;
        let mut interfaces = Vec::new();
        for line in connections.lines() {
            let mut parts = line.split(':');
            let name = parts.next().unwrap_or_default().trim().to_string();
            let kind = parts.next().unwrap_or_default().trim().to_string();
            if name.is_empty() || kind != "802-11-wireless" && kind != "802-3-ethernet" && kind != "vpn" {
                continue;
            }
            let details = run_command(
                "nmcli",
                &["-t", "-f", "ipv4.dns,ipv4.method,ipv4.ignore-auto-dns,ipv6.dns,ipv6.method,ipv6.ignore-auto-dns", "con", "show", &name],
            )?;
            let mut ipv4 = Vec::new();
            let mut ipv6 = Vec::new();
            let mut ipv4_ignore_auto_dns = None;
            let mut ipv6_ignore_auto_dns = None;
            for entry in details.lines() {
                let (key, raw_value) = entry.split_once(':').unwrap_or((entry, ""));
                let value = raw_value.trim().to_string();
                if value.is_empty() {
                    continue;
                }
                match key {
                    "ipv4.dns" => ipv4.extend(value.split(',').map(str::to_string)),
                    "ipv6.dns" => ipv6.extend(value.split(',').map(str::to_string)),
                    "ipv4.ignore-auto-dns" => ipv4_ignore_auto_dns = parse_nm_bool(&value),
                    "ipv6.ignore-auto-dns" => ipv6_ignore_auto_dns = parse_nm_bool(&value),
                    _ => {}
                }
            }
            if !ipv4.is_empty() {
                interfaces.push(InterfaceDns {
                    name: name.clone(),
                    family: 4,
                    addresses: ipv4,
                    ignore_auto_dns: ipv4_ignore_auto_dns,
                });
            }
            if !ipv6.is_empty() {
                interfaces.push(InterfaceDns {
                    name,
                    family: 6,
                    addresses: ipv6,
                    ignore_auto_dns: ipv6_ignore_auto_dns,
                });
            }
        }
        Ok(interfaces)
    }

    /// Flush the operating system's DNS resolver cache so stale entries do not
    /// keep answering after the DNS servers were switched. Best-effort: a
    /// failure here must not abort an otherwise successful apply/restore.
    pub fn flush_dns_cache(&self) -> Result<()> {
        #[cfg(windows)]
        {
            run_command("ipconfig", &["/flushdns"])?;
        }
        #[cfg(target_os = "linux")]
        {
            // Prefer systemd-resolved; fall back to the legacy resolver tool.
            if run_command_quiet("resolvectl", &["flush-caches"]).is_err() {
                let _ = run_command_quiet("systemd-resolve", &["--flush-caches"]);
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            // No cache flush available; the OS cache expires on its own.
        }
        Ok(())
    }

    /// Save the current settings and point the system at the local proxy.
    pub fn apply(&self, bind: SocketAddr) -> Result<ApplyResult> {
        if !self.has_privileges() {
            bail!("administrator privileges are required to change system DNS");
        }
        // A pre-existing snapshot means a previous run did not finish its
        // cleanup. If the proxy it points to is still alive, refuse to touch
        // it. If that proxy is gone, the snapshot is stale (crashed run) and we
        // restore it first so the system is not left pointing at a dead server.
        if self.has_snapshot() {
            if self.snapshot_is_stale()? {
                self.log
                    .warn("found a stale DNS snapshot from a previous run; restoring it first");
                self.restore()?;
            } else {
                bail!("a DNS recovery snapshot already exists and its proxy is still running; stop it or run 'obscura-local dns recover' first");
            }
        }
        let interfaces = self.read_current()?;
        if interfaces.is_empty() {
            bail!("no interface with configured DNS servers was found");
        }
        let snapshot = Snapshot {
            version: SNAPSHOT_VERSION,
            taken_at: now_secs(),
            applied_address: bind.ip().to_string(),
            applied_bind: bind.to_string(),
            interfaces: interfaces.clone(),
        };
        self.write_snapshot(&snapshot)?;

        let mut result = ApplyResult {
            changed: Vec::new(),
            skipped: Vec::new(),
        };
        let mut applied: Vec<InterfaceDns> = Vec::new();
        for interface in &interfaces {
            // The local resolver must be reachable in the same address family.
            // Never install 127.0.0.1 as an IPv6 DNS server (or vice versa).
            let family_matches = (bind.is_ipv4() && interface.family == 4)
                || (bind.is_ipv6() && interface.family == 6);
            if !family_matches {
                result.skipped.push(format!(
                    "{} (IPv{})", interface.name, interface.family
                ));
                continue;
            }
            if let Err(error) = self.apply_interface(interface, bind.ip()) {
                // Roll back every earlier change. Keep the snapshot if any
                // rollback fails so recovery remains possible on next launch.
                let mut rollback_errors = Vec::new();
                // The failing command may have partially changed the current
                // profile (e.g. nmcli modify succeeded but reconnect failed).
                if let Err(rollback) = self.restore_interface(interface) {
                    rollback_errors.push(format!("{} (IPv{}): {rollback}", interface.name, interface.family));
                }
                for original in applied.iter().rev() {
                    if let Err(rollback) = self.restore_interface(original) {
                        rollback_errors.push(format!("{} (IPv{}): {rollback}", original.name, original.family));
                    }
                }
                if rollback_errors.is_empty() {
                    self.clear_snapshot()?;
                    bail!("failed to apply DNS on {}: {error}; previous changes rolled back", interface.name);
                }
                bail!("failed to apply DNS on {}: {error}; rollback incomplete: {}. Recovery snapshot retained at {}",
                    interface.name, rollback_errors.join("; "), self.state_file.display());
            }
            result.changed.push(format!("{} (IPv{})", interface.name, interface.family));
            applied.push(interface.clone());
        }
        if result.changed.is_empty() {
            self.clear_snapshot()?;
            bail!("no interface compatible with local resolver address {bind} could be switched");
        }
        self.log.info(format!(
            "system DNS switched to {} on: {}",
            bind,
            result.changed.join(", ")
        ));
        // Drop cached lookups so the change takes effect immediately.
        if let Err(error) = self.flush_dns_cache() {
            self.log
                .warn(format!("DNS cache flush failed: {error}"));
        }
        Ok(result)
    }

    fn apply_interface(&self, interface: &InterfaceDns, address: std::net::IpAddr) -> Result<()> {
        #[cfg(windows)]
        {
            run_powershell_command(&format!(
                "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses '{}'",
                interface.name.replace('\'', "''"),
                address
            ))
        }
        #[cfg(target_os = "linux")]
        {
            let mut args = vec!["con".to_string(), "mod".to_string(), interface.name.clone()];
            if interface.family == 4 {
                args.push("ipv4.dns".to_string());
                args.push(address.to_string());
                args.push("ipv4.ignore-auto-dns".to_string());
                args.push("yes".to_string());
            } else {
                args.push("ipv6.dns".to_string());
                args.push(address.to_string());
                args.push("ipv6.ignore-auto-dns".to_string());
                args.push("yes".to_string());
            }
            run_command("nmcli", &args.iter().map(|s| s.as_str()).collect::<Vec<_>>())?;
            run_command(
                "nmcli",
                &["con", "up", &interface.name],
            )?;
            Ok(())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = interface;
            let _ = address;
            bail!("system DNS management is not supported on this platform")
        }
    }

    /// Restore the settings captured by the last `apply` call.
    pub fn restore(&self) -> Result<ApplyResult> {
        let snapshot = self.read_snapshot()?;
        let mut result = ApplyResult {
            changed: Vec::new(),
            skipped: Vec::new(),
        };
        for interface in &snapshot.interfaces {
            match self.restore_interface(interface) {
                Ok(()) => result.changed.push(interface.name.clone()),
                Err(error) => result.skipped.push(format!("{}: {error}", interface.name)),
            }
        }
        if !result.skipped.is_empty() {
            bail!("DNS restoration incomplete; snapshot retained for recovery: {}", result.skipped.join("; "));
        }
        self.clear_snapshot()?;
        if !result.changed.is_empty() {
            self.log
                .info(format!("system DNS restored on: {}", result.changed.join(", ")));
        }
        // Drop cached lookups so the restored servers are used immediately.
        if let Err(error) = self.flush_dns_cache() {
            self.log
                .warn(format!("DNS cache flush failed: {error}"));
        }
        Ok(result)
    }

    fn restore_interface(&self, interface: &InterfaceDns) -> Result<()> {
        #[cfg(windows)]
        {
            if interface.addresses.is_empty() {
                run_powershell_command(&format!(
                    "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses",
                    interface.name.replace('\'', "''")
                ))
            } else {
                run_powershell_command(&format!(
                    "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses '{}'",
                    interface.name.replace('\'', "''"),
                    interface.addresses.join(",")
                ))
            }
        }
        #[cfg(target_os = "linux")]
        {
            let joined = interface.addresses.join(",");
            let mut args = vec!["con".to_string(), "mod".to_string(), interface.name.clone()];
            if interface.family == 4 {
                args.push("ipv4.dns".to_string());
                args.push(joined.clone());
                args.push("ipv4.ignore-auto-dns".to_string());
                args.push(if interface.ignore_auto_dns.unwrap_or(false) { "yes" } else { "no" }.to_string());
            } else {
                args.push("ipv6.dns".to_string());
                args.push(joined);
                args.push("ipv6.ignore-auto-dns".to_string());
                args.push(if interface.ignore_auto_dns.unwrap_or(false) { "yes" } else { "no" }.to_string());
            }
            run_command("nmcli", &args.iter().map(|s| s.as_str()).collect::<Vec<_>>())?;
            run_command("nmcli", &["con", "up", &interface.name])?;
            Ok(())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = interface;
            bail!("system DNS management is not supported on this platform")
        }
    }

    pub fn write_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        if let Some(parent) = self.state_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(snapshot)?;
        let temp_file = self.state_file.with_extension("toml.tmp");
        fs::write(&temp_file, body).context("cannot write temporary DNS snapshot")?;
        fs::rename(&temp_file, &self.state_file)
            .context("cannot atomically publish DNS snapshot")?;
        Ok(())
    }

    pub fn read_snapshot(&self) -> Result<Snapshot> {
        let raw = fs::read_to_string(&self.state_file)
            .context("no DNS snapshot found; the system settings were not changed by Obscura")?;
        let snapshot: Snapshot = toml::from_str(&raw)?;
        if snapshot.version != SNAPSHOT_VERSION {
            bail!("unsupported DNS snapshot version {}", snapshot.version);
        }
        Ok(snapshot)
    }

    pub fn has_snapshot(&self) -> bool {
        self.state_file.exists()
    }

    /// True when an existing snapshot belongs to a proxy that is no longer
    /// running, meaning a previous run crashed before it could restore.
    ///
    /// Old snapshots without a recorded bind address are treated as *not*
    /// stale, so they are never auto-restored; the user must recover them
    /// explicitly.
    pub fn snapshot_is_stale(&self) -> Result<bool> {
        let snapshot = self.read_snapshot()?;
        if snapshot.applied_bind.is_empty() {
            return Ok(false);
        }
        let bind: SocketAddr = match snapshot.applied_bind.parse() {
            Ok(addr) => addr,
            Err(_) => return Ok(false),
        };
        Ok(!probe_proxy(bind))
    }

    pub fn clear_snapshot(&self) -> Result<()> {
        if self.state_file.exists() {
            fs::remove_file(&self.state_file)?;
        }
        Ok(())
    }
}

/// Watchdog that restores the system DNS settings when the proxy dies.
pub struct Watchdog {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    /// Start a background thread that probes the proxy and restores DNS on failure.
    pub fn spawn(
        system_dns: Arc<SystemDns>,
        bind: SocketAddr,
        interval: Duration,
        failures_before_restore: u32,
        log: Logger,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut consecutive_failures = 0u32;
            let failure_limit = failures_before_restore.max(1);
            while !thread_stop.load(Ordering::Relaxed) {
                std::thread::sleep(interval);
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }
                if probe_proxy(bind) {
                    consecutive_failures = 0;
                    continue;
                }
                consecutive_failures += 1;
                log.warn(format!(
                    "DNS proxy on {bind} did not answer ({consecutive_failures}/{failure_limit})"
                ));
                if consecutive_failures >= failure_limit {
                    log.error("restoring system DNS after a proxy failure");
                    if let Err(error) = system_dns.restore() {
                        log.error(format!("restore failed: {error}"));
                    }
                    thread_stop.store(true, Ordering::Relaxed);
                    break;
                }
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Send a real DNS query to the proxy and require a well-formed reply.
fn probe_proxy(bind: SocketAddr) -> bool {
    let local_bind = if bind.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" };
    let socket = match UdpSocket::bind(local_bind) {
        Ok(socket) => socket,
        Err(_) => return false,
    };
    let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
    let query = dns::build_query(0x7c11, "obscura-probe.local", dns::TYPE_A);
    if socket.send_to(&query, bind).is_err() {
        return false;
    }
    let mut buffer = vec![0u8; 4096];
    match socket.recv_from(&mut buffer) {
        Ok((len, _)) => dns::validate_response(&query, &buffer[..len]).is_ok(),
        Err(_) => false,
    }
}

/// Classify DNS leak state from a list of configured interface servers.
///
/// Pure function so it can be unit-tested without touching the OS.
fn classify_leak(interfaces: &[InterfaceDns], proxy: IpAddr) -> LeakReport {
    let mut local = Vec::new();
    let mut external = Vec::new();
    let mut mixed_interfaces = 0usize;
    for interface in interfaces {
        let mut has_local = false;
        let mut has_external = false;
        for address in &interface.addresses {
            let parsed: Option<IpAddr> = address.parse().ok();
            let is_local = parsed == Some(proxy);
            if is_local {
                has_local = true;
                if !local.contains(address) {
                    local.push(address.clone());
                }
            } else {
                has_external = true;
                if !external.contains(address) {
                    external.push(address.clone());
                }
            }
        }
        if has_local && has_external {
            mixed_interfaces += 1;
        }
    }
    let state = if local.is_empty() && external.is_empty() {
        LeakState::Unknown
    } else if external.is_empty() {
        LeakState::Protected
    } else if local.is_empty() {
        LeakState::Leaking
    } else {
        LeakState::Mixed
    };
    let detail = if interfaces.is_empty() {
        "no interface with configured DNS servers was found".to_string()
    } else if mixed_interfaces > 0 {
        format!("{mixed_interfaces} interface(s) use both the proxy and external servers")
    } else {
        format!("{} interface(s) checked", interfaces.len())
    };
    LeakReport {
        state,
        local,
        external,
        detail,
    }
}

#[cfg(target_os = "linux")]
fn parse_nm_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(windows)]
fn run_powershell(script: &str) -> Result<String> {
    run_command("powershell", &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
}

#[cfg(windows)]
fn run_powershell_command(command: &str) -> Result<()> {
    run_powershell(command)?;
    Ok(())
}

/// Run a command, returning Ok(()) on success and an error otherwise, without
/// capturing output. Used for best-effort operations like cache flushes.
#[cfg(target_os = "linux")]
fn run_command_quiet(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("cannot start {program}"))?;
    if !status.success() {
        bail!("{program} exited with {status}");
    }
    Ok(())
}

#[cfg(windows)]
fn run_command(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot start {program}"))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!(
            "{program} failed: {}",
            if message.is_empty() {
                output.status.to_string()
            } else {
                message
            }
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(target_os = "linux")]
fn run_command(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot start {program}"))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!(
            "{program} failed: {}",
            if message.is_empty() {
                output.status.to_string()
            } else {
                message
            }
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(unix)]
fn libc_geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_roundtrips_through_toml() {
        let snapshot = Snapshot {
            version: SNAPSHOT_VERSION,
            taken_at: 1_700_000_000,
            applied_address: "127.0.0.1".to_string(),
            applied_bind: "127.0.0.1:5353".to_string(),
            interfaces: vec![InterfaceDns {
                name: "Ethernet".to_string(),
                family: 4,
                addresses: vec!["192.168.1.1".to_string(), "8.8.8.8".to_string()],
                ignore_auto_dns: Some(true),
            }],
        };
        let text = toml::to_string_pretty(&snapshot).expect("serialize");
        let parsed: Snapshot = toml::from_str(&text).expect("deserialize");
        assert_eq!(parsed.interfaces.len(), 1);
        assert_eq!(parsed.interfaces[0].addresses.len(), 2);
        assert_eq!(parsed.interfaces[0].ignore_auto_dns, Some(true));
        assert_eq!(parsed.applied_bind, "127.0.0.1:5353");
    }

    #[test]
    fn old_snapshot_without_bind_defaults_to_empty() {
        // A snapshot written by an older version has no applied_bind field.
        let raw = "\
version = 1\ntaken_at = 1\napplied_address = \"127.0.0.1\"\n\
[[interfaces]]\nname = \"Ethernet\"\nfamily = 4\naddresses = [\"8.8.8.8\"]\n";
        let parsed: Snapshot = toml::from_str(raw).expect("deserialize old snapshot");
        assert!(parsed.applied_bind.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_networkmanager_boolean_values() {
        assert_eq!(parse_nm_bool("yes"), Some(true));
        assert_eq!(parse_nm_bool("no"), Some(false));
        assert_eq!(parse_nm_bool("true"), Some(true));
        assert_eq!(parse_nm_bool("unexpected"), None);
    }

    #[test]
    fn probe_fails_without_a_listener() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(!probe_proxy(addr));
    }

    #[test]
    fn state_file_helpers_work() {
        let dir = std::env::temp_dir().join("obscura-sysdns-test");
        let _ = fs::remove_dir_all(&dir);
        let log = Logger::new(8);
        let system = SystemDns::new(dir.join("snapshot.toml"), log);
        assert!(!system.has_snapshot());
        system
            .write_snapshot(&Snapshot {
                version: SNAPSHOT_VERSION,
                taken_at: 1,
                applied_address: "127.0.0.1".to_string(),
                applied_bind: String::new(),
                interfaces: Vec::new(),
            })
            .expect("write snapshot");
        assert!(system.has_snapshot());
        let loaded = system.read_snapshot().expect("read snapshot");
        assert_eq!(loaded.applied_address, "127.0.0.1");
        system.clear_snapshot().expect("clear");
        assert!(!system.has_snapshot());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_detection_treats_dead_proxy_as_stale() {
        let dir = std::env::temp_dir().join("obscura-stale-test");
        let _ = fs::remove_dir_all(&dir);
        let log = Logger::new(8);
        let system = SystemDns::new(dir.join("snapshot.toml"), log);

        // No bind recorded (old snapshot): never auto-restored.
        system
            .write_snapshot(&Snapshot {
                version: SNAPSHOT_VERSION,
                taken_at: 1,
                applied_address: "127.0.0.1".to_string(),
                applied_bind: String::new(),
                interfaces: Vec::new(),
            })
            .expect("write");
        assert!(!system.snapshot_is_stale().expect("stale check"));

        // Bind pointing at a dead port: considered stale.
        system
            .write_snapshot(&Snapshot {
                version: SNAPSHOT_VERSION,
                taken_at: 1,
                applied_address: "127.0.0.1".to_string(),
                applied_bind: "127.0.0.1:1".to_string(),
                interfaces: Vec::new(),
            })
            .expect("write");
        assert!(system.snapshot_is_stale().expect("stale check"));

        system.clear_snapshot().expect("clear");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn watchdog_stops_cleanly() {
        let dir = std::env::temp_dir().join("obscura-watchdog-test");
        let _ = fs::remove_dir_all(&dir);
        let log = Logger::new(8);
        let system = Arc::new(SystemDns::new(dir.join("snapshot.toml"), log.clone()));
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut watchdog = Watchdog::spawn(system, addr, Duration::from_millis(50), 2, log);
        std::thread::sleep(Duration::from_millis(200));
        watchdog.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    fn interface(name: &str, addresses: &[&str]) -> InterfaceDns {
        InterfaceDns {
            name: name.to_string(),
            family: 4,
            addresses: addresses.iter().map(|a| a.to_string()).collect(),
            ignore_auto_dns: None,
        }
    }

    #[test]
    fn leak_report_protected_when_only_proxy() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let interfaces = vec![interface("Ethernet", &["127.0.0.1"])];
        let report = classify_leak(&interfaces, proxy);
        assert_eq!(report.state, LeakState::Protected);
        assert_eq!(report.local, vec!["127.0.0.1".to_string()]);
        assert!(report.external.is_empty());
    }

    #[test]
    fn leak_report_leaking_when_only_external() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let interfaces = vec![interface("Ethernet", &["8.8.8.8", "1.1.1.1"])];
        let report = classify_leak(&interfaces, proxy);
        assert_eq!(report.state, LeakState::Leaking);
        assert!(report.local.is_empty());
        assert_eq!(report.external.len(), 2);
    }

    #[test]
    fn leak_report_mixed_when_proxy_and_external() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let interfaces = vec![interface("Ethernet", &["127.0.0.1", "8.8.8.8"])];
        let report = classify_leak(&interfaces, proxy);
        assert_eq!(report.state, LeakState::Mixed);
        assert_eq!(report.local.len(), 1);
        assert_eq!(report.external.len(), 1);
        assert!(report.detail.contains("both"));
    }

    #[test]
    fn leak_report_unknown_without_dns() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let report = classify_leak(&[], proxy);
        assert_eq!(report.state, LeakState::Unknown);
        assert_eq!(LeakState::Protected.label(), "PROTECTED");
    }

    #[test]
    fn leak_report_ignores_invalid_addresses() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let interfaces = vec![interface("Ethernet", &["not-an-ip", "127.0.0.1"])];
        let report = classify_leak(&interfaces, proxy);
        // An unparseable entry is treated as external (not the proxy).
        assert_eq!(report.state, LeakState::Mixed);
        assert_eq!(report.local, vec!["127.0.0.1".to_string()]);
        assert_eq!(report.external, vec!["not-an-ip".to_string()]);
    }
}