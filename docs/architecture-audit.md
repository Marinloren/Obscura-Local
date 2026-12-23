# Architecture audit — development baseline

This audit describes the checked-in source tree, not the aspirational design in
`plan.md`.

## What exists today

- `server.rs`: local DNS listener over UDP and TCP, bounded query concurrency,
  response metrics and graceful shutdown signalling.
- `resolver.rs`: DoH over `reqwest`, DoT over `tokio-rustls`, optional plaintext
  UDP, endpoint health counters and exponential backoff.
- `dns.rs` / `cache.rs`: DNS wire parsing/validation and an in-memory cache with
  TTL handling.
- `diagnostics.rs`: comparison of resolver answers, placeholder-address
  heuristics, TCP/443 reachability probes and a plaintext port-53 probe.
- `sysdns.rs`: opt-in Windows DNS cmdlets and Linux NetworkManager integration,
  persistent recovery snapshot and watchdog.
- `cli.rs` / `gui.rs`: current control surfaces. They are not the networking
  engine and should remain thin clients of it.

## Important gaps

1. There is no TUN/Wintun packet path, transparent proxy, route manager or
   external egress transport in the current source tree. The program currently
   handles DNS, not arbitrary TCP/UDP application traffic.
2. The diagnostic probes provide evidence, not proof, of IP filtering. A failed
   TCP/443 connection can also mean a remote service is down, a port is closed,
   or the network is temporarily unavailable.
3. DNSSEC validation is not implemented. DoH/DoT authenticate the connection
   to the configured resolver; they do not make this application a validating
   DNSSEC resolver.
4. DNS leak prevention is not implemented. The port-53 probe reports whether
   plaintext DNS appears reachable; it does not block it. Applications with
   their own DoH/DoT can bypass the local proxy.
5. Windows DNS snapshots preserve active server addresses but do not yet model
   every Windows DNS policy/source mode. Complex DHCP, VPN, NRPT and
   multi-interface configurations require dedicated Windows integration tests
   before system-DNS automation can be called production-safe.
6. Linux support is specifically NetworkManager-based. It does not cover every
   `systemd-resolved`, `systemd-networkd`, container or VPN arrangement.

## Architecture direction

Keep the current DNS engine as a focused subsystem. Add a platform-independent
lifecycle/orchestration layer above it with explicit states (`Stopped`,
`Starting`, `Running`, `Stopping`, `Recovering`, `Error`). It should coordinate
startup readiness, optional system-DNS application, watchdog ownership,
shutdown and rollback. Platform-specific DNS operations should remain behind a
small interface and must not be mixed into UI callbacks.

A future packet/transport subsystem must be a separate milestone. A local TUN
interface alone does not provide a remote egress route and cannot make arbitrary
IP/SNI/DPI filtering disappear. Without an external transport endpoint, the
supported product claim remains local DNS resilience and diagnostics, not a
universal censorship circumvention client.

## Current hardening pass

See `reliability-notes.md` for the defensive changes made in the current working
revision and the outstanding requirement to run Rust and Windows builds.
