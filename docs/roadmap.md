# Roadmap

## 0.9 — reliability (released)
- Integration tests for the DNS wire parser, cache TTL and negative caching.
- Health checks and per-resolver exponential backoff.
- Cancellation-aware shutdown, explicit readiness reporting and surfaced
  bind errors in the GUI.
- Authoritative per-RR TTLs instead of a fixed local TTL.

## 1.0 — system integration (released)
- Single binary with CLI (`serve`, `resolve`, `check`, `resolvers`, `dns`) and GUI.
- Windows (`Get/Set-DnsClientServerAddress`) and Linux (`nmcli`) system DNS.
- Transactional snapshot and restore of DNS settings.
- Watchdog that probes the proxy with a real DNS query and rolls back
  configuration after repeated failures.
- Blocking diagnostics: DNS filtering categories, placeholder-address
  detection, TCP/443 probe and port 53 leak check.

## 1.1 — DNSSEC and leak protection (released)
- DNSSEC validation (RRSIG/DNSKEY/DS, chain to root trust anchors) with
  `off`/`validate`/`upgrade` modes; EDNS0 DO-bit so RRSIG records are
  actually requested from recursive resolvers.
- DNS leak protection: classification of system DNS against the proxy
  (Protected / Mixed / Leaking), shown in the GUI and `dns status`.
- Stale-while-revalidate cache grace so answers survive upstream outages.
- Sinkhole detection by comparing resolver answers; stale-snapshot recovery
  (`dns recover`); DNSSEC status in the query log.
- Windows integration tests (see `docs/testing-windows.md`).

## 1.2 — local DPI bypass and dark UI (released)
- Local-only DPI bypass (path B): desynchronisation of the TLS ClientHello
  through WinDivert 2.2.2, loaded dynamically (no link-time dependency).
- Strategies: `split` (ClientHello across two TCP segments), `fake` (low-TTL
  fake packet before the real one), `auto` (probe host with every candidate
  and keep the first working one, fallback to `split:48`), `none`.
- Pure, unit-tested core: IPv4/TCP parsing, TLS ClientHello/SNI parsing,
  RFC 1071 checksums, IPv4+TCP checksum recalculation, packet splitting.
- Filters by destination ports and SNI host list; stats (seen / modified /
  passed / errors); `dpi status|on|off|test|run` CLI commands.
- GUI: near-black theme with violet accent buttons, new «Обход DPI» tab with
  start/stop, strategy, counters and parameters; status moved to a bottom bar.
- Packaging: `WinDivert.dll`, `WinDivert64.sys` and the LGPL-3.0 license are
  shipped next to the executable.

## 1.2.1 — DPI fixes for YouTube and similar (released)
- Split now lands **inside the SNI host name** (parsed offset), so neither
  TCP segment contains the complete server name; previously the split was
  before the SNI and the second segment still carried the full host name,
  which stateless DPI blocked.
- QUIC (UDP 443) is dropped by default (`block_quic = true`) so browsers
  fall back to TCP/TLS where the ClientHello desynchronisation works.
- New counters: `client_hellos` and `quic_blocked` shown in the GUI.
- `probe_host` accepts full URLs; GUI hint to use a blocked site for auto.

## 1.3.0 — IPv6 support and smart auto mode (released)
- IPv6 support in the DPI core: IPv6 header parsing, TCP checksum over the
  IPv6 pseudo header, splitting and fake TTL (hop limit) for IPv6 packets;
  QUIC blocking works for IPv6 too. Previously IPv6 traffic was passed
  untouched, which broke the bypass for browsers preferring IPv6.
- `mode = "smart"` (new default): the engine probes `probe_host` directly and
  enables the bypass only when the host is blocked; a background monitor
  re-checks the path every `check_interval_seconds` and switches the bypass
  off when direct access returns (and warns when the bypass probe fails).
- `enabled = true` by default: the GUI auto-starts the DPI engine on launch;
  `probe_host` defaults to `www.youtube.com`; GUI mirrors the event log to
  `obscura.log` next to the configuration.
- Send-error handling: if a modified segment cannot be sent, the original
  packet is re-injected and the error is counted instead of stalling.
- CLI `dpi status`/`dpi test` show the smart state and direct availability.

## 1.4.0 — case-mix SNI bypass, admin manifest, console-less GUI (released)
- Network diagnostics without VPN confirmed the block: TCP connect to
  `www.youtube.com` succeeds, TLS handshake times out for every `youtube.com`
  name regardless of IP (SNI filtering). Splitting ClientHello (even with
  delays) and TLS-record fragmentation did not help; **changing the case of
  the SNI host name** (`WwW.YoUtUbE.CoM`) passes — the filter matches the
  lower-case name case-sensitively, while servers treat SNI case-insensitively
  (RFC 6066) and complete the handshake with a valid certificate.
- New `case` strategy (aliases `sni-case`, `mix`, `mixed`): rewrites letters of
  the SNI host name in alternating case, recalculates the TCP checksum, works
  for IPv4 and IPv6; added to `auto_order` right after `split`.
- Release builds embed a `requireAdministrator` manifest: the app always asks
  for elevation (UAC). The manifest is applied only to release builds, so
  `cargo test` still runs from a normal terminal.
- Release builds use the Windows GUI subsystem: no console window. CLI commands
  attach to the parent console (`AttachConsole`) and keep printing output.
- GUI redesigned: the home page has one large round button that turns the DPI
  bypass on/off and shows its state; the tiles under it open «Настройки»,
  «DNS» (service + system DNS), «Диагностика» and «Журнал». DPI parameters
  moved to «Настройки»; saving them restarts a running engine.

## Next (not promised)
- Firewall leak protection, only after platform-specific tests.
- Packaging: installers, systemd unit hardening, autostart.
- Optional DNS-over-QUIC upstream.
- More DPI strategies (fragment, oob), case-mix combined with split, and
  per-host strategy overrides.

## Not promised
No local-only design can provide a remote egress route or guarantee bypass of
IP/SNI/DPI filtering without an external network path.
