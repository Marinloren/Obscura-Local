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

## Next (not promised)
- Firewall leak protection, only after platform-specific tests.
- Packaging: installers, systemd unit hardening, autostart.
- Optional DNS-over-QUIC upstream.

## Not promised
No local-only design can provide a remote egress route or guarantee bypass of
IP/SNI/DPI filtering without an external network path.
