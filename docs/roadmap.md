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

## 1.5.0 — universal per-host bypass and tray (released)
- Root cause of «ClientHello modified but YouTube/Discord still blocked»:
  Chrome/Edge send a ~2 KB ClientHello (post-quantum ML-KEM key share) that is
  split across two TCP segments; the parser required the whole TLS record in
  one segment and skipped it, and the case-mix trick is not universal
  (Discord's filter normalises the case).
- Parser now accepts a truncated TLS record as long as the SNI extension is
  complete in the available bytes; large segmented ClientHellos are rewritten
  in their first segment (lengths and TCP sequence numbers stay unchanged).
- New `alias` strategy: replaces the SNI host name with an unknown same-length
  name (`discord.com` → `aaaaaaaaaaa`). DPI sees no blocked domain while the
  server returns its default certificate, which still covers the original host
  (verified live: YouTube/Google `*.youtube.com`, Discord `discord.com`,
  `*.discord.gg`, `*.discordapp.com`).
- Per-host automatic detection in `smart`/`auto` modes: a real TLS probe
  (rustls, certificate verified against the original host) checks the direct
  path first, then `alias`, `case`, `split`; the first working technique is
  cached for the SNI. Directly reachable hosts are never touched, so one run
  covers any blocked service (sites, Discord, games) instead of one probe host.
  The probe runs in a background thread while the engine keeps processing the
  WinDivert queue; probe packets are marked by their local port (`ProbePorts`)
  and pass untouched, and the triggering ClientHello is held until the
  decision is ready, then sent modified. The startup `probe_host` check in
  `smart` mode runs before WinDivert is opened, and the monitor uses the same
  port-marked probe to measure the real direct path.
- Default `ports = []` means all TCP ports: TLS on non-standard ports (games,
  apps) is covered too; QUIC (UDP 443) blocking stays.
- Tray: closing the window hides it to the notification area while the DPI
  engine and DNS service keep running in the background. Tray icon click or
  «Показать окно» restores the window; the menu can toggle the bypass and
  «Выход» stops everything and restores system DNS. A hidden Win32 window gets
  no WM_PAINT, so the tray listener shows the window with `ShowWindow` to wake
  the egui loop before processing the command.

## 1.5.1 — honest auto-probe and transcript-safe strategies (released)
- Root cause of «YouTube/Discord still do not load» in 1.5.0: changing the SNI
  in flight (`case`, `alias`) changes the ClientHello bytes that are part of
  the TLS handshake transcript. The server computes its `Finished` over the
  modified ClientHello, the browser over the original one, and the connection
  is reset (`ERR_CONNECTION_RESET` in Chrome, `SEC_E_MESSAGE_ALTERED` in
  schannel/curl). The 1.5.0 probe gave a false positive because rustls itself
  generated a ClientHello with the modified SNI, so its transcript matched the
  server's.
- `case` and `alias` are removed from the automatic selector and kept only as
  manual legacy strategies.
- New transcript-safe strategies: `disorder` (split inside SNI, second segment
  sent first), `disorder1`, `split1`, `fake` (fake ClientHello with another
  same-length SNI + low TTL), `fake-badsum` (corrupted TCP checksum; the
  WinDivert `TCPChecksum` flag is cleared so the driver injects it as-is),
  `fake-badseq` (sequence shifted by -10000), `fake-noack` (ACK flag cleared),
  `fake-split`, `fake-disorder`.
- Honest per-host detection: the probe sends a normal rustls ClientHello with
  the original SNI and is marked in `ProbePorts` with the strategy under test,
  so the engine applies that strategy in flight and the probe verifies the real
  handshake transcript (certificate against the original host). After the
  direct check, the previously working strategy and all candidates are probed
  in parallel (600 ms timeout); the first success is cached per SNI and used
  as the preferred strategy for the next hosts. Held ClientHellos are flushed
  immediately when the probe finishes.
- WinDivert queue time is raised to 5 s (`WinDivertSetParam`, best effort) so
  the held first ClientHello survives the probe.
- Global `auto` in manual mode now also probes through the engine with the
  same honest TLS probe.

## 1.5.2 — universal googlevideo/YouTube bypass and ~1 s per-host probe
- Feedback on 1.5.1: YouTube pages loaded, but video hosts
  (`rr*.googlevideo.com`), `accounts.youtube.com` and `dns.google.com` failed
  every strategy and fell back to `disorder`. Root cause: the fake ClientHello
  used a synthetic `aaaa….com` SNI, while Google GGC nodes and the TSPU only
  treat fakes with a Google SNI as valid; split/disorder positions inside the
  SNI were too deep for TLS 1.3, and the probe could hold the first ClientHello
  for more than a second.
- Fake packets now carry a real rustls TLS 1.3 ClientHello for `www.google.com`
  (ALPN h2/http1.1), padded with an RFC 7685 padding extension to the length
  of the real first segment so it fully overlaps the real payload during DPI
  reassembly, and repeated 6 times (zapret's `--dpi-desync-repeats`).
- New fooling method `md5sig`: a fake TCP-MD5 option (kind 19, length 18,
  16-byte fake digest, two NOPs, data offset 10). A server without an MD5 key
  drops the segment; the DPI still parses the Google ClientHello.
- New strategies: `split2`/`disorder2` (split after two TLS record bytes, as
  in zapret), `fake-md5sig`, `fake-md5sig-split`, `fake-md5sig-disorder`,
  `fake-badseq-split`, `fake-badseq-disorder`. Auto candidates now start with
  `fake-badseq-split:2`, `fake-badseq-disorder:2`, the md5sig variants and
  `fake-split:2`/`fake-disorder:2`, then single fakes, split2/disorder2 and
  low-TTL fakes last (close GGC nodes may receive them).
- Fast probe: direct check 250 ms, then all candidates in parallel with a
  600 ms fast budget (worst-case hold ≈ 0.85 s). If nothing passes in time,
  the held ClientHello is released with the `disorder` fallback and the probe
  threads keep running; the first late success upgrades the cache. The rustls
  probe config (root store) is built once and shared.
- Per-host strategy cache is shared with the base domain (`googlevideo.com`
  for all `rr*.googlevideo.com`, `youtube.com` for `accounts.youtube.com`), so
  only the first video host is probed. Retransmitted ClientHellos of the same
  connection replace the held copy instead of being queued twice.

## 1.5.3 — browser-fingerprint fake, tlsrec, faster googlevideo probe
- Feedback on 1.5.2: video hosts (`rr*.googlevideo.com`) still fell back to
  `disorder` after the 600 ms budget, and the background probe did not find a
  strategy within 2 s either. `www.youtube.com` worked with
  `fake-badseq-split`.
- Fake ClientHello now reuses the browser's own ClientHello with the SNI
  replaced by `www.google.com` (all TLS length fields recalculated, padding
  added back to the real segment length). Cipher suites, extensions, key
  share and random stay the browser's, so the TSPU sees a genuine browser
  hello for Google — like zapret's `tls_clienthello_www_google_com` template.
  A complete rustls hello for `www.google.com` is still used when the browser
  hello is split across TCP segments.
- New strategy `tlsrec`: the ClientHello handshake is re-framed into two TLS
  records (a 5-byte record header is inserted; the handshake bytes and the TLS
  transcript are unchanged). A DPI that only parses the first TLS record loses
  the SNI. Candidates `tlsrec:1` and `tlsrec:2` are probed right after the
  badseq fake+split pairs.
- Faster probe: the host is resolved once per detection and the address list
  (IPv4 first) is shared by every candidate probe, so a slow DNS lookup no
  longer eats the budget or delays 20+ threads. Direct check 250 ms, fast
  candidate budget 750 ms (worst-case hold ≈ 1.0 s), background probe timeout
  2.5 s. `fake-badseq-split:1` is tried before position 2 (zapret: split-pos
  1 or 2), `fake-badseq`/`badsum`/`md5sig` and `split2`/`disorder2` follow,
  low-TTL fakes (4–8) are last.
- Fake packets are repeated 11 times (`--dpi-desync-repeats=11` in zapret).
- Late background success now replays the last held ClientHello with the
  confirmed strategy (TCP deduplicates it as a retransmission), so a
  connection that received the fast `disorder` fallback can still be rescued.
- The "no strategy confirmed" warning now reports the number of candidates
  and resolved addresses for diagnostics.

## 1.5.4 — badseq fix, second-echelon techniques, persistent cache, reliable stop
- Feedback on 1.5.3: YouTube video hosts (`rr*.googlevideo.com`) still did not
  play, and YouTube kept loading with the app "off".
- `badseq` fooling now shifts the sequence number by -0x10000000 (zapret's
  value) instead of -10000: the small shift could fall inside a large TCP
  receive window (Google GGC servers use big windows), so the server accepted
  the fake segment and dropped the real ClientHello. Applies to `fake-badseq`,
  `fake-badseq-split` and `fake-badseq-disorder`.
- Probe timing: the 800 ms per-address cap was removed; the overall probe
  timeout is split between the resolved addresses (single address gets the full
  5 s background timeout), connect cap raised to 1.5 s. Fast budget stays
  750 ms (~1 s worst-case hold).
- Fallback when no probe is confirmed is the last strategy that worked
  (`preferred`) or `fake-badseq-split:1` instead of `disorder`.
- Second-echelon techniques added to the parallel probe and manual strategies:
  `seqovl`/`seqovl-disorder` (one-byte overlap), `multisplit` (cuts at
  1,2,4,8,…), `oob` (URG first byte), `fake-ts`/`fake-ts-split`/
  `fake-ts-disorder` (stale TCP timestamp option, PAWS fooling) and
  `fake-tlsrec`.
- Learned strategies are persisted in `dpi-cache.toml` next to the config and
  preloaded at startup, so a restart applies the proven strategy immediately.
  The GUI has a "Сбросить кэш стратегий" button (deletes the cache and
  restarts detection).
- Reliable stop: `Backend::close` releases the WinDivert handle after the
  engine thread is joined, even if background probe threads still hold an
  `Arc` to the backend (`WinDivertBackend` now keeps the handle in an atomic
  and closes it exactly once). Background probes check the stop flag and do
  not replay or log after stop. The GUI cancels a start that is stopped while
  `dpi_busy`, updates the tray tooltip with the bypass state, and explains
  that closing the window hides the app to the tray (the bypass keeps
  running) and that the browser should be restarted after toggling.

## 1.5.5 — video fallback fix, certificate-tolerant probe, probe diagnostics
- Feedback on 1.5.4: auto-detection and traffic splitting still did not load
  YouTube video. The log showed `rr*.googlevideo.com` resolving to a single
  address, none of the 31 candidate strategies confirmed (neither in the
  750 ms fast budget nor in the 5 s background), and the fallback that was
  applied being a plain `fake` with TTL=6 — a strategy learned earlier for the
  image host `yt3.ggpht.com`. A plain fake passes the real ClientHello through
  untouched, so the video flow was blocked exactly as without the bypass:
  splitting was never actually applied to video.
- `fallback_strategy` now reuses `preferred` only when it is a strategy that
  desynchronises the real ClientHello (split/disorder/reframe/overlap/urgent/
  multi-split). Plain fakes and `case`/`alias` are never a fallback; the
  default is `fake-badseq-split:1`. The same `is_reusable_fallback` gate
  guards the `preferred` slot, so a weak strategy confirmed for one host is
  neither tried first nor reused for another.
- The probe no longer requires the server certificate name to match the host:
  the verifier accepts any chain but still verifies the TLS 1.2/1.3 handshake
  signatures. Google GGC nodes behind `rr*---sn-*.googlevideo.com` do not
  always present a certificate matching the exact host name, and the strict
  name check rejected strategies that in fact got the ClientHello through (a
  false negative). Signature verification is kept, so a broken transcript
  still fails the probe.
- `probe_addrs` now returns a `ProbeOutcome` (HandshakeComplete /
  ServerResponded / NoResponse / TcpFailed) and the "no strategy confirmed"
  warning reports the direct-test reason (address unreachable / server did not
  answer the ClientHello / handshake not completed), so the log tells apart an
  IP-level block, an SNI block and a handshake failure.

## 1.5.6 — UDP ports for voice apps, DoH fallback for probes
- Feedback on 1.5.5: the Discord voice channel would not connect and video
  from some sites still did not load. The engine only intercepted TCP (plus
  dropping QUIC on UDP 443), so voice traffic (DTLS/SRTP over UDP on high
  ports) was never touched, and the probe resolved `rr*.googlevideo.com`
  through the system DNS, which returned a single address.
- `DpiConfig.udp_ports` (default 50000–50099, the Discord voice range) is
  added to the WinDivert filter, so outgoing packets to those UDP ports now
  pass through the engine; `block_quic` still drops UDP 443. The filter keeps
  its previous exact format when `udp_ports` is empty, so existing setups and
  tests are unaffected.
- `probe::resolve_host` falls back to DNS-over-HTTPS (Cloudflare, Google) when
  the system resolver returns fewer than two addresses, merging the results
  without duplicates. Probes for hosts like `rr*---sn-*.googlevideo.com` now
  get several candidate addresses instead of one.
- Tests updated for the new filter format; `cargo test`: 162 passed, 0 failed,
  1 ignored.

## 1.5.7 — stalled-connection and dead-UDP auto-detection, more strategies
- Feedback on 1.5.6: video still did not load and Discord voice never connected
  over UDP. Two automatic mechanisms were added so the user does not have to
  configure anything.
- TCP stall detection: when a host already has a strategy but the browser keeps
  retransmitting the same ClientHello (same sequence number) with no server
  answer — the typical signature of a blocked video host — the host is marked
  escalated and re-probed with an expanded strategy set, and the held
  ClientHello is replayed with the new decision. Counted as `stall_reprobes`.
- Dead-UDP auto-fallback (`auto_block_stalled_udp`, on by default): outbound
  voice/game UDP flows are tracked; if a flow sends packets but never receives a
  reply within the stall window, its port is added to a drop list so further
  outbound UDP is dropped and the application falls back to TCP, where the
  ClientHello desynchronisation can help. Inbound replies mark a flow alive, so
  a working UDP path is never touched. Counted as `udp_blocked`.
- The WinDivert filter now also captures inbound UDP on the voice ports (so
  replies can be observed) while keeping the previous exact format when
  `udp_ports` is empty or `auto_block_stalled_udp` is off.
- `auto_probe_candidates` gained more split/disorder positions and fake
  combinations; a new `escalated_probe_candidates` superset (deeper positions,
  more segment-overlap variants, wider TTL sweep) is used for the re-probe.
- `cargo test`: 171 passed, 0 failed, 1 ignored.

## 1.5.8 — game UDP auto-detection, passive strategy confirmation, cache fix
- Feedback on 1.5.7: games were not detected at all (no port or traffic
  detection), Discord voice still would not connect, and YouTube loaded slowly
  because learned strategies were not reused.
- Game support: new `game_ports` config (Xbox 3074, STUN 3478-3479, Steam
  Remote 4379-4380, Blizzard/Quake 6112-6119, Unreal 7777-7788, Minecraft
  Bedrock 19132-19133, legacy Source 26000-26005, Steam/Source2 27000-27100)
  and `auto_detect_udp` (on by default) which captures all UDP in both
  directions, so a game or voice flow on any port is seen. Auto-detected ports
  use a conservative stall threshold (4 packets / 6 s) versus the fast one for
  explicit voice/game ports (2 packets / 4 s). Well-known service ports (DNS,
  DHCP, NTP, NetBIOS, STUN/mDNS, IPsec, OpenVPN) and loopback are never tracked
  or dropped.
- Passive strategy confirmation: the active probe may never confirm a strategy
  because its own ClientHello can be fingerprint-blocked by the DPI. A new
  background thread now confirms a strategy from real browser traffic: if a host
  whose ClientHello was modified stays stable (no retransmission) for 8 seconds,
  the strategy is cached for the host and its base domain, exactly like a probe
  success. A stalled host is removed from the pending set so a failing strategy
  is never cached.
- Cache fix: `remember` now saves the strategy for the exact host AND its base
  domain (it previously saved only the base domain), so `rr*---sn-*.googlevideo.com`
  hosts reuse the `googlevideo.com` strategy instead of re-probing.
- Added `FakeDataNoAck` (fake ClientHello without ACK) to the probe candidates.
- `cargo test`: 175 passed, 0 failed, 1 ignored.

## 1.5.9 — release rebuild
- Rebuilt release after v1.5.8 was published: version bump only (same code as
  1.5.8: game UDP auto-detection, passive strategy confirmation, cache fix),
  fresh `dist/obscura-local-1.5.9-windows-x64` folder and zip archive.
- `cargo test`: 175 passed, 0 failed, 1 ignored.

## 1.6.0 — new techniques (IP fragmentation), endpoint UDP blocking, escalation fix
- Feedback on 1.5.9: Discord, games and some sites still did not go through;
  either too few strategies or the wrong mechanism.
- New technique `ipfrag` (IPv4 and IPv6): the ClientHello packet is split into
  IP fragments, so a DPI that does not reassemble IP fragments never sees the
  SNI, while the server reassembles the original TCP segment (TLS transcript
  unchanged). Fragment sizes 24/16/32 in the fast set, 8/48/64 in the escalated
  set. The IPv4 header checksum is recalculated per fragment and the WinDivert
  checksum flags are cleared so the fragments are injected as built.
- New combinations: `fake-ttl-split`/`fake-ttl-disorder` (low-TTL fake followed
  by a split/disorder) and `fake-badseq-tlsrec` (badseq fake + two TLS
  records).
- UDP blocked-path detection is now per remote endpoint (`ip:port`) instead of
  per port: one dead server on a port (e.g. an unreachable game/STUN server)
  no longer drops every flow on that port. Google STUN (19302), STUN/TURN
  (3478/3479/5349) and SIP (5060/5061) are added to the well-known ports that
  are never tracked or blocked.
- Escalation is no longer permanent: a confirmed strategy clears the
  escalation state and a 30 s cooldown allows a host that stalls again to be
  re-probed with the expanded strategy set.
- `cargo test`: 183 passed, 0 failed, 1 ignored.

## 1.6.1 — Discord voice: UDP IP fragmentation + packet diagnostics
- Feedback on 1.6.0: Discord voice channels still do not connect.
- `ip_fragments` now supports UDP as well as TCP (IPv4 and IPv6, preserving
  the transport protocol in the IPv6 fragment header).
- New config `udp_ipfrag` (on by default): outgoing voice/game UDP packets are
  sent as IP fragments for the DTLS handshake (any DTLS record starting with
  0x16 0xfe) and for the first packet of a flow (STUN/IP discovery). A DPI that
  does not reassemble IP fragments never sees the DTLS handshake, while the
  server reassembles the original UDP datagram unchanged. Media packets
  (RTP/SRTP) are left untouched to keep the overhead low.
- UDP diagnostics: the first outbound voice/game packet and the first inbound
  reply are logged with their type (DTLS/STUN/RTP/UDP) and size, so the log
  shows how far the Discord voice handshake gets.
- Google STUN range 19302-19309 is treated as well-known and never tracked.
- `cargo test`: 189 passed, 0 failed, 1 ignored.

## 1.6.1.1 — DNS port fallback (port 5353 occupied by mDNS/browser)
- Feedback on 1.6.1: the log showed the DNS service failing with
  `cannot bind UDP on 127.0.0.1:5353 (os error 10013)` while YandexBrowser and
  msedgewebview2 held UDP 5353 (mDNS). The service died at startup, so the
  DNS part of the bypass never ran.
- `server::run` now binds the configured port first and falls back to the next
  free port (up to 8 attempts) for UDP or TCP, logging the fallback. The GUI
  shows the actual bound address when it differs from the configured one.
- The DPI bypass no longer depends on the DNS port being bindable.
- `cargo test`: 189 passed, 0 failed, 1 ignored.

## 1.6.2 — UDP fragmentation fixes from the 1.6.1 log
- Feedback on 1.6.1: Discord and games still did not work. The log showed
  hundreds of Steam game flows (27000-27100, 1300-byte packets) each logged
  "жду ответ" on every packet, no "получен ответ" lines, and no Discord voice
  UDP at all.
- Bug 1: a fragmented UDP packet returned before `note_udp_outbound`, so the
  flow was never registered: every following packet looked like the first one,
  was fragmented again and never tracked (no inbound logging, no stall
  blocking). The flow is now registered before fragmentation.
- Bug 2: `should_fragment_udp` fragmented the first packet of ANY flow, so
  each 1300-byte game datagram was split into ~55 IP fragments. Now only DTLS
  handshake records (0x16 0xfe) and STUN binding requests (0x00/0x01 0x01)
  are fragmented; game payloads and RTP/SRTP are left untouched.
- Bug 3: the flow table evicted an arbitrary HashMap key at 256 entries, so
  Steam's relay probing (hundreds of short flows) dropped live flows
  mid-way. It now evicts the least recently active flow at 512 entries.
- Multicast, broadcast (x.x.x.255) and unspecified destinations are not
  tracked: they never get a unicast reply (mDNS 239.192.152.143:6771 and
  Steam LAN discovery 172.22.239.255:27036 were being blocked).
- `cargo test`: 191 passed, 0 failed, 1 ignored.

## 1.6.3 — UDP voice desync (fake QUIC Initial) and voice flows are never dropped
- Feedback on 1.6.2: Discord voice and the game voice still did not work; the
  user pointed at the log line "UDP-поток(ы) 104.29.154.0:19321 — нет ответа
  (блокировка), исходящий UDP дропается, приложение перейдёт на TCP".
- The 1.6.2 log shows Discord voice on the Cloudflare edge range
  (104.29.x.x:19294-19344: 19321, 19329, 19337) and the game voice on 35501.
  The auto-blocker dropped those endpoints after 2 packets / 4 s with no
  reply, but voice has no TCP fallback: dropping it only killed voice chat.
- Voice ports (`udp_ports`) are no longer added to the drop list. A stalled
  voice flow logs one warning ("UDP не дропаю ... продолжаю попытки обхода")
  and keeps being tracked until a reply arrives; game/auto ports are still
  dropped to force a TCP fallback.
- `udp_ports` defaults now cover 19294-19344 (Cloudflare edge) plus
  50000-50099. Port 19302 is no longer "well-known" (it lies inside the
  Cloudflare voice range).
- New UDP desync: before a voice handshake packet (DTLS ClientHello 0x16 0xfe
  or STUN 0x00/0x01 0x01) the engine sends 6 fake QUIC v1 Initial datagrams
  (1200 bytes, same IP header and UDP ports, checksums recalculated) and then
  the real packet unchanged — zapret's
  `--dpi-desync=fake --dpi-desync-repeats=6 --filter-l7=discord,stun`.
  A stateful DPI classifies the flow as ordinary QUIC and lets the real
  handshake through; the voice server ignores the fake as invalid. Fakes are
  limited to the first 6 packets of a flow (`--dpi-desync-cutoff`); RTP/SRTP
  media and game payloads never get fakes or fragments.
- `udp_fake = true` by default; `udp_ipfrag` is now `false` by default (IP
  fragments are often dropped by Cloudflare edge DDoS protection) and remains
  as a fallback when `udp_fake` is off.
- New `packet::fake_udp_packet` builds the fake with valid IPv4/IPv6 lengths
  and UDP checksums (IPv4 and IPv6).
- `cargo test`: 200 passed, 0 failed, 1 ignored.

## 1.6.4 — UDP never dropped on stall, voice by payload, clean background shutdown
- Feedback on 1.6.3: Discord voice connected (35 ms) then jumped to 5000 ms,
  and games did not connect at all. Root cause: the stalled-UDP "auto-block"
  still dropped outbound UDP for non-voice ports after 2 packets / 4 s and
  remembered the endpoint in `udp_blocked` for the whole run. Games have no TCP
  fallback (connection dies), and Discord voice on ports outside
  `udp_ports` (Discord uses 50000-65535, the list only covered 50000-50099)
  was treated as a game flow: the handshake passed, then the media flow was
  dropped and latency jumped to 5000 ms.
- Stalled-UDP detection is now diagnostic only: a flow with no reply logs a
  warning and is counted in `stats.udp_stalled` (GUI «UDP-застой»); UDP is
  never dropped for a stalled flow. The permanent `udp_blocked` set is gone.
- Voice is recognised by payload (DTLS/STUN/RTP) in addition to the configured
  ports, so a voice flow on any port is never mistaken for a game flow.
- `udp_fake` / `udp_ipfrag` are applied independently of `auto_block_stalled_udp`
  (voice desync works even when stall detection is off).
- Clean exit: `DpiController` tracks and joins the engine, confirmation and
  monitor threads (monitor gets a short grace period and exits on its own if a
  probe is in flight); `Running::stop_and_wait` waits for the DNS service task
  to finish; `quit()` shuts down the tokio runtime, removes the tray icon and
  runs `verify_background_stopped()`, logging whether anything is still alive.
- `cargo test`: 204 passed, 0 failed, 1 ignored.

## 1.6.5 — flexible strategy rotation (Flowseal/zapret style)
- Service profiles: YouTube/googlevideo (zapret `fake,badseq,split/disorder`
  first, then `tlsrec`, md5sig/ts fakes, overlap/urgent), Discord
  (`split2`/`disorder2` first), generic set. New `[dpi] strategy_candidates`
  lets the user put custom concrete strategies first, like picking a Flowseal
  profile.
- Per-host rotation: a stalled host remembers the failed strategy and switches
  to the next profile candidate immediately on the retransmitted ClientHello
  (instead of re-probing the same set), skips already failed candidates, cycles
  after exhausting the list, and propagates the switch to the base domain and
  cached sibling subdomains (all `rr*.googlevideo.com` rotate together).
- A host cached as direct (`None`) is now checked for stalls too and gets a real
  bypass strategy when it starts stalling.
- Probing uses a bounded worker pool (max 6 parallel TLS probes per host) and
  a short preference grace so a higher-priority profile strategy wins when it
  also succeeds; this avoids dozens of simultaneous TLS connections to the same
  CDN node (Google throttling made YouTube load every other time). Sibling hosts
  wait for a running base-domain probe instead of starting their own.
- `cargo test`: 209 passed, 0 failed, 1 ignored.

## 1.6.6 — rotation storm fix (diagnosed from obscura.log)
- `obscura.log` from 1.6.5 showed hosts (`www.youtube.com`, `discord.com`,
  `cdn.discordapp.com`, `rr*.googlevideo.com`, ...) rotating through the whole
  profile every 5–20 s: a stall was reported after two ClientHello
  retransmissions, the strategy was switched on the retransmission, and 8 s
  later the passive confirmation marked it as working and reset the failed
  list — an endless loop that broke connections that were already working
  and made YouTube/Discord slow and unstable.
- Stall detection is more conservative: a stall is reported after three
  ClientHello retransmissions (instead of two).
- A strategy confirmed by real traffic is now sticky: one stalled connection
  keeps it (logged as INFO, not WARN), and the host rotates only after
  `STALLS_BEFORE_ROTATE_CONFIRMED = 3` stalled connections without a clean
  passive-confirmation window between them.
- Passive confirmation (`remember`) no longer clears the rotation failure
  list, no longer rewrites the base domain on every repeated confirmation, and
  only logs/updates `preferred` on a new confirmation; the cache is written to
  disk only when something changed.
- Sibling subdomains with their own confirmed strategy are no longer rotated
  when a neighbour rotates; an unconfirmed fallback is not shared to siblings
  that already have a strategy.
- `preferred` (learned for another host) no longer overrides the YouTube /
  Discord service profile order during probing.
- `Strategy::describe()` now includes the split position for fake+split /
  fake+disorder variants, so switching `fake-badseq-split:1` → `:2` is visible
  in the log instead of looking like switching to the same strategy.
- `cargo test`: 211 passed, 0 failed, 1 ignored.

## Next (not promised)
- Firewall leak protection, only after platform-specific tests.
- Packaging: installers, systemd unit hardening, autostart.
- Optional DNS-over-QUIC upstream.
- UDP voice/games: real RFC 9001 QUIC Initial fake, applying it to the first
  packets of voice/game flows (including ports like 35501), broader voice
  recognition, and inbound reply matching by local port (see `plan.md`).
- Per-host strategy overrides in the config; more fooling combinations if
  the network requires them.

## Not promised
No local-only design can provide a remote egress route or guarantee bypass of
IP/SNI/DPI filtering without an external network path.
