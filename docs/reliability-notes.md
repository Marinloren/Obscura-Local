# Reliability notes

## Fixed in 0.9

The UDP reply path now sends responses from the same socket that received the
query. Previously, a newly bound ephemeral socket was used for the reply, which
could cause clients to reject the response because its source port did not match
the DNS server port they queried.

## Fixed in 1.0

1. Cache TTL is derived from each resource record; negative answers use the SOA
   minimum TTL capped at 3600 seconds.
2. Shutdown is cancellation-aware: a watch channel stops the accept loops, and
   the service reports its bound address or the bind error before the GUI shows
   it as running.
3. Resolver health and backoff are per endpoint; a failing resolver no longer
   blocks the pool, and endpoints are ordered by remaining backoff.
4. System DNS changes are gated on a saved snapshot, explicit confirmation and
   restore-on-exit; a watchdog probes the proxy and rolls back after repeated
   probe failures.
5. The DNS parser rejects pointer loops, out-of-bounds pointers, truncated
   labels and mismatched question sections.

## Remaining work

1. DNSSEC validation using a maintained validating resolver/library before
   claiming DNSSEC support.
2. Firewall leak protection, only after platform-specific tests.
3. Longer soak tests of the watchdog on Windows and Linux.
4. Optional DNS-over-QUIC upstream.

## Follow-up hardening (working tree)

The current development pass adds several defensive fixes that still need a
Windows build and integration testing before release:

1. Resolver ordering now retains the original endpoint index. Previously, a
   reordered health-state list could be paired with the wrong upstream URL.
2. All upstream transports share an outer request deadline; DoT TCP connect,
   TLS handshake and response reads can no longer wait indefinitely.
3. Plain UDP resolver exchanges and the port-53 diagnostic connect their UDP
   socket to the expected peer, so unrelated datagrams are filtered by the OS.
4. DNS placeholder detection is narrowed to documentation-only IPv4 ranges;
   private IPv4 and IPv6 ULA addresses are not automatically treated as
   sinkholes.
5. The DNS service rejects excess work before spawning a task. Previously,
   unbounded tasks could accumulate while waiting for the concurrency semaphore.
6. System DNS application is family-aware and transactional: failures trigger
   rollback, and incomplete restoration retains the recovery snapshot.

These changes are not yet marked released. The current execution environment
has no Rust toolchain, so `cargo fmt`, `cargo test` and Windows-target builds
must be run on a machine with Rust installed before this revision is considered
verified.
