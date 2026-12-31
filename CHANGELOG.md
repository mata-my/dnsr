# Changelog

All notable changes to `dnsr` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Complete 21-package workspace covering protocol types and wire codecs, async transports and shared server loops, zone parsing and immutable snapshots, DNSSEC validation and transaction signatures, sharded caching, protective policy and RPZ matching, embedded resolution, authoritative serving, secondary replication (AXFR, IXFR, NOTIFY, TSIG), iterative recursion with query-name minimisation, traffic proxying, service composition, observability, server runtime, administrative contracts, public facade, CLI utility, standalone daemon, testkit, conformance tooling, benchmarks, and workspace governance.
- Operator CLI supporting query, zone, policy, resolve, and version commands, plus standalone authoritative daemon supporting dry-run config checks, hot reloads on hangup signal, and graceful termination.
- Differential wire interoperability suite against Hickory Proto, live wire interoperability suite against BIND `dig` (gated in CI on a dedicated Linux job), daemon lifecycle end-to-end tests, and concurrent authoritative soak tests.
- Comparative protocol benchmark suite measuring presentation parsing, wire decoding, case-insensitive comparison, and compressed response encoding with warm-up iterations, alternating execution order, and pre-timing equivalence checks.
- Strict JSON evidence schema validation in the conformance tool and a new evidence-checking governance command wired into workspace verification.
- Authenticated denial of existence for signed authoritative responses under DNSSEC OK requests, emitting negative SOA, NSEC, and covering signature records across nodata, nonexistent-domain, wildcard, and delegation paths.
- Hash-indexed zone catalog providing ancestor-walk lookup independent of catalog size, indexed NSEC predecessor lookup, and sharded caching reducing lock contention across concurrent reads and writes.
- Atomic serving snapshots with monotonic revision numbers, zone generation continuity across reloads, compare-and-swap reload protection, rollback to the prior snapshot, and real Unix-epoch timestamps on operational events.
- Async transport server handler dispatching UDP queries on bounded background tasks so slow upstream forwarding never stalls the receive loop, while keeping the synchronous authoritative path inline.
- Async service pipeline uniting client network profiles, protective policy and response policy zone enforcement, RFC 8914 extended error codes (emitted only when the client advertised EDNS), local authoritative zone dispatch, forwarding resolution with serve-stale support, and a bounded secret-free decision log.
- Protective forwarding configuration, client policy profiles with block and allowlist precedence, optional response policy zone loading, and opt-in operational HTTP endpoints (`/metrics`, `/readyz`, `/healthz`, and `/diagnostics/decisions`) in the standalone server daemon, verified by an end-to-end loopback integration test.

### Fixed
- Workspace dependency default-feature inheritance for strict MSRV 1.95 locked builds across all 21 packages.
- Preserved DNSSEC validation metadata across positive and negative cache hits with trust-anchor generation tracking, trust-anchor delegation checks across all covered record types, and RFC 1982 signature expiration enforcement.
- Rejected restart-required configuration changes (listeners, connection limits, timeouts, observability, and schema version) during live reloads while preserving the active runtime and recording failed reload metrics.
- Consolidated duplicate UDP and TCP listener, framing, concurrency, timeout, and shutdown loops into a single shared transport server engine, adding optional TCP AXFR serving to the server runtime.
- Reclassified transport obligations to tested status until client-side interoperability runs against an independent external server, and aligned README, readiness, and evidence ledgers with verified repository state.
- Enforced aggregate cache entry and memory caps across shards instead of relying solely on per-shard limits, eliminated response reparsing in the authoritative service adapter, and extended workspace dependency checks to cover inactive optional and feature-gated dependencies.
- Added UDP truncation fallback to TCP and an overflow-safe overall deadline in the iterative recursor, response-code failover on server failure and refusal in the embedded resolver, and cancel-safe half-open cooldown recovery in the traffic proxy.
