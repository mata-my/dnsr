# Changelog

All notable changes to dnsr are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2027-01-01

### Added
- Portable zero-copy DNS protocol library with message compression and extended errors.
- Authoritative server with NSEC and NSEC3 proofs, inline signing, and pre-encoded wire templates.
- Full DNS views with flat-arena CIDR prefix matching, shared zone sets, precompiled policy sets, unified resolution environment, cache isolation, conflict diagnostics, and simulator-vs-runtime equivalence tests.
- Multi-file BIND configuration migration library and auditor (feature-gated out of the serving daemon and guarded by workspace metadata verification) with exact view-membership zone-set partitioning, destination TSIG mismatch flagging, exact IPv4/IPv6 interval-subtraction residual probes, full vs partial shadowing classification, independent single-predicate-flip negative coverage checks across every selector type, interactive capped and opt-in full/custom probe qualification modes, scope-aware five-category directive classification, bounded include loading, provenance tracking, and live differential migration and multi-view interoperability checks against BIND 9, Knot DNS, NSD, and Unbound.
- Secondary replication with multi-primary checks, IXFR fallback, retryable expiry state machine, catalog zones, and ZONEMD.
- Durable dynamic updates with atomic persistence, rollback sync, deployment rollback, and composable serial policies.
- DNS-over-TLS and HTTP/1.1 keep-alive DNS-over-HTTPS listeners and per-endpoint pooled encrypted forwarding upstreams with explicit bootstrap modes, pinned addresses, extra CA roots, and two-phase atomic certificate reload, powered by pure-Rust cryptography across DNSSEC, TSIG, TLS 1.3/1.2 (hybrid post-quantum key exchange), and test certificates with zero activated C/native crypto crates (`ring`, `openssl`, `aws-lc`), enforced by workspace dependency verification.
- Sharded randomized-hash cache with typed isolation fields, pre-encoded wire templates, mixed-TTL expiry, and serve-stale support.
- Dedicated OS-thread multi-worker UDP listeners with Linux batched datagram and wildcard destination-IP reply I/O plus enlarged socket buffers.
- Protective policy engine with response-phase RPZ filtering, default CNAME cloaking defense, expanded IPv4 and IPv6 DNS rebinding protection, truncate, mirror, and DNS64.
- Equal-CPU benchmark harnesses (vs BIND 9.18.39 in-view and duplicated modes) including concurrent active-view UDP, clean detached-worktree alternating revision and RCODE-validated rotating four-way observability-isolation reproducibility checks (with decoupled global and per-view latency histograms and run validity classification), lifecycle-verified pure-Rust cryptography benchmarks (fresh and persistent DoT/DoH, DNSSEC sign/verify, signed AXFR, and live cert reload), large-scale migration auditor benchmarks (interactive vs full qualification up to 1,000 views and 100,000 CIDRs with merged disjoint interval overlap checks), binary digest provenance, controlled factorial scaling baselines, revision-verified reload/rollback and slow-upstream snapshot-reclamation soak qualification, fresh-subprocess memory measurements, and structured regression comparison.
- Fail-fast listener spawning with worker-health readiness checks, TCP half-close frame draining, unlimited default persistent TCP/DoT query limits with graceful FIN drain on explicit caps, sharded lock-free cache-line-aligned per-view Prometheus metrics with independent global and per-view counter and latency histogram toggles preserved across reloads and rollbacks, role-bound token-authenticated admin HTTPS endpoint with zeroized secrets, fail-closed access and redaction defaults, and secret-free recovery bundles.

[Unreleased]: https://github.com/mata-my/dnsr/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mata-my/dnsr/releases/tag/v0.1.0
