# Changelog

All notable changes to dnsr are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Portable zero-copy DNS protocol library with message compression and extended errors.
- Authoritative server with NSEC and NSEC3 proofs, inline signing, and pre-encoded wire templates.
- Full DNS views matching source, wildcard UDP destination IP on Linux, verified TSIG keys, and recursion with shared zone sets, precompiled policy sets, default cache isolation, and conflict diagnostics.
- Unified zero-I/O resolution decision engine with simulator-vs-runtime equivalence tests, dual-mode view comparison over CLI and admin API, and read-only BIND configuration migration audit.
- Live multi-view differential interoperability suite against installed BIND 9 alongside Knot DNS, NSD, and Unbound checks.
- Secondary replication with multi-primary checks, IXFR fallback, retryable expiry state machine, catalog zones, and ZONEMD.
- Durable dynamic updates with atomic persistence, rollback sync, deployment rollback, and composable serial policies.
- DNS-over-TLS and DNS-over-HTTPS listeners with two-phase atomic certificate reload.
- Sharded randomized-hash cache with typed isolation fields, pre-encoded wire templates, mixed-TTL expiry, and serve-stale support.
- Dedicated OS-thread multi-worker UDP listeners with Linux batched datagram I/O and enlarged socket buffers.
- Protective policy engine with response-phase RPZ filtering, default CNAME cloaking defense, expanded IPv4 and IPv6 DNS rebinding protection, truncate, mirror, and DNS64.
- Equal-CPU benchmark harness with continuous in-load PSS sampling, live million-rule, concurrent-update, and multi-view scaling benchmarks, plus role-bound token-authenticated admin HTTPS endpoint with zeroized secrets, fail-closed defaults, and secret-free recovery bundles.
