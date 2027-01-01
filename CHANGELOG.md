# Changelog

All notable changes to dnsr are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Portable zero-copy DNS protocol library with message compression and extended errors.
- Authoritative server with NSEC and NSEC3 proofs, inline signing, and pre-encoded wire templates.
- Full DNS views with flat-arena CIDR prefix matching, shared zone sets, precompiled policy sets, unified resolution environment, cache isolation, conflict diagnostics, and simulator-vs-runtime equivalence tests.
- Multi-file BIND configuration migration library and auditor (feature-gated out of the serving daemon) with exact view-membership zone-set partitioning, selector behavioural equivalence checks, scope-aware five-category directive classification, bounded include loading, provenance tracking, and live multi-view differential interoperability checks against BIND 9, Knot DNS, NSD, and Unbound.
- Secondary replication with multi-primary checks, IXFR fallback, retryable expiry state machine, catalog zones, and ZONEMD.
- Durable dynamic updates with atomic persistence, rollback sync, deployment rollback, and composable serial policies.
- DNS-over-TLS and DNS-over-HTTPS listeners with two-phase atomic certificate reload.
- Sharded randomized-hash cache with typed isolation fields, pre-encoded wire templates, mixed-TTL expiry, and serve-stale support.
- Dedicated OS-thread multi-worker UDP listeners with Linux batched datagram and wildcard destination-IP reply I/O plus enlarged socket buffers.
- Protective policy engine with response-phase RPZ filtering, default CNAME cloaking defense, expanded IPv4 and IPv6 DNS rebinding protection, truncate, mirror, and DNS64.
- Equal-CPU 4-way 20-view benchmark harness (vs BIND 9.18.39 `in-view` and duplicated modes) including concurrent 8-active-view UDP, controlled factorial scaling baselines, operational soak qualification runner, fresh-subprocess memory measurements, and structured regression comparator.
- Fail-fast listener spawning with worker-health readiness checks, TCP half-close frame draining, unlimited default persistent TCP/DoT query limits with graceful FIN drain on explicit caps, lock-free cache-line-aligned per-view Prometheus metrics and bounded latency histograms preserved across reloads and rollbacks, role-bound token-authenticated admin HTTPS endpoint with zeroized secrets, fail-closed access and redaction defaults, and secret-free recovery bundles.
