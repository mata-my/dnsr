# Changelog

All notable changes to dnsr are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Portable zero-copy DNS protocol library with message compression and extended errors.
- Authoritative server with views, NSEC and NSEC3 proofs, and inline signing.
- Secondary replication with IXFR fallback, expiry handling, catalog zones, and ZONEMD verification.
- Durable dynamic updates with atomic persistence, rollback sync, and composable serial policies.
- DNS-over-TLS and DNS-over-HTTPS listeners with two-phase atomic certificate reload.
- Sharded cache with mixed-TTL expiry, provenance tracking, and serve-stale support.
- Embedded forwarding resolver with failover, case randomization, and selective ECS.
- Protective policy engine with response-phase RPZ filtering, truncate, mirror, and DNS64.
- Response rate limiting, DNS Cookies, rebinding protection, and identity hiding.
- Traffic proxy with weighted routing, health-check recovery, and graceful draining.
- Authenticated HTTP admin command endpoint with fail-closed role enforcement and redacted diagnostics.
- Equal-CPU benchmark harness with PSS accounting, worker thread controls, and 1M-scale baselines.
