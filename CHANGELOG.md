# Changelog

All notable changes to dnsr are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Portable zero-copy DNS protocol library with message compression and extended errors.
- Authoritative server with NSEC and NSEC3 proofs, inline signing, and pre-encoded wire templates.
- Full DNS views matching source, destination, verified TSIG keys, and recursion with shared zone sets, composable policy sets, and conflict diagnostics.
- Deterministic offline and live query simulator with side-by-side view comparison over CLI and admin API.
- Secondary replication with multi-primary checks, IXFR fallback, retryable expiry state machine, catalog zones, and ZONEMD.
- Durable dynamic updates with atomic persistence, rollback sync, deployment rollback, and composable serial policies.
- DNS-over-TLS and DNS-over-HTTPS listeners with two-phase atomic certificate reload.
- Sharded randomized-hash cache with pre-encoded wire templates, mixed-TTL expiry, and serve-stale support.
- Dedicated OS-thread multi-worker UDP listeners with Linux batched datagram I/O and enlarged socket buffers.
- Protective policy engine with response-phase RPZ filtering, truncate, mirror, and DNS64.
- Response rate limiting, DNS Cookies, rebinding protection, identity hiding, and traffic proxy.
- Equal-CPU benchmark harness with continuous in-load PSS sampling, live million-rule and concurrent-update benchmarks, and authenticated HTTP admin endpoint.
