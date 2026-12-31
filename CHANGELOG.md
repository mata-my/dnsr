# Changelog

All notable changes to dnsr are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Portable `no_std` DNS protocol library with zero-copy decoding and compression.
- Authoritative DNS server with views, DNSSEC negative proofs, and zone transfers.
- Sharded DNS cache with per-record mixed-TTL expiry and serve-stale support.
- Embedded forwarding resolver with failover, flag preservation, and AD provenance checks.
- Protective policy engine with RPZ triggers, allowlist exceptions, and extended errors.
- Traffic proxy with weighted routing, health-check cooldown recovery, and graceful draining.
- Hot-reloadable daemon with rollback, SOA serial policies, and self-contained recovery bundles.
- Opt-in HTTP metrics, health, and privacy-redacted diagnostics with Bearer authentication.
- Runnable enterprise deployment example, multi-process failover tests, and server benchmarks.
- Multi-worker UDP listeners, pooled sockets, zero-alloc exact hits, and load generator.
