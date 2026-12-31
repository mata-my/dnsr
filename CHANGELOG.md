# Changelog

All notable changes to dnsr are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Portable zero-copy DNS protocol library with message compression and extended errors.
- Authoritative server with views, NSEC and NSEC3 proofs, and inline signing.
- Automated secondary replication, catalog zones, ZONEMD verification, and dynamic updates.
- DNS-over-TLS and DNS-over-HTTPS listeners with zero-downtime certificate reload.
- Sharded cache with mixed-TTL expiry, provenance tracking, and serve-stale support.
- Embedded forwarding resolver with failover, case randomization, and selective ECS.
- Protective policy engine with response-phase RPZ filtering, truncate, mirror, and DNS64.
- Response rate limiting, DNS Cookies, rebinding protection, and identity hiding.
- Traffic proxy with weighted routing, health-check recovery, and graceful draining.
- Hot-reloadable daemon with rollback, self-contained recovery bundles, and live admin backend.
- Opt-in HTTP metrics, health, and privacy-redacted diagnostics with Bearer authentication.
- Multi-worker UDP listeners, reload-under-load verification, benchmarks, and live server interop.
