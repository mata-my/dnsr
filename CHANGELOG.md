# Changelog

All notable changes to dnsr are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Modular 21-package Rust workspace with a `no_std`-compatible protocol core, async UDP and TCP transports, zone parsing and immutable snapshots, DNSSEC and TSIG support, sharded caching, protective policy and RPZ matching, embedded resolution, authoritative serving, experimental iterative recursion, traffic proxying, service pipelines, observability, server runtime, operator CLI, standalone daemon, and governance tooling.
- Authoritative DNS server supporting isolated client views, RFC 4035 NSEC and RRSIG negative proofs on DNSSEC OK queries, and live wire interoperability verified against BIND `dig`.
- Secondary zone transfers supporting lazy frame-by-frame AXFR streaming, condensed IXFR with AXFR fallback, NOTIFY handling, and RFC 8945 TSIG authentication and multi-message chaining.
- Sharded positive, negative, failure, and serve-stale DNS cache enforcing global entry and memory caps while preserving DNSSEC validation metadata and trust-anchor generations across cache hits.
- Protective DNS policy engine and response policy zone parser with exact, suffix, and CIDR scoping, allowlist exceptions, and RFC 8914 extended error codes emitted only when the client advertised EDNS.
- Combined UDP and TCP transport and experimental iterative recursor with query-name minimisation, truncated-response TCP fallback verified over loopback sockets, and overflow-safe overall deadlines.
- Traffic proxy with weighted and latency-aware routing, bounded admission quotas, graceful draining, and cancel-safe half-open health-check cooldown recovery.
- Unified DNS request validation and frozen immutable service pipelines enforcing client admission control, preserving query class and DNSSEC flags across forwarding, and preventing silent forwarding of unmatched clients.
- Named upstream forwarding groups, longest-suffix conditional forwarding rules, and automatic per-group warm cache preservation across policy-only reloads and rollbacks.
- Atomic server configuration reloads distinguishing publication and content revisions, reusing unchanged zone snapshots, protecting against compare-and-swap conflicts, supporting rollback, and persisting last-known-good snapshots for recovery from corrupted primary configs.
- Privacy-aware decision logging with configurable recording modes, lock-free skipping when inactive, IPv4 `/24` and IPv6 `/48` client redaction by default, and optional query-name redaction.
- Opt-in operational HTTP endpoints (`/metrics`, `/readyz`, `/healthz`, and `/diagnostics/decisions`) with constant-time Bearer token authentication required on non-loopback addresses and redacted secret formatting.
- Comparative protocol benchmark suite against Hickory Proto, strict JSON evidence validation, automated dependency-boundary checking across optional features, and end-to-end daemon and enterprise integration tests.
