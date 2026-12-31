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
- Unified DNS request validation and frozen immutable service pipelines enforcing deterministic client admission regardless of profile count, explicit upstream resolver group selection with separate cache partitions, conditional forwarding overrides for more specific subzones, and query class and DNSSEC flag preservation.
- Named upstream forwarding groups, longest-suffix conditional forwarding rules, automatic per-group warm cache preservation across policy-only reloads and rollbacks, and full response section caching with strict authentic-data provenance rules.
- Atomic server configuration reloads with a single canonical candidate compiler, distinct publication and content revisions, unchanged zone snapshot reuse, compare-and-swap protection, rollback, and secret-free self-contained last-known-good bundles (`--lkg-path`) that recover from corrupted configs, zones, or RPZ files.
- Privacy-aware decision logging with configurable recording modes, lock-free skipping when inactive, opaque policy and RPZ rule identifiers, structured reason codes, IPv4 `/24` and IPv6 `/48` client redaction by default, and query-name and rule-identifier redaction.
- Opt-in operational HTTP endpoints (`/metrics`, `/readyz`, `/healthz`, and `/diagnostics/decisions`) with constant-time Bearer token authentication injected via environment variable (`DNSR_ADMIN_AUTH_TOKEN`) and required on non-loopback addresses.
- Comparative protocol benchmark suite against Hickory Proto, strict JSON evidence validation, automated dependency-boundary checking across optional features, daemon recovery and two-node acceptance tests, and a tested university campus deployment example.
