# dnsr

[![CI](https://github.com/mata-my/dnsr/actions/workflows/ci.yml/badge.svg)](https://github.com/mata-my/dnsr/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg)](Cargo.toml)

dnsr is a modular DNS infrastructure framework written in Rust.
It provides reusable protocol libraries, embedded resolution, authoritative and recursive servers, protective DNS filtering, traffic proxying, operational endpoints, and deterministic testing tools.

Maintained under the **Malaysia AI Technical Alliance (MATA)** and licensed under **Apache-2.0**.

## Highlights

- **Authoritative DNS:** RFC 1034/1035 query engine with isolated client views, RFC 4035 NSEC and RRSIG negative proofs for DNSSEC OK requests, and streaming RFC 5936 AXFR, condensed RFC 1995 IXFR, RFC 1996 NOTIFY, and RFC 8945 TSIG transfers.
- **Protective forwarding and policy:** Multi-group upstream forwarding with server-failure failover, RFC 8767 serve-stale answers, longest-suffix conditional routing, client admission control, RPZ triggers, block/allowlist precedence, and RFC 8914 extended error codes.
- **Safe operations:** Atomic configuration reloads with cache reuse across compatible changes, unchanged zone snapshot reuse, compare-and-swap reload protection, rollback to the prior revision, and secret-free self-contained last-known-good bundle recovery (`--lkg-path`).
- **Diagnostics and metrics:** Opt-in operational HTTP endpoints (`/metrics`, `/readyz`, `/healthz`, and redacted `/diagnostics/decisions`) with Bearer token protection required on non-loopback bindings and zero impact on query handling when disabled.
- **Portable core:** `dnsr-proto` compiles with `no_std` and `alloc` without async runtimes, sockets, or filesystem dependencies.

## Architecture

dnsr is organized into strict acyclic layers with runtime-independent protocol types and immutable serving snapshots.

```mermaid
flowchart BT
    Proto["Protocol types & wire codecs"] --> Net["Transport & exchange"]
    Proto --> Zone["Zones & snapshots"]
    Proto --> Dnssec["DNSSEC & TSIG"]
    Proto --> Cache["Cache & policy"]
    Net --> Engines["DNS engines"]
    Zone --> Engines
    Dnssec --> Engines
    Cache --> Engines
    Engines --> Service["Service pipelines"]
    Service --> Runtime["Runtime & observability"]
    Runtime --> Apps["Applications & facade"]
```

Read [docs/architecture/overview.md](docs/architecture/overview.md), [docs/architecture/dependency-rules.md](docs/architecture/dependency-rules.md), and [docs/adr/README.md](docs/adr/README.md) for the full design.

## Workspace packages (21)

| Package | Role |
|---|---|
| `dnsr-proto` | Core DNS names, labels, TTLs, RFC 1982 serials, wire codecs, EDNS(0), and record data (`no_std` + `alloc`) |
| `dnsr-net` | Transport contracts, RFC 7766 TCP framing and pipelining, dual-protocol UDP/TCP transport, and shared sync/async server loops |
| `dnsr-zone` | Master file parser and writer, validator, canonical snapshots, diffs, and hash-indexed zone catalog |
| `dnsr-dnssec` | RFC 4034/4035 validation (`ring`), trust anchors with DS matching, and RFC 8945 TSIG |
| `dnsr-cache` | Sharded positive, RFC 2308 negative, RFC 9520 failure, and RFC 8767 serve-stale caches with global caps and validation metadata |
| `dnsr-policy` | Exact, suffix, and CIDR policy compiler, RPZ parser, RFC 8914 extended errors, and atomic reload |
| `dnsr-resolver` | Embedded forwarding resolver preserving query class and DNSSEC flags, with failover, search domains, coalescing, and shared-cache reuse |
| `dnsr-authoritative` | Authoritative query engine, views, RFC 4035 negative proofs, streaming AXFR/IXFR/NOTIFY, and server handle |
| `dnsr-recursor` | Experimental iterative recursor with RFC 9156 query-name minimisation, UDP-to-TCP fallback, and validation-aware caching |
| `dnsr-proxy` | Backend pools, health checks, half-open cooldown recovery, admission quotas, failover, and graceful draining |
| `dnsr-service` | Canonical request validation, frozen sync/async service pipelines, conditional forwarding, admission control, and privacy-aware decision logs |
| `dnsr-observe` | Lock-free metrics registry, bounded operational events, and Prometheus text exposition |
| `dnsr-server` | Versioned TOML configuration, atomic reloads, rollback, last-known-good persistence, named upstream groups, and opt-in HTTP endpoints |
| `dnsr-axp` | Experimental administrative command contracts, role-based access control, and redacted diagnostics |
| `dnsr` | Feature-gated public library facade |
| `dnsr-cli` | `dnsr` command-line tool (`query`, `zone`, `policy`, `resolve`, `version`) |
| `dnsrd` | Standalone DNS server daemon with hot reloads (`SIGHUP`) and graceful shutdown (`SIGTERM`) |
| `dnsr-testkit` | Deterministic virtual clock, PRNG, event recorder, and resource budget helpers |
| `dnsr-conformance` | RFC registry, obligation ledger, strict JSON evidence validator, and scoreboard generator |
| `dnsr-bench` | Benchmark binaries (`proto_bench`, `proto_compare_bench`, `zone_bench`, `auth_bench`, `policy_bench`) |
| `dnsr-xtask` | Governance automation (`check-deps`, `check-ledger`, `check-evidence`, `scoreboard`, `verify`) |

## Project status

Published status, conformance, and benchmark tables reflect recorded evidence only. Unmeasured workloads stay blank (—).

### Component status

Source of truth: [coverage/capabilities/readiness.toml](coverage/capabilities/readiness.toml).

| Component | Version | Status | Notes |
|---|---:|---|---|
| Protocol types | 0.1.0 | Wire-verified | Differential interop against Hickory Proto 0.24.4 |
| Wire codecs | 0.1.0 | Wire-verified | Bidirectional wire interop against Hickory Proto 0.24.4 |
| Transport and client | 0.1.0 | In progress | Loopback UDP, TCP, and dual-protocol tests pass; external server interop pending |
| Zone infrastructure | 0.1.0 | In progress | Automated tests pass; BIND/Knot/NSD interop pending |
| Authoritative server | 0.1.0 | Wire-verified | Live BIND `dig` interop verified, including RFC 4035 NSEC and RRSIG negative proofs |
| Secondary and transfers | 0.1.0 | In progress | Streaming AXFR, IXFR, NOTIFY, and TSIG loopback tests pass; external server interop pending |
| Embedded resolver | 0.1.0 | In progress | Failover, query-flag preservation, and cache-reuse tests pass; external interop pending |
| Protective policy | 0.1.0 | In progress | Automated tests, RPZ parsing, and benchmarks pass; external interop pending |
| DNSSEC and recursion | 0.1.0 | Experimental | Simulated-hierarchy and loopback fallback tests pass; Unbound/PowerDNS interop pending |
| Traffic proxy | 0.1.0 | In progress | Health recovery, admission, and failover tests pass; external interop pending |
| Observability | 0.1.0 | In progress | Lock-free metrics, bounded events, Prometheus export, and HTTP `/metrics` pass |
| Server runtime and daemon | 0.1.0 | In progress | Forwarding groups, admission control, rollback, last-known-good recovery, and daemon tests pass |
| Admin contracts | 0.1.0 | Early | Command contracts and role checks only; no live external provider wired |

### RFC conformance ledger

Source of truth: [coverage/rfc/registry.toml](coverage/rfc/registry.toml) and [coverage/rfc/obligations.toml](coverage/rfc/obligations.toml).

Current recorded ledger: **10 verified** and **15 tested** out of **25 tracked obligations** across **35 registered RFCs**.
These counts measure only the recorded obligations in `obligations.toml`, not complete RFC suite compliance.

Run governance checks and generate the live scoreboard locally:

```bash
cargo xtask check-deps
cargo xtask check-ledger
cargo xtask check-evidence
cargo xtask scoreboard
cargo xtask verify
```

### Comparative benchmarks

Recorded evidence covers wire and protocol microbenchmarks against Hickory Proto 0.24.4 ([coverage/evidence/r4-proto-vs-hickory.json](coverage/evidence/r4-proto-vs-hickory.json), commit `0802ff2`, 50,000 iterations per sample, 5,000 warm-up iterations, 5 alternating A/B repetitions, pre-timing equivalence checked).
Full-server competitor measurements remain unrecorded (—). See [benchmarks/README.md](benchmarks/README.md).

| Workload | Comparison | dnsr median | Hickory Proto median | Ratio |
|---|---|---:|---:|---:|
| Presentation name parse | Owned vs owned | 49.9 ns | 529.1 ns | 10.59x |
| Wire name parse (zero-copy) | Borrowed vs owned | 6.6 ns | 43.3 ns | 6.57x |
| Wire name parse (owned) | Owned vs owned | 18.0 ns | 45.5 ns | 2.53x |
| Case-insensitive name compare | Owned vs owned | 38.0 ns | 184.4 ns | 4.86x |
| Small query decode (zero-copy) | Borrowed vs owned | 37.2 ns | 151.2 ns | 4.07x |
| Small query decode (owned) | Owned vs owned | 126.7 ns | 153.6 ns | 1.21x |
| Compressed response decode (zero-copy) | Borrowed vs owned | 165.6 ns | 630.0 ns | 3.80x |
| Compressed response decode (owned) | Owned vs owned | 640.0 ns | 593.8 ns | 0.93x |
| Compressed multi-record encode | Caller buffer vs alloc | 535.1 ns | 632.2 ns | 1.18x |

Full-server competitor matrix (unmeasured entries stay blank):

| Workload | dnsr | BIND | Knot | Unbound | PowerDNS | Hickory | Ratio |
|---|---:|---:|---:|---:|---:|---:|---:|
| Wire decode (owned) | 640.0 ns | — | — | — | — | 593.8 ns | 0.93x |
| Wire encode | 535.1 ns | — | — | — | — | 632.2 ns | 1.18x |
| Authoritative UDP | — | — | — | — | — | — | — |
| Authoritative TCP | — | — | — | — | — | — | — |
| Cached resolution | — | — | — | — | — | — | — |
| Zone compilation | — | — | — | — | — | — | — |
| Zone memory | — | — | — | — | — | — | — |
| Reload latency | — | — | — | — | — | — | — |

## Quick start

```bash
git clone https://github.com/mata-my/dnsr.git
cd dnsr

cargo check -p dnsr-proto --no-default-features --locked
cargo nextest run --workspace --all-targets --all-features --locked
cargo nextest run -p dnsr-authoritative --features server --test dig_interop --run-ignored all --locked
cargo test --workspace --doc --locked
cargo xtask verify

# CLI and daemon entry points
cargo run -p dnsr-cli -- --help
cargo run -p dnsr-cli -- query example.com --server 127.0.0.1 --port 5353 --type A
cargo run -p dnsr-cli -- zone --help
cargo run -p dnsr-cli -- policy --help
cargo run -p dnsr-cli -- resolve --help
cargo run -p dnsrd -- --check --config /path/to/dnsrd.toml
DNSR_ADMIN_AUTH_TOKEN="replace-with-random-token" \
  cargo run -p dnsrd -- --config /path/to/dnsrd.toml --lkg-path /var/lib/dnsr/dnsrd-lkg.toml
```

Start from the tested campus deployment starter in [examples/university/README.md](examples/university/README.md) (local zone, named upstream groups, split-horizon conditional forwarding, separated client cache partitions, RPZ rules, and automatic last-known-good recovery).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.
Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE) or <https://www.apache.org/licenses/LICENSE-2.0>).
