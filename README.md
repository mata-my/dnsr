# dnsr

[![CI](https://github.com/mata-my/dnsr/actions/workflows/ci.yml/badge.svg)](https://github.com/mata-my/dnsr/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg)](Cargo.toml)

`dnsr` is a modular DNS infrastructure framework written in Rust.
It provides reusable DNS libraries, embedded resolution, authoritative and recursive servers, protective DNS, traffic management, diagnostics, and deterministic testing infrastructure.

Maintained under the **Malaysia AI Technical Alliance (MATA)** and licensed under **Apache-2.0**.

## Architecture

`dnsr` uses a ten-layer dependency architecture (`L0` through `L9`) with zero dependency cycles, runtime-independent protocol types, and atomic immutable serving snapshots.

```mermaid
flowchart BT
    L0["L0 · Fundamental types & limits"] --> L1["L1 · Wire format & records"]
    L1 --> L2["L2 · Transport & exchange"]
    L1 --> L3["L3 · Zones & publication"]
    L1 --> L4["L4 · DNSSEC & TSIG"]
    L1 --> L5["L5 · Cache & policy"]
    L2 --> L6["L6 · DNS engines"]
    L3 --> L6
    L4 --> L6
    L5 --> L6
    L6 --> L7["L7 · Service composition"]
    L7 --> L8["L8 · Runtime & observability"]
    L8 --> L9["L9 · Applications & facade"]
```

Read [docs/architecture/overview.md](docs/architecture/overview.md), [docs/architecture/dependency-rules.md](docs/architecture/dependency-rules.md), and [docs/adr/README.md](docs/adr/README.md) for the full design.

## Workspace packages (21)

| Package | Layer | Readiness | Role |
|---|---|---|---|
| `dnsr-proto` | L0/L1 | `R3` | `no_std + alloc` names, labels, TTL, RFC 1982 serials, wire codecs, EDNS(0), RDATA |
| `dnsr-net` | L2 | `R2` | Transport contracts, RFC 7766 TCP framing/pipelining, UDP/TCP client, sync `DnsServerHandler` and async `AsyncDnsServerHandler` `BoundDnsServer` engine |
| `dnsr-zone` | L3 | `R2` | Master file parser/writer, validator, canonical `ZoneSnapshot`, `ZoneDiff`, O(L) `ZoneCatalog` |
| `dnsr-dnssec` | L4 | `R2` | RFC 4034/4035 validation (`ring`), trust anchors with DS matching, RFC 8945 TSIG |
| `dnsr-cache` | L5 | `R2` | Sharded positive, RFC 2308 negative, RFC 9520 failure, and RFC 8767 serve-stale caches with validation metadata |
| `dnsr-policy` | L5 | `R2` | Exact/suffix/CIDR policy compiler, RPZ parser, RFC 8914 EDE codes, atomic reload |
| `dnsr-resolver` | L6 | `R2` | Embedded stub/forwarding resolver, failover, search domains, in-flight coalescing |
| `dnsr-authoritative` | L6 | `R3` | Authoritative query engine, views, RFC 4035 `NSEC`+`RRSIG` proofs, AXFR/IXFR/NOTIFY, server handle |
| `dnsr-recursor` | L6 | `R2` | Experimental iterative recursor with RFC 9156 QNAME minimisation and validation-aware caching |
| `dnsr-proxy` | L6 | `R2` | Backend pools, health checks, admission quotas, failover, graceful draining |
| `dnsr-service` | L7 | `R2` | Runtime-independent `QueryService`, `AsyncQueryService`, `DnsPipeline` (policy/RPZ + auth + forwarding), and bounded `DecisionLog` |
| `dnsr-observe` | L8 | `R2` | Lock-free metrics registry, bounded operational events, Prometheus exposition |
| `dnsr-server` | L8 | `R2` | Versioned TOML config, atomic `ServingSnapshot` with CAS reload and rollback, protective forwarding, profiles/RPZ, optional TCP AXFR, and opt-in HTTP endpoints |
| `dnsr-axp` | L9 | `R1` | Experimental admin command contracts, RBAC, capability inventory, redacted diagnostics |
| `dnsr` | L9 | `R2` | Feature-gated public library facade |
| `dnsr-cli` | L9 | `R2` | `dnsr` CLI utility (`query`, `zone`, `policy`, `resolve`, `version`) |
| `dnsrd` | L9 | `R2` | Standalone DNS daemon (`[forwarding]`, `[[profiles]]`, opt-in `/metrics`, `/readyz`, `/healthz`, `/diagnostics/decisions`, `SIGHUP` reload, `SIGTERM` exit) |
| `dnsr-testkit` | Cross-cutting | `R1` | `VirtualClock`, `DeterministicRng`, `EventRecorder`, `ResourceBudget` |
| `dnsr-conformance` | Cross-cutting | `R2` | RFC registry, obligation ledger, strict JSON evidence validator, scoreboard generator |
| `dnsr-bench` | Cross-cutting | `R2` | Benchmark binaries (`proto_bench`, `proto_compare_bench`, `zone_bench`, `auth_bench`, `policy_bench`) |
| `dnsr-xtask` | Cross-cutting | `R2` | Governance automation (`check-deps`, `check-ledger`, `check-evidence`, `scoreboard`, `verify`) |

## Engineering scoreboard

Published readiness, conformance, and benchmark tables track recorded evidence only. Unmeasured values stay blank (`—`).

### Component readiness

Source of truth: [coverage/capabilities/readiness.toml](coverage/capabilities/readiness.toml).

| Component | Version | Readiness | Notes |
|---|---:|---|---|
| Protocol (`L0` types) | `0.1.0` | `R3` Interoperable | Differential interop vs `hickory-proto 0.24.4` (`DNSR-PROTO-003`/`005` remain `tested`) |
| Protocol (`L1` wire) | `0.1.0` | `R3` Interoperable | Bidirectional wire interop vs `hickory-proto 0.24.4` |
| Transport & Client (`L2`) | `0.1.0` | `R2` Tested | Loopback tests pass; client interop against an independent external server is pending |
| Zones (`L3`) | `0.1.0` | `R2` Tested | Automated tests pass; BIND/Knot/NSD interop is pending |
| Authoritative (`L6`) | `0.1.0` | `R3` Interoperable | Live `/usr/bin/dig` wire interop verified; RFC 4035 `NSEC`+`RRSIG` proofs under `DO=1` |
| Secondary & Transfers (`L6`) | `0.1.0` | `R2` Tested | Loopback AXFR/IXFR/NOTIFY/TSIG tests pass; BIND/Knot/NSD interop is pending |
| Embedded Resolver (`L6`) | `0.1.0` | `R2` Tested | Loopback tests pass; independent interop is pending |
| Protective Policy (`L5`) | `0.1.0` | `R2` Tested | Automated tests and `policy_bench` pass; independent interop is pending |
| DNSSEC & Recursion (`L4`/`L6`) | `0.1.0` | `R2` Tested (Experimental) | Simulated-hierarchy tests pass; Unbound/PowerDNS interop is pending |
| Traffic Proxy (`L6`) | `0.1.0` | `R2` Tested | Automated tests pass; `dnsdist` interop is pending |
| Observability (`L8`) | `0.1.0` | `R2` Tested | Metrics, bounded event queue, Prometheus renderer, and live HTTP `/metrics` endpoint pass tests |
| Server Runtime & Daemon (`L8`/`L9`) | `0.1.0` | `R2` Tested | Atomic snapshots with CAS reload/rollback, protective forwarding, profiles/RPZ, HTTP endpoints, and `SIGHUP`/`SIGTERM` E2E pass |
| AXP Admin Contracts (`L9`) | `0.1.0` | `R1` Experimental | Contracts and RBAC only; no live AXP provider is wired |

### RFC conformance ledger

Source of truth: [coverage/rfc/registry.toml](coverage/rfc/registry.toml) and [coverage/rfc/obligations.toml](coverage/rfc/obligations.toml).

Current recorded ledger: **10 verified** and **15 tested** out of **25 tracked obligations** across **35 registered RFCs**.
These numbers measure only the recorded obligations in `obligations.toml`, not full RFC suite compliance.

Generate the live scoreboard and run governance checks locally:

```bash
cargo xtask check-deps
cargo xtask check-ledger
cargo xtask check-evidence
cargo xtask scoreboard
cargo xtask verify
```

### Comparative benchmark scoreboard

Recorded evidence covers wire and protocol microbenchmarks against `hickory-proto 0.24.4` ([coverage/evidence/r4-proto-vs-hickory.json](coverage/evidence/r4-proto-vs-hickory.json), commit `0802ff2`, 50,000 iterations/sample, 5,000 warm-up iterations, 5 alternating A/B repetitions, pre-timing equivalence verified).
Full-server competitor measurements remain unrecorded (`—`). See [benchmarks/README.md](benchmarks/README.md).

| Workload | Category | `dnsr` median | `hickory-proto` median | Throughput ratio |
|---|---|---:|---:|---:|
| `B01a` presentation name parse | `owned_vs_owned` | `49.9 ns` | `529.1 ns` | `10.59x` |
| `B01b-borrowed` wire name parse | `borrowed_vs_owned` | `6.6 ns` | `43.3 ns` | `6.57x` |
| `B01b-owned` wire name parse | `owned_vs_owned` | `18.0 ns` | `45.5 ns` | `2.53x` |
| `B01c` case-insensitive name eq | `owned_vs_owned` | `38.0 ns` | `184.4 ns` | `4.86x` |
| `B02a-borrowed` small query decode | `borrowed_vs_owned` | `37.2 ns` | `151.2 ns` | `4.07x` |
| `B02a-owned` small query decode | `owned_vs_owned` | `126.7 ns` | `153.6 ns` | `1.21x` |
| `B02b-borrowed` compressed response decode | `borrowed_vs_owned` | `165.6 ns` | `630.0 ns` | `3.80x` |
| `B02b-owned` compressed response decode | `owned_vs_owned` | `640.0 ns` | `593.8 ns` | `0.93x` |
| `B03` compressed multi-record encode | `encode_caller_buf_vs_alloc` | `535.1 ns` | `632.2 ns` | `1.18x` |

Competitor matrix (full-server workloads remain unmeasured):

| Workload | dnsr | BIND | Knot | Unbound | PowerDNS | Hickory | Ratio |
|---|---:|---:|---:|---:|---:|---:|---:|
| Wire decode (`B02b-owned`) | `640.0 ns` | — | — | — | — | `593.8 ns` | `0.93x` |
| Wire encode (`B03`) | `535.1 ns` | — | — | — | — | `632.2 ns` | `1.18x` |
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
cargo run -p dnsrd -- --config /path/to/dnsrd.toml
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.
Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE) or <https://www.apache.org/licenses/LICENSE-2.0>).
