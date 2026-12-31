# dnsr

[![CI](https://github.com/mata-my/dnsr/actions/workflows/ci.yml/badge.svg)](https://github.com/mata-my/dnsr/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg)](Cargo.toml)

`dnsr` is a modular, high-performance DNS infrastructure framework written in Rust.
It provides reusable DNS libraries, embedded resolution, authoritative and recursive servers, protective DNS, traffic management, diagnostics, and deterministic testing infrastructure.

Maintained under the **Malaysia AI Technical Alliance (MATA)** and licensed under **Apache-2.0**.

## Architecture

`dnsr` uses a strict ten-layer dependency architecture (`L0` through `L9`) with zero dependency cycles, runtime-independent protocol types, and atomic immutable serving snapshots.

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

## Active workspace crates

Empty placeholder crates are prohibited. Crates enter the workspace as each phase delivers tested code.

| Crate | Layer | Status | Description |
|---|---|---|---|
| `dnsr-proto` | L0/L1 | Active (`R1`) | Runtime-independent `no_std + alloc` DNS fundamental types, limits, and RFC 1982 serial arithmetic |
| `dnsr` | L9 | Active (`R1`) | Feature-gated public library facade |
| `dnsr-testkit` | Cross-cutting | Active (`R1`) | Deterministic virtual clock, seeded RNG, event recorder, and resource budgets |
| `dnsr-conformance` | Cross-cutting | Active (`R1`) | Machine-readable RFC standards registry, obligation ledger validator, and scoreboard generator |
| `dnsr-bench` | Cross-cutting | Active (`R1`) | Benchmark evidence metadata schema and comparative ratio calculations |
| `dnsr-xtask` | Cross-cutting | Active (`R1`) | Automated crate dependency boundary enforcement and workspace verification |

## Engineering scoreboard

All published readiness, conformance, and benchmark tables track real verified evidence only. Unmeasured values stay blank (`—`).

### Component readiness

Source of truth: [coverage/capabilities/readiness.toml](coverage/capabilities/readiness.toml).

| Component | Version | Readiness | Notes |
|---|---:|---|---|
| Protocol (`L0` types) | `0.1.0` | `R1` Experimental | Names, labels, TTL, RFC 1982 serials, limits, typed errors |
| Protocol (`L1` wire) | — | `R0` Planned | Phase 1 (`v0.1`) |
| Transport & Client (`L2`) | — | `R0` Planned | Phase 2 (`v0.2`) |
| Zones (`L3`) | — | `R0` Planned | Phase 3 (`v0.3`) |
| Authoritative (`L6`) | — | `R0` Planned | Phase 4 (`v0.4`) |
| Secondary & Transfers (`L6`) | — | `R0` Planned | Phase 5 (`v0.5`) |
| Embedded Resolver (`L6`) | — | `R0` Planned | Phase 6 (`v0.6`) |
| Protective Policy (`L5`) | — | `R0` Planned | Phase 7 (`v0.7`) |
| DNSSEC & Recursion (`L4`/`L6`) | — | `R0` Planned | Phase 8 (`v0.8`) |
| Traffic Proxy (`L6`) | — | `R0` Planned | Phase 9 (`v0.9`) |

### RFC conformance ledger

Source of truth: [coverage/rfc/registry.toml](coverage/rfc/registry.toml) and [coverage/rfc/obligations.toml](coverage/rfc/obligations.toml).

Generate the live scoreboard locally with:

```bash
cargo xtask scoreboard
```

### Comparative benchmark scoreboard

Baseline competitor measurements have not been recorded yet. See [benchmarks/README.md](benchmarks/README.md) for the hardware profiles, workload catalog, and evidence schema.

| Workload | dnsr | BIND | Knot | Unbound | PowerDNS | Hickory | Ratio |
|---|---:|---:|---:|---:|---:|---:|---:|
| Wire decode | — | — | — | — | — | — | — |
| Wire encode | — | — | — | — | — | — | — |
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

cargo nextest run --workspace --all-targets
cargo test --workspace --doc
cargo xtask verify
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.
Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE) or <https://www.apache.org/licenses/LICENSE-2.0>).
