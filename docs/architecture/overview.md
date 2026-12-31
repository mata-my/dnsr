# dnsr Architecture Overview

`dnsr` is organized as ten strict layers (`L0` through `L9`) plus cross-cutting verification infrastructure.

## Layer map

| Layer | Crate(s) | Responsibility |
|---|---|---|
| L0 | `dnsr-proto` | Fundamental representations, errors, time contracts, and resource limits |
| L1 | `dnsr-proto` | Wire encoding, decoding, compression, EDNS, typed and unknown records |
| L2 | `dnsr-net` | UDP, TCP, in-memory, DoT, DoH, DoQ transports, pooling, deadlines, cancellation |
| L3 | `dnsr-zone` | Zone parsing, semantic checks, hierarchy indexing, immutable snapshots, journals |
| L4 | `dnsr-dnssec` | DNSSEC validation, signed-zone preservation, trust anchors, TSIG, signing provider traits |
| L5 | `dnsr-cache`, `dnsr-policy` | Positive/negative/failure caching, request coalescing, RPZ and view policies |
| L6 | `dnsr-resolver`, `dnsr-authoritative`, `dnsr-recursor`, `dnsr-proxy` | Independently compilable DNS engines |
| L7 | `dnsr-service` | Explicit sync/async query pipelines (`DnsPipeline`), protective policy hooks, bounded `DecisionLog`, and engine adapters |
| L8 | `dnsr-server`, `dnsr-observe` | Versioned config, atomic `ServingSnapshot` with CAS reload/rollback, protective forwarding, opt-in operational HTTP endpoints (`/metrics`, `/readyz`, `/healthz`, `/diagnostics/decisions`), metrics (delegates UDP/TCP loops to `dnsr-net::server`) |
| L9 | `dnsr`, `dnsr-cli`, `dnsrd`, `dnsr-axp` | Public facade, operator CLI, standalone daemon, shared admin operations |
| Cross-cutting | `dnsr-testkit`, `dnsr-conformance`, `dnsr-bench`, `dnsr-xtask` | Deterministic simulation, RFC verification, benchmarks, workspace governance |

## Core design principles

- **Independence**: Every open-source component operates without external databases, commercial control planes, AI inference, or mandatory remote telemetry.
- **No empty placeholder crates**: A crate enters `Cargo.toml` only when its implementation and dependency boundaries justify extraction.
- **Runtime-independent protocol**: `dnsr-proto` builds with `no_std + alloc` and never pulls async runtimes, sockets, or filesystem APIs.
- **Atomic immutable publication**: Serving engines read immutable zone, policy, and config snapshots. Failed candidate builds retain the active generation.
- **Deterministic verification**: Resolution, caching, transfer, and timeout state machines accept injected clocks and transports so tests never depend on wall-clock sleeps or the public internet.
- **Shared administrative surface**: CLI, embedded API, and AXP control operations execute the same typed domain handlers and authorization checks.

## Roadmap phases

| Phase | Target | Status | Scope |
|---|---|---|---|
| Phase 0 | Foundation | Complete | Workspace, dependency rules, ADRs, RFC ledger, testkit, bench harness, CI/CD |
| Phase 1 | `v0.1` | Implemented (`R3`) | `L0` and `L1` protocol foundation (`dnsr-proto`, `dnsr`) |
| Phase 2 | `v0.2` | Implemented (`R2`) | `L2` UDP/TCP/in-memory transport, shared server loops, exchange client, query CLI |
| Phase 3 | `v0.3` | Implemented (`R2`) | `L3` zone parser, writer, semantic checks, O(L) catalog, immutable snapshots |
| Phase 4 | `v0.4` | Implemented (`R3`/`R2`) | `L6`/`L8` authoritative server (`R3` vs `dig`), atomic reload, observability, `dnsrd` (`R2`) |
| Phase 5 | `v0.5` | Implemented (`R2`) | Secondary DNS (`AXFR`, `IXFR`, `NOTIFY`, `TSIG`, journal, recovery) |
| Phase 6 | `v0.6` | Implemented (`R2`) | Embedded resolver, sharded cache, forwarding, profile isolation |
| Phase 7 | `v0.7` | Implemented (`R2`) | Protective DNS (`dnsr-policy`, RPZ, views, explainable decisions) |
| Phase 8 | `v0.8` | Implemented (`R2` experimental) | DNSSEC validation and iterative recursive resolver |
| Phase 9 | `v0.9` | Implemented (`R2`) | DNS traffic proxy (`dnsr-proxy`), health checks, routing, draining |
| Phase 10 | `v1.0` | In progress (`R1`/`R2`) | Preparation AXP contracts (`R1`); external Docker reference interop (BIND/Knot/NSD/Unbound/`dnsdist`) pending |
