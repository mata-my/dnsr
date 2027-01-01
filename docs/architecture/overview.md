# dnsr Architecture Overview

dnsr is organized into ten strict acyclic layers (L0 through L9) plus cross-cutting verification infrastructure.

## Layer map

| Layer | Crate(s) | Responsibility |
|---|---|---|
| L0 | `dnsr-proto` | Fundamental representations, errors, time contracts, and resource limits |
| L1 | `dnsr-proto` | Wire encoding, decoding, compression, EDNS, typed and unknown records |
| L2 | `dnsr-net` | UDP, TCP, dual-protocol, and in-memory transports, pooling, deadlines, cancellation, and shared sync/async server loops |
| L3 | `dnsr-zone` | Zone parsing, semantic checks, hierarchy indexing, immutable snapshots, journals |
| L4 | `dnsr-dnssec` | DNSSEC validation, signed-zone preservation, trust anchors, TSIG, signing provider traits |
| L5 | `dnsr-cache`, `dnsr-policy` | Sharded caching with per-record mixed-TTL expiry and serve-stale, request coalescing, RPZ and view policies |
| L6 | `dnsr-resolver`, `dnsr-authoritative`, `dnsr-recursor`, `dnsr-proxy` | Independently compilable DNS engines |
| L7 | `dnsr-service` | Canonical request validation, frozen sync/async pipelines, deterministic client admission regardless of profile count, explicit `resolver_group` vs `cache_partition` separation, conditional forwarding specificity override, and privacy-redacted structured decision logs |
| L8 | `dnsr-server`, `dnsr-observe` | Versioned config, single canonical candidate compiler with strict `CompilationSource` isolation, `ValidatedDeployment`, atomic snapshots with unique `runtime_epoch_id` and preserved recovery revisions, `SerialPolicy` enforcement and rollback auto-bump, secret-free self-contained `LkgBundle` durability/recovery, authenticated HTTP endpoints (`/metrics`, `/readyz`, `/healthz`, `/diagnostics/decisions`), and lock-free metrics including `dnsr_lkg_persist_total` |
| L9 | `dnsr`, `dnsr-cli`, `dnsrd`, `dnsr-axp` | Public facade, operator CLI, standalone daemon (`--lkg-path` > `DNSR_LKG_PATH` > config precedence, `DNSR_ADMIN_AUTH_TOKEN`), shared admin operations, and tested enterprise deployment example |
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
| Phase 1 | v0.1 | Implemented (interoperable) | Protocol types and wire foundation (`dnsr-proto`, `dnsr`) |
| Phase 2 | v0.2 | Implemented (tested) | UDP/TCP/dual/in-memory transport, shared sync/async server loops, client, query CLI |
| Phase 3 | v0.3 | Implemented (tested) | Zone parser, writer, semantic checks, hash-indexed catalog, immutable snapshots |
| Phase 4 | v0.4 | Implemented (interoperable / tested) | Authoritative server (verified against `dig`), atomic reload, observability, `dnsrd` |
| Phase 5 | v0.5 | Implemented (tested) | Secondary DNS (lazy streaming AXFR, IXFR, NOTIFY, TSIG, journal, recovery) |
| Phase 6 | v0.6 | Implemented (tested) | Embedded resolver, sharded cache, named upstream groups, conditional forwarding |
| Phase 7 | v0.7 | Implemented (tested) | Protective DNS (`dnsr-policy`, RPZ, views, admission control, privacy-aware decisions) |
| Phase 8 | v0.8 | Implemented (experimental) | DNSSEC validation and iterative recursive resolver with TCP fallback |
| Phase 9 | v0.9 | Implemented (tested) | DNS traffic proxy (`dnsr-proxy`), health checks, half-open recovery, routing, draining |
| Phase 10 | v1.0 | In progress | Preparation AXP contracts; live reference interop verified against BIND 9, Knot DNS, NSD, and Unbound (`dnsdist` pending) |
