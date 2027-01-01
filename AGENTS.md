# AGENTS.md

Binding contributor and AI-agent guide for **dnsr** (`mata-my/dnsr`).
This file is the single source of truth for invariants, architecture rules, and verification commands. (`CLAUDE.md` imports this file.)

Update this file in the same pull request whenever commands, workspace crates, or invariants change.

## Project identity

`dnsr` is a modular, high-performance DNS infrastructure framework written in Rust under Malaysia AI Technical Alliance (MATA), licensed under Apache-2.0.

- Rust edition 2024, workspace resolver 3, MSRV 1.95.
- Strict layered architecture (L0 through L9) with zero dependency cycles.
- Empty placeholder crates are prohibited. Extract a crate only when real implementation and dependency boundaries justify it.
- Keep local plans, scratch notes, and internal gap lists in `.agents/` (gitignored). Public repository files describe the software and its verifiable evidence only.

## Standard commands

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-targets --all-features --locked
cargo nextest run -p dnsr-authoritative --features server --test dig_interop --run-ignored all --locked
cargo test --workspace --doc --locked
cargo check -p dnsr-proto --no-default-features --locked
cargo xtask check-deps
cargo xtask check-ledger
cargo xtask check-evidence
cargo xtask scoreboard
cargo xtask verify
```

## Workspace layout

Active crates (expanded incrementally per phase; no empty placeholders):

| Path | Layer | Role |
|---|---|---|
| `crates/dnsr-proto` | L0/L1 | Fundamental DNS types, limits, and wire protocol (`no_std + alloc`) |
| `crates/dnsr-net` | L2 | DNS transport contracts, RFC 7766 TCP framing, and in-memory transport |
| `crates/dnsr-zone` | L3 | Zone data model, RRset invariants, master file parsing, and snapshots |
| `crates/dnsr-dnssec` | L4 | DNSSEC and RFC 8945 TSIG authentication primitives |
| `crates/dnsr-cache` | L5 | Positive, RFC 2308 negative, and RFC 9520 failure caches with deterministic clocks |
| `crates/dnsr-policy` | L5 | Protective DNS policy compiler, exact/suffix/CIDR matcher, and atomic reload |
| `crates/dnsr-resolver` | L6 | Embedded stub/forwarding DNS resolver with coalescing and profile isolation |
| `crates/dnsr-recursor` | L6 | Deterministic iterative DNS recursor with RFC 9156 minimisation and DNSSEC validation |
| `crates/dnsr-proxy` | L6 | DNS traffic proxy with pools, routing policies, health checks, quotas, and draining |
| `crates/dnsr-authoritative` | L6 | Runtime-independent authoritative DNS query engine |
| `crates/dnsr-service` | L7 | Runtime-independent request validation, frozen service pipelines, admission control, conditional forwarding, and privacy-aware decision logs |
| `crates/dnsr-server` | L8 | Versioned TOML configuration, atomic reload, rollback, last-known-good persistence, named upstream groups, and opt-in HTTP endpoints |
| `crates/dnsr-observe` | L8 | Lock-free metrics, bounded operational events, and Prometheus export |
| `crates/dnsr` | L9 | Public facade crate with explicit feature gates |
| `crates/dnsr-axp` | L9 | Shared administrative contracts, role enforcement, capability inventory, and redacted diagnostics |
| `apps/dnsr-cli` | L9 | `dnsr` command-line tool (`query`, `resolve`, `zone`, `policy`, `simulate`, `bind-audit`, `version`) |
| `apps/dnsrd` | L9 | Standalone DNS server daemon binary |
| `tools/dnsr-testkit` | Cross-cutting | Deterministic virtual clock, RNG, event recorder, resource budgets |
| `tools/dnsr-conformance` | Cross-cutting | RFC registry and obligation ledger validator and scoreboard generator |
| `tools/dnsr-bench` | Cross-cutting | Benchmark evidence metadata schema and comparative ratio calculations |
| `tools/dnsr-xtask` | Cross-cutting | Dependency boundary enforcement and workspace verification automation |

## Crate dependency rules

Enforced automatically by `cargo xtask check-deps` against [docs/architecture/dependency-rules.md](docs/architecture/dependency-rules.md):

| Crate | Allowed internal dependencies | Forbidden external prefixes / notes |
|---|---|---|
| `dnsr-proto` | None | `tokio`, `async-std`, `smol`, `futures`, `reqwest`, `hyper`, `axum`, `quinn`, `rustls`, `axp-`, `sqlx` |
| `dnsr-net` | `dnsr-proto` | `axp-`, `sqlx` |
| `dnsr-zone` | `dnsr-proto` | `tokio`, `async-std`, `reqwest`, `axp-`, `sqlx` |
| `dnsr-dnssec` | `dnsr-proto` | `axp-`, `sqlx` |
| `dnsr-cache` | `dnsr-proto` | `reqwest`, `axp-`, `sqlx` |
| `dnsr-policy` | `dnsr-proto` | `reqwest`, `axp-`, `sqlx` |
| `dnsr-resolver` | `dnsr-proto`, `dnsr-net`, `dnsr-cache`, `dnsr-dnssec` | `axp-` |
| `dnsr-authoritative` | `dnsr-proto`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-net` (optional `server` feature) | `axp-` |
| `dnsr-recursor` | `dnsr-proto`, `dnsr-net`, `dnsr-cache`, `dnsr-dnssec` | `axp-`, `sqlx` |
| `dnsr-proxy` | `dnsr-proto`, `dnsr-net` | `axp-` |
| `dnsr-observe` | `dnsr-proto` | None |
| `dnsr-service` | `dnsr-proto`, `dnsr-net`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-cache`, `dnsr-policy`, `dnsr-observe`, `dnsr-resolver`, `dnsr-authoritative`, `dnsr-recursor`, `dnsr-proxy` | Engine deps stay feature-gated; `check-deps` checks both default and optional edges |
| `dnsr-server` | `dnsr-proto`, `dnsr-net`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-authoritative`, `dnsr-policy`, `dnsr-resolver`, `dnsr-cache`, `dnsr-service`, `dnsr-observe` | None |
| `dnsr-axp` | `dnsr-proto`, `dnsr-service`, `dnsr-observe` | Preparation contracts and RBAC only (no live AXP SDK) |
| `dnsr` | All library crates behind feature flags | Never depends on `dnsrd` or `dnsr-cli` |
| `dnsr-cli`, `dnsrd` | Composition roots (all library crates) | Business-specific external logic |
| `dnsr-testkit` | `dnsr-proto` | `reqwest` |
| `dnsr-conformance` | `dnsr-proto`, `dnsr-testkit` | None |
| `dnsr-bench` | `dnsr-proto`, `dnsr-net`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-policy`, `dnsr-authoritative`, `dnsr-testkit` | None |
| `dnsr-xtask` | `dnsr-conformance` | None |

Dependency cycles are prohibited.

## Serialization standards

- **DNS packet hot paths:** raw wire bytes and pre-encoded wire templates (zero serde or allocation).
- **Zero-copy binary persistence:** `rkyv`.
- **JSON:** `sonic-rs` (`serde_json` is banned globally across all workspace crates and enforced by `cargo xtask check-deps`).
- **MessagePack:** `zerompk` (`rmp-serde` and `rmpv` are banned globally across all workspace crates and enforced by `cargo xtask check-deps`).

## Rust engineering rules

- `unsafe` is forbidden across workspace crates (`unsafe_code = "forbid"`). Any future exception requires an ADR, isolated module, and independent review.
- `unwrap()`, `expect()`, `panic!()`, and unchecked indexing (`indexing_slicing`) are denied on production paths. Tests can use `#[allow(...)]` locally where appropriate.
- Checked arithmetic is required for external wire lengths, offsets, and counters.
- External inputs require explicit `ResourceLimits`.
- Bounded iteration or explicit recursion depth limits are mandatory on wire and hierarchy parsers.
- Global mutable state is prohibited unless justified by an ADR and isolated.
- Blocking I/O is forbidden on query-processing hot paths.
- Secrets require redacted `Debug` implementations and never enter logs or snapshots.
- Every public item requires rustdoc (`missing_docs = "warn"`, checked with `RUSTDOCFLAGS="-D warnings"` in CI).

## Non-negotiable engineering invariants

1. DNS queries must continue without the management plane.
2. DNS queries must continue without external databases.
3. DNS queries must continue without AXP.
4. DNS queries must continue without telemetry consumers.
5. AI inference must never be mandatory for DNS resolution.
6. No proprietary dependency in the open-source distribution.
7. Protocol types must remain runtime-independent.
8. Authoritative and recursive responsibilities must remain separable.
9. Every configuration publication must be atomic within its declared scope.
10. Every serving snapshot must be immutable to active readers.
11. Every external input must have explicit processing limits.
12. Every network operation must have bounded execution.
13. Every queue must have bounded capacity.
14. Every cache must have explicit expiration and memory semantics.
15. Every DNS view and privacy context must preserve isolation.
16. Every engine must be independently testable.
17. Every supported protocol behaviour must have traceable evidence.
18. Every performance claim must be reproducible.
19. Every competitor comparison must use equivalent workloads.
20. Unsupported functionality must remain visible in scoreboards.
21. No fabricated conformance results.
22. No benchmark-specific production shortcuts.
23. No production behaviour implemented exclusively for acceptance tests.
24. No unchecked production handling of arbitrary network data.
25. No cryptographic implementation developed from scratch.
26. No application interface bypassing shared administrative behaviour.
27. No CLI-only or AXP-only privileged implementation.
28. No mandatory cloud activation.
29. No mandatory remote telemetry.
30. No production readiness claim without role-specific qualification.

## CI and release process

- Pull requests and manual `workflow_dispatch` trigger `.github/workflows/ci.yml` (which delegates to `.github/workflows/test.yml`).
- Pushing a `vX.Y.Z` or `vX.Y.Z-label.N` tag triggers `.github/workflows/release-prepare.yml`. It checks tag format, workspace crate versions, `CHANGELOG.md`, and the full test suite, and publishes nothing.
- Publishing requires explicit manual dispatch of `.github/workflows/release.yml` with the validated tag.
- Use Conventional Commits: `feat|fix|perf|refactor|test|docs|ci|chore(scope): summary`.
