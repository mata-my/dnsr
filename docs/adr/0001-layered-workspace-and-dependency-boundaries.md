# ADR 0001: Layered workspace and automated dependency boundaries

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

DNS software spans wire parsing, transports, zone indexing, DNSSEC cryptography, caching, policy matching, multiple server engines, and operator interfaces. Without strict dependency boundaries, protocol types accumulate async runtime dependencies, authoritative engines couple to recursive logic, and embedded users pay unacceptable binary and compile-time costs.

## Decision

1. Organize `dnsr` into ten layers (`L0` through `L9`) with acyclic inward dependencies documented in `docs/architecture/dependency-rules.md`.
2. Prohibit empty placeholder crates. Extract each planned crate only when real implementation and dependency isolation justify it.
3. Enforce internal and forbidden-external dependency rules automatically in CI via `cargo xtask check-deps` inspecting `cargo metadata`.
4. Keep `dnsr-proto` compatible with `no_std + alloc` and completely independent of async runtimes, sockets, filesystem APIs, and administrative protocols.

## Consequences

- Embedded consumers can depend on `dnsr-proto` or selected engine crates without pulling daemon or server dependencies.
- CI rejects accidental layer inversions before code review.
- Every new crate requires explicit dependency policy registration in `tools/dnsr-xtask`.
