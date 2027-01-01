# Crate Dependency Rules

Crate dependency boundaries are binding and enforced in CI by `cargo xtask check-deps` (implemented in `tools/dnsr-xtask/src/deps.rs`), which checks both default resolved edges and all declared optional/feature-gated edges.

## Dependency graph

```mermaid
flowchart BT
    P[dnsr-proto]

    P --> N["dnsr-net (incl. shared server loops)"]
    P --> Z[dnsr-zone]
    P --> D[dnsr-dnssec]
    P --> C[dnsr-cache]
    P --> Y[dnsr-policy]
    P --> O[dnsr-observe]

    N --> R[dnsr-resolver]
    C --> R
    D --> R

    N --> A[dnsr-authoritative]
    Z --> A
    D --> A

    N --> Q[dnsr-recursor]
    C --> Q
    D --> Q

    N --> X[dnsr-proxy]

    A --> S[dnsr-service]
    R --> S
    Q --> S
    X --> S
    C --> S
    Y --> S
    O --> S

    S --> V[dnsr-server]
    N --> V
    A --> V
    Z --> V
    D --> V
    Y --> V
    R --> V
    C --> V
    O --> V

    V --> B[dnsrd]
    S --> F[dnsr-axp]
    O --> F
    F --> B
    V --> CLI[dnsr-cli]
    CONF[dnsr-conformance] --> XTASK[dnsr-xtask]
```

## Binding dependency matrix

Matches `tools/dnsr-xtask/src/deps.rs`:

| Crate | Allowed internal dependencies | Forbidden external prefixes / notes |
|---|---|---|
| `dnsr-proto` | None | `tokio`, `async-std`, `smol`, `futures`, `reqwest`, `hyper`, `axum`, `quinn`, `rustls`, `axp-`, `sqlx` |
| `dnsr-net` | `dnsr-proto` | `axp-`, `sqlx`; provides shared `dnsr_net::server` UDP/TCP loops used by `dnsr-authoritative` (`server` feature) and `dnsr-server` |
| `dnsr-zone` | `dnsr-proto` | `tokio`, `async-std`, `reqwest`, `axp-`, `sqlx` |
| `dnsr-dnssec` | `dnsr-proto` | `axp-`, `sqlx` |
| `dnsr-cache` | `dnsr-proto` | `reqwest`, `axp-`, `sqlx` |
| `dnsr-policy` | `dnsr-proto` | `reqwest`, `axp-`, `sqlx` |
| `dnsr-resolver` | `dnsr-proto`, `dnsr-net`, `dnsr-cache`, `dnsr-dnssec` | `axp-` |
| `dnsr-authoritative` | `dnsr-proto`, `dnsr-zone`, `dnsr-dnssec`, optional `dnsr-net` (`server` feature) | `axp-` |
| `dnsr-recursor` | `dnsr-proto`, `dnsr-net`, `dnsr-cache`, `dnsr-dnssec` | `axp-`, `sqlx` |
| `dnsr-proxy` | `dnsr-proto`, `dnsr-net` | `axp-` |
| `dnsr-observe` | `dnsr-proto` | None |
| `dnsr-service` | `dnsr-proto`, `dnsr-net`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-cache`, `dnsr-policy`, `dnsr-observe`, `dnsr-resolver`, `dnsr-authoritative`, `dnsr-recursor`, `dnsr-proxy` | Engine dependencies remain feature-gated |
| `dnsr-server` | `dnsr-proto`, `dnsr-net`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-authoritative`, `dnsr-policy`, `dnsr-resolver`, `dnsr-cache`, `dnsr-service`, `dnsr-observe` | None |
| `dnsr-axp` | `dnsr-proto`, `dnsr-service`, `dnsr-observe` | Experimental preparation contracts and RBAC only (no live AXP SDK wired) |
| `dnsr` | Public library crates behind feature flags | Never depends on `dnsrd` or `dnsr-cli` |
| `dnsr-cli` | Composition root (library crates) | Business-specific external logic |
| `dnsrd` | Composition root (library crates) | Business-specific external logic |
| `dnsr-testkit` | `dnsr-proto` | `reqwest` |
| `dnsr-conformance` | `dnsr-proto`, `dnsr-testkit` | None |
| `dnsr-bench` | `dnsr-proto`, `dnsr-net`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-policy`, `dnsr-authoritative`, `dnsr-testkit` | None |
| `dnsr-xtask` | `dnsr-conformance` | None |

## Rules for changes

- Dependency cycles are prohibited.
- Workspace-wide banned crates enforced by `deps.rs`: `serde_json` (use `sonic-rs`), `rmp-serde`, and `rmpv` (use `zerompk`). Use raw wire bytes on DNS hot paths and `rkyv` for zero-copy binary persistence.
- Engine dependencies inside `dnsr-service` must remain feature-gated.
- Adding a new crate requires updating both this document and `tools/dnsr-xtask/src/deps.rs` in the same pull request.
