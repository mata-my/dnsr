# Crate Dependency Rules

Crate dependency boundaries are binding and enforced in CI by `cargo xtask check-deps`.

## Dependency graph

```mermaid
flowchart BT
    P[dnsr-proto]

    P --> N[dnsr-net]
    P --> Z[dnsr-zone]
    P --> D[dnsr-dnssec]
    P --> C[dnsr-cache]
    P --> Y[dnsr-policy]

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
    Y --> S

    S --> V[dnsr-server]
    V --> B[dnsrd]

    S --> F[dnsr-axp]
    F --> B
```

## Binding dependency matrix

| Crate | Allowed internal dependencies | Forbidden dependency categories |
|---|---|---|
| `dnsr-proto` | None | Async runtimes (`tokio`, `async-std`), network, filesystem, AXP, `serde_json` |
| `dnsr-net` | `dnsr-proto` | Zones, engines, server, database, AXP |
| `dnsr-zone` | `dnsr-proto` | Async runtimes, network, database, server, AXP |
| `dnsr-dnssec` | `dnsr-proto` | Server, management, database, AXP |
| `dnsr-cache` | `dnsr-proto` | Network, server, database, AXP |
| `dnsr-policy` | `dnsr-proto` | Network fetching, management, server, AXP |
| `dnsr-resolver` | `dnsr-proto`, `dnsr-net`, `dnsr-cache`, `dnsr-dnssec` | `dnsr-authoritative`, `dnsr-recursor`, `dnsr-server`, `dnsr-axp` |
| `dnsr-authoritative` | `dnsr-proto`, `dnsr-zone`, `dnsr-dnssec`, optional `dnsr-net` | `dnsr-recursor`, `dnsr-resolver`, `dnsr-server`, `dnsr-axp` |
| `dnsr-recursor` | `dnsr-proto`, `dnsr-net`, `dnsr-cache`, `dnsr-dnssec` | `dnsr-authoritative`, `dnsr-server`, database, `dnsr-axp` |
| `dnsr-proxy` | `dnsr-proto`, `dnsr-net` | `dnsr-authoritative`, `dnsr-recursor`, `dnsr-server`, `dnsr-axp` |
| `dnsr-service` | `dnsr-proto`, feature-gated engines (`dnsr-authoritative`, `dnsr-resolver`, `dnsr-recursor`, `dnsr-proxy`), `dnsr-zone`, `dnsr-net`, `dnsr-dnssec`, `dnsr-policy`, `dnsr-observe` | Concrete daemon lifecycle, management plane |
| `dnsr-server` | `dnsr-proto`, `dnsr-net`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-authoritative`, `dnsr-service`, `dnsr-observe`, runtime libraries | Commercial components |
| `dnsr-axp` | Administrative contracts, AXP SDK | Direct engine internals |
| `dnsr` | Public library crates behind feature flags | Daemon lifecycle (`dnsrd`) |
| `dnsrd` | Composition root (`dnsr-server`, `dnsr-axp`, `dnsr-service`) | Business-specific external logic |
| `dnsr-testkit` | `dnsr-proto` (and engines as needed behind features) | External network clients, production daemon lifecycle |
| `dnsr-conformance` | `dnsr-proto`, `dnsr-testkit` | Production daemon lifecycle |
| `dnsr-bench` | `dnsr-proto`, `dnsr-net`, `dnsr-zone`, `dnsr-dnssec`, `dnsr-policy`, `dnsr-authoritative`, `dnsr-testkit` | Production daemon lifecycle |

## Rules for changes

- Dependency cycles are prohibited.
- Engine dependencies inside `dnsr-service` must remain feature-gated.
- Adding a new crate requires updating both this document and `tools/dnsr-xtask/src/deps.rs` in the same pull request.
