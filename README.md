# dnsr

[![CI](https://github.com/mata-my/dnsr/actions/workflows/ci.yml/badge.svg)](https://github.com/mata-my/dnsr/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg)](Cargo.toml)

dnsr is a modular DNS framework and server daemon written in Rust.
Run it as a standalone authoritative and protective forwarding server, or embed its protocol, zone, cache, policy, and resolver libraries directly into your own software.

Licensed under Apache-2.0 and maintained under the Malaysia AI Technical Alliance (MATA).

## What you can build

- **Authoritative DNS:** Isolated client views, RFC 4035 NSEC and RFC 5155 NSEC3 negative proofs with RFC 9276 defaults, inline signing, key rollover, BIND key import, streaming AXFR and IXFR zone transfers, automated secondary replication with NOTIFY, RFC 2136 dynamic updates with TSIG access lists, RFC 8976 ZONEMD verification, RFC 9432 catalog zones, RFC 5001 NSID, CHAOS identity hiding, and SOA serial-aware reloads and rollbacks.
- **Protective forwarding:** DNS-over-TLS and DNS-over-HTTPS listeners with atomic certificate reload, named upstream groups with failover and RFC 8767 serve-stale answers, split-horizon conditional forwarding, deterministic client admission control, per-subnet response rate limiting with TCP slip, RFC 9018 DNS Cookies, case randomization, selective RFC 7871 EDNS Client Subnet, DNS rebinding protection covering HTTPS and SVCB hints, response-phase RPZ filtering (IP, NSIP, NSDNAME, CNAME) with truncate, mirror, and hit counters, RFC 6147 DNS64 synthesis, allowlist exceptions, and RFC 8914 extended error codes.
- **Safe operations:** Atomic hot reloads verified under concurrent load with unchanged zone reuse, compare-and-swap protection, instant rollback, a role-checked live admin backend, and secret-free self-contained last-known-good bundles (`--lkg-path`) that recover automatically if primary configs, zones, or RPZ files break.
- **Privacy-aware observability:** Opt-in HTTP endpoints (`/metrics`, `/readyz`, `/healthz`, and `/diagnostics/decisions`) with environment-injected Bearer authentication (`DNSR_ADMIN_AUTH_TOKEN`), opaque rule IDs, and default IPv4 `/24`, IPv6 `/48`, and query-name redaction.
- **Portable core:** The protocol library builds with `no_std` and `alloc` with zero async runtime, socket, or filesystem dependencies.

## Request flow

```mermaid
flowchart LR
    Client["DNS Client (UDP / TCP)"] --> Validate["Request Validation"]
    Validate --> Admit["Profile & Admission Control"]
    Admit --> Policy["RPZ & Policy Engine"]
    Policy -->|Allow| Split{"Specific Rule or Local Zone?"}
    Policy -->|Block / Redirect| Reply["Response + Optional EDE"]
    Split -->|Local Zone| Auth["Authoritative Views"]
    Split -->|Conditional / External| Fwd["Upstream Groups & Cache"]
    Auth --> Reply
    Fwd --> Reply
    Reply --> Obs["Redacted Decisions & Metrics"]
```

Explore [docs/architecture/overview.md](docs/architecture/overview.md), [docs/architecture/dependency-rules.md](docs/architecture/dependency-rules.md), and [docs/adr/README.md](docs/adr/README.md) for layering and design decisions.

## Quick start

```bash
git clone https://github.com/mata-my/dnsr.git
cd dnsr

# Validate the starter enterprise config, zone, and RPZ rules
cargo run -p dnsrd -- --check --config examples/enterprise/dnsrd.toml

# Run dnsrd with an external recovery bundle and environment-supplied auth token
DNSR_ADMIN_AUTH_TOKEN="replace-with-random-token" \
  cargo run -p dnsrd -- --config examples/enterprise/dnsrd.toml --lkg-path /var/lib/dnsr/dnsrd-lkg.toml

# Query the running server with dnsr CLI or dig
cargo run -p dnsr-cli -- query www.corp.example. --server 127.0.0.1 --port 5353 --type A
dig @127.0.0.1 -p 5353 www.corp.example A
```

See [examples/enterprise/README.md](examples/enterprise/README.md) for the complete starter guide, including health checks, authenticated Prometheus metrics, and zero-downtime `SIGHUP` reloads.

## Run tests and governance checks

```bash
cargo check -p dnsr-proto --no-default-features --locked
cargo nextest run --workspace --all-targets --all-features --locked
cargo nextest run -p dnsr-authoritative --features server --test dig_interop --run-ignored all --locked
cargo nextest run -p dnsr-server --test reference_interop --run-ignored all --locked
cargo test --workspace --doc --locked
cargo xtask verify
```

## Benchmarks

Recorded measurements reflect real local runs with zero fabricated entries. Unmeasured competitor workloads stay blank (—).

### Full-server loopback and scaling baseline

Evidence: [coverage/evidence/r4-server-baseline.json](coverage/evidence/r4-server-baseline.json) (commit `f688c8e`). Reproduce with `cargo run --release -p dnsr-bench --bin server_bench`.

| Workload | Median latency | p95 latency | Throughput |
|---|---:|---:|---:|
| Authoritative UDP multi-worker (4 workers, 16 clients, 10,000 queries) | 75.4 us | 291.8 us | 142,753 QPS (0.0% loss) |
| Authoritative UDP loopback (1,000-record zone) | 29.6 us | 43.8 us | 29,034 QPS |
| Authoritative TCP loopback (1,000-record zone) | 46.7 us | 74.6 us | 16,717 QPS |
| Protective RPZ block hit (10,000 rules, UDP) | 30.0 us | 42.9 us | 26,143 QPS |
| Warm cached forwarded hit (UDP) | 30.4 us | 43.1 us | 28,229 QPS |
| Sharded cache hit scaling (1 / 4 / 8 threads) | — | — | 2.01M / 4.01M (2.00x) / 6.44M (3.20x) ops/s |
| Policy evaluation (100,000 rules, 52.7 ms compile) | 299.3 ns | — | 3.34M QPS |

Multi-worker UDP loopback (16 clients, 10,000 queries, 0.0% loss) measured 111,071 QPS at 1 worker, 142,753 QPS (329.7 us p99) at 4 workers, and 106,506 QPS at 8 workers.

### Server comparison (`dnsperf`)

Evidence: [coverage/evidence/r4-server-vs-competitors.json](coverage/evidence/r4-server-vs-competitors.json) (commit `00b2044`, dnsperf 2.14.0, 4 workers per server, 3 alternating repetitions, 1,000-record zone, 0.00% packet loss on every server and workload). Reproduce with [benchmarks/compare_servers.sh](benchmarks/compare_servers.sh).

| Workload | Server | Median QPS | Avg latency | Peak RSS |
|---|---|---:|---:|---:|
| Authoritative UDP | dnsrd | 368,155 | 252.0 us | 5.8 MiB |
| Authoritative UDP | BIND 9.18.39 | 351,677 | 256.0 us | 39.3 MiB |
| Authoritative UDP | Knot DNS 3.3.4 | 500,470 | 185.0 us | 9.4 MiB |
| Authoritative UDP | NSD 4.8.0 | 511,800 | 181.0 us | 264.9 MiB |
| Authoritative TCP | dnsrd | 698,755 | 53.0 us | 7.4 MiB |
| Authoritative TCP | BIND 9.18.39 | 160,514 | 79.0 us | 43.8 MiB |
| Authoritative TCP | Knot DNS 3.3.4 | 155,343 | 74.0 us | 9.4 MiB |
| Authoritative TCP | NSD 4.8.0 | 78,379 | 1,247.0 us | 265.2 MiB |
| Warm-cache forwarding UDP | dnsrd | 402,638 | 230.0 us | 7.9 MiB |
| Warm-cache forwarding UDP | Unbound 1.19.2 | 446,435 | 209.0 us | 31.4 MiB |

On authoritative TCP, dnsrd leads BIND 9 by 4.35x, Knot DNS by 4.50x, and NSD by 8.92x. On authoritative UDP, dnsrd leads BIND 9 by 1.05x with the lowest peak RSS across tested servers while trailing Knot DNS (73.6%) and NSD (71.9%). On warm-cache forwarding UDP, dnsrd reaches 90.2% of Unbound throughput with 4.0x less peak RSS.

### Wire codec comparison vs Hickory Proto 0.24.4

Evidence: [coverage/evidence/r4-proto-vs-hickory.json](coverage/evidence/r4-proto-vs-hickory.json) (50,000 iterations per sample, 5,000 warm-up iterations, 5 alternating A/B repetitions, pre-timing equivalence checked).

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

See [benchmarks/README.md](benchmarks/README.md) for methodology. Run reproducible external server comparisons against BIND 9, Knot DNS, NSD, and Unbound with [benchmarks/compare_servers.sh](benchmarks/compare_servers.sh) and `dnsr_loadgen`.

## Project status

Status source of truth: [coverage/capabilities/readiness.toml](coverage/capabilities/readiness.toml). Conformance ledger: [coverage/rfc/obligations.toml](coverage/rfc/obligations.toml) (17 verified and 8 tested out of 25 tracked obligations across 35 registered RFCs).

| Area | Status | Notes |
|---|---|---|
| Protocol types and wire codecs | Wire-verified | Bidirectional interop verified against Hickory Proto 0.24.4 |
| Authoritative server | Wire-verified | Live BIND `dig` interop verified, including NSEC and RRSIG negative proofs |
| Transport, zones, and secondary transfers | Interoperable | Live BIND 9, Knot DNS, NSD, and Unbound interop verified |
| Cache, policy, resolver, and proxy | In progress | Automated, negative-cache interop against Unbound and Knot DNS, and scaling suites pass |
| Server runtime, daemon, and observability | In progress | Reload-under-load zero-loss, DoT, DoH, secondary replication, dynamic updates, and live admin backend pass |
| Recursive resolver and DNSSEC validation | Experimental | Typed validation wrappers, NSEC3, RFC 5011 lifecycle, and negative-cache interop pass |
| Admin contracts | Tested | Role-checked live runtime backend wired into the daemon binary |

## More docs

- [CHANGELOG.md](CHANGELOG.md) — upcoming release highlights
- [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) — contribution and engineering guidelines
- [SECURITY.md](SECURITY.md) — private vulnerability reporting
- [LICENSE](LICENSE) — Apache License, Version 2.0
