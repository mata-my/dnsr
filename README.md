<div align="center">

# dnsr

**Fast, memory-safe DNS infrastructure written in Rust.**

Run a standalone authoritative and protective DNS server, or embed the zero-dependency protocol core in your own software.

[![CI](https://github.com/mata-my/dnsr/actions/workflows/ci.yml/badge.svg)](https://github.com/mata-my/dnsr/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg)](Cargo.toml)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg)](Cargo.toml)

[Why dnsr](#why-dnsr) · [Benchmarks](#benchmarks) · [Capabilities](#capabilities) · [Quick start](#quick-start) · [Architecture](#architecture) · [Status](#status)

</div>

| **698,755 QPS** | **5.8 MiB RAM** | **Zero `unsafe`** | **0.00% drop reloads** |
| :---: | :---: | :---: | :---: |
| Authoritative TCP<br>**4.35x** BIND 9 · **4.50x** Knot DNS · **8.92x** NSD | Peak RSS under live UDP load<br>**6.8x** leaner than BIND 9 | `#![forbid(unsafe_code)]` across first-party crates · `no_std` core | Atomic hot reloads verified under concurrent load |

## Why dnsr

- **Server or library:** Deploy `dnsrd` as an authoritative, protective, and encrypted DNS server, or embed the `no_std` wire core directly into apps and appliances.
- **Built to stay online:** Every reload compiles and checks a candidate before swapping atomically, and broken restarts recover automatically from a secret-free last-known-good bundle.
- **Security by construction:** Typed DNSSEC trust chains, resolution-wide DoS budgets, DNS rebinding guards, and redacted diagnostics come built in.

## Benchmarks

dnsperf 2.14.0 · 4 workers per server · 3 alternating runs · 1,000-record zone · 0.00% packet loss on every server and workload.
Evidence: [coverage/evidence/r4-server-vs-competitors.json](coverage/evidence/r4-server-vs-competitors.json) · Reproduce: [benchmarks/compare_servers.sh](benchmarks/compare_servers.sh).

#### Authoritative TCP

| Server | Throughput | Avg latency | Peak RAM | Comparison |
|---|---:|---:|---:|---|
| **dnsrd** | **698,755 QPS** | **53.0 us** | **7.4 MiB** | **Fastest** |
| BIND 9.18.39 | 160,514 QPS | 79.0 us | 43.8 MiB | 4.35x slower · 6.0x RAM |
| Knot DNS 3.3.4 | 155,343 QPS | 74.0 us | 9.4 MiB | 4.50x slower · 1.3x RAM |
| NSD 4.8.0 | 78,379 QPS | 1,247.0 us | 265.2 MiB | 8.92x slower · 36.1x RAM |

#### Authoritative UDP

| Server | Throughput | Avg latency | Peak RAM | Comparison |
|---|---:|---:|---:|---|
| **dnsrd** | **368,155 QPS** | **252.0 us** | **5.8 MiB** | **Lowest RAM · 1.05x BIND 9** |
| BIND 9.18.39 | 351,677 QPS | 256.0 us | 39.3 MiB | 6.8x RAM |
| Knot DNS 3.3.4 | 500,470 QPS | 185.0 us | 9.4 MiB | 1.36x faster · 1.6x RAM |
| NSD 4.8.0 | 511,800 QPS | 181.0 us | 264.9 MiB | 1.39x faster · 45.6x RAM |

#### Warm-cache forwarding UDP

| Server | Throughput | Avg latency | Peak RAM | Comparison |
|---|---:|---:|---:|---|
| **dnsrd** | **402,638 QPS** | **230.0 us** | **7.9 MiB** | **4.0x less RAM · 90.2% throughput** |
| Unbound 1.19.2 | 446,435 QPS | 209.0 us | 31.4 MiB | 1.11x faster · 4.0x RAM |

<details>
<summary>Full-server loopback and scaling baseline</summary>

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

</details>

<details>
<summary>Wire codec comparison vs Hickory Proto 0.24.4</summary>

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

See [benchmarks/README.md](benchmarks/README.md) for methodology.

</details>

## Capabilities

| Area | Capabilities | Standards |
|---|---|---|
| **Authoritative DNS** | Split-horizon views, streaming AXFR and IXFR, automated secondary replication with NOTIFY, dynamic updates with TSIG access lists, ZONEMD, catalog zones, NSID, CHAOS identity hiding | RFC 1035, 1995, 1996, 2136, 4592, 5001, 5936, 8945, 8976, 9432 |
| **DNSSEC** | Typed trust chains, NSEC and NSEC3 proofs with modern defaults, inline signing, ZSK/KSK rollover, BIND key import, automated trust anchors, negative trust anchors | RFC 4034, 4035, 5011, 5155, 6840, 7646, 9276 |
| **Encrypted & fast transport** | `SO_REUSEPORT` multi-worker UDP, pipelined TCP, DoT and DoH listeners with atomic certificate reload | RFC 7766, 7858, 8484, 9715 |
| **Protective DNS & filtering** | Client admission control, conditional forwarding, named upstream groups with failover and serve-stale, response-phase RPZ for IP, NSIP, NSDNAME, and CNAME, truncate and mirror actions, hit counters, DNS64 | RFC 6147, 8767, 8914, 9520 |
| **Abuse & rebinding defense** | Per-subnet rate limiting with TCP slip, interoperable DNS Cookies, case randomization, selective EDNS Client Subnet, DNS rebinding guard including HTTPS and SVCB hints | RFC 7871, 7873, 9018, 9460 |
| **Operations & privacy** | Zero-drop hot reloads, compare-and-swap, instant rollback, secret-free recovery bundles, role-checked admin backend, Bearer-protected Prometheus and health endpoints, default IP and query-name redaction | — |

## Quick start

```bash
# 1. Clone the repository
git clone https://github.com/mata-my/dnsr.git
cd dnsr

# 2. Validate the starter enterprise config, zone, and RPZ rules
cargo run -p dnsrd -- --check --config examples/enterprise/dnsrd.toml

# 3. Run dnsrd with a recovery bundle and environment-supplied auth token
DNSR_ADMIN_AUTH_TOKEN="replace-with-random-token" \
  cargo run -p dnsrd -- --config examples/enterprise/dnsrd.toml --lkg-path /var/lib/dnsr/dnsrd-lkg.toml

# 4. Query the running server with dnsr-cli or dig
cargo run -p dnsr-cli -- query www.corp.example. --server 127.0.0.1 --port 5353 --type A
dig @127.0.0.1 -p 5353 www.corp.example A
```

See [examples/enterprise/README.md](examples/enterprise/README.md) for health checks, authenticated Prometheus metrics, and zero-downtime `SIGHUP` reloads.

<details>
<summary>Run tests and governance checks</summary>

```bash
cargo check -p dnsr-proto --no-default-features --locked
cargo nextest run --workspace --all-targets --all-features --locked
cargo nextest run -p dnsr-authoritative --features server --test dig_interop --run-ignored all --locked
cargo nextest run -p dnsr-server --test reference_interop --run-ignored all --locked
cargo test --workspace --doc --locked
cargo xtask verify
```

</details>

## Architecture

```mermaid
flowchart TD
    Client["Client (UDP / TCP / DoT / DoH)"] --> Validate["Validate & Rate Limit"]
    Validate --> Policy["Admission & RPZ Policy"]
    Policy -->|Block / Redirect| Reply["Response + Optional EDE"]
    Policy -->|Allow| Route{"Local Zone?"}
    Route -->|Yes| Auth["Authoritative Views"]
    Route -->|No| Fwd["Upstream Groups & Cache"]
    Auth --> Reply
    Fwd --> Reply
    Reply --> Obs["Redacted Diagnostics & Metrics"]
```

Read [docs/architecture/overview.md](docs/architecture/overview.md), [docs/architecture/dependency-rules.md](docs/architecture/dependency-rules.md), and [docs/adr/README.md](docs/adr/README.md) for layering and design decisions.

## Status

**17 verified** and **8 tested** obligations across **35 RFCs**, with live wire interoperability verified against **BIND 9**, **Knot DNS**, **NSD**, **Unbound**, and **Hickory Proto**.
Sources of truth: [coverage/capabilities/readiness.toml](coverage/capabilities/readiness.toml) · [coverage/rfc/obligations.toml](coverage/rfc/obligations.toml).

| Area | Status | Notes |
|---|---|---|
| Protocol types and wire codecs | Wire-verified | Bidirectional interop verified against Hickory Proto 0.24.4 |
| Authoritative server | Wire-verified | Live BIND `dig` interop verified, including NSEC and RRSIG negative proofs |
| Transport, zones, and secondary transfers | Interoperable | Live BIND 9, Knot DNS, NSD, and Unbound interop verified |
| Cache, policy, resolver, and proxy | In progress | Automated, negative-cache interop against Unbound and Knot DNS, and scaling suites pass |
| Server runtime, daemon, and observability | In progress | Reload-under-load zero-loss, DoT, DoH, secondary replication, dynamic updates, and live admin backend pass |
| Recursive resolver and DNSSEC validation | Experimental | Typed validation wrappers, NSEC3, trust-anchor lifecycle, and negative-cache interop pass |
| Admin contracts | Tested | Role-checked live runtime backend wired into the daemon binary |

---

<div align="center">

[CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [AGENTS.md](AGENTS.md) · [SECURITY.md](SECURITY.md) · [LICENSE](LICENSE)

Apache-2.0 · Maintained by the Malaysia AI Technical Alliance (MATA).

</div>
