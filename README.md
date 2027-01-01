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

| **1.10M QPS** | **490,164 QPS** | **Zero `unsafe`** | **0.00% drop reloads** |
| :---: | :---: | :---: | :---: |
| Authoritative TCP on 4 cores · **5.00x** BIND 9 · **6.63x** Knot DNS | Warm-cache forwarding UDP · **1.07x** Unbound at **3.5x** less PSS | `#![forbid(unsafe_code)]` across first-party crates · `no_std` core | Atomic hot reloads and durable dynamic updates under load |

## Why dnsr

- **Server or library:** Deploy `dnsrd` as an authoritative, protective, and encrypted DNS server, or embed the `no_std` wire core directly into apps and appliances.
- **One domain, different networks:** First-class views match source IP, destination IP, TSIG key, or recursion flag, share zone sets, compose policies, and simulate answers before deploy.
- **Built to stay online:** Every reload compiles and checks a candidate before swapping atomically, and broken restarts recover automatically from a secret-free last-known-good bundle.
- **Security by construction:** Typed DNSSEC trust chains, resolution-wide DoS budgets, DNS rebinding guards, and redacted diagnostics come built in.

## Benchmarks

Equal CPU budget: 4 pinned cores per server (taskset -c 0-3, --workers 4) · dnsperf 2.14.0 on cores 4-15 · 3 alternating runs · 0.00% packet loss · 1,000-record zone.
Evidence: [coverage/evidence/r4-server-vs-competitors.json](coverage/evidence/r4-server-vs-competitors.json) · Reproduce: [benchmarks/compare_servers.sh](benchmarks/compare_servers.sh).

#### Authoritative TCP

| Server | Median QPS | QPS / core | Loaded PSS | Comparison |
|---|---:|---:|---:|---|
| **dnsrd** | **1,100,236** | **282,405** | **7.9 MiB** | **#1 · 5.00x BIND 9 · 6.63x Knot · 10.37x NSD** |
| BIND 9.18.39 | 220,091 | 98,349 | 36.0 MiB | 5.00x slower · 4.5x PSS |
| Knot DNS 3.3.4 | 165,864 | 140,208 | 4.9 MiB | 6.63x slower |
| NSD 4.8.0 | 106,097 | 74,193 | 137.6 MiB | 10.37x slower · 17.4x PSS |

#### Authoritative UDP

| Server | Median QPS | QPS / core | Loaded PSS | Comparison |
|---|---:|---:|---:|---|
| **dnsrd** | **439,722** | **137,675** | **6.8 MiB** | **#1 · 1.20x BIND 9 · 1.08x NSD · 1.02x Knot** |
| Knot DNS 3.3.4 | 430,837 | 131,038 | 4.9 MiB | 1.02x slower |
| NSD 4.8.0 | 406,360 | 123,257 | 137.4 MiB | 1.08x slower · 20.1x PSS |
| BIND 9.18.39 | 365,015 | 94,395 | 30.9 MiB | 1.20x slower · 4.5x PSS |

#### Warm-cache forwarding UDP

| Server | Median QPS | QPS / core | Loaded PSS | Comparison |
|---|---:|---:|---:|---|
| **dnsrd** | **490,164** | **141,343** | **7.4 MiB** | **#1 · 1.07x Unbound · 3.5x less PSS** |
| Unbound 1.19.2 | 458,517 | 129,866 | 25.9 MiB | 1.07x slower · 3.5x PSS |

#### 20-view authoritative (vs BIND 9.18.39)

Equal CPU budget: 4 pinned cores per server (`taskset -c 0-3`, `--workers 4`) · `dnsperf 2.14.0` on cores 4-15 · 3 alternating runs · 0.00% packet loss · 20 views (19 CIDR views + 1 default, client hitting late view 15), 10 shared zones + per-view override zone.
Evidence: [coverage/evidence/r4-views-vs-bind.json](coverage/evidence/r4-views-vs-bind.json) · Reproduce: [benchmarks/compare_views.sh](benchmarks/compare_views.sh).

| Workload | Server | Median QPS | QPS / core | Avg Lat (us) | Loaded PSS | Comparison |
|---|---|---:|---:|---:|---:|---|
| UDP | **dnsrd** | **436,442** | **149,735** | **211.0** | **8.7 MiB** | **1.66x QPS · 1.75x lower lat · 24.4x less PSS** |
| UDP | BIND 9.18.39 | 262,217 | 88,472 | 369.0 | 212.0 MiB | 1.66x slower · 24.4x PSS |
| TCP | **dnsrd** | **587,127** | **160,594** | **51.0** | **10.3 MiB** | **2.74x QPS · 6.12x lower lat · 21.0x less PSS** |
| TCP | BIND 9.18.39 | 214,343 | 86,897 | 312.0 | 216.6 MiB | 2.74x slower · 21.0x PSS |

<details>
<summary>Full-server scaling, 1M-record zone, and 1M-rule policy baselines</summary>

Evidence: [coverage/evidence/r4-server-baseline.json](coverage/evidence/r4-server-baseline.json) (commit `b1b12af`, 3 repetitions). Reproduce with `cargo run --release -p dnsr-bench --bin server_bench -- --reps 3 --out coverage/evidence/r4-server-baseline.json`.

| Workload | Median latency | p95 latency | Throughput |
|---|---:|---:|---:|
| Authoritative UDP multi-worker (1 / 4 / 8 workers, 16 clients, 10,000 queries) | 73.0 / 33.1 / 32.9 us | 86.2 / 53.5 / 54.1 us | 216,061 / 460,449 / 460,818 QPS |
| Authoritative UDP loopback (persistent connected socket, 1,000-record zone) | 30.2 us | 31.4 us | 32,736 QPS |
| Authoritative UDP ephemeral client (default `UdpTransport`, 1,000-record zone) | 50.7 us | 57.1 us | 19,256 QPS |
| Authoritative TCP loopback (1,000-record zone) | 33.7 us | 40.9 us | 28,562 QPS |
| Sharded cache hit scaling (1 / 4 / 8 threads) | — | — | 5.13M / 12.13M (2.36x) / 15.67M (3.05x) ops/s |
| Authoritative zone scale (100,000 records, 698.6 ms compile, 74.5 MiB) | 2,049 ns | — | 487,984 QPS |
| Authoritative zone scale (1,000,000 records, 8,505.7 ms compile, 689.9 MiB) | 2,509 ns | — | 398,608 QPS |
| Protective policy evaluation (100,000 rules, 32.8 ms compile) | 147.2 ns | — | 6.79M QPS |
| Protective policy evaluation (1,000,000 rules, 561.8 ms compile, 175.5 MiB) | 149.4 ns | — | 6.69M QPS |
| Live protected forwarding UDP (1,000,000 RPZ rules, 2,289.1 ms compile, 0.0% loss) | 52.4 us blocked / 53.3 us cached | 59.2 / 58.9 us | 18,364 / 18,317 QPS |
| Concurrent dynamic updates under live UDP traffic (24 durable updates, 0.0% loss) | 351.0 us update commit | 401.6 us update commit | 117,274 UDP QPS |
| Shared zone deduplication (100 shared zones x 100 views, 10,000 bindings, fresh subprocess) | 105.8 ms vs 2,170.7 ms compile (20.5x) | — | 73.1 vs 335.8 MiB PSS (**4.59x** less) |
| View selection (1 vs 100 views, select / with auth lookup) | 5.8 vs 18.1 ns / 47.3 vs 61.1 ns | — | — |
| Client CIDR matching (100 / 10,000 / 100,000 CIDRs across 10 views) | 17.5 / 32.6 / 40.6 ns | — | — |
| Concurrent simulation under live UDP (200 simulations, 0.0% loss) | 1.14 us simulate / 3.15 us effective all-views | 1.18 / 3.23 us | 44,167 UDP QPS |
| Concurrent large-view simulation (100 views / 10,000 CIDRs, 0.0% loss) | 6.38 us simulate / 129.58 us effective all-views | 6.74 / 137.16 us | 44,035 UDP QPS |

Single-core pre-encoded authoritative lookup and wire emit measured 38.8 ns median (25.79M QPS) in the frozen engine benchmark (`cargo run --release -p dnsr-bench --bin auth_bench`).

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
| **Full DNS Views** | Match source IP, Linux wildcard UDP PKTINFO destination IP (batched), verified TSIG key, or recursion flag via flat-arena compressed IPv4/IPv6 CIDR trie, share zone sets, compose ordered policy sets, isolate per-view caches by default, audit multi-file BIND `named.conf` bundles read-only (`dnsr bind-audit --root`) with migration completeness report and redacted secrets, detect shadowed or overlapping views, and simulate queries with dual-mode view comparison (namespaces and effective) | RFC 1035, 8945 |
| **Authoritative DNS** | Streaming AXFR and IXFR, automated secondary replication with NOTIFY, dynamic updates with TSIG access lists, ZONEMD, catalog zones, NSID, CHAOS identity hiding | RFC 1035, 1995, 1996, 2136, 4592, 5001, 5936, 8945, 8976, 9432 |
| **DNSSEC** | Typed trust chains, NSEC and NSEC3 proofs with modern defaults, inline signing, ZSK/KSK rollover, BIND key import, automated trust anchors, negative trust anchors | RFC 4034, 4035, 5011, 5155, 6840, 7646, 9276 |
| **Encrypted & fast transport** | `SO_REUSEPORT` multi-worker UDP, pipelined TCP, DoT and DoH listeners with atomic certificate reload | RFC 7766, 7858, 8484, 9715 |
| **Protective DNS & filtering** | Client admission control, conditional forwarding, named upstream groups with failover and serve-stale, response-phase RPZ for IP, NSIP, NSDNAME, and CNAME, truncate and mirror actions, hit counters, DNS64 | RFC 6147, 8767, 8914, 9520 |
| **Abuse & rebinding defense** | Sharded per-subnet rate limiting with TCP slip, per-IP TCP and DoT connection limits, interoperable DNS Cookies, case randomization, selective EDNS Client Subnet, DNS rebinding guard covering private, loopback, transition, and special-use IPv4/IPv6 ranges plus HTTPS and SVCB hints | RFC 7871, 7873, 9018, 9460 |
| **Operations & privacy** | Zero-drop hot reloads, compare-and-swap, instant rollback, secret-free recovery bundles written with private permissions, zeroized key material, server-side role-bound admin tokens (`DNSR_ADMIN_AUTH_TOKEN`, `DNSR_ADMIN_OPERATOR_TOKEN`, `DNSR_ADMIN_READONLY_TOKEN`), optional native admin HTTPS, fail-closed access and redaction defaults | — |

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

# 4. Query the running server with dnsr-cli or dig, or simulate views offline
cargo run -p dnsr-cli -- query www.corp.example. --server 127.0.0.1 --port 5353 --type A
cargo run -p dnsr-cli -- simulate --config examples/enterprise/dnsrd.toml --client 127.0.0.1 --qname www.corp.example. --compare-views --compare-mode effective
cargo run -p dnsr-cli -- bind-audit --named-conf /etc/bind/named.conf --json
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
cargo nextest run -p dnsr-server --test bind_views_interop --run-ignored all --locked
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
| Transport, zones, and secondary transfers | Interoperable | Live BIND 9 (including multi-view differential interop in [r3-bind-views-interop.json](coverage/evidence/r3-bind-views-interop.json)), Knot DNS, NSD, and Unbound interop verified |
| Cache, policy, resolver, and proxy | In progress | Automated, negative-cache interop against Unbound and Knot DNS, and scaling suites pass |
| Server runtime, daemon, and observability | In progress | Shared resolution decision engine verified by simulator-vs-runtime differential tests, cross-transport differential equivalence (UDP, TCP, DoT, DoH, sync and async), deployment rollback separating config and operational state, durable dynamic updates, secondary expiry state machine, IXFR, DoT, and DoH pass |
| Recursive resolver and DNSSEC validation | Experimental | Typed validation wrappers, NSEC3, trust-anchor lifecycle, and negative-cache interop pass |
| Admin contracts | Tested | Authenticated HTTP command endpoint wired in the daemon with fail-closed role checks, deterministic query simulation, and all-views comparison |

---

<div align="center">

[CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [AGENTS.md](AGENTS.md) · [SECURITY.md](SECURITY.md) · [LICENSE](LICENSE)

Apache-2.0 · Maintained by the Malaysia AI Technical Alliance (MATA).

</div>
