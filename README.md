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

#### 20-view authoritative (4-way vs BIND 9.18.39)

Short-duration loopback benchmark with equal CPU budget: 4 pinned cores per server (taskset -c 0-3, --workers 4) · dnsperf 2.14.0 on cores 4-15 · 3 alternating runs · 0/0 (0.00%) lost queries across all four servers and all three workloads · 20 views (19 CIDR views + 1 default), 10 shared zones + per-view override zone.
Evidence: [coverage/evidence/r4-views-vs-bind.json](coverage/evidence/r4-views-vs-bind.json) (commit `79d0dac`) · Reproduce: [benchmarks/compare_views.sh](benchmarks/compare_views.sh).

| Workload | Server | Median QPS | QPS / core | Avg Lat (us) | Lost (med/tot) | Loaded PSS | Comparison |
|---|---|---:|---:|---:|---:|---:|---|
| UDP (view 15) | **dnsrd (shared)** | **374,012** | **135,897** | **254.0** | 0/0 (0.00%) | **7.1 MiB** | **1.35x in-view · 1.34x dup · 28.7x less PSS** |
| UDP (view 15) | dnsrd (duplicated) | 428,671 | 135,103 | 214.0 | 0/0 (0.00%) | 12.7 MiB | 1.54x in-view · 16.1x less PSS |
| UDP (view 15) | BIND 9.18.39 (`in-view`) | 278,063 | 81,120 | 346.0 | 0/0 (0.00%) | 204.1 MiB | 1.35x slower · 28.7x PSS |
| UDP (view 15) | BIND 9.18.39 (duplicated) | 279,706 | 82,856 | 339.0 | 0/0 (0.00%) | 209.4 MiB | 1.34x slower · 29.5x PSS |
| TCP (view 15) | **dnsrd (shared)** | **954,915** | **251,032** | **61.0** | 0/0 (0.00%) | **7.9 MiB** | **4.96x in-view · 4.72x dup · 26.3x less PSS** |
| TCP (view 15) | dnsrd (duplicated) | 795,961 | 218,432 | 61.0 | 0/0 (0.00%) | 13.3 MiB | 4.13x in-view · 15.6x less PSS |
| TCP (view 15) | BIND 9.18.39 (`in-view`) | 192,537 | 74,649 | 253.0 | 0/0 (0.00%) | 208.0 MiB | 4.96x slower · 26.3x PSS |
| TCP (view 15) | BIND 9.18.39 (duplicated) | 202,365 | 77,932 | 271.0 | 0/0 (0.00%) | 214.5 MiB | 4.72x slower · 27.2x PSS |
| UDP (8 views) | **dnsrd (shared)** | **565,317** | **144,883** | **1,392.8** | 0/0 (0.00%) | **8.3 MiB** | **1.75x in-view · 1.63x dup · 25.2x less PSS** |
| UDP (8 views) | dnsrd (duplicated) | 528,270 | 151,172 | 1,386.3 | 0/0 (0.00%) | 13.6 MiB | 1.64x in-view · 15.4x less PSS |
| UDP (8 views) | BIND 9.18.39 (`in-view`) | 322,283 | 88,165 | 2,468.7 | 0/0 (0.00%) | 209.1 MiB | 1.75x slower · 25.2x PSS |
| UDP (8 views) | BIND 9.18.39 (duplicated) | 346,279 | 92,495 | 2,287.2 | 0/0 (0.00%) | 214.8 MiB | 1.63x slower · 25.9x PSS |

On single-view UDP, `dnsrd` shared (135,897 QPS/core) and duplicated (135,103 QPS/core) measured within 0.6% per-core efficiency while shared used 44% less loaded PSS (7.1 vs 12.7 MiB). These loopback runs measure short-duration bursts rather than sustained production WAN traffic. Persistent TCP connections default to unlimited queries per connection with idle and per-IP connection bounds, and explicit per-connection caps drain with graceful TCP FIN to prevent mid-pipeline resets.

<details>
<summary>Full-server scaling, factorial matrix, and operational qualification baselines</summary>

Evidence: [coverage/evidence/r4-server-baseline.json](coverage/evidence/r4-server-baseline.json) (commit `bec2dd9`, 3 repetitions; collected under higher transient host load than earlier standalone runs) · Operational qualification: [coverage/evidence/r4-operational-soak.json](coverage/evidence/r4-operational-soak.json) (commit `1702636`).

| Workload | Median latency | p95 latency | Throughput |
|---|---:|---:|---:|
| Authoritative UDP multi-worker (1 / 4 / 8 workers, 16 clients, 127.0.0.1, 10,000 queries) | 117.2 / 51.4 / 39.6 us | 253.5 / 940.9 / 966.9 us | 114,794 / 123,503 / 113,941 QPS |
| Authoritative UDP loopback (persistent connected socket, 1,000-record zone) | 36.4 us | 42.5 us | 28,341 QPS |
| Authoritative UDP ephemeral client (default `UdpTransport`, 1,000-record zone) | 56.7 us | 70.4 us | 15,716 QPS |
| Authoritative TCP loopback (1,000-record zone) | 46.4 us | 58.4 us | 20,434 QPS |
| Sharded cache hit scaling (1 / 4 / 8 threads) | — | — | 4.44M / 5.88M (1.32x) / 5.84M (1.31x) ops/s |
| Authoritative zone scale (100,000 records, 803.1 ms compile, 74.5 MiB) | 4,437 ns | — | 225,360 QPS |
| Authoritative zone scale (1,000,000 records, 14,404.0 ms compile, 689.9 MiB) | 7,604 ns | — | 131,514 QPS |
| Protective policy evaluation (100,000 rules, 69.6 ms compile) | 283.4 ns | — | 3.53M QPS |
| Protective policy evaluation (1,000,000 rules, 933.0 ms compile, 175.5 MiB) | 272.9 ns | — | 3.66M QPS |
| Live protected forwarding UDP (1,000,000 RPZ rules, 3,594.5 ms compile, 0.0% loss) | 59.2 us blocked / 57.8 us cached | 74.5 / 71.8 us | 15,598 / 16,183 QPS |
| Concurrent dynamic updates under live UDP traffic (24 durable updates, 0.0% loss) | 8,997.9 us update commit | 12,058.7 us update commit | 8,028 UDP QPS |
| Shared zone deduplication (100 shared zones x 100 views, 10,000 bindings, fresh subprocess) | 311.1 ms vs 3,981.4 ms compile (12.8x) | — | 73.3 vs 336.2 MiB PSS (**4.58x** less) |
| View selection (1 vs 100 views, select / with auth lookup) | 11.7 vs 29.4 ns / 68.7 vs 148.1 ns | — | — |
| Client CIDR matching (100 / 10,000 / 100,000 CIDRs across 10 views) | 180.3 / 48.0 / 57.0 ns | — | — |
| Concurrent simulation under live UDP (200 simulations, 0.0% loss) | 2.01 us simulate / 5.76 us effective all-views | 2.16 / 6.10 us | 46,592 UDP QPS |
| Concurrent large-view simulation (100 views / 10,000 CIDRs, 0.0% loss) | 8.89 us simulate / 265.89 us effective all-views | 10.85 / 2,874.78 us | 16,270 UDP QPS |

Controlled 2x2x2 UDP scaling matrix (20,000 queries per cell, 3 repetitions, 0.00% loss across all 8 cells):

| Workers | Clients | Addrs | Median QPS | p50 / p95 / p99 (us) | Total / Server / Client CPU (s) | 8w / 4w |
|---:|---:|---:|---:|---:|---:|---:|
| 4 | 16 | 1 | 124,407 | 46.6 / 798.2 / 1,710.6 | 0.34 / 0.18 / 0.16 | — |
| 8 | 16 | 1 | 126,161 | 45.9 / 656.0 / 1,293.1 | 0.35 / 0.16 / 0.19 | 1.01x |
| 4 | 16 | 4 | 127,557 | 42.1 / 753.6 / 1,508.6 | 0.33 / 0.15 / 0.18 | — |
| 8 | 16 | 4 | 121,332 | 42.8 / 708.5 / 1,414.6 | 0.36 / 0.14 / 0.22 | 0.95x |
| 4 | 64 | 1 | 148,569 | 235.4 / 1,398.4 / 3,830.6 | 0.30 / 0.14 / 0.16 | — |
| 8 | 64 | 1 | 159,296 | 219.6 / 1,383.4 / 3,028.7 | 0.33 / 0.15 / 0.18 | 1.07x |
| 4 | 64 | 4 | 145,666 | 271.1 / 1,321.9 / 3,533.7 | 0.31 / 0.13 / 0.18 | — |
| 8 | 64 | 4 | 151,348 | 207.5 / 1,452.8 / 3,265.2 | 0.33 / 0.15 / 0.18 | 1.04x |

Raising client concurrency from 16 to 64 increased median QPS across every pair (14% to 26%). Doubling workers from 4 to 8 stayed near flat (0.95x to 1.07x), spreading across 4 loopback addresses did not improve throughput over 1 address, and client CPU matched or exceeded server CPU in 7 of 8 cells. An earlier single-point 1.57x jump did not reproduce in the controlled matrix; isolating 8-worker server scaling requires a separate multi-core load generator process on dedicated cores.

Operational qualification ([coverage/evidence/r4-operational-soak.json](coverage/evidence/r4-operational-soak.json), commit `1702636`):

- Reload and rollback (500 reloads + 500 rollbacks = 1,000 transitions in 0.04 s): 1,844/1,844 queries succeeded (0 failed), FDs 16 to 16 to 16, threads 18 to 18 to 18, PSS 6,062 to 6,498 to 6,582 KiB.
- Concurrent 100 active views (20,000 queries): 20,000/20,000 succeeded (0 failed, 0 mismatches), 103,496 QPS, p50 809.0 us / p95 1,629.5 us / p99 2,534.7 us, loaded PSS 7.7 MiB, 100/100 per-view Prometheus latency histogram series populated.
- Repeated recovery restarts: 5/5 consecutive restarts (corrupt config, missing zone, broken SOA, missing RPZ) exited 0 on SIGTERM with identical recovered answers and active RPZ blocking.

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
| **Full DNS Views** | Match source IP, Linux wildcard UDP PKTINFO destination IP (batched), verified TSIG key, or recursion flag via flat-arena compressed IPv4/IPv6 CIDR trie, share zone sets, compose ordered policy sets, isolate per-view caches by default, audit multi-file BIND `named.conf` bundles read-only (`dnsr bind-audit --root`, optional `bind-migration` feature excluded from `dnsrd`) with selector behavioural equivalence verification, scope-aware directive classification, and redacted secrets, detect shadowed or overlapping views, and simulate queries with dual-mode view comparison (namespaces and effective) | RFC 1035, 8945 |
| **Authoritative DNS** | Streaming AXFR and IXFR, automated secondary replication with NOTIFY, dynamic updates with TSIG access lists, ZONEMD, catalog zones, NSID, CHAOS identity hiding | RFC 1035, 1995, 1996, 2136, 4592, 5001, 5936, 8945, 8976, 9432 |
| **DNSSEC** | Typed trust chains, NSEC and NSEC3 proofs with modern defaults, inline signing, ZSK/KSK rollover, BIND key import, automated trust anchors, negative trust anchors | RFC 4034, 4035, 5011, 5155, 6840, 7646, 9276 |
| **Encrypted & fast transport** | `SO_REUSEPORT` multi-worker UDP, pipelined TCP, DoT and DoH listeners with atomic certificate reload | RFC 7766, 7858, 8484, 9715 |
| **Protective DNS & filtering** | Client admission control, conditional forwarding, named upstream groups with failover and serve-stale, response-phase RPZ for IP, NSIP, NSDNAME, and CNAME, truncate and mirror actions, hit counters, DNS64 | RFC 6147, 8767, 8914, 9520 |
| **Abuse & rebinding defense** | Sharded per-subnet rate limiting with TCP slip, per-IP TCP and DoT connection limits, interoperable DNS Cookies, case randomization, selective EDNS Client Subnet, DNS rebinding guard covering private, loopback, transition, and special-use IPv4/IPv6 ranges plus HTTPS and SVCB hints | RFC 7871, 7873, 9018, 9460 |
| **Operations & privacy** | Zero-drop hot reloads, compare-and-swap, instant rollback, fail-fast listener startup with worker-health `/healthz` and `/readyz`, lock-free fixed-cardinality per-view Prometheus metrics with bounded latency histograms, secret-free recovery bundles written with private permissions, zeroized key material, server-side role-bound admin tokens (`DNSR_ADMIN_AUTH_TOKEN`, `DNSR_ADMIN_OPERATOR_TOKEN`, `DNSR_ADMIN_READONLY_TOKEN`), optional native admin HTTPS, fail-closed access and redaction defaults | — |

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
