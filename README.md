<div align="center">

# dnsr

**Fast, memory-safe DNS infrastructure written in Rust.**

Run a standalone authoritative and protective DNS server, or embed the zero-dependency protocol core in your own software.

[![CI](https://github.com/mata-my/dnsr/actions/workflows/ci.yml/badge.svg)](https://github.com/mata-my/dnsr/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust MSRV](https://img.shields.io/badge/MSRV-1.95-orange.svg)](Cargo.toml)

[Why dnsr](#why-dnsr) · [Benchmarks](#benchmarks) · [Capabilities](#capabilities) · [Install](#install) · [Quick start](#quick-start) · [Architecture](#architecture) · [Status](#status)

</div>

| **1.10M QPS** | **490,164 QPS** | **28.7x less RAM** | **0.00% drop reloads** |
| :---: | :---: | :---: | :---: |
| Authoritative TCP on 4 cores · **5.00x** BIND 9 · **6.63x** Knot DNS | Warm-cache forwarding UDP · **1.07x** Unbound at **3.5x** less PSS | 20-view authoritative at **7.1 MiB PSS** · **1.35x–4.96x** BIND 9 | Atomic hot reloads and durable dynamic updates under load |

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

Evidence: [coverage/evidence/r4-server-baseline.json](coverage/evidence/r4-server-baseline.json) (commit `dfeea61`, 3 repetitions) · Operational qualification: [coverage/evidence/r4-operational-soak.json](coverage/evidence/r4-operational-soak.json) (commit `8cf2992`) · Alternating A/B reproducibility: [coverage/evidence/r4-perf-reproducibility.json](coverage/evidence/r4-perf-reproducibility.json) (reproduce with [benchmarks/ab_perf_qual.sh](benchmarks/ab_perf_qual.sh)).

| Workload | Median latency | p95 latency | Throughput |
|---|---:|---:|---:|
| Authoritative UDP multi-worker (1 / 4 / 8 workers, 16 clients, 127.0.0.1, 10,000 queries) | 86.3 / 35.1 / 32.3 us | 103.0 / 63.0 / 51.4 us | 183,729 / 420,586 / 471,944 QPS |
| Authoritative UDP loopback (persistent connected socket, 1,000-record zone) | 31.8 us | 33.2 us | 31,143 QPS |
| Authoritative UDP ephemeral client (default `UdpTransport`, 1,000-record zone) | 54.2 us | 59.6 us | 18,136 QPS |
| Authoritative TCP loopback (1,000-record zone) | 34.7 us | 40.7 us | 27,661 QPS |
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
| 4 | 16 | 1 | 481,774 | 31.7 / 51.3 / 61.4 | 0.32 / 0.10 / 0.22 | — |
| 8 | 16 | 1 | 478,417 | 32.0 / 50.4 / 59.7 | 0.36 / 0.15 / 0.21 | 0.99x |
| 4 | 16 | 4 | 480,752 | 31.7 / 51.6 / 62.2 | 0.32 / 0.13 / 0.19 | — |
| 8 | 16 | 4 | 460,156 | 33.2 / 53.3 / 64.2 | 0.33 / 0.13 / 0.20 | 0.96x |
| 4 | 64 | 1 | 568,910 | 98.9 / 191.6 / 447.9 | 0.28 / 0.11 / 0.17 | — |
| 8 | 64 | 1 | 501,927 | 108.9 / 283.1 / 380.4 | 0.31 / 0.18 / 0.13 | 0.88x |
| 4 | 64 | 4 | 552,896 | 101.1 / 216.5 / 450.8 | 0.28 / 0.09 / 0.19 | — |
| 8 | 64 | 4 | 492,014 | 107.6 / 303.7 / 418.6 | 0.32 / 0.14 / 0.18 | 0.89x |

Raising client concurrency from 16 to 64 increased median QPS across every pair (5% to 18%). Doubling workers from 4 to 8 stayed near or below parity (0.88x to 0.99x), spreading across 4 loopback addresses did not improve throughput over 1 address, and client CPU matched or exceeded server CPU in 7 of 8 cells. Isolating multi-worker server scaling beyond 4 cores requires a separate multi-core load generator process on dedicated cores.

Controlled separate-process alternating A/B and 4-way observability isolation reproducibility ([coverage/evidence/r4-perf-reproducibility.json](coverage/evidence/r4-perf-reproducibility.json), clean detached worktrees, working tree clean, rustc 1.100.0, AMD EPYC 9V45, 16 vCPUs, virtualized CPU governor, 4 pinned server cores vs 12 pinned dnsperf cores, 3 rotating repetitions, RCODE-validated with 0 unexpected RCODEs):

| Experiment | Baseline (ring-backed) | Candidate (pure-Rust cyphr 0.1.1) | Delta QPS | Delta QPS / core | Delta latency |
|---|---|---|---:|---:|---:|
| Revision A/B UDP (15 s) | `79d0dac`: 171,416 QPS (135,474/core, 1.27 cores, 450.0 us, 9,397 KiB PSS, 0 lost, comparative throttled) | `0b4668d`: 171,981 QPS (133,697/core, 1.28 cores, 435.0 us, 9,395 KiB PSS, 0 lost, comparative throttled) | +0.33% | -1.31% | -3.33% |
| Revision A/B TCP (10 s) | `79d0dac`: 193,899 QPS (178,392/core, 1.09 cores, 228.0 us, 11,402 KiB PSS, 171 lost, invalid) | `0b4668d`: 223,077 QPS (208,296/core, 1.08 cores, 242.0 us, 10,275 KiB PSS, 0 lost, comparative throttled) | +15.05% | +16.76% | +6.14% |

All runs except the baseline TCP run are classified as comparative throttled (0 lost queries under a virtualized CPU governor). The baseline TCP run on `79d0dac` lost 171 queries across 3 repetitions (median 54 lost) and is classified as invalid, so the TCP deltas are informational only.

4-way observability isolation on `0b4668d` (15 s UDP, 3 rotating repetitions, Admin HTTP enabled in all four modes, all classified comparative throttled, 0 lost and 0 unexpected RCODEs across every mode):

| Mode | Median QPS | QPS / core | CPU cores | Avg Lat (us) | Loaded PSS (KiB) | Validity |
|---|---:|---:|---:|---:|---:|---|
| Admin HTTP only (all histograms and view counters off) | 121,150 | 135,827 | 0.89 | 643.0 | 6,321 | comparative throttled |
| Counters only (view counters on, all histograms off) | 213,687 | 129,821 | 1.62 | 254.0 | 6,255 | comparative throttled |
| Global histograms + view counters (view histograms off) | 187,377 | 133,849 | 1.40 | 355.0 | 6,348 | comparative throttled |
| Counters + global and per-view histograms | 206,077 | 128,761 | 1.60 | 284.0 | 6,319 | comparative throttled |

CPU-normalized QPS/core deltas (preferred under virtualized CPU throttling where raw QPS tracks allocated vCPU time): view counters vs Admin-only -4.42%, global histograms + view counters vs counters-only +3.10%, all histograms vs counters-only -0.82%, all histograms vs global-only -3.80%, global histograms + view counters vs Admin-only -1.46%, and all histograms vs Admin-only -5.20%. Counters-only and Admin-only skip per-query latency clock reads and global latency histogram updates so no fabricated zero-microsecond samples are recorded.

Dedicated pure-Rust cyphr 0.1.1 cryptography benchmark ([coverage/evidence/r4-cyphr-crypto.json](coverage/evidence/r4-cyphr-crypto.json), zero errors across all 8 lifecycle-verified workloads on `0b4668d`):

| Workload | Accepted / Completed | Measured result |
|---|---|---|
| DoT fresh TLS 1.3 hybrid handshakes | 100 / 100 | 1,025.62 hs/s, p50 958.87 us, p99 1,666.34 us |
| DoT persistent queries | 1 / 1,000 | 24,455.83 QPS (33,333.33 QPS/core), p50 38.87 us, p99 59.45 us |
| DoH fresh TLS 1.3 hybrid handshakes | 100 / 100 | 991.83 hs/s, p50 983.76 us, p99 1,817.58 us |
| DoH HTTP/1.1 keep-alive queries | 1 / 1,000 | 15,667.11 QPS (14,285.71 QPS/core), p50 59.88 us, p99 95.63 us, 8,059 KiB PSS |
| DNSSEC verify (Ed25519 / P-256 / P-384 / RSA-2048 SHA-256) | — | 23,512.19 / 5,146.35 / 1,418.95 / 14,068.55 ops/s (42.53 / 194.31 / 704.75 / 71.08 us avg) |
| DNSSEC sign (Ed25519 / P-256) | — | 26,085.22 / 2,947.46 rrsets/s (38.34 / 339.27 us avg) |
| TSIG-signed streaming AXFR (10,000 records) | — | 73,382.57 rec/s, 136.27 ms, single-process 21,358 KiB PSS / 24,684 KiB peak RSS |
| Live atomic DoT cert reload under load | — | 1,504.55 us reload latency, 1,672 in-flight OK, 0 failed, new cert served |

Server-side DoH HTTP/1.1 keep-alive reuses a single TLS connection across all 1,000 queries (11.1x the earlier single-request-per-connection baseline of 1,416.88 QPS). Single-process `signed_axfr` PSS/RSS reflects the combined client and server binary after prior benchmark workloads rather than an isolated server process.

BIND migration auditor scale benchmark ([coverage/evidence/r4-migration-scale.json](coverage/evidence/r4-migration-scale.json), merged sorted disjoint intervals on `0b4668d`, interactive 4,000-probe cap vs full qualification):

| Tier | Views | CIDRs | Interactive (ms / RSS / probes / assurance) | Full qualification (ms / RSS / probes / assurance) | Namespace matrix |
|---|---:|---:|---|---|---|
| Small organization | 10 | 100 | 0.72 / 3,652 KiB / 113 / probe verified | 3.61 / 3,728 KiB / 113 / probe verified | true |
| University | 100 | 10,000 | 130.65 / 15,020 KiB / 4,000 / translated | 200.28 / 16,696 KiB / 10,103 / probe verified | true |
| Large government | 500 | 50,000 | 1,667.72 / 61,144 KiB / 4,000 / translated | 2,920.37 / 68,964 KiB / 50,503 / probe verified | true |
| Stress qualification | 1,000 | 100,000 | 5,703.17 / 121,776 KiB / 4,000 / translated | 11,997.13 / 134,388 KiB / 101,003 / probe verified | true |

Interactive mode caps selector probes at 4,000 and fails closed to translated above 10 views. Full qualification (`--full` or `--max-probes`) evaluates every generated probe and reaches probe verified across all four tiers up to 1,000 views and 100,000 CIDRs.

Operational qualification ([coverage/evidence/r4-operational-soak.json](coverage/evidence/r4-operational-soak.json)):

- Reload and rollback (500 reloads + 500 rollbacks = 1,000 transitions in 0.0280 s): 4,577/4,577 queries succeeded (0 failed), FDs 16 to 16 to 15, threads 18 to 18 to 18, 5-point PSS checkpoints 6,008 / 6,204 / 6,236 / 6,248 / 6,332 KiB, VmRSS 8,384 to 8,688 KiB.
- Revision-verified reload and rollback (50 reloads + 50 rollbacks = 100 transitions): 101 unique revisions observed, 100/100 UDP verified, 100/100 TCP verified, 0 mismatches, 0 errors.
- Reload during slow upstream (150 ms reply delay): 8/8 in-flight queries succeeded (0 failed) across 3 reload/rollback pairs, and the initial serving snapshot dropped to zero strong references after completion.
- Concurrent 100 active views (20,000 queries): 20,000/20,000 succeeded (0 failed, 0 mismatches), 181,864 QPS, p50 515.7 us / p95 542.2 us / p99 569.1 us, loaded PSS 8,495 KiB (8.3 MiB), 100/100 per-view Prometheus latency histogram series populated.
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
| **Full DNS Views** | Match source IP, Linux wildcard UDP PKTINFO destination IP (batched), verified TSIG key, or recursion flag via flat-arena compressed IPv4/IPv6 CIDR trie, share zone sets, compose ordered policy sets, isolate per-view caches by default, audit multi-file BIND `named.conf` bundles read-only (`dnsr bind-audit --root`, optional `bind-migration` feature excluded from `dnsrd`) with exact IPv4/IPv6 interval-subtraction coverage, full vs partial shadowing classification, independent single-predicate-flip negative coverage checks, interactive and full (`--full` / `--max-probes`) selector qualification, live BIND differential migration interop, scope-aware directive classification, and redacted secrets, detect shadowed or overlapping views, and simulate queries with dual-mode view comparison (namespaces and effective) | RFC 1035, 8945 |
| **Authoritative DNS** | Streaming AXFR and IXFR, automated secondary replication with NOTIFY, dynamic updates with TSIG access lists, ZONEMD, catalog zones, NSID, CHAOS identity hiding | RFC 1035, 1995, 1996, 2136, 4592, 5001, 5936, 8945, 8976, 9432 |
| **DNSSEC** | Pure-Rust `cyphr` cryptography (zero C/native crypto dependencies such as `ring`, `openssl`, or `aws-lc`), typed trust chains, NSEC and NSEC3 proofs with modern defaults, inline signing, ZSK/KSK rollover, BIND key import, automated trust anchors, negative trust anchors | RFC 4034, 4035, 5011, 5155, 6840, 7646, 9276 |
| **Encrypted & fast transport** | `SO_REUSEPORT` multi-worker UDP, pipelined TCP, pure-Rust `cyphr-tls` DoT and HTTP/1.1 keep-alive DoH listeners (TLS 1.3 with hybrid post-quantum key exchange and TLS 1.2 compatibility), per-endpoint pooled encrypted upstreams with explicit bootstrap modes (`pinned`, `bootstrap`, `system`, `lkg`), and atomic certificate reload | RFC 7766, 7858, 8484, 9715 |
| **Protective DNS & filtering** | Client admission control, conditional forwarding, named upstream groups with failover and serve-stale, response-phase RPZ for IP, NSIP, NSDNAME, and CNAME, truncate and mirror actions, hit counters, DNS64 | RFC 6147, 8767, 8914, 9520 |
| **Abuse & rebinding defense** | Sharded per-subnet rate limiting with TCP slip, per-IP TCP and DoT connection limits, interoperable DNS Cookies, case randomization, selective EDNS Client Subnet, DNS rebinding guard covering private, loopback, transition, and special-use IPv4/IPv6 ranges plus HTTPS and SVCB hints | RFC 7871, 7873, 9018, 9460 |
| **Operations & privacy** | Zero-drop hot reloads, compare-and-swap, instant rollback, fail-fast listener startup with worker-health `/healthz` and `/readyz`, sharded lock-free cache-line-aligned per-view Prometheus metrics with independent global and per-view counter and latency histogram toggles, secret-free recovery bundles written with private permissions, zeroized key material, server-side role-bound admin tokens (`DNSR_ADMIN_AUTH_TOKEN`, `DNSR_ADMIN_OPERATOR_TOKEN`, `DNSR_ADMIN_READONLY_TOKEN`), optional native admin HTTPS, fail-closed access and redaction defaults | — |

## Install

Install the standalone server daemon (`dnsrd`) and CLI (`dnsr`) with Cargo, or download pre-built archives and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/mata-my/dnsr/releases):

```bash
cargo install dnsrd dnsr-cli --locked
```

Embed the library facade or the zero-dependency `no_std + alloc` wire core in a Rust project:

```toml
[dependencies]
# Facade crate with explicit feature flags
dnsr = { version = "0.1", features = ["proto", "net", "zone", "authoritative"] }

# Or depend directly on the no_std wire core
dnsr-proto = { version = "0.1", default-features = false }
```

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
cargo nextest run -p dnsr-server --features bind-migration --test bind_migration_interop --run-ignored all --locked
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
