# dnsr Benchmark Programme

This directory holds reproducible hardware profile definitions, workload catalogs, and server comparison scripts for `dnsr-bench`.

## Methodology

- Build with `--release` and record exact toolchain, commit SHA, and compiler flags.
- Run server workloads with warm-up before timing and multiple repetitions.
- Report medians alongside tail percentiles (p95, p99, p999) and loss percentage.
- Separate peak throughput from qualified sustainable throughput (zero incorrect responses, bounded loss, p99 within budget, memory within budget).
- Run load generation in a separate process or dedicated host (`dnsr_loadgen`, `dnsperf`, or `resperf`).
- Never use public internet latency in engineering benchmark results.

## Commands

Run the full-server loopback, multi-worker UDP, cache scaling, and large-scale policy suite:

```bash
cargo run --release -p dnsr-bench --bin server_bench
```

Run the server-agnostic multi-client UDP/TCP load generator against any DNS server:

```bash
cargo run --release -p dnsr-bench --bin dnsr_loadgen -- \
  --target 127.0.0.1:5353 --protocol udp --clients 16 --queries 20000 --warmup 1000 --json
```

Run the comparative harness across `dnsrd` and any available reference servers (`named`, `knotd`, `nsd`, `unbound`) using `dnsperf` (with `dnsr_loadgen` fallback):

```bash
bash benchmarks/compare_servers.sh --out compare-servers.json
```

On hosts where Ubuntu AppArmor restricts `named` or `unbound` from reading `/tmp` or `/mnt/tmp`, pass sanctioned temp directories via `BIND_WORKDIR` and `UNBOUND_WORKDIR` (for example under `/var/cache/bind/` and `/var/lib/unbound/`) and remove them on exit.

Run the wire-codec comparison against Hickory Proto:

```bash
cargo run --release -p dnsr-bench --features compare-hickory --bin proto_compare_bench
```

## Comparative ratios

Implemented in `tools/dnsr-bench`:

- `R_throughput = QPS_dnsr / QPS_reference` (> 1.0 favors dnsr)
- `R_latency = Latency_reference / Latency_dnsr` (> 1.0 favors dnsr)
- `R_memory = RSS_reference / RSS_dnsr` (> 1.0 favors dnsr)
- `E_n = QPS_n / (n * QPS_1)` (multi-core scaling efficiency)

## Files

- [hardware-profiles.toml](hardware-profiles.toml): standard hardware baseline profiles.
- [workloads/catalog.toml](workloads/catalog.toml): standard benchmark suites and query workloads.
- [compare_servers.sh](compare_servers.sh): side-by-side comparison harness using `dnsr_loadgen`.
