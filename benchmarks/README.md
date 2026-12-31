# dnsr Benchmark Programme

This directory holds reproducible hardware profile definitions, standard workload catalogs, and evidence conventions for `dnsr-bench`.

## Methodology

- Build with `--release` and record exact toolchain, commit SHA, and compiler flags.
- Run server workloads with at least 30 seconds of warm-up, 60 seconds of measurement, and 5 repetitions.
- Report medians alongside interquartile ranges or confidence intervals.
- Separate peak throughput from qualified sustainable throughput (zero incorrect responses, bounded loss, p99 within budget, memory within budget).
- Run load generation in a separate process or dedicated host (`dnsperf` / `resperf` alongside `dnsr-bench`).
- Never use public internet latency in engineering benchmark results.

## Comparative ratios

Implemented in `tools/dnsr-bench`:

- `R_throughput = QPS_dnsr / QPS_reference` (> 1.0 favors `dnsr`)
- `R_latency = Latency_reference / Latency_dnsr` (> 1.0 favors `dnsr`)
- `R_memory = RSS_reference / RSS_dnsr` (> 1.0 favors `dnsr`)
- `E_n = QPS_n / (n * QPS_1)` (multi-core scaling efficiency)

## Files

- [hardware-profiles.toml](hardware-profiles.toml): standard hardware baseline profiles.
- [workloads/catalog.toml](workloads/catalog.toml): standard benchmark suites (`B01`-`B28`) and query workloads (`W01`-`W16`).
