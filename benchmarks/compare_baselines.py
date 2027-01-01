#!/usr/bin/env python3
"""Compare two dnsr benchmark JSON reports and fail on regressions past a threshold.

Supports both:
- `server_baseline_benchmark` (e.g. `coverage/evidence/r4-server-baseline.json`)
- `server_comparison_benchmark` (e.g. `coverage/evidence/r4-server-vs-competitors.json`)
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class WorkloadMetrics:
    qps: float | None
    qps_per_core: float | None
    p50_us: float | None
    p99_us: float | None
    p50_is_avg: bool = False


def _opt_float(obj: dict[str, Any], key: str) -> float | None:
    val = obj.get(key)
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return None


def _detect_kind(data: dict[str, Any]) -> str:
    kind = data.get("kind")
    if isinstance(kind, str) and kind:
        return kind
    if "workloads" in data:
        return "server_comparison_benchmark"
    if "authoritative_udp_loopback" in data:
        return "server_baseline_benchmark"
    return "unknown"


def _extract_comparison(data: dict[str, Any]) -> dict[str, WorkloadMetrics]:
    out: dict[str, WorkloadMetrics] = {}
    workloads = data.get("workloads")
    if not isinstance(workloads, dict):
        return out
    for wname, entries in workloads.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("available", True):
                continue
            server = entry.get("server", "unknown")
            qps = _opt_float(entry, "median_qps")
            if qps is None:
                qps = _opt_float(entry, "qps")
            qps_per_core = _opt_float(entry, "qps_per_cpu_core")
            p50 = _opt_float(entry, "p50_us")
            p50_is_avg = False
            if p50 is None:
                p50 = _opt_float(entry, "median_avg_latency_us")
                if p50 is None:
                    p50 = _opt_float(entry, "avg_latency_us")
                p50_is_avg = p50 is not None
            p99 = _opt_float(entry, "p99_us")
            out[f"{wname}/{server}"] = WorkloadMetrics(
                qps=qps,
                qps_per_core=qps_per_core,
                p50_us=p50,
                p99_us=p99,
                p50_is_avg=p50_is_avg,
            )
    return out


def _from_latency_report(obj: Any) -> WorkloadMetrics | None:
    if not isinstance(obj, dict):
        return None
    return WorkloadMetrics(
        qps=_opt_float(obj, "qps"),
        qps_per_core=_opt_float(obj, "qps_per_cpu_core"),
        p50_us=_opt_float(obj, "median_us"),
        p99_us=_opt_float(obj, "p99_us"),
    )


def _extract_baseline(data: dict[str, Any]) -> dict[str, WorkloadMetrics]:
    out: dict[str, WorkloadMetrics] = {}
    for key in (
        "authoritative_udp_loopback",
        "authoritative_udp_ephemeral_client",
        "authoritative_tcp_loopback",
    ):
        m = _from_latency_report(data.get(key))
        if m is not None:
            out[key] = m

    pf = data.get("protective_forwarding_loopback")
    if isinstance(pf, dict):
        for sub in ("blocked_rpz_hit", "warm_cached_forward_hit"):
            m = _from_latency_report(pf.get(sub))
            if m is not None:
                out[f"protective_forwarding_loopback/{sub}"] = m

    pf1m = data.get("protected_forwarding_1m_rules_udp")
    if isinstance(pf1m, dict):
        for sub in ("blocked_rpz_hit", "warm_cached_forward_hit"):
            m = _from_latency_report(pf1m.get(sub))
            if m is not None:
                out[f"protected_forwarding_1m_rules_udp/{sub}"] = m

    mc = data.get("authoritative_udp_multicore")
    if isinstance(mc, list):
        for row in mc:
            if not isinstance(row, dict):
                continue
            workers = row.get("udp_workers", "?")
            out[f"authoritative_udp_multicore/{workers}w"] = WorkloadMetrics(
                qps=_opt_float(row, "qps"),
                qps_per_core=_opt_float(row, "qps_per_cpu_core"),
                p50_us=_opt_float(row, "p50_us"),
                p99_us=_opt_float(row, "p99_us"),
            )

    cache = data.get("cache_multicore_scaling")
    if isinstance(cache, list):
        for row in cache:
            if not isinstance(row, dict):
                continue
            threads = row.get("threads", "?")
            out[f"cache_multicore_scaling/{threads}t"] = WorkloadMetrics(
                qps=_opt_float(row, "ops_per_sec"),
                qps_per_core=_opt_float(row, "ops_per_cpu_core"),
                p50_us=None,
                p99_us=None,
            )

    zones = data.get("zone_large_scale")
    if isinstance(zones, list):
        for row in zones:
            if not isinstance(row, dict):
                continue
            cnt = row.get("record_count", "?")
            ns = _opt_float(row, "lookup_median_ns")
            out[f"zone_large_scale/{cnt}"] = WorkloadMetrics(
                qps=_opt_float(row, "qps"),
                qps_per_core=None,
                p50_us=(ns / 1_000.0) if ns is not None else None,
                p99_us=None,
            )

    for key in ("policy_large_scale", "policy_1m_scale"):
        row = data.get(key)
        if isinstance(row, dict):
            ns = _opt_float(row, "median_ns_per_query")
            out[key] = WorkloadMetrics(
                qps=_opt_float(row, "qps"),
                qps_per_core=None,
                p50_us=(ns / 1_000.0) if ns is not None else None,
                p99_us=None,
            )

    dyn = data.get("dynamic_updates_under_live_traffic")
    if isinstance(dyn, dict):
        out["dynamic_updates_under_live_traffic"] = WorkloadMetrics(
            qps=_opt_float(dyn, "udp_qps"),
            qps_per_core=None,
            p50_us=_opt_float(dyn, "update_median_us"),
            p99_us=_opt_float(dyn, "update_p95_us"),
        )

    mv = data.get("multi_view_scale")
    if isinstance(mv, dict):
        sim = mv.get("concurrent_simulation_under_live_load")
        if isinstance(sim, dict):
            out["multi_view_scale/concurrent_simulation"] = WorkloadMetrics(
                qps=_opt_float(sim, "udp_qps"),
                qps_per_core=None,
                p50_us=_opt_float(sim, "simulate_median_us"),
                p99_us=_opt_float(sim, "simulate_p95_us"),
            )

    return out


def _extract(data: dict[str, Any], kind: str) -> dict[str, WorkloadMetrics]:
    if kind == "server_comparison_benchmark":
        return _extract_comparison(data)
    if kind == "server_baseline_benchmark":
        return _extract_baseline(data)
    raise ValueError(f"unsupported benchmark kind: {kind!r}")


def _pct_delta(prev: float | None, curr: float | None) -> float | None:
    if prev is None or curr is None or prev <= 0.0:
        return None
    return (curr - prev) / prev * 100.0


def _fmt_num(val: float | None, decimals: int = 1) -> str:
    if val is None:
        return "n/a"
    if decimals == 0:
        return f"{val:,.0f}"
    return f"{val:,.{decimals}f}"


def _fmt_pair(prev: float | None, curr: float | None, decimals: int = 1, suffix: str = "") -> str:
    if prev is None and curr is None:
        return "n/a"
    return f"{_fmt_num(prev, decimals)} -> {_fmt_num(curr, decimals)}{suffix}"


def _fmt_delta(delta: float | None) -> str:
    if delta is None:
        return "n/a"
    return f"{delta:+.1f}%"


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top-level JSON value must be an object")
    return data


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Compare two dnsr benchmark JSON reports and flag regressions."
    )
    parser.add_argument("prev", type=Path, help="Baseline (previous) JSON report path")
    parser.add_argument("curr", type=Path, help="Candidate (current) JSON report path")
    parser.add_argument(
        "--max-regression-pct",
        type=float,
        default=5.0,
        help="Maximum allowed regression percentage before exiting non-zero (default: 5.0)",
    )
    args = parser.parse_args(argv)

    if args.max_regression_pct < 0.0:
        print("error: --max-regression-pct must be >= 0", file=sys.stderr)
        return 2

    try:
        prev_data = _load_json(args.prev)
        curr_data = _load_json(args.curr)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    prev_kind = _detect_kind(prev_data)
    curr_kind = _detect_kind(curr_data)
    if prev_kind != curr_kind:
        print(
            f"error: mismatched benchmark kinds: prev={prev_kind!r}, curr={curr_kind!r}",
            file=sys.stderr,
        )
        return 2

    try:
        prev_map = _extract(prev_data, prev_kind)
        curr_map = _extract(curr_data, curr_kind)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    matched = sorted(set(prev_map) & set(curr_map))
    if not matched:
        print("error: no matching workloads found between reports", file=sys.stderr)
        return 2

    prev_commit = prev_data.get("commit", "?")
    curr_commit = curr_data.get("commit", "?")
    threshold = args.max_regression_pct

    print(
        f"Benchmark comparison ({prev_kind}): `{prev_commit}` -> `{curr_commit}` "
        f"(max regression: {threshold:.1f}%)"
    )
    print()
    print(
        "| Workload | QPS (prev -> curr) | Δ QPS | QPS/core (prev -> curr) | Δ QPS/core | "
        "p50 us (prev -> curr) | p99 us (prev -> curr) | Status |"
    )
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |")

    regressions: list[str] = []
    any_avg_p50 = False
    for name in matched:
        p = prev_map[name]
        c = curr_map[name]
        if p.p50_is_avg or c.p50_is_avg:
            any_avg_p50 = True

        dqps = _pct_delta(p.qps, c.qps)
        dcore = _pct_delta(p.qps_per_core, c.qps_per_core)
        dp99 = _pct_delta(p.p99_us, c.p99_us)

        reasons: list[str] = []
        if dcore is not None:
            if dcore < -threshold:
                reasons.append(f"QPS/core {dcore:+.1f}%")
            elif dp99 is not None and dp99 > threshold:
                reasons.append(f"p99 {dp99:+.1f}%")
        else:
            if dqps is not None and dqps < -threshold:
                reasons.append(f"QPS {dqps:+.1f}%")
            if dp99 is not None and dp99 > threshold:
                reasons.append(f"p99 {dp99:+.1f}%")

        if reasons:
            status = f"REGRESS ({', '.join(reasons)})"
            regressions.append(f"{name}: {', '.join(reasons)}")
        else:
            status = "OK"

        p50_suffix = "*" if (p.p50_is_avg or c.p50_is_avg) else ""
        print(
            f"| `{name}` | {_fmt_pair(p.qps, c.qps, 0)} | {_fmt_delta(dqps)} | "
            f"{_fmt_pair(p.qps_per_core, c.qps_per_core, 0)} | {_fmt_delta(dcore)} | "
            f"{_fmt_pair(p.p50_us, c.p50_us, 1, p50_suffix)} | "
            f"{_fmt_pair(p.p99_us, c.p99_us, 1)} | {status} |"
        )

    if any_avg_p50:
        print()
        print("`*` marks `avg_latency_us` (p50 not recorded by this load generator).")

    unmatched_prev = sorted(set(prev_map) - set(curr_map))
    unmatched_curr = sorted(set(curr_map) - set(prev_map))
    if unmatched_prev or unmatched_curr:
        print()
        if unmatched_prev:
            print(f"Only in prev ({len(unmatched_prev)}): {', '.join(unmatched_prev)}")
        if unmatched_curr:
            print(f"Only in curr ({len(unmatched_curr)}): {', '.join(unmatched_curr)}")

    if regressions:
        print()
        print(f"FAIL: {len(regressions)} regression(s) exceeded {threshold:.1f}%:")
        for item in regressions:
            print(f"- {item}")
        return 1

    print()
    print(f"PASS: all {len(matched)} matched workload(s) within {threshold:.1f}%.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
