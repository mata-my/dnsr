//! Zero-external-benchmark-dependency L3 microbenchmark runner for `dnsr-zone`.

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use dnsr_proto::{Name, RecordClass, RecordType, Serial};
use dnsr_zone::{ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};
use serde::Serialize;

const ORIGIN_STR: &str = "bench.example.";

#[derive(Debug, Serialize)]
struct ZoneBenchReport {
    smoke: bool,
    tiers: Vec<TierReport>,
}

#[derive(Debug, Serialize)]
struct TierReport {
    tier: &'static str,
    target_records: usize,
    actual_records: usize,
    results: Vec<BenchResult>,
}

#[derive(Debug, Serialize)]
struct BenchResult {
    id: &'static str,
    name: &'static str,
    median_ns_per_op: f64,
    ops_per_sec: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    records_per_sec: Option<f64>,
}

fn generate_zone(target_records: usize) -> String {
    let mut out = String::with_capacity(target_records.saturating_mul(32));
    out.push_str("$ORIGIN bench.example.\n");
    out.push_str("$TTL 300\n");
    out.push_str("@ IN SOA ns1.bench.example. hostmaster.bench.example. 1 3600 900 1209600 300\n");
    out.push_str("@ IN NS ns1.bench.example.\n");
    out.push_str("@ IN NS ns2.bench.example.\n");
    out.push_str("ns1 IN A 192.0.2.1\n");
    out.push_str("ns2 IN A 192.0.2.2\n");
    out.push_str("*.wild IN TXT \"wildcard\"\n");
    out.push_str("del IN NS ns1.del.bench.example.\n");
    out.push_str("ns1.del IN A 198.51.100.1\n");

    let fixed = 8usize;
    let host_count = target_records.saturating_sub(fixed);
    for i in 0..host_count {
        let octet3 = (i / 250) % 256;
        let octet4 = (i % 250).saturating_add(1);
        out.push_str(&format!("h{i} IN A 10.0.{octet3}.{octet4}\n"));
    }
    out
}

fn measure<F>(
    id: &'static str,
    name: &'static str,
    iterations: usize,
    samples: usize,
    records_per_op: Option<usize>,
    mut op: F,
) -> BenchResult
where
    F: FnMut(),
{
    let mut timings = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        for _ in 0..iterations {
            op();
        }
        let elapsed_ns = start.elapsed().as_nanos() as f64;
        timings.push(elapsed_ns / (iterations as f64));
    }
    timings.sort_by(f64::total_cmp);
    let median_ns_per_op = timings.get(samples / 2).copied().unwrap_or(0.0);
    let ops_per_sec = if median_ns_per_op > 0.0 {
        1_000_000_000.0 / median_ns_per_op
    } else {
        0.0
    };
    let records_per_sec = records_per_op.map(|r| ops_per_sec * (r as f64));
    BenchResult {
        id,
        name,
        median_ns_per_op,
        ops_per_sec,
        records_per_sec,
    }
}

fn run_tier(tier: &'static str, target_records: usize, smoke: bool) -> Result<TierReport, String> {
    let origin = Name::from_presentation(ORIGIN_STR)
        .map_err(|err| format!("invalid origin `{ORIGIN_STR}`: {err}"))?;
    let source = generate_zone(target_records);
    let doc = parse_zone(&source, &origin, RecordClass::IN, ZoneLimits::DEFAULT)
        .map_err(|err| format!("parse_zone failed for tier {tier}: {err}"))?;
    let actual_records = doc.len();
    let gen0 = ZoneGeneration::new(0, Serial::new(1), 1_700_000_000);
    let snap = compile_snapshot(&doc, gen0, ZoneLimits::DEFAULT)
        .map_err(|err| format!("compile_snapshot failed for tier {tier}: {err}"))?;

    let q_exact = Name::from_presentation("h0.bench.example.")
        .map_err(|err| format!("invalid exact name: {err}"))?;
    let q_missing = Name::from_presentation("missing.bench.example.")
        .map_err(|err| format!("invalid missing name: {err}"))?;
    let q_wild = Name::from_presentation("hit.wild.bench.example.")
        .map_err(|err| format!("invalid wildcard name: {err}"))?;
    let q_del = Name::from_presentation("www.del.bench.example.")
        .map_err(|err| format!("invalid delegation name: {err}"))?;

    let parse_iters = if smoke { 1 } else { 5 };
    let lookup_iters = if smoke { 500 } else { 10_000 };
    let samples = if smoke { 3 } else { 5 };

    let results = vec![
        measure(
            "L3-01",
            "parse_zone",
            parse_iters,
            samples,
            Some(actual_records),
            || {
                let res = parse_zone(
                    black_box(&source),
                    black_box(&origin),
                    RecordClass::IN,
                    ZoneLimits::DEFAULT,
                );
                let _ = black_box(res);
            },
        ),
        measure(
            "L3-02",
            "compile_snapshot",
            parse_iters,
            samples,
            Some(actual_records),
            || {
                let res = compile_snapshot(black_box(&doc), gen0, ZoneLimits::DEFAULT);
                let _ = black_box(res);
            },
        ),
        measure("L3-03", "lookup_exact", lookup_iters, samples, None, || {
            let res = snap.lookup(black_box(&q_exact), RecordType::A);
            let _ = black_box(res);
        }),
        measure(
            "L3-04",
            "lookup_nxdomain",
            lookup_iters,
            samples,
            None,
            || {
                let res = snap.lookup(black_box(&q_missing), RecordType::A);
                let _ = black_box(res);
            },
        ),
        measure(
            "L3-05",
            "lookup_wildcard_rfc4592",
            lookup_iters,
            samples,
            None,
            || {
                let res = snap.lookup(black_box(&q_wild), RecordType::TXT);
                let _ = black_box(res);
            },
        ),
        measure(
            "L3-06",
            "lookup_delegation_glue_rfc9471",
            lookup_iters,
            samples,
            None,
            || {
                let res = snap.lookup(black_box(&q_del), RecordType::A);
                let _ = black_box(res);
            },
        ),
    ];

    Ok(TierReport {
        tier,
        target_records,
        actual_records,
        results,
    })
}

fn run_suite(smoke: bool) -> Result<ZoneBenchReport, String> {
    let specs: &[(&'static str, usize)] = if smoke {
        &[("XS", 100), ("S", 1_000)]
    } else {
        &[("XS", 100), ("S", 1_000), ("M", 10_000)]
    };
    let mut tiers = Vec::with_capacity(specs.len());
    for &(name, size) in specs {
        tiers.push(run_tier(name, size, smoke)?);
    }
    Ok(ZoneBenchReport { smoke, tiers })
}

fn main() -> ExitCode {
    let smoke = std::env::args().any(|arg| arg == "--smoke");
    match run_suite(smoke) {
        Ok(report) => match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("failed to serialize zone benchmark report: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("zone benchmark failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dnsr_zone::LookupOutcome;

    use super::*;

    #[test]
    fn synthetic_zone_hits_all_four_lookup_outcomes_and_smoke_runs() {
        let origin = Name::from_presentation(ORIGIN_STR).unwrap();
        let src = generate_zone(100);
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        assert_eq!(doc.len(), 100);
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();

        assert!(matches!(
            snap.lookup(
                &Name::from_presentation("h0.bench.example.").unwrap(),
                RecordType::A
            ),
            LookupOutcome::Exact { .. }
        ));
        assert!(matches!(
            snap.lookup(
                &Name::from_presentation("missing.bench.example.").unwrap(),
                RecordType::A
            ),
            LookupOutcome::NxDomain { .. }
        ));
        assert!(matches!(
            snap.lookup(
                &Name::from_presentation("hit.wild.bench.example.").unwrap(),
                RecordType::TXT
            ),
            LookupOutcome::Wildcard { .. }
        ));
        assert!(matches!(
            snap.lookup(
                &Name::from_presentation("www.del.bench.example.").unwrap(),
                RecordType::A
            ),
            LookupOutcome::Delegation(ref r) if r.glue.len() == 1
        ));

        let report = run_suite(true).unwrap();
        assert_eq!(report.tiers.len(), 2);
        assert_eq!(report.tiers.first().unwrap().results.len(), 6);
    }
}
