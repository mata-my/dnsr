//! Zero-external-benchmark-dependency microbenchmark runner for `dnsr-policy`.

use std::hint::black_box;
use std::net::IpAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use dnsr_policy::{DomainMatch, PolicyAction, PolicyQuery, PolicyRule, PolicySnapshot};
use dnsr_proto::{ExtendedDnsErrorCode, Name, RecordType};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct PolicyBenchReport {
    smoke: bool,
    tiers: Vec<TierReport>,
}

#[derive(Debug, Serialize)]
struct TierReport {
    tier: &'static str,
    rule_count: usize,
    results: Vec<BenchResult>,
}

#[derive(Debug, Serialize)]
struct BenchResult {
    id: &'static str,
    name: &'static str,
    median_ns_per_query: f64,
    qps: f64,
}

fn build_snapshot(rule_count: usize) -> Result<Arc<PolicySnapshot>, String> {
    let mut rules = Vec::with_capacity(rule_count);
    for i in 0..rule_count {
        let is_suffix = i % 4 == 0;
        let label = format!(
            "{}r{i}.bench.example.",
            if is_suffix { "" } else { "host." }
        );
        let name = Name::from_presentation(&label)
            .map_err(|err| format!("invalid synthetic name `{label}`: {err}"))?;
        let domain = if is_suffix {
            DomainMatch::Suffix(name)
        } else {
            DomainMatch::Exact(name)
        };
        rules.push(PolicyRule {
            id: format!("rule-{i}"),
            priority: 10,
            is_exception: false,
            domain: Some(domain),
            client_cidr: None,
            qtype: None,
            response_trigger: None,
            action: PolicyAction::NxDomain,
            ede: Some(ExtendedDnsErrorCode::FILTERED),
            tags: Vec::new(),
        });
    }
    Ok(PolicySnapshot::compile(1, rules))
}

fn measure<F>(
    id: &'static str,
    name: &'static str,
    iterations: usize,
    samples: usize,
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
    let median_ns_per_query = timings.get(samples / 2).copied().unwrap_or(0.0);
    let qps = if median_ns_per_query > 0.0 {
        1_000_000_000.0 / median_ns_per_query
    } else {
        0.0
    };
    BenchResult {
        id,
        name,
        median_ns_per_query,
        qps,
    }
}

fn run_tier(tier: &'static str, rule_count: usize, smoke: bool) -> Result<TierReport, String> {
    let snap = build_snapshot(rule_count)?;
    let client_ip: IpAddr = "192.0.2.10"
        .parse()
        .map_err(|_| String::from("invalid client IP"))?;
    let q_exact = PolicyQuery {
        client_ip,
        qname: Name::from_presentation("host.r1.bench.example.")
            .map_err(|err| format!("invalid exact name: {err}"))?,
        qtype: RecordType::A,
    };
    let q_suffix = PolicyQuery {
        client_ip,
        qname: Name::from_presentation("sub.deep.r0.bench.example.")
            .map_err(|err| format!("invalid suffix name: {err}"))?,
        qtype: RecordType::A,
    };
    let q_miss = PolicyQuery {
        client_ip,
        qname: Name::from_presentation("clean.unrelated.example.")
            .map_err(|err| format!("invalid miss name: {err}"))?,
        qtype: RecordType::A,
    };

    let iterations = if smoke { 1_000 } else { 20_000 };
    let samples = if smoke { 3 } else { 5 };
    let results = vec![
        measure("exact", "exact rule hit", iterations, samples, || {
            let _ = black_box(snap.evaluate(black_box(&q_exact)));
        }),
        measure(
            "suffix",
            "multi-level suffix hit",
            iterations,
            samples,
            || {
                let _ = black_box(snap.evaluate(black_box(&q_suffix)));
            },
        ),
        measure("miss", "default allow miss", iterations, samples, || {
            let _ = black_box(snap.evaluate(black_box(&q_miss)));
        }),
    ];

    Ok(TierReport {
        tier,
        rule_count: snap.rule_count(),
        results,
    })
}

fn main() -> ExitCode {
    let smoke = std::env::args().skip(1).any(|arg| arg == "--smoke");
    let tiers_cfg: &[(&'static str, usize)] = if smoke {
        &[("1k", 1_000), ("10k", 10_000)]
    } else {
        &[("1k", 1_000), ("10k", 10_000), ("100k", 100_000)]
    };

    let mut tiers = Vec::with_capacity(tiers_cfg.len());
    for &(name, count) in tiers_cfg {
        match run_tier(name, count, smoke) {
            Ok(report) => tiers.push(report),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    match serde_json::to_string_pretty(&PolicyBenchReport { smoke, tiers }) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: failed to serialize report: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_policy_snapshot_matches_exact_suffix_and_miss() {
        let snap = build_snapshot(16).unwrap();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();

        let exact = snap.evaluate(&PolicyQuery {
            client_ip: ip,
            qname: Name::from_presentation("host.r1.bench.example.").unwrap(),
            qtype: RecordType::A,
        });
        assert_eq!(exact.action, PolicyAction::NxDomain);
        assert_eq!(exact.matched_rule_id.as_deref(), Some("rule-1"));

        let suffix = snap.evaluate(&PolicyQuery {
            client_ip: ip,
            qname: Name::from_presentation("sub.deep.r0.bench.example.").unwrap(),
            qtype: RecordType::A,
        });
        assert_eq!(suffix.action, PolicyAction::NxDomain);
        assert_eq!(suffix.matched_rule_id.as_deref(), Some("rule-0"));

        let miss = snap.evaluate(&PolicyQuery {
            client_ip: ip,
            qname: Name::from_presentation("clean.unrelated.example.").unwrap(),
            qtype: RecordType::A,
        });
        assert_eq!(miss.action, PolicyAction::Allow);
        assert_eq!(miss.matched_rule_id, None);
    }
}
