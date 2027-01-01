//! Zero-external-benchmark-dependency L6 pure-engine microbenchmark for `dnsr-authoritative`.

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use dnsr_authoritative::{AuthoritativeConfig, AuthoritativeEngine};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, Name, Question, RecordClass, RecordType, ResourceLimits, Serial,
    WireWriter,
};
use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct AuthBenchReport {
    smoke: bool,
    iterations_per_sample: usize,
    samples: usize,
    results: Vec<BenchResult>,
}

#[derive(Debug, Serialize)]
struct BenchResult {
    id: &'static str,
    name: &'static str,
    median_ns_per_query: f64,
    qps: f64,
}

fn build_query(qname: &str, qtype: RecordType) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x1001,
        HeaderFlags::query(true),
        false,
    )
    .map_err(|err| format!("query header encode failed: {err}"))?;
    let name = Name::from_presentation(qname)
        .map_err(|err| format!("invalid query name `{qname}`: {err}"))?;
    b.push_question(&Question::new(name, qtype, RecordClass::IN))
        .map_err(|err| format!("query question encode failed: {err}"))?;
    let len = b
        .finish()
        .map_err(|err| format!("query finish failed: {err}"))?;
    buf.truncate(len);
    Ok(buf)
}

fn build_engine() -> Result<AuthoritativeEngine, String> {
    let origin = Name::from_presentation("bench.example.")
        .map_err(|err| format!("invalid origin: {err}"))?;
    let mut src = String::from(
        "$ORIGIN bench.example.\n\
         $TTL 300\n\
         @ IN SOA ns1.bench.example. hostmaster.bench.example. 1 3600 900 1209600 120\n\
         @ IN NS ns1.bench.example.\n\
         ns1 IN A 192.0.2.1\n\
         *.wild IN TXT \"synthetic\"\n\
         del IN NS ns1.del.bench.example.\n\
         ns1.del IN A 198.51.100.1\n",
    );
    for i in 0..500usize {
        let octet3 = (i / 250) % 256;
        let octet4 = (i % 250).saturating_add(1);
        src.push_str(&format!("h{i} IN A 10.0.{octet3}.{octet4}\n"));
    }
    let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT)
        .map_err(|err| format!("parse_zone failed: {err}"))?;
    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .map_err(|err| format!("compile_snapshot failed: {err}"))?;
    let catalog = ZoneCatalog::new();
    catalog
        .insert_or_publish(snap)
        .map_err(|err| format!("catalog insert failed: {err}"))?;
    Ok(AuthoritativeEngine::new_frozen(
        catalog,
        AuthoritativeConfig::default(),
    ))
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

fn run_suite(smoke: bool) -> Result<AuthBenchReport, String> {
    let engine = build_engine()?;
    let q_exact = build_query("h250.bench.example.", RecordType::A)?;
    let q_nxdomain = build_query("missing.bench.example.", RecordType::A)?;
    let q_nodata = build_query("h250.bench.example.", RecordType::AAAA)?;
    let q_wild = build_query("hit.wild.bench.example.", RecordType::TXT)?;
    let q_del = build_query("www.del.bench.example.", RecordType::A)?;

    let iterations = if smoke { 500 } else { 10_000 };
    let samples = if smoke { 3 } else { 5 };
    let mut out_buf = [0u8; 4096];

    let results = vec![
        measure(
            "L6-A01",
            "exact_a_lookup_encode",
            iterations,
            samples,
            || {
                let res = engine.handle_query(black_box(&q_exact), black_box(&mut out_buf), false);
                let _ = black_box(res);
            },
        ),
        measure("L6-A02", "nxdomain_negative", iterations, samples, || {
            let res = engine.handle_query(black_box(&q_nxdomain), black_box(&mut out_buf), false);
            let _ = black_box(res);
        }),
        measure("L6-A03", "nodata_negative", iterations, samples, || {
            let res = engine.handle_query(black_box(&q_nodata), black_box(&mut out_buf), false);
            let _ = black_box(res);
        }),
        measure("L6-A04", "wildcard_rfc4592", iterations, samples, || {
            let res = engine.handle_query(black_box(&q_wild), black_box(&mut out_buf), false);
            let _ = black_box(res);
        }),
        measure(
            "L6-A05",
            "delegation_glue_rfc9471",
            iterations,
            samples,
            || {
                let res = engine.handle_query(black_box(&q_del), black_box(&mut out_buf), false);
                let _ = black_box(res);
            },
        ),
    ];

    Ok(AuthBenchReport {
        smoke,
        iterations_per_sample: iterations,
        samples,
        results,
    })
}

fn main() -> ExitCode {
    let smoke = std::env::args().any(|arg| arg == "--smoke");
    match run_suite(smoke) {
        Ok(report) => match sonic_rs::to_string_pretty(&report) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("failed to serialize authoritative benchmark report: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("authoritative benchmark failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use dnsr_proto::{MessageView, ResponseCode};

    use super::*;

    #[test]
    fn workloads_produce_expected_responses_and_smoke_runs() {
        let engine = build_engine().unwrap();
        let mut out = [0u8; 4096];

        // Exact A.
        let q_exact = build_query("h250.bench.example.", RecordType::A).unwrap();
        let len = engine
            .handle_query(&q_exact, &mut out, false)
            .unwrap()
            .unwrap();
        let v = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert!(v.header().flags.is_authoritative());
        assert_eq!(v.header().flags.rcode(), ResponseCode::NOERROR);
        assert_eq!(v.answers().count(), 1);

        // NXDOMAIN.
        let q_nx = build_query("missing.bench.example.", RecordType::A).unwrap();
        let len = engine
            .handle_query(&q_nx, &mut out, false)
            .unwrap()
            .unwrap();
        let v = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert!(v.header().flags.is_authoritative());
        assert_eq!(v.header().flags.rcode(), ResponseCode::NXDOMAIN);
        assert_eq!(v.authorities().count(), 1);

        // NODATA.
        let q_nd = build_query("h250.bench.example.", RecordType::AAAA).unwrap();
        let len = engine
            .handle_query(&q_nd, &mut out, false)
            .unwrap()
            .unwrap();
        let v = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert!(v.header().flags.is_authoritative());
        assert_eq!(v.header().flags.rcode(), ResponseCode::NOERROR);
        assert_eq!(v.answers().count(), 0);
        assert_eq!(v.authorities().count(), 1);

        // Wildcard.
        let q_w = build_query("hit.wild.bench.example.", RecordType::TXT).unwrap();
        let len = engine.handle_query(&q_w, &mut out, false).unwrap().unwrap();
        let v = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert!(v.header().flags.is_authoritative());
        assert_eq!(v.answers().count(), 1);

        // Delegation + glue.
        let q_del = build_query("www.del.bench.example.", RecordType::A).unwrap();
        let len = engine
            .handle_query(&q_del, &mut out, false)
            .unwrap()
            .unwrap();
        let v = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert!(!v.header().flags.is_authoritative());
        assert_eq!(v.authorities().count(), 1);
        assert_eq!(v.additionals().count(), 1);

        let report = run_suite(true).unwrap();
        assert_eq!(report.results.len(), 5);
    }
}
