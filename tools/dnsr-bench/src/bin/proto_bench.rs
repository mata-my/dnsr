//! Zero-external-benchmark-dependency L0/L1 microbenchmark runner for `dnsr-proto`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::Instant;

use dnsr_proto::{
    CompressedNameRef, HeaderFlags, MessageBuilder, MessageView, Name, NameRef, Question, RData,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, Ttl, WireCursor, WireWriter,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct BenchReport {
    smoke: bool,
    iterations_per_sample: usize,
    samples: usize,
    results: Vec<BenchResult>,
}

#[derive(Debug, Serialize)]
struct BenchResult {
    id: &'static str,
    name: &'static str,
    median_ns_per_op: f64,
    ops_per_sec: f64,
}

struct Fixtures {
    name_wire: Vec<u8>,
    name_upper: Name,
    name_lower: Name,
    query_wire: Vec<u8>,
    response_wire: Vec<u8>,
    compressed_name_offset: usize,
    record_offset: usize,
    question: Question,
    answer: ResourceRecord,
}

impl Fixtures {
    fn build() -> Result<Self, String> {
        let name_upper = Name::from_presentation("API.Example.MATA.MY.")
            .map_err(|err| format!("invalid fixture name: {err}"))?;
        let name_lower = Name::from_presentation("api.example.mata.my.")
            .map_err(|err| format!("invalid fixture name: {err}"))?;
        let name_wire = name_upper.as_wire().to_vec();
        let question = Question::new(name_lower.clone(), RecordType::A, RecordClass::IN);
        let answer = ResourceRecord::new(
            name_lower.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        );

        let mut qbuf = vec![0u8; 512];
        let mut qb = MessageBuilder::new(
            WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
            0x1234,
            HeaderFlags::query(true),
            true,
        )
        .map_err(|err| format!("query header encode failed: {err}"))?;
        qb.push_question(&question)
            .map_err(|err| format!("query question encode failed: {err}"))?;
        let qlen = qb
            .finish()
            .map_err(|err| format!("query finish failed: {err}"))?;
        qbuf.truncate(qlen);

        let mut rbuf = vec![0u8; 512];
        let mut rb = MessageBuilder::new(
            WireWriter::new(&mut rbuf, ResourceLimits::DEFAULT),
            0x1234,
            HeaderFlags::response_from(HeaderFlags::query(true), dnsr_proto::ResponseCode::NOERROR),
            true,
        )
        .map_err(|err| format!("response header encode failed: {err}"))?;
        rb.push_question(&question)
            .map_err(|err| format!("response question encode failed: {err}"))?;
        let record_offset = rb.position();
        let pushed = rb
            .try_push_answer(&answer)
            .map_err(|err| format!("response answer encode failed: {err}"))?;
        if !pushed {
            return Err(String::from("response answer unexpectedly truncated"));
        }
        let rlen = rb
            .finish()
            .map_err(|err| format!("response finish failed: {err}"))?;
        rbuf.truncate(rlen);

        Ok(Self {
            name_wire,
            name_upper,
            name_lower,
            query_wire: qbuf,
            response_wire: rbuf,
            compressed_name_offset: record_offset,
            record_offset,
            question,
            answer,
        })
    }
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
    let median_ns_per_op = timings.get(samples / 2).copied().unwrap_or(0.0);
    let ops_per_sec = if median_ns_per_op > 0.0 {
        1_000_000_000.0 / median_ns_per_op
    } else {
        0.0
    };
    BenchResult {
        id,
        name,
        median_ns_per_op,
        ops_per_sec,
    }
}

fn run_suite(smoke: bool) -> Result<BenchReport, String> {
    let fixtures = Fixtures::build()?;
    let iterations = if smoke { 1_000 } else { 50_000 };
    let samples = if smoke { 3 } else { 7 };

    let mut enc_buf = [0u8; 512];
    let results = vec![
        measure(
            "L0-01",
            "name_parse_uncompressed",
            iterations,
            samples,
            || {
                let res = NameRef::from_wire_uncompressed(black_box(&fixtures.name_wire));
                let _ = black_box(res);
            },
        ),
        measure(
            "L0-02",
            "name_eq_case_insensitive",
            iterations,
            samples,
            || {
                let eq = black_box(&fixtures.name_upper) == black_box(&fixtures.name_lower);
                let _ = black_box(eq);
            },
        ),
        measure("L0-03", "name_cmp_canonical", iterations, samples, || {
            let ord = black_box(&fixtures.name_upper).cmp(black_box(&fixtures.name_lower));
            let _ = black_box(ord);
        }),
        measure("L0-04", "name_hash", iterations, samples, || {
            let mut hasher = DefaultHasher::new();
            black_box(&fixtures.name_upper).hash(&mut hasher);
            let _ = black_box(hasher.finish());
        }),
        measure("L1-01", "query_decode", iterations, samples, || {
            let res = MessageView::parse(black_box(&fixtures.query_wire), ResourceLimits::DEFAULT);
            let _ = black_box(res);
        }),
        measure("L1-02", "response_decode", iterations, samples, || {
            let res =
                MessageView::parse(black_box(&fixtures.response_wire), ResourceLimits::DEFAULT);
            let _ = black_box(res);
        }),
        measure(
            "L1-03",
            "compressed_name_decode",
            iterations,
            samples,
            || {
                let res = CompressedNameRef::parse_in_message(
                    black_box(&fixtures.response_wire),
                    black_box(fixtures.compressed_name_offset),
                    ResourceLimits::DEFAULT,
                );
                let _ = black_box(res);
            },
        ),
        measure("L1-04", "response_encode", iterations, samples, || {
            let writer = WireWriter::new(black_box(&mut enc_buf), ResourceLimits::DEFAULT);
            let len = MessageBuilder::new(
                writer,
                0x1234,
                HeaderFlags::response_from(
                    HeaderFlags::query(true),
                    dnsr_proto::ResponseCode::NOERROR,
                ),
                true,
            )
            .and_then(|mut builder| {
                builder.push_question(&fixtures.question)?;
                let _ = builder.try_push_answer(&fixtures.answer)?;
                builder.finish()
            });
            let _ = black_box(len);
        }),
        measure("L1-05", "record_parse", iterations, samples, || {
            let res = WireCursor::with_offset(
                black_box(&fixtures.response_wire),
                black_box(fixtures.record_offset),
                ResourceLimits::DEFAULT,
            )
            .and_then(|mut cursor| dnsr_proto::ParsedRecord::decode(&mut cursor));
            let _ = black_box(res);
        }),
    ];

    Ok(BenchReport {
        smoke,
        iterations_per_sample: iterations,
        samples,
        results,
    })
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
                eprintln!("failed to serialize benchmark report: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("benchmark failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn fixtures_decode_and_smoke_suite_succeeds() {
        let fixtures = Fixtures::build().unwrap();
        assert!(MessageView::parse(&fixtures.query_wire, ResourceLimits::DEFAULT).is_ok());
        assert!(MessageView::parse(&fixtures.response_wire, ResourceLimits::DEFAULT).is_ok());
        let report = run_suite(true).unwrap();
        assert_eq!(report.results.len(), 9);
    }
}
