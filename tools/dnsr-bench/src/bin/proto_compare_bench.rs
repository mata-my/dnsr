//! Comparative B01-B03 microbenchmarks evaluating `dnsr-proto` against `hickory-proto 0.24.4`
//! on identical wire and presentation fixtures.

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Instant;

use dnsr_bench::{latency_ratio, throughput_ratio};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, NameRef, Question, RData, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use hickory_proto::op::{Message as HMessage, MessageType, Query};
use hickory_proto::rr::rdata::{A, CNAME, MX};
use hickory_proto::rr::{Name as HName, RData as HRData, Record, RecordType as HRecordType};
use hickory_proto::serialize::binary::BinDecodable;
use serde::Serialize;

const NAME_PRESENTATION_UPPER: &str = "API.Sub.Example.MATA.MY.";
const NAME_PRESENTATION_LOWER: &str = "api.sub.example.mata.my.";

#[derive(Debug, Serialize)]
struct CompareReport {
    reference_implementation: &'static str,
    smoke: bool,
    warmup_iterations: usize,
    repetitions: usize,
    iterations_per_sample: usize,
    alternating_ab_order: bool,
    equivalence_verified: bool,
    reproduction_command: &'static str,
    workloads: Vec<WorkloadComparison>,
}

#[derive(Debug, Serialize)]
struct WorkloadComparison {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    dnsr_median_ns: f64,
    dnsr_iqr_ns: f64,
    reference_median_ns: f64,
    reference_iqr_ns: f64,
    dnsr_qps: f64,
    reference_qps: f64,
    throughput_ratio: Option<f64>,
    latency_ratio: Option<f64>,
}

struct Fixtures {
    name_wire: Vec<u8>,
    d_upper: Name,
    d_lower: Name,
    h_upper: HName,
    h_lower: HName,
    query_wire: Vec<u8>,
    response_wire: Vec<u8>,
    d_question: Question,
    d_answers: Vec<ResourceRecord>,
    h_response: HMessage,
}

impl Fixtures {
    /// Verifies semantic equivalence across both implementations prior to running any timed loop.
    fn verify_equivalence(&self) -> Result<(), String> {
        let d_name_ref = NameRef::from_wire_uncompressed(&self.name_wire)
            .map_err(|err| format!("dnsr NameRef parse error: {err}"))?;
        let d_name_owned = Name::from_wire_uncompressed(&self.name_wire)
            .map_err(|err| format!("dnsr Name parse error: {err}"))?;
        let h_name = HName::from_bytes(&self.name_wire)
            .map_err(|err| format!("hickory Name parse error: {err}"))?;
        if d_name_ref != d_name_owned.as_name_ref() || d_name_owned.to_string() != h_name.to_utf8()
        {
            return Err(String::from("name parse semantic mismatch"));
        }
        if self.d_upper != self.d_lower || self.h_upper != self.h_lower {
            return Err(String::from("case-insensitive name equality mismatch"));
        }

        // Query wire equivalence.
        let dq = MessageView::parse(&self.query_wire, ResourceLimits::DEFAULT)
            .map_err(|err| format!("dnsr query decode error: {err}"))?;
        let hq = HMessage::from_vec(&self.query_wire)
            .map_err(|err| format!("hickory query decode error: {err}"))?;
        if dq.header().id != hq.id()
            || dq.header().flags.recursion_desired() != hq.recursion_desired()
            || dq.header().flags.rcode().to_u16() != u16::from(hq.response_code())
            || dq.questions().count() != hq.queries().len()
            || dq.answers().count() != hq.answers().len()
            || dq.authorities().count() != hq.name_servers().len()
            || dq.additionals().count() != hq.additionals().len()
        {
            return Err(String::from("query header/section count mismatch"));
        }

        // Response wire equivalence (both directions).
        let dr = MessageView::parse(&self.response_wire, ResourceLimits::DEFAULT)
            .map_err(|err| format!("dnsr response decode error: {err}"))?;
        let hr = HMessage::from_vec(&self.response_wire)
            .map_err(|err| format!("hickory response decode error: {err}"))?;
        if dr.header().id != hr.id()
            || dr.header().flags.rcode().to_u16() != u16::from(hr.response_code())
            || dr.questions().count() != hr.queries().len()
            || dr.answers().count() != hr.answers().len()
            || dr.authorities().count() != hr.name_servers().len()
            || dr.additionals().count() != hr.additionals().len()
        {
            return Err(String::from("response header/section count mismatch"));
        }

        // Encode/decode parity on B03 payload.
        let mut encode_buf = [0u8; 512];
        let writer = WireWriter::new(&mut encode_buf, ResourceLimits::DEFAULT);
        let flags = HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR);
        let mut b = MessageBuilder::new(writer, 0x1234, flags, true)
            .map_err(|err| format!("dnsr B03 builder error: {err}"))?;
        b.push_question(&self.d_question)
            .map_err(|err| format!("dnsr B03 question error: {err}"))?;
        for rr in &self.d_answers {
            if !b
                .try_push_answer(rr)
                .map_err(|err| format!("dnsr B03 answer error: {err}"))?
            {
                return Err(String::from("dnsr B03 answer truncated"));
            }
        }
        let d_len = b
            .finish()
            .map_err(|err| format!("dnsr B03 finish error: {err}"))?;
        let h_bytes = self
            .h_response
            .to_vec()
            .map_err(|err| format!("hickory B03 encode error: {err}"))?;
        let d_from_h = MessageView::parse(&h_bytes, ResourceLimits::DEFAULT)
            .map_err(|err| format!("dnsr decode of hickory B03 failed: {err}"))?;
        let h_from_d = HMessage::from_vec(encode_buf.get(..d_len).unwrap_or(&[]))
            .map_err(|err| format!("hickory decode of dnsr B03 failed: {err}"))?;
        if d_from_h.answers().count() != self.d_answers.len()
            || h_from_d.answers().len() != self.d_answers.len()
        {
            return Err(String::from("B03 cross-decode answer count mismatch"));
        }
        Ok(())
    }

    fn build() -> Result<Self, String> {
        let d_upper = Name::from_str(NAME_PRESENTATION_UPPER)
            .map_err(|err| format!("dnsr upper name error: {err}"))?;
        let d_lower = Name::from_str(NAME_PRESENTATION_LOWER)
            .map_err(|err| format!("dnsr lower name error: {err}"))?;
        let h_upper = HName::from_str(NAME_PRESENTATION_UPPER)
            .map_err(|err| format!("hickory upper name error: {err}"))?;
        let h_lower = HName::from_str(NAME_PRESENTATION_LOWER)
            .map_err(|err| format!("hickory lower name error: {err}"))?;
        let name_wire = d_upper.as_wire().to_vec();

        let d_question = Question::new(d_lower.clone(), RecordType::A, RecordClass::IN);
        let d_answers = vec![
            ResourceRecord::new(
                d_lower.clone(),
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ),
            ResourceRecord::new(
                Name::from_str("www.sub.example.mata.my.")
                    .map_err(|err| format!("dnsr cname owner error: {err}"))?,
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::CNAME(d_lower.clone()),
            ),
            ResourceRecord::new(
                Name::from_str("mail.sub.example.mata.my.")
                    .map_err(|err| format!("dnsr mx owner error: {err}"))?,
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::MX(dnsr_proto::Mx {
                    preference: 10,
                    exchange: d_lower.clone(),
                }),
            ),
        ];

        // Small query fixture (encoded once via dnsr-proto, validated via hickory-proto).
        let mut qbuf = vec![0u8; 512];
        let mut qb = MessageBuilder::new(
            WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
            0x1234,
            HeaderFlags::query(true),
            true,
        )
        .map_err(|err| format!("query header error: {err}"))?;
        qb.push_question(&d_question)
            .map_err(|err| format!("query question error: {err}"))?;
        let qlen = qb
            .finish()
            .map_err(|err| format!("query finish error: {err}"))?;
        qbuf.truncate(qlen);

        // Compressed multi-record response fixture.
        let mut rbuf = vec![0u8; 512];
        let mut rb = MessageBuilder::new(
            WireWriter::new(&mut rbuf, ResourceLimits::DEFAULT),
            0x1234,
            HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
            true,
        )
        .map_err(|err| format!("response header error: {err}"))?;
        rb.push_question(&d_question)
            .map_err(|err| format!("response question error: {err}"))?;
        for rr in &d_answers {
            let pushed = rb
                .try_push_answer(rr)
                .map_err(|err| format!("response answer error: {err}"))?;
            if !pushed {
                return Err(String::from("response answer unexpectedly truncated"));
            }
        }
        let rlen = rb
            .finish()
            .map_err(|err| format!("response finish error: {err}"))?;
        rbuf.truncate(rlen);

        // Equivalent hickory-proto response object for B03 encoding comparison.
        let mut h_response = HMessage::new();
        h_response.set_id(0x1234);
        h_response.set_message_type(MessageType::Response);
        h_response.set_recursion_desired(true);
        h_response.add_query(Query::query(h_lower.clone(), HRecordType::A));
        h_response.add_answer(Record::from_rdata(
            h_lower.clone(),
            300,
            HRData::A(A(Ipv4Addr::new(192, 0, 2, 10))),
        ));
        h_response.add_answer(Record::from_rdata(
            HName::from_str("www.sub.example.mata.my.")
                .map_err(|err| format!("hickory cname owner error: {err}"))?,
            300,
            HRData::CNAME(CNAME(h_lower.clone())),
        ));
        h_response.add_answer(Record::from_rdata(
            HName::from_str("mail.sub.example.mata.my.")
                .map_err(|err| format!("hickory mx owner error: {err}"))?,
            300,
            HRData::MX(MX::new(10, h_lower.clone())),
        ));

        Ok(Self {
            name_wire,
            d_upper,
            d_lower,
            h_upper,
            h_lower,
            query_wire: qbuf,
            response_wire: rbuf,
            d_question,
            d_answers,
            h_response,
        })
    }
}

fn median_and_iqr(mut samples: Vec<f64>) -> (f64, f64) {
    samples.sort_by(f64::total_cmp);
    let len = samples.len();
    let median = samples.get(len / 2).copied().unwrap_or(0.0);
    let q1 = samples.get(len / 4).copied().unwrap_or(median);
    let q3 = samples
        .get((len.saturating_mul(3)) / 4)
        .copied()
        .unwrap_or(median);
    (median, (q3 - q1).max(0.0))
}

fn time_batch<F>(iterations: usize, op: &mut F) -> f64
where
    F: FnMut(),
{
    let start = Instant::now();
    for _ in 0..iterations {
        op();
    }
    start.elapsed().as_nanos() as f64 / (iterations as f64)
}

#[allow(clippy::too_many_arguments)]
fn compare<F1, F2>(
    id: &'static str,
    name: &'static str,
    category: &'static str,
    warmup_iterations: usize,
    iterations: usize,
    repetitions: usize,
    mut dnsr_op: F1,
    mut ref_op: F2,
) -> WorkloadComparison
where
    F1: FnMut(),
    F2: FnMut(),
{
    // Warm up both implementations before any timed repetition.
    for _ in 0..warmup_iterations {
        dnsr_op();
        ref_op();
    }

    let mut dnsr_samples = Vec::with_capacity(repetitions);
    let mut ref_samples = Vec::with_capacity(repetitions);
    // Alternate A/B order across repetitions to cancel thermal/turbo drift.
    for rep in 0..repetitions {
        if rep % 2 == 0 {
            dnsr_samples.push(time_batch(iterations, &mut dnsr_op));
            ref_samples.push(time_batch(iterations, &mut ref_op));
        } else {
            ref_samples.push(time_batch(iterations, &mut ref_op));
            dnsr_samples.push(time_batch(iterations, &mut dnsr_op));
        }
    }

    let (dnsr_median_ns, dnsr_iqr_ns) = median_and_iqr(dnsr_samples);
    let (reference_median_ns, reference_iqr_ns) = median_and_iqr(ref_samples);
    let dnsr_qps = if dnsr_median_ns > 0.0 {
        1_000_000_000.0 / dnsr_median_ns
    } else {
        0.0
    };
    let reference_qps = if reference_median_ns > 0.0 {
        1_000_000_000.0 / reference_median_ns
    } else {
        0.0
    };
    WorkloadComparison {
        id,
        name,
        category,
        dnsr_median_ns,
        dnsr_iqr_ns,
        reference_median_ns,
        reference_iqr_ns,
        dnsr_qps,
        reference_qps,
        throughput_ratio: throughput_ratio(dnsr_qps, reference_qps),
        latency_ratio: latency_ratio(dnsr_median_ns, reference_median_ns),
    }
}

fn run_suite(smoke: bool, iterations: usize, repetitions: usize) -> Result<CompareReport, String> {
    let fx = Fixtures::build()?;
    fx.verify_equivalence()?;
    let warmup_iterations = (iterations / 10).max(100);
    let mut encode_buf = [0u8; 512];

    let workloads = vec![
        compare(
            "B01a",
            "presentation name parse",
            "owned_vs_owned",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                let _ = black_box(Name::from_str(black_box(NAME_PRESENTATION_UPPER)));
            },
            || {
                let _ = black_box(HName::from_str(black_box(NAME_PRESENTATION_UPPER)));
            },
        ),
        compare(
            "B01b-borrowed",
            "wire name parse (borrowed NameRef vs hickory owned)",
            "borrowed_vs_owned",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                let _ = black_box(NameRef::from_wire_uncompressed(black_box(&fx.name_wire)));
            },
            || {
                let _ = black_box(HName::from_bytes(black_box(&fx.name_wire)));
            },
        ),
        compare(
            "B01b-owned",
            "wire name parse (owned Name vs hickory owned)",
            "owned_vs_owned",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                let _ = black_box(Name::from_wire_uncompressed(black_box(&fx.name_wire)));
            },
            || {
                let _ = black_box(HName::from_bytes(black_box(&fx.name_wire)));
            },
        ),
        compare(
            "B01c",
            "case-insensitive name equality",
            "owned_vs_owned",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                let _ = black_box(black_box(&fx.d_upper) == black_box(&fx.d_lower));
            },
            || {
                let _ = black_box(black_box(&fx.h_upper) == black_box(&fx.h_lower));
            },
        ),
        compare(
            "B02a-borrowed",
            "small query decode (borrowed MessageView vs hickory owned)",
            "borrowed_vs_owned",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                let _ = black_box(MessageView::parse(
                    black_box(&fx.query_wire),
                    ResourceLimits::DEFAULT,
                ));
            },
            || {
                let _ = black_box(HMessage::from_vec(black_box(&fx.query_wire)));
            },
        ),
        compare(
            "B02a-owned",
            "small query decode (owned Message vs hickory owned)",
            "owned_vs_owned",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                if let Ok(view) =
                    MessageView::parse(black_box(&fx.query_wire), ResourceLimits::DEFAULT)
                {
                    let _ = black_box(view.to_owned_message());
                }
            },
            || {
                let _ = black_box(HMessage::from_vec(black_box(&fx.query_wire)));
            },
        ),
        compare(
            "B02b-borrowed",
            "compressed response decode (borrowed MessageView vs hickory owned)",
            "borrowed_vs_owned",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                let _ = black_box(MessageView::parse(
                    black_box(&fx.response_wire),
                    ResourceLimits::DEFAULT,
                ));
            },
            || {
                let _ = black_box(HMessage::from_vec(black_box(&fx.response_wire)));
            },
        ),
        compare(
            "B02b-owned",
            "compressed response decode (owned Message vs hickory owned)",
            "owned_vs_owned",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                if let Ok(view) =
                    MessageView::parse(black_box(&fx.response_wire), ResourceLimits::DEFAULT)
                {
                    let _ = black_box(view.to_owned_message());
                }
            },
            || {
                let _ = black_box(HMessage::from_vec(black_box(&fx.response_wire)));
            },
        ),
        compare(
            "B03",
            "compressed multi-record response encode",
            "encode_caller_buf_vs_alloc",
            warmup_iterations,
            iterations,
            repetitions,
            || {
                let writer = WireWriter::new(&mut encode_buf, ResourceLimits::DEFAULT);
                let flags =
                    HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR);
                if let Ok(mut b) = MessageBuilder::new(writer, 0x1234, flags, true)
                    && b.push_question(&fx.d_question).is_ok()
                {
                    for rr in &fx.d_answers {
                        let _ = b.try_push_answer(rr);
                    }
                    let _ = black_box(b.finish());
                }
            },
            || {
                let _ = black_box(fx.h_response.to_vec());
            },
        ),
    ];

    Ok(CompareReport {
        reference_implementation: "hickory-proto 0.24.4",
        smoke,
        warmup_iterations,
        repetitions,
        iterations_per_sample: iterations,
        alternating_ab_order: true,
        equivalence_verified: true,
        reproduction_command: "cargo run --release -p dnsr-bench --features compare-hickory --bin proto_compare_bench",
        workloads,
    })
}

fn parse_args() -> Result<(bool, usize, usize), String> {
    let mut smoke = false;
    let mut iterations: Option<usize> = None;
    let mut repetitions: Option<usize> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--smoke" => smoke = true,
            "--iterations" => {
                let val = args
                    .next()
                    .ok_or_else(|| String::from("missing value for --iterations"))?;
                let parsed: usize = val
                    .parse()
                    .map_err(|err| format!("invalid --iterations `{val}`: {err}"))?;
                if parsed == 0 {
                    return Err(String::from("--iterations must be greater than zero"));
                }
                iterations = Some(parsed);
            }
            "--repetitions" => {
                let val = args
                    .next()
                    .ok_or_else(|| String::from("missing value for --repetitions"))?;
                let parsed: usize = val
                    .parse()
                    .map_err(|err| format!("invalid --repetitions `{val}`: {err}"))?;
                if parsed == 0 {
                    return Err(String::from("--repetitions must be greater than zero"));
                }
                repetitions = Some(parsed);
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    let default_iters = if smoke { 2_000 } else { 50_000 };
    let default_reps = if smoke { 3 } else { 5 };
    Ok((
        smoke,
        iterations.unwrap_or(default_iters),
        repetitions.unwrap_or(default_reps),
    ))
}

fn main() -> ExitCode {
    let (smoke, iterations, repetitions) = match parse_args() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    match run_suite(smoke, iterations, repetitions) {
        Ok(report) => match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: failed to serialize report: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn fixtures_decode_and_encode_equivalently_across_both_implementations() {
        let fx = Fixtures::build().unwrap();
        assert_eq!(fx.d_upper, fx.d_lower);
        assert_eq!(fx.h_upper, fx.h_lower);

        let dq = MessageView::parse(&fx.query_wire, ResourceLimits::DEFAULT).unwrap();
        let hq = HMessage::from_vec(&fx.query_wire).unwrap();
        assert_eq!(dq.header().id, hq.id());
        assert_eq!(dq.questions().count(), hq.queries().len());

        let dr = MessageView::parse(&fx.response_wire, ResourceLimits::DEFAULT).unwrap();
        let hr = HMessage::from_vec(&fx.response_wire).unwrap();
        assert_eq!(dr.header().id, hr.id());
        assert_eq!(dr.answers().count(), hr.answers().len());

        let h_encoded = fx.h_response.to_vec().unwrap();
        let dr_from_h = MessageView::parse(&h_encoded, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(dr_from_h.answers().count(), 3);
    }
}
