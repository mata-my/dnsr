//! Async execution for `dnsr resolve` using `dnsr::resolver::EmbeddedResolver`.

use std::fmt::Write as _;

use dnsr::proto::{
    HeaderFlags, MessageBuilder, MessageView, ResourceLimits, ResourceRecord, ResponseCode,
    WireWriter,
};
use dnsr::resolver::{
    CacheTraceStatus, EmbeddedResolver, ResolveOutcome, ResolveStatus, ResolverConfig,
};
use serde::Serialize;

use crate::args::ResolveArgs;
use crate::format::{JSON_SCHEMA_VERSION, format_rdata};
use crate::run::{EXIT_DNS_OR_TRANSPORT_ERROR, EXIT_OK, QueryOutcome};

#[derive(Debug, Serialize)]
struct ResolveRecordJson {
    name: String,
    ttl: u32,
    rclass: String,
    rtype: String,
    rdata: String,
}

#[derive(Debug, Serialize)]
struct ResolveJson {
    schema_version: u32,
    status: &'static str,
    from_cache: bool,
    is_stale: bool,
    coalesced: bool,
    cache_status: &'static str,
    upstreams_tried: Vec<String>,
    elapsed_us: u64,
    records: Vec<ResolveRecordJson>,
    authority: Vec<ResolveRecordJson>,
}

/// Executes `dnsr resolve` via [`EmbeddedResolver`] and formats human or JSON output.
pub async fn execute_resolve(args: &ResolveArgs) -> Result<QueryOutcome, String> {
    let mut cfg = ResolverConfig::new(args.servers.clone());
    cfg.search_domains = args.search_domains.clone();
    cfg.timeout = args.timeout;
    let resolver =
        EmbeddedResolver::new(cfg).map_err(|err| format!("failed to create resolver: {err}"))?;
    let outcome = resolver
        .resolve_with_search("cli", &args.input, args.qtype)
        .await
        .map_err(|err| format!("DNS resolution failed: {err}"))?;

    let exit_code = match outcome.status {
        ResolveStatus::Answer | ResolveStatus::NoData => EXIT_OK,
        ResolveStatus::NxDomain | ResolveStatus::ServFail | ResolveStatus::Refused => {
            EXIT_DNS_OR_TRANSPORT_ERROR
        }
    };

    let output = if args.json {
        format_resolve_json(&outcome)?
    } else {
        format_resolve_human(&outcome)
    };
    Ok(QueryOutcome { output, exit_code })
}

fn status_label(status: ResolveStatus) -> &'static str {
    match status {
        ResolveStatus::Answer => "Answer",
        ResolveStatus::NxDomain => "NxDomain",
        ResolveStatus::NoData => "NoData",
        ResolveStatus::ServFail => "ServFail",
        ResolveStatus::Refused => "Refused",
    }
}

fn cache_status_label(status: CacheTraceStatus) -> &'static str {
    match status {
        CacheTraceStatus::Miss => "miss",
        CacheTraceStatus::PositiveHit => "positive_hit",
        CacheTraceStatus::StaleHit => "stale_hit",
        CacheTraceStatus::NegativeHit => "negative_hit",
        CacheTraceStatus::FailureHit => "failure_hit",
    }
}

fn format_owned_rdata(rr: &ResourceRecord) -> String {
    let mut buf = vec![0u8; 4096];
    let flags = HeaderFlags::response_from(HeaderFlags::query(false), ResponseCode::NOERROR);
    let Ok(mut builder) = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0,
        flags,
        false,
    ) else {
        return String::from("<encode-error>");
    };
    if !matches!(builder.try_push_answer(rr), Ok(true)) {
        return String::from("<encode-error>");
    }
    let Ok(len) = builder.finish() else {
        return String::from("<encode-error>");
    };
    let Some(slice) = buf.get(..len) else {
        return String::from("<encode-error>");
    };
    let Ok(view) = MessageView::parse(slice, ResourceLimits::DEFAULT) else {
        return String::from("<decode-error>");
    };
    view.answers()
        .next()
        .map_or_else(|| String::from("<missing>"), |r| format_rdata(r.rdata()))
}

fn format_resolve_human(outcome: &ResolveOutcome) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "status: {}", status_label(outcome.status));
    let _ = writeln!(out, "from_cache: {}", outcome.from_cache);
    let upstreams: Vec<String> = outcome
        .trace
        .upstreams_tried
        .iter()
        .map(ToString::to_string)
        .collect();
    let _ = writeln!(out, "upstreams_tried: {}", upstreams.join(", "));
    let _ = writeln!(out, "elapsed_us: {}", outcome.trace.elapsed_us);
    for rr in &outcome.records {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            rr.name,
            rr.ttl.as_seconds(),
            rr.rclass,
            rr.rtype(),
            format_owned_rdata(rr)
        );
    }
    out.trim_end().to_owned()
}

fn record_to_json(rr: &ResourceRecord) -> ResolveRecordJson {
    ResolveRecordJson {
        name: rr.name.to_string(),
        ttl: rr.ttl.as_seconds(),
        rclass: rr.rclass.to_string(),
        rtype: rr.rtype().to_string(),
        rdata: format_owned_rdata(rr),
    }
}

fn format_resolve_json(outcome: &ResolveOutcome) -> Result<String, String> {
    let report = ResolveJson {
        schema_version: JSON_SCHEMA_VERSION,
        status: status_label(outcome.status),
        from_cache: outcome.from_cache,
        is_stale: outcome.is_stale,
        coalesced: outcome.coalesced,
        cache_status: cache_status_label(outcome.trace.cache_status),
        upstreams_tried: outcome
            .trace
            .upstreams_tried
            .iter()
            .map(ToString::to_string)
            .collect(),
        elapsed_us: outcome.trace.elapsed_us,
        records: outcome.records.iter().map(record_to_json).collect(),
        authority: outcome.authority.iter().map(record_to_json).collect(),
    };
    sonic_rs::to_string_pretty(&report)
        .map_err(|err| format!("failed to serialize resolve JSON: {err}"))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr::proto::{Name, RData, RecordClass, Serial, Soa, Ttl};
    use tokio::net::UdpSocket;

    use super::*;
    use crate::args::{CliCommand, parse_args};

    fn mock_reply(query: &[u8], rcode: ResponseCode) -> Vec<u8> {
        let qv = MessageView::parse(query, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap().to_owned_question();
        let flags = HeaderFlags::response_from(qv.header().flags, rcode);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            flags,
            true,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        if rcode == ResponseCode::NOERROR {
            assert!(
                b.try_push_answer(&ResourceRecord::new(
                    q.qname,
                    RecordClass::IN,
                    Ttl::from_wire(120),
                    RData::A(Ipv4Addr::new(192, 0, 2, 55)),
                ))
                .unwrap()
            );
        } else {
            assert!(
                b.try_push_authority(&ResourceRecord::new(
                    Name::from_presentation("example.my.").unwrap(),
                    RecordClass::IN,
                    Ttl::from_wire(60),
                    RData::SOA(Soa {
                        mname: Name::from_presentation("ns1.example.my.").unwrap(),
                        rname: Name::from_presentation("hm.example.my.").unwrap(),
                        serial: Serial::new(1),
                        refresh: 3_600,
                        retry: 600,
                        expire: 7_200,
                        minimum: 60,
                    }),
                ))
                .unwrap()
            );
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[tokio::test]
    async fn execute_resolve_human_json_and_exit_codes() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..2 {
                let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                    break;
                };
                let qv = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
                let qname = qv.questions().next().unwrap().qname().to_owned_name();
                let rcode = if qname == Name::from_presentation("absent.example.my.").unwrap() {
                    ResponseCode::NXDOMAIN
                } else {
                    ResponseCode::NOERROR
                };
                let reply = mock_reply(&buf[..n], rcode);
                let _ = server.send_to(&reply, peer).await;
            }
        });

        let CliCommand::Resolve(ok_args) = parse_args(
            [
                "resolve",
                "app.example.my.",
                "--server",
                &addr.to_string(),
                "--json",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap() else {
            panic!("expected resolve");
        };
        let ok = execute_resolve(&ok_args).await.unwrap();
        assert_eq!(ok.exit_code, EXIT_OK);
        use sonic_rs::{JsonContainerTrait, JsonValueTrait};
        let parsed: sonic_rs::Value = sonic_rs::from_str(&ok.output).unwrap();
        assert_eq!(
            parsed.get("schema_version").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            parsed.get("status").and_then(|v| v.as_str()),
            Some("Answer")
        );
        assert_eq!(
            parsed
                .get("records")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.get("rdata"))
                .and_then(|v| v.as_str()),
            Some("192.0.2.55")
        );
        assert_eq!(
            parsed.get("from_cache").and_then(|v| v.as_bool()),
            Some(false)
        );

        let CliCommand::Resolve(nx_args) = parse_args(
            [
                "resolve",
                "absent.example.my.",
                "--server",
                &addr.to_string(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap() else {
            panic!("expected resolve");
        };
        let nx = execute_resolve(&nx_args).await.unwrap();
        assert_eq!(nx.exit_code, EXIT_DNS_OR_TRANSPORT_ERROR);
        assert!(nx.output.contains("status: NxDomain"));
        assert!(nx.output.contains("from_cache: false"));
        assert!(nx.output.contains("upstreams_tried:"));
        assert!(nx.output.contains("elapsed_us:"));
    }
}
