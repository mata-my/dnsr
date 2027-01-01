//! Security regression tests for authoritative zone transfer ACLs and TSIG error handling.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AxfrServePolicy, ViewRouter,
    handle_tcp_axfr_query_with_context,
};
use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RDataRef, RecordClass, RecordType,
    ResourceLimits, ResponseCode, Serial, WireWriter,
};
use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn auth_05_tsig_failure_emits_rfc8945_error_tsig_rr_and_stream_errors_emit_servfail() {
    let origin = Name::from_presentation("example.my.").unwrap();
    let text = "\
$ORIGIN example.my.
$TTL 300
@ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
";
    let doc = parse_zone(text, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert_or_publish(Arc::clone(&snap)).unwrap();
    let router = ViewRouter::single(AuthoritativeEngine::new(
        catalog,
        AuthoritativeConfig::default(),
    ));

    let good_key = TsigKey::new(
        Name::from_presentation("xfer.example.my.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"good-axfr-secret-bytes!".to_vec(),
    )
    .unwrap();
    let bad_key = TsigKey::new(
        Name::from_presentation("xfer.example.my.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"wrong-axfr-secret-bytes".to_vec(),
    )
    .unwrap();

    let mut qbuf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x5555,
        HeaderFlags::query(false),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        origin.clone(),
        RecordType::AXFR,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = b.finish().unwrap();
    qbuf.truncate(qlen);

    let now = now_epoch_secs();
    let mut signed = vec![0u8; 1024];
    let (slen, _) = sign_message(&qbuf, &bad_key, now, 300, None, &mut signed).unwrap();
    signed.truncate(slen);

    let policy = AxfrServePolicy::new(vec!["127.0.0.1/32".parse().unwrap()], Some(good_key));
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    let resp = handle_tcp_axfr_query_with_context(&router, Some(&policy), peer, None, &[], &signed)
        .unwrap();
    assert_eq!(resp.rcode(), ResponseCode::NOTAUTH);

    let frame = resp.into_frames().next().unwrap();
    let view = MessageView::parse(&frame, ResourceLimits::DEFAULT).unwrap();
    let tsig_err = view.additionals().find_map(|rr| match rr.rdata() {
        RDataRef::TSIG(t) => Some((t.error(), t.mac().len())),
        _ => None,
    });
    // RFC 8945 §5.3.2: unsigned error TSIG RR with BADSIG (16) and empty MAC.
    assert_eq!(tsig_err, Some((16, 0)));

    // Mid-stream LimitExceeded emits a final SERVFAIL frame instead of silent drop.
    let mut tiny_policy = AxfrServePolicy::new(vec!["127.0.0.1/32".parse().unwrap()], None);
    tiny_policy.limits.max_records = 1;
    let stream_resp =
        handle_tcp_axfr_query_with_context(&router, Some(&tiny_policy), peer, None, &[], &qbuf)
            .unwrap();
    let err_frame = stream_resp.into_frames().next().unwrap();
    let err_view = MessageView::parse(&err_frame, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(err_view.header().flags.rcode(), ResponseCode::SERVFAIL);
}
