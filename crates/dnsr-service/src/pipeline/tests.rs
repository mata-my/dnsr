use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use dnsr_authoritative::{AuthoritativeConfig, AuthoritativeEngine, ViewRouter};
use dnsr_net::SyncFastPath;
use dnsr_observe::{MetricsObserver, MetricsRegistry, TransportKind};
use dnsr_policy::{DomainMatch, PolicyAction, PolicyRule, PolicySnapshot, RebindingConfig};
use dnsr_proto::{
    EdnsOptionRef, ExtendedDnsErrorCode, HeaderFlags, MessageBuilder, MessageView, Name,
    OperationCode, OptRecord, Question, RData, RDataRef, RecordClass, RecordType, ResourceLimits,
    ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_resolver::{EmbeddedResolver, ResolverConfig};
use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};
use tokio::net::UdpSocket;

use super::types::*;
use crate::decisions::DecisionLog;
use crate::service::{AsyncQueryService, QueryContext};

fn make_local_router() -> ViewRouter {
    let origin = Name::from_presentation("local.test.").unwrap();
    let src = "\
$TTL 300
@ IN SOA ns1.local.test. hm.local.test. 1 3600 900 1209600 300
@ IN NS ns1.local.test.
app IN A 192.0.2.50
";
    let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(1, dnsr_proto::Serial::new(1), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .unwrap();
    let cat = ZoneCatalog::new();
    cat.insert_or_publish(snap).unwrap();
    ViewRouter::single(AuthoritativeEngine::new(
        cat,
        AuthoritativeConfig::default(),
    ))
}

fn build_query(qname: &str, qtype: RecordType, edns_size: Option<u16>) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x1234,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation(qname).unwrap(),
        qtype,
        RecordClass::IN,
    ))
    .unwrap();
    if let Some(sz) = edns_size {
        b.set_edns(&OptRecord::new(sz)).unwrap();
    }
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
}

async fn spawn_mock_upstream(
    answer_ip: Ipv4Addr,
    ttl_secs: u32,
    fail_mode: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    many_records: usize,
) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 4096];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            hits.fetch_add(1, Ordering::Relaxed);
            let Ok(view) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                continue;
            };
            let Some(q) = view.questions().next() else {
                continue;
            };
            let qowned = Question::new(q.qname().to_owned_name(), q.qtype(), q.qclass());
            if fail_mode.load(Ordering::Relaxed) {
                let mut b = MessageBuilder::new(
                    WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                    view.header().id,
                    HeaderFlags::response_from(view.header().flags, ResponseCode::SERVFAIL),
                    true,
                )
                .unwrap();
                b.push_question(&qowned).unwrap();
                let len = b.finish().unwrap();
                let _ = sock.send_to(&out[..len], peer).await;
                continue;
            }
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                view.header().id,
                HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                true,
            )
            .unwrap();
            b.push_question(&qowned).unwrap();
            let count = many_records.max(1);
            for i in 0..count {
                let octets = answer_ip.octets();
                let ip = Ipv4Addr::new(
                    octets[0],
                    octets[1],
                    octets[2],
                    octets[3].wrapping_add(i as u8),
                );
                let rr = ResourceRecord::new(
                    qowned.qname.clone(),
                    RecordClass::IN,
                    Ttl::from_wire(ttl_secs),
                    RData::A(ip),
                );
                let _ = b.try_push_answer(&rr).unwrap();
            }
            let len = b.finish().unwrap();
            let _ = sock.send_to(&out[..len], peer).await;
        }
    });
    addr
}

fn extract_ede_code(view: &MessageView<'_>) -> Option<ExtendedDnsErrorCode> {
    let opt = view.edns()?;
    for o in opt.options() {
        if let EdnsOptionRef::ExtendedDnsError(ede) = o {
            return Some(ede.info_code());
        }
    }
    None
}

#[tokio::test]
async fn pipeline_routes_local_zone_and_forwards_external_domain() {
    let fail_mode = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_mock_upstream(
        Ipv4Addr::new(203, 0, 113, 7),
        60,
        fail_mode,
        Arc::clone(&hits),
        1,
    )
    .await;

    let mut rcfg = ResolverConfig::new(vec![upstream]);
    rcfg.max_udp_retries = 0;
    let resolver = Arc::new(EmbeddedResolver::new(rcfg).unwrap());
    let metrics = Arc::new(MetricsRegistry::new());
    let pipeline = DnsPipeline::new(
        PipelineConfig {
            access_control: AccessControl {
                unmatched_client_policy: UnmatchedClientPolicy::AllowForwarding,
                ..AccessControl::default()
            },
            ..PipelineConfig::default()
        },
        make_local_router(),
        Some(resolver),
        None,
        Vec::new(),
        Arc::new(MetricsObserver::new(Arc::clone(&metrics))),
    );

    let ctx = QueryContext::new(
        "10.0.0.5".parse().unwrap(),
        TransportKind::Udp,
        1_700_000_000_000_000,
    );
    let mut out = [0u8; 4096];

    // Local zone answered authoritatively without hitting upstream.
    let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
    let r_local = pipeline
        .handle_async(&ctx, &q_local, &mut out, 10)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_local.rcode, ResponseCode::NOERROR);
    let v_local =
        MessageView::parse(&out[..r_local.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert!(v_local.header().flags.is_authoritative());
    assert_eq!(
        v_local.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(192, 0, 2, 50))
    );
    assert_eq!(hits.load(Ordering::Relaxed), 0);

    // External domain forwarded upstream with AA=0, RA=1.
    let q_ext = build_query("www.external.test.", RecordType::A, Some(1232));
    let r_ext = pipeline
        .handle_async(&ctx, &q_ext, &mut out, 20)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_ext.rcode, ResponseCode::NOERROR);
    let v_ext = MessageView::parse(&out[..r_ext.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert!(!v_ext.header().flags.is_authoritative());
    assert!(v_ext.header().flags.recursion_available());
    assert_eq!(
        v_ext.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(203, 0, 113, 7))
    );
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    let decisions = pipeline.decisions().snapshot();
    assert_eq!(decisions.len(), 2);
    assert_eq!(decisions[0].action, "authoritative");
    assert_eq!(decisions[1].action, "forward");
    assert_eq!(metrics.snapshot().queries_total, 2);
}

#[tokio::test]
async fn pipeline_enforces_student_block_staff_allow_redirect_refuse_and_exceptions() {
    let upstream = spawn_mock_upstream(
        Ipv4Addr::new(203, 0, 113, 42),
        60,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
        1,
    )
    .await;
    let resolver = Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());

    let student_policy = PolicySnapshot::compile(
        1,
        vec![
            PolicyRule {
                id: String::from("block-social"),
                priority: 10,
                is_exception: false,
                domain: Some(DomainMatch::Suffix(
                    Name::from_presentation("social.test.").unwrap(),
                )),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::NxDomain,
                ede: Some(ExtendedDnsErrorCode::BLOCKED),
                tags: vec![String::from("safety")],
            },
            PolicyRule {
                id: String::from("allow-edu-social"),
                priority: 10,
                is_exception: true,
                domain: Some(DomainMatch::Exact(
                    Name::from_presentation("edu.social.test.").unwrap(),
                )),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::Allow,
                ede: None,
                tags: Vec::new(),
            },
            PolicyRule {
                id: String::from("redirect-portal"),
                priority: 10,
                is_exception: false,
                domain: Some(DomainMatch::Exact(
                    Name::from_presentation("portal.test.").unwrap(),
                )),
                client_cidr: None,
                qtype: Some(RecordType::A),
                response_trigger: None,
                action: PolicyAction::Redirect(vec![RData::A(Ipv4Addr::new(10, 99, 0, 1))]),
                ede: Some(ExtendedDnsErrorCode::FORGED_ANSWER),
                tags: Vec::new(),
            },
            PolicyRule {
                id: String::from("refuse-bad"),
                priority: 10,
                is_exception: false,
                domain: Some(DomainMatch::Exact(
                    Name::from_presentation("bad.test.").unwrap(),
                )),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::Refuse,
                ede: Some(ExtendedDnsErrorCode::PROHIBITED),
                tags: Vec::new(),
            },
        ],
    );

    let profiles = vec![
        ClientProfile {
            name: String::from("student"),
            networks: vec!["10.10.0.0/16".parse().unwrap()],
            policy: Some(student_policy),
            resolver_group: None,
            cache_partition: Some(String::from("student")),
            resolver_profile: None,
        },
        ClientProfile {
            name: String::from("staff"),
            networks: vec!["10.20.0.0/16".parse().unwrap()],
            policy: None,
            resolver_group: None,
            cache_partition: Some(String::from("staff")),
            resolver_profile: None,
        },
    ];

    let pipeline = DnsPipeline::new(
        PipelineConfig::default(),
        make_local_router(),
        Some(resolver),
        None,
        profiles,
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
    );

    let student_ctx = QueryContext::new(
        "10.10.1.2".parse().unwrap(),
        TransportKind::Udp,
        1_700_000_000_000_000,
    );
    let staff_ctx = QueryContext::new(
        "10.20.1.2".parse().unwrap(),
        TransportKind::Udp,
        1_700_000_000_000_000,
    );
    let mut out = [0u8; 4096];

    // Student blocked -> NXDOMAIN + EDE(BLOCKED).
    let q_soc = build_query("chat.social.test.", RecordType::A, Some(1232));
    let r_blk = pipeline
        .handle_async(&student_ctx, &q_soc, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_blk.rcode, ResponseCode::NXDOMAIN);
    let v_blk = MessageView::parse(&out[..r_blk.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        extract_ede_code(&v_blk),
        Some(ExtendedDnsErrorCode::BLOCKED)
    );

    // Staff allowed -> forwarded.
    let r_staff = pipeline
        .handle_async(&staff_ctx, &q_soc, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_staff.rcode, ResponseCode::NOERROR);
    let v_staff =
        MessageView::parse(&out[..r_staff.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        v_staff.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(203, 0, 113, 42))
    );

    // Exception rule allows edu.social.test. even for student.
    let q_exc = build_query("edu.social.test.", RecordType::A, Some(1232));
    let r_exc = pipeline
        .handle_async(&student_ctx, &q_exc, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_exc.rcode, ResponseCode::NOERROR);

    // Redirect rule synthesizes walled-garden A record + EDE(FORGED_ANSWER).
    let q_red = build_query("portal.test.", RecordType::A, Some(1232));
    let r_red = pipeline
        .handle_async(&student_ctx, &q_red, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_red.rcode, ResponseCode::NOERROR);
    let v_red = MessageView::parse(&out[..r_red.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        v_red.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(10, 99, 0, 1))
    );
    assert_eq!(
        extract_ede_code(&v_red),
        Some(ExtendedDnsErrorCode::FORGED_ANSWER)
    );

    // Refuse rule returns REFUSED + EDE(PROHIBITED).
    let q_ref = build_query("bad.test.", RecordType::A, Some(1232));
    let r_ref = pipeline
        .handle_async(&student_ctx, &q_ref, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_ref.rcode, ResponseCode::REFUSED);
    let v_ref = MessageView::parse(&out[..r_ref.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        extract_ede_code(&v_ref),
        Some(ExtendedDnsErrorCode::PROHIBITED)
    );

    // Non-EDNS blocked query must not receive an unsolicited OPT record (RFC 6891 §6.1.1 / §7),
    // while DecisionRecord still retains ede_code for diagnostics.
    let q_no_edns = build_query("chat.social.test.", RecordType::A, None);
    let r_no_edns = pipeline
        .handle_async(&student_ctx, &q_no_edns, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_no_edns.rcode, ResponseCode::NXDOMAIN);
    let v_no_edns =
        MessageView::parse(&out[..r_no_edns.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert!(v_no_edns.edns().is_none());

    let recs = pipeline.decisions().snapshot();
    assert_eq!(recs.len(), 6);
    assert_eq!(recs[0].matched_rule_id.as_deref(), Some("block-social"));
    assert_eq!(
        recs[0].ede_code,
        Some(ExtendedDnsErrorCode::BLOCKED.to_u16())
    );
    assert_eq!(recs[1].profile, "staff");
    assert_eq!(recs[2].matched_rule_id.as_deref(), Some("allow-edu-social"));
    assert_eq!(
        recs[5].ede_code,
        Some(ExtendedDnsErrorCode::BLOCKED.to_u16())
    );
}

#[tokio::test]
async fn pipeline_serves_stale_with_ede_on_upstream_outage_and_truncates_udp() {
    let fail_mode = Arc::new(AtomicBool::new(false));
    let upstream = spawn_mock_upstream(
        Ipv4Addr::new(198, 51, 100, 1),
        1,
        Arc::clone(&fail_mode),
        Arc::new(AtomicUsize::new(0)),
        1,
    )
    .await;

    let mut rcfg = ResolverConfig::new(vec![upstream]);
    rcfg.allow_stale_on_error = true;
    rcfg.max_udp_retries = 0;
    rcfg.failover_on_servfail = true;
    rcfg.cache_config.max_stale_secs = 60;
    rcfg.cache_config.stale_ttl_secs = 30;
    let resolver = Arc::new(EmbeddedResolver::new(rcfg).unwrap());
    let pipeline = DnsPipeline::new(
        PipelineConfig {
            access_control: AccessControl {
                unmatched_client_policy: UnmatchedClientPolicy::AllowForwarding,
                ..AccessControl::default()
            },
            ..PipelineConfig::default()
        },
        make_local_router(),
        Some(resolver),
        None,
        Vec::new(),
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
    );

    let ctx = QueryContext::new(
        "10.0.0.9".parse().unwrap(),
        TransportKind::Udp,
        1_700_000_000_000_000,
    );
    let q = build_query("stale.test.", RecordType::A, Some(1232));
    let mut out = [0u8; 4096];

    // Prime cache with TTL=1s.
    let r1 = pipeline
        .handle_async(&ctx, &q, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r1.rcode, ResponseCode::NOERROR);

    // Upstream starts returning SERVFAIL and cached TTL expires.
    fail_mode.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1150)).await;

    let r2 = pipeline
        .handle_async(&ctx, &q, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r2.rcode, ResponseCode::NOERROR);
    let v2 = MessageView::parse(&out[..r2.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        v2.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(198, 51, 100, 1))
    );
    assert_eq!(
        extract_ede_code(&v2),
        Some(ExtendedDnsErrorCode::STALE_ANSWER)
    );
    let recs = pipeline.decisions().snapshot();
    assert!(recs.last().unwrap().served_stale);

    // Verify UDP 512-byte payload budget triggers TC=1 cleanly on large answer.
    let big_upstream = spawn_mock_upstream(
        Ipv4Addr::new(198, 51, 100, 1),
        60,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
        40,
    )
    .await;
    let big_pipeline = DnsPipeline::new(
        PipelineConfig {
            access_control: AccessControl {
                unmatched_client_policy: UnmatchedClientPolicy::AllowForwarding,
                ..AccessControl::default()
            },
            ..PipelineConfig::default()
        },
        make_local_router(),
        Some(Arc::new(
            EmbeddedResolver::new(ResolverConfig::new(vec![big_upstream])).unwrap(),
        )),
        None,
        Vec::new(),
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
    );
    let q_big = build_query("many.test.", RecordType::A, Some(512));
    let r_big = big_pipeline
        .handle_async(&ctx, &q_big, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert!(r_big.truncated);
    assert!(r_big.bytes_written <= 512);
}

#[tokio::test]
async fn pipeline_validates_query_invariants_and_drops_response_packets() {
    let pipeline = DnsPipeline::<dnsr_net::UdpTransport, dnsr_net::TcpTransport>::new(
        PipelineConfig::default(),
        make_local_router(),
        None,
        None,
        Vec::new(),
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
    );
    let ctx = QueryContext::new(
        "10.0.0.1".parse().unwrap(),
        TransportKind::Udp,
        1_700_000_000_000_000,
    );
    let mut out = [0u8; 4096];

    // 1. QR=1 packet dropped silently (Ok(None)).
    let mut qr1_flags = HeaderFlags::query(true);
    qr1_flags.set_response(true);
    let mut qr1_buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut qr1_buf, ResourceLimits::DEFAULT),
        0x0101,
        qr1_flags,
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation("app.local.test.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    assert_eq!(
        pipeline
            .handle_async(&ctx, &qr1_buf[..len], &mut out, 1)
            .await
            .unwrap(),
        None
    );

    // 2. Non-QUERY opcode -> NOTIMP.
    let mut ni_flags = HeaderFlags::query(false);
    ni_flags.set_opcode(OperationCode::IQUERY);
    let mut ni_buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut ni_buf, ResourceLimits::DEFAULT),
        0x0202,
        ni_flags,
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation("app.local.test.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    let r_ni = pipeline
        .handle_async(&ctx, &ni_buf[..len], &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_ni.rcode, ResponseCode::NOTIMP);

    // 3. QDCOUNT == 0 -> FORMERR.
    let mut q0_buf = vec![0u8; 512];
    let b = MessageBuilder::new(
        WireWriter::new(&mut q0_buf, ResourceLimits::DEFAULT),
        0x0303,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    let len = b.finish().unwrap();
    let r_q0 = pipeline
        .handle_async(&ctx, &q0_buf[..len], &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_q0.rcode, ResponseCode::FORMERR);

    // 4. QDCOUNT == 2 -> FORMERR.
    let mut q2_buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut q2_buf, ResourceLimits::DEFAULT),
        0x0404,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    let q = Question::new(
        Name::from_presentation("app.local.test.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    );
    b.push_question(&q).unwrap();
    b.push_question(&q).unwrap();
    let len = b.finish().unwrap();
    let r_q2 = pipeline
        .handle_async(&ctx, &q2_buf[..len], &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_q2.rcode, ResponseCode::FORMERR);

    // 5. EDNS version 1 -> BADVERS with EDNS version 0 OPT record.
    let mut bv_buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut bv_buf, ResourceLimits::DEFAULT),
        0x0505,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    b.push_question(&q).unwrap();
    b.set_edns(&OptRecord::new(1232).with_version(1)).unwrap();
    let len = b.finish().unwrap();
    let r_bv = pipeline
        .handle_async(&ctx, &bv_buf[..len], &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_bv.rcode, ResponseCode::BADVERS);
    let v_bv = MessageView::parse(&out[..r_bv.bytes_written], ResourceLimits::DEFAULT).unwrap();
    let opt = v_bv.edns().unwrap();
    assert_eq!(opt.version(), 0);
    assert_eq!(
        v_bv.header().extended_rcode(opt.extended_rcode()),
        ResponseCode::BADVERS
    );
}

#[tokio::test]
async fn pipeline_enforces_unmatched_authoritative_only_and_recursive_allowlist() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_mock_upstream(
        Ipv4Addr::new(203, 0, 113, 88),
        60,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&hits),
        1,
    )
    .await;
    let resolver = Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());

    let profiles = vec![ClientProfile {
        name: String::from("staff"),
        networks: vec!["10.20.0.0/16".parse().unwrap()],
        policy: None,
        resolver_group: None,
        cache_partition: None,
        resolver_profile: None,
    }];
    let cfg = PipelineConfig {
        access_control: AccessControl {
            permitted_authoritative_clients: Vec::new(),
            permitted_recursive_clients: vec!["10.20.0.0/24".parse().unwrap()],
            unmatched_client_policy: UnmatchedClientPolicy::AuthoritativeOnly,
            default_profile: None,
        },
        ..PipelineConfig::default()
    };
    let pipeline = DnsPipeline::new(
        cfg,
        make_local_router(),
        Some(resolver),
        None,
        profiles,
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
    );

    let mut out = [0u8; 4096];
    let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
    let q_ext = build_query("ext.test.", RecordType::A, Some(1232));

    // Unmatched client can query local authoritative zone, but forwarding is refused.
    let unmatched = QueryContext::new("192.168.1.5".parse().unwrap(), TransportKind::Udp, 10);
    let r_ul = pipeline
        .handle_async(&unmatched, &q_local, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_ul.rcode, ResponseCode::NOERROR);
    let r_ue = pipeline
        .handle_async(&unmatched, &q_ext, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_ue.rcode, ResponseCode::REFUSED);

    // Matched staff client outside permitted_recursive_clients is refused forwarding.
    let staff_denied = QueryContext::new("10.20.9.5".parse().unwrap(), TransportKind::Udp, 10);
    let r_sd = pipeline
        .handle_async(&staff_denied, &q_ext, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_sd.rcode, ResponseCode::REFUSED);

    // Matched staff client inside permitted_recursive_clients forwards cleanly.
    let staff_ok = QueryContext::new("10.20.0.5".parse().unwrap(), TransportKind::Udp, 10);
    let r_ok = pipeline
        .handle_async(&staff_ok, &q_ext, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_ok.rcode, ResponseCode::NOERROR);
    assert_eq!(hits.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn pipeline_redacts_qname_when_configured() {
    let log = Arc::new(DecisionLog::with_config(
        crate::decisions::DecisionLogConfig {
            capacity: 16,
            mode: crate::decisions::DecisionLogMode::Full,
            client_redaction: crate::decisions::ClientRedaction::SubnetPrefix,
            redact_qname: true,
        },
    ));
    let pipeline = DnsPipeline::<dnsr_net::UdpTransport, dnsr_net::TcpTransport>::with_shared_state(
        PipelineConfig::default(),
        Arc::new(make_local_router()),
        None,
        None,
        Vec::new(),
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        Arc::clone(&log),
    );
    let ctx = QueryContext::new("192.0.2.44".parse().unwrap(), TransportKind::Udp, 10);
    let q = build_query("app.local.test.", RecordType::A, Some(1232));
    let mut out = [0u8; 4096];
    let resp = pipeline
        .handle_async(&ctx, &q, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.rcode, ResponseCode::NOERROR);

    let entries = log.snapshot();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].qname, "[redacted]");
    assert_eq!(entries[0].client_ip, "192.0.2.0/24");
}

#[tokio::test]
async fn pipeline_admission_matrix_is_deterministic_with_empty_and_non_empty_profiles() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_mock_upstream(
        Ipv4Addr::new(203, 0, 113, 77),
        60,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&hits),
        1,
    )
    .await;
    let resolver = Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());

    let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
    let q_ext = build_query("ext.example.", RecordType::A, Some(1232));
    let mut out = [0u8; 4096];

    // Row 1-3: profiles = [] x (Refuse, AuthoritativeOnly, AllowForwarding) on local + external.
    for (policy, exp_local, exp_ext, exp_hits_delta) in [
        (
            UnmatchedClientPolicy::Refuse,
            ResponseCode::REFUSED,
            ResponseCode::REFUSED,
            0usize,
        ),
        (
            UnmatchedClientPolicy::AuthoritativeOnly,
            ResponseCode::NOERROR,
            ResponseCode::REFUSED,
            0usize,
        ),
        (
            UnmatchedClientPolicy::AllowForwarding,
            ResponseCode::NOERROR,
            ResponseCode::NOERROR,
            1usize,
        ),
    ] {
        let before = hits.load(Ordering::Relaxed);
        let pipeline = DnsPipeline::new(
            PipelineConfig {
                access_control: AccessControl {
                    unmatched_client_policy: policy,
                    ..AccessControl::default()
                },
                ..PipelineConfig::default()
            },
            make_local_router(),
            Some(Arc::clone(&resolver)),
            None,
            Vec::new(),
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        );
        let ctx = QueryContext::new("192.168.50.1".parse().unwrap(), TransportKind::Udp, 10);
        let rl = pipeline
            .handle_async(&ctx, &q_local, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        let re = pipeline
            .handle_async(&ctx, &q_ext, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rl.rcode, exp_local, "profiles=[] policy={policy:?} local");
        assert_eq!(re.rcode, exp_ext, "profiles=[] policy={policy:?} ext");
        assert_eq!(hits.load(Ordering::Relaxed) - before, exp_hits_delta);
    }

    // Row 4-5: profiles = [student] unmatched client x (Refuse, AuthoritativeOnly).
    let student_profile = || {
        vec![ClientProfile {
            name: String::from("student"),
            networks: vec!["10.10.0.0/16".parse().unwrap()],
            policy: None,
            resolver_group: None,
            cache_partition: Some(String::from("student")),
            resolver_profile: None,
        }]
    };
    for (policy, exp_local, exp_ext) in [
        (
            UnmatchedClientPolicy::Refuse,
            ResponseCode::REFUSED,
            ResponseCode::REFUSED,
        ),
        (
            UnmatchedClientPolicy::AuthoritativeOnly,
            ResponseCode::NOERROR,
            ResponseCode::REFUSED,
        ),
    ] {
        let pipeline = DnsPipeline::new(
            PipelineConfig {
                access_control: AccessControl {
                    unmatched_client_policy: policy,
                    ..AccessControl::default()
                },
                ..PipelineConfig::default()
            },
            make_local_router(),
            Some(Arc::clone(&resolver)),
            None,
            student_profile(),
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        );
        let unmatched = QueryContext::new("192.168.99.5".parse().unwrap(), TransportKind::Udp, 10);
        let rl = pipeline
            .handle_async(&unmatched, &q_local, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        let re = pipeline
            .handle_async(&unmatched, &q_ext, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            rl.rcode, exp_local,
            "profiles=[student] unmatched {policy:?} local"
        );
        assert_eq!(
            re.rcode, exp_ext,
            "profiles=[student] unmatched {policy:?} ext"
        );
    }

    // Row 6: profiles = [student] matched client respects permitted_authoritative_clients /
    // permitted_recursive_clients.
    let pipeline = DnsPipeline::new(
        PipelineConfig {
            access_control: AccessControl {
                permitted_authoritative_clients: vec!["10.10.1.0/24".parse().unwrap()],
                permitted_recursive_clients: vec!["10.10.2.0/24".parse().unwrap()],
                unmatched_client_policy: UnmatchedClientPolicy::Refuse,
                default_profile: None,
            },
            ..PipelineConfig::default()
        },
        make_local_router(),
        Some(resolver),
        None,
        student_profile(),
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
    );
    let auth_only = QueryContext::new("10.10.1.5".parse().unwrap(), TransportKind::Udp, 10);
    let rec_only = QueryContext::new("10.10.2.5".parse().unwrap(), TransportKind::Udp, 10);

    assert_eq!(
        pipeline
            .handle_async(&auth_only, &q_local, &mut out, 1)
            .await
            .unwrap()
            .unwrap()
            .rcode,
        ResponseCode::NOERROR
    );
    assert_eq!(
        pipeline
            .handle_async(&auth_only, &q_ext, &mut out, 1)
            .await
            .unwrap()
            .unwrap()
            .rcode,
        ResponseCode::REFUSED
    );
    assert_eq!(
        pipeline
            .handle_async(&rec_only, &q_local, &mut out, 1)
            .await
            .unwrap()
            .unwrap()
            .rcode,
        ResponseCode::REFUSED
    );
    assert_eq!(
        pipeline
            .handle_async(&rec_only, &q_ext, &mut out, 1)
            .await
            .unwrap()
            .unwrap()
            .rcode,
        ResponseCode::NOERROR
    );
}

#[tokio::test]
async fn decision_json_privacy_redacts_domain_rule_id_and_client_ip() {
    let policy = PolicySnapshot::compile(
        1,
        vec![PolicyRule {
            id: String::from("custom-secret-tenant.example-block"),
            priority: 10,
            is_exception: false,
            domain: Some(DomainMatch::Suffix(
                Name::from_presentation("secret-tenant.example.").unwrap(),
            )),
            client_cidr: None,
            qtype: None,
            response_trigger: None,
            action: PolicyAction::NxDomain,
            ede: Some(ExtendedDnsErrorCode::BLOCKED),
            tags: Vec::new(),
        }],
    );
    let q = build_query("secret-tenant.example.", RecordType::A, Some(1232));
    let ctx = QueryContext::new("127.0.0.1".parse().unwrap(), TransportKind::Udp, 100);
    let mut out = [0u8; 4096];

    for (redaction, expected_ip) in [
        (
            crate::decisions::ClientRedaction::SubnetPrefix,
            "127.0.0.0/24",
        ),
        (crate::decisions::ClientRedaction::Omitted, "[redacted]"),
    ] {
        let log = Arc::new(DecisionLog::with_config(
            crate::decisions::DecisionLogConfig {
                capacity: 16,
                mode: crate::decisions::DecisionLogMode::Full,
                client_redaction: redaction,
                redact_qname: true,
            },
        ));
        let pipeline =
            DnsPipeline::<dnsr_net::UdpTransport, dnsr_net::TcpTransport>::with_shared_state(
                PipelineConfig::default(),
                Arc::new(make_local_router()),
                None,
                Some(Arc::clone(&policy)),
                Vec::new(),
                Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
                Arc::clone(&log),
            );
        let resp = pipeline
            .handle_async(&ctx, &q, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.rcode, ResponseCode::NXDOMAIN);

        let payload = log.to_json_recent(100);
        assert!(
            !payload.contains("secret-tenant.example"),
            "leaked domain: {payload}"
        );
        assert!(!payload.contains("127.0.0.1"), "leaked raw ip: {payload}");
        assert!(payload.contains(&format!("\"client_ip\":\"{expected_ip}\"")));
        assert!(payload.contains("\"qname\":\"[redacted]\""));
        assert!(payload.contains("\"matched_rule_id\":\"[redacted]\""));
        assert!(payload.contains("\"reason\":\"policy_blocked\""));
    }
}

#[tokio::test]
async fn pipeline_resolver_group_fails_closed_and_separates_cache_partitions() {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_mock_upstream(
        Ipv4Addr::new(198, 51, 100, 9),
        300,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&hits),
        1,
    )
    .await;
    let shared_pool = Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());
    let mut named = HashMap::new();
    named.insert(String::from("shared_pool"), shared_pool);

    let profiles = vec![
        ClientProfile {
            name: String::from("student"),
            networks: vec!["10.10.0.0/16".parse().unwrap()],
            policy: None,
            resolver_group: Some(String::from("shared_pool")),
            cache_partition: Some(String::from("part_student")),
            resolver_profile: None,
        },
        ClientProfile {
            name: String::from("staff"),
            networks: vec!["10.20.0.0/16".parse().unwrap()],
            policy: None,
            resolver_group: Some(String::from("shared_pool")),
            cache_partition: Some(String::from("part_staff")),
            resolver_profile: None,
        },
        ClientProfile {
            name: String::from("broken"),
            networks: vec!["10.30.0.0/16".parse().unwrap()],
            policy: None,
            resolver_group: Some(String::from("nonexistent_group")),
            cache_partition: Some(String::from("part_broken")),
            resolver_profile: None,
        },
    ];

    let default_hits = Arc::new(AtomicUsize::new(0));
    let default_upstream = spawn_mock_upstream(
        Ipv4Addr::new(203, 0, 113, 250),
        300,
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&default_hits),
        1,
    )
    .await;
    let default_resolver =
        Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![default_upstream])).unwrap());

    let pipeline = DnsPipeline::with_named_resolvers(
        PipelineConfig::default(),
        Arc::new(make_local_router()),
        Some(default_resolver),
        named,
        Vec::new(),
        None,
        profiles,
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        Arc::new(DecisionLog::new(32)),
    );

    let q = build_query("shared.example.", RecordType::A, Some(1232));
    let mut out = [0u8; 4096];

    let student_ctx = QueryContext::new("10.10.0.1".parse().unwrap(), TransportKind::Udp, 1);
    let staff_ctx = QueryContext::new("10.20.0.1".parse().unwrap(), TransportKind::Udp, 2);
    let broken_ctx = QueryContext::new("10.30.0.1".parse().unwrap(), TransportKind::Udp, 3);

    // First query for student populates part_student (miss -> upstream hit 1).
    let r1 = pipeline
        .handle_async(&student_ctx, &q, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r1.rcode, ResponseCode::NOERROR);
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // Second query for student hits part_student cache (still 1 upstream hit).
    let r2 = pipeline
        .handle_async(&student_ctx, &q, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r2.rcode, ResponseCode::NOERROR);
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // Query for staff uses the SAME resolver_group but distinct cache_partition -> miss (hit 2).
    let r3 = pipeline
        .handle_async(&staff_ctx, &q, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r3.rcode, ResponseCode::NOERROR);
    assert_eq!(hits.load(Ordering::Relaxed), 2);

    // Missing explicit resolver_group fails closed with SERVFAIL (never hits default_resolver).
    let r4 = pipeline
        .handle_async(&broken_ctx, &q, &mut out, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r4.rcode, ResponseCode::SERVFAIL);
    assert_eq!(default_hits.load(Ordering::Relaxed), 0);

    let recs = pipeline.decisions().snapshot();
    assert_eq!(recs[0].reason, "forwarded_upstream");
    assert_eq!(recs[1].reason, "cache_hit");
    assert_eq!(recs[2].reason, "forwarded_upstream");
    assert_eq!(recs[3].reason, "missing_resolver_group");
}

#[tokio::test]
async fn try_handle_sync_matches_handle_async_wire_bytes_across_all_paths() {
    let clock = Arc::new(dnsr_cache::ManualClock::new(10_000));
    let cache = Arc::new(dnsr_cache::DnsCache::new(
        dnsr_cache::CacheConfig::default(),
        clock.clone(),
    ));
    let fail_mode = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = spawn_mock_upstream(
        Ipv4Addr::new(192, 0, 2, 44),
        300,
        fail_mode,
        hits.clone(),
        1,
    )
    .await;
    let resolver_cfg = ResolverConfig::new(vec![upstream]);
    let resolver = Arc::new(
        EmbeddedResolver::with_shared_cache(
            resolver_cfg,
            Arc::clone(&cache),
            dnsr_net::UdpTransport::new(dnsr_net::TransportLimits::DEFAULT),
            dnsr_net::TcpTransport::new(dnsr_net::TransportLimits::DEFAULT),
        )
        .unwrap(),
    );

    let blocked_name = Name::from_presentation("blocked.example.").unwrap();
    let policy = PolicySnapshot::compile(
        1,
        vec![PolicyRule {
            id: String::from("rpz-0001"),
            priority: 1,
            is_exception: false,
            domain: Some(DomainMatch::Exact(blocked_name.clone())),
            client_cidr: None,
            qtype: None,
            response_trigger: None,
            action: PolicyAction::NxDomain,
            ede: Some(ExtendedDnsErrorCode::BLOCKED),
            tags: Vec::new(),
        }],
    );
    let profile = ClientProfile {
        name: String::from("corp"),
        networks: vec!["10.0.0.0/8".parse().unwrap()],
        policy: Some(policy),
        resolver_group: None,
        cache_partition: Some(String::from("corp")),
        resolver_profile: None,
    };
    let pipeline = DnsPipeline::new(
        PipelineConfig {
            access_control: AccessControl {
                unmatched_client_policy: UnmatchedClientPolicy::Refuse,
                ..AccessControl::default()
            },
            ..PipelineConfig::default()
        },
        make_local_router(),
        Some(Arc::clone(&resolver)),
        None,
        vec![profile],
        Arc::new(dnsr_observe::NoopObserver),
    );

    let corp_ctx = QueryContext::new("10.0.0.10".parse().unwrap(), TransportKind::Udp, 1);
    let denied_ctx = QueryContext::new("203.0.113.5".parse().unwrap(), TransportKind::Udp, 1);
    let mut sync_buf = [0u8; 4096];
    let mut async_buf = [0u8; 4096];

    // 1. Validation: runt, QR=1 drop, NOTIMP, FORMERR, BADVERS.
    assert_eq!(
        pipeline.try_handle_sync(&corp_ctx, &[1, 2, 3], &mut sync_buf),
        SyncFastPath::Handled(None)
    );
    let mut qr_resp = build_query("www.example.", RecordType::A, None);
    qr_resp[2] |= 0x80;
    assert_eq!(
        pipeline.try_handle_sync(&corp_ctx, &qr_resp, &mut sync_buf),
        SyncFastPath::Handled(None)
    );

    let mut notimp = build_query("www.example.", RecordType::A, None);
    notimp[2] = (OperationCode::UPDATE.to_u8()) << 3;
    let bad_form = [
        0x11, 0x22, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut badvers = vec![0u8; 512];
    {
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut badvers, ResourceLimits::DEFAULT),
            0x4444,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation("www.example.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        b.set_edns(&OptRecord::new(1232).with_version(1)).unwrap();
        let n = b.finish().unwrap();
        badvers.truncate(n);
    }
    for wire in [notimp.as_slice(), bad_form.as_slice(), badvers.as_slice()] {
        let sr = pipeline.try_handle_sync(&corp_ctx, wire, &mut sync_buf);
        assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
        let SyncFastPath::Handled(Some(sl)) = sr else {
            return;
        };
        let al = pipeline
            .handle_async(&corp_ctx, wire, &mut async_buf, 0)
            .await
            .unwrap()
            .unwrap()
            .bytes_written;
        assert_eq!(&sync_buf[..sl], &async_buf[..al]);
    }

    // 2. Admission refusal, RPZ block, local authoritative hit.
    let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
    let q_block = build_query("blocked.example.", RecordType::A, Some(1232));
    for (ctx, wire) in [
        (&denied_ctx, q_local.as_slice()),
        (&corp_ctx, q_block.as_slice()),
        (&corp_ctx, q_local.as_slice()),
    ] {
        let sr = pipeline.try_handle_sync(ctx, wire, &mut sync_buf);
        assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
        let SyncFastPath::Handled(Some(sl)) = sr else {
            return;
        };
        let al = pipeline
            .handle_async(ctx, wire, &mut async_buf, 0)
            .await
            .unwrap()
            .unwrap()
            .bytes_written;
        assert_eq!(&sync_buf[..sl], &async_buf[..al]);
    }

    // 3. Cache miss returns NeedsAsync.
    let q_ext = build_query("cached.example.", RecordType::A, Some(1232));
    let q_ext_no_edns = build_query("cached.example.", RecordType::A, None);
    assert_eq!(
        pipeline.try_handle_sync(&corp_ctx, &q_ext, &mut sync_buf),
        SyncFastPath::NeedsAsync
    );

    // 4. Warm positive cache hit with mixed-TTL authority/additionals matches byte-for-byte.
    let cached_name = Name::from_presentation("cached.example.").unwrap();
    let k = dnsr_cache::CacheKey::new("corp", cached_name, RecordType::A, RecordClass::IN);
    assert!(cache.insert_positive_with_sections(
        k,
        vec![ResourceRecord::new(
            Name::from_presentation("cached.example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 99)),
        )],
        vec![ResourceRecord::new(
            Name::from_presentation("example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::NS(Name::from_presentation("ns1.example.").unwrap()),
        )],
        vec![ResourceRecord::new(
            Name::from_presentation("ns1.example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(20),
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        )],
        None,
        dnsr_cache::CacheValidationMeta {
            status: dnsr_cache::CachedValidation::Secure,
            trust_anchor_gen: 1,
            sig_expires_at: None,
            credibility: dnsr_cache::RecordCredibility::ValidatedAnswer,
            source_kind: dnsr_cache::RecordSourceKind::Forwarded,
        },
    ));
    // Advance past additional TTL (20s) while keeping authority (60s) and answer (300s) fresh.
    clock.advance_secs(25);
    for wire in [q_ext.as_slice(), q_ext_no_edns.as_slice()] {
        let sr = pipeline.try_handle_sync(&corp_ctx, wire, &mut sync_buf);
        assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
        let SyncFastPath::Handled(Some(sl)) = sr else {
            return;
        };
        let al = pipeline
            .handle_async(&corp_ctx, wire, &mut async_buf, 0)
            .await
            .unwrap()
            .unwrap()
            .bytes_written;
        assert_eq!(&sync_buf[..sl], &async_buf[..al]);
        let parsed = MessageView::parse(&sync_buf[..sl], ResourceLimits::DEFAULT).unwrap();
        assert!(parsed.header().flags.authentic_data());
        assert_eq!(parsed.header().ancount, 1);
        assert_eq!(parsed.header().nscount, 1);
        // Expired additional record omitted; OPT only present when client advertised EDNS.
        assert_eq!(parsed.edns().is_some(), wire == q_ext.as_slice());
    }

    // 5. Zero-profile fast path preserves DecisionRecord::qname when redact_qname = false.
    let unredacted_log = Arc::new(DecisionLog::with_config(
        crate::decisions::DecisionLogConfig {
            mode: crate::decisions::DecisionLogMode::Full,
            redact_qname: false,
            ..crate::decisions::DecisionLogConfig::default()
        },
    ));
    let default_key = dnsr_cache::CacheKey::new(
        "default",
        Name::from_presentation("fast.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    );
    assert!(cache.insert_positive(
        default_key,
        vec![ResourceRecord::new(
            Name::from_presentation("fast.example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 123)),
        )],
        None,
    ));
    let zero_profile_pipeline = DnsPipeline::with_shared_state(
        PipelineConfig::default(),
        Arc::new(make_local_router()),
        Some(Arc::clone(&resolver)),
        None,
        Vec::new(),
        Arc::new(dnsr_observe::NoopObserver),
        Arc::clone(&unredacted_log),
    );
    let q_fast = build_query("fast.example.", RecordType::A, Some(1232));
    for wire in [q_local.as_slice(), q_fast.as_slice()] {
        let sr = zero_profile_pipeline.try_handle_sync(&corp_ctx, wire, &mut sync_buf);
        assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
        let al = zero_profile_pipeline
            .handle_async(&corp_ctx, wire, &mut async_buf, 0)
            .await
            .unwrap()
            .unwrap()
            .bytes_written;
        let SyncFastPath::Handled(Some(sl)) = sr else {
            return;
        };
        assert_eq!(&sync_buf[..sl], &async_buf[..al]);
    }
    let fast_recs = unredacted_log.snapshot();
    assert_eq!(fast_recs.len(), 4);
    assert_eq!(fast_recs[0].qname, "app.local.test.");
    assert_eq!(fast_recs[0].qname, fast_recs[1].qname);
    assert_eq!(fast_recs[2].qname, "fast.example.");
    assert_eq!(fast_recs[2].qname, fast_recs[3].qname);
}

#[tokio::test]
async fn rebinding_protection_blocks_private_external_answers_on_async_and_sync_paths() {
    let fail_mode = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    // Upstream returns RFC 1918 IP 10.20.30.40 for external domains.
    let upstream =
        spawn_mock_upstream(Ipv4Addr::new(10, 20, 30, 40), 300, fail_mode, hits, 1).await;
    let resolver = Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());
    let decisions = Arc::new(DecisionLog::with_config(
        crate::decisions::DecisionLogConfig {
            mode: crate::decisions::DecisionLogMode::Full,
            redact_qname: false,
            ..crate::decisions::DecisionLogConfig::default()
        },
    ));
    let pipeline = DnsPipeline::with_shared_state(
        PipelineConfig {
            access_control: AccessControl {
                unmatched_client_policy: UnmatchedClientPolicy::AllowForwarding,
                ..AccessControl::default()
            },
            rebinding: Some(RebindingConfig {
                enabled: true,
                allow_domains: vec![Name::from_presentation("trusted.internal.").unwrap()],
                allow_cidrs: Vec::new(),
            }),
            ..PipelineConfig::default()
        },
        Arc::new(make_local_router()),
        Some(resolver),
        None,
        Vec::new(),
        Arc::new(dnsr_observe::NoopObserver),
        Arc::clone(&decisions),
    );
    let ctx = QueryContext::new("203.0.113.10".parse().unwrap(), TransportKind::Udp, 1);
    let mut out = [0u8; 4096];

    // 1. External domain returning 10.20.30.40 is blocked on async miss path (with EDE).
    let q_evil = build_query("evil.example.", RecordType::A, Some(1232));
    let r_async = pipeline
        .handle_async(&ctx, &q_evil, &mut out, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_async.rcode, ResponseCode::REFUSED);
    let view = MessageView::parse(&out[..r_async.bytes_written], ResourceLimits::DEFAULT).unwrap();
    let has_blocked_ede = view.edns().is_some_and(|opt| {
        opt.options().any(|entry| {
            matches!(
                entry,
                EdnsOptionRef::ExtendedDnsError(ede)
                    if ede.info_code() == ExtendedDnsErrorCode::BLOCKED
            )
        })
    });
    assert!(has_blocked_ede);

    // 2. Non-EDNS client gets REFUSED with no OPT record on warm-cache sync fast path.
    let q_evil_no_edns = build_query("evil.example.", RecordType::A, None);
    let sr = pipeline.try_handle_sync(&ctx, &q_evil_no_edns, &mut out);
    assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
    let SyncFastPath::Handled(Some(sl)) = sr else {
        return;
    };
    let view_no_edns = MessageView::parse(&out[..sl], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view_no_edns.header().flags.rcode(), ResponseCode::REFUSED);
    assert!(view_no_edns.edns().is_none());

    // 3. Allowlisted domain passes through cleanly.
    let q_ok = build_query("app.trusted.internal.", RecordType::A, Some(1232));
    let r_ok = pipeline
        .handle_async(&ctx, &q_ok, &mut out, 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_ok.rcode, ResponseCode::NOERROR);

    // 4. Local authoritative zone returning RFC 1918 / RFC 5737 is unaffected.
    let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
    let sr_local = pipeline.try_handle_sync(&ctx, &q_local, &mut out);
    assert!(matches!(sr_local, SyncFastPath::Handled(Some(_))));
    let SyncFastPath::Handled(Some(ll)) = sr_local else {
        return;
    };
    let view_local = MessageView::parse(&out[..ll], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view_local.header().flags.rcode(), ResponseCode::NOERROR);

    let log = decisions.snapshot();
    assert_eq!(log[0].reason, "rebinding_blocked");
    assert_eq!(log[1].reason, "rebinding_blocked");
}

#[tokio::test]
async fn conditional_no_cache_no_edns_and_selective_ecs_subnet_isolation() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = sock.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let saw_opt = Arc::new(AtomicBool::new(false));
    let saw_ecs = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let calls_t = Arc::clone(&calls);
    let saw_opt_t = Arc::clone(&saw_opt);
    let saw_ecs_t = Arc::clone(&saw_ecs);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            calls_t.fetch_add(1, Ordering::Relaxed);
            let Ok(view) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                continue;
            };
            saw_opt_t.store(view.edns().is_some(), Ordering::Relaxed);
            if let Some(opt) = view.edns() {
                let mut found_ecs = Vec::new();
                for entry in opt.options() {
                    if let EdnsOptionRef::ClientSubnet(raw) = entry {
                        found_ecs = raw.to_vec();
                    }
                }
                saw_ecs_t
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(found_ecs);
            }
            let Some(q) = view.questions().next() else {
                continue;
            };
            let qowned = q.to_owned_question();
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                view.header().id,
                HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                true,
            )
            .unwrap();
            b.push_question(&qowned).unwrap();
            assert!(
                b.try_push_answer(&ResourceRecord::new(
                    qowned.qname,
                    RecordClass::IN,
                    Ttl::from_wire(300),
                    RData::A(Ipv4Addr::new(192, 0, 2, 55)),
                ))
                .unwrap()
            );
            let len = b.finish().unwrap();
            let _ = sock.send_to(&out[..len], peer).await;
        }
    });

    let default_res = Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());
    let mut named = HashMap::new();
    named.insert(
        String::from("k8s"),
        Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap()),
    );
    let pipeline = DnsPipeline::with_named_resolvers(
        PipelineConfig {
            access_control: AccessControl {
                unmatched_client_policy: UnmatchedClientPolicy::AllowForwarding,
                ..AccessControl::default()
            },
            ecs: Some(EcsConfig {
                enabled: true,
                ipv4_prefix: 24,
                ipv6_prefix: 56,
                allow_domains: vec![Name::from_presentation("cdn.example.").unwrap()],
                allow_clients: Vec::new(),
            }),
            ..PipelineConfig::default()
        },
        Arc::new(make_local_router()),
        Some(default_res),
        named,
        vec![ConditionalForwardRule {
            suffix: Name::from_presentation("cluster.local.").unwrap(),
            group: String::from("k8s"),
            no_cache: true,
            no_edns: true,
        }],
        None,
        Vec::new(),
        Arc::new(dnsr_observe::NoopObserver),
        Arc::new(DecisionLog::new(32)),
    );

    let cli_a = QueryContext::new("198.51.100.12".parse().unwrap(), TransportKind::Udp, 1);
    let cli_b = QueryContext::new("203.0.113.99".parse().unwrap(), TransportKind::Udp, 2);
    let mut out = [0u8; 4096];

    // 1. cluster.local. bypasses cache every time and sends ZERO OPT.
    let q_k8s = build_query("svc.cluster.local.", RecordType::A, Some(1232));
    let _ = pipeline
        .handle_async(&cli_a, &q_k8s, &mut out, 0)
        .await
        .unwrap();
    assert!(!saw_opt.load(Ordering::Relaxed));
    assert_eq!(
        pipeline.try_handle_sync(&cli_a, &q_k8s, &mut out),
        SyncFastPath::NeedsAsync
    );
    let _ = pipeline
        .handle_async(&cli_a, &q_k8s, &mut out, 0)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);

    // 2. other.example. emits NO ECS option.
    let q_other = build_query("other.example.", RecordType::A, Some(1232));
    let _ = pipeline
        .handle_async(&cli_a, &q_other, &mut out, 0)
        .await
        .unwrap();
    assert_eq!(saw_ecs.lock().unwrap().last().unwrap(), &Vec::<u8>::new());

    // 3. video.cdn.example. emits masked /24 ECS and isolates caches between /24 subnets.
    let q_cdn = build_query("video.cdn.example.", RecordType::A, Some(1232));
    let _ = pipeline
        .handle_async(&cli_a, &q_cdn, &mut out, 0)
        .await
        .unwrap();
    assert_eq!(
        saw_ecs.lock().unwrap().last().unwrap(),
        &vec![0, 1, 24, 0, 198, 51, 100]
    );
    let calls_after_a = calls.load(Ordering::Relaxed);
    // Same subnet cli_a hits cache (no extra upstream call).
    let _ = pipeline
        .handle_async(&cli_a, &q_cdn, &mut out, 0)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), calls_after_a);
    // Different /24 subnet cli_b misses cache and emits its own masked /24 ECS.
    let _ = pipeline
        .handle_async(&cli_b, &q_cdn, &mut out, 0)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), calls_after_a + 1);
    assert_eq!(
        saw_ecs.lock().unwrap().last().unwrap(),
        &vec![0, 1, 24, 0, 203, 0, 113]
    );
}

#[tokio::test]
async fn mirror_action_preserves_response_and_logs_mirror_on_request_and_response_phases() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Ok(qv) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                continue;
            };
            let Some(q) = qv.questions().next() else {
                continue;
            };
            let qname = q.qname().to_owned_name();
            let Ok(mut mb) = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                qv.header().id,
                HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR),
                false,
            ) else {
                continue;
            };
            let _ = mb.push_question(&q.to_owned_question());
            let ip = if qname == Name::from_presentation("resp-mirror.example.").unwrap() {
                Ipv4Addr::new(192, 0, 2, 77)
            } else {
                Ipv4Addr::new(192, 0, 2, 1)
            };
            let _ = mb.try_push_answer(&ResourceRecord::new(
                qname,
                RecordClass::IN,
                Ttl::from_wire(120),
                RData::A(ip),
            ));
            if let Ok(len) = mb.finish() {
                let _ = sock.send_to(&out[..len], peer).await;
            }
        }
    });

    let router = Arc::new(make_local_router());
    let resolver = Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());
    let decisions = Arc::new(DecisionLog::with_config(
        crate::decisions::DecisionLogConfig {
            capacity: 16,
            mode: crate::decisions::DecisionLogMode::Full,
            client_redaction: crate::decisions::ClientRedaction::None,
            redact_qname: false,
        },
    ));
    let policy = PolicySnapshot::compile(
        1,
        vec![
            PolicyRule {
                id: String::from("req-mirror-rule"),
                priority: 10,
                is_exception: false,
                domain: Some(DomainMatch::Exact(
                    Name::from_presentation("req-mirror.example.").unwrap(),
                )),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::Mirror(String::from("tap-a")),
                ede: None,
                tags: Vec::new(),
            },
            PolicyRule {
                id: String::from("resp-mirror-rule"),
                priority: 10,
                is_exception: false,
                domain: None,
                client_cidr: None,
                qtype: None,
                response_trigger: Some(dnsr_policy::ResponseTrigger::Ip(
                    "192.0.2.77/32".parse().unwrap(),
                )),
                action: PolicyAction::Mirror(String::from("tap-b")),
                ede: None,
                tags: Vec::new(),
            },
        ],
    );
    let profile = ClientProfile {
        name: String::from("corp"),
        networks: vec!["10.0.0.0/8".parse().unwrap()],
        policy: Some(policy),
        resolver_group: None,
        cache_partition: None,
        resolver_profile: None,
    };
    let pipeline = DnsPipeline::with_named_resolvers(
        PipelineConfig::default(),
        router,
        Some(resolver),
        HashMap::new(),
        Vec::new(),
        None,
        vec![profile],
        Arc::new(dnsr_observe::NoopObserver),
        Arc::clone(&decisions),
    );

    let ctx = QueryContext::new("10.0.0.5".parse().unwrap(), TransportKind::Udp, 100);
    let mut out = [0u8; 512];

    // 1. Request-phase Mirror (async miss).
    let q_req = build_query("req-mirror.example.", RecordType::A, None);
    let r1 = pipeline
        .handle_async(&ctx, &q_req, &mut out, 0)
        .await
        .unwrap()
        .unwrap();
    let v1 = MessageView::parse(&out[..r1.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v1.header().flags.rcode(), ResponseCode::NOERROR);
    assert!(v1.answers().next().is_some());

    // 2. Response-phase Mirror (async).
    let q_resp = build_query("resp-mirror.example.", RecordType::A, None);
    let r2 = pipeline
        .handle_async(&ctx, &q_resp, &mut out, 0)
        .await
        .unwrap()
        .unwrap();
    let v2 = MessageView::parse(&out[..r2.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v2.header().flags.rcode(), ResponseCode::NOERROR);
    assert!(v2.answers().next().is_some());

    let log = decisions.snapshot();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].action, "mirror");
    assert_eq!(log[0].matched_rule_id.as_deref(), Some("req-mirror-rule"));
    assert_eq!(log[0].reason, "policy_mirrored");
    assert_eq!(log[1].action, "mirror");
    assert_eq!(log[1].matched_rule_id.as_deref(), Some("resp-mirror-rule"));
    assert_eq!(log[1].reason, "policy_mirrored");

    task.abort();
}

#[test]
fn cached_wire_template_matches_full_encoder_byte_for_byte() {
    use dnsr_cache::{
        CacheConfig, CacheKey, CacheValidationMeta, CachedValidation, DnsCache, ManualClock,
    };

    let clock = Arc::new(ManualClock::new(10_000));
    let cache = DnsCache::new(CacheConfig::default(), clock.clone());
    let qname = Name::from_presentation("www.example.org.").unwrap();
    let mixed_qname = Name::from_presentation("WwW.ExAmPlE.oRg.").unwrap();
    let key = CacheKey::new("default", qname.clone(), RecordType::A, RecordClass::IN);
    let answers = vec![
        ResourceRecord::new(
            qname.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        ),
        ResourceRecord::new(
            qname.clone(),
            RecordClass::IN,
            Ttl::from_wire(180),
            RData::A(Ipv4Addr::new(192, 0, 2, 11)),
        ),
    ];
    let authority = vec![ResourceRecord::new(
        Name::from_presentation("example.org.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::NS(Name::from_presentation("ns1.example.org.").unwrap()),
    )];
    let additionals = vec![ResourceRecord::new(
        Name::from_presentation("ns1.example.org.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    )];

    assert!(cache.insert_positive_with_sections(
        key,
        answers,
        authority,
        additionals,
        None,
        CacheValidationMeta {
            status: CachedValidation::Secure,
            ..CacheValidationMeta::default()
        },
    ));

    let opt = OptRecord::new(1232);
    let mut fast_buf = [0u8; 4096];
    let mut full_buf = [0u8; 4096];

    // 1. Fresh (elapsed = 20s < min_ttl = 60s): template hit matches full encoder byte-for-byte
    //    across lowercase/mixed-case 0x20, RD/CD, EDNS (ARCOUNT incremented past additional!),
    //    Secure (AD=1) vs Insecure (AD=0), and small-UDP truncation fallback.
    clock.advance_secs(20);
    let hit = cache
        .lookup_positive_shared(
            "default",
            qname.as_name_ref(),
            RecordType::A,
            RecordClass::IN,
        )
        .unwrap();
    assert!(hit.wire_template.is_some());
    assert_eq!(hit.wire_template.as_deref().unwrap().min_ttl, 60);

    let mut full_hit = hit.clone();
    full_hit.wire_template = None;

    for (name_ref, qflags, opt_ref, budget, secure) in [
        (
            qname.as_name_ref(),
            HeaderFlags::query(true),
            None,
            512,
            true,
        ),
        (
            mixed_qname.as_name_ref(),
            HeaderFlags::query(false),
            Some(&opt),
            1232,
            true,
        ),
        (
            mixed_qname.as_name_ref(),
            {
                let mut f = HeaderFlags::query(true);
                f.set_checking_disabled(true);
                f
            },
            Some(&opt),
            1232,
            false,
        ),
        // Small UDP budget forcing truncation fallback.
        (
            qname.as_name_ref(),
            HeaderFlags::query(true),
            None,
            40,
            true,
        ),
    ] {
        let mut h_fast = hit.clone();
        let mut h_full = full_hit.clone();
        if !secure {
            h_fast.validation.status = CachedValidation::Insecure;
            h_full.validation.status = CachedValidation::Insecure;
        }
        let rf = super::encode::encode_shared_positive_response(
            &mut fast_buf,
            budget,
            0xBEEF,
            qflags,
            name_ref,
            RecordType::A,
            RecordClass::IN,
            &h_fast,
            opt_ref,
            11,
        )
        .unwrap();
        let ru = super::encode::encode_shared_positive_response(
            &mut full_buf,
            budget,
            0xBEEF,
            qflags,
            name_ref,
            RecordType::A,
            RecordClass::IN,
            &h_full,
            opt_ref,
            11,
        )
        .unwrap();
        assert_eq!(rf.bytes_written, ru.bytes_written);
        assert_eq!(rf.truncated, ru.truncated);
        assert_eq!(&fast_buf[..rf.bytes_written], &full_buf[..ru.bytes_written]);
    }

    // 2. After short-TTL additional expires (elapsed = 65s >= min_ttl = 60s): falls back cleanly
    //    and drops the expired additional record while preserving exact wire parity.
    clock.advance_secs(45);
    let hit_after = cache
        .lookup_positive_shared(
            "default",
            qname.as_name_ref(),
            RecordType::A,
            RecordClass::IN,
        )
        .unwrap();
    let mut full_after = hit_after.clone();
    full_after.wire_template = None;
    let rf = super::encode::encode_shared_positive_response(
        &mut fast_buf,
        1232,
        0xCAFE,
        HeaderFlags::query(true),
        qname.as_name_ref(),
        RecordType::A,
        RecordClass::IN,
        &hit_after,
        Some(&opt),
        11,
    )
    .unwrap();
    let ru = super::encode::encode_shared_positive_response(
        &mut full_buf,
        1232,
        0xCAFE,
        HeaderFlags::query(true),
        qname.as_name_ref(),
        RecordType::A,
        RecordClass::IN,
        &full_after,
        Some(&opt),
        11,
    )
    .unwrap();
    assert_eq!(rf.bytes_written, ru.bytes_written);
    assert_eq!(&fast_buf[..rf.bytes_written], &full_buf[..ru.bytes_written]);
    let view = MessageView::parse(&fast_buf[..rf.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.additionals().count(), 0);
}

/// Regression: an RPZ local-data `A` rule (parsed with `qtype: None`) must not put an `A`
/// record into the answer of an `AAAA` question; RPZ local data yields NODATA for types it
/// has no data for. Checked on both the sync fast path and the async path.
#[tokio::test]
async fn policy_redirect_only_answers_matching_qtype_on_sync_and_async_paths() {
    let policy = dnsr_policy::parse_rpz(
        "portal.test.rpz.local. A 10.99.0.1\n",
        &Name::from_presentation("rpz.local.").unwrap(),
        1,
        dnsr_policy::RpzLimits::DEFAULT,
    )
    .unwrap();
    let profiles = vec![ClientProfile {
        name: String::from("lan"),
        networks: vec!["10.10.0.0/16".parse().unwrap()],
        policy: Some(policy),
        resolver_group: None,
        cache_partition: None,
        resolver_profile: None,
    }];
    let pipeline: DnsPipeline<dnsr_net::UdpTransport, dnsr_net::TcpTransport> = DnsPipeline::new(
        PipelineConfig::default(),
        make_local_router(),
        None,
        None,
        profiles,
        Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
    );
    let ctx = QueryContext::new(
        "10.10.1.2".parse().unwrap(),
        TransportKind::Udp,
        1_700_000_000_000_000,
    );

    let q_a = build_query("portal.test.", RecordType::A, Some(1232));
    let mut out = [0u8; 4096];
    let r_a = pipeline
        .handle_async(&ctx, &q_a, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    let v_a = MessageView::parse(&out[..r_a.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        v_a.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(10, 99, 0, 1))
    );

    let q_aaaa = build_query("portal.test.", RecordType::AAAA, Some(1232));
    let r_aaaa = pipeline
        .handle_async(&ctx, &q_aaaa, &mut out, 5)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r_aaaa.rcode, ResponseCode::NOERROR);
    let v_aaaa = MessageView::parse(&out[..r_aaaa.bytes_written], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        v_aaaa.answers().count(),
        0,
        "AAAA query got a non-AAAA answer"
    );

    let mut sync_buf = [0u8; 4096];
    let sr = pipeline.try_handle_sync(&ctx, &q_aaaa, &mut sync_buf);
    assert!(
        matches!(sr, SyncFastPath::Handled(Some(_))),
        "redirect must be handled on the sync path, got {sr:?}"
    );
    let SyncFastPath::Handled(Some(sl)) = sr else {
        return;
    };
    let v_sync = MessageView::parse(&sync_buf[..sl], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        v_sync.answers().count(),
        0,
        "sync AAAA query got a non-AAAA answer"
    );
}
