//! Public facade integration test exercising `dnsr::proto`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use core::net::Ipv4Addr;

use dnsr::proto::{
    CompressionTable, HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RData,
    RDataRef, RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl,
    WireWriter,
};

#[test]
fn facade_builds_and_parses_compressed_response_with_edns() {
    let qname = Name::from_presentation("api.example.my.").unwrap();
    let question = Question::new(qname.clone(), RecordType::A, RecordClass::IN);
    let answer = ResourceRecord::new(
        qname,
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(Ipv4Addr::new(192, 0, 2, 10)),
    );
    let opt = OptRecord::default().with_dnssec_ok(true);

    // Ensure CompressionTable is also publicly reachable through the facade.
    let mut table = CompressionTable::new();
    table.clear();

    let mut buf = [0u8; 512];
    let writer = WireWriter::new(&mut buf, ResourceLimits::STRICT_UDP);
    let flags = HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR);
    let mut builder = MessageBuilder::new(writer, 0xABCD, flags, true).unwrap();
    builder.push_question(&question).unwrap();
    assert!(builder.try_push_answer(&answer).unwrap());
    builder.set_edns(&opt).unwrap();
    let len = builder.finish().unwrap();

    let view = MessageView::parse(&buf[..len], ResourceLimits::STRICT_UDP).unwrap();
    assert_eq!(view.header().id, 0xABCD);
    assert_eq!(view.questions().count(), 1);
    let decoded_ans = view.answers().next().unwrap();
    assert_eq!(
        decoded_ans.rdata(),
        RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(view.edns().unwrap(), opt);
}

#[cfg(feature = "net")]
#[test]
fn facade_net_client_runs_via_in_memory_transport() {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    use dnsr::net::{Client, ClientConfig, InMemoryTransport, QueryMode};

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = core::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => unreachable!("InMemoryTransport is always immediately ready"),
        }
    }

    let make_reply = |query: &[u8], truncated: bool| -> Vec<u8> {
        let qv = MessageView::parse(query, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap().to_owned_question();
        let mut flags = HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR);
        flags.set_truncated(truncated);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            flags,
            true,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        if !truncated {
            assert!(
                b.try_push_answer(&ResourceRecord::new(
                    q.qname,
                    RecordClass::IN,
                    Ttl::from_wire(60),
                    RData::A(Ipv4Addr::new(192, 0, 2, 99)),
                ))
                .unwrap()
            );
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    };

    let mut cfg = ClientConfig::new("127.0.0.1:53".parse().unwrap());
    cfg.mode = QueryMode::UdpWithTcpFallback;
    let client = Client::with_transports(
        cfg,
        InMemoryTransport::from_handler(move |q| Ok(make_reply(q, true))),
        InMemoryTransport::from_handler(move |q| Ok(make_reply(q, false))),
    );
    let qname = Name::from_presentation("facade.example.my.").unwrap();
    let resp = block_on_ready(client.query_with_id(0x9999, &qname, RecordType::A, RecordClass::IN))
        .unwrap();
    let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.answers().count(), 1);
    assert_eq!(client.stats().tcp_fallbacks, 1);
}

#[cfg(feature = "zone")]
#[test]
fn facade_zone_end_to_end_parse_validate_compile_lookup_format() {
    use dnsr::zone::{
        LookupOutcome, ZoneGeneration, ZoneLimits, compile_snapshot, format_zone, parse_zone,
        validate_zone,
    };

    let origin = Name::from_presentation("example.my.").unwrap();
    let src = "\
$ORIGIN example.my.
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 2026123101 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
*.wild IN TXT \"synthesized\"
";
    let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    let validation = validate_zone(&doc, ZoneLimits::DEFAULT);
    assert!(validation.is_valid());

    let gen0 = ZoneGeneration::new(0, dnsr::proto::Serial::new(2026123101), 1_700_000_000);
    let snap = compile_snapshot(&doc, gen0, ZoneLimits::DEFAULT).unwrap();
    assert!(matches!(
        snap.lookup(
            &Name::from_presentation("a.wild.example.my.").unwrap(),
            RecordType::TXT
        ),
        LookupOutcome::Wildcard { .. }
    ));

    let formatted = format_zone(&doc).unwrap();
    let reparsed = parse_zone(&formatted, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    assert_eq!(reparsed, doc);
}

#[cfg(feature = "authoritative")]
#[test]
fn facade_authoritative_engine_answers_exact_query() {
    use dnsr::authoritative::{AuthoritativeConfig, AuthoritativeEngine};
    use dnsr::zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};

    let origin = Name::from_presentation("example.my.").unwrap();
    let src = "\
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
www IN A 192.0.2.42
";
    let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(0, dnsr::proto::Serial::new(1), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert_or_publish(snap).unwrap();
    let engine = AuthoritativeEngine::new(catalog, AuthoritativeConfig::default());

    let mut qbuf = [0u8; 512];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x1111,
        HeaderFlags::query(true),
        true,
    )
    .unwrap();
    qb.push_question(&Question::new(
        Name::from_presentation("www.example.my.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = qb.finish().unwrap();

    let mut rbuf = [0u8; 512];
    let rlen = engine
        .handle_query(&qbuf[..qlen], &mut rbuf, false)
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&rbuf[..rlen], ResourceLimits::DEFAULT).unwrap();
    assert!(view.header().flags.is_authoritative());
    assert!(!view.header().flags.recursion_available());
    assert_eq!(
        view.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(192, 0, 2, 42))
    );
}

#[cfg(feature = "observe")]
#[test]
fn facade_observe_records_metrics_and_renders_prometheus() {
    use std::sync::Arc;

    use dnsr::observe::{
        MetricsObserver, MetricsRegistry, Observer, QueryObservation, TransportKind,
        render_prometheus,
    };

    let registry = Arc::new(MetricsRegistry::new());
    let observer = MetricsObserver::new(Arc::clone(&registry));
    observer.on_query(&QueryObservation {
        transport: TransportKind::Udp,
        qtype: Some(RecordType::A),
        rcode: ResponseCode::NOERROR,
        truncated: false,
        latency_us: 120,
        response_bytes: 58,
    });
    let snap = registry.snapshot();
    assert_eq!(snap.queries_total, 1);
    let prom = render_prometheus(&snap);
    assert!(prom.contains("dnsr_queries_total 1\n"));
}

#[cfg(feature = "service")]
#[test]
fn facade_service_contract_runs_runtime_independently() {
    use dnsr::observe::TransportKind;
    use dnsr::proto::EncodeError;
    use dnsr::service::{QueryContext, QueryService, ServiceResponse};

    struct StubService;

    impl QueryService for StubService {
        fn handle(
            &self,
            _ctx: &QueryContext,
            query_wire: &[u8],
            out_buf: &mut [u8],
            _elapsed_us: u64,
        ) -> Result<Option<ServiceResponse>, EncodeError> {
            let len = query_wire.len().min(out_buf.len());
            out_buf[..len].copy_from_slice(&query_wire[..len]);
            Ok(Some(ServiceResponse {
                bytes_written: len,
                rcode: ResponseCode::NOERROR,
                truncated: false,
                qtype: Some(RecordType::A),
            }))
        }
    }

    let svc = StubService;
    let ctx = QueryContext::new("127.0.0.1".parse().unwrap(), TransportKind::InMemory, 100);
    let mut out = [0u8; 64];
    let resp = svc.handle(&ctx, &[0u8; 12], &mut out, 10).unwrap().unwrap();
    assert_eq!(resp.bytes_written, 12);
    assert_eq!(resp.rcode, ResponseCode::NOERROR);
}

#[cfg(feature = "dnssec")]
#[test]
fn facade_dnssec_tsig_signs_and_verifies() {
    use dnsr::dnssec::{TsigAlgorithm, TsigKey, sign_message, verify_message};

    let key = TsigKey::new(
        Name::from_presentation("xfer.example.my.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"facade-test-secret".to_vec(),
    )
    .unwrap();
    let mut qbuf = [0u8; 512];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x2222,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    qb.push_question(&Question::new(
        Name::from_presentation("example.my.").unwrap(),
        RecordType::AXFR,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = qb.finish().unwrap();

    let mut signed = [0u8; 512];
    let (slen, mac) =
        sign_message(&qbuf[..qlen], &key, 1_700_000_000, 300, None, &mut signed).unwrap();
    let verified = verify_message(&signed[..slen], &key, 1_700_000_000, None).unwrap();
    assert_eq!(verified.mac, mac);
}

#[cfg(feature = "cache")]
#[test]
fn facade_cache_positive_and_negative_isolation() {
    use std::sync::Arc;

    use dnsr::cache::{CacheConfig, CacheKey, CacheLookup, DnsCache, ManualClock, NegativeKind};

    let clock = Arc::new(ManualClock::new(0));
    let cache = DnsCache::new(CacheConfig::default(), clock.clone());
    let k = CacheKey::new(
        "default",
        Name::from_presentation("cached.example.my.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    );
    assert!(cache.insert_positive(
        k.clone(),
        vec![ResourceRecord::new(
            Name::from_presentation("cached.example.my.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(192, 0, 2, 77)),
        )],
        None,
    ));
    clock.advance_secs(10);
    assert!(matches!(
        cache.lookup(&k, false),
        CacheLookup::Positive(ref hit) if hit.remaining_ttl.as_seconds() == 50
    ));

    let nk = CacheKey::new(
        "default",
        Name::from_presentation("absent.example.my.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    );
    assert!(cache.insert_negative(nk.clone(), NegativeKind::NxDomain, None, 20));
    assert!(matches!(
        cache.lookup(&nk, false),
        CacheLookup::Negative(ref hit) if hit.kind == NegativeKind::NxDomain
    ));
}

#[cfg(feature = "resolver")]
#[test]
fn facade_resolver_runs_deterministically() {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;

    use dnsr::cache::ManualClock;
    use dnsr::net::InMemoryTransport;
    use dnsr::resolver::{EmbeddedResolver, ResolveStatus, ResolverConfig};

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = core::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => unreachable!("InMemoryTransport is always immediately ready"),
        }
    }

    let transport = InMemoryTransport::from_handler(|q| {
        let qv = MessageView::parse(q, ResourceLimits::DEFAULT).unwrap();
        let qref = qv.questions().next().unwrap().to_owned_question();
        let flags = HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            flags,
            true,
        )
        .unwrap();
        b.push_question(&qref).unwrap();
        assert!(
            b.try_push_answer(&ResourceRecord::new(
                qref.qname,
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::A(Ipv4Addr::new(192, 0, 2, 88)),
            ))
            .unwrap()
        );
        let len = b.finish().unwrap();
        buf.truncate(len);
        Ok(buf)
    });

    let mut cfg = ResolverConfig::new(vec!["192.0.2.53:53".parse().unwrap()]);
    cfg.coalesce_in_flight = false;
    let resolver = EmbeddedResolver::with_transports(
        cfg,
        transport.clone(),
        transport,
        Arc::new(ManualClock::new(0)),
    )
    .unwrap();
    let name = Name::from_presentation("res.example.my.").unwrap();
    let out1 = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
    assert_eq!(out1.status, ResolveStatus::Answer);
    assert!(!out1.from_cache);
    let out2 = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
    assert!(out2.from_cache);
}

#[cfg(feature = "policy")]
#[test]
fn facade_policy_matches_suffix_and_propagates_ede() {
    use dnsr::policy::{DomainMatch, PolicyAction, PolicyQuery, PolicyRule, PolicySnapshot};
    use dnsr::proto::ExtendedDnsErrorCode;

    let snap = PolicySnapshot::compile(
        1,
        vec![PolicyRule {
            id: String::from("filter-ads"),
            priority: 10,
            is_exception: false,
            domain: Some(DomainMatch::Suffix(
                Name::from_presentation("ads.example.my.").unwrap(),
            )),
            client_cidr: None,
            qtype: None,
            response_trigger: None,
            action: PolicyAction::NxDomain,
            ede: Some(ExtendedDnsErrorCode::FILTERED),
            tags: vec![String::from("ads")],
        }],
    );
    let decision = snap.evaluate(&PolicyQuery {
        client_ip: "192.0.2.1".parse().unwrap(),
        qname: Name::from_presentation("tracker.ads.example.my.").unwrap(),
        qtype: RecordType::A,
    });
    assert_eq!(decision.action, PolicyAction::NxDomain);
    assert_eq!(decision.ede, Some(ExtendedDnsErrorCode::FILTERED));
    assert_eq!(decision.matched_rule_id.as_deref(), Some("filter-ads"));
}

#[cfg(feature = "recursor")]
#[test]
fn facade_recursor_runs_deterministically() {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;

    use dnsr::cache::ManualClock;
    use dnsr::net::InMemoryTransport;
    use dnsr::recursor::{IterativeRecursor, RecursorConfig, RecursorStatus, RootHint, RootHints};

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = core::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => unreachable!("InMemoryTransport is always immediately ready"),
        }
    }

    let transport = InMemoryTransport::from_handler(|q| {
        let qv = MessageView::parse(q, ResourceLimits::DEFAULT).unwrap();
        let qref = qv.questions().next().unwrap().to_owned_question();
        let mut flags = HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR);
        flags.set_authoritative(true);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            flags,
            true,
        )
        .unwrap();
        b.push_question(&qref).unwrap();
        assert!(
            b.try_push_answer(&ResourceRecord::new(
                qref.qname,
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::A(Ipv4Addr::new(192, 0, 2, 111)),
            ))
            .unwrap()
        );
        let len = b.finish().unwrap();
        buf.truncate(len);
        Ok(buf)
    });

    let hints = RootHints::new(vec![RootHint::new(
        Name::from_presentation("a.root-servers.net.").unwrap(),
        vec!["192.0.2.1".parse().unwrap()],
    )]);
    let recursor = IterativeRecursor::new(
        RecursorConfig::new(hints),
        transport,
        Arc::new(ManualClock::new(0)),
    )
    .unwrap();
    let out = block_on_ready(recursor.resolve(
        &Name::from_presentation("example.my.").unwrap(),
        RecordType::A,
        1_700_000_000,
    ))
    .unwrap();
    assert_eq!(out.status, RecursorStatus::Answer);
    assert_eq!(
        out.records[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 111))
    );
}

#[cfg(feature = "proxy")]
#[test]
fn facade_proxy_forwards_with_backend_pool() {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;

    use dnsr::net::{InMemoryTransport, TransportProtocol};
    use dnsr::proxy::{BackendConfig, BackendPool, DnsProxy, ProxyConfig};

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = core::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => unreachable!("InMemoryTransport is always immediately ready"),
        }
    }

    let transport = InMemoryTransport::from_handler(|q| {
        let qv = MessageView::parse(q, ResourceLimits::DEFAULT).unwrap();
        let qref = qv.questions().next().unwrap().to_owned_question();
        let flags = HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            flags,
            true,
        )
        .unwrap();
        b.push_question(&qref).unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        Ok(buf)
    });

    let pool = Arc::new(
        BackendPool::new(vec![BackendConfig::new(
            "primary",
            "192.0.2.53:53".parse().unwrap(),
            1,
            TransportProtocol::Udp,
        )])
        .unwrap(),
    );
    let proxy = DnsProxy::new(ProxyConfig::default(), pool, transport);

    let mut qbuf = [0u8; 128];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x3131,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    qb.push_question(&Question::new(
        Name::from_presentation("proxy.example.my.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = qb.finish().unwrap();

    let reply = block_on_ready(proxy.forward(&qbuf[..qlen])).unwrap();
    assert_eq!(reply.backend_id, "primary");
    assert_eq!(proxy.active_in_flight(), 0);
}

#[cfg(feature = "axp")]
#[test]
fn facade_axp_inventory_and_permission_enforcement() {
    use dnsr::axp::{
        AdminCommand, AdminError, AdminHandler, AdminPayload, AdminRequest, AdminResponse,
        AdminRole, AuthorizedDispatcher, CapabilityInventory,
    };

    struct Dummy;
    impl AdminHandler for Dummy {
        fn execute(&self, request: &AdminRequest) -> Result<AdminResponse, AdminError> {
            Ok(AdminResponse::ok(
                request.command,
                request.dry_run,
                AdminPayload::Capabilities(CapabilityInventory::default_dns_inventory()),
            ))
        }
    }

    let dispatcher = AuthorizedDispatcher::new(Dummy);
    assert_eq!(
        dispatcher.dispatch(&AdminRequest::new(
            AdminCommand::Reload,
            AdminRole::ReadOnly,
            false
        )),
        Err(AdminError::ReadOnlyViolation("reload"))
    );
    let resp = dispatcher
        .dispatch(&AdminRequest::new(
            AdminCommand::Capabilities,
            AdminRole::ReadOnly,
            false,
        ))
        .unwrap();
    assert_eq!(resp.schema_version, 1);
    assert!(resp.ok);
}
