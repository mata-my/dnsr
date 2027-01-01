//! Security regression tests for embedded resolver failover, coalescing, and profile isolation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dnsr_cache::{CacheConfig, CacheKey, CacheLookup, DnsCache, ManualClock};
use dnsr_net::{DnsTransport, ExchangeRequest, ExchangeResponse, TransportError};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, RData, RecordClass, RecordType, ResourceLimits,
    ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_resolver::{EmbeddedResolver, ResolveRequest, ResolverConfig, ResolverError};

fn build_a_response(
    req_wire: &[u8],
    extra_rrs: Vec<ResourceRecord>,
    rcode: ResponseCode,
) -> Vec<u8> {
    let qv = MessageView::parse(req_wire, ResourceLimits::DEFAULT).unwrap();
    let q = qv.questions().next().unwrap().to_owned_question();
    let mut buf = vec![0u8; 1024];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        qv.header().id,
        HeaderFlags::response_from(qv.header().flags, rcode),
        false,
    )
    .unwrap();
    b.push_question(&q).unwrap();
    for rr in &extra_rrs {
        let _ = b.try_push_answer(rr).unwrap();
    }
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
}

#[derive(Clone)]
struct CountingMock {
    calls: Arc<AtomicUsize>,
    delay: Duration,
    mode: MockMode,
}

#[derive(Clone)]
enum MockMode {
    OkWithPoison,
    ServFail,
    AlwaysPending,
    NxDomain,
}

impl DnsTransport for CountingMock {
    fn exchange<'a>(
        &'a self,
        req: &'a ExchangeRequest,
    ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
        let calls = Arc::clone(&self.calls);
        let delay = self.delay;
        let mode = self.mode.clone();
        async move {
            calls.fetch_add(1, Ordering::Relaxed);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            match mode {
                MockMode::AlwaysPending => std::future::pending().await,
                MockMode::ServFail => Ok(ExchangeResponse {
                    wire: build_a_response(&req.query_wire, Vec::new(), ResponseCode::SERVFAIL),
                    protocol: req.protocol,
                    elapsed: Duration::from_micros(100),
                }),
                MockMode::NxDomain => Ok(ExchangeResponse {
                    wire: build_a_response(&req.query_wire, Vec::new(), ResponseCode::NXDOMAIN),
                    protocol: req.protocol,
                    elapsed: Duration::from_micros(100),
                }),
                MockMode::OkWithPoison => {
                    let target = Name::from_presentation("target.example.").unwrap();
                    let poison = Name::from_presentation("evil.other.").unwrap();
                    let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
                    let qname = qv.questions().next().unwrap().qname().to_owned_name();
                    let rrs = vec![
                        ResourceRecord::new(
                            qname,
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::CNAME(target.clone()),
                        ),
                        ResourceRecord::new(
                            target,
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::A(Ipv4Addr::new(198, 51, 100, 1)),
                        ),
                        ResourceRecord::new(
                            poison,
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::A(Ipv4Addr::new(203, 0, 113, 66)),
                        ),
                    ];
                    Ok(ExchangeResponse {
                        wire: build_a_response(&req.query_wire, rrs, ResponseCode::NOERROR),
                        protocol: req.protocol,
                        elapsed: Duration::from_micros(100),
                    })
                }
            }
        }
    }
}

#[tokio::test]
async fn res_01_max_in_flight_bypasses_coalescing_and_waiter_times_out() {
    let up: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mock = CountingMock {
        calls: Arc::clone(&calls),
        delay: Duration::ZERO,
        mode: MockMode::AlwaysPending,
    };
    let mut cfg = ResolverConfig::new(vec![up]);
    cfg.timeout = Duration::from_millis(80);
    cfg.overall_timeout = Duration::from_millis(200);
    cfg.max_in_flight = 1;
    let clock = Arc::new(ManualClock::new(0));
    let cache = Arc::new(DnsCache::new(CacheConfig::default(), clock));
    let resolver =
        Arc::new(EmbeddedResolver::with_shared_cache(cfg, cache, mock.clone(), mock).unwrap());

    let q1 = Name::from_presentation("one.example.").unwrap();
    let q2 = Name::from_presentation("two.example.").unwrap();
    let r1 = Arc::clone(&resolver);
    let r2 = Arc::clone(&resolver);
    let h1 = tokio::spawn(async move { r1.resolve("default", &q1, RecordType::A).await });
    // Let leader enter in_flight map.
    tokio::time::sleep(Duration::from_millis(15)).await;
    // Second distinct name exceeds max_in_flight=1 and bypasses coalescing without deadlock.
    let h2 = tokio::spawn(async move { r2.resolve("default", &q2, RecordType::A).await });

    let r1_dup = Arc::clone(&resolver);
    let q1_dup = Name::from_presentation("one.example.").unwrap();
    let waiter_res = tokio::time::timeout(
        Duration::from_millis(250),
        r1_dup.resolve("default", &q1_dup, RecordType::A),
    )
    .await
    .expect("coalesced waiter must time out instead of hanging")
    .unwrap_err();
    assert!(matches!(
        waiter_res,
        ResolverError::Transport(TransportError::Timeout)
    ));

    // Abort hanging tasks cleanly.
    h1.abort();
    h2.abort();
    assert!(calls.load(Ordering::Relaxed) >= 2);
}

#[tokio::test]
async fn res_02_embedded_nul_profiles_do_not_collide_in_cache() {
    let up: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mock = CountingMock {
        calls: Arc::clone(&calls),
        delay: Duration::ZERO,
        mode: MockMode::OkWithPoison,
    };
    let clock = Arc::new(ManualClock::new(0));
    let cache = Arc::new(DnsCache::new(CacheConfig::default(), clock));
    let resolver = EmbeddedResolver::with_shared_cache(
        ResolverConfig::new(vec![up]),
        cache,
        mock.clone(),
        mock,
    )
    .unwrap();

    let qname = Name::from_presentation("www.example.").unwrap();
    let req1 = ResolveRequest {
        profile: "p\0cd=1\0do=0",
        qname: &qname,
        qtype: RecordType::A,
        qclass: RecordClass::IN,
        recursion_desired: true,
        checking_disabled: false,
        dnssec_ok: true,
        udp_payload_size: None,
        no_cache: false,
        no_edns: false,
        ecs: None,
    };
    let req2 = ResolveRequest {
        profile: "p",
        qname: &qname,
        qtype: RecordType::A,
        qclass: RecordClass::IN,
        recursion_desired: true,
        checking_disabled: true,
        dnssec_ok: false,
        udp_payload_size: None,
        no_cache: false,
        no_edns: false,
        ecs: None,
    };

    let _ = resolver.resolve_request(&req1).await.unwrap();
    let _ = resolver.resolve_request(&req2).await.unwrap();
    // Must produce 2 distinct upstream misses because length-prefixed partitions cannot collide.
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn res_03_filters_irrelevant_answers_before_caching() {
    let up: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mock = CountingMock {
        calls: Arc::clone(&calls),
        delay: Duration::ZERO,
        mode: MockMode::OkWithPoison,
    };
    let clock = Arc::new(ManualClock::new(0));
    let cache = Arc::new(DnsCache::new(CacheConfig::default(), clock));
    let resolver = EmbeddedResolver::with_shared_cache(
        ResolverConfig::new(vec![up]),
        Arc::clone(&cache),
        mock.clone(),
        mock,
    )
    .unwrap();

    let qname = Name::from_presentation("www.example.").unwrap();
    let poison = Name::from_presentation("evil.other.").unwrap();
    let _ = resolver
        .resolve("default", &qname, RecordType::A)
        .await
        .unwrap();

    let key = CacheKey::new("default", qname, RecordType::A, RecordClass::IN);
    let lookup = cache.lookup(&key, false);
    assert!(matches!(lookup, CacheLookup::Positive(_)));
    if let CacheLookup::Positive(hit) = lookup {
        assert_eq!(hit.records.len(), 2);
        assert!(hit.records.iter().all(|rr| rr.name != poison));
    }
}

#[tokio::test]
async fn res_04_no_cache_does_not_insert_failure_entry() {
    let up: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mock = CountingMock {
        calls: Arc::clone(&calls),
        delay: Duration::ZERO,
        mode: MockMode::ServFail,
    };
    let clock = Arc::new(ManualClock::new(0));
    let cache = Arc::new(DnsCache::new(CacheConfig::default(), clock));
    let resolver = EmbeddedResolver::with_shared_cache(
        ResolverConfig::new(vec![up]),
        Arc::clone(&cache),
        mock.clone(),
        mock,
    )
    .unwrap();

    let qname = Name::from_presentation("fail.example.").unwrap();
    let req = ResolveRequest {
        profile: "default",
        qname: &qname,
        qtype: RecordType::A,
        qclass: RecordClass::IN,
        recursion_desired: true,
        checking_disabled: false,
        dnssec_ok: false,
        udp_payload_size: None,
        no_cache: true,
        no_edns: false,
        ecs: None,
    };
    let _ = resolver.resolve_request(&req).await.unwrap();
    assert_eq!(cache.stats().failure.entries, 0);
}

#[tokio::test]
async fn res_05_overall_timeout_bounds_search_domain_expansion() {
    let up: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mock = CountingMock {
        calls: Arc::clone(&calls),
        delay: Duration::from_millis(60),
        mode: MockMode::NxDomain,
    };
    let mut cfg = ResolverConfig::new(vec![up]);
    cfg.search_domains = (0..10)
        .map(|i| Name::from_presentation(&format!("s{i}.example.")).unwrap())
        .collect();
    cfg.timeout = Duration::from_secs(2);
    cfg.overall_timeout = Duration::from_millis(100);
    let clock = Arc::new(ManualClock::new(0));
    let cache = Arc::new(DnsCache::new(CacheConfig::default(), clock));
    let resolver = EmbeddedResolver::with_shared_cache(cfg, cache, mock.clone(), mock).unwrap();

    let res = resolver
        .resolve_with_search("default", "short", RecordType::A)
        .await;
    assert!(matches!(
        res,
        Err(ResolverError::Transport(TransportError::Timeout))
    ));
    // Must stop well before trying all 11 candidates (10 search + abs).
    assert!(calls.load(Ordering::Relaxed) < 5);
}
