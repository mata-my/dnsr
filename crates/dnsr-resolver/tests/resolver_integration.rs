//! Loopback integration suite for `EmbeddedResolver` covering caching, RFC 2308 negative cache,
//! RFC 9520 failure cache, upstream failover, and strict profile isolation.

#![cfg(feature = "tokio")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, RData, RecordClass, RecordType, ResourceLimits,
    ResourceRecord, ResponseCode, Serial, Soa, Ttl, WireWriter,
};
use dnsr_resolver::{CacheTraceStatus, EmbeddedResolver, ResolveStatus, ResolverConfig};
use tokio::net::UdpSocket;

fn build_reply(query: &[u8], rcode: ResponseCode, ip: Option<Ipv4Addr>) -> Vec<u8> {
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
    if let Some(addr) = ip {
        assert!(
            b.try_push_answer(&ResourceRecord::new(
                q.qname,
                RecordClass::IN,
                Ttl::from_wire(120),
                RData::A(addr),
            ))
            .unwrap()
        );
    } else if rcode == ResponseCode::NXDOMAIN {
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

async fn spawn_udp_mock<F>(handler: F) -> (SocketAddr, Arc<AtomicUsize>)
where
    F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
{
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let reply = handler(&buf[..n]);
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn positive_cache_hit_and_ttl_decrement() {
    let (addr, hits) = spawn_udp_mock(|q| {
        build_reply(q, ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 10)))
    })
    .await;
    let resolver = EmbeddedResolver::new(ResolverConfig::new(vec![addr])).unwrap();
    let name = Name::from_presentation("ok.example.my.").unwrap();

    let first = resolver
        .resolve("default", &name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(first.status, ResolveStatus::Answer);
    assert!(!first.from_cache);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let second = resolver
        .resolve("default", &name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(second.status, ResolveStatus::Answer);
    assert!(second.from_cache);
    assert_eq!(second.trace.cache_status, CacheTraceStatus::PositiveHit);
    assert!(second.records[0].ttl.as_seconds() <= 120);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn nxdomain_negative_cache_hit() {
    let (addr, hits) = spawn_udp_mock(|q| build_reply(q, ResponseCode::NXDOMAIN, None)).await;
    let resolver = EmbeddedResolver::new(ResolverConfig::new(vec![addr])).unwrap();
    let name = Name::from_presentation("missing.example.my.").unwrap();

    let first = resolver
        .resolve("default", &name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(first.status, ResolveStatus::NxDomain);
    assert!(!first.from_cache);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let second = resolver
        .resolve("default", &name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(second.status, ResolveStatus::NxDomain);
    assert!(second.from_cache);
    assert_eq!(second.trace.cache_status, CacheTraceStatus::NegativeHit);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn servfail_failure_cache_hit() {
    let (addr, hits) = spawn_udp_mock(|q| build_reply(q, ResponseCode::SERVFAIL, None)).await;
    let resolver = EmbeddedResolver::new(ResolverConfig::new(vec![addr])).unwrap();
    let name = Name::from_presentation("broken.example.my.").unwrap();

    let first = resolver
        .resolve("default", &name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(first.status, ResolveStatus::ServFail);
    assert!(!first.from_cache);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let second = resolver
        .resolve("default", &name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(second.status, ResolveStatus::ServFail);
    assert!(second.from_cache);
    assert_eq!(second.trace.cache_status, CacheTraceStatus::FailureHit);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn upstream_failover_on_primary_timeout() {
    // Primary socket receives packets and silently drops them.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while silent.recv_from(&mut buf).await.is_ok() {}
    });

    let (secondary_addr, secondary_hits) = spawn_udp_mock(|q| {
        build_reply(
            q,
            ResponseCode::NOERROR,
            Some(Ipv4Addr::new(198, 51, 100, 7)),
        )
    })
    .await;

    let mut cfg = ResolverConfig::new(vec![primary_addr, secondary_addr]);
    cfg.timeout = Duration::from_millis(120);
    cfg.max_udp_retries = 0;
    let resolver = EmbeddedResolver::new(cfg).unwrap();
    let name = Name::from_presentation("failover.example.my.").unwrap();

    let outcome = resolver
        .resolve("default", &name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(outcome.status, ResolveStatus::Answer);
    assert_eq!(
        outcome.trace.upstreams_tried,
        vec![primary_addr, secondary_addr]
    );
    assert_eq!(secondary_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn profile_isolation_prevents_cross_profile_cache_leak() {
    let (addr, hits) = spawn_udp_mock(|q| {
        build_reply(
            q,
            ResponseCode::NOERROR,
            Some(Ipv4Addr::new(203, 0, 113, 9)),
        )
    })
    .await;
    let resolver = EmbeddedResolver::new(ResolverConfig::new(vec![addr])).unwrap();
    let name = Name::from_presentation("shared.example.my.").unwrap();

    let a1 = resolver
        .resolve("profile-a", &name, RecordType::A)
        .await
        .unwrap();
    assert!(!a1.from_cache);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let b1 = resolver
        .resolve("profile-b", &name, RecordType::A)
        .await
        .unwrap();
    assert!(!b1.from_cache);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let a2 = resolver
        .resolve("profile-a", &name, RecordType::A)
        .await
        .unwrap();
    assert!(a2.from_cache);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
