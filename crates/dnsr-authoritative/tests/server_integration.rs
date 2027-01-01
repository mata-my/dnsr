//! End-to-end loopback integration matrix for `AuthoritativeServer` and `dnsr_net::Client`.

#![cfg(feature = "server")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AuthoritativeServer, DnsView, ServerConfig,
    ServerHandle, ViewRouter,
};
use dnsr_net::{Client, ClientConfig, QueryMode};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResponseCode, Serial, WireWriter,
};
use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};
use tokio::net::TcpListener;

fn build_zone_engine(zones: &[(&str, &str)]) -> AuthoritativeEngine {
    let catalog = ZoneCatalog::new();
    for &(origin_str, body) in zones {
        let origin = Name::from_presentation(origin_str).unwrap();
        let doc = parse_zone(body, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(2026123101), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        catalog.insert_or_publish(snap).unwrap();
    }
    AuthoritativeEngine::new(catalog, AuthoritativeConfig::default())
}

fn full_test_router() -> ViewRouter {
    let mut main_zone = String::from(
        "$TTL 600\n\
         @ IN SOA ns1.example.my. hostmaster.example.my. 2026123101 3600 900 1209600 120\n\
         @ IN NS ns1.example.my.\n\
         ns1 IN A 192.0.2.1\n\
         www IN A 192.0.2.10\n\
         www IN AAAA 2001:db8::10\n\
         *.wild IN TXT \"synth\"\n\
         sub.ent IN A 192.0.2.20\n\
         sub IN NS ns1.sub.example.my.\n\
         sub IN NS ns1.sib.example.my.\n\
         sub IN DS 12345 13 2 DEADBEEF\n\
         ns1.sub IN A 198.51.100.1\n\
         sib IN NS ns1.sib.example.my.\n\
         ns1.sib IN A 203.0.113.1\n\
         c1 IN CNAME c2.example.my.\n\
         c2 IN CNAME www.example.my.\n\
         d1 IN DNAME dest.example.my.\n\
         sub.dest IN A 192.0.2.31\n",
    );
    for i in 0..45u8 {
        main_zone.push_str(&format!("big IN A 10.0.0.{}\n", i + 1));
    }
    let engine = build_zone_engine(&[("example.my.", &main_zone)]);
    ViewRouter::single(engine)
}

async fn bind_shared_v4(router: ViewRouter) -> ServerHandle {
    for _ in 0..10 {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let cfg = ServerConfig {
            udp_addrs: vec![addr],
            tcp_addrs: vec![addr],
            ..ServerConfig::default()
        };
        if let Ok(srv) = AuthoritativeServer::bind(cfg, router.clone()).await {
            return srv.try_spawn().unwrap();
        }
    }
    panic!("failed to bind shared IPv4 UDP/TCP loopback port");
}

#[tokio::test]
async fn authoritative_loopback_matrix() {
    let handle = bind_shared_v4(full_test_router()).await;
    let addr = handle.local_udp_addrs()[0];

    let mut cfg = ClientConfig::new(addr);
    cfg.mode = QueryMode::UdpWithTcpFallback;
    cfg.edns_udp_payload_size = Some(512);
    let client = Client::new(cfg);

    // 1. Exact A and AAAA (AA=1, RA=0, NOERROR).
    let resp_a = client
        .query(
            &Name::from_presentation("www.example.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let va = MessageView::parse(&resp_a.wire, ResourceLimits::DEFAULT).unwrap();
    assert!(va.header().flags.is_authoritative());
    assert!(!va.header().flags.recursion_available());
    assert_eq!(
        va.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
    );

    let resp_aaaa = client
        .query(
            &Name::from_presentation("www.example.my.").unwrap(),
            RecordType::AAAA,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vaaaa = MessageView::parse(&resp_aaaa.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        vaaaa.answers().next().unwrap().rdata(),
        RDataRef::AAAA(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10))
    );

    // 2. Wildcard synthesis + ENT NoData + wildcard suppression.
    let resp_w = client
        .query(
            &Name::from_presentation("hit.wild.example.my.").unwrap(),
            RecordType::TXT,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vw = MessageView::parse(&resp_w.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(vw.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(
        vw.answers().next().unwrap().name(),
        Name::from_presentation("hit.wild.example.my.").unwrap()
    );

    let resp_ent = client
        .query(
            &Name::from_presentation("ent.example.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vent = MessageView::parse(&resp_ent.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(vent.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(vent.answers().count(), 0);
    assert_eq!(vent.authorities().next().unwrap().ttl().as_seconds(), 120);

    // 3. Delegation referral (AA=0, NS+DS, in-domain+sibling glue) vs authoritative DS (AA=1).
    let resp_del = client
        .query(
            &Name::from_presentation("www.sub.example.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vdel = MessageView::parse(&resp_del.wire, ResourceLimits::DEFAULT).unwrap();
    assert!(!vdel.header().flags.is_authoritative());
    assert!(!vdel.header().flags.recursion_available());
    assert_eq!(vdel.authorities().count(), 3); // 2 NS + 1 DS
    assert_eq!(vdel.additionals().count(), 2); // in-domain + sibling glue

    let resp_ds = client
        .query(
            &Name::from_presentation("sub.example.my.").unwrap(),
            RecordType::DS,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vds = MessageView::parse(&resp_ds.wire, ResourceLimits::DEFAULT).unwrap();
    assert!(vds.header().flags.is_authoritative());
    assert_eq!(vds.answers().count(), 1);

    // 4. In-zone CNAME chaining.
    let resp_cn = client
        .query(
            &Name::from_presentation("c1.example.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vcn = MessageView::parse(&resp_cn.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(vcn.answers().count(), 3);

    // 5. DNAME synthesis + in-zone target chase.
    let resp_dn = client
        .query(
            &Name::from_presentation("sub.d1.example.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vdn = MessageView::parse(&resp_dn.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(vdn.answers().count(), 3);

    // 6. NXDOMAIN with RFC 2308 negative SOA TTL.
    let resp_nx = client
        .query(
            &Name::from_presentation("absent.example.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vnx = MessageView::parse(&resp_nx.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(vnx.header().flags.rcode(), ResponseCode::NXDOMAIN);
    assert_eq!(vnx.authorities().next().unwrap().ttl().as_seconds(), 120);

    // 7. EDNS version 1 -> BADVERS over UDP.
    let mut qbuf = vec![0u8; 512];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x7777,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    qb.push_question(&Question::new(
        Name::from_presentation("www.example.my.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    qb.set_edns(&OptRecord::default().with_version(1)).unwrap();
    let qlen = qb.finish().unwrap();

    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&qbuf[..qlen], addr).await.unwrap();
    let mut rbuf = [0u8; 512];
    let (rlen, _) = sock.recv_from(&mut rbuf).await.unwrap();
    let vbv = MessageView::parse(&rbuf[..rlen], ResourceLimits::DEFAULT).unwrap();
    let opt = vbv.edns().unwrap();
    assert_eq!(
        vbv.header().extended_rcode(opt.extended_rcode()),
        ResponseCode::BADVERS
    );

    // 8. UDP TC=1 truncation triggers automatic TCP fallback.
    let resp_big = client
        .query(
            &Name::from_presentation("big.example.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let vbig = MessageView::parse(&resp_big.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(vbig.answers().count(), 45);
    assert_eq!(client.stats().tcp_fallbacks, 1);

    handle.shutdown().await;
}

#[test]
fn view_isolation_and_refusal_matrix() {
    let internal = build_zone_engine(&[
        (
            "example.my.",
            "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\nhost IN A 10.0.0.5\n",
        ),
        (
            "secret.internal.",
            "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\ndb IN A 10.0.0.99\n",
        ),
    ]);
    let external = build_zone_engine(&[(
        "example.my.",
        "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\nhost IN A 198.51.100.5\n",
    )]);
    let router = ViewRouter::new(
        vec![DnsView::new(
            "loopback",
            vec!["127.0.0.0/8".parse().unwrap()],
            internal,
        )],
        Some(DnsView::new("default", Vec::new(), external)),
    );

    let mut qbuf = vec![0u8; 512];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x1234,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    qb.push_question(&Question::new(
        Name::from_presentation("db.secret.internal.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = qb.finish().unwrap();

    let mut out = [0u8; 512];
    let len_int = router
        .handle_query_for("127.0.0.1".parse().unwrap(), &qbuf[..qlen], &mut out, false)
        .unwrap()
        .unwrap();
    let v_int = MessageView::parse(&out[..len_int], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_int.header().flags.rcode(), ResponseCode::NOERROR);

    let len_ext = router
        .handle_query_for(
            "203.0.113.10".parse().unwrap(),
            &qbuf[..qlen],
            &mut out,
            false,
        )
        .unwrap()
        .unwrap();
    let v_ext = MessageView::parse(&out[..len_ext], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_ext.header().flags.rcode(), ResponseCode::REFUSED);
}

#[tokio::test]
async fn atomic_reload_under_concurrent_queries() {
    let make_router = |ip: &str| {
        let body = format!(
            "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\napp IN A {ip}\n"
        );
        ViewRouter::single(build_zone_engine(&[("example.my.", &body)]))
    };

    let handle = bind_shared_v4(make_router("192.0.2.1")).await;
    let addr = handle.local_udp_addrs()[0];

    let mut cfg = ClientConfig::new(addr);
    cfg.mode = QueryMode::TcpOnly;
    let client = Arc::new(Client::new(cfg));
    let qname = Arc::new(Name::from_presentation("app.example.my.").unwrap());

    let mut tasks = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&client);
        let q = Arc::clone(&qname);
        tasks.push(tokio::spawn(async move {
            for _ in 0..10 {
                let resp = c.query(&q, RecordType::A, RecordClass::IN).await.unwrap();
                let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
                let rdata = view.answers().next().unwrap().rdata();
                assert!(
                    rdata == RDataRef::A(Ipv4Addr::new(192, 0, 2, 1))
                        || rdata == RDataRef::A(Ipv4Addr::new(192, 0, 2, 2))
                );
            }
        }));
    }

    handle.reload_router(make_router("192.0.2.2"));
    for task in tasks {
        task.await.unwrap();
    }

    handle.shutdown().await;
}
