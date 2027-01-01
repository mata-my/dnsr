//! Regression tests for Wave S-4 authoritative security fixes (`AUTH-01`..`AUTH-04`, `AUTH-06`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AuthoritativeServer, AxfrLimits, AxfrServePolicy,
    DnsView, ServerConfig, TransferError, UpdateAcl, UpdateOwnerScope, ViewMatch, ViewRouter,
    ZoneAxfrAcl, apply_rfc2136_update, build_update_message, encode_axfr_messages,
    handle_tcp_axfr_query_with_context,
};
use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, OperationCode, Question, RData, RDataRef,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Serial, Ttl, WireWriter,
};
use dnsr_zone::{
    ZoneCatalog, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot, parse_zone,
};

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn compile_zone_text(origin_str: &str, text: &str, serial: u32) -> Arc<ZoneSnapshot> {
    let origin = Name::from_presentation(origin_str).unwrap();
    let doc = parse_zone(text, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    compile_snapshot(
        &doc,
        ZoneGeneration::new(0, Serial::new(serial), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .unwrap()
}

fn engine_with_zone(origin_str: &str, text: &str) -> AuthoritativeEngine {
    let catalog = ZoneCatalog::new();
    catalog
        .insert_or_publish(compile_zone_text(origin_str, text, 1))
        .unwrap();
    AuthoritativeEngine::new(catalog, AuthoritativeConfig::default())
}

fn zone_with_a(origin: &str, ip: &str) -> String {
    format!(
        "$ORIGIN {origin}\n\
         $TTL 300\n\
         @ IN SOA ns1.{origin} hm.{origin} 1 3600 900 1209600 300\n\
         @ IN NS ns1.{origin}\n\
         ns1 IN A 192.0.2.10\n\
         www IN A {ip}\n"
    )
}

fn build_axfr_query(id: u16, origin: &Name, rd: bool, tsig: Option<(&TsigKey, u64)>) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(rd),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        origin.clone(),
        RecordType::AXFR,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    buf.truncate(len);
    if let Some((key, now)) = tsig {
        let mut signed = vec![0u8; 1024];
        let (slen, _) = sign_message(&buf, key, now, 300, None, &mut signed).unwrap();
        signed.truncate(slen);
        signed
    } else {
        buf
    }
}

fn build_a_query(id: u16, qname: &Name, rd: bool, tsig: Option<(&TsigKey, u64)>) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(rd),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        qname.clone(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    buf.truncate(len);
    if let Some((key, now)) = tsig {
        let mut signed = vec![0u8; 1024];
        let (slen, _) = sign_message(&buf, key, now, 300, None, &mut signed).unwrap();
        signed.truncate(slen);
        signed
    } else {
        buf
    }
}

fn first_a_answer(wire: &[u8]) -> Option<Ipv4Addr> {
    let view = MessageView::parse(wire, ResourceLimits::DEFAULT).ok()?;
    view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(ip) => Some(ip),
        _ => None,
    })
}

fn axfr_first_www_a(resp: dnsr_authoritative::AxfrQueryResponse) -> Option<Ipv4Addr> {
    let www = Name::from_presentation("www.example.my.").unwrap();
    for frame in resp.into_frames() {
        let Ok(view) = MessageView::parse(&frame, ResourceLimits::DEFAULT) else {
            continue;
        };
        for rr in view.answers() {
            if rr.name() == www.as_name_ref()
                && let RDataRef::A(ip) = rr.rdata()
            {
                return Some(ip);
            }
        }
    }
    None
}

#[test]
fn auth_01_forged_high_section_counts_rejected_without_oom() {
    let snap = compile_zone_text("example.my.", &zone_with_a("example.my.", "192.0.2.1"), 1);

    // Base minimal valid UPDATE packet with 1 zone question and zero RRs.
    let zone = Name::from_presentation("example.my.").unwrap();
    let base = build_update_message(0x1234, &zone, &[], &[], None).unwrap();
    assert_eq!(
        MessageView::parse(&base, ResourceLimits::DEFAULT)
            .unwrap()
            .header()
            .flags
            .opcode(),
        OperationCode::UPDATE
    );

    for (ancount, nscount, arcount) in [
        (u16::MAX, 0u16, 0u16),
        (0, u16::MAX, 0),
        (500, 0, 0),
        (600, 600, 0),
    ] {
        let mut forged = base.clone();
        forged[6..8].copy_from_slice(&ancount.to_be_bytes());
        forged[8..10].copy_from_slice(&nscount.to_be_bytes());
        forged[10..12].copy_from_slice(&arcount.to_be_bytes());

        let outcome = apply_rfc2136_update(&snap, &forged, &[], &[], 1_700_000_000, 2);
        assert_eq!(
            outcome.rcode,
            ResponseCode::FORMERR,
            "counts=({ancount},{nscount},{arcount}) must fail with FORMERR before allocating"
        );
        assert!(outcome.updated_snapshot.is_none());
    }
}

#[tokio::test]
async fn auth_02_server_and_axfr_honor_extended_view_selectors() {
    let origin = Name::from_presentation("example.my.").unwrap();
    let www = Name::from_presentation("www.example.my.").unwrap();
    let key_a = TsigKey::new(
        Name::from_presentation("key-a.example.my.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"wave-s4-auth02-secret-a".to_vec(),
    )
    .unwrap();
    let key_wrong = TsigKey::new(
        Name::from_presentation("key-a.example.my.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"wave-s4-auth02-wrong-secret".to_vec(),
    )
    .unwrap();

    let ext_engine = engine_with_zone("example.my.", &zone_with_a("example.my.", "198.51.100.1"));
    let def_engine = engine_with_zone("example.my.", &zone_with_a("example.my.", "192.0.2.1"));

    let ext_match = ViewMatch {
        clients: vec!["127.0.0.1/32".parse().unwrap()],
        destinations: vec!["127.0.0.1/32".parse().unwrap()],
        tsig_keys: vec![key_a.name().clone()],
        match_recursive_only: true,
    };
    let router = ViewRouter::new(
        vec![DnsView::with_match("extended", ext_match, ext_engine)],
        Some(DnsView::new("default", Vec::new(), def_engine)),
    );

    // Direct AuthoritativeServer UDP/TCP test.
    let srv = AuthoritativeServer::bind(
        ServerConfig {
            udp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tsig_keys: vec![key_a.clone()],
            ..ServerConfig::default()
        },
        router.clone(),
    )
    .await
    .unwrap();
    let handle = srv.try_spawn().unwrap();
    let udp_addr = handle.local_udp_addrs()[0];
    let tcp_addr = handle.local_tcp_addrs()[0];
    let now = now_epoch_secs();

    // UDP signed + RD=1 hits extended view; unsigned or RD=0 hits default view.
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut recv = vec![0u8; 2048];
    for (qbytes, expected_ip) in [
        (
            build_a_query(1, &www, true, Some((&key_a, now))),
            Ipv4Addr::new(198, 51, 100, 1),
        ),
        (
            build_a_query(2, &www, false, Some((&key_a, now))),
            Ipv4Addr::new(192, 0, 2, 1),
        ),
        (
            build_a_query(3, &www, true, None),
            Ipv4Addr::new(192, 0, 2, 1),
        ),
        (
            build_a_query(4, &www, true, Some((&key_wrong, now))),
            Ipv4Addr::new(192, 0, 2, 1),
        ),
    ] {
        sock.send_to(&qbytes, udp_addr).await.unwrap();
        let (n, _) = sock.recv_from(&mut recv).await.unwrap();
        assert_eq!(first_a_answer(&recv[..n]), Some(expected_ip));
    }

    // TCP signed + RD=1 hits extended view.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let q = build_a_query(5, &www, true, Some((&key_a, now)));
        let len_prefix = u16::try_from(q.len()).unwrap().to_be_bytes();
        stream.write_all(&len_prefix).await.unwrap();
        stream.write_all(&q).await.unwrap();
        let mut pfx = [0u8; 2];
        stream.read_exact(&mut pfx).await.unwrap();
        let mut resp = vec![0u8; usize::from(u16::from_be_bytes(pfx))];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(first_a_answer(&resp), Some(Ipv4Addr::new(198, 51, 100, 1)));
    }
    handle.shutdown().await;

    // AXFR view lookup honors destination_ip, verified tsig_key, and RD.
    let policy = AxfrServePolicy::new(vec!["127.0.0.1/32".parse().unwrap()], None);
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    let dst_match: IpAddr = "127.0.0.1".parse().unwrap();
    let dst_other: IpAddr = "10.99.99.99".parse().unwrap();

    let axfr_match = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        Some(dst_match),
        std::slice::from_ref(&key_a),
        &build_axfr_query(10, &origin, true, Some((&key_a, now))),
    )
    .unwrap();
    assert_eq!(
        axfr_first_www_a(axfr_match),
        Some(Ipv4Addr::new(198, 51, 100, 1))
    );

    let axfr_wrong_dst = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        Some(dst_other),
        std::slice::from_ref(&key_a),
        &build_axfr_query(11, &origin, true, Some((&key_a, now))),
    )
    .unwrap();
    assert_eq!(
        axfr_first_www_a(axfr_wrong_dst),
        Some(Ipv4Addr::new(192, 0, 2, 1))
    );

    let axfr_rd0 = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        Some(dst_match),
        std::slice::from_ref(&key_a),
        &build_axfr_query(12, &origin, false, Some((&key_a, now))),
    )
    .unwrap();
    assert_eq!(
        axfr_first_www_a(axfr_rd0),
        Some(Ipv4Addr::new(192, 0, 2, 1))
    );

    let axfr_bad_sig = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        Some(dst_match),
        std::slice::from_ref(&key_a),
        &build_axfr_query(13, &origin, true, Some((&key_wrong, now))),
    )
    .unwrap();
    assert_eq!(
        axfr_first_www_a(axfr_bad_sig),
        Some(Ipv4Addr::new(192, 0, 2, 1))
    );
}

#[test]
fn auth_03_per_zone_axfr_acl_restricts_by_zone_and_key() {
    let zone_a = Name::from_presentation("alpha.example.").unwrap();
    let zone_b = Name::from_presentation("beta.example.").unwrap();
    let zone_c = Name::from_presentation("gamma.example.").unwrap();

    let catalog = ZoneCatalog::new();
    catalog
        .insert_or_publish(compile_zone_text(
            "alpha.example.",
            &zone_with_a("alpha.example.", "192.0.2.1"),
            1,
        ))
        .unwrap();
    catalog
        .insert_or_publish(compile_zone_text(
            "beta.example.",
            &zone_with_a("beta.example.", "192.0.2.2"),
            1,
        ))
        .unwrap();
    catalog
        .insert_or_publish(compile_zone_text(
            "gamma.example.",
            &zone_with_a("gamma.example.", "192.0.2.3"),
            1,
        ))
        .unwrap();
    let router = ViewRouter::single(AuthoritativeEngine::new(
        catalog,
        AuthoritativeConfig::default(),
    ));

    let key_a = TsigKey::new(
        Name::from_presentation("xfer-a.example.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"alpha-zone-secret-bytes".to_vec(),
    )
    .unwrap();
    let key_b = TsigKey::new(
        Name::from_presentation("xfer-b.example.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"beta-zone-secret-bytes!".to_vec(),
    )
    .unwrap();

    let mut per_zone_acls = BTreeMap::new();
    per_zone_acls.insert(
        (zone_a.clone(), RecordClass::IN),
        ZoneAxfrAcl::new(vec!["127.0.0.1/32".parse().unwrap()], Some(key_a.clone())),
    );
    per_zone_acls.insert(
        (zone_b.clone(), RecordClass::IN),
        ZoneAxfrAcl::new(vec!["10.0.0.0/8".parse().unwrap()], Some(key_b)),
    );

    let mut policy = AxfrServePolicy::new(vec!["127.0.0.1/32".parse().unwrap()], None);
    policy.per_zone_acls = per_zone_acls;
    policy.require_explicit_zone_acl = true;

    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    let now = now_epoch_secs();

    // Zone A permitted with key_a.
    let ok_a = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        None,
        &[],
        &build_axfr_query(1, &zone_a, false, Some((&key_a, now))),
    )
    .unwrap();
    assert_eq!(ok_a.rcode(), ResponseCode::NOERROR);

    // Zone A rejected without valid key_a.
    let bad_key_a = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        None,
        &[],
        &build_axfr_query(2, &zone_a, false, None),
    )
    .unwrap();
    assert_eq!(bad_key_a.rcode(), ResponseCode::NOTAUTH);

    // Zone B denied by per-zone CIDR ACL.
    let deny_b = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        None,
        &[],
        &build_axfr_query(3, &zone_b, false, Some((&key_a, now))),
    )
    .unwrap();
    assert_eq!(deny_b.rcode(), ResponseCode::REFUSED);

    // Zone C denied because require_explicit_zone_acl = true.
    let deny_c = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        None,
        &[],
        &build_axfr_query(4, &zone_c, false, None),
    )
    .unwrap();
    assert_eq!(deny_c.rcode(), ResponseCode::REFUSED);

    // Legacy fallback: require_explicit_zone_acl = false allows unlisted zone C via global ACL.
    policy.require_explicit_zone_acl = false;
    let allow_c = handle_tcp_axfr_query_with_context(
        &router,
        Some(&policy),
        peer,
        None,
        &[],
        &build_axfr_query(5, &zone_c, false, None),
    )
    .unwrap();
    assert_eq!(allow_c.rcode(), ResponseCode::NOERROR);
}

#[test]
fn auth_04_staged_update_parity_add_delete_and_preserve_apex() {
    let origin = Name::from_presentation("example.my.").unwrap();
    let ns1 = Name::from_presentation("ns1.example.my.").unwrap();
    let ns2 = Name::from_presentation("ns2.example.my.").unwrap();
    let mut zone_text = String::from(
        "$ORIGIN example.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.example.my. hm.example.my. 10 3600 900 1209600 300\n\
         @ IN NS ns1.example.my.\n\
         @ IN NS ns2.example.my.\n\
         www IN A 192.0.2.1\n\
         www IN A 192.0.2.2\n\
         dropme IN A 192.0.2.9\n\
         dropme IN TXT \"bye\"\n",
    );
    for i in 0..100 {
        zone_text.push_str(&format!("h{i} IN A 10.1.0.{}\n", i + 1));
    }
    let snap = compile_zone_text("example.my.", &zone_text, 10);

    let key = TsigKey::new(
        Name::from_presentation("upd.example.my.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"update-secret-key-bytes!".to_vec(),
    )
    .unwrap();
    let acls = vec![UpdateAcl {
        zone: origin.clone(),
        key_name: key.name().clone(),
        scope: UpdateOwnerScope::ZoneSub,
        allowed_types: Vec::new(),
    }];

    let www = Name::from_presentation("www.example.my.").unwrap();
    let dropme = Name::from_presentation("dropme.example.my.").unwrap();
    let added = Name::from_presentation("added.example.my.").unwrap();
    let now = 1_700_000_000u64;

    let updates = vec![
        // Add new A record.
        ResourceRecord::new(
            added.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(198, 51, 100, 42)),
        ),
        // Delete one RR from www A RRset (class NONE).
        ResourceRecord::new(
            www.clone(),
            RecordClass::NONE,
            Ttl::from_wire(0),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ),
        // Delete all RRsets at dropme (class ANY, type ANY).
        ResourceRecord::new(
            dropme.clone(),
            RecordClass::ANY,
            Ttl::from_wire(0),
            RData::Unknown(dnsr_proto::UnknownRData::new(RecordType::ANY, Box::new([]))),
        ),
        // Attempt to wipe apex RRsets (must preserve apex SOA and NS).
        ResourceRecord::new(
            origin.clone(),
            RecordClass::ANY,
            Ttl::from_wire(0),
            RData::Unknown(dnsr_proto::UnknownRData::new(RecordType::ANY, Box::new([]))),
        ),
        // Delete both apex NS records sequentially (last NS must be preserved).
        ResourceRecord::new(
            origin.clone(),
            RecordClass::NONE,
            Ttl::from_wire(0),
            RData::NS(ns1),
        ),
        ResourceRecord::new(
            origin.clone(),
            RecordClass::NONE,
            Ttl::from_wire(0),
            RData::NS(ns2),
        ),
    ];

    let msg = build_update_message(0x4242, &origin, &[], &updates, Some((&key, now))).unwrap();
    let out = apply_rfc2136_update(&snap, &msg, &acls, &[key], now, 2);
    assert_eq!(out.rcode, ResponseCode::NOERROR);
    let next = out.updated_snapshot.expect("snapshot must update");
    assert_eq!(next.generation().serial, Serial::new(11));

    // Verify added record present.
    assert!(
        next.lookup_exact_borrowed(added.as_name_ref(), RecordType::A)
            .is_some()
    );
    // Verify only 192.0.2.2 remains on www.
    let www_rrset = next
        .lookup_exact_borrowed(www.as_name_ref(), RecordType::A)
        .unwrap();
    assert_eq!(www_rrset.rdata(), &[RData::A(Ipv4Addr::new(192, 0, 2, 2))]);
    // Verify dropme removed.
    assert!(next.find_node(&dropme).is_none());
    // Verify apex SOA and 1 NS preserved.
    assert!(
        next.lookup_exact_borrowed(origin.as_name_ref(), RecordType::SOA)
            .is_some()
    );
    let apex_ns = next
        .lookup_exact_borrowed(origin.as_name_ref(), RecordType::NS)
        .unwrap();
    assert_eq!(apex_ns.rdata().len(), 1);
}

#[test]
fn auth_06_encode_axfr_enforces_max_records_early() {
    let mut zone_text = String::from(
        "$ORIGIN example.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300\n\
         @ IN NS ns1.example.my.\n",
    );
    for i in 0..10 {
        zone_text.push_str(&format!("h{i} IN A 192.0.2.{}\n", i + 1));
    }
    let snap = compile_zone_text("example.my.", &zone_text, 1);
    // Stream is [SOA, NS, 10x A, SOA] = 13 records.

    let ok_limits = AxfrLimits {
        max_records: 13,
        ..AxfrLimits::default()
    };
    assert!(encode_axfr_messages(&snap, 1, RecordClass::IN, &ok_limits, None).is_ok());

    for cap in [0usize, 1, 2, 12] {
        let tight = AxfrLimits {
            max_records: cap,
            ..AxfrLimits::default()
        };
        let err = encode_axfr_messages(&snap, 1, RecordClass::IN, &tight, None).unwrap_err();
        assert!(
            matches!(
                err,
                TransferError::LimitExceeded {
                    limit: "max_records"
                }
            ),
            "cap={cap} expected LimitExceeded(max_records), got {err:?}"
        );
    }
}
