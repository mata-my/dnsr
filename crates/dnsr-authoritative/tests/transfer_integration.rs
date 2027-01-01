//! End-to-end primary-to-secondary zone transfer integration suite (`AXFR`, `IXFR`, `NOTIFY`,
//! `TSIG`, bounded `ZoneJournal`, and deterministic `SecondaryState`).

#![cfg(feature = "server")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AuthoritativeServer, AxfrLimits, AxfrProgress,
    AxfrReceiver, AxfrServePolicy, IxfrOutcome, IxfrProgress, IxfrReceiver, IxfrResponseKind,
    SecondaryAction, SecondaryState, ServerConfig, TransferError, TsigTransferParams, ViewRouter,
    ZoneJournal, axfr_fetch, build_notify, build_notify_ack, encode_axfr_messages,
    encode_ixfr_messages, parse_notify,
};
use dnsr_dnssec::{TsigAlgorithm, TsigError, TsigKey};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, OperationCode, Question, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResponseCode, Serial, Soa, WireWriter,
};
use dnsr_zone::{
    AtomicZone, ZoneCatalog, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot,
    diff_snapshots, parse_zone,
};

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn origin() -> dnsr_proto::Name {
    dnsr_proto::Name::from_presentation("example.my.").unwrap()
}

fn make_key(secret: &[u8]) -> TsigKey {
    TsigKey::new(
        dnsr_proto::Name::from_presentation("sync.example.my.").unwrap(),
        TsigAlgorithm::HmacSha256,
        secret.to_vec(),
    )
    .unwrap()
}

fn build_snapshot(generation_id: u64, serial: u32, body: &str) -> Arc<ZoneSnapshot> {
    let orig = origin();
    let src = format!(
        "$ORIGIN example.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.example.my. hostmaster.example.my. {serial} 3600 600 7200 300\n\
         @ IN NS ns1.example.my.\n\
         ns1 IN A 192.0.2.1\n\
         {body}"
    );
    let doc = parse_zone(&src, &orig, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    compile_snapshot(
        &doc,
        ZoneGeneration::new(generation_id, Serial::new(serial), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .unwrap()
}

fn primary_router(snapshot: Arc<ZoneSnapshot>) -> ViewRouter {
    let catalog = ZoneCatalog::new();
    catalog.insert_or_publish(snapshot).unwrap();
    ViewRouter::single(AuthoritativeEngine::new(
        catalog,
        AuthoritativeConfig::default(),
    ))
}

fn query_a_record(
    engine: &AuthoritativeEngine,
    owner: &str,
) -> (bool, bool, ResponseCode, Ipv4Addr) {
    let mut qbuf = [0u8; 256];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x5151,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    qb.push_question(&Question::new(
        dnsr_proto::Name::from_presentation(owner).unwrap(),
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
    let flags = view.header().flags;
    let RDataRef::A(addr) = view.answers().next().unwrap().rdata() else {
        panic!("expected A record in answer section");
    };
    (
        flags.is_authoritative(),
        flags.recursion_available(),
        flags.rcode(),
        addr,
    )
}

#[tokio::test]
async fn initial_tsig_axfr_sync_activates_secondary_snapshot() {
    let orig = origin();
    let mut body = String::from("app IN A 192.0.2.50\n");
    for i in 0..32u8 {
        body.push_str(&format!("host{i} IN A 10.20.0.{}\n", i + 1));
    }
    let primary_snap = build_snapshot(1, 2026123101, &body);
    let key = make_key(b"primary-secondary-axfr-secret");

    let mut policy = AxfrServePolicy::new(vec!["127.0.0.0/8".parse().unwrap()], Some(key.clone()));
    policy.limits.max_message_bytes = 512;

    let cfg = ServerConfig {
        tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        axfr_policy: Some(policy),
        ..ServerConfig::default()
    };
    let srv = AuthoritativeServer::bind(cfg, primary_router(primary_snap))
        .await
        .unwrap();
    let handle = srv.try_spawn().unwrap();
    let tcp_addr = handle.local_tcp_addrs()[0];

    // Secondary starts on an older seed generation (id = 1, serial = 1).
    let secondary_zone = AtomicZone::new(build_snapshot(1, 1, "app IN A 192.0.2.1\n"));
    let fetched = axfr_fetch(
        tcp_addr,
        &orig,
        RecordClass::IN,
        Duration::from_secs(3),
        AxfrLimits {
            max_message_bytes: 512,
            ..AxfrLimits::default()
        },
        2,
        current_epoch_secs(),
        Some((&key, 300)),
    )
    .await
    .unwrap();

    let new_gen = secondary_zone.publish_snapshot(fetched).unwrap();
    assert_eq!(new_gen.id, 2);
    assert_eq!(new_gen.serial, Serial::new(2026123101));

    let sec_catalog = ZoneCatalog::new();
    sec_catalog
        .insert_or_publish(secondary_zone.load())
        .unwrap();
    let sec_engine = AuthoritativeEngine::new(sec_catalog, AuthoritativeConfig::default());

    let (aa, ra, rcode, addr) = query_a_record(&sec_engine, "app.example.my.");
    assert!(aa);
    assert!(!ra);
    assert_eq!(rcode, ResponseCode::NOERROR);
    assert_eq!(addr, Ipv4Addr::new(192, 0, 2, 50));

    handle.shutdown().await;
}

#[tokio::test]
async fn unauthorized_and_wrong_tsig_axfr_preserve_secondary_state() {
    let orig = origin();
    let primary_snap = build_snapshot(1, 2026123102, "app IN A 192.0.2.99\n");
    let good_key = make_key(b"correct-shared-secret-key");
    let wrong_key = make_key(b"wrong-shared-secret-key!!");

    let policy = AxfrServePolicy::new(vec!["127.0.0.0/8".parse().unwrap()], Some(good_key));
    let cfg = ServerConfig {
        tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        axfr_policy: Some(policy),
        ..ServerConfig::default()
    };
    let srv = AuthoritativeServer::bind(cfg, primary_router(primary_snap))
        .await
        .unwrap();
    let handle = srv.try_spawn().unwrap();
    let tcp_addr = handle.local_tcp_addrs()[0];

    let seed = build_snapshot(1, 10, "app IN A 192.0.2.10\n");
    let secondary_zone = AtomicZone::new(Arc::clone(&seed));

    // Wrong TSIG key fails closed without modifying the secondary zone.
    let err_wrong_key = axfr_fetch(
        tcp_addr,
        &orig,
        RecordClass::IN,
        Duration::from_secs(3),
        AxfrLimits::default(),
        2,
        current_epoch_secs(),
        Some((&wrong_key, 300)),
    )
    .await;
    assert!(matches!(
        err_wrong_key,
        Err(TransferError::Tsig(_) | TransferError::UnexpectedRcode(ResponseCode::NOTAUTH))
    ));

    // Unsigned AXFR against a TSIG-required policy also fails without modifying the secondary zone.
    let err_unsigned = axfr_fetch(
        tcp_addr,
        &orig,
        RecordClass::IN,
        Duration::from_secs(3),
        AxfrLimits::default(),
        2,
        current_epoch_secs(),
        None,
    )
    .await;
    assert!(matches!(
        err_unsigned,
        Err(TransferError::UnexpectedRcode(ResponseCode::NOTAUTH))
    ));

    assert_eq!(secondary_zone.generation().id, 1);
    assert_eq!(secondary_zone.generation().serial, Serial::new(10));

    let sec_catalog = ZoneCatalog::new();
    sec_catalog
        .insert_or_publish(secondary_zone.load())
        .unwrap();
    let sec_engine = AuthoritativeEngine::new(sec_catalog, AuthoritativeConfig::default());
    let (aa, ra, rcode, addr) = query_a_record(&sec_engine, "app.example.my.");
    assert!(aa);
    assert!(!ra);
    assert_eq!(rcode, ResponseCode::NOERROR);
    assert_eq!(addr, Ipv4Addr::new(192, 0, 2, 10));

    handle.shutdown().await;
}

#[test]
fn incremental_tsig_chained_ixfr_updates_secondary_snapshot() {
    let orig = origin();
    let s1 = build_snapshot(1, 1, "a IN A 192.0.2.1\nb IN A 192.0.2.2\n");
    let s2 = build_snapshot(
        2,
        2,
        "a IN A 192.0.2.20\nc IN A 192.0.2.30\nd IN A 192.0.2.40\n",
    );

    let mut journal = ZoneJournal::new(orig, RecordClass::IN, 4);
    journal
        .record_diff(diff_snapshots(&s1, &s2).unwrap())
        .unwrap();

    let key = make_key(b"ixfr-chaining-secret-key");
    let req_mac = vec![0x7Au8; 32];
    let now = 1_700_000_000u64;
    let tight = AxfrLimits {
        max_message_bytes: 512,
        ..AxfrLimits::default()
    };

    let (kind, msgs) = encode_ixfr_messages(
        &s2,
        &journal,
        Serial::new(1),
        0x3001,
        RecordClass::IN,
        &tight,
        Some(TsigTransferParams {
            key: &key,
            request_mac: Some(&req_mac),
            now_epoch_secs: now,
            fudge: 300,
        }),
    )
    .unwrap();
    assert_eq!(kind, IxfrResponseKind::Incremental);

    let secondary_zone = AtomicZone::new(Arc::clone(&s1));
    let mut rx = IxfrReceiver::new(s1, tight, Some((key, Some(req_mac), now)));
    let mut completed = None;
    for msg in &msgs {
        if let IxfrProgress::Complete(outcome) = rx.push_message(msg).unwrap() {
            completed = Some(outcome);
        }
    }
    assert!(rx.finish_check().is_ok());

    let Some(IxfrOutcome::Updated(doc)) = completed else {
        panic!("expected Updated outcome from IXFR");
    };
    let next_gen = secondary_zone
        .publish_document(&doc, now, ZoneLimits::DEFAULT)
        .unwrap();
    assert_eq!(next_gen.id, 2);
    assert_eq!(next_gen.serial, Serial::new(2));

    let sec_snap = secondary_zone.load();
    assert!(diff_snapshots(&s2, &sec_snap).unwrap().is_empty());

    let sec_catalog = ZoneCatalog::new();
    sec_catalog.insert_or_publish(sec_snap).unwrap();
    let sec_engine = AuthoritativeEngine::new(sec_catalog, AuthoritativeConfig::default());
    let (aa, ra, rcode, addr) = query_a_record(&sec_engine, "a.example.my.");
    assert!(aa);
    assert!(!ra);
    assert_eq!(rcode, ResponseCode::NOERROR);
    assert_eq!(addr, Ipv4Addr::new(192, 0, 2, 20));
}

#[test]
fn tampered_tsig_axfr_and_ixfr_messages_preserve_live_secondary() {
    let orig = origin();
    let mut body = String::from("app IN A 192.0.2.2\n");
    for i in 0..32u8 {
        body.push_str(&format!("n{i} IN A 10.30.0.{}\n", i + 1));
    }
    let s1 = build_snapshot(1, 1, "app IN A 192.0.2.1\n");
    let s2 = build_snapshot(2, 2, &body);
    let live_secondary = AtomicZone::new(Arc::clone(&s1));

    let key = make_key(b"tamper-detection-secret");
    let req_mac = vec![0xC3u8; 32];
    let now = 1_700_000_000u64;
    let tight = AxfrLimits {
        max_message_bytes: 512,
        ..AxfrLimits::default()
    };

    // 1. Tampered TSIG-chained AXFR message.
    let mut axfr_msgs = encode_axfr_messages(
        &s2,
        0x4001,
        RecordClass::IN,
        &tight,
        Some(TsigTransferParams {
            key: &key,
            request_mac: Some(&req_mac),
            now_epoch_secs: now,
            fudge: 300,
        }),
    )
    .unwrap();
    assert!(axfr_msgs.len() >= 2);
    axfr_msgs[1][18] ^= 0xFF;

    let mut axfr_rx = AxfrReceiver::new(
        orig.clone(),
        RecordClass::IN,
        tight,
        Some((key.clone(), Some(req_mac.clone()), now)),
    );
    assert!(matches!(
        axfr_rx.push_message(&axfr_msgs[0]),
        Ok(AxfrProgress::InProgress)
    ));
    let axfr_err = axfr_rx.push_message(&axfr_msgs[1]).unwrap_err();
    assert!(matches!(axfr_err, TransferError::Tsig(TsigError::BadSig)));

    // 2. Tampered TSIG-chained IXFR message.
    let mut journal = ZoneJournal::new(orig, RecordClass::IN, 4);
    journal
        .record_diff(diff_snapshots(&s1, &s2).unwrap())
        .unwrap();
    let (kind, mut ixfr_msgs) = encode_ixfr_messages(
        &s2,
        &journal,
        Serial::new(1),
        0x4002,
        RecordClass::IN,
        &tight,
        Some(TsigTransferParams {
            key: &key,
            request_mac: Some(&req_mac),
            now_epoch_secs: now,
            fudge: 300,
        }),
    )
    .unwrap();
    assert_eq!(kind, IxfrResponseKind::Incremental);
    assert!(ixfr_msgs.len() >= 2);
    ixfr_msgs[1][18] ^= 0xFF;

    let mut ixfr_rx = IxfrReceiver::new(s1, tight, Some((key, Some(req_mac), now)));
    assert!(matches!(
        ixfr_rx.push_message(&ixfr_msgs[0]),
        Ok(IxfrProgress::InProgress)
    ));
    let ixfr_err = ixfr_rx.push_message(&ixfr_msgs[1]).unwrap_err();
    assert!(matches!(ixfr_err, TransferError::Tsig(TsigError::BadSig)));

    // Live secondary remains untouched on generation 1, serial 1.
    assert_eq!(live_secondary.generation().id, 1);
    assert_eq!(live_secondary.generation().serial, Serial::new(1));
}

#[test]
fn notify_wire_round_trip_and_secondary_state_expiry() {
    let orig = origin();
    let mut qbuf = [0u8; 256];
    let qlen = build_notify(0xCAFE, &orig, RecordClass::IN, &mut qbuf).unwrap();

    let (id, parsed_origin, class) = parse_notify(&qbuf[..qlen], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(id, 0xCAFE);
    assert_eq!(parsed_origin, orig);
    assert_eq!(class, RecordClass::IN);

    let view = MessageView::parse(&qbuf[..qlen], ResourceLimits::DEFAULT).unwrap();
    let mut abuf = [0u8; 256];
    let alen = build_notify_ack(&view, &mut abuf).unwrap();
    let ack = MessageView::parse(&abuf[..alen], ResourceLimits::DEFAULT).unwrap();
    assert!(ack.header().flags.is_response());
    assert!(ack.header().flags.is_authoritative());
    assert!(!ack.header().flags.recursion_available());
    assert_eq!(ack.header().flags.opcode(), OperationCode::NOTIFY);
    assert_eq!(ack.header().flags.rcode(), ResponseCode::NOERROR);

    let soa = Soa {
        mname: dnsr_proto::Name::from_presentation("ns1.example.my.").unwrap(),
        rname: dnsr_proto::Name::from_presentation("hostmaster.example.my.").unwrap(),
        serial: Serial::new(50),
        refresh: 3_600,
        retry: 600,
        expire: 7_200,
        minimum: 300,
    };

    let mut state = SecondaryState::from_soa(&soa, 10_000);
    assert_eq!(state.next_action(10_500), SecondaryAction::Idle);

    // NOTIFY schedules immediate SOA check.
    state.on_notify();
    assert_eq!(state.next_action(10_500), SecondaryAction::CheckSoa);

    // Repeated failures follow retry cadence (600s) until expire (10_000 + 7_200 = 17_200).
    state.record_failure(10_500);
    assert_eq!(state.next_action(11_099), SecondaryAction::Idle);
    assert_eq!(state.next_action(11_100), SecondaryAction::CheckSoa);

    state.record_failure(11_100);
    assert_eq!(state.next_action(11_699), SecondaryAction::Idle);
    assert_eq!(state.next_action(11_700), SecondaryAction::CheckSoa);

    assert_eq!(state.next_action(17_199), SecondaryAction::CheckSoa);
    assert_eq!(state.next_action(17_200), SecondaryAction::Expired);
}

#[test]
fn journal_eviction_triggers_axfr_fallback() {
    let orig = origin();
    let s1 = build_snapshot(1, 1, "app IN A 192.0.2.1\n");
    let s2 = build_snapshot(2, 2, "app IN A 192.0.2.2\n");
    let s3 = build_snapshot(3, 3, "app IN A 192.0.2.3\n");
    let s4 = build_snapshot(4, 4, "app IN A 192.0.2.4\n");

    let mut journal = ZoneJournal::new(orig, RecordClass::IN, 2);
    journal
        .record_diff(diff_snapshots(&s1, &s2).unwrap())
        .unwrap();
    journal
        .record_diff(diff_snapshots(&s2, &s3).unwrap())
        .unwrap();
    // Third diff evicts serial 1 -> 2.
    journal
        .record_diff(diff_snapshots(&s3, &s4).unwrap())
        .unwrap();
    assert_eq!(journal.len(), 2);

    let (kind, msgs) = encode_ixfr_messages(
        &s4,
        &journal,
        Serial::new(1),
        0x6001,
        RecordClass::IN,
        &AxfrLimits::default(),
        None,
    )
    .unwrap();
    assert_eq!(kind, IxfrResponseKind::AxfrFallback);

    let mut rx = IxfrReceiver::new(s1, AxfrLimits::default(), None);
    let mut completed = None;
    for msg in &msgs {
        if let IxfrProgress::Complete(outcome) = rx.push_message(msg).unwrap() {
            completed = Some(outcome);
        }
    }
    assert!(rx.finish_check().is_ok());

    let Some(IxfrOutcome::Updated(doc)) = completed else {
        panic!("expected Updated from AXFR fallback");
    };
    let rebuilt = compile_snapshot(
        &doc,
        ZoneGeneration::new(4, Serial::new(4), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .unwrap();
    assert!(diff_snapshots(&s4, &rebuilt).unwrap().is_empty());
}
