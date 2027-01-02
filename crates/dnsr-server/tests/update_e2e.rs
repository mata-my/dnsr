//! End-to-end loopback tests for RFC 2136 Dynamic DNS Updates with granular TSIG ACLs
//! (DHCP `zonesub ANY`, ACME DNS-01 `exact TXT`, prerequisite checks, LKG secret redaction).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::build_update_message;
use dnsr_dnssec::{TsigAlgorithm, TsigKey};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, Txt, UnknownRData, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str, read_lkg_bundle};
use tokio::net::UdpSocket;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!(
            "dnsr-upd-e2e-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn exchange_udp(server: std::net::SocketAddr, wire: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(wire, server).await.unwrap();
    let mut rbuf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    rbuf[..n].to_vec()
}

async fn query_a(server: std::net::SocketAddr, qname: &str) -> Option<Ipv4Addr> {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x2020,
        HeaderFlags::query(false),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation(qname).unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    let raw = exchange_udp(server, &buf[..len]).await;
    let view = MessageView::parse(&raw, ResourceLimits::DEFAULT).ok()?;
    if view.header().flags.rcode() != ResponseCode::NOERROR {
        return None;
    }
    for rr in view.answers() {
        if let RDataRef::A(ip) = rr.rdata() {
            return Some(ip);
        }
    }
    None
}

async fn query_soa_serial(server: std::net::SocketAddr, zone: &str) -> u32 {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x2021,
        HeaderFlags::query(false),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation(zone).unwrap(),
        RecordType::SOA,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    let raw = exchange_udp(server, &buf[..len]).await;
    let view = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    for rr in view.answers() {
        if let RDataRef::SOA(soa) = rr.rdata() {
            return soa.serial().to_u32();
        }
    }
    0
}

fn empty_rr(owner: &str, rclass: RecordClass, rtype: RecordType) -> ResourceRecord {
    ResourceRecord::new(
        Name::from_presentation(owner).unwrap(),
        rclass,
        Ttl::from_wire(0),
        RData::Unknown(UnknownRData::new(rtype, Box::from(&[][..]))),
    )
}

#[tokio::test]
async fn rfc2136_dhcp_acme_tsig_acls_prerequisites_and_lkg_persistence() {
    let dir = TempDirGuard::new("main");
    let zone_path = dir.0.join("dyn.example.zone");
    let lkg_path = dir.0.join("lkg.toml");
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 10 60 15 3600 60\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n",
    )
    .unwrap();

    // "dhcp-secret-1234" -> base64, "acme-secret-5678" -> base64.
    let dhcp_b64 = dnsr_zone::encode_base64(b"dhcp-secret-1234");
    let acme_b64 = dnsr_zone::encode_base64(b"acme-secret-5678");
    let toml = format!(
        r#"
schema_version = 1
lkg_state_path = "lkg.toml"

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "dyn.example."
file = "dyn.example.zone"

[[update_acls]]
zone = "dyn.example."
key_name = "dhcp.dyn.example."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "{dhcp_b64}"
scope = "zonesub"

[[update_acls]]
zone = "dyn.example."
key_name = "acme.dyn.example."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "{acme_b64}"
scope = "exact"
owner = "_acme-challenge.web.dyn.example."
allowed_types = ["TXT"]
"#
    );
    let cfg = parse_config_str(&toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let udp = runtime.local_udp_addrs()[0];
    let zone = Name::from_presentation("dyn.example.").unwrap();
    let now = now_secs();

    let dhcp_key = TsigKey::new(
        Name::from_presentation("dhcp.dyn.example.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"dhcp-secret-1234".to_vec(),
    )
    .unwrap();
    let acme_key = TsigKey::new(
        Name::from_presentation("acme.dyn.example.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"acme-secret-5678".to_vec(),
    )
    .unwrap();
    let bad_key = TsigKey::new(
        Name::from_presentation("dhcp.dyn.example.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"wrong-secret-000".to_vec(),
    )
    .unwrap();

    // 1. KEA DHCP adds host1.dyn.example. A 192.0.2.44 -> NOERROR, serial bumps 10 -> 11.
    let add_host1 = ResourceRecord::new(
        Name::from_presentation("host1.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 44)),
    );
    let msg =
        build_update_message(0x0101, &zone, &[], &[add_host1], Some((&dhcp_key, now))).unwrap();
    let reply = exchange_udp(udp, &msg).await;
    let view = MessageView::parse(&reply, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(
        query_a(udp, "host1.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 44))
    );
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 11);

    // LKG bundle was updated with host1 AND stripped all TSIG secrets!
    let bundle = read_lkg_bundle(&lkg_path).unwrap();
    assert!(!bundle.config_toml.contains(&dhcp_b64));
    assert!(!bundle.config_toml.contains(&acme_b64));
    assert!(
        bundle
            .inlined_zones
            .values()
            .any(|z| z.contains("192.0.2.44"))
    );

    // 2. Prerequisite failure (YXDOMAIN for existing host1.dyn.example.) leaves snapshot untouched.
    let yxdom_prereq = empty_rr("host1.dyn.example.", RecordClass::NONE, RecordType::ANY);
    let add_host2 = ResourceRecord::new(
        Name::from_presentation("host2.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 45)),
    );
    let bad_prereq_msg = build_update_message(
        0x0102,
        &zone,
        &[yxdom_prereq],
        &[add_host2],
        Some((&dhcp_key, now)),
    )
    .unwrap();
    let reply = exchange_udp(udp, &bad_prereq_msg).await;
    let view = MessageView::parse(&reply, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::YXDOMAIN);
    assert_eq!(query_a(udp, "host2.dyn.example.").await, None);
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 11);

    // 3. ACME DNS-01 exact TXT accepted; A and wrong owner REFUSED; unsigned/bad-TSIG NOTAUTH.
    let acme_txt = ResourceRecord::new(
        Name::from_presentation("_acme-challenge.web.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::TXT(Txt::from_wire(&[5, b't', b'o', b'k', b'e', b'n']).unwrap()),
    );
    let acme_ok =
        build_update_message(0x0103, &zone, &[], &[acme_txt], Some((&acme_key, now))).unwrap();
    let resp = exchange_udp(udp, &acme_ok).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 12);

    let acme_wrong_type = ResourceRecord::new(
        Name::from_presentation("_acme-challenge.web.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::A(Ipv4Addr::new(192, 0, 2, 99)),
    );
    let msg_wt = build_update_message(
        0x0104,
        &zone,
        &[],
        &[acme_wrong_type],
        Some((&acme_key, now)),
    )
    .unwrap();
    let resp = exchange_udp(udp, &msg_wt).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::REFUSED);

    let acme_wrong_owner = ResourceRecord::new(
        Name::from_presentation("other.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::TXT(Txt::from_wire(&[1, b'x']).unwrap()),
    );
    let msg_wo = build_update_message(
        0x0105,
        &zone,
        &[],
        &[acme_wrong_owner],
        Some((&acme_key, now)),
    )
    .unwrap();
    let resp = exchange_udp(udp, &msg_wo).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::REFUSED);

    let msg_unsigned = build_update_message(
        0x0106,
        &zone,
        &[],
        &[empty_rr(
            "host1.dyn.example.",
            RecordClass::ANY,
            RecordType::A,
        )],
        None,
    )
    .unwrap();
    let resp = exchange_udp(udp, &msg_unsigned).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOTAUTH);

    let msg_bad_tsig = build_update_message(
        0x0107,
        &zone,
        &[],
        &[empty_rr(
            "host1.dyn.example.",
            RecordClass::ANY,
            RecordType::A,
        )],
        Some((&bad_key, now)),
    )
    .unwrap();
    let resp = exchange_udp(udp, &msg_bad_tsig).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOTAUTH);

    // 4. KEA DHCP deletes host1.dyn.example. A -> NOERROR, serial bumps 12 -> 13.
    let del_host1 = empty_rr("host1.dyn.example.", RecordClass::ANY, RecordType::A);
    let del_msg =
        build_update_message(0x0108, &zone, &[], &[del_host1], Some((&dhcp_key, now))).unwrap();
    let resp = exchange_udp(udp, &del_msg).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(query_a(udp, "host1.dyn.example.").await, None);
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 13);

    runtime.shutdown().await;
}

#[tokio::test]
async fn multiview_update_acl_blocks_cross_view_mutation() {
    let dir = TempDirGuard::new("multiview");
    std::fs::write(
        dir.0.join("int.zone"),
        "$TTL 300\n\
         @ IN SOA ns1.shared.example. hm.shared.example. 1 60 15 3600 60\n\
         @ IN NS ns1.shared.example.\n\
         ns1 IN A 127.0.0.1\n\
         app IN A 10.0.0.1\n",
    )
    .unwrap();
    std::fs::write(
        dir.0.join("ext.zone"),
        "$TTL 300\n\
         @ IN SOA ns1.shared.example. hm.shared.example. 1 60 15 3600 60\n\
         @ IN NS ns1.shared.example.\n\
         ns1 IN A 192.0.2.1\n\
         app IN A 192.0.2.1\n",
    )
    .unwrap();

    let int_b64 = dnsr_zone::encode_base64(b"internal-key-123");
    let ext_b64 = dnsr_zone::encode_base64(b"external-key-456");
    let toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "internal"
match_clients = ["127.0.0.1/32"]

[[views.zones]]
origin = "shared.example."
file = "int.zone"

[[views]]
name = "external"
default = true

[[views.zones]]
origin = "shared.example."
file = "ext.zone"

[[update_acls]]
zone = "shared.example."
view = "internal"
key_name = "int.shared.example."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "{int_b64}"
scope = "zonesub"

[[update_acls]]
zone = "shared.example."
view = "external"
key_name = "ext.shared.example."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "{ext_b64}"
scope = "zonesub"
"#
    );
    let cfg = parse_config_str(&toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let udp = runtime.local_udp_addrs()[0];
    let zone = Name::from_presentation("shared.example.").unwrap();
    let now = now_secs();

    let ext_key = TsigKey::new(
        Name::from_presentation("ext.shared.example.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"external-key-456".to_vec(),
    )
    .unwrap();
    let int_key = TsigKey::new(
        Name::from_presentation("int.shared.example.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"internal-key-123".to_vec(),
    )
    .unwrap();

    // Client connects from 127.0.0.1 -> matches `internal` view.
    // External view's TSIG key MUST be rejected with NOTAUTH and leave internal untouched.
    let rogue_rr = ResourceRecord::new(
        Name::from_presentation("evil.shared.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(198, 51, 100, 99)),
    );
    let rogue_msg = build_update_message(
        0x0201,
        &zone,
        &[],
        std::slice::from_ref(&rogue_rr),
        Some((&ext_key, now)),
    )
    .unwrap();
    let resp = exchange_udp(udp, &rogue_msg).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOTAUTH);
    assert_eq!(query_a(udp, "evil.shared.example.").await, None);

    // Internal view's own TSIG key succeeds and updates `internal`.
    let ok_msg =
        build_update_message(0x0202, &zone, &[], &[rogue_rr], Some((&int_key, now))).unwrap();
    let resp = exchange_udp(udp, &ok_msg).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(
        query_a(udp, "evil.shared.example.").await,
        Some(Ipv4Addr::new(198, 51, 100, 99))
    );

    runtime.shutdown().await;
}

#[tokio::test]
async fn dynamic_update_survives_policy_and_config_reload() {
    let dir = TempDirGuard::new("survive-reload");
    let zone_path = dir.0.join("dyn.example.zone");
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 10 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n",
    )
    .unwrap();
    let rpz_path = dir.0.join("policy.rpz");
    std::fs::write(&rpz_path, "$TTL 60\n").unwrap();

    let toml = r#"
schema_version = 1
dynamic_state_dir = "dynamic-zones"

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "dyn.example."
file = "dyn.example.zone"

[[profiles]]
name = "corp"
networks = ["127.0.0.1/32"]
rpz_file = "policy.rpz"

[[update_acls]]
zone = "dyn.example."
key_name = "dyn-key."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "ZHluLXNlY3JldC1rZXktMTIzNDU2Nzg="
scope = "zonesub"
"#;
    let runtime = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];
    let zone = Name::from_presentation("dyn.example.").unwrap();
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"dyn-secret-key-12345678".to_vec(),
    )
    .unwrap();

    // 1. Apply RFC 2136 UPDATE adding lease.dyn.example. (serial 10 -> 11).
    let rr = ResourceRecord::new(
        Name::from_presentation("lease.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 44)),
    );
    let msg = build_update_message(0x0301, &zone, &[], &[rr], Some((&key, now_secs()))).unwrap();
    let resp = exchange_udp(udp, &msg).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 11);
    assert_eq!(
        query_a(udp, "lease.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 44))
    );

    // 2. Reload an unrelated RPZ policy change while the static seed file stays at serial 10.
    std::fs::write(&rpz_path, "$TTL 60\nblocked.example IN CNAME .\n").unwrap();
    runtime
        .reload_from_config(&parse_config_str(toml, &dir.0).unwrap())
        .unwrap();

    // Dynamic record AND bumped serial MUST survive the unrelated policy reload.
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 11);
    assert_eq!(
        query_a(udp, "lease.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 44))
    );

    // New RPZ rule MUST also be live.
    let mut qbuf = [0u8; 256];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x0302,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    qb.push_question(&Question::new(
        Name::from_presentation("blocked.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = qb.finish().unwrap();
    let blocked_raw = exchange_udp(udp, &qbuf[..qlen]).await;
    let blocked_view = MessageView::parse(&blocked_raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(blocked_view.header().flags.rcode(), ResponseCode::NXDOMAIN);

    runtime.shutdown().await;
}

#[tokio::test]
async fn dynamic_update_survives_ordinary_restart_with_stale_seed() {
    let dir = TempDirGuard::new("survive-restart");
    let zone_path = dir.0.join("dyn.example.zone");
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 10 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n",
    )
    .unwrap();

    let toml = r#"
schema_version = 1
dynamic_state_dir = "dynamic-zones"

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "dyn.example."
file = "dyn.example.zone"

[[update_acls]]
zone = "dyn.example."
key_name = "dyn-key."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "ZHluLXNlY3JldC1rZXktMTIzNDU2Nzg="
scope = "zonesub"
"#;
    let zone = Name::from_presentation("dyn.example.").unwrap();
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"dyn-secret-key-12345678".to_vec(),
    )
    .unwrap();

    let rt1 = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp1 = rt1.local_udp_addrs()[0];
    let rr = ResourceRecord::new(
        Name::from_presentation("persisted.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(198, 51, 100, 77)),
    );
    let msg = build_update_message(0x0401, &zone, &[], &[rr], Some((&key, now_secs()))).unwrap();
    let resp = exchange_udp(udp1, &msg).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(query_soa_serial(udp1, "dyn.example.").await, 11);
    rt1.shutdown().await;

    // Ordinary restart from the untouched valid static seed file (still serial 10).
    let rt2 = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp2 = rt2.local_udp_addrs()[0];
    assert_eq!(query_soa_serial(udp2, "dyn.example.").await, 11);
    assert_eq!(
        query_a(udp2, "persisted.dyn.example.").await,
        Some(Ipv4Addr::new(198, 51, 100, 77))
    );
    rt2.shutdown().await;
}

#[tokio::test]
async fn newer_static_seed_serial_supersedes_dynamic_snapshot() {
    let dir = TempDirGuard::new("seed-supersedes");
    let zone_path = dir.0.join("dyn.example.zone");
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 10 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n",
    )
    .unwrap();

    let toml = r#"
schema_version = 1
dynamic_state_dir = "dynamic-zones"

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "dyn.example."
file = "dyn.example.zone"

[[update_acls]]
zone = "dyn.example."
key_name = "dyn-key."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "ZHluLXNlY3JldC1rZXktMTIzNDU2Nzg="
scope = "zonesub"
"#;
    let runtime = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];
    let zone = Name::from_presentation("dyn.example.").unwrap();
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"dyn-secret-key-12345678".to_vec(),
    )
    .unwrap();

    let rr = ResourceRecord::new(
        Name::from_presentation("old-dyn.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 50)),
    );
    let msg = build_update_message(0x0501, &zone, &[], &[rr], Some((&key, now_secs()))).unwrap();
    let resp = exchange_udp(udp, &msg).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 11);

    // Advance static seed file to strictly higher serial 50 -> supersedes dynamic state.
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 50 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n\
         seed-v50 IN A 203.0.113.50\n",
    )
    .unwrap();
    runtime
        .reload_from_config(&parse_config_str(toml, &dir.0).unwrap())
        .unwrap();
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 50);
    assert_eq!(query_a(udp, "old-dyn.dyn.example.").await, None);
    assert_eq!(
        query_a(udp, "seed-v50.dyn.example.").await,
        Some(Ipv4Addr::new(203, 0, 113, 50))
    );

    runtime.shutdown().await;
}

#[tokio::test]
async fn rejected_reload_with_newer_seed_preserves_persisted_dynamic_file() {
    let dir = TempDirGuard::new("reject-newer-seed");
    let zone_path = dir.0.join("dyn.example.zone");
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 10 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n",
    )
    .unwrap();
    let rng = cyphr_core::OsCsprng;
    let ca = cyphr_pki::ClusterCa::generate(
        "dnsr test CA",
        cyphr_keys::KeyAlgorithm::EcdsaP256,
        1_700_000_000,
        2_524_521_600,
        &rng,
    )
    .unwrap();
    let req = cyphr_pki::LeafCertRequest::new("dot.dyn.example", 1_700_000_000, 2_524_521_600)
        .with_dns_san("dot.dyn.example")
        .with_server_auth(true);
    let issued = ca
        .issue_leaf(&req, cyphr_keys::KeyAlgorithm::EcdsaP256, &rng)
        .unwrap();
    let ca_pem = ca.ca_cert().pem().unwrap();
    let cert_pem = format!("{}{ca_pem}", issued.cert.pem().unwrap());
    let key_pem = issued
        .key_pkcs8_der
        .unwrap()
        .expose(|der| cyphr_keys::encode_pem("PRIVATE KEY", der))
        .unwrap();
    std::fs::write(dir.0.join("dot.crt"), cert_pem.as_bytes()).unwrap();
    std::fs::write(dir.0.join("dot.key"), key_pem.as_bytes()).unwrap();

    let toml = r#"
schema_version = 1
dynamic_state_dir = "dynamic-zones"

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
dot = ["127.0.0.1:0"]
dot_cert_file = "dot.crt"
dot_key_file = "dot.key"

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "dyn.example."
file = "dyn.example.zone"

[[update_acls]]
zone = "dyn.example."
key_name = "dyn-key."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "ZHluLXNlY3JldC1rZXktMTIzNDU2Nzg="
scope = "zonesub"
"#;
    let runtime = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];
    let zone = Name::from_presentation("dyn.example.").unwrap();
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"dyn-secret-key-12345678".to_vec(),
    )
    .unwrap();

    // Apply RFC 2136 UPDATE (serial 10 -> 11) and capture persisted file bytes.
    let rr = ResourceRecord::new(
        Name::from_presentation("keep.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 91)),
    );
    let msg = build_update_message(0x0601, &zone, &[], &[rr], Some((&key, now_secs()))).unwrap();
    let resp = exchange_udp(udp, &msg).await;
    let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    let persisted_path = dir
        .0
        .join("dynamic-zones")
        .join("default__dyn.example.zone");
    let before = std::fs::read_to_string(&persisted_path).unwrap();

    // Write a newer static seed (serial 50) AND break dot.crt so TLS prepare_cert fails.
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 50 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n\
         seed-v50 IN A 203.0.113.50\n",
    )
    .unwrap();
    std::fs::write(dir.0.join("dot.crt"), b"INVALID PEM").unwrap();

    assert!(
        runtime
            .reload_from_config(&parse_config_str(toml, &dir.0).unwrap())
            .is_err()
    );
    // Live serving state AND persisted dynamic file on disk MUST remain untouched.
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 11);
    assert_eq!(
        query_a(udp, "keep.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 91))
    );
    let after = std::fs::read_to_string(&persisted_path).unwrap();
    assert_eq!(after, before);

    runtime.shutdown().await;
}

#[tokio::test]
async fn dynamic_rollback_auto_bump_preserves_advanced_serial_across_reload_and_restart() {
    let dir = TempDirGuard::new("dyn-rollback-autobump");
    let zone_path = dir.0.join("dyn.example.zone");
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 10 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n",
    )
    .unwrap();
    let rpz_path = dir.0.join("policy.rpz");
    std::fs::write(&rpz_path, "$TTL 60\n").unwrap();

    let toml = r#"
schema_version = 1
rollback_serial_policy = "auto_bump"
dynamic_state_dir = "dynamic-zones"

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "dyn.example."
file = "dyn.example.zone"

[[profiles]]
name = "corp"
networks = ["127.0.0.1/32"]
rpz_file = "policy.rpz"

[[update_acls]]
zone = "dyn.example."
key_name = "dyn-key."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "ZHluLXNlY3JldC1rZXktMTIzNDU2Nzg="
scope = "zonesub"
"#;
    let runtime = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];
    let zone = Name::from_presentation("dyn.example.").unwrap();
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"dyn-secret-key-12345678".to_vec(),
    )
    .unwrap();

    // Update A: rec-a -> serial 11.
    let rr_a = ResourceRecord::new(
        Name::from_presentation("rec-a.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 11)),
    );
    let msg_a =
        build_update_message(0x0701, &zone, &[], &[rr_a], Some((&key, now_secs()))).unwrap();
    let resp_a = exchange_udp(udp, &msg_a).await;
    let view_a = MessageView::parse(&resp_a, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view_a.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 11);

    // Update B: rec-b -> serial 12.
    let rr_b = ResourceRecord::new(
        Name::from_presentation("rec-b.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 12)),
    );
    let msg_b =
        build_update_message(0x0702, &zone, &[], &[rr_b], Some((&key, now_secs()))).unwrap();
    let resp_b = exchange_udp(udp, &msg_b).await;
    let view_b = MessageView::parse(&resp_b, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view_b.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 12);

    // Rollback to A with auto_bump -> serial 13, rec-a present, rec-b absent.
    let rolled = runtime.rollback().unwrap();
    assert_eq!(
        rolled
            .zone_generations
            .get(&(String::from("default"), zone.clone(), RecordClass::IN))
            .unwrap()
            .serial,
        dnsr_proto::Serial::new(13)
    );
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 13);
    assert_eq!(
        query_a(udp, "rec-a.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 11))
    );
    assert_eq!(query_a(udp, "rec-b.dyn.example.").await, None);

    // Hot-reload an unrelated RPZ policy change -> rec-a, serial 13, and RPZ rule are all live.
    std::fs::write(&rpz_path, "$TTL 60\nblocked-rb.example IN CNAME .\n").unwrap();
    runtime
        .reload_from_config(&parse_config_str(toml, &dir.0).unwrap())
        .unwrap();
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 13);
    assert_eq!(
        query_a(udp, "rec-a.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 11))
    );
    assert_eq!(query_a(udp, "rec-b.dyn.example.").await, None);
    let mut qbuf = [0u8; 256];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x0703,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    qb.push_question(&Question::new(
        Name::from_presentation("blocked-rb.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = qb.finish().unwrap();
    let blocked_raw = exchange_udp(udp, &qbuf[..qlen]).await;
    let blocked_view = MessageView::parse(&blocked_raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(blocked_view.header().flags.rcode(), ResponseCode::NXDOMAIN);

    runtime.shutdown().await;

    // Restart from the untouched original seed file (serial 10) -> serves rec-a at serial 13.
    let rt2 = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp2 = rt2.local_udp_addrs()[0];
    assert_eq!(query_soa_serial(udp2, "dyn.example.").await, 13);
    assert_eq!(
        query_a(udp2, "rec-a.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 11))
    );
    assert_eq!(query_a(udp2, "rec-b.dyn.example.").await, None);
    rt2.shutdown().await;
}

#[tokio::test]
async fn policy_only_reload_succeeds_under_monotonic_enforce_on_dynamic_zone() {
    let dir = TempDirGuard::new("monotonic-dyn-policy");
    let zone_path = dir.0.join("dyn.example.zone");
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 100 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n",
    )
    .unwrap();
    let rpz_path = dir.0.join("policy.rpz");
    std::fs::write(&rpz_path, "$TTL 60\n").unwrap();

    let toml = r#"
schema_version = 1
reload_serial_policy = "monotonic_enforce"
rollback_serial_policy = "auto_bump"
dynamic_state_dir = "dynamic-zones"

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "dyn.example."
file = "dyn.example.zone"

[[profiles]]
name = "corp"
networks = ["127.0.0.1/32"]
rpz_file = "policy.rpz"

[[update_acls]]
zone = "dyn.example."
key_name = "dyn-key."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "ZHluLXNlY3JldC1rZXktMTIzNDU2Nzg="
scope = "zonesub"
"#;
    let runtime = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];
    let zone = Name::from_presentation("dyn.example.").unwrap();
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"dyn-secret-key-12345678".to_vec(),
    )
    .unwrap();

    // Two dynamic updates: serial 100 -> 101 -> 102.
    let rr1 = ResourceRecord::new(
        Name::from_presentation("dyn1.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 101)),
    );
    let msg1 = build_update_message(0x0801, &zone, &[], &[rr1], Some((&key, now_secs()))).unwrap();
    let resp1 = exchange_udp(udp, &msg1).await;
    assert_eq!(
        MessageView::parse(&resp1, ResourceLimits::DEFAULT)
            .unwrap()
            .header()
            .flags
            .rcode(),
        ResponseCode::NOERROR
    );
    let rr2 = ResourceRecord::new(
        Name::from_presentation("dyn2.dyn.example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::A(Ipv4Addr::new(192, 0, 2, 102)),
    );
    let msg2 = build_update_message(0x0802, &zone, &[], &[rr2], Some((&key, now_secs()))).unwrap();
    let resp2 = exchange_udp(udp, &msg2).await;
    assert_eq!(
        MessageView::parse(&resp2, ResourceLimits::DEFAULT)
            .unwrap()
            .header()
            .flags
            .rcode(),
        ResponseCode::NOERROR
    );
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 102);

    // Policy-only reload with static seed file untouched at serial 100 -> SUCCEEDS.
    std::fs::write(&rpz_path, "$TTL 60\nblocked-dyn.example IN CNAME .\n").unwrap();
    runtime
        .reload_from_config(&parse_config_str(toml, &dir.0).unwrap())
        .unwrap();
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 102);
    assert_eq!(
        query_a(udp, "dyn1.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 101))
    );
    assert_eq!(
        query_a(udp, "dyn2.dyn.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 102))
    );
    let mut qbuf = [0u8; 256];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x0803,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    qb.push_question(&Question::new(
        Name::from_presentation("blocked-dyn.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = qb.finish().unwrap();
    let blocked_raw = exchange_udp(udp, &qbuf[..qlen]).await;
    let blocked_view = MessageView::parse(&blocked_raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(blocked_view.header().flags.rcode(), ResponseCode::NXDOMAIN);

    // Modifying static seed content while keeping serial 100 -> REJECTS under monotonic_enforce.
    std::fs::write(
        &zone_path,
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 100 3600 900 1209600 300\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n\
         edited IN A 192.0.2.200\n",
    )
    .unwrap();
    assert!(
        runtime
            .reload_from_config(&parse_config_str(toml, &dir.0).unwrap())
            .is_err()
    );
    assert_eq!(query_soa_serial(udp, "dyn.example.").await, 102);
    assert_eq!(query_a(udp, "edited.dyn.example.").await, None);

    runtime.shutdown().await;
}
