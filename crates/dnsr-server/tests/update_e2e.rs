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
            .unwrap_or_else(|| PathBuf::from("/mnt/tmp"));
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
