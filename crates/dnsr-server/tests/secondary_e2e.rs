//! End-to-end loopback test verifying automated secondary replication (`AXFR` + `NOTIFY` +
//! atomic disk persistence + offline primary restart resume).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{AxfrServePolicy, build_notify};
use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, OperationCode, Question, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResponseCode, WireWriter,
};
use dnsr_server::{DnsRuntime, handle_inbound_notify, parse_config_str};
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
            "dnsr-sec-e2e-{tag}-{}-{}",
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

fn zone_body(serial: u32, ip: &str) -> String {
    format!(
        "$TTL 300\n\
         @ IN SOA ns1.sync.example. hm.sync.example. {serial} 60 15 3600 60\n\
         @ IN NS ns1.sync.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A {ip}\n"
    )
}

async fn query_a(server: std::net::SocketAddr, qname: &str) -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x1010,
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
    sock.send_to(&buf[..len], server).await.unwrap();
    let mut rbuf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf))
        .await
        .ok()?
        .ok()?;
    let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT).ok()?;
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

async fn wait_for_ip(server: std::net::SocketAddr, qname: &str, expected: Ipv4Addr) {
    for _ in 0..50 {
        if query_a(server, qname).await == Some(expected) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(query_a(server, qname).await, Some(expected));
}

#[tokio::test]
async fn secondary_axfr_startup_notify_refresh_and_offline_restart_resume() {
    let primary_dir = TempDirGuard::new("primary");
    let secondary_dir = TempDirGuard::new("secondary");
    let primary_zone_path = primary_dir.0.join("sync.example.zone");
    std::fs::write(&primary_zone_path, zone_body(10, "192.0.2.10")).unwrap();

    let primary_toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "sync.example."
file = "sync.example.zone"
"#;
    let primary_cfg = parse_config_str(primary_toml, &primary_dir.0).unwrap();
    let primary = DnsRuntime::start_with_axfr(
        primary_cfg,
        Some(AxfrServePolicy::new(
            vec!["127.0.0.1/32".parse().unwrap()],
            None,
        )),
    )
    .await
    .unwrap();
    let primary_tcp = primary.local_tcp_addrs()[0];

    let secondary_toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[secondary_zones]]
origin = "sync.example."
primaries = ["{primary_tcp}"]
storage_dir = "store"
refresh_override_secs = 60
"#
    );
    let secondary_cfg = parse_config_str(&secondary_toml, &secondary_dir.0).unwrap();
    let secondary = DnsRuntime::start(secondary_cfg.clone()).await.unwrap();
    let secondary_udp = secondary.local_udp_addrs()[0];

    // 1. Secondary automatically AXFRs serial 10 on startup and persists zone file.
    wait_for_ip(
        secondary_udp,
        "www.sync.example.",
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;
    let persisted_path = secondary_dir.0.join("store").join("sync.example.zone");
    assert!(persisted_path.exists());

    // 2. Primary hot-reloads to serial 11 (192.0.2.11) and sends live UDP NOTIFY.
    std::fs::write(&primary_zone_path, zone_body(11, "192.0.2.11")).unwrap();
    let primary_v2 = parse_config_str(primary_toml, &primary_dir.0).unwrap();
    primary.reload_from_config(&primary_v2).unwrap();

    let notify_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut nbuf = [0u8; 256];
    let nlen = build_notify(
        0x7777,
        &Name::from_presentation("sync.example.").unwrap(),
        RecordClass::IN,
        &mut nbuf,
    )
    .unwrap();
    notify_sock
        .send_to(&nbuf[..nlen], secondary_udp)
        .await
        .unwrap();
    let mut abuf = [0u8; 256];
    let (an, _) = tokio::time::timeout(Duration::from_secs(2), notify_sock.recv_from(&mut abuf))
        .await
        .unwrap()
        .unwrap();
    let ack = MessageView::parse(&abuf[..an], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(ack.header().flags.opcode(), OperationCode::NOTIFY);
    assert_eq!(ack.header().flags.rcode(), ResponseCode::NOERROR);

    // 3. Secondary refreshes automatically from primary to serial 11 (192.0.2.11).
    wait_for_ip(
        secondary_udp,
        "www.sync.example.",
        Ipv4Addr::new(192, 0, 2, 11),
    )
    .await;

    // 4. Shut down BOTH primary and secondary; restart secondary offline -> serves persisted serial 11.
    primary.shutdown().await;
    secondary.shutdown().await;

    let offline_secondary = DnsRuntime::start(secondary_cfg).await.unwrap();
    let offline_udp = offline_secondary.local_udp_addrs()[0];
    assert_eq!(
        query_a(offline_udp, "www.sync.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 11))
    );
    offline_secondary.shutdown().await;
}

fn local_zone_body(serial: u32, ip: &str) -> String {
    format!(
        "$TTL 300\n\
         @ IN SOA ns1.local.example. hm.local.example. {serial} 60 15 3600 60\n\
         @ IN NS ns1.local.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A {ip}\n"
    )
}

#[tokio::test]
async fn secondary_async_pipeline_survives_hot_reload_and_rollback() {
    let primary_dir = TempDirGuard::new("pipe-primary");
    let secondary_dir = TempDirGuard::new("pipe-secondary");
    let primary_zone_path = primary_dir.0.join("sync.example.zone");
    let local_zone_path = secondary_dir.0.join("local.example.zone");
    std::fs::write(&primary_zone_path, zone_body(10, "192.0.2.10")).unwrap();
    std::fs::write(&local_zone_path, local_zone_body(1, "192.0.2.50")).unwrap();

    let primary_toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "sync.example."
file = "sync.example.zone"
"#;
    let primary_cfg = parse_config_str(primary_toml, &primary_dir.0).unwrap();
    let primary = DnsRuntime::start_with_axfr(
        primary_cfg,
        Some(AxfrServePolicy::new(
            vec!["127.0.0.1/32".parse().unwrap()],
            None,
        )),
    )
    .await
    .unwrap();
    let primary_tcp = primary.local_tcp_addrs()[0];

    let secondary_toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[forwarding]
upstreams = ["127.0.0.1:9"]
timeout_ms = 200

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "local.example."
file = "local.example.zone"

[[secondary_zones]]
origin = "sync.example."
primaries = ["{primary_tcp}"]
storage_dir = "store"
refresh_override_secs = 60
"#
    );
    let secondary_cfg = parse_config_str(&secondary_toml, &secondary_dir.0).unwrap();
    assert!(secondary_cfg.uses_async_pipeline());
    let secondary = DnsRuntime::start(secondary_cfg).await.unwrap();
    let secondary_udp = secondary.local_udp_addrs()[0];

    // Async DnsPipeline must serve the replicated secondary zone.
    wait_for_ip(
        secondary_udp,
        "www.sync.example.",
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;
    assert_eq!(
        query_a(secondary_udp, "www.local.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 50))
    );

    // Hot-reload primary zone local.example. -> secondary zone must remain served.
    std::fs::write(&local_zone_path, local_zone_body(2, "192.0.2.51")).unwrap();
    let secondary_v2 = parse_config_str(&secondary_toml, &secondary_dir.0).unwrap();
    secondary.reload_from_config(&secondary_v2).unwrap();
    assert_eq!(
        query_a(secondary_udp, "www.local.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 51))
    );
    assert_eq!(
        query_a(secondary_udp, "www.sync.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 10))
    );

    // Rollback must restore local.example. while keeping replicated secondary zone intact.
    secondary.rollback().unwrap();
    assert_eq!(
        query_a(secondary_udp, "www.local.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 50))
    );
    assert_eq!(
        query_a(secondary_udp, "www.sync.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 10))
    );

    secondary.shutdown().await;
    primary.shutdown().await;
}

#[test]
fn notify_rejects_unauthorized_peer_and_invalid_tsig() {
    let dir = TempDirGuard::new("notify-auth");
    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[secondary_zones]]
origin = "sync.example."
primaries = ["127.0.0.1:5300"]
tsig_key_name = "xfr.sync.example."
tsig_algorithm = "hmac-sha256"
tsig_secret_b64 = "MDEyMzQ1Njc4OWFiY2RlZg=="
storage_dir = "store"
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let origin = Name::from_presentation("sync.example.").unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);

    let mut raw_notify = [0u8; 256];
    let raw_len = build_notify(0x1111, &origin, RecordClass::IN, &mut raw_notify).unwrap();
    let mut resp = [0u8; 512];

    // Unauthorized IP -> REFUSED (no wakeup).
    let n = handle_inbound_notify(
        &cfg.secondary_zones,
        Some(&tx),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        &raw_notify[..raw_len],
        &mut resp,
    )
    .unwrap();
    let v = MessageView::parse(&resp[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v.header().flags.rcode(), ResponseCode::REFUSED);
    assert!(rx.try_recv().is_err());

    // Authorized IP, missing TSIG -> REFUSED (no wakeup).
    let n = handle_inbound_notify(
        &cfg.secondary_zones,
        Some(&tx),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &raw_notify[..raw_len],
        &mut resp,
    )
    .unwrap();
    let v = MessageView::parse(&resp[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v.header().flags.rcode(), ResponseCode::REFUSED);
    assert!(rx.try_recv().is_err());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key_name = Name::from_presentation("xfr.sync.example.").unwrap();

    // Authorized IP, wrong TSIG secret -> REFUSED (no wakeup).
    let wrong_key = TsigKey::new(
        key_name.clone(),
        TsigAlgorithm::HmacSha256,
        b"wrong-secret-key".to_vec(),
    )
    .unwrap();
    let mut bad_signed = [0u8; 512];
    let (bad_len, _) = sign_message(
        &raw_notify[..raw_len],
        &wrong_key,
        now,
        300,
        None,
        &mut bad_signed,
    )
    .unwrap();
    let n = handle_inbound_notify(
        &cfg.secondary_zones,
        Some(&tx),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &bad_signed[..bad_len],
        &mut resp,
    )
    .unwrap();
    let v = MessageView::parse(&resp[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v.header().flags.rcode(), ResponseCode::REFUSED);
    assert!(rx.try_recv().is_err());

    // Authorized IP, valid TSIG -> NOERROR + wakeup delivered.
    let good_key = TsigKey::new(
        key_name,
        TsigAlgorithm::HmacSha256,
        b"0123456789abcdef".to_vec(),
    )
    .unwrap();
    let mut good_signed = [0u8; 512];
    let (good_len, _) = sign_message(
        &raw_notify[..raw_len],
        &good_key,
        now,
        300,
        None,
        &mut good_signed,
    )
    .unwrap();
    let n = handle_inbound_notify(
        &cfg.secondary_zones,
        Some(&tx),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &good_signed[..good_len],
        &mut resp,
    )
    .unwrap();
    let v = MessageView::parse(&resp[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(rx.try_recv().ok(), Some(origin));
}
