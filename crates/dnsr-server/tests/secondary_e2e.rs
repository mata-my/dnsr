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
            .unwrap_or_else(std::env::temp_dir);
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

async fn query_rcode(server: std::net::SocketAddr, qname: &str) -> ResponseCode {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x1099,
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
    let mut rbuf = [0u8; 2048];
    let mut received = None;
    for _ in 0..5 {
        sock.send_to(&buf[..len], server).await.unwrap();
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf)).await
        {
            received = Some(n);
            break;
        }
    }
    let n = received.expect("timed out waiting for UDP response in query_rcode");
    MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT)
        .unwrap()
        .header()
        .flags
        .rcode()
}

fn zone_with_timers(serial: u32, ip: &str, refresh: u32, retry: u32, expire: u32) -> String {
    format!(
        "$TTL 300\n\
         @ IN SOA ns1.sync.example. hm.sync.example. {serial} {refresh} {retry} {expire} 60\n\
         @ IN NS ns1.sync.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A {ip}\n"
    )
}

#[tokio::test]
async fn secondary_restart_preserves_meta_last_refresh_unix_secs() {
    let dir = TempDirGuard::new("meta-restart");
    let origin = Name::from_presentation("sync.example.").unwrap();
    let sec_store = dir.0.join("sec-store");
    std::fs::create_dir_all(&sec_store).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Case 1: Persisted zone whose .meta.toml says last refresh was 100s ago (> expire=2s)
    // MUST start directly in SERVFAIL rather than resetting last_refresh to now.
    let stale_zone = sec_store.join("sync.example.zone");
    std::fs::write(&stale_zone, zone_with_timers(7, "192.0.2.7", 1, 1, 2)).unwrap();
    std::fs::write(
        sec_store.join("sync.example.zone.meta.toml"),
        format!(
            "last_refresh_unix_secs = {}\nsoa_serial = 7\nsoa_expire = 2\n",
            now.saturating_sub(100)
        ),
    )
    .unwrap();

    let toml = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[[secondary_zones]]
origin = "sync.example."
primaries = ["127.0.0.1:1"]
storage_dir = "sec-store"
refresh_override_secs = 60
"#;
    let rt_expired = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp_exp = rt_expired.local_udp_addrs()[0];
    // Give startup task a moment to publish withdrawal.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        query_rcode(udp_exp, "www.sync.example.").await,
        ResponseCode::SERVFAIL
    );
    rt_expired.shutdown().await;

    // Case 2: Persisted zone whose .meta.toml says last refresh was just now (within expire=60s)
    // MUST continue serving while primary is unreachable.
    std::fs::write(&stale_zone, zone_with_timers(8, "192.0.2.8", 60, 60, 60)).unwrap();
    std::fs::write(
        sec_store.join("sync.example.zone.meta.toml"),
        format!("last_refresh_unix_secs = {now}\nsoa_serial = 8\nsoa_expire = 60\n"),
    )
    .unwrap();
    let rt_fresh = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp_fresh = rt_fresh.local_udp_addrs()[0];
    wait_for_ip(udp_fresh, "www.sync.example.", Ipv4Addr::new(192, 0, 2, 8)).await;
    rt_fresh.shutdown().await;
    let _ = origin;
}

#[tokio::test]
async fn secondary_expires_to_servfail_and_recovers_when_primary_returns() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = TempDirGuard::new("expire-recover");
    let sec_store = dir.0.join("sec-store");
    std::fs::create_dir_all(&sec_store).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Reserve a loopback port that starts closed (primary down).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pri_addr = listener.local_addr().unwrap();
    drop(listener);

    // Seed a zone that is valid right now but expires in 2 seconds.
    std::fs::write(
        sec_store.join("sync.example.zone"),
        zone_with_timers(10, "192.0.2.10", 1, 1, 2),
    )
    .unwrap();
    std::fs::write(
        sec_store.join("sync.example.zone.meta.toml"),
        format!("last_refresh_unix_secs = {now}\nsoa_serial = 10\nsoa_expire = 2\n"),
    )
    .unwrap();

    let toml = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [[secondary_zones]]\n\
         origin = \"sync.example.\"\n\
         primaries = [\"{pri_addr}\"]\n\
         storage_dir = \"sec-store\"\n\
         refresh_override_secs = 1\n"
    );
    let runtime = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];

    // Within expire window -> still serves stale persisted zone.
    wait_for_ip(udp, "www.sync.example.", Ipv4Addr::new(192, 0, 2, 10)).await;

    // Wait past expire=2s with primary down -> MUST withdraw and return SERVFAIL.
    let mut saw_servfail = false;
    for _ in 0..40 {
        if query_rcode(udp, "www.sync.example.").await == ResponseCode::SERVFAIL {
            saw_servfail = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        saw_servfail,
        "secondary did not transition to SERVFAIL after SOA expire"
    );

    // Bring primary back online with serial 11 serving 192.0.2.11 (TCP SOA + AXFR).
    let pri_zone_text = zone_with_timers(11, "192.0.2.11", 60, 60, 3600);
    let doc = dnsr_zone::parse_zone(
        &pri_zone_text,
        &Name::from_presentation("sync.example.").unwrap(),
        RecordClass::IN,
        dnsr_zone::ZoneLimits::DEFAULT,
    )
    .unwrap();
    let snap = Arc::new(
        dnsr_zone::compile_snapshot(
            &doc,
            dnsr_zone::ZoneGeneration::new(1, dnsr_proto::Serial::new(11), now),
            dnsr_zone::ZoneLimits::DEFAULT,
        )
        .unwrap(),
    );
    let pri_listener = TcpListener::bind(pri_addr).await.unwrap();
    let srv_snap = Arc::clone(&snap);
    let srv = tokio::spawn(async move {
        use dnsr_authoritative::{AxfrLimits, encode_axfr_messages};
        use dnsr_net::{
            TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len,
        };
        loop {
            let Ok((mut stream, _)) = pri_listener.accept().await else {
                break;
            };
            let snap = Arc::clone(&srv_snap);
            tokio::spawn(async move {
                let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let Ok(qlen) = read_tcp_frame_len(len_buf, &TransportLimits::DEFAULT) else {
                    return;
                };
                let mut q = vec![0u8; qlen];
                if stream.read_exact(&mut q).await.is_err() {
                    return;
                }
                let Ok(view) = MessageView::parse(&q, ResourceLimits::DEFAULT) else {
                    return;
                };
                let Some(ques) = view.questions().next() else {
                    return;
                };
                let mut fbuf = vec![0u8; 65540];
                if ques.qtype() == RecordType::SOA {
                    let mut mbuf = [0u8; 1024];
                    let mut mb = MessageBuilder::new(
                        WireWriter::new(&mut mbuf, ResourceLimits::DEFAULT),
                        view.header().id,
                        HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                        false,
                    )
                    .unwrap();
                    mb.push_question(&ques.to_owned_question()).unwrap();
                    let soa_rr = snap.soa().to_records()[0].clone();
                    mb.try_push_answer(&soa_rr).unwrap();
                    let mlen = mb.finish().unwrap();
                    let flen =
                        encode_tcp_frame(&mbuf[..mlen], &mut fbuf, &TransportLimits::DEFAULT)
                            .unwrap();
                    let _ = stream.write_all(&fbuf[..flen]).await;
                } else if ques.qtype() == RecordType::AXFR {
                    let frames = encode_axfr_messages(
                        &snap,
                        view.header().id,
                        RecordClass::IN,
                        &AxfrLimits::default(),
                        None,
                    )
                    .unwrap();
                    for fr in frames {
                        let flen =
                            encode_tcp_frame(&fr, &mut fbuf, &TransportLimits::DEFAULT).unwrap();
                        if stream.write_all(&fbuf[..flen]).await.is_err() {
                            break;
                        }
                    }
                }
                let _ = stream.flush().await;
            });
        }
    });

    // Retry loop MUST automatically recover and serve serial 11 (192.0.2.11).
    wait_for_ip(udp, "www.sync.example.", Ipv4Addr::new(192, 0, 2, 11)).await;
    srv.abort();
    runtime.shutdown().await;
}

#[tokio::test]
async fn secondary_soa_first_skips_unchanged_and_tries_ixfr_before_axfr_fallback() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = TempDirGuard::new("soa-ixfr-axfr");
    let sec_store = dir.0.join("sec-store");
    std::fs::create_dir_all(&sec_store).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let origin = Name::from_presentation("sync.example.").unwrap();

    let make_snap = |serial: u32, ip: &str| {
        let text = zone_with_timers(serial, ip, 60, 60, 3600);
        let doc = dnsr_zone::parse_zone(
            &text,
            &origin,
            RecordClass::IN,
            dnsr_zone::ZoneLimits::DEFAULT,
        )
        .unwrap();
        Arc::new(
            dnsr_zone::compile_snapshot(
                &doc,
                dnsr_zone::ZoneGeneration::new(1, dnsr_proto::Serial::new(serial), now),
                dnsr_zone::ZoneLimits::DEFAULT,
            )
            .unwrap(),
        )
    };

    let active_snap = Arc::new(tokio::sync::RwLock::new(make_snap(10, "192.0.2.10")));
    let soa_count = Arc::new(AtomicUsize::new(0));
    let ixfr_count = Arc::new(AtomicUsize::new(0));
    let axfr_count = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pri_addr = listener.local_addr().unwrap();

    let srv_snap = Arc::clone(&active_snap);
    let srv_soa = Arc::clone(&soa_count);
    let srv_ixfr = Arc::clone(&ixfr_count);
    let srv_axfr = Arc::clone(&axfr_count);
    let srv = tokio::spawn(async move {
        use dnsr_authoritative::{AxfrLimits, encode_axfr_messages};
        use dnsr_net::{
            TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len,
        };
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let snap_lock = Arc::clone(&srv_snap);
            let soa_c = Arc::clone(&srv_soa);
            let ixfr_c = Arc::clone(&srv_ixfr);
            let axfr_c = Arc::clone(&srv_axfr);
            tokio::spawn(async move {
                let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let Ok(qlen) = read_tcp_frame_len(len_buf, &TransportLimits::DEFAULT) else {
                    return;
                };
                let mut q = vec![0u8; qlen];
                if stream.read_exact(&mut q).await.is_err() {
                    return;
                }
                let Ok(view) = MessageView::parse(&q, ResourceLimits::DEFAULT) else {
                    return;
                };
                let Some(ques) = view.questions().next() else {
                    return;
                };
                let snap = Arc::clone(&*snap_lock.read().await);
                let mut fbuf = vec![0u8; 65540];
                match ques.qtype() {
                    RecordType::SOA => {
                        soa_c.fetch_add(1, Ordering::SeqCst);
                        let mut mbuf = [0u8; 1024];
                        let mut mb = MessageBuilder::new(
                            WireWriter::new(&mut mbuf, ResourceLimits::DEFAULT),
                            view.header().id,
                            HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                            false,
                        )
                        .unwrap();
                        mb.push_question(&ques.to_owned_question()).unwrap();
                        let soa_rr = snap.soa().to_records()[0].clone();
                        mb.try_push_answer(&soa_rr).unwrap();
                        let mlen = mb.finish().unwrap();
                        let flen =
                            encode_tcp_frame(&mbuf[..mlen], &mut fbuf, &TransportLimits::DEFAULT)
                                .unwrap();
                        let _ = stream.write_all(&fbuf[..flen]).await;
                    }
                    RecordType::IXFR => {
                        ixfr_c.fetch_add(1, Ordering::SeqCst);
                        // Reject IXFR with NOTIMP to force AXFR fallback.
                        let mut mbuf = [0u8; 512];
                        let mut mb = MessageBuilder::new(
                            WireWriter::new(&mut mbuf, ResourceLimits::DEFAULT),
                            view.header().id,
                            HeaderFlags::response_from(view.header().flags, ResponseCode::NOTIMP),
                            false,
                        )
                        .unwrap();
                        mb.push_question(&ques.to_owned_question()).unwrap();
                        let mlen = mb.finish().unwrap();
                        let flen =
                            encode_tcp_frame(&mbuf[..mlen], &mut fbuf, &TransportLimits::DEFAULT)
                                .unwrap();
                        let _ = stream.write_all(&fbuf[..flen]).await;
                    }
                    RecordType::AXFR => {
                        axfr_c.fetch_add(1, Ordering::SeqCst);
                        let frames = encode_axfr_messages(
                            &snap,
                            view.header().id,
                            RecordClass::IN,
                            &AxfrLimits::default(),
                            None,
                        )
                        .unwrap();
                        for fr in frames {
                            let flen = encode_tcp_frame(&fr, &mut fbuf, &TransportLimits::DEFAULT)
                                .unwrap();
                            if stream.write_all(&fbuf[..flen]).await.is_err() {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
                let _ = stream.flush().await;
            });
        }
    });

    // Seed local secondary at serial 10 with stale last_refresh (due for SOA check, NOT expired).
    std::fs::write(
        sec_store.join("sync.example.zone"),
        zone_with_timers(10, "192.0.2.10", 60, 60, 3600),
    )
    .unwrap();
    std::fs::write(
        sec_store.join("sync.example.zone.meta.toml"),
        format!(
            "last_refresh_unix_secs = {}\nsoa_serial = 10\nsoa_expire = 3600\n",
            now.saturating_sub(120)
        ),
    )
    .unwrap();

    let toml = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [[secondary_zones]]\n\
         origin = \"sync.example.\"\n\
         primaries = [\"{pri_addr}\"]\n\
         storage_dir = \"sec-store\"\n\
         refresh_override_secs = 60\n"
    );
    let runtime = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];

    // Wait for initial SOA-only check -> unchanged serial MUST perform 0 IXFR and 0 AXFR.
    for _ in 0..30 {
        if soa_count.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(soa_count.load(Ordering::SeqCst) >= 1);
    assert_eq!(ixfr_count.load(Ordering::SeqCst), 0);
    assert_eq!(axfr_count.load(Ordering::SeqCst), 0);

    // Advance primary to serial 11 and send NOTIFY -> MUST try IXFR first, then fall back to AXFR.
    *active_snap.write().await = make_snap(11, "192.0.2.11");
    let mut notify_buf = [0u8; 512];
    let notify_len = build_notify(0x9988, &origin, RecordClass::IN, &mut notify_buf).unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&notify_buf[..notify_len], udp).await.unwrap();

    wait_for_ip(udp, "www.sync.example.", Ipv4Addr::new(192, 0, 2, 11)).await;
    assert_eq!(
        ixfr_count.load(Ordering::SeqCst),
        1,
        "must try IXFR before AXFR"
    );
    assert_eq!(
        axfr_count.load(Ordering::SeqCst),
        1,
        "must fall back to AXFR after IXFR NOTIMP"
    );

    srv.abort();
    runtime.shutdown().await;
}

#[tokio::test]
async fn secondary_applies_real_ixfr_delta_without_axfr() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = TempDirGuard::new("real-ixfr");
    let sec_store = dir.0.join("sec-store");
    std::fs::create_dir_all(&sec_store).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let origin = Name::from_presentation("sync.example.").unwrap();

    let make_snap = |serial: u32, ip: &str| {
        let text = zone_with_timers(serial, ip, 60, 60, 3600);
        let doc = dnsr_zone::parse_zone(
            &text,
            &origin,
            RecordClass::IN,
            dnsr_zone::ZoneLimits::DEFAULT,
        )
        .unwrap();
        Arc::new(
            dnsr_zone::compile_snapshot(
                &doc,
                dnsr_zone::ZoneGeneration::new(
                    u64::from(serial),
                    dnsr_proto::Serial::new(serial),
                    now,
                ),
                dnsr_zone::ZoneLimits::DEFAULT,
            )
            .unwrap(),
        )
    };

    let snap10 = make_snap(10, "192.0.2.10");
    let snap11 = make_snap(11, "192.0.2.11");
    let diff = dnsr_zone::diff_snapshots(&snap10, &snap11).unwrap();
    let mut journal = dnsr_authoritative::ZoneJournal::new(origin.clone(), RecordClass::IN, 16);
    journal.record_diff(diff).unwrap();
    let ixfr_count = Arc::new(AtomicUsize::new(0));
    let axfr_count = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pri_addr = listener.local_addr().unwrap();

    let srv_snap = Arc::clone(&snap11);
    let srv_journal = Arc::new(journal);
    let srv_ixfr = Arc::clone(&ixfr_count);
    let srv_axfr = Arc::clone(&axfr_count);
    let srv = tokio::spawn(async move {
        use dnsr_authoritative::{AxfrLimits, encode_ixfr_messages};
        use dnsr_net::{
            TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len,
        };
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let snap = Arc::clone(&srv_snap);
            let journal = Arc::clone(&srv_journal);
            let ixfr_c = Arc::clone(&srv_ixfr);
            let axfr_c = Arc::clone(&srv_axfr);
            tokio::spawn(async move {
                let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let Ok(qlen) = read_tcp_frame_len(len_buf, &TransportLimits::DEFAULT) else {
                    return;
                };
                let mut q = vec![0u8; qlen];
                if stream.read_exact(&mut q).await.is_err() {
                    return;
                }
                let Ok(view) = MessageView::parse(&q, ResourceLimits::DEFAULT) else {
                    return;
                };
                let Some(ques) = view.questions().next() else {
                    return;
                };
                let mut fbuf = vec![0u8; 65540];
                match ques.qtype() {
                    RecordType::SOA => {
                        let mut mbuf = [0u8; 1024];
                        let mut mb = MessageBuilder::new(
                            WireWriter::new(&mut mbuf, ResourceLimits::DEFAULT),
                            view.header().id,
                            HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                            false,
                        )
                        .unwrap();
                        mb.push_question(&ques.to_owned_question()).unwrap();
                        let soa_rr = snap.soa().to_records()[0].clone();
                        mb.try_push_answer(&soa_rr).unwrap();
                        let mlen = mb.finish().unwrap();
                        let flen =
                            encode_tcp_frame(&mbuf[..mlen], &mut fbuf, &TransportLimits::DEFAULT)
                                .unwrap();
                        let _ = stream.write_all(&fbuf[..flen]).await;
                    }
                    RecordType::IXFR => {
                        ixfr_c.fetch_add(1, Ordering::SeqCst);
                        let (_kind, frames) = encode_ixfr_messages(
                            &snap,
                            &journal,
                            dnsr_proto::Serial::new(10),
                            view.header().id,
                            RecordClass::IN,
                            &AxfrLimits::default(),
                            None,
                        )
                        .unwrap();
                        for fr in frames {
                            let flen = encode_tcp_frame(&fr, &mut fbuf, &TransportLimits::DEFAULT)
                                .unwrap();
                            if stream.write_all(&fbuf[..flen]).await.is_err() {
                                break;
                            }
                        }
                    }
                    RecordType::AXFR => {
                        axfr_c.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {}
                }
                let _ = stream.flush().await;
            });
        }
    });

    // Seed local secondary at serial 10 due for refresh.
    std::fs::write(
        sec_store.join("sync.example.zone"),
        zone_with_timers(10, "192.0.2.10", 60, 60, 3600),
    )
    .unwrap();
    std::fs::write(
        sec_store.join("sync.example.zone.meta.toml"),
        format!(
            "last_refresh_unix_secs = {}\nsoa_serial = 10\nsoa_expire = 3600\n",
            now.saturating_sub(120)
        ),
    )
    .unwrap();

    let toml = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [[secondary_zones]]\n\
         origin = \"sync.example.\"\n\
         primaries = [\"{pri_addr}\"]\n\
         storage_dir = \"sec-store\"\n\
         refresh_override_secs = 60\n"
    );
    let runtime = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];

    wait_for_ip(udp, "www.sync.example.", Ipv4Addr::new(192, 0, 2, 11)).await;
    assert_eq!(ixfr_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        axfr_count.load(Ordering::SeqCst),
        0,
        "real IXFR delta must avoid AXFR"
    );

    srv.abort();
    runtime.shutdown().await;
}

#[tokio::test]
async fn secondary_multi_primary_skips_older_serial_and_syncs_from_newer_primary() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = TempDirGuard::new("multi-primary");
    let sec_store = dir.0.join("sec-store");
    std::fs::create_dir_all(&sec_store).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let origin = Name::from_presentation("sync.example.").unwrap();

    let make_snap = |serial: u32, ip: &str| {
        let text = zone_with_timers(serial, ip, 60, 60, 3600);
        let doc = dnsr_zone::parse_zone(
            &text,
            &origin,
            RecordClass::IN,
            dnsr_zone::ZoneLimits::DEFAULT,
        )
        .unwrap();
        Arc::new(
            dnsr_zone::compile_snapshot(
                &doc,
                dnsr_zone::ZoneGeneration::new(
                    u64::from(serial),
                    dnsr_proto::Serial::new(serial),
                    now,
                ),
                dnsr_zone::ZoneLimits::DEFAULT,
            )
            .unwrap(),
        )
    };

    let spawn_primary = |soa_serial: u32, axfr_serial: u32, ip: &'static str| {
        let soa_snap = make_snap(soa_serial, ip);
        let axfr_snap = make_snap(axfr_serial, ip);
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                use dnsr_authoritative::{AxfrLimits, encode_axfr_messages};
                use dnsr_net::{
                    TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len,
                };
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let soa_s = Arc::clone(&soa_snap);
                    let axfr_s = Arc::clone(&axfr_snap);
                    tokio::spawn(async move {
                        let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let Ok(qlen) = read_tcp_frame_len(len_buf, &TransportLimits::DEFAULT)
                        else {
                            return;
                        };
                        let mut q = vec![0u8; qlen];
                        if stream.read_exact(&mut q).await.is_err() {
                            return;
                        }
                        let Ok(view) = MessageView::parse(&q, ResourceLimits::DEFAULT) else {
                            return;
                        };
                        let Some(ques) = view.questions().next() else {
                            return;
                        };
                        let mut fbuf = vec![0u8; 65540];
                        match ques.qtype() {
                            RecordType::SOA => {
                                let mut mbuf = [0u8; 1024];
                                let mut mb = MessageBuilder::new(
                                    WireWriter::new(&mut mbuf, ResourceLimits::DEFAULT),
                                    view.header().id,
                                    HeaderFlags::response_from(
                                        view.header().flags,
                                        ResponseCode::NOERROR,
                                    ),
                                    false,
                                )
                                .unwrap();
                                mb.push_question(&ques.to_owned_question()).unwrap();
                                let soa_rr = soa_s.soa().to_records()[0].clone();
                                mb.try_push_answer(&soa_rr).unwrap();
                                let mlen = mb.finish().unwrap();
                                let flen = encode_tcp_frame(
                                    &mbuf[..mlen],
                                    &mut fbuf,
                                    &TransportLimits::DEFAULT,
                                )
                                .unwrap();
                                let _ = stream.write_all(&fbuf[..flen]).await;
                            }
                            RecordType::IXFR => {
                                let mut mbuf = [0u8; 512];
                                let mut mb = MessageBuilder::new(
                                    WireWriter::new(&mut mbuf, ResourceLimits::DEFAULT),
                                    view.header().id,
                                    HeaderFlags::response_from(
                                        view.header().flags,
                                        ResponseCode::NOTIMP,
                                    ),
                                    false,
                                )
                                .unwrap();
                                mb.push_question(&ques.to_owned_question()).unwrap();
                                let mlen = mb.finish().unwrap();
                                let flen = encode_tcp_frame(
                                    &mbuf[..mlen],
                                    &mut fbuf,
                                    &TransportLimits::DEFAULT,
                                )
                                .unwrap();
                                let _ = stream.write_all(&fbuf[..flen]).await;
                            }
                            RecordType::AXFR => {
                                let frames = encode_axfr_messages(
                                    &axfr_s,
                                    view.header().id,
                                    RecordClass::IN,
                                    &AxfrLimits::default(),
                                    None,
                                )
                                .unwrap();
                                for fr in frames {
                                    let flen =
                                        encode_tcp_frame(&fr, &mut fbuf, &TransportLimits::DEFAULT)
                                            .unwrap();
                                    if stream.write_all(&fbuf[..flen]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            _ => {}
                        }
                        let _ = stream.flush().await;
                    });
                }
            });
            (addr, handle)
        }
    };

    // Primary A returns older serial 99; Primary B serves newer serial 105.
    let (pri_a, srv_a) = spawn_primary(99, 99, "192.0.2.99").await;
    let (pri_b, srv_b) = spawn_primary(105, 105, "192.0.2.105").await;

    // Seed local secondary at serial 100 due for immediate refresh.
    std::fs::write(
        sec_store.join("sync.example.zone"),
        zone_with_timers(100, "192.0.2.100", 60, 60, 3600),
    )
    .unwrap();
    std::fs::write(
        sec_store.join("sync.example.zone.meta.toml"),
        format!(
            "last_refresh_unix_secs = {}\nsoa_serial = 100\nsoa_expire = 3600\n",
            now.saturating_sub(120)
        ),
    )
    .unwrap();

    let toml = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [[secondary_zones]]\n\
         origin = \"sync.example.\"\n\
         primaries = [\"{pri_a}\", \"{pri_b}\"]\n\
         storage_dir = \"sec-store\"\n\
         refresh_override_secs = 60\n"
    );
    let runtime = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];

    wait_for_ip(udp, "www.sync.example.", Ipv4Addr::new(192, 0, 2, 105)).await;
    assert_eq!(
        query_a(udp, "www.sync.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 105))
    );

    srv_a.abort();
    srv_b.abort();
    runtime.shutdown().await;
}

#[tokio::test]
async fn secondary_rejects_regressed_serial_after_transfer() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = TempDirGuard::new("reject-regressed-axfr");
    let sec_store = dir.0.join("sec-store");
    std::fs::create_dir_all(&sec_store).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let origin = Name::from_presentation("sync.example.").unwrap();

    let make_snap = |serial: u32, ip: &str| {
        let text = zone_with_timers(serial, ip, 60, 60, 3600);
        let doc = dnsr_zone::parse_zone(
            &text,
            &origin,
            RecordClass::IN,
            dnsr_zone::ZoneLimits::DEFAULT,
        )
        .unwrap();
        Arc::new(
            dnsr_zone::compile_snapshot(
                &doc,
                dnsr_zone::ZoneGeneration::new(
                    u64::from(serial),
                    dnsr_proto::Serial::new(serial),
                    now,
                ),
                dnsr_zone::ZoneLimits::DEFAULT,
            )
            .unwrap(),
        )
    };

    // Primary advertises serial 105 on SOA probe but serves regressed serial 99 on AXFR.
    let soa_snap = make_snap(105, "192.0.2.105");
    let axfr_snap = make_snap(99, "192.0.2.99");
    let axfr_count = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pri_addr = listener.local_addr().unwrap();
    let srv_axfr_c = Arc::clone(&axfr_count);
    let srv = tokio::spawn(async move {
        use dnsr_authoritative::{AxfrLimits, encode_axfr_messages};
        use dnsr_net::{
            TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len,
        };
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let soa_s = Arc::clone(&soa_snap);
            let axfr_s = Arc::clone(&axfr_snap);
            let axfr_c = Arc::clone(&srv_axfr_c);
            tokio::spawn(async move {
                let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let Ok(qlen) = read_tcp_frame_len(len_buf, &TransportLimits::DEFAULT) else {
                    return;
                };
                let mut q = vec![0u8; qlen];
                if stream.read_exact(&mut q).await.is_err() {
                    return;
                }
                let Ok(view) = MessageView::parse(&q, ResourceLimits::DEFAULT) else {
                    return;
                };
                let Some(ques) = view.questions().next() else {
                    return;
                };
                let mut fbuf = vec![0u8; 65540];
                match ques.qtype() {
                    RecordType::SOA => {
                        let mut mbuf = [0u8; 1024];
                        let mut mb = MessageBuilder::new(
                            WireWriter::new(&mut mbuf, ResourceLimits::DEFAULT),
                            view.header().id,
                            HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                            false,
                        )
                        .unwrap();
                        mb.push_question(&ques.to_owned_question()).unwrap();
                        let soa_rr = soa_s.soa().to_records()[0].clone();
                        mb.try_push_answer(&soa_rr).unwrap();
                        let mlen = mb.finish().unwrap();
                        let flen =
                            encode_tcp_frame(&mbuf[..mlen], &mut fbuf, &TransportLimits::DEFAULT)
                                .unwrap();
                        let _ = stream.write_all(&fbuf[..flen]).await;
                    }
                    RecordType::IXFR => {
                        let mut mbuf = [0u8; 512];
                        let mut mb = MessageBuilder::new(
                            WireWriter::new(&mut mbuf, ResourceLimits::DEFAULT),
                            view.header().id,
                            HeaderFlags::response_from(view.header().flags, ResponseCode::NOTIMP),
                            false,
                        )
                        .unwrap();
                        mb.push_question(&ques.to_owned_question()).unwrap();
                        let mlen = mb.finish().unwrap();
                        let flen =
                            encode_tcp_frame(&mbuf[..mlen], &mut fbuf, &TransportLimits::DEFAULT)
                                .unwrap();
                        let _ = stream.write_all(&fbuf[..flen]).await;
                    }
                    RecordType::AXFR => {
                        axfr_c.fetch_add(1, Ordering::SeqCst);
                        let frames = encode_axfr_messages(
                            &axfr_s,
                            view.header().id,
                            RecordClass::IN,
                            &AxfrLimits::default(),
                            None,
                        )
                        .unwrap();
                        for fr in frames {
                            let flen = encode_tcp_frame(&fr, &mut fbuf, &TransportLimits::DEFAULT)
                                .unwrap();
                            if stream.write_all(&fbuf[..flen]).await.is_err() {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
                let _ = stream.flush().await;
            });
        }
    });

    // Seed local secondary at serial 100 due for immediate refresh.
    std::fs::write(
        sec_store.join("sync.example.zone"),
        zone_with_timers(100, "192.0.2.100", 60, 60, 3600),
    )
    .unwrap();
    std::fs::write(
        sec_store.join("sync.example.zone.meta.toml"),
        format!(
            "last_refresh_unix_secs = {}\nsoa_serial = 100\nsoa_expire = 3600\n",
            now.saturating_sub(120)
        ),
    )
    .unwrap();

    let toml = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [[secondary_zones]]\n\
         origin = \"sync.example.\"\n\
         primaries = [\"{pri_addr}\"]\n\
         storage_dir = \"sec-store\"\n\
         refresh_override_secs = 60\n"
    );
    let runtime = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = runtime.local_udp_addrs()[0];

    for _ in 0..50 {
        if axfr_count.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        axfr_count.load(Ordering::SeqCst) >= 1,
        "secondary must have attempted AXFR after SOA 105 probe"
    );
    // Give post-transfer rejection a brief moment to record the warning event.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        query_a(udp, "www.sync.example.").await,
        Some(Ipv4Addr::new(192, 0, 2, 100)),
        "regressed AXFR serial 99 must be rejected and local 100 preserved"
    );
    let events = runtime.events().snapshot();
    assert!(
        events.iter().any(|ev| ev
            .message
            .contains("rejected regressed/ambiguous transferred SOA serial")),
        "expected rejection warning event, got: {events:?}"
    );

    srv.abort();
    runtime.shutdown().await;
}
