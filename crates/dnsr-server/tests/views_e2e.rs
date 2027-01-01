//! End-to-end integration test verifying first-class DNS views uniting shared `[zone_sets]`,
//! view-local zone overrides, composable `[policy_sets]`, TSIG + `RD=1` view selection, per-view
//! recursion permissions, isolated upstream `resolver_group`, and isolated `cache_partition`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use tokio::net::UdpSocket;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "dnsr-views-e2e-{tag}-{}-{}",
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

async fn spawn_mock_upstream(
    social_ip: Ipv4Addr,
    ext_ip: Ipv4Addr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(view) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                continue;
            };
            let Some(q) = view.questions().next() else {
                continue;
            };
            let qname = q.qname().to_owned_name();
            let ip = match qname.to_string().to_ascii_lowercase().as_str() {
                "social.example." => social_ip,
                "ext.example." => ext_ip,
                _ => Ipv4Addr::new(198, 51, 100, 250),
            };
            let mut flags = HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR);
            flags.set_recursion_available(true);
            let mut mb = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                view.header().id,
                flags,
                false,
            )
            .unwrap();
            mb.push_question(&q.to_owned_question()).unwrap();
            let rr = ResourceRecord::new(qname, RecordClass::IN, Ttl::from_wire(60), RData::A(ip));
            mb.try_push_answer(&rr).unwrap();
            let len = mb.finish().unwrap();
            let _ = sock.send_to(&out[..len], peer).await;
        }
    });
    (addr, task)
}

async fn send_query(
    server: SocketAddr,
    qname: &str,
    rd: bool,
    tsig: Option<(&TsigKey, u64)>,
) -> (ResponseCode, Option<Ipv4Addr>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x2233,
        HeaderFlags::query(rd),
        false,
    )
    .unwrap();
    mb.push_question(&Question::new(
        Name::from_presentation(qname).unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = mb.finish().unwrap();
    let wire = if let Some((key, now)) = tsig {
        let mut signed = vec![0u8; 1024];
        let (slen, _) = sign_message(&buf[..qlen], key, now, 300, None, &mut signed).unwrap();
        signed.truncate(slen);
        signed
    } else {
        buf[..qlen].to_vec()
    };

    let mut rbuf = [0u8; 2048];
    let mut received = None;
    for _ in 0..5 {
        sock.send_to(&wire, server).await.unwrap();
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf)).await
        {
            received = Some(n);
            break;
        }
    }
    let n = received.expect("timed out waiting for UDP response in views_e2e");
    let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT).unwrap();
    let rcode = view.header().flags.rcode();
    let ip = view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(ip) => Some(ip),
        _ => None,
    });
    (rcode, ip)
}

fn zone_text(origin: &str, ip: &str) -> String {
    format!(
        "$TTL 300\n\
         @ IN SOA ns1.{origin} hm.{origin} 1 3600 600 86400 300\n\
         @ IN NS ns1.{origin}\n\
         ns1 IN A 127.0.0.1\n\
         @ IN A {ip}\n\
         www IN A {ip}\n"
    )
}

#[tokio::test]
async fn views_drive_split_zones_policies_recursion_and_isolated_caches() {
    let dir = TempDirGuard::new("multi-view");
    std::fs::write(
        dir.0.join("common.zone"),
        zone_text("common.corp.example.", "192.0.2.99"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("portal-students.zone"),
        zone_text("portal.corp.example.", "10.10.1.20"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("portal-staff.zone"),
        zone_text("portal.corp.example.", "10.20.1.20"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("portal-public.zone"),
        zone_text("portal.corp.example.", "203.0.113.10"),
    )
    .unwrap();

    let (up_a, task_a) = spawn_mock_upstream(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 11),
    )
    .await;
    let (up_b, task_b) = spawn_mock_upstream(
        Ipv4Addr::new(198, 51, 100, 2),
        Ipv4Addr::new(198, 51, 100, 22),
    )
    .await;

    let toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[forwarding]
upstreams = ["{up_a}"]
timeout_ms = 500

[forwarding.groups.upstream-a]
upstreams = ["{up_a}"]

[forwarding.groups.upstream-b]
upstreams = ["{up_b}"]

[[zone_sets.common]]
origin = "common.corp.example."
file = "common.zone"

[policy_sets.baseline]
blocked_domains = ["malware.example."]

[policy_sets.student-block]
blocked_domains = ["social.example."]

[[tsig_keys]]
name = "staff-view."
algorithm = "hmac-sha256"
secret_b64 = "c3RhZmYtdmlldy1zZWNyZXQtMTIzNDU="

[[views]]
name = "staff"
match_tsig_keys = ["staff-view."]
zone_sets = ["common"]
policy_sets = ["baseline"]

[views.resolution]
recursion = true
resolver_group = "upstream-b"
cache_partition = "staff"

[[views.zones]]
origin = "portal.corp.example."
file = "portal-staff.zone"

[[views]]
name = "students"
match_clients = ["127.0.0.1/32"]
match_recursive_only = true
zone_sets = ["common"]
policy_sets = ["baseline", "student-block"]

[views.resolution]
recursion = true
resolver_group = "upstream-a"
cache_partition = "students"

[[views.zones]]
origin = "portal.corp.example."
file = "portal-students.zone"

[[views]]
name = "public"
default = true
zone_sets = ["common"]

[views.resolution]
recursion = false

[[views.zones]]
origin = "portal.corp.example."
file = "portal-public.zone"
"#
    );

    let cfg = parse_config_str(&toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let udp = runtime.local_udp_addrs()[0];

    let staff_key = TsigKey::new(
        Name::from_presentation("staff-view.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"staff-view-secret-12345".to_vec(),
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Same authoritative name `portal.corp.example.` answers differently per view.
    assert_eq!(
        send_query(udp, "portal.corp.example.", true, None).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 10, 1, 20)))
    );
    assert_eq!(
        send_query(udp, "portal.corp.example.", true, Some((&staff_key, now))).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 20, 1, 20)))
    );
    assert_eq!(
        send_query(udp, "portal.corp.example.", false, None).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(203, 0, 113, 10)))
    );

    // 1b. Spoofed / wrong-secret `staff-view.` TSIG record MUST fail HMAC verification and NEVER
    // enter the `staff` view (falls through to `students` on RD=1 and `public` on RD=0).
    let wrong_key = TsigKey::new(
        Name::from_presentation("staff-view.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"wrong-secret-key-999999".to_vec(),
    )
    .unwrap();
    assert_eq!(
        send_query(udp, "portal.corp.example.", true, Some((&wrong_key, now))).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 10, 1, 20)))
    );
    assert_eq!(
        send_query(udp, "portal.corp.example.", false, Some((&wrong_key, now))).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(203, 0, 113, 10)))
    );

    // 2. Shared zone from `[zone_sets.common]` answers identically across all 3 views.
    for (rd, tsig) in [(true, None), (true, Some((&staff_key, now))), (false, None)] {
        assert_eq!(
            send_query(udp, "www.common.corp.example.", rd, tsig).await,
            (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 99)))
        );
    }

    // 3. `social.example.`: NXDOMAIN in students, upstream-b in staff, REFUSED in public.
    assert_eq!(
        send_query(udp, "social.example.", true, None).await,
        (ResponseCode::NXDOMAIN, None)
    );
    assert_eq!(
        send_query(udp, "social.example.", true, Some((&staff_key, now))).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 2)))
    );
    assert_eq!(
        send_query(udp, "social.example.", false, None).await,
        (ResponseCode::REFUSED, None)
    );

    // 4. `ext.example.`: students caches upstream-a (`11`), staff still gets upstream-b (`22`).
    assert_eq!(
        send_query(udp, "ext.example.", true, None).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 11)))
    );
    assert_eq!(
        send_query(udp, "ext.example.", true, Some((&staff_key, now))).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 22)))
    );
    assert_eq!(
        send_query(udp, "ext.example.", false, None).await,
        (ResponseCode::REFUSED, None)
    );

    // 5. Deterministic simulator & compare_all_views match live runtime behaviour.
    let sim_students = runtime.simulate_query(&dnsr_server::SimulationRequest {
        client_ip: "127.0.0.1".parse().unwrap(),
        destination_ip: None,
        qname: Name::from_presentation("portal.corp.example.").unwrap(),
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd: true,
        tsig_key: None,
    });
    assert_eq!(sim_students.matched_view.as_deref(), Some("students"));
    assert_eq!(sim_students.resolution_mode, "authoritative");
    assert_eq!(sim_students.rcode, "NOERROR");
    assert_eq!(sim_students.answers, vec![String::from("10.10.1.20")]);
    assert_eq!(
        sim_students.applied_policy_sets,
        vec![String::from("baseline"), String::from("student-block")]
    );
    assert!(!sim_students.trace.is_empty());

    let sim_blocked = runtime.simulate_query(&dnsr_server::SimulationRequest {
        client_ip: "127.0.0.1".parse().unwrap(),
        destination_ip: None,
        qname: Name::from_presentation("social.example.").unwrap(),
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd: true,
        tsig_key: None,
    });
    assert_eq!(sim_blocked.resolution_mode, "policy_block");
    assert_eq!(sim_blocked.rcode, "NXDOMAIN");

    let sim_staff_fwd = runtime.simulate_query(&dnsr_server::SimulationRequest {
        client_ip: "127.0.0.1".parse().unwrap(),
        destination_ip: None,
        qname: Name::from_presentation("social.example.").unwrap(),
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd: true,
        tsig_key: Some(Name::from_presentation("staff-view.").unwrap()),
    });
    assert_eq!(sim_staff_fwd.matched_view.as_deref(), Some("staff"));
    assert_eq!(sim_staff_fwd.resolution_mode, "forward");
    assert_eq!(sim_staff_fwd.resolver_group.as_deref(), Some("upstream-b"));
    assert_eq!(sim_staff_fwd.cache_partition.as_deref(), Some("staff"));

    let rows = runtime.compare_all_views(
        &Name::from_presentation("social.example.").unwrap(),
        RecordType::A,
        true,
    );
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].view_name, "staff");
    assert_eq!(rows[0].resolution_mode, "forward");
    assert_eq!(rows[1].view_name, "students");
    assert_eq!(rows[1].resolution_mode, "policy_block");
    assert_eq!(rows[2].view_name, "public");
    assert_eq!(rows[2].resolution_mode, "refused");

    runtime.shutdown().await;
    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn lkg_recovery_and_simulation_survive_deleted_policy_set_rpz() {
    let dir = TempDirGuard::new("lkg-zero-fs-policyset");
    let rpz_path = dir.0.join("view-block.rpz");
    std::fs::write(&rpz_path, "$TTL 60\nblocked-lkg.example IN CNAME .\n").unwrap();
    let cfg_path = dir.0.join("dnsr.toml");
    let lkg_path = dir.0.join("dnsr-lkg.toml");

    let toml = r#"
schema_version = 1
lkg_state_path = "dnsr-lkg.toml"

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[policy_sets.edge]
rpz_files = ["view-block.rpz"]

[[views]]
name = "default"
default = true
policy_sets = ["edge"]

[views.resolution]
recursion = false
"#;
    std::fs::write(&cfg_path, toml).unwrap();

    // 1. Start normally, verify RPZ block works, persist LKG bundle on reload.
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let rt1 = DnsRuntime::start(cfg.clone()).await.unwrap();
    let udp1 = rt1.local_udp_addrs()[0];
    assert_eq!(
        send_query(udp1, "blocked-lkg.example.", false, None).await,
        (ResponseCode::NXDOMAIN, None)
    );
    // Trigger LKG bundle persistence.
    rt1.reload_from_config(&cfg).unwrap();
    assert!(lkg_path.is_file(), "LKG bundle must exist after reload");
    rt1.shutdown().await;

    // 2. Corrupt primary config AND delete the external `[policy_sets]` RPZ file completely.
    std::fs::write(&cfg_path, "schema_version = 999\nBROKEN").unwrap();
    std::fs::remove_file(&rpz_path).unwrap();
    assert!(!rpz_path.exists());

    // 3. Recover strictly from LKG bundle with ZERO filesystem access to the deleted RPZ file.
    let recovered =
        dnsr_server::load_and_compile_with_lkg_fallback(&cfg_path, &lkg_path, None, 1_700_000_000)
            .unwrap();
    assert!(recovered.recovered_from_lkg());
    let rt2 = DnsRuntime::start_from_deployment(recovered, None)
        .await
        .unwrap();
    let udp2 = rt2.local_udp_addrs()[0];

    // Live UDP AND deterministic simulator both enforce the embedded policy_set RPZ rule.
    assert_eq!(
        send_query(udp2, "blocked-lkg.example.", false, None).await,
        (ResponseCode::NXDOMAIN, None)
    );
    let sim = rt2.simulate_query(&dnsr_server::SimulationRequest {
        client_ip: "127.0.0.1".parse().unwrap(),
        destination_ip: None,
        qname: Name::from_presentation("blocked-lkg.example.").unwrap(),
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd: false,
        tsig_key: None,
    });
    assert_eq!(sim.resolution_mode, "policy_block");
    assert_eq!(sim.rcode, "NXDOMAIN");

    rt2.shutdown().await;
}

#[tokio::test]
async fn views_isolate_cache_by_default_and_share_when_explicit() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    let spawn_counting_upstream = || async {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(view) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                    continue;
                };
                let Some(q) = view.questions().next() else {
                    continue;
                };
                let seq = counter.fetch_add(1, Ordering::SeqCst) + 1;
                let qname = q.qname().to_owned_name();
                let mut flags =
                    HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR);
                flags.set_recursion_available(true);
                let mut mb = MessageBuilder::new(
                    WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                    view.header().id,
                    flags,
                    false,
                )
                .unwrap();
                mb.push_question(&q.to_owned_question()).unwrap();
                let rr = ResourceRecord::new(
                    qname,
                    RecordClass::IN,
                    Ttl::from_wire(300),
                    RData::A(Ipv4Addr::new(
                        198,
                        51,
                        100,
                        u8::try_from(seq).unwrap_or(250),
                    )),
                );
                mb.try_push_answer(&rr).unwrap();
                let len = mb.finish().unwrap();
                let _ = sock.send_to(&out[..len], peer).await;
            }
        });
        (addr, hits, task)
    };

    let view_a_key = TsigKey::new(
        Name::from_presentation("view-a-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"staff-view-secret-12345".to_vec(),
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Case 1: Two views sharing the SAME resolver_group with NO explicit cache_partition MUST
    // stay isolated by default (`view::view-a` vs `view::view-b`). Both send RD=1 so upstream
    // recursion is allowed for both views.
    let dir1 = TempDirGuard::new("cache-iso-default");
    let (up1, hits1, task1) = spawn_counting_upstream().await;
    let toml_iso = format!(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up1}"]
timeout_ms = 500
[forwarding.groups.shared_pool]
upstreams = ["{up1}"]
[[tsig_keys]]
name = "view-a-key."
algorithm = "hmac-sha256"
secret_b64 = "c3RhZmYtdmlldy1zZWNyZXQtMTIzNDU="
[[views]]
name = "view-a"
match_tsig_keys = ["view-a-key."]
[views.resolution]
recursion = true
resolver_group = "shared_pool"
[[views]]
name = "view-b"
default = true
[views.resolution]
recursion = true
resolver_group = "shared_pool"
"#
    );
    let rt1 = DnsRuntime::start(parse_config_str(&toml_iso, &dir1.0).unwrap())
        .await
        .unwrap();
    let udp1 = rt1.local_udp_addrs()[0];
    let r_a1 = send_query(udp1, "iso.example.", true, Some((&view_a_key, now))).await;
    let r_a2 = send_query(udp1, "iso.example.", true, Some((&view_a_key, now))).await;
    let r_b1 = send_query(udp1, "iso.example.", true, None).await;
    assert_eq!(r_a1.0, ResponseCode::NOERROR);
    assert_eq!(r_b1.0, ResponseCode::NOERROR);
    assert_eq!(r_a1, r_a2, "view-a second query must hit view-a cache");
    assert_ne!(
        r_a1.1, r_b1.1,
        "view-b MUST NOT reuse view-a cache entry when cache_partition is omitted"
    );
    assert_eq!(hits1.load(Ordering::SeqCst), 2);
    rt1.shutdown().await;
    task1.abort();

    // Case 2: Two views setting the SAME explicit `cache_partition = "shared-campus"` share cache.
    let dir2 = TempDirGuard::new("cache-iso-explicit-share");
    let (up2, hits2, task2) = spawn_counting_upstream().await;
    let toml_share = format!(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up2}"]
timeout_ms = 500
[forwarding.groups.shared_pool]
upstreams = ["{up2}"]
[[tsig_keys]]
name = "view-a-key."
algorithm = "hmac-sha256"
secret_b64 = "c3RhZmYtdmlldy1zZWNyZXQtMTIzNDU="
[[views]]
name = "view-a"
match_tsig_keys = ["view-a-key."]
[views.resolution]
recursion = true
resolver_group = "shared_pool"
cache_partition = "shared-campus"
[[views]]
name = "view-b"
default = true
[views.resolution]
recursion = true
resolver_group = "shared_pool"
cache_partition = "shared-campus"
"#
    );
    let rt2 = DnsRuntime::start(parse_config_str(&toml_share, &dir2.0).unwrap())
        .await
        .unwrap();
    let udp2 = rt2.local_udp_addrs()[0];
    let s_a1 = send_query(udp2, "shared.example.", true, Some((&view_a_key, now))).await;
    let s_b1 = send_query(udp2, "shared.example.", true, None).await;
    assert_eq!(s_a1.0, ResponseCode::NOERROR);
    assert_eq!(
        s_a1, s_b1,
        "views sharing explicit cache_partition must hit the same cache entry"
    );
    assert_eq!(hits2.load(Ordering::SeqCst), 1);
    rt2.shutdown().await;
    task2.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wildcard_udp_listener_matches_per_datagram_destination_ip_sync_and_async() {
    async fn send_connected_udp(
        target: SocketAddr,
        qname: &str,
        rd: bool,
    ) -> (ResponseCode, Option<Ipv4Addr>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(target).await.unwrap();
        let mut buf = [0u8; 512];
        let mut mb = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x7172,
            HeaderFlags::query(rd),
            false,
        )
        .unwrap();
        mb.push_question(&Question::new(
            Name::from_presentation(qname).unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let qlen = mb.finish().unwrap();
        sock.send(&buf[..qlen]).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut rbuf))
            .await
            .expect("connected UDP socket timed out waiting for matching source IP reply")
            .unwrap();
        let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT).unwrap();
        let rcode = view.header().flags.rcode();
        let ip = view.answers().find_map(|rr| match rr.rdata() {
            RDataRef::A(ip) => Some(ip),
            _ => None,
        });
        (rcode, ip)
    }

    let dir = TempDirGuard::new("wildcard-pktinfo");
    std::fs::write(dir.0.join("v1.zone"), zone_text("dst.example.", "10.1.0.1")).unwrap();
    std::fs::write(dir.0.join("v2.zone"), zone_text("dst.example.", "10.2.0.2")).unwrap();

    // 1. Sync authoritative mode on a single wildcard 0.0.0.0:0 UDP listener.
    let toml_sync = r#"
schema_version = 1
[listeners]
udp = ["0.0.0.0:0"]
tcp = ["127.0.0.1:0"]
[[views]]
name = "dst_1"
match_destinations = ["127.0.0.1/32"]
[[views.zones]]
origin = "dst.example."
file = "v1.zone"
[[views]]
name = "dst_2"
match_destinations = ["127.0.0.2/32"]
[[views.zones]]
origin = "dst.example."
file = "v2.zone"
"#;
    let rt_sync = DnsRuntime::start(parse_config_str(toml_sync, &dir.0).unwrap())
        .await
        .unwrap();
    let port_sync = rt_sync.local_udp_addrs()[0].port();
    let target_1 = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), port_sync));
    let target_2 = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), port_sync));

    assert_eq!(
        send_connected_udp(target_1, "www.dst.example.", false).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 1, 0, 1)))
    );
    assert_eq!(
        send_connected_udp(target_2, "www.dst.example.", false).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 2, 0, 2)))
    );
    rt_sync.shutdown().await;

    // 2. Async pipeline mode (both sync auth hit AND spawned async upstream forwarding miss).
    let (up_a, task_a) = spawn_mock_upstream(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 10),
    )
    .await;
    let (up_b, task_b) = spawn_mock_upstream(
        Ipv4Addr::new(198, 51, 100, 2),
        Ipv4Addr::new(198, 51, 100, 20),
    )
    .await;
    let toml_async = format!(
        r#"
schema_version = 1
[listeners]
udp = ["0.0.0.0:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up_a}"]
timeout_ms = 500
[forwarding.groups.pool-a]
upstreams = ["{up_a}"]
[forwarding.groups.pool-b]
upstreams = ["{up_b}"]
[[views]]
name = "dst_1"
match_destinations = ["127.0.0.1/32"]
[views.resolution]
recursion = true
resolver_group = "pool-a"
[[views.zones]]
origin = "dst.example."
file = "v1.zone"
[[views]]
name = "dst_2"
match_destinations = ["127.0.0.2/32"]
[views.resolution]
recursion = true
resolver_group = "pool-b"
[[views.zones]]
origin = "dst.example."
file = "v2.zone"
"#
    );
    let rt_async = DnsRuntime::start(parse_config_str(&toml_async, &dir.0).unwrap())
        .await
        .unwrap();
    let port_async = rt_async.local_udp_addrs()[0].port();
    let atarget_1 = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), port_async));
    let atarget_2 = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), port_async));

    assert_eq!(
        send_connected_udp(atarget_1, "www.dst.example.", true).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 1, 0, 1)))
    );
    assert_eq!(
        send_connected_udp(atarget_2, "www.dst.example.", true).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 2, 0, 2)))
    );
    assert_eq!(
        send_connected_udp(atarget_1, "ext.example.", true).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 10)))
    );
    assert_eq!(
        send_connected_udp(atarget_2, "ext.example.", true).await,
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 20)))
    );

    rt_async.shutdown().await;
    task_a.abort();
    task_b.abort();
}
