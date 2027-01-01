//! Differential simulator-vs-live-UDP equivalence suite exercising all unified
//! `ResolutionPlan` routing paths, dual-mode `CompareMode`, and zero-FS LKG recovery.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_server::{
    CompareMode, DnsRuntime, SimulationRequest, compare_all_views_with_mode_for_deployment,
    load_and_compile_with_lkg_fallback, parse_config_str, simulate_query_for_deployment,
};
use tokio::net::UdpSocket;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "dnsr-sim-eq-{tag}-{}-{}",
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

async fn spawn_fixed_upstream(ip: Ipv4Addr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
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

async fn send_udp_query(
    server: SocketAddr,
    qname: &str,
    rd: bool,
    tsig: Option<(&TsigKey, u64)>,
) -> (ResponseCode, Vec<Ipv4Addr>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x4142,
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

    sock.send_to(&wire, server).await.unwrap();
    let mut rbuf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT).unwrap();
    let rcode = view.header().flags.rcode();
    let ips = view
        .answers()
        .filter_map(|rr| match rr.rdata() {
            RDataRef::A(ip) => Some(ip),
            _ => None,
        })
        .collect();
    (rcode, ips)
}

fn sim_req(
    destination_ip: Option<IpAddr>,
    qname: &str,
    rd: bool,
    tsig_key: Option<&str>,
) -> SimulationRequest {
    SimulationRequest {
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        destination_ip,
        qname: Name::from_presentation(qname).unwrap(),
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd,
        tsig_key: tsig_key.map(|k| Name::from_presentation(k).unwrap()),
    }
}

fn rcode_from_str(s: &str) -> ResponseCode {
    match s {
        "NOERROR" => ResponseCode::NOERROR,
        "NXDOMAIN" => ResponseCode::NXDOMAIN,
        "REFUSED" => ResponseCode::REFUSED,
        _ => ResponseCode::SERVFAIL,
    }
}

/// Cases 1, 4, 5, 6, 7, 8, and 9 in one realistic multi-view deployment.
#[tokio::test]
async fn simulator_matches_live_udp_across_views_forwarding_policies_tsig_dest_and_lkg() {
    let dir = TempDirGuard::new("multi-view-eq");
    let shared_zone = dir.0.join("shared.zone");
    let override_base_zone = dir.0.join("override-base.zone");
    let override_ops_zone = dir.0.join("override-ops.zone");
    let override_internal_zone = dir.0.join("override-internal.zone");
    let dst_a_zone = dir.0.join("dst-a.zone");
    let dst_b_zone = dir.0.join("dst-b.zone");
    let rpz_path = dir.0.join("ads.rpz");
    let cfg_path = dir.0.join("dnsr.toml");
    let lkg_path = dir.0.join("dnsr-lkg.toml");

    std::fs::write(&shared_zone, zone_text("shared.example.", "192.0.2.10")).unwrap();
    std::fs::write(
        &override_base_zone,
        zone_text("override.example.", "192.0.2.11"),
    )
    .unwrap();
    std::fs::write(
        &override_ops_zone,
        zone_text("override.example.", "10.99.0.11"),
    )
    .unwrap();
    std::fs::write(
        &override_internal_zone,
        zone_text("override.example.", "10.10.0.11"),
    )
    .unwrap();
    std::fs::write(&dst_a_zone, zone_text("dst.example.", "10.1.0.1")).unwrap();
    std::fs::write(&dst_b_zone, zone_text("dst.example.", "10.2.0.2")).unwrap();
    std::fs::write(
        &rpz_path,
        "$TTL 60\n\
         ads.example IN CNAME .\n\
         *.ads.example IN CNAME .\n",
    )
    .unwrap();

    let ip_a = Ipv4Addr::new(198, 51, 100, 10);
    let ip_b = Ipv4Addr::new(198, 51, 100, 20);
    let (up_a, task_a) = spawn_fixed_upstream(ip_a).await;
    let (up_b, task_b) = spawn_fixed_upstream(ip_b).await;

    let ops_secret = b"ops-view-secret-1234567";
    let ops_key = TsigKey::new(
        Name::from_presentation("ops-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        ops_secret.to_vec(),
    )
    .unwrap();
    // Base64 of "ops-view-secret-1234567".
    let ops_secret_b64 = "b3BzLXZpZXctc2VjcmV0LTEyMzQ1Njc=";

    let has_loopback_2 = std::net::UdpSocket::bind("127.0.0.2:0").is_ok();
    let udp_listeners = if has_loopback_2 {
        "[\"127.0.0.1:0\", \"127.0.0.2:0\"]"
    } else {
        "[\"127.0.0.1:0\"]"
    };

    // Case 1: broader `corp.example.` -> upstream-a is deliberately listed BEFORE more specific
    // `ad.corp.example.` -> upstream-b so longest-suffix-first selection is verified end-to-end.
    let toml = format!(
        r#"
schema_version = 1
lkg_state_path = "dnsr-lkg.toml"

[listeners]
udp = {udp_listeners}
tcp = ["127.0.0.1:0"]

[forwarding]
upstreams = ["{up_a}"]
timeout_ms = 500

[forwarding.groups.upstream-a]
upstreams = ["{up_a}"]

[forwarding.groups.upstream-b]
upstreams = ["{up_b}"]

[[forwarding.rules]]
suffix = "corp.example."
group = "upstream-a"

[[forwarding.rules]]
suffix = "ad.corp.example."
group = "upstream-b"

[[zone_sets.common]]
origin = "shared.example."
file = "shared.zone"

[[zone_sets.common]]
origin = "override.example."
file = "override-base.zone"

[policy_sets.rpz_base]
rpz_files = ["ads.rpz"]

[policy_sets.allow_exc]
allowed_domains = ["ok.ads.example."]

[[tsig_keys]]
name = "ops-key."
algorithm = "hmac-sha256"
secret_b64 = "{ops_secret_b64}"

[[views]]
name = "dst_b"
match_destinations = ["127.0.0.2/32"]
zone_sets = ["common"]

[[views.zones]]
origin = "dst.example."
file = "dst-b.zone"

[views.resolution]
recursion = true
resolver_group = "upstream-b"

[[views]]
name = "ops"
match_tsig_keys = ["ops-key."]
zone_sets = ["common"]
policy_sets = ["rpz_base", "allow_exc"]

[[views.zones]]
origin = "override.example."
file = "override-ops.zone"

[[views.zones]]
origin = "dst.example."
file = "dst-a.zone"

[views.resolution]
recursion = true
resolver_group = "upstream-a"
cache_partition = "ops"

[[views]]
name = "internal"
match_clients = ["127.0.0.1/32"]
match_recursive_only = true
zone_sets = ["common"]
policy_sets = ["rpz_base", "allow_exc"]

[[views.zones]]
origin = "override.example."
file = "override-internal.zone"

[[views.zones]]
origin = "dst.example."
file = "dst-a.zone"

[views.resolution]
recursion = true
resolver_group = "upstream-a"
cache_partition = "internal"

[[views]]
name = "public"
default = true
zone_sets = ["common"]

[views.resolution]
recursion = false
"#
    );
    std::fs::write(&cfg_path, &toml).unwrap();

    let cfg = parse_config_str(&toml, &dir.0).unwrap();
    let rt = DnsRuntime::start(cfg.clone()).await.unwrap();
    let udp_1 = *rt
        .local_udp_addrs()
        .iter()
        .find(|a| a.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
        .unwrap();
    let udp_2 = has_loopback_2.then(|| {
        *rt.local_udp_addrs()
            .iter()
            .find(|a| a.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)))
            .unwrap()
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Case 1: Nested conditional forwards (longest suffix wins regardless of rule order).
    let sim_nested = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "login.ad.corp.example.",
        true,
        None,
    ));
    assert_eq!(sim_nested.matched_view.as_deref(), Some("internal"));
    assert_eq!(sim_nested.resolution_mode, "conditional_forward");
    assert_eq!(sim_nested.resolver_group.as_deref(), Some("upstream-b"));
    assert_eq!(
        send_udp_query(udp_1, "login.ad.corp.example.", true, None).await,
        (ResponseCode::NOERROR, vec![ip_b])
    );

    let sim_parent = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "wiki.corp.example.",
        true,
        None,
    ));
    assert_eq!(sim_parent.resolution_mode, "conditional_forward");
    assert_eq!(sim_parent.resolver_group.as_deref(), Some("upstream-a"));
    assert_eq!(
        send_udp_query(udp_1, "wiki.corp.example.", true, None).await,
        (ResponseCode::NOERROR, vec![ip_a])
    );

    // Case 4: Composed [policy_sets] RPZ block + allowlist exception.
    let sim_blk = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "tracker.ads.example.",
        true,
        None,
    ));
    assert_eq!(sim_blk.resolution_mode, "policy_block");
    assert_eq!(sim_blk.rcode, "NXDOMAIN");
    assert_eq!(
        send_udp_query(udp_1, "tracker.ads.example.", true, None).await,
        (ResponseCode::NXDOMAIN, vec![])
    );

    let sim_allow = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "ok.ads.example.",
        true,
        None,
    ));
    assert_eq!(sim_allow.resolution_mode, "forward");
    assert_eq!(
        send_udp_query(udp_1, "ok.ads.example.", true, None).await,
        (ResponseCode::NOERROR, vec![ip_a])
    );

    // Case 5: Per-view recursion = false refuses external RD=1 queries (public view via RD=0? Wait:
    // internal requires RD=1, so use a bogus TSIG key on RD=0 or send to public via RD=0; to test
    // RD=1 on recursion=false view we test in a dedicated sub-runtime below, plus verify RD=0 here).
    let sim_pub_rd0 = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "external.example.",
        false,
        None,
    ));
    assert_eq!(sim_pub_rd0.matched_view.as_deref(), Some("public"));
    assert_eq!(sim_pub_rd0.resolution_mode, "refused");
    assert_eq!(sim_pub_rd0.rcode, "REFUSED");
    assert_eq!(
        send_udp_query(udp_1, "external.example.", false, None).await,
        (rcode_from_str(&sim_pub_rd0.rcode), vec![])
    );

    // Case 6: Shared [zone_sets] + per-view local zone override.
    let sim_shared = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "www.shared.example.",
        true,
        None,
    ));
    assert_eq!(sim_shared.resolution_mode, "authoritative");
    assert_eq!(sim_shared.answers, vec!["192.0.2.10"]);
    assert_eq!(
        send_udp_query(udp_1, "www.shared.example.", true, None).await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(192, 0, 2, 10)])
    );

    let sim_int_ovr = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "www.override.example.",
        true,
        None,
    ));
    assert_eq!(sim_int_ovr.matched_view.as_deref(), Some("internal"));
    assert_eq!(sim_int_ovr.answers, vec!["10.10.0.11"]);
    assert_eq!(
        send_udp_query(udp_1, "www.override.example.", true, None).await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 10, 0, 11)])
    );

    let sim_pub_ovr = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "www.override.example.",
        false,
        None,
    ));
    assert_eq!(sim_pub_ovr.matched_view.as_deref(), Some("public"));
    assert_eq!(sim_pub_ovr.answers, vec!["192.0.2.11"]);
    assert_eq!(
        send_udp_query(udp_1, "www.override.example.", false, None).await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(192, 0, 2, 11)])
    );

    // Case 7: Verified TSIG key matching selects `ops` view.
    let sim_ops = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "www.override.example.",
        true,
        Some("ops-key."),
    ));
    assert_eq!(sim_ops.matched_view.as_deref(), Some("ops"));
    assert_eq!(sim_ops.answers, vec!["10.99.0.11"]);
    assert_eq!(
        send_udp_query(udp_1, "www.override.example.", true, Some((&ops_key, now))).await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 99, 0, 11)])
    );

    // Case 8: Destination IP matching (`127.0.0.2` selects `dst_b`, `127.0.0.1` selects `internal`).
    let sim_dst_b = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
        "www.dst.example.",
        true,
        None,
    ));
    assert_eq!(sim_dst_b.matched_view.as_deref(), Some("dst_b"));
    assert_eq!(sim_dst_b.answers, vec!["10.2.0.2"]);
    if let Some(addr_2) = udp_2 {
        assert_eq!(
            send_udp_query(addr_2, "www.dst.example.", true, None).await,
            (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 2, 0, 2)])
        );
    }

    let sim_dst_a = rt.simulate_query(&sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "www.dst.example.",
        true,
        None,
    ));
    assert_eq!(sim_dst_a.matched_view.as_deref(), Some("internal"));
    assert_eq!(sim_dst_a.answers, vec!["10.1.0.1"]);
    assert_eq!(
        send_udp_query(udp_1, "www.dst.example.", true, None).await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 1, 0, 1)])
    );

    // Case 9a: CompareMode::Effective reports eligible/selected/shadowed accurately.
    let eff_req = sim_req(
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "www.override.example.",
        true,
        Some("ops-key."),
    );
    let eff_rows = rt.compare_all_views_with_mode(&eff_req, CompareMode::Effective);
    assert_eq!(eff_rows.len(), 4);
    assert!(!eff_rows[0].eligible);
    assert!(!eff_rows[0].selected);
    assert!(!eff_rows[0].shadowed);
    assert_eq!(eff_rows[0].view_name, "dst_b");
    assert_eq!(eff_rows[0].match_reason, "destination_mismatch");

    assert!(eff_rows[1].eligible);
    assert!(eff_rows[1].selected);
    assert!(!eff_rows[1].shadowed);
    assert_eq!(eff_rows[1].view_name, "ops");
    assert_eq!(eff_rows[1].answers, vec!["10.99.0.11"]);

    assert!(eff_rows[2].eligible);
    assert!(!eff_rows[2].selected);
    assert!(eff_rows[2].shadowed);
    assert_eq!(eff_rows[2].view_name, "internal");
    assert_eq!(eff_rows[2].answers, vec!["10.10.0.11"]);

    assert!(eff_rows[3].eligible);
    assert!(!eff_rows[3].selected);
    assert!(eff_rows[3].shadowed);
    assert_eq!(eff_rows[3].view_name, "public");
    assert_eq!(eff_rows[3].answers, vec!["192.0.2.11"]);

    // Case 9b: Persist LKG bundle, delete ALL original zone/RPZ files, corrupt primary config,
    // recover offline ValidatedDeployment, and verify zero-FS simulation + CompareMode::Effective
    // + recovered live UDP all match.
    rt.reload_from_config(&cfg).unwrap();
    assert!(lkg_path.is_file());
    rt.shutdown().await;

    std::fs::write(&cfg_path, "schema_version = 999\nBROKEN").unwrap();
    for p in [
        &shared_zone,
        &override_base_zone,
        &override_ops_zone,
        &override_internal_zone,
        &dst_a_zone,
        &dst_b_zone,
        &rpz_path,
    ] {
        std::fs::remove_file(p).unwrap();
    }

    let recovered =
        load_and_compile_with_lkg_fallback(&cfg_path, &lkg_path, None, 1_700_000_000).unwrap();
    assert!(recovered.recovered_from_lkg());

    let offline_sim_blk = simulate_query_for_deployment(
        &recovered,
        &sim_req(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "tracker.ads.example.",
            true,
            None,
        ),
    );
    assert_eq!(offline_sim_blk.resolution_mode, "policy_block");
    assert_eq!(offline_sim_blk.rcode, "NXDOMAIN");

    let offline_eff =
        compare_all_views_with_mode_for_deployment(&recovered, &eff_req, CompareMode::Effective);
    assert_eq!(offline_eff, eff_rows);

    let rt2 = DnsRuntime::start_from_deployment(recovered, None)
        .await
        .unwrap();
    let udp2_1 = *rt2
        .local_udp_addrs()
        .iter()
        .find(|a| a.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
        .unwrap();
    assert_eq!(
        send_udp_query(udp2_1, "tracker.ads.example.", true, None).await,
        (ResponseCode::NXDOMAIN, vec![])
    );
    // SRV-01: LKG strips `tsig_keys` secrets, so after secret-free LKG recovery the
    // TSIG-gated `ops` view fails closed and falls back to the unauthenticated `default` view.
    assert_eq!(
        send_udp_query(udp2_1, "www.override.example.", true, Some((&ops_key, now))).await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 10, 0, 11)])
    );

    rt2.shutdown().await;
    task_a.abort();
    task_b.abort();
}

/// Cases 2, 3, and 5 (RD=1 recursion = false refusal): admission ACLs & default profile fallback.
#[tokio::test]
async fn simulator_matches_live_udp_for_admission_acls_default_profile_and_view_recursion_off() {
    let ip_a = Ipv4Addr::new(198, 51, 100, 10);
    let ip_b = Ipv4Addr::new(198, 51, 100, 20);
    let (up_a, task_a) = spawn_fixed_upstream(ip_a).await;
    let (up_b, task_b) = spawn_fixed_upstream(ip_b).await;

    // Case 2a: authoritative_denied
    {
        let dir = TempDirGuard::new("acl-auth-denied");
        std::fs::write(dir.0.join("a.zone"), zone_text("auth.example.", "10.0.0.1")).unwrap();
        let toml = format!(
            r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up_a}"]
timeout_ms = 500
[access_control]
permitted_authoritative_clients = ["192.0.2.0/24"]
[[views]]
name = "default"
default = true
[[views.zones]]
origin = "auth.example."
file = "a.zone"
"#
        );
        let rt = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
            .await
            .unwrap();
        let udp = rt.local_udp_addrs()[0];
        let sim = rt.simulate_query(&sim_req(None, "www.auth.example.", false, None));
        assert_eq!(sim.resolution_mode, "refused");
        assert_eq!(sim.rcode, "REFUSED");
        assert!(sim.trace.iter().any(|t| t.contains("authoritative_denied")));
        assert_eq!(
            send_udp_query(udp, "www.auth.example.", false, None).await,
            (ResponseCode::REFUSED, vec![])
        );
        rt.shutdown().await;
    }

    // Case 2b: recursion_denied
    {
        let dir = TempDirGuard::new("acl-rec-denied");
        let toml = format!(
            r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up_a}"]
timeout_ms = 500
[access_control]
permitted_recursive_clients = ["192.0.2.0/24"]
[[views]]
name = "default"
default = true
"#
        );
        let rt = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
            .await
            .unwrap();
        let udp = rt.local_udp_addrs()[0];
        let sim = rt.simulate_query(&sim_req(None, "ext.example.", true, None));
        assert_eq!(sim.resolution_mode, "refused");
        assert_eq!(sim.rcode, "REFUSED");
        assert!(sim.trace.iter().any(|t| t.contains("recursion_denied")));
        assert_eq!(
            send_udp_query(udp, "ext.example.", true, None).await,
            (ResponseCode::REFUSED, vec![])
        );
        rt.shutdown().await;
    }

    // Case 2c: unmatched_refused
    {
        let dir = TempDirGuard::new("acl-unmatched-refused");
        let toml = format!(
            r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up_a}"]
timeout_ms = 500
[access_control]
unmatched_client_policy = "refuse"
[[profiles]]
name = "only-lan"
networks = ["192.0.2.0/24"]
"#
        );
        let rt = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
            .await
            .unwrap();
        let udp = rt.local_udp_addrs()[0];
        let sim = rt.simulate_query(&sim_req(None, "ext.example.", true, None));
        assert_eq!(sim.resolution_mode, "refused");
        assert_eq!(sim.rcode, "REFUSED");
        assert!(sim.trace.iter().any(|t| t.contains("unmatched_refused")));
        assert_eq!(
            send_udp_query(udp, "ext.example.", true, None).await,
            (ResponseCode::REFUSED, vec![])
        );
        rt.shutdown().await;
    }

    // Case 3: default profile fallback when no profile CIDR matches.
    {
        let dir = TempDirGuard::new("default-profile-fallback");
        let toml = format!(
            r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up_a}"]
timeout_ms = 500
[forwarding.groups.upstream-b]
upstreams = ["{up_b}"]
[access_control]
default_profile = "fallback"
[[profiles]]
name = "restricted"
networks = ["192.0.2.0/24"]
[[profiles]]
name = "fallback"
networks = ["198.51.100.0/24"]
blocked_domains = ["fallback-blocked.example."]
resolver_group = "upstream-b"
"#
        );
        let rt = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
            .await
            .unwrap();
        let udp = rt.local_udp_addrs()[0];

        let sim_blk = rt.simulate_query(&sim_req(None, "fallback-blocked.example.", true, None));
        assert_eq!(sim_blk.matched_profile.as_deref(), Some("fallback"));
        assert_eq!(sim_blk.resolution_mode, "policy_block");
        assert_eq!(sim_blk.rcode, "NXDOMAIN");
        assert_eq!(
            send_udp_query(udp, "fallback-blocked.example.", true, None).await,
            (ResponseCode::NXDOMAIN, vec![])
        );

        let sim_fwd = rt.simulate_query(&sim_req(None, "allowed.example.", true, None));
        assert_eq!(sim_fwd.matched_profile.as_deref(), Some("fallback"));
        assert_eq!(sim_fwd.resolution_mode, "forward");
        assert_eq!(sim_fwd.resolver_group.as_deref(), Some("upstream-b"));
        assert_eq!(
            send_udp_query(udp, "allowed.example.", true, None).await,
            (ResponseCode::NOERROR, vec![ip_b])
        );
        rt.shutdown().await;
    }

    // Case 5: per-view recursion = false refuses external RD=1 queries.
    {
        let dir = TempDirGuard::new("view-recursion-false-rd1");
        let toml = format!(
            r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up_a}"]
timeout_ms = 500
[[views]]
name = "auth_only"
default = true
[views.resolution]
recursion = false
"#
        );
        let rt = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
            .await
            .unwrap();
        let udp = rt.local_udp_addrs()[0];
        let sim = rt.simulate_query(&sim_req(None, "external.example.", true, None));
        assert_eq!(sim.matched_view.as_deref(), Some("auth_only"));
        assert_eq!(sim.resolution_mode, "refused");
        assert_eq!(sim.rcode, "REFUSED");
        assert!(
            sim.trace
                .iter()
                .any(|t| t.contains("view_recursion_disabled"))
        );
        assert_eq!(
            send_udp_query(udp, "external.example.", true, None).await,
            (ResponseCode::REFUSED, vec![])
        );
        rt.shutdown().await;
    }

    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn compare_effective_selects_named_view_even_when_default_declared_first() {
    let dir = TempDirGuard::new("default-first-effective");
    std::fs::write(
        dir.0.join("default.zone"),
        zone_text("order.example.", "10.0.0.1"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("named.zone"),
        zone_text("order.example.", "10.20.0.1"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("shadowed.zone"),
        zone_text("order.example.", "10.30.0.1"),
    )
    .unwrap();

    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "fallback_default"
default = true

[[views.zones]]
origin = "order.example."
file = "default.zone"

[[views]]
name = "named_match"
match_clients = ["127.0.0.1/32"]

[[views.zones]]
origin = "order.example."
file = "named.zone"

[[views]]
name = "named_shadowed"
match_clients = ["127.0.0.1/32"]

[[views.zones]]
origin = "order.example."
file = "shadowed.zone"
"#;
    let rt = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let udp = rt.local_udp_addrs()[0];
    let req = sim_req(None, "www.order.example.", false, None);

    let sim = rt.simulate_query(&req);
    assert_eq!(sim.matched_view.as_deref(), Some("named_match"));
    assert_eq!(sim.answers, vec!["10.20.0.1"]);
    assert_eq!(
        send_udp_query(udp, "www.order.example.", false, None).await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 20, 0, 1)])
    );

    let rows = rt.compare_all_views_with_mode(&req, CompareMode::Effective);
    assert_eq!(rows.len(), 3);

    assert_eq!(rows[0].view_name, "fallback_default");
    assert!(rows[0].eligible);
    assert!(!rows[0].selected);
    assert!(rows[0].shadowed);
    assert_eq!(rows[0].match_reason, "shadowed_by_named_view");

    assert_eq!(rows[1].view_name, "named_match");
    assert!(rows[1].eligible);
    assert!(rows[1].selected);
    assert!(!rows[1].shadowed);
    assert_eq!(rows[1].match_reason, "first_match");
    assert_eq!(rows[1].answers, vec!["10.20.0.1"]);

    assert_eq!(rows[2].view_name, "named_shadowed");
    assert!(rows[2].eligible);
    assert!(!rows[2].selected);
    assert!(rows[2].shadowed);
    assert_eq!(rows[2].match_reason, "shadowed_by_earlier_view");

    rt.shutdown().await;
}

async fn send_udp_from(
    local_ip: Ipv4Addr,
    server: SocketAddr,
    qname: &str,
    rd: bool,
) -> (ResponseCode, Vec<Ipv4Addr>) {
    let sock = UdpSocket::bind(SocketAddr::from((local_ip, 0)))
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x5253,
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
    sock.send_to(&buf[..qlen], server).await.unwrap();
    let mut rbuf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT).unwrap();
    let ips = view
        .answers()
        .filter_map(|rr| match rr.rdata() {
            RDataRef::A(ip) => Some(ip),
            _ => None,
        })
        .collect();
    (view.header().flags.rcode(), ips)
}

async fn send_tcp_from(
    local_ip: Ipv4Addr,
    server: SocketAddr,
    qname: &str,
    rd: bool,
) -> (ResponseCode, Vec<Ipv4Addr>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind(SocketAddr::from((local_ip, 0))).unwrap();
    let mut stream = sock.connect(server).await.unwrap();
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x5455,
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
    let prefix = (qlen as u16).to_be_bytes();
    stream.write_all(&prefix).await.unwrap();
    stream.write_all(&buf[..qlen]).await.unwrap();
    stream.flush().await.unwrap();
    let mut rprefix = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut rprefix))
        .await
        .unwrap()
        .unwrap();
    let rlen = u16::from_be_bytes(rprefix) as usize;
    let mut rbuf = vec![0u8; rlen];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&rbuf, ResourceLimits::DEFAULT).unwrap();
    let ips = view
        .answers()
        .filter_map(|rr| match rr.rdata() {
            RDataRef::A(ip) => Some(ip),
            _ => None,
        })
        .collect();
    (view.header().flags.rcode(), ips)
}

async fn spawn_counting_upstream(
    counter: std::sync::Arc<AtomicU64>,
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
            let seq = counter.fetch_add(1, Ordering::Relaxed) + 1;
            let ip = Ipv4Addr::new(198, 51, 100, (seq % 250) as u8);
            let qname = q.qname().to_owned_name();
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
            let rr = ResourceRecord::new(qname, RecordClass::IN, Ttl::from_wire(300), RData::A(ip));
            mb.try_push_answer(&rr).unwrap();
            let len = mb.finish().unwrap();
            let _ = sock.send_to(&out[..len], peer).await;
        }
    });
    (addr, task)
}

/// Plain source-only views (no `[views.resolution]`, no `policy_sets`) must appear uniformly in
/// `ResolutionEnvironment.view_contexts` and match identically across offline simulator, live
/// runtime simulator, sync authoritative UDP, and async UDP/TCP pipeline execution.
#[tokio::test]
async fn plain_source_only_views_match_sync_async_offline_and_live_simulators() {
    let can_bind_127_0_0_2 = std::net::UdpSocket::bind("127.0.0.2:0").is_ok();
    let dir = TempDirGuard::new("plain-views-eq");
    std::fs::write(
        dir.0.join("a.zone"),
        zone_text("plain.example.", "10.11.0.1"),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("b.zone"),
        zone_text("plain.example.", "10.22.0.2"),
    )
    .unwrap();

    // 1. Sync authoritative-only runtime (no forwarding).
    let toml_sync = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[[views]]
name = "plain_a"
match_clients = ["127.0.0.1/32"]
[[views.zones]]
origin = "plain.example."
file = "a.zone"
[[views]]
name = "plain_b"
match_clients = ["127.0.0.2/32"]
[[views.zones]]
origin = "plain.example."
file = "b.zone"
"#;
    let dep_sync =
        dnsr_server::compile_deployment(parse_config_str(toml_sync, &dir.0).unwrap(), 0).unwrap();
    assert_eq!(dep_sync.candidate().env.view_contexts.len(), 2);
    let req_a_auth = SimulationRequest {
        client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        destination_ip: None,
        qname: Name::from_presentation("www.plain.example.").unwrap(),
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd: false,
        tsig_key: None,
    };
    let req_b_auth = SimulationRequest {
        client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ..req_a_auth.clone()
    };
    let off_sync_a = simulate_query_for_deployment(&dep_sync, &req_a_auth);
    let off_sync_b = simulate_query_for_deployment(&dep_sync, &req_b_auth);
    assert_eq!(off_sync_a.matched_view.as_deref(), Some("plain_a"));
    assert_eq!(off_sync_b.matched_view.as_deref(), Some("plain_b"));

    let rt_sync = DnsRuntime::start_from_deployment(dep_sync, None)
        .await
        .unwrap();
    assert_eq!(rt_sync.simulate_query(&req_a_auth), off_sync_a);
    assert_eq!(rt_sync.simulate_query(&req_b_auth), off_sync_b);
    let sync_udp = rt_sync.local_udp_addrs()[0];
    let sync_tcp = rt_sync.local_tcp_addrs()[0];
    assert_eq!(
        send_udp_from(
            Ipv4Addr::new(127, 0, 0, 1),
            sync_udp,
            "www.plain.example.",
            false
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 11, 0, 1)])
    );
    assert_eq!(
        send_tcp_from(
            Ipv4Addr::new(127, 0, 0, 1),
            sync_tcp,
            "www.plain.example.",
            false
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 11, 0, 1)])
    );
    if can_bind_127_0_0_2 {
        assert_eq!(
            send_udp_from(
                Ipv4Addr::new(127, 0, 0, 2),
                sync_udp,
                "www.plain.example.",
                false
            )
            .await,
            (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 22, 0, 2)])
        );
        assert_eq!(
            send_tcp_from(
                Ipv4Addr::new(127, 0, 0, 2),
                sync_tcp,
                "www.plain.example.",
                false
            )
            .await,
            (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 22, 0, 2)])
        );
    }
    rt_sync.shutdown().await;

    // 2. Async forwarding-enabled runtime with the same plain views and Refuse admission check.
    let (up_addr, up_task) = spawn_fixed_upstream(Ipv4Addr::new(198, 51, 100, 77)).await;
    let toml_async = format!(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up_addr}"]
timeout_ms = 500
[access_control]
unmatched_client_policy = "refuse"
[[views]]
name = "plain_a"
match_clients = ["127.0.0.1/32"]
[[views.zones]]
origin = "plain.example."
file = "a.zone"
[[views]]
name = "plain_b"
match_clients = ["127.0.0.2/32"]
[[views.zones]]
origin = "plain.example."
file = "b.zone"
"#
    );
    let dep_async =
        dnsr_server::compile_deployment(parse_config_str(&toml_async, &dir.0).unwrap(), 0).unwrap();
    let req_ext_a = SimulationRequest {
        qname: Name::from_presentation("ext.plain.test.").unwrap(),
        rd: true,
        ..req_a_auth.clone()
    };
    let req_ext_b = SimulationRequest {
        client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ..req_ext_a.clone()
    };
    let off_async_a = simulate_query_for_deployment(&dep_async, &req_ext_a);
    let off_async_b = simulate_query_for_deployment(&dep_async, &req_ext_b);
    assert_eq!(off_async_a.matched_view.as_deref(), Some("plain_a"));
    assert_eq!(off_async_a.resolution_mode, "forward");
    assert_eq!(
        off_async_a.cache_partition.as_deref(),
        Some("view::plain_a")
    );
    assert_eq!(off_async_b.matched_view.as_deref(), Some("plain_b"));
    assert_eq!(off_async_b.resolution_mode, "forward");
    assert_eq!(
        off_async_b.cache_partition.as_deref(),
        Some("view::plain_b")
    );

    let rt_async = DnsRuntime::start_from_deployment(dep_async, None)
        .await
        .unwrap();
    let snap = rt_async.active_snapshot();
    // Live pipeline and simulator must share the exact same compiled Arc<ResolutionEnvironment>.
    assert!(std::sync::Arc::ptr_eq(
        &snap.env,
        snap.pipeline.as_ref().unwrap().environment()
    ));
    assert_eq!(snap.env.view_contexts.len(), 2);
    assert_eq!(rt_async.simulate_query(&req_ext_a), off_async_a);
    assert_eq!(rt_async.simulate_query(&req_ext_b), off_async_b);

    let async_udp = rt_async.local_udp_addrs()[0];
    let async_tcp = rt_async.local_tcp_addrs()[0];
    assert_eq!(
        send_udp_from(
            Ipv4Addr::new(127, 0, 0, 1),
            async_udp,
            "www.plain.example.",
            false
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 11, 0, 1)])
    );
    assert_eq!(
        send_udp_from(
            Ipv4Addr::new(127, 0, 0, 1),
            async_udp,
            "ext.plain.test.",
            true
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 77)])
    );
    assert_eq!(
        send_tcp_from(
            Ipv4Addr::new(127, 0, 0, 1),
            async_tcp,
            "ext.plain.test.",
            true
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 77)])
    );
    if can_bind_127_0_0_2 {
        assert_eq!(
            send_udp_from(
                Ipv4Addr::new(127, 0, 0, 2),
                async_udp,
                "www.plain.example.",
                false
            )
            .await,
            (ResponseCode::NOERROR, vec![Ipv4Addr::new(10, 22, 0, 2)])
        );
        assert_eq!(
            send_tcp_from(
                Ipv4Addr::new(127, 0, 0, 2),
                async_tcp,
                "ext.plain.test.",
                true
            )
            .await,
            (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 77)])
        );
    }

    rt_async.shutdown().await;
    up_task.abort();
}

/// Two plain source-only views sharing one default upstream pool must isolate cached answers under
/// `view::<name>`, matching the simulator's reported `cache_partition`.
#[tokio::test]
async fn plain_views_sharing_upstream_isolate_cache_partitions_matching_simulator() {
    if std::net::UdpSocket::bind("127.0.0.2:0").is_err() {
        return;
    }
    let dir = TempDirGuard::new("plain-views-cache-iso");
    std::fs::write(dir.0.join("a.zone"), zone_text("iso.example.", "10.31.0.1")).unwrap();
    std::fs::write(dir.0.join("b.zone"), zone_text("iso.example.", "10.32.0.2")).unwrap();

    let upstream_hits = std::sync::Arc::new(AtomicU64::new(0));
    let (up_addr, up_task) = spawn_counting_upstream(std::sync::Arc::clone(&upstream_hits)).await;
    let toml = format!(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[forwarding]
upstreams = ["{up_addr}"]
timeout_ms = 500
[access_control]
unmatched_client_policy = "allow_forwarding"
[[views]]
name = "plain_a"
match_clients = ["127.0.0.1/32"]
[[views.zones]]
origin = "iso.example."
file = "a.zone"
[[views]]
name = "plain_b"
match_clients = ["127.0.0.2/32"]
[[views.zones]]
origin = "iso.example."
file = "b.zone"
"#
    );
    let dep = dnsr_server::compile_deployment(parse_config_str(&toml, &dir.0).unwrap(), 0).unwrap();
    let req_a = SimulationRequest {
        client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        destination_ip: None,
        qname: Name::from_presentation("shared.upstream.example.").unwrap(),
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd: true,
        tsig_key: None,
    };
    let req_b = SimulationRequest {
        client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ..req_a.clone()
    };
    assert_eq!(
        simulate_query_for_deployment(&dep, &req_a)
            .cache_partition
            .as_deref(),
        Some("view::plain_a")
    );
    assert_eq!(
        simulate_query_for_deployment(&dep, &req_b)
            .cache_partition
            .as_deref(),
        Some("view::plain_b")
    );

    let rt = DnsRuntime::start_from_deployment(dep, None).await.unwrap();
    assert_eq!(
        rt.simulate_query(&req_a).cache_partition.as_deref(),
        Some("view::plain_a")
    );
    assert_eq!(
        rt.simulate_query(&req_b).cache_partition.as_deref(),
        Some("view::plain_b")
    );
    let udp = rt.local_udp_addrs()[0];
    let tcp = rt.local_tcp_addrs()[0];

    // View A misses once -> .1, second query hits cache.
    assert_eq!(
        send_udp_from(
            Ipv4Addr::new(127, 0, 0, 1),
            udp,
            "shared.upstream.example.",
            true
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 1)])
    );
    assert_eq!(
        send_udp_from(
            Ipv4Addr::new(127, 0, 0, 1),
            udp,
            "shared.upstream.example.",
            true
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 1)])
    );
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);

    // View B MUST NOT reuse View A's cached answer -> misses once -> .2, second query hits cache.
    assert_eq!(
        send_udp_from(
            Ipv4Addr::new(127, 0, 0, 2),
            udp,
            "shared.upstream.example.",
            true
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 2)])
    );
    assert_eq!(
        send_udp_from(
            Ipv4Addr::new(127, 0, 0, 2),
            udp,
            "shared.upstream.example.",
            true
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 2)])
    );
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 2);

    // TCP observes the exact same isolated partitions.
    assert_eq!(
        send_tcp_from(
            Ipv4Addr::new(127, 0, 0, 1),
            tcp,
            "shared.upstream.example.",
            true
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 1)])
    );
    assert_eq!(
        send_tcp_from(
            Ipv4Addr::new(127, 0, 0, 2),
            tcp,
            "shared.upstream.example.",
            true
        )
        .await,
        (ResponseCode::NOERROR, vec![Ipv4Addr::new(198, 51, 100, 2)])
    );
    assert_eq!(upstream_hits.load(Ordering::Relaxed), 2);

    rt.shutdown().await;
    up_task.abort();
}
