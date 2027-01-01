//! Live wire interoperability tests between ISC BIND `/usr/bin/dig` and `AuthoritativeServer`.

#![cfg(feature = "server")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::SocketAddr;
use std::process::Command;

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AuthoritativeServer, ServerConfig, ServerHandle,
    ViewRouter,
};
use dnsr_proto::{Name, RecordClass, Serial};
use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};

fn build_test_router() -> ViewRouter {
    let mut zone = String::from(
        "$TTL 300\n\
         @ IN SOA ns1.example.my. hostmaster.example.my. 2026123101 3600 600 86400 120\n\
         @ IN NS ns1.example.my.\n\
         ns1 IN A 192.0.2.1\n\
         a IN A 192.0.2.10\n\
         b IN AAAA 2001:db8::20\n\
         *.wild IN TXT \"wildcard-ok\"\n\
         child.ent IN A 192.0.2.25\n\
         sub IN NS ns1.sub.example.my.\n\
         sub IN DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF\n\
         ns1.sub IN A 198.51.100.1\n\
         dname IN DNAME dest.example.my.\n\
         host.dest IN A 192.0.2.33\n",
    );
    let payload = "x".repeat(80);
    for i in 0..12u8 {
        zone.push_str(&format!("big IN TXT \"rec-{i:02}-{payload}\"\n"));
    }

    let origin = Name::from_presentation("example.my.").unwrap();
    let doc = parse_zone(&zone, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(1, Serial::new(2026123101), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert_or_publish(snap).unwrap();
    ViewRouter::single(AuthoritativeEngine::new(
        catalog,
        AuthoritativeConfig::default(),
    ))
}

async fn bind_shared_port_v4(router: ViewRouter) -> ServerHandle {
    for _ in 0..16 {
        let udp_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr: SocketAddr = udp_probe.local_addr().unwrap();
        drop(udp_probe);
        let cfg = ServerConfig {
            udp_addrs: vec![addr],
            tcp_addrs: vec![addr],
            ..ServerConfig::default()
        };
        if let Ok(srv) = AuthoritativeServer::bind(cfg, router.clone()).await {
            return srv.try_spawn().unwrap();
        }
    }
    panic!("failed to bind shared IPv4 UDP/TCP loopback port for dig interop");
}

async fn run_dig(args: Vec<String>) -> String {
    tokio::task::spawn_blocking(move || {
        let out = Command::new("dig")
            .args(&args)
            .output()
            .expect("failed to execute /usr/bin/dig");
        assert!(
            out.status.success(),
            "dig exited with {:?}\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
    .await
    .unwrap()
}

fn header_flags(output: &str) -> Vec<&str> {
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix(";; flags: ")
            && let Some((flag_str, _)) = rest.split_once(';')
        {
            return flag_str.split_ascii_whitespace().collect();
        }
    }
    Vec::new()
}

fn section_lines<'a>(output: &'a str, title: &str) -> Vec<&'a str> {
    let marker = format!(";; {title}:");
    let mut active = false;
    let mut lines = Vec::new();
    for line in output.lines() {
        if line == marker {
            active = true;
            continue;
        }
        if active {
            if line.trim().is_empty() || line.starts_with(";;") {
                break;
            }
            lines.push(line);
        }
    }
    lines
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires external dig binary; run with --run-ignored all"]
async fn dig_authoritative_exact_wildcard_negative_and_refused() {
    let handle = bind_shared_port_v4(build_test_router()).await;
    let port = handle.local_udp_addrs()[0].port().to_string();

    // Exact A.
    let out_a = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "a.example.my.".into(),
        "A".into(),
    ])
    .await;
    assert!(out_a.contains("status: NOERROR"), "{out_a}");
    let flags_a = header_flags(&out_a);
    assert!(flags_a.contains(&"qr") && flags_a.contains(&"aa"));
    assert!(!flags_a.contains(&"ra"));
    assert!(
        section_lines(&out_a, "ANSWER SECTION")
            .iter()
            .any(|l| l.contains("192.0.2.10")),
        "{out_a}"
    );

    // Exact AAAA.
    let out_aaaa = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "b.example.my.".into(),
        "AAAA".into(),
    ])
    .await;
    assert!(out_aaaa.contains("status: NOERROR"), "{out_aaaa}");
    assert!(
        section_lines(&out_aaaa, "ANSWER SECTION")
            .iter()
            .any(|l| l.contains("2001:db8::20")),
        "{out_aaaa}"
    );

    // Wildcard synthesis.
    let out_w = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "hit.wild.example.my.".into(),
        "TXT".into(),
    ])
    .await;
    assert!(out_w.contains("status: NOERROR"), "{out_w}");
    assert!(header_flags(&out_w).contains(&"aa"));
    assert!(
        section_lines(&out_w, "ANSWER SECTION")
            .iter()
            .any(|l| l.starts_with("hit.wild.example.my.") && l.contains("wildcard-ok")),
        "{out_w}"
    );

    // ENT NoData.
    let out_ent = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "ent.example.my.".into(),
        "A".into(),
    ])
    .await;
    assert!(out_ent.contains("status: NOERROR"), "{out_ent}");
    assert!(out_ent.contains("ANSWER: 0"), "{out_ent}");
    assert!(
        section_lines(&out_ent, "AUTHORITY SECTION")
            .iter()
            .any(|l| l.contains("\tSOA\t")),
        "{out_ent}"
    );

    // NXDOMAIN.
    let out_nx = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "missing.example.my.".into(),
        "A".into(),
    ])
    .await;
    assert!(out_nx.contains("status: NXDOMAIN"), "{out_nx}");
    assert!(header_flags(&out_nx).contains(&"aa"));
    assert!(
        section_lines(&out_nx, "AUTHORITY SECTION")
            .iter()
            .any(|l| l.contains("\tSOA\t")),
        "{out_nx}"
    );

    // Out-of-zone REFUSED.
    let out_ref = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port,
        "outside.org.".into(),
        "A".into(),
    ])
    .await;
    assert!(out_ref.contains("status: REFUSED"), "{out_ref}");
    let flags_ref = header_flags(&out_ref);
    assert!(!flags_ref.contains(&"aa"));
    assert!(!flags_ref.contains(&"ra"));

    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires external dig binary; run with --run-ignored all"]
async fn dig_delegation_glue_dname_and_edns_badvers() {
    let handle = bind_shared_port_v4(build_test_router()).await;
    let port = handle.local_udp_addrs()[0].port().to_string();

    // Delegation referral with glue.
    let out_del = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "www.sub.example.my.".into(),
        "A".into(),
    ])
    .await;
    assert!(out_del.contains("status: NOERROR"), "{out_del}");
    assert!(!header_flags(&out_del).contains(&"aa"));
    assert!(
        section_lines(&out_del, "AUTHORITY SECTION")
            .iter()
            .any(|l| l.contains("\tNS\t")),
        "{out_del}"
    );
    assert!(
        section_lines(&out_del, "ADDITIONAL SECTION")
            .iter()
            .any(|l| l.contains("198.51.100.1")),
        "{out_del}"
    );

    // Authoritative DS at delegation cut.
    let out_ds = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "sub.example.my.".into(),
        "DS".into(),
    ])
    .await;
    assert!(out_ds.contains("status: NOERROR"), "{out_ds}");
    assert!(header_flags(&out_ds).contains(&"aa"));
    assert!(
        section_lines(&out_ds, "ANSWER SECTION")
            .iter()
            .any(|l| l.contains("\tDS\t")),
        "{out_ds}"
    );

    // DNAME synthesis + CNAME + target A.
    let out_dn = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "host.dname.example.my.".into(),
        "A".into(),
    ])
    .await;
    assert!(out_dn.contains("status: NOERROR"), "{out_dn}");
    assert!(header_flags(&out_dn).contains(&"aa"));
    let ans_dn = section_lines(&out_dn, "ANSWER SECTION");
    assert!(ans_dn.iter().any(|l| l.contains("\tDNAME\t")), "{out_dn}");
    assert!(ans_dn.iter().any(|l| l.contains("\tCNAME\t")), "{out_dn}");
    assert!(ans_dn.iter().any(|l| l.contains("192.0.2.33")), "{out_dn}");

    // EDNS(0) DO=1 and udp=1232.
    let out_edns = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "+edns=0".into(),
        "+dnssec".into(),
        "+bufsize=1232".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "a.example.my.".into(),
        "A".into(),
    ])
    .await;
    assert!(
        out_edns.contains("EDNS: version: 0, flags: do; udp: 1232"),
        "{out_edns}"
    );

    // EDNS version 1 -> BADVERS triggers automatic RFC 6891 version negotiation retry.
    let out_bv = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "+edns=1".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "a.example.my.".into(),
        "A".into(),
    ])
    .await;
    assert!(
        out_bv.contains("BADVERS, retrying with EDNS version 0."),
        "{out_bv}"
    );
    assert!(out_bv.contains("status: NOERROR"), "{out_bv}");
    assert!(out_bv.contains("EDNS: version: 0"), "{out_bv}");

    // With +noednsnego, raw status: BADVERS is returned directly.
    let out_bv_raw = run_dig(vec![
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "+edns=1".into(),
        "+noednsnego".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port,
        "a.example.my.".into(),
        "A".into(),
    ])
    .await;
    assert!(out_bv_raw.contains("status: BADVERS"), "{out_bv_raw}");

    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires external dig binary; run with --run-ignored all"]
async fn dig_udp_truncation_automatic_tcp_fallback_and_tcp_keepopen() {
    let handle = bind_shared_port_v4(build_test_router()).await;
    let port = handle.local_udp_addrs()[0].port().to_string();

    // Large TXT response (> 512 bytes) without EDNS triggers TC=1 -> automatic TCP retry.
    let out_tc = run_dig(vec![
        "+noedns".into(),
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port.clone(),
        "big.example.my.".into(),
        "TXT".into(),
    ])
    .await;
    assert!(
        out_tc.contains("Truncated, retrying in TCP mode"),
        "{out_tc}"
    );
    assert!(out_tc.contains("status: NOERROR"), "{out_tc}");
    assert_eq!(
        section_lines(&out_tc, "ANSWER SECTION").len(),
        12,
        "{out_tc}"
    );

    // Persistent TCP (+tcp +keepopen) serving two queries in one connection.
    let out_tcp = run_dig(vec![
        "+tcp".into(),
        "+keepopen".into(),
        "+norecurse".into(),
        "+tries=1".into(),
        "+time=2".into(),
        "@127.0.0.1".into(),
        "-p".into(),
        port,
        "a.example.my.".into(),
        "A".into(),
        "b.example.my.".into(),
        "AAAA".into(),
    ])
    .await;
    assert_eq!(out_tcp.matches("status: NOERROR").count(), 2, "{out_tcp}");
    assert!(out_tcp.contains("192.0.2.10"), "{out_tcp}");
    assert!(out_tcp.contains("2001:db8::20"), "{out_tcp}");

    handle.shutdown().await;
}
