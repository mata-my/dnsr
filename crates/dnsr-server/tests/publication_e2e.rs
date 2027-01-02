//! End-to-end tests for Cycle 7 Unit C7-1:
//! 1. Strictly monotonic `publication_revision` and unique, never-reused `content_revision`
//!    across interleaved dynamic updates, config reloads, secondary publishes, and rollback.
//! 2. Two-phase atomic DoT + DoH TLS certificate reload (neither listener changes if either cert
//!    fails validation; both switch atomically when both succeed).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{AxfrServePolicy, build_update_message};
use dnsr_dnssec::{TsigAlgorithm, TsigKey};
use dnsr_net::{TlsClientConfig, TlsTransport};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use dnsr_zone::encode_base64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "dnsr-pub-e2e-{tag}-{}-{}",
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

fn write_cert_pair(dir: &Path, stem: &str, san: &str) -> Vec<u8> {
    let rng = cyphr_core::OsCsprng;
    let ca = cyphr_pki::ClusterCa::generate(
        "dnsr test CA",
        cyphr_keys::KeyAlgorithm::EcdsaP256,
        1_700_000_000,
        2_524_521_600,
        &rng,
    )
    .unwrap();
    let req = cyphr_pki::LeafCertRequest::new(san, 1_700_000_000, 2_524_521_600)
        .with_dns_san(san)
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
    std::fs::write(dir.join(format!("{stem}.crt")), cert_pem.as_bytes()).unwrap();
    std::fs::write(dir.join(format!("{stem}.key")), key_pem.as_bytes()).unwrap();
    ca_pem.into_bytes()
}

fn build_query(id: u16, qname: &str) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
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
    buf[..len].to_vec()
}

fn encode_base64url_no_pad(bytes: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = bytes.get(i + 1).copied();
        let b2 = bytes.get(i + 2).copied();
        let v0 = usize::from(b0 >> 2);
        let v1 = usize::from(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4));
        let v2 = usize::from(((b1.unwrap_or(0) & 0x0F) << 2) | (b2.unwrap_or(0) >> 6));
        let v3 = usize::from(b2.unwrap_or(0) & 0x3F);
        out.push(char::from(ALPHA[v0]));
        out.push(char::from(ALPHA[v1]));
        if b1.is_some() {
            out.push(char::from(ALPHA[v2]));
        }
        if b2.is_some() {
            out.push(char::from(ALPHA[v3]));
        }
        i += 3;
    }
    out
}

async fn send_signed_update(server: SocketAddr, key: &TsigKey, owner: &str, txt: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let zone = Name::from_presentation("dyn.example.").unwrap();
    let txt_wire = {
        let b = txt.as_bytes();
        let mut w = Vec::with_capacity(1 + b.len());
        w.push(u8::try_from(b.len()).unwrap());
        w.extend_from_slice(b);
        dnsr_proto::Txt::from_wire(&w).unwrap()
    };
    let rr = ResourceRecord::new(
        Name::from_presentation(owner).unwrap(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::TXT(txt_wire),
    );
    let signed = build_update_message(0x3344, &zone, &[], &[rr], Some((key, now))).unwrap();

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&signed, server).await.unwrap();
    let mut resp = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), sock.recv_from(&mut resp))
        .await
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&resp[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
}

#[tokio::test]
async fn revision_allocator_is_strictly_monotonic_and_never_reuses_content_revision() {
    let pri_dir = TempDirGuard::new("pri");
    let sec_dir = TempDirGuard::new("sec");
    let pri_zone = pri_dir.0.join("sync.example.zone");
    std::fs::write(
        &pri_zone,
        "$TTL 300\n\
         @ IN SOA ns1.sync.example. hm.sync.example. 1 60 15 3600 60\n\
         @ IN NS ns1.sync.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.1\n",
    )
    .unwrap();
    let pri_cfg = parse_config_str(
        r#"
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
"#,
        &pri_dir.0,
    )
    .unwrap();
    let primary = DnsRuntime::start_with_axfr(
        pri_cfg,
        Some(AxfrServePolicy::new(
            vec!["127.0.0.1/32".parse().unwrap()],
            None,
        )),
    )
    .await
    .unwrap();
    let pri_tcp = primary.local_tcp_addrs()[0];

    let secret = b"pub-coord-secret-key-0123456789";
    let secret_b64 = encode_base64(secret);
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        secret.to_vec(),
    )
    .unwrap();

    let dyn_zone = sec_dir.0.join("dyn.example.zone");
    let write_dyn = |serial: u32, ip_last: u8| {
        std::fs::write(
            &dyn_zone,
            format!(
                "$TTL 300\n\
                 @ IN SOA ns1.dyn.example. hm.dyn.example. {serial} 60 15 3600 60\n\
                 @ IN NS ns1.dyn.example.\n\
                 ns1 IN A 127.0.0.1\n\
                 app IN A 192.0.2.{ip_last}\n"
            ),
        )
        .unwrap();
    };
    write_dyn(1, 10);

    let sec_toml = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [[views]]\n\
         name = \"default\"\n\
         default = true\n\
         [[views.zones]]\n\
         origin = \"dyn.example.\"\n\
         file = \"dyn.example.zone\"\n\
         [[update_acls]]\n\
         zone = \"dyn.example.\"\n\
         key_name = \"dyn-key.\"\n\
         tsig_algorithm = \"hmac-sha256\"\n\
         tsig_secret_b64 = \"{secret_b64}\"\n\
         scope = \"zonesub\"\n\
         [[secondary_zones]]\n\
         origin = \"sync.example.\"\n\
         primaries = [\"{pri_tcp}\"]\n\
         storage_dir = \"sec-store\"\n\
         refresh_override_secs = 1\n"
    );
    let runtime = DnsRuntime::start(parse_config_str(&sec_toml, &sec_dir.0).unwrap())
        .await
        .unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];

    let mut seen_content_revs: BTreeSet<u64> = BTreeSet::new();
    let mut prev_pub = runtime.publication_revision();
    let c0 = runtime.content_revision();
    seen_content_revs.insert(c0);

    // Wait for initial secondary sync to allocate a fresh content_revision.
    let mut synced = false;
    for _ in 0..40 {
        if runtime.publication_revision() > prev_pub {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(synced, "secondary sync did not publish");
    let pub_sec = runtime.publication_revision();
    let c_sec = runtime.content_revision();
    assert!(pub_sec > prev_pub);
    assert!(
        seen_content_revs.insert(c_sec),
        "secondary reused content_revision {c_sec}"
    );
    prev_pub = pub_sec;

    // Step 1: Dynamic update.
    send_signed_update(udp_addr, &key, "a.dyn.example.", "v1").await;
    let pub_u1 = runtime.publication_revision();
    let c_u1 = runtime.content_revision();
    assert!(pub_u1 > prev_pub);
    assert!(
        seen_content_revs.insert(c_u1),
        "update 1 reused content_revision {c_u1}"
    );
    prev_pub = pub_u1;

    // Step 2: Config reload.
    write_dyn(2, 20);
    runtime
        .reload_from_config(&parse_config_str(&sec_toml, &sec_dir.0).unwrap())
        .unwrap();
    let pub_r1 = runtime.publication_revision();
    let c_r1 = runtime.content_revision();
    assert!(pub_r1 > prev_pub);
    assert!(
        seen_content_revs.insert(c_r1),
        "reload 1 reused content_revision {c_r1}"
    );
    prev_pub = pub_r1;

    // Step 3: Rollback restores c_u1 while advancing publication_revision.
    let rb = runtime.rollback().unwrap();
    assert!(rb.publication_revision > prev_pub);
    assert_eq!(rb.content_revision, c_u1);
    prev_pub = rb.publication_revision;

    // Step 4: Dynamic update after rollback MUST NOT reuse c_r1 or any prior content_revision.
    send_signed_update(udp_addr, &key, "b.dyn.example.", "v2").await;
    let pub_u2 = runtime.publication_revision();
    let c_u2 = runtime.content_revision();
    assert!(pub_u2 > prev_pub);
    assert!(
        c_u2 > c_r1,
        "post-rollback update content_rev {c_u2} must exceed {c_r1}"
    );
    assert!(
        seen_content_revs.insert(c_u2),
        "update 2 reused content_revision {c_u2}"
    );
    prev_pub = pub_u2;

    // Step 5: Config reload after post-rollback dynamic update MUST allocate strictly higher rev.
    write_dyn(3, 30);
    runtime
        .reload_from_config(&parse_config_str(&sec_toml, &sec_dir.0).unwrap())
        .unwrap();
    let pub_r2 = runtime.publication_revision();
    let c_r2 = runtime.content_revision();
    assert!(pub_r2 > prev_pub);
    assert!(c_r2 > c_u2);
    assert!(
        seen_content_revs.insert(c_r2),
        "reload 2 reused content_revision {c_r2}"
    );

    runtime.shutdown().await;
    primary.shutdown().await;
}

async fn check_dot_sni(addr: SocketAddr, san: &str, ca_pem: &[u8]) -> bool {
    let mut cfg = TlsClientConfig::new(san);
    cfg.custom_ca_pem = Some(ca_pem.to_vec());
    let client = TlsTransport::new(&cfg).unwrap();
    let q = build_query(0x4411, "www.tls.example.");
    client
        .exchange_tls(addr, &q, Duration::from_secs(2))
        .await
        .is_ok()
}

async fn check_doh_sni(addr: SocketAddr, san: &str, ca_pem: &[u8]) -> bool {
    let mut cfg = TlsClientConfig::new(san);
    cfg.custom_ca_pem = Some(ca_pem.to_vec());
    let client = TlsTransport::new(&cfg).unwrap();
    let Ok(mut stream) = client.connect_tls(addr, Duration::from_secs(2)).await else {
        return false;
    };
    let q = build_query(0x4412, "www.tls.example.");
    let req = format!(
        "GET /dns-query?dns={} HTTP/1.1\r\nHost: {san}\r\nConnection: close\r\n\r\n",
        encode_base64url_no_pad(&q)
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let _ = stream.flush().await;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    raw.starts_with(b"HTTP/1.1 200 OK")
}

#[tokio::test]
async fn two_phase_dot_and_doh_cert_reload_is_all_or_nothing() {
    let dir = TempDirGuard::new("tls-2pc");
    std::fs::write(
        dir.0.join("tls.example.zone"),
        "$TTL 60\n\
         @ IN SOA ns1.tls.example. hm.tls.example. 1 60 15 3600 60\n\
         @ IN NS ns1.tls.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.55\n",
    )
    .unwrap();

    let dot_v1 = write_cert_pair(&dir.0, "dot", "dot-v1.tls.example");
    let doh_v1 = write_cert_pair(&dir.0, "doh", "doh-v1.tls.example");

    let toml = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
dot = ["127.0.0.1:0"]
dot_cert_file = "dot.crt"
dot_key_file = "dot.key"
[listeners.doh]
listen = "127.0.0.1:0"
path = "/dns-query"
cert_pem = "doh.crt"
key_pem = "doh.key"
[[views]]
name = "default"
default = true
[[views.zones]]
origin = "tls.example."
file = "tls.example.zone"
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
    let dot_addr = runtime.local_dot_addrs()[0];
    let doh_addr = runtime.local_doh_addr().unwrap();

    assert!(check_dot_sni(dot_addr, "dot-v1.tls.example", &dot_v1).await);
    assert!(check_doh_sni(doh_addr, "doh-v1.tls.example", &doh_v1).await);

    // Case (a): Valid new DoT cert + corrupted DoH cert -> reject, BOTH stay on v1.
    let dot_v2 = write_cert_pair(&dir.0, "dot", "dot-v2.tls.example");
    std::fs::write(dir.0.join("doh.crt"), b"NOT A VALID PEM").unwrap();
    assert!(runtime.reload_from_config(&cfg).is_err());
    assert!(check_dot_sni(dot_addr, "dot-v1.tls.example", &dot_v1).await);
    assert!(!check_dot_sni(dot_addr, "dot-v2.tls.example", &dot_v2).await);
    assert!(check_doh_sni(doh_addr, "doh-v1.tls.example", &doh_v1).await);

    // Case (b): Corrupted DoT cert + valid new DoH cert -> reject, BOTH stay on v1.
    std::fs::write(dir.0.join("dot.crt"), b"NOT A VALID PEM").unwrap();
    let doh_v2 = write_cert_pair(&dir.0, "doh", "doh-v2.tls.example");
    assert!(runtime.reload_from_config(&cfg).is_err());
    assert!(check_dot_sni(dot_addr, "dot-v1.tls.example", &dot_v1).await);
    assert!(check_doh_sni(doh_addr, "doh-v1.tls.example", &doh_v1).await);
    assert!(!check_doh_sni(doh_addr, "doh-v2.tls.example", &doh_v2).await);

    // Case (c): Valid new certs for BOTH DoT and DoH -> commit atomically.
    let dot_v3 = write_cert_pair(&dir.0, "dot", "dot-v3.tls.example");
    let doh_v3 = write_cert_pair(&dir.0, "doh", "doh-v3.tls.example");
    runtime.reload_from_config(&cfg).unwrap();
    assert!(check_dot_sni(dot_addr, "dot-v3.tls.example", &dot_v3).await);
    assert!(check_doh_sni(doh_addr, "doh-v3.tls.example", &doh_v3).await);

    runtime.shutdown().await;
}

async fn query_udp_raw(server: SocketAddr, qname: &str, qtype: RecordType) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x5511,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation(qname).unwrap(),
        qtype,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut resp = [0u8; 2048];
    let mut received = None;
    for _ in 0..5 {
        sock.send_to(&buf[..len], server).await.unwrap();
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut resp)).await
        {
            received = Some(n);
            break;
        }
    }
    let n = received.expect("timed out waiting for UDP response in publication_e2e");
    resp[..n].to_vec()
}

#[tokio::test]
async fn deployment_rollback_reverts_config_and_policy_while_preserving_dynamic_and_secondary() {
    let pri_dir = TempDirGuard::new("deprb-pri");
    let sec_dir = TempDirGuard::new("deprb-sec");

    let pri_zone = pri_dir.0.join("sync.example.zone");
    std::fs::write(
        &pri_zone,
        "$TTL 300\n\
         @ IN SOA ns1.sync.example. hm.sync.example. 1 60 15 3600 60\n\
         @ IN NS ns1.sync.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.1\n",
    )
    .unwrap();
    let pri_cfg = parse_config_str(
        r#"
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
"#,
        &pri_dir.0,
    )
    .unwrap();
    let primary = DnsRuntime::start_with_axfr(
        pri_cfg,
        Some(AxfrServePolicy::new(
            vec!["127.0.0.1/32".parse().unwrap()],
            None,
        )),
    )
    .await
    .unwrap();
    let pri_tcp = primary.local_tcp_addrs()[0];

    let secret = b"deprb-coord-secret-key-01234567";
    let secret_b64 = encode_base64(secret);
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        secret.to_vec(),
    )
    .unwrap();

    std::fs::write(
        sec_dir.0.join("dyn.example.zone"),
        "$TTL 300\n\
         @ IN SOA ns1.dyn.example. hm.dyn.example. 1 60 15 3600 60\n\
         @ IN NS ns1.dyn.example.\n\
         ns1 IN A 127.0.0.1\n",
    )
    .unwrap();
    std::fs::write(sec_dir.0.join("empty.rpz"), "").unwrap();
    std::fs::write(
        sec_dir.0.join("block.rpz"),
        "blocked.corp.example CNAME .\n",
    )
    .unwrap();

    let cfg_toml = |rpz_file: &str| {
        format!(
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             tcp = [\"127.0.0.1:0\"]\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"dyn.example.\"\n\
             file = \"dyn.example.zone\"\n\
             [[profiles]]\n\
             name = \"default\"\n\
             networks = [\"127.0.0.1/32\"]\n\
             rpz_file = \"{rpz_file}\"\n\
             [[update_acls]]\n\
             zone = \"dyn.example.\"\n\
             key_name = \"dyn-key.\"\n\
             tsig_algorithm = \"hmac-sha256\"\n\
             tsig_secret_b64 = \"{secret_b64}\"\n\
             scope = \"zonesub\"\n\
             [[secondary_zones]]\n\
             origin = \"sync.example.\"\n\
             primaries = [\"{pri_tcp}\"]\n\
             storage_dir = \"sec-store\"\n\
             refresh_override_secs = 1\n"
        )
    };

    // Deploy Config A (empty RPZ, config_revision == 1).
    let cfg_a = parse_config_str(&cfg_toml("empty.rpz"), &sec_dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg_a).await.unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];
    assert_eq!(runtime.config_revision(), 1);
    assert!(!runtime.has_previous_deployment());

    // Wait for initial secondary sync (serial 1).
    let pub_boot = runtime.publication_revision();
    let mut synced = false;
    for _ in 0..40 {
        if runtime.publication_revision() > pub_boot {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(synced);
    assert_eq!(runtime.config_revision(), 1);

    // Deploy Config B (blocks blocked.corp.example., config_revision == 2).
    let cfg_b = parse_config_str(&cfg_toml("block.rpz"), &sec_dir.0).unwrap();
    runtime.reload_from_config(&cfg_b).unwrap();
    assert_eq!(runtime.config_revision(), 2);
    assert!(runtime.has_previous_deployment());
    let blocked_raw = query_udp_raw(udp_addr, "blocked.corp.example.", RecordType::A).await;
    let blocked_view = MessageView::parse(&blocked_raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(blocked_view.header().flags.rcode(), ResponseCode::NXDOMAIN);

    // Apply DHCP dynamic UPDATE (config_revision stays 2).
    let pub_before_upd = runtime.publication_revision();
    let content_before_upd = runtime.content_revision();
    send_signed_update(udp_addr, &key, "dhcp-host.dyn.example.", "lease-42").await;
    assert_eq!(runtime.config_revision(), 2);
    assert!(runtime.publication_revision() > pub_before_upd);
    assert!(runtime.content_revision() > content_before_upd);

    // Apply secondary zone refresh (serial 2; config_revision stays 2).
    std::fs::write(
        &pri_zone,
        "$TTL 300\n\
         @ IN SOA ns1.sync.example. hm.sync.example. 2 60 15 3600 60\n\
         @ IN NS ns1.sync.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.99\n",
    )
    .unwrap();
    primary
        .reload_from_config(
            &parse_config_str(
                r#"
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
"#,
                &pri_dir.0,
            )
            .unwrap(),
        )
        .unwrap();
    let pub_before_sec = runtime.publication_revision();
    let mut refreshed = false;
    for _ in 0..60 {
        if runtime.publication_revision() > pub_before_sec {
            refreshed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(refreshed, "secondary serial 2 did not refresh");
    assert_eq!(runtime.config_revision(), 2);
    let content_before_rb = runtime.content_revision();
    let pub_before_rb = runtime.publication_revision();

    // Roll back deployment ONLY: config/policy reverts to A (config_revision == 1),
    // while BOTH DHCP dynamic record AND secondary serial 2 remain live!
    let rb_pub = runtime.rollback_deployment().unwrap();
    assert!(rb_pub > pub_before_rb);
    assert_eq!(runtime.config_revision(), 1);
    assert!(
        runtime.content_revision() > content_before_rb,
        "merged composite state must allocate a fresh content_revision"
    );

    // Policy from Config B (NXDOMAIN on blocked.corp.example.) is gone.
    let unblocked_raw = query_udp_raw(udp_addr, "blocked.corp.example.", RecordType::A).await;
    let unblocked_view = MessageView::parse(&unblocked_raw, ResourceLimits::DEFAULT).unwrap();
    assert_ne!(
        unblocked_view.header().flags.rcode(),
        ResponseCode::NXDOMAIN
    );

    // DHCP dynamic TXT record survives deployment rollback.
    let dyn_raw = query_udp_raw(udp_addr, "dhcp-host.dyn.example.", RecordType::TXT).await;
    let dyn_view = MessageView::parse(&dyn_raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(dyn_view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(dyn_view.answers().count(), 1);

    // Refreshed secondary serial 2 A record (192.0.2.99) survives deployment rollback.
    let sec_raw = query_udp_raw(udp_addr, "www.sync.example.", RecordType::A).await;
    let sec_view = MessageView::parse(&sec_raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(sec_view.header().flags.rcode(), ResponseCode::NOERROR);
    let sec_ip = sec_view.answers().next().unwrap().rdata();
    assert!(matches!(
        sec_ip,
        dnsr_proto::RDataRef::A(ip) if ip == std::net::Ipv4Addr::new(192, 0, 2, 99)
    ));

    runtime.shutdown().await;
    primary.shutdown().await;
}
