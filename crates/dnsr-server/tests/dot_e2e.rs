//! End-to-end loopback tests for RFC 7858 DNS-over-TLS (`DoT`) listener in `DnsRuntime`
//! including strict SNI verification and zero-downtime atomic certificate reload.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dnsr_net::{TlsClientConfig, TlsTransport};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RDataRef, RecordClass, RecordType,
    ResourceLimits, ResponseCode, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!(
            "dnsr-dot-e2e-{tag}-{}-{}",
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

fn write_self_signed(dir: &std::path::Path, san: &str) -> Vec<u8> {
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
    std::fs::write(dir.join("server.crt"), cert_pem.as_bytes()).unwrap();
    std::fs::write(dir.join("server.key"), key_pem.as_bytes()).unwrap();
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

#[tokio::test]
async fn dot_listener_serves_queries_enforces_sni_and_reloads_certs_atomically() {
    let dir = TempDirGuard::new("main");
    std::fs::write(
        dir.0.join("corp.example.zone"),
        "$TTL 300\n\
         @ IN SOA ns1.corp.example. hm.corp.example. 1 60 15 3600 60\n\
         @ IN NS ns1.corp.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.88\n",
    )
    .unwrap();
    let cert1_pem = write_self_signed(&dir.0, "dns.corp.example");

    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
dot = ["127.0.0.1:0"]
dot_cert_file = "server.crt"
dot_key_file = "server.key"

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "corp.example."
file = "corp.example.zone"
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let dot_addr = runtime.local_dot_addrs()[0];
    let query = build_query(0x5511, "www.corp.example.");

    // 1. Trusted SNI succeeds and returns 192.0.2.88.
    let mut c1 = TlsClientConfig::new("dns.corp.example");
    c1.custom_ca_pem = Some(cert1_pem.clone());
    let client1 = TlsTransport::new(&c1).unwrap();
    let raw1 = client1
        .exchange_tls(dot_addr, &query, Duration::from_secs(2))
        .await
        .unwrap();
    let v1 = MessageView::parse(&raw1, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v1.header().flags.rcode(), ResponseCode::NOERROR);
    let ip1 = v1.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(ip) => Some(ip),
        _ => None,
    });
    assert_eq!(ip1, Some(Ipv4Addr::new(192, 0, 2, 88)));

    // 2. Wrong SNI hostname fails strict certificate verification.
    let mut wrong = TlsClientConfig::new("wrong.example");
    wrong.custom_ca_pem = Some(cert1_pem);
    let bad_client = TlsTransport::new(&wrong).unwrap();
    assert!(
        bad_client
            .exchange_tls(dot_addr, &query, Duration::from_secs(2))
            .await
            .is_err()
    );

    // 3. Rotate cert/key files to dns2.corp.example and hot-reload atomically.
    let cert2_pem = write_self_signed(&dir.0, "dns2.corp.example");
    let cfg2 = parse_config_str(toml, &dir.0).unwrap();
    runtime.reload_from_config(&cfg2).unwrap();

    // Old SNI fails against the newly loaded cert; new SNI succeeds.
    assert!(
        client1
            .exchange_tls(dot_addr, &query, Duration::from_secs(2))
            .await
            .is_err()
    );
    let mut c2 = TlsClientConfig::new("dns2.corp.example");
    c2.custom_ca_pem = Some(cert2_pem);
    let client2 = TlsTransport::new(&c2).unwrap();
    let raw2 = client2
        .exchange_tls(dot_addr, &query, Duration::from_secs(2))
        .await
        .unwrap();
    let v2 = MessageView::parse(&raw2, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v2.header().flags.rcode(), ResponseCode::NOERROR);

    runtime.shutdown().await;
}
