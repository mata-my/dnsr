//! End-to-end loopback tests for encrypted forwarding upstreams: a forwarding `DnsRuntime`
//! resolving through another `DnsRuntime`'s DoT and DoH listeners, with failover from a dead TLS
//! upstream and rejection of a certificate issued for another name.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
#[cfg(not(windows))]
use std::time::Instant;

use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RDataRef, RecordClass, RecordType,
    ResourceLimits, ResponseCode, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use tokio::net::UdpSocket;

const UPSTREAM_NAME: &str = "upstream.test";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!(
            "dnsr-enc-upstream-e2e-{tag}-{}-{}",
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

/// Starts an authoritative runtime for `e2e.test.` serving DoT and DoH with a self-signed
/// certificate for [`UPSTREAM_NAME`]; writes the certificate to `ca.pem` for the forwarder.
async fn start_upstream(dir: &std::path::Path) -> DnsRuntime {
    std::fs::write(
        dir.join("e2e.test.zone"),
        "$TTL 300\n\
         @ IN SOA ns1.e2e.test. hm.e2e.test. 1 60 15 3600 60\n\
         @ IN NS ns1.e2e.test.\n\
         ns1 IN A 192.0.2.1\n\
         www IN A 192.0.2.88\n\
         www.doh IN A 192.0.2.99\n\
         www.bad IN A 192.0.2.66\n",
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
    let req = cyphr_pki::LeafCertRequest::new(UPSTREAM_NAME, 1_700_000_000, 2_524_521_600)
        .with_dns_san(UPSTREAM_NAME)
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
    std::fs::write(dir.join("server.crt"), cert_pem).unwrap();
    std::fs::write(dir.join("server.key"), key_pem).unwrap();
    std::fs::write(dir.join("ca.pem"), ca_pem).unwrap();
    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
dot = ["127.0.0.1:0"]
dot_cert_file = "server.crt"
dot_key_file = "server.key"

[listeners.doh]
listen = "127.0.0.1:0"
path = "/dns-query"
cert_pem = "server.crt"
key_pem = "server.key"

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "e2e.test."
file = "e2e.test.zone"
"#;
    DnsRuntime::start(parse_config_str(toml, dir).unwrap())
        .await
        .unwrap()
}

/// A loopback port with nothing listening (connections are refused).
fn dead_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn build_query(id: u16, qname: &str) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(true),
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

async fn ask(server: SocketAddr, id: u16, qname: &str) -> (ResponseCode, Option<Ipv4Addr>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = build_query(id, qname);
    let mut buf = [0u8; 1500];
    let mut received = None;
    for _ in 0..5 {
        sock.send_to(&query, server).await.unwrap();
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await
        {
            received = Some(n);
            break;
        }
    }
    let n = received.expect("forwarder did not answer");
    let view = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().id, id);
    let ip = view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(ip) => Some(ip),
        _ => None,
    });
    (view.header().flags.rcode(), ip)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarder_resolves_over_dot_and_doh_with_failover_and_strict_names() {
    let dir = TempDirGuard::new("main");
    let upstream = start_upstream(&dir.0).await;
    let dot = upstream.local_dot_addrs()[0];
    let doh = upstream.local_doh_addr().unwrap();
    let dead = dead_port();

    let toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[access_control]
permitted_recursive_clients = ["127.0.0.0/8"]

[forwarding]
timeout_ms = 2000
upstreams = [
  {{ url = "tls://127.0.0.1:{dead}#{UPSTREAM_NAME}", ca_file = "ca.pem" }},
  {{ url = "tls://127.0.0.1:{dot_port}#{UPSTREAM_NAME}", ca_file = "ca.pem" }},
]

[forwarding.groups.badname]
upstreams = [{{ url = "tls://127.0.0.1:{dot_port}#other.test", ca_file = "ca.pem" }}]

[[forwarding.rules]]
suffix = "bad.e2e.test."
group = "badname"
"#,
        dot_port = dot.port(),
    );
    let forwarder = DnsRuntime::start(parse_config_str(&toml, &dir.0).unwrap())
        .await
        .unwrap();
    let fwd = forwarder.local_udp_addrs()[0];

    // 1. DoT, after failing over from the dead first upstream (connection refused, so fast).
    #[cfg(not(windows))]
    let started = Instant::now();
    let (rcode, ip) = ask(fwd, 0x1001, "www.e2e.test.").await;
    assert_eq!(rcode, ResponseCode::NOERROR);
    assert_eq!(ip, Some(Ipv4Addr::new(192, 0, 2, 88)));
    // Windows retries loopback TCP SYN packets for ~2 s before reporting WSAECONNREFUSED.
    #[cfg(not(windows))]
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "refused TLS upstream must fail over before one 2 s attempt timeout: {:?}",
        started.elapsed()
    );

    // 2. DoH (RFC 8484 POST): a second forwarder whose only upstream is the DoH listener.
    let doh_toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]

[access_control]
permitted_recursive_clients = ["127.0.0.0/8"]

[forwarding]
timeout_ms = 1000
upstreams = [{{ url = "https://127.0.0.1:{doh_port}/dns-query#{UPSTREAM_NAME}", ca_file = "ca.pem" }}]
"#,
        doh_port = doh.port(),
    );
    let doh_forwarder = DnsRuntime::start(parse_config_str(&doh_toml, &dir.0).unwrap())
        .await
        .unwrap();
    let doh_fwd = doh_forwarder.local_udp_addrs()[0];
    for (id, name, want) in [
        (0x2001, "www.doh.e2e.test.", Ipv4Addr::new(192, 0, 2, 99)),
        (0x2002, "www.e2e.test.", Ipv4Addr::new(192, 0, 2, 88)),
    ] {
        let (rcode, ip) = ask(doh_fwd, id, name).await;
        assert_eq!(rcode, ResponseCode::NOERROR, "{name}");
        assert_eq!(ip, Some(want), "{name}");
    }

    // 3. A certificate that is valid but issued for another name is rejected: no answer leaks.
    let (rcode, ip) = ask(fwd, 0x1003, "www.bad.e2e.test.").await;
    assert_eq!(rcode, ResponseCode::SERVFAIL);
    assert_eq!(ip, None);

    // 4. A second, uncached name over DoT reuses the pooled connection and still answers.
    let (rcode, _) = ask(fwd, 0x1004, "ns1.e2e.test.").await;
    assert_eq!(rcode, ResponseCode::NOERROR);
}

#[test]
fn old_plain_and_new_encrypted_upstream_syntax_both_load() {
    let dir = TempDirGuard::new("syntax");
    std::fs::write(dir.0.join("ca.pem"), "unused").unwrap();
    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]

[forwarding]
upstreams = [
  "192.0.2.1:53",
  "[2001:db8::1]:53",
  "tls://192.0.2.2:853#dns.example",
  "https://192.0.2.3/dns-query#dns.example",
  { url = "tls://dns.example", addresses = ["192.0.2.4"], ca_file = "ca.pem" },
]
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    assert_eq!(cfg.forwarding.unwrap().upstreams.len(), 5);

    let bad = parse_config_str(
        "schema_version = 1\n[listeners]\nudp = [\"127.0.0.1:0\"]\n[forwarding]\nupstreams = [\"dns.example:53\"]\n",
        &dir.0,
    );
    assert!(bad.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_pool_partitions_two_upstream_endpoints_sharing_cert() {
    use dnsr_net::{
        DnsTransport, EncryptedProtocol, EncryptedUpstream, EncryptedUpstreamConfig,
        ExchangeRequest, TlsClientConfig, TransportProtocol,
    };

    let dir_a = TempDirGuard::new("pool-a");
    let dir_b = TempDirGuard::new("pool-b");

    let rng = cyphr_core::OsCsprng;
    let ca = cyphr_pki::ClusterCa::generate(
        "dnsr test CA",
        cyphr_keys::KeyAlgorithm::EcdsaP256,
        1_700_000_000,
        2_524_521_600,
        &rng,
    )
    .unwrap();
    let req = cyphr_pki::LeafCertRequest::new(UPSTREAM_NAME, 1_700_000_000, 2_524_521_600)
        .with_dns_san(UPSTREAM_NAME)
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

    async fn start_with_shared_cert(
        dir: &std::path::Path,
        cert_pem: &str,
        key_pem: &str,
        answer_ip: &str,
    ) -> DnsRuntime {
        std::fs::write(
            dir.join("e2e.test.zone"),
            format!(
                "$TTL 300\n\
                 @ IN SOA ns1.e2e.test. hm.e2e.test. 1 60 15 3600 60\n\
                 @ IN NS ns1.e2e.test.\n\
                 ns1 IN A 192.0.2.1\n\
                 www IN A {answer_ip}\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("server.crt"), cert_pem).unwrap();
        std::fs::write(dir.join("server.key"), key_pem).unwrap();
        let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
dot = ["127.0.0.1:0"]
dot_cert_file = "server.crt"
dot_key_file = "server.key"

[listeners.doh]
listen = "127.0.0.1:0"
path = "/dns-query"
cert_pem = "server.crt"
key_pem = "server.key"

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "e2e.test."
file = "e2e.test.zone"
"#;
        DnsRuntime::start(parse_config_str(toml, dir).unwrap())
            .await
            .unwrap()
    }

    let up_a = start_with_shared_cert(&dir_a.0, &cert_pem, &key_pem, "192.0.2.10").await;
    let up_b = start_with_shared_cert(&dir_b.0, &cert_pem, &key_pem, "192.0.2.20").await;
    let dot_a = up_a.local_dot_addrs()[0];
    let dot_b = up_b.local_dot_addrs()[0];
    let doh_a = up_a.local_doh_addr().unwrap();
    let doh_b = up_b.local_doh_addr().unwrap();

    let extract_ip = |wire: &[u8]| {
        let view = MessageView::parse(wire, ResourceLimits::DEFAULT).unwrap();
        view.answers().find_map(|rr| match rr.rdata() {
            RDataRef::A(ip) => Some(ip),
            _ => None,
        })
    };

    // 1. DoT pool partitioned by remote SocketAddr.
    let mut tls_dot = TlsClientConfig::new(UPSTREAM_NAME);
    tls_dot.custom_ca_pem = Some(ca_pem.as_bytes().to_vec());
    let dot_client = EncryptedUpstream::new(&EncryptedUpstreamConfig::new(
        EncryptedProtocol::Dot,
        tls_dot,
    ))
    .unwrap();
    let q = build_query(0x3001, "www.e2e.test.");
    let ra1 = dot_client
        .exchange(&ExchangeRequest::new(
            q.clone(),
            dot_a,
            Duration::from_secs(5),
            TransportProtocol::Tcp,
        ))
        .await
        .unwrap();
    let rb1 = dot_client
        .exchange(&ExchangeRequest::new(
            q.clone(),
            dot_b,
            Duration::from_secs(5),
            TransportProtocol::Tcp,
        ))
        .await
        .unwrap();
    let ra2 = dot_client
        .exchange(&ExchangeRequest::new(
            q.clone(),
            dot_a,
            Duration::from_secs(5),
            TransportProtocol::Tcp,
        ))
        .await
        .unwrap();
    assert_eq!(extract_ip(&ra1.wire), Some(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(extract_ip(&rb1.wire), Some(Ipv4Addr::new(192, 0, 2, 20)));
    assert_eq!(extract_ip(&ra2.wire), Some(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(dot_client.idle_connections_for(dot_a), 1);
    assert_eq!(dot_client.idle_connections_for(dot_b), 1);
    assert_eq!(dot_client.idle_connections(), 2);

    // 2. DoH pool partitioned by remote SocketAddr with server-side keep-alive reuse.
    let mut tls_doh = TlsClientConfig::new(UPSTREAM_NAME);
    tls_doh.custom_ca_pem = Some(ca_pem.into_bytes());
    let doh_client = EncryptedUpstream::new(&EncryptedUpstreamConfig::new(
        EncryptedProtocol::Doh {
            host: UPSTREAM_NAME.to_owned(),
            path: String::from("/dns-query"),
        },
        tls_doh,
    ))
    .unwrap();
    let ha1 = doh_client
        .exchange(&ExchangeRequest::new(
            q.clone(),
            doh_a,
            Duration::from_secs(5),
            TransportProtocol::Tcp,
        ))
        .await
        .unwrap();
    let hb1 = doh_client
        .exchange(&ExchangeRequest::new(
            q.clone(),
            doh_b,
            Duration::from_secs(5),
            TransportProtocol::Tcp,
        ))
        .await
        .unwrap();
    let ha2 = doh_client
        .exchange(&ExchangeRequest::new(
            q,
            doh_a,
            Duration::from_secs(5),
            TransportProtocol::Tcp,
        ))
        .await
        .unwrap();
    assert_eq!(extract_ip(&ha1.wire), Some(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(extract_ip(&hb1.wire), Some(Ipv4Addr::new(192, 0, 2, 20)));
    assert_eq!(extract_ip(&ha2.wire), Some(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(doh_client.idle_connections_for(doh_a), 1);
    assert_eq!(doh_client.idle_connections_for(doh_b), 1);
    assert_eq!(doh_client.idle_connections(), 2);
    assert_eq!(up_a.doh_accepted_connections(), Some(1));
    assert_eq!(up_b.doh_accepted_connections(), Some(1));

    up_a.shutdown().await;
    up_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_upstream_bootstrap_modes_pinned_bootstrap_system_and_lkg() {
    use dnsr_proto::{RData, ResourceRecord, Ttl};
    use dnsr_server::{
        LkgBundle, UpstreamBootstrapMode, load_and_compile_with_lkg_fallback,
        write_lkg_bundle_atomic,
    };

    let dir = TempDirGuard::new("bootstrap-modes");
    let upstream = start_upstream(&dir.0).await;
    let dot = upstream.local_dot_addrs()[0];

    // Spin up a local loopback UDP mock DNS server answering A for `upstream.test.` -> 127.0.0.1.
    let mock_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_sock.local_addr().unwrap();
    let mock_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = std::sync::Arc::clone(&mock_stop);
    let _ = mock_sock.set_read_timeout(Some(Duration::from_millis(100)));
    let mock_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            let Ok((n, peer)) = mock_sock.recv_from(&mut buf) else {
                continue;
            };
            let Ok(view) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                continue;
            };
            let Some(q) = view.questions().next() else {
                continue;
            };
            let mut out = [0u8; 512];
            let Ok(mut b) = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                view.header().id,
                HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                false,
            ) else {
                continue;
            };
            let owned_q = q.to_owned_question();
            let _ = b.push_question(&owned_q);
            if owned_q.qtype == RecordType::A {
                let rr = ResourceRecord::new(
                    owned_q.qname.clone(),
                    RecordClass::IN,
                    Ttl::from_wire(60),
                    RData::A(Ipv4Addr::LOCALHOST),
                );
                let _ = b.push_answer_ref(rr.name.as_name_ref(), rr.rclass, rr.ttl, &rr.rdata);
            }
            if let Ok(len) = b.finish() {
                let _ = mock_sock.send_to(&out[..len], peer);
            }
        }
    });

    // 1. `pinned` mode: zero OS resolver calls, exact address active.
    let pinned_toml = format!(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
admin_http = "127.0.0.1:0"
[observability]
enabled = true
[access_control]
permitted_recursive_clients = ["127.0.0.0/8"]
[forwarding]
upstreams = [{{ url = "tls://{UPSTREAM_NAME}:{}", bootstrap_mode = "pinned", addresses = ["127.0.0.1"], ca_file = "ca.pem" }}]
"#,
        dot.port()
    );
    let pinned_rt = DnsRuntime::start(parse_config_str(&pinned_toml, &dir.0).unwrap())
        .await
        .unwrap();
    let snap = pinned_rt.active_snapshot();
    assert_eq!(snap.upstream_bootstrap.len(), 1);
    assert_eq!(
        snap.upstream_bootstrap[0].mode,
        UpstreamBootstrapMode::Pinned
    );
    assert_eq!(snap.upstream_bootstrap[0].resolved_addresses, vec![dot]);
    let (rc, ip) = ask(pinned_rt.local_udp_addrs()[0], 0x4101, "www.e2e.test.").await;
    assert_eq!(rc, ResponseCode::NOERROR);
    assert_eq!(ip, Some(Ipv4Addr::new(192, 0, 2, 88)));
    pinned_rt.shutdown().await;

    // 2. `bootstrap` mode: resolves `upstream.test` via our loopback mock UDP DNS server.
    let boot_toml = format!(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
admin_http = "127.0.0.1:0"
[observability]
enabled = true
[access_control]
permitted_recursive_clients = ["127.0.0.0/8"]
[forwarding]
upstreams = [{{ url = "tls://{UPSTREAM_NAME}:{}", bootstrap_mode = "bootstrap", bootstrap_resolvers = ["{mock_addr}"], ca_file = "ca.pem" }}]
"#,
        dot.port()
    );
    let boot_rt = DnsRuntime::start(parse_config_str(&boot_toml, &dir.0).unwrap())
        .await
        .unwrap();
    let boot_snap = boot_rt.active_snapshot();
    assert_eq!(boot_snap.upstream_bootstrap.len(), 1);
    assert_eq!(
        boot_snap.upstream_bootstrap[0].mode,
        UpstreamBootstrapMode::Bootstrap
    );
    assert_eq!(
        boot_snap.upstream_bootstrap[0].resolved_addresses,
        vec![dot]
    );
    let (rc, ip) = ask(boot_rt.local_udp_addrs()[0], 0x4102, "www.e2e.test.").await;
    assert_eq!(rc, ResponseCode::NOERROR);
    assert_eq!(ip, Some(Ipv4Addr::new(192, 0, 2, 88)));
    let admin_addr = boot_rt.admin_http_addr().unwrap();
    let mut http_stream = tokio::net::TcpStream::connect(admin_addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    http_stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut hbuf = String::new();
    let _ = http_stream.read_to_string(&mut hbuf).await.unwrap();
    assert!(hbuf.contains("\"upstream_bootstrap\":"), "got: {hbuf}");
    assert!(hbuf.contains("\"mode\":\"bootstrap\""), "got: {hbuf}");
    boot_rt.shutdown().await;

    // 3. `system` mode: explicit mode parses cleanly for `localhost`.
    let sys_toml = format!(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
[forwarding]
upstreams = [{{ url = "tls://localhost:{}", bootstrap_mode = "system", ca_file = "ca.pem" }}]
"#,
        dot.port()
    );
    let sys_cfg = parse_config_str(&sys_toml, &dir.0).unwrap();
    let sys_rt = DnsRuntime::start(sys_cfg).await.unwrap();
    assert_eq!(
        sys_rt.active_snapshot().upstream_bootstrap[0].mode,
        UpstreamBootstrapMode::System
    );
    sys_rt.shutdown().await;

    // 4. `lkg` mode: persists resolved endpoint in LkgBundle and recovers when bootstrap fails.
    let dead = dead_port();
    let lkg_path = dir.0.join("bundle.lkg");
    let primary_path = dir.0.join("broken.toml");
    std::fs::write(&primary_path, "INVALID TOML").unwrap();
    let lkg_toml = format!(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
[access_control]
permitted_recursive_clients = ["127.0.0.0/8"]
[forwarding]
upstreams = [{{ url = "tls://{UPSTREAM_NAME}:{}", bootstrap_mode = "lkg", bootstrap_resolvers = ["127.0.0.1:{dead}"], ca_file = "{}" }}]
"#,
        dot.port(),
        dir.0
            .join("ca.pem")
            .display()
            .to_string()
            .replace('\\', "/")
    );
    let mut bundle = LkgBundle {
        schema_version: dnsr_server::LKG_BUNDLE_SCHEMA_VERSION,
        publication_revision: 7,
        content_revision: 5,
        saved_at_epoch_secs: 1_700_000_000,
        config_toml: lkg_toml,
        inlined_zones: Default::default(),
        inlined_rpz: Default::default(),
        resolved_upstream_endpoints: Default::default(),
    };
    bundle.resolved_upstream_endpoints.insert(
        format!("{UPSTREAM_NAME}:{}:{UPSTREAM_NAME}", dot.port()),
        vec![dot],
    );
    write_lkg_bundle_atomic(&lkg_path, &bundle).unwrap();
    let dep =
        load_and_compile_with_lkg_fallback(&primary_path, &lkg_path, None, 1_700_000_001).unwrap();
    let lkg_rt = DnsRuntime::start_from_deployment(dep, None).await.unwrap();
    assert_eq!(
        lkg_rt.active_snapshot().upstream_bootstrap[0].mode,
        UpstreamBootstrapMode::Lkg
    );
    assert_eq!(
        lkg_rt.active_snapshot().upstream_bootstrap[0].resolved_addresses,
        vec![dot]
    );
    let (rc, ip) = ask(lkg_rt.local_udp_addrs()[0], 0x4103, "www.e2e.test.").await;
    assert_eq!(rc, ResponseCode::NOERROR);
    assert_eq!(ip, Some(Ipv4Addr::new(192, 0, 2, 88)));
    lkg_rt.shutdown().await;

    mock_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = mock_handle.join();
    upstream.shutdown().await;
}
