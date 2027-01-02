//! End-to-end loopback tests for RFC 8484 DNS-over-HTTPS (`DoH`) in `DnsRuntime`:
//! `POST`, `GET ?dns=`, `Cache-Control`, native HTTPS with atomic cert reload, and error codes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dnsr_net::{
    DnsTransport, EncryptedProtocol, EncryptedUpstream, EncryptedUpstreamConfig, ExchangeRequest,
    TlsClientConfig, TlsServerCertConfig, TlsTransport, TransportProtocol,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RDataRef, RecordClass, RecordType,
    ResourceLimits, ResponseCode, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!(
            "dnsr-doh-e2e-{tag}-{}-{}",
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

fn split_http_response(raw: &[u8]) -> (String, Vec<u8>) {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(raw[..pos].to_vec()).unwrap();
    let body = raw[pos + 4..].to_vec();
    (head, body)
}

async fn send_http(addr: SocketAddr, req: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    split_http_response(&raw)
}

async fn send_https(client: &TlsTransport, addr: SocketAddr, req: &[u8]) -> (String, Vec<u8>) {
    let mut stream = client
        .connect_tls(addr, Duration::from_secs(2))
        .await
        .unwrap();
    stream.write_all(req).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    split_http_response(&raw)
}

fn write_self_signed(dir: &std::path::Path, san: &str) -> (TlsServerCertConfig, Vec<u8>) {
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
    std::fs::write(dir.join("doh.crt"), cert_pem.as_bytes()).unwrap();
    std::fs::write(dir.join("doh.key"), key_pem.as_bytes()).unwrap();
    (
        TlsServerCertConfig {
            cert_chain_pem: cert_pem.into_bytes(),
            private_key_pem: key_pem.into_bytes(),
        },
        ca_pem.into_bytes(),
    )
}

#[tokio::test]
async fn doh_plain_http_post_get_cache_control_and_error_codes() {
    let dir = TempDirGuard::new("plain");
    std::fs::write(
        dir.0.join("doh.example.zone"),
        "$TTL 120\n\
         @ IN SOA ns1.doh.example. hm.doh.example. 1 60 15 3600 60\n\
         @ IN NS ns1.doh.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.77\n",
    )
    .unwrap();
    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[listeners.doh]
listen = "127.0.0.1:0"
path = "/dns-query"

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "doh.example."
file = "doh.example.zone"
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let addr = runtime.local_doh_addr().unwrap();

    // 1. POST with application/dns-message (case-insensitive + parameter).
    let query = build_query(0x1234, "www.doh.example.");
    let mut post_req = format!(
        "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: APPLICATION/DNS-MESSAGE; charset=binary\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    )
    .into_bytes();
    post_req.extend_from_slice(&query);
    let (h1, b1) = send_http(addr, &post_req).await;
    assert!(h1.starts_with("HTTP/1.1 200 OK"));
    assert!(h1.contains("Content-Type: application/dns-message"));
    assert!(h1.contains("Cache-Control: max-age=120"));
    let v1 = MessageView::parse(&b1, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v1.header().id, 0x1234);
    assert_eq!(v1.header().flags.rcode(), ResponseCode::NOERROR);
    let ip1 = v1.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(ip) => Some(ip),
        _ => None,
    });
    assert_eq!(ip1, Some(Ipv4Addr::new(192, 0, 2, 77)));

    // 2. GET ?dns=<base64url-no-pad>.
    let encoded = encode_base64url_no_pad(&query);
    let get_req = format!(
        "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (h2, b2) = send_http(addr, get_req.as_bytes()).await;
    assert!(h2.starts_with("HTTP/1.1 200 OK"));
    assert!(h2.contains("Cache-Control: max-age=120"));
    let v2 = MessageView::parse(&b2, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v2.header().id, 0x1234);

    // 3. NXDOMAIN yields Cache-Control: max-age=0.
    let nx_query = build_query(0x1235, "nope.doh.example.");
    let nx_encoded = encode_base64url_no_pad(&nx_query);
    let nx_req = format!(
        "GET /dns-query?dns={nx_encoded} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    let (h_nx, b_nx) = send_http(addr, nx_req.as_bytes()).await;
    assert!(h_nx.starts_with("HTTP/1.1 200 OK"));
    assert!(h_nx.contains("Cache-Control: max-age=0"));
    let v_nx = MessageView::parse(&b_nx, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_nx.header().flags.rcode(), ResponseCode::NXDOMAIN);

    // 4. Error status codes: 404, 405, 415, 413, 400.
    let (h404, _) = send_http(addr, b"GET /wrong HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(h404.starts_with("HTTP/1.1 404"));

    let (h405, _) = send_http(
        addr,
        b"DELETE /dns-query HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(h405.starts_with("HTTP/1.1 405"));

    let (h415, _) = send_http(
        addr,
        b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ntest",
    )
    .await;
    assert!(h415.starts_with("HTTP/1.1 415"));

    let (h413, _) = send_http(
        addr,
        b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: 65536\r\n\r\n",
    )
    .await;
    assert!(h413.starts_with("HTTP/1.1 413"));

    let (h400, _) = send_http(
        addr,
        b"GET /dns-query?dns=not!valid== HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(h400.starts_with("HTTP/1.1 400"));

    runtime.shutdown().await;
}

#[tokio::test]
async fn doh_https_native_tls_and_atomic_cert_reload() {
    let dir = TempDirGuard::new("tls");
    std::fs::write(
        dir.0.join("doh.example.zone"),
        "$TTL 60\n\
         @ IN SOA ns1.doh.example. hm.doh.example. 1 60 15 3600 60\n\
         @ IN NS ns1.doh.example.\n\
         ns1 IN A 127.0.0.1\n\
         app IN A 198.51.100.42\n",
    )
    .unwrap();
    let (_cert1, ca1_pem) = write_self_signed(&dir.0, "doh1.example");
    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[listeners.doh]
listen = "127.0.0.1:0"
path = "/dns-query"
cert_pem = "doh.crt"
key_pem = "doh.key"

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "doh.example."
file = "doh.example.zone"
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let addr = runtime.local_doh_addr().unwrap();

    let query = build_query(0x9001, "app.doh.example.");
    let encoded = encode_base64url_no_pad(&query);
    let req = format!(
        "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: doh1.example\r\nConnection: close\r\n\r\n"
    );

    let mut ccfg1 = TlsClientConfig::new("doh1.example");
    ccfg1.custom_ca_pem = Some(ca1_pem.clone());
    let client1 = TlsTransport::new(&ccfg1).unwrap();
    let (h1, b1) = send_https(&client1, addr, req.as_bytes()).await;
    assert!(h1.starts_with("HTTP/1.1 200 OK"));
    let v1 = MessageView::parse(&b1, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v1.header().flags.rcode(), ResponseCode::NOERROR);

    // Wrong SNI fails strict TLS verification.
    let mut bad_cfg = TlsClientConfig::new("wrong.example");
    bad_cfg.custom_ca_pem = Some(ca1_pem);
    let bad_client = TlsTransport::new(&bad_cfg).unwrap();
    assert!(
        bad_client
            .connect_tls(addr, Duration::from_secs(2))
            .await
            .is_err()
    );

    // Atomic certificate reload swaps live HTTPS listener to cert2.
    let (cert2, ca2_pem) = write_self_signed(&dir.0, "doh2.example");
    runtime.reload_doh_cert(&cert2).unwrap();
    let mut ccfg2 = TlsClientConfig::new("doh2.example");
    ccfg2.custom_ca_pem = Some(ca2_pem);
    let client2 = TlsTransport::new(&ccfg2).unwrap();
    let req2 = format!(
        "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: doh2.example\r\nConnection: close\r\n\r\n"
    );
    let (h2, b2) = send_https(&client2, addr, req2.as_bytes()).await;
    assert!(h2.starts_with("HTTP/1.1 200 OK"));
    let v2 = MessageView::parse(&b2, ResourceLimits::DEFAULT).unwrap();
    let ip2 = v2.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(ip) => Some(ip),
        _ => None,
    });
    assert_eq!(ip2, Some(Ipv4Addr::new(198, 51, 100, 42)));

    runtime.shutdown().await;
}

#[tokio::test]
async fn doh_http11_keepalive_reuses_single_tls_connection_for_50_requests() {
    let dir = TempDirGuard::new("keepalive");
    std::fs::write(
        dir.0.join("doh.example.zone"),
        "$TTL 120\n\
         @ IN SOA ns1.doh.example. hm.doh.example. 1 60 15 3600 60\n\
         @ IN NS ns1.doh.example.\n\
         ns1 IN A 127.0.0.1\n\
         app IN A 198.51.100.55\n",
    )
    .unwrap();
    let (_cert, ca_pem) = write_self_signed(&dir.0, "doh-ka.example");
    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[listeners.doh]
listen = "127.0.0.1:0"
path = "/dns-query"
cert_pem = "doh.crt"
key_pem = "doh.key"

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "doh.example."
file = "doh.example.zone"
"#;
    let runtime = DnsRuntime::start(parse_config_str(toml, &dir.0).unwrap())
        .await
        .unwrap();
    let addr = runtime.local_doh_addr().unwrap();

    let mut tls = TlsClientConfig::new("doh-ka.example");
    tls.custom_ca_pem = Some(ca_pem.clone());
    let mut ucfg = EncryptedUpstreamConfig::new(
        EncryptedProtocol::Doh {
            host: String::from("doh-ka.example"),
            path: String::from("/dns-query"),
        },
        tls,
    );
    ucfg.idle_timeout = Duration::from_secs(30);
    let client = EncryptedUpstream::new(&ucfg).unwrap();

    for i in 1u16..=50 {
        let q = build_query(i, "app.doh.example.");
        let req = ExchangeRequest::new(q, addr, Duration::from_secs(5), TransportProtocol::Tcp);
        let resp = client.exchange(&req).await.unwrap();
        let v = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v.header().id, i);
        assert_eq!(v.header().flags.rcode(), ResponseCode::NOERROR);
        let ip = v.answers().find_map(|rr| match rr.rdata() {
            RDataRef::A(ip) => Some(ip),
            _ => None,
        });
        assert_eq!(ip, Some(Ipv4Addr::new(198, 51, 100, 55)));
    }
    assert_eq!(runtime.doh_accepted_connections(), Some(1));
    assert_eq!(client.idle_connections_for(addr), 1);

    // Explicit Connection: close emits Connection: close and shuts the socket after 1 response.
    let mut close_tls = TlsClientConfig::new("doh-ka.example");
    close_tls.custom_ca_pem = Some(ca_pem);
    let close_client = TlsTransport::new(&close_tls).unwrap();
    let encoded = encode_base64url_no_pad(&build_query(0x7777, "app.doh.example."));
    let close_req = format!(
        "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: doh-ka.example\r\nConnection: close\r\n\r\n"
    );
    let (head, body) = send_https(&close_client, addr, close_req.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "got: {head}");
    assert!(head.contains("Connection: close"), "got: {head}");
    let v = MessageView::parse(&body, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v.header().id, 0x7777);
    assert_eq!(runtime.doh_accepted_connections(), Some(2));

    // Malformed GET with Transfer-Encoding or non-zero Content-Length is rejected with 400 + close.
    let te_get = format!(
        "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: doh-ka.example\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    let (h_te, _) = send_https(&close_client, addr, te_get.as_bytes()).await;
    assert!(h_te.starts_with("HTTP/1.1 400"), "got: {h_te}");
    assert!(h_te.contains("Connection: close"), "got: {h_te}");

    let cl_get = format!(
        "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: doh-ka.example\r\nContent-Length: 4\r\n\r\ntest"
    );
    let (h_cl, _) = send_https(&close_client, addr, cl_get.as_bytes()).await;
    assert!(h_cl.starts_with("HTTP/1.1 400"), "got: {h_cl}");
    assert!(h_cl.contains("Connection: close"), "got: {h_cl}");

    runtime.shutdown().await;
}
