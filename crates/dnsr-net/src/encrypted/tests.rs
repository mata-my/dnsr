#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::memory::InMemoryTransport;

const SAN: &str = "dns.test.example";

#[derive(Clone, Copy)]
enum Wire {
    Dot,
    Doh { chunked: bool, status: u16 },
    DohRaw { response: &'static [u8] },
}

#[derive(Clone, Copy)]
struct Behaviour {
    wire: Wire,
    /// Drop the connection after every answer (simulates an upstream idle-closing sessions).
    close_after_each: bool,
    /// Answer with a flipped transaction ID.
    wrong_id: bool,
}

impl Behaviour {
    const fn dot() -> Self {
        Self {
            wire: Wire::Dot,
            close_after_each: false,
            wrong_id: false,
        }
    }
    const fn doh(chunked: bool, status: u16) -> Self {
        Self {
            wire: Wire::Doh { chunked, status },
            close_after_each: false,
            wrong_id: false,
        }
    }
    const fn doh_raw(response: &'static [u8]) -> Self {
        Self {
            wire: Wire::DohRaw { response },
            close_after_each: false,
            wrong_id: false,
        }
    }
}

struct TestServer {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    ca_pem: Vec<u8>,
}

struct SharedTestCert {
    certs: Vec<CertificateDer<'static>>,
    key_der: Vec<u8>,
    ca_pem: Vec<u8>,
}

fn gen_shared_cert() -> SharedTestCert {
    let rng = cyphr_core::OsCsprng;
    let ca = cyphr_pki::ClusterCa::generate(
        "dnsr test CA",
        cyphr_keys::KeyAlgorithm::EcdsaP256,
        1_700_000_000,
        2_524_521_600,
        &rng,
    )
    .unwrap();
    let req = cyphr_pki::LeafCertRequest::new(SAN, 1_700_000_000, 2_524_521_600)
        .with_dns_san(SAN)
        .with_server_auth(true);
    let issued = ca
        .issue_leaf(&req, cyphr_keys::KeyAlgorithm::EcdsaP256, &rng)
        .unwrap();
    let ca_pem = ca.ca_cert().pem().unwrap().into_bytes();
    let mut cert_pem = issued.cert.pem().unwrap().into_bytes();
    cert_pem.extend_from_slice(&ca_pem);
    let key_pem = issued
        .key_pkcs8_der
        .unwrap()
        .expose(|der| cyphr_keys::encode_pem("PRIVATE KEY", der))
        .unwrap()
        .into_bytes();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(Result::unwrap)
        .collect();
    SharedTestCert {
        certs,
        key_der: key_pem,
        ca_pem,
    }
}

async fn spawn_server_with_ip(
    b: Behaviour,
    shared: &SharedTestCert,
    answer_ip: [u8; 4],
) -> TestServer {
    let key = PrivateKeyDer::from_pem_slice(&shared.key_der).unwrap();
    let provider = crate::tls::cyphr_rustls_provider().unwrap();
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(shared.certs.clone(), key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut conn = BufReader::new(tls);
                loop {
                    let served = match b.wire {
                        Wire::Dot => serve_dot_ip(&mut conn, b.wrong_id, answer_ip).await,
                        Wire::Doh { chunked, status } => {
                            serve_doh_ip(&mut conn, b.wrong_id, chunked, status, answer_ip).await
                        }
                        Wire::DohRaw { response } => serve_doh_raw(&mut conn, response).await,
                    };
                    if served.is_none() || b.close_after_each {
                        return;
                    }
                }
            });
        }
    });
    TestServer {
        addr,
        accepts,
        ca_pem: shared.ca_pem.clone(),
    }
}

async fn spawn_server(b: Behaviour) -> TestServer {
    let shared = gen_shared_cert();
    spawn_server_with_ip(b, &shared, [192, 0, 2, 1]).await
}

fn echo_answer_with_ip(query: &[u8], wrong_id: bool, ip: [u8; 4]) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] |= 0x80; // QR
    resp[6] = 0;
    resp[7] = 1; // ANCOUNT = 1
    if wrong_id {
        resp[0] ^= 0xff;
    }
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    resp.extend_from_slice(&ip);
    resp
}

async fn serve_dot_ip<S>(conn: &mut BufReader<S>, wrong_id: bool, ip: [u8; 4]) -> Option<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut len = [0u8; 2];
    conn.read_exact(&mut len).await.ok()?;
    let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
    conn.read_exact(&mut q).await.ok()?;
    let resp = echo_answer_with_ip(&q, wrong_id, ip);
    let mut out = u16::try_from(resp.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(&resp);
    conn.get_mut().write_all(&out).await.ok()?;
    conn.get_mut().flush().await.ok()
}

async fn serve_doh_ip<S>(
    conn: &mut BufReader<S>,
    wrong_id: bool,
    chunked: bool,
    status: u16,
    ip: [u8; 4],
) -> Option<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut len = 0usize;
    let mut saw_post = false;
    loop {
        let mut line = String::new();
        if conn.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if line.starts_with("POST /dns-query HTTP/1.1") {
            saw_post = true;
        }
        if let Some(v) = line.strip_prefix("Content-Length: ") {
            len = v.parse().ok()?;
        }
    }
    assert!(saw_post, "client must POST to the configured path");
    let mut q = vec![0u8; len];
    conn.read_exact(&mut q).await.ok()?;
    let body = echo_answer_with_ip(&q, wrong_id, ip);
    let mut out = format!("HTTP/1.1 {status} X\r\nContent-Type: application/dns-message\r\n");
    if chunked {
        out.push_str("Transfer-Encoding: chunked\r\n\r\n");
        let mut bytes = out.into_bytes();
        let (a, b) = body.split_at(body.len() / 2);
        for part in [a, b] {
            bytes.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            bytes.extend_from_slice(part);
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend_from_slice(b"0\r\n\r\n");
        conn.get_mut().write_all(&bytes).await.ok()?;
    } else {
        out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&body);
        conn.get_mut().write_all(&bytes).await.ok()?;
    }
    conn.get_mut().flush().await.ok()
}

async fn serve_doh_raw<S>(conn: &mut BufReader<S>, response: &[u8]) -> Option<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        if conn.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some(v) = line.strip_prefix("Content-Length: ") {
            len = v.parse().ok()?;
        }
    }
    let mut q = vec![0u8; len];
    conn.read_exact(&mut q).await.ok()?;
    conn.get_mut().write_all(response).await.ok()?;
    conn.get_mut().flush().await.ok()
}

fn echo_answer(query: &[u8], wrong_id: bool) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] |= 0x80; // QR
    if wrong_id {
        resp[0] ^= 0xff;
    }
    resp
}

fn query(id: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in ["www", "example", "com"] {
        q.push(u8::try_from(label.len()).unwrap());
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

fn request(id: u16, server: SocketAddr) -> ExchangeRequest {
    ExchangeRequest::new(
        query(id),
        server,
        Duration::from_secs(2),
        TransportProtocol::Udp,
    )
}

fn upstream(server: &TestServer, protocol: EncryptedProtocol) -> EncryptedUpstream {
    let mut tls = TlsClientConfig::new(SAN);
    tls.custom_ca_pem = Some(server.ca_pem.clone());
    EncryptedUpstream::new(&EncryptedUpstreamConfig::new(protocol, tls)).unwrap()
}

fn doh() -> EncryptedProtocol {
    EncryptedProtocol::Doh {
        host: SAN.to_owned(),
        path: "/dns-query".to_owned(),
    }
}

#[tokio::test]
async fn dot_reuses_one_pooled_connection() {
    let srv = spawn_server(Behaviour::dot()).await;
    let up = upstream(&srv, EncryptedProtocol::Dot);
    for id in 1..=3 {
        let resp = up.exchange(&request(id, srv.addr)).await.unwrap();
        assert_eq!(&resp.wire[..2], &id.to_be_bytes());
    }
    assert_eq!(srv.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(up.idle_connections(), 1);
}

#[tokio::test]
async fn dot_retries_once_when_pooled_connection_was_closed() {
    let srv = spawn_server(Behaviour {
        close_after_each: true,
        ..Behaviour::dot()
    })
    .await;
    let up = upstream(&srv, EncryptedProtocol::Dot);
    for id in 1..=3 {
        // why: the server answers one query per connection, so every query after the first
        // takes a pooled session the server has already abandoned (EOF or reset on first use),
        // whatever the timing, and must succeed via the one retry.
        up.exchange(&request(id, srv.addr)).await.unwrap();
    }
    assert_eq!(srv.accepts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn dot_discards_connections_idle_past_timeout() {
    let srv = spawn_server(Behaviour::dot()).await;
    let mut tls = TlsClientConfig::new(SAN);
    tls.custom_ca_pem = Some(srv.ca_pem.clone());
    let mut cfg = EncryptedUpstreamConfig::new(EncryptedProtocol::Dot, tls);
    // why: a zero idle timeout makes every pooled session already too old, so no waiting.
    cfg.idle_timeout = Duration::ZERO;
    let up = EncryptedUpstream::new(&cfg).unwrap();
    up.exchange(&request(1, srv.addr)).await.unwrap();
    up.exchange(&request(2, srv.addr)).await.unwrap();
    assert_eq!(srv.accepts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn dot_rejects_certificate_from_untrusted_ca() {
    let srv = spawn_server(Behaviour::dot()).await;
    let up = EncryptedUpstream::new(&EncryptedUpstreamConfig::new(
        EncryptedProtocol::Dot,
        TlsClientConfig::new(SAN),
    ))
    .unwrap();
    let err = up.exchange(&request(1, srv.addr)).await.unwrap_err();
    assert!(matches!(err, TransportError::Io(_)), "got {err:?}");
    assert_eq!(up.idle_connections(), 0);
}

#[tokio::test]
async fn dot_rejects_certificate_for_another_name() {
    let srv = spawn_server(Behaviour::dot()).await;
    let mut tls = TlsClientConfig::new("other.test.example");
    tls.custom_ca_pem = Some(srv.ca_pem.clone());
    let up =
        EncryptedUpstream::new(&EncryptedUpstreamConfig::new(EncryptedProtocol::Dot, tls)).unwrap();
    let err = up.exchange(&request(1, srv.addr)).await.unwrap_err();
    assert!(matches!(err, TransportError::Io(_)), "got {err:?}");
}

#[tokio::test]
async fn dot_rejects_reply_with_wrong_id_and_drops_the_connection() {
    let srv = spawn_server(Behaviour {
        wrong_id: true,
        ..Behaviour::dot()
    })
    .await;
    let up = upstream(&srv, EncryptedProtocol::Dot);
    let err = up.exchange(&request(7, srv.addr)).await.unwrap_err();
    assert!(
        matches!(err, TransportError::MismatchedId { .. }),
        "got {err:?}"
    );
    assert_eq!(up.idle_connections(), 0);
}

#[tokio::test]
async fn doh_post_roundtrip_reuses_connection() {
    let srv = spawn_server(Behaviour::doh(false, 200)).await;
    let up = upstream(&srv, doh());
    for id in 1..=3 {
        let resp = up.exchange(&request(id, srv.addr)).await.unwrap();
        assert_eq!(&resp.wire[..2], &id.to_be_bytes());
    }
    assert_eq!(srv.accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn doh_accepts_chunked_response_body() {
    let srv = spawn_server(Behaviour::doh(true, 200)).await;
    let up = upstream(&srv, doh());
    let resp = up.exchange(&request(9, srv.addr)).await.unwrap();
    assert_eq!(
        resp.wire,
        echo_answer_with_ip(&query(9), false, [192, 0, 2, 1])
    );
    assert_eq!(up.idle_connections(), 1);
}

#[tokio::test]
async fn doh_non_200_status_is_an_error() {
    let srv = spawn_server(Behaviour::doh(false, 503)).await;
    let up = upstream(&srv, doh());
    let err = up.exchange(&request(1, srv.addr)).await.unwrap_err();
    assert!(
        matches!(err, TransportError::InvalidResponse(_)),
        "got {err:?}"
    );
    assert_eq!(up.idle_connections(), 0);
}

#[tokio::test]
async fn doh_retries_once_when_pooled_connection_was_closed() {
    let srv = spawn_server(Behaviour {
        close_after_each: true,
        ..Behaviour::doh(false, 200)
    })
    .await;
    let up = upstream(&srv, doh());
    for id in 1..=2 {
        up.exchange(&request(id, srv.addr)).await.unwrap();
    }
    assert_eq!(srv.accepts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn routed_transport_sends_only_configured_addresses_to_encrypted_clients() {
    let srv = spawn_server(Behaviour::dot()).await;
    let plain_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&plain_hits);
    let inner = InMemoryTransport::from_handler(move |q| {
        hits.fetch_add(1, Ordering::SeqCst);
        Ok(echo_answer(q, false))
    });
    let mut routes = HashMap::new();
    routes.insert(srv.addr, Arc::new(upstream(&srv, EncryptedProtocol::Dot)));
    let routed = RoutedTransport::new(inner, Arc::new(routes));

    routed.exchange(&request(1, srv.addr)).await.unwrap();
    assert_eq!(srv.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(plain_hits.load(Ordering::SeqCst), 0);

    let plain: SocketAddr = "192.0.2.53:53".parse().unwrap();
    routed.exchange(&request(2, plain)).await.unwrap();
    assert_eq!(plain_hits.load(Ordering::SeqCst), 1);
    assert_eq!(srv.accepts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn doh_rejects_transfer_encoding_with_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\
                Transfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n";
    let srv = spawn_server(Behaviour::doh_raw(raw)).await;
    let up = upstream(&srv, doh());
    let err = up.exchange(&request(1, srv.addr)).await.unwrap_err();
    assert!(
        matches!(err, TransportError::InvalidResponse(_)),
        "got {err:?}"
    );
    assert_eq!(up.idle_connections(), 0);
}

#[tokio::test]
async fn doh_rejects_duplicate_conflicting_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\
                Content-Length: 2\r\nContent-Length: 4\r\n\r\n1234";
    let srv = spawn_server(Behaviour::doh_raw(raw)).await;
    let up = upstream(&srv, doh());
    let err = up.exchange(&request(1, srv.addr)).await.unwrap_err();
    assert!(
        matches!(err, TransportError::InvalidResponse(_)),
        "got {err:?}"
    );
    assert_eq!(up.idle_connections(), 0);
}

#[tokio::test]
async fn dot_partitions_pool_by_remote_endpoint() {
    let shared = gen_shared_cert();
    let srv_a = spawn_server_with_ip(Behaviour::dot(), &shared, [192, 0, 2, 10]).await;
    let srv_b = spawn_server_with_ip(Behaviour::dot(), &shared, [192, 0, 2, 20]).await;
    let up = upstream(&srv_a, EncryptedProtocol::Dot);

    let r1 = up.exchange(&request(1, srv_a.addr)).await.unwrap();
    assert_eq!(&r1.wire[r1.wire.len() - 4..], &[192, 0, 2, 10]);
    let r2 = up.exchange(&request(2, srv_b.addr)).await.unwrap();
    assert_eq!(&r2.wire[r2.wire.len() - 4..], &[192, 0, 2, 20]);
    let r3 = up.exchange(&request(3, srv_a.addr)).await.unwrap();
    assert_eq!(&r3.wire[r3.wire.len() - 4..], &[192, 0, 2, 10]);
    let r4 = up.exchange(&request(4, srv_b.addr)).await.unwrap();
    assert_eq!(&r4.wire[r4.wire.len() - 4..], &[192, 0, 2, 20]);

    assert_eq!(srv_a.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(srv_b.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(up.idle_connections_for(srv_a.addr), 1);
    assert_eq!(up.idle_connections_for(srv_b.addr), 1);
    assert_eq!(up.idle_connections(), 2);
}

#[tokio::test]
async fn doh_partitions_pool_by_remote_endpoint() {
    let shared = gen_shared_cert();
    let srv_a = spawn_server_with_ip(Behaviour::doh(false, 200), &shared, [192, 0, 2, 10]).await;
    let srv_b = spawn_server_with_ip(Behaviour::doh(false, 200), &shared, [192, 0, 2, 20]).await;
    let up = upstream(&srv_a, doh());

    let r1 = up.exchange(&request(1, srv_a.addr)).await.unwrap();
    assert_eq!(&r1.wire[r1.wire.len() - 4..], &[192, 0, 2, 10]);
    let r2 = up.exchange(&request(2, srv_b.addr)).await.unwrap();
    assert_eq!(&r2.wire[r2.wire.len() - 4..], &[192, 0, 2, 20]);
    let r3 = up.exchange(&request(3, srv_a.addr)).await.unwrap();
    assert_eq!(&r3.wire[r3.wire.len() - 4..], &[192, 0, 2, 10]);
    let r4 = up.exchange(&request(4, srv_b.addr)).await.unwrap();
    assert_eq!(&r4.wire[r4.wire.len() - 4..], &[192, 0, 2, 20]);

    assert_eq!(srv_a.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(srv_b.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(up.idle_connections_for(srv_a.addr), 1);
    assert_eq!(up.idle_connections_for(srv_b.addr), 1);
    assert_eq!(up.idle_connections(), 2);
}
