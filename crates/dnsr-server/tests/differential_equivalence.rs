//! 6-path cross-transport differential behavioural equivalence test suite.
//!
//! Verifies identical normalized DNS semantics across:
//! 1. Sync authoritative over UDP (`WireTemplateTable` fast path)
//! 2. Sync authoritative over TCP
//! 3. Async `DnsPipeline` over UDP
//! 4. Async `DnsPipeline` over TCP
//! 5. Sync authoritative over DoT (RFC 7858 TLS)
//! 6. Sync authoritative over DoH (RFC 8484 `POST` and `GET ?dns=`)

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_dnssec::{NsecMode, SigningKeyPair, ZoneSigner, ZoneSignerConfig};
use dnsr_net::{
    TCP_LEN_PREFIX_BYTES, TlsClientConfig, TlsTransport, TransportLimits, encode_tcp_frame,
    read_tcp_frame_len,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RData, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, Serial, Soa, Ttl, Txt, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use dnsr_zone::{ZoneDocument, ZoneLimits, format_zone};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "dnsr-diff-eq-{tag}-{}-{}",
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

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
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

fn build_signed_diff_zone_text() -> String {
    let origin = name("diff.example.");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let ksk = SigningKeyPair::generate_p256(true).unwrap();
    let zsk = SigningKeyPair::generate_ed25519(false).unwrap();

    let base = vec![
        ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SOA(Soa {
                mname: name("ns1.diff.example."),
                rname: name("hm.diff.example."),
                serial: Serial::new(42),
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            }),
        ),
        ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::NS(name("ns1.diff.example.")),
        ),
        ResourceRecord::new(
            name("ns1.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ),
        ResourceRecord::new(
            name("www.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        ),
        ResourceRecord::new(
            name("www.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::AAAA(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10)),
        ),
        ResourceRecord::new(
            name("txt.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::TXT(Txt::from_wire(b"\x05hello\x05world").unwrap()),
        ),
        ResourceRecord::new(
            name("txt.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::TXT(Txt::from_wire(b"\x09second-rr").unwrap()),
        ),
        ResourceRecord::new(
            name("alias.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::CNAME(name("www.diff.example.")),
        ),
        ResourceRecord::new(
            name("*.wild.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 55)),
        ),
        // Empty Non-Terminal: `deep.diff.example.` exists only as an ancestor of `ent.deep`.
        ResourceRecord::new(
            name("ent.deep.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 77)),
        ),
        // Delegation with glue.
        ResourceRecord::new(
            name("sub.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::NS(name("ns1.sub.diff.example.")),
        ),
        ResourceRecord::new(
            name("ns1.sub.diff.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(198, 51, 100, 53)),
        ),
    ];

    let signed = ZoneSigner::sign_zone_records(
        &origin,
        &base,
        &ksk,
        &zsk,
        ZoneSignerConfig {
            mode: NsecMode::Nsec,
            inception: now.saturating_sub(60),
            expiration: now.saturating_add(86400),
            dnssec_ttl: 300,
        },
    )
    .unwrap();

    let mut doc = ZoneDocument::new(origin, RecordClass::IN, ZoneLimits::DEFAULT);
    for rr in &signed.records {
        doc.push_record(rr.clone()).unwrap();
    }
    format_zone(&doc).unwrap()
}

#[derive(Debug, Clone)]
struct QueryCase {
    label: &'static str,
    qname: &'static str,
    qtype: RecordType,
    rd: bool,
    cd: bool,
    edns: Option<bool>, // None = plain DNS, Some(do_bit) = EDNS0
}

impl QueryCase {
    fn encode(&self, id: u16) -> Vec<u8> {
        let mut buf = [0u8; 512];
        let mut flags = HeaderFlags::query(self.rd);
        flags.set_checking_disabled(self.cd);
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            id,
            flags,
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            name(self.qname),
            self.qtype,
            RecordClass::IN,
        ))
        .unwrap();
        if let Some(do_bit) = self.edns {
            let opt = OptRecord::new(1232).with_dnssec_ok(do_bit);
            b.set_edns(&opt).unwrap();
        }
        let len = b.finish().unwrap();
        buf[..len].to_vec()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedResponse {
    rcode: u16,
    aa: bool,
    rd: bool,
    cd: bool,
    tc: bool,
    edns: Option<(u8, bool)>,
    questions: Vec<(String, u16, u16)>,
    answers: Vec<(String, u16, u16, u32, String)>,
    authorities: Vec<(String, u16, u16, u32, String)>,
    additionals: Vec<(String, u16, u16, u32, String)>,
}

fn normalize_records<'a>(
    iter: impl Iterator<Item = dnsr_proto::ResourceRecordRef<'a>>,
) -> Vec<(String, u16, u16, u32, String)> {
    let mut out: Vec<(String, u16, u16, u32, String)> = iter
        .filter(|rr| rr.rtype() != RecordType::OPT)
        .map(|rr| {
            (
                rr.name().to_owned_name().to_string().to_ascii_lowercase(),
                rr.rclass().to_u16(),
                rr.rtype().to_u16(),
                rr.ttl().as_seconds(),
                format!("{:?}", rr.rdata().to_owned_rdata()),
            )
        })
        .collect();
    out.sort();
    out
}

fn normalize_response(wire: &[u8]) -> NormalizedResponse {
    let view = MessageView::parse(wire, ResourceLimits::DEFAULT).unwrap();
    let hdr = view.header();
    let questions = view
        .questions()
        .map(|q| {
            let owned = q.to_owned_question();
            (
                owned.qname.to_string(),
                owned.qtype.to_u16(),
                owned.qclass.to_u16(),
            )
        })
        .collect();
    let edns = view.edns().map(|o| (o.version(), o.dnssec_ok()));
    NormalizedResponse {
        rcode: view.extended_rcode().to_u16(),
        aa: hdr.flags.is_authoritative(),
        rd: hdr.flags.recursion_desired(),
        cd: hdr.flags.checking_disabled(),
        tc: hdr.flags.is_truncated(),
        edns,
        questions,
        answers: normalize_records(view.answers()),
        authorities: normalize_records(view.authorities()),
        additionals: normalize_records(view.additionals()),
    }
}

async fn exchange_udp(addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(query, addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf.truncate(n);
    buf
}

async fn exchange_tcp(addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let mut frame = vec![0u8; TCP_LEN_PREFIX_BYTES + query.len()];
    let flen = encode_tcp_frame(query, &mut frame, &TransportLimits::DEFAULT).unwrap();
    stream.write_all(&frame[..flen]).await.unwrap();
    stream.flush().await.unwrap();
    let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut len_buf))
        .await
        .unwrap()
        .unwrap();
    let rlen = read_tcp_frame_len(len_buf, &TransportLimits::DEFAULT).unwrap();
    let mut resp = vec![0u8; rlen];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut resp))
        .await
        .unwrap()
        .unwrap();
    resp
}

async fn exchange_doh_post(addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let mut req = format!(
        "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    )
    .into_bytes();
    req.extend_from_slice(query);
    stream.write_all(&req).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(raw[..pos].to_vec()).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK"), "bad DoH POST: {head}");
    raw[pos + 4..].to_vec()
}

async fn exchange_doh_get(addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let b64 = encode_base64url_no_pad(query);
    let req = format!(
        "GET /dns-query?dns={b64} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(raw[..pos].to_vec()).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK"), "bad DoH GET: {head}");
    raw[pos + 4..].to_vec()
}

#[tokio::test]
async fn six_path_cross_transport_differential_equivalence() {
    let dir = TempDirGuard::new("six-path");
    let zone_text = build_signed_diff_zone_text();
    std::fs::write(dir.0.join("diff.example.zone"), zone_text).unwrap();

    let rng = cyphr_core::OsCsprng;
    let ca = cyphr_pki::ClusterCa::generate(
        "dnsr test CA",
        cyphr_keys::KeyAlgorithm::EcdsaP256,
        1_700_000_000,
        2_524_521_600,
        &rng,
    )
    .unwrap();
    let req = cyphr_pki::LeafCertRequest::new("diff.dns.local", 1_700_000_000, 2_524_521_600)
        .with_dns_san("diff.dns.local")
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
    std::fs::write(dir.0.join("dot.crt"), cert_pem.as_bytes()).unwrap();
    std::fs::write(dir.0.join("dot.key"), key_pem.as_bytes()).unwrap();

    // 1. Sync authoritative runtime: UDP + TCP + DoT + DoH (no forwarding/profiles).
    let sync_toml = r#"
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

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "diff.example."
file = "diff.example.zone"
"#;
    let sync_cfg = parse_config_str(sync_toml, &dir.0).unwrap();
    assert!(!sync_cfg.uses_async_pipeline());
    let sync_rt = DnsRuntime::start(sync_cfg).await.unwrap();

    // 2. Async DnsPipeline runtime: UDP + TCP (forwarding enabled).
    let async_toml = r#"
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
origin = "diff.example."
file = "diff.example.zone"
"#;
    let async_cfg = parse_config_str(async_toml, &dir.0).unwrap();
    assert!(async_cfg.uses_async_pipeline());
    let async_rt = DnsRuntime::start(async_cfg).await.unwrap();

    let sync_udp = sync_rt.local_udp_addrs()[0];
    let sync_tcp = sync_rt.local_tcp_addrs()[0];
    let sync_dot = sync_rt.local_dot_addrs()[0];
    let sync_doh = sync_rt.local_doh_addr().unwrap();
    let async_udp = async_rt.local_udp_addrs()[0];
    let async_tcp = async_rt.local_tcp_addrs()[0];

    let mut tls_cfg = TlsClientConfig::new("diff.dns.local");
    tls_cfg.custom_ca_pem = Some(ca_pem.into_bytes());
    let dot_client = TlsTransport::new(&tls_cfg).unwrap();

    let corpus = [
        QueryCase {
            label: "exact-A-plain",
            qname: "www.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: None,
        },
        QueryCase {
            label: "exact-AAAA",
            qname: "www.diff.example.",
            qtype: RecordType::AAAA,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "multi-TXT",
            qname: "txt.diff.example.",
            qtype: RecordType::TXT,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "apex-SOA",
            qname: "diff.example.",
            qtype: RecordType::SOA,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "cname-to-local-A",
            qname: "alias.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "cname-exact",
            qname: "alias.diff.example.",
            qtype: RecordType::CNAME,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "wildcard-hit",
            qname: "abc.wild.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "ent-nodata",
            qname: "deep.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "nxdomain",
            qname: "missing.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "delegation-glue",
            qname: "host.sub.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "mixed-case-0x20",
            qname: "WwW.DiFf.ExAmPlE.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "rd-0",
            qname: "www.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "rd-1",
            qname: "www.diff.example.",
            qtype: RecordType::A,
            rd: true,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "cd-0",
            qname: "www.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(false),
        },
        QueryCase {
            label: "cd-1",
            qname: "www.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: true,
            edns: Some(false),
        },
        QueryCase {
            label: "dnssec-exact-A-DO1",
            qname: "www.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(true),
        },
        QueryCase {
            label: "dnssec-nxdomain-DO1",
            qname: "missing.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(true),
        },
        QueryCase {
            label: "dnssec-ent-nodata-DO1",
            qname: "deep.diff.example.",
            qtype: RecordType::A,
            rd: false,
            cd: false,
            edns: Some(true),
        },
    ];

    for (idx, case) in corpus.iter().enumerate() {
        let query = case.encode(0x9000 + u16::try_from(idx).unwrap());

        let r_sync_udp = normalize_response(&exchange_udp(sync_udp, &query).await);
        let r_sync_tcp = normalize_response(&exchange_tcp(sync_tcp, &query).await);
        let r_async_udp = normalize_response(&exchange_udp(async_udp, &query).await);
        let r_async_tcp = normalize_response(&exchange_tcp(async_tcp, &query).await);
        let dot_raw = dot_client
            .exchange_tls(sync_dot, &query, Duration::from_secs(2))
            .await
            .unwrap();
        let r_sync_dot = normalize_response(&dot_raw);
        let r_doh_post = normalize_response(&exchange_doh_post(sync_doh, &query).await);
        let r_doh_get = normalize_response(&exchange_doh_get(sync_doh, &query).await);

        let paths = [
            ("sync_tcp", &r_sync_tcp),
            ("async_udp", &r_async_udp),
            ("async_tcp", &r_async_tcp),
            ("sync_dot", &r_sync_dot),
            ("sync_doh_post", &r_doh_post),
            ("sync_doh_get", &r_doh_get),
        ];
        for (path_name, got) in paths {
            assert_eq!(
                got, &r_sync_udp,
                "differential mismatch on case `{}`: {path_name} != sync_udp",
                case.label
            );
        }
    }

    async_rt.shutdown().await;
    sync_rt.shutdown().await;
}
