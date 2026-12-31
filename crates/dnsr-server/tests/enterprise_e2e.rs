//! Enterprise end-to-end integration test exercising local authoritative zones, upstream
//! `SERVFAIL` failover, protective policy blocking with RFC 8914 EDE and allowlist exceptions,
//! atomic hot reload, and live HTTP operational endpoints (`/metrics`, `/readyz`, `/healthz`,
//! `/diagnostics/decisions`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use dnsr_net::{Client, ClientConfig, QueryMode};
use dnsr_proto::{
    EdnsOptionRef, ExtendedDnsErrorCode, HeaderFlags, MessageBuilder, MessageView, Name, OptRecord,
    Question, RData, RDataRef, RecordClass, RecordType, ResourceLimits, ResourceRecord,
    ResponseCode, Ttl, WireWriter,
};
use dnsr_server::{DnsRuntime, load_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("dnsr-enterprise-e2e-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let full = self.path.join(name);
        std::fs::write(&full, contents).unwrap();
        full
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn campus_zone(serial: u32, include_portal: bool) -> String {
    let extra = if include_portal {
        "portal IN A 10.50.0.20\n"
    } else {
        ""
    };
    format!(
        "$ORIGIN campus.edu.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.campus.edu.my. hostmaster.campus.edu.my. {serial} 3600 900 1209600 300\n\
         @ IN NS ns1.campus.edu.my.\n\
         www IN A 10.50.0.10\n\
         {extra}"
    )
}

async fn spawn_upstream(servfail: bool, answer_ip: Ipv4Addr, hits: Arc<AtomicUsize>) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            hits.fetch_add(1, Ordering::Relaxed);
            let Ok(view) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                continue;
            };
            let Some(q) = view.questions().next() else {
                continue;
            };
            let qowned = Question::new(q.qname().to_owned_name(), q.qtype(), q.qclass());
            let rcode = if servfail {
                ResponseCode::SERVFAIL
            } else {
                ResponseCode::NOERROR
            };
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                view.header().id,
                HeaderFlags::response_from(view.header().flags, rcode),
                true,
            )
            .unwrap();
            b.push_question(&qowned).unwrap();
            if !servfail {
                let rr = ResourceRecord::new(
                    qowned.qname.clone(),
                    RecordClass::IN,
                    Ttl::from_wire(60),
                    RData::A(answer_ip),
                );
                let _ = b.try_push_answer(&rr).unwrap();
            }
            let len = b.finish().unwrap();
            let _ = sock.send_to(&out[..len], peer).await;
        }
    });
    addr
}

async fn udp_query_raw(addr: SocketAddr, qname: &str) -> Vec<u8> {
    let mut qbuf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x4444,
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
    b.set_edns(&OptRecord::new(1232)).unwrap();
    let qlen = b.finish().unwrap();

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&qbuf[..qlen], addr).await.unwrap();
    let mut rbuf = vec![0u8; 2048];
    let (n, _) = sock.recv_from(&mut rbuf).await.unwrap();
    rbuf.truncate(n);
    rbuf
}

fn extract_ede(view: &MessageView<'_>) -> Option<ExtendedDnsErrorCode> {
    let opt = view.edns()?;
    for o in opt.options() {
        if let EdnsOptionRef::ExtendedDnsError(ede) = o {
            return Some(ede.info_code());
        }
    }
    None
}

async fn http_get(addr: SocketAddr, path: &str, token: Option<&str>) -> (String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let auth_line = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth_line}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap();
    let status = head.lines().next().unwrap().to_owned();
    (status, body.to_owned())
}

#[tokio::test]
async fn enterprise_forwarding_policy_reload_and_http_endpoints_e2e() {
    let dir = TempDirGuard::create();
    dir.write("campus.zone", &campus_zone(1, false));

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let upstream_a =
        spawn_upstream(true, Ipv4Addr::new(198, 51, 100, 1), Arc::clone(&hits_a)).await;
    let upstream_b =
        spawn_upstream(false, Ipv4Addr::new(198, 51, 100, 42), Arc::clone(&hits_b)).await;

    let cfg_v1 = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         admin_http = \"127.0.0.1:0\"\n\
         [observability]\n\
         enabled = true\n\
         event_queue_capacity = 64\n\
         diagnostics_enabled = true\n\
         decision_log_mode = \"full\"\n\
         admin_auth_token = \"campus-secret-token\"\n\
         [forwarding]\n\
         upstreams = [\"{upstream_a}\", \"{upstream_b}\"]\n\
         timeout_ms = 1000\n\
         failover_on_servfail = true\n\
         serve_stale = true\n\
         serve_stale_max_secs = 60\n\
         cache_max_entries = 1024\n\
         [[profiles]]\n\
         name = \"campus\"\n\
         blocked_domains = [\"blocked.example.\"]\n\
         allowed_domains = [\"allowed.blocked.example.\"]\n\
         [[views]]\n\
         name = \"default\"\n\
         default = true\n\
         [[views.zones]]\n\
         origin = \"campus.edu.my.\"\n\
         file = \"campus.zone\"\n"
    );
    let cfg_path = dir.write("dnsrd.toml", &cfg_v1);
    let resolved_v1 = load_config(&cfg_path).unwrap();

    let runtime = DnsRuntime::start(resolved_v1).await.unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];
    let http_addr = runtime.admin_http_addr().unwrap();

    let mut ccfg = ClientConfig::new(udp_addr);
    ccfg.mode = QueryMode::UdpOnly;
    let client = Client::new(ccfg);

    // 1. Local authoritative zone answered without hitting upstreams.
    let local_resp = client
        .query(
            &Name::from_presentation("www.campus.edu.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let local_view = MessageView::parse(&local_resp.wire, ResourceLimits::DEFAULT).unwrap();
    assert!(local_view.header().flags.is_authoritative());
    assert_eq!(
        local_view.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(10, 50, 0, 10))
    );
    assert_eq!(hits_a.load(Ordering::Relaxed), 0);
    assert_eq!(hits_b.load(Ordering::Relaxed), 0);

    // 2. External query fails over from Upstream A (SERVFAIL) to Upstream B (198.51.100.42).
    let ext_resp = client
        .query(
            &Name::from_presentation("api.external.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let ext_view = MessageView::parse(&ext_resp.wire, ResourceLimits::DEFAULT).unwrap();
    assert!(!ext_view.header().flags.is_authoritative());
    assert_eq!(
        ext_view.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(198, 51, 100, 42))
    );
    assert_eq!(hits_a.load(Ordering::Relaxed), 1);
    assert_eq!(hits_b.load(Ordering::Relaxed), 1);

    // 3. Blocked domain returns NXDOMAIN + EDE(BLOCKED); allowlisted subdomain forwards cleanly.
    let blk_wire = udp_query_raw(udp_addr, "blocked.example.").await;
    let blk_view = MessageView::parse(&blk_wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(blk_view.header().flags.rcode(), ResponseCode::NXDOMAIN);
    assert_eq!(extract_ede(&blk_view), Some(ExtendedDnsErrorCode::BLOCKED));

    let allow_wire = udp_query_raw(udp_addr, "allowed.blocked.example.").await;
    let allow_view = MessageView::parse(&allow_wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(allow_view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(
        allow_view.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(198, 51, 100, 42))
    );

    // 4. Hot reload adds portal.campus.edu.my. and unblocks blocked.example., bumping revision 1 -> 2.
    dir.write("campus.zone", &campus_zone(2, true));
    let cfg_v2 = cfg_v1.replace(
        "blocked_domains = [\"blocked.example.\"]",
        "blocked_domains = []",
    );
    dir.write("dnsrd.toml", &cfg_v2);
    let resolved_v2 = load_config(&cfg_path).unwrap();
    runtime.reload_from_config(&resolved_v2).unwrap();
    assert_eq!(runtime.revision(), 2);

    let portal_resp = client
        .query(
            &Name::from_presentation("portal.campus.edu.my.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    let portal_view = MessageView::parse(&portal_resp.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        portal_view.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(10, 50, 0, 20))
    );

    let unblocked_wire = udp_query_raw(udp_addr, "blocked.example.").await;
    let unblocked_view = MessageView::parse(&unblocked_wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(unblocked_view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(
        unblocked_view.answers().next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(198, 51, 100, 42))
    );

    // 5. Verify live HTTP operational endpoints (unauth 401 + auth 200 + IP redaction).
    let (unauth_metrics, _) = http_get(http_addr, "/metrics", None).await;
    assert_eq!(unauth_metrics, "HTTP/1.1 401 Unauthorized");
    let (unauth_dec, _) = http_get(http_addr, "/diagnostics/decisions", None).await;
    assert_eq!(unauth_dec, "HTTP/1.1 401 Unauthorized");

    let (metrics_status, metrics_body) =
        http_get(http_addr, "/metrics", Some("campus-secret-token")).await;
    assert_eq!(metrics_status, "HTTP/1.1 200 OK");
    assert!(metrics_body.contains("dnsr_queries_total 6\n"));

    let (ready_status, ready_body) = http_get(http_addr, "/readyz", None).await;
    assert_eq!(ready_status, "HTTP/1.1 200 OK");
    assert_eq!(ready_body, "ready\n");

    let (health_status, health_body) = http_get(http_addr, "/healthz", None).await;
    assert_eq!(health_status, "HTTP/1.1 200 OK");
    assert!(health_body.contains("\"status\":\"ok\""));
    assert!(health_body.contains("\"revision\":2"));
    assert!(health_body.contains("\"publication_revision\":2"));
    assert!(health_body.contains("\"content_revision\":2"));

    let (dec_status, dec_body) = http_get(
        http_addr,
        "/diagnostics/decisions",
        Some("campus-secret-token"),
    )
    .await;
    assert_eq!(dec_status, "HTTP/1.1 200 OK");
    assert!(dec_body.contains("\"client_ip\":\"127.0.0.0/24\""));
    assert!(!dec_body.contains("127.0.0.1"));
    assert!(dec_body.contains("\"action\":\"authoritative\""));
    assert!(dec_body.contains("\"action\":\"forward\""));
    assert!(dec_body.contains("\"action\":\"nxdomain\""));
    assert!(dec_body.contains("\"ede_code\":15"));

    let (nf_status, _) = http_get(http_addr, "/nope", None).await;
    assert_eq!(nf_status, "HTTP/1.1 404 Not Found");

    // 6. Clean shutdown.
    runtime.shutdown().await;
}

#[tokio::test]
async fn enterprise_named_upstream_groups_conditional_rules_and_lkg_recovery_e2e() {
    let dir = TempDirGuard::create();
    dir.write("campus.zone", &campus_zone(1, false));
    let lkg_path = dir.path.join("state/dnsrd-lkg.toml");

    // Two distinct upstream groups: campus_external -> 203.0.113.10, internal_ad -> 10.90.0.5.
    let ext_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ext_addr = ext_sock.local_addr().unwrap();
    let ext_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ext_done_task = Arc::clone(&ext_done);
    let ext_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        let (n, peer) = ext_sock.recv_from(&mut buf).await.unwrap();
        let view = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
        let q = view.questions().next().unwrap().to_owned_question();
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut out, ResourceLimits::DEFAULT),
            view.header().id,
            HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
            true,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        let _ = b
            .try_push_answer(&ResourceRecord::new(
                q.qname,
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::A(Ipv4Addr::new(203, 0, 113, 10)),
            ))
            .unwrap();
        let len = b.finish().unwrap();
        ext_sock.send_to(&out[..len], peer).await.unwrap();
        ext_done_task.store(true, Ordering::Release);
    });

    let ad_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ad_addr = ad_sock.local_addr().unwrap();
    let ad_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ad_done_task = Arc::clone(&ad_done);
    let ad_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        let (n, peer) = ad_sock.recv_from(&mut buf).await.unwrap();
        let view = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
        let q = view.questions().next().unwrap().to_owned_question();
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut out, ResourceLimits::DEFAULT),
            view.header().id,
            HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
            true,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        let _ = b
            .try_push_answer(&ResourceRecord::new(
                q.qname,
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::A(Ipv4Addr::new(10, 90, 0, 5)),
            ))
            .unwrap();
        let len = b.finish().unwrap();
        ad_sock.send_to(&out[..len], peer).await.unwrap();
        ad_done_task.store(true, Ordering::Release);
    });

    let cfg_v1 = format!(
        "schema_version = 1\n\
         lkg_state_path = \"{}\"\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         [forwarding]\n\
         timeout_ms = 500\n\
         [forwarding.groups.campus_external]\n\
         upstreams = [\"{ext_addr}\"]\n\
         [forwarding.groups.internal_ad]\n\
         upstreams = [\"{ad_addr}\"]\n\
         [[forwarding.rules]]\n\
         suffix = \"ad.corp.test.\"\n\
         group = \"internal_ad\"\n\
         [[profiles]]\n\
         name = \"campus\"\n\
         resolver_profile = \"campus_external\"\n\
         blocked_domains = [\"deny1.test.\"]\n",
        lkg_path.to_string_lossy().replace('\\', "/")
    );
    let cfg_path = dir.write("dnsrd.toml", &cfg_v1);
    let resolved_v1 = load_config(&cfg_path).unwrap();
    let rt = DnsRuntime::start(resolved_v1).await.unwrap();
    assert!(lkg_path.exists());

    let udp_addr = rt.local_udp_addrs()[0];
    let mut ccfg = ClientConfig::new(udp_addr);
    ccfg.mode = QueryMode::UdpOnly;
    let client = Client::new(ccfg);

    // Query default external group and conditional internal_ad suffix group.
    let ext_r1 = client
        .query(
            &Name::from_presentation("news.external.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    assert_eq!(
        MessageView::parse(&ext_r1.wire, ResourceLimits::DEFAULT)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata(),
        RDataRef::A(Ipv4Addr::new(203, 0, 113, 10))
    );

    let ad_r1 = client
        .query(
            &Name::from_presentation("dc1.ad.corp.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    assert_eq!(
        MessageView::parse(&ad_r1.wire, ResourceLimits::DEFAULT)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata(),
        RDataRef::A(Ipv4Addr::new(10, 90, 0, 5))
    );

    ext_task.await.unwrap();
    ad_task.await.unwrap();
    assert!(ext_done.load(Ordering::Acquire));
    assert!(ad_done.load(Ordering::Acquire));

    // Policy-only hot reload persists updated LKG and preserves warm caches for BOTH groups!
    let cfg_v2 = cfg_v1.replace("deny1.test.", "deny2.test.");
    dir.write("dnsrd.toml", &cfg_v2);
    let resolved_v2 = load_config(&cfg_path).unwrap();
    rt.reload_from_config(&resolved_v2).unwrap();
    assert_eq!(rt.publication_revision(), 2);

    let ext_r2 = client
        .query(
            &Name::from_presentation("news.external.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    assert_eq!(
        MessageView::parse(&ext_r2.wire, ResourceLimits::DEFAULT)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata(),
        RDataRef::A(Ipv4Addr::new(203, 0, 113, 10))
    );

    let ad_r2 = client
        .query(
            &Name::from_presentation("dc1.ad.corp.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .unwrap();
    assert_eq!(
        MessageView::parse(&ad_r2.wire, ResourceLimits::DEFAULT)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata(),
        RDataRef::A(Ipv4Addr::new(10, 90, 0, 5))
    );

    // Corrupt primary config file -> load_config_with_lkg_fallback recovers cleanly from LKG!
    dir.write("dnsrd.toml", "schema_version = 999\nbroken = [");
    let (recovered, used_lkg) =
        dnsr_server::load_config_with_lkg_fallback(&cfg_path, &lkg_path).unwrap();
    assert!(used_lkg);
    assert_eq!(
        recovered.profiles[0].blocked_domains,
        vec![Name::from_presentation("deny2.test.").unwrap()]
    );

    rt.shutdown().await;
}
