//! Two-node institutional deployment acceptance test and continuous validation of
//! `examples/enterprise/dnsrd.toml`.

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
use dnsr_server::{DnsRuntime, compile_candidate, load_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("dnsr-two-node-{}-{id}", std::process::id()));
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

async fn spawn_stoppable_upstream(
    servfail: bool,
    answer_ip: Ipv4Addr,
    hits: Arc<AtomicUsize>,
) -> (SocketAddr, watch::Sender<bool>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        loop {
            let recv_res = tokio::select! {
                _ = stop_rx.changed() => break,
                res = sock.recv_from(&mut buf) => res,
            };
            let Ok((n, peer)) = recv_res else {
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
                let _ = b
                    .try_push_answer(&ResourceRecord::new(
                        qowned.qname.clone(),
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::A(answer_ip),
                    ))
                    .unwrap();
            }
            let len = b.finish().unwrap();
            let _ = sock.send_to(&out[..len], peer).await;
        }
    });
    (addr, stop_tx)
}

async fn udp_query_edns(addr: SocketAddr, qname: &str) -> Vec<u8> {
    let mut qbuf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0x7777,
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
    (head.lines().next().unwrap().to_owned(), body.to_owned())
}

fn node_config(
    ad_addr: SocketAddr,
    ext_a: SocketAddr,
    ext_b: SocketAddr,
    rpz_file: &str,
    lkg_file: &str,
) -> String {
    format!(
        "schema_version = 1\n\
         lkg_state_path = \"{lkg_file}\"\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         admin_http = \"127.0.0.1:0\"\n\
         [observability]\n\
         enabled = true\n\
         diagnostics_enabled = true\n\
         decision_log_mode = \"full\"\n\
         client_redaction = \"subnet_prefix\"\n\
         redact_qname = true\n\
         admin_auth_token = \"cluster-ops-token\"\n\
         [forwarding]\n\
         timeout_ms = 500\n\
         failover_on_servfail = true\n\
         serve_stale = true\n\
         [forwarding.groups.campus_external]\n\
         upstreams = [\"{ext_a}\", \"{ext_b}\"]\n\
         [forwarding.groups.internal_ad]\n\
         upstreams = [\"{ad_addr}\"]\n\
         [[forwarding.rules]]\n\
         suffix = \"ad.campus.edu.my.\"\n\
         group = \"internal_ad\"\n\
         [[profiles]]\n\
         name = \"campus\"\n\
         networks = [\"127.0.0.0/8\"]\n\
         rpz_file = \"{rpz_file}\"\n\
         resolver_group = \"campus_external\"\n\
         cache_partition = \"campus_part\"\n\
         [access_control]\n\
         unmatched_client_policy = \"authoritative_only\"\n\
         [[views]]\n\
         name = \"default\"\n\
         default = true\n\
         [[views.zones]]\n\
         origin = \"campus.edu.my.\"\n\
         file = \"campus.edu.my.zone\"\n"
    )
}

#[tokio::test]
async fn two_node_institutional_deployment_failover_reload_rollback_and_survivability() {
    let dir = TempDirGuard::create();
    dir.write(
        "campus.edu.my.zone",
        "$ORIGIN campus.edu.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.campus.edu.my. hostmaster.campus.edu.my. 1 3600 900 1209600 300\n\
         @ IN NS ns1.campus.edu.my.\n\
         www IN A 10.50.0.80\n",
    );
    dir.write("rpz-v1.rpz", "blocked.example CNAME .\n");
    dir.write(
        "rpz-v2.rpz",
        "blocked.example CNAME .\nnewly-blocked.example CNAME .\n",
    );

    let ad_hits = Arc::new(AtomicUsize::new(0));
    let ext_a_hits = Arc::new(AtomicUsize::new(0));
    let ext_b_hits = Arc::new(AtomicUsize::new(0));

    let (ad_addr, _stop_ad) =
        spawn_stoppable_upstream(false, Ipv4Addr::new(10, 90, 0, 5), Arc::clone(&ad_hits)).await;
    let (ext_a_addr, _stop_a) = spawn_stoppable_upstream(
        true,
        Ipv4Addr::new(198, 51, 100, 1),
        Arc::clone(&ext_a_hits),
    )
    .await;
    let (ext_b_addr, stop_b) = spawn_stoppable_upstream(
        false,
        Ipv4Addr::new(198, 51, 100, 77),
        Arc::clone(&ext_b_hits),
    )
    .await;

    let n1_cfg_path = dir.write(
        "node1.toml",
        &node_config(ad_addr, ext_a_addr, ext_b_addr, "rpz-v1.rpz", "n1-lkg.toml"),
    );
    let n2_cfg_path = dir.write(
        "node2.toml",
        &node_config(ad_addr, ext_a_addr, ext_b_addr, "rpz-v1.rpz", "n2-lkg.toml"),
    );

    let node1 = DnsRuntime::start(load_config(&n1_cfg_path).unwrap())
        .await
        .unwrap();
    let node2 = DnsRuntime::start(load_config(&n2_cfg_path).unwrap())
        .await
        .unwrap();

    let n1_udp = node1.local_udp_addrs()[0];
    let n2_udp = node2.local_udp_addrs()[0];
    let n2_http = node2.admin_http_addr().unwrap();

    // 1. Both nodes serve local campus.edu.my. (AA=1), conditionally forward ad.campus.edu.my.,
    //    fail over api.external.test. from Upstream A (SERVFAIL) to B (198.51.100.77), and block
    //    blocked.example. via RPZ (NXDOMAIN + EDE FILTERED).
    for (label, udp) in [("node1", n1_udp), ("node2", n2_udp)] {
        let mut ccfg = ClientConfig::new(udp);
        ccfg.mode = QueryMode::UdpOnly;
        let client = Client::new(ccfg);

        let local = client
            .query(
                &Name::from_presentation("www.campus.edu.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let local_v = MessageView::parse(&local.wire, ResourceLimits::DEFAULT).unwrap();
        assert!(local_v.header().flags.is_authoritative(), "{label} AA");
        assert_eq!(
            local_v.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(10, 50, 0, 80))
        );

        let ad = client
            .query(
                &Name::from_presentation("dc1.ad.campus.edu.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let ad_v = MessageView::parse(&ad.wire, ResourceLimits::DEFAULT).unwrap();
        assert!(!ad_v.header().flags.is_authoritative(), "{label} AD AA=0");
        assert_eq!(
            ad_v.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(10, 90, 0, 5))
        );

        let ext = client
            .query(
                &Name::from_presentation("api.external.test.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let ext_v = MessageView::parse(&ext.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            ext_v.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(198, 51, 100, 77))
        );

        let blk_wire = udp_query_edns(udp, "blocked.example.").await;
        let blk_v = MessageView::parse(&blk_wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(blk_v.header().flags.rcode(), ResponseCode::NXDOMAIN);
        assert_eq!(extract_ede(&blk_v), Some(ExtendedDnsErrorCode::FILTERED));
    }

    assert_eq!(ad_hits.load(Ordering::Relaxed), 2);
    assert_eq!(ext_a_hits.load(Ordering::Relaxed), 2);
    assert_eq!(ext_b_hits.load(Ordering::Relaxed), 2);

    // 2. Policy-only hot reload on Node 1 advances publication/content revision 1 -> 2, blocks
    //    newly-blocked.example., and preserves warm cache; rollback -> pub 3 / content 1.
    let n1_v2_path = dir.write(
        "node1-v2.toml",
        &node_config(ad_addr, ext_a_addr, ext_b_addr, "rpz-v2.rpz", "n1-lkg.toml"),
    );
    let n1_v2_cfg = load_config(&n1_v2_path).unwrap();
    let s2 = node1.reload_from_config_cas(&n1_v2_cfg, Some(1)).unwrap();
    assert_eq!(s2.publication_revision, 2);
    assert_eq!(s2.content_revision, 2);

    let blk2 = udp_query_edns(n1_udp, "newly-blocked.example.").await;
    assert_eq!(
        MessageView::parse(&blk2, ResourceLimits::DEFAULT)
            .unwrap()
            .header()
            .flags
            .rcode(),
        ResponseCode::NXDOMAIN
    );

    // Warm cache check on Node 1 does not hit Upstream B again.
    let cached1 = udp_query_edns(n1_udp, "api.external.test.").await;
    assert_eq!(
        MessageView::parse(&cached1, ResourceLimits::DEFAULT)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata(),
        RDataRef::A(Ipv4Addr::new(198, 51, 100, 77))
    );
    assert_eq!(ext_b_hits.load(Ordering::Relaxed), 2);

    let s3 = node1.rollback().unwrap();
    assert_eq!(s3.publication_revision, 3);
    assert_eq!(s3.content_revision, 1);

    // After rollback, newly-blocked.example. is no longer blocked and resolves via Upstream B.
    let unblk = udp_query_edns(n1_udp, "newly-blocked.example.").await;
    let unblk_v = MessageView::parse(&unblk, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(unblk_v.header().flags.rcode(), ResponseCode::NOERROR);

    // 3. Shut down Node 1 AND External Upstream B -> Node 2 continues uninterrupted.
    node1.shutdown().await;
    let _ = stop_b.send(true);

    let n2_local = udp_query_edns(n2_udp, "www.campus.edu.my.").await;
    assert_eq!(
        MessageView::parse(&n2_local, ResourceLimits::DEFAULT)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata(),
        RDataRef::A(Ipv4Addr::new(10, 50, 0, 80))
    );

    // Warm cache serves api.external.test. even after Upstream B is offline.
    let n2_cached = udp_query_edns(n2_udp, "api.external.test.").await;
    assert_eq!(
        MessageView::parse(&n2_cached, ResourceLimits::DEFAULT)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata(),
        RDataRef::A(Ipv4Addr::new(198, 51, 100, 77))
    );

    let n2_blk = udp_query_edns(n2_udp, "blocked.example.").await;
    assert_eq!(
        MessageView::parse(&n2_blk, ResourceLimits::DEFAULT)
            .unwrap()
            .header()
            .flags
            .rcode(),
        ResponseCode::NXDOMAIN
    );

    let (ready_status, ready_body) = http_get(n2_http, "/readyz", None).await;
    assert_eq!(ready_status, "HTTP/1.1 200 OK");
    assert_eq!(ready_body, "ready\n");

    let (metrics_status, metrics_body) =
        http_get(n2_http, "/metrics", Some("cluster-ops-token")).await;
    assert_eq!(metrics_status, "HTTP/1.1 200 OK");
    assert!(metrics_body.contains("dnsr_queries_total "));

    for lkg_name in ["n1-lkg.toml", "n2-lkg.toml"] {
        let lkg_body = std::fs::read_to_string(dir.path.join(lkg_name)).unwrap();
        assert!(
            !lkg_body.contains("cluster-ops-token"),
            "{lkg_name} leaked admin_auth_token"
        );
    }

    node2.shutdown().await;
}

#[test]
fn enterprise_example_config_compiles_cleanly() {
    let cfg_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/enterprise/dnsrd.toml");
    let cfg = load_config(&cfg_path).unwrap();
    let candidate = compile_candidate(&cfg, None, 1_700_000_000).unwrap();
    assert_eq!(candidate.zone_generations.len(), 1);
    assert_eq!(candidate.profiles.len(), 2);
    assert_eq!(candidate.inlined_zones.len(), 1);
    assert_eq!(candidate.inlined_rpz.len(), 1);
}
