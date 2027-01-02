//! End-to-end operational resilience test verifying lock-free per-view Prometheus metrics,
//! health/readiness endpoints, zero dropped queries across live config reload and instant
//! deployment rollback, upstream failover, RFC 8767 serve-stale, and upstream recovery under
//! continuous UDP and TCP traffic.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "dnsr-op-resilience-{tag}-{}-{}",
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

struct MockUpstream {
    addr: SocketAddr,
    healthy: Arc<AtomicBool>,
    default_ttl: Arc<AtomicU32>,
    task: tokio::task::JoinHandle<()>,
}

impl MockUpstream {
    async fn spawn(ip: Ipv4Addr) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let healthy = Arc::new(AtomicBool::new(true));
        let default_ttl = Arc::new(AtomicU32::new(1));
        let healthy_task = Arc::clone(&healthy);
        let ttl_task = Arc::clone(&default_ttl);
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
                let is_healthy = healthy_task.load(Ordering::Acquire);
                let mut flags = HeaderFlags::response_from(
                    view.header().flags,
                    if is_healthy {
                        ResponseCode::NOERROR
                    } else {
                        ResponseCode::SERVFAIL
                    },
                );
                flags.set_recursion_available(true);
                let mut mb = MessageBuilder::new(
                    WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                    view.header().id,
                    flags,
                    false,
                )
                .unwrap();
                mb.push_question(&q.to_owned_question()).unwrap();
                if is_healthy {
                    let ttl_secs = if qname.to_string().eq_ignore_ascii_case("steady.example.") {
                        60
                    } else {
                        ttl_task.load(Ordering::Acquire)
                    };
                    let rr = ResourceRecord::new(
                        qname,
                        RecordClass::IN,
                        Ttl::from_wire(ttl_secs),
                        RData::A(ip),
                    );
                    mb.try_push_answer(&rr).unwrap();
                }
                let len = mb.finish().unwrap();
                let _ = sock.send_to(&out[..len], peer).await;
            }
        });
        Self {
            addr,
            healthy,
            default_ttl,
            task,
        }
    }

    fn set_healthy(&self, value: bool) {
        self.healthy.store(value, Ordering::Release);
    }

    fn abort(self) {
        let _ = &self.default_ttl;
        self.task.abort();
    }
}

fn zone_text(serial: u32, last_octet: u8) -> String {
    format!(
        "$ORIGIN resilience.example.\n\
         $TTL 300\n\
         @ IN SOA ns1.resilience.example. hm.resilience.example. {serial} 3600 600 86400 300\n\
         @ IN NS ns1.resilience.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.{last_octet}\n"
    )
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn build_signed_query(id: u16, qname: &str, key: &TsigKey) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(true),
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
    let mut signed = vec![0u8; 1024];
    let (slen, _) =
        sign_message(&buf[..qlen], key, now_epoch_secs(), 300, None, &mut signed).unwrap();
    signed.truncate(slen);
    signed
}

fn parse_rcode_and_a(wire: &[u8]) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let view = MessageView::parse(wire, ResourceLimits::DEFAULT)
        .map_err(|err| format!("parse failed: {err}"))?;
    let rcode = view.header().flags.rcode();
    let ip = view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(addr) => Some(addr),
        _ => None,
    });
    Ok((rcode, ip))
}

async fn send_udp_query(
    sock: &UdpSocket,
    server: SocketAddr,
    id: u16,
    qname: &str,
    key: &TsigKey,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let wire = build_signed_query(id, qname, key);
    let mut rbuf = [0u8; 2048];
    let mut received = None;
    for _ in 0..5 {
        sock.send_to(&wire, server)
            .await
            .map_err(|err| format!("udp send failed: {err}"))?;
        match tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf)).await {
            Ok(Ok((n, _))) => {
                received = Some(n);
                break;
            }
            Ok(Err(err)) => return Err(format!("udp recv failed: {err}")),
            Err(_) => {}
        }
    }
    let n = received.ok_or_else(|| String::from("udp recv timed out"))?;
    parse_rcode_and_a(&rbuf[..n])
}

async fn send_tcp_query(
    server: SocketAddr,
    id: u16,
    qname: &str,
    key: &TsigKey,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let wire = build_signed_query(id, qname, key);
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(server))
        .await
        .map_err(|_| String::from("tcp connect timed out"))?
        .map_err(|err| format!("tcp connect failed: {err}"))?;
    let len_be = u16::try_from(wire.len())
        .map_err(|_| String::from("query too large"))?
        .to_be_bytes();
    stream
        .write_all(&len_be)
        .await
        .map_err(|err| format!("tcp write len failed: {err}"))?;
    stream
        .write_all(&wire)
        .await
        .map_err(|err| format!("tcp write body failed: {err}"))?;
    let mut resp_len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut resp_len_buf))
        .await
        .map_err(|_| String::from("tcp read len timed out"))?
        .map_err(|err| format!("tcp read len failed: {err}"))?;
    let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
    let mut resp_buf = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut resp_buf))
        .await
        .map_err(|_| String::from("tcp read body timed out"))?
        .map_err(|err| format!("tcp read body failed: {err}"))?;
    parse_rcode_and_a(&resp_buf)
}

async fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head.lines().next().unwrap().to_owned();
    (status, body.to_owned())
}

fn prom_value(body: &str, metric_and_labels: &str) -> Option<u64> {
    body.lines().find_map(|line| {
        line.strip_prefix(metric_and_labels)
            .and_then(|rest| rest.strip_prefix(' '))
            .and_then(|val| val.trim().parse::<u64>().ok())
    })
}

fn json_u64(body: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let rest = body.split_once(&pat)?.1;
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

#[tokio::test]
async fn operational_resilience_under_live_traffic_reports_per_view_metrics() {
    let dir = TempDirGuard::new("live");
    let zone_path = dir.0.join("resilience.example.zone");
    let rpz_path = dir.0.join("policy.rpz");
    std::fs::write(&zone_path, zone_text(1, 10)).unwrap();
    std::fs::write(&rpz_path, "$TTL 60\nblocked1.example IN CNAME .\n").unwrap();

    let primary = MockUpstream::spawn(Ipv4Addr::new(198, 51, 100, 11)).await;
    let backup = MockUpstream::spawn(Ipv4Addr::new(198, 51, 100, 22)).await;

    let alpha_secret = b"alpha-view-secret-12345".to_vec();
    let beta_secret = b"beta-view-secret-123456".to_vec();
    let alpha_key = TsigKey::new(
        Name::from_presentation("alpha-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        alpha_secret,
    )
    .unwrap();
    let beta_key = TsigKey::new(
        Name::from_presentation("beta-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        beta_secret,
    )
    .unwrap();

    let toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
admin_http = "127.0.0.1:0"

[observability]
enabled = true

[forwarding]
upstreams = ["{primary_addr}", "{backup_addr}"]
timeout_ms = 250
failover_on_servfail = true
serve_stale = true
serve_stale_max_secs = 60

[policy_sets.rpz-policy]
rpz_files = ["policy.rpz"]

[[tsig_keys]]
name = "alpha-key."
algorithm = "hmac-sha256"
secret_b64 = "YWxwaGEtdmlldy1zZWNyZXQtMTIzNDU="

[[tsig_keys]]
name = "beta-key."
algorithm = "hmac-sha256"
secret_b64 = "YmV0YS12aWV3LXNlY3JldC0xMjM0NTY="

[[views]]
name = "view_alpha"
match_tsig_keys = ["alpha-key."]
policy_sets = ["rpz-policy"]

[views.resolution]
recursion = true

[[views.zones]]
origin = "resilience.example."
file = "resilience.example.zone"

[[views]]
name = "view_beta"
match_tsig_keys = ["beta-key."]
policy_sets = ["rpz-policy"]

[views.resolution]
recursion = true

[[views.zones]]
origin = "resilience.example."
file = "resilience.example.zone"
"#,
        primary_addr = primary.addr,
        backup_addr = backup.addr
    );

    let cfg = parse_config_str(&toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];
    let tcp_addr = runtime.local_tcp_addrs()[0];
    let http_addr = runtime.admin_http_addr().unwrap();

    // Warm steady.example. (TTL=60s) in both views before toggling upstreams.
    let sock_main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(
        send_udp_query(&sock_main, udp_addr, 1, "steady.example.", &alpha_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 11)))
    );
    assert_eq!(
        send_udp_query(&sock_main, udp_addr, 2, "steady.example.", &beta_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 11)))
    );

    // Continuous UDP + TCP background load across both views.
    let stop = Arc::new(AtomicBool::new(false));
    let total_ok = Arc::new(AtomicU64::new(0));
    let total_err = Arc::new(AtomicU64::new(0));
    let mut bg_tasks = Vec::new();
    for (view_idx, key) in [(0u16, alpha_key.clone()), (1u16, beta_key.clone())] {
        let stop_udp = Arc::clone(&stop);
        let ok_udp = Arc::clone(&total_ok);
        let err_udp = Arc::clone(&total_err);
        let key_udp = key.clone();
        bg_tasks.push(tokio::spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut seq = 100u16.wrapping_add(view_idx * 1000);
            while !stop_udp.load(Ordering::Relaxed) {
                seq = seq.wrapping_add(1);
                let res_auth =
                    send_udp_query(&sock, udp_addr, seq, "www.resilience.example.", &key_udp).await;
                let auth_ok = matches!(
                    res_auth,
                    Ok((ResponseCode::NOERROR, Some(ip)))
                        if ip == Ipv4Addr::new(192, 0, 2, 10) || ip == Ipv4Addr::new(192, 0, 2, 20)
                );
                let res_blk = send_udp_query(
                    &sock,
                    udp_addr,
                    seq.wrapping_add(1),
                    "blocked1.example.",
                    &key_udp,
                )
                .await;
                let blk_ok = matches!(res_blk, Ok((ResponseCode::NXDOMAIN, None)));
                let res_cache = send_udp_query(
                    &sock,
                    udp_addr,
                    seq.wrapping_add(2),
                    "steady.example.",
                    &key_udp,
                )
                .await;
                let cache_ok = matches!(
                    res_cache,
                    Ok((ResponseCode::NOERROR, Some(ip)))
                        if ip == Ipv4Addr::new(198, 51, 100, 11)
                );
                if auth_ok && blk_ok && cache_ok {
                    ok_udp.fetch_add(3, Ordering::Relaxed);
                } else {
                    err_udp.fetch_add(1, Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }));

        let stop_tcp = Arc::clone(&stop);
        let ok_tcp = Arc::clone(&total_ok);
        let err_tcp = Arc::clone(&total_err);
        let key_tcp = key;
        bg_tasks.push(tokio::spawn(async move {
            let mut seq = 5000u16.wrapping_add(view_idx * 1000);
            while !stop_tcp.load(Ordering::Relaxed) {
                seq = seq.wrapping_add(1);
                let res = send_tcp_query(tcp_addr, seq, "www.resilience.example.", &key_tcp).await;
                let ok = matches!(
                    res,
                    Ok((ResponseCode::NOERROR, Some(ip)))
                        if ip == Ipv4Addr::new(192, 0, 2, 10) || ip == Ipv4Addr::new(192, 0, 2, 20)
                );
                if ok {
                    ok_tcp.fetch_add(1, Ordering::Relaxed);
                } else {
                    err_tcp.fetch_add(1, Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }));
    }

    // Let background traffic run briefly before reload.
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Phase 1: Hot config reload updating authoritative RR + adding RPZ block.
    std::fs::write(&zone_path, zone_text(2, 20)).unwrap();
    std::fs::write(
        &rpz_path,
        "$TTL 60\nblocked1.example IN CNAME .\nblocked2.example IN CNAME .\n",
    )
    .unwrap();
    runtime.reload_from_config(&cfg).unwrap();

    assert_eq!(
        send_udp_query(
            &sock_main,
            udp_addr,
            10,
            "www.resilience.example.",
            &alpha_key
        )
        .await
        .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 20)))
    );
    assert_eq!(
        send_tcp_query(tcp_addr, 11, "blocked2.example.", &beta_key)
            .await
            .unwrap(),
        (ResponseCode::NXDOMAIN, None)
    );
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Phase 2: Instant deployment rollback restores v1 zone RR and unblocks blocked2.example.
    let _rev = runtime.rollback_deployment().unwrap();
    assert_eq!(
        send_udp_query(
            &sock_main,
            udp_addr,
            12,
            "www.resilience.example.",
            &alpha_key
        )
        .await
        .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 10)))
    );
    assert_eq!(
        send_udp_query(&sock_main, udp_addr, 13, "blocked2.example.", &beta_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 11)))
    );

    // Phase 3: Upstream outage -> failover -> both down -> RFC 8767 serve-stale -> recovery.
    assert_eq!(
        send_udp_query(&sock_main, udp_addr, 20, "failover.example.", &alpha_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 11)))
    );
    // Repeat immediately to force a warm cache hit in view_alpha.
    assert_eq!(
        send_udp_query(&sock_main, udp_addr, 21, "failover.example.", &alpha_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 11)))
    );

    // Primary down -> automatic failover to backup upstream.
    primary.set_healthy(false);
    assert_eq!(
        send_udp_query(&sock_main, udp_addr, 22, "failover2.example.", &alpha_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 22)))
    );

    // Wait for failover.example. (TTL=1s) to expire, take both upstreams down -> serve stale.
    tokio::time::sleep(Duration::from_millis(1250)).await;
    backup.set_healthy(false);
    assert_eq!(
        send_udp_query(&sock_main, udp_addr, 23, "failover.example.", &alpha_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 11)))
    );

    // Bring primary upstream back up -> fresh resolution succeeds.
    primary.set_healthy(true);
    assert_eq!(
        send_udp_query(&sock_main, udp_addr, 24, "recovered.example.", &alpha_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(198, 51, 100, 11)))
    );

    stop.store(true, Ordering::Release);
    for t in bg_tasks {
        t.await.unwrap();
    }
    assert_eq!(
        total_err.load(Ordering::Relaxed),
        0,
        "expected zero dropped or failed queries across reload, rollback, and upstream churn"
    );
    assert!(total_ok.load(Ordering::Relaxed) > 0);

    // Scrape /readyz, /healthz, and /metrics.
    let (ready_status, ready_body) = http_get(http_addr, "/readyz").await;
    assert_eq!(ready_status, "HTTP/1.1 200 OK");
    assert_eq!(ready_body, "ready\n");

    let (health_status, health_body) = http_get(http_addr, "/healthz").await;
    assert_eq!(health_status, "HTTP/1.1 200 OK");
    assert!(
        health_body.contains("\"listeners_healthy\":true"),
        "unexpected /healthz body: {health_body}"
    );
    let configured_udp = json_u64(&health_body, "configured_udp_workers").unwrap();
    let running_udp = json_u64(&health_body, "running_udp_workers").unwrap();
    assert!(configured_udp > 0);
    assert_eq!(configured_udp, running_udp);
    let tcp_configured = json_u64(&health_body, "tcp_configured").unwrap();
    let tcp_running = json_u64(&health_body, "tcp_running").unwrap();
    assert!(tcp_configured > 0);
    assert_eq!(tcp_configured, tcp_running);

    let (metrics_status, metrics_body) = http_get(http_addr, "/metrics").await;
    assert_eq!(metrics_status, "HTTP/1.1 200 OK");
    for view in ["view_alpha", "view_beta"] {
        assert!(
            prom_value(
                &metrics_body,
                &format!("dnsr_view_queries_total{{view=\"{view}\"}}")
            )
            .unwrap_or(0)
                > 0,
            "missing dnsr_view_queries_total for {view}"
        );
        let lat_count = prom_value(
            &metrics_body,
            &format!("dnsr_view_latency_microseconds_count{{view=\"{view}\"}}"),
        )
        .unwrap_or(0);
        assert!(
            lat_count > 0,
            "missing dnsr_view_latency_microseconds_count for {view}"
        );
        assert_eq!(
            prom_value(
                &metrics_body,
                &format!("dnsr_view_latency_microseconds_bucket{{view=\"{view}\",le=\"+Inf\"}}")
            ),
            Some(lat_count),
            "histogram +Inf bucket must equal _count for {view}"
        );
        assert!(
            prom_value(
                &metrics_body,
                &format!("dnsr_view_policy_outcomes_total{{view=\"{view}\",action=\"allow\"}}")
            )
            .unwrap_or(0)
                > 0,
            "missing allow policy metric for {view}"
        );
        assert!(
            prom_value(
                &metrics_body,
                &format!("dnsr_view_policy_outcomes_total{{view=\"{view}\",action=\"block\"}}")
            )
            .unwrap_or(0)
                > 0,
            "missing block policy metric for {view}"
        );
    }
    for outcome in ["hit", "miss", "stale"] {
        assert!(
            prom_value(
                &metrics_body,
                &format!(
                    "dnsr_view_cache_outcomes_total{{view=\"view_alpha\",outcome=\"{outcome}\"}}"
                )
            )
            .unwrap_or(0)
                > 0,
            "missing {outcome} cache metric for view_alpha:\n{metrics_body}"
        );
    }

    runtime.shutdown().await;
    primary.abort();
    backup.abort();
}

#[tokio::test]
async fn rollback_restoring_removed_view_shares_single_metric_registry() {
    let dir = TempDirGuard::new("rollback-view-metrics");
    let zone_path = dir.0.join("resilience.example.zone");
    let rpz_path = dir.0.join("policy.rpz");
    std::fs::write(&zone_path, zone_text(1, 10)).unwrap();
    std::fs::write(&rpz_path, "$TTL 60\nblocked1.example IN CNAME .\n").unwrap();

    let alpha_key = TsigKey::new(
        Name::from_presentation("alpha-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"alpha-view-secret-12345".to_vec(),
    )
    .unwrap();
    let beta_key = TsigKey::new(
        Name::from_presentation("beta-key.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"beta-view-secret-123456".to_vec(),
    )
    .unwrap();

    let two_views_toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
admin_http = "127.0.0.1:0"

[observability]
enabled = true

[policy_sets.rpz-policy]
rpz_files = ["policy.rpz"]

[[tsig_keys]]
name = "alpha-key."
algorithm = "hmac-sha256"
secret_b64 = "YWxwaGEtdmlldy1zZWNyZXQtMTIzNDU="

[[tsig_keys]]
name = "beta-key."
algorithm = "hmac-sha256"
secret_b64 = "YmV0YS12aWV3LXNlY3JldC0xMjM0NTY="

[[views]]
name = "view_alpha"
match_tsig_keys = ["alpha-key."]
policy_sets = ["rpz-policy"]

[views.resolution]
recursion = false

[[views.zones]]
origin = "resilience.example."
file = "resilience.example.zone"

[[views]]
name = "view_beta"
match_tsig_keys = ["beta-key."]
policy_sets = ["rpz-policy"]

[views.resolution]
recursion = false

[[views.zones]]
origin = "resilience.example."
file = "resilience.example.zone"
"#;
    let one_view_toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
admin_http = "127.0.0.1:0"

[observability]
enabled = true

[policy_sets.rpz-policy]
rpz_files = ["policy.rpz"]

[[tsig_keys]]
name = "alpha-key."
algorithm = "hmac-sha256"
secret_b64 = "YWxwaGEtdmlldy1zZWNyZXQtMTIzNDU="

[[tsig_keys]]
name = "beta-key."
algorithm = "hmac-sha256"
secret_b64 = "YmV0YS12aWV3LXNlY3JldC0xMjM0NTY="

[[views]]
name = "view_alpha"
match_tsig_keys = ["alpha-key."]
policy_sets = ["rpz-policy"]

[views.resolution]
recursion = false

[[views.zones]]
origin = "resilience.example."
file = "resilience.example.zone"
"#;

    let cfg_two = parse_config_str(two_views_toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg_two).await.unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];
    let http_addr = runtime.admin_http_addr().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // 1. Query both views initially.
    for id in 1..=2u16 {
        assert_eq!(
            send_udp_query(&sock, udp_addr, id, "www.resilience.example.", &alpha_key)
                .await
                .unwrap(),
            (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 10)))
        );
        assert_eq!(
            send_udp_query(
                &sock,
                udp_addr,
                id + 10,
                "www.resilience.example.",
                &beta_key
            )
            .await
            .unwrap(),
            (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 10)))
        );
    }

    // 2. Reload removing view_beta; query continuing view_alpha.
    let cfg_one = parse_config_str(one_view_toml, &dir.0).unwrap();
    runtime.reload_from_config(&cfg_one).unwrap();
    assert_eq!(
        send_udp_query(&sock, udp_addr, 30, "www.resilience.example.", &alpha_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 10)))
    );

    // 3. Roll back to restore view_beta; query both views again.
    let _ = runtime.rollback().unwrap();
    assert_eq!(
        send_udp_query(&sock, udp_addr, 40, "www.resilience.example.", &alpha_key)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 10)))
    );
    for id in 50..=52u16 {
        assert_eq!(
            send_udp_query(&sock, udp_addr, id, "www.resilience.example.", &beta_key)
                .await
                .unwrap(),
            (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 10)))
        );
    }

    // Verify single shared registry: continuing view_alpha preserves cumulative count (4),
    // and restored view_beta accurately records all 3 post-rollback queries in /metrics.
    let (status, body) = http_get(http_addr, "/metrics").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(
        prom_value(&body, "dnsr_view_queries_total{view=\"view_alpha\"}"),
        Some(4),
        "view_alpha lost cumulative counter across reload+rollback:\n{body}"
    );
    assert_eq!(
        prom_value(&body, "dnsr_view_queries_total{view=\"view_beta\"}"),
        Some(3),
        "restored view_beta counter split between pipeline and /metrics:\n{body}"
    );
    assert_eq!(
        prom_value(
            &body,
            "dnsr_view_latency_microseconds_count{view=\"view_beta\"}"
        ),
        Some(3)
    );
    assert_eq!(
        prom_value(
            &body,
            "dnsr_view_latency_microseconds_bucket{view=\"view_beta\",le=\"+Inf\"}"
        ),
        Some(3)
    );
    assert_eq!(
        prom_value(
            &body,
            "dnsr_view_policy_outcomes_total{view=\"view_beta\",action=\"allow\"}"
        ),
        Some(3)
    );

    runtime.shutdown().await;
}

#[tokio::test]
async fn observability_modes_isolate_admin_counters_and_histograms() {
    let dir = TempDirGuard::new("obs-modes");
    let zone_path = dir.0.join("resilience.example.zone");
    std::fs::write(&zone_path, zone_text(1, 15)).unwrap();

    for (mode, global_hist, view_metrics, view_histograms, expect_view_q, expect_hist) in [
        ("A_admin_only", false, false, false, false, false),
        ("B_counters_only", false, true, false, true, false),
        (
            "B_global_hist_and_view_counters",
            true,
            true,
            false,
            true,
            false,
        ),
        ("C_counters_and_histograms", true, true, true, true, true),
    ] {
        let toml = format!(
            r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
admin_http = "127.0.0.1:0"

[observability]
enabled = true
global_histograms = {global_hist}
view_metrics = {view_metrics}
view_histograms = {view_histograms}

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "resilience.example."
file = "resilience.example.zone"
"#
        );
        let cfg = parse_config_str(&toml, &dir.0).unwrap();
        let runtime = DnsRuntime::start(cfg).await.unwrap();
        let udp_addr = runtime.local_udp_addrs()[0];
        let http_addr = runtime.admin_http_addr().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut qbuf = [0u8; 512];
        let mut mb = MessageBuilder::new(
            WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
            7,
            HeaderFlags::query(false),
            false,
        )
        .unwrap();
        mb.push_question(&Question::new(
            Name::from_presentation("www.resilience.example.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let qlen = mb.finish().unwrap();
        let mut rbuf = [0u8; 512];
        let mut received = None;
        for _ in 0..5 {
            sock.send_to(&qbuf[..qlen], udp_addr).await.unwrap();
            if let Ok(res) =
                tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf)).await
            {
                received = Some(res.unwrap().0);
                break;
            }
        }
        let n = received.expect("udp recv timed out");
        let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR, "{mode}");

        let (status, body) = http_get(http_addr, "/metrics").await;
        assert_eq!(status, "HTTP/1.1 200 OK", "{mode}");
        assert!(body.contains("dnsr_queries_total 1"), "{mode}:\n{body}");
        assert_eq!(
            prom_value(&body, "dnsr_query_latency_microseconds_count"),
            Some(u64::from(global_hist)),
            "{mode}:\n{body}"
        );
        assert_eq!(
            body.contains("dnsr_view_queries_total{view=\"default\"} 1"),
            expect_view_q,
            "{mode}:\n{body}"
        );
        assert_eq!(
            body.contains("dnsr_view_latency_microseconds_bucket"),
            expect_hist,
            "{mode}:\n{body}"
        );
        if expect_hist {
            assert!(body.contains("le=\"2000\""), "{mode}:\n{body}");
            assert!(body.contains("le=\"10000\""), "{mode}:\n{body}");
        }
        runtime.shutdown().await;
    }
}
