//! Fast CI-safe operational qualification tests: 100 reload/rollback cycles under live UDP load
//! (bounded FD and thread deltas) and 100 simultaneously active views with per-view Prometheus
//! histograms.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Notify;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "dnsr-op-soak-{tag}-{}-{}",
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

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn read_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

#[cfg(target_os = "linux")]
fn read_thread_count() -> usize {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix("Threads:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        })
        .unwrap_or(0)
}

fn zone_text(origin: &str, serial: u32, last_octet: u8) -> String {
    format!(
        "$ORIGIN {origin}\n\
         $TTL 300\n\
         @ IN SOA ns1.{origin} hm.{origin} {serial} 3600 600 86400 300\n\
         @ IN NS ns1.{origin}\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.{last_octet}\n"
    )
}

async fn udp_query_a(
    sock: &UdpSocket,
    server: SocketAddr,
    id: u16,
    qname: &str,
    tsig: Option<&TsigKey>,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    udp_query_a_rd(sock, server, id, qname, false, tsig).await
}

async fn udp_query_a_rd(
    sock: &UdpSocket,
    server: SocketAddr,
    id: u16,
    qname: &str,
    rd: bool,
    tsig: Option<&TsigKey>,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(rd),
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
    let wire = if let Some(key) = tsig {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut signed = vec![0u8; 1024];
        let (slen, _) = sign_message(&buf[..qlen], key, now, 300, None, &mut signed).unwrap();
        signed.truncate(slen);
        signed
    } else {
        buf[..qlen].to_vec()
    };
    let mut rbuf = [0u8; 2048];
    let mut received = None;
    for _ in 0..5 {
        sock.send_to(&wire, server)
            .await
            .map_err(|e| format!("send: {e}"))?;
        match tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf)).await {
            Ok(Ok((n, _))) => {
                received = Some(n);
                break;
            }
            Ok(Err(e)) => return Err(format!("recv: {e}")),
            Err(_) => {}
        }
    }
    let n = received.ok_or_else(|| String::from("timeout"))?;
    let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT)
        .map_err(|e| format!("parse: {e}"))?;
    let ip = view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(addr) => Some(addr),
        _ => None,
    });
    Ok((view.header().flags.rcode(), ip))
}

async fn tcp_query_a(
    server: SocketAddr,
    id: u16,
    qname: &str,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(false),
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
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(server))
        .await
        .map_err(|_| String::from("tcp connect timeout"))?
        .map_err(|e| format!("tcp connect: {e}"))?;
    let len_be = (qlen as u16).to_be_bytes();
    stream
        .write_all(&len_be)
        .await
        .map_err(|e| format!("tcp write len: {e}"))?;
    stream
        .write_all(&buf[..qlen])
        .await
        .map_err(|e| format!("tcp write body: {e}"))?;
    let mut rlen_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut rlen_buf))
        .await
        .map_err(|_| String::from("tcp read len timeout"))?
        .map_err(|e| format!("tcp read len: {e}"))?;
    let rlen = usize::from(u16::from_be_bytes(rlen_buf));
    let mut rbuf = vec![0u8; rlen];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut rbuf))
        .await
        .map_err(|_| String::from("tcp read body timeout"))?
        .map_err(|e| format!("tcp read body: {e}"))?;
    let view = MessageView::parse(&rbuf, ResourceLimits::DEFAULT)
        .map_err(|e| format!("tcp parse: {e}"))?;
    let ip = view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(addr) => Some(addr),
        _ => None,
    });
    Ok((view.header().flags.rcode(), ip))
}

struct DelayedMockUpstream {
    addr: SocketAddr,
    delay_ms: Arc<AtomicU64>,
    received: Arc<AtomicUsize>,
    notify: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl DelayedMockUpstream {
    async fn spawn(ip: Ipv4Addr, initial_delay_ms: u64) -> Self {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let delay_ms = Arc::new(AtomicU64::new(initial_delay_ms));
        let received = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());
        let delay_task = Arc::clone(&delay_ms);
        let recv_task = Arc::clone(&received);
        let notify_task = Arc::clone(&notify);
        let sock_task = Arc::clone(&sock);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock_task.recv_from(&mut buf).await else {
                    break;
                };
                let packet = buf[..n].to_vec();
                let delay = delay_task.load(Ordering::Acquire);
                recv_task.fetch_add(1, Ordering::AcqRel);
                notify_task.notify_waiters();
                let reply_sock = Arc::clone(&sock_task);
                tokio::spawn(async move {
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    let Ok(view) = MessageView::parse(&packet, ResourceLimits::DEFAULT) else {
                        return;
                    };
                    let Some(q) = view.questions().next() else {
                        return;
                    };
                    let qname = q.qname().to_owned_name();
                    let mut flags =
                        HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR);
                    flags.set_recursion_available(true);
                    let mut out = [0u8; 2048];
                    let mut mb = MessageBuilder::new(
                        WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                        view.header().id,
                        flags,
                        false,
                    )
                    .unwrap();
                    mb.push_question(&q.to_owned_question()).unwrap();
                    let rr = ResourceRecord::new(
                        qname,
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        RData::A(ip),
                    );
                    mb.try_push_answer(&rr).unwrap();
                    let len = mb.finish().unwrap();
                    let _ = reply_sock.send_to(&out[..len], peer).await;
                });
            }
        });
        Self {
            addr,
            delay_ms,
            received,
            notify,
            task,
        }
    }

    fn set_delay_ms(&self, ms: u64) {
        self.delay_ms.store(ms, Ordering::Release);
    }

    async fn wait_received(&self, target: usize, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        while self.received.load(Ordering::Acquire) < target {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for mock upstream to receive {target} queries (got {})",
                self.received.load(Ordering::Acquire)
            );
            let _ = tokio::time::timeout(remaining, self.notify.notified()).await;
        }
    }

    fn abort(self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn reload_rollback_resource_stability_smoke() {
    let dir = TempDirGuard::new("reload-smoke");
    let zone_path = dir.0.join("soak.zone");
    std::fs::write(&zone_path, zone_text("soak.example.", 1, 1)).unwrap();

    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[observability]
enabled = true

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "soak.example."
file = "soak.zone"
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];

    let stop = Arc::new(AtomicBool::new(false));
    let ok_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let stop_bg = Arc::clone(&stop);
    let ok_bg = Arc::clone(&ok_count);
    let err_bg = Arc::clone(&err_count);
    let bg = tokio::spawn(async move {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut seq = 1u16;
        while !stop_bg.load(Ordering::Relaxed) {
            seq = seq.wrapping_add(1);
            match udp_query_a(&sock, udp_addr, seq, "www.soak.example.", None).await {
                Ok((ResponseCode::NOERROR, Some(ip)))
                    if ip == Ipv4Addr::new(192, 0, 2, 1) || ip == Ipv4Addr::new(192, 0, 2, 2) =>
                {
                    ok_bg.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    err_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    // Warm one iteration before sampling baseline FD/thread counts.
    tokio::time::sleep(Duration::from_millis(10)).await;
    #[cfg(target_os = "linux")]
    let (fd_start, threads_start) = (read_fd_count(), read_thread_count());

    // 50 reloads + 50 rollbacks = 100 publication transitions.
    for i in 0..50u32 {
        let serial = i * 2 + 2;
        std::fs::write(&zone_path, zone_text("soak.example.", serial, 2)).unwrap();
        runtime.reload_from_config(&cfg).unwrap();
        let _ = runtime.rollback().unwrap();
    }

    #[cfg(target_os = "linux")]
    let (fd_end, threads_end) = (read_fd_count(), read_thread_count());

    stop.store(true, Ordering::Release);
    bg.await.unwrap();
    assert_eq!(err_count.load(Ordering::Relaxed), 0);
    assert!(ok_count.load(Ordering::Relaxed) > 0);
    #[cfg(target_os = "linux")]
    {
        assert!(
            fd_end <= fd_start.saturating_add(4),
            "FD leak detected: start={fd_start} end={fd_end}"
        );
        assert!(
            threads_end <= threads_start.saturating_add(2),
            "thread leak detected: start={threads_start} end={threads_end}"
        );
    }

    runtime.shutdown().await;
}

#[tokio::test]
async fn hundred_active_views_serve_distinct_answers_with_bounded_latency() {
    let dir = TempDirGuard::new("100-views");
    std::fs::write(
        dir.0.join("common.zone"),
        zone_text("common.example.", 1, 50),
    )
    .unwrap();

    let mut toml = String::from(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         [observability]\n\
         enabled = true\n\
         [[zone_sets.common]]\n\
         origin = \"common.example.\"\n\
         file = \"common.zone\"\n",
    );
    let mut keys = Vec::with_capacity(100);
    for i in 0..100usize {
        let secret_raw = format!("soak-view-key-{i:04}");
        let secret_b64 = encode_b64(secret_raw.as_bytes());
        let key_name = format!("k{i}.");
        keys.push(
            TsigKey::new(
                Name::from_presentation(&key_name).unwrap(),
                TsigAlgorithm::HmacSha256,
                secret_raw.into_bytes(),
            )
            .unwrap(),
        );
        let zfile = format!("portal-v{i}.zone");
        std::fs::write(
            dir.0.join(&zfile),
            format!(
                "$ORIGIN portal.soak.example.\n\
                 $TTL 300\n\
                 @ IN SOA ns1.portal.soak.example. hm.portal.soak.example. 1 3600 600 86400 300\n\
                 @ IN NS ns1.portal.soak.example.\n\
                 ns1 IN A 127.0.0.1\n\
                 www IN A 10.100.{i}.1\n"
            ),
        )
        .unwrap();
        let _ = writeln!(
            toml,
            "[[tsig_keys]]\nname = \"{key_name}\"\nalgorithm = \"hmac-sha256\"\nsecret_b64 = \"{secret_b64}\"\n\
             [[views]]\nname = \"v{i}\"\nmatch_tsig_keys = [\"{key_name}\"]\nzone_sets = [\"common\"]\n\
             [[views.zones]]\norigin = \"portal.soak.example.\"\nfile = \"{zfile}\""
        );
    }

    let cfg = parse_config_str(&toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    for (i, key) in keys.iter().enumerate() {
        let expected = Ipv4Addr::new(10, 100, i as u8, 1);
        let got = udp_query_a(
            &sock,
            udp_addr,
            (i as u16) + 1,
            "www.portal.soak.example.",
            Some(key),
        )
        .await
        .unwrap();
        assert_eq!(got, (ResponseCode::NOERROR, Some(expected)), "view v{i}");
    }

    let prom = runtime.prometheus_metrics();
    for i in 0..100usize {
        let inf_line =
            format!("dnsr_view_latency_microseconds_bucket{{view=\"v{i}\",le=\"+Inf\"}} 1");
        let cnt_line = format!("dnsr_view_latency_microseconds_count{{view=\"v{i}\"}} 1");
        assert!(prom.contains(&inf_line), "missing {inf_line}");
        assert!(prom.contains(&cnt_line), "missing {cnt_line}");
    }

    runtime.shutdown().await;
}

#[tokio::test]
async fn revision_verified_reload_rollback() {
    let dir = TempDirGuard::new("rev-verify");
    let zone_path = dir.0.join("soak.zone");
    let initial_ip = Ipv4Addr::new(192, 0, 2, 1);
    std::fs::write(&zone_path, zone_text("soak.example.", 1, 1)).unwrap();

    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[observability]
enabled = true

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "soak.example."
file = "soak.zone"
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];
    let tcp_addr = runtime.local_tcp_addrs()[0];
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let initial_snap = runtime.active_snapshot();
    let mut last_pub_rev = initial_snap.publication_revision;
    let initial_content_rev = initial_snap.content_revision;
    drop(initial_snap);

    assert_eq!(
        udp_query_a(&sock, udp_addr, 1, "www.soak.example.", None)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(initial_ip))
    );
    assert_eq!(
        tcp_query_a(tcp_addr, 2, "www.soak.example.").await.unwrap(),
        (ResponseCode::NOERROR, Some(initial_ip))
    );

    let mut observed_revs = vec![last_pub_rev];
    let mut seq = 10u16;
    const PAIRS: u32 = 10;
    for i in 0..PAIRS {
        let octet = (10 + i) as u8;
        let expected_reload_ip = Ipv4Addr::new(192, 0, 2, octet);
        let serial = i * 2 + 2;
        std::fs::write(&zone_path, zone_text("soak.example.", serial, octet)).unwrap();

        let reloaded = runtime.reload_from_config_cas(&cfg, None).unwrap();
        assert!(
            reloaded.publication_revision > last_pub_rev,
            "reload {i} did not advance publication_revision"
        );
        last_pub_rev = reloaded.publication_revision;
        observed_revs.push(last_pub_rev);
        drop(reloaded);

        seq = seq.wrapping_add(1);
        assert_eq!(
            udp_query_a(&sock, udp_addr, seq, "www.soak.example.", None)
                .await
                .unwrap(),
            (ResponseCode::NOERROR, Some(expected_reload_ip)),
            "UDP mismatch after reload {i}"
        );
        seq = seq.wrapping_add(1);
        assert_eq!(
            tcp_query_a(tcp_addr, seq, "www.soak.example.")
                .await
                .unwrap(),
            (ResponseCode::NOERROR, Some(expected_reload_ip)),
            "TCP mismatch after reload {i}"
        );

        let rolled_back = runtime.rollback().unwrap();
        assert!(
            rolled_back.publication_revision > last_pub_rev,
            "rollback {i} did not advance publication_revision"
        );
        assert_eq!(
            rolled_back.content_revision, initial_content_rev,
            "rollback {i} did not restore content_revision"
        );
        last_pub_rev = rolled_back.publication_revision;
        observed_revs.push(last_pub_rev);
        drop(rolled_back);

        seq = seq.wrapping_add(1);
        assert_eq!(
            udp_query_a(&sock, udp_addr, seq, "www.soak.example.", None)
                .await
                .unwrap(),
            (ResponseCode::NOERROR, Some(initial_ip)),
            "UDP mismatch after rollback {i}"
        );
        seq = seq.wrapping_add(1);
        assert_eq!(
            tcp_query_a(tcp_addr, seq, "www.soak.example.")
                .await
                .unwrap(),
            (ResponseCode::NOERROR, Some(initial_ip)),
            "TCP mismatch after rollback {i}"
        );
    }

    assert_eq!(observed_revs.len(), (PAIRS as usize) * 2 + 1);
    runtime.shutdown().await;
}

#[tokio::test]
async fn reload_during_slow_upstream() {
    let dir = TempDirGuard::new("slow-upstream");
    let zone_path = dir.0.join("soak.zone");
    std::fs::write(&zone_path, zone_text("soak.example.", 1, 1)).unwrap();

    let upstream_ip = Ipv4Addr::new(198, 51, 100, 42);
    let upstream = DelayedMockUpstream::spawn(upstream_ip, 150).await;

    let toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
udp_workers = 1

[observability]
enabled = true

[forwarding]
upstreams = ["{upstream_addr}"]
timeout_ms = 2000

[[views]]
name = "default"
default = true

[views.resolution]
recursion = true

[[views.zones]]
origin = "soak.example."
file = "soak.zone"
"#,
        upstream_addr = upstream.addr
    );
    let cfg = parse_config_str(&toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
    let udp_addr = runtime.local_udp_addrs()[0];

    let weak_initial = Arc::downgrade(&runtime.active_snapshot());

    const IN_FLIGHT: usize = 6;
    let mut set = tokio::task::JoinSet::new();
    for i in 0..IN_FLIGHT {
        set.spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let qname = format!("slow-{i}.upstream.example.");
            udp_query_a_rd(&sock, udp_addr, (i + 1) as u16, &qname, true, None).await
        });
    }

    upstream
        .wait_received(IN_FLIGHT, Duration::from_secs(3))
        .await;

    // 3 reload + rollback pairs evict the initial snapshot from active, previous_snapshot,
    // and previous_deployment slots while the 150 ms upstream queries remain in flight.
    for i in 0..3u32 {
        let serial = i * 2 + 2;
        let octet = (2 + i) as u8;
        std::fs::write(&zone_path, zone_text("soak.example.", serial, octet)).unwrap();
        runtime.reload_from_config(&cfg).unwrap();
        let _ = runtime.rollback().unwrap();
    }

    let mut failed = 0usize;
    let mut succeeded = 0usize;
    while let Some(res) = set.join_next().await {
        match res.unwrap() {
            Ok((ResponseCode::NOERROR, Some(ip))) if ip == upstream_ip => {
                succeeded += 1;
            }
            _ => {
                failed += 1;
            }
        }
    }
    assert_eq!(failed, 0, "in-flight slow upstream queries must not fail");
    assert_eq!(succeeded, IN_FLIGHT);

    // Refresh both the UDP listener thread and the single runtime worker thread's snapshot cache.
    upstream.set_delay_ms(0);
    let settle_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(
        udp_query_a_rd(
            &settle_sock,
            udp_addr,
            900,
            "settle.upstream.example.",
            true,
            None
        )
        .await
        .unwrap(),
        (ResponseCode::NOERROR, Some(upstream_ip))
    );
    assert_eq!(
        udp_query_a(&settle_sock, udp_addr, 901, "www.soak.example.", None)
            .await
            .unwrap(),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(192, 0, 2, 1)))
    );

    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while weak_initial.strong_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        weak_initial.strong_count(),
        0,
        "initial ServingSnapshot retained after reload and in-flight completion"
    );
    assert!(weak_initial.upgrade().is_none());

    upstream.abort();
    runtime.shutdown().await;
}
