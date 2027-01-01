//! Operational qualification runner executing 1,000 live reload/rollback cycles, 100 concurrent
//! active views, and 5 repeated `dnsrd` last-known-good recovery restarts.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Notify;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, String> {
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!(
            "dnsr-soak-qual-{tag}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).map_err(|e| format!("create temp dir: {e}"))?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Serialize)]
struct HostInfo {
    cpu_model: String,
    vcpus: usize,
    kernel: String,
    arch: String,
}

#[derive(Debug, Serialize)]
struct ReloadRollbackReport {
    reloads: usize,
    rollbacks: usize,
    transitions: usize,
    elapsed_secs: f64,
    queries_sent: u64,
    queries_succeeded: u64,
    queries_failed: u64,
    fd_start: Option<usize>,
    fd_mid: Option<usize>,
    fd_end: Option<usize>,
    threads_start: Option<usize>,
    threads_mid: Option<usize>,
    threads_end: Option<usize>,
    pss_kib_start: Option<u64>,
    pss_kib_mid: Option<u64>,
    pss_kib_end: Option<u64>,
    pss_kib_checkpoints: [Option<u64>; 5],
    vmrss_kib_start: Option<u64>,
    vmrss_kib_end: Option<u64>,
}

#[derive(Debug, Serialize)]
struct RevisionVerifiedReloadRollbackReport {
    reloads: usize,
    rollbacks: usize,
    transitions: usize,
    unique_revisions_observed: usize,
    udp_verified: usize,
    tcp_verified: usize,
    mismatches: usize,
    errors: usize,
}

#[derive(Debug, Serialize)]
struct ReloadDuringSlowUpstreamReport {
    upstream_delay_ms: u64,
    in_flight_queries: usize,
    queries_succeeded: usize,
    queries_failed: usize,
    reload_rollback_pairs: usize,
    initial_snapshot_strong_count_after: usize,
    initial_snapshot_reclaimed: bool,
}

#[derive(Debug, Serialize)]
struct ActiveViews100Report {
    views: usize,
    queries_sent: usize,
    queries_succeeded: usize,
    queries_failed: usize,
    mismatches: usize,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    qps: f64,
    loaded_pss_kib: Option<u64>,
    vmrss_kib: Option<u64>,
    prometheus_views_populated: usize,
}

#[derive(Debug, Serialize)]
struct RepeatedLkgRestartsReport {
    cycles: usize,
    cycles_passed: usize,
    exit_codes_zero: usize,
    answers_identical: bool,
    policy_enforced_all: bool,
    errors: Vec<String>,
}

#[derive(Debug, Serialize)]
struct OperationalQualificationReport {
    schema_version: u32,
    kind: &'static str,
    commit: String,
    timestamp_utc: String,
    reproduction_command: &'static str,
    host: HostInfo,
    reload_rollback_1000_cycles: ReloadRollbackReport,
    revision_verified_reload_rollback: RevisionVerifiedReloadRollbackReport,
    reload_during_slow_upstream: ReloadDuringSlowUpstreamReport,
    active_views_100: ActiveViews100Report,
    repeated_lkg_restarts: RepeatedLkgRestartsReport,
}

fn read_proc_kib(path: &str, prefix: &str) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string(path).ok()?;
        text.lines().find_map(|l| {
            l.strip_prefix(prefix)?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, prefix);
        None
    }
}

fn read_fd_count() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/proc/self/fd").ok().map(Iterator::count)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn read_thread_count() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/status").ok()?;
        text.lines()
            .find_map(|l| l.strip_prefix("Threads:")?.trim().parse().ok())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn read_pss_kib() -> Option<u64> {
    read_proc_kib("/proc/self/smaps_rollup", "Pss:")
}

fn read_vmrss_kib() -> Option<u64> {
    read_proc_kib("/proc/self/status", "VmRSS:")
}

fn command_stdout(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

fn host_info() -> HostInfo {
    let cpu_raw = command_stdout("lscpu", &[]);
    let cpu_model = cpu_raw
        .lines()
        .find_map(|l| l.strip_prefix("Model name:").map(|v| v.trim().to_owned()))
        .unwrap_or_else(|| String::from("unknown"));
    let vcpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let kernel = command_stdout("uname", &["-sr"]);
    let arch = command_stdout("uname", &["-m"]);
    HostInfo {
        cpu_model,
        vcpus,
        kernel: if kernel.is_empty() {
            String::from("unknown")
        } else {
            kernel
        },
        arch: if arch.is_empty() {
            String::from("unknown")
        } else {
            arch
        },
    }
}

fn utc_timestamp() -> String {
    let ts = command_stdout("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"]);
    if !ts.is_empty() {
        return ts;
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}")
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

fn build_query(id: u16, qname: &str) -> Result<Vec<u8>, String> {
    build_query_rd(id, qname, false)
}

fn build_query_rd(id: u16, qname: &str, rd: bool) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(rd),
        false,
    )
    .map_err(|e| format!("header: {e}"))?;
    let name = Name::from_presentation(qname).map_err(|e| format!("name: {e}"))?;
    mb.push_question(&Question::new(name, RecordType::A, RecordClass::IN))
        .map_err(|e| format!("question: {e}"))?;
    let len = mb.finish().map_err(|e| format!("finish: {e}"))?;
    Ok(buf.get(..len).unwrap_or(&[]).to_vec())
}

fn parse_a_response(wire: &[u8]) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let view = MessageView::parse(wire, ResourceLimits::DEFAULT)
        .map_err(|e| format!("parse response: {e}"))?;
    let ip = view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(addr) => Some(addr),
        _ => None,
    });
    Ok((view.header().flags.rcode(), ip))
}

async fn udp_query(
    sock: &UdpSocket,
    server: SocketAddr,
    id: u16,
    qname: &str,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    udp_query_rd(sock, server, id, qname, false).await
}

async fn udp_query_rd(
    sock: &UdpSocket,
    server: SocketAddr,
    id: u16,
    qname: &str,
    rd: bool,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let wire = build_query_rd(id, qname, rd)?;
    sock.send_to(&wire, server)
        .await
        .map_err(|e| format!("udp send: {e}"))?;
    let mut rbuf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf))
        .await
        .map_err(|_| String::from("udp timeout"))?
        .map_err(|e| format!("udp recv: {e}"))?;
    let slice = rbuf.get(..n).ok_or_else(|| String::from("short read"))?;
    parse_a_response(slice)
}

async fn udp_query_retry(
    sock: &UdpSocket,
    server: SocketAddr,
    id: u16,
    qname: &str,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    udp_query_retry_rd(sock, server, id, qname, false).await
}

async fn udp_query_retry_rd(
    sock: &UdpSocket,
    server: SocketAddr,
    id: u16,
    qname: &str,
    rd: bool,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let wire = build_query_rd(id, qname, rd)?;
    let mut rbuf = [0u8; 2048];
    for _ in 0..5 {
        sock.send_to(&wire, server)
            .await
            .map_err(|e| format!("udp send: {e}"))?;
        match tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf)).await {
            Ok(Ok((n, _))) => {
                let slice = rbuf.get(..n).ok_or_else(|| String::from("short read"))?;
                return parse_a_response(slice);
            }
            Ok(Err(e)) => return Err(format!("udp recv: {e}")),
            Err(_) => {}
        }
    }
    Err(String::from("udp timeout"))
}

async fn tcp_query(
    server: SocketAddr,
    id: u16,
    qname: &str,
) -> Result<(ResponseCode, Option<Ipv4Addr>), String> {
    let wire = build_query(id, qname)?;
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(server))
        .await
        .map_err(|_| String::from("tcp connect timeout"))?
        .map_err(|e| format!("tcp connect: {e}"))?;
    let len_be = u16::try_from(wire.len())
        .map_err(|_| String::from("query too large"))?
        .to_be_bytes();
    stream
        .write_all(&len_be)
        .await
        .map_err(|e| format!("tcp write len: {e}"))?;
    stream
        .write_all(&wire)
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
    parse_a_response(&rbuf)
}

fn percentile(sorted: &[f64], num: usize, den: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = sorted
        .len()
        .saturating_mul(num)
        .checked_div(den)
        .unwrap_or(0)
        .min(sorted.len().saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0.0)
}

async fn run_reload_rollback_1000() -> Result<ReloadRollbackReport, String> {
    let dir = TempDirGuard::new("reload-1000")?;
    let zone_path = dir.0.join("soak.zone");
    std::fs::write(&zone_path, zone_text("soak.example.", 1, 1))
        .map_err(|e| format!("write zone: {e}"))?;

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
    let cfg = parse_config_str(toml, &dir.0).map_err(|e| format!("parse cfg: {e}"))?;
    let runtime = DnsRuntime::start(cfg.clone())
        .await
        .map_err(|e| format!("start runtime: {e}"))?;
    let udp_addr = runtime
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing udp addr"))?;
    let tcp_addr = runtime
        .local_tcp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing tcp addr"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let ok = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();

    for worker in 0..2u16 {
        let stop_w = Arc::clone(&stop);
        let sent_w = Arc::clone(&sent);
        let ok_w = Arc::clone(&ok);
        let failed_w = Arc::clone(&failed);
        tasks.push(tokio::spawn(async move {
            let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
                failed_w.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let mut seq = worker.wrapping_mul(1000);
            while !stop_w.load(Ordering::Relaxed) {
                seq = seq.wrapping_add(1);
                sent_w.fetch_add(1, Ordering::Relaxed);
                match udp_query(&sock, udp_addr, seq, "www.soak.example.").await {
                    Ok((ResponseCode::NOERROR, Some(ip)))
                        if ip == Ipv4Addr::new(192, 0, 2, 1)
                            || ip == Ipv4Addr::new(192, 0, 2, 2) =>
                    {
                        ok_w.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        failed_w.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    let stop_tcp = Arc::clone(&stop);
    let sent_tcp = Arc::clone(&sent);
    let ok_tcp = Arc::clone(&ok);
    let failed_tcp = Arc::clone(&failed);
    tasks.push(tokio::spawn(async move {
        let mut seq = 30_000u16;
        while !stop_tcp.load(Ordering::Relaxed) {
            seq = seq.wrapping_add(1);
            sent_tcp.fetch_add(1, Ordering::Relaxed);
            match tcp_query(tcp_addr, seq, "www.soak.example.").await {
                Ok((ResponseCode::NOERROR, Some(ip)))
                    if ip == Ipv4Addr::new(192, 0, 2, 1) || ip == Ipv4Addr::new(192, 0, 2, 2) =>
                {
                    ok_tcp.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    failed_tcp.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }));

    tokio::time::sleep(Duration::from_millis(20)).await;
    let fd_start = read_fd_count();
    let threads_start = read_thread_count();
    let pss_kib_start = read_pss_kib();
    let vmrss_kib_start = read_vmrss_kib();
    let mut fd_mid = None;
    let mut threads_mid = None;
    let mut pss_kib_mid = None;
    let mut pss_kib_25 = None;
    let mut pss_kib_75 = None;

    let started = Instant::now();
    const PAIRS: u32 = 500;
    for i in 0..PAIRS {
        let serial = i.saturating_mul(2).saturating_add(2);
        std::fs::write(&zone_path, zone_text("soak.example.", serial, 2))
            .map_err(|e| format!("write zone cycle {i}: {e}"))?;
        runtime
            .reload_from_config(&cfg)
            .map_err(|e| format!("reload cycle {i}: {e}"))?;
        let _ = runtime
            .rollback()
            .map_err(|e| format!("rollback cycle {i}: {e}"))?;
        if i == PAIRS / 4 - 1 {
            pss_kib_25 = read_pss_kib();
        }
        if i == PAIRS / 2 - 1 {
            fd_mid = read_fd_count();
            threads_mid = read_thread_count();
            pss_kib_mid = read_pss_kib();
        }
        if i == (PAIRS * 3) / 4 - 1 {
            pss_kib_75 = read_pss_kib();
        }
    }
    let elapsed_secs = started.elapsed().as_secs_f64();

    let fd_end = read_fd_count();
    let threads_end = read_thread_count();
    let pss_kib_end = read_pss_kib();
    let vmrss_kib_end = read_vmrss_kib();
    let pss_kib_checkpoints = [
        pss_kib_start,
        pss_kib_25,
        pss_kib_mid,
        pss_kib_75,
        pss_kib_end,
    ];

    stop.store(true, Ordering::Release);
    for t in tasks {
        let _ = t.await;
    }
    runtime.shutdown().await;

    let queries_sent = sent.load(Ordering::Relaxed);
    let queries_succeeded = ok.load(Ordering::Relaxed);
    let queries_failed = failed.load(Ordering::Relaxed);
    if queries_failed > 0 {
        return Err(format!(
            "reload_rollback_1000_cycles saw {queries_failed} failed queries"
        ));
    }
    if let (Some(fs), Some(fe)) = (fd_start, fd_end)
        && fe > fs.saturating_add(4)
    {
        return Err(format!("FD leak detected: start={fs} end={fe}"));
    }
    if let (Some(ts), Some(te)) = (threads_start, threads_end)
        && te > ts.saturating_add(2)
    {
        return Err(format!("thread leak detected: start={ts} end={te}"));
    }

    Ok(ReloadRollbackReport {
        reloads: PAIRS as usize,
        rollbacks: PAIRS as usize,
        transitions: (PAIRS as usize).saturating_mul(2),
        elapsed_secs,
        queries_sent,
        queries_succeeded,
        queries_failed,
        fd_start,
        fd_mid,
        fd_end,
        threads_start,
        threads_mid,
        threads_end,
        pss_kib_start,
        pss_kib_mid,
        pss_kib_end,
        pss_kib_checkpoints,
        vmrss_kib_start,
        vmrss_kib_end,
    })
}

async fn run_revision_verified_reload_rollback()
-> Result<RevisionVerifiedReloadRollbackReport, String> {
    const PAIRS: u32 = 50;
    let dir = TempDirGuard::new("rev-verify")?;
    let zone_path = dir.0.join("soak.zone");
    let initial_ip = Ipv4Addr::new(192, 0, 2, 1);
    std::fs::write(&zone_path, zone_text("soak.example.", 1, 1))
        .map_err(|e| format!("write initial zone: {e}"))?;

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
    let cfg = parse_config_str(toml, &dir.0).map_err(|e| format!("parse cfg: {e}"))?;
    let runtime = DnsRuntime::start(cfg.clone())
        .await
        .map_err(|e| format!("start runtime: {e}"))?;
    let udp_addr = runtime
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing udp addr"))?;
    let tcp_addr = runtime
        .local_tcp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing tcp addr"))?;
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind client sock: {e}"))?;

    let init_snap = runtime.active_snapshot();
    let mut last_pub_rev = init_snap.publication_revision;
    let initial_content_rev = init_snap.content_revision;
    drop(init_snap);

    let mut unique_revisions_observed = 1usize;
    let mut udp_verified = 0usize;
    let mut tcp_verified = 0usize;
    let mut mismatches = 0usize;
    let mut errors = 0usize;
    let mut seq = 1u16;

    for i in 0..PAIRS {
        let octet = u8::try_from(10u32.saturating_add(i)).map_err(|_| String::from("octet"))?;
        let expected_reload_ip = Ipv4Addr::new(192, 0, 2, octet);
        let serial = i.saturating_mul(2).saturating_add(2);
        std::fs::write(&zone_path, zone_text("soak.example.", serial, octet))
            .map_err(|e| format!("write zone cycle {i}: {e}"))?;

        let reloaded = runtime
            .reload_from_config_cas(&cfg, None)
            .map_err(|e| format!("reload cycle {i}: {e}"))?;
        if reloaded.publication_revision <= last_pub_rev {
            runtime.shutdown().await;
            return Err(format!(
                "reload cycle {i} did not advance publication_revision"
            ));
        }
        last_pub_rev = reloaded.publication_revision;
        unique_revisions_observed = unique_revisions_observed.saturating_add(1);
        drop(reloaded);

        seq = seq.wrapping_add(1);
        match udp_query_retry(&sock, udp_addr, seq, "www.soak.example.").await {
            Ok((ResponseCode::NOERROR, Some(ip))) if ip == expected_reload_ip => {
                udp_verified = udp_verified.saturating_add(1);
            }
            Ok(_) => mismatches = mismatches.saturating_add(1),
            Err(_) => errors = errors.saturating_add(1),
        }
        seq = seq.wrapping_add(1);
        match tcp_query(tcp_addr, seq, "www.soak.example.").await {
            Ok((ResponseCode::NOERROR, Some(ip))) if ip == expected_reload_ip => {
                tcp_verified = tcp_verified.saturating_add(1);
            }
            Ok(_) => mismatches = mismatches.saturating_add(1),
            Err(_) => errors = errors.saturating_add(1),
        }

        let rolled_back = runtime
            .rollback()
            .map_err(|e| format!("rollback cycle {i}: {e}"))?;
        if rolled_back.publication_revision <= last_pub_rev {
            runtime.shutdown().await;
            return Err(format!(
                "rollback cycle {i} did not advance publication_revision"
            ));
        }
        if rolled_back.content_revision != initial_content_rev {
            runtime.shutdown().await;
            return Err(format!(
                "rollback cycle {i} did not restore content_revision {initial_content_rev}"
            ));
        }
        last_pub_rev = rolled_back.publication_revision;
        unique_revisions_observed = unique_revisions_observed.saturating_add(1);
        drop(rolled_back);

        seq = seq.wrapping_add(1);
        match udp_query_retry(&sock, udp_addr, seq, "www.soak.example.").await {
            Ok((ResponseCode::NOERROR, Some(ip))) if ip == initial_ip => {
                udp_verified = udp_verified.saturating_add(1);
            }
            Ok(_) => mismatches = mismatches.saturating_add(1),
            Err(_) => errors = errors.saturating_add(1),
        }
        seq = seq.wrapping_add(1);
        match tcp_query(tcp_addr, seq, "www.soak.example.").await {
            Ok((ResponseCode::NOERROR, Some(ip))) if ip == initial_ip => {
                tcp_verified = tcp_verified.saturating_add(1);
            }
            Ok(_) => mismatches = mismatches.saturating_add(1),
            Err(_) => errors = errors.saturating_add(1),
        }
    }

    runtime.shutdown().await;
    if mismatches > 0 || errors > 0 {
        return Err(format!(
            "revision_verified_reload_rollback failed: mismatches={mismatches} errors={errors}"
        ));
    }

    Ok(RevisionVerifiedReloadRollbackReport {
        reloads: PAIRS as usize,
        rollbacks: PAIRS as usize,
        transitions: (PAIRS as usize).saturating_mul(2),
        unique_revisions_observed,
        udp_verified,
        tcp_verified,
        mismatches,
        errors,
    })
}

struct DelayedMockUpstream {
    addr: SocketAddr,
    delay_ms: Arc<AtomicU64>,
    received: Arc<AtomicUsize>,
    notify: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl DelayedMockUpstream {
    async fn spawn(ip: Ipv4Addr, initial_delay_ms: u64) -> Result<Self, String> {
        let sock = Arc::new(
            UdpSocket::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("bind mock upstream: {e}"))?,
        );
        let addr = sock
            .local_addr()
            .map_err(|e| format!("mock upstream local_addr: {e}"))?;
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
                let Some(slice) = buf.get(..n) else {
                    continue;
                };
                let packet = slice.to_vec();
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
                    let Ok(mut mb) = MessageBuilder::new(
                        WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                        view.header().id,
                        flags,
                        false,
                    ) else {
                        return;
                    };
                    if mb.push_question(&q.to_owned_question()).is_err() {
                        return;
                    }
                    let rr = ResourceRecord::new(
                        qname,
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        RData::A(ip),
                    );
                    if mb.try_push_answer(&rr).is_err() {
                        return;
                    }
                    if let Ok(len) = mb.finish()
                        && let Some(wire) = out.get(..len)
                    {
                        let _ = reply_sock.send_to(wire, peer).await;
                    }
                });
            }
        });
        Ok(Self {
            addr,
            delay_ms,
            received,
            notify,
            task,
        })
    }

    fn set_delay_ms(&self, ms: u64) {
        self.delay_ms.store(ms, Ordering::Release);
    }

    async fn wait_received(&self, target: usize, timeout: Duration) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + timeout;
        while self.received.load(Ordering::Acquire) < target {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "timed out waiting for mock upstream to receive {target} queries (got {})",
                    self.received.load(Ordering::Acquire)
                ));
            }
            let _ = tokio::time::timeout(remaining, self.notify.notified()).await;
        }
        Ok(())
    }

    fn abort(self) {
        self.task.abort();
    }
}

async fn run_reload_during_slow_upstream_inner() -> Result<ReloadDuringSlowUpstreamReport, String> {
    const DELAY_MS: u64 = 150;
    const IN_FLIGHT: usize = 8;
    const PAIRS: u32 = 3;

    let dir = TempDirGuard::new("slow-upstream")?;
    let zone_path = dir.0.join("soak.zone");
    std::fs::write(&zone_path, zone_text("soak.example.", 1, 1))
        .map_err(|e| format!("write zone: {e}"))?;

    let upstream_ip = Ipv4Addr::new(198, 51, 100, 42);
    let upstream = DelayedMockUpstream::spawn(upstream_ip, DELAY_MS).await?;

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
    let cfg = parse_config_str(&toml, &dir.0).map_err(|e| format!("parse cfg: {e}"))?;
    let runtime = DnsRuntime::start(cfg.clone())
        .await
        .map_err(|e| format!("start runtime: {e}"))?;
    let udp_addr = runtime
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing udp addr"))?;

    let weak_initial = Arc::downgrade(&runtime.active_snapshot());

    let mut set = tokio::task::JoinSet::new();
    for i in 0..IN_FLIGHT {
        set.spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("bind client {i}: {e}"))?;
            let qname = format!("slow-{i}.upstream.example.");
            let id = u16::try_from(i.saturating_add(1)).unwrap_or(1);
            udp_query_rd(&sock, udp_addr, id, &qname, true).await
        });
    }

    upstream
        .wait_received(IN_FLIGHT, Duration::from_secs(3))
        .await?;

    for i in 0..PAIRS {
        let serial = i.saturating_mul(2).saturating_add(2);
        let octet = u8::try_from(2u32.saturating_add(i)).unwrap_or(2);
        std::fs::write(&zone_path, zone_text("soak.example.", serial, octet))
            .map_err(|e| format!("write zone {i}: {e}"))?;
        runtime
            .reload_from_config(&cfg)
            .map_err(|e| format!("reload {i}: {e}"))?;
        let _ = runtime
            .rollback()
            .map_err(|e| format!("rollback {i}: {e}"))?;
    }

    let mut queries_succeeded = 0usize;
    let mut queries_failed = 0usize;
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok((ResponseCode::NOERROR, Some(ip)))) if ip == upstream_ip => {
                queries_succeeded = queries_succeeded.saturating_add(1);
            }
            _ => {
                queries_failed = queries_failed.saturating_add(1);
            }
        }
    }

    // Refresh both the UDP listener thread and the single Tokio worker thread snapshot caches.
    upstream.set_delay_ms(0);
    let settle_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind settle sock: {e}"))?;
    let settle_fwd = udp_query_retry_rd(
        &settle_sock,
        udp_addr,
        900,
        "settle.upstream.example.",
        true,
    )
    .await;
    if !matches!(settle_fwd, Ok((ResponseCode::NOERROR, Some(ip))) if ip == upstream_ip) {
        upstream.abort();
        runtime.shutdown().await;
        return Err(format!("settle forwarding query failed: {settle_fwd:?}"));
    }
    let settle_auth = udp_query_retry(&settle_sock, udp_addr, 901, "www.soak.example.").await;
    if !matches!(settle_auth, Ok((ResponseCode::NOERROR, Some(ip))) if ip == Ipv4Addr::new(192, 0, 2, 1))
    {
        upstream.abort();
        runtime.shutdown().await;
        return Err(format!("settle auth query failed: {settle_auth:?}"));
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while weak_initial.strong_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let strong_after = weak_initial.strong_count();
    let reclaimed = strong_after == 0 && weak_initial.upgrade().is_none();

    upstream.abort();
    runtime.shutdown().await;

    if queries_failed > 0 || queries_succeeded != IN_FLIGHT || !reclaimed {
        return Err(format!(
            "reload_during_slow_upstream failed: ok={queries_succeeded} fail={queries_failed} strong_after={strong_after}"
        ));
    }

    Ok(ReloadDuringSlowUpstreamReport {
        upstream_delay_ms: DELAY_MS,
        in_flight_queries: IN_FLIGHT,
        queries_succeeded,
        queries_failed,
        reload_rollback_pairs: PAIRS as usize,
        initial_snapshot_strong_count_after: strong_after,
        initial_snapshot_reclaimed: reclaimed,
    })
}

async fn run_reload_during_slow_upstream() -> Result<ReloadDuringSlowUpstreamReport, String> {
    tokio::task::spawn_blocking(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("build current_thread runtime: {e}"))?;
        rt.block_on(run_reload_during_slow_upstream_inner())
    })
    .await
    .map_err(|e| format!("join slow upstream thread: {e}"))?
}

async fn run_active_views_100() -> Result<ActiveViews100Report, String> {
    const VIEWS: usize = 100;
    const QUERIES_PER_VIEW: usize = 200;

    let dir = TempDirGuard::new("active-100")?;
    std::fs::write(
        dir.0.join("common.zone"),
        zone_text("common.example.", 1, 50),
    )
    .map_err(|e| format!("write common zone: {e}"))?;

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
    for i in 0..VIEWS {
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
        .map_err(|e| format!("write {zfile}: {e}"))?;
        let client_octet = i.saturating_add(1);
        let _ = writeln!(
            toml,
            "[[views]]\nname = \"v{i}\"\nmatch_clients = [\"127.0.1.{client_octet}/32\"]\nzone_sets = [\"common\"]\n\
             [[views.zones]]\norigin = \"portal.soak.example.\"\nfile = \"{zfile}\""
        );
    }

    let cfg = parse_config_str(&toml, &dir.0).map_err(|e| format!("100v cfg: {e}"))?;
    let runtime = DnsRuntime::start(cfg)
        .await
        .map_err(|e| format!("100v start: {e}"))?;
    let udp_addr = runtime
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing 100v udp addr"))?;

    let mut set = tokio::task::JoinSet::new();
    let started = Instant::now();
    for i in 0..VIEWS {
        set.spawn(async move {
            let src_ip = Ipv4Addr::new(127, 0, 1, (i + 1) as u8);
            let expected = Ipv4Addr::new(10, 100, i as u8, 1);
            let mut ok = 0usize;
            let mut fail = 0usize;
            let mut mismatch = 0usize;
            let mut lats = Vec::with_capacity(QUERIES_PER_VIEW);
            let Ok(sock) = UdpSocket::bind(SocketAddr::from((src_ip, 0))).await else {
                return (0, QUERIES_PER_VIEW, 0, lats);
            };
            for q in 0..QUERIES_PER_VIEW {
                let qs = Instant::now();
                let id = ((i as u16).wrapping_mul(251)).wrapping_add(q as u16);
                match udp_query(&sock, udp_addr, id, "www.portal.soak.example.").await {
                    Ok((ResponseCode::NOERROR, Some(ip))) if ip == expected => {
                        ok = ok.saturating_add(1);
                        lats.push(qs.elapsed().as_nanos() as f64 / 1_000.0);
                    }
                    Ok(_) => {
                        mismatch = mismatch.saturating_add(1);
                    }
                    Err(_) => {
                        fail = fail.saturating_add(1);
                    }
                }
            }
            (ok, fail, mismatch, lats)
        });
    }

    let mut queries_succeeded = 0usize;
    let mut queries_failed = 0usize;
    let mut mismatches = 0usize;
    let mut all_lats = Vec::with_capacity(VIEWS * QUERIES_PER_VIEW);
    while let Some(res) = set.join_next().await {
        let (ok, fail, mm, lats) = res.map_err(|e| format!("100v task join: {e}"))?;
        queries_succeeded = queries_succeeded.saturating_add(ok);
        queries_failed = queries_failed.saturating_add(fail);
        mismatches = mismatches.saturating_add(mm);
        all_lats.extend(lats);
    }
    let elapsed = started.elapsed().as_secs_f64();
    all_lats.sort_by(f64::total_cmp);
    let loaded_pss_kib = read_pss_kib();
    let vmrss_kib = read_vmrss_kib();

    let prom = runtime.prometheus_metrics();
    let mut prometheus_views_populated = 0usize;
    for i in 0..VIEWS {
        let inf_line = format!(
            "dnsr_view_latency_microseconds_bucket{{view=\"v{i}\",le=\"+Inf\"}} {QUERIES_PER_VIEW}"
        );
        let cnt_line =
            format!("dnsr_view_latency_microseconds_count{{view=\"v{i}\"}} {QUERIES_PER_VIEW}");
        if prom.contains(&inf_line) && prom.contains(&cnt_line) {
            prometheus_views_populated = prometheus_views_populated.saturating_add(1);
        }
    }
    runtime.shutdown().await;

    let queries_sent = VIEWS * QUERIES_PER_VIEW;
    if queries_failed > 0 || mismatches > 0 || prometheus_views_populated != VIEWS {
        return Err(format!(
            "active_views_100 failed: ok={queries_succeeded} fail={queries_failed} mismatches={mismatches} prom={prometheus_views_populated}/{VIEWS}"
        ));
    }

    Ok(ActiveViews100Report {
        views: VIEWS,
        queries_sent,
        queries_succeeded,
        queries_failed,
        mismatches,
        p50_us: percentile(&all_lats, 50, 100),
        p95_us: percentile(&all_lats, 95, 100),
        p99_us: percentile(&all_lats, 99, 100),
        qps: if elapsed > 0.0 {
            queries_succeeded as f64 / elapsed
        } else {
            0.0
        },
        loaded_pss_kib,
        vmrss_kib,
        prometheus_views_populated,
    })
}

fn locate_dnsrd_bin() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("DNSRD_BIN") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    if let Some(dir) = exe.parent() {
        let candidate = dir.join("dnsrd");
        if candidate.is_file() {
            return Ok(candidate);
        }
        if let Some(parent) = dir.parent() {
            let candidate2 = parent.join("dnsrd");
            if candidate2.is_file() {
                return Ok(candidate2);
            }
        }
    }
    Err(String::from(
        "could not locate `dnsrd` release binary (build with `cargo build --release -p dnsrd --bin dnsrd` or set DNSRD_BIN)",
    ))
}

fn spawn_line_reader<R: std::io::Read + Send + 'static>(reader: R) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(reader).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

fn parse_first_addr(line: &str, key: &str) -> Result<SocketAddr, String> {
    let rest = line
        .split_once(key)
        .map(|(_, r)| r)
        .ok_or_else(|| format!("missing `{key}` in `{line}`"))?;
    let inside = rest
        .split_once(']')
        .map(|(a, _)| a)
        .ok_or_else(|| format!("unterminated `{key}` in `{line}`"))?;
    let first = inside.split(',').next().unwrap_or("").trim();
    first
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid socket addr `{first}`: {e}"))
}

fn stop_child_sigterm(child: &mut Child) -> Result<bool, String> {
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .map_err(|e| format!("kill -TERM {pid}: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("try_wait: {e}"))? {
            return Ok(status.code() == Some(0));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

async fn run_repeated_lkg_restarts() -> Result<RepeatedLkgRestartsReport, String> {
    let dnsrd_bin = locate_dnsrd_bin()?;
    let dir = TempDirGuard::new("lkg-5")?;
    let cfg_path = dir.0.join("dnsrd.toml");
    let zone_path = dir.0.join("lkg.zone");
    let rpz_path = dir.0.join("lkg.rpz");
    let lkg_path = dir.0.join("lkg-bundle.toml");

    let good_toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[policy_sets.block]
rpz_files = ["lkg.rpz"]

[[views]]
name = "default"
default = true
policy_sets = ["block"]

[[views.zones]]
origin = "lkg.example."
file = "lkg.zone"
"#;
    let good_zone = zone_text("lkg.example.", 1, 42);
    let good_rpz = "$TTL 60\nblocked.lkg.example IN CNAME .\n";

    std::fs::write(&cfg_path, good_toml).map_err(|e| format!("write cfg: {e}"))?;
    std::fs::write(&zone_path, &good_zone).map_err(|e| format!("write zone: {e}"))?;
    std::fs::write(&rpz_path, good_rpz).map_err(|e| format!("write rpz: {e}"))?;

    let expected_ip = Ipv4Addr::new(192, 0, 2, 42);
    let mut cycles_passed = 0usize;
    let mut exit_codes_zero = 0usize;
    let mut answers_identical = true;
    let mut policy_enforced_all = true;
    let mut errors = Vec::new();
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind client sock: {e}"))?;

    for cycle in 1..=5usize {
        match cycle {
            1 => {}
            2 => {
                let _ = std::fs::write(&cfg_path, "this is invalid = [toml");
            }
            3 => {
                let _ = std::fs::write(&cfg_path, good_toml);
                let _ = std::fs::remove_file(&zone_path);
            }
            4 => {
                let _ = std::fs::write(&zone_path, "@ IN SOA BROKEN ZONE");
            }
            _ => {
                let _ = std::fs::write(&zone_path, &good_zone);
                let _ = std::fs::remove_file(&rpz_path);
            }
        }

        let mut child = Command::new(&dnsrd_bin)
            .args([
                "--config",
                &cfg_path.to_string_lossy(),
                "--lkg-path",
                &lkg_path.to_string_lossy(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn dnsrd cycle {cycle}: {e}"))?;

        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                errors.push(format!("cycle {cycle}: missing stdout"));
                continue;
            }
        };
        let rx = spawn_line_reader(stdout);
        let err_rx = child.stderr.take().map(spawn_line_reader);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut listen_line = None;
        while Instant::now() < deadline {
            if let Ok(line) = rx.recv_timeout(Duration::from_millis(100))
                && line.contains("dnsrd listening:")
            {
                listen_line = Some(line);
                break;
            }
        }
        let Some(line) = listen_line else {
            let _ = child.kill();
            let _ = child.wait();
            let stderr_tail = err_rx
                .map(|r| r.try_iter().collect::<Vec<_>>().join(" | "))
                .unwrap_or_default();
            errors.push(format!(
                "cycle {cycle}: missing listening banner (stderr: {stderr_tail})"
            ));
            continue;
        };
        let udp_addr = parse_first_addr(&line, "udp=[")?;

        let ans_ok = matches!(
            udp_query_retry(&sock, udp_addr, cycle as u16, "www.lkg.example.").await,
            Ok((ResponseCode::NOERROR, Some(ip))) if ip == expected_ip
        );
        let blk_ok = matches!(
            udp_query_retry(
                &sock,
                udp_addr,
                (cycle as u16) + 100,
                "blocked.lkg.example."
            )
            .await,
            Ok((ResponseCode::NXDOMAIN, None))
        );
        if !ans_ok {
            answers_identical = false;
            errors.push(format!(
                "cycle {cycle}: unexpected answer for www.lkg.example."
            ));
        }
        if !blk_ok {
            policy_enforced_all = false;
            errors.push(format!("cycle {cycle}: RPZ block not enforced"));
        }

        let clean_exit = stop_child_sigterm(&mut child)?;
        if clean_exit {
            exit_codes_zero = exit_codes_zero.saturating_add(1);
        } else {
            errors.push(format!("cycle {cycle}: non-zero exit on SIGTERM"));
        }
        if ans_ok && blk_ok && clean_exit {
            cycles_passed = cycles_passed.saturating_add(1);
        }
    }

    Ok(RepeatedLkgRestartsReport {
        cycles: 5,
        cycles_passed,
        exit_codes_zero,
        answers_identical,
        policy_enforced_all,
        errors,
    })
}

fn parse_out_path() -> Result<Option<PathBuf>, String> {
    let mut args = std::env::args().skip(1);
    let mut out = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" | "--output" | "-o" => {
                let raw = args
                    .next()
                    .ok_or_else(|| String::from("missing path for `--out`"))?;
                out = Some(PathBuf::from(raw));
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(out)
}

fn write_output(json: &str, out_path: Option<&Path>) -> Result<(), String> {
    if let Some(path) = out_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
        }
        std::fs::write(path, format!("{json}\n"))
            .map_err(|e| format!("write `{}`: {e}", path.display()))?;
    } else {
        println!("{json}");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let out_path = match parse_out_path() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let reload_rollback_1000_cycles = match run_reload_rollback_1000().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let revision_verified_reload_rollback = match run_revision_verified_reload_rollback().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let reload_during_slow_upstream = match run_reload_during_slow_upstream().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let active_views_100 = match run_active_views_100().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let repeated_lkg_restarts = match run_repeated_lkg_restarts().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let commit = command_stdout("git", &["rev-parse", "--short", "HEAD"]);
    let report = OperationalQualificationReport {
        schema_version: 1,
        kind: "operational_qualification",
        commit: if commit.is_empty() {
            String::from("unknown")
        } else {
            commit
        },
        timestamp_utc: utc_timestamp(),
        reproduction_command: "cargo run --release --locked -p dnsr-bench --bin soak_qual",
        host: host_info(),
        reload_rollback_1000_cycles,
        revision_verified_reload_rollback,
        reload_during_slow_upstream,
        active_views_100,
        repeated_lkg_restarts,
    };
    let lkg_ok = report.repeated_lkg_restarts.cycles_passed == report.repeated_lkg_restarts.cycles;
    match sonic_rs::to_string_pretty(&report) {
        Ok(json) => match write_output(&json, out_path.as_deref()) {
            Ok(()) if lkg_ok => ExitCode::SUCCESS,
            Ok(()) => {
                eprintln!(
                    "error: repeated_lkg_restarts passed {}/{} cycles",
                    report.repeated_lkg_restarts.cycles_passed, report.repeated_lkg_restarts.cycles
                );
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("error: serialize report: {e}");
            ExitCode::FAILURE
        }
    }
}
