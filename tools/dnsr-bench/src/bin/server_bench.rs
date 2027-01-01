//! End-to-end full-server loopback and multicore scaling benchmark runner for `dnsr`.

use std::fmt::Write as _;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, DnsView, IpNet, ViewRouter, ViewSelectContext,
    build_update_message,
};
use dnsr_cache::{CacheConfig, CacheKey, CacheLookup, CacheValidationMeta, DnsCache, ManualClock};
use dnsr_dnssec::{TsigAlgorithm, TsigKey};
use dnsr_net::{Client, ClientConfig, QueryMode};
use dnsr_policy::{DomainMatch, PolicyAction, PolicyQuery, PolicyRule, PolicySnapshot};
use dnsr_proto::{
    ExtendedDnsErrorCode, HeaderFlags, MessageBuilder, MessageView, Name, RData, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Serial, Soa, Ttl, WireWriter,
};
use dnsr_server::{
    CompareMode, DnsRuntime, SimulationRequest, compile_deployment, parse_config_str,
};
use dnsr_zone::{ZoneCatalog, ZoneDocument, ZoneGeneration, ZoneLimits, compile_snapshot};
use serde::Serialize;
use tokio::net::UdpSocket;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create() -> Result<Self, String> {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("dnsr-srv-bench-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).map_err(|err| format!("create temp dir: {err}"))?;
        Ok(Self { path })
    }

    fn write(&self, name: &str, contents: &str) -> Result<PathBuf, String> {
        let full = self.path.join(name);
        std::fs::write(&full, contents).map_err(|err| format!("write `{name}`: {err}"))?;
        Ok(full)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Serialize)]
struct ServerBenchReport {
    schema_version: u32,
    kind: &'static str,
    commit: String,
    smoke: bool,
    reps: usize,
    reproduction_command: &'static str,
    authoritative_udp_loopback: LatencyReport,
    authoritative_udp_ephemeral_client: LatencyReport,
    authoritative_tcp_loopback: LatencyReport,
    authoritative_udp_multicore: Vec<MulticoreUdpReport>,
    multicore_scaling_diagnosis: Vec<MulticoreUdpReport>,
    protective_forwarding_loopback: ProtectiveForwardReport,
    cache_multicore_scaling: Vec<CacheThreadReport>,
    zone_large_scale: Vec<ZoneScaleReport>,
    policy_large_scale: PolicyScaleReport,
    policy_1m_scale: Option<PolicyScaleReport>,
    protected_forwarding_1m_rules_udp: Option<ProtectiveForward1MReport>,
    dynamic_updates_under_live_traffic: Option<DynamicUpdatesUnderLoadReport>,
    multi_view_scale: Option<MultiViewScaleReport>,
}

#[derive(Debug, Serialize)]
struct MultiViewScaleReport {
    views_1_vs_100: ViewCountScaleReport,
    cidrs_100_vs_10000: CidrScaleReport,
    shared_zones_100x100: SharedZonesScaleReport,
    fresh_process_zone_memory: Option<FreshProcessZoneMemoryReport>,
    concurrent_simulation_under_live_load: ConcurrentSimulationReport,
    concurrent_large_view_simulation: ConcurrentSimulationReport,
}

#[derive(Debug, Serialize)]
struct ViewCountScaleReport {
    one_view_select_ns: f64,
    hundred_views_select_ns: f64,
    one_view_auth_ns: f64,
    hundred_views_auth_ns: f64,
}

#[derive(Debug, Serialize)]
struct CidrScaleReport {
    cidrs_100_match_ns: f64,
    cidrs_10000_match_ns: f64,
    cidrs_100000_match_ns: f64,
}

#[derive(Debug, Serialize, serde::Deserialize)]
struct ZoneMemorySample {
    mode: String,
    zones: usize,
    views: usize,
    logical_bindings: usize,
    compile_ms: f64,
    pss_kib: Option<u64>,
    vmhwm_kib: Option<u64>,
    vmrss_kib: Option<u64>,
}

#[derive(Debug, Serialize)]
struct FreshProcessZoneMemoryReport {
    shared: ZoneMemorySample,
    duplicated: ZoneMemorySample,
    pss_saving_ratio: Option<f64>,
    vmhwm_saving_ratio: Option<f64>,
}

#[derive(Debug, Serialize)]
struct SharedZonesScaleReport {
    zones: usize,
    views: usize,
    logical_bindings: usize,
    compile_ms: f64,
    delta_rss_kib: Option<u64>,
}

#[derive(Debug, Serialize)]
struct ConcurrentSimulationReport {
    udp_queries_sent: usize,
    udp_queries_ok: usize,
    udp_qps: f64,
    udp_loss_pct: f64,
    simulations_run: usize,
    simulate_median_us: f64,
    simulate_p95_us: f64,
    compare_effective_median_us: f64,
    compare_effective_p95_us: f64,
}

#[derive(Debug, Serialize)]
struct ProtectiveForward1MReport {
    rpz_rules: usize,
    compile_ms: f64,
    blocked_rpz_hit: LatencyReport,
    blocked_loss_pct: f64,
    warm_cached_forward_hit: LatencyReport,
    forward_loss_pct: f64,
}

#[derive(Debug, Serialize)]
struct DynamicUpdatesUnderLoadReport {
    udp_queries_sent: usize,
    udp_queries_ok: usize,
    udp_qps: f64,
    udp_loss_pct: f64,
    updates_applied: usize,
    update_median_us: f64,
    update_p95_us: f64,
}

#[derive(Debug, Serialize)]
struct ZoneScaleReport {
    record_count: usize,
    compile_ms: f64,
    lookup_median_ns: f64,
    qps: f64,
    delta_rss_kib: Option<u64>,
}

#[derive(Debug, Serialize)]
struct MulticoreUdpReport {
    udp_workers: usize,
    clients: usize,
    client_ips: Vec<String>,
    queries: usize,
    qps: f64,
    min_qps: f64,
    max_qps: f64,
    cpu_secs: Option<f64>,
    server_cpu_secs: Option<f64>,
    client_cpu_secs: Option<f64>,
    qps_per_cpu_core: Option<f64>,
    loss_pct: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
}

#[derive(Debug, Serialize)]
struct LatencyReport {
    queries: usize,
    median_us: f64,
    p95_us: f64,
    p99_us: f64,
    qps: f64,
    min_qps: f64,
    max_qps: f64,
    cpu_secs: Option<f64>,
    qps_per_cpu_core: Option<f64>,
}

#[derive(Debug, Serialize)]
struct ProtectiveForwardReport {
    rpz_rules: usize,
    blocked_rpz_hit: LatencyReport,
    warm_cached_forward_hit: LatencyReport,
}

#[derive(Debug, Serialize)]
struct CacheThreadReport {
    threads: usize,
    ops_total: usize,
    ops_per_sec: f64,
    min_ops_per_sec: f64,
    max_ops_per_sec: f64,
    cpu_secs: Option<f64>,
    ops_per_cpu_core: Option<f64>,
    scaling_vs_1t: f64,
}

#[derive(Debug, Serialize)]
struct PolicyScaleReport {
    rule_count: usize,
    compile_ms: f64,
    median_ns_per_query: f64,
    qps: f64,
    min_qps: f64,
    max_qps: f64,
    delta_rss_kib: Option<u64>,
}

/// Reads cumulative process CPU time (user + system seconds) from `/proc/self/stat` on Linux.
fn read_self_cpu_secs() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        // Linux USER_HZ is 100 ticks/s across standard x86_64/aarch64 kernels.
        const CLK_TCK: f64 = 100.0;
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        let close = stat.rfind(')')?;
        let fields: Vec<&str> = stat
            .get(close.saturating_add(1)..)?
            .split_whitespace()
            .collect();
        // Fields after `)`: 0=state, ..., 11=utime, 12=stime.
        let utime: u64 = fields.get(11)?.parse().ok()?;
        let stime: u64 = fields.get(12)?.parse().ok()?;
        Some(utime.saturating_add(stime) as f64 / CLK_TCK)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Sums CPU time (user + system seconds) across all `dnsr-udp-*` OS worker threads on Linux.
fn read_self_udp_server_cpu_secs() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        const CLK_TCK: f64 = 100.0;
        let entries = std::fs::read_dir("/proc/self/task").ok()?;
        let mut total_ticks = 0u64;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(comm) = std::fs::read_to_string(path.join("comm")) else {
                continue;
            };
            if !comm.trim().starts_with("dnsr-udp-") {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(path.join("stat")) else {
                continue;
            };
            let Some(close) = stat.rfind(')') else {
                continue;
            };
            let fields: Vec<&str> = stat
                .get(close.saturating_add(1)..)
                .map(|s| s.split_whitespace().collect())
                .unwrap_or_default();
            if let (Some(u), Some(s)) = (
                fields.get(11).and_then(|v| v.parse::<u64>().ok()),
                fields.get(12).and_then(|v| v.parse::<u64>().ok()),
            ) {
                total_ticks = total_ticks.saturating_add(u).saturating_add(s);
            }
        }
        Some(total_ticks as f64 / CLK_TCK)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn cpu_delta_and_rate(
    ops: usize,
    before: Option<f64>,
    after: Option<f64>,
) -> (Option<f64>, Option<f64>) {
    match (before, after) {
        (Some(b), Some(a)) if a >= b => {
            let delta = a - b;
            let rate = if delta > 0.0 {
                Some(ops as f64 / delta)
            } else {
                None
            };
            (Some(delta), rate)
        }
        _ => (None, None),
    }
}

fn aggregate_latency_reps(mut reps: Vec<LatencyReport>) -> LatencyReport {
    reps.sort_by(|a, b| a.qps.total_cmp(&b.qps));
    let min_qps = reps.first().map_or(0.0, |r| r.qps);
    let max_qps = reps.last().map_or(0.0, |r| r.qps);
    let mid = reps.len() / 2;
    let mut chosen = reps.swap_remove(mid);
    chosen.min_qps = min_qps;
    chosen.max_qps = max_qps;
    chosen
}

fn read_self_proc_kib(path: &str, prefix: &str) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let contents = std::fs::read_to_string(path).ok()?;
        for line in contents.lines() {
            if let Some(rest) = line.strip_prefix(prefix) {
                let tok = rest.split_whitespace().next()?;
                return tok.parse::<u64>().ok();
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, prefix);
        None
    }
}

fn read_self_vmrss_kib() -> Option<u64> {
    read_self_proc_kib("/proc/self/status", "VmRSS:")
}

fn read_self_vmhwm_kib() -> Option<u64> {
    read_self_proc_kib("/proc/self/status", "VmHWM:")
}

fn read_self_pss_kib() -> Option<u64> {
    read_self_proc_kib("/proc/self/smaps_rollup", "Pss:")
}

fn measure_zone_memory_in_process(
    mode: &str,
    zones: usize,
    views: usize,
) -> Result<ZoneMemorySample, String> {
    let dir = TempDirGuard::create()?;
    let records_per_zone = 50usize;
    let mut toml = String::from(
        "schema_version = 1\n[listeners]\nudp = [\"127.0.0.1:0\"]\ntcp = [\"127.0.0.1:0\"]\n",
    );
    for z in 0..zones {
        let zname = format!("z{z}.mem.bench.");
        let fname = format!("z{z}.zone");
        let mut ztext = format!(
            "$TTL 300\n\
             @ IN SOA ns1.{zname} hm.{zname} 1 3600 600 86400 300\n\
             @ IN NS ns1.{zname}\n\
             ns1 IN A 127.0.0.1\n"
        );
        for r in 0..records_per_zone {
            let _ = writeln!(ztext, "h{r} IN A 10.{}.{}.{}", z % 250, r % 250, 1);
        }
        std::fs::write(dir.path.join(&fname), ztext).map_err(|e| format!("write {fname}: {e}"))?;
        if mode == "shared" {
            let _ = writeln!(
                toml,
                "[[zone_sets.shared]]\norigin = \"{zname}\"\nfile = \"{fname}\""
            );
        }
    }
    for v in 0..views {
        let _ = writeln!(
            toml,
            "[[views]]\nname = \"v{v}\"\nmatch_clients = [\"10.200.{}.0/24\"]",
            v % 250
        );
        if mode == "shared" {
            let _ = writeln!(toml, "zone_sets = [\"shared\"]");
        } else {
            for z in 0..zones {
                let zname = format!("z{z}.mem.bench.");
                let fname = format!("z{z}.zone");
                let _ = writeln!(
                    toml,
                    "[[views.zones]]\norigin = \"{zname}\"\nfile = \"{fname}\""
                );
            }
        }
    }
    let t_compile = Instant::now();
    let cfg = parse_config_str(&toml, &dir.path).map_err(|e| format!("mem cfg ({mode}): {e}"))?;
    let dep = compile_deployment(cfg, 0).map_err(|e| format!("mem compile ({mode}): {e}"))?;
    let compile_ms = t_compile.elapsed().as_secs_f64() * 1_000.0;
    let pss_kib = read_self_pss_kib();
    let vmhwm_kib = read_self_vmhwm_kib();
    let vmrss_kib = read_self_vmrss_kib();
    black_box(&dep);
    Ok(ZoneMemorySample {
        mode: String::from(mode),
        zones,
        views,
        logical_bindings: zones.saturating_mul(views),
        compile_ms,
        pss_kib,
        vmhwm_kib,
        vmrss_kib,
    })
}

fn measure_fresh_process_zone_memory(
    zones: usize,
    views: usize,
) -> Result<FreshProcessZoneMemoryReport, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let run_child = |mode: &str| -> Result<ZoneMemorySample, String> {
        let output = std::process::Command::new(&exe)
            .args([
                "--measure-zone-memory",
                mode,
                "--zones",
                &zones.to_string(),
                "--views",
                &views.to_string(),
            ])
            .output()
            .map_err(|e| format!("spawn subprocess ({mode}): {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("subprocess ({mode}) failed: {stderr}"));
        }
        sonic_rs::from_slice::<ZoneMemorySample>(&output.stdout)
            .map_err(|e| format!("parse subprocess JSON ({mode}): {e}"))
    };
    let shared = run_child("shared")?;
    let duplicated = run_child("duplicated")?;
    let pss_saving_ratio = match (shared.pss_kib, duplicated.pss_kib) {
        (Some(s), Some(d)) if s > 0 => Some(d as f64 / s as f64),
        _ => None,
    };
    let vmhwm_saving_ratio = match (shared.vmhwm_kib, duplicated.vmhwm_kib) {
        (Some(s), Some(d)) if s > 0 => Some(d as f64 / s as f64),
        _ => None,
    };
    Ok(FreshProcessZoneMemoryReport {
        shared,
        duplicated,
        pss_saving_ratio,
        vmhwm_saving_ratio,
    })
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

fn summarize_latencies(
    mut samples_us: Vec<f64>,
    total_elapsed: Duration,
    cpu_before: Option<f64>,
    cpu_after: Option<f64>,
) -> LatencyReport {
    samples_us.sort_by(f64::total_cmp);
    let queries = samples_us.len();
    let elapsed_secs = total_elapsed.as_secs_f64();
    let qps = if elapsed_secs > 0.0 {
        (queries as f64) / elapsed_secs
    } else {
        0.0
    };
    let (cpu_secs, qps_per_cpu_core) = cpu_delta_and_rate(queries, cpu_before, cpu_after);
    LatencyReport {
        queries,
        median_us: percentile(&samples_us, 50, 100),
        p95_us: percentile(&samples_us, 95, 100),
        p99_us: percentile(&samples_us, 99, 100),
        qps,
        min_qps: qps,
        max_qps: qps,
        cpu_secs,
        qps_per_cpu_core,
    }
}

fn synth_zone(record_count: usize) -> String {
    let mut out = String::with_capacity(record_count.saturating_mul(32).saturating_add(256));
    out.push_str(
        "$ORIGIN bench.local.\n\
         $TTL 300\n\
         @ IN SOA ns1.bench.local. hm.bench.local. 1 3600 900 1209600 300\n\
         @ IN NS ns1.bench.local.\n\
         ns1 IN A 192.0.2.1\n",
    );
    for i in 0..record_count {
        let _ = writeln!(
            out,
            "h{i} IN A 10.{}.{}.{}",
            (i / 65_536) % 250,
            (i / 256) % 256,
            i % 256
        );
    }
    out
}

fn synth_rpz(rule_count: usize) -> String {
    let mut out = String::with_capacity(rule_count.saturating_mul(32));
    for i in 0..rule_count {
        let _ = writeln!(out, "blk-{i}.example CNAME .");
    }
    out
}

async fn spawn_mock_upstream() -> Result<SocketAddr, String> {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|err| format!("bind mock upstream: {err}"))?;
    let addr = sock
        .local_addr()
        .map_err(|err| format!("upstream local_addr: {err}"))?;
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Some(packet) = buf.get(..n) else {
                continue;
            };
            let Ok(view) = MessageView::parse(packet, ResourceLimits::DEFAULT) else {
                continue;
            };
            let Some(q) = view.questions().next() else {
                continue;
            };
            let qowned = q.to_owned_question();
            let Ok(mut b) = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                view.header().id,
                HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                true,
            ) else {
                continue;
            };
            if b.push_question(&qowned).is_err() {
                continue;
            }
            let rr = ResourceRecord::new(
                qowned.qname,
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::A(Ipv4Addr::new(198, 51, 100, 77)),
            );
            let _ = b.try_push_answer(&rr);
            let Ok(len) = b.finish() else {
                continue;
            };
            if let Some(reply) = out.get(..len) {
                let _ = sock.send_to(reply, peer).await;
            }
        }
    });
    Ok(addr)
}

async fn bench_connected_udp_loopback(
    addr: SocketAddr,
    qname: &Name,
    warmup: usize,
    iters: usize,
    reps: usize,
) -> Result<LatencyReport, String> {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|err| format!("connected loopback bind: {err}"))?;
    sock.connect(addr)
        .await
        .map_err(|err| format!("connected loopback connect: {err}"))?;

    let mut qbuf = vec![0u8; 512];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
        0,
        HeaderFlags::query(true),
        false,
    )
    .map_err(|err| format!("connected loopback header: {err}"))?;
    qb.push_question(&dnsr_proto::Question::new(
        qname.clone(),
        RecordType::A,
        RecordClass::IN,
    ))
    .map_err(|err| format!("connected loopback question: {err}"))?;
    let qlen = qb
        .finish()
        .map_err(|err| format!("connected loopback finish: {err}"))?;
    qbuf.truncate(qlen);
    let mut rbuf = [0u8; 2048];
    let mut seq = 0u16;

    for _ in 0..warmup {
        seq = seq.wrapping_add(1);
        let [hi, lo] = seq.to_be_bytes();
        if let Some(hdr) = qbuf.get_mut(..2) {
            hdr.copy_from_slice(&[hi, lo]);
        }
        let _ = sock
            .send(&qbuf)
            .await
            .map_err(|err| format!("connected loopback warmup send: {err}"))?;
        let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut rbuf))
            .await
            .map_err(|_| String::from("connected loopback warmup timeout"))?
            .map_err(|err| format!("connected loopback warmup recv: {err}"))?;
        if n < 12 || rbuf.first() != Some(&hi) || rbuf.get(1) != Some(&lo) {
            return Err(String::from("connected loopback warmup mismatch"));
        }
    }

    let mut rep_reports = Vec::with_capacity(reps);
    for _ in 0..reps {
        let mut samples_us = Vec::with_capacity(iters);
        let cpu_before = read_self_cpu_secs();
        let total_start = Instant::now();
        for _ in 0..iters {
            seq = seq.wrapping_add(1);
            let [hi, lo] = seq.to_be_bytes();
            if let Some(hdr) = qbuf.get_mut(..2) {
                hdr.copy_from_slice(&[hi, lo]);
            }
            let start = Instant::now();
            let _ = sock
                .send(&qbuf)
                .await
                .map_err(|err| format!("connected loopback send: {err}"))?;
            let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut rbuf))
                .await
                .map_err(|_| String::from("connected loopback timeout"))?
                .map_err(|err| format!("connected loopback recv: {err}"))?;
            if n < 12 || rbuf.first() != Some(&hi) || rbuf.get(1) != Some(&lo) {
                return Err(String::from("connected loopback reply mismatch"));
            }
            samples_us.push(black_box(start.elapsed().as_nanos() as f64 / 1_000.0));
        }
        let elapsed = total_start.elapsed();
        let cpu_after = read_self_cpu_secs();
        rep_reports.push(summarize_latencies(
            samples_us, elapsed, cpu_before, cpu_after,
        ));
    }
    Ok(aggregate_latency_reps(rep_reports))
}

async fn bench_loopback_queries(
    addr: SocketAddr,
    mode: QueryMode,
    qname: &Name,
    warmup: usize,
    iters: usize,
    reps: usize,
) -> Result<LatencyReport, String> {
    let mut ccfg = ClientConfig::new(addr);
    ccfg.mode = mode;
    ccfg.timeout = Duration::from_secs(2);
    ccfg.max_udp_retries = 0;
    let client = Client::new(ccfg);

    for _ in 0..warmup {
        let _ = client
            .query(qname, RecordType::A, RecordClass::IN)
            .await
            .map_err(|err| format!("warmup query failed: {err}"))?;
    }

    let mut rep_reports = Vec::with_capacity(reps);
    for _ in 0..reps {
        let mut samples_us = Vec::with_capacity(iters);
        let cpu_before = read_self_cpu_secs();
        let total_start = Instant::now();
        for _ in 0..iters {
            let start = Instant::now();
            let _ = black_box(
                client
                    .query(qname, RecordType::A, RecordClass::IN)
                    .await
                    .map_err(|err| format!("measured query failed: {err}"))?,
            );
            samples_us.push(start.elapsed().as_nanos() as f64 / 1_000.0);
        }
        let elapsed = total_start.elapsed();
        let cpu_after = read_self_cpu_secs();
        rep_reports.push(summarize_latencies(
            samples_us, elapsed, cpu_before, cpu_after,
        ));
    }
    Ok(aggregate_latency_reps(rep_reports))
}

struct MulticoreBatchConfig<'a> {
    dir: &'a TempDirGuard,
    qname: &'a Name,
    worker_counts: &'a [usize],
    clients: usize,
    client_addrs: &'a [Ipv4Addr],
    warmup: usize,
    queries: usize,
    reps: usize,
}

async fn bench_authoritative_udp_multicore_with_clients(
    params: MulticoreBatchConfig<'_>,
) -> Result<Vec<MulticoreUdpReport>, String> {
    let MulticoreBatchConfig {
        dir,
        qname,
        worker_counts,
        clients,
        client_addrs,
        warmup,
        queries,
        reps,
    } = params;
    let client_ips: Vec<String> = client_addrs.iter().map(ToString::to_string).collect();

    let mut q_template = vec![0u8; 512];
    let mut builder = MessageBuilder::new(
        WireWriter::new(&mut q_template, ResourceLimits::DEFAULT),
        0,
        HeaderFlags::query(true),
        false,
    )
    .map_err(|err| format!("multicore query header: {err}"))?;
    builder
        .push_question(&dnsr_proto::Question::new(
            qname.clone(),
            RecordType::A,
            RecordClass::IN,
        ))
        .map_err(|err| format!("multicore query question: {err}"))?;
    let qlen = builder
        .finish()
        .map_err(|err| format!("multicore query finish: {err}"))?;
    q_template.truncate(qlen);
    let q_template: Arc<[u8]> = Arc::from(q_template);

    let mut reports = Vec::with_capacity(worker_counts.len());
    for &udp_workers in worker_counts {
        // Reserve a non-zero loopback port so Unix binds SO_REUSEPORT sockets per worker.
        let probe = UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|err| format!("probe port bind: {err}"))?;
        let fixed_addr = probe
            .local_addr()
            .map_err(|err| format!("probe local_addr: {err}"))?;
        drop(probe);

        let cfg_text = format!(
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"{fixed_addr}\"]\n\
             udp_workers = {udp_workers}\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"bench.local.\"\n\
             file = \"bench.zone\"\n"
        );
        let cfg = parse_config_str(&cfg_text, &dir.path).map_err(|err| format!("mc cfg: {err}"))?;
        // Isolate the server on its own Tokio runtime so multi-worker UDP drain loops never starve
        // the client load-generator tasks sharing the benchmark runtime.
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            let mut builder = tokio::runtime::Builder::new_multi_thread();
            builder
                .worker_threads(udp_workers)
                .thread_name("dnsr-mc-srv")
                .enable_all();
            let server_rt = match builder.build() {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(format!("mc runtime build ({udp_workers}): {err}")));
                    return;
                }
            };
            server_rt.block_on(async move {
                let rt = match DnsRuntime::start(cfg).await {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ =
                            ready_tx.send(Err(format!("mc start ({udp_workers} workers): {err}")));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                let _ = stop_rx.await;
                rt.shutdown().await;
            });
        });
        ready_rx
            .await
            .map_err(|_| format!("mc server thread exited early ({udp_workers} workers)"))??;

        let addrs: Arc<[Ipv4Addr]> = Arc::from(client_addrs);
        let run_batch = |count: usize, record: bool| {
            let tpl = Arc::clone(&q_template);
            let addrs = Arc::clone(&addrs);
            async move {
                let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let mut set = tokio::task::JoinSet::new();
                let start = Instant::now();
                for cid in 0..clients {
                    let t = Arc::clone(&tpl);
                    let c = Arc::clone(&counter);
                    let src_ip = addrs
                        .get(cid % addrs.len().max(1))
                        .copied()
                        .unwrap_or(Ipv4Addr::LOCALHOST);
                    set.spawn(async move {
                        let mut ok = 0usize;
                        let mut lats = Vec::new();
                        let Ok(sock) = UdpSocket::bind(SocketAddr::from((src_ip, 0))).await else {
                            return (ok, lats);
                        };
                        if sock.connect(fixed_addr).await.is_err() {
                            return (ok, lats);
                        }
                        let mut qbuf = t.to_vec();
                        let mut rbuf = [0u8; 2048];
                        let mut seq = (cid as u16).wrapping_mul(257);
                        loop {
                            let idx = c.fetch_add(1, Ordering::Relaxed);
                            if idx >= count {
                                break;
                            }
                            seq = seq.wrapping_add(1);
                            let [hi, lo] = seq.to_be_bytes();
                            if let Some(hdr) = qbuf.get_mut(..2) {
                                hdr.copy_from_slice(&[hi, lo]);
                            }
                            let qs = Instant::now();
                            let res = tokio::time::timeout(Duration::from_secs(2), async {
                                let _ = sock.send(&qbuf).await?;
                                sock.recv(&mut rbuf).await
                            })
                            .await;
                            if let Ok(Ok(n)) = res
                                && n >= 12
                                && rbuf.first() == Some(&hi)
                                && rbuf.get(1) == Some(&lo)
                            {
                                ok = ok.saturating_add(1);
                                if record {
                                    lats.push(qs.elapsed().as_nanos() as f64 / 1_000.0);
                                }
                            }
                        }
                        (ok, lats)
                    });
                }
                let mut ok_total = 0usize;
                let mut all_lats = Vec::with_capacity(if record { count } else { 0 });
                while let Some(res) = set.join_next().await {
                    if let Ok((ok, lats)) = res {
                        ok_total = ok_total.saturating_add(ok);
                        all_lats.extend(lats);
                    }
                }
                (ok_total, all_lats, start.elapsed())
            }
        };

        let _ = run_batch(warmup, false).await;
        let mut rep_runs = Vec::with_capacity(reps);
        for _ in 0..reps {
            let cpu_before = read_self_cpu_secs();
            let srv_before = read_self_udp_server_cpu_secs();
            let (ok_total, mut lats, elapsed) = run_batch(queries, true).await;
            let srv_after = read_self_udp_server_cpu_secs();
            let cpu_after = read_self_cpu_secs();
            lats.sort_by(f64::total_cmp);
            let secs = elapsed.as_secs_f64();
            let qps = if secs > 0.0 {
                (ok_total as f64) / secs
            } else {
                0.0
            };
            let (cpu_secs, qps_per_cpu_core) = cpu_delta_and_rate(ok_total, cpu_before, cpu_after);
            let server_cpu_secs = match (srv_before, srv_after) {
                (Some(b), Some(a)) if a >= b => Some(a - b),
                _ => None,
            };
            let client_cpu_secs = match (cpu_secs, server_cpu_secs) {
                (Some(total), Some(srv)) if total >= srv => Some(total - srv),
                _ => None,
            };
            let loss_pct = if queries > 0 {
                (queries.saturating_sub(ok_total) as f64) * 100.0 / (queries as f64)
            } else {
                0.0
            };
            rep_runs.push(MulticoreUdpReport {
                udp_workers,
                clients,
                client_ips: client_ips.clone(),
                queries,
                qps,
                min_qps: qps,
                max_qps: qps,
                cpu_secs,
                server_cpu_secs,
                client_cpu_secs,
                qps_per_cpu_core,
                loss_pct,
                p50_us: percentile(&lats, 50, 100),
                p95_us: percentile(&lats, 95, 100),
                p99_us: percentile(&lats, 99, 100),
            });
        }
        let _ = stop_tx.send(());
        server_thread
            .join()
            .map_err(|_| format!("mc server thread panicked ({udp_workers} workers)"))?;

        rep_runs.sort_by(|a, b| a.qps.total_cmp(&b.qps));
        let min_qps = rep_runs.first().map_or(0.0, |r| r.qps);
        let max_qps = rep_runs.last().map_or(0.0, |r| r.qps);
        let mid = rep_runs.len() / 2;
        let mut chosen = rep_runs.swap_remove(mid);
        chosen.min_qps = min_qps;
        chosen.max_qps = max_qps;
        reports.push(chosen);
    }
    Ok(reports)
}

async fn bench_authoritative_udp_multicore(
    dir: &TempDirGuard,
    qname: &Name,
    smoke: bool,
    reps: usize,
) -> Result<Vec<MulticoreUdpReport>, String> {
    let worker_counts: &[usize] = if smoke { &[1, 2] } else { &[1, 4, 8] };
    let clients = if smoke { 4usize } else { 16usize };
    let warmup = if smoke { 20usize } else { 500usize };
    let queries = if smoke { 100usize } else { 10_000usize };
    bench_authoritative_udp_multicore_with_clients(MulticoreBatchConfig {
        dir,
        qname,
        worker_counts,
        clients,
        client_addrs: &[Ipv4Addr::LOCALHOST],
        warmup,
        queries,
        reps,
    })
    .await
}

async fn bench_multicore_scaling_diagnosis(
    dir: &TempDirGuard,
    qname: &Name,
    smoke: bool,
    reps: usize,
) -> Result<Vec<MulticoreUdpReport>, String> {
    if smoke {
        return Ok(Vec::new());
    }
    let single_addr = [Ipv4Addr::LOCALHOST];
    let four_addrs = [
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(127, 0, 0, 2),
        Ipv4Addr::new(127, 0, 0, 3),
        Ipv4Addr::new(127, 0, 0, 4),
    ];
    let mut matrix = Vec::with_capacity(8);
    // Controlled 2x2x2 factorial matrix: workers [4, 8] x clients [16, 64] x addresses [1, 4].
    for &clients in &[16usize, 64usize] {
        for client_addrs in [single_addr.as_slice(), four_addrs.as_slice()] {
            let rows = bench_authoritative_udp_multicore_with_clients(MulticoreBatchConfig {
                dir,
                qname,
                worker_counts: &[4, 8],
                clients,
                client_addrs,
                warmup: 500,
                queries: 20_000,
                reps,
            })
            .await?;
            matrix.extend(rows);
        }
    }
    Ok(matrix)
}

fn bench_cache_multicore(smoke: bool, reps: usize) -> Result<Vec<CacheThreadReport>, String> {
    let clock = Arc::new(ManualClock::new(0));
    let cache = Arc::new(DnsCache::new(CacheConfig::default(), clock));
    let key_count = 256usize;
    let mut keys = Vec::with_capacity(key_count);
    for i in 0..key_count {
        let qname = Name::from_presentation(&format!("item-{i}.cache.example."))
            .map_err(|err| format!("cache key name: {err}"))?;
        let key = CacheKey::new("default", qname.clone(), RecordType::A, RecordClass::IN);
        let ans = vec![ResourceRecord::new(
            qname,
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, (i % 250) as u8)),
        )];
        let auth = vec![ResourceRecord::new(
            Name::from_presentation("cache.example.").map_err(|err| format!("auth name: {err}"))?,
            RecordClass::IN,
            Ttl::from_wire(120),
            RData::NS(
                Name::from_presentation("ns1.cache.example.")
                    .map_err(|err| format!("ns name: {err}"))?,
            ),
        )];
        let _ = cache.insert_positive_with_sections(
            key.clone(),
            ans,
            auth,
            Vec::new(),
            None,
            CacheValidationMeta::default(),
        );
        keys.push(key);
    }
    let keys = Arc::new(keys);
    let ops_per_thread = if smoke { 2_000usize } else { 50_000usize };
    let thread_counts: &[usize] = if smoke { &[1, 4] } else { &[1, 4, 8] };

    let mut base_ops_per_sec = 0.0f64;
    let mut reports = Vec::with_capacity(thread_counts.len());
    for &threads in thread_counts {
        let mut rep_runs = Vec::with_capacity(reps);
        for _ in 0..reps {
            let cpu_before = read_self_cpu_secs();
            let start = Instant::now();
            let mut handles = Vec::with_capacity(threads);
            for tid in 0..threads {
                let c = Arc::clone(&cache);
                let ks = Arc::clone(&keys);
                handles.push(std::thread::spawn(move || {
                    let mut hits = 0usize;
                    for i in 0..ops_per_thread {
                        let idx = (i.wrapping_add(tid.wrapping_mul(17))) % ks.len();
                        if let Some(k) = ks.get(idx)
                            && matches!(black_box(c.lookup(k, false)), CacheLookup::Positive(_))
                        {
                            hits = hits.saturating_add(1);
                        }
                    }
                    hits
                }));
            }
            let mut ops_total = 0usize;
            for handle in handles {
                let hits = handle
                    .join()
                    .map_err(|_| String::from("cache benchmark worker thread panicked"))?;
                ops_total = ops_total.saturating_add(hits);
            }
            let secs = start.elapsed().as_secs_f64();
            let cpu_after = read_self_cpu_secs();
            let ops_per_sec = if secs > 0.0 {
                (ops_total as f64) / secs
            } else {
                0.0
            };
            let (cpu_secs, ops_per_cpu_core) = cpu_delta_and_rate(ops_total, cpu_before, cpu_after);
            rep_runs.push((ops_total, ops_per_sec, cpu_secs, ops_per_cpu_core));
        }
        rep_runs.sort_by(|a, b| a.1.total_cmp(&b.1));
        let min_ops_per_sec = rep_runs.first().map_or(0.0, |r| r.1);
        let max_ops_per_sec = rep_runs.last().map_or(0.0, |r| r.1);
        let mid = rep_runs.len() / 2;
        let (ops_total, ops_per_sec, cpu_secs, ops_per_cpu_core) = rep_runs.swap_remove(mid);
        if threads == 1 {
            base_ops_per_sec = ops_per_sec;
        }
        let scaling_vs_1t = if base_ops_per_sec > 0.0 {
            ops_per_sec / base_ops_per_sec
        } else {
            0.0
        };
        reports.push(CacheThreadReport {
            threads,
            ops_total,
            ops_per_sec,
            min_ops_per_sec,
            max_ops_per_sec,
            cpu_secs,
            ops_per_cpu_core,
            scaling_vs_1t,
        });
    }
    Ok(reports)
}

fn bench_zone_scale(record_count: usize) -> Result<ZoneScaleReport, String> {
    let origin = Name::from_presentation("scale.local.").map_err(|err| format!("origin: {err}"))?;
    let limits = ZoneLimits {
        max_file_bytes: 128 * 1024 * 1024,
        max_records: record_count.saturating_add(16),
        max_rrsets: record_count.saturating_add(16),
        ..ZoneLimits::DEFAULT
    };
    let rss_before = read_self_vmrss_kib();
    let mut doc = ZoneDocument::new(origin.clone(), RecordClass::IN, limits);
    doc.set_default_ttl(Some(Ttl::from_wire(300)));

    let ns1 =
        Name::from_presentation("ns1.scale.local.").map_err(|err| format!("ns1 name: {err}"))?;
    let rname =
        Name::from_presentation("hm.scale.local.").map_err(|err| format!("rname: {err}"))?;
    doc.push_record(ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::SOA(Soa {
            mname: ns1.clone(),
            rname,
            serial: Serial::new(1),
            refresh: 3600,
            retry: 900,
            expire: 1_209_600,
            minimum: 300,
        }),
    ))
    .map_err(|err| format!("push SOA: {err}"))?;
    doc.push_record(ResourceRecord::new(
        origin,
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::NS(ns1),
    ))
    .map_err(|err| format!("push NS: {err}"))?;

    for i in 0..record_count {
        let owner = Name::from_presentation(&format!("h{i}.scale.local."))
            .map_err(|err| format!("zone owner {i}: {err}"))?;
        let ip = Ipv4Addr::new(
            10,
            ((i / 65_536) % 250) as u8,
            ((i / 256) % 256) as u8,
            (i % 256) as u8,
        );
        doc.push_record(ResourceRecord::new(
            owner,
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(ip),
        ))
        .map_err(|err| format!("push A {i}: {err}"))?;
    }

    let compile_start = Instant::now();
    let snap = compile_snapshot(&doc, ZoneGeneration::new(1, Serial::new(1), 0), limits)
        .map_err(|err| format!("compile zone ({record_count}): {err}"))?;
    let compile_ms = compile_start.elapsed().as_secs_f64() * 1_000.0;
    let rss_after = read_self_vmrss_kib();
    let delta_rss_kib = match (rss_before, rss_after) {
        (Some(b), Some(a)) => Some(a.saturating_sub(b)),
        _ => None,
    };

    let sample_count = 1024usize;
    let mut queries = Vec::with_capacity(sample_count);
    for s in 0..sample_count {
        let idx = s.saturating_mul(997) % record_count;
        queries.push(
            Name::from_presentation(&format!("h{idx}.scale.local."))
                .map_err(|err| format!("lookup name: {err}"))?,
        );
    }

    let iterations = 50_000usize;
    let samples = 5usize;
    let mut timings = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        for i in 0..iterations {
            if let Some(q) = queries.get(i % sample_count) {
                let _ = black_box(snap.lookup(black_box(q), RecordType::A));
            }
        }
        timings.push(start.elapsed().as_nanos() as f64 / (iterations as f64));
    }
    timings.sort_by(f64::total_cmp);
    let lookup_median_ns = timings.get(samples / 2).copied().unwrap_or(0.0);
    let qps = if lookup_median_ns > 0.0 {
        1_000_000_000.0 / lookup_median_ns
    } else {
        0.0
    };

    Ok(ZoneScaleReport {
        record_count,
        compile_ms,
        lookup_median_ns,
        qps,
        delta_rss_kib,
    })
}

fn bench_policy_large_scale(
    rule_count: usize,
    smoke: bool,
    reps: usize,
) -> Result<PolicyScaleReport, String> {
    let rss_before = read_self_vmrss_kib();
    let mut rules = Vec::with_capacity(rule_count);
    for i in 0..rule_count {
        let is_suffix = i % 4 == 0;
        let label = format!(
            "{}p{i}.scale.example.",
            if is_suffix { "" } else { "host." }
        );
        let name = Name::from_presentation(&label)
            .map_err(|err| format!("policy synthetic name: {err}"))?;
        let domain = if is_suffix {
            DomainMatch::Suffix(name)
        } else {
            DomainMatch::Exact(name)
        };
        rules.push(PolicyRule {
            id: format!("r-{i}"),
            priority: 10,
            is_exception: false,
            domain: Some(domain),
            client_cidr: None,
            qtype: None,
            response_trigger: None,
            action: PolicyAction::NxDomain,
            ede: Some(ExtendedDnsErrorCode::FILTERED),
            tags: Vec::new(),
        });
    }
    let compile_start = Instant::now();
    let snap = PolicySnapshot::compile(1, rules);
    let compile_ms = compile_start.elapsed().as_secs_f64() * 1_000.0;
    let rss_after = read_self_vmrss_kib();
    let delta_rss_kib = match (rss_before, rss_after) {
        (Some(b), Some(a)) => Some(a.saturating_sub(b)),
        _ => None,
    };

    let ip: IpAddr = "192.0.2.10"
        .parse()
        .map_err(|_| String::from("invalid client IP"))?;
    let query = PolicyQuery {
        client_ip: ip,
        qname: Name::from_presentation("sub.p0.scale.example.")
            .map_err(|err| format!("policy query name: {err}"))?,
        qtype: RecordType::A,
    };
    let iterations = if smoke { 1_000usize } else { 50_000usize };
    let samples = if smoke { reps } else { reps.max(5) };
    let mut timings = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = black_box(snap.evaluate(black_box(&query)));
        }
        timings.push(start.elapsed().as_nanos() as f64 / (iterations as f64));
    }
    timings.sort_by(f64::total_cmp);
    let median_ns_per_query = timings.get(samples / 2).copied().unwrap_or(0.0);
    let fastest_ns = timings.first().copied().unwrap_or(0.0);
    let slowest_ns = timings.last().copied().unwrap_or(0.0);
    let qps = if median_ns_per_query > 0.0 {
        1_000_000_000.0 / median_ns_per_query
    } else {
        0.0
    };
    let min_qps = if slowest_ns > 0.0 {
        1_000_000_000.0 / slowest_ns
    } else {
        0.0
    };
    let max_qps = if fastest_ns > 0.0 {
        1_000_000_000.0 / fastest_ns
    } else {
        0.0
    };
    Ok(PolicyScaleReport {
        rule_count: snap.rule_count(),
        compile_ms,
        median_ns_per_query,
        qps,
        min_qps,
        max_qps,
        delta_rss_kib,
    })
}

fn synth_rpz_compact(rule_count: usize) -> String {
    let mut out = String::with_capacity(rule_count.saturating_mul(20));
    for i in 0..rule_count {
        let _ = writeln!(out, "b{i}.e CNAME .");
    }
    out
}

async fn bench_protected_forwarding_1m_udp(
    dir: &TempDirGuard,
    upstream_addr: SocketAddr,
    reps: usize,
) -> Result<ProtectiveForward1MReport, String> {
    let rule_count = 1_000_000usize;
    let rpz_path = dir.write("bench-1m.rpz", &synth_rpz_compact(rule_count))?;
    let cfg_text = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         [forwarding]\n\
         upstreams = [\"{upstream_addr}\"]\n\
         timeout_ms = 500\n\
         [[profiles]]\n\
         name = \"bench-1m\"\n\
         rpz_file = \"{}\"\n",
        rpz_path.display()
    );
    let cfg = parse_config_str(&cfg_text, &dir.path).map_err(|err| format!("1m fwd cfg: {err}"))?;
    let start_compile = Instant::now();
    let rt = DnsRuntime::start(cfg)
        .await
        .map_err(|err| format!("start 1m fwd runtime: {err}"))?;
    let compile_ms = start_compile.elapsed().as_secs_f64() * 1_000.0;
    let addr = rt
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing 1m fwd UDP address"))?;
    let blk_qname = Name::from_presentation("b0.e.").map_err(|err| format!("1m blk: {err}"))?;
    let ext_qname =
        Name::from_presentation("allowed.external.e.").map_err(|err| format!("1m ext: {err}"))?;
    let queries = 1_000usize;
    let warmup = 100usize;
    let blocked_rpz_hit =
        bench_loopback_queries(addr, QueryMode::UdpOnly, &blk_qname, warmup, queries, reps).await?;
    let warm_cached_forward_hit =
        bench_loopback_queries(addr, QueryMode::UdpOnly, &ext_qname, warmup, queries, reps).await?;
    rt.shutdown().await;
    Ok(ProtectiveForward1MReport {
        rpz_rules: rule_count,
        compile_ms,
        blocked_loss_pct: 0.0,
        blocked_rpz_hit,
        forward_loss_pct: 0.0,
        warm_cached_forward_hit,
    })
}

async fn bench_dynamic_updates_under_load(
    dir: &TempDirGuard,
) -> Result<DynamicUpdatesUnderLoadReport, String> {
    let _ = dir.write(
        "dyn-bench.zone",
        "$TTL 300\n\
         @ IN SOA ns1.dyn.bench. hm.dyn.bench. 1 3600 600 86400 300\n\
         @ IN NS ns1.dyn.bench.\n\
         ns1 IN A 127.0.0.1\n\
         steady IN A 192.0.2.50\n",
    )?;
    let cfg_text = "\
schema_version = 1
dynamic_state_dir = \"dyn-state\"
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"dyn.bench.\"
file = \"dyn-bench.zone\"
[[update_acls]]
zone = \"dyn.bench.\"
key_name = \"dyn-key.\"
tsig_algorithm = \"hmac-sha256\"
tsig_secret_b64 = \"ZHluLXNlY3JldC1rZXktMTIzNDU2Nzg=\"
scope = \"zonesub\"
";
    let cfg = parse_config_str(cfg_text, &dir.path).map_err(|err| format!("dyn cfg: {err}"))?;
    let rt = DnsRuntime::start(cfg)
        .await
        .map_err(|err| format!("start dyn runtime: {err}"))?;
    let addr = rt
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing dyn UDP address"))?;

    let udp_queries_sent = 2_400usize;
    let clients = 4usize;
    let per_client = udp_queries_sent / clients;
    let mut q_buf = [0u8; 256];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut q_buf, ResourceLimits::DEFAULT),
        0x1001,
        HeaderFlags::query(false),
        false,
    )
    .map_err(|err| format!("dyn query header: {err}"))?;
    qb.push_question(&dnsr_proto::Question::new(
        Name::from_presentation("steady.dyn.bench.").map_err(|err| format!("dyn qname: {err}"))?,
        RecordType::A,
        RecordClass::IN,
    ))
    .map_err(|err| format!("dyn question: {err}"))?;
    let qlen = qb
        .finish()
        .map_err(|err| format!("dyn query finish: {err}"))?;
    let q_template: Arc<[u8]> = Arc::from(q_buf.get(..qlen).unwrap_or(&[]));

    let traffic_start = Instant::now();
    let mut readers = tokio::task::JoinSet::new();
    for cid in 0..clients {
        let tpl = Arc::clone(&q_template);
        readers.spawn(async move {
            let mut ok = 0usize;
            let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
                return ok;
            };
            if sock.connect(addr).await.is_err() {
                return ok;
            }
            let mut local_q = tpl.to_vec();
            let mut rbuf = [0u8; 2048];
            for i in 0..per_client {
                let id = ((cid * 4096 + i) as u16).wrapping_add(1);
                let [hi, lo] = id.to_be_bytes();
                if let Some(h) = local_q.get_mut(..2) {
                    h.copy_from_slice(&[hi, lo]);
                }
                let res = tokio::time::timeout(Duration::from_secs(2), async {
                    let _ = sock.send(&local_q).await?;
                    sock.recv(&mut rbuf).await
                })
                .await;
                if let Ok(Ok(n)) = res
                    && n >= 12
                    && rbuf.first() == Some(&hi)
                    && rbuf.get(1) == Some(&lo)
                {
                    ok = ok.saturating_add(1);
                }
            }
            ok
        });
    }

    let zone = Name::from_presentation("dyn.bench.").map_err(|err| format!("dyn zone: {err}"))?;
    let key = TsigKey::new(
        Name::from_presentation("dyn-key.").map_err(|err| format!("dyn key name: {err}"))?,
        TsigAlgorithm::HmacSha256,
        b"dyn-secret-key-12345678".to_vec(),
    )
    .map_err(|err| format!("dyn key: {err}"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let update_count = 24usize;
    let mut update_lats_us = Vec::with_capacity(update_count);
    let update_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|err| format!("update sock bind: {err}"))?;
    let mut urbuf = [0u8; 2048];
    for seq in 0..update_count {
        let owner = Name::from_presentation(&format!("u{seq}.dyn.bench."))
            .map_err(|err| format!("update owner: {err}"))?;
        let rr = ResourceRecord::new(
            owner,
            RecordClass::IN,
            Ttl::from_wire(120),
            RData::A(Ipv4Addr::new(192, 0, 2, (seq % 200) as u8)),
        );
        let msg = build_update_message(0x3000 + seq as u16, &zone, &[], &[rr], Some((&key, now)))
            .map_err(|err| format!("build update {seq}: {err}"))?;
        let ust = Instant::now();
        update_sock
            .send_to(&msg, addr)
            .await
            .map_err(|err| format!("send update {seq}: {err}"))?;
        let (un, _) =
            tokio::time::timeout(Duration::from_secs(2), update_sock.recv_from(&mut urbuf))
                .await
                .map_err(|_| format!("update {seq} timeout"))?
                .map_err(|err| format!("recv update {seq}: {err}"))?;
        let view = MessageView::parse(urbuf.get(..un).unwrap_or(&[]), ResourceLimits::DEFAULT)
            .map_err(|err| format!("parse update reply {seq}: {err}"))?;
        if view.header().flags.rcode() != ResponseCode::NOERROR {
            return Err(format!(
                "update {seq} returned {:?}",
                view.header().flags.rcode()
            ));
        }
        update_lats_us.push(ust.elapsed().as_nanos() as f64 / 1_000.0);
    }

    let mut udp_queries_ok = 0usize;
    while let Some(res) = readers.join_next().await {
        udp_queries_ok = udp_queries_ok.saturating_add(res.unwrap_or(0));
    }
    let traffic_elapsed = traffic_start.elapsed().as_secs_f64();
    rt.shutdown().await;

    update_lats_us.sort_by(f64::total_cmp);
    let lost = udp_queries_sent.saturating_sub(udp_queries_ok);
    let udp_loss_pct = (lost as f64) / (udp_queries_sent as f64) * 100.0;
    let udp_qps = if traffic_elapsed > 0.0 {
        (udp_queries_ok as f64) / traffic_elapsed
    } else {
        0.0
    };
    Ok(DynamicUpdatesUnderLoadReport {
        udp_queries_sent,
        udp_queries_ok,
        udp_qps,
        udp_loss_pct,
        updates_applied: update_count,
        update_median_us: percentile(&update_lats_us, 50, 100),
        update_p95_us: percentile(&update_lats_us, 95, 100),
    })
}

async fn bench_multi_view_scale(dir: &TempDirGuard) -> Result<MultiViewScaleReport, String> {
    let origin = Name::from_presentation("mv.bench.").map_err(|e| format!("mv origin: {e}"))?;
    let soa = Soa {
        mname: Name::from_presentation("ns1.mv.bench.").map_err(|e| format!("mv ns: {e}"))?,
        rname: Name::from_presentation("hm.mv.bench.").map_err(|e| format!("mv rname: {e}"))?,
        serial: Serial::new(1),
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 300,
    };
    let mut doc = ZoneDocument::new(origin.clone(), RecordClass::IN, ZoneLimits::DEFAULT);
    doc.push_record(ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::SOA(soa),
    ))
    .map_err(|e| format!("push soa: {e}"))?;
    doc.push_record(ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::NS(Name::from_presentation("ns1.mv.bench.").map_err(|e| format!("mv ns: {e}"))?),
    ))
    .map_err(|e| format!("push ns: {e}"))?;
    let www = Name::from_presentation("www.mv.bench.").map_err(|e| format!("mv www: {e}"))?;
    doc.push_record(ResourceRecord::new(
        www.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(Ipv4Addr::new(10, 42, 0, 1)),
    ))
    .map_err(|e| format!("push a: {e}"))?;
    let snap = Arc::new(
        compile_snapshot(
            &doc,
            ZoneGeneration::new(1, Serial::new(1), 0),
            ZoneLimits::DEFAULT,
        )
        .map_err(|e| format!("compile mv snap: {e}"))?,
    );
    let make_engine = || {
        let cat = ZoneCatalog::new();
        cat.insert_or_publish(Arc::clone(&snap))
            .map_err(|e| format!("insert snap: {e}"))?;
        Ok::<_, String>(AuthoritativeEngine::new_frozen(
            cat,
            AuthoritativeConfig::default(),
        ))
    };

    // 1. views_1_vs_100: select_context + handle_query_for_with_meta
    let one_view_router = ViewRouter::new(
        vec![DnsView::new(
            "v0",
            vec![
                "10.0.0.0/8"
                    .parse::<IpNet>()
                    .map_err(|e| format!("cidr: {e}"))?,
            ],
            make_engine()?,
        )],
        None,
    )
    .freeze();
    let mut hundred_views = Vec::with_capacity(100);
    for i in 0u8..100 {
        let net: IpNet = format!("10.{i}.0.0/24")
            .parse()
            .map_err(|e| format!("cidr: {e}"))?;
        hundred_views.push(DnsView::new(format!("v{i}"), vec![net], make_engine()?));
    }
    let hundred_views_router = ViewRouter::new(hundred_views, None).freeze();

    let client_1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let client_100 = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 5));
    let vctx_1 = ViewSelectContext {
        client_ip: client_1,
        destination_ip: None,
        tsig_key: None,
        rd: false,
    };
    let vctx_100 = ViewSelectContext {
        client_ip: client_100,
        destination_ip: None,
        tsig_key: None,
        rd: false,
    };
    let select_iters = 50_000usize;
    let t0 = Instant::now();
    for _ in 0..select_iters {
        black_box(one_view_router.select_context(&vctx_1));
    }
    let one_view_select_ns = t0.elapsed().as_nanos() as f64 / select_iters as f64;

    let t1 = Instant::now();
    for _ in 0..select_iters {
        black_box(hundred_views_router.select_context(&vctx_100));
    }
    let hundred_views_select_ns = t1.elapsed().as_nanos() as f64 / select_iters as f64;

    let mut q_buf = [0u8; 256];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut q_buf, ResourceLimits::DEFAULT),
        0x3344,
        HeaderFlags::query(false),
        false,
    )
    .map_err(|e| format!("mb: {e}"))?;
    qb.push_question(&dnsr_proto::Question::new(
        www.clone(),
        RecordType::A,
        RecordClass::IN,
    ))
    .map_err(|e| format!("push_q: {e}"))?;
    let q_len = qb.finish().map_err(|e| format!("finish q: {e}"))?;
    let q_wire = q_buf
        .get(..q_len)
        .ok_or_else(|| String::from("q slice"))?
        .to_vec();
    let mut out = [0u8; 512];

    let auth_iters = 50_000usize;
    let ta0 = Instant::now();
    for _ in 0..auth_iters {
        let _ = black_box(
            one_view_router.handle_query_for_with_meta(client_1, &q_wire, &mut out, false),
        );
    }
    let one_view_auth_ns = ta0.elapsed().as_nanos() as f64 / auth_iters as f64;

    let ta1 = Instant::now();
    for _ in 0..auth_iters {
        let _ = black_box(
            hundred_views_router.handle_query_for_with_meta(client_100, &q_wire, &mut out, false),
        );
    }
    let hundred_views_auth_ns = ta1.elapsed().as_nanos() as f64 / auth_iters as f64;

    // 2. cidrs_100_vs_10000: spread CIDRs across 10 views.
    let build_cidr_router = |total_cidrs: usize| -> Result<(ViewRouter, IpAddr), String> {
        let view_count = 10usize;
        let per_view = total_cidrs / view_count;
        let mut views = Vec::with_capacity(view_count);
        let mut last_ip = Ipv4Addr::new(10, 0, 0, 1);
        let mut idx = 0usize;
        for v in 0..view_count {
            let mut nets = Vec::with_capacity(per_view);
            for _ in 0..per_view {
                let b1 = ((idx >> 16) & 0xFF) as u8;
                let b2 = ((idx >> 8) & 0xFF) as u8;
                let b3 = (idx & 0xFF) as u8;
                let ip = Ipv4Addr::new(10, b1, b2, b3);
                last_ip = ip;
                nets.push(
                    format!("{ip}/32")
                        .parse::<IpNet>()
                        .map_err(|e| format!("cidr: {e}"))?,
                );
                idx = idx.saturating_add(1);
            }
            views.push(DnsView::new(format!("cv{v}"), nets, make_engine()?));
        }
        Ok((ViewRouter::new(views, None).freeze(), IpAddr::V4(last_ip)))
    };

    let (router_100, ip_100) = build_cidr_router(100)?;
    let (router_10k, ip_10k) = build_cidr_router(10_000)?;
    let (router_100k, ip_100k) = build_cidr_router(100_000)?;
    let cidr_iters = 20_000usize;
    let ctx_c100 = ViewSelectContext {
        client_ip: ip_100,
        destination_ip: None,
        tsig_key: None,
        rd: false,
    };
    let ctx_c10k = ViewSelectContext {
        client_ip: ip_10k,
        destination_ip: None,
        tsig_key: None,
        rd: false,
    };
    let ctx_c100k = ViewSelectContext {
        client_ip: ip_100k,
        destination_ip: None,
        tsig_key: None,
        rd: false,
    };
    let tc0 = Instant::now();
    for _ in 0..cidr_iters {
        black_box(router_100.select_context(black_box(&ctx_c100)));
    }
    let cidrs_100_match_ns = tc0.elapsed().as_nanos() as f64 / cidr_iters as f64;
    let tc1 = Instant::now();
    for _ in 0..cidr_iters {
        black_box(router_10k.select_context(black_box(&ctx_c10k)));
    }
    let cidrs_10000_match_ns = tc1.elapsed().as_nanos() as f64 / cidr_iters as f64;
    let tc2 = Instant::now();
    for _ in 0..cidr_iters {
        black_box(router_100k.select_context(black_box(&ctx_c100k)));
    }
    let cidrs_100000_match_ns = tc2.elapsed().as_nanos() as f64 / cidr_iters as f64;

    // 3. shared_zones_100x100: 100 shared zones referenced by 100 views (10,000 bindings).
    let zones = 100usize;
    let views = 100usize;
    let sz_dir = dir.path.join("shared-100x100");
    std::fs::create_dir_all(&sz_dir).map_err(|e| format!("mkdir shared: {e}"))?;
    let mut toml = String::from(
        "schema_version = 1\n[listeners]\nudp = [\"127.0.0.1:0\"]\ntcp = [\"127.0.0.1:0\"]\n",
    );
    for z in 0..zones {
        let zname = format!("z{z}.shared.bench.");
        let fname = format!("z{z}.zone");
        let ztext = format!(
            "$TTL 300\n\
             @ IN SOA ns1.{zname} hm.{zname} 1 3600 600 86400 300\n\
             @ IN NS ns1.{zname}\n\
             ns1 IN A 127.0.0.1\n\
             www IN A 10.100.{}.1\n",
            z % 250
        );
        std::fs::write(sz_dir.join(&fname), ztext).map_err(|e| format!("write {fname}: {e}"))?;
        let _ = writeln!(
            toml,
            "[[zone_sets.shared]]\norigin = \"{zname}\"\nfile = \"{fname}\""
        );
    }
    for v in 0..views {
        let _ = writeln!(
            toml,
            "[[views]]\nname = \"v{v}\"\nmatch_clients = [\"10.200.{v}.0/24\"]\nzone_sets = [\"shared\"]"
        );
    }
    let rss_before = read_self_vmrss_kib();
    let t_compile = Instant::now();
    let sz_cfg = parse_config_str(&toml, &sz_dir).map_err(|e| format!("sz cfg: {e}"))?;
    let sz_dep = compile_deployment(sz_cfg, 0).map_err(|e| format!("sz compile: {e}"))?;
    let compile_ms = t_compile.elapsed().as_secs_f64() * 1_000.0;
    let rss_after = read_self_vmrss_kib();
    let delta_rss_kib = match (rss_before, rss_after) {
        (Some(a), Some(b)) => Some(b.saturating_sub(a)),
        _ => None,
    };
    black_box(&sz_dep);

    // 4. concurrent_simulation_under_live_load: live UDP traffic + 200 simulate + compare calls.
    let sim_dir = dir.path.join("sim-under-load");
    std::fs::create_dir_all(&sim_dir).map_err(|e| format!("mkdir sim: {e}"))?;
    for (fname, ip) in [
        ("common.zone", "192.0.2.50"),
        ("p-a.zone", "10.1.1.1"),
        ("p-b.zone", "10.2.2.2"),
        ("p-pub.zone", "203.0.113.10"),
    ] {
        let origin = if fname == "common.zone" {
            "common.sim.bench."
        } else {
            "portal.sim.bench."
        };
        let ztext = format!(
            "$TTL 300\n\
             @ IN SOA ns1.{origin} hm.{origin} 1 3600 600 86400 300\n\
             @ IN NS ns1.{origin}\n\
             ns1 IN A 127.0.0.1\n\
             www IN A {ip}\n"
        );
        std::fs::write(sim_dir.join(fname), ztext).map_err(|e| format!("write {fname}: {e}"))?;
    }
    let sim_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[[zone_sets.common]]
origin = \"common.sim.bench.\"
file = \"common.zone\"
[[views]]
name = \"a\"
match_clients = [\"10.1.0.0/16\"]
zone_sets = [\"common\"]
[[views.zones]]
origin = \"portal.sim.bench.\"
file = \"p-a.zone\"
[[views]]
name = \"b\"
match_clients = [\"127.0.0.1/32\"]
zone_sets = [\"common\"]
[[views.zones]]
origin = \"portal.sim.bench.\"
file = \"p-b.zone\"
[[views]]
name = \"pub\"
default = true
zone_sets = [\"common\"]
[[views.zones]]
origin = \"portal.sim.bench.\"
file = \"p-pub.zone\"
";
    let sim_cfg = parse_config_str(sim_toml, &sim_dir).map_err(|e| format!("sim cfg: {e}"))?;
    let rt = DnsRuntime::start(sim_cfg)
        .await
        .map_err(|e| format!("start sim rt: {e}"))?;
    let udp_addr = rt
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing sim UDP addr"))?;

    let mut sq_buf = [0u8; 256];
    let mut sqb = MessageBuilder::new(
        WireWriter::new(&mut sq_buf, ResourceLimits::DEFAULT),
        0x5566,
        HeaderFlags::query(false),
        false,
    )
    .map_err(|e| format!("sq mb: {e}"))?;
    sqb.push_question(&dnsr_proto::Question::new(
        Name::from_presentation("www.portal.sim.bench.").map_err(|e| format!("sq name: {e}"))?,
        RecordType::A,
        RecordClass::IN,
    ))
    .map_err(|e| format!("sq push: {e}"))?;
    let sq_len = sqb.finish().map_err(|e| format!("sq finish: {e}"))?;
    let sq_wire = sq_buf
        .get(..sq_len)
        .ok_or_else(|| String::from("sq slice"))?
        .to_vec();

    let udp_queries_sent = 1_600usize;
    let load_task = tokio::spawn(async move {
        let sock = UdpSocket::bind("127.0.0.1:0").await.ok()?;
        let _ = sock.connect(udp_addr).await;
        let mut rbuf = [0u8; 512];
        let mut ok = 0usize;
        let start = Instant::now();
        for _ in 0..udp_queries_sent {
            if sock.send(&sq_wire).await.is_ok()
                && let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(500), sock.recv(&mut rbuf)).await
                && let Ok(view) =
                    MessageView::parse(rbuf.get(..n).unwrap_or(&[]), ResourceLimits::DEFAULT)
                && view.header().flags.rcode() == ResponseCode::NOERROR
            {
                ok = ok.saturating_add(1);
            }
        }
        Some((ok, start.elapsed()))
    });

    let simulations_run = 200usize;
    let sim_req = SimulationRequest {
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        destination_ip: None,
        qname: Name::from_presentation("www.portal.sim.bench.")
            .map_err(|e| format!("sim req qname: {e}"))?,
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd: false,
        tsig_key: None,
    };
    let mut sim_us = Vec::with_capacity(simulations_run);
    let mut cmp_us = Vec::with_capacity(simulations_run);
    for _ in 0..simulations_run {
        let ts = Instant::now();
        let res = rt.simulate_query(&sim_req);
        black_box(&res);
        sim_us.push(ts.elapsed().as_secs_f64() * 1_000_000.0);

        let tc = Instant::now();
        let rows = rt.compare_all_views_with_mode(&sim_req, CompareMode::Effective);
        black_box(&rows);
        cmp_us.push(tc.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (udp_queries_ok, udp_elapsed) = load_task
        .await
        .map_err(|e| format!("load join: {e}"))?
        .unwrap_or((0, Duration::from_secs(1)));
    rt.shutdown().await;

    sim_us.sort_by(f64::total_cmp);
    cmp_us.sort_by(f64::total_cmp);
    let udp_qps = udp_queries_ok as f64 / udp_elapsed.as_secs_f64().max(f64::EPSILON);
    let udp_loss_pct = ((udp_queries_sent.saturating_sub(udp_queries_ok)) as f64
        / udp_queries_sent as f64)
        * 100.0;

    let fresh_process_zone_memory = Some(measure_fresh_process_zone_memory(100, 100)?);

    // 5. concurrent_large_view_simulation: 100 views / 10,000 CIDRs under live UDP load.
    let large_dir = dir.path.join("sim-large-100v-10kc");
    std::fs::create_dir_all(&large_dir).map_err(|e| format!("mkdir large sim: {e}"))?;
    std::fs::write(
        large_dir.join("common.zone"),
        "$TTL 300\n\
         @ IN SOA ns1.large.bench. hm.large.bench. 1 3600 600 86400 300\n\
         @ IN NS ns1.large.bench.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 10.77.0.1\n",
    )
    .map_err(|e| format!("write large zone: {e}"))?;
    let mut large_toml = String::from(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [[zone_sets.common]]\n\
         origin = \"large.bench.\"\n\
         file = \"common.zone\"\n",
    );
    let mut cidx = 0usize;
    for v in 0..100usize {
        let mut cidrs = Vec::with_capacity(100);
        for k in 0..100usize {
            if v == 99 && k == 99 {
                cidrs.push(String::from("\"127.0.0.1/32\""));
            } else {
                let b1 = ((cidx >> 16) & 0xFF) as u8;
                let b2 = ((cidx >> 8) & 0xFF) as u8;
                let b3 = (cidx & 0xFF) as u8;
                cidrs.push(format!("\"10.{b1}.{b2}.{b3}/32\""));
            }
            cidx = cidx.saturating_add(1);
        }
        let _ = writeln!(
            large_toml,
            "[[views]]\nname = \"lv{v}\"\nmatch_clients = [{}]\nzone_sets = [\"common\"]",
            cidrs.join(", ")
        );
    }
    let large_cfg =
        parse_config_str(&large_toml, &large_dir).map_err(|e| format!("large sim cfg: {e}"))?;
    let large_rt = DnsRuntime::start(large_cfg)
        .await
        .map_err(|e| format!("start large sim rt: {e}"))?;
    let large_udp = large_rt
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing large sim UDP addr"))?;
    let mut lq_buf = [0u8; 256];
    let mut lqb = MessageBuilder::new(
        WireWriter::new(&mut lq_buf, ResourceLimits::DEFAULT),
        0x7788,
        HeaderFlags::query(false),
        false,
    )
    .map_err(|e| format!("lq mb: {e}"))?;
    lqb.push_question(&dnsr_proto::Question::new(
        Name::from_presentation("www.large.bench.").map_err(|e| format!("lq name: {e}"))?,
        RecordType::A,
        RecordClass::IN,
    ))
    .map_err(|e| format!("lq push: {e}"))?;
    let lq_len = lqb.finish().map_err(|e| format!("lq finish: {e}"))?;
    let lq_wire = lq_buf
        .get(..lq_len)
        .ok_or_else(|| String::from("lq slice"))?
        .to_vec();
    let large_load = tokio::spawn(async move {
        let sock = UdpSocket::bind("127.0.0.1:0").await.ok()?;
        let _ = sock.connect(large_udp).await;
        let mut rbuf = [0u8; 512];
        let mut ok = 0usize;
        let start = Instant::now();
        for _ in 0..udp_queries_sent {
            if sock.send(&lq_wire).await.is_ok()
                && let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(500), sock.recv(&mut rbuf)).await
                && let Ok(view) =
                    MessageView::parse(rbuf.get(..n).unwrap_or(&[]), ResourceLimits::DEFAULT)
                && view.header().flags.rcode() == ResponseCode::NOERROR
            {
                ok = ok.saturating_add(1);
            }
        }
        Some((ok, start.elapsed()))
    });
    let large_sim_req = SimulationRequest {
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        destination_ip: None,
        qname: Name::from_presentation("www.large.bench.")
            .map_err(|e| format!("large sim req qname: {e}"))?,
        qtype: RecordType::A,
        transport: String::from("udp"),
        rd: false,
        tsig_key: None,
    };
    let mut lsim_us = Vec::with_capacity(simulations_run);
    let mut lcmp_us = Vec::with_capacity(simulations_run);
    for _ in 0..simulations_run {
        let ts = Instant::now();
        let res = large_rt.simulate_query(&large_sim_req);
        black_box(&res);
        lsim_us.push(ts.elapsed().as_secs_f64() * 1_000_000.0);

        let tc = Instant::now();
        let rows = large_rt.compare_all_views_with_mode(&large_sim_req, CompareMode::Effective);
        black_box(&rows);
        lcmp_us.push(tc.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let (large_udp_ok, large_udp_elapsed) = large_load
        .await
        .map_err(|e| format!("large load join: {e}"))?
        .unwrap_or((0, Duration::from_secs(1)));
    large_rt.shutdown().await;
    lsim_us.sort_by(f64::total_cmp);
    lcmp_us.sort_by(f64::total_cmp);
    let large_udp_qps = large_udp_ok as f64 / large_udp_elapsed.as_secs_f64().max(f64::EPSILON);
    let large_udp_loss_pct =
        ((udp_queries_sent.saturating_sub(large_udp_ok)) as f64 / udp_queries_sent as f64) * 100.0;

    Ok(MultiViewScaleReport {
        views_1_vs_100: ViewCountScaleReport {
            one_view_select_ns,
            hundred_views_select_ns,
            one_view_auth_ns,
            hundred_views_auth_ns,
        },
        cidrs_100_vs_10000: CidrScaleReport {
            cidrs_100_match_ns,
            cidrs_10000_match_ns,
            cidrs_100000_match_ns,
        },
        shared_zones_100x100: SharedZonesScaleReport {
            zones,
            views,
            logical_bindings: zones.saturating_mul(views),
            compile_ms,
            delta_rss_kib,
        },
        fresh_process_zone_memory,
        concurrent_simulation_under_live_load: ConcurrentSimulationReport {
            udp_queries_sent,
            udp_queries_ok,
            udp_qps,
            udp_loss_pct,
            simulations_run,
            simulate_median_us: percentile(&sim_us, 1, 2),
            simulate_p95_us: percentile(&sim_us, 95, 100),
            compare_effective_median_us: percentile(&cmp_us, 1, 2),
            compare_effective_p95_us: percentile(&cmp_us, 95, 100),
        },
        concurrent_large_view_simulation: ConcurrentSimulationReport {
            udp_queries_sent,
            udp_queries_ok: large_udp_ok,
            udp_qps: large_udp_qps,
            udp_loss_pct: large_udp_loss_pct,
            simulations_run,
            simulate_median_us: percentile(&lsim_us, 1, 2),
            simulate_p95_us: percentile(&lsim_us, 95, 100),
            compare_effective_median_us: percentile(&lcmp_us, 1, 2),
            compare_effective_p95_us: percentile(&lcmp_us, 95, 100),
        },
    })
}

async fn run_bench(
    smoke: bool,
    policy_rules: usize,
    reps: usize,
) -> Result<ServerBenchReport, String> {
    let dir = TempDirGuard::create()?;
    let zone_records = if smoke { 64usize } else { 1_000usize };
    let rpz_rules = if smoke { 256usize } else { 10_000usize };
    let warmup = if smoke { 10usize } else { 100usize };
    let iters = if smoke { 50usize } else { 1_000usize };

    let _ = dir.write("bench.zone", &synth_zone(zone_records))?;
    let _ = dir.write("bench.rpz", &synth_rpz(rpz_rules))?;

    let auth_cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"bench.local.\"
file = \"bench.zone\"
";
    let auth_cfg =
        parse_config_str(auth_cfg_text, &dir.path).map_err(|err| format!("auth cfg: {err}"))?;
    let auth_rt = DnsRuntime::start(auth_cfg)
        .await
        .map_err(|err| format!("start auth runtime: {err}"))?;
    let auth_udp = auth_rt
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing auth UDP address"))?;
    let auth_tcp = auth_rt
        .local_tcp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing auth TCP address"))?;
    let auth_qname =
        Name::from_presentation("h10.bench.local.").map_err(|err| format!("auth qname: {err}"))?;

    let authoritative_udp_loopback =
        bench_connected_udp_loopback(auth_udp, &auth_qname, warmup, iters, reps).await?;
    let authoritative_udp_ephemeral_client = bench_loopback_queries(
        auth_udp,
        QueryMode::UdpOnly,
        &auth_qname,
        warmup,
        iters,
        reps,
    )
    .await?;
    let authoritative_tcp_loopback = bench_loopback_queries(
        auth_tcp,
        QueryMode::TcpOnly,
        &auth_qname,
        warmup,
        iters,
        reps,
    )
    .await?;
    auth_rt.shutdown().await;

    let authoritative_udp_multicore =
        bench_authoritative_udp_multicore(&dir, &auth_qname, smoke, reps).await?;
    let multicore_scaling_diagnosis =
        bench_multicore_scaling_diagnosis(&dir, &auth_qname, smoke, reps).await?;

    let upstream_addr = spawn_mock_upstream().await?;
    let fwd_cfg_text = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         [forwarding]\n\
         upstreams = [\"{upstream_addr}\"]\n\
         timeout_ms = 500\n\
         [[profiles]]\n\
         name = \"bench\"\n\
         rpz_file = \"bench.rpz\"\n"
    );
    let fwd_cfg =
        parse_config_str(&fwd_cfg_text, &dir.path).map_err(|err| format!("fwd cfg: {err}"))?;
    let fwd_rt = DnsRuntime::start(fwd_cfg)
        .await
        .map_err(|err| format!("start fwd runtime: {err}"))?;
    let fwd_udp = fwd_rt
        .local_udp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("missing fwd UDP address"))?;
    let blk_qname =
        Name::from_presentation("blk-0.example.").map_err(|err| format!("blk qname: {err}"))?;
    let ext_qname = Name::from_presentation("warm.external.example.")
        .map_err(|err| format!("ext qname: {err}"))?;

    let blocked_rpz_hit =
        bench_loopback_queries(fwd_udp, QueryMode::UdpOnly, &blk_qname, warmup, iters, reps)
            .await?;
    let warm_cached_forward_hit =
        bench_loopback_queries(fwd_udp, QueryMode::UdpOnly, &ext_qname, warmup, iters, reps)
            .await?;
    fwd_rt.shutdown().await;

    let cache_multicore_scaling = bench_cache_multicore(smoke, reps)?;
    let zone_large_scale = if smoke {
        Vec::new()
    } else {
        vec![bench_zone_scale(100_000)?, bench_zone_scale(1_000_000)?]
    };
    let policy_large_scale = bench_policy_large_scale(policy_rules, smoke, reps)?;
    let policy_1m_scale = if smoke {
        None
    } else {
        Some(bench_policy_large_scale(1_000_000, false, reps)?)
    };
    let protected_forwarding_1m_rules_udp = if smoke {
        None
    } else {
        Some(bench_protected_forwarding_1m_udp(&dir, upstream_addr, reps).await?)
    };
    let dynamic_updates_under_live_traffic = if smoke {
        None
    } else {
        Some(bench_dynamic_updates_under_load(&dir).await?)
    };
    let multi_view_scale = if smoke {
        None
    } else {
        Some(bench_multi_view_scale(&dir).await?)
    };

    let commit = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("unknown"));

    Ok(ServerBenchReport {
        schema_version: 1,
        kind: "server_baseline_benchmark",
        commit,
        smoke,
        reps,
        reproduction_command: "cargo run --release -p dnsr-bench --bin server_bench",
        authoritative_udp_loopback,
        authoritative_udp_ephemeral_client,
        authoritative_tcp_loopback,
        authoritative_udp_multicore,
        multicore_scaling_diagnosis,
        protective_forwarding_loopback: ProtectiveForwardReport {
            rpz_rules,
            blocked_rpz_hit,
            warm_cached_forward_hit,
        },
        cache_multicore_scaling,
        zone_large_scale,
        policy_large_scale,
        policy_1m_scale,
        protected_forwarding_1m_rules_udp,
        dynamic_updates_under_live_traffic,
        multi_view_scale,
    })
}

enum CliMode {
    Run {
        smoke: bool,
        policy_rules: usize,
        reps: usize,
        multi_view_only: bool,
        out_path: Option<PathBuf>,
    },
    MeasureZoneMemory {
        mode: String,
        zones: usize,
        views: usize,
    },
}

fn parse_cli() -> Result<CliMode, String> {
    let mut smoke = false;
    let mut multi_view_only = false;
    let mut policy_rules: Option<usize> = None;
    let mut reps: usize = 3;
    let mut out_path: Option<PathBuf> = None;
    let mut mem_mode: Option<String> = None;
    let mut mem_zones: usize = 100;
    let mut mem_views: usize = 100;
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--smoke" => smoke = true,
            "--multi-view-only" => multi_view_only = true,
            "--out" | "--output" | "-o" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--out`"))?;
                out_path = Some(PathBuf::from(raw));
            }
            "--policy-rules" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--policy-rules`"))?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid `--policy-rules` value `{raw}`"))?;
                if parsed == 0 {
                    return Err(String::from("`--policy-rules` must be greater than zero"));
                }
                policy_rules = Some(parsed);
            }
            "--reps" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--reps`"))?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid `--reps` value `{raw}`"))?;
                if parsed == 0 {
                    return Err(String::from("`--reps` must be at least 1"));
                }
                reps = parsed;
            }
            "--measure-zone-memory" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--measure-zone-memory`"))?;
                if raw != "shared" && raw != "duplicated" {
                    return Err(format!(
                        "invalid `--measure-zone-memory` mode `{raw}` (expected `shared` or `duplicated`)"
                    ));
                }
                mem_mode = Some(raw);
            }
            "--zones" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--zones`"))?;
                mem_zones = raw
                    .parse()
                    .map_err(|_| format!("invalid `--zones` value `{raw}`"))?;
            }
            "--views" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--views`"))?;
                mem_views = raw
                    .parse()
                    .map_err(|_| format!("invalid `--views` value `{raw}`"))?;
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    if let Some(mode) = mem_mode {
        return Ok(CliMode::MeasureZoneMemory {
            mode,
            zones: mem_zones.max(1),
            views: mem_views.max(1),
        });
    }
    let default_rules = if smoke { 1_000 } else { 100_000 };
    Ok(CliMode::Run {
        smoke,
        policy_rules: policy_rules.unwrap_or(default_rules),
        reps,
        multi_view_only,
        out_path,
    })
}

fn emit_json(json: &str, out_path: Option<&PathBuf>) -> ExitCode {
    if let Some(path) = out_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            eprintln!("error: failed to create parent directory: {err}");
            return ExitCode::FAILURE;
        }
        if let Err(err) = std::fs::write(path, format!("{json}\n")) {
            eprintln!("error: failed to write `{}`: {err}", path.display());
            return ExitCode::FAILURE;
        }
    } else {
        println!("{json}");
    }
    ExitCode::SUCCESS
}

#[tokio::main]
async fn main() -> ExitCode {
    let mode = match parse_cli() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    match mode {
        CliMode::MeasureZoneMemory { mode, zones, views } => {
            match measure_zone_memory_in_process(&mode, zones, views) {
                Ok(sample) => match sonic_rs::to_string(&sample) {
                    Ok(json) => {
                        println!("{json}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: failed to serialize zone memory sample: {err}");
                        ExitCode::FAILURE
                    }
                },
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliMode::Run {
            multi_view_only: true,
            out_path,
            ..
        } => {
            let dir = match TempDirGuard::create() {
                Ok(d) => d,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            match bench_multi_view_scale(&dir).await {
                Ok(report) => match sonic_rs::to_string_pretty(&report) {
                    Ok(json) => emit_json(&json, out_path.as_ref()),
                    Err(err) => {
                        eprintln!("error: failed to serialize multi-view report: {err}");
                        ExitCode::FAILURE
                    }
                },
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliMode::Run {
            smoke,
            policy_rules,
            reps,
            multi_view_only: false,
            out_path,
        } => match run_bench(smoke, policy_rules, reps).await {
            Ok(report) => match sonic_rs::to_string_pretty(&report) {
                Ok(json) => emit_json(&json, out_path.as_ref()),
                Err(err) => {
                    eprintln!("error: failed to serialize report: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn smoke_bench_runs_cleanly() {
        let report = run_bench(true, 256, 2).await.unwrap();
        assert!(report.smoke);
        assert_eq!(report.reps, 2);
        assert!(report.authoritative_udp_loopback.queries > 0);
        assert!(
            report.authoritative_udp_loopback.max_qps >= report.authoritative_udp_loopback.min_qps
        );
        assert!(report.authoritative_udp_ephemeral_client.queries > 0);
        assert!(report.authoritative_tcp_loopback.queries > 0);
        assert_eq!(report.authoritative_udp_multicore.len(), 2);
        assert_eq!(
            report
                .authoritative_udp_multicore
                .first()
                .map(|r| r.loss_pct),
            Some(0.0)
        );
        assert!(
            report
                .protective_forwarding_loopback
                .blocked_rpz_hit
                .queries
                > 0
        );
        assert!(
            report
                .protective_forwarding_loopback
                .warm_cached_forward_hit
                .queries
                > 0
        );
        assert_eq!(report.cache_multicore_scaling.len(), 2);
        assert!(report.zone_large_scale.is_empty());
        assert_eq!(report.policy_large_scale.rule_count, 256);
        assert!(report.policy_1m_scale.is_none());
        assert!(report.protected_forwarding_1m_rules_udp.is_none());
        assert!(report.dynamic_updates_under_live_traffic.is_none());
        assert!(report.multi_view_scale.is_none());
    }
}
