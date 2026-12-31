//! Server-agnostic multi-client UDP and TCP DNS load generator.
//!
//! Works against `dnsrd`, BIND 9, Knot DNS, NSD, Unbound, PowerDNS, or any RFC 1035 DNS server
//! over real kernel UDP or RFC 7766 TCP sockets.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dnsr_proto::{
    HEADER_LEN, HeaderFlags, MessageBuilder, Name, Question, RecordClass, RecordType,
    ResourceLimits, WireWriter,
};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;

const USAGE_TEXT: &str = "\
Usage:
  dnsr_loadgen --target <IP:PORT> [OPTIONS]

Options:
  --target <IP:PORT>    Target DNS server address (required)
  --protocol udp|tcp    Transport protocol (default: udp)
  --clients <N>         Concurrent client tasks (default: 16)
  --queries <N>         Total measured queries across all clients (default: 20000)
  --warmup <N>          Total warmup queries before timing (default: 1000)
  --qname <NAME>        Query domain name when --query-file is omitted (default: www.corp.example.)
  --qtype <TYPE>        Query type mnemonic when --query-file is omitted (default: A)
  --query-file <PATH>   Optional file of `<qname> <qtype>` lines
  --timeout-ms <MS>     Per-query timeout in milliseconds (default: 2000)
  --json                Emit machine-readable JSON output
  -h, --help            Show this help text";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Udp,
    Tcp,
}

#[derive(Debug, Clone)]
struct LoadgenConfig {
    target: SocketAddr,
    protocol: Protocol,
    clients: usize,
    queries: usize,
    warmup: usize,
    qname: String,
    qtype: RecordType,
    query_file: Option<PathBuf>,
    timeout: Duration,
    json: bool,
}

#[derive(Debug, Serialize)]
struct LoadgenReport {
    target: String,
    protocol: Protocol,
    clients: usize,
    queries_sent: usize,
    responses_ok: usize,
    timeouts: usize,
    errors: usize,
    loss_pct: f64,
    elapsed_ms: f64,
    qps: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    p999_us: f64,
}

#[derive(Default)]
struct WorkerStats {
    ok: usize,
    timeouts: usize,
    errors: usize,
    latencies_us: Vec<f64>,
}

fn parse_qtype(raw: &str) -> Result<RecordType, String> {
    let upper = raw.to_ascii_uppercase();
    match upper.as_str() {
        "A" => Ok(RecordType::A),
        "AAAA" => Ok(RecordType::AAAA),
        "NS" => Ok(RecordType::NS),
        "CNAME" => Ok(RecordType::CNAME),
        "SOA" => Ok(RecordType::SOA),
        "PTR" => Ok(RecordType::PTR),
        "MX" => Ok(RecordType::MX),
        "TXT" => Ok(RecordType::TXT),
        "SRV" => Ok(RecordType::SRV),
        "CAA" => Ok(RecordType::CAA),
        "DS" => Ok(RecordType::DS),
        "DNSKEY" => Ok(RecordType::DNSKEY),
        "SVCB" => Ok(RecordType::SVCB),
        "HTTPS" => Ok(RecordType::HTTPS),
        "ANY" => Ok(RecordType::ANY),
        other => other
            .strip_prefix("TYPE")
            .and_then(|n| n.parse::<u16>().ok())
            .map(RecordType::from_u16)
            .ok_or_else(|| format!("unsupported query type `{raw}`")),
    }
}

fn build_query_wire(qname_str: &str, qtype: RecordType) -> Result<Vec<u8>, String> {
    let qname = Name::from_presentation(qname_str)
        .map_err(|err| format!("invalid qname `{qname_str}`: {err}"))?;
    let mut buf = vec![0u8; 512];
    let mut builder = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0,
        HeaderFlags::query(true),
        false,
    )
    .map_err(|err| format!("build query header: {err}"))?;
    builder
        .push_question(&Question::new(qname, qtype, RecordClass::IN))
        .map_err(|err| format!("push question: {err}"))?;
    let len = builder
        .finish()
        .map_err(|err| format!("finish query: {err}"))?;
    buf.truncate(len);
    Ok(buf)
}

fn load_query_templates(cfg: &LoadgenConfig) -> Result<Vec<Vec<u8>>, String> {
    let Some(ref path) = cfg.query_file else {
        return Ok(vec![build_query_wire(&cfg.qname, cfg.qtype)?]);
    };
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("read query file `{}`: {err}", path.display()))?;
    let mut templates = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let rtype = match parts.next() {
            Some(tok) => {
                parse_qtype(tok).map_err(|err| format!("line {}: {err}", idx.saturating_add(1)))?
            }
            None => RecordType::A,
        };
        templates.push(build_query_wire(name, rtype)?);
    }
    if templates.is_empty() {
        return Err(format!(
            "query file `{}` contained no queries",
            path.display()
        ));
    }
    Ok(templates)
}

fn stamp_txid(buf: &mut [u8], id: u16) {
    let [hi, lo] = id.to_be_bytes();
    if let Some(slot) = buf.get_mut(0) {
        *slot = hi;
    }
    if let Some(slot) = buf.get_mut(1) {
        *slot = lo;
    }
}

fn is_valid_reply(packet: &[u8], expected_id: u16) -> bool {
    if packet.len() < HEADER_LEN {
        return false;
    }
    let (Some(&id_hi), Some(&id_lo), Some(&flags_hi)) =
        (packet.first(), packet.get(1), packet.get(2))
    else {
        return false;
    };
    let id = u16::from_be_bytes([id_hi, id_lo]);
    let is_response = (flags_hi & 0x80) != 0;
    id == expected_id && is_response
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

async fn run_udp_worker(
    target: SocketAddr,
    templates: Arc<[Vec<u8>]>,
    counter: Arc<AtomicUsize>,
    total: usize,
    timeout: Duration,
    record_latencies: bool,
    worker_id: usize,
) -> WorkerStats {
    let mut stats = WorkerStats::default();
    let bind_addr = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        stats.errors = stats.errors.saturating_add(1);
        return stats;
    };
    if sock.connect(target).await.is_err() {
        stats.errors = stats.errors.saturating_add(1);
        return stats;
    }
    let mut query_buf = Vec::with_capacity(512);
    let mut recv_buf = [0u8; 4096];
    let mut seq = (worker_id as u16).wrapping_mul(257);

    loop {
        let idx = counter.fetch_add(1, Ordering::Relaxed);
        if idx >= total {
            break;
        }
        let Some(template) = templates.get(idx % templates.len()) else {
            stats.errors = stats.errors.saturating_add(1);
            continue;
        };
        query_buf.clear();
        query_buf.extend_from_slice(template);
        seq = seq.wrapping_add(1);
        stamp_txid(&mut query_buf, seq);

        let start = Instant::now();
        let exchanged = tokio::time::timeout(timeout, async {
            let _ = sock.send(&query_buf).await?;
            sock.recv(&mut recv_buf).await
        })
        .await;
        match exchanged {
            Ok(Ok(n)) => {
                if recv_buf
                    .get(..n)
                    .is_some_and(|pkt| is_valid_reply(pkt, seq))
                {
                    stats.ok = stats.ok.saturating_add(1);
                    if record_latencies {
                        stats
                            .latencies_us
                            .push(start.elapsed().as_nanos() as f64 / 1_000.0);
                    }
                } else {
                    stats.errors = stats.errors.saturating_add(1);
                }
            }
            Ok(Err(_)) => {
                stats.errors = stats.errors.saturating_add(1);
            }
            Err(_) => {
                stats.timeouts = stats.timeouts.saturating_add(1);
            }
        }
    }
    stats
}

async fn run_tcp_worker(
    target: SocketAddr,
    templates: Arc<[Vec<u8>]>,
    counter: Arc<AtomicUsize>,
    total: usize,
    timeout: Duration,
    record_latencies: bool,
    worker_id: usize,
) -> WorkerStats {
    let mut stats = WorkerStats::default();
    let mut stream: Option<TcpStream> = None;
    let mut query_buf = Vec::with_capacity(514);
    let mut len_buf = [0u8; 2];
    let mut recv_buf = vec![0u8; 65_535];
    let mut seq = (worker_id as u16).wrapping_mul(257);

    loop {
        let idx = counter.fetch_add(1, Ordering::Relaxed);
        if idx >= total {
            break;
        }
        let Some(template) = templates.get(idx % templates.len()) else {
            stats.errors = stats.errors.saturating_add(1);
            continue;
        };
        let Ok(qlen_u16) = u16::try_from(template.len()) else {
            stats.errors = stats.errors.saturating_add(1);
            continue;
        };
        query_buf.clear();
        query_buf.extend_from_slice(&qlen_u16.to_be_bytes());
        query_buf.extend_from_slice(template);
        seq = seq.wrapping_add(1);
        if let Some(body) = query_buf.get_mut(2..) {
            stamp_txid(body, seq);
        }

        if stream.is_none() {
            match tokio::time::timeout(timeout, TcpStream::connect(target)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    stream = Some(s);
                }
                Ok(Err(_)) => {
                    stats.errors = stats.errors.saturating_add(1);
                    continue;
                }
                Err(_) => {
                    stats.timeouts = stats.timeouts.saturating_add(1);
                    continue;
                }
            }
        }
        let Some(conn) = stream.as_mut() else {
            stats.errors = stats.errors.saturating_add(1);
            continue;
        };

        let start = Instant::now();
        let exchanged = tokio::time::timeout(timeout, async {
            conn.write_all(&query_buf).await?;
            let _ = conn.read_exact(&mut len_buf).await?;
            let rlen = usize::from(u16::from_be_bytes(len_buf));
            let Some(dst) = recv_buf.get_mut(..rlen) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "response frame too large",
                ));
            };
            let _ = conn.read_exact(dst).await?;
            Ok::<usize, std::io::Error>(rlen)
        })
        .await;
        match exchanged {
            Ok(Ok(rlen)) => {
                if recv_buf
                    .get(..rlen)
                    .is_some_and(|pkt| is_valid_reply(pkt, seq))
                {
                    stats.ok = stats.ok.saturating_add(1);
                    if record_latencies {
                        stats
                            .latencies_us
                            .push(start.elapsed().as_nanos() as f64 / 1_000.0);
                    }
                } else {
                    stats.errors = stats.errors.saturating_add(1);
                    stream = None;
                }
            }
            Ok(Err(_)) => {
                stats.errors = stats.errors.saturating_add(1);
                stream = None;
            }
            Err(_) => {
                stats.timeouts = stats.timeouts.saturating_add(1);
                stream = None;
            }
        }
    }
    stats
}

async fn run_phase(
    cfg: &LoadgenConfig,
    templates: &Arc<[Vec<u8>]>,
    total: usize,
    record_latencies: bool,
) -> (Vec<WorkerStats>, Duration) {
    let counter = Arc::new(AtomicUsize::new(0));
    let mut set = JoinSet::new();
    let started = Instant::now();
    for wid in 0..cfg.clients.max(1) {
        let t = Arc::clone(templates);
        let c = Arc::clone(&counter);
        let target = cfg.target;
        let timeout = cfg.timeout;
        match cfg.protocol {
            Protocol::Udp => {
                set.spawn(run_udp_worker(
                    target,
                    t,
                    c,
                    total,
                    timeout,
                    record_latencies,
                    wid,
                ));
            }
            Protocol::Tcp => {
                set.spawn(run_tcp_worker(
                    target,
                    t,
                    c,
                    total,
                    timeout,
                    record_latencies,
                    wid,
                ));
            }
        }
    }
    let mut out = Vec::with_capacity(cfg.clients.max(1));
    while let Some(res) = set.join_next().await {
        if let Ok(stats) = res {
            out.push(stats);
        }
    }
    (out, started.elapsed())
}

async fn run_loadgen(cfg: &LoadgenConfig) -> Result<LoadgenReport, String> {
    let templates: Arc<[Vec<u8>]> = Arc::from(load_query_templates(cfg)?);
    if cfg.warmup > 0 {
        let _ = run_phase(cfg, &templates, cfg.warmup, false).await;
    }
    let (workers, elapsed) = run_phase(cfg, &templates, cfg.queries, true).await;

    let mut ok = 0usize;
    let mut timeouts = 0usize;
    let mut errors = 0usize;
    let mut latencies = Vec::with_capacity(cfg.queries);
    for w in workers {
        ok = ok.saturating_add(w.ok);
        timeouts = timeouts.saturating_add(w.timeouts);
        errors = errors.saturating_add(w.errors);
        latencies.extend(w.latencies_us);
    }
    latencies.sort_by(f64::total_cmp);

    let elapsed_secs = elapsed.as_secs_f64();
    let qps = if elapsed_secs > 0.0 {
        (ok as f64) / elapsed_secs
    } else {
        0.0
    };
    let loss_pct = if cfg.queries > 0 {
        (cfg.queries.saturating_sub(ok) as f64) * 100.0 / (cfg.queries as f64)
    } else {
        0.0
    };

    Ok(LoadgenReport {
        target: cfg.target.to_string(),
        protocol: cfg.protocol,
        clients: cfg.clients.max(1),
        queries_sent: cfg.queries,
        responses_ok: ok,
        timeouts,
        errors,
        loss_pct,
        elapsed_ms: elapsed_secs * 1_000.0,
        qps,
        p50_us: percentile(&latencies, 50, 100),
        p95_us: percentile(&latencies, 95, 100),
        p99_us: percentile(&latencies, 99, 100),
        p999_us: percentile(&latencies, 999, 1000),
    })
}

fn parse_args<I>(args: I) -> Result<Option<LoadgenConfig>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut target: Option<SocketAddr> = None;
    let mut protocol = Protocol::Udp;
    let mut clients = 16usize;
    let mut queries = 20_000usize;
    let mut warmup = 1_000usize;
    let mut qname = String::from("www.corp.example.");
    let mut qtype = RecordType::A;
    let mut query_file: Option<PathBuf> = None;
    let mut timeout_ms = 2_000u64;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--json" => json = true,
            "--target" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--target`"))?;
                target = Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|err| format!("invalid `--target` `{raw}`: {err}"))?,
                );
            }
            "--protocol" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--protocol`"))?;
                protocol = match raw.to_ascii_lowercase().as_str() {
                    "udp" => Protocol::Udp,
                    "tcp" => Protocol::Tcp,
                    _ => {
                        return Err(format!(
                            "invalid `--protocol` `{raw}` (expected udp or tcp)"
                        ));
                    }
                };
            }
            "--clients" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--clients`"))?;
                clients = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("invalid `--clients` `{raw}`"))?;
            }
            "--queries" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--queries`"))?;
                queries = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("invalid `--queries` `{raw}`"))?;
            }
            "--warmup" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--warmup`"))?;
                warmup = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid `--warmup` `{raw}`"))?;
            }
            "--qname" => {
                qname = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--qname`"))?;
            }
            "--qtype" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--qtype`"))?;
                qtype = parse_qtype(&raw)?;
            }
            "--query-file" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--query-file`"))?;
                query_file = Some(PathBuf::from(raw));
            }
            "--timeout-ms" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("missing value for `--timeout-ms`"))?;
                timeout_ms = raw
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("invalid `--timeout-ms` `{raw}`"))?;
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }

    let target = target.ok_or_else(|| String::from("missing required `--target <IP:PORT>`"))?;
    Ok(Some(LoadgenConfig {
        target,
        protocol,
        clients,
        queries,
        warmup,
        qname,
        qtype,
        query_file,
        timeout: Duration::from_millis(timeout_ms),
        json,
    }))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cfg = match parse_args(std::env::args().skip(1)) {
        Ok(Some(c)) => c,
        Ok(None) => {
            println!("{USAGE_TEXT}");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("error: {err}\n\n{USAGE_TEXT}");
            return ExitCode::FAILURE;
        }
    };

    match run_loadgen(&cfg).await {
        Ok(report) => {
            if cfg.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => println!("{text}"),
                    Err(err) => {
                        eprintln!("error: serialize report: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "target={} proto={:?} clients={} queries={} ok={} loss={:.2}% qps={:.0} p50={:.1}us p95={:.1}us p99={:.1}us p999={:.1}us",
                    report.target,
                    report.protocol,
                    report.clients,
                    report.queries_sent,
                    report.responses_ok,
                    report.loss_pct,
                    report.qps,
                    report.p50_us,
                    report.p95_us,
                    report.p99_us,
                    report.p999_us
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use dnsr_server::{DnsRuntime, parse_config_str};

    use super::*;

    #[tokio::test]
    async fn loadgen_runs_cleanly_over_udp_and_tcp_against_dns_runtime() {
        let dir = std::env::temp_dir().join(format!("dnsr-loadgen-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let zone_path = dir.join("corp.example.zone");
        std::fs::write(
            &zone_path,
            "$ORIGIN corp.example.\n\
             $TTL 300\n\
             @ IN SOA ns1.corp.example. hm.corp.example. 1 3600 900 1209600 300\n\
             @ IN NS ns1.corp.example.\n\
             www IN A 10.1.0.80\n",
        )
        .unwrap();
        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"corp.example.\"
file = \"corp.example.zone\"
";
        let resolved = parse_config_str(cfg_text, &dir).unwrap();
        let rt = DnsRuntime::start(resolved).await.unwrap();
        let udp_addr = rt.local_udp_addrs()[0];
        let tcp_addr = rt.local_tcp_addrs()[0];

        let udp_report = run_loadgen(&LoadgenConfig {
            target: udp_addr,
            protocol: Protocol::Udp,
            clients: 4,
            queries: 100,
            warmup: 10,
            qname: String::from("www.corp.example."),
            qtype: RecordType::A,
            query_file: None,
            timeout: Duration::from_secs(2),
            json: false,
        })
        .await
        .unwrap();
        assert_eq!(udp_report.responses_ok, 100);
        assert_eq!(udp_report.errors, 0);
        assert_eq!(udp_report.timeouts, 0);
        assert_eq!(udp_report.loss_pct, 0.0);

        let tcp_report = run_loadgen(&LoadgenConfig {
            target: tcp_addr,
            protocol: Protocol::Tcp,
            clients: 4,
            queries: 100,
            warmup: 10,
            qname: String::from("www.corp.example."),
            qtype: RecordType::A,
            query_file: None,
            timeout: Duration::from_secs(2),
            json: false,
        })
        .await
        .unwrap();
        assert_eq!(tcp_report.responses_ok, 100);
        assert_eq!(tcp_report.errors, 0);
        assert_eq!(tcp_report.timeouts, 0);
        assert_eq!(tcp_report.loss_pct, 0.0);

        rt.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
