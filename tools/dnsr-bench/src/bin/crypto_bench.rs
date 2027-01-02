//! Dedicated pure-Rust `cyphr` cryptography benchmark runner for `dnsr`.
//!
//! Measures all 7 cryptographic workloads end-to-end:
//! 1. `dot_handshakes` — TLS 1.3 (`cyphr-tls` hybrid `X25519MLKEM768`) DoT handshakes
//! 2. `dot_persistent` — persistent DoT query throughput
//! 3. `doh_persistent` — persistent DoH HTTPS POST query throughput
//! 4. `dnssec_verify` — Ed25519, ECDSA P-256, ECDSA P-384, and RSA-2048 SHA-256 verification
//! 5. `dnssec_sign` — Ed25519 and ECDSA P-256 signing
//! 6. `signed_axfr` — TSIG-signed streaming AXFR of 10,000 records
//! 7. `cert_reload` — live atomic TLS certificate reload under active DoT traffic

use std::env;
use std::fs;
use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cyphr_core::OsCsprng;
use cyphr_dnssec::algorithms::dnskey_public_key_bytes;
use cyphr_keys::{KeyAlgorithm, PrivateKeyMaterial, encode_pem};
use cyphr_pki::{ClusterCa, LeafCertRequest};
use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AuthoritativeServer, AxfrLimits, AxfrServePolicy,
    DnsView, ServerConfig, ViewRouter, axfr_fetch,
};
use dnsr_dnssec::{
    DnssecAlgorithm, DnssecCryptoProvider, RingCryptoProvider, SigningKeyPair, TsigAlgorithm,
    TsigKey, ValidationStatus,
};
use dnsr_net::{
    BoundDotServer, DnsTransport, DotListenerConfig, EncryptedProtocol, EncryptedUpstream,
    EncryptedUpstreamConfig, ExchangeRequest, TlsClientConfig, TlsServerCertConfig,
    TransportProtocol,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, ResponseCode, Serial, Soa, Ttl, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use dnsr_zone::{ZoneCatalog, ZoneDocument, ZoneGeneration, ZoneLimits, compile_snapshot};
use serde::Serialize;

const CERT_NOT_BEFORE: i64 = 1_700_000_000;
const CERT_NOT_AFTER: i64 = 2_524_521_600;
const SAN_ONE: &str = "dot1.crypto.example";
const SAN_TWO: &str = "dot2.crypto.example";
const DOH_SAN: &str = "doh.crypto.example";
const AXFR_RECORDS: usize = 10_000;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, String> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(env::temp_dir);
        let path = base.join(format!(
            "dnsr-crypto-bench-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).map_err(|e| format!("create temp dir: {e}"))?;
        Ok(Self { path })
    }

    fn write(&self, name: &str, body: &str) -> Result<PathBuf, String> {
        let full = self.path.join(name);
        fs::write(&full, body).map_err(|e| format!("write `{name}`: {e}"))?;
        Ok(full)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Serialize)]
struct CryptoBenchReport {
    schema_version: u32,
    kind: &'static str,
    cyphr_version: &'static str,
    commit: String,
    timestamp_utc: String,
    host: HostInfo,
    dot_fresh: HandshakeReport,
    dot_persistent: ThroughputReport,
    doh_fresh: HandshakeReport,
    doh_keepalive: DohThroughputReport,
    dnssec_verify: DnssecVerifyReport,
    dnssec_sign: DnssecSignReport,
    signed_axfr: SignedAxfrReport,
    cert_reload: CertReloadReport,
}

#[derive(Debug, Serialize)]
struct HostInfo {
    cpu_model: String,
    vcpus: usize,
    os: &'static str,
    arch: &'static str,
}

#[derive(Debug, Serialize)]
struct HandshakeReport {
    accepted_connections: u64,
    completed: usize,
    errors: usize,
    handshakes_per_sec: f64,
    p50_us: f64,
    p99_us: f64,
}

#[derive(Debug, Serialize)]
struct ThroughputReport {
    accepted_connections: u64,
    completed: usize,
    errors: usize,
    qps: f64,
    qps_per_cpu_core: Option<f64>,
    p50_us: f64,
    p99_us: f64,
}

#[derive(Debug, Serialize)]
struct DohThroughputReport {
    accepted_connections: u64,
    completed: usize,
    errors: usize,
    qps: f64,
    qps_per_cpu_core: Option<f64>,
    p50_us: f64,
    p99_us: f64,
    loaded_pss_kib: Option<u64>,
}

#[derive(Debug, Serialize)]
struct DnssecVerifyReport {
    ed25519_ops_per_sec: f64,
    ed25519_avg_us: f64,
    ecdsa_p256_ops_per_sec: f64,
    ecdsa_p256_avg_us: f64,
    ecdsa_p384_ops_per_sec: f64,
    ecdsa_p384_avg_us: f64,
    rsa2048_sha256_ops_per_sec: f64,
    rsa2048_sha256_avg_us: f64,
}

#[derive(Debug, Serialize)]
struct DnssecSignReport {
    ed25519_rrsets_per_sec: f64,
    ed25519_avg_us: f64,
    ecdsa_p256_rrsets_per_sec: f64,
    ecdsa_p256_avg_us: f64,
}

#[derive(Debug, Serialize)]
struct SignedAxfrReport {
    records: usize,
    records_per_sec: f64,
    elapsed_ms: f64,
    loaded_pss_kib: Option<u64>,
    peak_rss_kib: Option<u64>,
    errors: usize,
}

#[derive(Debug, Serialize)]
struct CertReloadReport {
    reload_latency_us: f64,
    in_flight_queries_ok: usize,
    in_flight_queries_failed: usize,
    new_cert_served: bool,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn percentile_us(samples: &mut [f64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(f64::total_cmp);
    let max_idx = samples.len().saturating_sub(1);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let idx = ((max_idx as f64) * pct).round() as usize;
    samples.get(idx.min(max_idx)).copied().unwrap_or(0.0)
}

fn git_head_short() -> String {
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("unknown"))
}

fn timestamp_utc() -> String {
    Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("unknown"))
}

fn read_cpu_model() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read_to_string("/proc/cpuinfo") {
            for line in raw.lines() {
                if let Some((_, rhs)) = line.split_once(':')
                    && line.starts_with("model name")
                {
                    return rhs.trim().to_owned();
                }
            }
        }
    }
    String::from("unknown")
}

fn read_host_info() -> HostInfo {
    let vcpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    HostInfo {
        cpu_model: read_cpu_model(),
        vcpus,
        os: env::consts::OS,
        arch: env::consts::ARCH,
    }
}

fn read_self_pss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/proc/self/smaps_rollup").ok()?;
        for line in raw.lines() {
            if line.starts_with("Pss:") {
                return line.split_whitespace().nth(1)?.parse().ok();
            }
        }
    }
    None
}

fn read_self_peak_rss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/proc/self/status").ok()?;
        for line in raw.lines() {
            if line.starts_with("VmHWM:") {
                return line.split_whitespace().nth(1)?.parse().ok();
            }
        }
    }
    None
}

fn read_self_cpu_secs() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/proc/self/stat").ok()?;
        let rp = raw.rfind(')')?;
        let rest = raw.get(rp.saturating_add(2)..)?.split_whitespace();
        let fields: Vec<&str> = rest.collect();
        let utime: u64 = fields.get(11)?.parse().ok()?;
        let stime: u64 = fields.get(12)?.parse().ok()?;
        Some((utime.saturating_add(stime) as f64) / 100.0)
    }
    #[cfg(not(target_os = "linux"))]
    None
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn gen_test_cert(san: &str) -> Result<(TlsServerCertConfig, Vec<u8>), String> {
    let rng = OsCsprng;
    let ca = ClusterCa::generate(
        "dnsr crypto bench CA",
        KeyAlgorithm::EcdsaP256,
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
        &rng,
    )
    .map_err(|e| format!("generate CA: {e}"))?;
    let req = LeafCertRequest::new(san, CERT_NOT_BEFORE, CERT_NOT_AFTER)
        .with_dns_san(san)
        .with_server_auth(true);
    let issued = ca
        .issue_leaf(&req, KeyAlgorithm::EcdsaP256, &rng)
        .map_err(|e| format!("issue leaf: {e}"))?;
    let ca_pem = ca
        .ca_cert()
        .pem()
        .map_err(|e| format!("encode CA PEM: {e}"))?;
    let leaf_pem = issued
        .cert
        .pem()
        .map_err(|e| format!("encode leaf PEM: {e}"))?;
    let key_der = issued
        .key_pkcs8_der
        .ok_or_else(|| String::from("missing issued private key"))?;
    let key_pem = key_der
        .expose(|der| encode_pem("PRIVATE KEY", der))
        .map_err(|e| format!("encode key PEM: {e}"))?;
    Ok((
        TlsServerCertConfig {
            cert_chain_pem: format!("{leaf_pem}{ca_pem}").into_bytes(),
            private_key_pem: key_pem.into_bytes(),
        },
        ca_pem.into_bytes(),
    ))
}

struct EchoHandler;

impl dnsr_net::DnsServerHandler for EchoHandler {
    fn handle_udp(&self, _peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> Option<usize> {
        let view = MessageView::parse(query, ResourceLimits::DEFAULT).ok()?;
        let q = view.questions().next()?;
        let mut b = MessageBuilder::new(
            WireWriter::new(resp_buf, ResourceLimits::DEFAULT),
            view.header().id,
            HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
            false,
        )
        .ok()?;
        let owned_q = q.to_owned_question();
        b.push_question(&owned_q).ok()?;
        b.push_answer_ref(
            owned_q.qname.as_name_ref(),
            RecordClass::IN,
            Ttl::from_wire(60),
            &RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        )
        .ok()?;
        b.finish().ok()
    }

    fn handle_tcp(
        &self,
        peer: SocketAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> dnsr_net::TcpQueryOutcome {
        match self.handle_udp(peer, query, resp_buf) {
            Some(n) => dnsr_net::TcpQueryOutcome::Single(n),
            None => dnsr_net::TcpQueryOutcome::Close,
        }
    }
}

fn build_query_wire(id: u16, qname: &str) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 256];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(false),
        false,
    )
    .map_err(|e| format!("message builder: {e}"))?;
    let name = Name::from_presentation(qname).map_err(|e| format!("name `{qname}`: {e}"))?;
    b.push_question(&Question::new(name, RecordType::A, RecordClass::IN))
        .map_err(|e| format!("push question: {e}"))?;
    let len = b.finish().map_err(|e| format!("finish query: {e}"))?;
    buf.get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| String::from("truncated query slice"))
}

fn build_dot_upstream(
    san: &str,
    ca_pem: &[u8],
    idle_timeout: Duration,
) -> Result<EncryptedUpstream, String> {
    let mut tls = TlsClientConfig::new(san);
    tls.custom_ca_pem = Some(ca_pem.to_vec());
    let mut cfg = EncryptedUpstreamConfig::new(EncryptedProtocol::Dot, tls);
    cfg.idle_timeout = idle_timeout;
    EncryptedUpstream::new(&cfg).map_err(|e| format!("build DoT client: {e}"))
}

async fn bench_dot_and_reload(
    dot_handshakes_n: usize,
    dot_queries_n: usize,
) -> Result<(HandshakeReport, ThroughputReport, CertReloadReport), String> {
    let (cert1, ca1_pem) = gen_test_cert(SAN_ONE)?;
    let (cert2, ca2_pem) = gen_test_cert(SAN_TWO)?;
    let server = BoundDotServer::bind(
        DotListenerConfig::new(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))], cert1),
        Arc::new(EchoHandler),
    )
    .await
    .map_err(|e| format!("bind DoT server: {e}"))?
    .spawn();
    let addr = server
        .local_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("DoT listener bound zero addresses"))?;
    let query_wire = build_query_wire(0x1001, "bench.crypto.example.")?;

    // 1. Fresh DoT TLS 1.3 handshakes (strictly verify accepted_connections == completed).
    let hs_client = build_dot_upstream(SAN_ONE, &ca1_pem, Duration::ZERO)?;
    for i in 0..5usize {
        let req = ExchangeRequest::new(
            build_query_wire(u16::try_from(i).unwrap_or(1), "warmup.crypto.example.")?,
            addr,
            Duration::from_secs(5),
            TransportProtocol::Tcp,
        );
        let _ = hs_client
            .exchange(&req)
            .await
            .map_err(|e| format!("DoT handshake warmup: {e}"))?;
    }
    let dot_fresh_before = server.accepted_connections();
    let mut hs_samples = Vec::with_capacity(dot_handshakes_n);
    let mut hs_ok = 0usize;
    let mut hs_err = 0usize;
    let hs_start = Instant::now();
    for i in 0..dot_handshakes_n {
        let id = u16::try_from(i & 0xFFFF).unwrap_or(0);
        let q = build_query_wire(id, "hs.crypto.example.")?;
        let req = ExchangeRequest::new(q, addr, Duration::from_secs(5), TransportProtocol::Tcp);
        let t0 = Instant::now();
        match hs_client.exchange(&req).await {
            Ok(_) => {
                hs_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                hs_ok = hs_ok.saturating_add(1);
            }
            Err(_) => hs_err = hs_err.saturating_add(1),
        }
    }
    let hs_elapsed = hs_start.elapsed().as_secs_f64().max(1e-9);
    let dot_fresh_accepted = server
        .accepted_connections()
        .saturating_sub(dot_fresh_before);
    if dot_fresh_accepted != u64::try_from(hs_ok).unwrap_or(u64::MAX) {
        return Err(format!(
            "dot_fresh lifecycle violation: accepted_connections={dot_fresh_accepted} != completed={hs_ok}"
        ));
    }
    let handshake_report = HandshakeReport {
        accepted_connections: dot_fresh_accepted,
        completed: hs_ok,
        errors: hs_err,
        handshakes_per_sec: round2((hs_ok as f64) / hs_elapsed),
        p50_us: round2(percentile_us(&mut hs_samples, 0.50)),
        p99_us: round2(percentile_us(&mut hs_samples, 0.99)),
    };

    // 2. Persistent DoT query throughput (strictly verify accepted_connections == 1).
    let dot_persist_before = server.accepted_connections();
    let persist_client = build_dot_upstream(SAN_ONE, &ca1_pem, Duration::from_secs(60))?;
    let warm_req = ExchangeRequest::new(
        query_wire.clone(),
        addr,
        Duration::from_secs(5),
        TransportProtocol::Tcp,
    );
    let _ = persist_client
        .exchange(&warm_req)
        .await
        .map_err(|e| format!("DoT persistent warmup: {e}"))?;

    let mut q_samples = Vec::with_capacity(dot_queries_n);
    let mut q_ok = 0usize;
    let mut q_err = 0usize;
    let cpu_before = read_self_cpu_secs();
    let q_start = Instant::now();
    for i in 0..dot_queries_n {
        let id = u16::try_from((i.saturating_add(1)) & 0xFFFF).unwrap_or(1);
        let mut q = query_wire.clone();
        let bytes = id.to_be_bytes();
        if let Some(hdr) = q.get_mut(..2) {
            hdr.copy_from_slice(&bytes);
        }
        let req = ExchangeRequest::new(q, addr, Duration::from_secs(5), TransportProtocol::Tcp);
        let t0 = Instant::now();
        match persist_client.exchange(&req).await {
            Ok(_) => {
                q_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                q_ok = q_ok.saturating_add(1);
            }
            Err(_) => q_err = q_err.saturating_add(1),
        }
    }
    let q_elapsed = q_start.elapsed().as_secs_f64().max(1e-9);
    let cpu_after = read_self_cpu_secs();
    let dot_persist_accepted = server
        .accepted_connections()
        .saturating_sub(dot_persist_before);
    if dot_persist_accepted != 1 {
        return Err(format!(
            "dot_persistent lifecycle violation: accepted_connections={dot_persist_accepted} != 1"
        ));
    }
    let qps_per_core = match (cpu_before, cpu_after) {
        (Some(b), Some(a)) if a > b => Some(round2((q_ok as f64) / (a - b))),
        _ => None,
    };
    let dot_persistent_report = ThroughputReport {
        accepted_connections: dot_persist_accepted,
        completed: q_ok,
        errors: q_err,
        qps: round2((q_ok as f64) / q_elapsed),
        qps_per_cpu_core: qps_per_core,
        p50_us: round2(percentile_us(&mut q_samples, 0.50)),
        p99_us: round2(percentile_us(&mut q_samples, 0.99)),
    };

    // 7. Atomic TLS certificate reload under active DoT traffic.
    let stop = Arc::new(AtomicBool::new(false));
    let ok_counter = Arc::new(AtomicU64::new(0));
    let err_counter = Arc::new(AtomicU64::new(0));
    let stop_bg = Arc::clone(&stop);
    let ok_bg = Arc::clone(&ok_counter);
    let err_bg = Arc::clone(&err_counter);
    let client_bg = build_dot_upstream(SAN_ONE, &ca1_pem, Duration::from_secs(30))?;
    let wire_bg = query_wire.clone();
    let worker = tokio::spawn(async move {
        let mut seq = 1u16;
        while !stop_bg.load(Ordering::Relaxed) {
            let mut q = wire_bg.clone();
            let id_b = seq.to_be_bytes();
            if let Some(hdr) = q.get_mut(..2) {
                hdr.copy_from_slice(&id_b);
            }
            seq = seq.wrapping_add(1);
            let req = ExchangeRequest::new(q, addr, Duration::from_secs(2), TransportProtocol::Tcp);
            match client_bg.exchange(&req).await {
                Ok(_) => {
                    ok_bg.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    err_bg.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let reload_t0 = Instant::now();
    server
        .reload_cert(&cert2)
        .map_err(|e| format!("DoT cert reload: {e}"))?;
    let reload_latency_us = reload_t0.elapsed().as_secs_f64() * 1_000_000.0;
    tokio::time::sleep(Duration::from_millis(20)).await;
    stop.store(true, Ordering::Relaxed);
    let _ = worker.await;

    let new_client = build_dot_upstream(SAN_TWO, &ca2_pem, Duration::ZERO)?;
    let check_req = ExchangeRequest::new(
        query_wire,
        addr,
        Duration::from_secs(5),
        TransportProtocol::Tcp,
    );
    let new_cert_served = new_client.exchange(&check_req).await.is_ok();

    server.shutdown().await;

    let reload_report = CertReloadReport {
        reload_latency_us: round2(reload_latency_us),
        in_flight_queries_ok: usize::try_from(ok_counter.load(Ordering::Relaxed)).unwrap_or(0),
        in_flight_queries_failed: usize::try_from(err_counter.load(Ordering::Relaxed)).unwrap_or(0),
        new_cert_served,
    };

    Ok((handshake_report, dot_persistent_report, reload_report))
}

async fn bench_doh_fresh_and_keepalive(
    doh_fresh_n: usize,
    doh_queries_n: usize,
) -> Result<(HandshakeReport, DohThroughputReport), String> {
    let dir = TempDirGuard::new("doh")?;
    dir.write(
        "doh.example.zone",
        "$TTL 300\n\
         @ IN SOA ns1.doh.example. hm.doh.example. 1 60 15 3600 60\n\
         @ IN NS ns1.doh.example.\n\
         ns1 IN A 127.0.0.1\n\
         www IN A 192.0.2.77\n",
    )?;
    let (cert, ca_pem) = gen_test_cert(DOH_SAN)?;
    fs::write(dir.path.join("doh.crt"), &cert.cert_chain_pem)
        .map_err(|e| format!("write doh.crt: {e}"))?;
    fs::write(dir.path.join("doh.key"), &cert.private_key_pem)
        .map_err(|e| format!("write doh.key: {e}"))?;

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
    let cfg = parse_config_str(toml, &dir.path).map_err(|e| format!("parse DoH config: {e}"))?;
    let runtime = DnsRuntime::start(cfg)
        .await
        .map_err(|e| format!("start DoH runtime: {e}"))?;
    let doh_addr = runtime
        .local_doh_addr()
        .ok_or_else(|| String::from("DoH listener missing local address"))?;
    let query_wire = build_query_wire(0x2001, "www.doh.example.")?;

    // 3. Fresh DoH TLS 1.3 handshakes (strictly verify accepted_connections == completed).
    let mut fresh_tls = TlsClientConfig::new(DOH_SAN);
    fresh_tls.custom_ca_pem = Some(ca_pem.clone());
    let mut fresh_ucfg = EncryptedUpstreamConfig::new(
        EncryptedProtocol::Doh {
            host: DOH_SAN.to_owned(),
            path: String::from("/dns-query"),
        },
        fresh_tls,
    );
    fresh_ucfg.idle_timeout = Duration::ZERO;
    let fresh_client =
        EncryptedUpstream::new(&fresh_ucfg).map_err(|e| format!("build fresh DoH client: {e}"))?;
    let fresh_before = runtime.doh_accepted_connections().unwrap_or(0);
    let mut fresh_samples = Vec::with_capacity(doh_fresh_n);
    let mut fresh_ok = 0usize;
    let mut fresh_err = 0usize;
    let fresh_start = Instant::now();
    for i in 0..doh_fresh_n {
        let id = u16::try_from((i.saturating_add(1)) & 0xFFFF).unwrap_or(1);
        let mut q = query_wire.clone();
        let bytes = id.to_be_bytes();
        if let Some(hdr) = q.get_mut(..2) {
            hdr.copy_from_slice(&bytes);
        }
        let req = ExchangeRequest::new(q, doh_addr, Duration::from_secs(5), TransportProtocol::Tcp);
        let t0 = Instant::now();
        match fresh_client.exchange(&req).await {
            Ok(_) => {
                fresh_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                fresh_ok = fresh_ok.saturating_add(1);
            }
            Err(_) => fresh_err = fresh_err.saturating_add(1),
        }
    }
    let fresh_elapsed = fresh_start.elapsed().as_secs_f64().max(1e-9);
    let fresh_accepted = runtime
        .doh_accepted_connections()
        .unwrap_or(0)
        .saturating_sub(fresh_before);
    if fresh_accepted != u64::try_from(fresh_ok).unwrap_or(u64::MAX) {
        runtime.shutdown().await;
        return Err(format!(
            "doh_fresh lifecycle violation: accepted_connections={fresh_accepted} != completed={fresh_ok}"
        ));
    }
    let doh_fresh_report = HandshakeReport {
        accepted_connections: fresh_accepted,
        completed: fresh_ok,
        errors: fresh_err,
        handshakes_per_sec: round2((fresh_ok as f64) / fresh_elapsed),
        p50_us: round2(percentile_us(&mut fresh_samples, 0.50)),
        p99_us: round2(percentile_us(&mut fresh_samples, 0.99)),
    };

    // 4. Persistent HTTP/1.1 Keep-Alive DoH (strictly verify accepted_connections == 1).
    let mut tls = TlsClientConfig::new(DOH_SAN);
    tls.custom_ca_pem = Some(ca_pem);
    let mut ucfg = EncryptedUpstreamConfig::new(
        EncryptedProtocol::Doh {
            host: DOH_SAN.to_owned(),
            path: String::from("/dns-query"),
        },
        tls,
    );
    ucfg.idle_timeout = Duration::from_secs(60);
    let client =
        EncryptedUpstream::new(&ucfg).map_err(|e| format!("build DoH upstream client: {e}"))?;

    let ka_before = runtime.doh_accepted_connections().unwrap_or(0);
    let warm_req = ExchangeRequest::new(
        query_wire.clone(),
        doh_addr,
        Duration::from_secs(5),
        TransportProtocol::Tcp,
    );
    let _ = client
        .exchange(&warm_req)
        .await
        .map_err(|e| format!("DoH warmup: {e}"))?;

    let mut samples = Vec::with_capacity(doh_queries_n);
    let mut ok = 0usize;
    let mut err = 0usize;
    let cpu_before = read_self_cpu_secs();
    let t_start = Instant::now();
    for i in 0..doh_queries_n {
        let id = u16::try_from((i.saturating_add(1)) & 0xFFFF).unwrap_or(1);
        let mut q = query_wire.clone();
        let bytes = id.to_be_bytes();
        if let Some(hdr) = q.get_mut(..2) {
            hdr.copy_from_slice(&bytes);
        }
        let req = ExchangeRequest::new(q, doh_addr, Duration::from_secs(5), TransportProtocol::Tcp);
        let t0 = Instant::now();
        match client.exchange(&req).await {
            Ok(_) => {
                samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                ok = ok.saturating_add(1);
            }
            Err(_) => err = err.saturating_add(1),
        }
    }
    let elapsed = t_start.elapsed().as_secs_f64().max(1e-9);
    let cpu_after = read_self_cpu_secs();
    let loaded_pss_kib = read_self_pss_kib();
    let ka_accepted = runtime
        .doh_accepted_connections()
        .unwrap_or(0)
        .saturating_sub(ka_before);
    runtime.shutdown().await;
    if ka_accepted != 1 {
        return Err(format!(
            "doh_keepalive lifecycle violation: accepted_connections={ka_accepted} != 1"
        ));
    }

    let qps_per_core = match (cpu_before, cpu_after) {
        (Some(b), Some(a)) if a > b => Some(round2((ok as f64) / (a - b))),
        _ => None,
    };
    let doh_keepalive_report = DohThroughputReport {
        accepted_connections: ka_accepted,
        completed: ok,
        errors: err,
        qps: round2((ok as f64) / elapsed),
        qps_per_cpu_core: qps_per_core,
        p50_us: round2(percentile_us(&mut samples, 0.50)),
        p99_us: round2(percentile_us(&mut samples, 0.99)),
        loaded_pss_kib,
    };
    Ok((doh_fresh_report, doh_keepalive_report))
}

fn bench_verify_alg(
    provider: &RingCryptoProvider,
    key_alg: KeyAlgorithm,
    dnssec_alg: DnssecAlgorithm,
    iters: usize,
    msg: &[u8],
) -> Result<(f64, f64), String> {
    let key = PrivateKeyMaterial::generate(key_alg, &OsCsprng)
        .map_err(|e| format!("generate {dnssec_alg:?} key: {e}"))?;
    let pub_key = key
        .public_key()
        .map_err(|e| format!("derive {dnssec_alg:?} pubkey: {e}"))?;
    let (_, wire_pk) = dnskey_public_key_bytes(&pub_key)
        .map_err(|e| format!("extract {dnssec_alg:?} wire pubkey: {e}"))?;
    let sig = key
        .sign(msg)
        .map_err(|e| format!("sign {dnssec_alg:?} sample: {e}"))?;
    if provider.verify_signature(dnssec_alg, &wire_pk, msg, &sig) != ValidationStatus::Secure {
        return Err(format!("{dnssec_alg:?} warmup verify failed"));
    }
    let start = Instant::now();
    for _ in 0..iters {
        let status = provider.verify_signature(dnssec_alg, &wire_pk, msg, &sig);
        black_box(status);
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let ops_per_sec = round2((iters as f64) / elapsed);
    let avg_us = round2((elapsed * 1_000_000.0) / (iters as f64));
    Ok((ops_per_sec, avg_us))
}

fn bench_dnssec_verify_and_sign() -> Result<(DnssecVerifyReport, DnssecSignReport), String> {
    let provider = RingCryptoProvider;
    let msg = b"canonical-rrset-wire-payload-for-dnsr-cyphr-dnssec-benchmark-example-org";
    let (ed_ops, ed_us) = bench_verify_alg(
        &provider,
        KeyAlgorithm::Ed25519,
        DnssecAlgorithm::ED25519,
        2_000,
        msg,
    )?;
    let (p256_ops, p256_us) = bench_verify_alg(
        &provider,
        KeyAlgorithm::EcdsaP256,
        DnssecAlgorithm::ECDSAP256SHA256,
        2_000,
        msg,
    )?;
    let (p384_ops, p384_us) = bench_verify_alg(
        &provider,
        KeyAlgorithm::EcdsaP384,
        DnssecAlgorithm::ECDSAP384SHA384,
        1_000,
        msg,
    )?;
    let (rsa_ops, rsa_us) = bench_verify_alg(
        &provider,
        KeyAlgorithm::Rsa2048Pkcs1v15Sha256,
        DnssecAlgorithm::RSASHA256,
        1_000,
        msg,
    )?;

    let ed_signer = SigningKeyPair::generate_ed25519(false)
        .map_err(|e| format!("generate ed25519 signer: {e}"))?;
    let ed_sign_n = 1_000usize;
    let t_ed = Instant::now();
    for _ in 0..ed_sign_n {
        let sig = ed_signer
            .sign_bytes(msg)
            .map_err(|e| format!("ed25519 sign: {e}"))?;
        black_box(sig);
    }
    let ed_elapsed = t_ed.elapsed().as_secs_f64().max(1e-9);

    let p256_signer =
        SigningKeyPair::generate_p256(false).map_err(|e| format!("generate p256 signer: {e}"))?;
    let p256_sign_n = 1_000usize;
    let t_p256 = Instant::now();
    for _ in 0..p256_sign_n {
        let sig = p256_signer
            .sign_bytes(msg)
            .map_err(|e| format!("p256 sign: {e}"))?;
        black_box(sig);
    }
    let p256_elapsed = t_p256.elapsed().as_secs_f64().max(1e-9);

    Ok((
        DnssecVerifyReport {
            ed25519_ops_per_sec: ed_ops,
            ed25519_avg_us: ed_us,
            ecdsa_p256_ops_per_sec: p256_ops,
            ecdsa_p256_avg_us: p256_us,
            ecdsa_p384_ops_per_sec: p384_ops,
            ecdsa_p384_avg_us: p384_us,
            rsa2048_sha256_ops_per_sec: rsa_ops,
            rsa2048_sha256_avg_us: rsa_us,
        },
        DnssecSignReport {
            ed25519_rrsets_per_sec: round2((ed_sign_n as f64) / ed_elapsed),
            ed25519_avg_us: round2((ed_elapsed * 1_000_000.0) / (ed_sign_n as f64)),
            ecdsa_p256_rrsets_per_sec: round2((p256_sign_n as f64) / p256_elapsed),
            ecdsa_p256_avg_us: round2((p256_elapsed * 1_000_000.0) / (p256_sign_n as f64)),
        },
    ))
}

async fn bench_signed_axfr() -> Result<SignedAxfrReport, String> {
    let origin = Name::from_presentation("axfr.crypto.example.").map_err(|e| e.to_string())?;
    let ns_name = Name::from_presentation("ns1.axfr.crypto.example.").map_err(|e| e.to_string())?;
    let rname = Name::from_presentation("hm.axfr.crypto.example.").map_err(|e| e.to_string())?;
    let mut zone_limits = ZoneLimits::DEFAULT;
    zone_limits.max_records = AXFR_RECORDS.saturating_add(16);
    let mut doc = ZoneDocument::new(origin.clone(), RecordClass::IN, zone_limits);
    doc.push_record(ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::SOA(Soa {
            mname: ns_name.clone(),
            rname,
            serial: Serial::new(1),
            refresh: 3600,
            retry: 900,
            expire: 1_209_600,
            minimum: 300,
        }),
    ))
    .map_err(|e| e.to_string())?;
    doc.push_record(ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::NS(ns_name.clone()),
    ))
    .map_err(|e| e.to_string())?;
    doc.push_record(ResourceRecord::new(
        ns_name,
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ))
    .map_err(|e| e.to_string())?;
    for idx in 0..AXFR_RECORDS.saturating_sub(3) {
        let owner = Name::from_presentation(&format!("h{idx}.axfr.crypto.example."))
            .map_err(|e| e.to_string())?;
        let ip = Ipv4Addr::new(
            10,
            u8::try_from((idx >> 16) & 0xFF).unwrap_or(0),
            u8::try_from((idx >> 8) & 0xFF).unwrap_or(0),
            u8::try_from(idx & 0xFF).unwrap_or(0),
        );
        doc.push_record(ResourceRecord::new(
            owner,
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(ip),
        ))
        .map_err(|e| e.to_string())?;
    }

    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(1, Serial::new(1), now_epoch_secs()),
        zone_limits,
    )
    .map_err(|e| e.to_string())?;
    let catalog = ZoneCatalog::new();
    catalog.insert_or_publish(snap).map_err(|e| e.to_string())?;
    let engine = AuthoritativeEngine::new(catalog, AuthoritativeConfig::default());
    let router = ViewRouter::new(
        Vec::new(),
        Some(DnsView::new("default", Vec::new(), engine)),
    );

    let key_name =
        Name::from_presentation("axfr-key.crypto.example.").map_err(|e| e.to_string())?;
    let tsig_key = TsigKey::new(
        key_name,
        TsigAlgorithm::HmacSha256,
        b"cyphr-bench-tsig-secret-key-01234567".to_vec(),
    )
    .map_err(|e| e.to_string())?;
    let allow = "127.0.0.1/32"
        .parse()
        .map_err(|e| format!("parse allow: {e}"))?;
    let policy = AxfrServePolicy::new(vec![allow], Some(tsig_key.clone()));

    let scfg = ServerConfig {
        tcp_addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        axfr_policy: Some(policy),
        ..ServerConfig::default()
    };
    let handle = AuthoritativeServer::bind(scfg, router)
        .await
        .map_err(|e| format!("bind AXFR server: {e}"))?
        .try_spawn()
        .map_err(|e| format!("spawn AXFR server: {e}"))?;
    let tcp_addr = handle
        .local_tcp_addrs()
        .first()
        .copied()
        .ok_or_else(|| String::from("AXFR server bound zero TCP addresses"))?;

    let limits = AxfrLimits {
        max_records: AXFR_RECORDS.saturating_add(16),
        zone_limits,
        ..AxfrLimits::default()
    };
    let t0 = Instant::now();
    let res = axfr_fetch(
        tcp_addr,
        &origin,
        RecordClass::IN,
        Duration::from_secs(30),
        limits,
        2,
        now_epoch_secs(),
        Some((&tsig_key, 300)),
    )
    .await;
    let elapsed = t0.elapsed().as_secs_f64().max(1e-9);
    let loaded_pss_kib = read_self_pss_kib();
    let peak_rss_kib = read_self_peak_rss_kib();
    handle.shutdown().await;

    let (records_out, errors) = match res {
        Ok(fetched) => {
            let total_rrs: usize = fetched
                .nodes()
                .iter()
                .map(|n| n.rrsets.iter().map(|rs| rs.rdata().len()).sum::<usize>())
                .sum();
            (total_rrs, 0)
        }
        Err(err) => {
            eprintln!("signed_axfr error: {err}");
            (0, 1)
        }
    };
    Ok(SignedAxfrReport {
        records: records_out,
        records_per_sec: round2((records_out as f64) / elapsed),
        elapsed_ms: round2(elapsed * 1_000.0),
        loaded_pss_kib,
        peak_rss_kib,
        errors,
    })
}

enum CliAction {
    Help,
    Run(Option<PathBuf>),
}

fn parse_out_arg() -> Result<CliAction, String> {
    let mut args = env::args().skip(1);
    let mut out = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" | "--output" | "-o" => {
                let p = args
                    .next()
                    .ok_or_else(|| String::from("--out requires a path"))?;
                out = Some(PathBuf::from(p));
            }
            "-h" | "--help" => {
                println!("Usage: crypto_bench [--out <PATH>]");
                return Ok(CliAction::Help);
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(CliAction::Run(out))
}

fn write_json(path: &Path, report: &CryptoBenchReport) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create output dir: {e}"))?;
    }
    let json = sonic_rs::to_string_pretty(report).map_err(|e| format!("serialize JSON: {e}"))?;
    fs::write(path, format!("{json}\n")).map_err(|e| format!("write `{}`: {e}", path.display()))
}

#[tokio::main]
async fn main() -> ExitCode {
    let out_path = match parse_out_arg() {
        Ok(CliAction::Help) => return ExitCode::SUCCESS,
        Ok(CliAction::Run(p)) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (dot_fresh, dot_persistent, cert_reload) = match bench_dot_and_reload(100, 1_000).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error (dot/reload): {e}");
            return ExitCode::FAILURE;
        }
    };
    let (doh_fresh, doh_keepalive) = match bench_doh_fresh_and_keepalive(100, 1_000).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error (doh): {e}");
            return ExitCode::FAILURE;
        }
    };
    let (dnssec_verify, dnssec_sign) = match bench_dnssec_verify_and_sign() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error (dnssec): {e}");
            return ExitCode::FAILURE;
        }
    };
    let signed_axfr = match bench_signed_axfr().await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error (signed_axfr): {e}");
            return ExitCode::FAILURE;
        }
    };

    let report = CryptoBenchReport {
        schema_version: 1,
        kind: "cyphr_crypto_benchmark",
        cyphr_version: "0.1.1",
        commit: git_head_short(),
        timestamp_utc: timestamp_utc(),
        host: read_host_info(),
        dot_fresh,
        dot_persistent,
        doh_fresh,
        doh_keepalive,
        dnssec_verify,
        dnssec_sign,
        signed_axfr,
        cert_reload,
    };

    if let Some(ref path) = out_path {
        if let Err(e) = write_json(path, &report) {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
        println!("Wrote {}", path.display());
    } else if let Ok(json) = sonic_rs::to_string_pretty(&report) {
        println!("{json}");
    }

    if report.signed_axfr.errors > 0 || !report.cert_reload.new_cert_served {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
