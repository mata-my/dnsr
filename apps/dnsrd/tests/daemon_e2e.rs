//! Live end-to-end daemon lifecycle test for `dnsrd` (`SIGHUP` reload and `SIGTERM` shutdown).

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use dnsr_net::{Client, ClientConfig, QueryMode};
use dnsr_proto::{MessageView, Name, RDataRef, RecordClass, RecordType, ResourceLimits};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("dnsrd-e2e-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write_atomic(&self, name: &str, contents: &str) -> PathBuf {
        let tmp = self.path.join(format!("{name}.tmp"));
        let full = self.path.join(name);
        std::fs::write(&tmp, contents).unwrap();
        std::fs::rename(&tmp, &full).unwrap();
        full
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child.as_mut().unwrap().try_wait().unwrap()
    }

    fn take(&mut self) -> Child {
        self.child.take().unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn send_signal(pid: u32, flag: &str) {
    let status = Command::new("kill")
        .args([flag, &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "`kill {flag} {pid}` exited with {status}");
}

fn parse_first_addr(line: &str, key: &str) -> SocketAddr {
    let start = line
        .find(key)
        .unwrap_or_else(|| panic!("missing `{key}` in `{line}`"))
        + key.len();
    let rest = &line[start..];
    let end = rest
        .find(']')
        .unwrap_or_else(|| panic!("unterminated `{key}` in `{line}`"));
    let first = rest[..end].split(',').next().unwrap().trim();
    first
        .parse::<SocketAddr>()
        .unwrap_or_else(|err| panic!("invalid socket addr `{first}`: {err}"))
}

fn spawn_stderr_reader(stderr: std::process::ChildStderr) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

fn wait_for_stderr_substring(rx: &Receiver<String>, needle: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for stderr containing `{needle}`");
        }
        let line = rx
            .recv_timeout(remaining)
            .unwrap_or_else(|err| panic!("failed waiting for stderr `{needle}`: {err}"));
        if line.contains(needle) {
            return line;
        }
    }
}

fn zone_body(serial: u32, ip: &str) -> String {
    format!(
        "$ORIGIN example.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.example.my. hm.example.my. {serial} 3600 900 1209600 300\n\
         @ IN NS ns1.example.my.\n\
         ns1 IN A 192.0.2.1\n\
         a IN A {ip}\n"
    )
}

async fn query_a(addr: SocketAddr, mode: QueryMode, qname: &Name) -> Ipv4Addr {
    let mut cfg = ClientConfig::new(addr);
    cfg.mode = mode;
    cfg.timeout = Duration::from_secs(2);
    cfg.max_udp_retries = 1;
    let client = Client::new(cfg);
    let resp = client
        .query(qname, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
    assert!(view.header().flags.is_authoritative());
    match view.answers().next().unwrap().rdata() {
        RDataRef::A(ip) => ip,
        other => panic!("expected A record, got {other:?}"),
    }
}

async fn poll_a_until(addr: SocketAddr, qname: &Name, expected: Ipv4Addr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let got = query_a(addr, QueryMode::UdpOnly, qname).await;
        if got == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected}; last saw {got}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn dnsrd_serves_reloads_rejects_broken_zone_and_shuts_down_cleanly() {
    let dir = TempDirGuard::create();
    dir.write_atomic("example.zone", &zone_body(1, "192.0.2.10"));
    let cfg_path = dir.write_atomic(
        "dnsrd.toml",
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [[views]]\n\
         name = \"default\"\n\
         default = true\n\
         [[views.zones]]\n\
         origin = \"example.my.\"\n\
         file = \"example.zone\"\n",
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_dnsrd"))
        .args(["--config", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let stderr_rx = spawn_stderr_reader(child.stderr.take().unwrap());
    let mut guard = ChildGuard::new(child);

    let mut banner = String::new();
    BufReader::new(stdout).read_line(&mut banner).unwrap();
    assert!(
        banner.contains("dnsrd listening:"),
        "unexpected startup banner: `{banner}`"
    );
    let udp_addr = parse_first_addr(&banner, "udp=[");
    let tcp_addr = parse_first_addr(&banner, "tcp=[");

    let qname = Name::from_presentation("a.example.my.").unwrap();

    // 1. Initial UDP and TCP queries return 192.0.2.10.
    assert_eq!(
        query_a(udp_addr, QueryMode::UdpOnly, &qname).await,
        Ipv4Addr::new(192, 0, 2, 10)
    );
    assert_eq!(
        query_a(tcp_addr, QueryMode::TcpOnly, &qname).await,
        Ipv4Addr::new(192, 0, 2, 10)
    );

    // 2. Valid reload via SIGHUP swaps generation atomically to 192.0.2.20.
    dir.write_atomic("example.zone", &zone_body(2, "192.0.2.20"));
    send_signal(guard.id(), "-HUP");
    wait_for_stderr_substring(&stderr_rx, "reloaded configuration", Duration::from_secs(5));
    poll_a_until(
        udp_addr,
        &qname,
        Ipv4Addr::new(192, 0, 2, 20),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        query_a(tcp_addr, QueryMode::TcpOnly, &qname).await,
        Ipv4Addr::new(192, 0, 2, 20)
    );

    // 3. Broken zone reload via SIGHUP keeps daemon alive and retains 192.0.2.20.
    dir.write_atomic("example.zone", "$TTL 300\na IN A not_an_ip\n");
    send_signal(guard.id(), "-HUP");
    wait_for_stderr_substring(&stderr_rx, "reload failed", Duration::from_secs(5));
    assert!(
        guard.try_wait().is_none(),
        "dnsrd exited after rejected reload"
    );
    assert_eq!(
        query_a(udp_addr, QueryMode::UdpOnly, &qname).await,
        Ipv4Addr::new(192, 0, 2, 20)
    );
    assert_eq!(
        query_a(tcp_addr, QueryMode::TcpOnly, &qname).await,
        Ipv4Addr::new(192, 0, 2, 20)
    );

    // 4. SIGTERM triggers graceful shutdown with exit code 0.
    send_signal(guard.id(), "-TERM");
    let mut raw_child = guard.take();
    let status = tokio::task::spawn_blocking(move || raw_child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(0), "expected exit 0, got {status}");
}

#[tokio::test]
async fn dnsrd_recovers_from_lkg_bundle_after_corrupting_config_zone_and_rpz() {
    use dnsr_proto::ResponseCode;

    let dir = TempDirGuard::create();
    dir.write_atomic(
        "campus.edu.my.zone",
        "$ORIGIN campus.edu.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.campus.edu.my. hm.campus.edu.my. 1 3600 900 1209600 300\n\
         @ IN NS ns1.campus.edu.my.\n\
         ns1 IN A 10.1.0.1\n\
         www IN A 10.1.0.10\n",
    );
    dir.write_atomic("block.rpz", "blocked.example CNAME .\n");
    let cfg_path = dir.write_atomic(
        "primary.toml",
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         admin_http = \"127.0.0.1:0\"\n\
         [observability]\n\
         enabled = true\n\
         diagnostics_enabled = true\n\
         [[profiles]]\n\
         name = \"campus\"\n\
         rpz_file = \"block.rpz\"\n\
         [[views]]\n\
         name = \"default\"\n\
         default = true\n\
         [[views.zones]]\n\
         origin = \"campus.edu.my.\"\n\
         file = \"campus.edu.my.zone\"\n",
    );
    let lkg_path = dir.path.join("lkg.toml");
    let campus_name = Name::from_presentation("www.campus.edu.my.").unwrap();
    let blocked_name = Name::from_presentation("blocked.example.").unwrap();

    // 1. First boot with valid files persists a secret-free self-contained LKG bundle.
    let mut child1 = Command::new(env!("CARGO_BIN_EXE_dnsrd"))
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--lkg-path",
            lkg_path.to_str().unwrap(),
        ])
        .env("DNSR_ADMIN_AUTH_TOKEN", "super-secret-token")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout1 = child1.stdout.take().unwrap();
    let _stderr1 = spawn_stderr_reader(child1.stderr.take().unwrap());
    let mut guard1 = ChildGuard::new(child1);

    let mut banner1 = String::new();
    BufReader::new(stdout1).read_line(&mut banner1).unwrap();
    let udp1 = parse_first_addr(&banner1, "udp=[");

    assert_eq!(
        query_a(udp1, QueryMode::UdpOnly, &campus_name).await,
        Ipv4Addr::new(10, 1, 0, 10)
    );
    let mut bcfg1 = ClientConfig::new(udp1);
    bcfg1.mode = QueryMode::UdpOnly;
    let blocked_resp1 = Client::new(bcfg1)
        .query(&blocked_name, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    assert_eq!(
        MessageView::parse(&blocked_resp1.wire, ResourceLimits::DEFAULT)
            .unwrap()
            .header()
            .flags
            .rcode(),
        ResponseCode::NXDOMAIN
    );

    send_signal(guard1.id(), "-TERM");
    let mut raw1 = guard1.take();
    let status1 = tokio::task::spawn_blocking(move || raw1.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status1.code(), Some(0));

    // 2. Confirm LKG bundle exists and contains zero bearer secrets.
    let lkg_text = std::fs::read_to_string(&lkg_path).unwrap();
    assert!(!lkg_text.contains("super-secret-token"));
    assert!(lkg_text.contains("inlined_zones"));
    assert!(lkg_text.contains("inlined_rpz"));

    // 3. Corrupt primary config, zone file, AND RPZ file on disk.
    dir.write_atomic("primary.toml", "schema_version = 999\nbroken = [");
    dir.write_atomic("campus.edu.my.zone", "NOT A VALID ZONE FILE");
    dir.write_atomic("block.rpz", "invalid rpz line without rdata");

    // 4. Restart dnsrd with the same flags -> recovers automatically from LKG bundle.
    let mut child2 = Command::new(env!("CARGO_BIN_EXE_dnsrd"))
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--lkg-path",
            lkg_path.to_str().unwrap(),
        ])
        .env("DNSR_ADMIN_AUTH_TOKEN", "super-secret-token")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout2 = child2.stdout.take().unwrap();
    let stderr2_rx = spawn_stderr_reader(child2.stderr.take().unwrap());
    let mut guard2 = ChildGuard::new(child2);

    wait_for_stderr_substring(
        &stderr2_rx,
        "recovered from last-known-good bundle",
        Duration::from_secs(5),
    );
    let mut banner2 = String::new();
    BufReader::new(stdout2).read_line(&mut banner2).unwrap();
    let udp2 = parse_first_addr(&banner2, "udp=[");

    assert_eq!(
        query_a(udp2, QueryMode::UdpOnly, &campus_name).await,
        Ipv4Addr::new(10, 1, 0, 10)
    );
    let mut bcfg2 = ClientConfig::new(udp2);
    bcfg2.mode = QueryMode::UdpOnly;
    let blocked_resp2 = Client::new(bcfg2)
        .query(&blocked_name, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    assert_eq!(
        MessageView::parse(&blocked_resp2.wire, ResourceLimits::DEFAULT)
            .unwrap()
            .header()
            .flags
            .rcode(),
        ResponseCode::NXDOMAIN
    );

    send_signal(guard2.id(), "-TERM");
    let mut raw2 = guard2.take();
    let status2 = tokio::task::spawn_blocking(move || raw2.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status2.code(), Some(0));
}

#[tokio::test]
async fn dnsrd_cli_lkg_path_overrides_config_lkg_state_path() {
    let dir = TempDirGuard::create();
    dir.write_atomic("example.zone", &zone_body(1, "192.0.2.55"));
    let ignored_lkg = dir.path.join("ignored.toml");
    let override_lkg = dir.path.join("override.toml");
    let cfg_path = dir.write_atomic(
        "primary.toml",
        "schema_version = 1\n\
         lkg_state_path = \"ignored.toml\"\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         [[views]]\n\
         name = \"default\"\n\
         default = true\n\
         [[views.zones]]\n\
         origin = \"example.my.\"\n\
         file = \"example.zone\"\n",
    );
    let qname = Name::from_presentation("a.example.my.").unwrap();

    // 1. Start with --lkg-path override.toml -> override.toml written, ignored.toml NOT created.
    let mut child1 = Command::new(env!("CARGO_BIN_EXE_dnsrd"))
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--lkg-path",
            override_lkg.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout1 = child1.stdout.take().unwrap();
    let _stderr1 = spawn_stderr_reader(child1.stderr.take().unwrap());
    let mut guard1 = ChildGuard::new(child1);

    let mut banner1 = String::new();
    BufReader::new(stdout1).read_line(&mut banner1).unwrap();
    let udp1 = parse_first_addr(&banner1, "udp=[");
    assert_eq!(
        query_a(udp1, QueryMode::UdpOnly, &qname).await,
        Ipv4Addr::new(192, 0, 2, 55)
    );
    send_signal(guard1.id(), "-TERM");
    let mut raw1 = guard1.take();
    assert_eq!(
        tokio::task::spawn_blocking(move || raw1.wait())
            .await
            .unwrap()
            .unwrap()
            .code(),
        Some(0)
    );

    assert!(override_lkg.exists(), "override.toml must be written");
    assert!(
        !ignored_lkg.exists(),
        "ignored.toml must NOT be created when --lkg-path is supplied"
    );

    // 2. Corrupt primary.toml and zone file -> restart recovers from override.toml.
    dir.write_atomic("primary.toml", "schema_version = 999\nbroken = [");
    dir.write_atomic("example.zone", "NOT A ZONE");

    let mut child2 = Command::new(env!("CARGO_BIN_EXE_dnsrd"))
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--lkg-path",
            override_lkg.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout2 = child2.stdout.take().unwrap();
    let stderr2_rx = spawn_stderr_reader(child2.stderr.take().unwrap());
    let mut guard2 = ChildGuard::new(child2);

    wait_for_stderr_substring(
        &stderr2_rx,
        "recovered from last-known-good bundle",
        Duration::from_secs(5),
    );
    let mut banner2 = String::new();
    BufReader::new(stdout2).read_line(&mut banner2).unwrap();
    let udp2 = parse_first_addr(&banner2, "udp=[");
    assert_eq!(
        query_a(udp2, QueryMode::UdpOnly, &qname).await,
        Ipv4Addr::new(192, 0, 2, 55)
    );
    send_signal(guard2.id(), "-TERM");
    let mut raw2 = guard2.take();
    assert_eq!(
        tokio::task::spawn_blocking(move || raw2.wait())
            .await
            .unwrap()
            .unwrap()
            .code(),
        Some(0)
    );
}

#[tokio::test]
async fn two_process_dnsrd_automatic_client_failover_and_lkg_restart() {
    use dnsr_resolver::{EmbeddedResolver, ResolveStatus, ResolverConfig};

    let dir = TempDirGuard::create();
    dir.write_atomic(
        "campus.edu.my.zone",
        "$ORIGIN campus.edu.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.campus.edu.my. hm.campus.edu.my. 1 3600 900 1209600 300\n\
         @ IN NS ns1.campus.edu.my.\n\
         ns1 IN A 10.1.0.1\n\
         www IN A 10.1.0.10\n",
    );
    dir.write_atomic("block.rpz", "blocked.example CNAME .\n");

    let cfg_body = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[[profiles]]
name = \"campus\"
rpz_file = \"block.rpz\"
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"campus.edu.my.\"
file = \"campus.edu.my.zone\"
";
    let cfg_a = dir.write_atomic("node-a.toml", cfg_body);
    let cfg_b = dir.write_atomic("node-b.toml", cfg_body);
    let lkg_a = dir.path.join("node-a-lkg.toml");
    let lkg_b = dir.path.join("node-b-lkg.toml");

    // 1. Spawn two independent dnsrd processes.
    let mut child_a = Command::new(env!("CARGO_BIN_EXE_dnsrd"))
        .args([
            "--config",
            cfg_a.to_str().unwrap(),
            "--lkg-path",
            lkg_a.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout_a = child_a.stdout.take().unwrap();
    let _stderr_a = spawn_stderr_reader(child_a.stderr.take().unwrap());
    let mut guard_a = ChildGuard::new(child_a);
    let mut banner_a = String::new();
    BufReader::new(stdout_a).read_line(&mut banner_a).unwrap();
    let udp_a = parse_first_addr(&banner_a, "udp=[");

    let mut child_b = Command::new(env!("CARGO_BIN_EXE_dnsrd"))
        .args([
            "--config",
            cfg_b.to_str().unwrap(),
            "--lkg-path",
            lkg_b.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout_b = child_b.stdout.take().unwrap();
    let _stderr_b = spawn_stderr_reader(child_b.stderr.take().unwrap());
    let mut guard_b = ChildGuard::new(child_b);
    let mut banner_b = String::new();
    BufReader::new(stdout_b).read_line(&mut banner_b).unwrap();
    let udp_b = parse_first_addr(&banner_b, "udp=[");

    // 2. Multi-upstream client targets [node-a, node-b].
    let mut rcfg = ResolverConfig::new(vec![udp_a, udp_b]);
    rcfg.timeout = Duration::from_millis(300);
    rcfg.max_udp_retries = 0;
    rcfg.coalesce_in_flight = false;
    let client = EmbeddedResolver::new(rcfg).unwrap();

    let campus_name = Name::from_presentation("www.campus.edu.my.").unwrap();
    let blocked_name = Name::from_presentation("blocked.example.").unwrap();

    // 3. Initial query served by node-a.
    let r1 = client
        .resolve("initial", &campus_name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(r1.status, ResolveStatus::Answer);
    assert_eq!(r1.trace.upstreams_tried, vec![udp_a]);
    assert!(matches!(
        r1.records[0].rdata,
        dnsr_proto::RData::A(ip) if ip == Ipv4Addr::new(10, 1, 0, 10)
    ));

    // 4. Stop node-a via SIGTERM and wait for clean exit.
    send_signal(guard_a.id(), "-TERM");
    let mut raw_a = guard_a.take();
    assert_eq!(
        tokio::task::spawn_blocking(move || raw_a.wait())
            .await
            .unwrap()
            .unwrap()
            .code(),
        Some(0)
    );

    // 5. Same client automatically fails over to node-b for both allowed and blocked queries.
    let r2 = client
        .resolve("failover", &campus_name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(r2.status, ResolveStatus::Answer);
    assert_eq!(r2.trace.upstreams_tried, vec![udp_a, udp_b]);
    assert!(matches!(
        r2.records[0].rdata,
        dnsr_proto::RData::A(ip) if ip == Ipv4Addr::new(10, 1, 0, 10)
    ));

    let r_blk = client
        .resolve("failover", &blocked_name, RecordType::A)
        .await
        .unwrap();
    assert_eq!(r_blk.status, ResolveStatus::NxDomain);
    assert_eq!(r_blk.trace.upstreams_tried, vec![udp_a, udp_b]);

    // 6. Corrupt node-a primary TOML and restart -> recovers automatically from node-a-lkg.toml.
    dir.write_atomic("node-a.toml", "schema_version = 999\nbroken = [");
    let mut child_a2 = Command::new(env!("CARGO_BIN_EXE_dnsrd"))
        .args([
            "--config",
            cfg_a.to_str().unwrap(),
            "--lkg-path",
            lkg_a.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout_a2 = child_a2.stdout.take().unwrap();
    let stderr_a2_rx = spawn_stderr_reader(child_a2.stderr.take().unwrap());
    let mut guard_a2 = ChildGuard::new(child_a2);

    wait_for_stderr_substring(
        &stderr_a2_rx,
        "recovered from last-known-good bundle",
        Duration::from_secs(5),
    );
    let mut banner_a2 = String::new();
    BufReader::new(stdout_a2).read_line(&mut banner_a2).unwrap();
    let udp_a2 = parse_first_addr(&banner_a2, "udp=[");
    assert_eq!(
        query_a(udp_a2, QueryMode::UdpOnly, &campus_name).await,
        Ipv4Addr::new(10, 1, 0, 10)
    );

    // 7. Stop both processes cleanly.
    send_signal(guard_a2.id(), "-TERM");
    send_signal(guard_b.id(), "-TERM");
    let mut raw_a2 = guard_a2.take();
    let mut raw_b = guard_b.take();
    assert_eq!(
        tokio::task::spawn_blocking(move || raw_a2.wait())
            .await
            .unwrap()
            .unwrap()
            .code(),
        Some(0)
    );
    assert_eq!(
        tokio::task::spawn_blocking(move || raw_b.wait())
            .await
            .unwrap()
            .unwrap()
            .code(),
        Some(0)
    );
}
