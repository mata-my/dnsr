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
