//! Live wire interoperability tests against installed BIND 9 (`named`), Knot DNS (`knotd`),
//! NSD (`nsd`), and Unbound (`unbound`).
//!
//! Marked `#[ignore]` so standard CI runs without external DNS daemons. Run explicitly with:
//! `cargo nextest run -p dnsr-server --test reference_interop --run-ignored all --locked`
//!
//! On Ubuntu hosts with AppArmor confining `named` or `unbound`, set `BIND_WORKDIR` (under
//! `/var/cache/bind`) and `UNBOUND_WORKDIR` (under `/var/lib/unbound`); files are cleaned on exit.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{AxfrLimits, axfr_fetch};
use dnsr_dnssec::{TsigAlgorithm, TsigKey};
use dnsr_net::{
    Client, ClientConfig, DnsTransport, ExchangeRequest, QueryMode, TcpTransport, TransportLimits,
    TransportProtocol,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RDataRef, RecordClass, RecordType,
    ResourceLimits, ResponseCode, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};

const TSIG_KEY_NAME: &str = "xfer-key.";
const TSIG_SECRET_B64: &str = "c2VjcmV0LWtleS1mb3ItaW50ZXJvcC0xMjM0NTY=";
const TSIG_SECRET_BYTES: &[u8] = b"secret-key-for-interop-123456";

struct TempDirGuard {
    path: PathBuf,
    remove_dir: bool,
    tracked_files: Vec<PathBuf>,
}

impl TempDirGuard {
    fn create(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| PathBuf::from("/mnt/tmp"));
        let path = base.join(format!(
            "dnsr-ref-interop-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self {
            path,
            remove_dir: true,
            tracked_files: Vec::new(),
        }
    }

    fn from_env_or_temp(env_key: &str, tag: &str) -> Self {
        if let Some(raw) = std::env::var_os(env_key) {
            let path = PathBuf::from(raw);
            if path.is_dir() {
                return Self {
                    path,
                    remove_dir: false,
                    tracked_files: Vec::new(),
                };
            }
        }
        Self::create(tag)
    }

    fn write(&mut self, rel: &str, contents: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&full, contents).unwrap();
        self.tracked_files.push(full.clone());
        full
    }

    fn track(&mut self, rel: &str) -> PathBuf {
        let full = self.path.join(rel);
        self.tracked_files.push(full.clone());
        full
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.remove_dir {
            let _ = std::fs::remove_dir_all(&self.path);
        } else {
            for f in &self.tracked_files {
                let _ = std::fs::remove_file(f);
            }
        }
    }
}

struct ChildGuard {
    child: Option<Child>,
    log_path: PathBuf,
}

impl ChildGuard {
    fn spawn(cmd: &mut Command, log_path: PathBuf) -> Self {
        let log_file = std::fs::File::create(&log_path).unwrap();
        let err_file = log_file.try_clone().unwrap();
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file))
            .spawn()
            .unwrap();
        Self {
            child: Some(child),
            log_path,
        }
    }

    fn read_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn is_running(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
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

fn free_loopback_port() -> u16 {
    for _ in 0..32 {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        if TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).is_ok() {
            return port;
        }
    }
    let sock = TcpListener::bind("127.0.0.1:0").unwrap();
    sock.local_addr().unwrap().port()
}

fn build_query(id: u16, qname: &str, qtype: RecordType, rd: bool) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(rd),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation(qname).unwrap(),
        qtype,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    buf[..len].to_vec()
}

async fn wait_ready(
    guard: &mut ChildGuard,
    addr: SocketAddr,
    qname: &str,
    qtype: RecordType,
    expected_ip: Ipv4Addr,
) {
    let mut ccfg = ClientConfig::new(addr);
    ccfg.mode = QueryMode::UdpOnly;
    ccfg.timeout = Duration::from_millis(500);
    ccfg.max_udp_retries = 0;
    let client = Client::new(ccfg);
    let name = Name::from_presentation(qname).unwrap();
    for _ in 0..50 {
        assert!(
            guard.is_running(),
            "reference server exited prematurely:\n{}",
            guard.read_log()
        );
        if let Ok(resp) = client
            .query_with_id(0x0102, &name, qtype, RecordClass::IN)
            .await
            && let Ok(view) = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT)
            && view.header().flags.rcode() == ResponseCode::NOERROR
            && view
                .answers()
                .any(|rr| rr.rdata() == RDataRef::A(expected_ip))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let last = client
        .query_with_id(0x0103, &name, qtype, RecordClass::IN)
        .await;
    assert!(
        last.is_ok(),
        "reference server did not become ready ({addr}): {:?}\nlog:\n{}",
        last.err(),
        guard.read_log()
    );
    let wire = last.unwrap().wire;
    let view = MessageView::parse(&wire, ResourceLimits::DEFAULT).unwrap();
    assert!(
        view.answers()
            .any(|rr| rr.rdata() == RDataRef::A(expected_ip)),
        "expected {expected_ip} from {addr} for {qname}\nlog:\n{}",
        guard.read_log()
    );
}

fn large_zone_text(origin: &str) -> String {
    let mut out = format!(
        "$ORIGIN {origin}\n\
         $TTL 300\n\
         @ IN SOA ns1.{origin} hm.{origin} 42 3600 900 1209600 60\n\
         @ IN NS ns1.{origin}\n\
         ns1 IN A 192.0.2.1\n\
         www IN A 192.0.2.10\n\
         *.wild IN TXT \"wildcard-ok\"\n\
         leaf.ent IN A 192.0.2.20\n\
         sub IN NS ns1.sub.{origin}\n\
         ns1.sub IN A 198.51.100.5\n\
         sub IN NS ns1.sib.{origin}\n\
         sib IN NS ns1.sib.{origin}\n\
         ns1.sib IN A 203.0.113.5\n\
         sub IN NS ns1.external.org.\n"
    );
    // 25 TXT records on big.<origin> exceed 512 bytes over non-EDNS UDP, triggering TC=1.
    for i in 0..25 {
        out.push_str(&format!(
            "big IN TXT \"payload-block-{i:02}-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"\n"
        ));
    }
    out
}

fn start_bind(dir: &mut TempDirGuard, port: u16, zone_origin: &str, zone_text: &str) -> ChildGuard {
    let zone_path = dir.write("interop.zone", zone_text);
    let pid_path = dir.track("named.pid");
    let session_path = dir.track("session.key");
    let dump_path = dir.track("named_dump.db");
    let stats_path = dir.track("named.stats");
    let memstats_path = dir.track("named.memstats");
    let conf = format!(
        "options {{\n  directory \"{d}\";\n  pid-file \"{pid}\";\n  session-keyfile \"{sess}\";\n  dump-file \"{dump}\";\n  statistics-file \"{stats}\";\n  memstatistics-file \"{mem}\";\n  listen-on port {port} {{ 127.0.0.1; }};\n  listen-on-v6 {{ none; }};\n  allow-query {{ 127.0.0.1; }};\n  recursion no;\n  minimal-responses yes;\n  dnssec-validation no;\n  notify no;\n}};\ncontrols {{}};\nlogging {{ channel null_ch {{ null; }}; category default {{ null_ch; }}; }};\nzone \"{zone_origin}\" IN {{\n  type primary;\n  file \"{zp}\";\n}};\n",
        d = dir.path.display(),
        pid = pid_path.display(),
        sess = session_path.display(),
        dump = dump_path.display(),
        stats = stats_path.display(),
        mem = memstats_path.display(),
        zp = zone_path.display(),
    );
    let conf_path = dir.write("named.conf", &conf);
    let log_path = dir.track("named.log");
    let mut cmd = Command::new("/usr/sbin/named");
    cmd.args(["-g", "-n", "1", "-c"]).arg(&conf_path);
    ChildGuard::spawn(&mut cmd, log_path)
}

fn start_knot(
    dir: &mut TempDirGuard,
    port: u16,
    zone_origin: &str,
    zone_text: &str,
    with_tsig: bool,
) -> ChildGuard {
    std::fs::create_dir_all(dir.path.join("db")).unwrap();
    std::fs::create_dir_all(dir.path.join("timers")).unwrap();
    std::fs::create_dir_all(dir.path.join("journal")).unwrap();
    std::fs::create_dir_all(dir.path.join("kasp")).unwrap();
    let zone_path = dir.write("interop.zone", zone_text);
    let tsig_block = if with_tsig {
        format!(
            "key:\n  - id: {TSIG_KEY_NAME}\n    algorithm: hmac-sha256\n    secret: {TSIG_SECRET_B64}\n\nacl:\n  - id: xfer-acl\n    address: 127.0.0.1\n    action: transfer\n    key: {TSIG_KEY_NAME}\n\n"
        )
    } else {
        String::new()
    };
    let acl_line = if with_tsig { "    acl: xfer-acl\n" } else { "" };
    let conf = format!(
        concat!(
            "server:\n",
            "  rundir: \"{d}\"\n",
            "  pidfile: \"{d}/knot.pid\"\n",
            "  listen: [ 127.0.0.1@{port} ]\n",
            "  udp-workers: 1\n",
            "  tcp-workers: 1\n\n",
            "control:\n",
            "  listen: \"{d}/knot.sock\"\n\n",
            "log:\n",
            "  - target: stderr\n",
            "    any: error\n\n",
            "database:\n",
            "  storage: \"{d}/db\"\n",
            "  timer-db: \"{d}/timers\"\n",
            "  journal-db: \"{d}/journal\"\n",
            "  kasp-db: \"{d}/kasp\"\n\n",
            "{tsig_block}zone:\n",
            "  - domain: {zone_origin}\n",
            "    file: \"{zp}\"\n",
            "    storage: \"{d}\"\n",
            "    journal-content: none\n",
            "    zonefile-sync: -1\n",
            "    zonefile-load: whole\n",
            "{acl_line}",
        ),
        d = dir.path.display(),
        zp = zone_path.display(),
        port = port,
        tsig_block = tsig_block,
        zone_origin = zone_origin,
        acl_line = acl_line,
    );
    let conf_path = dir.write("knot.conf", &conf);
    let log_path = dir.track("knot.log");
    let mut cmd = Command::new("/usr/sbin/knotd");
    cmd.arg("-c").arg(&conf_path);
    ChildGuard::spawn(&mut cmd, log_path)
}

fn start_nsd(
    dir: &mut TempDirGuard,
    port: u16,
    zone_origin: &str,
    zone_text: &str,
    with_tsig: bool,
) -> ChildGuard {
    let zone_path = dir.write("interop.zone", zone_text);
    let tsig_block = if with_tsig {
        format!(
            "key:\n    name: \"{TSIG_KEY_NAME}\"\n    algorithm: sha256\n    secret: \"{TSIG_SECRET_B64}\"\n\n"
        )
    } else {
        String::new()
    };
    let provide_line = if with_tsig {
        format!("    provide-xfr: 127.0.0.1 {TSIG_KEY_NAME}\n")
    } else {
        String::new()
    };
    let conf = format!(
        concat!(
            "server:\n",
            "    server-count: 1\n",
            "    ip-address: 127.0.0.1@{port}\n",
            "    do-ip4: yes\n",
            "    do-ip6: no\n",
            "    username: \"\"\n",
            "    chroot: \"\"\n",
            "    pidfile: \"{d}/nsd.pid\"\n",
            "    database: \"\"\n",
            "    zonesdir: \"{d}\"\n",
            "    zonelistfile: \"{d}/zone.list\"\n",
            "    xfrdfile: \"{d}/xfrd.state\"\n",
            "    xfrdir: \"{d}\"\n",
            "    logfile: \"{d}/nsd.log\"\n",
            "    verbosity: 0\n\n",
            "remote-control:\n",
            "    control-enable: no\n\n",
            "{tsig_block}zone:\n",
            "    name: \"{zone_origin}\"\n",
            "    zonefile: \"{zp}\"\n",
            "{provide_line}",
        ),
        d = dir.path.display(),
        zp = zone_path.display(),
        port = port,
        tsig_block = tsig_block,
        zone_origin = zone_origin,
        provide_line = provide_line,
    );
    let conf_path = dir.write("nsd.conf", &conf);
    let log_path = dir.track("nsd-stdout.log");
    let mut cmd = Command::new("/usr/sbin/nsd");
    cmd.args(["-d", "-c"]).arg(&conf_path);
    ChildGuard::spawn(&mut cmd, log_path)
}

fn start_unbound(dir: &mut TempDirGuard, port: u16) -> ChildGuard {
    let pid_path = dir.track("unbound.pid");
    let log_path = dir.track("unbound.log");
    let conf = format!(
        concat!(
            "server:\n",
            "    interface: 127.0.0.1@{port}\n",
            "    do-ip4: yes\n",
            "    do-ip6: no\n",
            "    do-udp: yes\n",
            "    do-tcp: yes\n",
            "    num-threads: 1\n",
            "    username: \"\"\n",
            "    chroot: \"\"\n",
            "    directory: \"{d}\"\n",
            "    pidfile: \"{pid}\"\n",
            "    logfile: \"{log}\"\n",
            "    verbosity: 0\n",
            "    use-syslog: no\n",
            "    access-control: 127.0.0.0/8 allow\n",
            "    do-not-query-localhost: no\n",
            "    module-config: \"iterator\"\n",
            "    local-zone: \"unbound.example.\" static\n",
            "    local-data: \"unbound.example. 120 IN SOA ns1.unbound.example. hm.unbound.example. 1 3600 900 1209600 60\"\n",
            "    local-data: \"www.unbound.example. 120 IN A 198.51.100.77\"\n\n",
            "remote-control:\n",
            "    control-enable: no\n",
        ),
        d = dir.path.display(),
        pid = pid_path.display(),
        log = log_path.display(),
        port = port,
    );
    let conf_path = dir.write("unbound.conf", &conf);
    let stdout_log = dir.track("unbound-stdout.log");
    let mut cmd = Command::new("/usr/sbin/unbound");
    cmd.args(["-d", "-c"]).arg(&conf_path);
    ChildGuard::spawn(&mut cmd, stdout_log)
}

async fn assert_tcp_pipelining_and_tc_fallback(label: &str, addr: SocketAddr) {
    // 1. Pipelined persistent TCP queries via dnsr-net TcpTransport.
    let tcp = TcpTransport::new(TransportLimits::DEFAULT);
    let q1 = ExchangeRequest::new(
        build_query(0x2001, "www.interop.example.", RecordType::A, false),
        addr,
        Duration::from_secs(2),
        TransportProtocol::Tcp,
    );
    let q2 = ExchangeRequest::new(
        build_query(0x2002, "leaf.ent.interop.example.", RecordType::A, false),
        addr,
        Duration::from_secs(2),
        TransportProtocol::Tcp,
    );
    let q3 = ExchangeRequest::new(
        build_query(0x2003, "big.interop.example.", RecordType::TXT, false),
        addr,
        Duration::from_secs(2),
        TransportProtocol::Tcp,
    );
    let (r1, r2, r3) = tokio::join!(tcp.exchange(&q1), tcp.exchange(&q2), tcp.exchange(&q3));
    let w1 = r1.unwrap().wire;
    let w2 = r2.unwrap().wire;
    let w3 = r3.unwrap().wire;
    let v1 = MessageView::parse(&w1, ResourceLimits::DEFAULT).unwrap();
    let v2 = MessageView::parse(&w2, ResourceLimits::DEFAULT).unwrap();
    let v3 = MessageView::parse(&w3, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        v1.header().flags.rcode(),
        ResponseCode::NOERROR,
        "{label} tcp q1"
    );
    assert_eq!(
        v2.header().flags.rcode(),
        ResponseCode::NOERROR,
        "{label} tcp q2"
    );
    assert_eq!(v3.answers().count(), 25, "{label} tcp q3 TXT count");

    // 2. Non-EDNS UDP query triggers TC=1 -> automatic TCP fallback in Client.
    let mut ccfg = ClientConfig::new(addr);
    ccfg.mode = QueryMode::UdpWithTcpFallback;
    ccfg.edns_udp_payload_size = None;
    ccfg.recursion_desired = false;
    ccfg.timeout = Duration::from_secs(2);
    let client = Client::new(ccfg);
    let big = Name::from_presentation("big.interop.example.").unwrap();
    let resp = client
        .query_with_id(0x3001, &big, RecordType::TXT, RecordClass::IN)
        .await
        .unwrap();
    assert_eq!(
        resp.protocol,
        TransportProtocol::Tcp,
        "{label} must fall back to TCP"
    );
    assert_eq!(
        client.stats().tcp_fallbacks,
        1,
        "{label} tcp_fallbacks counter"
    );
    let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(view.answers().count(), 25, "{label} fallback TXT count");
}

#[tokio::test]
#[ignore = "requires installed Knot DNS (knotd) and NSD (nsd)"]
async fn interop_tcp_pipelining_and_tc_fallback_vs_knot_and_nsd() {
    let origin = "interop.example.";
    let ztext = large_zone_text(origin);

    let mut knot_dir = TempDirGuard::create("knot-trans");
    let knot_port = free_loopback_port();
    let mut knot = start_knot(&mut knot_dir, knot_port, origin, &ztext, false);
    let knot_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, knot_port));
    wait_ready(
        &mut knot,
        knot_addr,
        "www.interop.example.",
        RecordType::A,
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;

    let mut nsd_dir = TempDirGuard::create("nsd-trans");
    let nsd_port = free_loopback_port();
    let mut nsd = start_nsd(&mut nsd_dir, nsd_port, origin, &ztext, false);
    let nsd_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, nsd_port));
    wait_ready(
        &mut nsd,
        nsd_addr,
        "www.interop.example.",
        RecordType::A,
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;

    assert_tcp_pipelining_and_tc_fallback("Knot", knot_addr).await;
    assert_tcp_pipelining_and_tc_fallback("NSD", nsd_addr).await;
}

#[tokio::test]
#[ignore = "requires installed BIND 9 (named) and writable BIND_WORKDIR under /var/cache/bind"]
async fn interop_tcp_pipelining_and_tc_fallback_vs_bind() {
    let origin = "interop.example.";
    let ztext = large_zone_text(origin);

    let mut bind_dir = TempDirGuard::from_env_or_temp("BIND_WORKDIR", "bind-trans");
    let bind_port = free_loopback_port();
    let mut bind = start_bind(&mut bind_dir, bind_port, origin, &ztext);
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, bind_port));
    wait_ready(
        &mut bind,
        bind_addr,
        "www.interop.example.",
        RecordType::A,
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;

    assert_tcp_pipelining_and_tc_fallback("BIND", bind_addr).await;
}

#[tokio::test]
#[ignore = "requires installed Knot DNS (knotd) and NSD (nsd)"]
async fn interop_axfr_and_tsig_vs_knot_and_nsd() {
    let origin = "xfer.example.";
    let ztext = large_zone_text(origin);
    let origin_name = Name::from_presentation(origin).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let good_key = TsigKey::new(
        Name::from_presentation(TSIG_KEY_NAME).unwrap(),
        TsigAlgorithm::HmacSha256,
        TSIG_SECRET_BYTES.to_vec(),
    )
    .unwrap();
    let bad_key = TsigKey::new(
        Name::from_presentation(TSIG_KEY_NAME).unwrap(),
        TsigAlgorithm::HmacSha256,
        b"wrong-secret-key-for-interop-0".to_vec(),
    )
    .unwrap();

    let mut knot_dir = TempDirGuard::create("knot-axfr");
    let knot_port = free_loopback_port();
    let mut knot = start_knot(&mut knot_dir, knot_port, origin, &ztext, true);
    let knot_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, knot_port));
    wait_ready(
        &mut knot,
        knot_addr,
        "www.xfer.example.",
        RecordType::A,
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;

    let mut nsd_dir = TempDirGuard::create("nsd-axfr");
    let nsd_port = free_loopback_port();
    let mut nsd = start_nsd(&mut nsd_dir, nsd_port, origin, &ztext, true);
    let nsd_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, nsd_port));
    wait_ready(
        &mut nsd,
        nsd_addr,
        "www.xfer.example.",
        RecordType::A,
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;

    for (label, addr) in [("Knot", knot_addr), ("NSD", nsd_addr)] {
        // Valid TSIG-authenticated AXFR succeeds and transfers full zone.
        let res = axfr_fetch(
            addr,
            &origin_name,
            RecordClass::IN,
            Duration::from_secs(3),
            AxfrLimits::default(),
            1,
            now,
            Some((&good_key, 300)),
        )
        .await;
        assert!(res.is_ok(), "{label} TSIG AXFR failed: {:?}", res.err());
        let snap = res.unwrap();
        assert_eq!(snap.origin(), &origin_name, "{label} origin");
        assert_eq!(snap.generation().serial.to_u32(), 42, "{label} SOA serial");
        let www = Name::from_presentation("www.xfer.example.").unwrap();
        assert!(snap.find_node(&www).is_some(), "{label} missing www node");
        let big = Name::from_presentation("big.xfer.example.").unwrap();
        let big_node = snap.find_node(&big).expect("big node present");
        let txt_rrset = big_node
            .rrset(RecordType::TXT)
            .expect("big TXT RRset present");
        assert_eq!(txt_rrset.len(), 25, "{label} big TXT record count");

        // Wrong TSIG secret must be rejected.
        let bad = axfr_fetch(
            addr,
            &origin_name,
            RecordClass::IN,
            Duration::from_secs(3),
            AxfrLimits::default(),
            2,
            now,
            Some((&bad_key, 300)),
        )
        .await;
        assert!(bad.is_err(), "{label} must reject wrong TSIG secret");
    }
}

#[tokio::test]
#[ignore = "requires installed Knot DNS (knotd) and NSD (nsd)"]
async fn interop_wildcard_ent_and_glue_parity_vs_knot_and_nsd() {
    let origin = "parity.example.";
    let ztext = large_zone_text(origin);

    let dnsr_dir = TempDirGuard::create("dnsr-parity");
    std::fs::write(dnsr_dir.path.join("parity.zone"), &ztext).unwrap();
    let cfg = parse_config_str(
        r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[[views]]
name = "default"
default = true
[[views.zones]]
origin = "parity.example."
file = "parity.zone"
"#,
        &dnsr_dir.path,
    )
    .unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let dnsr_addr = runtime.local_udp_addrs()[0];

    let mut knot_dir = TempDirGuard::create("knot-parity");
    let knot_port = free_loopback_port();
    let mut knot = start_knot(&mut knot_dir, knot_port, origin, &ztext, false);
    let knot_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, knot_port));
    wait_ready(
        &mut knot,
        knot_addr,
        "www.parity.example.",
        RecordType::A,
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;

    let mut nsd_dir = TempDirGuard::create("nsd-parity");
    let nsd_port = free_loopback_port();
    let mut nsd = start_nsd(&mut nsd_dir, nsd_port, origin, &ztext, false);
    let nsd_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, nsd_port));
    wait_ready(
        &mut nsd,
        nsd_addr,
        "www.parity.example.",
        RecordType::A,
        Ipv4Addr::new(192, 0, 2, 10),
    )
    .await;

    let cases = [
        (
            "abc.wild.parity.example.",
            RecordType::TXT,
            ResponseCode::NOERROR,
            true,
            1usize,
            0usize,
        ),
        (
            "ent.parity.example.",
            RecordType::A,
            ResponseCode::NOERROR,
            true,
            0usize,
            0usize,
        ),
        (
            "missing.parity.example.",
            RecordType::A,
            ResponseCode::NXDOMAIN,
            true,
            0usize,
            0usize,
        ),
        (
            "host.sub.parity.example.",
            RecordType::A,
            ResponseCode::NOERROR,
            false,
            0usize,
            2usize,
        ),
    ];

    for (label, addr) in [("dnsr", dnsr_addr), ("Knot", knot_addr), ("NSD", nsd_addr)] {
        let mut ccfg = ClientConfig::new(addr);
        ccfg.mode = QueryMode::UdpOnly;
        ccfg.recursion_desired = false;
        ccfg.timeout = Duration::from_secs(2);
        let client = Client::new(ccfg);

        for (qname, qtype, exp_rcode, exp_aa, exp_ans, min_glue) in cases {
            let name = Name::from_presentation(qname).unwrap();
            let resp = client
                .query_with_id(0x4001, &name, qtype, RecordClass::IN)
                .await
                .unwrap();
            let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(
                view.header().flags.rcode(),
                exp_rcode,
                "{label} {qname} rcode"
            );
            assert_eq!(
                view.header().flags.is_authoritative(),
                exp_aa,
                "{label} {qname} AA"
            );
            assert_eq!(view.answers().count(), exp_ans, "{label} {qname} answers");
            if min_glue > 0 {
                let has_in_domain = view
                    .additionals()
                    .any(|rr| rr.rdata() == RDataRef::A(Ipv4Addr::new(198, 51, 100, 5)));
                let has_sibling = view
                    .additionals()
                    .any(|rr| rr.rdata() == RDataRef::A(Ipv4Addr::new(203, 0, 113, 5)));
                assert!(has_in_domain, "{label} missing in-domain glue");
                assert!(has_sibling, "{label} missing sibling glue");
            }
        }
    }

    runtime.shutdown().await;
}

async fn assert_forwarding_and_negative_cache<G>(upstream_port: u16, upstream_guard: G) {
    let dnsr_dir = TempDirGuard::create("dnsr-fwd");
    let toml = format!(
        "schema_version = 1\n\
         [listeners]\n\
         udp = [\"127.0.0.1:0\"]\n\
         tcp = [\"127.0.0.1:0\"]\n\
         [forwarding]\n\
         upstreams = [\"127.0.0.1:{upstream_port}\"]\n\
         timeout_ms = 1000\n\
         cache_max_entries = 1000\n\
         [access_control]\n\
         unmatched_client_policy = \"allow_forwarding\"\n"
    );
    let cfg = parse_config_str(&toml, &dnsr_dir.path).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let dnsr_addr = runtime.local_udp_addrs()[0];

    let mut ccfg = ClientConfig::new(dnsr_addr);
    ccfg.mode = QueryMode::UdpOnly;
    ccfg.timeout = Duration::from_secs(2);
    ccfg.max_udp_retries = 0;
    let client = Client::new(ccfg);

    let www = Name::from_presentation("www.unbound.example.").unwrap();
    let nx = Name::from_presentation("missing.unbound.example.").unwrap();

    // 1. Cold queries populate positive and RFC 2308 negative cache via live upstream.
    let r_pos = client
        .query_with_id(0x5001, &www, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    let v_pos = MessageView::parse(&r_pos.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_pos.header().flags.rcode(), ResponseCode::NOERROR);
    assert!(
        v_pos
            .answers()
            .any(|rr| rr.rdata() == RDataRef::A(Ipv4Addr::new(198, 51, 100, 77)))
    );

    let r_nx = client
        .query_with_id(0x5002, &nx, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    let v_nx = MessageView::parse(&r_nx.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_nx.header().flags.rcode(), ResponseCode::NXDOMAIN);

    let r_nd = client
        .query_with_id(0x5003, &www, RecordType::AAAA, RecordClass::IN)
        .await
        .unwrap();
    let v_nd = MessageView::parse(&r_nd.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_nd.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(v_nd.answers().count(), 0);

    // 2. Stop upstream completely; warm positive & negative cache hits MUST still succeed.
    drop(upstream_guard);

    let r_pos2 = client
        .query_with_id(0x5004, &www, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    let v_pos2 = MessageView::parse(&r_pos2.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_pos2.header().flags.rcode(), ResponseCode::NOERROR);
    assert!(
        v_pos2
            .answers()
            .any(|rr| rr.rdata() == RDataRef::A(Ipv4Addr::new(198, 51, 100, 77)))
    );

    let r_nx2 = client
        .query_with_id(0x5005, &nx, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    let v_nx2 = MessageView::parse(&r_nx2.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_nx2.header().flags.rcode(), ResponseCode::NXDOMAIN);

    let r_nd2 = client
        .query_with_id(0x5006, &www, RecordType::AAAA, RecordClass::IN)
        .await
        .unwrap();
    let v_nd2 = MessageView::parse(&r_nd2.wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v_nd2.header().flags.rcode(), ResponseCode::NOERROR);
    assert_eq!(v_nd2.answers().count(), 0);

    runtime.shutdown().await;
}

#[tokio::test]
#[ignore = "requires installed Knot DNS (knotd)"]
async fn interop_forwarding_and_negative_cache_vs_knot() {
    let origin = "unbound.example.";
    let ztext = "$ORIGIN unbound.example.\n\
                 $TTL 120\n\
                 @ IN SOA ns1.unbound.example. hm.unbound.example. 1 3600 900 1209600 60\n\
                 @ IN NS ns1.unbound.example.\n\
                 ns1 IN A 192.0.2.1\n\
                 www IN A 198.51.100.77\n";
    let mut knot_dir = TempDirGuard::create("knot-fwd");
    let knot_port = free_loopback_port();
    let mut knot = start_knot(&mut knot_dir, knot_port, origin, ztext, false);
    let knot_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, knot_port));
    wait_ready(
        &mut knot,
        knot_addr,
        "www.unbound.example.",
        RecordType::A,
        Ipv4Addr::new(198, 51, 100, 77),
    )
    .await;

    assert_forwarding_and_negative_cache(knot_port, knot).await;
}

#[tokio::test]
#[ignore = "requires installed Unbound (unbound) and writable UNBOUND_WORKDIR under /var/lib/unbound"]
async fn interop_forwarding_and_negative_cache_vs_unbound() {
    let mut unbound_dir = TempDirGuard::from_env_or_temp("UNBOUND_WORKDIR", "unbound-fwd");
    let unbound_port = free_loopback_port();
    let mut unbound_guard = start_unbound(&mut unbound_dir, unbound_port);
    let unbound_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, unbound_port));
    wait_ready(
        &mut unbound_guard,
        unbound_addr,
        "www.unbound.example.",
        RecordType::A,
        Ipv4Addr::new(198, 51, 100, 77),
    )
    .await;

    assert_forwarding_and_negative_cache(unbound_port, unbound_guard).await;
}
