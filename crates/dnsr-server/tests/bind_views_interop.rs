//! Live differential interoperability suite comparing installed BIND 9 (`named`) views against
//! `dnsr` views over real loopback UDP sockets (`IP_PKTINFO` wildcard listener on Linux).
//!
//! Marked `#[ignore]` so standard CI runs without external DNS daemons. Run explicitly with:
//! `cargo nextest run -p dnsr-server --test bind_views_interop --run-ignored all --locked`
//!
//! On Ubuntu hosts with AppArmor confining `named`, set `BIND_WORKDIR` (under `/var/cache/bind`);
//! all generated files are cleaned on exit.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RDataRef, RecordClass, RecordType,
    ResourceLimits, ResponseCode, WireWriter,
};
use dnsr_server::{DnsRuntime, SimulationRequest, parse_config_str};

const STAFF_KEY_NAME: &str = "staff-key.";
const STAFF_SECRET_B64: &str = "c2VjcmV0LWtleS1mb3ItaW50ZXJvcC0xMjM0NTY=";
const STAFF_SECRET_BYTES: &[u8] = b"secret-key-for-interop-123456";

struct TempDirGuard {
    path: PathBuf,
    remove_dir: bool,
    tracked_files: Vec<PathBuf>,
}

impl TempDirGuard {
    fn from_env_or_temp(env_key: &str, tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os(env_key)
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let path = base.join(format!(
            "dnsr-bind-views-{tag}-{}-{}",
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

fn detect_secondary_local_ipv4() -> Ipv4Addr {
    // BIND 9 (`named`) enumerates interface addresses via getifaddrs() and ignores unconfigured
    // loopback aliases such as `127.0.0.2`. Prefer a real local global-scope IPv4 interface
    // address so both BIND 9 and dnsr's wildcard `IP_PKTINFO` listener bind two distinct IPs.
    if let Ok(out) = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "scope", "global"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(cidr) = line.split_whitespace().nth(3)
                && let Some(ip_str) = cidr.split('/').next()
                && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
            {
                return ip;
            }
        }
    }
    Ipv4Addr::new(127, 0, 0, 2)
}

fn free_dual_port(dest2: Ipv4Addr) -> u16 {
    for _ in 0..32 {
        let udp1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp1.local_addr().unwrap().port();
        if UdpSocket::bind(SocketAddr::from((dest2, port))).is_ok()
            && TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).is_ok()
            && TcpListener::bind(SocketAddr::from((dest2, port))).is_ok()
        {
            return port;
        }
    }
    let sock = TcpListener::bind("127.0.0.1:0").unwrap();
    sock.local_addr().unwrap().port()
}

fn zone_text(origin: &str, apex_ip: &str) -> String {
    format!(
        "$ORIGIN {origin}\n\
         $TTL 300\n\
         @ IN SOA ns1.{origin} hm.{origin} 1 3600 600 86400 300\n\
         @ IN NS ns1.{origin}\n\
         ns1 IN A 127.0.0.1\n\
         @ IN A {apex_ip}\n\
         www IN A {apex_ip}\n"
    )
}

#[derive(Debug, PartialEq, Eq)]
struct AnswerSummary {
    rcode: ResponseCode,
    aa: bool,
    ips: Vec<Ipv4Addr>,
}

fn send_connected_udp(
    target: SocketAddr,
    qname: &str,
    qtype: RecordType,
    rd: bool,
    tsig: Option<(&TsigKey, u64)>,
) -> AnswerSummary {
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.connect(target).unwrap();

    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x5A5B,
        HeaderFlags::query(rd),
        false,
    )
    .unwrap();
    mb.push_question(&Question::new(
        Name::from_presentation(qname).unwrap(),
        qtype,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = mb.finish().unwrap();
    let wire = if let Some((key, now)) = tsig {
        let mut signed = vec![0u8; 1024];
        let (slen, _) = sign_message(&buf[..qlen], key, now, 300, None, &mut signed).unwrap();
        signed.truncate(slen);
        signed
    } else {
        buf[..qlen].to_vec()
    };

    sock.send(&wire).unwrap();
    let mut rbuf = [0u8; 2048];
    let n = sock.recv(&mut rbuf).unwrap();
    let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT).unwrap();
    let mut ips: Vec<Ipv4Addr> = view
        .answers()
        .filter_map(|rr| match rr.rdata() {
            RDataRef::A(ip) => Some(ip),
            _ => None,
        })
        .collect();
    ips.sort();
    AnswerSummary {
        rcode: view.header().flags.rcode(),
        aa: view.header().flags.is_authoritative(),
        ips,
    }
}

fn start_bind_views(dir: &mut TempDirGuard, port: u16, dest2: Ipv4Addr) -> ChildGuard {
    let common_zone = dir.write(
        "common.zone",
        &zone_text("common.corp.example.", "192.0.2.50"),
    );
    let staff_zone = dir.write(
        "portal-staff.zone",
        &zone_text("portal.corp.example.", "10.20.1.20"),
    );
    let campus_zone = dir.write(
        "portal-campus.zone",
        &zone_text("portal.corp.example.", "10.10.1.20"),
    );
    let rd_zone = dir.write(
        "portal-rd.zone",
        &zone_text("portal.corp.example.", "10.30.1.20"),
    );
    let pub_zone = dir.write(
        "portal-public.zone",
        &zone_text("portal.corp.example.", "203.0.113.10"),
    );

    let pid_path = dir.track("named.pid");
    let session_path = dir.track("session.key");
    let dump_path = dir.track("named_dump.db");
    let stats_path = dir.track("named.stats");
    let memstats_path = dir.track("named.memstats");

    let conf = format!(
        r#"
key "{STAFF_KEY_NAME}" {{
  algorithm hmac-sha256;
  secret "{STAFF_SECRET_B64}";
}};
options {{
  directory "{d}";
  pid-file "{pid}";
  session-keyfile "{sess}";
  dump-file "{dump}";
  statistics-file "{stats}";
  memstatistics-file "{mem}";
  listen-on port {port} {{ 127.0.0.1; {dest2}; }};
  listen-on-v6 {{ none; }};
  allow-query {{ 127.0.0.1; {dest2}; }};
  recursion no;
  minimal-responses yes;
  dnssec-validation no;
  notify no;
}};
controls {{}};
logging {{ channel err_ch {{ stderr; severity warning; }}; category default {{ err_ch; }}; }};
view "staff-tsig" {{
  match-clients {{ key "{STAFF_KEY_NAME}"; }};
  zone "common.corp.example." IN {{ type primary; file "{common}"; }};
  zone "portal.corp.example." IN {{ type primary; file "{staff}"; }};
}};
view "campus-dest" {{
  match-destinations {{ {dest2}; }};
  zone "common.corp.example." IN {{ type primary; file "{common}"; }};
  zone "portal.corp.example." IN {{ type primary; file "{campus}"; }};
}};
view "recursive-rd" {{
  match-recursive-only yes;
  zone "common.corp.example." IN {{ type primary; file "{common}"; }};
  zone "portal.corp.example." IN {{ type primary; file "{rd}"; }};
}};
view "public" {{
  match-clients {{ any; }};
  zone "common.corp.example." IN {{ type primary; file "{common}"; }};
  zone "portal.corp.example." IN {{ type primary; file "{pub_z}"; }};
}};
"#,
        d = dir.path.display(),
        pid = pid_path.display(),
        sess = session_path.display(),
        dump = dump_path.display(),
        stats = stats_path.display(),
        mem = memstats_path.display(),
        common = common_zone.display(),
        staff = staff_zone.display(),
        campus = campus_zone.display(),
        rd = rd_zone.display(),
        pub_z = pub_zone.display(),
    );
    let conf_path = dir.write("named-views.conf", &conf);
    let log_path = dir.track("named-views.log");
    let mut cmd = Command::new("/usr/sbin/named");
    cmd.args(["-g", "-n", "1", "-c"]).arg(&conf_path);
    ChildGuard::spawn(&mut cmd, log_path)
}

fn wait_bind_ready(guard: &mut ChildGuard, addr: SocketAddr, expected_ip: Ipv4Addr) {
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x0102,
        HeaderFlags::query(false),
        false,
    )
    .unwrap();
    mb.push_question(&Question::new(
        Name::from_presentation("portal.corp.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = mb.finish().unwrap();
    let mut rbuf = [0u8; 2048];
    let mut ready = false;
    for _ in 0..50 {
        assert!(
            guard.is_running(),
            "BIND 9 exited prematurely:\n{}",
            guard.read_log()
        );
        let _ = sock.send_to(&buf[..qlen], addr);
        if let Ok((n, _)) = sock.recv_from(&mut rbuf)
            && let Ok(view) = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT)
            && view.header().flags.rcode() == ResponseCode::NOERROR
            && view
                .answers()
                .any(|rr| rr.rdata() == RDataRef::A(expected_ip))
        {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        ready,
        "BIND 9 views server did not become ready at {addr}\nlog:\n{}",
        guard.read_log()
    );
}

async fn start_dnsr_views(
    dir: &mut TempDirGuard,
    dest2: Ipv4Addr,
) -> (DnsRuntime, SocketAddr, SocketAddr) {
    dir.write(
        "common.zone",
        &zone_text("common.corp.example.", "192.0.2.50"),
    );
    dir.write(
        "portal-staff.zone",
        &zone_text("portal.corp.example.", "10.20.1.20"),
    );
    dir.write(
        "portal-campus.zone",
        &zone_text("portal.corp.example.", "10.10.1.20"),
    );
    dir.write(
        "portal-rd.zone",
        &zone_text("portal.corp.example.", "10.30.1.20"),
    );
    dir.write(
        "portal-public.zone",
        &zone_text("portal.corp.example.", "203.0.113.10"),
    );

    #[cfg(target_os = "linux")]
    let udp_listeners = String::from(r#"["0.0.0.0:0"]"#);
    #[cfg(not(target_os = "linux"))]
    let udp_listeners = format!(r#"["127.0.0.1:0", "{dest2}:0"]"#);

    let toml = format!(
        r#"
schema_version = 1

[listeners]
udp = {udp_listeners}
tcp = ["127.0.0.1:0"]

[[zone_sets.common]]
origin = "common.corp.example."
file = "common.zone"

[[tsig_keys]]
name = "{STAFF_KEY_NAME}"
algorithm = "hmac-sha256"
secret_b64 = "{STAFF_SECRET_B64}"

[[views]]
name = "staff-tsig"
match_tsig_keys = ["{STAFF_KEY_NAME}"]
zone_sets = ["common"]

[[views.zones]]
origin = "portal.corp.example."
file = "portal-staff.zone"

[[views]]
name = "campus-dest"
match_destinations = ["{dest2}/32"]
zone_sets = ["common"]

[[views.zones]]
origin = "portal.corp.example."
file = "portal-campus.zone"

[[views]]
name = "recursive-rd"
match_recursive_only = true
zone_sets = ["common"]

[[views.zones]]
origin = "portal.corp.example."
file = "portal-rd.zone"

[[views]]
name = "public"
default = true
zone_sets = ["common"]

[[views.zones]]
origin = "portal.corp.example."
file = "portal-public.zone"
"#
    );
    let rt = DnsRuntime::start(parse_config_str(&toml, &dir.path).unwrap())
        .await
        .unwrap();
    #[cfg(target_os = "linux")]
    let (dnsr_1, dnsr_2) = {
        let port = rt.local_udp_addrs()[0].port();
        (
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((dest2, port)),
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (dnsr_1, dnsr_2) = {
        let addrs = rt.local_udp_addrs();
        let a1 = *addrs
            .iter()
            .find(|a| a.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap();
        let a2 = *addrs.iter().find(|a| a.ip() == IpAddr::V4(dest2)).unwrap();
        (a1, a2)
    };
    (rt, dnsr_1, dnsr_2)
}

#[tokio::test]
#[ignore = "requires installed BIND 9 (named)"]
async fn interop_bind_views_match_dnsr_across_tsig_destination_rd_and_default() {
    let mut bind_dir = TempDirGuard::from_env_or_temp("BIND_WORKDIR", "parity-bind");
    let mut dnsr_dir = TempDirGuard::from_env_or_temp("DNSR_BIND_VIEWS_TMP", "parity-dnsr");
    let dest2 = detect_secondary_local_ipv4();
    let bind_port = free_dual_port(dest2);
    let bind_1 = SocketAddr::from((Ipv4Addr::LOCALHOST, bind_port));
    let bind_2 = SocketAddr::from((dest2, bind_port));
    let mut bind = start_bind_views(&mut bind_dir, bind_port, dest2);
    wait_bind_ready(&mut bind, bind_1, Ipv4Addr::new(203, 0, 113, 10));
    wait_bind_ready(&mut bind, bind_2, Ipv4Addr::new(10, 10, 1, 20));

    let (rt, dnsr_1, dnsr_2) = start_dnsr_views(&mut dnsr_dir, dest2).await;
    let staff_key = TsigKey::new(
        Name::from_presentation(STAFF_KEY_NAME).unwrap(),
        TsigAlgorithm::HmacSha256,
        STAFF_SECRET_BYTES.to_vec(),
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    type ParityCase<'a> = (
        &'a str,
        bool,
        bool,
        bool,
        RecordType,
        ResponseCode,
        &'a [Ipv4Addr],
    );
    let cases: &[ParityCase<'_>] = &[
        // Signed staff-key TSIG -> staff-tsig view
        (
            "portal.corp.example.",
            false,
            false,
            true,
            RecordType::A,
            ResponseCode::NOERROR,
            &[Ipv4Addr::new(10, 20, 1, 20)],
        ),
        (
            "common.corp.example.",
            false,
            false,
            true,
            RecordType::A,
            ResponseCode::NOERROR,
            &[Ipv4Addr::new(192, 0, 2, 50)],
        ),
        // Destination 127.0.0.2 -> campus-dest view
        (
            "portal.corp.example.",
            true,
            false,
            false,
            RecordType::A,
            ResponseCode::NOERROR,
            &[Ipv4Addr::new(10, 10, 1, 20)],
        ),
        (
            "common.corp.example.",
            true,
            false,
            false,
            RecordType::A,
            ResponseCode::NOERROR,
            &[Ipv4Addr::new(192, 0, 2, 50)],
        ),
        // RD=1 on 127.0.0.1 -> recursive-rd view
        (
            "portal.corp.example.",
            false,
            true,
            false,
            RecordType::A,
            ResponseCode::NOERROR,
            &[Ipv4Addr::new(10, 30, 1, 20)],
        ),
        (
            "common.corp.example.",
            false,
            true,
            false,
            RecordType::A,
            ResponseCode::NOERROR,
            &[Ipv4Addr::new(192, 0, 2, 50)],
        ),
        // RD=0 on 127.0.0.1 -> public default view
        (
            "portal.corp.example.",
            false,
            false,
            false,
            RecordType::A,
            ResponseCode::NOERROR,
            &[Ipv4Addr::new(203, 0, 113, 10)],
        ),
        (
            "common.corp.example.",
            false,
            false,
            false,
            RecordType::A,
            ResponseCode::NOERROR,
            &[Ipv4Addr::new(192, 0, 2, 50)],
        ),
        // NXDOMAIN and NODATA parity across views
        (
            "missing.portal.corp.example.",
            false,
            false,
            true,
            RecordType::A,
            ResponseCode::NXDOMAIN,
            &[],
        ),
        (
            "missing.portal.corp.example.",
            true,
            false,
            false,
            RecordType::A,
            ResponseCode::NXDOMAIN,
            &[],
        ),
        (
            "missing.portal.corp.example.",
            false,
            true,
            false,
            RecordType::A,
            ResponseCode::NXDOMAIN,
            &[],
        ),
        (
            "missing.portal.corp.example.",
            false,
            false,
            false,
            RecordType::A,
            ResponseCode::NXDOMAIN,
            &[],
        ),
        (
            "portal.corp.example.",
            false,
            false,
            true,
            RecordType::AAAA,
            ResponseCode::NOERROR,
            &[],
        ),
        (
            "portal.corp.example.",
            true,
            false,
            false,
            RecordType::AAAA,
            ResponseCode::NOERROR,
            &[],
        ),
        (
            "portal.corp.example.",
            false,
            false,
            false,
            RecordType::AAAA,
            ResponseCode::NOERROR,
            &[],
        ),
    ];

    for &(qname, use_dest2, rd, use_tsig, qtype, expected_rcode, expected_ips) in cases {
        let bind_addr = if use_dest2 { bind_2 } else { bind_1 };
        let dnsr_addr = if use_dest2 { dnsr_2 } else { dnsr_1 };
        let tsig = use_tsig.then_some((&staff_key, now));
        let bind_res = send_connected_udp(bind_addr, qname, qtype, rd, tsig);
        let dnsr_res = send_connected_udp(dnsr_addr, qname, qtype, rd, tsig);
        assert_eq!(
            dnsr_res, bind_res,
            "mismatch vs BIND 9 for qname={qname} qtype={qtype:?} dest2={use_dest2} rd={rd} tsig={use_tsig}"
        );
        assert_eq!(dnsr_res.rcode, expected_rcode);
        assert!(dnsr_res.aa);
        assert_eq!(dnsr_res.ips.as_slice(), expected_ips);
    }

    rt.shutdown().await;
    drop(bind);
}

#[tokio::test]
#[ignore = "requires installed BIND 9 (named)"]
async fn interop_bind_views_policy_and_override_parity() {
    let mut bind_dir = TempDirGuard::from_env_or_temp("BIND_WORKDIR", "override-bind");
    let mut dnsr_dir = TempDirGuard::from_env_or_temp("DNSR_BIND_VIEWS_TMP", "override-dnsr");
    let dest2 = detect_secondary_local_ipv4();
    let bind_port = free_dual_port(dest2);
    let bind_1 = SocketAddr::from((Ipv4Addr::LOCALHOST, bind_port));
    let bind_2 = SocketAddr::from((dest2, bind_port));
    let mut bind = start_bind_views(&mut bind_dir, bind_port, dest2);
    wait_bind_ready(&mut bind, bind_1, Ipv4Addr::new(203, 0, 113, 10));
    wait_bind_ready(&mut bind, bind_2, Ipv4Addr::new(10, 10, 1, 20));

    let (rt, dnsr_1, dnsr_2) = start_dnsr_views(&mut dnsr_dir, dest2).await;
    let staff_key = TsigKey::new(
        Name::from_presentation(STAFF_KEY_NAME).unwrap(),
        TsigAlgorithm::HmacSha256,
        STAFF_SECRET_BYTES.to_vec(),
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    type OverrideCheck<'a> = (&'a str, IpAddr, bool, Option<&'a str>, &'a str, &'a str);
    let checks: &[OverrideCheck<'_>] = &[
        (
            "staff-tsig",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            Some(STAFF_KEY_NAME),
            "portal.corp.example.",
            "10.20.1.20",
        ),
        (
            "staff-tsig",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            Some(STAFF_KEY_NAME),
            "common.corp.example.",
            "192.0.2.50",
        ),
        (
            "campus-dest",
            IpAddr::V4(dest2),
            false,
            None,
            "portal.corp.example.",
            "10.10.1.20",
        ),
        (
            "recursive-rd",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            true,
            None,
            "portal.corp.example.",
            "10.30.1.20",
        ),
        (
            "public",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            None,
            "portal.corp.example.",
            "203.0.113.10",
        ),
    ];

    for &(expected_view, dst_ip, rd, tsig_name, qname, expected_ip) in checks {
        let sim = rt.simulate_query(&SimulationRequest {
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            destination_ip: Some(dst_ip),
            qname: Name::from_presentation(qname).unwrap(),
            qtype: RecordType::A,
            transport: String::from("udp"),
            rd,
            tsig_key: tsig_name.map(|n| Name::from_presentation(n).unwrap()),
        });
        assert_eq!(sim.matched_view.as_deref(), Some(expected_view));
        assert_eq!(sim.rcode, "NOERROR");
        assert_eq!(sim.answers, vec![expected_ip]);

        let use_dest2 = dst_ip == IpAddr::V4(dest2);
        let tsig = tsig_name.map(|_| (&staff_key, now));
        let bind_res = send_connected_udp(
            if use_dest2 { bind_2 } else { bind_1 },
            qname,
            RecordType::A,
            rd,
            tsig,
        );
        let dnsr_res = send_connected_udp(
            if use_dest2 { dnsr_2 } else { dnsr_1 },
            qname,
            RecordType::A,
            rd,
            tsig,
        );
        let expected_v4: Ipv4Addr = expected_ip.parse().unwrap();
        assert_eq!(bind_res.ips, vec![expected_v4]);
        assert_eq!(dnsr_res, bind_res);
    }

    rt.shutdown().await;
    drop(bind);
}
