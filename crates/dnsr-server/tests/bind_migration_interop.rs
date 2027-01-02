//! Live differential BIND 9 migration interoperability suite: audits a multi-file BIND 9
//! `named.conf` bundle with `audit_bind_bundle`, launches real BIND 9 (`named`) on the original
//! config and real `dnsr` (`DnsRuntime`) directly from `report.starter_toml`, and asserts 100%
//! identical live UDP answers across CIDR, TSIG, shared zones, overrides, and NXDOMAIN.
//!
//! Marked `#[ignore]` so standard CI runs without external DNS daemons. Run explicitly with:
//! `cargo nextest run -p dnsr-server --test bind_migration_interop --run-ignored all --locked`
//!
//! On Ubuntu hosts with AppArmor confining `named`, set `BIND_WORKDIR` (under `/var/cache/bind`);
//! all generated files are cleaned on exit.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_dnssec::{TsigAlgorithm, TsigKey, sign_message};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RDataRef, RecordClass, RecordType,
    ResourceLimits, ResponseCode, WireWriter,
};
use dnsr_server::{
    BindAuditOptions, DnsRuntime, MigrationAssuranceLevel, audit_bind_bundle, parse_config_str,
};

const OPS_KEY_NAME: &str = "ops-key.";
const OPS_SECRET_B64: &str = "b3BzLW1pZ3JhdGlvbi1pbnRlcm9wLTEyMzQ1Ng==";
const OPS_SECRET_BYTES: &[u8] = b"ops-migration-interop-123456";

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn from_env_or_temp(env_key: &str, tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os(env_key)
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let path = base.join(format!(
            "dnsr-mig-interop-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write(&self, rel: &str, contents: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&full, contents).unwrap();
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
            .and_then(|c| c.try_wait().ok())
            .flatten()
            .is_none()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn free_port_v4() -> u16 {
    let tcp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    tcp.local_addr().unwrap().port()
}

fn zone_file(origin: &str, www_ip: &str) -> String {
    format!(
        "$ORIGIN {origin}\n\
         $TTL 300\n\
         @ IN SOA ns1.{origin} hm.{origin} 1 3600 600 86400 300\n\
         @ IN NS ns1.{origin}\n\
         ns1 IN A 192.0.2.1\n\
         www IN A {www_ip}\n"
    )
}

fn query_udp(
    server: SocketAddr,
    src_ip: Ipv4Addr,
    qname: &str,
    tsig: Option<&TsigKey>,
) -> (ResponseCode, Option<Ipv4Addr>) {
    let sock = UdpSocket::bind(SocketAddr::from((src_ip, 0))).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x4242,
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
    sock.send_to(&wire, server).unwrap();
    let mut rbuf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut rbuf).unwrap();
    let view = MessageView::parse(&rbuf[..n], ResourceLimits::DEFAULT).unwrap();
    let ip = view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(addr) => Some(addr),
        _ => None,
    });
    (view.header().flags.rcode(), ip)
}

fn wait_for_named(guard: &mut ChildGuard, addr: SocketAddr, qname: &str) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buf = [0u8; 256];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x1111,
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
    let mut rbuf = [0u8; 512];
    for _ in 0..50 {
        if !guard.is_running() {
            panic!("named exited early:\n{}", guard.read_log());
        }
        let _ = sock.send_to(&buf[..qlen], addr);
        if let Ok((n, _)) = sock.recv_from(&mut rbuf)
            && n >= 12
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "named did not become ready at {addr}:\n{}",
        guard.read_log()
    );
}

fn wrap_named_conf(dir: &Path, port: u16, body: &str) -> String {
    format!(
        "options {{\n\
             directory \"{d}\";\n\
             pid-file \"{d}/named.pid\";\n\
             session-keyfile \"{d}/session.key\";\n\
             dump-file \"{d}/named_dump.db\";\n\
             statistics-file \"{d}/named.stats\";\n\
             memstatistics-file \"{d}/named.memstats\";\n\
             listen-on port {port} {{ 127.0.0.1; }};\n\
             listen-on-v6 {{ none; }};\n\
             allow-query {{ any; }};\n\
             recursion no;\n\
             dnssec-validation no;\n\
             notify no;\n\
         }};\n\
         controls {{}};\n\
         logging {{\n\
             channel null_ch {{ null; }};\n\
             category default {{ null_ch; }};\n\
         }};\n\
         {body}",
        d = dir.display()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires installed BIND 9 (named) binary"]
async fn live_bind9_and_emitted_dnsrd_toml_match_across_multi_view_bundle() {
    let dir = TempDirGuard::from_env_or_temp("BIND_WORKDIR", "live-diff");
    let named_port = free_port_v4();
    let dnsr_port = free_port_v4();

    dir.write(
        "zones/common.zone",
        &zone_file("common.example.", "192.0.2.50"),
    );
    dir.write(
        "zones/portal-corp.zone",
        &zone_file("portal.example.", "10.1.0.10"),
    );
    dir.write(
        "zones/portal-ops.zone",
        &zone_file("portal.example.", "10.2.0.20"),
    );
    dir.write(
        "zones/portal-pub.zone",
        &zone_file("portal.example.", "10.3.0.30"),
    );
    dir.write("acls.conf", "acl \"corp\" { 127.0.0.10/32; };\n");
    dir.write(
        "keys.conf",
        &format!(
            "key \"{OPS_KEY_NAME}\" {{\n\
                 algorithm hmac-sha256;\n\
                 secret \"{OPS_SECRET_B64}\";\n\
             }};\n"
        ),
    );
    dir.write(
        "views.conf",
        "view \"corp\" {\n\
             match-clients { corp; };\n\
             zone \"common.example.\" IN { type primary; file \"zones/common.zone\"; };\n\
             zone \"portal.example.\" IN { type primary; file \"zones/portal-corp.zone\"; };\n\
         };\n\
         view \"ops\" {\n\
             match-clients { key \"ops-key.\"; };\n\
             zone \"common.example.\" IN { type primary; file \"zones/common.zone\"; };\n\
             zone \"portal.example.\" IN { type primary; file \"zones/portal-ops.zone\"; };\n\
         };\n\
         view \"default\" {\n\
             match-clients { any; };\n\
             zone \"common.example.\" IN { type primary; file \"zones/common.zone\"; };\n\
             zone \"portal.example.\" IN { type primary; file \"zones/portal-pub.zone\"; };\n\
         };\n",
    );
    // Clean auditable bundle (no host-specific options/controls/logging directives).
    let audit_conf = dir.write(
        "audit.conf",
        "include \"acls.conf\";\ninclude \"keys.conf\";\ninclude \"views.conf\";\n",
    );
    let named_conf = dir.write(
        "named.conf",
        &wrap_named_conf(
            &dir.path,
            named_port,
            "include \"acls.conf\";\ninclude \"keys.conf\";\ninclude \"views.conf\";\n",
        ),
    );

    let report = audit_bind_bundle(
        &audit_conf,
        BindAuditOptions {
            root: Some(&dir.path),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(report.completeness.structural_equivalence_verified);
    assert!(
        report.completeness.selector_equivalence_verified,
        "unexpected selector diffs: {:?}",
        report.completeness.selector_diffs
    );
    assert_eq!(
        report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );

    // Launch real BIND 9 on original named.conf.
    let named_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), named_port);
    let mut named = ChildGuard::spawn(
        Command::new("named").args(["-g", "-n", "1", "-c", &named_conf.to_string_lossy()]),
        dir.path.join("named.log"),
    );
    wait_for_named(&mut named, named_addr, "www.common.example.");

    // Launch real dnsr directly from report.starter_toml (substituting secret & free port).
    let runnable_toml = report
        .starter_toml
        .replace("REPLACE_WITH_SECRET_B64", OPS_SECRET_B64)
        .replace("127.0.0.1:5353", &format!("127.0.0.1:{dnsr_port}"));
    let dnsr_cfg = parse_config_str(&runnable_toml, &dir.path).unwrap();
    let runtime = DnsRuntime::start(dnsr_cfg).await.unwrap();
    let dnsr_addr = runtime.local_udp_addrs()[0];

    let ops_key = TsigKey::new(
        Name::from_presentation(OPS_KEY_NAME).unwrap(),
        TsigAlgorithm::HmacSha256,
        OPS_SECRET_BYTES.to_vec(),
    )
    .unwrap();

    type QueryCase<'a> = (
        Ipv4Addr,
        Option<&'a TsigKey>,
        &'a str,
        ResponseCode,
        Option<Ipv4Addr>,
    );
    let cases: &[QueryCase<'_>] = &[
        (
            Ipv4Addr::new(127, 0, 0, 10),
            None,
            "www.portal.example.",
            ResponseCode::NOERROR,
            Some(Ipv4Addr::new(10, 1, 0, 10)),
        ),
        (
            Ipv4Addr::new(127, 0, 0, 10),
            None,
            "www.common.example.",
            ResponseCode::NOERROR,
            Some(Ipv4Addr::new(192, 0, 2, 50)),
        ),
        (
            Ipv4Addr::new(127, 0, 0, 10),
            None,
            "missing.common.example.",
            ResponseCode::NXDOMAIN,
            None,
        ),
        (
            Ipv4Addr::LOCALHOST,
            Some(&ops_key),
            "www.portal.example.",
            ResponseCode::NOERROR,
            Some(Ipv4Addr::new(10, 2, 0, 20)),
        ),
        (
            Ipv4Addr::LOCALHOST,
            Some(&ops_key),
            "www.common.example.",
            ResponseCode::NOERROR,
            Some(Ipv4Addr::new(192, 0, 2, 50)),
        ),
        (
            Ipv4Addr::LOCALHOST,
            None,
            "www.portal.example.",
            ResponseCode::NOERROR,
            Some(Ipv4Addr::new(10, 3, 0, 30)),
        ),
        (
            Ipv4Addr::LOCALHOST,
            None,
            "www.common.example.",
            ResponseCode::NOERROR,
            Some(Ipv4Addr::new(192, 0, 2, 50)),
        ),
        (
            Ipv4Addr::LOCALHOST,
            None,
            "missing.common.example.",
            ResponseCode::NXDOMAIN,
            None,
        ),
    ];

    for &(src, key, qname, exp_rcode, exp_ip) in cases {
        let bind_ans = query_udp(named_addr, src, qname, key);
        let dnsr_ans = query_udp(dnsr_addr, src, qname, key);
        assert_eq!(
            bind_ans,
            (exp_rcode, exp_ip),
            "unexpected BIND 9 answer for src={src} tsig={} qname={qname}",
            key.is_some()
        );
        assert_eq!(
            dnsr_ans,
            bind_ans,
            "dnsr diverged from BIND 9 for src={src} tsig={} qname={qname}",
            key.is_some()
        );
    }

    runtime.shutdown().await;
    drop(named);
}

#[test]
#[ignore = "requires installed BIND 9 (named) binary"]
fn tsig_only_match_destinations_fails_selector_equivalence_and_loads_in_bind9() {
    let dir = TempDirGuard::from_env_or_temp("BIND_WORKDIR", "dest-tsig");
    let named_port = free_port_v4();

    dir.write("zones/d1.zone", &zone_file("d.example.", "10.9.0.1"));
    dir.write("zones/d2.zone", &zone_file("d.example.", "10.9.0.2"));
    let body = format!(
        "key \"{OPS_KEY_NAME}\" {{\n\
             algorithm hmac-sha256;\n\
             secret \"{OPS_SECRET_B64}\";\n\
         }};\n\
         view \"dest_tsig\" {{\n\
             match-destinations {{ key \"{OPS_KEY_NAME}\"; }};\n\
             zone \"d.example.\" IN {{ type primary; file \"zones/d1.zone\"; }};\n\
         }};\n\
         view \"default\" {{\n\
             match-clients {{ any; }};\n\
             zone \"d.example.\" IN {{ type primary; file \"zones/d2.zone\"; }};\n\
         }};\n"
    );
    let audit_conf = dir.write("audit.conf", &body);
    let named_conf = dir.write("named.conf", &wrap_named_conf(&dir.path, named_port, &body));

    let report = audit_bind_bundle(
        &audit_conf,
        BindAuditOptions {
            root: Some(&dir.path),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(!report.completeness.selector_equivalence_verified);
    assert!(report.completeness.requires_manual_review);
    assert_eq!(report.assurance_level, MigrationAssuranceLevel::Translated);
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "destination_tsig_unsupported" && d.target == "dest_tsig")
    );

    // Confirm real BIND 9 accepts and serves TSIG-only match-destinations.
    let named_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), named_port);
    let mut named = ChildGuard::spawn(
        Command::new("named").args(["-g", "-n", "1", "-c", &named_conf.to_string_lossy()]),
        dir.path.join("named.log"),
    );
    wait_for_named(&mut named, named_addr, "www.d.example.");

    let ops_key = TsigKey::new(
        Name::from_presentation(OPS_KEY_NAME).unwrap(),
        TsigAlgorithm::HmacSha256,
        OPS_SECRET_BYTES.to_vec(),
    )
    .unwrap();
    assert_eq!(
        query_udp(
            named_addr,
            Ipv4Addr::LOCALHOST,
            "www.d.example.",
            Some(&ops_key)
        ),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 9, 0, 1)))
    );
    assert_eq!(
        query_udp(named_addr, Ipv4Addr::LOCALHOST, "www.d.example.", None),
        (ResponseCode::NOERROR, Some(Ipv4Addr::new(10, 9, 0, 2)))
    );

    drop(named);
}
