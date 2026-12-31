//! End-to-end loopback tests for response-phase RPZ (`rpz-ip`, `rpz-tcp-only.`, `Mirror`) and
//! RFC 6147 DNS64 synthesis (including CNAME-to-A, `DO=1 && CD=1` bypass, exclusions, and `AD=0`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RData, RDataRef,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_server::{DnsRuntime, parse_config_str};
use tokio::net::UdpSocket;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| PathBuf::from("/mnt/tmp"));
        let dir = base.join(format!(
            "dnsr-h7-e2e-{tag}-{}-{}",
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

async fn spawn_mock_upstream() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Ok(qview) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                continue;
            };
            let Some(q) = qview.questions().next() else {
                continue;
            };
            let qname = q.qname().to_owned_name();
            let qtype = q.qtype();
            let mut flags = HeaderFlags::response_from(qview.header().flags, ResponseCode::NOERROR);
            flags.set_authoritative(false);
            flags.set_recursion_available(true);
            flags.set_authentic_data(true);

            let Ok(mut b) = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                qview.header().id,
                flags,
                false,
            ) else {
                continue;
            };
            let _ = b.push_question(&q.to_owned_question());
            let qname_s = qname.to_string();
            match (qname_s.as_str(), qtype) {
                ("badip.example.", RecordType::A) => {
                    let _ = b.try_push_answer(&ResourceRecord::new(
                        qname,
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        RData::A(Ipv4Addr::new(198, 51, 100, 99)),
                    ));
                }
                ("v4only.example.", RecordType::A)
                | ("excl.example.", RecordType::A)
                | ("mapped.example.", RecordType::A) => {
                    let ip = if qname_s == "mapped.example." {
                        Ipv4Addr::new(203, 0, 113, 5)
                    } else {
                        Ipv4Addr::new(192, 0, 2, 33)
                    };
                    let _ = b.try_push_answer(&ResourceRecord::new(
                        qname,
                        RecordClass::IN,
                        Ttl::from_wire(120),
                        RData::A(ip),
                    ));
                }
                ("alias.example.", RecordType::AAAA) => {
                    let _ = b.try_push_answer(&ResourceRecord::new(
                        qname,
                        RecordClass::IN,
                        Ttl::from_wire(120),
                        RData::CNAME(Name::from_presentation("v4only.example.").unwrap()),
                    ));
                }
                ("rebind.example.", RecordType::A) => {
                    let _ = b.try_push_answer(&ResourceRecord::new(
                        qname,
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        RData::A(Ipv4Addr::new(10, 0, 0, 5)),
                    ));
                }
                _ => {}
            }
            if let Ok(len) = b.finish() {
                let _ = sock.send_to(&out[..len], peer).await;
            }
        }
    });
    (addr, handle)
}

async fn send_query(
    server: std::net::SocketAddr,
    qname: &str,
    qtype: RecordType,
    do_bit: bool,
    cd_bit: bool,
) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];
    let mut flags = HeaderFlags::query(true);
    flags.set_checking_disabled(cd_bit);
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x7777,
        flags,
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation(qname).unwrap(),
        qtype,
        RecordClass::IN,
    ))
    .unwrap();
    if do_bit {
        let mut opt = OptRecord::new(1232);
        opt.set_dnssec_ok(true);
        b.set_edns(&opt).unwrap();
    }
    let len = b.finish().unwrap();
    sock.send_to(&buf[..len], server).await.unwrap();
    let mut rbuf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    rbuf[..n].to_vec()
}

#[tokio::test]
async fn response_policy_rpz_ip_truncate_and_dns64_e2e() {
    let dir = TempDirGuard::new("main");
    let (upstream, up_task) = spawn_mock_upstream().await;
    std::fs::write(
        dir.0.join("rpz.zone"),
        "$TTL 60\n\
         @ IN SOA ns1.rpz.local. hm.rpz.local. 1 60 15 3600 60\n\
         @ IN NS ns1.rpz.local.\n\
         24.0.100.51.198.rpz-ip IN CNAME .\n\
         tcp.example IN CNAME rpz-tcp-only.\n",
    )
    .unwrap();

    let toml = format!(
        r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[forwarding]
upstreams = ["{upstream}"]
timeout_ms = 500

[security.rebinding]
enabled = true

[dns64]
enabled = true
prefix = "64:ff9b::/96"
exclude_suffixes = ["excl.example."]
exclude_mapped = ["203.0.113.0/24"]

[[profiles]]
name = "default"
networks = ["127.0.0.0/8"]
rpz_file = "rpz.zone"
"#
    );
    let cfg = parse_config_str(&toml, &dir.0).unwrap();
    let runtime = DnsRuntime::start(cfg).await.unwrap();
    let udp = runtime.local_udp_addrs()[0];

    // 1. rpz-ip blocks 198.51.100.99 -> NXDOMAIN with AD=0!
    let raw = send_query(udp, "badip.example.", RecordType::A, false, false).await;
    let v = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v.header().flags.rcode(), ResponseCode::NXDOMAIN);
    assert!(!v.header().flags.authentic_data());

    // 2. rpz-tcp-only. returns NOERROR with TC=1 and AD=0!
    let raw = send_query(udp, "tcp.example.", RecordType::A, false, false).await;
    let v = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v.header().flags.rcode(), ResponseCode::NOERROR);
    assert!(v.header().flags.is_truncated());
    assert!(!v.header().flags.authentic_data());

    // 3. RFC 6147 DNS64 synthesizes 64:ff9b::192.0.2.33 with AD=0.
    let raw = send_query(udp, "v4only.example.", RecordType::AAAA, false, false).await;
    let v = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(v.header().flags.rcode(), ResponseCode::NOERROR);
    assert!(!v.header().flags.authentic_data());
    let v6 = v.answers().find_map(|rr| match rr.rdata() {
        RDataRef::AAAA(ip) => Some(ip),
        _ => None,
    });
    assert_eq!(v6, Some("64:ff9b::192.0.2.33".parse::<Ipv6Addr>().unwrap()));

    // 4. DNS64 follows CNAME -> A.
    let raw = send_query(udp, "alias.example.", RecordType::AAAA, false, false).await;
    let v = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    let v6 = v.answers().find_map(|rr| match rr.rdata() {
        RDataRef::AAAA(ip) => Some(ip),
        _ => None,
    });
    assert_eq!(v6, Some("64:ff9b::192.0.2.33".parse::<Ipv6Addr>().unwrap()));

    // 5. RFC 6147 §5.5 DO=1 && CD=1 bypasses synthesis.
    let raw = send_query(udp, "v4only.example.", RecordType::AAAA, true, true).await;
    let v = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    assert!(v.answers().next().is_none());

    // 6. exclude_suffixes and exclude_mapped skip synthesis.
    let raw = send_query(udp, "excl.example.", RecordType::AAAA, false, false).await;
    let v = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    assert!(v.answers().next().is_none());
    let raw = send_query(udp, "mapped.example.", RecordType::AAAA, false, false).await;
    let v = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    assert!(v.answers().next().is_none());

    // 7. Rebinding guard blocks DNS64 synthesis of private IPv4 (10.0.0.5).
    let raw = send_query(udp, "rebind.example.", RecordType::AAAA, false, false).await;
    let v = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
    assert!(v.answers().next().is_none());

    runtime.shutdown().await;
    up_task.abort();
}
