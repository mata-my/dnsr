//! Non-ignored end-to-end test proving zero dropped queries and zero torn answers during
//! concurrent UDP load across sequential hot reloads, a rejected invalid reload, and rollback.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use dnsr_net::{Client, ClientConfig, QueryMode};
use dnsr_proto::{
    MessageView, Name, RDataRef, RecordClass, RecordType, ResourceLimits, ResponseCode,
};
use dnsr_server::{DnsRuntime, parse_config_str};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| PathBuf::from("/mnt/tmp"));
        let dir = base.join(format!(
            "dnsr-reload-load-{tag}-{}-{}",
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

fn zone_text(serial: u32, www_last_octet: u8) -> String {
    format!(
        "$ORIGIN reload.example.\n\
         $TTL 300\n\
         @ IN SOA ns1.reload.example. hm.reload.example. {serial} 3600 900 1209600 300\n\
         @ IN NS ns1.reload.example.\n\
         ns1 IN A 127.0.0.1\n\
         anchor IN A 192.0.2.250\n\
         www IN A 192.0.2.{www_last_octet}\n"
    )
}

fn extract_single_a(wire: &[u8]) -> Result<Ipv4Addr, String> {
    let view = MessageView::parse(wire, ResourceLimits::DEFAULT)
        .map_err(|err| format!("parse error: {err}"))?;
    if view.header().flags.rcode() != ResponseCode::NOERROR {
        return Err(format!(
            "unexpected rcode {:?}",
            view.header().flags.rcode()
        ));
    }
    let ips: Vec<Ipv4Addr> = view
        .answers()
        .filter_map(|rr| match rr.rdata() {
            RDataRef::A(ip) => Some(ip),
            _ => None,
        })
        .collect();
    if ips.len() != 1 {
        return Err(format!("expected 1 A record, got {ips:?}"));
    }
    Ok(ips[0])
}

#[tokio::test]
async fn reload_under_concurrent_udp_load_has_zero_losses_and_zero_torn_answers() {
    let dir = TempDirGuard::new("udp");
    let zone_path = dir.0.join("reload.example.zone");
    std::fs::write(&zone_path, zone_text(1, 1)).unwrap();

    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]

[[views]]
name = "default"
default = true

[[views.zones]]
origin = "reload.example."
file = "reload.example.zone"
"#;
    let cfg = parse_config_str(toml, &dir.0).unwrap();
    let runtime = Arc::new(DnsRuntime::start(cfg.clone()).await.unwrap());
    let udp_addr = runtime.local_udp_addrs()[0];

    let stop = Arc::new(AtomicBool::new(false));
    let total_ok = Arc::new(AtomicU64::new(0));
    let total_failed = Arc::new(AtomicU64::new(0));

    let www_name = Name::from_presentation("www.reload.example.").unwrap();
    let anchor_name = Name::from_presentation("anchor.reload.example.").unwrap();

    let mut workers = Vec::new();
    for worker_idx in 0..4u16 {
        let stop = Arc::clone(&stop);
        let ok = Arc::clone(&total_ok);
        let failed = Arc::clone(&total_failed);
        let www_name = www_name.clone();
        let anchor_name = anchor_name.clone();
        workers.push(tokio::spawn(async move {
            let mut ccfg = ClientConfig::new(udp_addr);
            ccfg.mode = QueryMode::UdpOnly;
            ccfg.timeout = Duration::from_secs(2);
            ccfg.recursion_desired = false;
            let client = Client::new(ccfg);
            let mut iter: u64 = 0;
            while !stop.load(Ordering::Relaxed) || iter < 220 {
                let id = (worker_idx << 12) | ((iter & 0x0FFF) as u16);
                let is_anchor = iter.is_multiple_of(2);
                let qname = if is_anchor { &anchor_name } else { &www_name };
                match client
                    .query_with_id(id, qname, RecordType::A, RecordClass::IN)
                    .await
                {
                    Ok(resp) => match extract_single_a(&resp.wire) {
                        Ok(ip) if is_anchor && ip == Ipv4Addr::new(192, 0, 2, 250) => {
                            ok.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(ip)
                            if !is_anchor
                                && ip.octets()[0] == 192
                                && ip.octets()[1] == 0
                                && ip.octets()[2] == 2
                                && (1..=6).contains(&ip.octets()[3]) =>
                        {
                            ok.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(_) | Err(_) => {
                            failed.fetch_add(1, Ordering::Relaxed);
                        }
                    },
                    Err(_) => {
                        failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
                iter = iter.saturating_add(1);
                if iter.is_multiple_of(16) {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }

    // Wait briefly so clients are actively hammering the initial snapshot.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 5 sequential hot reloads (serial 2..=6, www -> 192.0.2.2..=6).
    for rev in 2..=6u32 {
        std::fs::write(&zone_path, zone_text(rev, rev as u8)).unwrap();
        let next_cfg = parse_config_str(toml, &dir.0).unwrap();
        runtime.reload_from_config(&next_cfg).unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // 1 invalid candidate reload must fail without dropping traffic or changing active state.
    std::fs::write(&zone_path, "$TTL 300\nwww IN A 192.0.2.99\n").unwrap();
    let bad_cfg = parse_config_str(toml, &dir.0).unwrap();
    let rev_before_bad = runtime.publication_revision();
    assert!(runtime.reload_from_config(&bad_cfg).is_err());
    assert_eq!(runtime.publication_revision(), rev_before_bad);

    // 1 rollback restores serial 5 (192.0.2.5) under a new monotonic publication revision.
    let rolled = runtime.rollback().unwrap();
    assert_eq!(rolled.publication_revision, rev_before_bad + 1);

    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.await.unwrap();
    }

    let ok = total_ok.load(Ordering::Relaxed);
    let failed = total_failed.load(Ordering::Relaxed);
    assert!(ok >= 800, "expected >= 800 completed queries, got {ok}");
    assert_eq!(
        failed, 0,
        "expected zero failed or torn queries, got {failed}"
    );

    // Confirm final live query reflects rolled-back snapshot (192.0.2.5).
    let mut ccfg = ClientConfig::new(udp_addr);
    ccfg.mode = QueryMode::UdpOnly;
    ccfg.recursion_desired = false;
    let client = Client::new(ccfg);
    let final_resp = client
        .query_with_id(0xBEEF, &www_name, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    assert_eq!(
        extract_single_a(&final_resp.wire).unwrap(),
        Ipv4Addr::new(192, 0, 2, 5)
    );

    let rt = Arc::try_unwrap(runtime).ok().unwrap();
    rt.shutdown().await;
}
