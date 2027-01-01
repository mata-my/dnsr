//! Bounded concurrent soak and resilience suite for `AuthoritativeServer`.

#![cfg(feature = "server")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, AuthoritativeServer, ServerConfig, ViewRouter,
};
use dnsr_net::{Client, ClientConfig, QueryMode};
use dnsr_proto::{
    MessageView, Name, RDataRef, RecordClass, RecordType, ResourceLimits, ResponseCode, Serial,
};
use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};
use tokio::net::UdpSocket;

const WORKER_COUNT: usize = 8;
const QUERIES_PER_WORKER: usize = 100;
const RELOAD_SWAPS: usize = 20;
const CHAOS_PACKETS: usize = 200;

const IP_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const IP_B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

fn build_router(serial: u32, ip: Ipv4Addr) -> ViewRouter {
    let origin = Name::from_presentation("example.my.").unwrap();
    let body = format!(
        "$TTL 300\n\
         @ IN SOA ns1.example.my. hm.example.my. {serial} 3600 900 1209600 300\n\
         @ IN NS ns1.example.my.\n\
         ns1 IN A 192.0.2.1\n\
         app IN A {ip}\n"
    );
    let doc = parse_zone(&body, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(u64::from(serial), Serial::new(serial), 1_700_000_000),
        ZoneLimits::DEFAULT,
    )
    .unwrap();
    let catalog = ZoneCatalog::new();
    catalog.insert_or_publish(snap).unwrap();
    ViewRouter::single(AuthoritativeEngine::new(
        catalog,
        AuthoritativeConfig::default(),
    ))
}

#[tokio::test]
async fn authoritative_soak_under_concurrent_reloads_and_malformed_udp() {
    let cfg = ServerConfig {
        udp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        ..ServerConfig::default()
    };
    let server = AuthoritativeServer::bind(cfg, build_router(1, IP_A))
        .await
        .unwrap();
    let handle = Arc::new(server.try_spawn().unwrap());
    let udp_addr = handle.local_udp_addrs()[0];
    let tcp_addr = handle.local_tcp_addrs()[0];

    let mut udp_cfg = ClientConfig::new(udp_addr);
    udp_cfg.mode = QueryMode::UdpOnly;
    udp_cfg.timeout = Duration::from_secs(2);
    udp_cfg.max_udp_retries = 2;
    let udp_client = Arc::new(Client::new(udp_cfg));

    let mut tcp_cfg = ClientConfig::new(tcp_addr);
    tcp_cfg.mode = QueryMode::TcpOnly;
    tcp_cfg.timeout = Duration::from_secs(2);
    let tcp_client = Arc::new(Client::new(tcp_cfg));

    let qname = Arc::new(Name::from_presentation("app.example.my.").unwrap());

    // Pre-build both valid routers so rapid swaps stress publication without zone parse jitter.
    let router_a = build_router(1, IP_A);
    let router_b = build_router(2, IP_B);

    let reload_handle = Arc::clone(&handle);
    let reload_task = tokio::spawn(async move {
        for swap in 0..RELOAD_SWAPS {
            let next = if swap % 2 == 0 {
                router_b.clone()
            } else {
                router_a.clone()
            };
            reload_handle.reload_router(next);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });

    let chaos_task = tokio::spawn(async move {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let corpus: [&[u8]; 6] = [
            // Empty datagram.
            &[],
            // Runt (< 12-byte header).
            &[0x12, 0x34, 0x01, 0x00, 0x00],
            // 12-byte header claiming 1 question with truncated body.
            &[
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            // Self-referential compression pointer loop at offset 12.
            &[
                0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
                0x00, 0x01, 0x00, 0x01,
            ],
            // Invalid reserved label tag (0x40).
            &[
                0xDE, 0xAD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00,
                0x00, 0x01, 0x00, 0x01,
            ],
            // Unterminated label extending past packet end.
            &[
                0xBE, 0xEF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3F, b'a',
                b'b',
            ],
        ];
        for i in 0..CHAOS_PACKETS {
            let pkt = corpus[i % corpus.len()];
            let _ = sock.send_to(pkt, udp_addr).await;
            if i % 10 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });

    let mut workers = Vec::with_capacity(WORKER_COUNT);
    for worker_id in 0..WORKER_COUNT {
        let udp = Arc::clone(&udp_client);
        let tcp = Arc::clone(&tcp_client);
        let name = Arc::clone(&qname);
        workers.push(tokio::spawn(async move {
            for iter in 0..QUERIES_PER_WORKER {
                let use_tcp = (worker_id + iter) % 2 == 1;
                let client = if use_tcp { &tcp } else { &udp };
                let resp = client
                    .query(&name, RecordType::A, RecordClass::IN)
                    .await
                    .unwrap_or_else(|err| {
                        panic!("worker {worker_id} iter {iter} (tcp={use_tcp}) failed: {err}")
                    });
                let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
                assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
                assert!(view.header().flags.is_authoritative());
                assert_eq!(view.answers().count(), 1);
                let rdata = view.answers().next().unwrap().rdata();
                assert!(
                    rdata == RDataRef::A(IP_A) || rdata == RDataRef::A(IP_B),
                    "unexpected answer rdata: {rdata:?}"
                );
            }
        }));
    }

    for worker in workers {
        worker.await.unwrap();
    }
    reload_task.await.unwrap();
    chaos_task.await.unwrap();

    Arc::try_unwrap(handle).unwrap().shutdown().await;
}
