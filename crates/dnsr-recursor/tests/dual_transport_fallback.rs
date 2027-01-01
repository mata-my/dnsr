//! Real loopback UDP `TC=1` -> TCP fallback test exercising [`IterativeRecursor`] with
//! [`DualTransport`] over live sockets bound to the same `127.0.0.1:<port>`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dnsr_cache::MonotonicSystemClock;
use dnsr_net::{
    DnsTransport, DualTransport, ExchangeRequest, ExchangeResponse, TCP_LEN_PREFIX_BYTES,
    TransportError, TransportLimits, encode_tcp_frame, read_tcp_frame_len,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_recursor::{IterativeRecursor, RecursorConfig, RecursorStatus, RootHint, RootHints};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Rewrites `DEFAULT_DNS_PORT` (53) to an unprivileged loopback port while preserving real
/// [`DualTransport`] UDP/TCP execution.
struct LoopbackPortTransport {
    inner: DualTransport,
    port: u16,
}

impl DnsTransport for LoopbackPortTransport {
    fn exchange<'a>(
        &'a self,
        req: &'a ExchangeRequest,
    ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
        let mut rewritten = req.clone();
        rewritten.server.set_port(self.port);
        async move { self.inner.exchange(&rewritten).await }
    }
}

async fn bind_same_port() -> (UdpSocket, TcpListener, SocketAddr) {
    for _ in 0..16 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        if let Ok(udp) = UdpSocket::bind(addr).await {
            return (udp, tcp, addr);
        }
    }
    panic!("failed to bind UDP and TCP sockets on the same loopback port");
}

fn build_response(query: &[u8], truncated: bool, ip: Ipv4Addr) -> Vec<u8> {
    let view = MessageView::parse(query, ResourceLimits::DEFAULT).unwrap();
    let q = view.questions().next().unwrap();
    let qowned = Question::new(q.qname().to_owned_name(), q.qtype(), q.qclass());
    let mut flags = HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR);
    flags.set_authoritative(true);
    flags.set_truncated(truncated);
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        view.header().id,
        flags,
        true,
    )
    .unwrap();
    b.push_question(&qowned).unwrap();
    if !truncated {
        let _ = b
            .try_push_answer(&ResourceRecord::new(
                qowned.qname,
                RecordClass::IN,
                Ttl::from_wire(120),
                RData::A(ip),
            ))
            .unwrap();
    }
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
}

#[tokio::test]
async fn recursor_dual_transport_udp_truncation_falls_back_to_tcp() {
    let (udp_sock, tcp_listener, addr) = bind_same_port().await;
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let answer_ip = Ipv4Addr::new(198, 51, 100, 77);

    let udp_hits_task = Arc::clone(&udp_hits);
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
        udp_hits_task.fetch_add(1, Ordering::Relaxed);
        let resp = build_response(&buf[..n], true, answer_ip);
        udp_sock.send_to(&resp, peer).await.unwrap();
    });

    let tcp_hits_task = Arc::clone(&tcp_hits);
    let tcp_task = tokio::spawn(async move {
        let (mut stream, _) = tcp_listener.accept().await.unwrap();
        let mut prefix = [0u8; TCP_LEN_PREFIX_BYTES];
        stream.read_exact(&mut prefix).await.unwrap();
        let qlen = read_tcp_frame_len(prefix, &TransportLimits::DEFAULT).unwrap();
        let mut qbuf = vec![0u8; qlen];
        stream.read_exact(&mut qbuf).await.unwrap();
        tcp_hits_task.fetch_add(1, Ordering::Relaxed);
        let resp = build_response(&qbuf, false, answer_ip);
        let mut frame = vec![0u8; resp.len() + TCP_LEN_PREFIX_BYTES];
        let flen = encode_tcp_frame(&resp, &mut frame, &TransportLimits::DEFAULT).unwrap();
        stream.write_all(&frame[..flen]).await.unwrap();
        stream.flush().await.unwrap();
    });

    let hints = RootHints::new(vec![RootHint::new(
        Name::from_presentation("a.root-servers.net.").unwrap(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )]);
    let mut cfg = RecursorConfig::new(hints);
    cfg.overall_timeout = Duration::from_secs(3);
    cfg.timeout = Duration::from_secs(2);
    cfg.qname_minimisation = false;
    cfg.allow_private_egress = true;

    let transport = LoopbackPortTransport {
        inner: DualTransport::with_limits(TransportLimits::DEFAULT),
        port: addr.port(),
    };
    let clock = Arc::new(MonotonicSystemClock::new());
    let recursor = IterativeRecursor::new(cfg, transport, clock).unwrap();

    let target = Name::from_presentation("www.example.test.").unwrap();
    let outcome = recursor
        .resolve(&target, RecordType::A, 1_700_000_000)
        .await
        .unwrap();
    assert_eq!(outcome.status, RecursorStatus::Answer);
    assert_eq!(outcome.records.len(), 1);
    assert_eq!(outcome.records[0].rdata, RData::A(answer_ip));
    assert_eq!(udp_hits.load(Ordering::Relaxed), 1);
    assert_eq!(tcp_hits.load(Ordering::Relaxed), 1);

    udp_task.await.unwrap();
    tcp_task.await.unwrap();
}
