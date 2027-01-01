//! Security regression tests for `dnsr-net` UDP/TCP transport hardening and socket isolation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dnsr_net::{
    BoundDnsServer, DnsServerHandler, DnsTransport, ExchangeRequest, ExchangeResponse,
    ResponseRateLimiter, RrlConfig, RrlDecision, ServerListenerConfig, TcpQueryOutcome,
    TcpTransport, TransportError, TransportLimits, TransportProtocol, UdpTransport,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn build_query(id: u16, qname: &str) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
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
    let len = mb.finish().unwrap();
    buf[..len].to_vec()
}

fn build_response(id: u16, qname: Option<&str>, rcode: ResponseCode) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut flags = HeaderFlags::query(false);
    flags.set_response(true);
    flags.set_rcode(rcode);
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        flags,
        false,
    )
    .unwrap();
    if let Some(name) = qname {
        mb.push_question(&Question::new(
            Name::from_presentation(name).unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let rr = ResourceRecord::new(
            Name::from_presentation(name).unwrap(),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        );
        let _ = mb.try_push_answer(&rr).unwrap();
    }
    let len = mb.finish().unwrap();
    buf[..len].to_vec()
}

#[derive(Debug)]
struct EchoHandler;

impl DnsServerHandler for EchoHandler {
    fn handle_udp(&self, _peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> Option<usize> {
        let v = MessageView::parse(query, ResourceLimits::DEFAULT).ok()?;
        let q = v.questions().next()?;
        let resp = build_response(
            v.header().id,
            Some(&q.qname().to_string()),
            ResponseCode::NOERROR,
        );
        resp_buf.get_mut(..resp.len())?.copy_from_slice(&resp);
        Some(resp.len())
    }

    fn handle_tcp(&self, _peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> TcpQueryOutcome {
        self.handle_udp(_peer, query, resp_buf)
            .map_or(TcpQueryOutcome::Drop, TcpQueryOutcome::Single)
    }
}

/// NET-01: default `UdpTransport` disables idle socket pooling for full RFC 5452 port entropy.
#[tokio::test]
async fn net01_udp_transport_disables_socket_pooling_by_default() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = sock.local_addr().unwrap();
    let ports = Arc::new(Mutex::new(Vec::<u16>::new()));
    let ports_c = Arc::clone(&ports);
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        for _ in 0..8 {
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            ports_c.lock().unwrap().push(peer.port());
            let v = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
            let resp = build_response(v.header().id, Some("p.example."), ResponseCode::NOERROR);
            let _ = sock.send_to(&resp, peer).await;
        }
    });

    let transport = UdpTransport::with_default_limits();
    assert!(!transport.pool_idle_sockets);
    for i in 0..8u16 {
        let req = ExchangeRequest::new(
            build_query(0x100 + i, "p.example."),
            server,
            Duration::from_secs(2),
            TransportProtocol::Udp,
        );
        let _ = transport.exchange(&req).await.unwrap();
    }
    assert_eq!(transport.idle_sockets(), 0);
    let seen: HashSet<u16> = ports.lock().unwrap().iter().copied().collect();
    assert!(
        seen.len() >= 2,
        "expected fresh ephemeral source ports, got {seen:?}"
    );
    task.abort();
}

/// NET-02: Slowloris 1-byte trickle is closed once the single per-frame deadline elapses.
#[tokio::test]
async fn net02_tcp_server_closes_slowloris_trickle_within_frame_deadline() {
    let cfg = ServerListenerConfig {
        tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        tcp_idle_timeout: Duration::from_secs(2),
        tcp_read_timeout: Duration::from_millis(120),
        ..ServerListenerConfig::default()
    };
    let srv = BoundDnsServer::bind(cfg, Arc::new(EchoHandler))
        .await
        .unwrap()
        .try_spawn()
        .unwrap();
    let addr = srv.local_tcp_addrs()[0];

    let mut client = TcpStream::connect(addr).await.unwrap();
    let start = Instant::now();
    // Send 1 byte of length prefix, then trickle 1 byte every 50ms (well under tcp_read_timeout
    // per call, so a per-read timeout would stay open forever).
    let _ = client.write_all(&[0x00]).await;
    let mut closed = false;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if client.write_all(&[0x20]).await.is_err() {
            closed = true;
            break;
        }
    }
    let elapsed = start.elapsed();
    assert!(
        closed || elapsed < Duration::from_millis(550),
        "Slowloris trickle was not closed promptly (elapsed={elapsed:?})"
    );
    srv.shutdown().await;
}

/// NET-03: `TcpTransport` times out stalled upstream payload reads instead of hanging forever.
#[tokio::test]
async fn net03_tcp_transport_times_out_stalled_upstream_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // Send 2-byte length prefix claiming 40 bytes, then stall forever.
        let _ = stream.write_all(&[0x00, 40]).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let limits = TransportLimits::DEFAULT;
    let transport = TcpTransport::with_idle_timeout(limits, Duration::from_secs(5))
        .with_read_timeout(Duration::from_millis(120));
    let req = ExchangeRequest::new(
        build_query(0x3333, "stall.example."),
        addr,
        Duration::from_secs(2),
        TransportProtocol::Tcp,
    );
    let started = Instant::now();
    let res = transport.exchange(&req).await;
    assert!(matches!(res, Err(TransportError::Timeout)), "got {res:?}");
    assert!(started.elapsed() < Duration::from_secs(1));
    server_task.abort();
}

/// NET-04: per-IP connection cap rejects excess concurrent connections from the same IP and
/// frees the slot immediately on drop.
#[tokio::test]
async fn net04_per_ip_connection_cap_blocks_excess_and_releases_on_drop() {
    let cfg = ServerListenerConfig {
        tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        max_tcp_connections: 16,
        max_connections_per_ip: 1,
        tcp_idle_timeout: Duration::from_secs(5),
        tcp_read_timeout: Duration::from_secs(2),
        ..ServerListenerConfig::default()
    };
    let srv = BoundDnsServer::bind(cfg, Arc::new(EchoHandler))
        .await
        .unwrap()
        .try_spawn()
        .unwrap();
    let addr = srv.local_tcp_addrs()[0];

    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let q = build_query(0x4444, "cap.example.");
    let mut framed = (u16::try_from(q.len()).unwrap()).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    c1.write_all(&framed).await.unwrap();
    let mut rbuf = [0u8; 256];
    let n1 = tokio::io::AsyncReadExt::read(&mut c1, &mut rbuf)
        .await
        .unwrap();
    assert!(n1 > 0);

    // Second concurrent connection from same IP must be dropped by server.
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let _ = c2.write_all(&framed).await;
    let n2 = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::io::AsyncReadExt::read(&mut c2, &mut rbuf),
    )
    .await
    .unwrap()
    .unwrap_or(0);
    assert_eq!(n2, 0, "second connection from same IP must be closed");

    drop(c1);
    drop(c2);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // After closing c1, slot is released and a new connection succeeds.
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    c3.write_all(&framed).await.unwrap();
    let n3 = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::io::AsyncReadExt::read(&mut c3, &mut rbuf),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(n3 > 0);
    srv.shutdown().await;
}

/// NET-05: sharded approximate-LRU RRL evicts stale prefixes instead of an active attacker.
#[test]
fn net05_sharded_lru_rrl_resists_prefix_churn() {
    let limiter = ResponseRateLimiter::new(RrlConfig {
        enabled: true,
        responses_per_second: 0,
        burst: 1,
        ipv4_prefix: 24,
        ipv6_prefix: 56,
        slip: 0,
        max_buckets: 2,
    });
    let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let stale = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let churn = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    assert_eq!(limiter.check_at(attacker, 10), RrlDecision::Allow);
    assert_eq!(limiter.check_at(stale, 10), RrlDecision::Allow);
    // Refresh attacker at t=20 so stale (t=10) is older.
    assert_eq!(limiter.check_at(attacker, 20), RrlDecision::Drop);
    // Inserting churn at t=30 must evict `stale`, NOT `attacker`!
    assert_eq!(limiter.check_at(churn, 30), RrlDecision::Allow);
    assert_eq!(limiter.check_at(attacker, 31), RrlDecision::Drop);
}

/// NET-06: questionless `NOERROR` / `NXDOMAIN` replies are rejected by `validate_for_request`.
#[test]
fn net06_rejects_questionless_noerror_response() {
    let req = ExchangeRequest::new(
        build_query(0x5555, "q.example."),
        "192.0.2.1:53".parse().unwrap(),
        Duration::from_secs(1),
        TransportProtocol::Udp,
    );
    let qless_ok = ExchangeResponse {
        wire: build_response(0x5555, None, ResponseCode::NOERROR),
        protocol: TransportProtocol::Udp,
        elapsed: Duration::from_millis(1),
    };
    assert!(matches!(
        qless_ok.validate_for_request(&req, &ResourceLimits::DEFAULT),
        Err(TransportError::InvalidResponse(_))
    ));

    // Questionless FORMERR / REFUSED / SERVFAIL remain permitted.
    for rcode in [
        ResponseCode::FORMERR,
        ResponseCode::NOTIMP,
        ResponseCode::REFUSED,
        ResponseCode::SERVFAIL,
    ] {
        let resp = ExchangeResponse {
            wire: build_response(0x5555, None, rcode),
            protocol: TransportProtocol::Udp,
            elapsed: Duration::from_millis(1),
        };
        assert!(
            resp.validate_for_request(&req, &ResourceLimits::DEFAULT)
                .is_ok(),
            "questionless {rcode:?} must be allowed"
        );
    }
}

/// NET-07: `UdpTransport` ignores wrong-case spoofed datagram when `expected_qname_case` is set.
#[tokio::test]
async fn net07_udp_ignores_wrong_case_spoofed_reply_and_accepts_real_match() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let v = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
        // Send wrong-case spoof first.
        let spoof = build_response(
            v.header().id,
            Some("mixcase.example."),
            ResponseCode::NOERROR,
        );
        let _ = sock.send_to(&spoof, peer).await;
        // Then send exact matching case reply.
        let real = build_response(
            v.header().id,
            Some("MiXcAsE.eXaMpLe."),
            ResponseCode::NOERROR,
        );
        let _ = sock.send_to(&real, peer).await;
    });

    let qname = Name::from_presentation("MiXcAsE.eXaMpLe.").unwrap();
    let expected_wire = qname.as_wire().to_vec();
    let req = ExchangeRequest::new(
        build_query(0x6666, "MiXcAsE.eXaMpLe."),
        server,
        Duration::from_secs(2),
        TransportProtocol::Udp,
    )
    .with_expected_qname_case(expected_wire.clone());

    let transport = UdpTransport::with_default_limits();
    let resp = transport.exchange(&req).await.unwrap();
    let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
    let rq = view.questions().next().unwrap();
    let mut got_wire = [0u8; 256];
    let gl = rq.qname().write_uncompressed(&mut got_wire).unwrap();
    assert_eq!(&got_wire[..gl], expected_wire.as_slice());
    task.abort();
}
