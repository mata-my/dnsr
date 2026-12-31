//! Loopback integration test matrix for `dnsr-net` UDP/TCP/Client transports.

#![cfg(feature = "tokio")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dnsr_net::{
    Client, ClientConfig, DnsTransport, ExchangeRequest, TcpTransport, TransportError,
    TransportLimits, TransportProtocol, UdpTransport,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(true),
        true,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation(name).unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
}

fn build_reply(query: &[u8], truncated: bool) -> Vec<u8> {
    let qv = MessageView::parse(query, ResourceLimits::DEFAULT).unwrap();
    let q = qv.questions().next().unwrap().to_owned_question();
    let mut flags = HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR);
    flags.set_truncated(truncated);
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        qv.header().id,
        flags,
        true,
    )
    .unwrap();
    b.push_question(&q).unwrap();
    if !truncated {
        assert!(
            b.try_push_answer(&ResourceRecord::new(
                q.qname,
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            ))
            .unwrap()
        );
    }
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
}

async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).await?;
    let len = usize::from(u16::from_be_bytes(prefix));
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_frame(stream: &mut TcpStream, msg: &[u8]) -> std::io::Result<()> {
    let len = u16::try_from(msg.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(msg).await?;
    stream.flush().await
}

#[tokio::test]
async fn udp_ipv4_and_ipv6_loopback_round_trips() {
    let transport = UdpTransport::with_default_limits();

    let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let v4_addr = v4.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer)) = v4.recv_from(&mut buf).await {
            let reply = build_reply(&buf[..n], false);
            let _ = v4.send_to(&reply, peer).await;
        }
    });
    let r4 = transport
        .exchange(&ExchangeRequest::new(
            build_query(0x1111, "v4.example."),
            v4_addr,
            Duration::from_secs(2),
            TransportProtocol::Udp,
        ))
        .await
        .unwrap();
    assert_eq!(
        MessageView::parse(&r4.wire, ResourceLimits::DEFAULT)
            .unwrap()
            .header()
            .id,
        0x1111
    );

    if let Ok(v6) = UdpSocket::bind("[::1]:0").await {
        let v6_addr = v6.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = v6.recv_from(&mut buf).await {
                let reply = build_reply(&buf[..n], false);
                let _ = v6.send_to(&reply, peer).await;
            }
        });
        let r6 = transport
            .exchange(&ExchangeRequest::new(
                build_query(0x2222, "v6.example."),
                v6_addr,
                Duration::from_secs(2),
                TransportProtocol::Udp,
            ))
            .await
            .unwrap();
        assert_eq!(
            MessageView::parse(&r6.wire, ResourceLimits::DEFAULT)
                .unwrap()
                .header()
                .id,
            0x2222
        );
    }
}

#[tokio::test]
async fn udp_tc_falls_back_to_tcp_end_to_end() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let udp_socket = UdpSocket::bind(addr).await.unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer)) = udp_socket.recv_from(&mut buf).await {
            let _ = udp_socket
                .send_to(&build_reply(&buf[..n], true), peer)
                .await;
        }
    });
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = tcp_listener.accept().await
            && let Ok(query) = read_frame(&mut sock).await
        {
            let _ = write_frame(&mut sock, &build_reply(&query, false)).await;
        }
    });

    let client = Client::new(ClientConfig::new(addr));
    let name = Name::from_presentation("fallback.example.").unwrap();
    let resp = client
        .query(&name, RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    assert_eq!(resp.protocol, TransportProtocol::Tcp);
    let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
    assert!(!view.header().flags.is_truncated());
    assert_eq!(view.answers().count(), 1);
    assert_eq!(client.stats().udp_attempts, 1);
    assert_eq!(client.stats().tcp_fallbacks, 1);
    assert_eq!(client.stats().tcp_attempts, 1);
}

#[tokio::test]
async fn tcp_reuse_and_four_way_out_of_order_pipelining() {
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        // Warm-up query establishes the persistent connection.
        let warm = read_frame(&mut sock).await.unwrap();
        write_frame(&mut sock, &build_reply(&warm, false))
            .await
            .unwrap();

        let mut queries = Vec::with_capacity(4);
        for _ in 0..4 {
            queries.push(read_frame(&mut sock).await.unwrap());
        }
        // Reply in strict reverse order.
        for query in queries.into_iter().rev() {
            write_frame(&mut sock, &build_reply(&query, false))
                .await
                .unwrap();
        }
    });

    let transport = TcpTransport::with_default_limits();
    let _ = transport
        .exchange(&ExchangeRequest::new(
            build_query(0x100, "warm.example."),
            addr,
            Duration::from_secs(2),
            TransportProtocol::Tcp,
        ))
        .await
        .unwrap();

    let reqs: Vec<ExchangeRequest> = (1u16..=4)
        .map(|i| {
            ExchangeRequest::new(
                build_query(0x1000 + i, "pipe.example."),
                addr,
                Duration::from_secs(2),
                TransportProtocol::Tcp,
            )
        })
        .collect();
    let (r0, r1, r2, r3) = tokio::join!(
        transport.exchange(&reqs[0]),
        transport.exchange(&reqs[1]),
        transport.exchange(&reqs[2]),
        transport.exchange(&reqs[3]),
    );
    for (idx, res) in [r0, r1, r2, r3].into_iter().enumerate() {
        let resp = res.unwrap();
        let expected_id = 0x1001 + (idx as u16);
        assert_eq!(
            MessageView::parse(&resp.wire, ResourceLimits::DEFAULT)
                .unwrap()
                .header()
                .id,
            expected_id
        );
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(transport.in_flight(), 0);
    transport.shutdown();
}

#[tokio::test]
async fn cancellation_releases_udp_and_tcp_permits() {
    let udp_silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr: SocketAddr = udp_silent.local_addr().unwrap();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr: SocketAddr = tcp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = tcp_listener.accept().await else {
            return;
        };
        let mut sink = [0u8; 64];
        let _ = sock.read(&mut sink).await;
    });

    let udp = UdpTransport::with_default_limits();
    let udp_c = udp.clone();
    let udp_task = tokio::spawn(async move {
        udp_c
            .exchange(&ExchangeRequest::new(
                build_query(0x301, "cancel.example."),
                udp_addr,
                Duration::from_secs(10),
                TransportProtocol::Udp,
            ))
            .await
    });
    while udp.in_flight() == 0 {
        tokio::task::yield_now().await;
    }
    udp_task.abort();
    let _ = udp_task.await;
    assert_eq!(udp.in_flight(), 0);

    let tcp = TcpTransport::with_default_limits();
    let tcp_c = tcp.clone();
    let tcp_task = tokio::spawn(async move {
        tcp_c
            .exchange(&ExchangeRequest::new(
                build_query(0x302, "cancel.example."),
                tcp_addr,
                Duration::from_secs(10),
                TransportProtocol::Tcp,
            ))
            .await
    });
    while tcp.in_flight() == 0 {
        tokio::task::yield_now().await;
    }
    tcp_task.abort();
    let _ = tcp_task.await;
    assert_eq!(tcp.in_flight(), 0);
    tcp.shutdown();
    drop(udp_silent);
}

#[tokio::test]
async fn pool_exhaustion_on_duplicate_in_flight_id() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let _ = read_frame(&mut sock).await;
        let mut sink = [0u8; 64];
        let _ = sock.read(&mut sink).await;
    });

    let limits = TransportLimits {
        max_idle_connections: 1,
        ..TransportLimits::DEFAULT
    };
    let tcp = TcpTransport::new(limits);
    let tcp_c = tcp.clone();
    let hold = tokio::spawn(async move {
        tcp_c
            .exchange(&ExchangeRequest::new(
                build_query(0x555, "dup.example."),
                addr,
                Duration::from_secs(5),
                TransportProtocol::Tcp,
            ))
            .await
    });
    while tcp.pooled_connections() == 0 {
        tokio::task::yield_now().await;
    }

    // Same ID on the sole pooled connection cannot share it and pool cap blocks a second conn.
    let res = tcp
        .exchange(&ExchangeRequest::new(
            build_query(0x555, "dup.example."),
            addr,
            Duration::from_secs(1),
            TransportProtocol::Tcp,
        ))
        .await;
    assert!(matches!(res, Err(TransportError::PoolExhausted)));

    hold.abort();
    let _ = hold.await;
    assert_eq!(tcp.in_flight(), 0);
    tcp.shutdown();
}
