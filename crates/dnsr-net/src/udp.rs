//! Asynchronous UDP DNS transport aligned with RFC 9715 and RFC 5452.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use dnsr_proto::{DecodeError, HEADER_LEN, MessageView};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use crate::config::{TransportLimits, TransportProtocol};
use crate::error::TransportError;
use crate::transport::{DnsTransport, ExchangeRequest, ExchangeResponse};

/// Minimum UDP receive buffer size so truncated (`TC = 1`) or slightly larger replies are
/// delivered cleanly instead of dropped silently by the kernel.
const MIN_UDP_RECV_BUF_BYTES: usize = 4096;

/// Maximum idle connected UDP sockets retained per upstream peer address.
const MAX_IDLE_SOCKETS_PER_PEER: usize = 16;

/// Maximum total idle connected UDP sockets retained across all peers.
const MAX_IDLE_SOCKETS_TOTAL: usize = 64;

#[derive(Debug, Default)]
struct IdleSocketPool {
    by_peer: HashMap<SocketAddr, Vec<UdpSocket>>,
    total: usize,
}

impl IdleSocketPool {
    fn pop(&mut self, peer: SocketAddr) -> Option<UdpSocket> {
        let sockets = self.by_peer.get_mut(&peer)?;
        let sock = sockets.pop()?;
        self.total = self.total.saturating_sub(1);
        if sockets.is_empty() {
            let _ = self.by_peer.remove(&peer);
        }
        Some(sock)
    }

    fn push(&mut self, peer: SocketAddr, socket: UdpSocket) {
        if self.total >= MAX_IDLE_SOCKETS_TOTAL {
            return;
        }
        let sockets = self.by_peer.entry(peer).or_default();
        if sockets.len() >= MAX_IDLE_SOCKETS_PER_PEER {
            return;
        }
        sockets.push(socket);
        self.total = self.total.saturating_add(1);
    }
}

struct PooledUdpSocket {
    pool: Arc<Mutex<IdleSocketPool>>,
    peer: SocketAddr,
    socket: Option<UdpSocket>,
    reusable: bool,
}

impl Drop for PooledUdpSocket {
    fn drop(&mut self) {
        if self.reusable
            && let Some(socket) = self.socket.take()
        {
            let mut guard = self.pool.lock().unwrap_or_else(|err| err.into_inner());
            guard.push(self.peer, socket);
        }
    }
}

/// Asynchronous connectionless UDP DNS transport with bounded concurrency, per-exchange
/// deadlines, and a safe per-peer idle socket pool that discards dirty sockets on any error,
/// timeout, cancellation, or mismatched response.
#[derive(Clone, Debug)]
pub struct UdpTransport {
    limits: TransportLimits,
    semaphore: Arc<Semaphore>,
    pool: Arc<Mutex<IdleSocketPool>>,
    /// Reuses idle connected UDP sockets across queries when `true`. Defaults to `false` so
    /// every outbound query obtains a fresh ephemeral source port (RFC 5452 entropy).
    pub pool_idle_sockets: bool,
}

impl UdpTransport {
    /// Creates a `UdpTransport` enforcing explicit `limits` with socket pooling disabled.
    #[must_use]
    pub fn new(limits: TransportLimits) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(limits.max_in_flight)),
            limits,
            pool: Arc::new(Mutex::new(IdleSocketPool::default())),
            pool_idle_sockets: false,
        }
    }

    /// Enables or disables idle connected UDP socket reuse (defaults to `false`).
    #[must_use]
    pub const fn with_socket_pooling(mut self, enabled: bool) -> Self {
        self.pool_idle_sockets = enabled;
        self
    }

    /// Creates a `UdpTransport` configured with [`TransportLimits::DEFAULT`].
    #[must_use]
    pub fn with_default_limits() -> Self {
        Self::new(TransportLimits::DEFAULT)
    }

    /// Returns the active [`TransportLimits`].
    #[must_use]
    pub const fn limits(&self) -> &TransportLimits {
        &self.limits
    }

    /// Returns the number of currently active in-flight UDP exchanges.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.limits
            .max_in_flight
            .saturating_sub(self.semaphore.available_permits())
    }

    /// Returns the number of currently cached idle UDP sockets.
    #[must_use]
    pub fn idle_sockets(&self) -> usize {
        self.pool
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .total
    }
}

impl Default for UdpTransport {
    fn default() -> Self {
        Self::with_default_limits()
    }
}

impl DnsTransport for UdpTransport {
    async fn exchange(&self, req: &ExchangeRequest) -> Result<ExchangeResponse, TransportError> {
        if req.query_wire.len() < HEADER_LEN {
            return Err(TransportError::Protocol(DecodeError::UnexpectedEof));
        }
        self.limits.check_udp_payload_len(req.query_wire.len())?;
        let _ = MessageView::parse(&req.query_wire, self.limits.decode_limits)?;

        let _permit = self
            .semaphore
            .try_acquire()
            .map_err(|_| TransportError::QueueFull)?;

        let started = Instant::now();
        let bind_addr = match req.server {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let recv_cap = usize::from(self.limits.max_udp_payload).max(MIN_UDP_RECV_BUF_BYTES);

        tokio::time::timeout(req.timeout, async {
            let cached = if self.pool_idle_sockets {
                let mut guard = self.pool.lock().unwrap_or_else(|err| err.into_inner());
                guard.pop(req.server)
            } else {
                None
            };
            let socket = match cached {
                Some(sock) => sock,
                None => {
                    let sock = UdpSocket::bind(bind_addr).await?;
                    sock.connect(req.server).await?;
                    sock
                }
            };
            let mut pooled = PooledUdpSocket {
                pool: Arc::clone(&self.pool),
                peer: req.server,
                socket: Some(socket),
                reusable: false,
            };
            let Some(sock) = pooled.socket.as_ref() else {
                return Err(TransportError::Io(io::Error::other("missing UDP socket")));
            };
            let sent = sock.send(&req.query_wire).await?;
            if sent != req.query_wire.len() {
                return Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short UDP datagram send",
                )));
            }

            let mut buf = vec![0u8; recv_cap];
            let mut saw_dirty = false;
            loop {
                let received = sock.recv(&mut buf).await?;
                let Some(payload) = buf.get(..received) else {
                    saw_dirty = true;
                    continue;
                };
                let response = ExchangeResponse {
                    wire: payload.to_vec(),
                    protocol: TransportProtocol::Udp,
                    elapsed: started.elapsed(),
                };
                match response.validate_for_request(req, &self.limits.decode_limits) {
                    Ok(()) => {
                        // Return socket to pool ONLY when pooling is explicitly enabled and no
                        // stray/invalid datagram occurred.
                        pooled.reusable = self.pool_idle_sockets && !saw_dirty;
                        return Ok(response);
                    }
                    // Ignore stray/spoofed datagrams (RFC 5452) and keep waiting within timeout,
                    // while marking the socket dirty so it is discarded on drop.
                    Err(
                        TransportError::MismatchedId { .. }
                        | TransportError::InvalidResponse(_)
                        | TransportError::Protocol(_),
                    ) => {
                        saw_dirty = true;
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }
}

#[cfg(all(test, feature = "tokio"))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::time::Duration;

    use dnsr_proto::{
        HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RecordClass, RecordType,
        ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
    };

    use super::*;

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

    fn build_response(id: u16, name: &str, truncated: bool) -> Vec<u8> {
        let mut flags = HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR);
        flags.set_truncated(truncated);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            id,
            flags,
            true,
        )
        .unwrap();
        let qname = Name::from_presentation(name).unwrap();
        b.push_question(&Question::new(
            qname.clone(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        if !truncated {
            assert!(
                b.try_push_answer(&ResourceRecord::new(
                    qname,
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

    async fn spawn_echo_server(bind: &str, truncated: bool) -> SocketAddr {
        let server = UdpSocket::bind(bind).await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                return;
            };
            let Ok(qview) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                return;
            };
            let resp = build_response(qview.header().id, "example.com.", truncated);
            let _ = server.send_to(&resp, peer).await;
        });
        addr
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_round_trips() {
        let transport = UdpTransport::with_default_limits();

        let v4_addr = spawn_echo_server("127.0.0.1:0", false).await;
        let v4_req = ExchangeRequest::new(
            build_query(0x1234, "example.com."),
            v4_addr,
            Duration::from_secs(2),
            TransportProtocol::Udp,
        );
        let v4_resp = transport.exchange(&v4_req).await.unwrap();
        assert_eq!(v4_resp.protocol, TransportProtocol::Udp);
        let v4_view = MessageView::parse(&v4_resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v4_view.header().id, 0x1234);
        assert_eq!(v4_view.answers().count(), 1);
        assert_eq!(transport.in_flight(), 0);

        // IPv6 loopback check (skip gracefully only if host disables IPv6 loopback).
        if let Ok(v6_server) = UdpSocket::bind("[::1]:0").await {
            let v6_addr = v6_server.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                if let Ok((n, peer)) = v6_server.recv_from(&mut buf).await
                    && let Ok(qview) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT)
                {
                    let resp = build_response(qview.header().id, "example.com.", false);
                    let _ = v6_server.send_to(&resp, peer).await;
                }
            });
            let v6_req = ExchangeRequest::new(
                build_query(0x5678, "example.com."),
                v6_addr,
                Duration::from_secs(2),
                TransportProtocol::Udp,
            );
            let v6_resp = transport.exchange(&v6_req).await.unwrap();
            let v6_view = MessageView::parse(&v6_resp.wire, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(v6_view.header().id, 0x5678);
            assert_eq!(transport.in_flight(), 0);
        }
    }

    #[tokio::test]
    async fn preserves_truncated_tc_response() {
        let addr = spawn_echo_server("127.0.0.1:0", true).await;
        let transport = UdpTransport::with_default_limits();
        let req = ExchangeRequest::new(
            build_query(0x2222, "example.com."),
            addr,
            Duration::from_secs(2),
            TransportProtocol::Udp,
        );
        let resp = transport.exchange(&req).await.unwrap();
        let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert!(view.header().flags.is_truncated());
        assert_eq!(view.header().id, 0x2222);
    }

    #[tokio::test]
    async fn ignores_stray_mismatched_id_then_accepts_valid_reply() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let qview = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
            let stray = build_response(qview.header().id.wrapping_add(1), "example.com.", false);
            let good = build_response(qview.header().id, "example.com.", false);
            let _ = server.send_to(&stray, peer).await;
            let _ = server.send_to(&good, peer).await;
        });

        let transport = UdpTransport::with_default_limits().with_socket_pooling(true);
        let req = ExchangeRequest::new(
            build_query(0x3333, "example.com."),
            addr,
            Duration::from_secs(2),
            TransportProtocol::Udp,
        );
        let resp = transport.exchange(&req).await.unwrap();
        let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view.header().id, 0x3333);
    }

    #[tokio::test]
    async fn timeout_cancellation_queue_full_and_oversized_query() {
        // Silent server to exercise timeout, cancellation, and concurrency bound.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();

        let limits = TransportLimits {
            max_in_flight: 1,
            ..TransportLimits::DEFAULT
        };
        let transport = UdpTransport::new(limits);

        // Oversized query rejected before socket I/O.
        let oversized = ExchangeRequest::new(
            vec![0u8; usize::from(limits.max_udp_payload) + 1],
            addr,
            Duration::from_millis(50),
            TransportProtocol::Udp,
        );
        assert!(matches!(
            transport.exchange(&oversized).await,
            Err(TransportError::FrameTooLarge { .. })
        ));
        assert_eq!(transport.in_flight(), 0);

        // Short query rejected before socket I/O.
        let short = ExchangeRequest::new(
            vec![0u8; HEADER_LEN - 1],
            addr,
            Duration::from_millis(50),
            TransportProtocol::Udp,
        );
        assert!(matches!(
            transport.exchange(&short).await,
            Err(TransportError::Protocol(DecodeError::UnexpectedEof))
        ));

        // Malformed query (valid header length claiming 1 question, missing body) fails immediately.
        let malformed = ExchangeRequest::new(
            vec![
                0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            addr,
            Duration::from_secs(5),
            TransportProtocol::Udp,
        );
        assert!(matches!(
            transport.exchange(&malformed).await,
            Err(TransportError::Protocol(DecodeError::UnexpectedEof))
        ));
        assert_eq!(transport.in_flight(), 0);

        // Timeout returns TransportError::Timeout and releases permit.
        let req1 = ExchangeRequest::new(
            build_query(0x4444, "example.com."),
            addr,
            Duration::from_millis(40),
            TransportProtocol::Udp,
        );
        assert!(matches!(
            transport.exchange(&req1).await,
            Err(TransportError::Timeout)
        ));
        assert_eq!(transport.in_flight(), 0);

        // QueueFull while first exchange is in flight, then cancellation releases permit.
        let t_clone = transport.clone();
        let req_hold = ExchangeRequest::new(
            build_query(0x5555, "example.com."),
            addr,
            Duration::from_secs(5),
            TransportProtocol::Udp,
        );
        let handle = tokio::spawn(async move { t_clone.exchange(&req_hold).await });
        while transport.in_flight() == 0 {
            tokio::task::yield_now().await;
        }
        let req_second = ExchangeRequest::new(
            build_query(0x6666, "example.com."),
            addr,
            Duration::from_secs(1),
            TransportProtocol::Udp,
        );
        assert!(matches!(
            transport.exchange(&req_second).await,
            Err(TransportError::QueueFull)
        ));
        handle.abort();
        let _ = handle.await;
        assert_eq!(transport.in_flight(), 0);
        assert_eq!(transport.idle_sockets(), 0);

        drop(silent);
    }

    #[tokio::test]
    async fn socket_pool_reuses_clean_socket_and_discards_dirty_ones() {
        let mode = Arc::new(std::sync::atomic::AtomicU8::new(0)); // 0=clean, 1=stray+good, 2=silent
        let mode_task = Arc::clone(&mode);
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel::<SocketAddr>(8);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                let _ = peer_tx.send(peer).await;
                let Ok(qview) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                    continue;
                };
                match mode_task.load(std::sync::atomic::Ordering::Relaxed) {
                    0 => {
                        let resp = build_response(qview.header().id, "example.com.", false);
                        let _ = server.send_to(&resp, peer).await;
                    }
                    1 => {
                        let stray = build_response(
                            qview.header().id.wrapping_add(1),
                            "example.com.",
                            false,
                        );
                        let good = build_response(qview.header().id, "example.com.", false);
                        let _ = server.send_to(&stray, peer).await;
                        let _ = server.send_to(&good, peer).await;
                    }
                    _ => {}
                }
            }
        });

        let transport = UdpTransport::with_default_limits().with_socket_pooling(true);
        let make_req = |id: u16, timeout: Duration| {
            ExchangeRequest::new(
                build_query(id, "example.com."),
                addr,
                timeout,
                TransportProtocol::Udp,
            )
        };

        // 1. Two consecutive clean exchanges reuse the exact same local socket port.
        let _ = transport
            .exchange(&make_req(0x1001, Duration::from_secs(2)))
            .await
            .unwrap();
        let p1 = peer_rx.recv().await.unwrap();
        assert_eq!(transport.idle_sockets(), 1);

        let _ = transport
            .exchange(&make_req(0x1002, Duration::from_secs(2)))
            .await
            .unwrap();
        let p2 = peer_rx.recv().await.unwrap();
        assert_eq!(p1, p2);
        assert_eq!(transport.idle_sockets(), 1);

        // 2. Mismatched TXID marks socket dirty -> discarded after exchange finishes.
        mode.store(1, std::sync::atomic::Ordering::Relaxed);
        let _ = transport
            .exchange(&make_req(0x1003, Duration::from_secs(2)))
            .await
            .unwrap();
        let _ = peer_rx.recv().await.unwrap();
        assert_eq!(transport.idle_sockets(), 0);

        // 3. Next clean exchange binds a fresh socket.
        mode.store(0, std::sync::atomic::Ordering::Relaxed);
        let _ = transport
            .exchange(&make_req(0x1004, Duration::from_secs(2)))
            .await
            .unwrap();
        let p4 = peer_rx.recv().await.unwrap();
        assert_eq!(transport.idle_sockets(), 1);

        // 4. Timeout discards the socket immediately.
        mode.store(2, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(
            transport
                .exchange(&make_req(0x1005, Duration::from_millis(40)))
                .await,
            Err(TransportError::Timeout)
        ));
        let p5 = peer_rx.recv().await.unwrap();
        assert_eq!(p5, p4);
        assert_eq!(transport.idle_sockets(), 0);
    }
}
