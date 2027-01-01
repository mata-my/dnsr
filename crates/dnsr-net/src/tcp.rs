//! Asynchronous pooled and pipelined TCP DNS transport (RFC 7766 sections 6–8).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use dnsr_proto::MessageView;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};

use crate::config::{TransportLimits, TransportProtocol};
use crate::error::TransportError;
use crate::framing::{TCP_LEN_PREFIX_BYTES, encode_tcp_frame, read_tcp_frame_len};
use crate::transport::{DnsTransport, ExchangeRequest, ExchangeResponse};

/// Default idle timeout before closing an unused persistent TCP connection (RFC 7766 §6.2.3).
pub const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

type InFlightMap = HashMap<u16, oneshot::Sender<Result<Vec<u8>, TransportError>>>;
type PoolMap = HashMap<SocketAddr, Vec<Arc<PooledConn>>>;

fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn clone_terminal_error(err: &TransportError) -> TransportError {
    match err {
        TransportError::FrameTooLarge { len, max } => TransportError::FrameTooLarge {
            len: *len,
            max: *max,
        },
        TransportError::EmptyFrame => TransportError::EmptyFrame,
        TransportError::Timeout => TransportError::Timeout,
        _ => TransportError::Closed,
    }
}

fn fail_all_waiters(closed: &AtomicBool, in_flight: &Mutex<InFlightMap>, err: &TransportError) {
    closed.store(true, Ordering::Release);
    let waiters: Vec<_> = {
        let mut map = lock_unpoison(in_flight);
        map.drain().map(|(_, tx)| tx).collect()
    };
    for tx in waiters {
        let _ = tx.send(Err(clone_terminal_error(err)));
    }
}

struct PooledConn {
    tx: mpsc::Sender<Vec<u8>>,
    in_flight: Arc<Mutex<InFlightMap>>,
    closed: Arc<AtomicBool>,
    shutdown: Arc<Notify>,
}

impl PooledConn {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.tx.is_closed()
    }

    fn try_reserve_id(
        &self,
        id: u16,
    ) -> Option<oneshot::Receiver<Result<Vec<u8>, TransportError>>> {
        if self.is_closed() {
            return None;
        }
        let mut map = lock_unpoison(&self.in_flight);
        if self.is_closed() || map.contains_key(&id) {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        map.insert(id, tx);
        Some(rx)
    }

    fn close_now(&self) {
        fail_all_waiters(&self.closed, &self.in_flight, &TransportError::Closed);
        self.shutdown.notify_waiters();
    }
}

struct InFlightGuard {
    in_flight: Arc<Mutex<InFlightMap>>,
    id: u16,
    active: bool,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            let mut map = lock_unpoison(&self.in_flight);
            map.remove(&self.id);
        }
    }
}

fn prune_pool(pool: &mut PoolMap) -> usize {
    let mut total = 0usize;
    pool.retain(|_, conns| {
        conns.retain(|conn| !conn.is_closed());
        total = total.saturating_add(conns.len());
        !conns.is_empty()
    });
    total
}

fn spawn_writer(
    mut write_half: OwnedWriteHalf,
    mut rx: mpsc::Receiver<Vec<u8>>,
    limits: TransportLimits,
    closed: Arc<AtomicBool>,
    in_flight: Arc<Mutex<InFlightMap>>,
    shutdown: Arc<Notify>,
) {
    tokio::spawn(async move {
        let mut frame_buf = Vec::new();
        loop {
            let notified = shutdown.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if closed.load(Ordering::Acquire) {
                let _ = write_half.shutdown().await;
                break;
            }
            let msg = tokio::select! {
                () = &mut notified => {
                    let _ = write_half.shutdown().await;
                    break;
                }
                maybe_msg = rx.recv() => match maybe_msg {
                    Some(msg) => msg,
                    None => {
                        let _ = write_half.shutdown().await;
                        break;
                    }
                }
            };

            let required = msg.len().saturating_add(TCP_LEN_PREFIX_BYTES);
            if frame_buf.len() < required {
                frame_buf.resize(required, 0);
            }
            let written = match encode_tcp_frame(&msg, &mut frame_buf, &limits) {
                Ok(n) => n,
                Err(err) => {
                    fail_all_waiters(&closed, &in_flight, &err);
                    shutdown.notify_waiters();
                    break;
                }
            };
            let Some(frame) = frame_buf.get(..written) else {
                fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                shutdown.notify_waiters();
                break;
            };
            if write_half.write_all(frame).await.is_err() || write_half.flush().await.is_err() {
                fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                shutdown.notify_waiters();
                break;
            }
        }
    });
}

fn spawn_reader(
    mut read_half: OwnedReadHalf,
    limits: TransportLimits,
    idle_timeout: Duration,
    read_timeout: Duration,
    closed: Arc<AtomicBool>,
    in_flight: Arc<Mutex<InFlightMap>>,
    shutdown: Arc<Notify>,
) {
    tokio::spawn(async move {
        let mut prefix = [0u8; TCP_LEN_PREFIX_BYTES];
        let mut filled = 0usize;
        let mut frame_deadline: Option<Instant> = None;

        loop {
            while filled < TCP_LEN_PREFIX_BYTES {
                let notified = shutdown.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if closed.load(Ordering::Acquire) {
                    fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                    return;
                }
                let Some(slice) = prefix.get_mut(filled..) else {
                    fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                    shutdown.notify_waiters();
                    return;
                };
                let wait_timeout = if filled > 0 {
                    let dl = *frame_deadline.get_or_insert_with(|| Instant::now() + read_timeout);
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        fail_all_waiters(&closed, &in_flight, &TransportError::Timeout);
                        shutdown.notify_waiters();
                        return;
                    }
                    rem
                } else {
                    idle_timeout
                };
                let read_res = tokio::select! {
                    () = &mut notified => {
                        fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                        return;
                    }
                    res = tokio::time::timeout(wait_timeout, read_half.read(slice)) => res,
                };

                match read_res {
                    Err(_elapsed) => {
                        if filled == 0 {
                            let should_close = {
                                let map = lock_unpoison(&in_flight);
                                if map.is_empty() {
                                    closed.store(true, Ordering::Release);
                                    true
                                } else {
                                    false
                                }
                            };
                            if should_close {
                                shutdown.notify_waiters();
                                return;
                            }
                        } else {
                            // Partial frame prefix timed out — fail waiters and close socket.
                            fail_all_waiters(&closed, &in_flight, &TransportError::Timeout);
                            shutdown.notify_waiters();
                            return;
                        }
                    }
                    Ok(Ok(0)) | Ok(Err(_)) => {
                        fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                        shutdown.notify_waiters();
                        return;
                    }
                    Ok(Ok(n)) => {
                        if filled == 0 && n > 0 {
                            frame_deadline = Some(Instant::now() + read_timeout);
                        }
                        filled = filled.saturating_add(n);
                    }
                }
            }

            filled = 0;
            let payload_len = match read_tcp_frame_len(prefix, &limits) {
                Ok(len) => len,
                Err(err) => {
                    fail_all_waiters(&closed, &in_flight, &err);
                    shutdown.notify_waiters();
                    return;
                }
            };

            let mut payload = vec![0u8; payload_len];
            let notified = shutdown.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if closed.load(Ordering::Acquire) {
                fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                return;
            }
            let body_timeout = frame_deadline.take().map_or(read_timeout, |dl| {
                dl.saturating_duration_since(Instant::now())
            });
            if body_timeout.is_zero() {
                fail_all_waiters(&closed, &in_flight, &TransportError::Timeout);
                shutdown.notify_waiters();
                return;
            }
            let body_res = tokio::select! {
                () = &mut notified => {
                    fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                    return;
                }
                res = tokio::time::timeout(body_timeout, read_half.read_exact(&mut payload)) => res,
            };
            match body_res {
                Ok(Ok(_)) => {}
                Err(_elapsed) => {
                    fail_all_waiters(&closed, &in_flight, &TransportError::Timeout);
                    shutdown.notify_waiters();
                    return;
                }
                Ok(Err(_)) => {
                    fail_all_waiters(&closed, &in_flight, &TransportError::Closed);
                    shutdown.notify_waiters();
                    return;
                }
            }

            if let Some(id_bytes) = payload.get(0..2)
                && let Ok(arr) = <[u8; 2]>::try_from(id_bytes)
            {
                let id = u16::from_be_bytes(arr);
                let waiter = {
                    let mut map = lock_unpoison(&in_flight);
                    map.remove(&id)
                };
                if let Some(tx) = waiter {
                    let _ = tx.send(Ok(payload));
                }
            }
        }
    });
}

/// Asynchronous persistent, pipelined TCP DNS transport (RFC 7766).
#[derive(Clone)]
pub struct TcpTransport {
    limits: TransportLimits,
    idle_timeout: Duration,
    read_timeout: Duration,
    semaphore: Arc<Semaphore>,
    pool: Arc<Mutex<PoolMap>>,
}

impl TcpTransport {
    /// Creates a `TcpTransport` enforcing explicit `limits` with [`DEFAULT_TCP_IDLE_TIMEOUT`].
    #[must_use]
    pub fn new(limits: TransportLimits) -> Self {
        Self::with_idle_timeout(limits, DEFAULT_TCP_IDLE_TIMEOUT)
    }

    /// Creates a `TcpTransport` configured with [`TransportLimits::DEFAULT`].
    #[must_use]
    pub fn with_default_limits() -> Self {
        Self::new(TransportLimits::DEFAULT)
    }

    /// Creates a `TcpTransport` with explicit `limits` and idle connection timeout.
    #[must_use]
    pub fn with_idle_timeout(limits: TransportLimits, idle_timeout: Duration) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(limits.max_in_flight)),
            pool: Arc::new(Mutex::new(HashMap::new())),
            limits,
            idle_timeout,
            read_timeout: limits.default_timeout,
        }
    }

    /// Sets the per-frame read deadline bounding partial prefixes and payload reads.
    #[must_use]
    pub const fn with_read_timeout(mut self, read_timeout: Duration) -> Self {
        self.read_timeout = read_timeout;
        self
    }

    /// Returns the active [`TransportLimits`].
    #[must_use]
    pub const fn limits(&self) -> &TransportLimits {
        &self.limits
    }

    /// Returns the number of currently active in-flight TCP exchanges.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.limits
            .max_in_flight
            .saturating_sub(self.semaphore.available_permits())
    }

    /// Prunes closed connections and returns the count of live pooled TCP connections.
    #[must_use]
    pub fn pooled_connections(&self) -> usize {
        let mut pool = lock_unpoison(&self.pool);
        prune_pool(&mut pool)
    }

    /// Closes all pooled TCP connections and fails any pending in-flight waiters with
    /// [`TransportError::Closed`].
    pub fn shutdown(&self) {
        let conns: Vec<Arc<PooledConn>> = {
            let mut pool = lock_unpoison(&self.pool);
            pool.drain().flat_map(|(_, list)| list).collect()
        };
        for conn in conns {
            conn.close_now();
        }
    }

    async fn acquire_conn(
        &self,
        server: SocketAddr,
        query_id: u16,
    ) -> Result<
        (
            Arc<PooledConn>,
            oneshot::Receiver<Result<Vec<u8>, TransportError>>,
        ),
        TransportError,
    > {
        {
            let mut pool = lock_unpoison(&self.pool);
            let total_live = prune_pool(&mut pool);
            if let Some(conns) = pool.get(&server) {
                for conn in conns {
                    if let Some(rx) = conn.try_reserve_id(query_id) {
                        return Ok((Arc::clone(conn), rx));
                    }
                }
            }
            if total_live >= self.limits.max_idle_connections {
                return Err(TransportError::PoolExhausted);
            }
        }

        let stream = TcpStream::connect(server).await?;
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();

        let (tx, rx_writer) = mpsc::channel(self.limits.max_in_flight.max(1));
        let in_flight = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(Notify::new());

        let conn = Arc::new(PooledConn {
            tx,
            in_flight: Arc::clone(&in_flight),
            closed: Arc::clone(&closed),
            shutdown: Arc::clone(&shutdown),
        });
        let Some(rx_waiter) = conn.try_reserve_id(query_id) else {
            conn.close_now();
            return Err(TransportError::Closed);
        };

        {
            let mut pool = lock_unpoison(&self.pool);
            let total_live = prune_pool(&mut pool);
            if total_live >= self.limits.max_idle_connections {
                conn.close_now();
                return Err(TransportError::PoolExhausted);
            }
            pool.entry(server).or_default().push(Arc::clone(&conn));
        }

        spawn_writer(
            write_half,
            rx_writer,
            self.limits,
            Arc::clone(&closed),
            Arc::clone(&in_flight),
            Arc::clone(&shutdown),
        );
        spawn_reader(
            read_half,
            self.limits,
            self.idle_timeout,
            self.read_timeout,
            closed,
            in_flight,
            shutdown,
        );

        Ok((conn, rx_waiter))
    }
}

impl Default for TcpTransport {
    fn default() -> Self {
        Self::with_default_limits()
    }
}

impl DnsTransport for TcpTransport {
    async fn exchange(&self, req: &ExchangeRequest) -> Result<ExchangeResponse, TransportError> {
        let _ = MessageView::parse(&req.query_wire, self.limits.decode_limits)?;
        self.limits.check_tcp_frame_len(req.query_wire.len())?;
        let query_id = req.query_id()?;

        let _permit = self
            .semaphore
            .try_acquire()
            .map_err(|_| TransportError::QueueFull)?;

        let started = Instant::now();
        tokio::time::timeout(req.timeout, async {
            let (conn, rx) = self.acquire_conn(req.server, query_id).await?;
            let mut guard = InFlightGuard {
                in_flight: Arc::clone(&conn.in_flight),
                id: query_id,
                active: true,
            };
            conn.tx
                .send(req.query_wire.clone())
                .await
                .map_err(|_| TransportError::Closed)?;
            let wire = rx.await.map_err(|_| TransportError::Closed)??;
            guard.active = false;

            let response = ExchangeResponse {
                wire,
                protocol: TransportProtocol::Tcp,
                elapsed: started.elapsed(),
            };
            response.validate_for_request(req, &self.limits.decode_limits)?;
            Ok(response)
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }
}

#[cfg(all(test, feature = "tokio"))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;

    use dnsr_proto::{
        DecodeError, HeaderFlags, MessageBuilder, Name, Question, RData, RecordClass, RecordType,
        ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
    };
    use tokio::net::TcpListener;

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

    fn build_response(id: u16, name: &str, answer_count: usize) -> Vec<u8> {
        let flags = HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR);
        let mut buf = vec![0u8; 16_384];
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
        for i in 0..answer_count {
            assert!(
                b.try_push_answer(&ResourceRecord::new(
                    qname.clone(),
                    RecordClass::IN,
                    Ttl::from_wire(60),
                    RData::A(Ipv4Addr::new(192, 0, (i / 256) as u8, (i % 256) as u8)),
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
    async fn reuses_persistent_connection_and_handles_large_and_ipv6() {
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    while let Ok(query) = read_frame(&mut sock).await {
                        let qview = MessageView::parse(&query, ResourceLimits::DEFAULT).unwrap();
                        let count = if qview.header().id == 2 { 350 } else { 1 };
                        let resp = build_response(qview.header().id, "example.com.", count);
                        if write_frame(&mut sock, &resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let transport = TcpTransport::with_default_limits();
        let r1 = transport
            .exchange(&ExchangeRequest::new(
                build_query(1, "example.com."),
                addr,
                Duration::from_secs(2),
                TransportProtocol::Tcp,
            ))
            .await
            .unwrap();
        let r2 = transport
            .exchange(&ExchangeRequest::new(
                build_query(2, "example.com."),
                addr,
                Duration::from_secs(2),
                TransportProtocol::Tcp,
            ))
            .await
            .unwrap();

        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert_eq!(r1.protocol, TransportProtocol::Tcp);
        assert!(r2.wire.len() > 4096);
        let v2 = MessageView::parse(&r2.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v2.answers().count(), 350);
        transport.shutdown();

        // IPv6 loopback check (skip gracefully only if host disables IPv6 loopback).
        if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
            let v6_addr = v6_listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((mut sock, _)) = v6_listener.accept().await
                    && let Ok(query) = read_frame(&mut sock).await
                    && let Ok(qview) = MessageView::parse(&query, ResourceLimits::DEFAULT)
                {
                    let resp = build_response(qview.header().id, "example.com.", 1);
                    let _ = write_frame(&mut sock, &resp).await;
                }
            });
            let v6_resp = transport
                .exchange(&ExchangeRequest::new(
                    build_query(0x66, "example.com."),
                    v6_addr,
                    Duration::from_secs(2),
                    TransportProtocol::Tcp,
                ))
                .await
                .unwrap();
            let v6_view = MessageView::parse(&v6_resp.wire, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(v6_view.header().id, 0x66);
        }
    }

    #[tokio::test]
    async fn pipelines_out_of_order_responses_on_single_connection() {
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            // Warm-up query establishes the persistent connection before concurrent pipelining.
            let q0 = read_frame(&mut sock).await.unwrap();
            let id0 = MessageView::parse(&q0, ResourceLimits::DEFAULT)
                .unwrap()
                .header()
                .id;
            write_frame(&mut sock, &build_response(id0, "example.com.", 1))
                .await
                .unwrap();
            let q1 = read_frame(&mut sock).await.unwrap();
            let q2 = read_frame(&mut sock).await.unwrap();
            let id1 = MessageView::parse(&q1, ResourceLimits::DEFAULT)
                .unwrap()
                .header()
                .id;
            let id2 = MessageView::parse(&q2, ResourceLimits::DEFAULT)
                .unwrap()
                .header()
                .id;
            // Reply in reverse order [id2, id1].
            write_frame(&mut sock, &build_response(id2, "example.com.", 1))
                .await
                .unwrap();
            write_frame(&mut sock, &build_response(id1, "example.com.", 1))
                .await
                .unwrap();
        });

        let transport = TcpTransport::with_default_limits();
        let warm = transport
            .exchange(&ExchangeRequest::new(
                build_query(0x100, "example.com."),
                addr,
                Duration::from_secs(2),
                TransportProtocol::Tcp,
            ))
            .await
            .unwrap();
        assert_eq!(
            MessageView::parse(&warm.wire, ResourceLimits::DEFAULT)
                .unwrap()
                .header()
                .id,
            0x100
        );

        let req1 = ExchangeRequest::new(
            build_query(0x101, "example.com."),
            addr,
            Duration::from_secs(2),
            TransportProtocol::Tcp,
        );
        let req2 = ExchangeRequest::new(
            build_query(0x202, "example.com."),
            addr,
            Duration::from_secs(2),
            TransportProtocol::Tcp,
        );
        let (r1, r2) = tokio::join!(transport.exchange(&req1), transport.exchange(&req2));
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        let v1 = MessageView::parse(&r1.wire, ResourceLimits::DEFAULT).unwrap();
        let v2 = MessageView::parse(&r2.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v1.header().id, 0x101);
        assert_eq!(v2.header().id, 0x202);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn handles_zero_length_frame_and_server_close_mid_flight() {
        // Zero-length frame fails waiters without hanging.
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = l1.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = l1.accept().await.unwrap();
            let _ = read_frame(&mut sock).await;
            let _ = sock.write_all(&[0x00, 0x00]).await;
            let _ = sock.flush().await;
        });

        let transport = TcpTransport::with_default_limits();
        let res = transport
            .exchange(&ExchangeRequest::new(
                build_query(0x303, "example.com."),
                addr1,
                Duration::from_secs(2),
                TransportProtocol::Tcp,
            ))
            .await;
        assert!(matches!(res, Err(TransportError::EmptyFrame)));

        // Server close mid-flight wakes waiter with Closed.
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = l2.accept().await.unwrap();
            let _ = read_frame(&mut sock).await;
            drop(sock);
        });
        let res2 = transport
            .exchange(&ExchangeRequest::new(
                build_query(0x404, "example.com."),
                addr2,
                Duration::from_secs(2),
                TransportProtocol::Tcp,
            ))
            .await;
        assert!(matches!(res2, Err(TransportError::Closed)));
    }

    #[tokio::test]
    async fn timeout_cleanup_idle_close_and_malformed_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Drop first query silently (trigger caller timeout), answer second query.
            let _ = read_frame(&mut sock).await.unwrap();
            if let Ok(q2) = read_frame(&mut sock).await {
                let id = MessageView::parse(&q2, ResourceLimits::DEFAULT)
                    .unwrap()
                    .header()
                    .id;
                let _ = write_frame(&mut sock, &build_response(id, "example.com.", 1)).await;
            }
            // Stay open until client closes due to idle timeout.
            let mut sink = [0u8; 16];
            let _ = sock.read(&mut sink).await;
        });

        let transport =
            TcpTransport::with_idle_timeout(TransportLimits::DEFAULT, Duration::from_millis(60));

        // Malformed query fails immediately without pooling or sending.
        let malformed = ExchangeRequest::new(
            vec![
                0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            addr,
            Duration::from_secs(2),
            TransportProtocol::Tcp,
        );
        assert!(matches!(
            transport.exchange(&malformed).await,
            Err(TransportError::Protocol(DecodeError::UnexpectedEof))
        ));
        assert_eq!(transport.pooled_connections(), 0);

        // First query times out; guard removes in-flight entry so pool remains healthy.
        let res_timeout = transport
            .exchange(&ExchangeRequest::new(
                build_query(0x505, "example.com."),
                addr,
                Duration::from_millis(40),
                TransportProtocol::Tcp,
            ))
            .await;
        assert!(matches!(res_timeout, Err(TransportError::Timeout)));
        assert_eq!(transport.in_flight(), 0);

        // Second query with the SAME query ID succeeds on the reused connection!
        let ok = transport
            .exchange(&ExchangeRequest::new(
                build_query(0x505, "example.com."),
                addr,
                Duration::from_secs(2),
                TransportProtocol::Tcp,
            ))
            .await
            .unwrap();
        assert_eq!(
            MessageView::parse(&ok.wire, ResourceLimits::DEFAULT)
                .unwrap()
                .header()
                .id,
            0x505
        );
        assert_eq!(transport.pooled_connections(), 1);

        // Idle timeout closes the unused connection cleanly.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(transport.pooled_connections(), 0);
    }

    #[tokio::test]
    async fn shutdown_wakes_in_flight_waiter_promptly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let _ = read_frame(&mut sock).await;
            let mut sink = [0u8; 16];
            let _ = sock.read(&mut sink).await;
        });

        let transport = TcpTransport::with_default_limits();
        let t_clone = transport.clone();
        let handle = tokio::spawn(async move {
            t_clone
                .exchange(&ExchangeRequest::new(
                    build_query(0x707, "example.com."),
                    addr,
                    Duration::from_secs(5),
                    TransportProtocol::Tcp,
                ))
                .await
        });
        while transport.pooled_connections() == 0 {
            tokio::task::yield_now().await;
        }
        transport.shutdown();
        let res = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(res, Err(TransportError::Closed)));
        assert_eq!(transport.pooled_connections(), 0);
        assert_eq!(transport.in_flight(), 0);
    }
}
