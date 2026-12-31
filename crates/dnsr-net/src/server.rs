//! Shared async dual-stack UDP and RFC 7766 TCP DNS server loop engine.
//!
//! Centralizes socket binding, bounded concurrency semaphores, TCP length-prefix framing,
//! idle/read timeouts, multi-frame response streaming (e.g., AXFR), and lost-wakeup-safe
//! graceful shutdown so higher-level servers do not duplicate transport lifecycle loops.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::config::TransportLimits;
use crate::framing::{TCP_LEN_PREFIX_BYTES, encode_tcp_frame, read_tcp_frame_len};

/// Default UDP receive and response scratch buffer size in bytes.
pub const DEFAULT_UDP_BUF_BYTES: usize = 4096;

/// Default number of UDP receive worker tasks per configured listener address.
pub const DEFAULT_UDP_WORKERS: usize = 1;

const MAX_BUFFER_POOL_CAP: usize = 256;

/// Default maximum concurrent in-flight queries across UDP and TCP listeners.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 1024;

/// Default maximum concurrent active TCP connections.
pub const DEFAULT_MAX_TCP_CONNECTIONS: usize = 256;

/// Default TCP idle timeout between persistent queries (RFC 7766 section 6.2.3).
pub const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default TCP frame read/write timeout.
pub const DEFAULT_TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Listener bind addresses, concurrency limits, and timeouts for [`BoundDnsServer`].
#[derive(Debug, Clone)]
pub struct ServerListenerConfig {
    /// UDP bind socket addresses (supports `:0` ephemeral ports).
    pub udp_addrs: Vec<SocketAddr>,
    /// TCP bind socket addresses (supports `:0` ephemeral ports).
    pub tcp_addrs: Vec<SocketAddr>,
    /// Maximum concurrent in-flight queries before shedding excess traffic.
    pub max_in_flight: usize,
    /// Maximum concurrent live TCP connections.
    pub max_tcp_connections: usize,
    /// Maximum idle duration waiting for the next TCP frame prefix.
    pub tcp_idle_timeout: Duration,
    /// Maximum duration reading a TCP payload or writing a framed response.
    pub tcp_read_timeout: Duration,
    /// RFC 7766 framing limits applied to incoming and outgoing TCP messages.
    pub transport_limits: TransportLimits,
    /// UDP receive and response buffer size in bytes.
    pub udp_buf_bytes: usize,
    /// Number of UDP receive worker tasks per configured UDP listener address.
    ///
    /// On Unix with an explicit non-zero port, each worker binds its own `SO_REUSEPORT` socket.
    /// On ephemeral `:0` ports or non-Unix platforms, workers share a single bound `UdpSocket`.
    pub udp_workers: usize,
}

impl Default for ServerListenerConfig {
    fn default() -> Self {
        Self {
            udp_addrs: Vec::new(),
            tcp_addrs: Vec::new(),
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_tcp_connections: DEFAULT_MAX_TCP_CONNECTIONS,
            tcp_idle_timeout: DEFAULT_TCP_IDLE_TIMEOUT,
            tcp_read_timeout: DEFAULT_TCP_READ_TIMEOUT,
            transport_limits: TransportLimits::DEFAULT,
            udp_buf_bytes: DEFAULT_UDP_BUF_BYTES,
            udp_workers: DEFAULT_UDP_WORKERS,
        }
    }
}

/// Lazy stream of framed DNS response messages yielded one TCP frame at a time.
pub type TcpFrameStream = Box<dyn Iterator<Item = Vec<u8>> + Send>;

/// Outcome returned by [`DnsServerHandler::handle_tcp`] for one received DNS query frame.
pub enum TcpQueryOutcome {
    /// Single response message written into `resp_buf[..len]`.
    Single(usize),
    /// Lazy multi-message response stream (for example, RFC 5936 AXFR) sent one frame at a time.
    Stream(TcpFrameStream),
    /// No response written; keep the TCP connection open for subsequent queries.
    Drop,
    /// No response written; terminate the TCP connection immediately.
    Close,
}

impl std::fmt::Debug for TcpQueryOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Single(len) => f.debug_tuple("Single").field(len).finish(),
            Self::Stream(_) => f.write_str("Stream(<frame-iter>)"),
            Self::Drop => f.write_str("Drop"),
            Self::Close => f.write_str("Close"),
        }
    }
}

/// Protocol dispatch hook invoked by [`RunningDnsServer`] for UDP datagrams and TCP frames.
pub trait DnsServerHandler: Send + Sync + 'static {
    /// Handles one incoming UDP DNS query datagram, writing any reply into `resp_buf`.
    fn handle_udp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> Option<usize>;

    /// Handles one framed TCP DNS query message, optionally writing a single reply into `resp_buf`.
    fn handle_tcp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> TcpQueryOutcome;

    /// Invoked when a query or TCP connection is shed due to semaphore saturation.
    fn on_drop(&self) {}

    /// Invoked when a framing or transport-level handler error occurs.
    fn on_error(&self) {}
}

/// Boxed future type returned by [`AsyncDnsServerHandler`] methods.
pub type ServerHandlerFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Async protocol dispatch hook invoked by [`RunningDnsServer`] for UDP datagrams and TCP frames.
///
/// Unlike [`DnsServerHandler`], UDP queries dispatched through an async handler execute on bounded
/// spawned tasks so slow upstream forwarding never stalls the UDP receive loop.
pub trait AsyncDnsServerHandler: Send + Sync + 'static {
    /// Handles one incoming UDP DNS query datagram, writing any reply into `resp_buf`.
    fn handle_udp<'a>(
        &'a self,
        peer: SocketAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, Option<usize>>;

    /// Handles one framed TCP DNS query message, optionally writing a single reply into `resp_buf`.
    fn handle_tcp<'a>(
        &'a self,
        peer: SocketAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, TcpQueryOutcome>;

    /// Invoked when a query or TCP connection is shed due to semaphore saturation.
    fn on_drop(&self) {}

    /// Invoked when a framing or transport-level handler error occurs.
    fn on_error(&self) {}
}

impl std::fmt::Debug for dyn AsyncDnsServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AsyncDnsServerHandler")
    }
}

#[derive(Debug, Clone)]
enum HandlerKind {
    Sync(Arc<dyn DnsServerHandler>),
    Async(Arc<dyn AsyncDnsServerHandler>),
}

impl HandlerKind {
    fn on_drop(&self) {
        match self {
            Self::Sync(h) => h.on_drop(),
            Self::Async(h) => h.on_drop(),
        }
    }

    fn on_error(&self) {
        match self {
            Self::Sync(h) => h.on_error(),
            Self::Async(h) => h.on_error(),
        }
    }
}

/// Bound dual-stack UDP/TCP server ready to spawn onto a Tokio runtime.
#[derive(Debug)]
pub struct BoundDnsServer {
    config: ServerListenerConfig,
    udp_sockets: Vec<Arc<UdpSocket>>,
    tcp_listeners: Vec<TcpListener>,
    local_udp_addrs: Vec<SocketAddr>,
    local_tcp_addrs: Vec<SocketAddr>,
    handler: HandlerKind,
}

impl std::fmt::Debug for dyn DnsServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DnsServerHandler")
    }
}

impl BoundDnsServer {
    /// Binds all configured UDP and TCP sockets and attaches synchronous `handler`.
    pub async fn bind(
        config: ServerListenerConfig,
        handler: Arc<dyn DnsServerHandler>,
    ) -> Result<Self, io::Error> {
        Self::bind_kind(config, HandlerKind::Sync(handler)).await
    }

    /// Binds all configured UDP and TCP sockets and attaches asynchronous `handler`.
    pub async fn bind_async(
        config: ServerListenerConfig,
        handler: Arc<dyn AsyncDnsServerHandler>,
    ) -> Result<Self, io::Error> {
        Self::bind_kind(config, HandlerKind::Async(handler)).await
    }

    async fn bind_kind(
        config: ServerListenerConfig,
        handler: HandlerKind,
    ) -> Result<Self, io::Error> {
        let workers = config.udp_workers.max(1);
        let mut udp_sockets = Vec::with_capacity(config.udp_addrs.len().saturating_mul(workers));
        let mut local_udp_addrs = Vec::with_capacity(config.udp_addrs.len());
        for &addr in &config.udp_addrs {
            #[cfg(unix)]
            if workers > 1 && addr.port() != 0 {
                let first = bind_reuseport_udp(addr)?;
                local_udp_addrs.push(first.local_addr()?);
                udp_sockets.push(Arc::new(first));
                for _ in 1..workers {
                    udp_sockets.push(Arc::new(bind_reuseport_udp(addr)?));
                }
                continue;
            }
            let socket = Arc::new(UdpSocket::bind(addr).await?);
            local_udp_addrs.push(socket.local_addr()?);
            udp_sockets.push(Arc::clone(&socket));
            for _ in 1..workers {
                udp_sockets.push(Arc::clone(&socket));
            }
        }

        let mut tcp_listeners = Vec::with_capacity(config.tcp_addrs.len());
        let mut local_tcp_addrs = Vec::with_capacity(config.tcp_addrs.len());
        for &addr in &config.tcp_addrs {
            let listener = TcpListener::bind(addr).await?;
            local_tcp_addrs.push(listener.local_addr()?);
            tcp_listeners.push(listener);
        }

        Ok(Self {
            config,
            udp_sockets,
            tcp_listeners,
            local_udp_addrs,
            local_tcp_addrs,
            handler,
        })
    }

    /// Returns the bound local UDP socket addresses.
    #[must_use]
    pub fn local_udp_addrs(&self) -> &[SocketAddr] {
        &self.local_udp_addrs
    }

    /// Returns the bound local TCP listener addresses.
    #[must_use]
    pub fn local_tcp_addrs(&self) -> &[SocketAddr] {
        &self.local_tcp_addrs
    }

    /// Spawns all UDP and TCP listener loops and returns a [`RunningDnsServer`] handle.
    #[must_use]
    pub fn spawn(self) -> RunningDnsServer {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let in_flight = Arc::new(Semaphore::new(self.config.max_in_flight.max(1)));
        let tcp_conns = Arc::new(Semaphore::new(self.config.max_tcp_connections.max(1)));
        let udp_buf_bytes = self.config.udp_buf_bytes.max(512);
        let buf_pool = Arc::new(BufferPool::new(
            udp_buf_bytes,
            self.config.max_in_flight.min(MAX_BUFFER_POOL_CAP),
        ));
        let mut tasks = Vec::with_capacity(
            self.udp_sockets
                .len()
                .saturating_add(self.tcp_listeners.len()),
        );

        for socket in self.udp_sockets {
            tasks.push(tokio::spawn(run_udp_listener(
                socket,
                self.handler.clone(),
                Arc::clone(&in_flight),
                Arc::clone(&buf_pool),
                udp_buf_bytes,
                shutdown_rx.clone(),
            )));
        }

        for listener in self.tcp_listeners {
            tasks.push(tokio::spawn(run_tcp_listener(
                listener,
                self.handler.clone(),
                Arc::clone(&in_flight),
                Arc::clone(&tcp_conns),
                self.config.tcp_idle_timeout,
                self.config.tcp_read_timeout,
                self.config.transport_limits,
                shutdown_rx.clone(),
            )));
        }

        RunningDnsServer {
            local_udp_addrs: self.local_udp_addrs,
            local_tcp_addrs: self.local_tcp_addrs,
            shutdown_tx,
            tasks,
        }
    }
}

/// Control handle for a spawned [`BoundDnsServer`].
#[derive(Debug)]
pub struct RunningDnsServer {
    local_udp_addrs: Vec<SocketAddr>,
    local_tcp_addrs: Vec<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningDnsServer {
    /// Returns the bound local UDP socket addresses.
    #[must_use]
    pub fn local_udp_addrs(&self) -> &[SocketAddr] {
        &self.local_udp_addrs
    }

    /// Returns the bound local TCP listener addresses.
    #[must_use]
    pub fn local_tcp_addrs(&self) -> &[SocketAddr] {
        &self.local_tcp_addrs
    }

    /// Signals graceful shutdown and waits for every listener and connection task to exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

#[cfg(unix)]
fn bind_reuseport_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = socket2::Domain::for_address(addr);
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

#[derive(Debug)]
struct BufferPool {
    buf_len: usize,
    cap: usize,
    free: Mutex<Vec<Vec<u8>>>,
}

impl BufferPool {
    fn new(buf_len: usize, cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            buf_len,
            cap,
            free: Mutex::new(Vec::with_capacity(cap.min(64))),
        }
    }

    fn acquire_zeroed(self: &Arc<Self>) -> PooledBuf {
        let mut buf = self
            .free
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .pop()
            .unwrap_or_else(|| vec![0u8; self.buf_len]);
        buf.resize(self.buf_len, 0);
        PooledBuf {
            pool: Arc::clone(self),
            buf,
        }
    }

    fn acquire_copy(self: &Arc<Self>, src: &[u8]) -> PooledBuf {
        let mut buf = self
            .free
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.buf_len.max(src.len())));
        buf.clear();
        buf.extend_from_slice(src);
        PooledBuf {
            pool: Arc::clone(self),
            buf,
        }
    }

    #[cfg(test)]
    fn idle_len(&self) -> usize {
        self.free
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len()
    }
}

struct PooledBuf {
    pool: Arc<BufferPool>,
    buf: Vec<u8>,
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        let mut guard = self.pool.free.lock().unwrap_or_else(|err| err.into_inner());
        if guard.len() < self.pool.cap {
            guard.push(std::mem::take(&mut self.buf));
        }
    }
}

async fn run_udp_listener(
    socket: Arc<UdpSocket>,
    handler: HandlerKind,
    in_flight: Arc<Semaphore>,
    buf_pool: Arc<BufferPool>,
    udp_buf_bytes: usize,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut recv_buf = vec![0u8; udp_buf_bytes];
    let mut resp_buf = vec![0u8; udp_buf_bytes];
    let mut udp_tasks: JoinSet<()> = JoinSet::new();

    loop {
        while udp_tasks.try_join_next().is_some() {}
        if *shutdown_rx.borrow() {
            break;
        }
        let recv_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = socket.recv_from(&mut recv_buf) => res,
        };
        let Ok((n, peer)) = recv_res else {
            if *shutdown_rx.borrow() {
                break;
            }
            continue;
        };
        let Some(query_pkt) = recv_buf.get(..n) else {
            continue;
        };
        match &handler {
            HandlerKind::Sync(sync_handler) => {
                let Ok(_permit) = in_flight.try_acquire() else {
                    sync_handler.on_drop();
                    continue;
                };
                if let Some(resp_len) = sync_handler.handle_udp(peer, query_pkt, &mut resp_buf)
                    && let Some(resp_pkt) = resp_buf.get(..resp_len)
                {
                    let _ = socket.send_to(resp_pkt, peer).await;
                }
            }
            HandlerKind::Async(async_handler) => {
                let Ok(permit) = Arc::clone(&in_flight).try_acquire_owned() else {
                    async_handler.on_drop();
                    continue;
                };
                let query_pooled = buf_pool.acquire_copy(query_pkt);
                let task_pool = Arc::clone(&buf_pool);
                let task_sock = Arc::clone(&socket);
                let task_handler = Arc::clone(async_handler);
                let mut task_shutdown = shutdown_rx.clone();
                udp_tasks.spawn(async move {
                    let _permit = permit;
                    if *task_shutdown.borrow() {
                        return;
                    }
                    let mut task_resp_pooled = task_pool.acquire_zeroed();
                    let handled = tokio::select! {
                        changed = task_shutdown.changed() => {
                            let _ = changed;
                            return;
                        }
                        res = task_handler.handle_udp(peer, &query_pooled.buf, &mut task_resp_pooled.buf) => res,
                    };
                    if let Some(resp_len) = handled
                        && let Some(resp_pkt) = task_resp_pooled.buf.get(..resp_len)
                    {
                        let _ = task_sock.send_to(resp_pkt, peer).await;
                    }
                });
            }
        }
    }

    while udp_tasks.join_next().await.is_some() {}
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_listener(
    listener: TcpListener,
    handler: HandlerKind,
    in_flight: Arc<Semaphore>,
    tcp_conns: Arc<Semaphore>,
    idle_timeout: Duration,
    read_timeout: Duration,
    limits: TransportLimits,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    loop {
        while conn_tasks.try_join_next().is_some() {}
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let Ok((stream, peer)) = accepted else {
            if *shutdown_rx.borrow() {
                break;
            }
            continue;
        };
        let Ok(conn_permit) = Arc::clone(&tcp_conns).try_acquire_owned() else {
            handler.on_drop();
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        conn_tasks.spawn(handle_tcp_connection(
            stream,
            peer,
            handler.clone(),
            Arc::clone(&in_flight),
            idle_timeout,
            read_timeout,
            limits,
            shutdown_rx.clone(),
            conn_permit,
        ));
    }

    while conn_tasks.join_next().await.is_some() {}
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    handler: HandlerKind,
    in_flight: Arc<Semaphore>,
    idle_timeout: Duration,
    read_timeout: Duration,
    limits: TransportLimits,
    mut shutdown_rx: watch::Receiver<bool>,
    _conn_permit: OwnedSemaphorePermit,
) {
    let mut prefix = [0u8; TCP_LEN_PREFIX_BYTES];
    let mut query_buf: Vec<u8> = Vec::new();
    let mut resp_buf = vec![0u8; usize::from(u16::MAX)];
    let mut frame_buf = vec![0u8; usize::from(u16::MAX).saturating_add(TCP_LEN_PREFIX_BYTES)];

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let prefix_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = tokio::time::timeout(idle_timeout, stream.read_exact(&mut prefix)) => res,
        };
        let Ok(Ok(_)) = prefix_res else {
            break;
        };
        let Ok(frame_len) = read_tcp_frame_len(prefix, &limits) else {
            handler.on_error();
            break;
        };
        query_buf.resize(frame_len, 0);
        if *shutdown_rx.borrow() {
            break;
        }
        let body_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                let _ = changed;
                break;
            }
            res = tokio::time::timeout(read_timeout, stream.read_exact(&mut query_buf)) => res,
        };
        let Ok(Ok(_)) = body_res else {
            break;
        };
        let Ok(_permit) = in_flight.try_acquire() else {
            handler.on_drop();
            break;
        };
        let outcome = match &handler {
            HandlerKind::Sync(sync_handler) => {
                sync_handler.handle_tcp(peer, &query_buf, &mut resp_buf)
            }
            HandlerKind::Async(async_handler) => {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        let _ = changed;
                        break;
                    }
                    res = async_handler.handle_tcp(peer, &query_buf, &mut resp_buf) => res,
                }
            }
        };
        match outcome {
            TcpQueryOutcome::Single(resp_len) => {
                let Some(resp_slice) = resp_buf.get(..resp_len) else {
                    handler.on_error();
                    break;
                };
                if !write_framed_message(
                    &mut stream,
                    resp_slice,
                    &mut frame_buf,
                    &limits,
                    read_timeout,
                    &mut shutdown_rx,
                )
                .await
                {
                    break;
                }
            }
            TcpQueryOutcome::Stream(messages) => {
                let mut ok = true;
                for msg in messages {
                    if !write_framed_message(
                        &mut stream,
                        &msg,
                        &mut frame_buf,
                        &limits,
                        read_timeout,
                        &mut shutdown_rx,
                    )
                    .await
                    {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    break;
                }
            }
            TcpQueryOutcome::Drop => continue,
            TcpQueryOutcome::Close => break,
        }
    }
}

async fn write_framed_message(
    stream: &mut TcpStream,
    payload: &[u8],
    frame_buf: &mut [u8],
    limits: &TransportLimits,
    read_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if *shutdown_rx.borrow() {
        return false;
    }
    let Ok(frame_len_out) = encode_tcp_frame(payload, frame_buf, limits) else {
        return false;
    };
    let Some(frame_slice) = frame_buf.get(..frame_len_out) else {
        return false;
    };
    let write_res = tokio::select! {
        changed = shutdown_rx.changed() => {
            let _ = changed;
            return false;
        }
        res = tokio::time::timeout(read_timeout, async {
            stream.write_all(frame_slice).await?;
            stream.flush().await
        }) => res,
    };
    matches!(write_res, Ok(Ok(())))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct TestHandler {
        drops: AtomicUsize,
    }

    impl DnsServerHandler for TestHandler {
        fn handle_udp(
            &self,
            _peer: SocketAddr,
            query: &[u8],
            resp_buf: &mut [u8],
        ) -> Option<usize> {
            let n = query.len().min(resp_buf.len());
            resp_buf[..n].copy_from_slice(&query[..n]);
            Some(n)
        }

        fn handle_tcp(
            &self,
            _peer: SocketAddr,
            query: &[u8],
            resp_buf: &mut [u8],
        ) -> TcpQueryOutcome {
            match query {
                b"drop" => TcpQueryOutcome::Drop,
                b"close" => TcpQueryOutcome::Close,
                b"stream" => {
                    TcpQueryOutcome::Stream(Box::new([b"m1".to_vec(), b"m2".to_vec()].into_iter()))
                }
                other => {
                    let n = other.len().min(resp_buf.len());
                    resp_buf[..n].copy_from_slice(&other[..n]);
                    TcpQueryOutcome::Single(n)
                }
            }
        }

        fn on_drop(&self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn send_frame(stream: &mut TcpStream, payload: &[u8]) {
        let mut frame = vec![0u8; payload.len() + TCP_LEN_PREFIX_BYTES];
        let flen = encode_tcp_frame(payload, &mut frame, &TransportLimits::DEFAULT).unwrap();
        stream.write_all(&frame[..flen]).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn recv_frame(stream: &mut TcpStream) -> Vec<u8> {
        let mut prefix = [0u8; TCP_LEN_PREFIX_BYTES];
        stream.read_exact(&mut prefix).await.unwrap();
        let len = read_tcp_frame_len(prefix, &TransportLimits::DEFAULT).unwrap();
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        body
    }

    #[tokio::test]
    async fn server_handles_single_stream_drop_close_and_shutdown() {
        let handler = Arc::new(TestHandler {
            drops: AtomicUsize::new(0),
        });
        let cfg = ServerListenerConfig {
            udp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_idle_timeout: Duration::from_secs(2),
            tcp_read_timeout: Duration::from_secs(2),
            ..ServerListenerConfig::default()
        };
        let bound = BoundDnsServer::bind(cfg, handler).await.unwrap();
        let running = bound.spawn();
        let udp_addr = running.local_udp_addrs()[0];
        let tcp_addr = running.local_tcp_addrs()[0];

        // UDP echo.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.send_to(b"hello", udp_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");

        // TCP Single -> Drop (keeps open) -> Stream (2 frames) -> Single -> Close.
        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        send_frame(&mut stream, b"one").await;
        assert_eq!(recv_frame(&mut stream).await, b"one");

        send_frame(&mut stream, b"drop").await;
        send_frame(&mut stream, b"stream").await;
        assert_eq!(recv_frame(&mut stream).await, b"m1");
        assert_eq!(recv_frame(&mut stream).await, b"m2");

        send_frame(&mut stream, b"close").await;
        let mut prefix = [0u8; 2];
        let eof = stream.read_exact(&mut prefix).await;
        assert!(eof.is_err());

        running.shutdown().await;
    }

    #[tokio::test]
    async fn server_enforces_tcp_conn_cap_and_idle_timeout() {
        let handler = Arc::new(TestHandler {
            drops: AtomicUsize::new(0),
        });
        let cfg = ServerListenerConfig {
            tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            max_tcp_connections: 1,
            tcp_idle_timeout: Duration::from_millis(80),
            tcp_read_timeout: Duration::from_secs(1),
            ..ServerListenerConfig::default()
        };
        let bound = BoundDnsServer::bind(cfg, Arc::clone(&handler) as Arc<dyn DnsServerHandler>)
            .await
            .unwrap();
        let running = bound.spawn();
        let tcp_addr = running.local_tcp_addrs()[0];

        let mut c1 = TcpStream::connect(tcp_addr).await.unwrap();
        send_frame(&mut c1, b"ok").await;
        assert_eq!(recv_frame(&mut c1).await, b"ok");

        // Second concurrent connection exceeds cap -> dropped & counted.
        let mut c2 = TcpStream::connect(tcp_addr).await.unwrap();
        let mut p = [0u8; 2];
        let _ = tokio::time::timeout(Duration::from_secs(1), c2.read_exact(&mut p)).await;
        assert!(handler.drops.load(Ordering::Relaxed) >= 1);

        // Idle timeout closes quiet connection c1.
        let res = tokio::time::timeout(Duration::from_secs(1), c1.read_exact(&mut p)).await;
        assert!(matches!(res, Ok(Err(_))));

        running.shutdown().await;
    }

    struct AsyncEchoHandler;

    impl AsyncDnsServerHandler for AsyncEchoHandler {
        fn handle_udp<'a>(
            &'a self,
            _peer: SocketAddr,
            query: &'a [u8],
            resp_buf: &'a mut [u8],
        ) -> ServerHandlerFuture<'a, Option<usize>> {
            Box::pin(async move {
                if query == b"slow" {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                let n = query.len().min(resp_buf.len());
                resp_buf[..n].copy_from_slice(&query[..n]);
                Some(n)
            })
        }

        fn handle_tcp<'a>(
            &'a self,
            _peer: SocketAddr,
            query: &'a [u8],
            resp_buf: &'a mut [u8],
        ) -> ServerHandlerFuture<'a, TcpQueryOutcome> {
            Box::pin(async move {
                let n = query.len().min(resp_buf.len());
                resp_buf[..n].copy_from_slice(&query[..n]);
                TcpQueryOutcome::Single(n)
            })
        }
    }

    #[tokio::test]
    async fn async_server_handles_concurrent_udp_and_tcp_queries_without_stalling() {
        let cfg = ServerListenerConfig {
            udp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_idle_timeout: Duration::from_secs(2),
            tcp_read_timeout: Duration::from_secs(2),
            ..ServerListenerConfig::default()
        };
        let bound = BoundDnsServer::bind_async(cfg, Arc::new(AsyncEchoHandler))
            .await
            .unwrap();
        let running = bound.spawn();
        let udp_addr = running.local_udp_addrs()[0];
        let tcp_addr = running.local_tcp_addrs()[0];

        let slow_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fast_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        slow_sock.send_to(b"slow", udp_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        fast_sock.send_to(b"fast", udp_addr).await.unwrap();

        let mut fast_buf = [0u8; 32];
        let (fn_, _) = tokio::time::timeout(
            Duration::from_millis(80),
            fast_sock.recv_from(&mut fast_buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&fast_buf[..fn_], b"fast");

        let mut slow_buf = [0u8; 32];
        let (sn, _) =
            tokio::time::timeout(Duration::from_secs(1), slow_sock.recv_from(&mut slow_buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&slow_buf[..sn], b"slow");

        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        send_frame(&mut stream, b"tcp-ok").await;
        assert_eq!(recv_frame(&mut stream).await, b"tcp-ok");

        running.shutdown().await;
    }

    #[test]
    fn buffer_pool_reuses_and_caps_idle_buffers() {
        let pool = Arc::new(BufferPool::new(512, 2));
        let b1 = pool.acquire_zeroed();
        let p1 = b1.buf.as_ptr();
        let b2 = pool.acquire_zeroed();
        let b3 = pool.acquire_zeroed();
        drop(b1);
        drop(b2);
        drop(b3);
        assert_eq!(pool.idle_len(), 2);

        // Next acquisition reuses one of the pooled buffers without overflowing cap.
        let b4 = pool.acquire_copy(b"hello");
        assert_eq!(b4.buf.as_slice(), b"hello");
        drop(b4);
        assert_eq!(pool.idle_len(), 2);
        let _ = p1;
    }

    #[tokio::test]
    async fn multi_worker_udp_ephemeral_and_reuseport_serve_concurrently() {
        // 1. Ephemeral :0 with udp_workers = 4 shares one socket and reports 1 addr.
        let eph_cfg = ServerListenerConfig {
            udp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            udp_workers: 4,
            ..ServerListenerConfig::default()
        };
        let eph = BoundDnsServer::bind_async(eph_cfg, Arc::new(AsyncEchoHandler))
            .await
            .unwrap()
            .spawn();
        assert_eq!(eph.local_udp_addrs().len(), 1);
        let eph_addr = eph.local_udp_addrs()[0];
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..8u8 {
            let msg = [b'e', i];
            cli.send_to(&msg, eph_addr).await.unwrap();
            let mut r = [0u8; 16];
            let (n, _) = cli.recv_from(&mut r).await.unwrap();
            assert_eq!(&r[..n], &msg);
        }
        eph.shutdown().await;

        // 2. Explicit non-zero port exercises SO_REUSEPORT on Unix (shared fallback elsewhere).
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fixed_addr = probe.local_addr().unwrap();
        drop(probe);
        let rp_cfg = ServerListenerConfig {
            udp_addrs: vec![fixed_addr],
            udp_workers: 4,
            ..ServerListenerConfig::default()
        };
        let rp = BoundDnsServer::bind_async(rp_cfg, Arc::new(AsyncEchoHandler))
            .await
            .unwrap()
            .spawn();
        assert_eq!(rp.local_udp_addrs(), &[fixed_addr]);
        for i in 0..8u8 {
            let msg = [b'r', i];
            cli.send_to(&msg, fixed_addr).await.unwrap();
            let mut r = [0u8; 16];
            let (n, _) = cli.recv_from(&mut r).await.unwrap();
            assert_eq!(&r[..n], &msg);
        }
        rp.shutdown().await;
    }
}
