//! Shared async dual-stack UDP and RFC 7766 TCP DNS server loop engine.
//!
//! Centralizes socket binding, bounded concurrency semaphores, TCP length-prefix framing,
//! idle/read timeouts, multi-frame response streaming (e.g., AXFR), and lost-wakeup-safe
//! graceful shutdown so higher-level servers do not duplicate transport lifecycle loops.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::config::TransportLimits;
use crate::framing::{TCP_LEN_PREFIX_BYTES, encode_tcp_frame, read_tcp_frame_len};
use crate::rrl::{ResponseRateLimiter, RrlConfig, RrlDecision};

/// Default UDP receive and response scratch buffer size in bytes.
pub const DEFAULT_UDP_BUF_BYTES: usize = 4096;

/// Maximum number of UDP datagrams batched per `recvmmsg` / `sendmmsg` syscall on Linux.
const UDP_BATCH_SIZE: usize = 64;

/// Target `SO_RCVBUF` / `SO_SNDBUF` size (4 MiB, best-effort) on UDP worker sockets.
const UDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

/// UDP worker read timeout bounding idle wakeup and shutdown latency.
const UDP_READ_TIMEOUT: Duration = Duration::from_millis(25);

/// Initial per-connection TCP read buffer size in bytes.
const TCP_READ_BUF_INIT: usize = 8192;

/// Initial per-connection TCP write coalescing buffer capacity in bytes.
const TCP_WRITE_BUF_INIT: usize = 8192;

/// Coalesced TCP write buffer flush threshold in bytes.
const TCP_WRITE_FLUSH_THRESHOLD: usize = 16_384;

/// Default number of UDP receive worker tasks per configured listener address.
pub const DEFAULT_UDP_WORKERS: usize = 1;

const MAX_BUFFER_POOL_CAP: usize = 256;

/// Default maximum concurrent in-flight queries across UDP and TCP listeners.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 1024;

/// Default maximum concurrent active TCP/DoT connections permitted from one client IP.
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 64;

/// Default maximum DNS queries served on a single persistent TCP/DoT connection
/// (`0` = unlimited, bounded by `tcp_idle_timeout`, `max_tcp_connections`, and
/// `max_connections_per_ip`).
pub const DEFAULT_MAX_QUERIES_PER_CONNECTION: usize = 0;

/// Minimum and maximum accept-error backoff durations (`EMFILE` spin prevention).
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(50);

/// Thread-safe per-IP active connection counter with RAII decrement guards.
#[derive(Debug)]
pub(crate) struct PerIpConnLimiter {
    max_per_ip: usize,
    counts: Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
}

impl PerIpConnLimiter {
    pub(crate) fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip: max_per_ip.max(1),
            counts: Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, ip: std::net::IpAddr) -> Option<PerIpConnGuard> {
        let mut guard = self.counts.lock().unwrap_or_else(|err| err.into_inner());
        let entry = guard.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry = entry.saturating_add(1);
        Some(PerIpConnGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

pub(crate) struct PerIpConnGuard {
    limiter: Arc<PerIpConnLimiter>,
    ip: std::net::IpAddr,
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        let mut guard = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            if *count <= 1 {
                let _ = guard.remove(&self.ip);
            } else {
                *count = count.saturating_sub(1);
            }
        }
    }
}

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
    /// Maximum concurrent active TCP connections permitted from a single client IP.
    pub max_connections_per_ip: usize,
    /// Maximum DNS queries served on one persistent TCP connection before closing cleanly.
    /// Maximum DNS queries served on a single persistent TCP connection (`0` = unlimited).
    pub max_queries_per_connection: usize,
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
    /// Optional per-subnet UDP Response Rate Limiting with `SLIP` truncation.
    pub rrl: RrlConfig,
}

impl Default for ServerListenerConfig {
    fn default() -> Self {
        Self {
            udp_addrs: Vec::new(),
            tcp_addrs: Vec::new(),
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_tcp_connections: DEFAULT_MAX_TCP_CONNECTIONS,
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            max_queries_per_connection: DEFAULT_MAX_QUERIES_PER_CONNECTION,
            tcp_idle_timeout: DEFAULT_TCP_IDLE_TIMEOUT,
            tcp_read_timeout: DEFAULT_TCP_READ_TIMEOUT,
            transport_limits: TransportLimits::DEFAULT,
            udp_buf_bytes: DEFAULT_UDP_BUF_BYTES,
            udp_workers: DEFAULT_UDP_WORKERS,
            rrl: RrlConfig::default(),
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

    /// Handles one incoming UDP DNS query datagram with local listener destination IP.
    fn handle_udp_with_dest(
        &self,
        peer: SocketAddr,
        _destination_ip: std::net::IpAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> Option<usize> {
        self.handle_udp(peer, query, resp_buf)
    }

    /// Handles one framed TCP DNS query message, optionally writing a single reply into `resp_buf`.
    fn handle_tcp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> TcpQueryOutcome;

    /// Handles one framed TCP DNS query message with local listener destination IP.
    fn handle_tcp_with_dest(
        &self,
        peer: SocketAddr,
        _destination_ip: std::net::IpAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> TcpQueryOutcome {
        self.handle_tcp(peer, query, resp_buf)
    }

    /// Invoked when a query or TCP connection is shed due to semaphore saturation.
    fn on_drop(&self) {}

    /// Invoked when a framing or transport-level handler error occurs.
    fn on_error(&self) {}
}

/// Boxed future type returned by [`AsyncDnsServerHandler`] methods.
pub type ServerHandlerFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Result of attempting to answer a UDP datagram inline without spawning an async task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncFastPath {
    /// Query was handled synchronously; `Some(len)` carries the reply length in `resp_buf`,
    /// while `None` drops the packet silently (for example, runt packets).
    Handled(Option<usize>),
    /// Query requires async execution (for example, upstream forwarding I/O).
    NeedsAsync,
}

/// Async protocol dispatch hook invoked by [`RunningDnsServer`] for UDP datagrams and TCP frames.
///
/// Unlike [`DnsServerHandler`], UDP queries dispatched through an async handler execute on bounded
/// spawned tasks so slow upstream forwarding never stalls the UDP receive loop. Handlers can
/// override [`Self::try_handle_udp_sync`] to answer zero-I/O hits inline with zero task spawning.
pub trait AsyncDnsServerHandler: Send + Sync + 'static {
    /// Attempts to answer an incoming UDP datagram inline without spawning a task or locking pools.
    ///
    /// Returning [`SyncFastPath::NeedsAsync`] (the default) falls back to the bounded spawned
    /// [`Self::handle_udp`] path.
    fn try_handle_udp_sync(
        &self,
        _peer: SocketAddr,
        _query: &[u8],
        _resp_buf: &mut [u8],
    ) -> SyncFastPath {
        SyncFastPath::NeedsAsync
    }

    /// Attempts to answer an incoming UDP datagram inline with local listener destination IP.
    fn try_handle_udp_sync_with_dest(
        &self,
        peer: SocketAddr,
        _destination_ip: std::net::IpAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> SyncFastPath {
        self.try_handle_udp_sync(peer, query, resp_buf)
    }

    /// Handles one incoming UDP DNS query datagram, writing any reply into `resp_buf`.
    fn handle_udp<'a>(
        &'a self,
        peer: SocketAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, Option<usize>>;

    /// Handles one incoming UDP DNS query datagram with local listener destination IP.
    fn handle_udp_with_dest<'a>(
        &'a self,
        peer: SocketAddr,
        _destination_ip: std::net::IpAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, Option<usize>> {
        self.handle_udp(peer, query, resp_buf)
    }

    /// Handles one framed TCP DNS query message, optionally writing a single reply into `resp_buf`.
    fn handle_tcp<'a>(
        &'a self,
        peer: SocketAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, TcpQueryOutcome>;

    /// Handles one framed TCP DNS query message with local listener destination IP.
    fn handle_tcp_with_dest<'a>(
        &'a self,
        peer: SocketAddr,
        _destination_ip: std::net::IpAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, TcpQueryOutcome> {
        self.handle_tcp(peer, query, resp_buf)
    }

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
    udp_sockets: Vec<Arc<std::net::UdpSocket>>,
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

/// Live UDP worker and TCP listener health counters shared with readiness and health endpoints.
#[derive(Debug)]
pub struct WorkerHealth {
    configured_udp_workers: AtomicUsize,
    running_udp_workers: AtomicUsize,
    tcp_configured: AtomicUsize,
    tcp_running: AtomicUsize,
}

impl WorkerHealth {
    /// Creates a new [`WorkerHealth`] initialized with configured listener/worker counts and
    /// zero active workers.
    #[must_use]
    pub const fn new(configured_udp_workers: usize, tcp_configured: usize) -> Self {
        Self::with_counts(configured_udp_workers, 0, tcp_configured, 0)
    }

    /// Creates a [`WorkerHealth`] with explicit configured and active worker counts.
    #[must_use]
    pub const fn with_counts(
        configured_udp_workers: usize,
        running_udp_workers: usize,
        tcp_configured: usize,
        tcp_running: usize,
    ) -> Self {
        Self {
            configured_udp_workers: AtomicUsize::new(configured_udp_workers),
            running_udp_workers: AtomicUsize::new(running_udp_workers),
            tcp_configured: AtomicUsize::new(tcp_configured),
            tcp_running: AtomicUsize::new(tcp_running),
        }
    }

    /// Returns the number of UDP worker threads configured.
    #[must_use]
    pub fn configured_udp_workers(&self) -> usize {
        self.configured_udp_workers.load(Ordering::Acquire)
    }

    /// Returns the number of UDP worker threads currently active.
    #[must_use]
    pub fn running_udp_workers(&self) -> usize {
        self.running_udp_workers.load(Ordering::Acquire)
    }

    /// Returns the number of TCP listener tasks configured.
    #[must_use]
    pub fn tcp_configured(&self) -> usize {
        self.tcp_configured.load(Ordering::Acquire)
    }

    /// Returns the number of TCP listener tasks currently active.
    #[must_use]
    pub fn tcp_running(&self) -> usize {
        self.tcp_running.load(Ordering::Acquire)
    }

    /// Returns `true` when every configured UDP worker and TCP listener is active.
    #[must_use]
    pub fn listeners_healthy(&self) -> bool {
        self.running_udp_workers() >= self.configured_udp_workers()
            && self.tcp_running() >= self.tcp_configured()
    }
}

struct UdpWorkerGuard(Arc<WorkerHealth>);

impl UdpWorkerGuard {
    fn enter(health: Arc<WorkerHealth>) -> Self {
        health.running_udp_workers.fetch_add(1, Ordering::AcqRel);
        Self(health)
    }
}

impl Drop for UdpWorkerGuard {
    fn drop(&mut self) {
        self.0.running_udp_workers.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TcpListenerGuard(Arc<WorkerHealth>);

impl TcpListenerGuard {
    fn enter(health: Arc<WorkerHealth>) -> Self {
        health.tcp_running.fetch_add(1, Ordering::AcqRel);
        Self(health)
    }
}

impl Drop for TcpListenerGuard {
    fn drop(&mut self) {
        self.0.tcp_running.fetch_sub(1, Ordering::AcqRel);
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
            let socket = Arc::new(bind_standard_udp(addr)?);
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

    /// Spawns dedicated OS-thread UDP workers and Tokio TCP listener loops, failing fast and
    /// cleaning up any already-started workers if any thread fails to spawn or initialize.
    pub fn try_spawn(self) -> io::Result<RunningDnsServer> {
        self.try_spawn_with(|name, body| std::thread::Builder::new().name(name).spawn(body))
    }

    /// Like [`Self::try_spawn`], accepting a custom thread spawner (useful for deterministic
    /// startup-failure and cleanup tests).
    pub fn try_spawn_with<F>(self, mut spawner: F) -> io::Result<RunningDnsServer>
    where
        F: FnMut(
            String,
            Box<dyn FnOnce() + Send + 'static>,
        ) -> io::Result<std::thread::JoinHandle<()>>,
    {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(Semaphore::new(self.config.max_in_flight.max(1)));
        let tcp_conns = Arc::new(Semaphore::new(self.config.max_tcp_connections.max(1)));
        let udp_buf_bytes = self.config.udp_buf_bytes.max(512);
        let buf_pool = Arc::new(BufferPool::new(
            udp_buf_bytes,
            self.config.max_in_flight.min(MAX_BUFFER_POOL_CAP),
        ));
        let rrl = if self.config.rrl.enabled {
            Some(Arc::new(ResponseRateLimiter::new(self.config.rrl)))
        } else {
            None
        };
        let tokio_handle = tokio::runtime::Handle::current();
        let health = Arc::new(WorkerHealth::new(
            self.udp_sockets.len(),
            self.tcp_listeners.len(),
        ));

        let mut udp_threads: Vec<std::thread::JoinHandle<()>> =
            Vec::with_capacity(self.udp_sockets.len());
        for (idx, socket) in self.udp_sockets.into_iter().enumerate() {
            let handler = self.handler.clone();
            let in_flight = Arc::clone(&in_flight);
            let buf_pool = Arc::clone(&buf_pool);
            let rrl = rrl.clone();
            let shutdown_flag_worker = Arc::clone(&shutdown_flag);
            let rt_handle = tokio_handle.clone();
            let health_worker = Arc::clone(&health);
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let name = format!("dnsr-udp-{idx}");
            let spawn_res = spawner(
                name,
                Box::new(move || {
                    let _guard = UdpWorkerGuard::enter(health_worker);
                    let _ = ready_tx.send(());
                    run_udp_worker_thread(
                        socket,
                        handler,
                        in_flight,
                        buf_pool,
                        udp_buf_bytes,
                        rrl,
                        shutdown_flag_worker,
                        rt_handle,
                    );
                }),
            );
            let handle = match spawn_res {
                Ok(h) => h,
                Err(err) => {
                    shutdown_flag.store(true, Ordering::Release);
                    let _ = shutdown_tx.send(true);
                    for prev in udp_threads {
                        let _ = prev.join();
                    }
                    return Err(err);
                }
            };
            if ready_rx.recv().is_err() {
                shutdown_flag.store(true, Ordering::Release);
                let _ = shutdown_tx.send(true);
                let _ = handle.join();
                for prev in udp_threads {
                    let _ = prev.join();
                }
                return Err(io::Error::other(format!(
                    "UDP worker dnsr-udp-{idx} exited before entering serve loop"
                )));
            }
            udp_threads.push(handle);
        }

        let mut tcp_tasks = Vec::with_capacity(self.tcp_listeners.len());
        let per_ip_limiter = Arc::new(PerIpConnLimiter::new(self.config.max_connections_per_ip));
        for listener in self.tcp_listeners {
            let tcp_guard = TcpListenerGuard::enter(Arc::clone(&health));
            tcp_tasks.push(tokio::spawn(run_tcp_listener(
                listener,
                self.handler.clone(),
                Arc::clone(&in_flight),
                Arc::clone(&tcp_conns),
                Arc::clone(&per_ip_limiter),
                self.config.max_queries_per_connection,
                self.config.tcp_idle_timeout,
                self.config.tcp_read_timeout,
                self.config.transport_limits,
                shutdown_rx.clone(),
                tcp_guard,
            )));
        }

        Ok(RunningDnsServer {
            local_udp_addrs: self.local_udp_addrs,
            local_tcp_addrs: self.local_tcp_addrs,
            shutdown_tx,
            shutdown_flag,
            health,
            udp_threads,
            tcp_tasks,
        })
    }
}

/// Control handle for a spawned [`BoundDnsServer`].
#[derive(Debug)]
pub struct RunningDnsServer {
    local_udp_addrs: Vec<SocketAddr>,
    local_tcp_addrs: Vec<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_flag: Arc<AtomicBool>,
    health: Arc<WorkerHealth>,
    udp_threads: Vec<std::thread::JoinHandle<()>>,
    tcp_tasks: Vec<JoinHandle<()>>,
}

impl Drop for RunningDnsServer {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
    }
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

    /// Returns a cloned handle to the shared live [`WorkerHealth`] counters.
    #[must_use]
    pub fn health(&self) -> Arc<WorkerHealth> {
        Arc::clone(&self.health)
    }

    /// Signals graceful shutdown and waits for every UDP worker thread and TCP task to exit.
    pub async fn shutdown(mut self) {
        self.shutdown_flag.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        let tcp_tasks = std::mem::take(&mut self.tcp_tasks);
        for task in tcp_tasks {
            let _ = task.await;
        }
        let udp_threads = std::mem::take(&mut self.udp_threads);
        if !udp_threads.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for handle in udp_threads {
                    let _ = handle.join();
                }
            })
            .await;
        }
    }
}

fn configure_udp_socket(sock: &socket2::Socket) -> io::Result<std::net::UdpSocket> {
    // Best-effort 4 MiB socket buffers; ignore EPERM or kernel rmem_max/wmem_max caps cleanly.
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    let std_sock: std::net::UdpSocket = sock.try_clone()?.into();
    std_sock.set_nonblocking(false)?;
    std_sock.set_read_timeout(Some(UDP_READ_TIMEOUT))?;
    #[cfg(target_os = "linux")]
    if let Ok(local) = std_sock.local_addr()
        && local.ip().is_unspecified()
    {
        use nix::sys::socket::{setsockopt, sockopt};
        if local.is_ipv4() {
            setsockopt(&std_sock, sockopt::Ipv4PacketInfo, &true)
                .map_err(|err| io::Error::from_raw_os_error(err as i32))?;
        } else {
            setsockopt(&std_sock, sockopt::Ipv6RecvPacketInfo, &true)
                .map_err(|err| io::Error::from_raw_os_error(err as i32))?;
            // Best-effort IPv4 pktinfo for dual-stack IPv4-mapped IPv6 sockets.
            let _ = setsockopt(&std_sock, sockopt::Ipv4PacketInfo, &true);
        }
    }
    Ok(std_sock)
}

fn bind_standard_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = socket2::Domain::for_address(addr);
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.bind(&addr.into())?;
    configure_udp_socket(&sock)
}

#[cfg(unix)]
fn bind_reuseport_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = socket2::Domain::for_address(addr);
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.bind(&addr.into())?;
    configure_udp_socket(&sock)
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

#[cfg(not(target_os = "linux"))]
fn send_udp_checked_std(
    socket: &std::net::UdpSocket,
    pkt: &[u8],
    query_pkt: &[u8],
    peer: SocketAddr,
    handler: &HandlerKind,
    rrl: Option<&ResponseRateLimiter>,
    slip_buf: &mut [u8],
) {
    if let Some(limiter) = rrl {
        match limiter.check(peer.ip()) {
            RrlDecision::Allow => {}
            RrlDecision::Drop => {
                handler.on_drop();
                return;
            }
            RrlDecision::Slip => {
                if let Some(slip_len) = build_truncated_slip(query_pkt, slip_buf)
                    && let Some(slip_pkt) = slip_buf.get(..slip_len)
                {
                    let _ = socket.send_to(slip_pkt, peer);
                }
                return;
            }
        }
    }
    let _ = socket.send_to(pkt, peer);
}

fn build_truncated_slip(query: &[u8], out: &mut [u8]) -> Option<usize> {
    if query.len() < dnsr_proto::HEADER_LEN || out.len() < dnsr_proto::HEADER_LEN {
        return None;
    }
    let id_hi = *query.first()?;
    let id_lo = *query.get(1)?;
    let qflags_hi = *query.get(2)?;
    let qflags_lo = *query.get(3)?;
    let qflags = dnsr_proto::HeaderFlags::from_u16(u16::from_be_bytes([qflags_hi, qflags_lo]));
    let mut rflags =
        dnsr_proto::HeaderFlags::response_from(qflags, dnsr_proto::ResponseCode::NOERROR);
    rflags.set_truncated(true);
    let rflags_be = rflags.to_u16().to_be_bytes();

    if let Some(hdr) = out.get_mut(..dnsr_proto::HEADER_LEN) {
        hdr.fill(0);
        if let Some(slot) = hdr.get_mut(..2) {
            slot.copy_from_slice(&[id_hi, id_lo]);
        }
        if let Some(slot) = hdr.get_mut(2..4) {
            slot.copy_from_slice(&rflags_be);
        }
    }
    // Echo the single uncompressed question section when cleanly parseable (helps TCP retry).
    if let Ok(view) = dnsr_proto::MessageView::parse(query, dnsr_proto::ResourceLimits::DEFAULT)
        && view.header().qdcount == 1
        && let Some(q) = view.questions().next()
    {
        let mut qstack = [0u8; dnsr_proto::MAX_NAME_LEN];
        if let Ok(qname_len) = q.qname().write_uncompressed(&mut qstack) {
            let q_end = dnsr_proto::HEADER_LEN
                .saturating_add(qname_len)
                .saturating_add(4);
            if q_end <= out.len()
                && let Some(qname_src) = qstack.get(..qname_len)
                && let Some(qname_dst) = out.get_mut(
                    dnsr_proto::HEADER_LEN..dnsr_proto::HEADER_LEN.saturating_add(qname_len),
                )
            {
                qname_dst.copy_from_slice(qname_src);
                let tail_start = dnsr_proto::HEADER_LEN.saturating_add(qname_len);
                if let Some(t_dst) = out.get_mut(tail_start..tail_start.saturating_add(2)) {
                    t_dst.copy_from_slice(&q.qtype().to_u16().to_be_bytes());
                }
                if let Some(c_dst) = out.get_mut(tail_start.saturating_add(2)..q_end) {
                    c_dst.copy_from_slice(&q.qclass().to_u16().to_be_bytes());
                }
                if let Some(qd_dst) = out.get_mut(4..6) {
                    qd_dst.copy_from_slice(&1u16.to_be_bytes());
                }
                return Some(q_end);
            }
        }
    }
    Some(dnsr_proto::HEADER_LEN)
}

#[cfg(target_os = "linux")]
fn send_udp_with_pktinfo(
    socket: &std::net::UdpSocket,
    pkt: &[u8],
    peer: SocketAddr,
    cmsg_owned: &nix::sys::socket::ControlMessageOwned,
) {
    use std::io::IoSlice;
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, sendmsg,
    };

    let peer_ss = SockaddrStorage::from(peer);
    let iov = [IoSlice::new(pkt)];
    let fd = socket.as_raw_fd();
    match cmsg_owned {
        ControlMessageOwned::Ipv4PacketInfo(info) => {
            let cmsgs = [ControlMessage::Ipv4PacketInfo(info)];
            let _ = sendmsg(fd, &iov, &cmsgs, MsgFlags::empty(), Some(&peer_ss));
        }
        ControlMessageOwned::Ipv6PacketInfo(info6) => {
            let cmsgs = [ControlMessage::Ipv6PacketInfo(info6)];
            let _ = sendmsg(fd, &iov, &cmsgs, MsgFlags::empty(), Some(&peer_ss));
        }
        _ => {
            let _ = socket.send_to(pkt, peer);
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn send_udp_checked_linux(
    socket: &std::net::UdpSocket,
    pkt: &[u8],
    query_pkt: &[u8],
    peer: SocketAddr,
    reply_pktinfo: Option<&nix::sys::socket::ControlMessageOwned>,
    handler: &HandlerKind,
    rrl: Option<&ResponseRateLimiter>,
    slip_buf: &mut [u8],
) {
    if let Some(limiter) = rrl {
        match limiter.check(peer.ip()) {
            RrlDecision::Allow => {}
            RrlDecision::Drop => {
                handler.on_drop();
                return;
            }
            RrlDecision::Slip => {
                if let Some(slip_len) = build_truncated_slip(query_pkt, slip_buf)
                    && let Some(slip_pkt) = slip_buf.get(..slip_len)
                {
                    if let Some(info) = reply_pktinfo {
                        send_udp_with_pktinfo(socket, slip_pkt, peer, info);
                    } else {
                        let _ = socket.send_to(slip_pkt, peer);
                    }
                }
                return;
            }
        }
    }
    if let Some(info) = reply_pktinfo {
        send_udp_with_pktinfo(socket, pkt, peer, info);
    } else {
        let _ = socket.send_to(pkt, peer);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_async_udp_miss(
    socket: &Arc<std::net::UdpSocket>,
    async_handler: &Arc<dyn AsyncDnsServerHandler>,
    handler_kind: &HandlerKind,
    in_flight: &Arc<Semaphore>,
    buf_pool: &Arc<BufferPool>,
    rrl: Option<&Arc<ResponseRateLimiter>>,
    shutdown_flag: &Arc<AtomicBool>,
    rt_handle: &tokio::runtime::Handle,
    peer: SocketAddr,
    dest_ip: std::net::IpAddr,
    #[cfg(target_os = "linux")] reply_pktinfo: Option<nix::sys::socket::ControlMessageOwned>,
    query_pkt: &[u8],
) {
    // NET-05: enforce source-IP RRL BEFORE spawning any async task for cache misses.
    if let Some(limiter) = rrl {
        match limiter.check(peer.ip()) {
            RrlDecision::Allow => {}
            RrlDecision::Drop => {
                async_handler.on_drop();
                return;
            }
            RrlDecision::Slip => {
                let mut slip_buf = [0u8; 512];
                if let Some(slip_len) = build_truncated_slip(query_pkt, &mut slip_buf)
                    && let Some(slip_pkt) = slip_buf.get(..slip_len)
                {
                    #[cfg(target_os = "linux")]
                    if let Some(ref info) = reply_pktinfo {
                        send_udp_with_pktinfo(socket, slip_pkt, peer, info);
                    } else {
                        let _ = socket.send_to(slip_pkt, peer);
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = socket.send_to(slip_pkt, peer);
                }
                return;
            }
        }
    }
    let Ok(permit) = Arc::clone(in_flight).try_acquire_owned() else {
        async_handler.on_drop();
        return;
    };
    let query_pooled = buf_pool.acquire_copy(query_pkt);
    let task_pool = Arc::clone(buf_pool);
    let task_sock = Arc::clone(socket);
    let task_handler = Arc::clone(async_handler);
    let task_handler_kind = handler_kind.clone();
    let task_shutdown = Arc::clone(shutdown_flag);
    rt_handle.spawn(async move {
        let _permit = permit;
        if task_shutdown.load(Ordering::Acquire) {
            return;
        }
        let mut task_resp_pooled = task_pool.acquire_zeroed();
        let handled = task_handler
            .handle_udp_with_dest(peer, dest_ip, &query_pooled.buf, &mut task_resp_pooled.buf)
            .await;
        if let Some(resp_len) = handled
            && let Some(resp_pkt) = task_resp_pooled.buf.get(..resp_len)
        {
            let mut task_slip_buf = [0u8; 512];
            #[cfg(target_os = "linux")]
            send_udp_checked_linux(
                &task_sock,
                resp_pkt,
                &query_pooled.buf,
                peer,
                reply_pktinfo.as_ref(),
                &task_handler_kind,
                None,
                &mut task_slip_buf,
            );
            #[cfg(not(target_os = "linux"))]
            send_udp_checked_std(
                &task_sock,
                resp_pkt,
                &query_pooled.buf,
                peer,
                &task_handler_kind,
                None,
                &mut task_slip_buf,
            );
        }
    });
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_udp_worker_thread(
    socket: Arc<std::net::UdpSocket>,
    handler: HandlerKind,
    in_flight: Arc<Semaphore>,
    buf_pool: Arc<BufferPool>,
    udp_buf_bytes: usize,
    rrl: Option<Arc<ResponseRateLimiter>>,
    shutdown_flag: Arc<AtomicBool>,
    rt_handle: tokio::runtime::Handle,
) {
    use std::io::{IoSlice, IoSliceMut};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;

    use nix::errno::Errno;
    use nix::sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, MultiHeaders, SockaddrStorage, cmsg_space,
        recvmmsg, sendmmsg,
    };
    use nix::sys::time::TimeSpec;

    const PKTINFO_RECV_CMSG_CAPACITY: usize = 64;

    fn same_pktinfo(a: &ControlMessageOwned, b: &ControlMessageOwned) -> bool {
        match (a, b) {
            (ControlMessageOwned::Ipv4PacketInfo(pa), ControlMessageOwned::Ipv4PacketInfo(pb)) => {
                pa.ipi_ifindex == pb.ipi_ifindex
                    && pa.ipi_spec_dst.s_addr == pb.ipi_spec_dst.s_addr
                    && pa.ipi_addr.s_addr == pb.ipi_addr.s_addr
            }
            (ControlMessageOwned::Ipv6PacketInfo(pa), ControlMessageOwned::Ipv6PacketInfo(pb)) => {
                pa.ipi6_ifindex == pb.ipi6_ifindex && pa.ipi6_addr.s6_addr == pb.ipi6_addr.s6_addr
            }
            _ => false,
        }
    }

    let fd = socket.as_raw_fd();
    let local_ip = socket
        .local_addr()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip());
    let is_wildcard = local_ip.is_unspecified();
    let timeout = TimeSpec::from_duration(UDP_READ_TIMEOUT);
    let empty_cmsgs: &[ControlMessage<'_>] = &[];

    let mut recv_bufs: Vec<Vec<u8>> = (0..UDP_BATCH_SIZE)
        .map(|_| vec![0u8; udp_buf_bytes])
        .collect();
    let mut resp_bufs: Vec<Vec<u8>> = (0..UDP_BATCH_SIZE)
        .map(|_| vec![0u8; udp_buf_bytes])
        .collect();
    let recv_cmsg_buf = is_wildcard.then(|| Vec::with_capacity(PKTINFO_RECV_CMSG_CAPACITY));
    let mut recv_headers =
        MultiHeaders::<SockaddrStorage>::preallocate(UDP_BATCH_SIZE, recv_cmsg_buf);
    let mut send_headers = MultiHeaders::<SockaddrStorage>::preallocate(UDP_BATCH_SIZE, None);
    // Separate per-family MultiHeaders with exact CMSG_SPACE so sendmmsg never leaks stale
    // cmsgs or leaves trailing zero bytes past cmsg_len (which Linux rejects with EINVAL).
    let pktinfo_v4_cap = cmsg_space::<nix::libc::in_pktinfo>();
    let pktinfo_v6_cap = cmsg_space::<nix::libc::in6_pktinfo>();
    let mut send_pktinfo_v4_headers = is_wildcard.then(|| {
        MultiHeaders::<SockaddrStorage>::preallocate(
            UDP_BATCH_SIZE,
            Some(Vec::with_capacity(pktinfo_v4_cap)),
        )
    });
    let mut send_pktinfo_v6_headers = (is_wildcard && local_ip.is_ipv6()).then(|| {
        MultiHeaders::<SockaddrStorage>::preallocate(
            UDP_BATCH_SIZE,
            Some(Vec::with_capacity(pktinfo_v6_cap)),
        )
    });
    let mut received: Vec<(usize, SockaddrStorage, IpAddr, Option<ControlMessageOwned>)> =
        Vec::with_capacity(UDP_BATCH_SIZE);
    let mut pending: Vec<(usize, usize, SockaddrStorage)> = Vec::with_capacity(UDP_BATCH_SIZE);
    let mut pending_pktinfo: Vec<(usize, usize, SockaddrStorage, usize)> =
        Vec::with_capacity(UDP_BATCH_SIZE);
    let mut pktinfo_flushed = [false; UDP_BATCH_SIZE];
    let mut group_indices: Vec<usize> = Vec::with_capacity(UDP_BATCH_SIZE);
    let mut send_addrs: Vec<Option<SockaddrStorage>> = Vec::with_capacity(UDP_BATCH_SIZE);
    let mut slip_buf = [0u8; 512];

    while !shutdown_flag.load(Ordering::Acquire) {
        received.clear();
        pending.clear();
        pending_pktinfo.clear();
        {
            let mut recv_iovs: Vec<[IoSliceMut<'_>; 1]> = recv_bufs
                .iter_mut()
                .map(|b| [IoSliceMut::new(b.as_mut_slice())])
                .collect();
            let results = match recvmmsg(
                fd,
                &mut recv_headers,
                &mut recv_iovs,
                MsgFlags::MSG_WAITFORONE,
                Some(timeout),
            ) {
                Ok(res) => res,
                Err(Errno::EAGAIN | Errno::ETIMEDOUT | Errno::EINTR) => continue,
                Err(_) => {
                    if shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
            };
            for msg in results {
                let Some(raw_addr) = msg.address else {
                    continue;
                };
                let mut dst_ip = local_ip;
                let mut reply_pktinfo: Option<ControlMessageOwned> = None;
                if is_wildcard && let Ok(cmsgs) = msg.cmsgs() {
                    for cmsg in cmsgs {
                        match cmsg {
                            ControlMessageOwned::Ipv4PacketInfo(mut info) => {
                                dst_ip =
                                    IpAddr::V4(Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)));
                                info.ipi_spec_dst = info.ipi_addr;
                                info.ipi_addr.s_addr = 0;
                                info.ipi_ifindex = 0;
                                reply_pktinfo = Some(ControlMessageOwned::Ipv4PacketInfo(info));
                                break;
                            }
                            ControlMessageOwned::Ipv6PacketInfo(info6) => {
                                dst_ip = IpAddr::V6(Ipv6Addr::from(info6.ipi6_addr.s6_addr));
                                reply_pktinfo = Some(ControlMessageOwned::Ipv6PacketInfo(info6));
                                break;
                            }
                            _ => {}
                        }
                    }
                }
                received.push((msg.bytes, raw_addr, dst_ip, reply_pktinfo));
            }
        }

        let mut out_slot = 0usize;
        for (recv_idx, (msg_bytes, raw_addr, dst_ip, reply_pktinfo)) in received.iter().enumerate()
        {
            let msg_bytes = *msg_bytes;
            let raw_addr = *raw_addr;
            let dst_ip = *dst_ip;
            let peer = if let Some(v4) = raw_addr.as_sockaddr_in() {
                SocketAddr::V4(SocketAddrV4::new(v4.ip(), v4.port()))
            } else if let Some(v6) = raw_addr.as_sockaddr_in6() {
                SocketAddr::V6(SocketAddrV6::new(
                    v6.ip(),
                    v6.port(),
                    v6.flowinfo(),
                    v6.scope_id(),
                ))
            } else {
                continue;
            };
            let Some(query_pkt) = recv_bufs.get(recv_idx).and_then(|b| b.get(..msg_bytes)) else {
                continue;
            };
            let Some(resp_buf) = resp_bufs.get_mut(out_slot) else {
                continue;
            };

            let handled_len = match &handler {
                HandlerKind::Sync(sync_handler) => {
                    sync_handler.handle_udp_with_dest(peer, dst_ip, query_pkt, resp_buf)
                }
                HandlerKind::Async(async_handler) => {
                    match async_handler
                        .try_handle_udp_sync_with_dest(peer, dst_ip, query_pkt, resp_buf)
                    {
                        SyncFastPath::Handled(opt_len) => opt_len,
                        SyncFastPath::NeedsAsync => {
                            spawn_async_udp_miss(
                                &socket,
                                async_handler,
                                &handler,
                                &in_flight,
                                &buf_pool,
                                rrl.as_ref(),
                                &shutdown_flag,
                                &rt_handle,
                                peer,
                                dst_ip,
                                reply_pktinfo.clone(),
                                query_pkt,
                            );
                            None
                        }
                    }
                }
            };
            let Some(resp_len) = handled_len else {
                continue;
            };

            let final_len = if let Some(ref limiter) = rrl {
                match limiter.check(peer.ip()) {
                    RrlDecision::Allow => Some(resp_len),
                    RrlDecision::Drop => {
                        handler.on_drop();
                        None
                    }
                    RrlDecision::Slip => {
                        if let Some(slip_len) = build_truncated_slip(query_pkt, &mut slip_buf)
                            && let Some(src) = slip_buf.get(..slip_len)
                            && let Some(dst) = resp_buf.get_mut(..slip_len)
                        {
                            dst.copy_from_slice(src);
                            Some(slip_len)
                        } else {
                            None
                        }
                    }
                }
            } else {
                Some(resp_len)
            };

            if let Some(len) = final_len {
                if reply_pktinfo.is_some() {
                    pending_pktinfo.push((out_slot, len, raw_addr, recv_idx));
                } else {
                    pending.push((out_slot, len, raw_addr));
                }
                out_slot = out_slot.saturating_add(1);
            }
        }

        if !pending.is_empty() {
            let mut sent_offset = 0usize;
            while sent_offset < pending.len() {
                let Some(slice) = pending.get(sent_offset..) else {
                    break;
                };
                send_addrs.clear();
                send_addrs.extend(slice.iter().map(|&(_, _, addr)| Some(addr)));
                let send_iovs: Vec<[IoSlice<'_>; 1]> = slice
                    .iter()
                    .filter_map(|&(slot, len, _)| {
                        resp_bufs
                            .get(slot)
                            .and_then(|b| b.get(..len))
                            .map(|pkt| [IoSlice::new(pkt)])
                    })
                    .collect();
                if send_iovs.is_empty() {
                    break;
                }
                match sendmmsg(
                    fd,
                    &mut send_headers,
                    &send_iovs,
                    &send_addrs,
                    empty_cmsgs,
                    MsgFlags::empty(),
                ) {
                    Ok(res) => {
                        let sent = res.count();
                        if sent == 0 {
                            break;
                        }
                        sent_offset = sent_offset.saturating_add(sent);
                    }
                    Err(Errno::EINTR) => continue,
                    Err(_) => break,
                }
            }
        }

        if !pending_pktinfo.is_empty() {
            let total = pending_pktinfo.len();
            if let Some(flags) = pktinfo_flushed.get_mut(..total) {
                flags.fill(false);
            }
            for start_idx in 0..total {
                if pktinfo_flushed.get(start_idx).copied().unwrap_or(true) {
                    continue;
                }
                let Some(&(_, _, _, leader_recv_idx)) = pending_pktinfo.get(start_idx) else {
                    continue;
                };
                let Some((_, _, _, Some(leader_cmsg))) = received.get(leader_recv_idx) else {
                    continue;
                };
                group_indices.clear();
                for (idx, &(_, _, _, recv_idx)) in
                    pending_pktinfo.iter().enumerate().skip(start_idx)
                {
                    if pktinfo_flushed.get(idx).copied().unwrap_or(true) {
                        continue;
                    }
                    if let Some((_, _, _, Some(candidate))) = received.get(recv_idx)
                        && same_pktinfo(leader_cmsg, candidate)
                    {
                        if let Some(flag) = pktinfo_flushed.get_mut(idx) {
                            *flag = true;
                        }
                        group_indices.push(idx);
                    }
                }
                let mut sent_offset = 0usize;
                while sent_offset < group_indices.len() {
                    let Some(idx_slice) = group_indices.get(sent_offset..) else {
                        break;
                    };
                    send_addrs.clear();
                    let mut send_iovs: Vec<[IoSlice<'_>; 1]> = Vec::with_capacity(idx_slice.len());
                    for &pidx in idx_slice {
                        if let Some(&(slot, len, addr, _)) = pending_pktinfo.get(pidx)
                            && let Some(pkt) = resp_bufs.get(slot).and_then(|b| b.get(..len))
                        {
                            send_addrs.push(Some(addr));
                            send_iovs.push([IoSlice::new(pkt)]);
                        }
                    }
                    if send_iovs.is_empty() {
                        break;
                    }
                    let send_res = match leader_cmsg {
                        ControlMessageOwned::Ipv4PacketInfo(info) => {
                            if let Some(headers) = send_pktinfo_v4_headers.as_mut() {
                                let cmsgs = [ControlMessage::Ipv4PacketInfo(info)];
                                sendmmsg(
                                    fd,
                                    headers,
                                    &send_iovs,
                                    &send_addrs,
                                    cmsgs,
                                    MsgFlags::empty(),
                                )
                                .map(|r| r.count())
                            } else {
                                break;
                            }
                        }
                        ControlMessageOwned::Ipv6PacketInfo(info6) => {
                            if let Some(headers) = send_pktinfo_v6_headers.as_mut() {
                                let cmsgs = [ControlMessage::Ipv6PacketInfo(info6)];
                                sendmmsg(
                                    fd,
                                    headers,
                                    &send_iovs,
                                    &send_addrs,
                                    cmsgs,
                                    MsgFlags::empty(),
                                )
                                .map(|r| r.count())
                            } else {
                                break;
                            }
                        }
                        _ => break,
                    };
                    match send_res {
                        Ok(sent) => {
                            if sent == 0 {
                                break;
                            }
                            sent_offset = sent_offset.saturating_add(sent);
                        }
                        Err(Errno::EINTR) => continue,
                        Err(_) => break,
                    }
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn run_udp_worker_thread(
    socket: Arc<std::net::UdpSocket>,
    handler: HandlerKind,
    in_flight: Arc<Semaphore>,
    buf_pool: Arc<BufferPool>,
    udp_buf_bytes: usize,
    rrl: Option<Arc<ResponseRateLimiter>>,
    shutdown_flag: Arc<AtomicBool>,
    rt_handle: tokio::runtime::Handle,
) {
    let mut recv_buf = vec![0u8; udp_buf_bytes];
    let mut resp_buf = vec![0u8; udp_buf_bytes];
    let mut slip_buf = [0u8; 512];

    while !shutdown_flag.load(Ordering::Acquire) {
        let (n, peer) = match socket.recv_from(&mut recv_buf) {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                continue;
            }
        };
        let Some(query_pkt) = recv_buf.get(..n) else {
            continue;
        };
        let local_ip = socket
            .local_addr()
            .map_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |a| {
                a.ip()
            });
        match &handler {
            HandlerKind::Sync(sync_handler) => {
                if let Some(resp_len) =
                    sync_handler.handle_udp_with_dest(peer, local_ip, query_pkt, &mut resp_buf)
                    && let Some(resp_pkt) = resp_buf.get(..resp_len)
                {
                    send_udp_checked_std(
                        &socket,
                        resp_pkt,
                        query_pkt,
                        peer,
                        &handler,
                        rrl.as_deref(),
                        &mut slip_buf,
                    );
                }
            }
            HandlerKind::Async(async_handler) => {
                match async_handler.try_handle_udp_sync_with_dest(
                    peer,
                    local_ip,
                    query_pkt,
                    &mut resp_buf,
                ) {
                    SyncFastPath::Handled(Some(resp_len)) => {
                        if let Some(resp_pkt) = resp_buf.get(..resp_len) {
                            send_udp_checked_std(
                                &socket,
                                resp_pkt,
                                query_pkt,
                                peer,
                                &handler,
                                rrl.as_deref(),
                                &mut slip_buf,
                            );
                        }
                    }
                    SyncFastPath::Handled(None) => {}
                    SyncFastPath::NeedsAsync => {
                        spawn_async_udp_miss(
                            &socket,
                            async_handler,
                            &handler,
                            &in_flight,
                            &buf_pool,
                            rrl.as_ref(),
                            &shutdown_flag,
                            &rt_handle,
                            peer,
                            local_ip,
                            query_pkt,
                        );
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_listener(
    listener: TcpListener,
    handler: HandlerKind,
    in_flight: Arc<Semaphore>,
    tcp_conns: Arc<Semaphore>,
    per_ip: Arc<PerIpConnLimiter>,
    max_queries_per_conn: usize,
    idle_timeout: Duration,
    read_timeout: Duration,
    limits: TransportLimits,
    mut shutdown_rx: watch::Receiver<bool>,
    _tcp_guard: TcpListenerGuard,
) {
    let mut conn_tasks: JoinSet<()> = JoinSet::new();
    let mut accept_backoff = ACCEPT_BACKOFF_MIN;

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
            tokio::time::sleep(accept_backoff).await;
            accept_backoff = accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
            continue;
        };
        accept_backoff = ACCEPT_BACKOFF_MIN;
        let Ok(conn_permit) = Arc::clone(&tcp_conns).try_acquire_owned() else {
            handler.on_drop();
            drop(stream);
            continue;
        };
        let Some(per_ip_guard) = per_ip.try_acquire(peer.ip()) else {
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
            max_queries_per_conn,
            idle_timeout,
            read_timeout,
            limits,
            shutdown_rx.clone(),
            conn_permit,
            per_ip_guard,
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
    max_queries_per_conn: usize,
    idle_timeout: Duration,
    read_timeout: Duration,
    limits: TransportLimits,
    mut shutdown_rx: watch::Receiver<bool>,
    _conn_permit: OwnedSemaphorePermit,
    _per_ip_guard: PerIpConnGuard,
) {
    let local_ip = stream
        .local_addr()
        .map_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |a| {
            a.ip()
        });
    let mut read_buf = vec![0u8; TCP_READ_BUF_INIT];
    let mut head: usize = 0;
    let mut tail: usize = 0;
    let mut frame_deadline: Option<std::time::Instant> = None;
    let mut eof = false;
    let mut handled_queries: usize = 0;
    let query_cap = max_queries_per_conn;
    let mut write_buf = Vec::with_capacity(TCP_WRITE_BUF_INIT);
    let mut resp_buf = vec![0u8; usize::from(u16::MAX)];
    let mut frame_buf = vec![0u8; usize::from(u16::MAX).saturating_add(TCP_LEN_PREFIX_BYTES)];
    let max_frame_total =
        TCP_LEN_PREFIX_BYTES.saturating_add(limits.max_tcp_frame.min(usize::from(u16::MAX)));

    'conn: loop {
        while tail.saturating_sub(head) >= TCP_LEN_PREFIX_BYTES {
            if *shutdown_rx.borrow() {
                break 'conn;
            }
            let Some(prefix_slice) = read_buf.get(head..head.saturating_add(TCP_LEN_PREFIX_BYTES))
            else {
                break 'conn;
            };
            let Ok(prefix) = <[u8; TCP_LEN_PREFIX_BYTES]>::try_from(prefix_slice) else {
                break 'conn;
            };
            let Ok(frame_len) = read_tcp_frame_len(prefix, &limits) else {
                let _ =
                    flush_write_buf(&mut stream, &mut write_buf, read_timeout, &mut shutdown_rx)
                        .await;
                handler.on_error();
                break 'conn;
            };
            let Some(total_len) = TCP_LEN_PREFIX_BYTES.checked_add(frame_len) else {
                handler.on_error();
                break 'conn;
            };
            if tail.saturating_sub(head) < total_len {
                break;
            }
            let payload_start = head.saturating_add(TCP_LEN_PREFIX_BYTES);
            let payload_end = head.saturating_add(total_len);
            let Some(query_slice) = read_buf.get(payload_start..payload_end) else {
                break 'conn;
            };
            let Ok(_permit) = in_flight.try_acquire() else {
                let _ =
                    flush_write_buf(&mut stream, &mut write_buf, read_timeout, &mut shutdown_rx)
                        .await;
                handler.on_drop();
                break 'conn;
            };
            let outcome = match &handler {
                HandlerKind::Sync(sync_handler) => {
                    sync_handler.handle_tcp_with_dest(peer, local_ip, query_slice, &mut resp_buf)
                }
                HandlerKind::Async(async_handler) => {
                    tokio::select! {
                        biased;
                        changed = shutdown_rx.changed() => {
                            let _ = changed;
                            break 'conn;
                        }
                        res = async_handler.handle_tcp_with_dest(peer, local_ip, query_slice, &mut resp_buf) => res,
                    }
                }
            };
            head = payload_end;
            if head == tail {
                head = 0;
                tail = 0;
                frame_deadline = None;
            }
            handled_queries = handled_queries.saturating_add(1);
            match outcome {
                TcpQueryOutcome::Single(resp_len) => {
                    let Some(resp_slice) = resp_buf.get(..resp_len) else {
                        handler.on_error();
                        break 'conn;
                    };
                    if !append_framed_message(&mut write_buf, resp_slice, &limits) {
                        handler.on_error();
                        break 'conn;
                    }
                    if write_buf.len() >= TCP_WRITE_FLUSH_THRESHOLD
                        && !flush_write_buf(
                            &mut stream,
                            &mut write_buf,
                            read_timeout,
                            &mut shutdown_rx,
                        )
                        .await
                    {
                        break 'conn;
                    }
                }
                TcpQueryOutcome::Stream(messages) => {
                    if !flush_write_buf(&mut stream, &mut write_buf, read_timeout, &mut shutdown_rx)
                        .await
                    {
                        break 'conn;
                    }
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
                            break 'conn;
                        }
                    }
                }
                TcpQueryOutcome::Drop => {}
                TcpQueryOutcome::Close => {
                    let _ = flush_write_buf(
                        &mut stream,
                        &mut write_buf,
                        read_timeout,
                        &mut shutdown_rx,
                    )
                    .await;
                    break 'conn;
                }
            }
            if query_cap > 0 && handled_queries >= query_cap {
                break;
            }
        }

        if query_cap > 0 && handled_queries >= query_cap {
            let _ =
                flush_write_buf(&mut stream, &mut write_buf, read_timeout, &mut shutdown_rx).await;
            let _ = tokio::time::timeout(read_timeout, stream.shutdown()).await;
            drain_before_close(&mut stream).await;
            break 'conn;
        }
        if !flush_write_buf(&mut stream, &mut write_buf, read_timeout, &mut shutdown_rx).await {
            break 'conn;
        }
        if eof {
            let _ = tokio::time::timeout(read_timeout, stream.shutdown()).await;
            break 'conn;
        }
        if *shutdown_rx.borrow() {
            break 'conn;
        }

        if head > 0 {
            if head < tail {
                read_buf.copy_within(head..tail, 0);
                tail = tail.saturating_sub(head);
            } else {
                tail = 0;
                frame_deadline = None;
            }
            head = 0;
        }

        if tail >= TCP_LEN_PREFIX_BYTES
            && let Some(prefix_slice) = read_buf.get(..TCP_LEN_PREFIX_BYTES)
            && let Ok(prefix) = <[u8; TCP_LEN_PREFIX_BYTES]>::try_from(prefix_slice)
            && let Ok(frame_len) = read_tcp_frame_len(prefix, &limits)
        {
            let needed = TCP_LEN_PREFIX_BYTES.saturating_add(frame_len);
            if read_buf.len() < needed {
                read_buf.resize(needed, 0);
            }
        } else if read_buf.len().saturating_sub(tail) < 1024 {
            let target = read_buf.len().saturating_mul(2).min(max_frame_total);
            if target > read_buf.len() {
                read_buf.resize(target, 0);
            }
        }

        let Some(dst) = read_buf.get_mut(tail..) else {
            break 'conn;
        };
        if dst.is_empty() {
            break 'conn;
        }
        // NET-02: bound all remaining reads for an in-progress frame to ONE Instant deadline.
        let wait_timeout = if tail > 0 {
            let dl =
                *frame_deadline.get_or_insert_with(|| std::time::Instant::now() + read_timeout);
            let rem = dl.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                break 'conn;
            }
            rem
        } else {
            frame_deadline = None;
            idle_timeout
        };
        let read_res = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break 'conn;
                }
                continue;
            }
            res = tokio::time::timeout(wait_timeout, stream.read(dst)) => res,
        };
        match read_res {
            Ok(Ok(0)) => {
                // Drain any complete frames already buffered and flush pending replies before FIN.
                eof = true;
                continue 'conn;
            }
            Ok(Ok(n)) => {
                if tail == 0 && n > 0 {
                    frame_deadline = Some(std::time::Instant::now() + read_timeout);
                }
                tail = tail.saturating_add(n);
            }
            _ => break 'conn,
        }
    }
}

fn append_framed_message(
    write_buf: &mut Vec<u8>,
    payload: &[u8],
    limits: &TransportLimits,
) -> bool {
    if limits.check_tcp_frame_len(payload.len()).is_err() {
        return false;
    }
    let Ok(len_u16) = u16::try_from(payload.len()) else {
        return false;
    };
    write_buf.reserve(TCP_LEN_PREFIX_BYTES.saturating_add(payload.len()));
    write_buf.extend_from_slice(&len_u16.to_be_bytes());
    write_buf.extend_from_slice(payload);
    true
}

async fn drain_before_close(stream: &mut TcpStream) {
    const DRAIN_TIMEOUT: Duration = Duration::from_millis(25);
    const DRAIN_MAX_BYTES: usize = 64 * 1024;
    let mut sink = [0u8; 2048];
    let mut drained = 0usize;
    let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
    while drained < DRAIN_MAX_BYTES {
        match tokio::time::timeout_at(deadline, stream.read(&mut sink)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => drained = drained.saturating_add(n),
        }
    }
}

async fn flush_write_buf(
    stream: &mut TcpStream,
    write_buf: &mut Vec<u8>,
    read_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if write_buf.is_empty() {
        return true;
    }
    if *shutdown_rx.borrow() {
        return false;
    }
    let write_res = tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            let _ = changed;
            return false;
        }
        res = tokio::time::timeout(read_timeout, async {
            stream.write_all(write_buf).await?;
            stream.flush().await
        }) => res,
    };
    write_buf.clear();
    matches!(write_res, Ok(Ok(())))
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

    use tokio::net::UdpSocket;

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
        let running = bound.try_spawn().unwrap();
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
        let running = bound.try_spawn().unwrap();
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
        let running = bound.try_spawn().unwrap();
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
            .try_spawn()
            .unwrap();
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
            .try_spawn()
            .unwrap();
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

    #[tokio::test]
    async fn tcp_pipelined_batch_preserves_order_and_sync_fast_path_bypasses_async() {
        struct FastPathHandler {
            fast_hits: AtomicUsize,
            async_hits: AtomicUsize,
        }

        impl AsyncDnsServerHandler for FastPathHandler {
            fn try_handle_udp_sync(
                &self,
                _peer: SocketAddr,
                query: &[u8],
                resp_buf: &mut [u8],
            ) -> SyncFastPath {
                if query.starts_with(b"fast") {
                    self.fast_hits.fetch_add(1, Ordering::Relaxed);
                    let n = query.len().min(resp_buf.len());
                    resp_buf[..n].copy_from_slice(&query[..n]);
                    SyncFastPath::Handled(Some(n))
                } else {
                    SyncFastPath::NeedsAsync
                }
            }

            fn handle_udp<'a>(
                &'a self,
                _peer: SocketAddr,
                query: &'a [u8],
                resp_buf: &'a mut [u8],
            ) -> ServerHandlerFuture<'a, Option<usize>> {
                Box::pin(async move {
                    self.async_hits.fetch_add(1, Ordering::Relaxed);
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

        let handler = Arc::new(FastPathHandler {
            fast_hits: AtomicUsize::new(0),
            async_hits: AtomicUsize::new(0),
        });
        let cfg = ServerListenerConfig {
            udp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            ..ServerListenerConfig::default()
        };
        let handler_dyn: Arc<dyn AsyncDnsServerHandler> = handler.clone();
        let running = BoundDnsServer::bind_async(cfg, handler_dyn)
            .await
            .unwrap()
            .try_spawn()
            .unwrap();
        let udp_addr = running.local_udp_addrs()[0];
        let tcp_addr = running.local_tcp_addrs()[0];

        // UDP fast path vs async fallback.
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut r = [0u8; 32];
        cli.send_to(b"fast-1", udp_addr).await.unwrap();
        let (n, _) = cli.recv_from(&mut r).await.unwrap();
        assert_eq!(&r[..n], b"fast-1");
        cli.send_to(b"slow-1", udp_addr).await.unwrap();
        let (n, _) = cli.recv_from(&mut r).await.unwrap();
        assert_eq!(&r[..n], b"slow-1");
        assert_eq!(handler.fast_hits.load(Ordering::Relaxed), 1);
        assert_eq!(handler.async_hits.load(Ordering::Relaxed), 1);

        // 32 pipelined TCP frames written in one batch return in exact order.
        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        let mut batch = Vec::new();
        for i in 0..32u8 {
            let payload = format!("frame-{i:02}");
            let mut frame = vec![0u8; payload.len() + TCP_LEN_PREFIX_BYTES];
            let flen = encode_tcp_frame(payload.as_bytes(), &mut frame, &TransportLimits::DEFAULT)
                .unwrap();
            batch.extend_from_slice(&frame[..flen]);
        }
        stream.write_all(&batch).await.unwrap();
        stream.flush().await.unwrap();
        for i in 0..32u8 {
            let expected = format!("frame-{i:02}");
            let got = recv_frame(&mut stream).await;
            assert_eq!(got, expected.as_bytes());
        }

        running.shutdown().await;
    }

    #[tokio::test]
    async fn batched_multi_worker_udp_handles_burst_and_joins_cleanly() {
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fixed_addr = probe.local_addr().unwrap();
        drop(probe);

        let cfg = ServerListenerConfig {
            udp_addrs: vec![fixed_addr],
            udp_workers: 4,
            ..ServerListenerConfig::default()
        };
        let running = BoundDnsServer::bind_async(cfg, Arc::new(AsyncEchoHandler))
            .await
            .unwrap()
            .try_spawn()
            .unwrap();

        let burst = 128usize;
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..burst {
            let payload = (i as u32).to_be_bytes();
            cli.send_to(&payload, fixed_addr).await.unwrap();
        }
        let mut received = std::collections::BTreeSet::new();
        let mut buf = [0u8; 32];
        for _ in 0..burst {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 4);
            let id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
            received.insert(id);
        }
        assert_eq!(received.len(), burst);

        running.shutdown().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wildcard_pktinfo_sendmmsg_pins_source_ip_across_mixed_destinations() {
        let can_bind_127_0_0_2 = std::net::UdpSocket::bind("127.0.0.2:0").is_ok();
        let cfg = ServerListenerConfig {
            udp_addrs: vec!["0.0.0.0:0".parse().unwrap()],
            udp_workers: 1,
            ..ServerListenerConfig::default()
        };
        let running = BoundDnsServer::bind_async(cfg, Arc::new(AsyncEchoHandler))
            .await
            .unwrap()
            .try_spawn()
            .unwrap();
        let port = running.local_udp_addrs()[0].port();
        let target_1: SocketAddr = SocketAddr::from(([127, 0, 0, 1], port));
        let target_2: SocketAddr = SocketAddr::from(([127, 0, 0, 2], port));

        // Connected UDP sockets drop replies whose source IP does not match the destination IP.
        let cli_1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_1.connect(target_1).await.unwrap();
        let cli_2 = if can_bind_127_0_0_2 {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.connect(target_2).await.unwrap();
            Some(s)
        } else {
            None
        };

        let per_dest = 48usize;
        for i in 0..per_dest {
            let p1 = [b'a', i as u8];
            cli_1.send(&p1).await.unwrap();
            if let Some(ref c2) = cli_2 {
                let p2 = [b'b', i as u8];
                c2.send(&p2).await.unwrap();
            }
        }

        let mut got_1 = std::collections::BTreeSet::new();
        let mut buf = [0u8; 32];
        for _ in 0..per_dest {
            let n = tokio::time::timeout(Duration::from_secs(2), cli_1.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 2);
            assert_eq!(buf[0], b'a');
            got_1.insert(buf[1]);
        }
        assert_eq!(got_1.len(), per_dest);

        if let Some(ref c2) = cli_2 {
            let mut got_2 = std::collections::BTreeSet::new();
            for _ in 0..per_dest {
                let n = tokio::time::timeout(Duration::from_secs(2), c2.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(n, 2);
                assert_eq!(buf[0], b'b');
                got_2.insert(buf[1]);
            }
            assert_eq!(got_2.len(), per_dest);
        }

        running.shutdown().await;
    }

    #[tokio::test]
    async fn try_spawn_failure_cleans_up_previously_started_workers() {
        let cfg = ServerListenerConfig {
            udp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            udp_workers: 3,
            ..ServerListenerConfig::default()
        };
        let bound = BoundDnsServer::bind_async(cfg, Arc::new(AsyncEchoHandler))
            .await
            .unwrap();
        let spawned = std::sync::Arc::new(AtomicUsize::new(0));
        let exited = std::sync::Arc::new(AtomicUsize::new(0));
        let spawned_cb = Arc::clone(&spawned);
        let exited_cb = Arc::clone(&exited);
        let err = bound
            .try_spawn_with(move |name, body| {
                let n = spawned_cb.fetch_add(1, Ordering::AcqRel);
                if n == 2 {
                    return Err(io::Error::other("simulated thread spawn failure"));
                }
                let ex = Arc::clone(&exited_cb);
                std::thread::Builder::new().name(name).spawn(move || {
                    body();
                    ex.fetch_add(1, Ordering::AcqRel);
                })
            })
            .unwrap_err();
        assert!(err.to_string().contains("simulated thread spawn failure"));
        // Workers 0 and 1 were started and must have been signaled and joined cleanly.
        assert_eq!(spawned.load(Ordering::Acquire), 3);
        assert_eq!(exited.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn tcp_pipelined_immediate_fin_drains_all_frames_without_loss() {
        let cfg = ServerListenerConfig {
            tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_idle_timeout: Duration::from_secs(2),
            tcp_read_timeout: Duration::from_secs(2),
            ..ServerListenerConfig::default()
        };
        let running = BoundDnsServer::bind_async(cfg, Arc::new(AsyncEchoHandler))
            .await
            .unwrap()
            .try_spawn()
            .unwrap();
        let tcp_addr = running.local_tcp_addrs()[0];

        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        let count = 50usize;
        let mut batch = Vec::new();
        for i in 0..count {
            let payload = format!("pipe-{i:02}");
            let mut frame = vec![0u8; payload.len() + TCP_LEN_PREFIX_BYTES];
            let flen = encode_tcp_frame(payload.as_bytes(), &mut frame, &TransportLimits::DEFAULT)
                .unwrap();
            batch.extend_from_slice(&frame[..flen]);
        }
        stream.write_all(&batch).await.unwrap();
        stream.flush().await.unwrap();
        // Send TCP FIN immediately after pipelined queries.
        stream.shutdown().await.unwrap();

        for i in 0..count {
            let expected = format!("pipe-{i:02}");
            let got = tokio::time::timeout(Duration::from_secs(2), recv_frame(&mut stream))
                .await
                .unwrap();
            assert_eq!(got, expected.as_bytes());
        }

        running.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_max_queries_per_connection_sends_graceful_fin_without_rst() {
        let cfg = ServerListenerConfig {
            tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_idle_timeout: Duration::from_secs(2),
            tcp_read_timeout: Duration::from_secs(2),
            max_queries_per_connection: 2,
            ..ServerListenerConfig::default()
        };
        let running = BoundDnsServer::bind_async(cfg, Arc::new(AsyncEchoHandler))
            .await
            .unwrap()
            .try_spawn()
            .unwrap();
        let tcp_addr = running.local_tcp_addrs()[0];

        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        let mut batch = Vec::new();
        for i in 0..4usize {
            let payload = format!("cap-{i}");
            let mut frame = vec![0u8; payload.len() + TCP_LEN_PREFIX_BYTES];
            let flen = encode_tcp_frame(payload.as_bytes(), &mut frame, &TransportLimits::DEFAULT)
                .unwrap();
            batch.extend_from_slice(&frame[..flen]);
        }
        stream.write_all(&batch).await.unwrap();
        stream.flush().await.unwrap();

        for i in 0..2usize {
            let expected = format!("cap-{i}");
            let got = tokio::time::timeout(Duration::from_secs(2), recv_frame(&mut stream))
                .await
                .unwrap();
            assert_eq!(got, expected.as_bytes());
        }
        let mut trailing = [0u8; 16];
        let eof = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut trailing))
            .await
            .unwrap();
        assert_eq!(eof.unwrap(), 0, "expected clean TCP EOF without RST");

        running.shutdown().await;
    }
}
