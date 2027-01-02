//! RFC 7858 DNS-over-TLS (`DoT`) upstream client transport and downstream `:853` server listener
//! with strict SNI/certificate verification and atomic certificate reload.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::{TransportLimits, TransportProtocol};
use crate::error::TransportError;
use crate::framing::{TCP_LEN_PREFIX_BYTES, encode_tcp_frame, read_tcp_frame_len};
use crate::server::{
    AsyncDnsServerHandler, DEFAULT_MAX_CONNECTIONS_PER_IP, DEFAULT_MAX_IN_FLIGHT,
    DEFAULT_MAX_QUERIES_PER_CONNECTION, DEFAULT_MAX_TCP_CONNECTIONS, DEFAULT_TCP_IDLE_TIMEOUT,
    DEFAULT_TCP_READ_TIMEOUT, DnsServerHandler, PerIpConnGuard, PerIpConnLimiter, TcpQueryOutcome,
};
use crate::transport::{DnsTransport, ExchangeRequest, ExchangeResponse};

/// Error returned while constructing or reloading TLS client/server configurations.
#[derive(Debug, Error)]
pub enum TlsError {
    /// Invalid or empty PEM certificate chain.
    #[error("invalid TLS certificate chain PEM: {0}")]
    InvalidCertificate(String),
    /// Invalid or empty PEM private key.
    #[error("invalid TLS private key PEM: {0}")]
    InvalidPrivateKey(String),
    /// Invalid DNS server name for SNI/hostname verification.
    #[error("invalid TLS server name `{0}`")]
    InvalidServerName(String),
    /// Underlying `rustls` configuration error.
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    /// Underlying socket bind I/O error.
    #[error("TLS listener I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Configuration for [`TlsTransport`] (`TLS_FORWARD` with strict certificate validation).
#[derive(Debug, Clone)]
pub struct TlsClientConfig {
    /// DNS hostname or IP literal verified strictly against the server certificate.
    pub server_name: String,
    /// Optional additional PEM root/self-signed CA certificates trusted alongside `webpki-roots`.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// Framing, payload, and timeout limits applied to DNS-over-TLS exchanges.
    pub limits: TransportLimits,
}

impl TlsClientConfig {
    /// Creates a [`TlsClientConfig`] trusting standard web PKI roots for `server_name`.
    #[must_use]
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            custom_ca_pem: None,
            limits: TransportLimits::DEFAULT,
        }
    }
}

/// PEM-encoded certificate chain and private key pair for downstream DoT listeners.
#[derive(Clone)]
pub struct TlsServerCertConfig {
    /// PEM-encoded server certificate chain (leaf first).
    pub cert_chain_pem: Vec<u8>,
    /// PEM-encoded private key matching the leaf certificate.
    pub private_key_pem: Vec<u8>,
}

impl Drop for TlsServerCertConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key_pem.zeroize();
    }
}

impl std::fmt::Debug for TlsServerCertConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerCertConfig")
            .field("cert_chain_pem_len", &self.cert_chain_pem.len())
            .field("private_key_pem", &"[redacted]")
            .finish()
    }
}

/// RFC 7858 DNS-over-TLS upstream client transport enforcing strict SNI and hostname verification.
#[derive(Clone)]
pub struct TlsTransport {
    connector: TlsConnector,
    server_name: ServerName<'static>,
    limits: TransportLimits,
}

impl std::fmt::Debug for TlsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsTransport")
            .field("server_name", &self.server_name)
            .field("limits", &self.limits)
            .finish()
    }
}

pub(crate) fn cyphr_rustls_provider() -> Result<Arc<rustls::crypto::CryptoProvider>, TlsError> {
    let policy = cyphr_core::CryptoPolicy::from_profile(cyphr_core::PqProfile::HybridPreferred)
        .tls_versions([cyphr_core::TlsVersion::Tls13, cyphr_core::TlsVersion::Tls12])
        .build()
        .map_err(|err| TlsError::Rustls(rustls::Error::General(err.to_string())))?;
    cyphr_tls::provider::provider_for_policy(&policy)
        .map_err(|err| TlsError::Rustls(rustls::Error::General(err.to_string())))
}

impl TlsTransport {
    /// Constructs a [`TlsTransport`] using `cyphr-tls` (TLS 1.3 + hybrid `X25519MLKEM768` and
    /// TLS 1.2 compatibility) with strict certificate verification.
    pub fn new(cfg: &TlsClientConfig) -> Result<Self, TlsError> {
        Self::with_alpn(cfg, Vec::new())
    }

    /// Like [`TlsTransport::new`], additionally offering `alpn_protocols` during the handshake
    /// (e.g. `b"http/1.1"` for DNS-over-HTTPS).
    pub fn with_alpn(
        cfg: &TlsClientConfig,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, TlsError> {
        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|_| TlsError::InvalidServerName(cfg.server_name.clone()))?;
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ref pem) = cfg.custom_ca_pem {
            let mut added = 0usize;
            for item in CertificateDer::pem_slice_iter(pem) {
                let cert = item.map_err(|err| TlsError::InvalidCertificate(err.to_string()))?;
                root_store.add(cert)?;
                added = added.saturating_add(1);
            }
            if added == 0 {
                return Err(TlsError::InvalidCertificate(String::from(
                    "custom CA PEM contained zero certificates",
                )));
            }
        }
        let provider = cyphr_rustls_provider()?;
        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_cfg.alpn_protocols = alpn_protocols;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(client_cfg)),
            server_name,
            limits: cfg.limits,
        })
    }

    /// Opens a strictly verified TLS stream to `server` for HTTPS/DoH clients.
    pub async fn connect_tls(
        &self,
        server: SocketAddr,
        timeout: Duration,
    ) -> Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send, TransportError>
    {
        self.connect_stream(server, timeout).await
    }

    /// Opens a strictly verified TLS stream, returning the concrete type so callers can pool it.
    pub(crate) async fn connect_stream(
        &self,
        server: SocketAddr,
        timeout: Duration,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TransportError> {
        let deadline = Instant::now().checked_add(timeout);
        let remaining = || -> Result<Duration, TransportError> {
            let Some(dl) = deadline else {
                return Ok(timeout);
            };
            let now = Instant::now();
            if now >= dl {
                return Err(TransportError::Timeout);
            }
            Ok(dl.saturating_duration_since(now))
        };
        let tcp = tokio::time::timeout(remaining()?, TcpStream::connect(server))
            .await
            .map_err(|_| TransportError::Timeout)??;
        let _ = tcp.set_nodelay(true);
        let tls = tokio::time::timeout(
            remaining()?,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;
        Ok(tls)
    }

    /// Executes a single RFC 7858 framed DNS-over-TLS exchange against `server`.
    pub async fn exchange_tls(
        &self,
        server: SocketAddr,
        query_wire: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.limits.check_tcp_frame_len(query_wire.len())?;
        let deadline = Instant::now().checked_add(timeout);
        let remaining = || -> Result<Duration, TransportError> {
            let Some(dl) = deadline else {
                return Ok(timeout);
            };
            let now = Instant::now();
            if now >= dl {
                return Err(TransportError::Timeout);
            }
            Ok(dl.saturating_duration_since(now))
        };

        let tcp = tokio::time::timeout(remaining()?, TcpStream::connect(server))
            .await
            .map_err(|_| TransportError::Timeout)??;
        let _ = tcp.set_nodelay(true);

        let mut tls = tokio::time::timeout(
            remaining()?,
            self.connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;

        let mut frame = vec![0u8; TCP_LEN_PREFIX_BYTES.saturating_add(query_wire.len())];
        let flen = encode_tcp_frame(query_wire, &mut frame, &self.limits)?;
        let out_slice = frame.get(..flen).unwrap_or(&[]);

        tokio::time::timeout(remaining()?, tls.write_all(out_slice))
            .await
            .map_err(|_| TransportError::Timeout)??;
        tokio::time::timeout(remaining()?, tls.flush())
            .await
            .map_err(|_| TransportError::Timeout)??;

        let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
        tokio::time::timeout(remaining()?, tls.read_exact(&mut len_buf))
            .await
            .map_err(|_| TransportError::Timeout)??;
        let resp_len = read_tcp_frame_len(len_buf, &self.limits)?;
        let mut resp = vec![0u8; resp_len];
        tokio::time::timeout(remaining()?, tls.read_exact(&mut resp))
            .await
            .map_err(|_| TransportError::Timeout)??;

        let _ = tls.shutdown().await;
        Ok(resp)
    }
}

impl DnsTransport for TlsTransport {
    async fn exchange(&self, req: &ExchangeRequest) -> Result<ExchangeResponse, TransportError> {
        let started = Instant::now();
        let wire = self
            .exchange_tls(req.server, &req.query_wire, req.timeout)
            .await?;
        let resp = ExchangeResponse {
            wire,
            protocol: TransportProtocol::Tcp,
            elapsed: started.elapsed(),
        };
        resp.validate_for_request(req, &self.limits.decode_limits)?;
        Ok(resp)
    }
}

/// Bind parameters, limits, and timeouts for [`BoundDotServer`].
#[derive(Debug, Clone)]
pub struct DotListenerConfig {
    /// DoT listen socket addresses (supports `:0` ephemeral ports).
    pub addrs: Vec<SocketAddr>,
    /// Maximum concurrent in-flight queries.
    pub max_in_flight: usize,
    /// Maximum concurrent active TLS connections.
    pub max_tcp_connections: usize,
    /// Maximum concurrent active TLS connections permitted from one client IP.
    pub max_connections_per_ip: usize,
    /// Maximum DNS queries served on one persistent DoT session before closing cleanly.
    pub max_queries_per_connection: usize,
    /// Idle timeout waiting for the next framed query on an established TLS session.
    pub tcp_idle_timeout: Duration,
    /// TLS handshake and frame read/write timeout.
    pub tcp_read_timeout: Duration,
    /// RFC 7766 framing limits applied to incoming and outgoing DNS messages.
    pub transport_limits: TransportLimits,
    /// Initial server certificate chain and private key PEM pair.
    pub cert: TlsServerCertConfig,
}

impl DotListenerConfig {
    /// Creates a [`DotListenerConfig`] with standard limits and timeouts.
    #[must_use]
    pub fn new(addrs: Vec<SocketAddr>, cert: TlsServerCertConfig) -> Self {
        Self {
            addrs,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_tcp_connections: DEFAULT_MAX_TCP_CONNECTIONS,
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            max_queries_per_connection: DEFAULT_MAX_QUERIES_PER_CONNECTION,
            tcp_idle_timeout: DEFAULT_TCP_IDLE_TIMEOUT,
            tcp_read_timeout: DEFAULT_TCP_READ_TIMEOUT,
            transport_limits: TransportLimits::DEFAULT,
            cert,
        }
    }
}

fn build_tls_acceptor(cert: &TlsServerCertConfig) -> Result<TlsAcceptor, TlsError> {
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for item in CertificateDer::pem_slice_iter(&cert.cert_chain_pem) {
        certs.push(item.map_err(|err| TlsError::InvalidCertificate(err.to_string()))?);
    }
    if certs.is_empty() {
        return Err(TlsError::InvalidCertificate(String::from(
            "server certificate chain PEM is empty",
        )));
    }
    let key = PrivateKeyDer::from_pem_slice(&cert.private_key_pem)
        .map_err(|err| TlsError::InvalidPrivateKey(err.to_string()))?;
    let provider = cyphr_rustls_provider()?;
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

enum DotDispatch {
    Sync(Arc<dyn DnsServerHandler>),
    Async(Arc<dyn AsyncDnsServerHandler>),
}

/// Bound RFC 7858 DNS-over-TLS listener ready to be spawned.
pub struct BoundDotServer {
    listeners: Vec<TcpListener>,
    local_addrs: Vec<SocketAddr>,
    acceptor: Arc<RwLock<Arc<TlsAcceptor>>>,
    cfg: DotListenerConfig,
    handler: DotDispatch,
}

impl BoundDotServer {
    /// Binds all configured DoT addresses for a synchronous [`DnsServerHandler`].
    pub async fn bind(
        cfg: DotListenerConfig,
        handler: Arc<dyn DnsServerHandler>,
    ) -> Result<Self, TlsError> {
        Self::bind_inner(cfg, DotDispatch::Sync(handler)).await
    }

    /// Binds all configured DoT addresses for an [`AsyncDnsServerHandler`].
    pub async fn bind_async(
        cfg: DotListenerConfig,
        handler: Arc<dyn AsyncDnsServerHandler>,
    ) -> Result<Self, TlsError> {
        Self::bind_inner(cfg, DotDispatch::Async(handler)).await
    }

    async fn bind_inner(cfg: DotListenerConfig, handler: DotDispatch) -> Result<Self, TlsError> {
        let acceptor = Arc::new(RwLock::new(Arc::new(build_tls_acceptor(&cfg.cert)?)));
        let mut listeners = Vec::with_capacity(cfg.addrs.len());
        let mut local_addrs = Vec::with_capacity(cfg.addrs.len());
        for &addr in &cfg.addrs {
            let listener = TcpListener::bind(addr).await?;
            local_addrs.push(listener.local_addr()?);
            listeners.push(listener);
        }
        Ok(Self {
            listeners,
            local_addrs,
            acceptor,
            cfg,
            handler,
        })
    }

    /// Returns the actual bound DoT socket addresses.
    #[must_use]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Spawns all accept loops and returns a [`RunningDotServer`] handle.
    #[must_use]
    pub fn spawn(self) -> RunningDotServer {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let in_flight = Arc::new(Semaphore::new(self.cfg.max_in_flight.max(1)));
        let conn_sem = Arc::new(Semaphore::new(self.cfg.max_tcp_connections.max(1)));
        let per_ip = Arc::new(PerIpConnLimiter::new(self.cfg.max_connections_per_ip));
        let accepted_connections = Arc::new(AtomicU64::new(0));
        let handler = Arc::new(self.handler);
        let mut tasks = Vec::with_capacity(self.listeners.len());

        for listener in self.listeners {
            let acceptor = Arc::clone(&self.acceptor);
            let in_flight = Arc::clone(&in_flight);
            let conn_sem = Arc::clone(&conn_sem);
            let per_ip = Arc::clone(&per_ip);
            let accepted_connections = Arc::clone(&accepted_connections);
            let handler = Arc::clone(&handler);
            let idle_timeout = self.cfg.tcp_idle_timeout;
            let read_timeout = self.cfg.tcp_read_timeout;
            let max_queries_per_conn = self.cfg.max_queries_per_connection;
            let limits = self.cfg.transport_limits;
            let rx = shutdown_rx.clone();

            tasks.push(tokio::spawn(run_dot_listener(
                listener,
                acceptor,
                handler,
                in_flight,
                conn_sem,
                per_ip,
                accepted_connections,
                max_queries_per_conn,
                idle_timeout,
                read_timeout,
                limits,
                rx,
            )));
        }

        RunningDotServer {
            local_addrs: self.local_addrs,
            acceptor: self.acceptor,
            accepted_connections,
            shutdown_tx,
            tasks,
        }
    }
}

/// Running DNS-over-TLS listener supporting atomic zero-downtime certificate reload.
pub struct RunningDotServer {
    local_addrs: Vec<SocketAddr>,
    acceptor: Arc<RwLock<Arc<TlsAcceptor>>>,
    accepted_connections: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

/// Pre-validated, ready-to-commit TLS acceptor configuration for two-phase certificate reload.
pub struct PreparedTlsConfig {
    acceptor: Arc<TlsAcceptor>,
}

/// Thread-safe TLS acceptor handle supporting zero-downtime atomic certificate rotation
/// without exposing `rustls` or `tokio-rustls` types to downstream crates.
#[derive(Clone)]
pub struct ReloadableTlsAcceptor {
    acceptor: Arc<RwLock<Arc<TlsAcceptor>>>,
}

impl ReloadableTlsAcceptor {
    /// Constructs a [`ReloadableTlsAcceptor`] from PEM certificate chain and private key bytes.
    pub fn new(cert: &TlsServerCertConfig) -> Result<Self, TlsError> {
        let prepared = Self::prepare_cert(cert)?;
        Ok(Self {
            acceptor: Arc::new(RwLock::new(prepared.acceptor)),
        })
    }

    /// Validates `new_cert` and builds a [`PreparedTlsConfig`] without mutating live state.
    pub fn prepare_cert(new_cert: &TlsServerCertConfig) -> Result<PreparedTlsConfig, TlsError> {
        Ok(PreparedTlsConfig {
            acceptor: Arc::new(build_tls_acceptor(new_cert)?),
        })
    }

    /// Infallibly swaps a previously validated [`PreparedTlsConfig`] into active use.
    pub fn commit_prepared(&self, prepared: PreparedTlsConfig) {
        let mut guard = self.acceptor.write().unwrap_or_else(|err| err.into_inner());
        *guard = prepared.acceptor;
    }

    /// Validates `new_cert` and atomically replaces the active TLS acceptor for new handshakes.
    pub fn reload_cert(&self, new_cert: &TlsServerCertConfig) -> Result<(), TlsError> {
        let prepared = Self::prepare_cert(new_cert)?;
        self.commit_prepared(prepared);
        Ok(())
    }

    /// Performs a TLS server handshake over `tcp` using the currently active certificate.
    pub async fn accept(
        &self,
        tcp: TcpStream,
    ) -> io::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> {
        let active = Arc::clone(&self.acceptor.read().unwrap_or_else(|err| err.into_inner()));
        active.accept(tcp).await
    }
}

impl RunningDotServer {
    /// Returns the bound DoT socket addresses.
    #[must_use]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Returns the total number of completed TLS handshakes accepted by this listener.
    #[must_use]
    pub fn accepted_connections(&self) -> u64 {
        self.accepted_connections.load(Ordering::Relaxed)
    }

    /// Validates `new_cert` and builds a [`PreparedTlsConfig`] without modifying this listener.
    pub fn prepare_cert(new_cert: &TlsServerCertConfig) -> Result<PreparedTlsConfig, TlsError> {
        ReloadableTlsAcceptor::prepare_cert(new_cert)
    }

    /// Infallibly installs a previously prepared [`PreparedTlsConfig`] on this listener.
    pub fn commit_prepared(&self, prepared: PreparedTlsConfig) {
        let mut guard = self.acceptor.write().unwrap_or_else(|err| err.into_inner());
        *guard = prepared.acceptor;
    }

    /// Validates `new_cert` and atomically replaces the active [`TlsAcceptor`] for subsequent TLS
    /// handshakes without dropping the listener socket or active connections.
    pub fn reload_cert(&self, new_cert: &TlsServerCertConfig) -> Result<(), TlsError> {
        let prepared = Self::prepare_cert(new_cert)?;
        self.commit_prepared(prepared);
        Ok(())
    }

    /// Signals graceful shutdown and waits for all accept and session tasks to exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_dot_listener(
    listener: TcpListener,
    acceptor: Arc<RwLock<Arc<TlsAcceptor>>>,
    handler: Arc<DotDispatch>,
    in_flight: Arc<Semaphore>,
    conn_sem: Arc<Semaphore>,
    per_ip: Arc<PerIpConnLimiter>,
    accepted_connections: Arc<AtomicU64>,
    max_queries_per_conn: usize,
    idle_timeout: Duration,
    read_timeout: Duration,
    limits: TransportLimits,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conns = JoinSet::new();
    let mut accept_backoff = Duration::from_millis(5);
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else {
                    tokio::time::sleep(accept_backoff).await;
                    accept_backoff = accept_backoff.saturating_mul(2).min(Duration::from_millis(50));
                    continue;
                };
                accept_backoff = Duration::from_millis(5);
                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let Some(per_ip_guard) = per_ip.try_acquire(peer.ip()) else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let active_acceptor = Arc::clone(&acceptor.read().unwrap_or_else(|err| err.into_inner()));
                let handler = Arc::clone(&handler);
                let in_flight = Arc::clone(&in_flight);
                let accepted_connections = Arc::clone(&accepted_connections);
                let conn_shutdown = shutdown_rx.clone();
                conns.spawn(handle_dot_conn(
                    stream,
                    peer,
                    active_acceptor,
                    handler,
                    in_flight,
                    permit,
                    per_ip_guard,
                    accepted_connections,
                    max_queries_per_conn,
                    idle_timeout,
                    read_timeout,
                    limits,
                    conn_shutdown,
                ));
            }
        }
    }
    while conns.join_next().await.is_some() {}
}

#[allow(clippy::too_many_arguments)]
async fn handle_dot_conn(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: Arc<TlsAcceptor>,
    handler: Arc<DotDispatch>,
    in_flight: Arc<Semaphore>,
    _conn_permit: OwnedSemaphorePermit,
    _per_ip_guard: PerIpConnGuard,
    accepted_connections: Arc<AtomicU64>,
    max_queries_per_conn: usize,
    idle_timeout: Duration,
    read_timeout: Duration,
    limits: TransportLimits,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(Ok(mut stream)) = tokio::time::timeout(read_timeout, acceptor.accept(tcp)).await else {
        return;
    };
    accepted_connections.fetch_add(1, Ordering::Relaxed);

    let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
    let mut query_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut resp_buf = vec![0u8; u16::MAX as usize];
    let mut frame_buf = vec![0u8; TCP_LEN_PREFIX_BYTES.saturating_add(u16::MAX as usize)];
    let mut handled_queries: usize = 0;
    let query_cap = max_queries_per_conn;

    loop {
        if *shutdown_rx.borrow() || (query_cap > 0 && handled_queries >= query_cap) {
            break;
        }
        let read_prefix = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = tokio::time::timeout(idle_timeout, stream.read_exact(&mut len_buf)) => res,
        };
        let Ok(Ok(_)) = read_prefix else {
            break;
        };
        let Ok(qlen) = read_tcp_frame_len(len_buf, &limits) else {
            break;
        };
        query_buf.resize(qlen, 0);
        let Ok(Ok(_)) = tokio::time::timeout(read_timeout, stream.read_exact(&mut query_buf)).await
        else {
            break;
        };

        let Ok(_inflight_permit) = Arc::clone(&in_flight).try_acquire_owned() else {
            break;
        };
        let outcome = match handler.as_ref() {
            DotDispatch::Sync(h) => h.handle_tcp(peer, &query_buf, &mut resp_buf),
            DotDispatch::Async(h) => h.handle_tcp(peer, &query_buf, &mut resp_buf).await,
        };
        handled_queries = handled_queries.saturating_add(1);

        match outcome {
            TcpQueryOutcome::Single(rlen) => {
                let Some(payload) = resp_buf.get(..rlen) else {
                    break;
                };
                let Ok(flen) = encode_tcp_frame(payload, &mut frame_buf, &limits) else {
                    break;
                };
                let Some(out) = frame_buf.get(..flen) else {
                    break;
                };
                if tokio::time::timeout(read_timeout, stream.write_all(out))
                    .await
                    .is_err()
                {
                    break;
                }
                if tokio::time::timeout(read_timeout, stream.flush())
                    .await
                    .is_err()
                {
                    break;
                }
            }
            TcpQueryOutcome::Stream(frames) => {
                let mut failed = false;
                for frame in frames {
                    let Ok(flen) = encode_tcp_frame(&frame, &mut frame_buf, &limits) else {
                        failed = true;
                        break;
                    };
                    let Some(out) = frame_buf.get(..flen) else {
                        failed = true;
                        break;
                    };
                    if tokio::time::timeout(read_timeout, stream.write_all(out))
                        .await
                        .is_err()
                    {
                        failed = true;
                        break;
                    }
                }
                if failed
                    || tokio::time::timeout(read_timeout, stream.flush())
                        .await
                        .is_err()
                {
                    break;
                }
            }
            TcpQueryOutcome::Drop => {}
            TcpQueryOutcome::Close => break,
        }
    }
    let _ = stream.shutdown().await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr_proto::{
        HeaderFlags, MessageBuilder, MessageView, Name, Question, RecordClass, RecordType,
        ResourceLimits, ResponseCode, WireWriter,
    };

    use super::*;

    struct EchoHandler;

    impl DnsServerHandler for EchoHandler {
        fn handle_udp(
            &self,
            _peer: SocketAddr,
            query: &[u8],
            resp_buf: &mut [u8],
        ) -> Option<usize> {
            let view = MessageView::parse(query, ResourceLimits::DEFAULT).ok()?;
            let q = view.questions().next()?;
            let mut b = MessageBuilder::new(
                WireWriter::new(resp_buf, ResourceLimits::DEFAULT),
                view.header().id,
                HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                false,
            )
            .ok()?;
            b.push_question(&q.to_owned_question()).ok()?;
            b.finish().ok()
        }

        fn handle_tcp(
            &self,
            peer: SocketAddr,
            query: &[u8],
            resp_buf: &mut [u8],
        ) -> TcpQueryOutcome {
            match self.handle_udp(peer, query, resp_buf) {
                Some(n) => TcpQueryOutcome::Single(n),
                None => TcpQueryOutcome::Close,
            }
        }
    }

    fn gen_self_signed(san: &str) -> (TlsServerCertConfig, Vec<u8>) {
        let rng = cyphr_core::OsCsprng;
        let ca = cyphr_pki::ClusterCa::generate(
            "dnsr test CA",
            cyphr_keys::KeyAlgorithm::EcdsaP256,
            1_700_000_000,
            2_524_521_600,
            &rng,
        )
        .unwrap();
        let req = cyphr_pki::LeafCertRequest::new(san, 1_700_000_000, 2_524_521_600)
            .with_dns_san(san)
            .with_server_auth(true);
        let issued = ca
            .issue_leaf(&req, cyphr_keys::KeyAlgorithm::EcdsaP256, &rng)
            .unwrap();
        let ca_pem = ca.ca_cert().pem().unwrap();
        let leaf_pem = issued.cert.pem().unwrap();
        let key_pem = issued
            .key_pkcs8_der
            .unwrap()
            .expose(|der| cyphr_keys::encode_pem("PRIVATE KEY", der))
            .unwrap();
        (
            TlsServerCertConfig {
                cert_chain_pem: format!("{leaf_pem}{ca_pem}").into_bytes(),
                private_key_pem: key_pem.into_bytes(),
            },
            ca_pem.into_bytes(),
        )
    }

    fn build_query(id: u16, qname: &str) -> Vec<u8> {
        let mut buf = [0u8; 256];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            id,
            HeaderFlags::query(false),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation(qname).unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let len = b.finish().unwrap();
        buf[..len].to_vec()
    }

    #[tokio::test]
    async fn dot_roundtrip_sni_rejection_and_atomic_cert_reload() {
        let (cert1, ca1_pem) = gen_self_signed("dns.corp.example");
        let server = BoundDotServer::bind(
            DotListenerConfig::new(
                vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
                cert1.clone(),
            ),
            Arc::new(EchoHandler),
        )
        .await
        .unwrap()
        .spawn();
        let addr = server.local_addrs()[0];
        let query = build_query(0x4242, "www.corp.example.");

        // 1. Valid SNI + trusted self-signed cert succeeds.
        let mut ccfg = TlsClientConfig::new("dns.corp.example");
        ccfg.custom_ca_pem = Some(ca1_pem.clone());
        let client = TlsTransport::new(&ccfg).unwrap();
        let resp = client
            .exchange_tls(addr, &query, Duration::from_secs(2))
            .await
            .unwrap();
        let view = MessageView::parse(&resp, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view.header().id, 0x4242);
        assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);

        // 2. Wrong SNI hostname fails strict TLS verification.
        let mut wrong_sni = TlsClientConfig::new("wrong.example");
        wrong_sni.custom_ca_pem = Some(ca1_pem);
        let bad_client = TlsTransport::new(&wrong_sni).unwrap();
        assert!(
            bad_client
                .exchange_tls(addr, &query, Duration::from_secs(2))
                .await
                .is_err()
        );

        // 3. Atomic cert reload swaps to cert2 for new connections.
        let (cert2, ca2_pem) = gen_self_signed("dns2.corp.example");
        server.reload_cert(&cert2).unwrap();
        let mut ccfg2 = TlsClientConfig::new("dns2.corp.example");
        ccfg2.custom_ca_pem = Some(ca2_pem);
        let client2 = TlsTransport::new(&ccfg2).unwrap();
        let resp2 = client2
            .exchange_tls(addr, &query, Duration::from_secs(2))
            .await
            .unwrap();
        let view2 = MessageView::parse(&resp2, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view2.header().flags.rcode(), ResponseCode::NOERROR);

        server.shutdown().await;
    }
}
