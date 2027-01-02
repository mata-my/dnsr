//! Pooled encrypted upstream clients: RFC 7858 DNS-over-TLS and RFC 8484 DNS-over-HTTPS (POST,
//! HTTP/1.1 keep-alive), plus [`RoutedTransport`], which sends exchanges addressed to configured
//! encrypted upstreams to those clients and everything else to an inner plain transport.
//!
//! Each [`EncryptedUpstream`] keeps a small pool of idle TLS connections. A connection idle longer
//! than `idle_timeout` is discarded instead of reused. Public resolvers commonly close idle
//! sessions after 5-10 s, so the default of 4 s stays below that. A reused connection that the
//! peer closed anyway is retried once on a fresh connection.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use dnsr_proto::DecodeError;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::client::TlsStream;

use crate::config::{TransportLimits, TransportProtocol};
use crate::error::TransportError;
use crate::framing::{TCP_LEN_PREFIX_BYTES, encode_tcp_frame, read_tcp_frame_len};
use crate::tls::{TlsClientConfig, TlsError, TlsTransport};
use crate::transport::{DnsTransport, ExchangeRequest, ExchangeResponse};

/// Default maximum age of an idle pooled connection before it is discarded instead of reused.
pub const DEFAULT_ENCRYPTED_IDLE_TIMEOUT: Duration = Duration::from_secs(4);
/// Default maximum number of idle connections kept per upstream address.
pub const DEFAULT_ENCRYPTED_MAX_IDLE: usize = 4;
/// Multiplier deriving the total idle connection cap across all endpoints from `max_idle`.
const MAX_TOTAL_IDLE_MULTIPLIER: usize = 16;
/// Default maximum number of concurrent exchanges per upstream address.
pub const DEFAULT_ENCRYPTED_MAX_IN_FLIGHT: usize = 64;

/// Cap on the total size of a DoH response's status line plus headers.
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Cap on a DoH response body; a DNS message never exceeds 65535 bytes.
const MAX_DOH_BODY_BYTES: usize = 65_535;

/// Encrypted upstream protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptedProtocol {
    /// RFC 7858 DNS-over-TLS (length-prefixed DNS messages over a TLS stream).
    Dot,
    /// RFC 8484 DNS-over-HTTPS using `POST` with `application/dns-message` over HTTP/1.1.
    Doh {
        /// HTTP `Host` header value.
        host: String,
        /// Request path, e.g. `/dns-query`.
        path: String,
    },
}

/// Configuration for one [`EncryptedUpstream`].
#[derive(Debug, Clone)]
pub struct EncryptedUpstreamConfig {
    /// DoT or DoH.
    pub protocol: EncryptedProtocol,
    /// TLS server name, extra trusted CAs, and framing limits.
    pub tls: TlsClientConfig,
    /// Maximum idle age of a pooled connection before it is discarded.
    pub idle_timeout: Duration,
    /// Maximum idle connections kept for reuse.
    pub max_idle: usize,
    /// Maximum concurrent exchanges; further exchanges fail fast with [`TransportError::QueueFull`].
    pub max_in_flight: usize,
}

impl EncryptedUpstreamConfig {
    /// Creates a configuration with the default pool sizing and idle timeout.
    #[must_use]
    pub fn new(protocol: EncryptedProtocol, tls: TlsClientConfig) -> Self {
        Self {
            protocol,
            tls,
            idle_timeout: DEFAULT_ENCRYPTED_IDLE_TIMEOUT,
            max_idle: DEFAULT_ENCRYPTED_MAX_IDLE,
            max_in_flight: DEFAULT_ENCRYPTED_MAX_IN_FLIGHT,
        }
    }
}

type Conn = BufReader<TlsStream<TcpStream>>;

/// Pooled DoT or DoH client partitioned by remote socket address.
pub struct EncryptedUpstream {
    tls: TlsTransport,
    protocol: EncryptedProtocol,
    limits: TransportLimits,
    idle_timeout: Duration,
    max_idle: usize,
    max_total_idle: usize,
    idle: Mutex<HashMap<SocketAddr, VecDeque<(Conn, Instant)>>>,
    in_flight: Semaphore,
}

impl std::fmt::Debug for EncryptedUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedUpstream")
            .field("tls", &self.tls)
            .field("protocol", &self.protocol)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_idle", &self.max_idle)
            .finish_non_exhaustive()
    }
}

impl EncryptedUpstream {
    /// Builds the TLS client (webpki roots plus any configured CA) for `cfg`.
    pub fn new(cfg: &EncryptedUpstreamConfig) -> Result<Self, TlsError> {
        let alpn = match cfg.protocol {
            EncryptedProtocol::Dot => Vec::new(),
            // why: only HTTP/1.1 is implemented; offering h2 would let the server pick it.
            EncryptedProtocol::Doh { .. } => vec![b"http/1.1".to_vec()],
        };
        let max_idle = cfg.max_idle;
        let max_total_idle = max_idle
            .saturating_mul(MAX_TOTAL_IDLE_MULTIPLIER)
            .max(max_idle);
        Ok(Self {
            tls: TlsTransport::with_alpn(&cfg.tls, alpn)?,
            protocol: cfg.protocol.clone(),
            limits: cfg.tls.limits,
            idle_timeout: cfg.idle_timeout,
            max_idle,
            max_total_idle,
            idle: Mutex::new(HashMap::new()),
            in_flight: Semaphore::new(cfg.max_in_flight.max(1)),
        })
    }

    /// Total number of idle pooled connections across all remote endpoints.
    #[must_use]
    pub fn idle_connections(&self) -> usize {
        self.lock_idle().values().map(VecDeque::len).sum()
    }

    /// Number of idle pooled connections cached specifically for `server`.
    #[must_use]
    pub fn idle_connections_for(&self, server: SocketAddr) -> usize {
        self.lock_idle().get(&server).map_or(0, VecDeque::len)
    }

    fn lock_idle(&self) -> MutexGuard<'_, HashMap<SocketAddr, VecDeque<(Conn, Instant)>>> {
        match self.idle.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn take_idle(&self, server: SocketAddr) -> Option<Conn> {
        let mut idle = self.lock_idle();
        let now = Instant::now();
        let bucket = idle.get_mut(&server)?;
        bucket.retain(|(_, since)| now.saturating_duration_since(*since) < self.idle_timeout);
        let conn = bucket.pop_back().map(|(c, _)| c);
        if bucket.is_empty() {
            idle.remove(&server);
        }
        conn
    }

    fn put_idle(&self, server: SocketAddr, conn: Conn) {
        if self.max_idle == 0 || self.max_total_idle == 0 {
            return;
        }
        let mut idle = self.lock_idle();
        let now = Instant::now();
        let total: usize = idle.values().map(VecDeque::len).sum();
        if total >= self.max_total_idle {
            idle.retain(|_, bucket| {
                bucket
                    .retain(|(_, since)| now.saturating_duration_since(*since) < self.idle_timeout);
                !bucket.is_empty()
            });
        }
        if let Some(bucket) = idle.get_mut(&server) {
            while bucket.len() >= self.max_idle {
                bucket.pop_front();
            }
        }
        let total_after: usize = idle.values().map(VecDeque::len).sum();
        if total_after >= self.max_total_idle {
            let oldest_addr = idle
                .iter()
                .filter_map(|(&addr, bucket)| bucket.front().map(|(_, since)| (addr, *since)))
                .min_by_key(|&(_, since)| since)
                .map(|(addr, _)| addr);
            if let Some(addr) = oldest_addr
                && let Some(bucket) = idle.get_mut(&addr)
            {
                bucket.pop_front();
                if bucket.is_empty() {
                    idle.remove(&addr);
                }
            }
        }
        idle.entry(server).or_default().push_back((conn, now));
    }

    async fn exchange_pooled(&self, req: &ExchangeRequest) -> Result<Vec<u8>, TransportError> {
        if let Some(conn) = self.take_idle(req.server) {
            match self.exchange_on(conn, req).await {
                Ok(wire) => return Ok(wire),
                // why: the peer may have closed the pooled session while it sat idle; that
                // surfaces as EOF/reset on first use and says nothing about the upstream's health.
                Err(err) if is_stale_connection_error(&err) => {}
                Err(err) => return Err(err),
            }
        }
        let stream = self.tls.connect_stream(req.server, req.timeout).await?;
        self.exchange_on(BufReader::new(stream), req).await
    }

    async fn exchange_on(
        &self,
        mut conn: Conn,
        req: &ExchangeRequest,
    ) -> Result<Vec<u8>, TransportError> {
        let (wire, reusable) = match &self.protocol {
            EncryptedProtocol::Dot => (
                dot_roundtrip(&mut conn, &req.query_wire, &self.limits).await?,
                true,
            ),
            EncryptedProtocol::Doh { host, path } => {
                doh_roundtrip(&mut conn, host, path, &req.query_wire).await?
            }
        };
        let resp = ExchangeResponse {
            wire,
            protocol: TransportProtocol::Tcp,
            elapsed: Duration::ZERO,
        };
        resp.validate_for_request(req, &self.limits.decode_limits)?;
        if reusable {
            self.put_idle(req.server, conn);
        }
        Ok(resp.wire)
    }
}

impl DnsTransport for EncryptedUpstream {
    async fn exchange(&self, req: &ExchangeRequest) -> Result<ExchangeResponse, TransportError> {
        let _permit = self
            .in_flight
            .try_acquire()
            .map_err(|_| TransportError::QueueFull)?;
        let started = Instant::now();
        let wire = tokio::time::timeout(req.timeout, self.exchange_pooled(req))
            .await
            .map_err(|_| TransportError::Timeout)??;
        Ok(ExchangeResponse {
            wire,
            protocol: TransportProtocol::Tcp,
            elapsed: started.elapsed(),
        })
    }
}

fn is_stale_connection_error(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::Io(_)
            | TransportError::Closed
            | TransportError::Protocol(DecodeError::UnexpectedEof)
    )
}

async fn dot_roundtrip(
    conn: &mut Conn,
    query: &[u8],
    limits: &TransportLimits,
) -> Result<Vec<u8>, TransportError> {
    limits.check_tcp_frame_len(query.len())?;
    let mut frame = vec![0u8; TCP_LEN_PREFIX_BYTES.saturating_add(query.len())];
    let flen = encode_tcp_frame(query, &mut frame, limits)?;
    let stream = conn.get_mut();
    stream.write_all(frame.get(..flen).unwrap_or(&[])).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; TCP_LEN_PREFIX_BYTES];
    conn.read_exact(&mut len_buf).await?;
    let resp_len = read_tcp_frame_len(len_buf, limits)?;
    let mut resp = vec![0u8; resp_len];
    conn.read_exact(&mut resp).await?;
    Ok(resp)
}

/// Sends one RFC 8484 POST and returns the DNS message body and whether the connection may be
/// reused.
async fn doh_roundtrip(
    conn: &mut Conn,
    host: &str,
    path: &str,
    query: &[u8],
) -> Result<(Vec<u8>, bool), TransportError> {
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        query.len()
    );
    let stream = conn.get_mut();
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut budget = MAX_HTTP_HEADER_BYTES;
    let status_line = read_http_line(conn, &mut budget).await?;
    let status_line = String::from_utf8_lossy(&status_line);
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(TransportError::InvalidResponse(
            "DoH response is not HTTP/1.x",
        ));
    }
    let mut reusable = version == "HTTP/1.1";

    let mut content_length: Option<usize> = None;
    let mut transfer_encoding_seen = false;
    let mut chunked = false;
    let mut dns_content_type = false;
    loop {
        let line = read_http_line(conn, &mut budget).await?;
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(&line);
        let Some((name, value)) = line.split_once(':') else {
            return Err(TransportError::InvalidResponse(
                "malformed DoH response header",
            ));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let parsed: usize = value
                    .parse()
                    .map_err(|_| TransportError::InvalidResponse("invalid DoH Content-Length"))?;
                if content_length.is_some() {
                    return Err(TransportError::InvalidResponse(
                        "duplicate DoH Content-Length header",
                    ));
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                transfer_encoding_seen = true;
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            "connection" => {
                if value.to_ascii_lowercase().contains("close") {
                    reusable = false;
                }
            }
            "content-type" => {
                dns_content_type = value
                    .split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/dns-message"));
            }
            _ => {}
        }
    }

    if transfer_encoding_seen && content_length.is_some() {
        return Err(TransportError::InvalidResponse(
            "DoH response contains both Transfer-Encoding and Content-Length",
        ));
    }

    let body = if chunked {
        read_chunked_body(conn, &mut budget).await?
    } else if let Some(len) = content_length {
        if len > MAX_DOH_BODY_BYTES {
            return Err(TransportError::InvalidResponse(
                "DoH response body too large",
            ));
        }
        let mut body = vec![0u8; len];
        conn.read_exact(&mut body).await?;
        body
    } else {
        // why: no framing means the body runs to EOF (RFC 9112 §6.3), so the connection is spent.
        reusable = false;
        let mut body = Vec::new();
        let cap = u64::try_from(MAX_DOH_BODY_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
        (&mut *conn).take(cap).read_to_end(&mut body).await?;
        if body.len() > MAX_DOH_BODY_BYTES {
            return Err(TransportError::InvalidResponse(
                "DoH response body too large",
            ));
        }
        body
    };

    if status != "200" {
        return Err(TransportError::InvalidResponse(
            "DoH upstream returned a non-200 HTTP status",
        ));
    }
    if !dns_content_type {
        return Err(TransportError::InvalidResponse(
            "DoH response Content-Type is not application/dns-message",
        ));
    }
    Ok((body, reusable))
}

/// Reads one CRLF- or LF-terminated line, charging it against `budget`, without the terminator.
async fn read_http_line(conn: &mut Conn, budget: &mut usize) -> Result<Vec<u8>, TransportError> {
    if *budget == 0 {
        return Err(TransportError::InvalidResponse(
            "DoH response headers too large",
        ));
    }
    let mut line = Vec::new();
    let limit = u64::try_from(*budget).unwrap_or(u64::MAX);
    let n = (&mut *conn)
        .take(limit)
        .read_until(b'\n', &mut line)
        .await?;
    if n == 0 {
        return Err(TransportError::Closed);
    }
    if line.last() != Some(&b'\n') {
        return Err(TransportError::InvalidResponse(
            "DoH response headers too large or truncated",
        ));
    }
    *budget = budget.saturating_sub(n);
    while matches!(line.last(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    Ok(line)
}

async fn read_chunked_body(conn: &mut Conn, budget: &mut usize) -> Result<Vec<u8>, TransportError> {
    let mut body = Vec::new();
    loop {
        let size_line = read_http_line(conn, budget).await?;
        let size_line = String::from_utf8_lossy(&size_line);
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| TransportError::InvalidResponse("invalid DoH chunk size"))?;
        if size == 0 {
            // Trailer section, terminated by an empty line.
            while !read_http_line(conn, budget).await?.is_empty() {}
            return Ok(body);
        }
        if body.len().saturating_add(size) > MAX_DOH_BODY_BYTES {
            return Err(TransportError::InvalidResponse(
                "DoH response body too large",
            ));
        }
        let start = body.len();
        body.resize(start.saturating_add(size), 0);
        if let Some(chunk) = body.get_mut(start..) {
            conn.read_exact(chunk).await?;
        }
        if !read_http_line(conn, budget).await?.is_empty() {
            return Err(TransportError::InvalidResponse(
                "malformed DoH chunk terminator",
            ));
        }
    }
}

/// Routes each exchange by destination address: addresses with a configured
/// [`EncryptedUpstream`] use it, all others use the inner transport.
pub struct RoutedTransport<X> {
    inner: X,
    routes: Arc<HashMap<SocketAddr, Arc<EncryptedUpstream>>>,
}

impl<X> RoutedTransport<X> {
    /// Wraps `inner`, sending exchanges for the addresses in `routes` to their encrypted client.
    #[must_use]
    pub fn new(inner: X, routes: Arc<HashMap<SocketAddr, Arc<EncryptedUpstream>>>) -> Self {
        Self { inner, routes }
    }

    /// Wraps `inner` with no encrypted routes.
    #[must_use]
    pub fn plain(inner: X) -> Self {
        Self::new(inner, Arc::new(HashMap::new()))
    }

    /// Returns the encrypted client configured for `addr`, if any.
    #[must_use]
    pub fn route(&self, addr: &SocketAddr) -> Option<&Arc<EncryptedUpstream>> {
        self.routes.get(addr)
    }
}

impl<X: Clone> Clone for RoutedTransport<X> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            routes: Arc::clone(&self.routes),
        }
    }
}

impl<X> std::fmt::Debug for RoutedTransport<X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutedTransport")
            .field("encrypted_routes", &self.routes.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<X: DnsTransport> DnsTransport for RoutedTransport<X> {
    async fn exchange(&self, req: &ExchangeRequest) -> Result<ExchangeResponse, TransportError> {
        match self.routes.get(&req.server) {
            Some(upstream) => upstream.exchange(req).await,
            None => self.inner.exchange(req).await,
        }
    }
}

#[cfg(test)]
mod tests;
