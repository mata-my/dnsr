//! RFC 8484 DNS-over-HTTPS (`DoH`) listener supporting `POST` (`application/dns-message`),
//! `GET ?dns=<base64url-no-pad>`, strict header/body/timeout/concurrency bounds, and optional
//! native TLS termination with atomic zero-downtime certificate reload.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dnsr_net::{
    AsyncDnsServerHandler, DnsServerHandler, PreparedTlsConfig, ReloadableTlsAcceptor,
    TcpQueryOutcome, TlsError, TlsServerCertConfig,
};
use dnsr_proto::{MessageView, ResourceLimits, ResponseCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

/// RFC 8484 DNS message media type.
pub const DOH_MEDIA_TYPE: &str = "application/dns-message";

/// Maximum accepted HTTP request header section size in bytes.
pub const MAX_DOH_HEADER_BYTES: usize = 8192;

/// Maximum accepted DNS query body size in bytes (`u16::MAX`).
pub const MAX_DOH_BODY_BYTES: usize = 65_535;

/// Per-connection header/body read and write timeout.
pub const DOH_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Idle timeout waiting for the next HTTP/1.1 keep-alive request on an established DoH session.
pub const DOH_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum HTTP requests served on one persistent DoH connection.
pub const DEFAULT_MAX_DOH_REQUESTS_PER_CONNECTION: usize = 10_000;

/// Maximum concurrent active DoH connections.
pub const MAX_DOH_CONNECTIONS: usize = 64;

/// Strictly decodes unpadded Base64url (RFC 4648 section 5) into raw bytes.
///
/// Rejects `=` padding, invalid characters, lengths congruent to `1 (mod 4)`, non-zero trailing
/// bits, and outputs exceeding [`MAX_DOH_BODY_BYTES`].
pub fn decode_base64url_no_pad(input: &str) -> Result<Vec<u8>, &'static str> {
    let raw = input.as_bytes();
    if raw.is_empty() {
        return Err("empty base64url input");
    }
    if raw.len() % 4 == 1 {
        return Err("invalid base64url length");
    }
    let out_len = raw
        .len()
        .checked_mul(3)
        .map(|n| n / 4)
        .ok_or("base64url length overflow")?;
    if out_len > MAX_DOH_BODY_BYTES {
        return Err("decoded base64url exceeds maximum DNS message size");
    }
    let mut out = Vec::with_capacity(out_len);
    let mut idx = 0usize;

    while idx < raw.len() {
        let rem = raw.len().saturating_sub(idx);
        match rem {
            2 => {
                let v0 = b64url_val(*raw.get(idx).ok_or("truncated base64url")?)?;
                let v1 = b64url_val(
                    *raw.get(idx.saturating_add(1))
                        .ok_or("truncated base64url")?,
                )?;
                if (v1 & 0x0F) != 0 {
                    return Err("non-zero trailing base64url bits");
                }
                out.push((v0 << 2) | (v1 >> 4));
                idx = idx.saturating_add(2);
            }
            3 => {
                let v0 = b64url_val(*raw.get(idx).ok_or("truncated base64url")?)?;
                let v1 = b64url_val(
                    *raw.get(idx.saturating_add(1))
                        .ok_or("truncated base64url")?,
                )?;
                let v2 = b64url_val(
                    *raw.get(idx.saturating_add(2))
                        .ok_or("truncated base64url")?,
                )?;
                if (v2 & 0x03) != 0 {
                    return Err("non-zero trailing base64url bits");
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
                idx = idx.saturating_add(3);
            }
            _ => {
                let v0 = b64url_val(*raw.get(idx).ok_or("truncated base64url")?)?;
                let v1 = b64url_val(
                    *raw.get(idx.saturating_add(1))
                        .ok_or("truncated base64url")?,
                )?;
                let v2 = b64url_val(
                    *raw.get(idx.saturating_add(2))
                        .ok_or("truncated base64url")?,
                )?;
                let v3 = b64url_val(
                    *raw.get(idx.saturating_add(3))
                        .ok_or("truncated base64url")?,
                )?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
                out.push(((v2 & 0x03) << 6) | v3);
                idx = idx.saturating_add(4);
            }
        }
    }
    Ok(out)
}

const fn b64url_val(b: u8) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err("invalid base64url character"),
    }
}

/// Bind parameters for [`BoundDohServer`].
#[derive(Debug, Clone)]
pub struct DohListenerConfig {
    /// Socket address to bind (supports `:0` ephemeral ports).
    pub listen: SocketAddr,
    /// HTTP request path (for example `"/dns-query"`).
    pub path: String,
    /// Optional TLS certificate and key pair (`None` serves plain HTTP for loopback/proxy use).
    pub cert: Option<TlsServerCertConfig>,
    /// Maximum concurrent in-flight DNS queries dispatched by the DoH listener.
    pub max_in_flight: usize,
}

enum DohDispatch {
    Sync(Arc<dyn DnsServerHandler>),
    Async(Arc<dyn AsyncDnsServerHandler>),
}

/// Bound RFC 8484 DNS-over-HTTPS listener ready to spawn.
pub struct BoundDohServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    path: Arc<str>,
    tls: Option<ReloadableTlsAcceptor>,
    max_in_flight: usize,
    handler: DohDispatch,
}

impl BoundDohServer {
    /// Binds a DoH listener backed by a synchronous [`DnsServerHandler`].
    pub async fn bind(
        cfg: DohListenerConfig,
        handler: Arc<dyn DnsServerHandler>,
    ) -> Result<Self, TlsError> {
        Self::bind_inner(cfg, DohDispatch::Sync(handler)).await
    }

    /// Binds a DoH listener backed by an [`AsyncDnsServerHandler`].
    pub async fn bind_async(
        cfg: DohListenerConfig,
        handler: Arc<dyn AsyncDnsServerHandler>,
    ) -> Result<Self, TlsError> {
        Self::bind_inner(cfg, DohDispatch::Async(handler)).await
    }

    async fn bind_inner(cfg: DohListenerConfig, handler: DohDispatch) -> Result<Self, TlsError> {
        let tls = match cfg.cert {
            Some(ref cert) => Some(ReloadableTlsAcceptor::new(cert)?),
            None => None,
        };
        let listener = TcpListener::bind(cfg.listen).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            path: Arc::from(cfg.path),
            tls,
            max_in_flight: cfg.max_in_flight.max(1),
            handler,
        })
    }

    /// Returns the actual bound socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Spawns the bounded accept loop and returns a [`RunningDohServer`].
    #[must_use]
    pub fn spawn(self) -> RunningDohServer {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let in_flight = Arc::new(Semaphore::new(self.max_in_flight));
        let conn_sem = Arc::new(Semaphore::new(MAX_DOH_CONNECTIONS));
        let accepted_connections = Arc::new(AtomicU64::new(0));
        let handler = Arc::new(self.handler);
        let tls = self.tls.clone();
        let task = tokio::spawn(run_doh_accept_loop(
            self.listener,
            self.path,
            self.tls,
            handler,
            in_flight,
            conn_sem,
            Arc::clone(&accepted_connections),
            shutdown_rx,
        ));
        RunningDohServer {
            local_addr: self.local_addr,
            tls,
            accepted_connections,
            shutdown_tx,
            task,
        }
    }
}

/// Running RFC 8484 DNS-over-HTTPS server handle supporting atomic TLS certificate reload.
pub struct RunningDohServer {
    local_addr: SocketAddr,
    tls: Option<ReloadableTlsAcceptor>,
    accepted_connections: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RunningDohServer {
    /// Returns the actual bound socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the total number of accepted DoH connections (post-TLS handshake when TLS is enabled).
    #[must_use]
    pub fn accepted_connections(&self) -> u64 {
        self.accepted_connections.load(Ordering::Relaxed)
    }

    /// Returns `true` when this listener terminates TLS natively.
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// Validates `new_cert` and prepares a [`PreparedTlsConfig`] without mutating this listener.
    pub fn prepare_cert(
        &self,
        new_cert: &TlsServerCertConfig,
    ) -> Result<PreparedTlsConfig, TlsError> {
        if self.tls.is_none() {
            return Err(TlsError::InvalidCertificate(String::from(
                "DoH listener is running without TLS",
            )));
        }
        ReloadableTlsAcceptor::prepare_cert(new_cert)
    }

    /// Infallibly installs a previously prepared [`PreparedTlsConfig`] when TLS is enabled.
    pub fn commit_prepared(&self, prepared: PreparedTlsConfig) {
        if let Some(ref tls) = self.tls {
            tls.commit_prepared(prepared);
        }
    }

    /// Atomically replaces the TLS certificate for subsequent HTTPS handshakes.
    pub fn reload_cert(&self, new_cert: &TlsServerCertConfig) -> Result<(), TlsError> {
        let prepared = self.prepare_cert(new_cert)?;
        self.commit_prepared(prepared);
        Ok(())
    }

    /// Signals graceful shutdown and waits for all active connections to finish.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_doh_accept_loop(
    listener: TcpListener,
    path: Arc<str>,
    tls: Option<ReloadableTlsAcceptor>,
    handler: Arc<DohDispatch>,
    in_flight: Arc<Semaphore>,
    conn_sem: Arc<Semaphore>,
    accepted_connections: Arc<AtomicU64>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conns: JoinSet<()> = JoinSet::new();
    loop {
        while conns.try_join_next().is_some() {}
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            biased;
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
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let path = Arc::clone(&path);
        let tls = tls.clone();
        let handler = Arc::clone(&handler);
        let in_flight = Arc::clone(&in_flight);
        let accepted_connections = Arc::clone(&accepted_connections);
        let conn_shutdown = shutdown_rx.clone();
        let dest_ip = stream
            .local_addr()
            .map_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), |a| {
                a.ip()
            });
        conns.spawn(async move {
            match tls {
                Some(acceptor) => {
                    let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(DOH_READ_TIMEOUT, acceptor.accept(stream)).await
                    else {
                        return;
                    };
                    accepted_connections.fetch_add(1, Ordering::Relaxed);
                    handle_doh_stream(
                        tls_stream,
                        peer,
                        dest_ip,
                        &path,
                        &handler,
                        in_flight,
                        permit,
                        conn_shutdown,
                    )
                    .await;
                }
                None => {
                    accepted_connections.fetch_add(1, Ordering::Relaxed);
                    handle_doh_stream(
                        stream,
                        peer,
                        dest_ip,
                        &path,
                        &handler,
                        in_flight,
                        permit,
                        conn_shutdown,
                    )
                    .await;
                }
            }
        });
    }
    while conns.join_next().await.is_some() {}
}

enum HeaderReadResult {
    Complete { head: Vec<u8> },
    TooLarge,
    Closed,
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    pending: &mut Vec<u8>,
    timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> HeaderReadResult {
    if let Some(pos) = find_header_end(pending) {
        let body_start = pos.saturating_add(4);
        let head = pending.drain(..body_start).collect();
        return HeaderReadResult::Complete { head };
    }
    if pending.len() > MAX_DOH_HEADER_BYTES {
        return HeaderReadResult::TooLarge;
    }

    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        if *shutdown_rx.borrow() {
            return HeaderReadResult::Closed;
        }
        let read_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                let _ = changed;
                return HeaderReadResult::Closed;
            }
            res = tokio::time::timeout_at(deadline, stream.read(&mut chunk)) => res,
        };
        let Ok(Ok(n)) = read_res else {
            return HeaderReadResult::Closed;
        };
        if n == 0 {
            return HeaderReadResult::Closed;
        }
        let Some(slice) = chunk.get(..n) else {
            return HeaderReadResult::Closed;
        };
        if pending.len().saturating_add(slice.len()) > MAX_DOH_HEADER_BYTES {
            let take = MAX_DOH_HEADER_BYTES.saturating_sub(pending.len());
            if let Some(prefix) = slice.get(..take) {
                pending.extend_from_slice(prefix);
                if let Some(pos) = find_header_end(pending) {
                    let body_start = pos.saturating_add(4);
                    let head = pending.drain(..body_start).collect();
                    if let Some(rest) = slice.get(take..) {
                        pending.extend_from_slice(rest);
                    }
                    return HeaderReadResult::Complete { head };
                }
            }
            return HeaderReadResult::TooLarge;
        }
        pending.extend_from_slice(slice);
        if let Some(pos) = find_header_end(pending) {
            let body_start = pos.saturating_add(4);
            let head = pending.drain(..body_start).collect();
            return HeaderReadResult::Complete { head };
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn extract_header<'a>(headers: &'a str, target: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case(target) {
            return Some(val.trim());
        }
    }
    None
}

fn count_header(headers: &str, target: &str) -> usize {
    headers
        .lines()
        .skip(1)
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case(target))
        })
        .count()
}

fn is_dns_message_content_type(raw: &str) -> bool {
    let media = raw.split_once(';').map_or(raw, |(m, _)| m).trim();
    media.eq_ignore_ascii_case(DOH_MEDIA_TYPE)
}

fn extract_dns_query_param(query: &str) -> Option<&str> {
    let mut found = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, val) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "dns" {
            if found.is_some() {
                return None;
            }
            found = Some(val);
        }
    }
    found
}

fn compute_min_answer_ttl(resp: &[u8]) -> u32 {
    let Ok(view) = MessageView::parse(resp, ResourceLimits::DEFAULT) else {
        return 0;
    };
    if view.header().flags.rcode() != ResponseCode::NOERROR {
        return 0;
    }
    let mut min_ttl: Option<u32> = None;
    for rr in view.answers() {
        let secs = rr.ttl().as_seconds();
        min_ttl = Some(min_ttl.map_or(secs, |cur| cur.min(secs)));
    }
    min_ttl.unwrap_or(0)
}

async fn write_error_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    extra_header: &str,
    msg: &str,
) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: max-age=0\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        msg.len()
    );
    let _ = tokio::time::timeout(DOH_READ_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(msg.as_bytes()).await?;
        stream.flush().await
    })
    .await;
}

async fn write_dns_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    wire: &[u8],
    max_age: u32,
    keep_alive: bool,
) -> io::Result<()> {
    let conn_hdr = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=30\r\n"
    } else {
        "Connection: close\r\n"
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {DOH_MEDIA_TYPE}\r\nCache-Control: max-age={max_age}\r\nContent-Length: {}\r\n{conn_hdr}\r\n",
        wire.len()
    );
    tokio::time::timeout(DOH_READ_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(wire).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DoH response write timeout"))?
}

fn header_has_token(headers: &str, target: &str, token: &str) -> bool {
    headers.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, val)| {
            name.trim().eq_ignore_ascii_case(target)
                && val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case(token))
        })
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_doh_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: SocketAddr,
    dest_ip: std::net::IpAddr,
    expected_path: &str,
    handler: &DohDispatch,
    in_flight: Arc<Semaphore>,
    _conn_permit: OwnedSemaphorePermit,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut pending: Vec<u8> = Vec::with_capacity(512);
    let mut resp_buf = vec![0u8; u16::MAX as usize];
    let mut requests_served = 0usize;

    loop {
        let head_timeout = if requests_served == 0 {
            DOH_READ_TIMEOUT
        } else {
            DOH_IDLE_TIMEOUT
        };
        let head_bytes =
            match read_http_head(&mut stream, &mut pending, head_timeout, &mut shutdown_rx).await {
                HeaderReadResult::Complete { head } => head,
                HeaderReadResult::TooLarge => {
                    write_error_response(
                        &mut stream,
                        "413 Payload Too Large",
                        "",
                        "headers too large\n",
                    )
                    .await;
                    break;
                }
                HeaderReadResult::Closed => break,
            };
        let Ok(head_str) = std::str::from_utf8(&head_bytes) else {
            write_error_response(&mut stream, "400 Bad Request", "", "invalid HTTP headers\n")
                .await;
            break;
        };
        let Some(request_line) = head_str.lines().next() else {
            write_error_response(&mut stream, "400 Bad Request", "", "missing request line\n")
                .await;
            break;
        };
        let mut parts = request_line.split_whitespace();
        let (Some(method), Some(raw_target), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            write_error_response(
                &mut stream,
                "400 Bad Request",
                "",
                "malformed request line\n",
            )
            .await;
            break;
        };
        if parts.next().is_some() || !version.starts_with("HTTP/1.") {
            write_error_response(
                &mut stream,
                "400 Bad Request",
                "",
                "unsupported HTTP version\n",
            )
            .await;
            break;
        }

        let (path, query_opt) = raw_target
            .split_once('?')
            .map_or((raw_target, None), |(p, q)| (p, Some(q)));
        if path != expected_path {
            write_error_response(&mut stream, "404 Not Found", "", "not found\n").await;
            break;
        }

        let query_wire = match method {
            "POST" => {
                if extract_header(head_str, "transfer-encoding").is_some() {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "chunked transfer encoding not supported\n",
                    )
                    .await;
                    break;
                }
                if count_header(head_str, "content-length") > 1 {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "duplicate Content-Length header\n",
                    )
                    .await;
                    break;
                }
                let Some(ct) = extract_header(head_str, "content-type") else {
                    write_error_response(
                        &mut stream,
                        "415 Unsupported Media Type",
                        "",
                        "missing Content-Type\n",
                    )
                    .await;
                    break;
                };
                if !is_dns_message_content_type(ct) {
                    write_error_response(
                        &mut stream,
                        "415 Unsupported Media Type",
                        "",
                        "Content-Type must be application/dns-message\n",
                    )
                    .await;
                    break;
                }
                let Some(cl_raw) = extract_header(head_str, "content-length") else {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "missing Content-Length\n",
                    )
                    .await;
                    break;
                };
                let Ok(content_length) = cl_raw.parse::<usize>() else {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "invalid Content-Length\n",
                    )
                    .await;
                    break;
                };
                if content_length > MAX_DOH_BODY_BYTES {
                    write_error_response(
                        &mut stream,
                        "413 Payload Too Large",
                        "",
                        "DNS query body too large\n",
                    )
                    .await;
                    break;
                }
                if content_length == 0 {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "empty DNS query body\n",
                    )
                    .await;
                    break;
                }
                let take = pending.len().min(content_length);
                let mut body: Vec<u8> = pending.drain(..take).collect();
                let remaining = content_length.saturating_sub(body.len());
                if remaining > 0 {
                    let mut tail = vec![0u8; remaining];
                    let Ok(Ok(_)) =
                        tokio::time::timeout(DOH_READ_TIMEOUT, stream.read_exact(&mut tail)).await
                    else {
                        break;
                    };
                    body.extend_from_slice(&tail);
                }
                body
            }
            "GET" => {
                if extract_header(head_str, "transfer-encoding").is_some() {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "transfer encoding not permitted on GET\n",
                    )
                    .await;
                    break;
                }
                if count_header(head_str, "content-length") > 1 {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "duplicate Content-Length header\n",
                    )
                    .await;
                    break;
                }
                if let Some(cl_raw) = extract_header(head_str, "content-length") {
                    match cl_raw.parse::<usize>() {
                        Ok(0) => {}
                        _ => {
                            write_error_response(
                                &mut stream,
                                "400 Bad Request",
                                "",
                                "non-zero Content-Length not permitted on GET\n",
                            )
                            .await;
                            break;
                        }
                    }
                }
                let Some(query_str) = query_opt else {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "missing dns query parameter\n",
                    )
                    .await;
                    break;
                };
                let Some(dns_param) = extract_dns_query_param(query_str) else {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "missing or duplicate dns parameter\n",
                    )
                    .await;
                    break;
                };
                match decode_base64url_no_pad(dns_param) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        write_error_response(
                            &mut stream,
                            "400 Bad Request",
                            "",
                            "invalid base64url dns parameter\n",
                        )
                        .await;
                        break;
                    }
                }
            }
            _ => {
                write_error_response(
                    &mut stream,
                    "405 Method Not Allowed",
                    "Allow: GET, POST\r\n",
                    "method not allowed\n",
                )
                .await;
                break;
            }
        };

        let Ok(_inflight_permit) = Arc::clone(&in_flight).try_acquire_owned() else {
            write_error_response(&mut stream, "503 Service Unavailable", "", "server busy\n").await;
            break;
        };

        requests_served = requests_served.saturating_add(1);
        let client_keep_alive = if version == "HTTP/1.1" {
            !header_has_token(head_str, "connection", "close")
        } else {
            header_has_token(head_str, "connection", "keep-alive")
        };
        let keep_alive = client_keep_alive
            && requests_served < DEFAULT_MAX_DOH_REQUESTS_PER_CONNECTION
            && !*shutdown_rx.borrow();

        let outcome = match handler {
            DohDispatch::Sync(h) => {
                h.handle_tcp_with_dest(peer, dest_ip, &query_wire, &mut resp_buf)
            }
            DohDispatch::Async(h) => {
                h.handle_tcp_with_dest(peer, dest_ip, &query_wire, &mut resp_buf)
                    .await
            }
        };
        match outcome {
            TcpQueryOutcome::Single(rlen) => {
                let Some(resp) = resp_buf.get(..rlen) else {
                    write_error_response(
                        &mut stream,
                        "400 Bad Request",
                        "",
                        "invalid DNS response\n",
                    )
                    .await;
                    break;
                };
                let max_age = compute_min_answer_ttl(resp);
                if write_dns_response(&mut stream, resp, max_age, keep_alive)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            TcpQueryOutcome::Drop | TcpQueryOutcome::Close | TcpQueryOutcome::Stream(_) => {
                write_error_response(&mut stream, "400 Bad Request", "", "invalid DNS query\n")
                    .await;
                break;
            }
        }
        if !keep_alive {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn base64url_no_pad_strict_checks() {
        assert_eq!(decode_base64url_no_pad("Zg").unwrap(), b"f");
        assert_eq!(decode_base64url_no_pad("Zm8").unwrap(), b"fo");
        assert_eq!(decode_base64url_no_pad("Zm9v").unwrap(), b"foo");
        assert_eq!(decode_base64url_no_pad("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(decode_base64url_no_pad("-_8").unwrap(), vec![0xFB, 0xFF]);
        // Rejects empty, padding, bad length, standard base64 chars, and non-zero trailing bits.
        assert!(decode_base64url_no_pad("").is_err());
        assert!(decode_base64url_no_pad("Zg==").is_err());
        assert!(decode_base64url_no_pad("Z").is_err());
        assert!(decode_base64url_no_pad("ab+c").is_err());
        assert!(decode_base64url_no_pad("ab/c").is_err());
        assert!(decode_base64url_no_pad("AB").is_err());
        assert!(decode_base64url_no_pad("AAB").is_err());
    }

    #[test]
    fn content_type_and_query_param_parsing() {
        assert!(is_dns_message_content_type("application/dns-message"));
        assert!(is_dns_message_content_type(
            "APPLICATION/DNS-MESSAGE; charset=binary"
        ));
        assert!(!is_dns_message_content_type("text/plain"));
        assert_eq!(
            extract_dns_query_param("foo=1&dns=AAABAAAB&bar=2"),
            Some("AAABAAAB")
        );
        assert_eq!(extract_dns_query_param("dns=a&dns=b"), None);
        assert_eq!(extract_dns_query_param("foo=1"), None);
    }
}
