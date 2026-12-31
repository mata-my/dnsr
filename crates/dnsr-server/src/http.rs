//! Lightweight HTTP/1.1 operational endpoint server (`/metrics`, `/readyz`, `/healthz`,
//! `/diagnostics/decisions`) with strict header/timeout/concurrency bounds.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use dnsr_observe::{MetricsRegistry, render_prometheus};
use dnsr_service::DecisionLog;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::runtime::{ReadinessState, ServingSnapshot};

const MAX_HTTP_HEADER_BYTES: usize = 4096;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HTTP_CONNECTIONS: usize = 64;
const DECISIONS_JSON_LIMIT: usize = 100;

/// Shared read-only handles served by the operational HTTP endpoint.
#[derive(Clone)]
pub(crate) struct AdminHttpState {
    pub snapshot: Arc<RwLock<Arc<ServingSnapshot>>>,
    pub metrics: Arc<MetricsRegistry>,
    pub readiness: Arc<AtomicU8>,
    pub decisions: Arc<DecisionLog>,
    pub diagnostics_enabled: bool,
    pub admin_auth_token: Option<Arc<str>>,
    pub runtime_epoch_id: Arc<str>,
    pub recovered_from_lkg: bool,
}

/// Control handle for the spawned operational HTTP/1.1 endpoint task.
pub(crate) struct RunningAdminHttp {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RunningAdminHttp {
    /// Binds `addr` and spawns the bounded HTTP/1.1 accept loop.
    pub async fn bind_and_spawn(addr: SocketAddr, state: AdminHttpState) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_accept_loop(listener, state, shutdown_rx));
        Ok(Self {
            local_addr,
            shutdown_tx,
            task,
        })
    }

    /// Returns the bound local HTTP socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signals graceful shutdown and waits for active HTTP connections to exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    state: AdminHttpState,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_HTTP_CONNECTIONS));
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}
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
        let Ok((stream, _peer)) = accepted else {
            if *shutdown_rx.borrow() {
                break;
            }
            continue;
        };
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        tasks.spawn(handle_connection(
            stream,
            state.clone(),
            shutdown_rx.clone(),
            permit,
        ));
    }

    while tasks.join_next().await.is_some() {}
}

async fn handle_connection(
    mut stream: TcpStream,
    state: AdminHttpState,
    mut shutdown_rx: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
) {
    let Some(header_bytes) = read_http_headers(&mut stream, &mut shutdown_rx).await else {
        return;
    };
    let header_str = String::from_utf8_lossy(&header_bytes);
    let Some(request_line) = header_str.lines().next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return;
    };
    let Some(raw_target) = parts.next() else {
        return;
    };
    let path = raw_target.split_once('?').map_or(raw_target, |(p, _)| p);
    let auth_header = extract_header_value(&header_str, "authorization");

    let (status, content_type, extra_header, body) =
        route_request(method, path, auth_header, &state);
    let response_head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(HTTP_READ_TIMEOUT, async {
        stream.write_all(response_head.as_bytes()).await?;
        stream.write_all(body.as_bytes()).await?;
        stream.flush().await
    })
    .await;
}

async fn read_http_headers(
    stream: &mut TcpStream,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let deadline = tokio::time::Instant::now() + HTTP_READ_TIMEOUT;

    loop {
        if *shutdown_rx.borrow() {
            return None;
        }
        let read_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                let _ = changed;
                return None;
            }
            res = tokio::time::timeout_at(deadline, stream.read(&mut chunk)) => res,
        };
        let Ok(Ok(n)) = read_res else {
            return None;
        };
        if n == 0 {
            return None;
        }
        let slice = chunk.get(..n)?;
        if buf.len().saturating_add(slice.len()) > MAX_HTTP_HEADER_BYTES {
            return None;
        }
        buf.extend_from_slice(slice);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(buf);
        }
    }
}

fn extract_header_value<'a>(headers: &'a str, target_name: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case(target_name) {
            return Some(val.trim());
        }
    }
    None
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ab = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ab ^ bb);
    }
    diff == 0
}

fn is_authorized(auth_header: Option<&str>, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let Some(header) = auth_header else {
        return false;
    };
    let Some((scheme, token)) = header.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    ct_eq(token.trim().as_bytes(), expected.as_bytes())
}

fn route_request(
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    state: &AdminHttpState,
) -> (&'static str, &'static str, &'static str, String) {
    if method != "GET" {
        return (
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "",
            String::from("method not allowed\n"),
        );
    }

    match path {
        "/metrics" => {
            if !is_authorized(auth_header, state.admin_auth_token.as_deref()) {
                return (
                    "401 Unauthorized",
                    "text/plain; charset=utf-8",
                    "WWW-Authenticate: Bearer\r\n",
                    String::from("unauthorized\n"),
                );
            }
            (
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                "",
                render_prometheus(&state.metrics.snapshot()),
            )
        }
        "/readyz" => {
            let ready = ReadinessState::from_u8(state.readiness.load(Ordering::Acquire));
            match ready {
                ReadinessState::Ready => (
                    "200 OK",
                    "text/plain; charset=utf-8",
                    "",
                    String::from("ready\n"),
                ),
                ReadinessState::Draining => (
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    "",
                    String::from("draining\n"),
                ),
                ReadinessState::Starting => (
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    "",
                    String::from("starting\n"),
                ),
                ReadinessState::Degraded => (
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    "",
                    String::from("degraded\n"),
                ),
            }
        }
        "/healthz" => {
            let snap = {
                let guard = state.snapshot.read().unwrap_or_else(|err| err.into_inner());
                Arc::clone(&guard)
            };
            (
                "200 OK",
                "application/json",
                "",
                format!(
                    "{{\"status\":\"ok\",\"runtime_epoch_id\":\"{}\",\"revision\":{},\"publication_revision\":{},\"content_revision\":{},\"recovered_from_lkg\":{},\"published_at_epoch_secs\":{}}}",
                    state.runtime_epoch_id,
                    snap.revision,
                    snap.publication_revision,
                    snap.content_revision,
                    state.recovered_from_lkg,
                    snap.published_at_epoch_secs
                ),
            )
        }
        "/diagnostics/decisions" => {
            if !is_authorized(auth_header, state.admin_auth_token.as_deref()) {
                return (
                    "401 Unauthorized",
                    "text/plain; charset=utf-8",
                    "WWW-Authenticate: Bearer\r\n",
                    String::from("unauthorized\n"),
                );
            }
            if !state.diagnostics_enabled {
                return (
                    "403 Forbidden",
                    "text/plain; charset=utf-8",
                    "",
                    String::from("diagnostics disabled\n"),
                );
            }
            (
                "200 OK",
                "application/json",
                "",
                state.decisions.to_json_recent(DECISIONS_JSON_LIMIT),
            )
        }
        _ => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "",
            String::from("not found\n"),
        ),
    }
}
