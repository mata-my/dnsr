//! Lightweight HTTP/1.1 operational endpoint server (`/metrics`, `/readyz`, `/healthz`,
//! `/diagnostics/decisions`) with strict header/timeout/concurrency bounds.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use dnsr_net::{
    PreparedTlsConfig, ReloadableTlsAcceptor, TlsError, TlsServerCertConfig, WorkerHealth,
};
use dnsr_observe::{MetricsRegistry, render_prometheus};
use dnsr_service::DecisionLog;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::runtime::{ReadinessState, ServingSnapshot};

const MAX_HTTP_HEADER_BYTES: usize = 4096;
const MAX_ADMIN_BODY_BYTES: usize = 16_384;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HTTP_CONNECTIONS: usize = 64;
const DECISIONS_JSON_LIMIT: usize = 100;

/// Pluggable authenticated handler for `POST /admin/v1/command`.
///
/// Arguments are `(optional_role_header, request_body_bytes)` and the return value is
/// `(http_status_code, json_response_body)`.
pub type AdminCommandCallback = Arc<dyn Fn(Option<&str>, &[u8]) -> (u16, String) + Send + Sync>;

/// Shared handles served by the operational HTTP endpoint.
#[derive(Clone)]
pub(crate) struct AdminHttpState {
    pub snapshot: Arc<RwLock<Arc<ServingSnapshot>>>,
    pub metrics: Arc<MetricsRegistry>,
    pub readiness: Arc<AtomicU8>,
    pub worker_health: Arc<WorkerHealth>,
    pub dot_configured: bool,
    pub dot_active: bool,
    pub doh_configured: bool,
    pub doh_active: bool,
    pub decisions: Arc<DecisionLog>,
    pub diagnostics_enabled: bool,
    pub admin_auth_token: Option<Arc<str>>,
    pub admin_operator_token: Option<Arc<str>>,
    pub admin_readonly_token: Option<Arc<str>>,
    pub admin_command_handler: Arc<RwLock<Option<AdminCommandCallback>>>,
    pub runtime_epoch_id: Arc<str>,
    pub recovered_from_lkg: bool,
}

impl AdminHttpState {
    fn has_any_token(&self) -> bool {
        self.admin_auth_token.is_some()
            || self.admin_operator_token.is_some()
            || self.admin_readonly_token.is_some()
    }

    fn listeners_healthy(&self) -> bool {
        self.worker_health.listeners_healthy()
            && (!self.dot_configured || self.dot_active)
            && (!self.doh_configured || self.doh_active)
    }
}

/// Control handle for the spawned operational HTTP/1.1 (or HTTPS) endpoint task.
pub(crate) struct RunningAdminHttp {
    local_addr: SocketAddr,
    tls: Option<ReloadableTlsAcceptor>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RunningAdminHttp {
    /// Binds `addr` and spawns the bounded HTTP/1.1 (or HTTPS when `tls_cert` is `Some`) accept loop.
    pub async fn bind_and_spawn(
        addr: SocketAddr,
        state: AdminHttpState,
        tls_cert: Option<&TlsServerCertConfig>,
    ) -> io::Result<Self> {
        let tls = match tls_cert {
            Some(cert) => Some(
                ReloadableTlsAcceptor::new(cert)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?,
            ),
            None => None,
        };
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_accept_loop(listener, tls.clone(), state, shutdown_rx));
        Ok(Self {
            local_addr,
            tls,
            shutdown_tx,
            task,
        })
    }

    /// Validates `new_cert` and prepares a [`PreparedTlsConfig`] without mutating this listener.
    pub fn prepare_cert(
        &self,
        new_cert: &TlsServerCertConfig,
    ) -> Result<PreparedTlsConfig, TlsError> {
        if self.tls.is_none() {
            return Err(TlsError::InvalidCertificate(String::from(
                "admin HTTP listener is running without TLS",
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
    tls: Option<ReloadableTlsAcceptor>,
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
        let tls_conn = tls.clone();
        let state_conn = state.clone();
        let shutdown_conn = shutdown_rx.clone();
        tasks.spawn(async move {
            match tls_conn {
                Some(acceptor) => {
                    let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(HTTP_READ_TIMEOUT, acceptor.accept(stream)).await
                    else {
                        return;
                    };
                    handle_connection(tls_stream, state_conn, shutdown_conn, permit).await;
                }
                None => {
                    handle_connection(stream, state_conn, shutdown_conn, permit).await;
                }
            }
        });
    }

    while tasks.join_next().await.is_some() {}
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: AdminHttpState,
    mut shutdown_rx: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
) {
    let deadline = tokio::time::Instant::now() + HTTP_READ_TIMEOUT;
    let Some((header_bytes, initial_body)) =
        read_http_headers(&mut stream, &mut shutdown_rx, deadline).await
    else {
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
        if extract_header_value(&header_str, "transfer-encoding").is_some() {
            (
                "501 Not Implemented",
                "application/json",
                "",
                String::from("{\"ok\":false,\"error\":\"Transfer-Encoding is not supported\"}\n"),
            )
        } else if count_header_values(&header_str, "content-length") > 1 {
            (
                "400 Bad Request",
                "application/json",
                "",
                String::from("{\"ok\":false,\"error\":\"duplicate Content-Length header\"}\n"),
            )
        } else if method == "POST" && path == "/admin/v1/command" {
            handle_admin_command_post(
                &mut stream,
                &mut shutdown_rx,
                deadline,
                &header_str,
                auth_header,
                initial_body,
                &state,
            )
            .await
        } else {
            route_request(method, path, auth_header, &state)
        };
    let response_head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(HTTP_READ_TIMEOUT, async {
        stream.write_all(response_head.as_bytes()).await?;
        stream.write_all(body.as_bytes()).await?;
        stream.flush().await?;
        stream.shutdown().await
    })
    .await;
}

async fn read_http_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
    shutdown_rx: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];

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
        if buf.len().saturating_add(slice.len())
            > MAX_HTTP_HEADER_BYTES.saturating_add(MAX_ADMIN_BODY_BYTES)
        {
            return None;
        }
        buf.extend_from_slice(slice);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let split = pos.checked_add(4)?;
            let header_end = buf.get(..split)?.to_vec();
            let leftover = buf.get(split..)?.to_vec();
            return Some((header_end, leftover));
        }
    }
}

async fn read_exact_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    shutdown_rx: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
    mut body: Vec<u8>,
    content_length: usize,
) -> Option<Vec<u8>> {
    let mut chunk = [0u8; 1024];
    while body.len() < content_length {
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
        body.extend_from_slice(slice);
    }
    body.truncate(content_length);
    Some(body)
}

const fn http_status_line(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        413 => "413 Payload Too Large",
        _ => "500 Internal Server Error",
    }
}

async fn handle_admin_command_post<S: AsyncRead + Unpin>(
    stream: &mut S,
    shutdown_rx: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
    header_str: &str,
    auth_header: Option<&str>,
    initial_body: Vec<u8>,
    state: &AdminHttpState,
) -> (&'static str, &'static str, &'static str, String) {
    // Fail-closed: never expose mutating admin commands without a configured Bearer token.
    if !state.has_any_token() {
        return (
            "403 Forbidden",
            "application/json",
            "",
            String::from(
                "{\"ok\":false,\"error\":\"admin command endpoint requires a configured admin Bearer token\"}\n",
            ),
        );
    }
    let Some((granted_role, granted_rank)) = resolve_bearer_role(auth_header, state) else {
        return (
            "401 Unauthorized",
            "application/json",
            "WWW-Authenticate: Bearer\r\n",
            String::from("{\"ok\":false,\"error\":\"unauthorized\"}\n"),
        );
    };

    let effective_role = match extract_header_value(header_str, "x-dnsr-role") {
        None => granted_role,
        Some(raw_role) => match parse_role_rank(raw_role) {
            Some((req_role, req_rank)) if req_rank <= granted_rank => req_role,
            Some(_) => {
                return (
                    "403 Forbidden",
                    "application/json",
                    "",
                    String::from(
                        "{\"ok\":false,\"error\":\"requested role exceeds token-bound role\"}\n",
                    ),
                );
            }
            None => {
                return (
                    "400 Bad Request",
                    "application/json",
                    "",
                    String::from("{\"ok\":false,\"error\":\"invalid X-DNSR-Role header\"}\n"),
                );
            }
        },
    };

    let Some(cl_raw) = extract_header_value(header_str, "content-length") else {
        return (
            "400 Bad Request",
            "application/json",
            "",
            String::from("{\"ok\":false,\"error\":\"missing Content-Length header\"}\n"),
        );
    };
    let Ok(content_length) = cl_raw.parse::<usize>() else {
        return (
            "400 Bad Request",
            "application/json",
            "",
            String::from("{\"ok\":false,\"error\":\"invalid Content-Length header\"}\n"),
        );
    };
    if content_length > MAX_ADMIN_BODY_BYTES {
        return (
            "413 Payload Too Large",
            "application/json",
            "",
            String::from("{\"ok\":false,\"error\":\"request body exceeds maximum size\"}\n"),
        );
    }

    let Some(body_bytes) =
        read_exact_body(stream, shutdown_rx, deadline, initial_body, content_length).await
    else {
        return (
            "400 Bad Request",
            "application/json",
            "",
            String::from("{\"ok\":false,\"error\":\"truncated request body\"}\n"),
        );
    };

    let handler = {
        let guard = state
            .admin_command_handler
            .read()
            .unwrap_or_else(|err| err.into_inner());
        guard.clone()
    };
    let Some(callback) = handler else {
        return (
            "404 Not Found",
            "application/json",
            "",
            String::from("{\"ok\":false,\"error\":\"admin command handler not configured\"}\n"),
        );
    };

    let (status_code, resp_body) = callback(Some(effective_role), &body_bytes);
    (
        http_status_line(status_code),
        "application/json",
        "",
        resp_body,
    )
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

fn count_header_values(headers: &str, target_name: &str) -> usize {
    headers
        .lines()
        .skip(1)
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case(target_name))
        })
        .count()
}

fn parse_role_rank(raw: &str) -> Option<(&'static str, u8)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read_only" => Some(("read_only", 1)),
        "operator" => Some(("operator", 2)),
        "admin" => Some(("admin", 3)),
        _ => None,
    }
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

fn resolve_bearer_role(
    auth_header: Option<&str>,
    state: &AdminHttpState,
) -> Option<(&'static str, u8)> {
    let header = auth_header?;
    let (scheme, token) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let candidate = token.trim().as_bytes();
    let mut matched: Option<(&'static str, u8)> = None;
    // Compare against all configured role tokens without early exit.
    if let Some(ref tok) = state.admin_readonly_token
        && ct_eq(candidate, tok.as_bytes())
    {
        matched = Some(("read_only", 1));
    }
    if let Some(ref tok) = state.admin_operator_token
        && ct_eq(candidate, tok.as_bytes())
    {
        matched = Some(("operator", 2));
    }
    if let Some(ref tok) = state.admin_auth_token
        && ct_eq(candidate, tok.as_bytes())
    {
        matched = Some(("admin", 3));
    }
    matched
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
            if state.has_any_token() && resolve_bearer_role(auth_header, state).is_none() {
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
            if !state.listeners_healthy() {
                return (
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    "",
                    String::from("degraded\n"),
                );
            }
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
            let configured_udp = state.worker_health.configured_udp_workers();
            let running_udp = state.worker_health.running_udp_workers();
            let tcp_configured = state.worker_health.tcp_configured();
            let tcp_running = state.worker_health.tcp_running();
            let listeners_healthy = state.listeners_healthy();
            let status_str = if listeners_healthy { "ok" } else { "degraded" };
            let bootstrap_json = format_upstream_bootstrap_json(&snap.upstream_bootstrap);
            (
                "200 OK",
                "application/json",
                "",
                format!(
                    "{{\"status\":\"{status_str}\",\"runtime_epoch_id\":\"{}\",\"revision\":{},\"publication_revision\":{},\"content_revision\":{},\"recovered_from_lkg\":{},\"published_at_epoch_secs\":{},\"configured_udp_workers\":{configured_udp},\"running_udp_workers\":{running_udp},\"tcp_configured\":{tcp_configured},\"tcp_running\":{tcp_running},\"listeners_healthy\":{listeners_healthy},\"upstream_bootstrap\":{bootstrap_json}}}",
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
            if !state.has_any_token() {
                return (
                    "403 Forbidden",
                    "text/plain; charset=utf-8",
                    "",
                    String::from("diagnostics endpoint requires configured admin Bearer token\n"),
                );
            }
            if resolve_bearer_role(auth_header, state).is_none() {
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

fn push_json_escaped(out: &mut String, raw: &str) {
    use std::fmt::Write as _;
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn format_upstream_bootstrap_json(statuses: &[crate::config::UpstreamBootstrapStatus]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("[");
    for (idx, status) in statuses.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"upstream\":");
        push_json_escaped(&mut out, &status.upstream);
        let mode_str = match status.mode {
            crate::config::UpstreamBootstrapMode::Pinned => "pinned",
            crate::config::UpstreamBootstrapMode::Bootstrap => "bootstrap",
            crate::config::UpstreamBootstrapMode::System => "system",
            crate::config::UpstreamBootstrapMode::Lkg => "lkg",
        };
        out.push_str(",\"mode\":\"");
        out.push_str(mode_str);
        out.push_str("\",\"resolved_addresses\":[");
        for (aidx, addr) in status.resolved_addresses.iter().enumerate() {
            if aidx > 0 {
                out.push(',');
            }
            push_json_escaped(&mut out, &addr.to_string());
        }
        let _ = write!(
            out,
            "],\"last_resolved_epoch_secs\":{}}}",
            status.last_resolved_epoch_secs
        );
    }
    out.push(']');
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn healthz_reports_worker_counts_and_readyz_flips_503_when_degraded() {
        let dir =
            std::env::temp_dir().join(format!("dnsr-http-health-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let zone_path = dir.join("h.zone");
        std::fs::write(
            &zone_path,
            "$TTL 300\n@ IN SOA ns1.h.example. hm.h.example. 1 3600 600 86400 300\n@ IN NS ns1.h.example.\nns1 IN A 127.0.0.1\n",
        )
        .unwrap();
        let cfg_text = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:0"]
tcp = ["127.0.0.1:0"]
[[views]]
name = "default"
default = true
[[views.zones]]
origin = "h.example."
file = "h.zone"
"#;
        let cfg = crate::config::parse_config_str(cfg_text, &dir).unwrap();
        let dep = crate::config::compile_deployment(cfg, 0).unwrap();
        let (cfg, cand, pub_rev, content_rev, _, _, _) = dep.into_parts();
        let metrics = Arc::new(MetricsRegistry::new());
        let events = Arc::new(dnsr_observe::BoundedEventQueue::new(16));
        let (_publisher, snap) = crate::publish::PublicationCoordinator::from_initial(
            crate::publish::InitialSnapshotParts {
                publication_revision: pub_rev,
                content_revision: content_rev,
                published_at_epoch_secs: 0,
                config: Arc::new(cfg),
                router: cand.router,
                zone_generations: Arc::new(cand.zone_generations),
                zone_states: Arc::new(cand.zone_states),
                pipeline: None,
                view_metrics: None,
                resolver_caches: std::collections::BTreeMap::new(),
                dynamic_snapshots: Arc::new(std::collections::BTreeMap::new()),
                dynamic_seed_contents: Arc::new(std::collections::BTreeMap::new()),
                compiled_profiles: Arc::from(cand.profiles.as_slice()),
                compiled_view_policies: cand.compiled_view_policies,
                env: cand.env,
                inlined_zones: Arc::new(cand.inlined_zones),
                inlined_rpz: Arc::new(cand.inlined_rpz),
                upstream_bootstrap: Arc::from([]),
            },
            Arc::clone(&metrics),
            events,
        );
        let healthy_state = AdminHttpState {
            snapshot: Arc::new(RwLock::new(snap)),
            metrics,
            readiness: Arc::new(AtomicU8::new(ReadinessState::Ready as u8)),
            worker_health: Arc::new(WorkerHealth::with_counts(4, 4, 1, 1)),
            dot_configured: false,
            dot_active: false,
            doh_configured: false,
            doh_active: false,
            decisions: Arc::new(DecisionLog::new(8)),
            diagnostics_enabled: false,
            admin_auth_token: None,
            admin_operator_token: None,
            admin_readonly_token: None,
            admin_command_handler: Arc::new(RwLock::new(None)),
            runtime_epoch_id: Arc::from("test-epoch"),
            recovered_from_lkg: false,
        };
        let (status, _, _, body) = route_request("GET", "/readyz", None, &healthy_state);
        assert_eq!(status, "200 OK");
        assert_eq!(body, "ready\n");
        let (hstatus, _, _, hbody) = route_request("GET", "/healthz", None, &healthy_state);
        assert_eq!(hstatus, "200 OK");
        assert!(hbody.contains("\"configured_udp_workers\":4"));
        assert!(hbody.contains("\"running_udp_workers\":4"));
        assert!(hbody.contains("\"listeners_healthy\":true"));

        let degraded_state = AdminHttpState {
            worker_health: Arc::new(WorkerHealth::with_counts(4, 3, 1, 1)),
            ..healthy_state
        };
        let (dstatus, _, _, dbody) = route_request("GET", "/readyz", None, &degraded_state);
        assert_eq!(dstatus, "503 Service Unavailable");
        assert_eq!(dbody, "degraded\n");
        let (_, _, _, dhbody) = route_request("GET", "/healthz", None, &degraded_state);
        assert!(dhbody.contains("\"configured_udp_workers\":4"));
        assert!(dhbody.contains("\"running_udp_workers\":3"));
        assert!(dhbody.contains("\"listeners_healthy\":false"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
