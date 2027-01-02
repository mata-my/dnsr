//! Sync and async UDP/TCP/DoT/DoH server handlers backed by thread-local snapshot caching.

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use dnsr_authoritative::{AxfrServePolicy, ViewSelectContext, handle_tcp_axfr_query};
use dnsr_dnssec::{TsigAlgorithm, TsigKey, verify_message};
use dnsr_net::{
    AsyncDnsServerHandler, CookieEngine, DnsServerHandler, ServerHandlerFuture, SyncFastPath,
    TcpQueryOutcome, apply_cookie_echo, apply_nsid_echo,
};
use dnsr_observe::{MetricsRegistry, QueryObservation, TransportKind};
use dnsr_proto::{MessageView, Name, RecordType, ResourceLimits, ResponseCode};
use dnsr_service::{DecisionLog, QueryContext, SyncFastPathMeta};

use crate::config::{ResolvedSecondaryZoneConfig, ResolvedTsigKeyConfig, current_epoch_secs};
use crate::publish::PublicationCoordinator;
use crate::runtime::ServingSnapshot;
use crate::secondary::{handle_inbound_notify, maybe_build_expired_secondary_servfail};
use crate::update::{UpdateContext, handle_inbound_update};

thread_local! {
    static CACHED_SNAPSHOT: RefCell<Option<(u64, u64, Arc<ServingSnapshot>)>> =
        const { RefCell::new(None) };
}

fn with_current_snapshot<R>(
    runtime_id: u64,
    snapshot_epoch: &AtomicU64,
    snapshot: &RwLock<Arc<ServingSnapshot>>,
    f: impl FnOnce(&ServingSnapshot) -> R,
) -> R {
    let epoch = snapshot_epoch.load(Ordering::Acquire);
    CACHED_SNAPSHOT.with(|cell| {
        let mut slot = cell.borrow_mut();
        if let Some((cached_rt, cached_epoch, snap)) = slot.as_ref()
            && *cached_rt == runtime_id
            && *cached_epoch == epoch
        {
            return f(snap);
        }
        let fresh = Arc::clone(&snapshot.read().unwrap_or_else(|err| err.into_inner()));
        let res = f(&fresh);
        *slot = Some((runtime_id, epoch, fresh));
        res
    })
}

fn load_cached_snapshot(
    runtime_id: u64,
    snapshot_epoch: &AtomicU64,
    snapshot: &RwLock<Arc<ServingSnapshot>>,
) -> Arc<ServingSnapshot> {
    let epoch = snapshot_epoch.load(Ordering::Acquire);
    CACHED_SNAPSHOT.with(|cell| {
        let mut slot = cell.borrow_mut();
        if let Some((cached_rt, cached_epoch, snap)) = slot.as_ref()
            && *cached_rt == runtime_id
            && *cached_epoch == epoch
        {
            return Arc::clone(snap);
        }
        let fresh = Arc::clone(&snapshot.read().unwrap_or_else(|err| err.into_inner()));
        let out = Arc::clone(&fresh);
        *slot = Some((runtime_id, epoch, fresh));
        out
    })
}

pub(crate) struct RuntimeHandler {
    pub(crate) runtime_id: u64,
    pub(crate) publisher: Arc<PublicationCoordinator>,
    pub(crate) decision_log: Arc<DecisionLog>,
    pub(crate) metrics: Arc<MetricsRegistry>,
    pub(crate) observability_enabled: bool,
    pub(crate) global_histograms_enabled: bool,
    pub(crate) view_histograms_enabled: bool,
    pub(crate) axfr_policy: Option<Arc<AxfrServePolicy>>,
    pub(crate) cookies: Option<Arc<CookieEngine>>,
    pub(crate) secondary_zones: Arc<[ResolvedSecondaryZoneConfig]>,
    pub(crate) notify_tx: Option<tokio::sync::mpsc::Sender<dnsr_proto::Name>>,
}

fn parse_tsig_algorithm(alg: &str) -> Option<TsigAlgorithm> {
    match alg
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "hmac-sha256" => Some(TsigAlgorithm::HmacSha256),
        "hmac-sha384" => Some(TsigAlgorithm::HmacSha384),
        "hmac-sha512" => Some(TsigAlgorithm::HmacSha512),
        _ => None,
    }
}

/// Extracts and cryptographically verifies the TSIG key name from `query` against
/// `configured_keys`. Returns `None` on missing key config or HMAC verification error (fail-closed).
fn extract_verified_tsig_key_name(
    query: &[u8],
    configured_keys: &[ResolvedTsigKeyConfig],
) -> Option<Name> {
    if configured_keys.is_empty() {
        return None;
    }
    let arcount = u16::from_be_bytes([*query.get(10)?, *query.get(11)?]);
    if arcount == 0 {
        return None;
    }
    let view = MessageView::parse(query, ResourceLimits::DEFAULT).ok()?;
    let claimed = view
        .additionals()
        .find(|rr| rr.rtype() == RecordType::TSIG)?
        .name()
        .to_owned_name();
    let cfg_key = configured_keys.iter().find(|k| k.name == claimed)?;
    let alg = parse_tsig_algorithm(&cfg_key.algorithm)?;
    let secret = dnsr_zone::decode_base64(&cfg_key.secret_b64).ok()?;
    let tsig_key = TsigKey::new(cfg_key.name.clone(), alg, secret).ok()?;
    verify_message(query, &tsig_key, current_epoch_secs(), None).ok()?;
    Some(claimed)
}

fn query_rd_flag(query: &[u8]) -> bool {
    query.get(2).is_some_and(|b| (b & 0x01) != 0)
}

impl DnsServerHandler for RuntimeHandler {
    fn handle_udp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> Option<usize> {
        self.handle_udp_inner(peer, None, query, resp_buf)
    }

    fn handle_udp_with_dest(
        &self,
        peer: SocketAddr,
        destination_ip: IpAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> Option<usize> {
        self.handle_udp_inner(peer, Some(destination_ip), query, resp_buf)
    }

    fn handle_tcp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> TcpQueryOutcome {
        self.handle_tcp_inner(peer, None, query, resp_buf)
    }

    fn handle_tcp_with_dest(
        &self,
        peer: SocketAddr,
        destination_ip: IpAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> TcpQueryOutcome {
        self.handle_tcp_inner(peer, Some(destination_ip), query, resp_buf)
    }

    fn on_drop(&self) {
        self.metrics.record_dropped_query();
    }

    fn on_error(&self) {
        self.metrics.record_error();
    }
}

impl RuntimeHandler {
    fn handle_udp_inner(
        &self,
        peer: SocketAddr,
        destination_ip: Option<IpAddr>,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> Option<usize> {
        if !self.secondary_zones.is_empty()
            && let Some(len) = handle_inbound_notify(
                &self.secondary_zones,
                self.notify_tx.as_ref(),
                peer.ip(),
                query,
                resp_buf,
            )
        {
            return Some(len);
        }
        if let Some(len) = handle_inbound_update(
            &UpdateContext {
                publisher: &self.publisher,
                decision_log: &self.decision_log,
            },
            peer.ip(),
            query,
            resp_buf,
        ) {
            return Some(len);
        }
        let started = (self.observability_enabled
            && (self.global_histograms_enabled || self.view_histograms_enabled))
            .then(Instant::now);
        let result = with_current_snapshot(
            self.runtime_id,
            self.publisher.snapshot_epoch(),
            self.publisher.snapshot_lock(),
            |snap| {
                if let Some(len) =
                    maybe_build_expired_secondary_servfail(snap, peer.ip(), query, resp_buf)
                {
                    return Ok(Some((
                        dnsr_authoritative::QueryResponseMeta {
                            len,
                            rcode: ResponseCode::SERVFAIL,
                            truncated: false,
                            qtype: None,
                        },
                        None,
                        None,
                    )));
                }
                let res = if snap.router.uses_extended_selectors() {
                    let tsig_key = snap
                        .router
                        .uses_tsig_selectors()
                        .then(|| extract_verified_tsig_key_name(query, &snap.config.tsig_keys))
                        .flatten();
                    let vctx = ViewSelectContext {
                        client_ip: peer.ip(),
                        destination_ip,
                        tsig_key: tsig_key.as_ref(),
                        rd: query_rd_flag(query),
                    };
                    let view_idx = snap
                        .view_metrics
                        .is_some()
                        .then(|| snap.router.select_context_with_index(&vctx).map(|(i, _)| i))
                        .flatten();
                    snap.router
                        .handle_query_for_context_with_meta(&vctx, query, resp_buf, false)
                        .map(|opt| opt.map(|m| (m, view_idx)))
                } else {
                    let view_idx = snap
                        .view_metrics
                        .is_some()
                        .then(|| {
                            snap.router
                                .select_context_with_index(&ViewSelectContext {
                                    client_ip: peer.ip(),
                                    destination_ip,
                                    tsig_key: None,
                                    rd: query_rd_flag(query),
                                })
                                .map(|(i, _)| i)
                        })
                        .flatten();
                    snap.router
                        .handle_query_for_with_meta(peer.ip(), query, resp_buf, false)
                        .map(|opt| opt.map(|m| (m, view_idx)))
                };
                match res {
                    Ok(Some((mut meta, view_idx))) => {
                        if let Some(ref nsid) = snap.config.identity.nsid {
                            let cap = resp_buf.len();
                            meta.len =
                                apply_nsid_echo(nsid.as_bytes(), query, resp_buf, meta.len, cap);
                        }
                        Ok(Some((meta, view_idx, snap.view_metrics.clone())))
                    }
                    Ok(None) => Ok(None),
                    Err(err) => Err(err),
                }
            },
        );
        match result {
            Ok(Some((meta, view_idx, view_metrics))) => {
                let len = match self.cookies.as_deref() {
                    Some(engine) => {
                        let cap = resp_buf.len();
                        apply_cookie_echo(engine, peer.ip(), query, resp_buf, meta.len, cap)
                    }
                    None => meta.len,
                };
                if self.observability_enabled {
                    let latency_us = started.map_or(0, |s| {
                        u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                    });
                    self.metrics.record_query_with_latency(
                        &QueryObservation {
                            transport: TransportKind::Udp,
                            qtype: meta.qtype,
                            rcode: meta.rcode,
                            truncated: meta.truncated,
                            latency_us,
                            response_bytes: len,
                        },
                        self.global_histograms_enabled && started.is_some(),
                    );
                    if let (Some(vm), Some(idx)) = (view_metrics, view_idx) {
                        let view_lat = if self.view_histograms_enabled {
                            latency_us
                        } else {
                            0
                        };
                        vm.record(idx, view_lat, None, None);
                    }
                }
                Some(len)
            }
            Ok(None) => None,
            Err(_) => {
                self.metrics.record_error();
                None
            }
        }
    }

    fn handle_tcp_inner(
        &self,
        peer: SocketAddr,
        destination_ip: Option<IpAddr>,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> TcpQueryOutcome {
        if !self.secondary_zones.is_empty()
            && let Some(len) = handle_inbound_notify(
                &self.secondary_zones,
                self.notify_tx.as_ref(),
                peer.ip(),
                query,
                resp_buf,
            )
        {
            return TcpQueryOutcome::Single(len);
        }
        if let Some(len) = handle_inbound_update(
            &UpdateContext {
                publisher: &self.publisher,
                decision_log: &self.decision_log,
            },
            peer.ip(),
            query,
            resp_buf,
        ) {
            return TcpQueryOutcome::Single(len);
        }
        let started = (self.observability_enabled
            && (self.global_histograms_enabled || self.view_histograms_enabled))
            .then(Instant::now);
        enum TcpDispatch {
            Axfr(ResponseCode, dnsr_net::TcpFrameStream),
            Query(
                Result<Option<dnsr_authoritative::QueryResponseMeta>, dnsr_proto::EncodeError>,
                Option<usize>,
                Option<Arc<dnsr_observe::ViewMetricsRegistry>>,
            ),
        }
        let dispatched = with_current_snapshot(
            self.runtime_id,
            self.publisher.snapshot_epoch(),
            self.publisher.snapshot_lock(),
            |snap| {
                if let Some(len) =
                    maybe_build_expired_secondary_servfail(snap, peer.ip(), query, resp_buf)
                {
                    return TcpDispatch::Query(
                        Ok(Some(dnsr_authoritative::QueryResponseMeta {
                            len,
                            rcode: ResponseCode::SERVFAIL,
                            truncated: false,
                            qtype: None,
                        })),
                        None,
                        None,
                    );
                }
                if let Some(axfr) = handle_tcp_axfr_query(
                    &snap.router,
                    self.axfr_policy.as_deref(),
                    peer.ip(),
                    query,
                ) {
                    TcpDispatch::Axfr(axfr.rcode(), axfr.into_frames())
                } else if snap.router.uses_extended_selectors() {
                    let tsig_key = snap
                        .router
                        .uses_tsig_selectors()
                        .then(|| extract_verified_tsig_key_name(query, &snap.config.tsig_keys))
                        .flatten();
                    let vctx = ViewSelectContext {
                        client_ip: peer.ip(),
                        destination_ip,
                        tsig_key: tsig_key.as_ref(),
                        rd: query_rd_flag(query),
                    };
                    let view_idx = snap
                        .view_metrics
                        .is_some()
                        .then(|| snap.router.select_context_with_index(&vctx).map(|(i, _)| i))
                        .flatten();
                    TcpDispatch::Query(
                        snap.router
                            .handle_query_for_context_with_meta(&vctx, query, resp_buf, true),
                        view_idx,
                        snap.view_metrics.clone(),
                    )
                } else {
                    let view_idx = snap
                        .view_metrics
                        .is_some()
                        .then(|| {
                            snap.router
                                .select_context_with_index(&ViewSelectContext {
                                    client_ip: peer.ip(),
                                    destination_ip,
                                    tsig_key: None,
                                    rd: query_rd_flag(query),
                                })
                                .map(|(i, _)| i)
                        })
                        .flatten();
                    TcpDispatch::Query(
                        snap.router
                            .handle_query_for_with_meta(peer.ip(), query, resp_buf, true),
                        view_idx,
                        snap.view_metrics.clone(),
                    )
                }
            },
        );
        match dispatched {
            TcpDispatch::Axfr(rcode, frames) => {
                if self.observability_enabled {
                    let latency_us = started.map_or(0, |s| {
                        u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                    });
                    self.metrics.record_query_with_latency(
                        &QueryObservation {
                            transport: TransportKind::Tcp,
                            qtype: Some(RecordType::AXFR),
                            rcode,
                            truncated: false,
                            latency_us,
                            response_bytes: 0,
                        },
                        self.global_histograms_enabled && started.is_some(),
                    );
                }
                TcpQueryOutcome::Stream(frames)
            }
            TcpDispatch::Query(Ok(Some(meta)), view_idx, view_metrics) => {
                if self.observability_enabled {
                    let latency_us = started.map_or(0, |s| {
                        u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                    });
                    self.metrics.record_query_with_latency(
                        &QueryObservation {
                            transport: TransportKind::Tcp,
                            qtype: meta.qtype,
                            rcode: meta.rcode,
                            truncated: meta.truncated,
                            latency_us,
                            response_bytes: meta.len,
                        },
                        self.global_histograms_enabled && started.is_some(),
                    );
                    if let (Some(vm), Some(idx)) = (view_metrics, view_idx) {
                        let view_lat = if self.view_histograms_enabled {
                            latency_us
                        } else {
                            0
                        };
                        vm.record(idx, view_lat, None, None);
                    }
                }
                TcpQueryOutcome::Single(meta.len)
            }
            TcpDispatch::Query(Ok(None), _, _) => TcpQueryOutcome::Drop,
            TcpDispatch::Query(Err(_), _, _) => {
                self.metrics.record_error();
                TcpQueryOutcome::Drop
            }
        }
    }
}

pub(crate) struct AsyncRuntimeHandler {
    pub(crate) runtime_id: u64,
    pub(crate) publisher: Arc<PublicationCoordinator>,
    pub(crate) decision_log: Arc<DecisionLog>,
    pub(crate) metrics: Arc<MetricsRegistry>,
    pub(crate) observability_enabled: bool,
    pub(crate) global_histograms_enabled: bool,
    pub(crate) view_histograms_enabled: bool,
    pub(crate) axfr_policy: Option<Arc<AxfrServePolicy>>,
    pub(crate) cookies: Option<Arc<CookieEngine>>,
    pub(crate) secondary_zones: Arc<[ResolvedSecondaryZoneConfig]>,
    pub(crate) notify_tx: Option<tokio::sync::mpsc::Sender<dnsr_proto::Name>>,
}

impl AsyncRuntimeHandler {
    fn current_snapshot(&self) -> Arc<ServingSnapshot> {
        load_cached_snapshot(
            self.runtime_id,
            self.publisher.snapshot_epoch(),
            self.publisher.snapshot_lock(),
        )
    }
}

impl AsyncDnsServerHandler for AsyncRuntimeHandler {
    fn try_handle_udp_sync(
        &self,
        peer: SocketAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> SyncFastPath {
        self.try_handle_udp_sync_inner(peer, None, query, resp_buf)
    }

    fn try_handle_udp_sync_with_dest(
        &self,
        peer: SocketAddr,
        destination_ip: IpAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> SyncFastPath {
        self.try_handle_udp_sync_inner(peer, Some(destination_ip), query, resp_buf)
    }

    fn handle_udp<'a>(
        &'a self,
        peer: SocketAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, Option<usize>> {
        Box::pin(self.handle_udp_inner(peer, None, query, resp_buf))
    }

    fn handle_udp_with_dest<'a>(
        &'a self,
        peer: SocketAddr,
        destination_ip: IpAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, Option<usize>> {
        Box::pin(self.handle_udp_inner(peer, Some(destination_ip), query, resp_buf))
    }

    fn handle_tcp<'a>(
        &'a self,
        peer: SocketAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, TcpQueryOutcome> {
        Box::pin(self.handle_tcp_inner(peer, None, query, resp_buf))
    }

    fn handle_tcp_with_dest<'a>(
        &'a self,
        peer: SocketAddr,
        destination_ip: IpAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, TcpQueryOutcome> {
        Box::pin(self.handle_tcp_inner(peer, Some(destination_ip), query, resp_buf))
    }

    fn on_drop(&self) {
        self.metrics.record_dropped_query();
    }

    fn on_error(&self) {
        self.metrics.record_error();
    }
}

impl AsyncRuntimeHandler {
    fn try_handle_udp_sync_inner(
        &self,
        peer: SocketAddr,
        destination_ip: Option<IpAddr>,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> SyncFastPath {
        if !self.secondary_zones.is_empty()
            && let Some(len) = handle_inbound_notify(
                &self.secondary_zones,
                self.notify_tx.as_ref(),
                peer.ip(),
                query,
                resp_buf,
            )
        {
            return SyncFastPath::Handled(Some(len));
        }
        if query
            .get(2)
            .is_some_and(|&b| ((b >> 3) & 0x0f) == dnsr_proto::OperationCode::UPDATE.to_u8())
        {
            return SyncFastPath::NeedsAsync;
        }
        let started = (self.observability_enabled
            && (self.global_histograms_enabled || self.view_histograms_enabled))
            .then(Instant::now);
        let outcome = with_current_snapshot(
            self.runtime_id,
            self.publisher.snapshot_epoch(),
            self.publisher.snapshot_lock(),
            |snap| {
                if let Some(len) =
                    maybe_build_expired_secondary_servfail(snap, peer.ip(), query, resp_buf)
                {
                    return SyncFastPathMeta::Handled(Some(dnsr_service::ServiceResponse {
                        bytes_written: len,
                        rcode: ResponseCode::SERVFAIL,
                        truncated: false,
                        qtype: None,
                    }));
                }
                if let Some(ref pipeline) = snap.pipeline {
                    let received_at_us = if self.observability_enabled {
                        current_epoch_secs().saturating_mul(1_000_000)
                    } else {
                        0
                    };
                    let ctx = match destination_ip {
                        Some(dst) => QueryContext::with_destination(
                            peer.ip(),
                            dst,
                            TransportKind::Udp,
                            received_at_us,
                        ),
                        None => QueryContext::new(peer.ip(), TransportKind::Udp, received_at_us),
                    };
                    let tsig_key = snap
                        .router
                        .uses_tsig_selectors()
                        .then(|| extract_verified_tsig_key_name(query, &snap.config.tsig_keys))
                        .flatten();
                    match pipeline.try_handle_sync_with_context(
                        &ctx,
                        tsig_key.as_ref(),
                        query,
                        resp_buf,
                    ) {
                        SyncFastPathMeta::Handled(Some(mut resp)) => {
                            if let Some(ref nsid) = snap.config.identity.nsid {
                                let cap = resp_buf.len();
                                resp.bytes_written = apply_nsid_echo(
                                    nsid.as_bytes(),
                                    query,
                                    resp_buf,
                                    resp.bytes_written,
                                    cap,
                                );
                            }
                            SyncFastPathMeta::Handled(Some(resp))
                        }
                        other => other,
                    }
                } else {
                    match snap
                        .router
                        .handle_query_for_with_meta(peer.ip(), query, resp_buf, false)
                    {
                        Ok(Some(meta)) => {
                            let mut len = meta.len;
                            if let Some(ref nsid) = snap.config.identity.nsid {
                                let cap = resp_buf.len();
                                len = apply_nsid_echo(nsid.as_bytes(), query, resp_buf, len, cap);
                            }
                            SyncFastPathMeta::Handled(Some(dnsr_service::ServiceResponse {
                                bytes_written: len,
                                rcode: meta.rcode,
                                truncated: meta.truncated,
                                qtype: meta.qtype,
                            }))
                        }
                        Ok(None) => SyncFastPathMeta::Handled(None),
                        Err(_) => {
                            self.metrics.record_error();
                            SyncFastPathMeta::Handled(None)
                        }
                    }
                }
            },
        );
        match outcome {
            SyncFastPathMeta::Handled(Some(resp)) => {
                let len = match self.cookies.as_deref() {
                    Some(engine) => {
                        let cap = resp_buf.len();
                        apply_cookie_echo(
                            engine,
                            peer.ip(),
                            query,
                            resp_buf,
                            resp.bytes_written,
                            cap,
                        )
                    }
                    None => resp.bytes_written,
                };
                if self.observability_enabled {
                    let latency_us = started.map_or(0, |s| {
                        u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                    });
                    self.metrics.record_query_with_latency(
                        &QueryObservation {
                            transport: TransportKind::Udp,
                            qtype: resp.qtype,
                            rcode: resp.rcode,
                            truncated: resp.truncated,
                            latency_us,
                            response_bytes: len,
                        },
                        self.global_histograms_enabled && started.is_some(),
                    );
                }
                SyncFastPath::Handled(Some(len))
            }
            SyncFastPathMeta::Handled(None) => SyncFastPath::Handled(None),
            SyncFastPathMeta::NeedsAsync => SyncFastPath::NeedsAsync,
        }
    }

    async fn handle_udp_inner<'a>(
        &'a self,
        peer: SocketAddr,
        destination_ip: Option<IpAddr>,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> Option<usize> {
        {
            if query
                .get(2)
                .is_some_and(|&b| ((b >> 3) & 0x0f) == dnsr_proto::OperationCode::UPDATE.to_u8())
            {
                let publisher = Arc::clone(&self.publisher);
                let decision_log = Arc::clone(&self.decision_log);
                let peer_ip = peer.ip();
                let query_vec = query.to_vec();
                let out_cap = resp_buf.len();
                let res = tokio::task::spawn_blocking(move || {
                    let mut local_buf = vec![0u8; out_cap];
                    let len = handle_inbound_update(
                        &UpdateContext {
                            publisher: &publisher,
                            decision_log: &decision_log,
                        },
                        peer_ip,
                        &query_vec,
                        &mut local_buf,
                    )?;
                    local_buf.truncate(len);
                    Some(local_buf)
                })
                .await;
                if let Ok(Some(bytes)) = res
                    && let Some(dst) = resp_buf.get_mut(..bytes.len())
                {
                    dst.copy_from_slice(&bytes);
                    return Some(bytes.len());
                }
                return None;
            }
            let snap = self.current_snapshot();
            let started = (self.observability_enabled
                && (self.global_histograms_enabled || self.view_histograms_enabled))
                .then(Instant::now);
            if let Some(len) =
                maybe_build_expired_secondary_servfail(&snap, peer.ip(), query, resp_buf)
            {
                if self.observability_enabled {
                    let latency_us = started.map_or(0, |s| {
                        u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                    });
                    self.metrics.record_query_with_latency(
                        &QueryObservation {
                            transport: TransportKind::Udp,
                            qtype: None,
                            rcode: ResponseCode::SERVFAIL,
                            truncated: false,
                            latency_us,
                            response_bytes: len,
                        },
                        self.global_histograms_enabled && started.is_some(),
                    );
                }
                return Some(len);
            }
            if let Some(ref pipeline) = snap.pipeline {
                let received_at_us = current_epoch_secs().saturating_mul(1_000_000);
                let ctx = match destination_ip {
                    Some(dst) => QueryContext::with_destination(
                        peer.ip(),
                        dst,
                        TransportKind::Udp,
                        received_at_us,
                    ),
                    None => QueryContext::new(peer.ip(), TransportKind::Udp, received_at_us),
                };
                let tsig_key = snap
                    .router
                    .uses_tsig_selectors()
                    .then(|| extract_verified_tsig_key_name(query, &snap.config.tsig_keys))
                    .flatten();
                match pipeline
                    .handle_async_with_tsig(&ctx, tsig_key.as_ref(), query, resp_buf, 0)
                    .await
                {
                    Ok(Some(resp)) => {
                        let mut len = resp.bytes_written;
                        if let Some(ref nsid) = snap.config.identity.nsid {
                            let cap = resp_buf.len();
                            len = apply_nsid_echo(nsid.as_bytes(), query, resp_buf, len, cap);
                        }
                        if let Some(engine) = self.cookies.as_deref() {
                            let cap = resp_buf.len();
                            len = apply_cookie_echo(engine, peer.ip(), query, resp_buf, len, cap);
                        }
                        if self.observability_enabled {
                            let latency_us = started.map_or(0, |s| {
                                u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                            });
                            self.metrics.record_query_with_latency(
                                &QueryObservation {
                                    transport: TransportKind::Udp,
                                    qtype: resp.qtype,
                                    rcode: resp.rcode,
                                    truncated: resp.truncated,
                                    latency_us,
                                    response_bytes: len,
                                },
                                self.global_histograms_enabled && started.is_some(),
                            );
                        }
                        Some(len)
                    }
                    Ok(None) => None,
                    Err(_) => {
                        self.metrics.record_error();
                        None
                    }
                }
            } else {
                match snap
                    .router
                    .handle_query_for_with_meta(peer.ip(), query, resp_buf, false)
                {
                    Ok(Some(meta)) => {
                        let mut len = meta.len;
                        if let Some(ref nsid) = snap.config.identity.nsid {
                            let cap = resp_buf.len();
                            len = apply_nsid_echo(nsid.as_bytes(), query, resp_buf, len, cap);
                        }
                        if let Some(engine) = self.cookies.as_deref() {
                            let cap = resp_buf.len();
                            len = apply_cookie_echo(engine, peer.ip(), query, resp_buf, len, cap);
                        }
                        if self.observability_enabled {
                            let latency_us = started.map_or(0, |s| {
                                u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                            });
                            self.metrics.record_query_with_latency(
                                &QueryObservation {
                                    transport: TransportKind::Udp,
                                    qtype: meta.qtype,
                                    rcode: meta.rcode,
                                    truncated: meta.truncated,
                                    latency_us,
                                    response_bytes: len,
                                },
                                self.global_histograms_enabled && started.is_some(),
                            );
                        }
                        Some(len)
                    }
                    Ok(None) => None,
                    Err(_) => {
                        self.metrics.record_error();
                        None
                    }
                }
            }
        }
    }

    async fn handle_tcp_inner<'a>(
        &'a self,
        peer: SocketAddr,
        destination_ip: Option<IpAddr>,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> TcpQueryOutcome {
        {
            if !self.secondary_zones.is_empty()
                && let Some(len) = handle_inbound_notify(
                    &self.secondary_zones,
                    self.notify_tx.as_ref(),
                    peer.ip(),
                    query,
                    resp_buf,
                )
            {
                return TcpQueryOutcome::Single(len);
            }
            if query
                .get(2)
                .is_some_and(|&b| ((b >> 3) & 0x0f) == dnsr_proto::OperationCode::UPDATE.to_u8())
            {
                let publisher = Arc::clone(&self.publisher);
                let decision_log = Arc::clone(&self.decision_log);
                let peer_ip = peer.ip();
                let query_vec = query.to_vec();
                let out_cap = resp_buf.len();
                let res = tokio::task::spawn_blocking(move || {
                    let mut local_buf = vec![0u8; out_cap];
                    let len = handle_inbound_update(
                        &UpdateContext {
                            publisher: &publisher,
                            decision_log: &decision_log,
                        },
                        peer_ip,
                        &query_vec,
                        &mut local_buf,
                    )?;
                    local_buf.truncate(len);
                    Some(local_buf)
                })
                .await;
                return match res {
                    Ok(Some(bytes)) => {
                        if let Some(dst) = resp_buf.get_mut(..bytes.len()) {
                            dst.copy_from_slice(&bytes);
                            TcpQueryOutcome::Single(bytes.len())
                        } else {
                            TcpQueryOutcome::Drop
                        }
                    }
                    _ => TcpQueryOutcome::Drop,
                };
            }
            let snap = self.current_snapshot();
            let started = (self.observability_enabled
                && (self.global_histograms_enabled || self.view_histograms_enabled))
                .then(Instant::now);
            if let Some(len) =
                maybe_build_expired_secondary_servfail(&snap, peer.ip(), query, resp_buf)
            {
                if self.observability_enabled {
                    let latency_us = started.map_or(0, |s| {
                        u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                    });
                    self.metrics.record_query_with_latency(
                        &QueryObservation {
                            transport: TransportKind::Tcp,
                            qtype: None,
                            rcode: ResponseCode::SERVFAIL,
                            truncated: false,
                            latency_us,
                            response_bytes: len,
                        },
                        self.global_histograms_enabled && started.is_some(),
                    );
                }
                return TcpQueryOutcome::Single(len);
            }
            if let Some(axfr) =
                handle_tcp_axfr_query(&snap.router, self.axfr_policy.as_deref(), peer.ip(), query)
            {
                if self.observability_enabled {
                    let latency_us = started.map_or(0, |s| {
                        u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                    });
                    self.metrics.record_query_with_latency(
                        &QueryObservation {
                            transport: TransportKind::Tcp,
                            qtype: Some(RecordType::AXFR),
                            rcode: axfr.rcode(),
                            truncated: false,
                            latency_us,
                            response_bytes: 0,
                        },
                        self.global_histograms_enabled && started.is_some(),
                    );
                }
                return TcpQueryOutcome::Stream(axfr.into_frames());
            }

            if let Some(ref pipeline) = snap.pipeline {
                let received_at_us = current_epoch_secs().saturating_mul(1_000_000);
                let ctx = match destination_ip {
                    Some(dst) => QueryContext::with_destination(
                        peer.ip(),
                        dst,
                        TransportKind::Tcp,
                        received_at_us,
                    ),
                    None => QueryContext::new(peer.ip(), TransportKind::Tcp, received_at_us),
                };
                let tsig_key = snap
                    .router
                    .uses_tsig_selectors()
                    .then(|| extract_verified_tsig_key_name(query, &snap.config.tsig_keys))
                    .flatten();
                match pipeline
                    .handle_async_with_tsig(&ctx, tsig_key.as_ref(), query, resp_buf, 0)
                    .await
                {
                    Ok(Some(resp)) => {
                        if self.observability_enabled {
                            let latency_us = started.map_or(0, |s| {
                                u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                            });
                            self.metrics.record_query_with_latency(
                                &QueryObservation {
                                    transport: TransportKind::Tcp,
                                    qtype: resp.qtype,
                                    rcode: resp.rcode,
                                    truncated: resp.truncated,
                                    latency_us,
                                    response_bytes: resp.bytes_written,
                                },
                                self.global_histograms_enabled && started.is_some(),
                            );
                        }
                        TcpQueryOutcome::Single(resp.bytes_written)
                    }
                    Ok(None) => TcpQueryOutcome::Drop,
                    Err(_) => {
                        self.metrics.record_error();
                        TcpQueryOutcome::Drop
                    }
                }
            } else {
                match snap
                    .router
                    .handle_query_for_with_meta(peer.ip(), query, resp_buf, true)
                {
                    Ok(Some(meta)) => {
                        if self.observability_enabled {
                            let latency_us = started.map_or(0, |s| {
                                u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                            });
                            self.metrics.record_query_with_latency(
                                &QueryObservation {
                                    transport: TransportKind::Tcp,
                                    qtype: meta.qtype,
                                    rcode: meta.rcode,
                                    truncated: meta.truncated,
                                    latency_us,
                                    response_bytes: meta.len,
                                },
                                self.global_histograms_enabled && started.is_some(),
                            );
                        }
                        TcpQueryOutcome::Single(meta.len)
                    }
                    Ok(None) => TcpQueryOutcome::Drop,
                    Err(_) => {
                        self.metrics.record_error();
                        TcpQueryOutcome::Drop
                    }
                }
            }
        }
    }
}
