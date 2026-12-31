//! Async dual-stack UDP/TCP server runtime backed by atomic [`ServingSnapshot`] publication.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{AxfrServePolicy, ViewRouter, handle_tcp_axfr_query};
use dnsr_net::{
    AsyncDnsServerHandler, BoundDnsServer, BoundDotServer, CookieEngine, DEFAULT_UDP_BUF_BYTES,
    DnsServerHandler, DotListenerConfig, RunningDnsServer, RunningDotServer, ServerHandlerFuture,
    ServerListenerConfig, SyncFastPath, TcpQueryOutcome, TcpTransport, TlsServerCertConfig,
    TransportLimits, UdpTransport, apply_cookie_echo, apply_nsid_echo,
};
use dnsr_observe::{
    BoundedEventQueue, EventLevel, MetricsRegistry, MetricsSnapshot, NoopObserver,
    OperationalEvent, QueryObservation, TransportKind, render_prometheus,
};
use dnsr_proto::{RData, RecordClass, RecordType, ResourceRecord, ResponseCode, Serial};
use dnsr_service::{
    AccessControl, AsyncQueryService, ClientProfile, DecisionLog, DnsPipeline, PipelineConfig,
    QueryContext, SyncFastPathMeta,
};
use dnsr_zone::{ZoneDocument, ZoneGeneration, ZoneLimits, format_zone, parse_zone};

use crate::config::{
    CompilationSource, CompiledZoneState, ResolvedConfig, ResolvedSecondaryZoneConfig,
    ResolverCacheMap, RollbackSerialPolicy, ValidatedDeployment, ZoneGenMap, ZoneStateMap,
    build_resolvers_with_cache, compile_candidate, compile_candidate_from_source,
    compile_deployment, current_epoch_secs, diff_configs, normalize_bundle_key,
};
#[cfg(test)]
use crate::config::{ReloadSerialPolicy, compile_profiles};
use crate::doh::{BoundDohServer, DohListenerConfig, RunningDohServer};
use crate::error::ServerError;
use crate::http::{AdminHttpState, RunningAdminHttp};
use crate::publish::PublicationCoordinator;
use crate::recovery::{LkgBundle, write_lkg_bundle_atomic, write_text_atomic_durable};
use crate::secondary::{
    ExpiredSecondarySet, SecondaryContext, SecondaryRuntimeHandle, SecondarySnapshotMap,
    apply_secondary_snapshots, handle_inbound_notify, maybe_build_expired_secondary_servfail,
    spawn_secondary_scheduler,
};
use crate::update::{
    DynamicSnapshotMap, UpdateContext, apply_dynamic_snapshots_on_reload, handle_inbound_update,
    load_persisted_dynamic_snapshots, sync_dynamic_files_on_rollback,
};

const DEFAULT_DECISION_LOG_CAPACITY: usize = 256;

/// Immutable serving state published atomically as one coherent runtime generation.
#[derive(Clone)]
pub struct ServingSnapshot {
    /// Backwards-compatible alias for [`Self::publication_revision`].
    pub revision: u64,
    /// Monotonically increasing publication revision (advances on every reload and rollback).
    pub publication_revision: u64,
    /// Content revision (advances on new publishes; restored on rollback).
    pub content_revision: u64,
    /// Publication timestamp in Unix epoch seconds.
    pub published_at_epoch_secs: u64,
    /// Validated configuration active for this revision.
    pub config: Arc<ResolvedConfig>,
    /// Compiled authoritative view router active for this revision.
    pub router: Arc<ViewRouter>,
    /// Per-zone generation metadata active for this revision.
    pub zone_generations: Arc<ZoneGenMap>,
    /// Per-zone compiled snapshot cache enabling unchanged zone reuse across reloads.
    pub zone_states: Arc<ZoneStateMap>,
    /// Strictly immutable L7 async pipeline active when forwarding or profiles are configured.
    pub pipeline: Option<Arc<DnsPipeline<UdpTransport, TcpTransport>>>,
    /// Snapshot-scoped warm forwarding caches per group, restored automatically on rollback.
    pub(crate) resolver_caches: ResolverCacheMap,
    /// Active replicated secondary zone snapshots preserved across reloads and rollbacks.
    pub(crate) secondary_snapshots: Arc<SecondarySnapshotMap>,
    /// Configured secondary zones currently expired and returning `SERVFAIL` until recovered.
    pub(crate) expired_secondary_zones: Arc<ExpiredSecondarySet>,
    /// Active dynamic primary zone snapshots preserved across unrelated reloads.
    pub(crate) dynamic_snapshots: Arc<DynamicSnapshotMap>,
    /// Compiled client profiles retained so secondary updates can rebuild `DnsPipeline`.
    pub(crate) compiled_profiles: Arc<[ClientProfile]>,
    /// Inlined zone file contents captured for self-contained LKG bundle persistence.
    pub(crate) inlined_zones: Arc<BTreeMap<String, String>>,
    /// Inlined RPZ file contents captured for self-contained LKG bundle persistence.
    pub(crate) inlined_rpz: Arc<BTreeMap<String, String>>,
}

impl std::fmt::Debug for ServingSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServingSnapshot")
            .field("revision", &self.revision)
            .field("publication_revision", &self.publication_revision)
            .field("content_revision", &self.content_revision)
            .field("published_at_epoch_secs", &self.published_at_epoch_secs)
            .field("config", &self.config)
            .field("router", &self.router)
            .field("zone_generations", &self.zone_generations)
            .field("has_pipeline", &self.pipeline.is_some())
            .finish()
    }
}

/// Lifecycle readiness state reported by [`DnsRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReadinessState {
    /// Runtime is starting up and validating initial state.
    Starting = 0,
    /// Runtime is serving queries normally.
    Ready = 1,
    /// Runtime is draining active connections for graceful shutdown.
    Draining = 2,
    /// Runtime encountered a non-fatal degradation condition.
    Degraded = 3,
}

impl ReadinessState {
    pub(crate) const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Ready,
            2 => Self::Draining,
            3 => Self::Degraded,
            _ => Self::Starting,
        }
    }
}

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

struct RuntimeHandler {
    runtime_id: u64,
    publisher: Arc<PublicationCoordinator>,
    decision_log: Arc<DecisionLog>,
    metrics: Arc<MetricsRegistry>,
    observability_enabled: bool,
    axfr_policy: Option<Arc<AxfrServePolicy>>,
    cookies: Option<Arc<CookieEngine>>,
    secondary_zones: Arc<[ResolvedSecondaryZoneConfig]>,
    notify_tx: Option<tokio::sync::mpsc::Sender<dnsr_proto::Name>>,
}

impl DnsServerHandler for RuntimeHandler {
    fn handle_udp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> Option<usize> {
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
        let started = self.observability_enabled.then(Instant::now);
        let result = with_current_snapshot(
            self.runtime_id,
            self.publisher.snapshot_epoch(),
            self.publisher.snapshot_lock(),
            |snap| {
                if let Some(len) =
                    maybe_build_expired_secondary_servfail(snap, peer.ip(), query, resp_buf)
                {
                    return Ok(Some(dnsr_authoritative::QueryResponseMeta {
                        len,
                        rcode: ResponseCode::SERVFAIL,
                        truncated: false,
                        qtype: None,
                    }));
                }
                let res = snap
                    .router
                    .handle_query_for_with_meta(peer.ip(), query, resp_buf, false);
                match res {
                    Ok(Some(mut meta)) => {
                        if let Some(ref nsid) = snap.config.identity.nsid {
                            let cap = resp_buf.len();
                            meta.len =
                                apply_nsid_echo(nsid.as_bytes(), query, resp_buf, meta.len, cap);
                        }
                        Ok(Some(meta))
                    }
                    other => other,
                }
            },
        );
        match result {
            Ok(Some(meta)) => {
                let len = match self.cookies.as_deref() {
                    Some(engine) => {
                        let cap = resp_buf.len();
                        apply_cookie_echo(engine, peer.ip(), query, resp_buf, meta.len, cap)
                    }
                    None => meta.len,
                };
                if let Some(started) = started {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    self.metrics.record_query(&QueryObservation {
                        transport: TransportKind::Udp,
                        qtype: meta.qtype,
                        rcode: meta.rcode,
                        truncated: meta.truncated,
                        latency_us,
                        response_bytes: len,
                    });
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

    fn handle_tcp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> TcpQueryOutcome {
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
        let started = self.observability_enabled.then(Instant::now);
        enum TcpDispatch {
            Axfr(ResponseCode, dnsr_net::TcpFrameStream),
            Query(Result<Option<dnsr_authoritative::QueryResponseMeta>, dnsr_proto::EncodeError>),
        }
        let dispatched = with_current_snapshot(
            self.runtime_id,
            self.publisher.snapshot_epoch(),
            self.publisher.snapshot_lock(),
            |snap| {
                if let Some(len) =
                    maybe_build_expired_secondary_servfail(snap, peer.ip(), query, resp_buf)
                {
                    return TcpDispatch::Query(Ok(Some(dnsr_authoritative::QueryResponseMeta {
                        len,
                        rcode: ResponseCode::SERVFAIL,
                        truncated: false,
                        qtype: None,
                    })));
                }
                if let Some(axfr) = handle_tcp_axfr_query(
                    &snap.router,
                    self.axfr_policy.as_deref(),
                    peer.ip(),
                    query,
                ) {
                    TcpDispatch::Axfr(axfr.rcode(), axfr.into_frames())
                } else {
                    TcpDispatch::Query(snap.router.handle_query_for_with_meta(
                        peer.ip(),
                        query,
                        resp_buf,
                        true,
                    ))
                }
            },
        );
        match dispatched {
            TcpDispatch::Axfr(rcode, frames) => {
                if let Some(started) = started {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    self.metrics.record_query(&QueryObservation {
                        transport: TransportKind::Tcp,
                        qtype: Some(RecordType::AXFR),
                        rcode,
                        truncated: false,
                        latency_us,
                        response_bytes: 0,
                    });
                }
                TcpQueryOutcome::Stream(frames)
            }
            TcpDispatch::Query(Ok(Some(meta))) => {
                if let Some(started) = started {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    self.metrics.record_query(&QueryObservation {
                        transport: TransportKind::Tcp,
                        qtype: meta.qtype,
                        rcode: meta.rcode,
                        truncated: meta.truncated,
                        latency_us,
                        response_bytes: meta.len,
                    });
                }
                TcpQueryOutcome::Single(meta.len)
            }
            TcpDispatch::Query(Ok(None)) => TcpQueryOutcome::Drop,
            TcpDispatch::Query(Err(_)) => {
                self.metrics.record_error();
                TcpQueryOutcome::Drop
            }
        }
    }

    fn on_drop(&self) {
        self.metrics.record_dropped_query();
    }

    fn on_error(&self) {
        self.metrics.record_error();
    }
}

struct AsyncRuntimeHandler {
    runtime_id: u64,
    publisher: Arc<PublicationCoordinator>,
    decision_log: Arc<DecisionLog>,
    metrics: Arc<MetricsRegistry>,
    observability_enabled: bool,
    axfr_policy: Option<Arc<AxfrServePolicy>>,
    cookies: Option<Arc<CookieEngine>>,
    secondary_zones: Arc<[ResolvedSecondaryZoneConfig]>,
    notify_tx: Option<tokio::sync::mpsc::Sender<dnsr_proto::Name>>,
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
        if let Some(len) = handle_inbound_update(
            &UpdateContext {
                publisher: &self.publisher,
                decision_log: &self.decision_log,
            },
            peer.ip(),
            query,
            resp_buf,
        ) {
            return SyncFastPath::Handled(Some(len));
        }
        let started = self.observability_enabled.then(Instant::now);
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
                    let ctx = QueryContext::new(peer.ip(), TransportKind::Udp, received_at_us);
                    match pipeline.try_handle_sync_with_meta(&ctx, query, resp_buf) {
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
                if let Some(started) = started {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    self.metrics.record_query(&QueryObservation {
                        transport: TransportKind::Udp,
                        qtype: resp.qtype,
                        rcode: resp.rcode,
                        truncated: resp.truncated,
                        latency_us,
                        response_bytes: len,
                    });
                }
                SyncFastPath::Handled(Some(len))
            }
            SyncFastPathMeta::Handled(None) => SyncFastPath::Handled(None),
            SyncFastPathMeta::NeedsAsync => SyncFastPath::NeedsAsync,
        }
    }

    fn handle_udp<'a>(
        &'a self,
        peer: SocketAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, Option<usize>> {
        Box::pin(async move {
            let snap = self.current_snapshot();
            let started = self.observability_enabled.then(Instant::now);
            if let Some(len) =
                maybe_build_expired_secondary_servfail(&snap, peer.ip(), query, resp_buf)
            {
                if let Some(started) = started {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    self.metrics.record_query(&QueryObservation {
                        transport: TransportKind::Udp,
                        qtype: None,
                        rcode: ResponseCode::SERVFAIL,
                        truncated: false,
                        latency_us,
                        response_bytes: len,
                    });
                }
                return Some(len);
            }
            if let Some(ref pipeline) = snap.pipeline {
                let received_at_us = current_epoch_secs().saturating_mul(1_000_000);
                let ctx = QueryContext::new(peer.ip(), TransportKind::Udp, received_at_us);
                match pipeline.handle_async(&ctx, query, resp_buf, 0).await {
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
                        if let Some(started) = started {
                            let latency_us =
                                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                            self.metrics.record_query(&QueryObservation {
                                transport: TransportKind::Udp,
                                qtype: resp.qtype,
                                rcode: resp.rcode,
                                truncated: resp.truncated,
                                latency_us,
                                response_bytes: len,
                            });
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
                        if let Some(started) = started {
                            let latency_us =
                                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                            self.metrics.record_query(&QueryObservation {
                                transport: TransportKind::Udp,
                                qtype: meta.qtype,
                                rcode: meta.rcode,
                                truncated: meta.truncated,
                                latency_us,
                                response_bytes: len,
                            });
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
        })
    }

    fn handle_tcp<'a>(
        &'a self,
        peer: SocketAddr,
        query: &'a [u8],
        resp_buf: &'a mut [u8],
    ) -> ServerHandlerFuture<'a, TcpQueryOutcome> {
        Box::pin(async move {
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
            let snap = self.current_snapshot();
            let started = self.observability_enabled.then(Instant::now);
            if let Some(len) =
                maybe_build_expired_secondary_servfail(&snap, peer.ip(), query, resp_buf)
            {
                if let Some(started) = started {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    self.metrics.record_query(&QueryObservation {
                        transport: TransportKind::Tcp,
                        qtype: None,
                        rcode: ResponseCode::SERVFAIL,
                        truncated: false,
                        latency_us,
                        response_bytes: len,
                    });
                }
                return TcpQueryOutcome::Single(len);
            }
            if let Some(axfr) =
                handle_tcp_axfr_query(&snap.router, self.axfr_policy.as_deref(), peer.ip(), query)
            {
                if let Some(started) = started {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    self.metrics.record_query(&QueryObservation {
                        transport: TransportKind::Tcp,
                        qtype: Some(RecordType::AXFR),
                        rcode: axfr.rcode(),
                        truncated: false,
                        latency_us,
                        response_bytes: 0,
                    });
                }
                return TcpQueryOutcome::Stream(axfr.into_frames());
            }

            if let Some(ref pipeline) = snap.pipeline {
                let received_at_us = current_epoch_secs().saturating_mul(1_000_000);
                let ctx = QueryContext::new(peer.ip(), TransportKind::Tcp, received_at_us);
                match pipeline.handle_async(&ctx, query, resp_buf, 0).await {
                    Ok(Some(resp)) => {
                        if let Some(started) = started {
                            let latency_us =
                                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                            self.metrics.record_query(&QueryObservation {
                                transport: TransportKind::Tcp,
                                qtype: resp.qtype,
                                rcode: resp.rcode,
                                truncated: resp.truncated,
                                latency_us,
                                response_bytes: resp.bytes_written,
                            });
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
                        if let Some(started) = started {
                            let latency_us =
                                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                            self.metrics.record_query(&QueryObservation {
                                transport: TransportKind::Tcp,
                                qtype: meta.qtype,
                                rcode: meta.rcode,
                                truncated: meta.truncated,
                                latency_us,
                                response_bytes: meta.len,
                            });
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
        })
    }

    fn on_drop(&self) {
        self.metrics.record_dropped_query();
    }

    fn on_error(&self) {
        self.metrics.record_error();
    }
}

#[allow(clippy::type_complexity)]
pub(crate) fn build_pipeline(
    cfg: &ResolvedConfig,
    router: Arc<ViewRouter>,
    profiles: Vec<ClientProfile>,
    decisions: Arc<DecisionLog>,
    prev_caches: &ResolverCacheMap,
) -> Result<
    (
        Option<Arc<DnsPipeline<UdpTransport, TcpTransport>>>,
        ResolverCacheMap,
    ),
    ServerError,
> {
    if !cfg.uses_async_pipeline() {
        return Ok((None, BTreeMap::new()));
    }
    let (default_resolver, named_resolvers, conditional_rules, next_caches) =
        build_resolvers_with_cache(cfg, prev_caches)?;
    let access_control = AccessControl {
        permitted_authoritative_clients: cfg.access_control.permitted_authoritative_clients.clone(),
        permitted_recursive_clients: cfg.access_control.permitted_recursive_clients.clone(),
        unmatched_client_policy: cfg.access_control.unmatched_client_policy,
        default_profile: cfg.access_control.default_profile.clone(),
    };
    let rebinding = cfg
        .security
        .rebinding
        .enabled
        .then(|| cfg.security.rebinding.clone());
    let ecs = cfg.security.ecs.enabled.then(|| cfg.security.ecs.clone());
    let dns64 = cfg.dns64.clone().filter(|d| d.enabled);
    let pipeline = DnsPipeline::with_named_resolvers(
        PipelineConfig {
            decision_log_capacity: DEFAULT_DECISION_LOG_CAPACITY,
            access_control,
            rebinding,
            ecs,
            dns64,
            ..PipelineConfig::default()
        },
        router,
        default_resolver,
        named_resolvers,
        conditional_rules,
        None,
        profiles,
        // Metrics are recorded in AsyncRuntimeHandler with full end-to-end elapsed latency.
        Arc::new(NoopObserver),
        decisions,
    );
    Ok((Some(Arc::new(pipeline)), next_caches))
}

static NEXT_RUNTIME_EPOCH: AtomicU64 = AtomicU64::new(1);

fn next_runtime_epoch_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    let seq = NEXT_RUNTIME_EPOCH.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:x}-{pid:x}-{seq:x}")
}

/// Running DNS server runtime owning listeners, atomic serving snapshots, metrics, and events.
pub struct DnsRuntime {
    publisher: Arc<PublicationCoordinator>,
    runtime_epoch_id: Arc<str>,
    recovered_from_lkg: bool,
    metrics: Arc<MetricsRegistry>,
    events: Arc<BoundedEventQueue>,
    decision_log: Arc<DecisionLog>,
    readiness: Arc<AtomicU8>,
    admin_http: Option<RunningAdminHttp>,
    secondary_shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
    secondary_handle: Option<SecondaryRuntimeHandle>,
    dot_server: Option<RunningDotServer>,
    doh_server: Option<RunningDohServer>,
    server: RunningDnsServer,
}

fn load_dot_cert(cfg: &ResolvedConfig) -> Result<Option<TlsServerCertConfig>, ServerError> {
    let (Some(cert_path), Some(key_path)) =
        (&cfg.listeners.dot_cert_file, &cfg.listeners.dot_key_file)
    else {
        return Ok(None);
    };
    let cert_chain_pem = std::fs::read(cert_path)?;
    let private_key_pem = std::fs::read(key_path)?;
    Ok(Some(TlsServerCertConfig {
        cert_chain_pem,
        private_key_pem,
    }))
}

fn load_doh_cert(cfg: &ResolvedConfig) -> Result<Option<TlsServerCertConfig>, ServerError> {
    let Some(ref doh) = cfg.listeners.doh else {
        return Ok(None);
    };
    let (Some(cert_path), Some(key_path)) = (&doh.cert_pem, &doh.key_pem) else {
        return Ok(None);
    };
    let cert_chain_pem = std::fs::read(cert_path)?;
    let private_key_pem = std::fs::read(key_path)?;
    Ok(Some(TlsServerCertConfig {
        cert_chain_pem,
        private_key_pem,
    }))
}

pub(crate) fn persist_lkg_snapshot(
    metrics: &MetricsRegistry,
    events: &BoundedEventQueue,
    snap: &ServingSnapshot,
    now: u64,
) {
    let Some(ref lkg_path) = snap.config.lkg_state_path else {
        return;
    };
    let res = LkgBundle::from_parts(
        &snap.config,
        &snap.inlined_zones,
        &snap.inlined_rpz,
        snap.publication_revision,
        snap.content_revision,
        now,
    )
    .and_then(|bundle| write_lkg_bundle_atomic(lkg_path, &bundle));
    match res {
        Ok(()) => metrics.record_lkg_persist(true),
        Err(err) => {
            metrics.record_lkg_persist(false);
            let _ = events.push(OperationalEvent {
                timestamp_epoch_secs: now,
                level: EventLevel::Error,
                category: "lkg",
                message: format!("failed to persist LKG bundle: {err}"),
            });
        }
    }
}

fn rewrite_zone_soa_serial(
    content: &str,
    origin: &dnsr_proto::Name,
    class: RecordClass,
    new_serial: Serial,
) -> Result<String, ServerError> {
    let limits = ZoneLimits::DEFAULT;
    let doc = parse_zone(content, origin, class, limits).map_err(|err| ServerError::ZoneLoad {
        path: std::path::PathBuf::from("<rollback>"),
        message: err.to_string(),
    })?;
    let mut rebuilt = ZoneDocument::new(doc.origin().clone(), doc.class(), *doc.limits());
    rebuilt.set_default_ttl(doc.default_ttl());
    for rr in doc.records() {
        let next_rr = if rr.name == *origin
            && rr.rclass == class
            && rr.rtype() == RecordType::SOA
            && let RData::SOA(soa) = &rr.rdata
        {
            let mut updated = soa.clone();
            updated.serial = new_serial;
            ResourceRecord::new(rr.name.clone(), rr.rclass, rr.ttl, RData::SOA(updated))
        } else {
            rr.clone()
        };
        rebuilt
            .push_record(next_rr)
            .map_err(|err| ServerError::ZoneLoad {
                path: std::path::PathBuf::from("<rollback>"),
                message: err.to_string(),
            })?;
    }
    format_zone(&rebuilt).map_err(|err| ServerError::ZoneLoad {
        path: std::path::PathBuf::from("<rollback>"),
        message: err.to_string(),
    })
}

impl DnsRuntime {
    /// Validates `cfg` and every configured zone, binds listeners, and spawns listener tasks.
    pub async fn start(cfg: ResolvedConfig) -> Result<Self, ServerError> {
        Self::start_with_axfr(cfg, None).await
    }

    /// Validates `cfg` and every configured zone, binds listeners via [`dnsr_net::BoundDnsServer`],
    /// and optionally enables RFC 5936 TCP AXFR serving governed by `axfr_policy`.
    pub async fn start_with_axfr(
        cfg: ResolvedConfig,
        axfr_policy: Option<AxfrServePolicy>,
    ) -> Result<Self, ServerError> {
        let deployment = compile_deployment(cfg, current_epoch_secs())?;
        Self::start_from_deployment(deployment, axfr_policy.map(Arc::new)).await
    }

    /// Starts listeners from a pre-validated [`ValidatedDeployment`], preserving its initial
    /// publication/content revisions and recovery provenance.
    pub async fn start_from_deployment(
        deployment: ValidatedDeployment,
        axfr_policy: Option<Arc<AxfrServePolicy>>,
    ) -> Result<Self, ServerError> {
        let ValidatedDeployment {
            config: cfg,
            candidate,
            initial_publication_revision,
            initial_content_revision,
            recovered_from_lkg,
            fallback_reason: _,
        } = deployment;
        let readiness = Arc::new(AtomicU8::new(ReadinessState::Starting as u8));
        let metrics = Arc::new(MetricsRegistry::new());
        let events = Arc::new(BoundedEventQueue::with_metrics(
            cfg.observability.event_queue_capacity,
            Arc::clone(&metrics),
        ));
        let decision_log = Arc::new(DecisionLog::with_config(
            cfg.observability
                .decision_log_config(DEFAULT_DECISION_LOG_CAPACITY),
        ));
        let diagnostics_enabled = cfg.observability.diagnostics_enabled;
        let admin_auth_token = cfg
            .observability
            .admin_auth_token
            .as_deref()
            .map(Arc::<str>::from);
        let runtime_epoch_id: Arc<str> = Arc::from(next_runtime_epoch_id());

        let now = current_epoch_secs();
        let empty_caches = BTreeMap::new();
        let compiled_profiles: Arc<[ClientProfile]> = Arc::from(candidate.profiles.as_slice());
        let (
            initial_router,
            initial_gens,
            initial_states,
            initial_dynamic,
            initial_inlined_zones,
            restored_notes,
        ) = if !recovered_from_lkg && cfg.effective_dynamic_state_dir().is_some() {
            load_persisted_dynamic_snapshots(
                &cfg,
                &candidate.router,
                &candidate.zone_generations,
                &candidate.zone_states,
                &candidate.inlined_zones,
                now,
            )
            .map(|(r, g, s, d, i, n)| (Arc::new(r), g, s, d, i, n))?
        } else {
            (
                candidate.router,
                candidate.zone_generations,
                candidate.zone_states,
                std::collections::BTreeMap::new(),
                candidate.inlined_zones,
                Vec::new(),
            )
        };
        let (pipeline, initial_caches) = build_pipeline(
            &cfg,
            Arc::clone(&initial_router),
            candidate.profiles,
            Arc::clone(&decision_log),
            &empty_caches,
        )?;
        let zone_count = initial_gens.len();
        let observability_enabled = cfg.observability.enabled;
        let admin_http_cfg = cfg.listeners.admin_http;
        let use_async = cfg.uses_async_pipeline();
        metrics.set_active_zones(zone_count as u64);
        for (level, note) in restored_notes {
            let _ = events.push(OperationalEvent {
                timestamp_epoch_secs: now,
                level,
                category: "update",
                message: note,
            });
        }

        let listener_cfg = ServerListenerConfig {
            udp_addrs: cfg.listeners.udp.clone(),
            tcp_addrs: cfg.listeners.tcp.clone(),
            max_in_flight: cfg.listeners.max_in_flight,
            max_tcp_connections: cfg.listeners.max_tcp_connections,
            tcp_idle_timeout: cfg.tcp_idle_timeout(),
            tcp_read_timeout: cfg.tcp_read_timeout(),
            transport_limits: TransportLimits::DEFAULT,
            udp_buf_bytes: DEFAULT_UDP_BUF_BYTES,
            udp_workers: cfg.listeners.udp_workers,
            rrl: cfg.security.rrl.to_net_config(),
        };
        let cookies = if cfg.security.cookies.enabled {
            Some(Arc::new(CookieEngine::generate()?))
        } else {
            None
        };
        let cfg_arc = Arc::new(cfg);
        let initial_snapshot = Arc::new(ServingSnapshot {
            revision: initial_publication_revision,
            publication_revision: initial_publication_revision,
            content_revision: initial_content_revision,
            published_at_epoch_secs: now,
            config: Arc::clone(&cfg_arc),
            router: initial_router,
            zone_generations: Arc::new(initial_gens),
            zone_states: Arc::new(initial_states),
            pipeline,
            resolver_caches: initial_caches,
            secondary_snapshots: Arc::new(BTreeMap::new()),
            expired_secondary_zones: Arc::new(BTreeSet::new()),
            dynamic_snapshots: Arc::new(initial_dynamic),
            compiled_profiles,
            inlined_zones: Arc::new(initial_inlined_zones),
            inlined_rpz: Arc::new(candidate.inlined_rpz),
        });
        let runtime_id = NEXT_RUNTIME_EPOCH.fetch_add(1, Ordering::Relaxed);
        let publisher = Arc::new(PublicationCoordinator::new(
            Arc::clone(&initial_snapshot),
            Arc::clone(&metrics),
            Arc::clone(&events),
        ));
        let secondary_zones: Arc<[ResolvedSecondaryZoneConfig]> =
            Arc::from(cfg_arc.secondary_zones.clone());
        let (secondary_shutdown_tx, secondary_handle, notify_tx) = if secondary_zones.is_empty() {
            (None, None, None)
        } else {
            let (sec_tx, sec_rx) = tokio::sync::watch::channel(false);
            let handle = spawn_secondary_scheduler(
                SecondaryContext {
                    zones: Arc::clone(&secondary_zones),
                    publisher: Arc::clone(&publisher),
                    decision_log: Arc::clone(&decision_log),
                    metrics: Arc::clone(&metrics),
                    events: Arc::clone(&events),
                },
                sec_rx,
            );
            let ntx = handle.notify_sender();
            (Some(sec_tx), Some(handle), Some(ntx))
        };
        let (server, dot_server, doh_server) = if use_async {
            let handler = Arc::new(AsyncRuntimeHandler {
                runtime_id,
                publisher: Arc::clone(&publisher),
                decision_log: Arc::clone(&decision_log),
                metrics: Arc::clone(&metrics),
                observability_enabled,
                axfr_policy,
                cookies,
                secondary_zones: Arc::clone(&secondary_zones),
                notify_tx,
            });
            let server = BoundDnsServer::bind_async(listener_cfg, handler.clone())
                .await?
                .spawn();
            let dot_server = if !cfg_arc.listeners.dot.is_empty() {
                let cert = match load_dot_cert(&cfg_arc) {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        server.shutdown().await;
                        return Err(ServerError::ConfigValidation(String::from(
                            "listeners.dot requires dot_cert_file and dot_key_file",
                        )));
                    }
                    Err(err) => {
                        server.shutdown().await;
                        return Err(err);
                    }
                };
                let mut dot_cfg = DotListenerConfig::new(cfg_arc.listeners.dot.clone(), cert);
                dot_cfg.max_in_flight = cfg_arc.listeners.max_in_flight;
                dot_cfg.max_tcp_connections = cfg_arc.listeners.max_tcp_connections;
                dot_cfg.tcp_idle_timeout = cfg_arc.tcp_idle_timeout();
                dot_cfg.tcp_read_timeout = cfg_arc.tcp_read_timeout();
                match BoundDotServer::bind_async(dot_cfg, handler.clone()).await {
                    Ok(bound) => Some(bound.spawn()),
                    Err(err) => {
                        server.shutdown().await;
                        return Err(ServerError::ConfigValidation(format!(
                            "failed to bind DoT listener: {err}"
                        )));
                    }
                }
            } else {
                None
            };
            let doh_server = if let Some(ref doh_cfg) = cfg_arc.listeners.doh {
                let cert = match load_doh_cert(&cfg_arc) {
                    Ok(c) => c,
                    Err(err) => {
                        if let Some(dot) = dot_server {
                            dot.shutdown().await;
                        }
                        server.shutdown().await;
                        return Err(err);
                    }
                };
                let bound_cfg = DohListenerConfig {
                    listen: doh_cfg.listen,
                    path: doh_cfg.path.clone(),
                    cert,
                    max_in_flight: cfg_arc.listeners.max_in_flight,
                };
                match BoundDohServer::bind_async(bound_cfg, handler).await {
                    Ok(bound) => Some(bound.spawn()),
                    Err(err) => {
                        if let Some(dot) = dot_server {
                            dot.shutdown().await;
                        }
                        server.shutdown().await;
                        return Err(ServerError::ConfigValidation(format!(
                            "failed to bind DoH listener: {err}"
                        )));
                    }
                }
            } else {
                None
            };
            (server, dot_server, doh_server)
        } else {
            let handler = Arc::new(RuntimeHandler {
                runtime_id,
                publisher: Arc::clone(&publisher),
                decision_log: Arc::clone(&decision_log),
                metrics: Arc::clone(&metrics),
                observability_enabled,
                axfr_policy,
                cookies,
                secondary_zones: Arc::clone(&secondary_zones),
                notify_tx,
            });
            let server = BoundDnsServer::bind(listener_cfg, handler.clone())
                .await?
                .spawn();
            let dot_server = if !cfg_arc.listeners.dot.is_empty() {
                let cert = match load_dot_cert(&cfg_arc) {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        server.shutdown().await;
                        return Err(ServerError::ConfigValidation(String::from(
                            "listeners.dot requires dot_cert_file and dot_key_file",
                        )));
                    }
                    Err(err) => {
                        server.shutdown().await;
                        return Err(err);
                    }
                };
                let mut dot_cfg = DotListenerConfig::new(cfg_arc.listeners.dot.clone(), cert);
                dot_cfg.max_in_flight = cfg_arc.listeners.max_in_flight;
                dot_cfg.max_tcp_connections = cfg_arc.listeners.max_tcp_connections;
                dot_cfg.tcp_idle_timeout = cfg_arc.tcp_idle_timeout();
                dot_cfg.tcp_read_timeout = cfg_arc.tcp_read_timeout();
                match BoundDotServer::bind(dot_cfg, handler.clone()).await {
                    Ok(bound) => Some(bound.spawn()),
                    Err(err) => {
                        server.shutdown().await;
                        return Err(ServerError::ConfigValidation(format!(
                            "failed to bind DoT listener: {err}"
                        )));
                    }
                }
            } else {
                None
            };
            let doh_server = if let Some(ref doh_cfg) = cfg_arc.listeners.doh {
                let cert = match load_doh_cert(&cfg_arc) {
                    Ok(c) => c,
                    Err(err) => {
                        if let Some(dot) = dot_server {
                            dot.shutdown().await;
                        }
                        server.shutdown().await;
                        return Err(err);
                    }
                };
                let bound_cfg = DohListenerConfig {
                    listen: doh_cfg.listen,
                    path: doh_cfg.path.clone(),
                    cert,
                    max_in_flight: cfg_arc.listeners.max_in_flight,
                };
                match BoundDohServer::bind(bound_cfg, handler).await {
                    Ok(bound) => Some(bound.spawn()),
                    Err(err) => {
                        if let Some(dot) = dot_server {
                            dot.shutdown().await;
                        }
                        server.shutdown().await;
                        return Err(ServerError::ConfigValidation(format!(
                            "failed to bind DoH listener: {err}"
                        )));
                    }
                }
            } else {
                None
            };
            (server, dot_server, doh_server)
        };

        let admin_http = if let Some(addr) = admin_http_cfg {
            let http_state = AdminHttpState {
                snapshot: publisher.snapshot_arc(),
                metrics: Arc::clone(&metrics),
                readiness: Arc::clone(&readiness),
                decisions: Arc::clone(&decision_log),
                diagnostics_enabled,
                admin_auth_token,
                runtime_epoch_id: Arc::clone(&runtime_epoch_id),
                recovered_from_lkg,
            };
            match RunningAdminHttp::bind_and_spawn(addr, http_state).await {
                Ok(handle) => Some(handle),
                Err(err) => {
                    if let Some(doh) = doh_server {
                        doh.shutdown().await;
                    }
                    if let Some(dot) = dot_server {
                        dot.shutdown().await;
                    }
                    server.shutdown().await;
                    return Err(ServerError::Io(err));
                }
            }
        } else {
            None
        };

        readiness.store(ReadinessState::Ready as u8, Ordering::Release);
        persist_lkg_snapshot(&metrics, &events, &initial_snapshot, now);
        let _ = events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Info,
            category: "runtime",
            message: format!(
                "started with {zone_count} zone(s) at pub={initial_publication_revision} content={initial_content_revision}"
            ),
        });

        Ok(Self {
            publisher,
            runtime_epoch_id,
            recovered_from_lkg,
            metrics,
            events,
            decision_log,
            readiness,
            admin_http,
            secondary_shutdown_tx,
            secondary_handle,
            dot_server,
            doh_server,
            server,
        })
    }

    /// Returns the unique runtime epoch identifier generated when this instance started.
    #[must_use]
    pub fn runtime_epoch_id(&self) -> &str {
        &self.runtime_epoch_id
    }

    /// Returns `true` when this runtime booted via last-known-good bundle recovery.
    #[must_use]
    pub const fn recovered_from_lkg(&self) -> bool {
        self.recovered_from_lkg
    }

    /// Returns a coherent handle to the currently active [`ServingSnapshot`].
    #[must_use]
    pub fn active_snapshot(&self) -> Arc<ServingSnapshot> {
        self.publisher.active_snapshot()
    }

    /// Returns the currently active monotonic serving publication revision number.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.active_snapshot().revision
    }

    /// Returns the currently active monotonic publication revision number.
    #[must_use]
    pub fn publication_revision(&self) -> u64 {
        self.active_snapshot().publication_revision
    }

    /// Returns the active snapshot's content revision number (restored on rollback).
    #[must_use]
    pub fn content_revision(&self) -> u64 {
        self.active_snapshot().content_revision
    }

    /// Returns the currently active [`ResolvedConfig`].
    #[must_use]
    pub fn active_config(&self) -> Arc<ResolvedConfig> {
        Arc::clone(&self.active_snapshot().config)
    }

    /// Re-validates all zones from `cfg` and atomically publishes a new [`ServingSnapshot`].
    ///
    /// When `expected_revision` is `Some(rev)` and does not match the active revision, returns
    /// [`ServerError::RevisionConflict`] without modifying serving state. Rejects any change to
    /// startup-only fields with [`ServerError::RestartRequired`]. On any error, records the reload
    /// error, enqueues an error event, and preserves the active snapshot untouched.
    pub fn reload_from_config_cas(
        &self,
        cfg: &ResolvedConfig,
        expected_revision: Option<u64>,
    ) -> Result<Arc<ServingSnapshot>, ServerError> {
        let publish_guard = self.publisher.lock();
        let current = self.publisher.active_snapshot();

        if let Some(expected) = expected_revision
            && current.revision != expected
        {
            let err = ServerError::RevisionConflict {
                expected,
                actual: current.revision,
            };
            self.metrics.record_zone_reload(false);
            let _ = self.events.push(OperationalEvent {
                timestamp_epoch_secs: current_epoch_secs(),
                level: EventLevel::Error,
                category: "reload",
                message: format!("reload rejected: {err}"),
            });
            return Err(err);
        }

        let diff = diff_configs(&current.config, cfg);
        if diff.requires_restart() {
            let err = ServerError::RestartRequired {
                fields: diff.restart_required_fields().to_vec(),
            };
            self.metrics.record_zone_reload(false);
            let _ = self.events.push(OperationalEvent {
                timestamp_epoch_secs: current_epoch_secs(),
                level: EventLevel::Error,
                category: "reload",
                message: format!("reload rejected: {err}"),
            });
            return Err(err);
        }

        let now = current_epoch_secs();
        let candidate = match compile_candidate(cfg, Some(&current.zone_states), now) {
            Ok(res) => res,
            Err(err) => {
                self.metrics.record_zone_reload(false);
                let _ = self.events.push(OperationalEvent {
                    timestamp_epoch_secs: now,
                    level: EventLevel::Error,
                    category: "reload",
                    message: format!("reload rejected: {err}"),
                });
                return Err(err);
            }
        };

        let (effective_router, effective_gens) = if current.secondary_snapshots.is_empty() {
            (candidate.router, candidate.zone_generations)
        } else {
            match apply_secondary_snapshots(
                &candidate.router,
                &candidate.zone_generations,
                cfg,
                &current.secondary_snapshots,
            ) {
                Ok((router, gens)) => (Arc::new(router), gens),
                Err(err) => {
                    self.metrics.record_zone_reload(false);
                    let _ = self.events.push(OperationalEvent {
                        timestamp_epoch_secs: now,
                        level: EventLevel::Error,
                        category: "reload",
                        message: format!("reload rejected: {err}"),
                    });
                    return Err(err);
                }
            }
        };
        let (
            effective_router,
            effective_gens,
            effective_states,
            next_dynamic,
            effective_inlined,
            pending_dyn_writes,
        ) = if current.dynamic_snapshots.is_empty() {
            (
                effective_router,
                effective_gens,
                candidate.zone_states,
                BTreeMap::new(),
                candidate.inlined_zones,
                Vec::new(),
            )
        } else {
            match apply_dynamic_snapshots_on_reload(
                &current.dynamic_snapshots,
                cfg,
                &effective_router,
                &effective_gens,
                &candidate.zone_states,
                &candidate.inlined_zones,
            ) {
                Ok((r, g, s, d, i, pending)) => (Arc::new(r), g, s, d, i, pending),
                Err(err) => {
                    self.publisher
                        .record_reload_error(now, format!("reload rejected: {err}"));
                    return Err(err);
                }
            }
        };
        let zone_count = effective_gens.len();
        let compiled_profiles: Arc<[ClientProfile]> = Arc::from(candidate.profiles.as_slice());
        let (pipeline, next_caches) = match build_pipeline(
            cfg,
            Arc::clone(&effective_router),
            candidate.profiles,
            Arc::clone(&self.decision_log),
            &current.resolver_caches,
        ) {
            Ok(p) => p,
            Err(err) => {
                self.publisher
                    .record_reload_error(now, format!("reload rejected: {err}"));
                return Err(err);
            }
        };

        // Two-phase TLS certificate reload: prepare ALL certs before committing any listener.
        let prepared_dot = if self.dot_server.is_some()
            && let Some(cert) = load_dot_cert(cfg)?
        {
            match RunningDotServer::prepare_cert(&cert) {
                Ok(p) => Some(p),
                Err(err) => {
                    self.publisher.record_reload_error(
                        now,
                        format!("DoT certificate reload rejected: {err}"),
                    );
                    return Err(ServerError::ConfigValidation(format!(
                        "DoT certificate reload failed: {err}"
                    )));
                }
            }
        } else {
            None
        };
        let prepared_doh = if let Some(ref doh) = self.doh_server
            && let Some(cert) = load_doh_cert(cfg)?
        {
            match doh.prepare_cert(&cert) {
                Ok(p) => Some(p),
                Err(err) => {
                    self.publisher.record_reload_error(
                        now,
                        format!("DoH certificate reload rejected: {err}"),
                    );
                    return Err(ServerError::ConfigValidation(format!(
                        "DoH certificate reload failed: {err}"
                    )));
                }
            }
        } else {
            None
        };

        // Flush deferred durable dynamic writes ONLY after pipeline and TLS prepare succeed.
        for (path, content) in pending_dyn_writes {
            if let Err(err) = write_text_atomic_durable(&path, &content) {
                self.publisher
                    .record_reload_error(now, format!("dynamic zone persistence failed: {err}"));
                return Err(ServerError::Io(err));
            }
        }

        // Phase 2 (infallible): commit prepared TLS certs and snapshot together.
        if let Some(ref dot) = self.dot_server
            && let Some(p) = prepared_dot
        {
            dot.commit_prepared(p);
        }
        if let Some(ref doh) = self.doh_server
            && let Some(p) = prepared_doh
        {
            doh.commit_prepared(p);
        }

        let next_expired_secondary: ExpiredSecondarySet = current
            .expired_secondary_zones
            .iter()
            .filter(|(v, origin)| {
                cfg.secondary_zones
                    .iter()
                    .any(|sz| sz.view == *v && sz.origin == *origin)
            })
            .cloned()
            .collect();
        let next_snapshot = ServingSnapshot {
            revision: 0,
            publication_revision: 0,
            content_revision: 0,
            published_at_epoch_secs: now,
            config: Arc::new(cfg.clone()),
            router: effective_router,
            zone_generations: Arc::new(effective_gens),
            zone_states: Arc::new(effective_states),
            pipeline,
            resolver_caches: next_caches,
            secondary_snapshots: Arc::clone(&current.secondary_snapshots),
            expired_secondary_zones: Arc::new(next_expired_secondary),
            dynamic_snapshots: Arc::new(next_dynamic),
            compiled_profiles,
            inlined_zones: Arc::new(effective_inlined),
            inlined_rpz: Arc::new(candidate.inlined_rpz),
        };
        let committed = self.publisher.commit_new_content_locked(
            &publish_guard,
            current,
            next_snapshot,
            now,
            zone_count,
            true,
            true,
            "reload",
            format!("reloaded {zone_count} zone(s)"),
        );
        Ok(committed)
    }

    /// Re-validates all zones from `cfg` before atomically swapping the active serving snapshot.
    ///
    /// Rejects any change to startup-only fields (listeners, limits, timeouts, observability, or
    /// schema version) with [`ServerError::RestartRequired`]. On any error, records the reload
    /// error, enqueues an error event, and preserves the prior active snapshot and config
    /// completely untouched.
    pub fn reload_from_config(&self, cfg: &ResolvedConfig) -> Result<(), ServerError> {
        self.reload_from_config_cas(cfg, None).map(|_| ())
    }

    /// Restores the previously active config, router, and zone generations under a new monotonic
    /// revision number while saving the current snapshot as the next rollback target.
    pub fn rollback(&self) -> Result<Arc<ServingSnapshot>, ServerError> {
        let publish_guard = self.publisher.lock();
        let current = self.publisher.active_snapshot();
        let Some(prev) = self.publisher.peek_previous_locked(&publish_guard) else {
            return Err(ServerError::NoPreviousRevision);
        };

        let now = current_epoch_secs();
        let auto_bump = current.config.rollback_serial_policy == RollbackSerialPolicy::AutoBump
            || prev.config.rollback_serial_policy == RollbackSerialPolicy::AutoBump;

        let restored = if auto_bump {
            let mut next_states = prev.zone_states.as_ref().clone();
            let mut next_gens = prev.zone_generations.as_ref().clone();
            let mut next_inlined_zones = prev.inlined_zones.as_ref().clone();
            let mut bumped_any = false;

            for view_cfg in &prev.config.views {
                for zone_entry in &view_cfg.zones {
                    let key = (
                        view_cfg.name.clone(),
                        zone_entry.origin.clone(),
                        zone_entry.class,
                    );
                    let Some(active_entry) = current.zone_states.get(&key) else {
                        continue;
                    };
                    let Some(prev_entry) = prev.zone_states.get(&key) else {
                        continue;
                    };
                    if prev_entry
                        .generation
                        .serial
                        .rfc1982_cmp(active_entry.generation.serial)
                        == Some(std::cmp::Ordering::Greater)
                    {
                        continue;
                    }
                    let bumped_serial =
                        Serial::new(active_entry.generation.serial.to_u32().wrapping_add(1));
                    let bumped_gen = ZoneGeneration::new(
                        active_entry.generation.id.saturating_add(1),
                        bumped_serial,
                        now,
                    );
                    let bumped_snap = prev_entry
                        .snapshot
                        .with_soa_serial(bumped_serial, bumped_gen)
                        .map_err(|err| ServerError::ZoneLoad {
                            path: zone_entry.file.clone(),
                            message: err.to_string(),
                        })?;
                    let bumped_text = rewrite_zone_soa_serial(
                        &prev_entry.content,
                        &zone_entry.origin,
                        zone_entry.class,
                        bumped_serial,
                    )?;
                    let bundle_key = normalize_bundle_key(&zone_entry.file);
                    next_inlined_zones.insert(bundle_key, bumped_text.clone());
                    next_gens.insert(key.clone(), bumped_gen);
                    next_states.insert(
                        key,
                        CompiledZoneState {
                            content: Arc::<str>::from(bumped_text),
                            generation: bumped_gen,
                            snapshot: bumped_snap,
                        },
                    );
                    bumped_any = true;
                }
            }

            if bumped_any {
                let candidate = compile_candidate_from_source(
                    &prev.config,
                    Some(&next_states),
                    now,
                    CompilationSource::Embedded {
                        zones: &next_inlined_zones,
                        rpz: prev.inlined_rpz.as_ref(),
                    },
                )?;
                let (effective_router, effective_gens) = if current.secondary_snapshots.is_empty() {
                    (candidate.router, next_gens)
                } else {
                    let (router, gens) = apply_secondary_snapshots(
                        &candidate.router,
                        &next_gens,
                        &prev.config,
                        &current.secondary_snapshots,
                    )?;
                    (Arc::new(router), gens)
                };
                let compiled_profiles: Arc<[ClientProfile]> =
                    Arc::from(candidate.profiles.as_slice());
                let (pipeline, next_caches) = build_pipeline(
                    &prev.config,
                    Arc::clone(&effective_router),
                    candidate.profiles,
                    Arc::clone(&self.decision_log),
                    &prev.resolver_caches,
                )?;
                ServingSnapshot {
                    revision: 0,
                    publication_revision: 0,
                    content_revision: prev.content_revision,
                    published_at_epoch_secs: now,
                    config: Arc::clone(&prev.config),
                    router: effective_router,
                    zone_generations: Arc::new(effective_gens),
                    zone_states: Arc::new(next_states),
                    pipeline,
                    resolver_caches: next_caches,
                    secondary_snapshots: Arc::clone(&current.secondary_snapshots),
                    expired_secondary_zones: Arc::clone(&current.expired_secondary_zones),
                    dynamic_snapshots: Arc::clone(&prev.dynamic_snapshots),
                    compiled_profiles,
                    inlined_zones: Arc::new(next_inlined_zones),
                    inlined_rpz: Arc::clone(&prev.inlined_rpz),
                }
            } else {
                let (effective_router, effective_gens, pipeline, next_caches) =
                    if current.secondary_snapshots.is_empty() {
                        (
                            Arc::clone(&prev.router),
                            Arc::clone(&prev.zone_generations),
                            prev.pipeline.clone(),
                            prev.resolver_caches.clone(),
                        )
                    } else {
                        let (r, g) = apply_secondary_snapshots(
                            &prev.router,
                            &prev.zone_generations,
                            &prev.config,
                            &current.secondary_snapshots,
                        )?;
                        let r = Arc::new(r);
                        let (p, c) = if prev.pipeline.is_some() {
                            build_pipeline(
                                &prev.config,
                                Arc::clone(&r),
                                prev.compiled_profiles.to_vec(),
                                Arc::clone(&self.decision_log),
                                &prev.resolver_caches,
                            )?
                        } else {
                            (None, prev.resolver_caches.clone())
                        };
                        (r, Arc::new(g), p, c)
                    };
                ServingSnapshot {
                    revision: 0,
                    publication_revision: 0,
                    content_revision: prev.content_revision,
                    published_at_epoch_secs: now,
                    config: Arc::clone(&prev.config),
                    router: effective_router,
                    zone_generations: effective_gens,
                    zone_states: Arc::clone(&prev.zone_states),
                    pipeline,
                    resolver_caches: next_caches,
                    secondary_snapshots: Arc::clone(&current.secondary_snapshots),
                    expired_secondary_zones: Arc::clone(&current.expired_secondary_zones),
                    dynamic_snapshots: Arc::clone(&prev.dynamic_snapshots),
                    compiled_profiles: Arc::clone(&prev.compiled_profiles),
                    inlined_zones: Arc::clone(&prev.inlined_zones),
                    inlined_rpz: Arc::clone(&prev.inlined_rpz),
                }
            }
        } else {
            let (effective_router, effective_gens, pipeline, next_caches) =
                if current.secondary_snapshots.is_empty() {
                    (
                        Arc::clone(&prev.router),
                        Arc::clone(&prev.zone_generations),
                        prev.pipeline.clone(),
                        prev.resolver_caches.clone(),
                    )
                } else {
                    let (r, g) = apply_secondary_snapshots(
                        &prev.router,
                        &prev.zone_generations,
                        &prev.config,
                        &current.secondary_snapshots,
                    )?;
                    let r = Arc::new(r);
                    let (p, c) = if prev.pipeline.is_some() {
                        build_pipeline(
                            &prev.config,
                            Arc::clone(&r),
                            prev.compiled_profiles.to_vec(),
                            Arc::clone(&self.decision_log),
                            &prev.resolver_caches,
                        )?
                    } else {
                        (None, prev.resolver_caches.clone())
                    };
                    (r, Arc::new(g), p, c)
                };
            ServingSnapshot {
                revision: 0,
                publication_revision: 0,
                content_revision: prev.content_revision,
                published_at_epoch_secs: now,
                config: Arc::clone(&prev.config),
                router: effective_router,
                zone_generations: effective_gens,
                zone_states: Arc::clone(&prev.zone_states),
                pipeline,
                resolver_caches: next_caches,
                secondary_snapshots: Arc::clone(&current.secondary_snapshots),
                expired_secondary_zones: Arc::clone(&current.expired_secondary_zones),
                dynamic_snapshots: Arc::clone(&prev.dynamic_snapshots),
                compiled_profiles: Arc::clone(&prev.compiled_profiles),
                inlined_zones: Arc::clone(&prev.inlined_zones),
                inlined_rpz: Arc::clone(&prev.inlined_rpz),
            }
        };
        let zone_count = restored.zone_generations.len();
        if let Some(ref dyn_dir) = restored.config.effective_dynamic_state_dir()
            && let Err(err) = sync_dynamic_files_on_rollback(
                dyn_dir,
                &current.dynamic_snapshots,
                &restored.dynamic_snapshots,
            )
        {
            self.publisher.record_reload_error(
                now,
                format!("rollback dynamic zone persistence failed: {err}"),
            );
            return Err(ServerError::Io(err));
        }
        let committed = self.publisher.commit_rollback_locked(
            &publish_guard,
            current,
            restored,
            prev.content_revision,
            prev.revision,
            now,
            zone_count,
        );
        Ok(committed)
    }

    /// Returns the current [`ReadinessState`].
    #[must_use]
    pub fn readiness(&self) -> ReadinessState {
        ReadinessState::from_u8(self.readiness.load(Ordering::Acquire))
    }

    /// Returns an immutable snapshot of the runtime's [`MetricsRegistry`].
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Renders the runtime's current metrics in Prometheus text exposition format.
    #[must_use]
    pub fn prometheus_metrics(&self) -> String {
        render_prometheus(&self.metrics.snapshot())
    }

    /// Returns a reference to the runtime's bounded operational event queue.
    #[must_use]
    pub const fn events(&self) -> &Arc<BoundedEventQueue> {
        &self.events
    }

    /// Returns a reference to the runtime's bounded policy/routing [`DecisionLog`].
    #[must_use]
    pub const fn decision_log(&self) -> &Arc<DecisionLog> {
        &self.decision_log
    }

    /// Returns the bound local HTTP operational endpoint address, when configured.
    #[must_use]
    pub fn admin_http_addr(&self) -> Option<SocketAddr> {
        self.admin_http.as_ref().map(RunningAdminHttp::local_addr)
    }

    /// Returns the bound local UDP socket addresses.
    #[must_use]
    pub fn local_udp_addrs(&self) -> &[SocketAddr] {
        self.server.local_udp_addrs()
    }

    /// Returns the bound local TCP listener addresses.
    #[must_use]
    pub fn local_tcp_addrs(&self) -> &[SocketAddr] {
        self.server.local_tcp_addrs()
    }

    /// Returns `true` when a previous snapshot is available for [`Self::rollback`].
    #[must_use]
    pub fn has_previous_snapshot(&self) -> bool {
        self.publisher.has_previous()
    }

    /// Returns the actual bound DNS-over-TLS socket addresses (empty when DoT is disabled).
    #[must_use]
    pub fn local_dot_addrs(&self) -> &[SocketAddr] {
        self.dot_server
            .as_ref()
            .map_or(&[], RunningDotServer::local_addrs)
    }

    /// Returns the actual bound DNS-over-HTTPS socket address (`None` when DoH is disabled).
    #[must_use]
    pub fn local_doh_addr(&self) -> Option<SocketAddr> {
        self.doh_server.as_ref().map(RunningDohServer::local_addr)
    }

    /// Atomically reloads the TLS certificate on the running DoH listener, if TLS is enabled.
    pub fn reload_doh_cert(&self, cert: &TlsServerCertConfig) -> Result<(), ServerError> {
        let Some(ref doh) = self.doh_server else {
            return Err(ServerError::ConfigValidation(String::from(
                "DoH listener is not enabled",
            )));
        };
        doh.reload_cert(cert).map_err(|err| {
            ServerError::ConfigValidation(format!("DoH certificate reload failed: {err}"))
        })
    }

    /// Transitions readiness to [`ReadinessState::Draining`], signals shutdown, and waits for all
    /// listener and connection tasks to exit cleanly.
    pub async fn shutdown(self) {
        self.readiness
            .store(ReadinessState::Draining as u8, Ordering::Release);
        if let Some(tx) = self.secondary_shutdown_tx {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.secondary_handle {
            handle.shutdown().await;
        }
        if let Some(http) = self.admin_http {
            http.shutdown().await;
        }
        if let Some(doh) = self.doh_server {
            doh.shutdown().await;
        }
        if let Some(dot) = self.dot_server {
            dot.shutdown().await;
        }
        self.server.shutdown().await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use dnsr_net::{Client, ClientConfig, QueryMode};
    use dnsr_proto::{
        MessageView, Name, RDataRef, RecordClass, RecordType, ResourceLimits, ResponseCode,
    };

    use super::*;
    use crate::config::{
        CONFIG_SCHEMA_VERSION, ReloadClass, diff_configs, dry_run_validate, load_config,
        parse_config_str,
    };

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn create() -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("dnsr-server-test-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let full = self.path.join(name);
            std::fs::write(&full, contents).unwrap();
            full
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn zone_text(serial: u32, ip: &str) -> String {
        format!(
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hostmaster.example.my. {serial} 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             www IN A {ip}\n"
        )
    }

    #[test]
    fn config_parsing_validation_diff_and_dry_run() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.1"));
        dir.write("broken.zone", "$TTL 300\nwww IN A 192.0.2.1\n");

        let cfg_text = format!(
            "schema_version = {CONFIG_SCHEMA_VERSION}\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             tcp = [\"127.0.0.1:0\"]\n\
             [observability]\n\
             enabled = true\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"example.zone\"\n"
        );
        let cfg_path = dir.write("dnsrd.toml", &cfg_text);
        let resolved = load_config(&cfg_path).unwrap();
        assert_eq!(resolved.views.len(), 1);
        assert!(resolved.views[0].zones[0].file.is_absolute());
        assert_eq!(resolved.views[0].zones[0].class, RecordClass::IN);

        let (_router, count) = dry_run_validate(&resolved).unwrap();
        assert_eq!(count, 1);

        // Diff detects identical vs modified view.
        assert!(diff_configs(&resolved, &resolved).is_empty());
        let mut modified = resolved.clone();
        modified.listeners.max_in_flight = 512;
        modified.views[0].zones[0].file = dir.path().join("other.zone");
        let diff = diff_configs(&resolved, &modified);
        assert!(diff.limits_changed);
        assert!(diff.requires_restart());
        assert_eq!(diff.classification(), ReloadClass::RestartRequired);
        assert_eq!(diff.views_modified, vec!["default"]);

        // Rejects unknown field and wrong schema_version.
        assert!(matches!(
            parse_config_str(
                "schema_version = 1\nbogus = true\n[listeners]\n",
                dir.path()
            ),
            Err(ServerError::ConfigParse(_))
        ));
        assert!(matches!(
            parse_config_str("schema_version = 99\n[listeners]\n", dir.path()),
            Err(ServerError::ConfigValidation(_))
        ));

        // Dry-run rejects broken zone without panic.
        let bad_cfg = parse_config_str(
            "schema_version = 1\n\
             [listeners]\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"broken.zone\"\n",
            dir.path(),
        )
        .unwrap();
        assert!(matches!(
            dry_run_validate(&bad_cfg),
            Err(ServerError::ZoneLoad { .. })
        ));
    }

    #[tokio::test]
    async fn runtime_serves_udp_tcp_records_metrics_and_reloads_atomically() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.10"));
        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[observability]
enabled = true
event_queue_capacity = 16
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg_path = dir.write("dnsrd.toml", cfg_text);
        let cfg = load_config(&cfg_path).unwrap();
        let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
        assert_eq!(runtime.readiness(), ReadinessState::Ready);

        let udp_addr = runtime.local_udp_addrs()[0];
        let tcp_addr = runtime.local_tcp_addrs()[0];

        let mut ucfg = ClientConfig::new(udp_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);
        let uresp = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let uview = MessageView::parse(&uresp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            uview.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        let mut tcfg = ClientConfig::new(tcp_addr);
        tcfg.mode = QueryMode::TcpOnly;
        let tclient = Client::new(tcfg);
        let tresp = tclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let tview = MessageView::parse(&tresp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            tview.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        // Metrics recorded directly by RuntimeHandler.
        let snap = runtime.metrics();
        assert_eq!(snap.queries_total, 2);
        assert_eq!(snap.udp_queries, 1);
        assert_eq!(snap.tcp_queries, 1);
        assert_eq!(snap.latency_count, 2);
        assert!(
            runtime
                .prometheus_metrics()
                .contains("dnsr_queries_total 2\n")
        );

        // Failed reload preserves old IP and increments zone_reload_errors_total.
        dir.write("example.zone", "$TTL 300\nwww IN A 192.0.2.20\n");
        assert!(runtime.reload_from_config(&cfg).is_err());
        assert_eq!(runtime.metrics().zone_reload_errors_total, 1);
        let after_fail = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let af_view = MessageView::parse(&after_fail.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            af_view.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        // Successful reload swaps IP atomically.
        dir.write("example.zone", &zone_text(2, "192.0.2.99"));
        runtime.reload_from_config(&cfg).unwrap();
        assert_eq!(runtime.metrics().zone_reloads_total, 2);
        let after_ok = tclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let ao_view = MessageView::parse(&after_ok.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            ao_view.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 99))
        );

        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn reload_rejects_restart_required_changes_and_preserves_active_runtime() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.10"));
        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[observability]
enabled = true
event_queue_capacity = 16
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg_path = dir.write("dnsrd.toml", cfg_text);
        let base_cfg = load_config(&cfg_path).unwrap();
        let runtime = DnsRuntime::start(base_cfg.clone()).await.unwrap();
        let udp_addr = runtime.local_udp_addrs()[0];

        let mut ucfg = ClientConfig::new(udp_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);

        // 1. Removing a UDP listener must fail with RestartRequired and keep serving.
        let mut no_udp = base_cfg.clone();
        no_udp.listeners.udp.clear();
        let err = runtime.reload_from_config(&no_udp).unwrap_err();
        assert!(
            matches!(
                err,
                ServerError::RestartRequired { ref fields } if fields.contains(&"listeners.udp")
            ),
            "expected RestartRequired containing listeners.udp, got {err:?}"
        );
        assert_eq!(
            runtime.active_config().listeners.udp,
            base_cfg.listeners.udp
        );
        assert_eq!(runtime.metrics().zone_reload_errors_total, 1);

        let resp = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            view.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        // 2. Modifying connection limits fails with RestartRequired.
        let mut changed_limits = base_cfg.clone();
        changed_limits.listeners.max_in_flight = 256;
        assert!(matches!(
            runtime.reload_from_config(&changed_limits),
            Err(ServerError::RestartRequired { ref fields })
                if fields.contains(&"listeners.max_in_flight")
        ));
        assert_eq!(
            runtime.active_config().listeners.max_in_flight,
            base_cfg.listeners.max_in_flight
        );

        // 3. Modifying timeouts fails with RestartRequired.
        let mut changed_timeout = base_cfg.clone();
        changed_timeout.listeners.tcp_idle_timeout_ms = 2_000;
        assert!(matches!(
            runtime.reload_from_config(&changed_timeout),
            Err(ServerError::RestartRequired { ref fields })
                if fields.contains(&"listeners.tcp_idle_timeout_ms")
        ));
        assert_eq!(
            runtime.active_config().listeners.tcp_idle_timeout_ms,
            base_cfg.listeners.tcp_idle_timeout_ms
        );

        // 4. Modifying observability fails with RestartRequired.
        let mut changed_obs = base_cfg.clone();
        changed_obs.observability.enabled = false;
        assert!(matches!(
            runtime.reload_from_config(&changed_obs),
            Err(ServerError::RestartRequired { ref fields })
                if fields.contains(&"observability.enabled")
        ));
        assert!(runtime.active_config().observability.enabled);
        assert_eq!(runtime.metrics().zone_reload_errors_total, 4);

        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn reload_reorders_views_and_updates_zones_and_active_config() {
        let dir = TempDirGuard::create();
        dir.write("v1.zone", &zone_text(1, "192.0.2.1"));
        dir.write("v2.zone", &zone_text(1, "192.0.2.2"));
        dir.write(
            "extra.zone",
            "$ORIGIN extra.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.extra.my. hm.extra.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.extra.my.\n\
             app IN A 192.0.2.55\n",
        );

        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[[views]]
name = \"first\"
match_clients = [\"127.0.0.0/8\"]
[[views.zones]]
origin = \"example.my.\"
file = \"v1.zone\"
[[views]]
name = \"second\"
match_clients = [\"127.0.0.0/8\"]
[[views.zones]]
origin = \"example.my.\"
file = \"v2.zone\"
";
        let cfg = parse_config_str(cfg_text, dir.path()).unwrap();
        let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
        let udp_addr = runtime.local_udp_addrs()[0];

        let mut ucfg = ClientConfig::new(udp_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);

        let r1 = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v1 = MessageView::parse(&r1.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v1.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 1))
        );

        // Reorder views: second now precedes first.
        let mut reordered = cfg.clone();
        reordered.views.swap(0, 1);
        let diff = diff_configs(&cfg, &reordered);
        assert!(diff.views_reordered);
        assert!(!diff.requires_restart());
        assert_eq!(diff.classification(), ReloadClass::HotReload);

        runtime.reload_from_config(&reordered).unwrap();
        assert_eq!(runtime.active_config().views[0].name, "second");

        let r2 = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v2 = MessageView::parse(&r2.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v2.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 2))
        );

        // Adding a zone to the active view hot-reloads and updates active_config.
        let mut with_extra = reordered.clone();
        with_extra.views[0]
            .zones
            .push(crate::config::ResolvedZoneEntry {
                origin: Name::from_presentation("extra.my.").unwrap(),
                file: dir.path().join("extra.zone"),
                class: RecordClass::IN,
            });
        runtime.reload_from_config(&with_extra).unwrap();
        assert_eq!(runtime.active_config().views[0].zones.len(), 2);

        let r3 = uclient
            .query(
                &Name::from_presentation("app.extra.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v3 = MessageView::parse(&r3.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v3.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 55))
        );

        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn runtime_serves_tcp_axfr_and_reflects_hot_reload() {
        use dnsr_net::{TCP_LEN_PREFIX_BYTES, encode_tcp_frame, read_tcp_frame_len};
        use dnsr_proto::{HeaderFlags, MessageBuilder, Question, WireWriter};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.10"));
        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[observability]
enabled = true
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg_path = dir.write("dnsrd.toml", cfg_text);
        let cfg = load_config(&cfg_path).unwrap();
        let policy = AxfrServePolicy::new(vec!["127.0.0.1/32".parse().unwrap()], None);
        let runtime = DnsRuntime::start_with_axfr(cfg.clone(), Some(policy))
            .await
            .unwrap();
        let udp_addr = runtime.local_udp_addrs()[0];
        let tcp_addr = runtime.local_tcp_addrs()[0];

        // Helper to execute a raw TCP AXFR and return parsed SOA serial and A IP.
        async fn fetch_axfr_serial_and_ip(addr: SocketAddr) -> (u32, Ipv4Addr) {
            let mut qbuf = vec![0u8; 512];
            let mut qb = MessageBuilder::new(
                WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
                0x2222,
                HeaderFlags::query(false),
                false,
            )
            .unwrap();
            qb.push_question(&Question::new(
                Name::from_presentation("example.my.").unwrap(),
                RecordType::AXFR,
                RecordClass::IN,
            ))
            .unwrap();
            let qlen = qb.finish().unwrap();
            let mut frame = vec![0u8; qlen + TCP_LEN_PREFIX_BYTES];
            let flen =
                encode_tcp_frame(&qbuf[..qlen], &mut frame, &TransportLimits::DEFAULT).unwrap();

            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(&frame[..flen]).await.unwrap();
            stream.flush().await.unwrap();

            let mut prefix = [0u8; TCP_LEN_PREFIX_BYTES];
            stream.read_exact(&mut prefix).await.unwrap();
            let rlen = read_tcp_frame_len(prefix, &TransportLimits::DEFAULT).unwrap();
            let mut body = vec![0u8; rlen];
            stream.read_exact(&mut body).await.unwrap();
            let view = MessageView::parse(&body, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
            let mut soa_serials = Vec::new();
            let mut found_ip = None;
            for rr in view.answers() {
                match rr.rdata() {
                    dnsr_proto::RDataRef::SOA(soa) => soa_serials.push(soa.serial().to_u32()),
                    dnsr_proto::RDataRef::A(ip) => found_ip = Some(ip),
                    _ => {}
                }
            }
            assert_eq!(soa_serials.len(), 2);
            assert_eq!(soa_serials[0], soa_serials[1]);
            (soa_serials[0], found_ip.unwrap())
        }

        // Ordinary UDP query still works alongside AXFR.
        let mut ucfg = ClientConfig::new(udp_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);
        let uresp = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let uview = MessageView::parse(&uresp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            uview.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        assert_eq!(
            fetch_axfr_serial_and_ip(tcp_addr).await,
            (1, Ipv4Addr::new(192, 0, 2, 10))
        );

        // Hot reload zone and confirm AXFR serves the new generation immediately.
        dir.write("example.zone", &zone_text(2, "192.0.2.99"));
        runtime.reload_from_config(&cfg).unwrap();
        assert_eq!(
            fetch_axfr_serial_and_ip(tcp_addr).await,
            (2, Ipv4Addr::new(192, 0, 2, 99))
        );

        assert_eq!(runtime.metrics().queries_total, 3);
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn snapshot_revision_zone_generations_cas_rollback_and_event_timestamps() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(10, "192.0.2.10"));
        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[observability]
enabled = true
event_queue_capacity = 32
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg_path = dir.write("dnsrd.toml", cfg_text);
        let cfg = load_config(&cfg_path).unwrap();
        let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();

        let zone_key = (
            String::from("default"),
            Name::from_presentation("example.my.").unwrap(),
            RecordClass::IN,
        );

        // Initial snapshot starts at revision 1, zone generation 1, and non-zero epoch timestamp.
        let s1 = runtime.active_snapshot();
        assert_eq!(runtime.revision(), 1);
        assert_eq!(s1.revision, 1);
        assert!(s1.published_at_epoch_secs > 0);
        let g1 = s1.zone_generations.get(&zone_key).copied().unwrap();
        assert_eq!(g1.id, 1);
        assert_eq!(g1.serial.to_u32(), 10);
        assert!(g1.timestamp_epoch_secs > 0);

        // Rollback before any reload fails cleanly with NoPreviousRevision.
        assert!(matches!(
            runtime.rollback(),
            Err(ServerError::NoPreviousRevision)
        ));

        // CAS mismatch leaves active snapshot and revision untouched.
        dir.write("example.zone", &zone_text(11, "192.0.2.11"));
        assert!(matches!(
            runtime.reload_from_config_cas(&cfg, Some(99)),
            Err(ServerError::RevisionConflict {
                expected: 99,
                actual: 1
            })
        ));
        assert_eq!(runtime.revision(), 1);
        assert_eq!(
            runtime
                .active_snapshot()
                .zone_generations
                .get(&zone_key)
                .unwrap()
                .id,
            1
        );

        // Matching CAS reload advances revision and zone generation atomically.
        let s2 = runtime.reload_from_config_cas(&cfg, Some(1)).unwrap();
        assert_eq!(s2.revision, 2);
        assert_eq!(runtime.revision(), 2);
        assert!(s2.published_at_epoch_secs >= s1.published_at_epoch_secs);
        let g2 = s2.zone_generations.get(&zone_key).copied().unwrap();
        assert_eq!(g2.id, 2);
        assert_eq!(g2.serial.to_u32(), 11);
        assert!(g2.timestamp_epoch_secs >= g1.timestamp_epoch_secs);

        let udp_addr = runtime.local_udp_addrs()[0];
        let mut ucfg = ClientConfig::new(udp_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);

        let r2 = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v2 = MessageView::parse(&r2.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v2.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 11))
        );

        // Rollback restores prior zone data and generation under a new monotonic revision.
        let s3 = runtime.rollback().unwrap();
        assert_eq!(s3.revision, 3);
        assert_eq!(runtime.revision(), 3);
        assert!(s3.published_at_epoch_secs >= s2.published_at_epoch_secs);
        let g3 = s3.zone_generations.get(&zone_key).copied().unwrap();
        assert_eq!(g3.id, 1);
        assert_eq!(g3.serial.to_u32(), 10);

        let r3 = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v3 = MessageView::parse(&r3.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v3.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        // Every recorded operational event carries a real non-zero timestamp.
        let events = runtime.events().drain();
        assert!(events.len() >= 4);
        assert!(events.iter().all(|ev| ev.timestamp_epoch_secs > 0));

        runtime.shutdown().await;
    }

    #[test]
    fn config_rejects_shadowed_and_unknown_default_profiles() {
        let dir = TempDirGuard::create();
        let shadowed = "\
schema_version = 1
[listeners]
[[profiles]]
name = \"corp\"
networks = [\"10.0.0.0/16\"]
[[profiles]]
name = \"branch\"
networks = [\"10.0.1.0/24\"]
";
        assert!(matches!(
            parse_config_str(shadowed, dir.path()),
            Err(ServerError::ConfigValidation(msg)) if msg.contains("shadowed")
        ));

        let bad_default = "\
schema_version = 1
[listeners]
[access_control]
default_profile = \"missing\"
[[profiles]]
name = \"corp\"
networks = [\"10.0.0.0/16\"]
";
        assert!(matches!(
            parse_config_str(bad_default, dir.path()),
            Err(ServerError::ConfigValidation(msg)) if msg.contains("default_profile")
        ));
    }

    #[tokio::test]
    async fn unchanged_zone_reuses_snapshot_and_rollback_restores_content_revision() {
        let dir = TempDirGuard::create();
        dir.write("z1.zone", &zone_text(1, "192.0.2.1"));
        dir.write(
            "z2.zone",
            "$ORIGIN second.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.second.my. hm.second.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.second.my.\n\
             www IN A 192.0.2.2\n",
        );
        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"z1.zone\"
[[views.zones]]
origin = \"second.my.\"
file = \"z2.zone\"
";
        let cfg = parse_config_str(cfg_text, dir.path()).unwrap();
        let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();

        let k1 = (
            String::from("default"),
            Name::from_presentation("example.my.").unwrap(),
            RecordClass::IN,
        );
        let k2 = (
            String::from("default"),
            Name::from_presentation("second.my.").unwrap(),
            RecordClass::IN,
        );

        let s1 = runtime.active_snapshot();
        assert_eq!(s1.publication_revision, 1);
        assert_eq!(s1.content_revision, 1);

        // Edit only z2.zone; z1.zone must keep its exact Arc<ZoneSnapshot> and generation 1.
        dir.write(
            "z2.zone",
            "$ORIGIN second.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.second.my. hm.second.my. 2 3600 900 1209600 300\n\
             @ IN NS ns1.second.my.\n\
             www IN A 192.0.2.22\n",
        );
        let s2 = runtime.reload_from_config_cas(&cfg, Some(1)).unwrap();
        assert_eq!(s2.publication_revision, 2);
        assert_eq!(s2.content_revision, 2);

        let z1_s1 = s1.zone_states.get(&k1).unwrap();
        let z1_s2 = s2.zone_states.get(&k1).unwrap();
        assert!(Arc::ptr_eq(&z1_s1.snapshot, &z1_s2.snapshot));
        assert_eq!(z1_s2.generation.id, 1);

        let z2_s1 = s1.zone_states.get(&k2).unwrap();
        let z2_s2 = s2.zone_states.get(&k2).unwrap();
        assert!(!Arc::ptr_eq(&z2_s1.snapshot, &z2_s2.snapshot));
        assert_eq!(z2_s2.generation.id, 2);

        // Rollback bumps publication_revision (2 -> 3) while restoring content_revision (2 -> 1).
        let s3 = runtime.rollback().unwrap();
        assert_eq!(s3.publication_revision, 3);
        assert_eq!(s3.content_revision, 1);
        assert_eq!(runtime.publication_revision(), 3);
        assert_eq!(runtime.content_revision(), 1);

        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn warm_resolver_cache_survives_policy_reload_after_upstream_shutdown() {
        use dnsr_proto::{HeaderFlags, MessageBuilder, RData, Ttl, WireWriter};
        use tokio::net::UdpSocket;

        let dir = TempDirGuard::create();
        dir.write("campus.zone", &zone_text(1, "192.0.2.10"));

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut out = [0u8; 512];
            let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
            let qv = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
            let q = qv.questions().next().unwrap().to_owned_question();
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                qv.header().id,
                HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR),
                true,
            )
            .unwrap();
            b.push_question(&q).unwrap();
            let _ = b
                .try_push_answer(&dnsr_proto::ResourceRecord::new(
                    q.qname,
                    RecordClass::IN,
                    Ttl::from_wire(300),
                    RData::A(Ipv4Addr::new(203, 0, 113, 55)),
                ))
                .unwrap();
            let len = b.finish().unwrap();
            upstream.send_to(&out[..len], peer).await.unwrap();
            // Upstream drops immediately after answering the single priming query.
        });

        let cfg_v1 = format!(
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             [forwarding]\n\
             upstreams = [\"{upstream_addr}\"]\n\
             timeout_ms = 500\n\
             [[profiles]]\n\
             name = \"all\"\n\
             blocked_domains = [\"bad1.test.\"]\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"campus.zone\"\n"
        );
        let parsed_v1 = parse_config_str(&cfg_v1, dir.path()).unwrap();
        let runtime = DnsRuntime::start(parsed_v1).await.unwrap();
        let udp_addr = runtime.local_udp_addrs()[0];

        let mut ccfg = ClientConfig::new(udp_addr);
        ccfg.mode = QueryMode::UdpOnly;
        let client = Client::new(ccfg);

        // Prime cache while upstream is live.
        let r1 = client
            .query(
                &Name::from_presentation("cached.external.test.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v1 = MessageView::parse(&r1.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v1.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(203, 0, 113, 55))
        );
        upstream_task.await.unwrap(); // Upstream is now completely shut down.

        // Policy-only hot reload must preserve warm resolver cache.
        let cfg_v2 = cfg_v1.replace("bad1.test.", "bad2.test.");
        let parsed_v2 = parse_config_str(&cfg_v2, dir.path()).unwrap();
        runtime.reload_from_config(&parsed_v2).unwrap();
        assert_eq!(runtime.publication_revision(), 2);

        // Same forwarded domain still resolves from the warm preserved cache!
        let r2 = client
            .query(
                &Name::from_presentation("cached.external.test.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v2 = MessageView::parse(&r2.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v2.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(203, 0, 113, 55))
        );

        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn access_control_auth_only_unmatched_refuse_pipeline_mode_and_healthz_revisions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.40"));

        // 1. Authoritative-only config with permitted_authoritative_clients MUST activate async
        //    pipeline and refuse clients outside the allowlist (never fail open).
        let auth_acl_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
admin_http = \"127.0.0.1:0\"
[access_control]
permitted_authoritative_clients = [\"10.99.0.0/16\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let auth_acl_cfg = parse_config_str(auth_acl_toml, dir.path()).unwrap();
        assert!(auth_acl_cfg.uses_async_pipeline());
        let rt_acl = DnsRuntime::start(auth_acl_cfg.clone()).await.unwrap();
        assert!(rt_acl.active_snapshot().pipeline.is_some());

        let mut ccfg = ClientConfig::new(rt_acl.local_udp_addrs()[0]);
        ccfg.mode = QueryMode::UdpOnly;
        let client = Client::new(ccfg);
        let denied = client
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let denied_view = MessageView::parse(&denied.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(denied_view.header().flags.rcode(), ResponseCode::REFUSED);

        // Trigger a reload and confirm GET /healthz reports publication_revision and content_revision.
        let _ = rt_acl
            .reload_from_config_cas(&auth_acl_cfg, Some(1))
            .unwrap();
        let _ = rt_acl.rollback().unwrap();
        let http_addr = rt_acl.admin_http_addr().unwrap();
        let mut stream = TcpStream::connect(http_addr).await.unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("\"publication_revision\":3"));
        assert!(resp.contains("\"content_revision\":1"));
        rt_acl.shutdown().await;

        // 2. Pure sync authoritative runtime rejects reload switching pipeline_mode false -> true.
        let sync_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let sync_cfg = parse_config_str(sync_toml, dir.path()).unwrap();
        assert!(!sync_cfg.uses_async_pipeline());
        let rt_sync = DnsRuntime::start(sync_cfg).await.unwrap();
        let err = rt_sync.reload_from_config(&auth_acl_cfg).unwrap_err();
        assert!(matches!(
            err,
            ServerError::RestartRequired { ref fields } if fields.contains(&"pipeline_mode")
        ));
        rt_sync.shutdown().await;

        // 3. UnmatchedClientPolicy::Refuse rejects unmatched clients on both local & external names.
        let refuse_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[access_control]
unmatched_client_policy = \"refuse\"
[[profiles]]
name = \"only-10\"
networks = [\"10.0.0.0/8\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let refuse_cfg = parse_config_str(refuse_toml, dir.path()).unwrap();
        let rt_ref = DnsRuntime::start(refuse_cfg).await.unwrap();
        let mut rcfg = ClientConfig::new(rt_ref.local_udp_addrs()[0]);
        rcfg.mode = QueryMode::UdpOnly;
        let rclient = Client::new(rcfg);
        let r_denied = rclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let r_view = MessageView::parse(&r_denied.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(r_view.header().flags.rcode(), ResponseCode::REFUSED);
        rt_ref.shutdown().await;
    }

    #[tokio::test]
    async fn rollback_restores_warm_resolver_cache_across_incompatible_forwarding_change() {
        use dnsr_proto::{HeaderFlags, MessageBuilder, RData, Ttl, WireWriter};
        use tokio::net::UdpSocket;

        let dir = TempDirGuard::create();
        dir.write("campus.zone", &zone_text(1, "192.0.2.10"));

        let up_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_a_addr = up_a.local_addr().unwrap();
        let up_a_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut out = [0u8; 512];
            let (n, peer) = up_a.recv_from(&mut buf).await.unwrap();
            let qv = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
            let q = qv.questions().next().unwrap().to_owned_question();
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                qv.header().id,
                HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR),
                true,
            )
            .unwrap();
            b.push_question(&q).unwrap();
            let _ = b
                .try_push_answer(&dnsr_proto::ResourceRecord::new(
                    q.qname,
                    RecordClass::IN,
                    Ttl::from_wire(300),
                    RData::A(Ipv4Addr::new(198, 51, 100, 11)),
                ))
                .unwrap();
            let len = b.finish().unwrap();
            up_a.send_to(&out[..len], peer).await.unwrap();
        });

        let up_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_b_addr = up_b.local_addr().unwrap();
        drop(up_b);

        let cfg_a_v1 = format!(
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             [forwarding]\n\
             upstreams = [\"{up_a_addr}\"]\n\
             timeout_ms = 500\n\
             cache_max_entries = 1024\n\
             [[profiles]]\n\
             name = \"all\"\n\
             blocked_domains = [\"b1.test.\"]\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"campus.zone\"\n"
        );
        let cfg_b = cfg_a_v1
            .replace(&up_a_addr.to_string(), &up_b_addr.to_string())
            .replace("cache_max_entries = 1024", "cache_max_entries = 2048");
        let cfg_a_v2 = cfg_a_v1.replace("b1.test.", "b2.test.");

        let rt = DnsRuntime::start(parse_config_str(&cfg_a_v1, dir.path()).unwrap())
            .await
            .unwrap();
        let mut ccfg = ClientConfig::new(rt.local_udp_addrs()[0]);
        ccfg.mode = QueryMode::UdpOnly;
        let client = Client::new(ccfg);

        // Rev 1: prime cache A, then drop upstream A.
        let r1 = client
            .query(
                &Name::from_presentation("persist.test.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        assert_eq!(
            MessageView::parse(&r1.wire, ResourceLimits::DEFAULT)
                .unwrap()
                .answers()
                .next()
                .unwrap()
                .rdata(),
            RDataRef::A(Ipv4Addr::new(198, 51, 100, 11))
        );
        up_a_task.await.unwrap();

        // Rev 2: incompatible forwarding change (cache B).
        let _ = rt
            .reload_from_config_cas(&parse_config_str(&cfg_b, dir.path()).unwrap(), Some(1))
            .unwrap();
        // Rollback -> Rev 3 restores Rev 1's snapshot AND its warm resolver_cache A.
        let _ = rt.rollback().unwrap();
        // Rev 4: policy-only reload on forwarding A must reuse restored cache A!
        let _ = rt
            .reload_from_config_cas(&parse_config_str(&cfg_a_v2, dir.path()).unwrap(), Some(3))
            .unwrap();

        let r4 = client
            .query(
                &Name::from_presentation("persist.test.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v4 = MessageView::parse(&r4.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v4.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(198, 51, 100, 11))
        );

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn privacy_controls_non_loopback_auth_requirement_diagnostics_403_and_redacted_debug() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.77"));

        // 1. Non-loopback admin_http without admin_auth_token is rejected.
        let non_loopback_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
admin_http = \"0.0.0.0:0\"
";
        assert!(matches!(
            parse_config_str(non_loopback_toml, dir.path()),
            Err(ServerError::ConfigValidation(msg)) if msg.contains("admin_auth_token")
        ));

        // 2. Sampled mode with decision_sample_rate = 0 is rejected.
        let bad_sample_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[observability]
decision_log_mode = \"sampled\"
decision_sample_rate = 0
";
        assert!(matches!(
            parse_config_str(bad_sample_toml, dir.path()),
            Err(ServerError::ConfigValidation(msg)) if msg.contains("decision_sample_rate")
        ));

        // 3. Debug formatting of ObservabilityConfig MUST NOT leak admin_auth_token.
        let auth_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
admin_http = \"127.0.0.1:0\"
[observability]
enabled = true
diagnostics_enabled = false
admin_auth_token = \"super-secret-value-xyz\"
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg = parse_config_str(auth_toml, dir.path()).unwrap();
        let dbg = format!("{:?}", cfg.observability);
        assert!(!dbg.contains("super-secret-value-xyz"));
        assert!(dbg.contains("[redacted]"));

        // 4. diagnostics_enabled = false returns 403 Forbidden even when authenticated.
        let rt = DnsRuntime::start(cfg).await.unwrap();
        let http_addr = rt.admin_http_addr().unwrap();
        let mut stream = TcpStream::connect(http_addr).await.unwrap();
        stream
            .write_all(
                b"GET /diagnostics/decisions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer super-secret-value-xyz\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(resp.ends_with("diagnostics disabled\n"));
        rt.shutdown().await;
    }

    #[tokio::test]
    async fn unit_d1_config_validation_default_admission_and_http_decision_privacy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.88"));

        // 1. Unknown resolver_group fails config validation.
        let bad_group_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[forwarding]
timeout_ms = 500
[forwarding.groups.primary]
upstreams = [\"127.0.0.1:5353\"]
[[profiles]]
name = \"campus\"
resolver_group = \"missing_group\"
";
        assert!(matches!(
            parse_config_str(bad_group_toml, dir.path()),
            Err(ServerError::ConfigValidation(msg)) if msg.contains("missing_group")
        ));

        // 2. Default unmatched_client_policy resolution.
        let auth_only_cfg = parse_config_str(
            "schema_version = 1\n[listeners]\nudp = [\"127.0.0.1:0\"]\n",
            dir.path(),
        )
        .unwrap();
        assert_eq!(
            auth_only_cfg.access_control.unmatched_client_policy,
            dnsr_service::UnmatchedClientPolicy::AuthoritativeOnly
        );
        let fwd_only_cfg = parse_config_str(
            "schema_version = 1\n[listeners]\nudp = [\"127.0.0.1:0\"]\n[forwarding]\nupstreams = [\"127.0.0.1:5353\"]\n",
            dir.path(),
        )
        .unwrap();
        assert_eq!(
            fwd_only_cfg.access_control.unmatched_client_policy,
            dnsr_service::UnmatchedClientPolicy::AllowForwarding
        );
        let explicit_refuse_cfg = parse_config_str(
            "schema_version = 1\n[listeners]\nudp = [\"127.0.0.1:0\"]\n[forwarding]\nupstreams = [\"127.0.0.1:5353\"]\n[access_control]\nunmatched_client_policy = \"refuse\"\n",
            dir.path(),
        )
        .unwrap();
        assert_eq!(
            explicit_refuse_cfg.access_control.unmatched_client_policy,
            dnsr_service::UnmatchedClientPolicy::Refuse
        );

        // 3. Compiled profile rule IDs are opaque (no domain text) and resolver_group /
        //    cache_partition round-trip through TOML serialization.
        let cfg_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
admin_http = \"127.0.0.1:0\"
[observability]
enabled = true
diagnostics_enabled = true
decision_log_mode = \"full\"
client_redaction = \"subnet_prefix\"
redact_qname = true
admin_auth_token = \"unit-d1-token\"
[forwarding]
timeout_ms = 500
[forwarding.groups.shared]
upstreams = [\"127.0.0.1:5353\"]
[[profiles]]
name = \"campus\"
resolver_group = \"shared\"
cache_partition = \"campus_cache\"
blocked_domains = [\"secret-tenant.example.\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg = parse_config_str(cfg_toml, dir.path()).unwrap();
        let round_trip = parse_config_str(&cfg.to_toml_string().unwrap(), dir.path()).unwrap();
        assert_eq!(
            round_trip.profiles[0].resolver_group.as_deref(),
            Some("shared")
        );
        assert_eq!(
            round_trip.profiles[0].cache_partition.as_deref(),
            Some("campus_cache")
        );

        let compiled = compile_profiles(&cfg, 1).unwrap();
        let rule_ids: Vec<&str> = compiled[0]
            .policy
            .as_ref()
            .unwrap()
            .rules()
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(rule_ids, vec!["campus-block-0001"]);

        // 4. GET /diagnostics/decisions leaks neither queried domain nor raw IP.
        let rt = DnsRuntime::start(cfg).await.unwrap();
        let mut ccfg = ClientConfig::new(rt.local_udp_addrs()[0]);
        ccfg.mode = QueryMode::UdpOnly;
        let client = Client::new(ccfg);
        let resp = client
            .query(
                &Name::from_presentation("secret-tenant.example.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view.header().flags.rcode(), ResponseCode::NXDOMAIN);

        let http_addr = rt.admin_http_addr().unwrap();
        let mut stream = TcpStream::connect(http_addr).await.unwrap();
        stream
            .write_all(
                b"GET /diagnostics/decisions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer unit-d1-token\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut http_resp = String::new();
        stream.read_to_string(&mut http_resp).await.unwrap();
        let (_, body) = http_resp.split_once("\r\n\r\n").unwrap();
        assert!(http_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(
            !body.contains("secret-tenant.example"),
            "leaked domain: {body}"
        );
        assert!(!body.contains("127.0.0.1"), "leaked raw ip: {body}");
        assert!(body.contains("\"client_ip\":\"127.0.0.0/24\""));
        assert!(body.contains("\"qname\":\"[redacted]\""));
        assert!(body.contains("\"matched_rule_id\":\"[redacted]\""));
        assert!(body.contains("\"reason\":\"policy_blocked\""));

        rt.shutdown().await;
    }

    #[test]
    fn compile_candidate_supports_inlined_overrides_without_disk_files() {
        let dir = TempDirGuard::create();
        let zone_content = zone_text(10, "192.0.2.123");
        let rpz_content = "bad.example CNAME .\n";
        let cfg_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[[profiles]]
name = \"campus\"
rpz_file = \"policy.rpz\"
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"missing.zone\"
";
        let cfg = parse_config_str(cfg_toml, dir.path()).unwrap();

        // Without overrides, missing files fail compilation.
        assert!(compile_candidate(&cfg, None, 100).is_err());

        let mut zone_overrides = BTreeMap::new();
        zone_overrides.insert(
            dir.path()
                .join("missing.zone")
                .to_string_lossy()
                .replace('\\', "/"),
            zone_content,
        );
        let mut rpz_overrides = BTreeMap::new();
        rpz_overrides.insert(
            dir.path()
                .join("policy.rpz")
                .to_string_lossy()
                .replace('\\', "/"),
            String::from(rpz_content),
        );

        let c1 = crate::config::compile_candidate_with_inlined(
            &cfg,
            None,
            100,
            Some(&zone_overrides),
            Some(&rpz_overrides),
        )
        .unwrap();
        assert_eq!(c1.inlined_zones.len(), 1);
        assert_eq!(c1.inlined_rpz.len(), 1);
        assert_eq!(c1.profiles.len(), 1);
        assert_eq!(
            c1.profiles[0].policy.as_ref().unwrap().rules()[0].id,
            "rpz-0001"
        );

        // Recompiling with identical inlined content reuses Arc<ZoneSnapshot>.
        let c2 = crate::config::compile_candidate_with_inlined(
            &cfg,
            Some(&c1.zone_states),
            200,
            Some(&zone_overrides),
            Some(&rpz_overrides),
        )
        .unwrap();
        let k = (
            String::from("default"),
            Name::from_presentation("example.my.").unwrap(),
            RecordClass::IN,
        );
        assert!(Arc::ptr_eq(
            &c1.zone_states.get(&k).unwrap().snapshot,
            &c2.zone_states.get(&k).unwrap().snapshot
        ));
    }

    #[tokio::test]
    async fn unit_e2_embedded_isolation_size_limit_and_recovery_revisions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = TempDirGuard::create();
        let zone_content = zone_text(1, "192.0.2.91");
        let zone_path = dir.write("live.zone", &zone_content);
        let cfg_toml = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
admin_http = \"127.0.0.1:0\"
[observability]
enabled = true
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"live.zone\"
";
        let cfg = parse_config_str(cfg_toml, dir.path()).unwrap();

        // 1. CompilationSource::Embedded MUST fail closed when key is missing even if live file exists.
        let empty_zones = BTreeMap::new();
        let empty_rpz = BTreeMap::new();
        let emb_err = crate::config::compile_candidate_from_source(
            &cfg,
            None,
            100,
            crate::config::CompilationSource::Embedded {
                zones: &empty_zones,
                rpz: &empty_rpz,
            },
        )
        .unwrap_err();
        assert!(matches!(emb_err, ServerError::ZoneLoad { .. }));

        // 2. normalize_bundle_key resolves `.` and `..` consistently.
        let messy_path = dir.path().join("sub/.././live.zone");
        assert_eq!(
            crate::config::normalize_bundle_key(&messy_path),
            crate::config::normalize_bundle_key(&zone_path)
        );

        // 3. write_lkg_bundle_atomic_with_limit rejects oversized bundle & preserves previous file.
        let compiled = compile_candidate(&cfg, None, 100).unwrap();
        let lkg_path = dir.path().join("lkg.toml");
        let bundle = LkgBundle::from_compiled(&cfg, &compiled, 43, 41, 100).unwrap();
        write_lkg_bundle_atomic(&lkg_path, &bundle).unwrap();
        let before_bytes = std::fs::read(&lkg_path).unwrap();
        assert!(
            crate::recovery::write_lkg_bundle_atomic_with_limit(&lkg_path, &bundle, 16).is_err()
        );
        assert_eq!(std::fs::read(&lkg_path).unwrap(), before_bytes);

        // 4. Restarting from LKG bundle (pub=43, content=41) preserves revisions, assigns unique
        //    runtime_epoch_id, reports recovered_from_lkg=true in /healthz, and counts LKG writes.
        let bad_primary = dir.write("broken.toml", "broken = [");
        let d1 =
            crate::recovery::load_and_compile_with_lkg_fallback(&bad_primary, &lkg_path, None, 200)
                .unwrap();
        assert!(d1.recovered_from_lkg);
        assert_eq!(d1.initial_publication_revision, 43);
        assert_eq!(d1.initial_content_revision, 41);

        let rt1 = DnsRuntime::start_from_deployment(d1, None).await.unwrap();
        assert_eq!(rt1.publication_revision(), 43);
        assert_eq!(rt1.content_revision(), 41);
        assert!(rt1.recovered_from_lkg());
        let epoch1 = rt1.runtime_epoch_id().to_owned();

        let http_addr = rt1.admin_http_addr().unwrap();
        let mut stream = TcpStream::connect(http_addr).await.unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut health = String::new();
        stream.read_to_string(&mut health).await.unwrap();
        assert!(health.contains(&format!("\"runtime_epoch_id\":\"{epoch1}\"")));
        assert!(health.contains("\"publication_revision\":43"));
        assert!(health.contains("\"content_revision\":41"));
        assert!(health.contains("\"recovered_from_lkg\":true"));
        rt1.shutdown().await;

        let mut cfg_with_lkg = cfg.clone();
        cfg_with_lkg.lkg_state_path = Some(lkg_path);
        let d2 = compile_deployment(cfg_with_lkg, 300).unwrap();
        let rt2 = DnsRuntime::start_from_deployment(d2, None).await.unwrap();
        assert_ne!(rt2.runtime_epoch_id(), epoch1);
        assert_eq!(rt2.metrics().lkg_persist_success_total, 1);
        rt2.shutdown().await;
    }

    #[tokio::test]
    async fn serial_policy_monotonic_enforce_and_wraparound() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(10, "192.0.2.10"));
        let cfg_toml = "\
schema_version = 1
serial_policy = \"monotonic_enforce\"
[listeners]
udp = [\"127.0.0.1:0\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg = parse_config_str(cfg_toml, dir.path()).unwrap();
        let rt = DnsRuntime::start(cfg.clone()).await.unwrap();

        // Same serial (10 -> 10) on modified content is rejected.
        dir.write("example.zone", &zone_text(10, "192.0.2.11"));
        assert!(matches!(
            rt.reload_from_config(&cfg),
            Err(ServerError::ConfigValidation(msg)) if msg.contains("SOA serial")
        ));

        // Lower serial (10 -> 9) is rejected.
        dir.write("example.zone", &zone_text(9, "192.0.2.12"));
        assert!(matches!(
            rt.reload_from_config(&cfg),
            Err(ServerError::ConfigValidation(msg)) if msg.contains("SOA serial")
        ));

        // Higher serial (10 -> 11) is accepted.
        dir.write("example.zone", &zone_text(11, "192.0.2.13"));
        rt.reload_from_config(&cfg).unwrap();
        rt.shutdown().await;

        // RFC 1982 wraparound: u32::MAX -> 0 is strictly greater and accepted.
        dir.write("example.zone", &zone_text(u32::MAX, "192.0.2.14"));
        let rt_wrap = DnsRuntime::start(cfg.clone()).await.unwrap();
        dir.write("example.zone", &zone_text(0, "192.0.2.15"));
        rt_wrap.reload_from_config(&cfg).unwrap();
        rt_wrap.shutdown().await;
    }

    #[tokio::test]
    async fn serial_policy_auto_bump_on_rollback_updates_live_and_lkg_bundle() {
        let dir = TempDirGuard::create();
        let lkg_path = dir.path.join("lkg.toml");
        dir.write("example.zone", &zone_text(10, "192.0.2.10"));
        let cfg_toml = "\
schema_version = 1
serial_policy = \"auto_bump_on_rollback\"
lkg_state_path = \"lkg.toml\"
[listeners]
udp = [\"127.0.0.1:0\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg = parse_config_str(cfg_toml, dir.path()).unwrap();
        let rt = DnsRuntime::start(cfg.clone()).await.unwrap();

        // Reload to serial 11 / IP 192.0.2.20.
        dir.write("example.zone", &zone_text(11, "192.0.2.20"));
        rt.reload_from_config(&cfg).unwrap();

        // Rollback restores v1 record content (192.0.2.10) with SOA serial auto-bumped to 12.
        let _ = rt.rollback().unwrap();

        let mut ccfg = ClientConfig::new(rt.local_udp_addrs()[0]);
        ccfg.mode = QueryMode::UdpOnly;
        let client = Client::new(ccfg);

        let a_resp = client
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        assert_eq!(
            MessageView::parse(&a_resp.wire, ResourceLimits::DEFAULT)
                .unwrap()
                .answers()
                .next()
                .unwrap()
                .rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        let soa_resp = client
            .query(
                &Name::from_presentation("example.my.").unwrap(),
                RecordType::SOA,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let soa_view = MessageView::parse(&soa_resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert!(matches!(
            soa_view.answers().next().unwrap().rdata(),
            RDataRef::SOA(soa) if soa.serial() == Serial::new(12)
        ));

        // Persisted LKG bundle also carries bumped serial 12.
        let bundle = crate::recovery::read_lkg_bundle(&lkg_path).unwrap();
        let (_, lkg_cand) = crate::recovery::compile_lkg_bundle(&bundle, None, 200).unwrap();
        let k = (
            String::from("default"),
            Name::from_presentation("example.my.").unwrap(),
            RecordClass::IN,
        );
        assert_eq!(
            lkg_cand.zone_generations.get(&k).unwrap().serial,
            Serial::new(12)
        );

        rt.shutdown().await;
    }

    #[tokio::test]
    async fn independent_reload_and_rollback_serial_policies_compose() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(10, "192.0.2.10"));
        let cfg_toml = "\
schema_version = 1
reload_serial_policy = \"monotonic_enforce\"
rollback_serial_policy = \"auto_bump\"
[listeners]
udp = [\"127.0.0.1:0\"]
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg = parse_config_str(cfg_toml, dir.path()).unwrap();
        assert_eq!(
            cfg.reload_serial_policy,
            ReloadSerialPolicy::MonotonicEnforce
        );
        assert_eq!(cfg.rollback_serial_policy, RollbackSerialPolicy::AutoBump);
        let rt = DnsRuntime::start(cfg.clone()).await.unwrap();

        // 1. Modified content at unchanged serial 10 -> rejected.
        dir.write("example.zone", &zone_text(10, "192.0.2.11"));
        assert!(rt.reload_from_config(&cfg).is_err());

        // 2. Modified content at advancing serial 11 -> accepted.
        dir.write("example.zone", &zone_text(11, "192.0.2.11"));
        rt.reload_from_config(&cfg).unwrap();

        // 3. Rollback restores 192.0.2.10 with auto-bumped SOA serial 12.
        let _ = rt.rollback().unwrap();
        let mut ccfg = ClientConfig::new(rt.local_udp_addrs()[0]);
        ccfg.mode = QueryMode::UdpOnly;
        let client = Client::new(ccfg);
        let soa_resp = client
            .query(
                &Name::from_presentation("example.my.").unwrap(),
                RecordType::SOA,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let soa_view = MessageView::parse(&soa_resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert!(matches!(
            soa_view.answers().next().unwrap().rdata(),
            RDataRef::SOA(soa) if soa.serial() == Serial::new(12)
        ));
        let a_resp = client
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        assert_eq!(
            MessageView::parse(&a_resp.wire, ResourceLimits::DEFAULT)
                .unwrap()
                .answers()
                .next()
                .unwrap()
                .rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        // 4. Reload with changed content at serial 12 (not > 12) -> rejected; 13 -> accepted.
        dir.write("example.zone", &zone_text(12, "192.0.2.12"));
        assert!(rt.reload_from_config(&cfg).is_err());
        dir.write("example.zone", &zone_text(13, "192.0.2.13"));
        rt.reload_from_config(&cfg).unwrap();

        rt.shutdown().await;
    }
}
