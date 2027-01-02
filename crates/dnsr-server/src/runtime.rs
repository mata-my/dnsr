//! Async dual-stack UDP/TCP server runtime backed by atomic [`ServingSnapshot`] publication.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{AxfrServePolicy, ViewRouter};
use dnsr_net::{
    BoundDnsServer, BoundDotServer, CookieEngine, DEFAULT_UDP_BUF_BYTES, DotListenerConfig,
    RunningDnsServer, RunningDotServer, ServerListenerConfig, TlsServerCertConfig, TransportLimits,
};
use dnsr_observe::{
    BoundedEventQueue, EventLevel, MetricsRegistry, MetricsSnapshot, NoopObserver,
    OperationalEvent, ViewMetricsRegistry, render_prometheus,
};
use dnsr_proto::{RData, RecordClass, RecordType, ResourceRecord, Serial};
use dnsr_service::{
    ClientProfile, DecisionLog, DnsPipeline, PipelineConfig, ResolutionEnvironment,
};
use dnsr_zone::{ZoneDocument, ZoneGeneration, ZoneLimits, format_zone, parse_zone};

use crate::config::{
    CompilationSource, CompiledZoneState, DynamicSeedMap, ResolvedConfig,
    ResolvedSecondaryZoneConfig, ResolverCacheMap, RollbackSerialPolicy, UpstreamBootstrapStatus,
    ValidatedDeployment, ViewPolicyMap, ZoneGenMap, ZoneOwnership, ZoneStateMap,
    build_resolvers_with_lkg, compile_candidate_for_reload, compile_candidate_from_source,
    compile_deployment, current_epoch_secs, diff_configs, normalize_bundle_key,
};
#[cfg(test)]
use crate::config::{ReloadSerialPolicy, compile_candidate, compile_profiles};
use crate::config::{UpstreamTcpTransport, UpstreamUdpTransport};
use crate::doh::{BoundDohServer, DohListenerConfig, RunningDohServer};
use crate::error::ServerError;
use crate::handlers::{AsyncRuntimeHandler, RuntimeHandler};
use crate::http::{AdminCommandCallback, AdminHttpState, RunningAdminHttp};
use crate::publish::{InitialSnapshotParts, PublicationChange, PublicationCoordinator};
use crate::recovery::{LkgBundle, write_lkg_bundle_atomic, write_text_atomic_durable};
use crate::secondary::{
    ExpiredSecondarySet, SecondaryContext, SecondaryRuntimeHandle, SecondarySnapshotMap,
    apply_secondary_snapshots, spawn_secondary_scheduler,
};
use crate::update::{
    DynamicSnapshotMap, apply_dynamic_snapshots_on_reload, load_persisted_dynamic_snapshots,
    sync_dynamic_files_on_rollback,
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
    /// Config deployment revision (advances only on config reloads; preserved across dynamic
    /// updates and secondary refreshes).
    pub config_revision: u64,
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
    pub pipeline: Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
    /// Immutable-index per-view metric slots aligned with `router.views()` + `router.default_view()`.
    pub view_metrics: Option<Arc<ViewMetricsRegistry>>,
    /// Snapshot-scoped warm forwarding caches per group, restored automatically on rollback.
    pub(crate) resolver_caches: ResolverCacheMap,
    /// Active replicated secondary zone snapshots preserved across reloads and rollbacks.
    pub(crate) secondary_snapshots: Arc<SecondarySnapshotMap>,
    /// Configured secondary zones currently expired and returning `SERVFAIL` until recovered.
    pub(crate) expired_secondary_zones: Arc<ExpiredSecondarySet>,
    /// Active dynamic primary zone snapshots preserved across unrelated reloads.
    pub(crate) dynamic_snapshots: Arc<DynamicSnapshotMap>,
    /// Last-compiled static seed file contents for `DynamicPrimary` zones.
    pub(crate) dynamic_seed_contents: Arc<DynamicSeedMap>,
    /// Compiled client profiles retained so secondary updates can rebuild `DnsPipeline`.
    pub(crate) compiled_profiles: Arc<[ClientProfile]>,
    /// Pre-compiled composable `[policy_sets]` snapshots keyed by view name.
    pub(crate) compiled_view_policies: Arc<ViewPolicyMap>,
    /// Unified immutable resolution environment shared by live serving and simulators.
    pub env: Arc<ResolutionEnvironment>,
    /// Inlined zone file contents captured for self-contained LKG bundle persistence.
    pub(crate) inlined_zones: Arc<BTreeMap<String, String>>,
    /// Inlined RPZ file contents captured for self-contained LKG bundle persistence.
    pub(crate) inlined_rpz: Arc<BTreeMap<String, String>>,
    /// Effective bootstrap policy and resolved addresses for encrypted forwarding upstreams.
    pub upstream_bootstrap: Arc<[UpstreamBootstrapStatus]>,
}

impl std::fmt::Debug for ServingSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServingSnapshot")
            .field("revision", &self.revision)
            .field("publication_revision", &self.publication_revision)
            .field("content_revision", &self.content_revision)
            .field("config_revision", &self.config_revision)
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

pub(crate) fn build_view_metrics(
    router: &ViewRouter,
    observability: &crate::config::ObservabilityConfig,
    previous: Option<&ViewMetricsRegistry>,
) -> Option<Arc<ViewMetricsRegistry>> {
    (observability.enabled && observability.view_metrics).then(|| {
        Arc::new(
            ViewMetricsRegistry::with_preserved_slots(
                router
                    .views()
                    .iter()
                    .chain(router.default_view())
                    .map(dnsr_authoritative::DnsView::name),
                previous,
            )
            .with_histograms_enabled(observability.view_histograms),
        )
    })
}

#[allow(clippy::type_complexity)]
pub(crate) fn build_pipeline_with_bootstrap(
    cfg: &ResolvedConfig,
    env: Arc<ResolutionEnvironment>,
    decisions: Arc<DecisionLog>,
    prev_caches: &ResolverCacheMap,
    view_metrics: Option<Arc<ViewMetricsRegistry>>,
    lkg_endpoints: &BTreeMap<String, Vec<SocketAddr>>,
) -> Result<
    (
        Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
        ResolverCacheMap,
        Arc<[UpstreamBootstrapStatus]>,
    ),
    ServerError,
> {
    if !cfg.uses_async_pipeline() {
        return Ok((None, BTreeMap::new(), Arc::from([])));
    }
    let (default_resolver, named_resolvers, _conditional_rules, next_caches, statuses) =
        build_resolvers_with_lkg(cfg, prev_caches, lkg_endpoints)?;
    let ecs = cfg
        .security
        .ecs
        .enabled
        .then(|| Arc::new(cfg.security.ecs.clone()));
    let pipeline = DnsPipeline::from_environment(
        env,
        ecs,
        PipelineConfig::default().max_udp_payload_size,
        default_resolver,
        Arc::new(named_resolvers),
        // Metrics are recorded in AsyncRuntimeHandler with full end-to-end elapsed latency.
        Arc::new(NoopObserver),
        decisions,
    )
    .with_view_metrics(view_metrics);
    Ok((Some(Arc::new(pipeline)), next_caches, Arc::from(statuses)))
}

#[allow(clippy::type_complexity)]
pub(crate) fn build_pipeline(
    cfg: &ResolvedConfig,
    env: Arc<ResolutionEnvironment>,
    decisions: Arc<DecisionLog>,
    prev_caches: &ResolverCacheMap,
    view_metrics: Option<Arc<ViewMetricsRegistry>>,
) -> Result<
    (
        Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
        ResolverCacheMap,
    ),
    ServerError,
> {
    let (pipeline, caches, _) = build_pipeline_with_bootstrap(
        cfg,
        env,
        decisions,
        prev_caches,
        view_metrics,
        &BTreeMap::new(),
    )?;
    Ok((pipeline, caches))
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
    admin_command_handler: Arc<std::sync::RwLock<Option<AdminCommandCallback>>>,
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

fn load_admin_http_cert(cfg: &ResolvedConfig) -> Result<Option<TlsServerCertConfig>, ServerError> {
    let (Some(cert_path), Some(key_path)) = (
        &cfg.observability.admin_tls_cert_pem,
        &cfg.observability.admin_tls_key_pem,
    ) else {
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
    let resolved_endpoints: BTreeMap<String, Vec<SocketAddr>> = snap
        .upstream_bootstrap
        .iter()
        .map(|s| (s.upstream.clone(), s.resolved_addresses.clone()))
        .collect();
    let res = LkgBundle::from_parts(
        &snap.config,
        &snap.inlined_zones,
        &snap.inlined_rpz,
        &resolved_endpoints,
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

fn collect_dynamic_seed_contents(
    cfg: &ResolvedConfig,
    zone_states: &ZoneStateMap,
) -> DynamicSeedMap {
    zone_states
        .iter()
        .filter(|((view_name, origin, class), _)| {
            *class == RecordClass::IN
                && cfg.zone_ownership(view_name, origin) == ZoneOwnership::DynamicPrimary
        })
        .map(|(k, v)| (k.clone(), Arc::clone(&v.content)))
        .collect()
}

fn overlay_matches_snapshot(
    prev: &ServingSnapshot,
    kept_dynamic: &DynamicSnapshotMap,
    kept_secondary: &SecondarySnapshotMap,
    kept_expired: &ExpiredSecondarySet,
) -> bool {
    if kept_dynamic.len() != prev.dynamic_snapshots.len()
        || kept_secondary.len() != prev.secondary_snapshots.len()
        || *kept_expired != *prev.expired_secondary_zones
    {
        return false;
    }
    for (key, (snap, _)) in kept_dynamic {
        let Some((prev_snap, _)) = prev.dynamic_snapshots.get(key) else {
            return false;
        };
        if snap.generation() != prev_snap.generation() {
            return false;
        }
    }
    for (key, snap) in kept_secondary {
        let Some(prev_snap) = prev.secondary_snapshots.get(key) else {
            return false;
        };
        if snap.generation() != prev_snap.generation() {
            return false;
        }
    }
    true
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
        let (
            cfg,
            candidate,
            initial_publication_revision,
            initial_content_revision,
            recovered_from_lkg,
            _fallback_reason,
            lkg_resolved_endpoints,
        ) = deployment.into_parts();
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
        let admin_operator_token = cfg
            .observability
            .admin_operator_token
            .as_deref()
            .map(Arc::<str>::from);
        let admin_readonly_token = cfg
            .observability
            .admin_readonly_token
            .as_deref()
            .map(Arc::<str>::from);
        let admin_tls_cert = load_admin_http_cert(&cfg)?;
        let runtime_epoch_id: Arc<str> = Arc::from(next_runtime_epoch_id());

        let now = current_epoch_secs();
        let empty_caches = BTreeMap::new();
        let initial_dynamic_seeds = collect_dynamic_seed_contents(&cfg, &candidate.zone_states);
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
        let initial_env = if Arc::ptr_eq(&initial_router, &candidate.env.router) {
            Arc::clone(&candidate.env)
        } else {
            Arc::new(candidate.env.with_router(Arc::clone(&initial_router)))
        };
        let observability_enabled = cfg.observability.enabled;
        let global_histograms_enabled = cfg.observability.global_histograms;
        let view_histograms_enabled = cfg.observability.view_histograms;
        let initial_view_metrics =
            build_view_metrics(&initial_env.router, &cfg.observability, None);
        let (pipeline, initial_caches, upstream_bootstrap) = build_pipeline_with_bootstrap(
            &cfg,
            Arc::clone(&initial_env),
            Arc::clone(&decision_log),
            &empty_caches,
            initial_view_metrics.clone(),
            &lkg_resolved_endpoints,
        )?;
        let zone_count = initial_gens.len();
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
            ..ServerListenerConfig::default()
        };
        let cookies = if cfg.security.cookies.enabled {
            Some(Arc::new(CookieEngine::generate()?))
        } else {
            None
        };
        let cfg_arc = Arc::new(cfg);
        let runtime_id = NEXT_RUNTIME_EPOCH.fetch_add(1, Ordering::Relaxed);
        let (publisher_val, initial_snapshot) = PublicationCoordinator::from_initial(
            InitialSnapshotParts {
                publication_revision: initial_publication_revision,
                content_revision: initial_content_revision,
                published_at_epoch_secs: now,
                config: Arc::clone(&cfg_arc),
                router: initial_router,
                zone_generations: Arc::new(initial_gens),
                zone_states: Arc::new(initial_states),
                pipeline,
                view_metrics: initial_view_metrics,
                resolver_caches: initial_caches,
                dynamic_snapshots: Arc::new(initial_dynamic),
                dynamic_seed_contents: Arc::new(initial_dynamic_seeds),
                compiled_profiles,
                compiled_view_policies: Arc::clone(&candidate.compiled_view_policies),
                env: initial_env,
                inlined_zones: Arc::new(initial_inlined_zones),
                inlined_rpz: Arc::new(candidate.inlined_rpz),
                upstream_bootstrap,
            },
            Arc::clone(&metrics),
            Arc::clone(&events),
        );
        let publisher = Arc::new(publisher_val);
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
                global_histograms_enabled,
                view_histograms_enabled,
                axfr_policy,
                cookies,
                secondary_zones: Arc::clone(&secondary_zones),
                notify_tx,
            });
            let server = BoundDnsServer::bind_async(listener_cfg, handler.clone())
                .await?
                .try_spawn()?;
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
                global_histograms_enabled,
                view_histograms_enabled,
                axfr_policy,
                cookies,
                secondary_zones: Arc::clone(&secondary_zones),
                notify_tx,
            });
            let server = BoundDnsServer::bind(listener_cfg, handler.clone())
                .await?
                .try_spawn()?;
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

        let admin_command_handler: Arc<std::sync::RwLock<Option<AdminCommandCallback>>> =
            Arc::new(std::sync::RwLock::new(None));
        let admin_http = if let Some(addr) = admin_http_cfg {
            let dot_configured = !cfg_arc.listeners.dot.is_empty();
            let doh_configured = cfg_arc.listeners.doh.is_some();
            let http_state = AdminHttpState {
                snapshot: publisher.snapshot_arc(),
                metrics: Arc::clone(&metrics),
                readiness: Arc::clone(&readiness),
                worker_health: server.health(),
                dot_configured,
                dot_active: dot_server.is_some(),
                doh_configured,
                doh_active: doh_server.is_some(),
                decisions: Arc::clone(&decision_log),
                diagnostics_enabled,
                admin_auth_token,
                admin_operator_token,
                admin_readonly_token,
                admin_command_handler: Arc::clone(&admin_command_handler),
                runtime_epoch_id: Arc::clone(&runtime_epoch_id),
                recovered_from_lkg,
            };
            match RunningAdminHttp::bind_and_spawn(addr, http_state, admin_tls_cert.as_ref()).await
            {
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
            admin_command_handler,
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
        let active_dynamic_seeds: DynamicSeedMap = current
            .dynamic_seed_contents
            .iter()
            .filter(|((view_name, origin, class), _)| {
                *class == RecordClass::IN
                    && cfg.zone_ownership(view_name, origin) == ZoneOwnership::DynamicPrimary
                    && current
                        .dynamic_snapshots
                        .contains_key(&(view_name.clone(), origin.clone()))
            })
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        let candidate = match compile_candidate_for_reload(
            cfg,
            Some(&current.zone_states),
            Some(&active_dynamic_seeds),
            now,
        ) {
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
        let next_dynamic_seeds = collect_dynamic_seed_contents(cfg, &candidate.zone_states);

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
        let effective_env = if Arc::ptr_eq(&effective_router, &candidate.env.router) {
            Arc::clone(&candidate.env)
        } else {
            Arc::new(candidate.env.with_router(Arc::clone(&effective_router)))
        };
        let next_view_metrics = build_view_metrics(
            &effective_router,
            &cfg.observability,
            current.view_metrics.as_deref(),
        );
        let lkg_endpoints: BTreeMap<String, Vec<SocketAddr>> = current
            .upstream_bootstrap
            .iter()
            .map(|s| (s.upstream.clone(), s.resolved_addresses.clone()))
            .collect();
        let (pipeline, next_caches, upstream_bootstrap) = match build_pipeline_with_bootstrap(
            cfg,
            Arc::clone(&effective_env),
            Arc::clone(&self.decision_log),
            &current.resolver_caches,
            next_view_metrics.clone(),
            &lkg_endpoints,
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

        let prepared_admin_http = if let Some(ref http) = self.admin_http
            && let Some(cert) = load_admin_http_cert(cfg)?
        {
            match http.prepare_cert(&cert) {
                Ok(p) => Some(p),
                Err(err) => {
                    self.publisher.record_reload_error(
                        now,
                        format!("admin HTTP certificate reload rejected: {err}"),
                    );
                    return Err(ServerError::ConfigValidation(format!(
                        "admin HTTP certificate reload failed: {err}"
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
        if let Some(ref http) = self.admin_http
            && let Some(p) = prepared_admin_http
        {
            http.commit_prepared(p);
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
        let committed = self.publisher.apply_change_locked(
            &publish_guard,
            current,
            PublicationChange::ConfigReload {
                config: Arc::new(cfg.clone()),
                router: effective_router,
                zone_generations: Arc::new(effective_gens),
                zone_states: Arc::new(effective_states),
                pipeline,
                view_metrics: next_view_metrics,
                resolver_caches: next_caches,
                dynamic_snapshots: Arc::new(next_dynamic),
                dynamic_seed_contents: Arc::new(next_dynamic_seeds),
                expired_secondary_zones: Arc::new(next_expired_secondary),
                compiled_profiles,
                compiled_view_policies: Arc::clone(&candidate.compiled_view_policies),
                env: effective_env,
                inlined_zones: Arc::new(effective_inlined),
                inlined_rpz: Arc::new(candidate.inlined_rpz),
                upstream_bootstrap,
                event_message: format!("reloaded {zone_count} zone(s)"),
            },
            now,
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

        let (
            restored_router,
            restored_env,
            restored_gens,
            restored_states,
            restored_dynamic,
            restored_pipeline,
            restored_view_metrics,
            restored_caches,
            restored_profiles,
            restored_inlined_zones,
        ) = if auto_bump {
            let mut next_states = prev.zone_states.as_ref().clone();
            let mut next_gens = prev.zone_generations.as_ref().clone();
            let mut next_dynamic = prev.dynamic_snapshots.as_ref().clone();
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
                            content: Arc::<str>::from(bumped_text.as_str()),
                            generation: bumped_gen,
                            snapshot: Arc::clone(&bumped_snap),
                        },
                    );
                    let dyn_key = (view_cfg.name.clone(), zone_entry.origin.clone());
                    if zone_entry.class == RecordClass::IN
                        && (next_dynamic.contains_key(&dyn_key)
                            || (current.dynamic_snapshots.contains_key(&dyn_key)
                                && prev
                                    .config
                                    .zone_ownership(&view_cfg.name, &zone_entry.origin)
                                    == ZoneOwnership::DynamicPrimary))
                    {
                        next_dynamic.insert(dyn_key, (bumped_snap, bumped_text));
                    }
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
                let effective_env = if Arc::ptr_eq(&effective_router, &candidate.env.router) {
                    Arc::clone(&candidate.env)
                } else {
                    Arc::new(candidate.env.with_router(Arc::clone(&effective_router)))
                };
                let vm = build_view_metrics(
                    &effective_router,
                    &prev.config.observability,
                    current.view_metrics.as_deref(),
                );
                let (pipeline, next_caches) = build_pipeline(
                    &prev.config,
                    Arc::clone(&effective_env),
                    Arc::clone(&self.decision_log),
                    &prev.resolver_caches,
                    vm.clone(),
                )?;
                (
                    effective_router,
                    effective_env,
                    Arc::new(effective_gens),
                    Arc::new(next_states),
                    Arc::new(next_dynamic),
                    pipeline,
                    vm,
                    next_caches,
                    compiled_profiles,
                    Arc::new(next_inlined_zones),
                )
            } else {
                let (effective_router, effective_env, effective_gens, pipeline, vm, next_caches) =
                    if current.secondary_snapshots.is_empty() {
                        let vm = build_view_metrics(
                            &prev.router,
                            &prev.config.observability,
                            current.view_metrics.as_deref(),
                        );
                        let p = prev
                            .pipeline
                            .as_ref()
                            .map(|pipe| Arc::new(pipe.cloned_with_view_metrics(vm.clone())));
                        (
                            Arc::clone(&prev.router),
                            Arc::clone(&prev.env),
                            Arc::clone(&prev.zone_generations),
                            p,
                            vm,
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
                        let e = Arc::new(prev.env.with_router(Arc::clone(&r)));
                        let vm = build_view_metrics(
                            &r,
                            &prev.config.observability,
                            current.view_metrics.as_deref(),
                        );
                        let (p, c) = if prev.pipeline.is_some() {
                            build_pipeline(
                                &prev.config,
                                Arc::clone(&e),
                                Arc::clone(&self.decision_log),
                                &prev.resolver_caches,
                                vm.clone(),
                            )?
                        } else {
                            (None, prev.resolver_caches.clone())
                        };
                        (r, e, Arc::new(g), p, vm, c)
                    };
                (
                    effective_router,
                    effective_env,
                    effective_gens,
                    Arc::clone(&prev.zone_states),
                    Arc::clone(&prev.dynamic_snapshots),
                    pipeline,
                    vm,
                    next_caches,
                    Arc::clone(&prev.compiled_profiles),
                    Arc::clone(&prev.inlined_zones),
                )
            }
        } else {
            let (effective_router, effective_env, effective_gens, pipeline, vm, next_caches) =
                if current.secondary_snapshots.is_empty() {
                    let vm = build_view_metrics(
                        &prev.router,
                        &prev.config.observability,
                        current.view_metrics.as_deref(),
                    );
                    let p = prev
                        .pipeline
                        .as_ref()
                        .map(|pipe| Arc::new(pipe.cloned_with_view_metrics(vm.clone())));
                    (
                        Arc::clone(&prev.router),
                        Arc::clone(&prev.env),
                        Arc::clone(&prev.zone_generations),
                        p,
                        vm,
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
                    let e = Arc::new(prev.env.with_router(Arc::clone(&r)));
                    let vm = build_view_metrics(
                        &r,
                        &prev.config.observability,
                        current.view_metrics.as_deref(),
                    );
                    let (p, c) = if prev.pipeline.is_some() {
                        build_pipeline(
                            &prev.config,
                            Arc::clone(&e),
                            Arc::clone(&self.decision_log),
                            &prev.resolver_caches,
                            vm.clone(),
                        )?
                    } else {
                        (None, prev.resolver_caches.clone())
                    };
                    (r, e, Arc::new(g), p, vm, c)
                };
            (
                effective_router,
                effective_env,
                effective_gens,
                Arc::clone(&prev.zone_states),
                Arc::clone(&prev.dynamic_snapshots),
                pipeline,
                vm,
                next_caches,
                Arc::clone(&prev.compiled_profiles),
                Arc::clone(&prev.inlined_zones),
            )
        };
        if let Some(ref dyn_dir) = prev.config.effective_dynamic_state_dir()
            && let Err(err) = sync_dynamic_files_on_rollback(
                dyn_dir,
                &current.dynamic_snapshots,
                &restored_dynamic,
            )
        {
            self.publisher.record_reload_error(
                now,
                format!("rollback dynamic zone persistence failed: {err}"),
            );
            return Err(ServerError::Io(err));
        }
        let committed = self.publisher.apply_change_locked(
            &publish_guard,
            current,
            PublicationChange::RollbackLast {
                config: Arc::clone(&prev.config),
                router: restored_router,
                env: restored_env,
                zone_generations: restored_gens,
                zone_states: restored_states,
                pipeline: restored_pipeline,
                view_metrics: restored_view_metrics,
                resolver_caches: restored_caches,
                dynamic_snapshots: restored_dynamic,
                dynamic_seed_contents: Arc::clone(&prev.dynamic_seed_contents),
                compiled_profiles: restored_profiles,
                compiled_view_policies: Arc::clone(&prev.compiled_view_policies),
                inlined_zones: restored_inlined_zones,
                inlined_rpz: Arc::clone(&prev.inlined_rpz),
                restored_content_revision: prev.content_revision,
                restored_config_revision: prev.config_revision,
                prev_pub_rev: prev.revision,
            },
            now,
        );
        Ok(committed)
    }

    /// Rolls back the config deployment (static zones, policies, profiles, and pipeline) to the
    /// previous deployment while preserving live dynamic primary updates and replicated secondary
    /// zone state. Returns the new monotonic `publication_revision`.
    pub fn rollback_deployment(&self) -> Result<u64, ServerError> {
        let publish_guard = self.publisher.lock();
        let current = self.publisher.active_snapshot();
        let Some(prev_dep) = self
            .publisher
            .peek_previous_deployment_locked(&publish_guard)
        else {
            return Err(ServerError::NoPreviousRevision);
        };
        let now = current_epoch_secs();

        let (dyn_router, dyn_gens, dyn_states, kept_dynamic, dyn_inlined, _deferred_writes) =
            apply_dynamic_snapshots_on_reload(
                &current.dynamic_snapshots,
                &prev_dep.config,
                &prev_dep.router,
                &prev_dep.zone_generations,
                &prev_dep.zone_states,
                &prev_dep.inlined_zones,
            )?;
        let kept_secondary: SecondarySnapshotMap = current
            .secondary_snapshots
            .iter()
            .filter(|((v, origin), _)| {
                prev_dep
                    .config
                    .secondary_zones
                    .iter()
                    .any(|sz| sz.view == *v && sz.origin == *origin)
            })
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        let kept_expired: BTreeSet<(Option<String>, dnsr_proto::Name)> = current
            .expired_secondary_zones
            .iter()
            .filter(|(v, origin)| {
                prev_dep
                    .config
                    .secondary_zones
                    .iter()
                    .any(|sz| sz.view == *v && sz.origin == *origin)
            })
            .cloned()
            .collect();

        let (effective_router, effective_gens) = if kept_secondary.is_empty() {
            (Arc::new(dyn_router), dyn_gens)
        } else {
            let (r, g) = apply_secondary_snapshots(
                &dyn_router,
                &dyn_gens,
                &prev_dep.config,
                &kept_secondary,
            )?;
            (Arc::new(r), g)
        };
        let effective_env = if Arc::ptr_eq(&effective_router, &prev_dep.router) {
            Arc::clone(&prev_dep.env)
        } else {
            Arc::new(prev_dep.env.with_router(Arc::clone(&effective_router)))
        };
        let restored_view_metrics = build_view_metrics(
            &effective_router,
            &prev_dep.config.observability,
            current.view_metrics.as_deref(),
        );
        let (pipeline, next_caches) = build_pipeline(
            &prev_dep.config,
            Arc::clone(&effective_env),
            Arc::clone(&self.decision_log),
            &prev_dep.resolver_caches,
            restored_view_metrics.clone(),
        )?;

        let overlay_matches_prev =
            overlay_matches_snapshot(&prev_dep, &kept_dynamic, &kept_secondary, &kept_expired);
        let restored_content_revision = overlay_matches_prev.then_some(prev_dep.content_revision);

        let committed = self.publisher.apply_change_locked(
            &publish_guard,
            current,
            PublicationChange::DeploymentRollback {
                config: Arc::clone(&prev_dep.config),
                router: effective_router,
                env: effective_env,
                zone_generations: Arc::new(effective_gens),
                zone_states: Arc::new(dyn_states),
                pipeline,
                view_metrics: restored_view_metrics,
                resolver_caches: next_caches,
                dynamic_snapshots: Arc::new(kept_dynamic),
                dynamic_seed_contents: Arc::clone(&prev_dep.dynamic_seed_contents),
                secondary_snapshots: Arc::new(kept_secondary),
                expired_secondary_zones: Arc::new(kept_expired),
                compiled_profiles: Arc::clone(&prev_dep.compiled_profiles),
                compiled_view_policies: Arc::clone(&prev_dep.compiled_view_policies),
                inlined_zones: Arc::new(dyn_inlined),
                inlined_rpz: Arc::clone(&prev_dep.inlined_rpz),
                restored_config_revision: prev_dep.config_revision,
                restored_content_revision,
                prev_pub_rev: prev_dep.publication_revision,
            },
            now,
        );
        Ok(committed.publication_revision)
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

    /// Installs or clears the authenticated callback handling `POST /admin/v1/command`.
    pub fn set_admin_command_handler(&self, handler: Option<AdminCommandCallback>) {
        let mut guard = self
            .admin_command_handler
            .write()
            .unwrap_or_else(|err| err.into_inner());
        *guard = handler;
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

    /// Returns the active config deployment revision (advances only on config reloads).
    #[must_use]
    pub fn config_revision(&self) -> u64 {
        self.publisher.active_snapshot().config_revision
    }

    /// Returns `true` when a previous config deployment is available for [`Self::rollback_deployment`].
    #[must_use]
    pub fn has_previous_deployment(&self) -> bool {
        self.publisher.has_previous_deployment()
    }

    /// Deterministically simulates `req` purely in memory against the active snapshot without
    /// network I/O.
    #[must_use]
    pub fn simulate_query(
        &self,
        req: &crate::simulate::SimulationRequest,
    ) -> crate::simulate::SimulationResult {
        let snap = self.active_snapshot();
        crate::simulate::simulate_query_for_state(
            &snap.config,
            &snap.env,
            snap.config_revision,
            snap.publication_revision,
            req,
        )
    }

    /// Compares how every configured view in the active snapshot resolves `(qname, qtype, rd)`
    /// using [`crate::simulate::CompareMode::Namespaces`].
    #[must_use]
    pub fn compare_all_views(
        &self,
        qname: &dnsr_proto::Name,
        qtype: dnsr_proto::RecordType,
        rd: bool,
    ) -> Vec<crate::simulate::ViewComparisonRow> {
        let req = crate::simulate::SimulationRequest {
            client_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            destination_ip: None,
            qname: qname.clone(),
            qtype,
            transport: String::from("udp"),
            rd,
            tsig_key: None,
        };
        self.compare_all_views_with_mode(&req, crate::simulate::CompareMode::Namespaces)
    }

    /// Compares how every configured view in the active snapshot resolves `req` under `mode`.
    #[must_use]
    pub fn compare_all_views_with_mode(
        &self,
        req: &crate::simulate::SimulationRequest,
        mode: crate::simulate::CompareMode,
    ) -> Vec<crate::simulate::ViewComparisonRow> {
        let snap = self.active_snapshot();
        crate::simulate::compare_all_views_with_mode_for_state(&snap.config, &snap.env, req, mode)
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

    /// Returns the count of accepted DNS-over-HTTPS connections (`None` when DoH is disabled).
    #[must_use]
    pub fn doh_accepted_connections(&self) -> Option<u64> {
        self.doh_server
            .as_ref()
            .map(RunningDohServer::accepted_connections)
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
#[path = "runtime_tests.rs"]
mod tests;
