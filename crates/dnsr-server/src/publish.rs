//! Single internal coordinator owning serving-snapshot construction, publication serialization,
//! strictly monotonic publication/content/config revision allocation, immediate and deployment
//! rollback history, and LKG persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use dnsr_authoritative::ViewRouter;
use dnsr_observe::{
    BoundedEventQueue, EventLevel, MetricsRegistry, OperationalEvent, ViewMetricsRegistry,
};
use dnsr_service::{ClientProfile, DnsPipeline, ResolutionEnvironment};

use crate::config::{
    DynamicSeedMap, ResolvedConfig, ResolverCacheMap, UpstreamBootstrapStatus, ViewPolicyMap,
    ZoneGenMap, ZoneStateMap,
};
use crate::config::{UpstreamTcpTransport, UpstreamUdpTransport};
use crate::runtime::{ServingSnapshot, persist_lkg_snapshot};
use crate::secondary::{ExpiredSecondarySet, SecondarySnapshotMap};
use crate::update::DynamicSnapshotMap;

/// Typed state transition applied through [`PublicationCoordinator::apply_change_locked`].
///
/// Every omitted field on `DynamicUpdate`, `SecondaryRefresh`, and `SecondaryExpire` inherits
/// directly from the active snapshot so unrelated state cannot be dropped or overwritten.
pub(crate) enum PublicationChange {
    /// Atomic configuration/policy/static-zone deployment reload.
    ///
    /// Allocates a new `config_revision` and updates both immediate and deployment rollback targets.
    ConfigReload {
        config: Arc<ResolvedConfig>,
        router: Arc<ViewRouter>,
        zone_generations: Arc<ZoneGenMap>,
        zone_states: Arc<ZoneStateMap>,
        pipeline: Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
        view_metrics: Option<Arc<ViewMetricsRegistry>>,
        resolver_caches: ResolverCacheMap,
        dynamic_snapshots: Arc<DynamicSnapshotMap>,
        dynamic_seed_contents: Arc<DynamicSeedMap>,
        expired_secondary_zones: Arc<ExpiredSecondarySet>,
        compiled_profiles: Arc<[ClientProfile]>,
        compiled_view_policies: Arc<ViewPolicyMap>,
        env: Arc<ResolutionEnvironment>,
        inlined_zones: Arc<BTreeMap<String, String>>,
        inlined_rpz: Arc<BTreeMap<String, String>>,
        upstream_bootstrap: Arc<[UpstreamBootstrapStatus]>,
        event_message: String,
    },
    /// RFC 2136 dynamic primary zone mutation.
    ///
    /// Preserves `config_revision` and never overwrites `previous_deployment`.
    DynamicUpdate {
        router: Arc<ViewRouter>,
        env: Arc<ResolutionEnvironment>,
        zone_generations: Arc<ZoneGenMap>,
        zone_states: Arc<ZoneStateMap>,
        dynamic_snapshots: Arc<DynamicSnapshotMap>,
        pipeline: Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
        view_metrics: Option<Arc<ViewMetricsRegistry>>,
        resolver_caches: ResolverCacheMap,
        inlined_zones: Arc<BTreeMap<String, String>>,
        event_message: String,
    },
    /// Replicated secondary zone publication or recovery.
    ///
    /// Preserves `config_revision` and never overwrites `previous_deployment`.
    SecondaryRefresh {
        router: Arc<ViewRouter>,
        env: Arc<ResolutionEnvironment>,
        zone_generations: Arc<ZoneGenMap>,
        secondary_snapshots: Arc<SecondarySnapshotMap>,
        expired_secondary_zones: Arc<ExpiredSecondarySet>,
        pipeline: Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
        view_metrics: Option<Arc<ViewMetricsRegistry>>,
        resolver_caches: ResolverCacheMap,
        event_message: String,
    },
    /// Replicated secondary zone expiry withdrawal.
    ///
    /// Preserves `config_revision` and never overwrites `previous_deployment`.
    SecondaryExpire {
        router: Arc<ViewRouter>,
        env: Arc<ResolutionEnvironment>,
        zone_generations: Arc<ZoneGenMap>,
        secondary_snapshots: Arc<SecondarySnapshotMap>,
        expired_secondary_zones: Arc<ExpiredSecondarySet>,
        pipeline: Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
        view_metrics: Option<Arc<ViewMetricsRegistry>>,
        resolver_caches: ResolverCacheMap,
        event_message: String,
    },
    /// Immediate snapshot rollback to `previous_snapshot`.
    RollbackLast {
        config: Arc<ResolvedConfig>,
        router: Arc<ViewRouter>,
        env: Arc<ResolutionEnvironment>,
        zone_generations: Arc<ZoneGenMap>,
        zone_states: Arc<ZoneStateMap>,
        pipeline: Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
        view_metrics: Option<Arc<ViewMetricsRegistry>>,
        resolver_caches: ResolverCacheMap,
        dynamic_snapshots: Arc<DynamicSnapshotMap>,
        dynamic_seed_contents: Arc<DynamicSeedMap>,
        compiled_profiles: Arc<[ClientProfile]>,
        compiled_view_policies: Arc<ViewPolicyMap>,
        inlined_zones: Arc<BTreeMap<String, String>>,
        inlined_rpz: Arc<BTreeMap<String, String>>,
        restored_content_revision: u64,
        restored_config_revision: u64,
        prev_pub_rev: u64,
    },
    /// Deployment-only rollback restoring prior config/static zones/policy while preserving live
    /// dynamic and secondary state.
    DeploymentRollback {
        config: Arc<ResolvedConfig>,
        router: Arc<ViewRouter>,
        env: Arc<ResolutionEnvironment>,
        zone_generations: Arc<ZoneGenMap>,
        zone_states: Arc<ZoneStateMap>,
        pipeline: Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
        view_metrics: Option<Arc<ViewMetricsRegistry>>,
        resolver_caches: ResolverCacheMap,
        dynamic_snapshots: Arc<DynamicSnapshotMap>,
        dynamic_seed_contents: Arc<DynamicSeedMap>,
        secondary_snapshots: Arc<SecondarySnapshotMap>,
        expired_secondary_zones: Arc<ExpiredSecondarySet>,
        compiled_profiles: Arc<[ClientProfile]>,
        compiled_view_policies: Arc<ViewPolicyMap>,
        inlined_zones: Arc<BTreeMap<String, String>>,
        inlined_rpz: Arc<BTreeMap<String, String>>,
        restored_config_revision: u64,
        /// `Some(rev)` when merged dynamic/secondary state matches `prev_dep`; `None` allocates a
        /// fresh strictly monotonic content revision so distinct states never collide.
        restored_content_revision: Option<u64>,
        prev_pub_rev: u64,
    },
}

/// Inputs used once at runtime boot to construct the initial [`ServingSnapshot`].
pub(crate) struct InitialSnapshotParts {
    pub publication_revision: u64,
    pub content_revision: u64,
    pub published_at_epoch_secs: u64,
    pub config: Arc<ResolvedConfig>,
    pub router: Arc<ViewRouter>,
    pub zone_generations: Arc<ZoneGenMap>,
    pub zone_states: Arc<ZoneStateMap>,
    pub pipeline: Option<Arc<DnsPipeline<UpstreamUdpTransport, UpstreamTcpTransport>>>,
    pub view_metrics: Option<Arc<ViewMetricsRegistry>>,
    pub resolver_caches: ResolverCacheMap,
    pub dynamic_snapshots: Arc<DynamicSnapshotMap>,
    pub dynamic_seed_contents: Arc<DynamicSeedMap>,
    pub compiled_profiles: Arc<[ClientProfile]>,
    pub compiled_view_policies: Arc<ViewPolicyMap>,
    pub env: Arc<ResolutionEnvironment>,
    pub inlined_zones: Arc<BTreeMap<String, String>>,
    pub inlined_rpz: Arc<BTreeMap<String, String>>,
    pub upstream_bootstrap: Arc<[UpstreamBootstrapStatus]>,
}

/// Single authoritative owner of all [`ServingSnapshot`] constructions, transitions, and
/// revision counters.
pub(crate) struct PublicationCoordinator {
    publish_lock: Mutex<()>,
    snapshot: Arc<RwLock<Arc<ServingSnapshot>>>,
    snapshot_epoch: AtomicU64,
    previous_snapshot: Mutex<Option<Arc<ServingSnapshot>>>,
    previous_deployment: Mutex<Option<Arc<ServingSnapshot>>>,
    next_content_revision: AtomicU64,
    next_config_revision: AtomicU64,
    metrics: Arc<MetricsRegistry>,
    events: Arc<BoundedEventQueue>,
}

impl PublicationCoordinator {
    /// Constructs the initial [`ServingSnapshot`] (with `config_revision = 1`) and returns a
    /// seeded [`PublicationCoordinator`] alongside the initial snapshot handle.
    #[must_use]
    pub(crate) fn from_initial(
        parts: InitialSnapshotParts,
        metrics: Arc<MetricsRegistry>,
        events: Arc<BoundedEventQueue>,
    ) -> (Self, Arc<ServingSnapshot>) {
        let initial_snapshot = Arc::new(ServingSnapshot {
            revision: parts.publication_revision,
            publication_revision: parts.publication_revision,
            content_revision: parts.content_revision,
            config_revision: 1,
            published_at_epoch_secs: parts.published_at_epoch_secs,
            config: parts.config,
            router: parts.router,
            zone_generations: parts.zone_generations,
            zone_states: parts.zone_states,
            pipeline: parts.pipeline,
            view_metrics: parts.view_metrics.clone(),
            resolver_caches: parts.resolver_caches,
            secondary_snapshots: Arc::new(BTreeMap::new()),
            expired_secondary_zones: Arc::new(BTreeSet::new()),
            dynamic_snapshots: parts.dynamic_snapshots,
            dynamic_seed_contents: parts.dynamic_seed_contents,
            compiled_profiles: parts.compiled_profiles,
            compiled_view_policies: parts.compiled_view_policies,
            env: parts.env,
            inlined_zones: parts.inlined_zones,
            inlined_rpz: parts.inlined_rpz,
            upstream_bootstrap: parts.upstream_bootstrap,
        });
        let next_content_rev = initial_snapshot.content_revision.saturating_add(1);
        metrics.set_view_metrics(parts.view_metrics);
        let coordinator = Self {
            publish_lock: Mutex::new(()),
            snapshot: Arc::new(RwLock::new(Arc::clone(&initial_snapshot))),
            snapshot_epoch: AtomicU64::new(0),
            previous_snapshot: Mutex::new(None),
            previous_deployment: Mutex::new(None),
            next_content_revision: AtomicU64::new(next_content_rev),
            next_config_revision: AtomicU64::new(2),
            metrics,
            events,
        };
        (coordinator, initial_snapshot)
    }

    /// Acquires the publication mutex serializing every serving-state transition.
    pub(crate) fn lock(&self) -> MutexGuard<'_, ()> {
        self.publish_lock
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    /// Returns a cloned handle to the currently active [`ServingSnapshot`].
    #[must_use]
    pub(crate) fn active_snapshot(&self) -> Arc<ServingSnapshot> {
        Arc::clone(&self.snapshot.read().unwrap_or_else(|err| err.into_inner()))
    }

    /// Returns the atomic epoch incremented on every publication swap for worker-local caches.
    #[must_use]
    pub(crate) const fn snapshot_epoch(&self) -> &AtomicU64 {
        &self.snapshot_epoch
    }

    /// Borrows the underlying snapshot `RwLock` for worker-local cache refreshes.
    #[must_use]
    pub(crate) fn snapshot_lock(&self) -> &RwLock<Arc<ServingSnapshot>> {
        &self.snapshot
    }

    /// Clones the shared snapshot `Arc<RwLock<...>>` for read-only HTTP diagnostics state.
    #[must_use]
    pub(crate) fn snapshot_arc(&self) -> Arc<RwLock<Arc<ServingSnapshot>>> {
        Arc::clone(&self.snapshot)
    }

    /// Returns `true` when a previous snapshot is available for immediate rollback.
    #[must_use]
    pub(crate) fn has_previous(&self) -> bool {
        self.previous_snapshot
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .is_some()
    }

    /// Returns `true` when a previous config deployment is available for deployment rollback.
    #[must_use]
    pub(crate) fn has_previous_deployment(&self) -> bool {
        self.previous_deployment
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .is_some()
    }

    /// Clones the immediate previous snapshot while holding the publication lock.
    pub(crate) fn peek_previous_locked(
        &self,
        _guard: &MutexGuard<'_, ()>,
    ) -> Option<Arc<ServingSnapshot>> {
        self.previous_snapshot
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Clones the previous config deployment snapshot while holding the publication lock.
    pub(crate) fn peek_previous_deployment_locked(
        &self,
        _guard: &MutexGuard<'_, ()>,
    ) -> Option<Arc<ServingSnapshot>> {
        self.previous_deployment
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Allocates a strictly monotonic, never-reused content revision identifier.
    fn allocate_content_revision(&self) -> u64 {
        self.next_content_revision.fetch_add(1, Ordering::AcqRel)
    }

    /// Allocates a strictly monotonic config deployment revision identifier.
    fn allocate_config_revision(&self) -> u64 {
        self.next_config_revision.fetch_add(1, Ordering::AcqRel)
    }

    /// Derives and atomically publishes the next [`ServingSnapshot`] from `current` and `change`.
    pub(crate) fn apply_change_locked(
        &self,
        _guard: &MutexGuard<'_, ()>,
        current: Arc<ServingSnapshot>,
        change: PublicationChange,
        now: u64,
    ) -> Arc<ServingSnapshot> {
        let next_pub_rev = current.publication_revision.saturating_add(1);
        let mut update_prev_deployment = false;
        let mut record_reload_metric = false;
        let mut persist_lkg = false;
        let event_category: &'static str;
        let event_message: String;

        let next = match change {
            PublicationChange::ConfigReload {
                config,
                router,
                zone_generations,
                zone_states,
                pipeline,
                view_metrics,
                resolver_caches,
                dynamic_snapshots,
                dynamic_seed_contents,
                expired_secondary_zones,
                compiled_profiles,
                compiled_view_policies,
                env,
                inlined_zones,
                inlined_rpz,
                upstream_bootstrap,
                event_message: msg,
            } => {
                update_prev_deployment = true;
                record_reload_metric = true;
                persist_lkg = true;
                event_category = "reload";
                event_message = msg;
                ServingSnapshot {
                    revision: next_pub_rev,
                    publication_revision: next_pub_rev,
                    content_revision: self.allocate_content_revision(),
                    config_revision: self.allocate_config_revision(),
                    published_at_epoch_secs: now,
                    config,
                    router,
                    zone_generations,
                    zone_states,
                    pipeline,
                    view_metrics,
                    resolver_caches,
                    secondary_snapshots: Arc::clone(&current.secondary_snapshots),
                    expired_secondary_zones,
                    dynamic_snapshots,
                    dynamic_seed_contents,
                    compiled_profiles,
                    compiled_view_policies,
                    env,
                    inlined_zones,
                    inlined_rpz,
                    upstream_bootstrap,
                }
            }
            PublicationChange::DynamicUpdate {
                router,
                env,
                zone_generations,
                zone_states,
                dynamic_snapshots,
                pipeline,
                view_metrics,
                resolver_caches,
                inlined_zones,
                event_message: msg,
            } => {
                persist_lkg = true;
                event_category = "update";
                event_message = msg;
                ServingSnapshot {
                    revision: next_pub_rev,
                    publication_revision: next_pub_rev,
                    content_revision: self.allocate_content_revision(),
                    config_revision: current.config_revision,
                    published_at_epoch_secs: now,
                    config: Arc::clone(&current.config),
                    router,
                    zone_generations,
                    zone_states,
                    pipeline,
                    view_metrics,
                    resolver_caches,
                    secondary_snapshots: Arc::clone(&current.secondary_snapshots),
                    expired_secondary_zones: Arc::clone(&current.expired_secondary_zones),
                    dynamic_snapshots,
                    dynamic_seed_contents: Arc::clone(&current.dynamic_seed_contents),
                    compiled_profiles: Arc::clone(&current.compiled_profiles),
                    compiled_view_policies: Arc::clone(&current.compiled_view_policies),
                    env,
                    inlined_zones,
                    inlined_rpz: Arc::clone(&current.inlined_rpz),
                    upstream_bootstrap: Arc::clone(&current.upstream_bootstrap),
                }
            }
            PublicationChange::SecondaryRefresh {
                router,
                env,
                zone_generations,
                secondary_snapshots,
                expired_secondary_zones,
                pipeline,
                view_metrics,
                resolver_caches,
                event_message: msg,
            }
            | PublicationChange::SecondaryExpire {
                router,
                env,
                zone_generations,
                secondary_snapshots,
                expired_secondary_zones,
                pipeline,
                view_metrics,
                resolver_caches,
                event_message: msg,
            } => {
                event_category = "secondary";
                event_message = msg;
                ServingSnapshot {
                    revision: next_pub_rev,
                    publication_revision: next_pub_rev,
                    content_revision: self.allocate_content_revision(),
                    config_revision: current.config_revision,
                    published_at_epoch_secs: now,
                    config: Arc::clone(&current.config),
                    router,
                    zone_generations,
                    zone_states: Arc::clone(&current.zone_states),
                    pipeline,
                    view_metrics,
                    resolver_caches,
                    secondary_snapshots,
                    expired_secondary_zones,
                    dynamic_snapshots: Arc::clone(&current.dynamic_snapshots),
                    dynamic_seed_contents: Arc::clone(&current.dynamic_seed_contents),
                    compiled_profiles: Arc::clone(&current.compiled_profiles),
                    compiled_view_policies: Arc::clone(&current.compiled_view_policies),
                    env,
                    inlined_zones: Arc::clone(&current.inlined_zones),
                    inlined_rpz: Arc::clone(&current.inlined_rpz),
                    upstream_bootstrap: Arc::clone(&current.upstream_bootstrap),
                }
            }
            PublicationChange::RollbackLast {
                config,
                router,
                env,
                zone_generations,
                zone_states,
                pipeline,
                view_metrics,
                resolver_caches,
                dynamic_snapshots,
                dynamic_seed_contents,
                compiled_profiles,
                compiled_view_policies,
                inlined_zones,
                inlined_rpz,
                restored_content_revision,
                restored_config_revision,
                prev_pub_rev,
            } => {
                record_reload_metric = true;
                persist_lkg = true;
                event_category = "rollback";
                event_message = format!(
                    "rolled back to revision {next_pub_rev} (from zone state at revision {prev_pub_rev})"
                );
                ServingSnapshot {
                    revision: next_pub_rev,
                    publication_revision: next_pub_rev,
                    content_revision: restored_content_revision,
                    config_revision: restored_config_revision,
                    published_at_epoch_secs: now,
                    config,
                    router,
                    zone_generations,
                    zone_states,
                    pipeline,
                    view_metrics,
                    resolver_caches,
                    secondary_snapshots: Arc::clone(&current.secondary_snapshots),
                    expired_secondary_zones: Arc::clone(&current.expired_secondary_zones),
                    dynamic_snapshots,
                    dynamic_seed_contents,
                    compiled_profiles,
                    compiled_view_policies,
                    env,
                    inlined_zones,
                    inlined_rpz,
                    upstream_bootstrap: Arc::clone(&current.upstream_bootstrap),
                }
            }
            PublicationChange::DeploymentRollback {
                config,
                router,
                env,
                zone_generations,
                zone_states,
                pipeline,
                view_metrics,
                resolver_caches,
                dynamic_snapshots,
                dynamic_seed_contents,
                secondary_snapshots,
                expired_secondary_zones,
                compiled_profiles,
                compiled_view_policies,
                inlined_zones,
                inlined_rpz,
                restored_config_revision,
                restored_content_revision,
                prev_pub_rev,
            } => {
                update_prev_deployment = true;
                record_reload_metric = true;
                persist_lkg = true;
                let content_revision =
                    restored_content_revision.unwrap_or_else(|| self.allocate_content_revision());
                event_category = "rollback";
                event_message = format!(
                    "rolled back deployment to config_revision {restored_config_revision} (from revision {prev_pub_rev})"
                );
                ServingSnapshot {
                    revision: next_pub_rev,
                    publication_revision: next_pub_rev,
                    content_revision,
                    config_revision: restored_config_revision,
                    published_at_epoch_secs: now,
                    config,
                    router,
                    zone_generations,
                    zone_states,
                    pipeline,
                    view_metrics,
                    resolver_caches,
                    secondary_snapshots,
                    expired_secondary_zones,
                    dynamic_snapshots,
                    dynamic_seed_contents,
                    compiled_profiles,
                    compiled_view_policies,
                    env,
                    inlined_zones,
                    inlined_rpz,
                    upstream_bootstrap: Arc::clone(&current.upstream_bootstrap),
                }
            }
        };

        let zone_count = next.zone_generations.len();
        let next_arc = Arc::new(next);
        {
            let mut guard = self.snapshot.write().unwrap_or_else(|err| err.into_inner());
            *guard = Arc::clone(&next_arc);
        }
        self.snapshot_epoch.fetch_add(1, Ordering::Release);
        if update_prev_deployment {
            *self
                .previous_deployment
                .lock()
                .unwrap_or_else(|err| err.into_inner()) = Some(Arc::clone(&current));
        }
        *self
            .previous_snapshot
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(current);

        self.metrics.set_view_metrics(next_arc.view_metrics.clone());
        self.metrics
            .set_active_zones(u64::try_from(zone_count).unwrap_or(u64::MAX));
        if record_reload_metric {
            self.metrics.record_zone_reload(true);
        }
        if persist_lkg {
            persist_lkg_snapshot(&self.metrics, &self.events, &next_arc, now);
        }
        let _ = self.events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Info,
            category: event_category,
            message: event_message,
        });
        next_arc
    }

    /// Records a rejected reload metric and error operational event.
    pub(crate) fn record_reload_error(&self, now: u64, message: String) {
        self.metrics.record_zone_reload(false);
        let _ = self.events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Error,
            category: "reload",
            message,
        });
    }
}
