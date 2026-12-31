//! Single internal coordinator owning serving-snapshot publication, lock serialization,
//! strictly monotonic publication and content revision allocation, rollback history, and LKG
//! persistence across config reloads, dynamic updates, secondary refreshes, and rollbacks.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use dnsr_observe::{BoundedEventQueue, EventLevel, MetricsRegistry, OperationalEvent};

use crate::runtime::{ServingSnapshot, persist_lkg_snapshot};

/// Single authoritative owner of all [`ServingSnapshot`] transitions and revision counters.
pub(crate) struct PublicationCoordinator {
    publish_lock: Mutex<()>,
    snapshot: Arc<RwLock<Arc<ServingSnapshot>>>,
    snapshot_epoch: AtomicU64,
    previous_snapshot: Mutex<Option<Arc<ServingSnapshot>>>,
    next_content_revision: AtomicU64,
    metrics: Arc<MetricsRegistry>,
    events: Arc<BoundedEventQueue>,
}

impl PublicationCoordinator {
    /// Creates a [`PublicationCoordinator`] seeded with `initial_snapshot`.
    #[must_use]
    pub(crate) fn new(
        initial_snapshot: Arc<ServingSnapshot>,
        metrics: Arc<MetricsRegistry>,
        events: Arc<BoundedEventQueue>,
    ) -> Self {
        let next_content_rev = initial_snapshot.content_revision.saturating_add(1);
        Self {
            publish_lock: Mutex::new(()),
            snapshot: Arc::new(RwLock::new(initial_snapshot)),
            snapshot_epoch: AtomicU64::new(0),
            previous_snapshot: Mutex::new(None),
            next_content_revision: AtomicU64::new(next_content_rev),
            metrics,
            events,
        }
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

    /// Returns `true` when a previous snapshot is available for rollback.
    #[must_use]
    pub(crate) fn has_previous(&self) -> bool {
        self.previous_snapshot
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .is_some()
    }

    /// Clones the previous snapshot while holding the publication lock without removing it.
    pub(crate) fn peek_previous_locked(
        &self,
        _guard: &MutexGuard<'_, ()>,
    ) -> Option<Arc<ServingSnapshot>> {
        self.previous_snapshot
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Allocates a strictly monotonic, never-reused content revision identifier.
    fn allocate_content_revision(&self) -> u64 {
        self.next_content_revision.fetch_add(1, Ordering::AcqRel)
    }

    /// Publishes a brand-new serving snapshot with a fresh monotonic `publication_revision` and a
    /// fresh never-reused `content_revision`, storing `current` as the rollback target.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_new_content_locked(
        &self,
        _guard: &MutexGuard<'_, ()>,
        current: Arc<ServingSnapshot>,
        mut next: ServingSnapshot,
        now: u64,
        zone_count: usize,
        record_reload_metric: bool,
        persist_lkg: bool,
        event_category: &'static str,
        event_message: String,
    ) -> Arc<ServingSnapshot> {
        let next_pub_rev = current.publication_revision.saturating_add(1);
        let next_content_rev = self.allocate_content_revision();
        next.revision = next_pub_rev;
        next.publication_revision = next_pub_rev;
        next.content_revision = next_content_rev;
        next.published_at_epoch_secs = now;

        let next_arc = Arc::new(next);
        {
            let mut guard = self.snapshot.write().unwrap_or_else(|err| err.into_inner());
            *guard = Arc::clone(&next_arc);
        }
        self.snapshot_epoch.fetch_add(1, Ordering::Release);
        *self
            .previous_snapshot
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(current);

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

    /// Publishes a rollback snapshot advancing `publication_revision` while restoring
    /// `restored_content_revision` without decrementing `next_content_revision`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_rollback_locked(
        &self,
        _guard: &MutexGuard<'_, ()>,
        current: Arc<ServingSnapshot>,
        mut restored: ServingSnapshot,
        restored_content_revision: u64,
        prev_pub_rev: u64,
        now: u64,
        zone_count: usize,
    ) -> Arc<ServingSnapshot> {
        let next_pub_rev = current.publication_revision.saturating_add(1);
        restored.revision = next_pub_rev;
        restored.publication_revision = next_pub_rev;
        restored.content_revision = restored_content_revision;
        restored.published_at_epoch_secs = now;

        let restored_arc = Arc::new(restored);
        {
            let mut guard = self.snapshot.write().unwrap_or_else(|err| err.into_inner());
            *guard = Arc::clone(&restored_arc);
        }
        self.snapshot_epoch.fetch_add(1, Ordering::Release);
        *self
            .previous_snapshot
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(current);

        self.metrics
            .set_active_zones(u64::try_from(zone_count).unwrap_or(u64::MAX));
        self.metrics.record_zone_reload(true);
        persist_lkg_snapshot(&self.metrics, &self.events, &restored_arc, now);
        let _ = self.events.push(OperationalEvent {
            timestamp_epoch_secs: now,
            level: EventLevel::Info,
            category: "rollback",
            message: format!(
                "rolled back to revision {next_pub_rev} (from zone state at revision {prev_pub_rev})"
            ),
        });
        restored_arc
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
