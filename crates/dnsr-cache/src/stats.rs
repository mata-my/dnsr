//! Lock-free per-store cache telemetry counters and point-in-time snapshots.

use std::sync::atomic::{AtomicU64, Ordering};

/// Point-in-time statistics snapshot for one cache store (positive, negative, or failure).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StoreStatsSnapshot {
    /// Fresh cache hits served.
    pub hits: u64,
    /// Expired entries served under RFC 8767 serve-stale.
    pub stale_hits: u64,
    /// Cache misses observed for this store.
    pub misses: u64,
    /// Entries inserted or replaced.
    pub inserts: u64,
    /// Entries removed due to TTL expiration.
    pub expirations: u64,
    /// Entries evicted due to entry count or memory budget limits.
    pub evictions: u64,
    /// Current live entry count in this store.
    pub entries: u64,
    /// Current approximate memory footprint in bytes.
    pub estimated_bytes: u64,
}

/// Combined telemetry snapshot across positive, negative, and failure cache stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheStatsSnapshot {
    /// Positive RRset store counters.
    pub positive: StoreStatsSnapshot,
    /// RFC 2308 negative store counters.
    pub negative: StoreStatsSnapshot,
    /// RFC 9520 failure store counters.
    pub failure: StoreStatsSnapshot,
}

#[derive(Debug, Default)]
struct StoreCounters {
    hits: AtomicU64,
    stale_hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
    expirations: AtomicU64,
    evictions: AtomicU64,
    entries: AtomicU64,
    estimated_bytes: AtomicU64,
}

impl StoreCounters {
    fn snapshot(&self) -> StoreStatsSnapshot {
        StoreStatsSnapshot {
            hits: self.hits.load(Ordering::Relaxed),
            stale_hits: self.stale_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            expirations: self.expirations.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries: self.entries.load(Ordering::Relaxed),
            estimated_bytes: self.estimated_bytes.load(Ordering::Relaxed),
        }
    }

    fn set_occupancy(&self, entries: usize, estimated_bytes: usize) {
        self.entries.store(
            u64::try_from(entries).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.estimated_bytes.store(
            u64::try_from(estimated_bytes).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

/// Lock-free atomic counter bank shared by a [`crate::DnsCache`].
#[derive(Debug, Default)]
pub struct CacheStats {
    positive: StoreCounters,
    negative: StoreCounters,
    failure: StoreCounters,
}

impl CacheStats {
    /// Creates zero-initialized cache statistics counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures a point-in-time snapshot across all three stores.
    #[must_use]
    pub fn snapshot(&self) -> CacheStatsSnapshot {
        CacheStatsSnapshot {
            positive: self.positive.snapshot(),
            negative: self.negative.snapshot(),
            failure: self.failure.snapshot(),
        }
    }

    pub(crate) fn record_positive_hit(&self) {
        let _ = self.positive.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_positive_stale_hit(&self) {
        let _ = self.positive.stale_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_positive_miss(&self) {
        let _ = self.positive.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_positive_insert(&self) {
        let _ = self.positive.inserts.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_positive_expiration(&self) {
        let _ = self.positive.expirations.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_positive_eviction(&self) {
        let _ = self.positive.evictions.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn set_positive_occupancy(&self, entries: usize, bytes: usize) {
        self.positive.set_occupancy(entries, bytes);
    }

    pub(crate) fn record_negative_hit(&self) {
        let _ = self.negative.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_negative_stale_hit(&self) {
        let _ = self.negative.stale_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_negative_miss(&self) {
        let _ = self.negative.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_negative_insert(&self) {
        let _ = self.negative.inserts.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_negative_expiration(&self) {
        let _ = self.negative.expirations.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_negative_eviction(&self) {
        let _ = self.negative.evictions.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn set_negative_occupancy(&self, entries: usize, bytes: usize) {
        self.negative.set_occupancy(entries, bytes);
    }

    pub(crate) fn record_failure_hit(&self) {
        let _ = self.failure.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_failure_miss(&self) {
        let _ = self.failure.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_failure_insert(&self) {
        let _ = self.failure.inserts.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_failure_expiration(&self) {
        let _ = self.failure.expirations.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_failure_eviction(&self) {
        let _ = self.failure.evictions.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn set_failure_occupancy(&self, entries: usize, bytes: usize) {
        self.failure.set_occupancy(entries, bytes);
    }
}
