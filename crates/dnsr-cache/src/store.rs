//! Strictly separated, bounded LRU positive, RFC 2308 negative, and RFC 9520 failure caches.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::mem::size_of;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use dnsr_proto::{
    Name, RData, RecordClass, RecordType, ResourceLimits, ResourceRecord, Ttl, WireWriter,
};

use crate::clock::CacheClock;
use crate::config::CacheConfig;
use crate::stats::{CacheStats, CacheStatsSnapshot};

/// Partitioned cache lookup key enforcing strict profile/view isolation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Logical profile or view namespace isolating unrelated callers.
    pub partition: String,
    /// Queried domain name (matched ASCII case-insensitively via [`Name`]).
    pub qname: Name,
    /// Queried DNS record type.
    pub qtype: RecordType,
    /// Queried DNS record class.
    pub qclass: RecordClass,
}

impl CacheKey {
    /// Constructs a new partitioned `CacheKey`.
    #[must_use]
    pub fn new(
        partition: impl Into<String>,
        qname: Name,
        qtype: RecordType,
        qclass: RecordClass,
    ) -> Self {
        Self {
            partition: partition.into(),
            qname,
            qtype,
            qclass,
        }
    }
}

/// Classification of an RFC 2308 negative cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegativeKind {
    /// Domain name does not exist (`NXDOMAIN`).
    NxDomain,
    /// Domain name exists without records for the requested type (`NODATA`).
    NoData,
}

/// Classification of an RFC 9520 resolution failure cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureKind {
    /// Upstream returned `SERVFAIL`.
    ServFail,
    /// Upstream query timed out.
    Timeout,
    /// No upstream could be reached.
    UpstreamUnavailable,
    /// DNSSEC validation rejected the response (`Bogus`).
    Bogus,
}

/// Cached DNSSEC validation outcome stored alongside cache entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CachedValidation {
    /// Entry was cached without running DNSSEC validation.
    #[default]
    Unvalidated,
    /// Entry passed cryptographic DNSSEC validation.
    Secure,
    /// Entry was proven unsigned outside any covering trust anchor.
    Insecure,
    /// Validation could not be completed (for example, unsupported algorithm).
    Indeterminate,
}

/// DNSSEC validation metadata attached to cached DNS entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CacheValidationMeta {
    /// DNSSEC validation classification at insertion time.
    pub status: CachedValidation,
    /// Trust-anchor store generation active when this entry was validated.
    pub trust_anchor_gen: u64,
    /// Earliest covering `RRSIG` expiration timestamp (Unix epoch seconds), if validated.
    pub sig_expires_at: Option<u32>,
}

/// Positive RRset returned by [`DnsCache::lookup`] with decremented remaining TTLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositiveHit {
    /// Cached resource records with TTLs clamped to `remaining_ttl`.
    pub records: Vec<ResourceRecord>,
    /// Cached authority section records with TTLs clamped to `remaining_ttl`.
    pub authority: Vec<ResourceRecord>,
    /// Cached non-`OPT` additional section records with TTLs clamped to `remaining_ttl`.
    pub additionals: Vec<ResourceRecord>,
    /// Remaining lifetime (never exceeds original TTL; clamped on stale hits).
    pub remaining_ttl: Ttl,
    /// Effective TTL recorded at insertion time.
    pub original_ttl: Ttl,
    /// `true` when returned past expiration under RFC 8767 serve-stale.
    pub is_stale: bool,
    /// `true` when remaining lifetime is at or below 10% of `original_ttl` (or stale).
    pub prefetch_recommended: bool,
    /// DNSSEC validation metadata recorded when this entry was inserted.
    pub validation: CacheValidationMeta,
}

/// Negative response returned by [`DnsCache::lookup`] (RFC 2308).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegativeHit {
    /// `NXDOMAIN` or `NODATA`.
    pub kind: NegativeKind,
    /// Optional authority `SOA` record with TTL decremented to `remaining_ttl`.
    pub soa: Option<ResourceRecord>,
    /// Remaining lifetime (never exceeds original TTL; clamped on stale hits).
    pub remaining_ttl: Ttl,
    /// `true` when returned past expiration under RFC 8767 serve-stale.
    pub is_stale: bool,
    /// DNSSEC validation metadata recorded when this entry was inserted.
    pub validation: CacheValidationMeta,
}

/// Negative resolution failure entry returned by [`DnsCache::lookup`] (RFC 9520).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureHit {
    /// Transient or validation failure classification.
    pub kind: FailureKind,
    /// Remaining failure-cache backoff duration.
    pub remaining_ttl: Ttl,
    /// DNSSEC validation metadata recorded when this entry was inserted.
    pub validation: CacheValidationMeta,
}

/// Result of querying [`DnsCache::lookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookup {
    /// Fresh or stale positive RRset match.
    Positive(PositiveHit),
    /// Fresh or stale RFC 2308 negative match.
    Negative(NegativeHit),
    /// Fresh RFC 9520 failure backoff entry.
    Failure(FailureHit),
    /// No usable cached entry.
    Miss,
}

#[derive(Debug, Clone)]
struct PositiveValue {
    records: Arc<[ResourceRecord]>,
    authority: Arc<[ResourceRecord]>,
    additionals: Arc<[ResourceRecord]>,
    inserted_at_ms: u64,
    original_ttl: Ttl,
    original_ttl_ms: u64,
    expires_at_ms: u64,
    validation: CacheValidationMeta,
}

#[derive(Debug, Clone)]
struct NegativeValue {
    kind: NegativeKind,
    soa: Option<ResourceRecord>,
    expires_at_ms: u64,
    validation: CacheValidationMeta,
}

#[derive(Debug, Clone, Copy)]
struct FailureValue {
    kind: FailureKind,
    expires_at_ms: u64,
    validation: CacheValidationMeta,
}

struct LruEntry<V> {
    seq: u64,
    approx_bytes: usize,
    value: V,
}

struct LruStore<V> {
    map: HashMap<CacheKey, LruEntry<V>>,
    order: BTreeMap<u64, CacheKey>,
    approx_bytes: usize,
}

impl<V> Default for LruStore<V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            order: BTreeMap::new(),
            approx_bytes: 0,
        }
    }
}

impl<V> LruStore<V> {
    fn len(&self) -> usize {
        self.map.len()
    }

    fn oldest_seq(&self) -> Option<u64> {
        self.order.keys().next().copied()
    }

    fn insert(&mut self, key: CacheKey, value: V, approx_bytes: usize, seq: u64) {
        if let Some(prev) = self.map.remove(&key) {
            let _ = self.order.remove(&prev.seq);
            self.approx_bytes = self.approx_bytes.saturating_sub(prev.approx_bytes);
        }
        let _ = self.order.insert(seq, key.clone());
        let _ = self.map.insert(
            key,
            LruEntry {
                seq,
                approx_bytes,
                value,
            },
        );
        self.approx_bytes = self.approx_bytes.saturating_add(approx_bytes);
    }

    fn touch(&mut self, key: &CacheKey, next_seq: u64) -> Option<&V> {
        let entry = self.map.get_mut(key)?;
        let old_seq = entry.seq;
        entry.seq = next_seq;
        let _ = self.order.remove(&old_seq);
        let _ = self.order.insert(next_seq, key.clone());
        Some(&entry.value)
    }

    fn peek(&self, key: &CacheKey) -> Option<&V> {
        self.map.get(key).map(|entry| &entry.value)
    }

    fn remove(&mut self, key: &CacheKey) -> bool {
        if let Some(prev) = self.map.remove(key) {
            let _ = self.order.remove(&prev.seq);
            self.approx_bytes = self.approx_bytes.saturating_sub(prev.approx_bytes);
            true
        } else {
            false
        }
    }

    fn pop_oldest(&mut self) -> bool {
        let Some((_, key)) = self.order.pop_first() else {
            return false;
        };
        if let Some(prev) = self.map.remove(&key) {
            self.approx_bytes = self.approx_bytes.saturating_sub(prev.approx_bytes);
            true
        } else {
            false
        }
    }

    fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&CacheKey) -> bool,
    {
        let removed: Vec<(CacheKey, u64, usize)> = self
            .map
            .iter()
            .filter(|(k, _)| !keep(k))
            .map(|(k, e)| (k.clone(), e.seq, e.approx_bytes))
            .collect();
        for (key, seq, bytes) in removed {
            let _ = self.map.remove(&key);
            let _ = self.order.remove(&seq);
            self.approx_bytes = self.approx_bytes.saturating_sub(bytes);
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.approx_bytes = 0;
    }
}

#[derive(Default)]
struct CacheInner {
    next_seq: u64,
    positive: LruStore<PositiveValue>,
    negative: LruStore<NegativeValue>,
    failure: LruStore<FailureValue>,
}

impl CacheInner {
    fn alloc_seq(&mut self) -> u64 {
        if let Some(next) = self.next_seq.checked_add(1) {
            self.next_seq = next;
            return next;
        }
        self.recompact_sequences();
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn recompact_sequences(&mut self) {
        enum StoreKind {
            Positive,
            Negative,
            Failure,
        }
        let mut all: Vec<(u64, StoreKind, CacheKey)> = Vec::with_capacity(
            self.positive
                .len()
                .saturating_add(self.negative.len())
                .saturating_add(self.failure.len()),
        );
        for (seq, key) in &self.positive.order {
            all.push((*seq, StoreKind::Positive, key.clone()));
        }
        for (seq, key) in &self.negative.order {
            all.push((*seq, StoreKind::Negative, key.clone()));
        }
        for (seq, key) in &self.failure.order {
            all.push((*seq, StoreKind::Failure, key.clone()));
        }
        all.sort_unstable_by_key(|(seq, _, _)| *seq);

        self.positive.order.clear();
        self.negative.order.clear();
        self.failure.order.clear();
        let mut seq = 0u64;
        for (_, kind, key) in all {
            seq = seq.saturating_add(1);
            match kind {
                StoreKind::Positive => {
                    if let Some(entry) = self.positive.map.get_mut(&key) {
                        entry.seq = seq;
                        let _ = self.positive.order.insert(seq, key);
                    }
                }
                StoreKind::Negative => {
                    if let Some(entry) = self.negative.map.get_mut(&key) {
                        entry.seq = seq;
                        let _ = self.negative.order.insert(seq, key);
                    }
                }
                StoreKind::Failure => {
                    if let Some(entry) = self.failure.map.get_mut(&key) {
                        entry.seq = seq;
                        let _ = self.failure.order.insert(seq, key);
                    }
                }
            }
        }
        self.next_seq = seq;
    }

    fn total_bytes(&self) -> usize {
        self.positive
            .approx_bytes
            .saturating_add(self.negative.approx_bytes)
            .saturating_add(self.failure.approx_bytes)
    }

    fn evict_for_memory(&mut self, max_memory_bytes: usize, stats: &CacheStats) {
        while self.total_bytes() > max_memory_bytes {
            let pos = self.positive.oldest_seq();
            let neg = self.negative.oldest_seq();
            let fail = self.failure.oldest_seq();
            match (pos, neg, fail) {
                (Some(p), n, f) if n.is_none_or(|nv| p <= nv) && f.is_none_or(|fv| p <= fv) => {
                    if self.positive.pop_oldest() {
                        stats.record_positive_eviction();
                    }
                }
                (_, Some(n), f) if f.is_none_or(|fv| n <= fv) => {
                    if self.negative.pop_oldest() {
                        stats.record_negative_eviction();
                    }
                }
                (_, _, Some(_)) => {
                    if self.failure.pop_oldest() {
                        stats.record_failure_eviction();
                    }
                }
                (None, None, None) => break,
                _ => break,
            }
        }
    }

    fn sync_occupancy(&self, occ: &ShardOccupancy) {
        occ.pos_entries
            .store(self.positive.len(), Ordering::Relaxed);
        occ.pos_bytes
            .store(self.positive.approx_bytes, Ordering::Relaxed);
        occ.neg_entries
            .store(self.negative.len(), Ordering::Relaxed);
        occ.neg_bytes
            .store(self.negative.approx_bytes, Ordering::Relaxed);
        occ.fail_entries
            .store(self.failure.len(), Ordering::Relaxed);
        occ.fail_bytes
            .store(self.failure.approx_bytes, Ordering::Relaxed);
    }
}

#[derive(Debug, Default)]
struct ShardOccupancy {
    pos_entries: AtomicUsize,
    pos_bytes: AtomicUsize,
    neg_entries: AtomicUsize,
    neg_bytes: AtomicUsize,
    fail_entries: AtomicUsize,
    fail_bytes: AtomicUsize,
}

struct CacheShard {
    inner: Mutex<CacheInner>,
    occupancy: ShardOccupancy,
    max_positive_entries: usize,
    max_negative_entries: usize,
    max_failure_entries: usize,
    max_memory_bytes: usize,
}

impl CacheShard {
    fn lock(&self) -> MutexGuard<'_, CacheInner> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }
}

fn shard_cap(total: usize, shard_count: usize, shard_idx: usize) -> usize {
    if total == 0 {
        return 0;
    }
    let base = total / shard_count;
    let rem = total % shard_count;
    base.saturating_add(usize::from(shard_idx < rem))
}

fn hash_shard_index(key: &CacheKey, mask: usize) -> usize {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    usize::try_from(hasher.finish()).unwrap_or(0) & mask
}

/// Thread-safe sharded DNS cache separating positive, RFC 2308 negative, and RFC 9520 failure stores.
pub struct DnsCache {
    config: CacheConfig,
    clock: Arc<dyn CacheClock>,
    stats: CacheStats,
    shards: Box<[CacheShard]>,
    shard_mask: usize,
}

impl DnsCache {
    /// Creates a new sharded `DnsCache` bounded by `config` and timed by `clock`.
    #[must_use]
    pub fn new(config: CacheConfig, clock: Arc<dyn CacheClock>) -> Self {
        let shard_count = config.effective_shard_count();
        let mut shards = Vec::with_capacity(shard_count);
        for idx in 0..shard_count {
            shards.push(CacheShard {
                inner: Mutex::new(CacheInner::default()),
                occupancy: ShardOccupancy::default(),
                max_positive_entries: shard_cap(config.max_positive_entries, shard_count, idx),
                max_negative_entries: shard_cap(config.max_negative_entries, shard_count, idx),
                max_failure_entries: shard_cap(config.max_failure_entries, shard_count, idx),
                max_memory_bytes: shard_cap(config.max_memory_bytes, shard_count, idx),
            });
        }
        Self {
            config,
            clock,
            stats: CacheStats::new(),
            shards: shards.into_boxed_slice(),
            shard_mask: shard_count.saturating_sub(1),
        }
    }

    fn shard_for(&self, key: &CacheKey) -> Option<&CacheShard> {
        let idx = hash_shard_index(key, self.shard_mask);
        // `self.shards.len()` is a non-zero power of two and `shard_mask == len - 1`.
        self.shards.get(idx).or_else(|| self.shards.first())
    }

    /// Returns the active [`CacheConfig`].
    #[must_use]
    pub const fn config(&self) -> CacheConfig {
        self.config
    }

    /// Captures point-in-time telemetry counters across all shards and stores.
    #[must_use]
    pub fn stats(&self) -> CacheStatsSnapshot {
        let mut pos_entries = 0usize;
        let mut pos_bytes = 0usize;
        let mut neg_entries = 0usize;
        let mut neg_bytes = 0usize;
        let mut fail_entries = 0usize;
        let mut fail_bytes = 0usize;
        for shard in &self.shards {
            let occ = &shard.occupancy;
            pos_entries = pos_entries.saturating_add(occ.pos_entries.load(Ordering::Relaxed));
            pos_bytes = pos_bytes.saturating_add(occ.pos_bytes.load(Ordering::Relaxed));
            neg_entries = neg_entries.saturating_add(occ.neg_entries.load(Ordering::Relaxed));
            neg_bytes = neg_bytes.saturating_add(occ.neg_bytes.load(Ordering::Relaxed));
            fail_entries = fail_entries.saturating_add(occ.fail_entries.load(Ordering::Relaxed));
            fail_bytes = fail_bytes.saturating_add(occ.fail_bytes.load(Ordering::Relaxed));
        }
        self.stats.set_positive_occupancy(pos_entries, pos_bytes);
        self.stats.set_negative_occupancy(neg_entries, neg_bytes);
        self.stats.set_failure_occupancy(fail_entries, fail_bytes);
        self.stats.snapshot()
    }

    /// Inserts a positive RRset into the positive cache store.
    ///
    /// Computes `effective_ttl = min(min_rr_ttl, ttl_override, config.max_positive_ttl_secs)`.
    /// Skips insertion and returns `false` when `records` is empty, `effective_ttl == 0`,
    /// `max_positive_entries == 0`, or the single entry exceeds `max_memory_bytes`.
    pub fn insert_positive(
        &self,
        key: CacheKey,
        records: Vec<ResourceRecord>,
        ttl_override: Option<u32>,
    ) -> bool {
        self.insert_positive_validated(key, records, ttl_override, CacheValidationMeta::default())
    }

    /// Inserts a positive RRset together with DNSSEC validation metadata.
    ///
    /// Computes `effective_ttl = min(min_rr_ttl, ttl_override, config.max_positive_ttl_secs)`.
    /// Skips insertion and returns `false` when `records` is empty, `effective_ttl == 0`,
    /// `max_positive_entries == 0`, or the single entry exceeds `max_memory_bytes`.
    pub fn insert_positive_validated(
        &self,
        key: CacheKey,
        records: Vec<ResourceRecord>,
        ttl_override: Option<u32>,
        validation: CacheValidationMeta,
    ) -> bool {
        self.insert_positive_with_sections(
            key,
            records,
            Vec::new(),
            Vec::new(),
            ttl_override,
            validation,
        )
    }

    /// Inserts a positive RRset together with its authority section, non-`OPT` additional section,
    /// and DNSSEC validation metadata.
    ///
    /// Drops `OPT` pseudo-records and zero-TTL supporting records (RFC 2181 §5.2), preserving each
    /// supporting record's individual TTL clamped to `min(rr.ttl, ttl_override, max_positive_ttl_secs)`.
    /// Entry lifetime uses `min(min_rr_ttl, ttl_override, config.max_positive_ttl_secs)`. Skips
    /// insertion when `records` is empty, `effective_ttl == 0`, `max_positive_entries == 0`, or
    /// the entry exceeds `max_memory_bytes`.
    pub fn insert_positive_with_sections(
        &self,
        key: CacheKey,
        records: Vec<ResourceRecord>,
        authority: Vec<ResourceRecord>,
        additionals: Vec<ResourceRecord>,
        ttl_override: Option<u32>,
        validation: CacheValidationMeta,
    ) -> bool {
        let Some(shard) = self.shard_for(&key) else {
            return false;
        };
        if self.config.max_positive_entries == 0 || records.is_empty() {
            return false;
        }
        let Some(min_rr_ttl) = records.iter().map(|rr| rr.ttl.as_seconds()).min() else {
            return false;
        };
        let supporting_cap = ttl_override.map_or(self.config.max_positive_ttl_secs, |ov| {
            ov.min(self.config.max_positive_ttl_secs)
        });
        let base_ttl = ttl_override.map_or(min_rr_ttl, |ov| min_rr_ttl.min(ov));
        let effective_ttl = base_ttl.min(self.config.max_positive_ttl_secs);
        if effective_ttl == 0 {
            return false;
        }

        let authority = normalize_supporting_records(authority, supporting_cap, false);
        let additionals = normalize_supporting_records(additionals, supporting_cap, true);

        let approx_bytes =
            estimate_positive_sections_bytes(&key, &records, &authority, &additionals);
        if self.config.max_memory_bytes > 0 && approx_bytes > self.config.max_memory_bytes {
            return false;
        }

        let now_ms = self.clock.now_ms();
        let original_ttl_ms = u64::from(effective_ttl).saturating_mul(1_000);
        let value = PositiveValue {
            records: Arc::from(records),
            authority: Arc::from(authority),
            additionals: Arc::from(additionals),
            inserted_at_ms: now_ms,
            original_ttl: Ttl::from_wire(effective_ttl),
            original_ttl_ms,
            expires_at_ms: now_ms.saturating_add(original_ttl_ms),
            validation,
        };

        let mut guard = shard.lock();
        let _ = guard.negative.remove(&key);
        let _ = guard.failure.remove(&key);

        let replacing = guard.positive.peek(&key).is_some();
        if !replacing {
            let local_cap = shard.max_positive_entries.max(1);
            while guard.positive.len() >= local_cap {
                if guard.positive.pop_oldest() {
                    self.stats.record_positive_eviction();
                } else {
                    break;
                }
            }
        }
        let seq = guard.alloc_seq();
        guard.positive.insert(key, value, approx_bytes, seq);
        if shard.max_memory_bytes > 0 {
            guard.evict_for_memory(shard.max_memory_bytes, &self.stats);
        }
        self.stats.record_positive_insert();
        guard.sync_occupancy(&shard.occupancy);
        drop(guard);

        self.enforce_global_positive_cap();
        if self.config.max_memory_bytes > 0 {
            self.enforce_global_memory_cap();
        }
        true
    }

    /// Inserts an RFC 2308 negative response (`NXDOMAIN` or `NODATA`).
    ///
    /// When `soa` is `Some`, caps TTL to `min(ttl_secs, soa.ttl, soa.minimum, max_negative_ttl_secs)`.
    /// Skips insertion and returns `false` when the effective TTL is `0`, `max_negative_entries == 0`,
    /// or the single entry exceeds `max_memory_bytes`.
    pub fn insert_negative(
        &self,
        key: CacheKey,
        kind: NegativeKind,
        soa: Option<ResourceRecord>,
        ttl_secs: u32,
    ) -> bool {
        self.insert_negative_validated(key, kind, soa, ttl_secs, CacheValidationMeta::default())
    }

    /// Inserts an RFC 2308 negative response together with DNSSEC validation metadata.
    ///
    /// When `soa` is `Some`, caps TTL to `min(ttl_secs, soa.ttl, soa.minimum, max_negative_ttl_secs)`.
    /// Skips insertion and returns `false` when the effective TTL is `0`, `max_negative_entries == 0`,
    /// or the single entry exceeds `max_memory_bytes`.
    pub fn insert_negative_validated(
        &self,
        key: CacheKey,
        kind: NegativeKind,
        soa: Option<ResourceRecord>,
        ttl_secs: u32,
        validation: CacheValidationMeta,
    ) -> bool {
        let Some(shard) = self.shard_for(&key) else {
            return false;
        };
        if self.config.max_negative_entries == 0 {
            return false;
        }
        let effective_ttl = match soa.as_ref() {
            Some(soa_rr) => {
                let soa_ttl = soa_rr.ttl.as_seconds();
                let soa_min = match &soa_rr.rdata {
                    RData::SOA(s) => s.minimum,
                    _ => soa_ttl,
                };
                ttl_secs
                    .min(soa_ttl)
                    .min(soa_min)
                    .min(self.config.max_negative_ttl_secs)
            }
            None => ttl_secs.min(self.config.max_negative_ttl_secs),
        };
        if effective_ttl == 0 {
            return false;
        }

        let approx_bytes = estimate_negative_bytes(&key, soa.as_ref());
        if self.config.max_memory_bytes > 0 && approx_bytes > self.config.max_memory_bytes {
            return false;
        }

        let now_ms = self.clock.now_ms();
        let ttl_ms = u64::from(effective_ttl).saturating_mul(1_000);
        let value = NegativeValue {
            kind,
            soa,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            validation,
        };

        let mut guard = shard.lock();
        let _ = guard.positive.remove(&key);
        let _ = guard.failure.remove(&key);

        let replacing = guard.negative.peek(&key).is_some();
        if !replacing {
            let local_cap = shard.max_negative_entries.max(1);
            while guard.negative.len() >= local_cap {
                if guard.negative.pop_oldest() {
                    self.stats.record_negative_eviction();
                } else {
                    break;
                }
            }
        }
        let seq = guard.alloc_seq();
        guard.negative.insert(key, value, approx_bytes, seq);
        if shard.max_memory_bytes > 0 {
            guard.evict_for_memory(shard.max_memory_bytes, &self.stats);
        }
        self.stats.record_negative_insert();
        guard.sync_occupancy(&shard.occupancy);
        drop(guard);

        self.enforce_global_negative_cap();
        if self.config.max_memory_bytes > 0 {
            self.enforce_global_memory_cap();
        }
        true
    }

    /// Inserts an RFC 9520 bounded failure backoff entry.
    ///
    /// Caps TTL to `min(ttl_secs, config.max_failure_ttl_secs, 300)`.
    /// Skips insertion and returns `false` when the effective TTL is `0`, `max_failure_entries == 0`,
    /// or the single entry exceeds `max_memory_bytes`.
    pub fn insert_failure(&self, key: CacheKey, kind: FailureKind, ttl_secs: u32) -> bool {
        self.insert_failure_validated(key, kind, ttl_secs, CacheValidationMeta::default())
    }

    /// Inserts an RFC 9520 bounded failure backoff entry together with DNSSEC validation metadata.
    ///
    /// Caps TTL to `min(ttl_secs, config.max_failure_ttl_secs, 300)`.
    /// Skips insertion and returns `false` when the effective TTL is `0`, `max_failure_entries == 0`,
    /// or the single entry exceeds `max_memory_bytes`.
    pub fn insert_failure_validated(
        &self,
        key: CacheKey,
        kind: FailureKind,
        ttl_secs: u32,
        validation: CacheValidationMeta,
    ) -> bool {
        let Some(shard) = self.shard_for(&key) else {
            return false;
        };
        if self.config.max_failure_entries == 0 {
            return false;
        }
        let effective_ttl = ttl_secs.min(self.config.rfc9520_failure_cap_secs());
        if effective_ttl == 0 {
            return false;
        }

        let approx_bytes = estimate_failure_bytes(&key);
        if self.config.max_memory_bytes > 0 && approx_bytes > self.config.max_memory_bytes {
            return false;
        }

        let now_ms = self.clock.now_ms();
        let ttl_ms = u64::from(effective_ttl).saturating_mul(1_000);
        let value = FailureValue {
            kind,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            validation,
        };

        let mut guard = shard.lock();
        let replacing = guard.failure.peek(&key).is_some();
        if !replacing {
            let local_cap = shard.max_failure_entries.max(1);
            while guard.failure.len() >= local_cap {
                if guard.failure.pop_oldest() {
                    self.stats.record_failure_eviction();
                } else {
                    break;
                }
            }
        }
        let seq = guard.alloc_seq();
        guard.failure.insert(key, value, approx_bytes, seq);
        if shard.max_memory_bytes > 0 {
            guard.evict_for_memory(shard.max_memory_bytes, &self.stats);
        }
        self.stats.record_failure_insert();
        guard.sync_occupancy(&shard.occupancy);
        drop(guard);

        self.enforce_global_failure_cap();
        if self.config.max_memory_bytes > 0 {
            self.enforce_global_memory_cap();
        }
        true
    }

    /// Looks up `key`, checking positive, then negative, then failure stores in order.
    ///
    /// Returned TTLs are decremented to remaining lifetime and never extended. When
    /// `allow_stale` is `true`, entries expired within `config.max_stale_secs` are returned
    /// with `is_stale = true` and TTL clamped to `config.stale_ttl_secs`.
    pub fn lookup(&self, key: &CacheKey, allow_stale: bool) -> CacheLookup {
        let now_ms = self.clock.now_ms();
        let max_stale_ms = u64::from(self.config.max_stale_secs).saturating_mul(1_000);
        let Some(shard) = self.shard_for(key) else {
            return CacheLookup::Miss;
        };
        let mut guard = shard.lock();

        // 1. Positive store.
        let pos_status = guard
            .positive
            .peek(key)
            .map(|val| classify_expiry(now_ms, val.expires_at_ms, max_stale_ms));
        match pos_status {
            Some(ExpiryStatus::Fresh(remaining_ms)) => {
                let next_seq = guard.alloc_seq();
                if let Some(val) = guard.positive.touch(key, next_seq) {
                    let records_arc = Arc::clone(&val.records);
                    let authority_arc = Arc::clone(&val.authority);
                    let additionals_arc = Arc::clone(&val.additionals);
                    let elapsed_secs =
                        u32::try_from(now_ms.saturating_sub(val.inserted_at_ms) / 1_000)
                            .unwrap_or(u32::MAX);
                    let remaining_ttl = ms_to_ttl_floor(remaining_ms);
                    let original_ttl = val.original_ttl;
                    let prefetch_recommended = remaining_ms <= (val.original_ttl_ms / 10);
                    let validation = val.validation;
                    drop(guard);
                    let records =
                        decrement_answer_records(&records_arc, elapsed_secs, remaining_ttl);
                    let authority = filter_supporting_with_elapsed(&authority_arc, elapsed_secs);
                    let additionals =
                        filter_supporting_with_elapsed(&additionals_arc, elapsed_secs);
                    self.stats.record_positive_hit();
                    return CacheLookup::Positive(PositiveHit {
                        records,
                        authority,
                        additionals,
                        remaining_ttl,
                        original_ttl,
                        is_stale: false,
                        prefetch_recommended,
                        validation,
                    });
                }
            }
            Some(ExpiryStatus::StaleEligible) => {
                if allow_stale {
                    let next_seq = guard.alloc_seq();
                    if let Some(val) = guard.positive.touch(key, next_seq) {
                        let records_arc = Arc::clone(&val.records);
                        let authority_arc = Arc::clone(&val.authority);
                        let additionals_arc = Arc::clone(&val.additionals);
                        let elapsed_secs =
                            u32::try_from(now_ms.saturating_sub(val.inserted_at_ms) / 1_000)
                                .unwrap_or(u32::MAX);
                        let stale_ttl = Ttl::from_wire(self.config.stale_ttl_secs);
                        let original_ttl = val.original_ttl;
                        let validation = val.validation;
                        drop(guard);
                        let records = clone_records_with_ttl(&records_arc, stale_ttl);
                        let authority =
                            filter_supporting_with_elapsed(&authority_arc, elapsed_secs);
                        let additionals =
                            filter_supporting_with_elapsed(&additionals_arc, elapsed_secs);
                        self.stats.record_positive_stale_hit();
                        return CacheLookup::Positive(PositiveHit {
                            records,
                            authority,
                            additionals,
                            remaining_ttl: stale_ttl,
                            original_ttl,
                            is_stale: true,
                            prefetch_recommended: true,
                            validation,
                        });
                    }
                }
                self.stats.record_positive_miss();
            }
            Some(ExpiryStatus::Expired) => {
                if guard.positive.remove(key) {
                    self.stats.record_positive_expiration();
                    guard.sync_occupancy(&shard.occupancy);
                }
                self.stats.record_positive_miss();
            }
            None => {
                self.stats.record_positive_miss();
            }
        }

        // 2. Negative store (RFC 2308).
        let neg_status = guard
            .negative
            .peek(key)
            .map(|val| classify_expiry(now_ms, val.expires_at_ms, max_stale_ms));
        match neg_status {
            Some(ExpiryStatus::Fresh(remaining_ms)) => {
                let next_seq = guard.alloc_seq();
                if let Some(val) = guard.negative.touch(key, next_seq) {
                    let remaining_ttl = ms_to_ttl_floor(remaining_ms);
                    let kind = val.kind;
                    let soa_raw = val.soa.clone();
                    let validation = val.validation;
                    drop(guard);
                    let soa = soa_raw
                        .as_ref()
                        .map(|rr| clone_rr_with_ttl(rr, remaining_ttl));
                    self.stats.record_negative_hit();
                    return CacheLookup::Negative(NegativeHit {
                        kind,
                        soa,
                        remaining_ttl,
                        is_stale: false,
                        validation,
                    });
                }
            }
            Some(ExpiryStatus::StaleEligible) => {
                if allow_stale {
                    let next_seq = guard.alloc_seq();
                    if let Some(val) = guard.negative.touch(key, next_seq) {
                        let stale_ttl = Ttl::from_wire(self.config.stale_ttl_secs);
                        let kind = val.kind;
                        let soa_raw = val.soa.clone();
                        let validation = val.validation;
                        drop(guard);
                        let soa = soa_raw.as_ref().map(|rr| clone_rr_with_ttl(rr, stale_ttl));
                        self.stats.record_negative_stale_hit();
                        return CacheLookup::Negative(NegativeHit {
                            kind,
                            soa,
                            remaining_ttl: stale_ttl,
                            is_stale: true,
                            validation,
                        });
                    }
                }
                self.stats.record_negative_miss();
            }
            Some(ExpiryStatus::Expired) => {
                if guard.negative.remove(key) {
                    self.stats.record_negative_expiration();
                    guard.sync_occupancy(&shard.occupancy);
                }
                self.stats.record_negative_miss();
            }
            None => {
                self.stats.record_negative_miss();
            }
        }

        // 3. Failure store (RFC 9520 — never served stale).
        let fail_status = guard
            .failure
            .peek(key)
            .map(|val| classify_expiry(now_ms, val.expires_at_ms, 0));
        match fail_status {
            Some(ExpiryStatus::Fresh(remaining_ms)) => {
                let next_seq = guard.alloc_seq();
                if let Some(val) = guard.failure.touch(key, next_seq) {
                    let hit = FailureHit {
                        kind: val.kind,
                        remaining_ttl: ms_to_ttl_floor(remaining_ms),
                        validation: val.validation,
                    };
                    drop(guard);
                    self.stats.record_failure_hit();
                    return CacheLookup::Failure(hit);
                }
            }
            Some(ExpiryStatus::StaleEligible | ExpiryStatus::Expired) => {
                if guard.failure.remove(key) {
                    self.stats.record_failure_expiration();
                    guard.sync_occupancy(&shard.occupancy);
                }
                self.stats.record_failure_miss();
            }
            None => {
                self.stats.record_failure_miss();
            }
        }

        CacheLookup::Miss
    }

    /// Removes all entries belonging to `partition` across all shards and stores.
    pub fn invalidate_partition(&self, partition: &str) {
        for shard in &self.shards {
            let mut guard = shard.lock();
            guard.positive.retain(|k| k.partition != partition);
            guard.negative.retain(|k| k.partition != partition);
            guard.failure.retain(|k| k.partition != partition);
            guard.sync_occupancy(&shard.occupancy);
        }
    }

    /// Removes all entries matching `(partition, name)` across all shards and stores.
    pub fn invalidate_name(&self, partition: &str, name: &Name) {
        for shard in &self.shards {
            let mut guard = shard.lock();
            guard
                .positive
                .retain(|k| !(k.partition == partition && k.qname == *name));
            guard
                .negative
                .retain(|k| !(k.partition == partition && k.qname == *name));
            guard
                .failure
                .retain(|k| !(k.partition == partition && k.qname == *name));
            guard.sync_occupancy(&shard.occupancy);
        }
    }

    /// Removes every entry from positive, negative, and failure stores across all shards.
    pub fn clear(&self) {
        for shard in &self.shards {
            let mut guard = shard.lock();
            guard.positive.clear();
            guard.negative.clear();
            guard.failure.clear();
            guard.sync_occupancy(&shard.occupancy);
        }
    }

    fn total_pos_entries(&self) -> usize {
        self.shards.iter().fold(0usize, |acc, s| {
            acc.saturating_add(s.occupancy.pos_entries.load(Ordering::Relaxed))
        })
    }

    fn total_neg_entries(&self) -> usize {
        self.shards.iter().fold(0usize, |acc, s| {
            acc.saturating_add(s.occupancy.neg_entries.load(Ordering::Relaxed))
        })
    }

    fn total_fail_entries(&self) -> usize {
        self.shards.iter().fold(0usize, |acc, s| {
            acc.saturating_add(s.occupancy.fail_entries.load(Ordering::Relaxed))
        })
    }

    fn total_memory_bytes(&self) -> usize {
        self.shards.iter().fold(0usize, |acc, s| {
            let occ = &s.occupancy;
            acc.saturating_add(occ.pos_bytes.load(Ordering::Relaxed))
                .saturating_add(occ.neg_bytes.load(Ordering::Relaxed))
                .saturating_add(occ.fail_bytes.load(Ordering::Relaxed))
        })
    }

    fn enforce_global_positive_cap(&self) {
        while self.total_pos_entries() > self.config.max_positive_entries {
            let mut evicted = false;
            for shard in &self.shards {
                if shard.occupancy.pos_entries.load(Ordering::Relaxed) == 0 {
                    continue;
                }
                let mut guard = shard.lock();
                if guard.positive.pop_oldest() {
                    self.stats.record_positive_eviction();
                    guard.sync_occupancy(&shard.occupancy);
                    evicted = true;
                    break;
                }
            }
            if !evicted {
                break;
            }
        }
    }

    fn enforce_global_negative_cap(&self) {
        while self.total_neg_entries() > self.config.max_negative_entries {
            let mut evicted = false;
            for shard in &self.shards {
                if shard.occupancy.neg_entries.load(Ordering::Relaxed) == 0 {
                    continue;
                }
                let mut guard = shard.lock();
                if guard.negative.pop_oldest() {
                    self.stats.record_negative_eviction();
                    guard.sync_occupancy(&shard.occupancy);
                    evicted = true;
                    break;
                }
            }
            if !evicted {
                break;
            }
        }
    }

    fn enforce_global_failure_cap(&self) {
        while self.total_fail_entries() > self.config.max_failure_entries {
            let mut evicted = false;
            for shard in &self.shards {
                if shard.occupancy.fail_entries.load(Ordering::Relaxed) == 0 {
                    continue;
                }
                let mut guard = shard.lock();
                if guard.failure.pop_oldest() {
                    self.stats.record_failure_eviction();
                    guard.sync_occupancy(&shard.occupancy);
                    evicted = true;
                    break;
                }
            }
            if !evicted {
                break;
            }
        }
    }

    fn enforce_global_memory_cap(&self) {
        while self.total_memory_bytes() > self.config.max_memory_bytes {
            let mut evicted = false;
            for shard in &self.shards {
                let occ = &shard.occupancy;
                let has_any = occ.pos_entries.load(Ordering::Relaxed) > 0
                    || occ.neg_entries.load(Ordering::Relaxed) > 0
                    || occ.fail_entries.load(Ordering::Relaxed) > 0;
                if !has_any {
                    continue;
                }
                let mut guard = shard.lock();
                if guard.positive.pop_oldest() {
                    self.stats.record_positive_eviction();
                    guard.sync_occupancy(&shard.occupancy);
                    evicted = true;
                    break;
                }
                if guard.negative.pop_oldest() {
                    self.stats.record_negative_eviction();
                    guard.sync_occupancy(&shard.occupancy);
                    evicted = true;
                    break;
                }
                if guard.failure.pop_oldest() {
                    self.stats.record_failure_eviction();
                    guard.sync_occupancy(&shard.occupancy);
                    evicted = true;
                    break;
                }
            }
            if !evicted {
                break;
            }
        }
    }
}

enum ExpiryStatus {
    Fresh(u64),
    StaleEligible,
    Expired,
}

fn classify_expiry(now_ms: u64, expires_at_ms: u64, max_stale_ms: u64) -> ExpiryStatus {
    if now_ms < expires_at_ms {
        return ExpiryStatus::Fresh(expires_at_ms.saturating_sub(now_ms));
    }
    let overdue_ms = now_ms.saturating_sub(expires_at_ms);
    if max_stale_ms > 0 && overdue_ms <= max_stale_ms {
        ExpiryStatus::StaleEligible
    } else {
        ExpiryStatus::Expired
    }
}

fn ms_to_ttl_floor(remaining_ms: u64) -> Ttl {
    let secs = u32::try_from(remaining_ms / 1_000).unwrap_or(u32::MAX);
    Ttl::from_wire(secs)
}

fn clone_rr_with_ttl(rr: &ResourceRecord, ttl: Ttl) -> ResourceRecord {
    ResourceRecord::new(rr.name.clone(), rr.rclass, ttl, rr.rdata.clone())
}

fn clone_records_with_ttl(records: &[ResourceRecord], ttl: Ttl) -> Vec<ResourceRecord> {
    records
        .iter()
        .map(|rr| clone_rr_with_ttl(rr, ttl))
        .collect()
}

fn normalize_supporting_records(
    records: Vec<ResourceRecord>,
    cap_secs: u32,
    strip_opt: bool,
) -> Vec<ResourceRecord> {
    records
        .into_iter()
        .filter(|rr| (!strip_opt || rr.rtype() != RecordType::OPT) && rr.ttl.as_seconds() > 0)
        .filter_map(|rr| {
            let clamped = rr.ttl.as_seconds().min(cap_secs);
            if clamped == 0 {
                return None;
            }
            Some(ResourceRecord::new(
                rr.name,
                rr.rclass,
                Ttl::from_wire(clamped),
                rr.rdata,
            ))
        })
        .collect()
}

fn decrement_answer_records(
    records: &[ResourceRecord],
    elapsed_secs: u32,
    remaining_cap: Ttl,
) -> Vec<ResourceRecord> {
    let cap_secs = remaining_cap.as_seconds();
    records
        .iter()
        .map(|rr| {
            let rem = rr.ttl.as_seconds().saturating_sub(elapsed_secs);
            clone_rr_with_ttl(rr, Ttl::from_wire(rem.min(cap_secs)))
        })
        .collect()
}

fn filter_supporting_with_elapsed(
    records: &[ResourceRecord],
    elapsed_secs: u32,
) -> Vec<ResourceRecord> {
    records
        .iter()
        .filter_map(|rr| {
            let orig = rr.ttl.as_seconds();
            if orig <= elapsed_secs {
                return None;
            }
            let rem = orig.saturating_sub(elapsed_secs);
            Some(clone_rr_with_ttl(rr, Ttl::from_wire(rem)))
        })
        .collect()
}

fn estimate_key_bytes(key: &CacheKey) -> usize {
    size_of::<CacheKey>()
        .saturating_add(key.partition.len())
        .saturating_add(key.qname.wire_len())
}

fn estimate_rr_bytes(rr: &ResourceRecord) -> usize {
    let rdata_bytes = match &rr.rdata {
        RData::A(_) => 4,
        RData::AAAA(_) => 16,
        RData::NS(n) | RData::CNAME(n) | RData::PTR(n) | RData::DNAME(n) => n.wire_len(),
        RData::SOA(soa) => soa
            .mname
            .wire_len()
            .saturating_add(soa.rname.wire_len())
            .saturating_add(20),
        RData::MX(mx) => mx.exchange.wire_len().saturating_add(2),
        other => {
            let mut scratch = [0u8; 2048];
            let mut writer = WireWriter::new(&mut scratch, ResourceLimits::DEFAULT);
            other.encode_uncompressed(&mut writer).unwrap_or(2048)
        }
    };
    size_of::<ResourceRecord>()
        .saturating_add(rr.name.wire_len())
        .saturating_add(rdata_bytes)
}

fn estimate_positive_sections_bytes(
    key: &CacheKey,
    records: &[ResourceRecord],
    authority: &[ResourceRecord],
    additionals: &[ResourceRecord],
) -> usize {
    let mut total = size_of::<LruEntry<PositiveValue>>().saturating_add(estimate_key_bytes(key));
    for rr in records.iter().chain(authority).chain(additionals) {
        total = total.saturating_add(estimate_rr_bytes(rr));
    }
    total
}

#[cfg(test)]
fn estimate_positive_bytes(key: &CacheKey, records: &[ResourceRecord]) -> usize {
    estimate_positive_sections_bytes(key, records, &[], &[])
}

fn estimate_negative_bytes(key: &CacheKey, soa: Option<&ResourceRecord>) -> usize {
    let soa_bytes = soa.map_or(0, estimate_rr_bytes);
    size_of::<LruEntry<NegativeValue>>()
        .saturating_add(estimate_key_bytes(key))
        .saturating_add(soa_bytes)
}

fn estimate_failure_bytes(key: &CacheKey) -> usize {
    size_of::<LruEntry<FailureValue>>().saturating_add(estimate_key_bytes(key))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr_proto::{Serial, Soa};

    use super::*;
    use crate::clock::ManualClock;

    fn a_rr(name: &str, ip: Ipv4Addr, ttl_secs: u32) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_presentation(name).unwrap(),
            RecordClass::IN,
            Ttl::from_wire(ttl_secs),
            RData::A(ip),
        )
    }

    fn soa_rr(origin: &str, rr_ttl: u32, minimum: u32) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_presentation(origin).unwrap(),
            RecordClass::IN,
            Ttl::from_wire(rr_ttl),
            RData::SOA(Soa {
                mname: Name::from_presentation("ns1.example.my.").unwrap(),
                rname: Name::from_presentation("hm.example.my.").unwrap(),
                serial: Serial::new(1),
                refresh: 3_600,
                retry: 600,
                expire: 7_200,
                minimum,
            }),
        )
    }

    fn key(partition: &str, qname: &str, qtype: RecordType) -> CacheKey {
        CacheKey::new(
            partition,
            Name::from_presentation(qname).unwrap(),
            qtype,
            RecordClass::IN,
        )
    }

    #[test]
    fn positive_ttl_decrement_prefetch_and_expiration() {
        let clock = Arc::new(ManualClock::new(1_000));
        let cache = DnsCache::new(CacheConfig::default(), clock.clone());
        let k = key("default", "www.example.my.", RecordType::A);

        assert!(cache.insert_positive(
            k.clone(),
            vec![
                a_rr("www.example.my.", Ipv4Addr::new(192, 0, 2, 1), 100),
                a_rr("www.example.my.", Ipv4Addr::new(192, 0, 2, 2), 60),
            ],
            None,
        ));

        // Zero TTL and empty records are skipped.
        assert!(!cache.insert_positive(
            key("default", "zero.example.my.", RecordType::A),
            vec![a_rr("zero.example.my.", Ipv4Addr::new(192, 0, 2, 3), 0)],
            None,
        ));
        assert!(!cache.insert_positive(
            key("default", "empty.example.my.", RecordType::A),
            Vec::new(),
            None,
        ));

        // Advance 20s -> remaining TTL is min(100, 60) - 20 = 40s (not prefetch yet).
        clock.advance_secs(20);
        let CacheLookup::Positive(hit) = cache.lookup(&k, false) else {
            panic!("expected positive hit");
        };
        assert_eq!(hit.original_ttl.as_seconds(), 60);
        assert_eq!(hit.remaining_ttl.as_seconds(), 40);
        assert!(hit.records.iter().all(|r| r.ttl.as_seconds() == 40));
        assert!(!hit.is_stale);
        assert!(!hit.prefetch_recommended);

        // Advance 35s more (55s elapsed -> 5s left <= 6s threshold -> prefetch recommended).
        clock.advance_secs(35);
        let CacheLookup::Positive(hit2) = cache.lookup(&k, false) else {
            panic!("expected positive hit near expiry");
        };
        assert_eq!(hit2.remaining_ttl.as_seconds(), 5);
        assert!(hit2.prefetch_recommended);

        // Case-insensitive lookup hits the same entry.
        let k_upper = key("default", "WWW.EXAMPLE.MY.", RecordType::A);
        assert!(matches!(
            cache.lookup(&k_upper, false),
            CacheLookup::Positive(_)
        ));

        // Advance 5s -> exact expiration (60s elapsed -> miss + expiration counter incremented).
        clock.advance_secs(5);
        assert_eq!(cache.lookup(&k, false), CacheLookup::Miss);
        let stats = cache.stats();
        assert_eq!(stats.positive.hits, 3);
        assert_eq!(stats.positive.misses, 1);
        assert_eq!(stats.positive.expirations, 1);
        assert_eq!(stats.positive.entries, 0);
    }

    #[test]
    fn serve_stale_rfc8767_window_and_expiry() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = CacheConfig {
            max_stale_secs: 120,
            stale_ttl_secs: 15,
            ..CacheConfig::default()
        };
        let cache = DnsCache::new(cfg, clock.clone());
        let k = key("default", "stale.example.my.", RecordType::A);
        assert!(cache.insert_positive(
            k.clone(),
            vec![a_rr(
                "stale.example.my.",
                Ipv4Addr::new(198, 51, 100, 9),
                30
            )],
            None,
        ));

        // 40s elapsed: expired by 10s. allow_stale=false misses without deleting entry.
        clock.advance_secs(40);
        assert_eq!(cache.lookup(&k, false), CacheLookup::Miss);

        // allow_stale=true serves stale with clamped 15s TTL.
        let CacheLookup::Positive(hit) = cache.lookup(&k, true) else {
            panic!("expected stale positive hit");
        };
        assert!(hit.is_stale);
        assert!(hit.prefetch_recommended);
        assert_eq!(hit.remaining_ttl.as_seconds(), 15);
        assert_eq!(hit.records[0].ttl.as_seconds(), 15);

        // Past max_stale_secs (30 + 120 = 150s): misses even with allow_stale=true and prunes.
        clock.advance_secs(111);
        assert_eq!(cache.lookup(&k, true), CacheLookup::Miss);
        let stats = cache.stats();
        assert_eq!(stats.positive.stale_hits, 1);
        assert_eq!(stats.positive.expirations, 1);
        assert_eq!(stats.positive.entries, 0);
    }

    #[test]
    fn negative_cache_rfc2308_caps_ttl_and_isolates_from_positive() {
        let clock = Arc::new(ManualClock::new(0));
        let cache = DnsCache::new(CacheConfig::default(), clock.clone());
        let neg_k = key("default", "missing.example.my.", RecordType::A);
        let pos_k = key("default", "present.example.my.", RecordType::A);

        assert!(cache.insert_positive(
            pos_k.clone(),
            vec![a_rr(
                "present.example.my.",
                Ipv4Addr::new(192, 0, 2, 10),
                600
            )],
            None,
        ));
        // SOA RR TTL is 120s, SOA.minimum is 45s, caller passes 900s -> capped to 45s.
        assert!(cache.insert_negative(
            neg_k.clone(),
            NegativeKind::NxDomain,
            Some(soa_rr("example.my.", 120, 45)),
            900,
        ));

        clock.advance_secs(20);
        let CacheLookup::Negative(nhit) = cache.lookup(&neg_k, false) else {
            panic!("expected negative hit");
        };
        assert_eq!(nhit.kind, NegativeKind::NxDomain);
        assert_eq!(nhit.remaining_ttl.as_seconds(), 25);
        assert_eq!(nhit.soa.unwrap().ttl.as_seconds(), 25);

        // Positive entry stays unaffected.
        assert!(matches!(
            cache.lookup(&pos_k, false),
            CacheLookup::Positive(_)
        ));

        // Advance past 45s negative TTL -> negative expires, positive still fresh.
        clock.advance_secs(25);
        assert_eq!(cache.lookup(&neg_k, false), CacheLookup::Miss);
        assert!(matches!(
            cache.lookup(&pos_k, false),
            CacheLookup::Positive(_)
        ));

        let stats = cache.stats();
        assert_eq!(stats.negative.hits, 1);
        assert_eq!(stats.negative.expirations, 1);
        assert_eq!(stats.positive.entries, 1);
    }

    #[test]
    fn failure_cache_rfc9520_caps_ttl_at_30s_and_expires() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = CacheConfig {
            max_failure_ttl_secs: 30,
            max_stale_secs: 600,
            ..CacheConfig::default()
        };
        let cache = DnsCache::new(cfg, clock.clone());
        let k = key("default", "flaky.example.my.", RecordType::A);

        // Caller asks for 10 minutes; config caps to 30s.
        assert!(cache.insert_failure(k.clone(), FailureKind::ServFail, 600));
        clock.advance_secs(12);
        let CacheLookup::Failure(fhit) = cache.lookup(&k, true) else {
            panic!("expected failure hit");
        };
        assert_eq!(fhit.kind, FailureKind::ServFail);
        assert_eq!(fhit.remaining_ttl.as_seconds(), 18);

        // Failure entries are never served stale.
        clock.advance_secs(18);
        assert_eq!(cache.lookup(&k, true), CacheLookup::Miss);

        // Even with huge max_failure_ttl_secs, RFC 9520 hard ceiling clamps to 300s.
        let high = CacheConfig {
            max_failure_ttl_secs: 9_999,
            ..CacheConfig::default()
        };
        assert_eq!(high.rfc9520_failure_cap_secs(), 300);
    }

    #[test]
    fn partition_isolation_invalidation_and_lru_caps() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = CacheConfig {
            max_positive_entries: 2,
            shard_count: 1,
            ..CacheConfig::default()
        };
        let cache = DnsCache::new(cfg, clock);

        let a_k1 = key("profile-a", "h1.example.my.", RecordType::A);
        let b_k1 = key("profile-b", "h1.example.my.", RecordType::A);
        let a_k2 = key("profile-a", "h2.example.my.", RecordType::A);

        assert!(cache.insert_positive(
            a_k1.clone(),
            vec![a_rr("h1.example.my.", Ipv4Addr::new(10, 0, 0, 1), 60)],
            None,
        ));
        // profile-b does not observe profile-a's entry.
        assert_eq!(cache.lookup(&b_k1, false), CacheLookup::Miss);

        assert!(cache.insert_positive(
            b_k1.clone(),
            vec![a_rr("h1.example.my.", Ipv4Addr::new(10, 0, 0, 2), 60)],
            None,
        ));
        // Touch a_k1 so b_k1 becomes LRU.
        assert!(matches!(
            cache.lookup(&a_k1, false),
            CacheLookup::Positive(_)
        ));

        // Inserting a_k2 evicts b_k1 (LRU).
        assert!(cache.insert_positive(
            a_k2.clone(),
            vec![a_rr("h2.example.my.", Ipv4Addr::new(10, 0, 0, 3), 60)],
            None,
        ));
        assert_eq!(cache.lookup(&b_k1, false), CacheLookup::Miss);
        assert!(matches!(
            cache.lookup(&a_k1, false),
            CacheLookup::Positive(_)
        ));
        assert!(matches!(
            cache.lookup(&a_k2, false),
            CacheLookup::Positive(_)
        ));
        assert_eq!(cache.stats().positive.evictions, 1);

        // invalidate_name removes only matching (partition, name).
        cache.invalidate_name(
            "profile-a",
            &Name::from_presentation("H1.EXAMPLE.MY.").unwrap(),
        );
        assert_eq!(cache.lookup(&a_k1, false), CacheLookup::Miss);
        assert!(matches!(
            cache.lookup(&a_k2, false),
            CacheLookup::Positive(_)
        ));

        // invalidate_partition wipes remaining profile-a entries.
        cache.invalidate_partition("profile-a");
        assert_eq!(cache.lookup(&a_k2, false), CacheLookup::Miss);
        assert_eq!(cache.stats().positive.entries, 0);
    }

    #[test]
    fn memory_budget_evicts_lru_across_stores() {
        let clock = Arc::new(ManualClock::new(0));
        let k1 = key("p", "m1.example.my.", RecordType::A);
        let k2 = key("p", "m2.example.my.", RecordType::A);
        let r1 = vec![a_rr("m1.example.my.", Ipv4Addr::new(192, 0, 2, 1), 60)];
        let one_entry_bytes = estimate_positive_bytes(&k1, &r1);

        // Budget holds exactly one entry.
        let cfg = CacheConfig {
            max_memory_bytes: one_entry_bytes,
            shard_count: 1,
            ..CacheConfig::default()
        };
        let cache = DnsCache::new(cfg, clock);
        assert!(cache.insert_positive(k1.clone(), r1, None));
        assert!(cache.insert_positive(
            k2.clone(),
            vec![a_rr("m2.example.my.", Ipv4Addr::new(192, 0, 2, 2), 60)],
            None,
        ));
        assert_eq!(cache.lookup(&k1, false), CacheLookup::Miss);
        assert!(matches!(cache.lookup(&k2, false), CacheLookup::Positive(_)));
        assert_eq!(cache.stats().positive.evictions, 1);
    }

    #[test]
    fn sharded_cache_routes_purges_and_handles_concurrent_access() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = CacheConfig {
            shard_count: 16,
            ..CacheConfig::default()
        };
        let cache = Arc::new(DnsCache::new(cfg, clock));

        // Insert across both partitions so entries spread over multiple shards.
        for i in 0..64u8 {
            let k_a = key("alpha", &format!("h{i}.example.my."), RecordType::A);
            let k_b = key("beta", &format!("h{i}.example.my."), RecordType::A);
            assert!(cache.insert_positive(
                k_a,
                vec![a_rr(
                    &format!("h{i}.example.my."),
                    Ipv4Addr::new(10, 0, 0, i),
                    300
                )],
                None,
            ));
            assert!(cache.insert_positive(
                k_b,
                vec![a_rr(
                    &format!("h{i}.example.my."),
                    Ipv4Addr::new(10, 1, 0, i),
                    300
                )],
                None,
            ));
        }
        assert_eq!(cache.stats().positive.entries, 128);

        // Concurrent 8-thread reads and writes across shards.
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8u8)
                .map(|tid| {
                    let c = Arc::clone(&cache);
                    scope.spawn(move || {
                        for i in 0..64u8 {
                            let k_read = key("alpha", &format!("h{i}.example.my."), RecordType::A);
                            assert!(matches!(c.lookup(&k_read, false), CacheLookup::Positive(_)));
                            let k_write =
                                key("gamma", &format!("t{tid}-h{i}.example.my."), RecordType::A);
                            assert!(c.insert_positive(
                                k_write.clone(),
                                vec![a_rr("x.example.my.", Ipv4Addr::new(192, 0, 2, tid), 120)],
                                None,
                            ));
                            assert!(matches!(
                                c.lookup(&k_write, false),
                                CacheLookup::Positive(_)
                            ));
                        }
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        });

        // invalidate_partition removes alpha across every shard while keeping beta.
        cache.invalidate_partition("alpha");
        for i in 0..64u8 {
            assert_eq!(
                cache.lookup(
                    &key("alpha", &format!("h{i}.example.my."), RecordType::A),
                    false
                ),
                CacheLookup::Miss
            );
            assert!(matches!(
                cache.lookup(
                    &key("beta", &format!("h{i}.example.my."), RecordType::A),
                    false
                ),
                CacheLookup::Positive(_)
            ));
        }
        cache.clear();
        assert_eq!(cache.stats().positive.entries, 0);
    }

    #[test]
    fn tiny_entry_and_memory_caps_never_disable_or_unlimit_shards() {
        let clock = Arc::new(ManualClock::new(0));

        // Trap 1: max_positive_entries (3) < shard_count (16) -> every shard accepts inserts and
        // aggregate live entries never exceed 3.
        let tiny_entries = DnsCache::new(
            CacheConfig {
                max_positive_entries: 3,
                shard_count: 16,
                ..CacheConfig::default()
            },
            clock.clone(),
        );
        for i in 0..32u8 {
            let k = key("p", &format!("k{i}.example.my."), RecordType::A);
            assert!(tiny_entries.insert_positive(
                k,
                vec![a_rr("x.example.my.", Ipv4Addr::new(10, 0, 0, i), 60)],
                None,
            ));
            assert!(tiny_entries.stats().positive.entries <= 3);
        }
        assert_eq!(tiny_entries.stats().positive.entries, 3);

        // Trap 2: max_memory_bytes (8) < shard_count (16) -> budget stays strictly enforced and
        // never becomes unlimited (`0`).
        let tiny_mem = DnsCache::new(
            CacheConfig {
                max_memory_bytes: 8,
                shard_count: 16,
                ..CacheConfig::default()
            },
            clock,
        );
        for i in 0..32u8 {
            let k = key("m", &format!("k{i}.example.my."), RecordType::A);
            assert!(!tiny_mem.insert_positive(
                k,
                vec![a_rr("x.example.my.", Ipv4Addr::new(10, 0, 0, i), 60)],
                None,
            ));
        }
        assert_eq!(tiny_mem.stats().positive.entries, 0);
    }

    #[test]
    fn positive_sections_strip_opt_account_memory_and_decrement_ttls() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = CacheConfig {
            max_stale_secs: 60,
            stale_ttl_secs: 7,
            ..CacheConfig::default()
        };
        let cache = DnsCache::new(cfg, clock.clone());
        let k = key("default", "sec.example.", RecordType::A);
        let ans = vec![a_rr("sec.example.", Ipv4Addr::new(192, 0, 2, 10), 40)];
        let auth = vec![ResourceRecord::new(
            Name::from_presentation("example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(120),
            RData::NS(Name::from_presentation("ns1.example.").unwrap()),
        )];
        let add = vec![
            a_rr("ns1.example.", Ipv4Addr::new(192, 0, 2, 53), 120),
            ResourceRecord::new(
                Name::root(),
                RecordClass::IN,
                Ttl::from_wire(0),
                RData::Unknown(dnsr_proto::UnknownRData::from_slice(RecordType::OPT, &[])),
            ),
        ];

        assert!(cache.insert_positive_with_sections(
            k.clone(),
            ans.clone(),
            auth,
            add,
            None,
            CacheValidationMeta {
                status: CachedValidation::Secure,
                trust_anchor_gen: 2,
                sig_expires_at: None,
            },
        ));
        let base_bytes = u64::try_from(estimate_positive_bytes(&k, &ans)).unwrap();
        assert!(cache.stats().positive.estimated_bytes > base_bytes);

        clock.advance_secs(10);
        let CacheLookup::Positive(hit) = cache.lookup(&k, false) else {
            panic!("expected fresh positive hit");
        };
        assert_eq!(hit.records[0].ttl.as_seconds(), 30);
        assert_eq!(hit.authority.len(), 1);
        assert_eq!(hit.authority[0].ttl.as_seconds(), 110);
        assert_eq!(hit.additionals.len(), 1);
        assert_eq!(hit.additionals[0].ttl.as_seconds(), 110);
        assert_eq!(hit.validation.status, CachedValidation::Secure);

        clock.advance_secs(40);
        let CacheLookup::Positive(stale) = cache.lookup(&k, true) else {
            panic!("expected stale positive hit");
        };
        assert!(stale.is_stale);
        assert_eq!(stale.records[0].ttl.as_seconds(), 7);
        assert_eq!(stale.authority.len(), 1);
        assert_eq!(stale.authority[0].ttl.as_seconds(), 70);
        assert_eq!(stale.additionals.len(), 1);
        assert_eq!(stale.additionals[0].ttl.as_seconds(), 70);
    }

    #[test]
    fn mixed_ttl_sections_decrement_individually_and_omit_expired_or_zero_ttl() {
        let clock = Arc::new(ManualClock::new(0));
        let cfg = CacheConfig {
            max_stale_secs: 60,
            stale_ttl_secs: 0,
            ..CacheConfig::default()
        };
        let cache = DnsCache::new(cfg, clock.clone());
        let k = key("default", "mixed.example.", RecordType::A);

        let ans = vec![a_rr("mixed.example.", Ipv4Addr::new(192, 0, 2, 10), 300)];
        let auth = vec![ResourceRecord::new(
            Name::from_presentation("example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::NS(Name::from_presentation("ns1.example.").unwrap()),
        )];
        let add = vec![
            a_rr("ns1.example.", Ipv4Addr::new(192, 0, 2, 53), 30),
            ResourceRecord::new(
                Name::from_presentation("ns1.example.").unwrap(),
                RecordClass::IN,
                Ttl::from_wire(10),
                RData::AAAA("2001:db8::53".parse().unwrap()),
            ),
            ResourceRecord::new(
                Name::from_presentation("zero.example.").unwrap(),
                RecordClass::IN,
                Ttl::from_wire(0),
                RData::TXT(dnsr_proto::Txt::from_wire(&[2, b'o', b'k']).unwrap()),
            ),
        ];

        assert!(cache.insert_positive_with_sections(
            k.clone(),
            ans,
            auth,
            add,
            None,
            CacheValidationMeta::default(),
        ));

        // t = 0s: zero-TTL TXT excluded; remaining records keep individual TTLs.
        let CacheLookup::Positive(h0) = cache.lookup(&k, false) else {
            panic!("expected hit at t=0s");
        };
        assert_eq!(h0.records[0].ttl.as_seconds(), 300);
        assert_eq!(h0.authority.len(), 1);
        assert_eq!(h0.authority[0].ttl.as_seconds(), 60);
        assert_eq!(h0.additionals.len(), 2);
        assert_eq!(h0.additionals[0].ttl.as_seconds(), 30);
        assert_eq!(h0.additionals[1].ttl.as_seconds(), 10);

        // t = 20s: AAAA (10s) omitted; others decremented individually.
        clock.advance_secs(20);
        let CacheLookup::Positive(h20) = cache.lookup(&k, false) else {
            panic!("expected hit at t=20s");
        };
        assert_eq!(h20.records[0].ttl.as_seconds(), 280);
        assert_eq!(h20.authority.len(), 1);
        assert_eq!(h20.authority[0].ttl.as_seconds(), 40);
        assert_eq!(h20.additionals.len(), 1);
        assert_eq!(h20.additionals[0].ttl.as_seconds(), 10);
        assert_eq!(h20.additionals[0].rtype(), RecordType::A);

        // t = 45s: ALL additionals omitted; NS has 15s left; answer has 255s left.
        clock.advance_secs(25);
        let CacheLookup::Positive(h45) = cache.lookup(&k, false) else {
            panic!("expected hit at t=45s");
        };
        assert_eq!(h45.records[0].ttl.as_seconds(), 255);
        assert_eq!(h45.authority.len(), 1);
        assert_eq!(h45.authority[0].ttl.as_seconds(), 15);
        assert!(h45.additionals.is_empty());

        // t = 310s (stale): answer returned stale with TTL=0; expired authority & additionals omitted.
        clock.advance_secs(265);
        let CacheLookup::Positive(stale) = cache.lookup(&k, true) else {
            panic!("expected stale hit at t=310s");
        };
        assert!(stale.is_stale);
        assert_eq!(stale.records[0].ttl.as_seconds(), 0);
        assert!(stale.authority.is_empty());
        assert!(stale.additionals.is_empty());
    }
}
