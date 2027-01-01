//! Thread-safe sharded [`DnsCache`] operations and byte-accounting helpers.

use std::mem::size_of;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ahash::RandomState;

use dnsr_proto::{
    HEADER_LEN, HeaderFlags, MAX_NAME_LEN, MessageBuilder, Name, NameRef, RData, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
};

use super::entry::{
    CacheKey, CacheLookup, CacheValidationMeta, CachedWireTemplate, FailureHit, FailureKind,
    FailureValue, NegativeHit, NegativeKind, NegativeValue, PositiveHit, PositiveValue,
    SharedPositiveHit, canonical_key_partition, canonical_key_qname, encode_canonical_key,
    lowercase_wire_into_slice,
};
use super::shard::{CacheInner, CacheShard, LruEntry, ShardOccupancy, shard_cap};
use crate::clock::CacheClock;
use crate::config::CacheConfig;
use crate::stats::{CacheStats, CacheStatsSnapshot};

/// Thread-safe sharded DNS cache separating positive, RFC 2308 negative, and RFC 9520 failure stores.
pub struct DnsCache {
    config: CacheConfig,
    clock: Arc<dyn CacheClock>,
    stats: CacheStats,
    shards: Box<[CacheShard]>,
    shard_mask: usize,
    shard_hasher: RandomState,
    evict_cursor: AtomicUsize,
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
            shard_hasher: RandomState::new(),
            evict_cursor: AtomicUsize::new(0),
        }
    }

    fn shard_for_bytes(&self, key_bytes: &[u8]) -> Option<&CacheShard> {
        let idx =
            usize::try_from(self.shard_hasher.hash_one(key_bytes)).unwrap_or(0) & self.shard_mask;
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
        let key_buf = encode_canonical_key(
            &key.partition,
            key.qname.as_name_ref(),
            key.qtype,
            key.qclass,
            key.checking_disabled,
            key.dnssec_ok,
            key.ecs_scope.as_deref(),
        );
        let Some(shard) = self.shard_for_bytes(key_buf.as_slice()) else {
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
        let wire_template =
            build_cached_wire_template(&key, &records, &authority, &additionals, effective_ttl)
                .map(Arc::new);
        let approx_bytes =
            estimate_positive_sections_bytes(&key, &records, &authority, &additionals)
                .saturating_add(estimate_wire_template_bytes(wire_template.as_deref()));
        if self.config.max_memory_bytes > 0 && approx_bytes > self.config.max_memory_bytes {
            return false;
        }

        let now_ms = self.clock.now_ms();
        let original_ttl_ms = u64::from(effective_ttl).saturating_mul(1_000);
        let value = PositiveValue {
            records: Arc::from(records),
            authority: Arc::from(authority),
            additionals: Arc::from(additionals),
            wire_template,
            inserted_at_ms: now_ms,
            original_ttl: Ttl::from_wire(effective_ttl),
            original_ttl_ms,
            expires_at_ms: now_ms.saturating_add(original_ttl_ms),
            validation,
        };

        let key_bytes = key_buf.as_slice();
        let mut guard = shard.lock();
        // SEC-030 (RFC 2181 §5.4.1): refuse to overwrite a still-fresh entry with lower-credibility data.
        if let Some(existing) = guard.positive.peek(key_bytes)
            && now_ms < existing.expires_at_ms
            && validation.credibility < existing.validation.credibility
        {
            return false;
        }
        let _ = guard.negative.remove(key_bytes);
        let _ = guard.failure.remove(key_bytes);

        let replacing = guard.positive.peek(key_bytes).is_some();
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
        guard
            .positive
            .insert(key_buf.into_boxed(), value, approx_bytes, seq);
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
        let key_buf = encode_canonical_key(
            &key.partition,
            key.qname.as_name_ref(),
            key.qtype,
            key.qclass,
            key.checking_disabled,
            key.dnssec_ok,
            key.ecs_scope.as_deref(),
        );
        let Some(shard) = self.shard_for_bytes(key_buf.as_slice()) else {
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

        let key_bytes = key_buf.as_slice();
        let mut guard = shard.lock();
        // RFC 2181 §5.4.1: refuse to overwrite an unexpired higher-credibility positive or negative entry.
        if let Some(existing_pos) = guard.positive.peek(key_bytes)
            && now_ms < existing_pos.expires_at_ms
            && validation.credibility < existing_pos.validation.credibility
        {
            return false;
        }
        if let Some(existing_neg) = guard.negative.peek(key_bytes)
            && now_ms < existing_neg.expires_at_ms
            && validation.credibility < existing_neg.validation.credibility
        {
            return false;
        }
        let _ = guard.positive.remove(key_bytes);
        let _ = guard.failure.remove(key_bytes);

        let replacing = guard.negative.peek(key_bytes).is_some();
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
        guard
            .negative
            .insert(key_buf.into_boxed(), value, approx_bytes, seq);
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
        let key_buf = encode_canonical_key(
            &key.partition,
            key.qname.as_name_ref(),
            key.qtype,
            key.qclass,
            key.checking_disabled,
            key.dnssec_ok,
            key.ecs_scope.as_deref(),
        );
        let Some(shard) = self.shard_for_bytes(key_buf.as_slice()) else {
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

        let key_bytes = key_buf.as_slice();
        let mut guard = shard.lock();
        let replacing = guard.failure.peek(key_bytes).is_some();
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
        guard
            .failure
            .insert(key_buf.into_boxed(), value, approx_bytes, seq);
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

    /// Zero-allocation borrowed lookup for a fresh positive cache entry.
    ///
    /// Probes the target shard using a canonical stack key without allocating `String`, `Name`,
    /// or `Vec<ResourceRecord>`. When the shard is below 50% positive capacity, skips `BTreeMap`
    /// LRU reordering churn. Returns `None` on miss, stale, or expired entries (leaving cleanup
    /// and miss accounting to [`Self::lookup`]).
    #[must_use]
    pub fn lookup_positive_shared(
        &self,
        partition: &str,
        qname: NameRef<'_>,
        qtype: RecordType,
        qclass: RecordClass,
    ) -> Option<SharedPositiveHit> {
        self.lookup_positive_shared_isolated(partition, qname, qtype, qclass, false, false, None)
    }

    /// Zero-allocation borrowed lookup for a fresh positive cache entry with explicit typed
    /// `CD`/`DO`/ECS isolation fields matching [`CacheKey::with_isolation`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_positive_shared_isolated(
        &self,
        partition: &str,
        qname: NameRef<'_>,
        qtype: RecordType,
        qclass: RecordClass,
        checking_disabled: bool,
        dnssec_ok: bool,
        ecs_scope: Option<&str>,
    ) -> Option<SharedPositiveHit> {
        let now_ms = self.clock.now_ms();
        let key_buf = encode_canonical_key(
            partition,
            qname,
            qtype,
            qclass,
            checking_disabled,
            dnssec_ok,
            ecs_scope,
        );
        let key_bytes = key_buf.as_slice();
        let shard = self.shard_for_bytes(key_bytes)?;
        let mut guard = shard.lock();
        let local_cap = shard.max_positive_entries.max(1);
        let skip_touch = guard.positive.len().saturating_mul(2) < local_cap;

        let remaining_ms =
            match classify_expiry(now_ms, guard.positive.peek(key_bytes)?.expires_at_ms, 0) {
                ExpiryStatus::Fresh(rem) => rem,
                ExpiryStatus::StaleEligible | ExpiryStatus::Expired => return None,
            };

        let val = if skip_touch {
            guard.positive.peek(key_bytes)?
        } else {
            let next_seq = guard.alloc_seq();
            guard.positive.touch(key_bytes, next_seq)?
        };
        let records = Arc::clone(&val.records);
        let authority = Arc::clone(&val.authority);
        let additionals = Arc::clone(&val.additionals);
        let wire_template = val.wire_template.clone();
        let elapsed_secs =
            u32::try_from(now_ms.saturating_sub(val.inserted_at_ms) / 1_000).unwrap_or(u32::MAX);
        let remaining_ttl = ms_to_ttl_floor(remaining_ms);
        let validation = val.validation;
        drop(guard);
        self.stats.record_positive_hit();
        Some(SharedPositiveHit {
            records,
            authority,
            additionals,
            wire_template,
            elapsed_secs,
            remaining_ttl,
            validation,
        })
    }

    /// Looks up `key`, checking positive, then negative, then failure stores in order.
    ///
    /// Returned TTLs are decremented to remaining lifetime and never extended. When
    /// `allow_stale` is `true`, entries expired within `config.max_stale_secs` are returned
    /// with `is_stale = true` and TTL clamped to `config.stale_ttl_secs`.
    pub fn lookup(&self, key: &CacheKey, allow_stale: bool) -> CacheLookup {
        let now_ms = self.clock.now_ms();
        let max_stale_ms = u64::from(self.config.max_stale_secs).saturating_mul(1_000);
        let key_buf = encode_canonical_key(
            &key.partition,
            key.qname.as_name_ref(),
            key.qtype,
            key.qclass,
            key.checking_disabled,
            key.dnssec_ok,
            key.ecs_scope.as_deref(),
        );
        let key_bytes = key_buf.as_slice();
        let Some(shard) = self.shard_for_bytes(key_bytes) else {
            return CacheLookup::Miss;
        };
        let mut guard = shard.lock();

        // 1. Positive store.
        let pos_status = guard
            .positive
            .peek(key_bytes)
            .map(|val| classify_expiry(now_ms, val.expires_at_ms, max_stale_ms));
        match pos_status {
            Some(ExpiryStatus::Fresh(remaining_ms)) => {
                let next_seq = guard.alloc_seq();
                if let Some(val) = guard.positive.touch(key_bytes, next_seq) {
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
                    if let Some(val) = guard.positive.touch(key_bytes, next_seq) {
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
                if guard.positive.remove(key_bytes) {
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
            .peek(key_bytes)
            .map(|val| classify_expiry(now_ms, val.expires_at_ms, max_stale_ms));
        match neg_status {
            Some(ExpiryStatus::Fresh(remaining_ms)) => {
                let next_seq = guard.alloc_seq();
                if let Some(val) = guard.negative.touch(key_bytes, next_seq) {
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
                    if let Some(val) = guard.negative.touch(key_bytes, next_seq) {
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
                if guard.negative.remove(key_bytes) {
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
            .peek(key_bytes)
            .map(|val| classify_expiry(now_ms, val.expires_at_ms, 0));
        match fail_status {
            Some(ExpiryStatus::Fresh(remaining_ms)) => {
                let next_seq = guard.alloc_seq();
                if let Some(val) = guard.failure.touch(key_bytes, next_seq) {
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
                if guard.failure.remove(key_bytes) {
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
        let p_bytes = partition.as_bytes();
        for shard in &self.shards {
            let mut guard = shard.lock();
            guard
                .positive
                .retain(|k| canonical_key_partition(k) != Some(p_bytes));
            guard
                .negative
                .retain(|k| canonical_key_partition(k) != Some(p_bytes));
            guard
                .failure
                .retain(|k| canonical_key_partition(k) != Some(p_bytes));
            guard.sync_occupancy(&shard.occupancy);
        }
    }

    /// Removes all entries matching `(partition, name)` across all shards and stores.
    pub fn invalidate_name(&self, partition: &str, name: &Name) {
        let p_bytes = partition.as_bytes();
        let mut lower_buf = [0u8; MAX_NAME_LEN];
        let lower_len = lowercase_wire_into_slice(name.as_name_ref(), &mut lower_buf);
        let lower_name = lower_buf.get(..lower_len).unwrap_or(&[]);
        for shard in &self.shards {
            let mut guard = shard.lock();
            let keep = |k: &[u8]| {
                !(canonical_key_partition(k) == Some(p_bytes)
                    && canonical_key_qname(k) == Some(lower_name))
            };
            guard.positive.retain(keep);
            guard.negative.retain(keep);
            guard.failure.retain(keep);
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
        let shard_count = self.shards.len();
        if shard_count == 0 {
            return;
        }
        while self.total_pos_entries() > self.config.max_positive_entries {
            let start = self.evict_cursor.fetch_add(1, Ordering::Relaxed) % shard_count;
            let mut evicted = false;
            for offset in 0..shard_count {
                let Some(shard) = self.shards.get((start + offset) % shard_count) else {
                    continue;
                };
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
        let shard_count = self.shards.len();
        if shard_count == 0 {
            return;
        }
        while self.total_neg_entries() > self.config.max_negative_entries {
            let start = self.evict_cursor.fetch_add(1, Ordering::Relaxed) % shard_count;
            let mut evicted = false;
            for offset in 0..shard_count {
                let Some(shard) = self.shards.get((start + offset) % shard_count) else {
                    continue;
                };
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
        let shard_count = self.shards.len();
        if shard_count == 0 {
            return;
        }
        while self.total_fail_entries() > self.config.max_failure_entries {
            let start = self.evict_cursor.fetch_add(1, Ordering::Relaxed) % shard_count;
            let mut evicted = false;
            for offset in 0..shard_count {
                let Some(shard) = self.shards.get((start + offset) % shard_count) else {
                    continue;
                };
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
        let shard_count = self.shards.len();
        if shard_count == 0 {
            return;
        }
        while self.total_memory_bytes() > self.config.max_memory_bytes {
            let start = self.evict_cursor.fetch_add(1, Ordering::Relaxed) % shard_count;
            let mut evicted = false;
            for offset in 0..shard_count {
                let Some(shard) = self.shards.get((start + offset) % shard_count) else {
                    continue;
                };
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

pub(super) enum ExpiryStatus {
    Fresh(u64),
    StaleEligible,
    Expired,
}

pub(super) fn classify_expiry(now_ms: u64, expires_at_ms: u64, max_stale_ms: u64) -> ExpiryStatus {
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

pub(super) fn ms_to_ttl_floor(remaining_ms: u64) -> Ttl {
    let secs = u32::try_from(remaining_ms / 1_000).unwrap_or(u32::MAX);
    Ttl::from_wire(secs)
}

pub(super) fn clone_rr_with_ttl(rr: &ResourceRecord, ttl: Ttl) -> ResourceRecord {
    ResourceRecord::new(rr.name.clone(), rr.rclass, ttl, rr.rdata.clone())
}

pub(super) fn clone_records_with_ttl(records: &[ResourceRecord], ttl: Ttl) -> Vec<ResourceRecord> {
    records
        .iter()
        .map(|rr| clone_rr_with_ttl(rr, ttl))
        .collect()
}

pub(super) fn normalize_supporting_records(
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

pub(super) fn decrement_answer_records(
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

pub(super) fn filter_supporting_with_elapsed(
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

pub(super) fn estimate_key_bytes(key: &CacheKey) -> usize {
    size_of::<CacheKey>()
        .saturating_add(key.partition.len())
        .saturating_add(key.ecs_scope.as_deref().map_or(0, str::len))
        .saturating_add(key.qname.wire_len())
}

pub(super) fn estimate_rr_bytes(rr: &ResourceRecord) -> usize {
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
        RData::TXT(txt) => txt.iter().fold(0usize, |acc, chunk| {
            acc.saturating_add(1).saturating_add(chunk.len())
        }),
        other => {
            let mut scratch = [0u8; 2048];
            let mut writer = WireWriter::new(&mut scratch, ResourceLimits::DEFAULT);
            if let Ok(n) = other.encode_uncompressed(&mut writer) {
                n
            } else {
                let mut heap_buf = vec![0u8; usize::from(u16::MAX).saturating_add(MAX_NAME_LEN)];
                let mut heap_writer = WireWriter::new(&mut heap_buf, ResourceLimits::DEFAULT);
                other
                    .encode_uncompressed(&mut heap_writer)
                    .unwrap_or_else(|_| heap_writer.position())
            }
        }
    };
    size_of::<ResourceRecord>()
        .saturating_add(rr.name.wire_len())
        .saturating_add(rdata_bytes)
}

pub(super) fn estimate_positive_sections_bytes(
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

fn estimate_wire_template_bytes(tmpl: Option<&CachedWireTemplate>) -> usize {
    tmpl.map_or(0, |t| {
        size_of::<CachedWireTemplate>()
            .saturating_add(t.bytes.len())
            .saturating_add(t.ttl_patches.len().saturating_mul(size_of::<(u16, u32)>()))
    })
}

#[cfg(test)]
pub(super) fn estimate_positive_bytes(key: &CacheKey, records: &[ResourceRecord]) -> usize {
    let min_ttl = records
        .iter()
        .map(|r| r.ttl.as_seconds())
        .min()
        .unwrap_or(0);
    let tmpl = build_cached_wire_template(key, records, &[], &[], min_ttl);
    estimate_positive_sections_bytes(key, records, &[], &[])
        .saturating_add(estimate_wire_template_bytes(tmpl.as_ref()))
}

pub(super) fn estimate_negative_bytes(key: &CacheKey, soa: Option<&ResourceRecord>) -> usize {
    let soa_bytes = soa.map_or(0, estimate_rr_bytes);
    size_of::<LruEntry<NegativeValue>>()
        .saturating_add(estimate_key_bytes(key))
        .saturating_add(soa_bytes)
}

pub(super) fn estimate_failure_bytes(key: &CacheKey) -> usize {
    size_of::<LruEntry<FailureValue>>().saturating_add(estimate_key_bytes(key))
}

const MAX_CACHED_WIRE_TEMPLATE_BYTES: usize = 4096;

/// Builds a pre-encoded wire template for a positive cache entry when all sections encode cleanly
/// with strictly positive TTLs, recording every RR's exact 4-byte TTL offset for in-place patching.
fn build_cached_wire_template(
    key: &CacheKey,
    records: &[ResourceRecord],
    authority: &[ResourceRecord],
    additionals: &[ResourceRecord],
    effective_ttl: u32,
) -> Option<CachedWireTemplate> {
    if records.is_empty() || effective_ttl == 0 {
        return None;
    }
    let answer_count = u16::try_from(records.len()).ok()?;
    let mut lower_buf = [0u8; MAX_NAME_LEN];
    let qname_len_usize = lowercase_wire_into_slice(key.qname.as_name_ref(), &mut lower_buf);
    let qname_len = u16::try_from(qname_len_usize).ok()?;
    let lower_slice = lower_buf.get(..qname_len_usize)?;
    let lower_qname = NameRef::from_wire_uncompressed(lower_slice).ok()?;

    let mut min_ttl = u32::MAX;
    let total_rrs = records
        .len()
        .checked_add(authority.len())?
        .checked_add(additionals.len())?;
    let mut expected_ttls = Vec::with_capacity(total_rrs);

    for rr in records {
        let orig = rr.ttl.as_seconds().min(effective_ttl);
        if orig == 0 {
            return None;
        }
        min_ttl = min_ttl.min(orig);
        expected_ttls.push(orig);
    }
    for rr in authority.iter().chain(additionals.iter()) {
        let orig = rr.ttl.as_seconds();
        if orig == 0 {
            return None;
        }
        min_ttl = min_ttl.min(orig);
        expected_ttls.push(orig);
    }
    if min_ttl == 0 || min_ttl == u32::MAX {
        return None;
    }

    let mut flags = HeaderFlags::response_from(HeaderFlags::query(false), ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    flags.set_authentic_data(false);

    let mut buf = [0u8; MAX_CACHED_WIRE_TEMPLATE_BYTES];
    let encoded_len = {
        let mut builder = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0,
            flags,
            true,
        )
        .ok()?;
        builder
            .push_question_ref(lower_qname, key.qtype, key.qclass)
            .ok()?;
        for (idx, rr) in records.iter().enumerate() {
            let orig = *expected_ttls.get(idx)?;
            if !builder
                .try_push_answer_ref(
                    rr.name.as_name_ref(),
                    rr.rclass,
                    Ttl::from_wire(orig),
                    &rr.rdata,
                )
                .ok()?
            {
                return None;
            }
        }
        let mut cursor = records.len();
        for rr in authority {
            let orig = *expected_ttls.get(cursor)?;
            cursor = cursor.checked_add(1)?;
            if !builder
                .try_push_authority_ref(
                    rr.name.as_name_ref(),
                    rr.rclass,
                    Ttl::from_wire(orig),
                    &rr.rdata,
                )
                .ok()?
            {
                return None;
            }
        }
        for rr in additionals {
            let orig = *expected_ttls.get(cursor)?;
            cursor = cursor.checked_add(1)?;
            if !builder
                .try_push_additional_ref(
                    rr.name.as_name_ref(),
                    rr.rclass,
                    Ttl::from_wire(orig),
                    &rr.rdata,
                )
                .ok()?
            {
                return None;
            }
        }
        builder.finish().ok()?
    };

    let wire = buf.get(..encoded_len)?;
    let ttl_patches = extract_rr_ttl_offsets(wire, qname_len_usize, &expected_ttls)?;
    Some(CachedWireTemplate {
        bytes: Box::from(wire),
        ttl_patches: ttl_patches.into_boxed_slice(),
        min_ttl,
        qname_len,
        answer_count,
    })
}

/// Walks the encoded wire body once to record and cross-check every RR's 4-byte TTL offset.
fn extract_rr_ttl_offsets(
    wire: &[u8],
    qname_len: usize,
    expected_ttls: &[u32],
) -> Option<Vec<(u16, u32)>> {
    let mut pos = HEADER_LEN.checked_add(qname_len)?.checked_add(4)?;
    let mut patches = Vec::with_capacity(expected_ttls.len());
    for &expected in expected_ttls {
        // Skip encoded RR owner name (uncompressed labels or compression pointer).
        loop {
            let tag = *wire.get(pos)?;
            if tag == 0 {
                pos = pos.checked_add(1)?;
                break;
            }
            if (tag & 0xC0) == 0xC0 {
                pos = pos.checked_add(2)?;
                break;
            }
            if tag >= 64 {
                return None;
            }
            pos = pos.checked_add(1)?.checked_add(usize::from(tag))?;
        }
        // Skip TYPE (2) and CLASS (2) to reach TTL (4).
        let ttl_off = pos.checked_add(4)?;
        let ttl_end = ttl_off.checked_add(4)?;
        let ttl_bytes = wire.get(ttl_off..ttl_end)?;
        let actual = u32::from_be_bytes([
            *ttl_bytes.first()?,
            *ttl_bytes.get(1)?,
            *ttl_bytes.get(2)?,
            *ttl_bytes.get(3)?,
        ]);
        if actual != expected {
            return None;
        }
        patches.push((u16::try_from(ttl_off).ok()?, expected));

        let rdlen_end = ttl_end.checked_add(2)?;
        let rdlen_bytes = wire.get(ttl_end..rdlen_end)?;
        let rdlen = usize::from(u16::from_be_bytes([
            *rdlen_bytes.first()?,
            *rdlen_bytes.get(1)?,
        ]));
        pos = rdlen_end.checked_add(rdlen)?;
    }
    if pos != wire.len() {
        return None;
    }
    Some(patches)
}
