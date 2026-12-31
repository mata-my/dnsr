//! Strictly separated, bounded LRU positive, RFC 2308 negative, and RFC 9520 failure caches.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::mem::size_of;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use dnsr_proto::{
    MAX_NAME_LEN, Name, NameRef, RData, RecordClass, RecordType, ResourceLimits, ResourceRecord,
    Ttl, WireWriter,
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

/// RFC 2181 section 5.4.1 trustworthiness rank for cached DNS records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum RecordCredibility {
    /// Additional-section glue record (lowest credibility).
    AdditionalGlue = 1,
    /// Authority-section referral `NS`/`DS` record.
    ReferralAuthority = 2,
    /// Non-authoritative or unspecified answer record.
    #[default]
    NonAuthoritativeAnswer = 3,
    /// Authoritative (`AA=1`) answer record.
    AuthoritativeAnswer = 4,
    /// Cryptographically DNSSEC-validated (`Secure`) answer record.
    ValidatedAnswer = 5,
}

/// Origin pipeline role that produced a cached DNS entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RecordSourceKind {
    /// Source was not specified by the caller.
    #[default]
    Unknown,
    /// Answer fetched from an upstream forwarder.
    Forwarded,
    /// Answer resolved iteratively from authoritative servers.
    Recursive,
    /// Answer sourced directly from a local authoritative zone.
    Authoritative,
    /// Answer synthesized locally (for example, policy override or negative proof).
    Synthesized,
}

/// DNSSEC validation and provenance metadata attached to cached DNS entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CacheValidationMeta {
    /// DNSSEC validation classification at insertion time.
    pub status: CachedValidation,
    /// Trust-anchor store generation active when this entry was validated.
    pub trust_anchor_gen: u64,
    /// Earliest covering `RRSIG` expiration timestamp (Unix epoch seconds), if validated.
    pub sig_expires_at: Option<u32>,
    /// RFC 2181 section 5.4.1 credibility rank used to prevent cache downgrades.
    pub credibility: RecordCredibility,
    /// Origin pipeline role that produced this entry.
    pub source_kind: RecordSourceKind,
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

/// Shared zero-allocation positive RRset hit returned by [`DnsCache::lookup_positive_shared`].
///
/// Callers decrement answer and supporting record TTLs using `elapsed_secs` and clamp answers
/// to `remaining_ttl` while omitting supporting records whose original TTL is `<= elapsed_secs`.
#[derive(Debug, Clone)]
pub struct SharedPositiveHit {
    /// Cached answer records (original insertion TTLs).
    pub records: Arc<[ResourceRecord]>,
    /// Cached authority section records (original insertion TTLs; zero-TTL already stripped).
    pub authority: Arc<[ResourceRecord]>,
    /// Cached non-`OPT` additional section records (original insertion TTLs; zero-TTL stripped).
    pub additionals: Arc<[ResourceRecord]>,
    /// Whole seconds elapsed since insertion.
    pub elapsed_secs: u32,
    /// Remaining entry lifetime cap.
    pub remaining_ttl: Ttl,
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

const CANONICAL_KEY_STACK_BYTES: usize = 320;
const CANONICAL_KEY_HEADER_BYTES: usize = 8; // [qtype:2B][qclass:2B][partition_len:4B]

#[allow(clippy::large_enum_variant)] // Keep common short-key lookup strictly stack-allocated (zero heap alloc).
enum CanonicalKeyBuf {
    Stack([u8; CANONICAL_KEY_STACK_BYTES], usize),
    Heap(Vec<u8>),
}

impl CanonicalKeyBuf {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack(buf, len) => buf.get(..*len).unwrap_or(&[]),
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    fn into_boxed(self) -> Box<[u8]> {
        match self {
            Self::Stack(buf, len) => Box::from(buf.get(..len).unwrap_or(&[])),
            Self::Heap(vec) => vec.into_boxed_slice(),
        }
    }
}

fn lowercase_wire_into_slice(name: NameRef<'_>, dst: &mut [u8]) -> usize {
    let raw = name.as_wire();
    let len = raw.len().min(dst.len());
    let mut pos = 0usize;
    while pos < len {
        let Some(&label_len) = raw.get(pos) else {
            break;
        };
        if let Some(slot) = dst.get_mut(pos) {
            *slot = label_len;
        }
        pos = pos.saturating_add(1);
        if label_len == 0 {
            break;
        }
        let end = pos.saturating_add(usize::from(label_len)).min(len);
        if let (Some(src_slice), Some(dst_slice)) = (raw.get(pos..end), dst.get_mut(pos..end)) {
            for (d, &s) in dst_slice.iter_mut().zip(src_slice.iter()) {
                *d = s.to_ascii_lowercase();
            }
        }
        pos = end;
    }
    pos
}

fn encode_canonical_key(
    partition: &str,
    qname: NameRef<'_>,
    qtype: RecordType,
    qclass: RecordClass,
) -> CanonicalKeyBuf {
    let p_bytes = partition.as_bytes();
    let name_len = qname.wire_len();
    let total = CANONICAL_KEY_HEADER_BYTES
        .saturating_add(p_bytes.len())
        .saturating_add(name_len);
    let qtype_be = qtype.to_u16().to_be_bytes();
    let qclass_be = qclass.to_u16().to_be_bytes();
    let plen_be = u32::try_from(p_bytes.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();

    if total <= CANONICAL_KEY_STACK_BYTES {
        let mut buf = [0u8; CANONICAL_KEY_STACK_BYTES];
        if let Some(hdr) = buf.get_mut(..2) {
            hdr.copy_from_slice(&qtype_be);
        }
        if let Some(hdr) = buf.get_mut(2..4) {
            hdr.copy_from_slice(&qclass_be);
        }
        if let Some(hdr) = buf.get_mut(4..8) {
            hdr.copy_from_slice(&plen_be);
        }
        let p_end = CANONICAL_KEY_HEADER_BYTES.saturating_add(p_bytes.len());
        if let Some(dst) = buf.get_mut(CANONICAL_KEY_HEADER_BYTES..p_end) {
            dst.copy_from_slice(p_bytes);
        }
        let written_name = buf
            .get_mut(p_end..total)
            .map_or(0, |dst| lowercase_wire_into_slice(qname, dst));
        return CanonicalKeyBuf::Stack(buf, p_end.saturating_add(written_name));
    }

    let mut vec = vec![0u8; total];
    if let Some(hdr) = vec.get_mut(..2) {
        hdr.copy_from_slice(&qtype_be);
    }
    if let Some(hdr) = vec.get_mut(2..4) {
        hdr.copy_from_slice(&qclass_be);
    }
    if let Some(hdr) = vec.get_mut(4..8) {
        hdr.copy_from_slice(&plen_be);
    }
    let p_end = CANONICAL_KEY_HEADER_BYTES.saturating_add(p_bytes.len());
    if let Some(dst) = vec.get_mut(CANONICAL_KEY_HEADER_BYTES..p_end) {
        dst.copy_from_slice(p_bytes);
    }
    let written_name = vec
        .get_mut(p_end..total)
        .map_or(0, |dst| lowercase_wire_into_slice(qname, dst));
    vec.truncate(p_end.saturating_add(written_name));
    CanonicalKeyBuf::Heap(vec)
}

fn canonical_key_partition(key: &[u8]) -> Option<&[u8]> {
    let plen_slice = key.get(4..8)?;
    let plen = usize::try_from(u32::from_be_bytes(<[u8; 4]>::try_from(plen_slice).ok()?)).ok()?;
    let end = CANONICAL_KEY_HEADER_BYTES.checked_add(plen)?;
    key.get(CANONICAL_KEY_HEADER_BYTES..end)
}

fn canonical_key_qname(key: &[u8]) -> Option<&[u8]> {
    let plen_slice = key.get(4..8)?;
    let plen = usize::try_from(u32::from_be_bytes(<[u8; 4]>::try_from(plen_slice).ok()?)).ok()?;
    let start = CANONICAL_KEY_HEADER_BYTES.checked_add(plen)?;
    key.get(start..)
}

struct LruEntry<V> {
    seq: u64,
    approx_bytes: usize,
    value: V,
}

struct LruStore<V> {
    map: HashMap<Box<[u8]>, LruEntry<V>>,
    order: BTreeMap<u64, Box<[u8]>>,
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

    fn insert(&mut self, key: Box<[u8]>, value: V, approx_bytes: usize, seq: u64) {
        if let Some(prev) = self.map.remove(key.as_ref()) {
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

    fn touch(&mut self, key: &[u8], next_seq: u64) -> Option<&V> {
        let entry = self.map.get_mut(key)?;
        let old_seq = entry.seq;
        entry.seq = next_seq;
        let _ = self.order.remove(&old_seq);
        let _ = self.order.insert(next_seq, Box::from(key));
        Some(&entry.value)
    }

    fn peek(&self, key: &[u8]) -> Option<&V> {
        self.map.get(key).map(|entry| &entry.value)
    }

    fn remove(&mut self, key: &[u8]) -> bool {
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
        if let Some(prev) = self.map.remove(key.as_ref()) {
            self.approx_bytes = self.approx_bytes.saturating_sub(prev.approx_bytes);
            true
        } else {
            false
        }
    }

    fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&[u8]) -> bool,
    {
        let removed: Vec<(Box<[u8]>, u64, usize)> = self
            .map
            .iter()
            .filter(|(k, _)| !keep(k.as_ref()))
            .map(|(k, e)| (k.clone(), e.seq, e.approx_bytes))
            .collect();
        for (key, seq, bytes) in removed {
            let _ = self.map.remove(key.as_ref());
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
        let mut all: Vec<(u64, StoreKind, Box<[u8]>)> = Vec::with_capacity(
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
                    if let Some(entry) = self.positive.map.get_mut(key.as_ref()) {
                        entry.seq = seq;
                        let _ = self.positive.order.insert(seq, key);
                    }
                }
                StoreKind::Negative => {
                    if let Some(entry) = self.negative.map.get_mut(key.as_ref()) {
                        entry.seq = seq;
                        let _ = self.negative.order.insert(seq, key);
                    }
                }
                StoreKind::Failure => {
                    if let Some(entry) = self.failure.map.get_mut(key.as_ref()) {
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

fn hash_shard_index(key_bytes: &[u8], mask: usize) -> usize {
    let mut hasher = DefaultHasher::new();
    key_bytes.hash(&mut hasher);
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

    fn shard_for_bytes(&self, key_bytes: &[u8]) -> Option<&CacheShard> {
        let idx = hash_shard_index(key_bytes, self.shard_mask);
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
        let now_ms = self.clock.now_ms();
        let key_buf = encode_canonical_key(partition, qname, qtype, qclass);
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
                credibility: RecordCredibility::ValidatedAnswer,
                source_kind: RecordSourceKind::Recursive,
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

    #[test]
    fn lookup_positive_shared_matches_owned_lookup_and_respects_expiry_and_case() {
        let clock = Arc::new(ManualClock::new(10_000));
        let cache = DnsCache::new(CacheConfig::default(), clock.clone());
        let name_lower = Name::from_presentation("shared.example.").unwrap();
        let name_mixed = Name::from_presentation("ShArEd.ExAmPlE.").unwrap();
        let ns_rr = ResourceRecord::new(
            Name::from_presentation("example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::NS(Name::from_presentation("ns1.example.").unwrap()),
        );
        let glue_rr = a_rr("ns1.example.", Ipv4Addr::new(192, 0, 2, 2), 30);
        let key = CacheKey::new("corp", name_lower.clone(), RecordType::A, RecordClass::IN);
        assert!(cache.insert_positive_with_sections(
            key.clone(),
            vec![a_rr("shared.example.", Ipv4Addr::new(192, 0, 2, 9), 300)],
            vec![ns_rr],
            vec![glue_rr],
            None,
            CacheValidationMeta {
                status: CachedValidation::Secure,
                trust_anchor_gen: 2,
                sig_expires_at: None,
                credibility: RecordCredibility::ValidatedAnswer,
                source_kind: RecordSourceKind::Recursive,
            },
        ));

        // Mixed-case lookup matches and preserves original records/sections/elapsed.
        clock.advance_secs(10);
        let shared = cache
            .lookup_positive_shared(
                "corp",
                name_mixed.as_name_ref(),
                RecordType::A,
                RecordClass::IN,
            )
            .unwrap();
        assert_eq!(shared.elapsed_secs, 10);
        assert_eq!(shared.remaining_ttl.as_seconds(), 290);
        assert_eq!(shared.records.len(), 1);
        assert_eq!(shared.authority.len(), 1);
        assert_eq!(shared.additionals.len(), 1);
        assert_eq!(shared.validation.status, CachedValidation::Secure);

        let owned_lookup = cache.lookup(&key, false);
        assert!(matches!(owned_lookup, CacheLookup::Positive(_)));
        let CacheLookup::Positive(owned) = owned_lookup else {
            return;
        };
        assert_eq!(
            owned.records[0].ttl.as_seconds(),
            shared.records[0]
                .ttl
                .as_seconds()
                .saturating_sub(shared.elapsed_secs)
        );
        assert_eq!(owned.remaining_ttl, shared.remaining_ttl);
        assert_eq!(owned.validation, shared.validation);

        // Long partition (> 57 bytes) triggers heap key path cleanly.
        let long_part = "p".repeat(80);
        let long_key = CacheKey::new(
            long_part.as_str(),
            name_lower,
            RecordType::A,
            RecordClass::IN,
        );
        assert!(cache.insert_positive(
            long_key,
            vec![a_rr("shared.example.", Ipv4Addr::new(192, 0, 2, 77), 120)],
            None,
        ));
        assert!(
            cache
                .lookup_positive_shared(
                    &long_part,
                    name_mixed.as_name_ref(),
                    RecordType::A,
                    RecordClass::IN
                )
                .is_some()
        );

        // Expired entry returns None from shared lookup.
        clock.advance_secs(400);
        assert!(
            cache
                .lookup_positive_shared(
                    "corp",
                    name_mixed.as_name_ref(),
                    RecordType::A,
                    RecordClass::IN
                )
                .is_none()
        );
    }

    #[test]
    fn credibility_anti_downgrade_protects_fresh_higher_rank_entries() {
        let clock = Arc::new(ManualClock::new(1_000));
        let cache = DnsCache::new(CacheConfig::default(), clock.clone());
        let key = CacheKey::new(
            "default",
            Name::from_presentation("cred.example.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        let auth_rr = vec![a_rr("cred.example.", Ipv4Addr::new(192, 0, 2, 10), 60)];
        let glue_rr = vec![a_rr("cred.example.", Ipv4Addr::new(198, 51, 100, 99), 60)];
        assert!(cache.insert_positive_validated(
            key.clone(),
            auth_rr.clone(),
            None,
            CacheValidationMeta {
                status: CachedValidation::Secure,
                trust_anchor_gen: 1,
                sig_expires_at: None,
                credibility: RecordCredibility::ValidatedAnswer,
                source_kind: RecordSourceKind::Recursive,
            },
        ));

        // Fresh lower-credibility AdditionalGlue write is rejected.
        assert!(!cache.insert_positive_validated(
            key.clone(),
            glue_rr.clone(),
            None,
            CacheValidationMeta {
                status: CachedValidation::Unvalidated,
                trust_anchor_gen: 1,
                sig_expires_at: None,
                credibility: RecordCredibility::AdditionalGlue,
                source_kind: RecordSourceKind::Recursive,
            },
        ));
        let preserved = cache.lookup(&key, false);
        assert!(matches!(
            &preserved,
            CacheLookup::Positive(hit) if hit.records[0].rdata == auth_rr[0].rdata
        ));

        // Once expired, newer data may replace the stale entry.
        clock.advance_secs(61);
        assert!(cache.insert_positive_validated(
            key.clone(),
            glue_rr.clone(),
            None,
            CacheValidationMeta {
                status: CachedValidation::Unvalidated,
                trust_anchor_gen: 1,
                sig_expires_at: None,
                credibility: RecordCredibility::AdditionalGlue,
                source_kind: RecordSourceKind::Recursive,
            },
        ));
        let replaced = cache.lookup(&key, false);
        assert!(matches!(
            &replaced,
            CacheLookup::Positive(hit) if hit.records[0].rdata == glue_rr[0].rdata
        ));
    }
}
