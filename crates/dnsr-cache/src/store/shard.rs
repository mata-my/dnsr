//! Bounded per-shard LRU storage and occupancy tracking.

use std::collections::BTreeMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use ahash::AHashMap;

use super::entry::{FailureValue, NegativeValue, PositiveValue};
use crate::stats::CacheStats;

pub(super) struct LruEntry<V> {
    pub(super) seq: u64,
    pub(super) approx_bytes: usize,
    pub(super) value: V,
}

pub(super) struct LruStore<V> {
    pub(super) map: AHashMap<Box<[u8]>, LruEntry<V>>,
    pub(super) order: BTreeMap<u64, Box<[u8]>>,
    pub(super) approx_bytes: usize,
}

impl<V> Default for LruStore<V> {
    fn default() -> Self {
        Self {
            map: AHashMap::new(),
            order: BTreeMap::new(),
            approx_bytes: 0,
        }
    }
}

impl<V> LruStore<V> {
    pub(super) fn len(&self) -> usize {
        self.map.len()
    }

    pub(super) fn oldest_seq(&self) -> Option<u64> {
        self.order.keys().next().copied()
    }

    pub(super) fn insert(&mut self, key: Box<[u8]>, value: V, approx_bytes: usize, seq: u64) {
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

    pub(super) fn touch(&mut self, key: &[u8], next_seq: u64) -> Option<&V> {
        let entry = self.map.get_mut(key)?;
        let old_seq = entry.seq;
        entry.seq = next_seq;
        let _ = self.order.remove(&old_seq);
        let _ = self.order.insert(next_seq, Box::from(key));
        Some(&entry.value)
    }

    pub(super) fn peek(&self, key: &[u8]) -> Option<&V> {
        self.map.get(key).map(|entry| &entry.value)
    }

    pub(super) fn remove(&mut self, key: &[u8]) -> bool {
        if let Some(prev) = self.map.remove(key) {
            let _ = self.order.remove(&prev.seq);
            self.approx_bytes = self.approx_bytes.saturating_sub(prev.approx_bytes);
            true
        } else {
            false
        }
    }

    pub(super) fn pop_oldest(&mut self) -> bool {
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

    pub(super) fn retain<F>(&mut self, mut keep: F)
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

    pub(super) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.approx_bytes = 0;
    }
}

#[derive(Default)]
pub(super) struct CacheInner {
    pub(super) next_seq: u64,
    pub(super) positive: LruStore<PositiveValue>,
    pub(super) negative: LruStore<NegativeValue>,
    pub(super) failure: LruStore<FailureValue>,
}

impl CacheInner {
    pub(super) fn alloc_seq(&mut self) -> u64 {
        if let Some(next) = self.next_seq.checked_add(1) {
            self.next_seq = next;
            return next;
        }
        self.recompact_sequences();
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    pub(super) fn recompact_sequences(&mut self) {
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

    pub(super) fn total_bytes(&self) -> usize {
        self.positive
            .approx_bytes
            .saturating_add(self.negative.approx_bytes)
            .saturating_add(self.failure.approx_bytes)
    }

    pub(super) fn evict_for_memory(&mut self, max_memory_bytes: usize, stats: &CacheStats) {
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

    pub(super) fn sync_occupancy(&self, occ: &ShardOccupancy) {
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
pub(super) struct ShardOccupancy {
    pub(super) pos_entries: AtomicUsize,
    pub(super) pos_bytes: AtomicUsize,
    pub(super) neg_entries: AtomicUsize,
    pub(super) neg_bytes: AtomicUsize,
    pub(super) fail_entries: AtomicUsize,
    pub(super) fail_bytes: AtomicUsize,
}

pub(super) struct CacheShard {
    pub(super) inner: Mutex<CacheInner>,
    pub(super) occupancy: ShardOccupancy,
    pub(super) max_positive_entries: usize,
    pub(super) max_negative_entries: usize,
    pub(super) max_failure_entries: usize,
    pub(super) max_memory_bytes: usize,
}

impl CacheShard {
    pub(super) fn lock(&self) -> MutexGuard<'_, CacheInner> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }
}

pub(super) fn shard_cap(total: usize, shard_count: usize, shard_idx: usize) -> usize {
    if total == 0 {
        return 0;
    }
    let base = total / shard_count;
    let rem = total % shard_count;
    base.saturating_add(usize::from(shard_idx < rem))
}

pub(super) fn hash_shard_index(key_bytes: &[u8], mask: usize) -> usize {
    let mut hasher = DefaultHasher::new();
    key_bytes.hash(&mut hasher);
    usize::try_from(hasher.finish()).unwrap_or(0) & mask
}
