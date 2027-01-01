//! Fixed-cardinality lock-free DNS metrics registry and serializable snapshots.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use dnsr_proto::{RecordType, ResponseCode};
use serde::Serialize;

use crate::observer::{QueryObservation, TransportKind};

/// Number of cache-line-aligned counter shards eliminating cross-core MESI contention.
const METRIC_SHARDS: usize = 16;

static NEXT_METRIC_SHARD: AtomicUsize = AtomicUsize::new(0);

std::thread_local! {
    static THREAD_METRIC_SHARD: usize =
        NEXT_METRIC_SHARD.fetch_add(1, Ordering::Relaxed) % METRIC_SHARDS;
}

fn current_shard_index() -> usize {
    THREAD_METRIC_SHARD.with(|idx| *idx)
}

/// Upper bounds (in microseconds) for the query-latency histogram buckets.
pub const LATENCY_BUCKET_BOUNDS_US: [u64; 9] =
    [50, 100, 250, 500, 1_000, 5_000, 25_000, 100_000, 500_000];

/// Upper bounds (in microseconds) for the bounded per-view latency histogram buckets.
pub const VIEW_LATENCY_BUCKET_BOUNDS_US: [u64; 11] = [
    50, 100, 250, 500, 1_000, 2_000, 5_000, 10_000, 25_000, 100_000, 500_000,
];

/// Total number of per-view histogram buckets (including the `+Inf` overflow bucket).
pub const VIEW_LATENCY_BUCKET_COUNT: usize = 12;

/// Total number of histogram buckets (including the `+Inf` overflow bucket).
pub const LATENCY_BUCKET_COUNT: usize = 10;

/// Fixed-cardinality response code counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct RcodeCounts {
    /// `NOERROR` (0) responses.
    pub noerror: u64,
    /// `FORMERR` (1) responses.
    pub formerr: u64,
    /// `SERVFAIL` (2) responses.
    pub servfail: u64,
    /// `NXDOMAIN` (3) responses.
    pub nxdomain: u64,
    /// `NOTIMP` (4) responses.
    pub notimp: u64,
    /// `REFUSED` (5) responses.
    pub refused: u64,
    /// `BADVERS` (16) responses.
    pub badvers: u64,
    /// All other response codes.
    pub other: u64,
}

/// Fixed-cardinality query type counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct QtypeCounts {
    /// `A` queries.
    pub a: u64,
    /// `AAAA` queries.
    pub aaaa: u64,
    /// `NS` queries.
    pub ns: u64,
    /// `CNAME` queries.
    pub cname: u64,
    /// `SOA` queries.
    pub soa: u64,
    /// `MX` queries.
    pub mx: u64,
    /// `TXT` queries.
    pub txt: u64,
    /// `SRV` queries.
    pub srv: u64,
    /// `SVCB` and `HTTPS` queries.
    pub svcb_https: u64,
    /// DNSSEC record queries (`DNSKEY`, `DS`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`, `CDS`, `CDNSKEY`).
    pub dnssec: u64,
    /// All other query types (including malformed queries with no parsed question).
    pub other: u64,
}

/// Immutable point-in-time snapshot of [`MetricsRegistry`].
///
/// `latency_buckets` stores non-cumulative per-bucket counts corresponding to
/// [`LATENCY_BUCKET_BOUNDS_US`] plus `+Inf`. [`crate::render_prometheus`] accumulates them into
/// standard Prometheus cumulative `_bucket` series.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct MetricsSnapshot {
    /// Total observed queries.
    pub queries_total: u64,
    /// Total observed responses emitted.
    pub responses_total: u64,
    /// Queries received over UDP.
    pub udp_queries: u64,
    /// Queries received over TCP.
    pub tcp_queries: u64,
    /// Queries received over in-memory transport.
    pub in_memory_queries: u64,
    /// Queries shed due to backpressure or concurrency limits.
    pub dropped_queries: u64,
    /// Internal query-processing errors encountered.
    pub errors_total: u64,
    /// Responses emitted with `TC = 1`.
    pub truncated_responses: u64,
    /// Total response wire bytes emitted.
    pub response_bytes_total: u64,
    /// Response code breakdown.
    pub rcodes: RcodeCounts,
    /// Query type breakdown.
    pub qtypes: QtypeCounts,
    /// Non-cumulative latency histogram counts (`9` bounded buckets + `+Inf`).
    pub latency_buckets: [u64; LATENCY_BUCKET_COUNT],
    /// Sum of observed query latencies in microseconds.
    pub latency_sum_us: u64,
    /// Count of observed latency samples.
    pub latency_count: u64,
    /// Total attempted zone or config reloads.
    pub zone_reloads_total: u64,
    /// Failed zone or config reload attempts.
    pub zone_reload_errors_total: u64,
    /// Number of currently active zones loaded.
    pub active_zones: u64,
    /// Operational events dropped because a bounded event queue was full.
    pub telemetry_dropped_events: u64,
    /// Successful last-known-good bundle writes.
    pub lkg_persist_success_total: u64,
    /// Failed last-known-good bundle writes.
    pub lkg_persist_failures_total: u64,
    /// Optional fixed-cardinality per-view metrics snapshots.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub view_metrics: Vec<ViewMetricsSnapshot>,
}

/// Cache outcome recorded against a per-view metric slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViewCacheOutcome {
    /// Fresh response served from cache.
    Hit,
    /// Query missed cache and required upstream resolution.
    Miss,
    /// Expired response served stale (RFC 8767).
    Stale,
}

/// Policy outcome recorded against a per-view metric slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyOutcome {
    /// Policy permitted resolution or forwarding.
    Allow,
    /// Policy blocked, refused, or truncated the query.
    Block,
    /// Policy rewrote the answer with synthetic redirect records.
    Redirect,
    /// Policy observed, tagged, or mirrored the query without blocking.
    Log,
}

/// Immutable point-in-time snapshot of a single [`ViewMetricSlot`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ViewMetricsSnapshot {
    /// Configured view name.
    pub view: String,
    /// `true` when latency histograms are enabled for this view registry.
    pub histograms_enabled: bool,
    /// Total queries routed to this view.
    pub queries_total: u64,
    /// Sum of observed query latencies in microseconds.
    pub latency_sum_us: u64,
    /// Count of observed latency samples (matches `latency_buckets_cumulative[11]`).
    pub latency_count: u64,
    /// Cumulative latency histogram counts (`11` bounded buckets + `+Inf`).
    pub latency_buckets_cumulative: [u64; VIEW_LATENCY_BUCKET_COUNT],
    /// Fresh cache hits served in this view.
    pub cache_hits: u64,
    /// Cache misses forwarded upstream in this view.
    pub cache_misses: u64,
    /// Stale cache entries served in this view (RFC 8767).
    pub cache_stale: u64,
    /// Queries permitted by policy in this view.
    pub policy_allow: u64,
    /// Queries blocked, refused, or truncated by policy in this view.
    pub policy_block: u64,
    /// Queries redirected by policy in this view.
    pub policy_redirect: u64,
    /// Queries observed, tagged, or mirrored by policy in this view.
    pub policy_log: u64,
}

/// Cache-line-aligned per-thread counter shard eliminating cross-core MESI contention per view.
#[repr(align(64))]
#[derive(Debug)]
struct ViewMetricShard {
    queries_total: AtomicU64,
    latency_buckets: [AtomicU64; VIEW_LATENCY_BUCKET_COUNT],
    latency_sum_us: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_stale: AtomicU64,
    policy_allow: AtomicU64,
    policy_block: AtomicU64,
    policy_redirect: AtomicU64,
    policy_log: AtomicU64,
}

impl ViewMetricShard {
    fn new() -> Self {
        Self {
            queries_total: AtomicU64::new(0),
            latency_buckets: core::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_us: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_stale: AtomicU64::new(0),
            policy_allow: AtomicU64::new(0),
            policy_block: AtomicU64::new(0),
            policy_redirect: AtomicU64::new(0),
            policy_log: AtomicU64::new(0),
        }
    }
}

/// Sharded, cache-line-aligned per-view metric counters eliminating cross-core false sharing.
#[repr(align(64))]
#[derive(Debug)]
pub struct ViewMetricSlot {
    shards: [ViewMetricShard; METRIC_SHARDS],
    name: Box<str>,
}

impl ViewMetricSlot {
    /// Creates a zero-initialized metric slot for `name`.
    #[must_use]
    pub fn new(name: impl Into<Box<str>>) -> Self {
        Self {
            shards: core::array::from_fn(|_| ViewMetricShard::new()),
            name: name.into(),
        }
    }

    /// Returns the view name owning this slot.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Records one completed query against this thread's shard using relaxed atomics.
    pub fn record_query(
        &self,
        latency_us: u64,
        cache: Option<ViewCacheOutcome>,
        policy: Option<PolicyOutcome>,
    ) {
        self.record_query_with_histograms(latency_us, cache, policy, true);
    }

    /// Records one completed query, optionally skipping latency histogram updates.
    pub fn record_query_with_histograms(
        &self,
        latency_us: u64,
        cache: Option<ViewCacheOutcome>,
        policy: Option<PolicyOutcome>,
        record_histogram: bool,
    ) {
        let Some(shard) = self
            .shards
            .get(current_shard_index())
            .or_else(|| self.shards.first())
        else {
            return;
        };
        inc(&shard.queries_total);
        if record_histogram {
            let bucket_idx = view_latency_bucket_index(latency_us);
            if let Some(bucket) = shard.latency_buckets.get(bucket_idx) {
                inc(bucket);
            }
            shard
                .latency_sum_us
                .fetch_add(latency_us, Ordering::Relaxed);
        }
        if let Some(c) = cache {
            match c {
                ViewCacheOutcome::Hit => inc(&shard.cache_hits),
                ViewCacheOutcome::Miss => inc(&shard.cache_misses),
                ViewCacheOutcome::Stale => inc(&shard.cache_stale),
            }
        }
        if let Some(p) = policy {
            match p {
                PolicyOutcome::Allow => inc(&shard.policy_allow),
                PolicyOutcome::Block => inc(&shard.policy_block),
                PolicyOutcome::Redirect => inc(&shard.policy_redirect),
                PolicyOutcome::Log => inc(&shard.policy_log),
            }
        }
    }

    /// Captures a point-in-time [`ViewMetricsSnapshot`] summed across all shards.
    ///
    /// Computes cumulative bucket counts from a single pass over the per-bucket counters and sets
    /// `latency_count` equal to the `+Inf` cumulative total so Prometheus never observes
    /// `count < +Inf` under concurrent writes.
    #[must_use]
    pub fn snapshot(&self) -> ViewMetricsSnapshot {
        let mut queries_total = 0u64;
        let mut latency_sum_us = 0u64;
        let mut per_bucket = [0u64; VIEW_LATENCY_BUCKET_COUNT];
        let mut cache_hits = 0u64;
        let mut cache_misses = 0u64;
        let mut cache_stale = 0u64;
        let mut policy_allow = 0u64;
        let mut policy_block = 0u64;
        let mut policy_redirect = 0u64;
        let mut policy_log = 0u64;

        for shard in &self.shards {
            queries_total = queries_total.saturating_add(load(&shard.queries_total));
            latency_sum_us = latency_sum_us.saturating_add(load(&shard.latency_sum_us));
            for (dst, src) in per_bucket.iter_mut().zip(shard.latency_buckets.iter()) {
                *dst = dst.saturating_add(load(src));
            }
            cache_hits = cache_hits.saturating_add(load(&shard.cache_hits));
            cache_misses = cache_misses.saturating_add(load(&shard.cache_misses));
            cache_stale = cache_stale.saturating_add(load(&shard.cache_stale));
            policy_allow = policy_allow.saturating_add(load(&shard.policy_allow));
            policy_block = policy_block.saturating_add(load(&shard.policy_block));
            policy_redirect = policy_redirect.saturating_add(load(&shard.policy_redirect));
            policy_log = policy_log.saturating_add(load(&shard.policy_log));
        }

        let mut cumulative = [0u64; VIEW_LATENCY_BUCKET_COUNT];
        let mut running = 0u64;
        for (dst, src) in cumulative.iter_mut().zip(per_bucket.iter()) {
            running = running.saturating_add(*src);
            *dst = running;
        }
        let bucket_total = cumulative.last().copied().unwrap_or(0);
        ViewMetricsSnapshot {
            view: self.name.to_string(),
            histograms_enabled: true,
            queries_total,
            latency_sum_us,
            latency_count: bucket_total,
            latency_buckets_cumulative: cumulative,
            cache_hits,
            cache_misses,
            cache_stale,
            policy_allow,
            policy_block,
            policy_redirect,
            policy_log,
        }
    }
}

/// Immutable-index lock-free registry of per-view [`ViewMetricSlot`]s.
///
/// Hot-path recording indexes directly by `view_idx: usize` with zero string-map lookups,
/// zero locks, and zero heap allocations.
#[derive(Debug, Clone)]
pub struct ViewMetricsRegistry {
    slots: Arc<[Arc<ViewMetricSlot>]>,
    histograms_enabled: bool,
}

impl ViewMetricsRegistry {
    /// Creates a registry with fresh zero-initialized slots for `view_names`.
    #[must_use]
    pub fn new<I, S>(view_names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Box<str>>,
    {
        let slots: Vec<Arc<ViewMetricSlot>> = view_names
            .into_iter()
            .map(|name| Arc::new(ViewMetricSlot::new(name)))
            .collect();
        Self {
            slots: Arc::from(slots),
            histograms_enabled: true,
        }
    }

    /// Creates a registry preserving existing [`ViewMetricSlot`] counters for continuing view
    /// names from `previous`.
    ///
    /// Name matching executes only during reload construction, never on the DNS hot path.
    #[must_use]
    pub fn with_preserved_slots<I, S>(view_names: I, previous: Option<&Self>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let prev_map: HashMap<&str, &Arc<ViewMetricSlot>> = previous
            .map(|prev| prev.slots.iter().map(|slot| (slot.name(), slot)).collect())
            .unwrap_or_default();
        let slots: Vec<Arc<ViewMetricSlot>> = view_names
            .into_iter()
            .map(|raw_name| {
                let name = raw_name.as_ref();
                if let Some(existing) = prev_map.get(name) {
                    Arc::clone(existing)
                } else {
                    Arc::new(ViewMetricSlot::new(name))
                }
            })
            .collect();
        Self {
            slots: Arc::from(slots),
            histograms_enabled: previous.is_none_or(Self::histograms_enabled),
        }
    }

    /// Controls whether per-view latency histograms are recorded and rendered.
    #[must_use]
    pub const fn with_histograms_enabled(mut self, enabled: bool) -> Self {
        self.histograms_enabled = enabled;
        self
    }

    /// Returns `true` when per-view latency histograms are enabled on this registry.
    #[must_use]
    pub const fn histograms_enabled(&self) -> bool {
        self.histograms_enabled
    }

    /// Returns the slot slice in fixed view-index order.
    #[must_use]
    pub fn slots(&self) -> &[Arc<ViewMetricSlot>] {
        &self.slots
    }

    /// Returns the number of tracked views.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Returns `true` when no views are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Looks up the fixed index of `view_name` (intended for setup or cold-path callers).
    #[must_use]
    pub fn slot_index(&self, view_name: &str) -> Option<usize> {
        self.slots.iter().position(|slot| slot.name() == view_name)
    }

    /// Records one completed query directly by `view_idx` with zero locks and zero allocations.
    pub fn record(
        &self,
        view_idx: usize,
        latency_us: u64,
        cache: Option<ViewCacheOutcome>,
        policy: Option<PolicyOutcome>,
    ) {
        if let Some(slot) = self.slots.get(view_idx) {
            slot.record_query_with_histograms(latency_us, cache, policy, self.histograms_enabled);
        }
    }

    /// Captures immutable point-in-time snapshots for every registered view slot.
    #[must_use]
    pub fn snapshot(&self) -> Vec<ViewMetricsSnapshot> {
        self.slots
            .iter()
            .map(|slot| {
                let mut snap = slot.snapshot();
                snap.histograms_enabled = self.histograms_enabled;
                snap
            })
            .collect()
    }
}

/// Cache-line-aligned hot-path counter shard preventing false sharing across CPU cores.
#[repr(align(64))]
#[derive(Debug)]
struct MetricShard {
    queries_total: AtomicU64,
    responses_total: AtomicU64,
    udp_queries: AtomicU64,
    tcp_queries: AtomicU64,
    in_memory_queries: AtomicU64,
    truncated_responses: AtomicU64,
    response_bytes_total: AtomicU64,

    rcode_noerror: AtomicU64,
    rcode_formerr: AtomicU64,
    rcode_servfail: AtomicU64,
    rcode_nxdomain: AtomicU64,
    rcode_notimp: AtomicU64,
    rcode_refused: AtomicU64,
    rcode_badvers: AtomicU64,
    rcode_other: AtomicU64,

    qtype_a: AtomicU64,
    qtype_aaaa: AtomicU64,
    qtype_ns: AtomicU64,
    qtype_cname: AtomicU64,
    qtype_soa: AtomicU64,
    qtype_mx: AtomicU64,
    qtype_txt: AtomicU64,
    qtype_srv: AtomicU64,
    qtype_svcb_https: AtomicU64,
    qtype_dnssec: AtomicU64,
    qtype_other: AtomicU64,

    latency_buckets: [AtomicU64; LATENCY_BUCKET_COUNT],
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
}

impl MetricShard {
    fn new() -> Self {
        Self {
            queries_total: AtomicU64::new(0),
            responses_total: AtomicU64::new(0),
            udp_queries: AtomicU64::new(0),
            tcp_queries: AtomicU64::new(0),
            in_memory_queries: AtomicU64::new(0),
            truncated_responses: AtomicU64::new(0),
            response_bytes_total: AtomicU64::new(0),

            rcode_noerror: AtomicU64::new(0),
            rcode_formerr: AtomicU64::new(0),
            rcode_servfail: AtomicU64::new(0),
            rcode_nxdomain: AtomicU64::new(0),
            rcode_notimp: AtomicU64::new(0),
            rcode_refused: AtomicU64::new(0),
            rcode_badvers: AtomicU64::new(0),
            rcode_other: AtomicU64::new(0),

            qtype_a: AtomicU64::new(0),
            qtype_aaaa: AtomicU64::new(0),
            qtype_ns: AtomicU64::new(0),
            qtype_cname: AtomicU64::new(0),
            qtype_soa: AtomicU64::new(0),
            qtype_mx: AtomicU64::new(0),
            qtype_txt: AtomicU64::new(0),
            qtype_srv: AtomicU64::new(0),
            qtype_svcb_https: AtomicU64::new(0),
            qtype_dnssec: AtomicU64::new(0),
            qtype_other: AtomicU64::new(0),

            latency_buckets: core::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
        }
    }
}

/// Lock-free fixed-cardinality DNS metrics registry backed by cache-line-aligned shards.
///
/// Never stores domain names or client IP addresses as labels.
#[derive(Debug)]
pub struct MetricsRegistry {
    shards: [MetricShard; METRIC_SHARDS],
    dropped_queries: AtomicU64,
    errors_total: AtomicU64,
    zone_reloads_total: AtomicU64,
    zone_reload_errors_total: AtomicU64,
    active_zones: AtomicU64,
    telemetry_dropped_events: AtomicU64,
    lkg_persist_success_total: AtomicU64,
    lkg_persist_failures_total: AtomicU64,
    view_metrics: RwLock<Option<Arc<ViewMetricsRegistry>>>,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    /// Creates a zero-initialized `MetricsRegistry`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            shards: core::array::from_fn(|_| MetricShard::new()),
            dropped_queries: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            zone_reloads_total: AtomicU64::new(0),
            zone_reload_errors_total: AtomicU64::new(0),
            active_zones: AtomicU64::new(0),
            telemetry_dropped_events: AtomicU64::new(0),
            lkg_persist_success_total: AtomicU64::new(0),
            lkg_persist_failures_total: AtomicU64::new(0),
            view_metrics: RwLock::new(None),
        }
    }

    /// Attaches or replaces the active [`ViewMetricsRegistry`] read only on cold snapshots.
    pub fn set_view_metrics(&self, registry: Option<Arc<ViewMetricsRegistry>>) {
        let mut guard = self
            .view_metrics
            .write()
            .unwrap_or_else(|err| err.into_inner());
        *guard = registry;
    }

    /// Returns a cloned handle to the currently attached [`ViewMetricsRegistry`], if any.
    #[must_use]
    pub fn view_metrics(&self) -> Option<Arc<ViewMetricsRegistry>> {
        let guard = self
            .view_metrics
            .read()
            .unwrap_or_else(|err| err.into_inner());
        guard.clone()
    }

    /// Records a single completed DNS query observation with zero heap allocations.
    pub fn record_query(&self, obs: &QueryObservation) {
        self.record_query_with_latency(obs, true);
    }

    /// Records a single completed DNS query observation, optionally skipping global latency
    /// histogram bucket, sum, and count updates when latency timing was disabled.
    pub fn record_query_with_latency(&self, obs: &QueryObservation, record_latency: bool) {
        let Some(shard) = self
            .shards
            .get(current_shard_index())
            .or_else(|| self.shards.first())
        else {
            return;
        };

        inc(&shard.queries_total);
        inc(&shard.responses_total);

        match obs.transport {
            TransportKind::Udp => inc(&shard.udp_queries),
            TransportKind::Tcp => inc(&shard.tcp_queries),
            TransportKind::InMemory => inc(&shard.in_memory_queries),
        }
        if obs.truncated {
            inc(&shard.truncated_responses);
        }
        shard
            .response_bytes_total
            .fetch_add(obs.response_bytes as u64, Ordering::Relaxed);

        match obs.rcode {
            ResponseCode::NOERROR => inc(&shard.rcode_noerror),
            ResponseCode::FORMERR => inc(&shard.rcode_formerr),
            ResponseCode::SERVFAIL => inc(&shard.rcode_servfail),
            ResponseCode::NXDOMAIN => inc(&shard.rcode_nxdomain),
            ResponseCode::NOTIMP => inc(&shard.rcode_notimp),
            ResponseCode::REFUSED => inc(&shard.rcode_refused),
            ResponseCode::BADVERS => inc(&shard.rcode_badvers),
            _ => inc(&shard.rcode_other),
        }

        match obs.qtype {
            Some(RecordType::A) => inc(&shard.qtype_a),
            Some(RecordType::AAAA) => inc(&shard.qtype_aaaa),
            Some(RecordType::NS) => inc(&shard.qtype_ns),
            Some(RecordType::CNAME) => inc(&shard.qtype_cname),
            Some(RecordType::SOA) => inc(&shard.qtype_soa),
            Some(RecordType::MX) => inc(&shard.qtype_mx),
            Some(RecordType::TXT) => inc(&shard.qtype_txt),
            Some(RecordType::SRV) => inc(&shard.qtype_srv),
            Some(RecordType::SVCB | RecordType::HTTPS) => inc(&shard.qtype_svcb_https),
            Some(
                RecordType::DNSKEY
                | RecordType::DS
                | RecordType::RRSIG
                | RecordType::NSEC
                | RecordType::NSEC3
                | RecordType::NSEC3PARAM
                | RecordType::CDS
                | RecordType::CDNSKEY,
            ) => inc(&shard.qtype_dnssec),
            _ => inc(&shard.qtype_other),
        }

        if record_latency {
            let bucket_idx = latency_bucket_index(obs.latency_us);
            if let Some(bucket) = shard.latency_buckets.get(bucket_idx) {
                inc(bucket);
            }
            shard
                .latency_sum_us
                .fetch_add(obs.latency_us, Ordering::Relaxed);
            inc(&shard.latency_count);
        }
    }

    /// Increments the dropped-query counter.
    pub fn record_dropped_query(&self) {
        inc(&self.dropped_queries);
    }

    /// Increments the internal error counter.
    pub fn record_error(&self) {
        inc(&self.errors_total);
    }

    /// Records a zone or configuration reload attempt.
    pub fn record_zone_reload(&self, succeeded: bool) {
        inc(&self.zone_reloads_total);
        if !succeeded {
            inc(&self.zone_reload_errors_total);
        }
    }

    /// Sets the active zone count gauge.
    pub fn set_active_zones(&self, count: u64) {
        self.active_zones.store(count, Ordering::Relaxed);
    }

    /// Increments the dropped telemetry event counter.
    pub fn record_dropped_event(&self) {
        inc(&self.telemetry_dropped_events);
    }

    /// Records the outcome of a last-known-good bundle persistence attempt.
    pub fn record_lkg_persist(&self, success: bool) {
        if success {
            inc(&self.lkg_persist_success_total);
        } else {
            inc(&self.lkg_persist_failures_total);
        }
    }

    /// Captures an immutable snapshot of all current metric values by summing across all shards.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut snap = MetricsSnapshot {
            dropped_queries: load(&self.dropped_queries),
            errors_total: load(&self.errors_total),
            zone_reloads_total: load(&self.zone_reloads_total),
            zone_reload_errors_total: load(&self.zone_reload_errors_total),
            active_zones: load(&self.active_zones),
            telemetry_dropped_events: load(&self.telemetry_dropped_events),
            lkg_persist_success_total: load(&self.lkg_persist_success_total),
            lkg_persist_failures_total: load(&self.lkg_persist_failures_total),
            view_metrics: self
                .view_metrics()
                .map_or_else(Vec::new, |vm| vm.snapshot()),
            ..MetricsSnapshot::default()
        };

        for shard in &self.shards {
            snap.queries_total = snap.queries_total.wrapping_add(load(&shard.queries_total));
            snap.responses_total = snap
                .responses_total
                .wrapping_add(load(&shard.responses_total));
            snap.udp_queries = snap.udp_queries.wrapping_add(load(&shard.udp_queries));
            snap.tcp_queries = snap.tcp_queries.wrapping_add(load(&shard.tcp_queries));
            snap.in_memory_queries = snap
                .in_memory_queries
                .wrapping_add(load(&shard.in_memory_queries));
            snap.truncated_responses = snap
                .truncated_responses
                .wrapping_add(load(&shard.truncated_responses));
            snap.response_bytes_total = snap
                .response_bytes_total
                .wrapping_add(load(&shard.response_bytes_total));

            snap.rcodes.noerror = snap.rcodes.noerror.wrapping_add(load(&shard.rcode_noerror));
            snap.rcodes.formerr = snap.rcodes.formerr.wrapping_add(load(&shard.rcode_formerr));
            snap.rcodes.servfail = snap
                .rcodes
                .servfail
                .wrapping_add(load(&shard.rcode_servfail));
            snap.rcodes.nxdomain = snap
                .rcodes
                .nxdomain
                .wrapping_add(load(&shard.rcode_nxdomain));
            snap.rcodes.notimp = snap.rcodes.notimp.wrapping_add(load(&shard.rcode_notimp));
            snap.rcodes.refused = snap.rcodes.refused.wrapping_add(load(&shard.rcode_refused));
            snap.rcodes.badvers = snap.rcodes.badvers.wrapping_add(load(&shard.rcode_badvers));
            snap.rcodes.other = snap.rcodes.other.wrapping_add(load(&shard.rcode_other));

            snap.qtypes.a = snap.qtypes.a.wrapping_add(load(&shard.qtype_a));
            snap.qtypes.aaaa = snap.qtypes.aaaa.wrapping_add(load(&shard.qtype_aaaa));
            snap.qtypes.ns = snap.qtypes.ns.wrapping_add(load(&shard.qtype_ns));
            snap.qtypes.cname = snap.qtypes.cname.wrapping_add(load(&shard.qtype_cname));
            snap.qtypes.soa = snap.qtypes.soa.wrapping_add(load(&shard.qtype_soa));
            snap.qtypes.mx = snap.qtypes.mx.wrapping_add(load(&shard.qtype_mx));
            snap.qtypes.txt = snap.qtypes.txt.wrapping_add(load(&shard.qtype_txt));
            snap.qtypes.srv = snap.qtypes.srv.wrapping_add(load(&shard.qtype_srv));
            snap.qtypes.svcb_https = snap
                .qtypes
                .svcb_https
                .wrapping_add(load(&shard.qtype_svcb_https));
            snap.qtypes.dnssec = snap.qtypes.dnssec.wrapping_add(load(&shard.qtype_dnssec));
            snap.qtypes.other = snap.qtypes.other.wrapping_add(load(&shard.qtype_other));

            for (dst, src) in snap
                .latency_buckets
                .iter_mut()
                .zip(shard.latency_buckets.iter())
            {
                *dst = dst.wrapping_add(load(src));
            }
            snap.latency_sum_us = snap
                .latency_sum_us
                .wrapping_add(load(&shard.latency_sum_us));
            snap.latency_count = snap.latency_count.wrapping_add(load(&shard.latency_count));
        }

        snap
    }
}

fn latency_bucket_index(latency_us: u64) -> usize {
    for (idx, &bound) in LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
        if latency_us <= bound {
            return idx;
        }
    }
    LATENCY_BUCKET_BOUNDS_US.len()
}

fn view_latency_bucket_index(latency_us: u64) -> usize {
    for (idx, &bound) in VIEW_LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
        if latency_us <= bound {
            return idx;
        }
    }
    VIEW_LATENCY_BUCKET_BOUNDS_US.len()
}

fn inc(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

fn load(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::observer::{MetricsObserver, NoopObserver, Observer};

    #[test]
    fn registry_records_traffic_rcodes_qtypes_histograms_and_serializes_json() {
        let reg = Arc::new(MetricsRegistry::new());
        let observer = MetricsObserver::new(Arc::clone(&reg));
        let noop = NoopObserver;

        let obs1 = QueryObservation {
            transport: TransportKind::Udp,
            qtype: Some(RecordType::A),
            rcode: ResponseCode::NOERROR,
            truncated: false,
            latency_us: 40,
            response_bytes: 64,
        };
        let obs2 = QueryObservation {
            transport: TransportKind::Tcp,
            qtype: Some(RecordType::HTTPS),
            rcode: ResponseCode::NXDOMAIN,
            truncated: true,
            latency_us: 750,
            response_bytes: 128,
        };
        let obs3 = QueryObservation {
            transport: TransportKind::InMemory,
            qtype: Some(RecordType::DNSKEY),
            rcode: ResponseCode::BADVERS,
            truncated: false,
            latency_us: 900_000,
            response_bytes: 40,
        };
        let obs4 = QueryObservation {
            transport: TransportKind::Udp,
            qtype: None,
            rcode: ResponseCode::FORMERR,
            truncated: false,
            latency_us: 500_000,
            response_bytes: 12,
        };

        for obs in [&obs1, &obs2, &obs3, &obs4] {
            noop.on_query(obs);
            observer.on_query(obs);
        }
        reg.record_dropped_query();
        reg.record_error();
        reg.record_zone_reload(true);
        reg.record_zone_reload(false);
        reg.set_active_zones(3);
        reg.record_dropped_event();

        let snap = reg.snapshot();
        assert_eq!(snap.queries_total, 4);
        assert_eq!(snap.responses_total, 4);
        assert_eq!(snap.udp_queries, 2);
        assert_eq!(snap.tcp_queries, 1);
        assert_eq!(snap.in_memory_queries, 1);
        assert_eq!(snap.dropped_queries, 1);
        assert_eq!(snap.errors_total, 1);
        assert_eq!(snap.truncated_responses, 1);
        assert_eq!(snap.response_bytes_total, 244);
        assert_eq!(snap.rcodes.noerror, 1);
        assert_eq!(snap.rcodes.nxdomain, 1);
        assert_eq!(snap.rcodes.badvers, 1);
        assert_eq!(snap.rcodes.formerr, 1);
        assert_eq!(snap.qtypes.a, 1);
        assert_eq!(snap.qtypes.svcb_https, 1);
        assert_eq!(snap.qtypes.dnssec, 1);
        assert_eq!(snap.qtypes.other, 1);
        assert_eq!(snap.latency_buckets[0], 1); // <= 50
        assert_eq!(snap.latency_buckets[4], 1); // <= 1000
        assert_eq!(snap.latency_buckets[8], 1); // <= 500000
        assert_eq!(snap.latency_buckets[9], 1); // +Inf
        assert_eq!(snap.latency_count, 4);
        assert_eq!(snap.latency_sum_us, 1_400_790);
        assert_eq!(snap.zone_reloads_total, 2);
        assert_eq!(snap.zone_reload_errors_total, 1);
        assert_eq!(snap.active_zones, 3);
        assert_eq!(snap.telemetry_dropped_events, 1);

        use sonic_rs::JsonValueTrait;
        let json: sonic_rs::Value = sonic_rs::to_value(&snap).unwrap();
        assert_eq!(json.get("queries_total").and_then(|v| v.as_u64()), Some(4));
        assert_eq!(
            json.get("rcodes")
                .and_then(|v| v.get("badvers"))
                .and_then(|v| v.as_u64()),
            Some(1)
        );
    }

    #[test]
    fn sharded_registry_sums_concurrent_threads_exactly() {
        let reg = Arc::new(MetricsRegistry::new());
        let threads = 8usize;
        let per_thread = 1_000usize;
        let mut handles = Vec::with_capacity(threads);

        for tid in 0..threads {
            let r = Arc::clone(&reg);
            handles.push(std::thread::spawn(move || {
                for i in 0..per_thread {
                    let obs = QueryObservation {
                        transport: TransportKind::Udp,
                        qtype: Some(if i % 2 == 0 {
                            RecordType::A
                        } else {
                            RecordType::AAAA
                        }),
                        rcode: ResponseCode::NOERROR,
                        truncated: false,
                        latency_us: 25 + (tid as u64),
                        response_bytes: 64,
                    };
                    r.record_query(&obs);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let expected_queries = (threads * per_thread) as u64;
        let expected_sum: u64 = (0..threads)
            .map(|tid| (per_thread as u64) * (25 + tid as u64))
            .sum();
        let snap = reg.snapshot();
        assert_eq!(snap.queries_total, expected_queries);
        assert_eq!(snap.responses_total, expected_queries);
        assert_eq!(snap.udp_queries, expected_queries);
        assert_eq!(snap.response_bytes_total, expected_queries * 64);
        assert_eq!(snap.rcodes.noerror, expected_queries);
        assert_eq!(snap.qtypes.a, expected_queries / 2);
        assert_eq!(snap.qtypes.aaaa, expected_queries / 2);
        assert_eq!(snap.latency_count, expected_queries);
        assert_eq!(snap.latency_sum_us, expected_sum);
        assert_eq!(snap.latency_buckets[0], expected_queries);
    }

    #[test]
    fn view_metrics_registry_preserves_continuing_slots_on_reload() {
        let v1 = ViewMetricsRegistry::new(["alpha", "beta"]);
        assert_eq!(core::mem::align_of::<ViewMetricSlot>(), 64);
        v1.record(
            0,
            120,
            Some(ViewCacheOutcome::Miss),
            Some(PolicyOutcome::Allow),
        );
        v1.record(
            0,
            30,
            Some(ViewCacheOutcome::Hit),
            Some(PolicyOutcome::Block),
        );
        v1.record(
            1,
            50,
            Some(ViewCacheOutcome::Stale),
            Some(PolicyOutcome::Redirect),
        );

        let v2 = ViewMetricsRegistry::with_preserved_slots(["beta", "gamma"], Some(&v1));
        assert_eq!(v2.len(), 2);
        // Continuing view "beta" moved to index 0 and retains its counters.
        v2.record(0, 10, None, Some(PolicyOutcome::Log));
        v2.record(
            1,
            40,
            Some(ViewCacheOutcome::Miss),
            Some(PolicyOutcome::Allow),
        );

        let snaps = v2.snapshot();
        assert_eq!(snaps[0].view, "beta");
        assert_eq!(snaps[0].queries_total, 2);
        assert_eq!(snaps[0].latency_sum_us, 60);
        assert_eq!(snaps[0].latency_count, 2);
        assert_eq!(snaps[0].cache_stale, 1);
        assert_eq!(snaps[0].policy_redirect, 1);
        assert_eq!(snaps[0].policy_log, 1);

        assert_eq!(snaps[1].view, "gamma");
        assert_eq!(snaps[1].queries_total, 1);
        assert_eq!(snaps[1].cache_misses, 1);
        assert_eq!(snaps[1].policy_allow, 1);

        let reg = MetricsRegistry::new();
        reg.set_view_metrics(Some(Arc::new(v2)));
        assert_eq!(reg.snapshot().view_metrics.len(), 2);
    }

    #[test]
    fn view_latency_histogram_places_buckets_monotonically_and_preserves_on_reload() {
        let v1 = ViewMetricsRegistry::new(["alpha"]);
        for us in [10u64, 50, 250, 1_500, 7_500, 180_000, 750_000] {
            v1.record(0, us, None, None);
        }
        let s1 = v1.snapshot();
        // Bounds: [50, 100, 250, 500, 1_000, 2_000, 5_000, 10_000, 25_000, 100_000, 500_000, +Inf]
        assert_eq!(
            s1[0].latency_buckets_cumulative,
            [2, 2, 3, 3, 3, 4, 4, 5, 5, 5, 6, 7]
        );
        assert_eq!(s1[0].latency_count, 7);
        assert_eq!(s1[0].latency_buckets_cumulative[11], s1[0].latency_count);
        for w in s1[0].latency_buckets_cumulative.windows(2) {
            assert!(w[0] <= w[1]);
        }

        // Preserve slot across reload and record another sample.
        let v2 = ViewMetricsRegistry::with_preserved_slots(["beta", "alpha"], Some(&v1));
        v2.record(1, 75, None, None);
        let s2 = v2.snapshot();
        assert_eq!(s2[1].view, "alpha");
        assert_eq!(
            s2[1].latency_buckets_cumulative,
            [2, 3, 4, 4, 4, 5, 5, 6, 6, 6, 7, 8]
        );
        assert_eq!(s2[1].latency_count, 8);
        assert_eq!(s2[1].latency_buckets_cumulative[11], s2[1].latency_count);
    }

    #[test]
    fn sharded_view_metric_slot_sums_concurrent_threads_exactly() {
        let reg = Arc::new(ViewMetricsRegistry::new(["shared"]));
        let threads = 4usize;
        let per_thread = 500u64;
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let reg = Arc::clone(&reg);
                std::thread::spawn(move || {
                    for _ in 0..per_thread {
                        reg.record(
                            0,
                            1_500,
                            Some(ViewCacheOutcome::Hit),
                            Some(PolicyOutcome::Allow),
                        );
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let expected = (threads as u64) * per_thread;
        let snap = reg.snapshot();
        assert_eq!(snap[0].queries_total, expected);
        assert_eq!(snap[0].latency_count, expected);
        assert_eq!(snap[0].latency_sum_us, expected * 1_500);
        assert_eq!(snap[0].cache_hits, expected);
        assert_eq!(snap[0].policy_allow, expected);
        assert_eq!(snap[0].latency_buckets_cumulative[4], 0);
        assert_eq!(snap[0].latency_buckets_cumulative[5], expected);
        assert_eq!(snap[0].latency_buckets_cumulative[11], expected);
    }
}
