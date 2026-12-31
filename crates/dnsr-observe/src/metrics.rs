//! Fixed-cardinality lock-free DNS metrics registry and serializable snapshots.

use std::sync::atomic::{AtomicU64, Ordering};

use dnsr_proto::{RecordType, ResponseCode};
use serde::Serialize;

use crate::observer::{QueryObservation, TransportKind};

/// Upper bounds (in microseconds) for the query-latency histogram buckets.
pub const LATENCY_BUCKET_BOUNDS_US: [u64; 9] =
    [50, 100, 250, 500, 1_000, 5_000, 25_000, 100_000, 500_000];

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
}

/// Lock-free fixed-cardinality DNS metrics registry backed by relaxed atomics.
///
/// Never stores domain names or client IP addresses as labels.
#[derive(Debug)]
pub struct MetricsRegistry {
    queries_total: AtomicU64,
    responses_total: AtomicU64,
    udp_queries: AtomicU64,
    tcp_queries: AtomicU64,
    in_memory_queries: AtomicU64,
    dropped_queries: AtomicU64,
    errors_total: AtomicU64,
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

    zone_reloads_total: AtomicU64,
    zone_reload_errors_total: AtomicU64,
    active_zones: AtomicU64,
    telemetry_dropped_events: AtomicU64,
    lkg_persist_success_total: AtomicU64,
    lkg_persist_failures_total: AtomicU64,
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
            queries_total: AtomicU64::new(0),
            responses_total: AtomicU64::new(0),
            udp_queries: AtomicU64::new(0),
            tcp_queries: AtomicU64::new(0),
            in_memory_queries: AtomicU64::new(0),
            dropped_queries: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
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

            zone_reloads_total: AtomicU64::new(0),
            zone_reload_errors_total: AtomicU64::new(0),
            active_zones: AtomicU64::new(0),
            telemetry_dropped_events: AtomicU64::new(0),
            lkg_persist_success_total: AtomicU64::new(0),
            lkg_persist_failures_total: AtomicU64::new(0),
        }
    }

    /// Records a single completed DNS query observation with zero heap allocations.
    pub fn record_query(&self, obs: &QueryObservation) {
        inc(&self.queries_total);
        inc(&self.responses_total);

        match obs.transport {
            TransportKind::Udp => inc(&self.udp_queries),
            TransportKind::Tcp => inc(&self.tcp_queries),
            TransportKind::InMemory => inc(&self.in_memory_queries),
        }
        if obs.truncated {
            inc(&self.truncated_responses);
        }
        self.response_bytes_total
            .fetch_add(obs.response_bytes as u64, Ordering::Relaxed);

        match obs.rcode {
            ResponseCode::NOERROR => inc(&self.rcode_noerror),
            ResponseCode::FORMERR => inc(&self.rcode_formerr),
            ResponseCode::SERVFAIL => inc(&self.rcode_servfail),
            ResponseCode::NXDOMAIN => inc(&self.rcode_nxdomain),
            ResponseCode::NOTIMP => inc(&self.rcode_notimp),
            ResponseCode::REFUSED => inc(&self.rcode_refused),
            ResponseCode::BADVERS => inc(&self.rcode_badvers),
            _ => inc(&self.rcode_other),
        }

        match obs.qtype {
            Some(RecordType::A) => inc(&self.qtype_a),
            Some(RecordType::AAAA) => inc(&self.qtype_aaaa),
            Some(RecordType::NS) => inc(&self.qtype_ns),
            Some(RecordType::CNAME) => inc(&self.qtype_cname),
            Some(RecordType::SOA) => inc(&self.qtype_soa),
            Some(RecordType::MX) => inc(&self.qtype_mx),
            Some(RecordType::TXT) => inc(&self.qtype_txt),
            Some(RecordType::SRV) => inc(&self.qtype_srv),
            Some(RecordType::SVCB | RecordType::HTTPS) => inc(&self.qtype_svcb_https),
            Some(
                RecordType::DNSKEY
                | RecordType::DS
                | RecordType::RRSIG
                | RecordType::NSEC
                | RecordType::NSEC3
                | RecordType::NSEC3PARAM
                | RecordType::CDS
                | RecordType::CDNSKEY,
            ) => inc(&self.qtype_dnssec),
            _ => inc(&self.qtype_other),
        }

        let bucket_idx = latency_bucket_index(obs.latency_us);
        if let Some(bucket) = self.latency_buckets.get(bucket_idx) {
            inc(bucket);
        }
        self.latency_sum_us
            .fetch_add(obs.latency_us, Ordering::Relaxed);
        inc(&self.latency_count);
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

    /// Captures an immutable snapshot of all current metric values.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut latency_buckets = [0u64; LATENCY_BUCKET_COUNT];
        for (dst, src) in latency_buckets.iter_mut().zip(self.latency_buckets.iter()) {
            *dst = load(src);
        }

        MetricsSnapshot {
            queries_total: load(&self.queries_total),
            responses_total: load(&self.responses_total),
            udp_queries: load(&self.udp_queries),
            tcp_queries: load(&self.tcp_queries),
            in_memory_queries: load(&self.in_memory_queries),
            dropped_queries: load(&self.dropped_queries),
            errors_total: load(&self.errors_total),
            truncated_responses: load(&self.truncated_responses),
            response_bytes_total: load(&self.response_bytes_total),
            rcodes: RcodeCounts {
                noerror: load(&self.rcode_noerror),
                formerr: load(&self.rcode_formerr),
                servfail: load(&self.rcode_servfail),
                nxdomain: load(&self.rcode_nxdomain),
                notimp: load(&self.rcode_notimp),
                refused: load(&self.rcode_refused),
                badvers: load(&self.rcode_badvers),
                other: load(&self.rcode_other),
            },
            qtypes: QtypeCounts {
                a: load(&self.qtype_a),
                aaaa: load(&self.qtype_aaaa),
                ns: load(&self.qtype_ns),
                cname: load(&self.qtype_cname),
                soa: load(&self.qtype_soa),
                mx: load(&self.qtype_mx),
                txt: load(&self.qtype_txt),
                srv: load(&self.qtype_srv),
                svcb_https: load(&self.qtype_svcb_https),
                dnssec: load(&self.qtype_dnssec),
                other: load(&self.qtype_other),
            },
            latency_buckets,
            latency_sum_us: load(&self.latency_sum_us),
            latency_count: load(&self.latency_count),
            zone_reloads_total: load(&self.zone_reloads_total),
            zone_reload_errors_total: load(&self.zone_reload_errors_total),
            active_zones: load(&self.active_zones),
            telemetry_dropped_events: load(&self.telemetry_dropped_events),
            lkg_persist_success_total: load(&self.lkg_persist_success_total),
            lkg_persist_failures_total: load(&self.lkg_persist_failures_total),
        }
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

        let json: serde_json::Value = serde_json::to_value(&snap).unwrap();
        assert_eq!(json["queries_total"], 4);
        assert_eq!(json["rcodes"]["badvers"], 1);
    }
}
