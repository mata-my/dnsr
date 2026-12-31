//! Query observation contracts with zero-cost [`NoopObserver`] and [`MetricsObserver`].

use std::sync::Arc;

use dnsr_proto::{RecordType, ResponseCode};

use crate::metrics::MetricsRegistry;

/// Transport protocol over which a DNS query arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// Connectionless UDP.
    Udp,
    /// Length-prefixed TCP (RFC 7766).
    Tcp,
    /// Deterministic in-memory transport.
    InMemory,
}

/// Fixed-size observation emitted after handling a DNS query.
///
/// Deliberately excludes raw domain names and client IP addresses to prevent unbounded
/// cardinality or accidental PII leakage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryObservation {
    /// Transport carrying the query.
    pub transport: TransportKind,
    /// Parsed query type (`None` for malformed packets without a question).
    pub qtype: Option<RecordType>,
    /// Final response code (extended when EDNS(0) applies).
    pub rcode: ResponseCode,
    /// Whether the response set `TC = 1`.
    pub truncated: bool,
    /// Query processing latency in microseconds.
    pub latency_us: u64,
    /// Encoded response size in bytes.
    pub response_bytes: usize,
}

/// Sink notified when a DNS query completes.
pub trait Observer: Send + Sync {
    /// Records one completed query observation without blocking query execution.
    fn on_query(&self, obs: &QueryObservation);
}

/// Zero-sized no-op observer used when observability is disabled.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopObserver;

impl Observer for NoopObserver {
    fn on_query(&self, _obs: &QueryObservation) {}
}

/// Observer updating a shared lock-free [`MetricsRegistry`].
#[derive(Debug, Clone)]
pub struct MetricsObserver {
    registry: Arc<MetricsRegistry>,
}

impl MetricsObserver {
    /// Creates a `MetricsObserver` forwarding observations into `registry`.
    #[must_use]
    pub const fn new(registry: Arc<MetricsRegistry>) -> Self {
        Self { registry }
    }

    /// Returns a reference to the backing [`MetricsRegistry`].
    #[must_use]
    pub const fn registry(&self) -> &Arc<MetricsRegistry> {
        &self.registry
    }
}

impl Observer for MetricsObserver {
    fn on_query(&self, obs: &QueryObservation) {
        self.registry.record_query(obs);
    }
}
