//! Structured diagnostic trace metadata recorded for every resolver lookup.

use std::net::SocketAddr;

use dnsr_proto::{Name, RecordType};

/// Cache lookup outcome observed during a single resolve call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheTraceStatus {
    /// No usable cached entry matched.
    Miss,
    /// Fresh positive RRset cache hit.
    PositiveHit,
    /// Stale positive or negative entry served under `allow_stale_on_error` (RFC 8767).
    StaleHit,
    /// Fresh RFC 2308 negative cache hit (`NXDOMAIN` or `NODATA`).
    NegativeHit,
    /// Fresh RFC 9520 failure backoff hit.
    FailureHit,
}

/// Trace describing how a query was satisfied across cache, coalescing, and upstreams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionTrace {
    /// Isolated profile or view namespace used for this lookup.
    pub profile: String,
    /// Queried domain name.
    pub qname: Name,
    /// Queried record type.
    pub qtype: RecordType,
    /// Cache outcome recorded for this lookup.
    pub cache_status: CacheTraceStatus,
    /// Ordered list of upstream addresses contacted during this lookup.
    pub upstreams_tried: Vec<SocketAddr>,
    /// `true` when this caller reused an in-flight leader query.
    pub coalesced: bool,
    /// Observed wall-clock latency in microseconds.
    pub elapsed_us: u64,
}
