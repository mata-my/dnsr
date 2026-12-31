//! Resolution outcome types returned by [`crate::EmbeddedResolver`].

use dnsr_proto::ResourceRecord;

use crate::trace::ResolutionTrace;

/// Terminal DNS response status normalized by [`crate::EmbeddedResolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolveStatus {
    /// Positive answer containing one or more resource records.
    Answer,
    /// Name does not exist (`NXDOMAIN`).
    NxDomain,
    /// Name exists without records for the requested type (`NODATA`).
    NoData,
    /// Upstream reported `SERVFAIL` or a fresh RFC 9520 failure entry matched.
    ServFail,
    /// Upstream refused the query (`REFUSED`).
    Refused,
}

/// Complete resolution result including records, cache/coalescing flags, and trace metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveOutcome {
    /// Normalized DNS resolution status.
    pub status: ResolveStatus,
    /// Answer resource records (with decremented TTLs when served from cache).
    pub records: Vec<ResourceRecord>,
    /// Authority resource records (such as negative-cache `SOA` records).
    pub authority: Vec<ResourceRecord>,
    /// Additional non-`OPT` resource records returned by the upstream server.
    pub additionals: Vec<ResourceRecord>,
    /// `true` when the upstream response set the Authentic Data (`AD`) header flag.
    pub authentic_data: bool,
    /// `true` when answered from [`dnsr_cache::DnsCache`].
    pub from_cache: bool,
    /// `true` when served past expiration under RFC 8767 serve-stale.
    pub is_stale: bool,
    /// `true` when satisfied by coalescing with an in-flight leader query.
    pub coalesced: bool,
    /// Diagnostic trace for this resolution call.
    pub trace: ResolutionTrace,
}
