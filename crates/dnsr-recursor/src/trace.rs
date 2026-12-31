//! Structured hop-by-hop trace metadata emitted by [`crate::IterativeRecursor`].

use std::net::SocketAddr;

use dnsr_dnssec::ValidationStatus;
use dnsr_proto::{Name, RecordType, ResponseCode};

/// One iterative query hop recorded during resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecursorHop {
    /// Nameserver address queried.
    pub server: SocketAddr,
    /// Active known zone cut before this hop.
    pub zone_cut: Name,
    /// Domain name actually placed in the question section.
    pub queried_name: Name,
    /// Record type placed in the question section.
    pub queried_type: RecordType,
    /// Response code received from `server`.
    pub rcode: ResponseCode,
    /// `true` when RFC 9156 QNAME minimisation shortened the queried name/type.
    pub minimised: bool,
    /// Normalized hop outcome (`referral`, `answer`, `nodata`, `nxdomain`, `ent`, `cname`, `error`).
    pub outcome: &'static str,
}

/// Complete trace describing one iterative resolution call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecursorTrace {
    /// Ordered sequence of upstream iterative hops executed.
    pub hops: Vec<RecursorHop>,
    /// Total outgoing wire queries transmitted (including sub-queries).
    pub queries_sent: usize,
    /// Total cache hits satisfied without contacting an upstream.
    pub cache_hits: usize,
    /// Final DNSSEC validation outcome for the returned response.
    pub validation_status: ValidationStatus,
}

impl Default for RecursorTrace {
    fn default() -> Self {
        Self {
            hops: Vec::new(),
            queries_sent: 0,
            cache_hits: 0,
            validation_status: ValidationStatus::Unvalidated,
        }
    }
}
