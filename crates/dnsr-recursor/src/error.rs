//! Typed errors returned by [`crate::IterativeRecursor`].

use dnsr_net::TransportError;
use dnsr_proto::DecodeError;
use thiserror::Error;

/// Error returned while constructing or running an iterative resolution.
#[derive(Debug, Error)]
pub enum RecursorError {
    /// Recursor configuration contained zero root hints.
    #[error("recursor configuration requires at least one root hint")]
    NoRootHints,
    /// Per-resolution outgoing query budget was exhausted.
    #[error("iterative resolution query budget exceeded")]
    QueryBudgetExceeded,
    /// Shared resolution-wide budget dimension was exhausted.
    #[error("iterative resolution budget exhausted: {0}")]
    BudgetExhausted(&'static str),
    /// Overall wall-clock deadline elapsed before resolution completed.
    #[error("iterative resolution overall deadline exceeded")]
    Timeout,
    /// Delegation chase exceeded configured maximum depth.
    #[error("iterative resolution delegation depth exceeded")]
    DelegationDepthExceeded,
    /// `CNAME` chain exceeded configured maximum length.
    #[error("CNAME chain depth exceeded")]
    CnameDepthExceeded,
    /// `CNAME` chain formed a cycle.
    #[error("CNAME loop detected")]
    CnameLoop,
    /// No reachable nameserver addresses remained for the active zone cut.
    #[error("no nameserver addresses available for zone cut")]
    NoNameservers,
    /// Underlying network or framing transport error.
    #[error("recursor transport error: {0}")]
    Transport(#[from] TransportError),
    /// Upstream wire message failed decoding.
    #[error("recursor decode error: {0}")]
    Protocol(#[from] DecodeError),
    /// DNSSEC validation rejected the answer as `Bogus` (never downgraded to `Insecure`).
    #[error("DNSSEC validation failed (Bogus): {0}")]
    BogusDnssec(&'static str),
}
