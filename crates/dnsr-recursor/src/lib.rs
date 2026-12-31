//! Deterministic iterative DNS recursive resolver (`L6`) implementing RFC 1034 section 5.3,
//! RFC 9156 QNAME minimisation, bounded glueless referral resolution, `CNAME` loop detection,
//! caching, and RFC 4035 DNSSEC validation.

pub mod config;
pub mod error;
pub mod recursor;
pub mod trace;

pub use config::{
    DEFAULT_MAX_CNAME_DEPTH, DEFAULT_MAX_DELEGATION_DEPTH, DEFAULT_MAX_QUERIES,
    DEFAULT_RECURSOR_TIMEOUT, RecursorConfig, RootHint, RootHints,
};
pub use error::RecursorError;
pub use recursor::{IterativeRecursor, RecursorOutcome, RecursorStatus};
pub use trace::{RecursorHop, RecursorTrace};
