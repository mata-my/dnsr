//! Typed errors for zone loading, parsing, RRset assembly, and publication.

use std::io;

use dnsr_proto::{DecodeError, EncodeError, Name, RecordClass, RecordType, Ttl};
use thiserror::Error;

use crate::validate::ZoneValidation;

/// Error returned while constructing, parsing, or validating DNS zone data.
#[derive(Debug, Error)]
pub enum ZoneError {
    /// A configured [`crate::ZoneLimits`] bound was exceeded.
    #[error("zone resource limit exceeded: {limit}")]
    ResourceLimitExceeded {
        /// Name of the exceeded resource limit.
        limit: &'static str,
    },
    /// Zone origin domain name was invalid.
    #[error("invalid zone origin: {0}")]
    InvalidOrigin(#[from] DecodeError),
    /// A record's class did not match the expected zone or RRset class.
    #[error("record class mismatch: expected {expected}, found {found}")]
    ClassMismatch {
        /// Expected record class.
        expected: RecordClass,
        /// Observed record class.
        found: RecordClass,
    },
    /// A record's owner name did not match the RRset owner name.
    #[error("record owner mismatch: expected {expected}, found {found}")]
    OwnerMismatch {
        /// Expected owner name.
        expected: Name,
        /// Observed owner name.
        found: Name,
    },
    /// A record's type did not match the RRset type.
    #[error("record type mismatch: expected {expected}, found {found}")]
    TypeMismatch {
        /// Expected record type.
        expected: RecordType,
        /// Observed record type.
        found: RecordType,
    },
    /// A record's owner name fell outside the zone apex origin.
    #[error("record owner {owner} is outside zone origin {origin}")]
    OutOfZoneOwner {
        /// Observed owner name.
        owner: Name,
        /// Zone apex origin name.
        origin: Name,
    },
    /// A record's TTL differed from its RRset TTL under [`crate::TtlPolicy::Strict`].
    #[error("TTL mismatch for {owner} {rtype}: existing {existing}, found {found}")]
    TtlMismatch {
        /// RRset owner name.
        owner: Name,
        /// RRset record type.
        rtype: RecordType,
        /// Existing RRset TTL.
        existing: Ttl,
        /// Conflicting record TTL.
        found: Ttl,
    },
    /// Zone generation counter overflowed or was invalid.
    #[error("invalid zone generation identifier")]
    InvalidGeneration,
    /// Master file syntax error at a specific line and column.
    #[error("zone parse error at line {line}, column {column}: {message}")]
    Parse {
        /// 1-based line number.
        line: usize,
        /// 1-based column number.
        column: usize,
        /// Error description.
        message: String,
    },
    /// Wire encoding error encountered while formatting a record.
    #[error("zone encode error: {0}")]
    Encode(#[from] EncodeError),
    /// Semantic validation failed with one or more `Error` diagnostics.
    #[error("zone validation failed")]
    ValidationFailed(Box<ZoneValidation>),
    /// Underlying filesystem or stream I/O error.
    #[error("zone I/O error: {0}")]
    Io(#[from] io::Error),
}
