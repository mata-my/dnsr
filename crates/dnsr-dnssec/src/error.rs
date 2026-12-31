//! Typed errors for RFC 8945 TSIG signing and verification.

use dnsr_proto::{DecodeError, EncodeError, Name};
use thiserror::Error;

/// Error returned by TSIG key construction, signing, or verification.
#[derive(Debug, Error)]
pub enum TsigError {
    /// MAC signature verification failed (RFC 8945 error `16`).
    #[error("TSIG signature verification failed (BADSIG)")]
    BadSig,
    /// Key name or algorithm did not match (RFC 8945 error `17`).
    #[error("TSIG key not recognized or algorithm mismatch (BADKEY)")]
    BadKey,
    /// Signing time fell outside the permitted fudge window (RFC 8945 error `18`).
    #[error("TSIG time signed outside fudge window (BADTIME)")]
    BadTime,
    /// MAC length violated RFC 8945 section 5.2.2.1 truncation bounds (RFC 8945 error `22`).
    #[error("TSIG MAC length violates truncation bounds (BADTRUNC)")]
    BadTrunc,
    /// Supplied TSIG shared secret was empty.
    #[error("TSIG secret must not be empty")]
    EmptySecret,
    /// Algorithm domain name is not supported.
    #[error("unsupported TSIG algorithm `{0}`")]
    UnsupportedAlgorithm(Name),
    /// Structural TSIG record violation.
    #[error("invalid TSIG record: {0}")]
    InvalidTsigRecord(&'static str),
    /// Underlying wire decode error.
    #[error("TSIG decode error: {0}")]
    Protocol(#[from] DecodeError),
    /// Underlying wire encode error.
    #[error("TSIG encode error: {0}")]
    Encode(#[from] EncodeError),
}

impl TsigError {
    /// Returns the RFC 8945 wire TSIG error code when defined.
    #[must_use]
    pub const fn rfc_error_code(&self) -> Option<u16> {
        match self {
            Self::BadSig => Some(16),
            Self::BadKey => Some(17),
            Self::BadTime => Some(18),
            Self::BadTrunc => Some(22),
            _ => None,
        }
    }
}

/// Error returned by DNSSEC key-tag, DS digest, or RRSIG canonicalization helpers.
#[derive(Debug, Error)]
pub enum DnssecError {
    /// Requested DS digest algorithm is not supported.
    #[error("unsupported DS digest type `{0}`")]
    UnsupportedDigestType(u8),
    /// Requested DNSSEC signing algorithm is not supported.
    #[error("unsupported DNSSEC algorithm `{0}`")]
    UnsupportedAlgorithm(u8),
    /// Malformed or inconsistent `RRSIG` metadata.
    #[error("invalid RRSIG: {0}")]
    InvalidRrsig(&'static str),
    /// Malformed `DNSKEY` public key material.
    #[error("invalid DNSKEY: {0}")]
    InvalidDnskey(&'static str),
    /// System clock moved backwards relative to a prior RFC 5011 observation timestamp.
    #[error("clock rollback detected: last observed {last}, got {observed}")]
    ClockRollback {
        /// Prior monotonically accepted timestamp (Unix epoch seconds).
        last: u64,
        /// Rejected earlier timestamp (Unix epoch seconds).
        observed: u64,
    },
    /// Underlying canonical wire encoding error.
    #[error("DNSSEC encode error: {0}")]
    Encode(#[from] EncodeError),
}
