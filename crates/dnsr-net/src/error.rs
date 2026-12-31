//! Typed errors for DNS message framing and transport exchanges.

use std::io;

use dnsr_proto::{DecodeError, EncodeError};
use thiserror::Error;

/// Error returned while framing, sending, receiving, or validating a DNS transport exchange.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Exchange exceeded its configured deadline.
    #[error("DNS transport exchange timed out")]
    Timeout,
    /// Exchange was cancelled by the caller or shutting down.
    #[error("DNS transport exchange cancelled")]
    Cancelled,
    /// Underlying operating-system I/O error.
    #[error("DNS transport I/O error: {0}")]
    Io(#[from] io::Error),
    /// Wire decode error reported by `dnsr-proto`.
    #[error("DNS protocol decode error: {0}")]
    Protocol(#[from] DecodeError),
    /// Wire encode error reported by `dnsr-proto`.
    #[error("DNS protocol encode error: {0}")]
    Encode(#[from] EncodeError),
    /// Bounded outbound queue reached capacity.
    #[error("DNS transport queue full")]
    QueueFull,
    /// Bounded TCP connection pool reached capacity.
    #[error("DNS TCP connection pool exhausted")]
    PoolExhausted,
    /// Response transaction identifier did not match the outgoing query.
    #[error("DNS response ID mismatch: expected {expected:#06x}, got {got:#06x}")]
    MismatchedId {
        /// Query transaction identifier.
        expected: u16,
        /// Received response transaction identifier.
        got: u16,
    },
    /// Response violated transport association or header invariants.
    #[error("invalid DNS response: {0}")]
    InvalidResponse(&'static str),
    /// TCP frame length exceeded the configured maximum.
    #[error("DNS TCP frame length {len} exceeds maximum of {max} bytes")]
    FrameTooLarge {
        /// Observed frame payload length in bytes.
        len: usize,
        /// Maximum permitted payload length in bytes.
        max: usize,
    },
    /// TCP frame had a zero-byte length prefix.
    #[error("DNS TCP frame cannot be empty (0 bytes)")]
    EmptyFrame,
    /// Destination buffer lacked space for the framed DNS message.
    #[error("output buffer too small: need {required} bytes, have {available} bytes")]
    BufferTooSmall {
        /// Required buffer capacity in bytes.
        required: usize,
        /// Available buffer capacity in bytes.
        available: usize,
    },
    /// Transport or underlying connection is closed.
    #[error("DNS transport closed")]
    Closed,
}
