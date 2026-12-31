//! Typed errors returned by zone transfer encoders, receivers, and TCP transfer clients.

use std::fmt;
use std::io;

use dnsr_dnssec::TsigError;
use dnsr_proto::{DecodeError, EncodeError, ResponseCode};
use dnsr_zone::ZoneError;

/// Error returned during AXFR zone transfer encoding, receiving, or transport.
#[derive(Debug)]
pub enum TransferError {
    /// Underlying wire decode error.
    Protocol(DecodeError),
    /// Underlying wire encode error.
    Encode(EncodeError),
    /// Zone document assembly or validation error.
    Zone(ZoneError),
    /// TSIG authentication failure.
    Tsig(TsigError),
    /// Configured transfer resource limit was exceeded.
    LimitExceeded {
        /// Name of the exceeded transfer limit.
        limit: &'static str,
    },
    /// Structural RFC 5936 framing or SOA-bracketing error.
    InvalidStream(&'static str),
    /// Server returned a non-`NOERROR` response code.
    UnexpectedRcode(ResponseCode),
    /// Network I/O error during async TCP transfer.
    Io(io::Error),
    /// Async TCP transfer timed out.
    Timeout,
    /// Client was not authorized to perform the requested zone transfer.
    Unauthorized,
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(err) => write!(f, "transfer decode error: {err}"),
            Self::Encode(err) => write!(f, "transfer encode error: {err}"),
            Self::Zone(err) => write!(f, "transfer zone error: {err}"),
            Self::Tsig(err) => write!(f, "transfer TSIG error: {err}"),
            Self::LimitExceeded { limit } => write!(f, "transfer limit exceeded: {limit}"),
            Self::InvalidStream(reason) => write!(f, "invalid transfer stream: {reason}"),
            Self::UnexpectedRcode(rcode) => write!(f, "unexpected transfer RCODE: {rcode}"),
            Self::Io(err) => write!(f, "transfer I/O error: {err}"),
            Self::Timeout => f.write_str("transfer timed out"),
            Self::Unauthorized => f.write_str("zone transfer unauthorized"),
        }
    }
}

impl std::error::Error for TransferError {}

impl From<DecodeError> for TransferError {
    fn from(err: DecodeError) -> Self {
        Self::Protocol(err)
    }
}

impl From<EncodeError> for TransferError {
    fn from(err: EncodeError) -> Self {
        Self::Encode(err)
    }
}

impl From<ZoneError> for TransferError {
    fn from(err: ZoneError) -> Self {
        Self::Zone(err)
    }
}

impl From<TsigError> for TransferError {
    fn from(err: TsigError) -> Self {
        Self::Tsig(err)
    }
}

impl From<io::Error> for TransferError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
