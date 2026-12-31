//! DNSSEC and RFC 8945 TSIG authentication primitives (`L4`).
//!
//! Uses established cryptographic crates (`hmac`, `sha2`, `subtle`) with constant-time MAC
//! verification, redacted key `Debug` output, and caller-supplied deterministic timestamps.

pub mod error;
pub mod tsig;

pub use error::TsigError;
pub use tsig::{TsigAlgorithm, TsigKey, VerifiedTsig, sign_message, verify_message};
