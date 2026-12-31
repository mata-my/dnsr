//! Typed errors returned by policy compilation, CIDR parsing, and atomic publication.

use std::fmt;

/// Error returned by policy compilation, matching configuration, or publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Client CIDR prefix syntax or length was invalid.
    InvalidCidr(String),
    /// Attempted to publish a policy snapshot with a non-monotonic generation ID.
    InvalidGeneration,
    /// Configured policy limit was exceeded.
    LimitExceeded {
        /// Name of the exceeded policy limit.
        limit: &'static str,
    },
    /// RPZ master-file trigger line failed parsing or validation.
    RpzParse {
        /// 1-indexed line number where the parse error occurred.
        line: usize,
        /// Actionable description of the parse error.
        message: String,
    },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCidr(raw) => write!(f, "invalid client CIDR prefix `{raw}`"),
            Self::InvalidGeneration => {
                f.write_str("policy generation must be strictly greater than active generation")
            }
            Self::LimitExceeded { limit } => write!(f, "policy limit exceeded: {limit}"),
            Self::RpzParse { line, message } => {
                write!(f, "RPZ parse error at line {line}: {message}")
            }
        }
    }
}

impl std::error::Error for PolicyError {}
