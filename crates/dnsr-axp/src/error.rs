//! Typed errors returned by shared administrative contracts and dispatchers.

use thiserror::Error;

/// Error returned while authorizing, validating, or executing an administrative request.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AdminError {
    /// Caller lacks permission for the requested operation.
    #[error("unauthorized administrative action: {0}")]
    Unauthorized(&'static str),
    /// A read-only caller attempted a mutating administrative operation.
    #[error("read-only role cannot execute mutating operation: {0}")]
    ReadOnlyViolation(&'static str),
    /// Request parameters failed validation.
    #[error("invalid administrative request: {0}")]
    InvalidRequest(&'static str),
    /// Underlying handler failed to execute the operation.
    #[error("administrative command execution failed: {0}")]
    ExecutionFailed(String),
}
