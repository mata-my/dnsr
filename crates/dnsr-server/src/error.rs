//! Typed errors returned during server configuration loading, zone validation, and runtime startup.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Error returned while loading configuration, compiling zones, or operating [`crate::DnsRuntime`].
#[derive(Debug, Error)]
pub enum ServerError {
    /// TOML syntax or schema deserialization error.
    #[error("configuration parse error: {0}")]
    ConfigParse(String),
    /// Semantic configuration validation error.
    #[error("configuration validation error: {0}")]
    ConfigValidation(String),
    /// Configuration reload included fields that require a full daemon restart.
    #[error("configuration reload rejected; restart required for: {}", fields.join(", "))]
    RestartRequired {
        /// Exact names of fields that cannot be hot-reloaded.
        fields: Vec<&'static str>,
    },
    /// Failed to read, parse, validate, or compile a configured zone file.
    #[error("zone load error for `{path}`: {message}")]
    ZoneLoad {
        /// Path of the offending zone file.
        path: PathBuf,
        /// Error explanation.
        message: String,
    },
    /// Compare-and-swap reload rejected because the active revision did not match.
    #[error(
        "configuration reload conflict: expected revision {expected}, active revision is {actual}"
    )]
    RevisionConflict {
        /// Revision expected by the caller.
        expected: u64,
        /// Revision currently active on the runtime.
        actual: u64,
    },
    /// Rollback requested when no previous serving snapshot exists.
    #[error("no previous serving snapshot available for rollback")]
    NoPreviousRevision,
    /// Underlying filesystem or network I/O error.
    #[error("server I/O error: {0}")]
    Io(#[from] io::Error),
    /// Runtime lifecycle error.
    #[error("server runtime error: {0}")]
    Runtime(String),
}
