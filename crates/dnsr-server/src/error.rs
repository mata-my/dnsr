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
    /// Underlying filesystem or network I/O error.
    #[error("server I/O error: {0}")]
    Io(#[from] io::Error),
    /// Runtime lifecycle error.
    #[error("server runtime error: {0}")]
    Runtime(String),
}
