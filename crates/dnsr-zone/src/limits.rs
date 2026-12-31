//! Explicit processing bounds for parsing and compiling DNS zone data.

use crate::error::ZoneError;

/// Explicit resource limits enforced on zone inputs and compiled structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneLimits {
    /// Maximum accepted master file input size in bytes (default: 64 MiB).
    pub max_file_bytes: usize,
    /// Maximum number of resource records allowed in a single zone document.
    pub max_records: usize,
    /// Maximum number of distinct RRsets allowed in a single zone.
    pub max_rrsets: usize,
    /// Maximum `$INCLUDE` directive recursion depth (`0` disables `$INCLUDE`).
    pub max_include_depth: usize,
    /// Maximum single line length in bytes when parsing master files.
    pub max_line_bytes: usize,
    /// Maximum number of diagnostics emitted by zone validation.
    pub max_diagnostics: usize,
}

impl ZoneLimits {
    /// Standard limits suited for authoritative zone serving.
    pub const DEFAULT: Self = Self {
        max_file_bytes: 64 * 1024 * 1024,
        max_records: 1_000_000,
        max_rrsets: 500_000,
        max_include_depth: 0,
        max_line_bytes: 16_384,
        max_diagnostics: 1_000,
    };

    /// Stricter limits suited for untrusted or embedded zone inputs.
    pub const STRICT: Self = Self {
        max_file_bytes: 1024 * 1024,
        max_records: 10_000,
        max_rrsets: 5_000,
        max_include_depth: 0,
        max_line_bytes: 4_096,
        max_diagnostics: 100,
    };

    /// Checks whether `bytes` is within `max_file_bytes`.
    pub const fn check_file_bytes(&self, bytes: usize) -> Result<(), ZoneError> {
        if bytes > self.max_file_bytes {
            return Err(ZoneError::ResourceLimitExceeded {
                limit: "max_file_bytes",
            });
        }
        Ok(())
    }

    /// Checks whether `records` is within `max_records`.
    pub const fn check_records(&self, records: usize) -> Result<(), ZoneError> {
        if records > self.max_records {
            return Err(ZoneError::ResourceLimitExceeded {
                limit: "max_records",
            });
        }
        Ok(())
    }

    /// Checks whether `rrsets` is within `max_rrsets`.
    pub const fn check_rrsets(&self, rrsets: usize) -> Result<(), ZoneError> {
        if rrsets > self.max_rrsets {
            return Err(ZoneError::ResourceLimitExceeded {
                limit: "max_rrsets",
            });
        }
        Ok(())
    }

    /// Checks whether `depth` is within `max_include_depth`.
    pub const fn check_include_depth(&self, depth: usize) -> Result<(), ZoneError> {
        if depth > self.max_include_depth {
            return Err(ZoneError::ResourceLimitExceeded {
                limit: "max_include_depth",
            });
        }
        Ok(())
    }

    /// Checks whether `line_bytes` is within `max_line_bytes`.
    pub const fn check_line_bytes(&self, line_bytes: usize) -> Result<(), ZoneError> {
        if line_bytes > self.max_line_bytes {
            return Err(ZoneError::ResourceLimitExceeded {
                limit: "max_line_bytes",
            });
        }
        Ok(())
    }

    /// Checks whether `diagnostics` is within `max_diagnostics`.
    pub const fn check_diagnostics(&self, diagnostics: usize) -> Result<(), ZoneError> {
        if diagnostics > self.max_diagnostics {
            return Err(ZoneError::ResourceLimitExceeded {
                limit: "max_diagnostics",
            });
        }
        Ok(())
    }
}

impl Default for ZoneLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}
