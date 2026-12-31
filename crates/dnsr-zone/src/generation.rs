//! Deterministic zone generation metadata for immutable snapshot publication.

use dnsr_proto::Serial;

/// Monotonic publication generation metadata attached to a compiled zone snapshot.
///
/// Timestamps are caller-supplied (never read from wall-clock time internally) so zone loading
/// and tests remain deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ZoneGeneration {
    /// Monotonically increasing publication sequence identifier.
    pub id: u64,
    /// RFC 1982 SOA serial number associated with this generation.
    pub serial: Serial,
    /// Caller-supplied publication timestamp in Unix epoch seconds.
    pub timestamp_epoch_secs: u64,
}

impl ZoneGeneration {
    /// Creates a new `ZoneGeneration`.
    #[must_use]
    pub const fn new(id: u64, serial: Serial, timestamp_epoch_secs: u64) -> Self {
        Self {
            id,
            serial,
            timestamp_epoch_secs,
        }
    }

    /// Advances the generation counter by one using checked arithmetic.
    ///
    /// Returns `None` when `self.id == u64::MAX`.
    #[must_use]
    pub const fn next(&self, serial: Serial, timestamp_epoch_secs: u64) -> Option<Self> {
        let Some(next_id) = self.id.checked_add(1) else {
            return None;
        };
        Some(Self {
            id: next_id,
            serial,
            timestamp_epoch_secs,
        })
    }
}
