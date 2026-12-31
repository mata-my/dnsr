//! Zone input source descriptors.

use std::path::PathBuf;

use dnsr_proto::{Name, RecordClass, ResourceRecord};

/// Provenance descriptor for zone data loaded into `dnsr-zone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneSource {
    /// In-memory RFC 1035 master file text.
    Inline {
        /// Human-readable source label for diagnostics.
        name: String,
        /// Master file text contents.
        text: String,
    },
    /// Programmatically supplied resource records.
    Records {
        /// Zone apex origin name.
        origin: Name,
        /// Zone record class.
        class: RecordClass,
        /// Resource records belonging to the zone.
        records: Vec<ResourceRecord>,
    },
    /// Filesystem path metadata handle (I/O performed explicitly by caller/loader).
    File {
        /// Path to the zone master file.
        path: PathBuf,
        /// Human-readable source label for diagnostics.
        label: String,
    },
}
