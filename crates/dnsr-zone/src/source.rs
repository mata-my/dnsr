//! Zone input source descriptors and off-hot-path synchronous zone loaders.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dnsr_proto::{Name, RData, RecordClass, ResourceRecord, Serial};

use crate::builder::compile_snapshot;
use crate::error::ZoneError;
use crate::generation::ZoneGeneration;
use crate::limits::ZoneLimits;
use crate::parser::parse_zone;
use crate::snapshot::ZoneSnapshot;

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

/// Off-hot-path synchronous loader yielding compiled [`ZoneSnapshot`] instances.
///
/// Implementations perform I/O only during startup, reload, or test setup and are never invoked on
/// the DNS query hot path.
pub trait ZoneSourceLoader: Send + Sync {
    /// Loads and compiles the zone identified by `(origin, class)`, returning `Ok(None)` when not
    /// present in this source.
    fn load_zone(
        &self,
        origin: &Name,
        class: RecordClass,
    ) -> Result<Option<Arc<ZoneSnapshot>>, ZoneError>;

    /// Lists all `(origin, class)` zone identities available from this source in sorted order.
    fn list_zones(&self) -> Result<Vec<(Name, RecordClass)>, ZoneError>;
}

/// Filesystem-backed off-hot-path [`ZoneSourceLoader`] reading RFC 1035 master files.
#[derive(Debug, Clone)]
pub struct FileZoneSource {
    entries: BTreeMap<(Name, RecordClass), PathBuf>,
    limits: ZoneLimits,
}

impl FileZoneSource {
    /// Creates an empty [`FileZoneSource`] enforcing `limits`.
    #[must_use]
    pub const fn new(limits: ZoneLimits) -> Self {
        Self {
            entries: BTreeMap::new(),
            limits,
        }
    }

    /// Registers a master file `path` for `(origin, class)`.
    pub fn register(&mut self, origin: Name, class: RecordClass, path: impl Into<PathBuf>) {
        self.entries.insert((origin, class), path.into());
    }

    /// Discovers `*.zone` files directly inside `dir`, mapping `<origin>.zone` to class `IN`.
    pub fn from_directory(dir: &Path, limits: ZoneLimits) -> Result<Self, ZoneError> {
        let mut source = Self::new(limits);
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = file_name.strip_suffix(".zone") else {
                continue;
            };
            if stem.is_empty() {
                continue;
            }
            let origin_text = if stem.ends_with('.') {
                stem.to_owned()
            } else {
                format!("{stem}.")
            };
            let origin = Name::from_presentation(&origin_text)?;
            source.register(origin, RecordClass::IN, path);
        }
        Ok(source)
    }
}

impl ZoneSourceLoader for FileZoneSource {
    fn load_zone(
        &self,
        origin: &Name,
        class: RecordClass,
    ) -> Result<Option<Arc<ZoneSnapshot>>, ZoneError> {
        let Some(path) = self.entries.get(&(origin.clone(), class)) else {
            return Ok(None);
        };
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(ZoneError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("zone source is not a regular file: {}", path.display()),
            )));
        }
        let max_bytes = u64::try_from(self.limits.max_file_bytes).unwrap_or(u64::MAX);
        let mut buf = Vec::new();
        File::open(path)?
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)?;
        self.limits.check_file_bytes(buf.len())?;
        let text = String::from_utf8(buf).map_err(|err| {
            ZoneError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("zone file is not valid UTF-8: {err}"),
            ))
        })?;
        let doc = parse_zone(&text, origin, class, self.limits)?;
        let serial = doc
            .records()
            .iter()
            .find_map(|rr| match (&rr.rdata, &rr.name) {
                (RData::SOA(soa), name) if name == origin => Some(soa.serial),
                _ => None,
            })
            .unwrap_or(Serial::new(0));
        let snap = compile_snapshot(&doc, ZoneGeneration::new(0, serial, 0), self.limits)?;
        Ok(Some(snap))
    }

    fn list_zones(&self) -> Result<Vec<(Name, RecordClass)>, ZoneError> {
        Ok(self.entries.keys().cloned().collect())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn create() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let base = std::env::var_os("TMPDIR")
                .map(PathBuf::from)
                .filter(|p| p.is_dir())
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "dnsr-zone-source-test-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn file_zone_source_lists_and_loads_zones_off_hot_path() {
        let dir = TempDirGuard::create();
        fs::write(
            dir.0.join("example.my.zone"),
            "$TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. 7 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             ns1 IN A 192.0.2.1\n",
        )
        .unwrap();

        let source = FileZoneSource::from_directory(&dir.0, ZoneLimits::DEFAULT).unwrap();
        let origin = Name::from_presentation("example.my.").unwrap();
        let zones = source.list_zones().unwrap();
        assert_eq!(zones, vec![(origin.clone(), RecordClass::IN)]);

        let snap = source.load_zone(&origin, RecordClass::IN).unwrap().unwrap();
        assert_eq!(snap.origin(), &origin);
        assert_eq!(snap.generation().serial, Serial::new(7));

        let missing = Name::from_presentation("missing.my.").unwrap();
        assert!(
            source
                .load_zone(&missing, RecordClass::IN)
                .unwrap()
                .is_none()
        );
    }
}
