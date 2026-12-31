//! Poison-safe atomic publication wrapper for immutable [`ZoneSnapshot`] instances.

use std::sync::{Arc, RwLock, RwLockWriteGuard};

use dnsr_proto::{Name, RData, RecordClass, RecordType, Serial};

use crate::builder::compile_snapshot;
use crate::document::ZoneDocument;
use crate::error::ZoneError;
use crate::generation::ZoneGeneration;
use crate::limits::ZoneLimits;
use crate::snapshot::ZoneSnapshot;

/// Thread-safe handle holding the currently published immutable [`ZoneSnapshot`].
///
/// Active readers holding an `Arc<ZoneSnapshot>` continue observing their snapshot unchanged
/// while concurrent publications validate and swap a newer generation atomically.
#[derive(Debug, Clone)]
pub struct AtomicZone {
    inner: Arc<RwLock<Arc<ZoneSnapshot>>>,
}

impl AtomicZone {
    /// Wraps `initial` as the active snapshot.
    #[must_use]
    pub fn new(initial: Arc<ZoneSnapshot>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// Returns a cloned handle to the currently active immutable snapshot.
    #[must_use]
    pub fn load(&self) -> Arc<ZoneSnapshot> {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Returns the publication generation metadata of the active snapshot.
    #[must_use]
    pub fn generation(&self) -> ZoneGeneration {
        self.load().generation()
    }

    /// Returns the zone apex origin name of the active snapshot.
    #[must_use]
    pub fn origin(&self) -> Name {
        self.load().origin().clone()
    }

    /// Returns the zone record class of the active snapshot.
    #[must_use]
    pub fn class(&self) -> RecordClass {
        self.load().class()
    }

    /// Atomically publishes a pre-compiled `next` snapshot after checking matching `(origin, class)`
    /// and strictly monotonic `generation.id`.
    pub fn publish_snapshot(&self, next: Arc<ZoneSnapshot>) -> Result<ZoneGeneration, ZoneError> {
        let mut guard = self.write_guard();
        let current = &*guard;
        if next.origin() != current.origin() {
            return Err(ZoneError::OwnerMismatch {
                expected: current.origin().clone(),
                found: next.origin().clone(),
            });
        }
        if next.class() != current.class() {
            return Err(ZoneError::ClassMismatch {
                expected: current.class(),
                found: next.class(),
            });
        }
        if next.generation().id <= current.generation().id {
            return Err(ZoneError::InvalidGeneration);
        }
        let next_gen = next.generation();
        *guard = next;
        Ok(next_gen)
    }

    /// Validates and compiles `doc` before acquiring the write lock, then atomically swaps it in.
    ///
    /// Extracts the apex `SOA` serial from `doc` for the new [`ZoneGeneration`]. On any
    /// validation or compilation error, the previously published snapshot remains untouched.
    pub fn publish_document(
        &self,
        doc: &ZoneDocument,
        timestamp_epoch_secs: u64,
        limits: ZoneLimits,
    ) -> Result<ZoneGeneration, ZoneError> {
        let base_snapshot = self.load();
        if doc.origin() != base_snapshot.origin() {
            return Err(ZoneError::OwnerMismatch {
                expected: base_snapshot.origin().clone(),
                found: doc.origin().clone(),
            });
        }
        if doc.class() != base_snapshot.class() {
            return Err(ZoneError::ClassMismatch {
                expected: base_snapshot.class(),
                found: doc.class(),
            });
        }

        let current_gen = base_snapshot.generation();
        let serial = extract_apex_soa_serial(doc).unwrap_or(current_gen.serial);
        let next_gen = current_gen
            .next(serial, timestamp_epoch_secs)
            .ok_or(ZoneError::InvalidGeneration)?;

        // Compile and validate outside the write lock so readers remain unblocked.
        let candidate = compile_snapshot(doc, next_gen, limits)?;

        let mut guard = self.write_guard();
        if candidate.generation().id <= guard.generation().id {
            return Err(ZoneError::InvalidGeneration);
        }
        *guard = candidate;
        Ok(next_gen)
    }

    fn write_guard(&self) -> RwLockWriteGuard<'_, Arc<ZoneSnapshot>> {
        self.inner.write().unwrap_or_else(|err| err.into_inner())
    }
}

fn extract_apex_soa_serial(doc: &ZoneDocument) -> Option<Serial> {
    let origin = doc.origin();
    let class = doc.class();
    doc.records().iter().find_map(|rr| {
        if rr.name == *origin
            && rr.rclass == class
            && rr.rtype() == RecordType::SOA
            && let RData::SOA(soa) = &rr.rdata
        {
            Some(soa.serial)
        } else {
            None
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::parser::parse_zone;
    use crate::snapshot::LookupOutcome;

    fn origin() -> Name {
        Name::from_presentation("example.my.").unwrap()
    }

    fn build_zone_doc(serial: u32, ip: &str) -> ZoneDocument {
        let src = format!(
            "$TTL 300\n\
             @ IN SOA ns1.example.my. hostmaster.example.my. {serial} 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             ns1 IN A {ip}\n"
        );
        parse_zone(&src, &origin(), RecordClass::IN, ZoneLimits::DEFAULT).unwrap()
    }

    #[test]
    fn atomic_publish_preserves_reader_snapshot_and_rejects_invalid_updates() {
        let doc1 = build_zone_doc(1, "192.0.2.1");
        let gen0 = ZoneGeneration::new(0, Serial::new(1), 1_700_000_000);
        let snap0 = compile_snapshot(&doc1, gen0, ZoneLimits::DEFAULT).unwrap();
        let zone = AtomicZone::new(snap0);

        let reader_old = zone.load();
        assert_eq!(reader_old.generation().id, 0);

        // Publish valid update -> active snapshot advances while reader_old sees old data.
        let doc2 = build_zone_doc(2, "192.0.2.2");
        let new_gen = zone
            .publish_document(&doc2, 1_700_000_060, ZoneLimits::DEFAULT)
            .unwrap();
        assert_eq!(new_gen.id, 1);
        assert_eq!(new_gen.serial, Serial::new(2));
        assert_eq!(zone.generation(), new_gen);

        let ns1 = Name::from_presentation("ns1.example.my.").unwrap();
        match reader_old.lookup(&ns1, RecordType::A) {
            LookupOutcome::Exact { rrset, .. } => {
                assert!(matches!(
                    rrset.rdata().first(),
                    Some(RData::A(ip)) if *ip == "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap()
                ));
            }
            _ => panic!("expected old snapshot A record"),
        }
        match zone.load().lookup(&ns1, RecordType::A) {
            LookupOutcome::Exact { rrset, .. } => {
                assert!(matches!(
                    rrset.rdata().first(),
                    Some(RData::A(ip)) if *ip == "192.0.2.2".parse::<std::net::Ipv4Addr>().unwrap()
                ));
            }
            _ => panic!("expected new snapshot A record"),
        }

        // Invalid document (missing apex SOA) leaves previous generation untouched.
        let invalid = ZoneDocument::new(origin(), RecordClass::IN, ZoneLimits::DEFAULT);
        assert!(matches!(
            zone.publish_document(&invalid, 1_700_000_120, ZoneLimits::DEFAULT),
            Err(ZoneError::ValidationFailed(_))
        ));
        assert_eq!(zone.generation(), new_gen);

        // Non-monotonic snapshot publication rejected.
        let stale = compile_snapshot(&doc2, new_gen, ZoneLimits::DEFAULT).unwrap();
        assert!(matches!(
            zone.publish_snapshot(stale),
            Err(ZoneError::InvalidGeneration)
        ));

        assert_eq!(zone.origin(), origin());
        assert_eq!(zone.class(), RecordClass::IN);

        // Mismatched origin rejected on both publish_snapshot and publish_document.
        let other_origin = Name::from_presentation("other.my.").unwrap();
        let other_src = "\
$TTL 300
@ IN SOA ns1.other.my. hostmaster.other.my. 1 3600 900 1209600 300
@ IN NS ns1.other.my.
ns1 IN A 192.0.2.9
";
        let other_doc = parse_zone(
            other_src,
            &other_origin,
            RecordClass::IN,
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(matches!(
            zone.publish_document(&other_doc, 1_700_000_180, ZoneLimits::DEFAULT),
            Err(ZoneError::OwnerMismatch { .. })
        ));
        let other_snap = compile_snapshot(
            &other_doc,
            ZoneGeneration::new(2, Serial::new(1), 1_700_000_180),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(matches!(
            zone.publish_snapshot(other_snap),
            Err(ZoneError::OwnerMismatch { .. })
        ));

        // Mismatched class rejected on both publish_document and publish_snapshot.
        let ch_src = "\
$TTL 300
@ CH SOA ns1.example.my. hostmaster.example.my. 3 3600 900 1209600 300
@ CH NS ns1.example.my.
";
        let ch_doc = parse_zone(ch_src, &origin(), RecordClass::CH, ZoneLimits::DEFAULT).unwrap();
        assert!(matches!(
            zone.publish_document(&ch_doc, 1_700_000_240, ZoneLimits::DEFAULT),
            Err(ZoneError::ClassMismatch { .. })
        ));
        let ch_snap = compile_snapshot(
            &ch_doc,
            ZoneGeneration::new(2, Serial::new(3), 1_700_000_240),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(matches!(
            zone.publish_snapshot(ch_snap),
            Err(ZoneError::ClassMismatch { .. })
        ));
    }
}
