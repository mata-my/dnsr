//! Multi-zone catalog supporting longest-matching apex lookup and atomic per-zone swaps.

use std::sync::{Arc, RwLock};

use dnsr_proto::{Name, RecordClass};

use crate::error::ZoneError;
use crate::generation::ZoneGeneration;
use crate::snapshot::ZoneSnapshot;
use crate::store::AtomicZone;

#[derive(Debug, Clone)]
struct CatalogEntry {
    origin: Name,
    label_count: usize,
    class: RecordClass,
    zone: AtomicZone,
}

/// Thread-safe registry of authoritative [`AtomicZone`] handles.
///
/// Entries are maintained in descending label-count order so longest-matching apex lookup
/// completes in a single linear pass without acquiring nested locks on non-matching entries.
#[derive(Debug, Clone, Default)]
pub struct ZoneCatalog {
    inner: Arc<RwLock<Vec<CatalogEntry>>>,
}

impl ZoneCatalog {
    /// Creates an empty `ZoneCatalog`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a new zone or atomically publishes `snapshot` to the existing `(origin, class)` entry.
    pub fn insert_or_publish(
        &self,
        snapshot: Arc<ZoneSnapshot>,
    ) -> Result<ZoneGeneration, ZoneError> {
        let mut entries = self.inner.write().unwrap_or_else(|err| err.into_inner());
        if let Some(existing) = entries
            .iter()
            .find(|entry| entry.origin == *snapshot.origin() && entry.class == snapshot.class())
        {
            return existing.zone.publish_snapshot(snapshot);
        }
        let generation = snapshot.generation();
        let origin = snapshot.origin().clone();
        let label_count = origin.label_count();
        entries.push(CatalogEntry {
            origin,
            label_count,
            class: snapshot.class(),
            zone: AtomicZone::new(snapshot),
        });
        entries.sort_by(|a, b| {
            b.label_count
                .cmp(&a.label_count)
                .then_with(|| a.origin.cmp(&b.origin))
                .then_with(|| a.class.cmp(&b.class))
        });
        Ok(generation)
    }

    /// Removes the zone matching `(origin, class)` and returns its last active snapshot.
    #[must_use]
    pub fn remove_for_class(&self, origin: &Name, class: RecordClass) -> Option<Arc<ZoneSnapshot>> {
        let mut entries = self.inner.write().unwrap_or_else(|err| err.into_inner());
        let pos = entries
            .iter()
            .position(|entry| entry.origin == *origin && entry.class == class)?;
        Some(entries.remove(pos).zone.load())
    }

    /// Removes the first zone matching `origin` regardless of class.
    #[must_use]
    pub fn remove(&self, origin: &Name) -> Option<Arc<ZoneSnapshot>> {
        let mut entries = self.inner.write().unwrap_or_else(|err| err.into_inner());
        let pos = entries.iter().position(|entry| entry.origin == *origin)?;
        Some(entries.remove(pos).zone.load())
    }

    /// Returns the active snapshot matching `(origin, class)` exactly.
    #[must_use]
    pub fn get_exact_for_class(
        &self,
        origin: &Name,
        class: RecordClass,
    ) -> Option<Arc<ZoneSnapshot>> {
        let entries = self.inner.read().unwrap_or_else(|err| err.into_inner());
        entries
            .iter()
            .find(|entry| entry.origin == *origin && entry.class == class)
            .map(|entry| entry.zone.load())
    }

    /// Returns the active snapshot matching `origin` exactly regardless of class.
    #[must_use]
    pub fn get_exact(&self, origin: &Name) -> Option<Arc<ZoneSnapshot>> {
        let entries = self.inner.read().unwrap_or_else(|err| err.into_inner());
        entries
            .iter()
            .find(|entry| entry.origin == *origin)
            .map(|entry| entry.zone.load())
    }

    /// Returns the active snapshot with the longest matching apex for `(qname, class)`.
    #[must_use]
    pub fn find_zone_for_class(
        &self,
        qname: &Name,
        class: RecordClass,
    ) -> Option<Arc<ZoneSnapshot>> {
        let entries = self.inner.read().unwrap_or_else(|err| err.into_inner());
        entries
            .iter()
            .find(|entry| entry.class == class && qname.is_subdomain_of(&entry.origin))
            .map(|entry| entry.zone.load())
    }

    /// Returns the active snapshot with the longest matching apex for `qname` regardless of class.
    #[must_use]
    pub fn find_zone(&self, qname: &Name) -> Option<Arc<ZoneSnapshot>> {
        let entries = self.inner.read().unwrap_or_else(|err| err.into_inner());
        entries
            .iter()
            .find(|entry| qname.is_subdomain_of(&entry.origin))
            .map(|entry| entry.zone.load())
    }

    /// Returns all registered zone apex origins in descending label-count order.
    #[must_use]
    pub fn origins(&self) -> Vec<Name> {
        let entries = self.inner.read().unwrap_or_else(|err| err.into_inner());
        entries.iter().map(|entry| entry.origin.clone()).collect()
    }

    /// Returns the number of registered zones.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .len()
    }

    /// Returns `true` when zero zones are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dnsr_proto::Serial;

    use super::*;
    use crate::builder::compile_snapshot;
    use crate::limits::ZoneLimits;
    use crate::parser::parse_zone;

    fn make_snap(origin: &str, class: RecordClass, id: u64, serial: u32) -> Arc<ZoneSnapshot> {
        let o = Name::from_presentation(origin).unwrap();
        let src = format!(
            "$TTL 300\n\
             @ {class} SOA ns1. hostmaster. {serial} 3600 900 1209600 300\n\
             @ {class} NS ns1.\n"
        );
        let doc = parse_zone(&src, &o, class, ZoneLimits::DEFAULT).unwrap();
        compile_snapshot(
            &doc,
            ZoneGeneration::new(id, Serial::new(serial), 1_700_000_000 + id),
            ZoneLimits::DEFAULT,
        )
        .unwrap()
    }

    #[test]
    fn catalog_longest_match_publish_and_remove() {
        let catalog = ZoneCatalog::new();
        assert!(catalog.is_empty());

        let parent = make_snap("example.my.", RecordClass::IN, 0, 1);
        let child = make_snap("sub.example.my.", RecordClass::IN, 0, 1);
        catalog.insert_or_publish(parent).unwrap();
        catalog.insert_or_publish(child).unwrap();
        assert_eq!(catalog.len(), 2);

        // Longest matching apex picks sub.example.my. over example.my.
        let found = catalog
            .find_zone(&Name::from_presentation("a.sub.example.my.").unwrap())
            .unwrap();
        assert_eq!(
            found.origin(),
            &Name::from_presentation("sub.example.my.").unwrap()
        );
        let found_parent = catalog
            .find_zone(&Name::from_presentation("a.example.my.").unwrap())
            .unwrap();
        assert_eq!(
            found_parent.origin(),
            &Name::from_presentation("example.my.").unwrap()
        );
        assert!(
            catalog
                .find_zone(&Name::from_presentation("unrelated.org.").unwrap())
                .is_none()
        );

        // Publishing newer generation updates existing zone; stale rejected.
        let child_v2 = make_snap("sub.example.my.", RecordClass::IN, 1, 2);
        assert_eq!(catalog.insert_or_publish(child_v2).unwrap().id, 1);
        assert_eq!(
            catalog
                .get_exact(&Name::from_presentation("sub.example.my.").unwrap())
                .unwrap()
                .generation()
                .serial,
            Serial::new(2)
        );
        let child_stale = make_snap("sub.example.my.", RecordClass::IN, 1, 3);
        assert!(matches!(
            catalog.insert_or_publish(child_stale),
            Err(ZoneError::InvalidGeneration)
        ));

        // Class isolation and removal.
        let ch = make_snap("example.my.", RecordClass::CH, 0, 10);
        catalog.insert_or_publish(ch).unwrap();
        assert_eq!(
            catalog
                .find_zone_for_class(
                    &Name::from_presentation("x.example.my.").unwrap(),
                    RecordClass::CH
                )
                .unwrap()
                .class(),
            RecordClass::CH
        );
        assert!(
            catalog
                .remove_for_class(
                    &Name::from_presentation("sub.example.my.").unwrap(),
                    RecordClass::IN
                )
                .is_some()
        );
        assert_eq!(catalog.len(), 2);
        assert!(
            catalog
                .get_exact(&Name::from_presentation("sub.example.my.").unwrap())
                .is_none()
        );
        assert_eq!(catalog.origins().len(), 2);
    }
}
