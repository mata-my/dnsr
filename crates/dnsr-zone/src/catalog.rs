//! Multi-zone catalog supporting `O(label_count)` longest-matching apex lookup and atomic swaps.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use dnsr_proto::{MAX_NAME_LEN, Name, NameRef, RecordClass};

use crate::error::ZoneError;
use crate::generation::ZoneGeneration;
use crate::snapshot::ZoneSnapshot;
use crate::store::AtomicZone;

#[derive(Debug, Default)]
struct CatalogInner {
    /// Keyed by canonical ASCII-lowercased wire bytes so lookups probe a stack buffer with zero
    /// heap allocations.
    by_origin: HashMap<Box<[u8]>, Vec<(RecordClass, AtomicZone)>>,
    count: usize,
}

/// Thread-safe registry of authoritative [`AtomicZone`] handles.
///
/// Zones are hash-indexed by canonical ASCII-lowercased wire origin bytes. Longest-matching apex
/// lookup performs at most `label_count + 1` hash probes using a stack buffer with zero heap
/// allocations per lookup.
#[derive(Debug, Clone, Default)]
pub struct ZoneCatalog {
    inner: Arc<RwLock<CatalogInner>>,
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
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(snapshot.origin(), &mut buf);
        let Some(key_slice) = buf.get(..total_len) else {
            return Err(ZoneError::InvalidGeneration);
        };
        let class = snapshot.class();

        let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
        if let Some(bucket) = inner.by_origin.get_mut(key_slice) {
            if let Some((_, existing)) = bucket.iter().find(|(c, _)| *c == class) {
                return existing.publish_snapshot(snapshot);
            }
            let generation = snapshot.generation();
            bucket.push((class, AtomicZone::new(snapshot)));
            bucket.sort_by_key(|(c, _)| *c);
            inner.count = inner.count.saturating_add(1);
            return Ok(generation);
        }

        let generation = snapshot.generation();
        let _ = inner.by_origin.insert(
            Box::from(key_slice),
            vec![(class, AtomicZone::new(snapshot))],
        );
        inner.count = inner.count.saturating_add(1);
        Ok(generation)
    }

    /// Removes the zone matching `(origin, class)` and returns its last active snapshot.
    #[must_use]
    pub fn remove_for_class(&self, origin: &Name, class: RecordClass) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
        let bucket = inner.by_origin.get_mut(key_slice)?;
        let pos = bucket.iter().position(|(c, _)| *c == class)?;
        let (_, removed) = bucket.remove(pos);
        if bucket.is_empty() {
            let _ = inner.by_origin.remove(key_slice);
        }
        inner.count = inner.count.saturating_sub(1);
        Some(removed.load())
    }

    /// Removes the first zone matching `origin` regardless of class.
    #[must_use]
    pub fn remove(&self, origin: &Name) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
        let bucket = inner.by_origin.get_mut(key_slice)?;
        let (_, removed) = bucket.remove(0);
        if bucket.is_empty() {
            let _ = inner.by_origin.remove(key_slice);
        }
        inner.count = inner.count.saturating_sub(1);
        Some(removed.load())
    }

    /// Returns the active snapshot matching `(origin, class)` exactly.
    #[must_use]
    pub fn get_exact_for_class(
        &self,
        origin: &Name,
        class: RecordClass,
    ) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        inner
            .by_origin
            .get(key_slice)?
            .iter()
            .find(|(c, _)| *c == class)
            .map(|(_, zone)| zone.load())
    }

    /// Returns the active snapshot matching `origin` exactly regardless of class.
    #[must_use]
    pub fn get_exact(&self, origin: &Name) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        inner
            .by_origin
            .get(key_slice)?
            .first()
            .map(|(_, zone)| zone.load())
    }

    /// Returns the active snapshot with the longest matching apex for `(qname, class)`.
    #[must_use]
    pub fn find_zone_for_class(
        &self,
        qname: &Name,
        class: RecordClass,
    ) -> Option<Arc<ZoneSnapshot>> {
        self.find_ancestor_ref(qname.as_name_ref(), Some(class))
    }

    /// Returns the active snapshot with the longest matching apex for borrowed `(qname, class)`
    /// using zero heap allocations.
    #[must_use]
    pub fn find_zone_ref_for_class(
        &self,
        qname: NameRef<'_>,
        class: RecordClass,
    ) -> Option<Arc<ZoneSnapshot>> {
        self.find_ancestor_ref(qname, Some(class))
    }

    /// Returns the active snapshot with the longest matching apex for `qname` regardless of class.
    #[must_use]
    pub fn find_zone(&self, qname: &Name) -> Option<Arc<ZoneSnapshot>> {
        self.find_ancestor_ref(qname.as_name_ref(), None)
    }

    fn find_ancestor_ref(
        &self,
        qname: NameRef<'_>,
        class: Option<RecordClass>,
    ) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_ref_into(qname, &mut buf);
        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());

        let mut offset = 0usize;
        loop {
            let candidate = buf.get(offset..total_len)?;
            if let Some(bucket) = inner.by_origin.get(candidate) {
                let matched = match class {
                    Some(cls) => bucket.iter().find(|(c, _)| *c == cls),
                    None => bucket.first(),
                };
                if let Some((_, zone)) = matched {
                    return Some(zone.load());
                }
            }
            let &label_len = buf.get(offset)?;
            if label_len == 0 {
                return None;
            }
            offset = offset.checked_add(1)?.checked_add(usize::from(label_len))?;
        }
    }

    /// Returns all registered zone apex origins in descending label-count order.
    #[must_use]
    pub fn origins(&self) -> Vec<Name> {
        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        let mut entries: Vec<(usize, Name, RecordClass)> = Vec::with_capacity(inner.count);
        for bucket in inner.by_origin.values() {
            for (class, zone) in bucket {
                let snap = zone.load();
                let origin = snap.origin().clone();
                entries.push((origin.label_count(), origin, *class));
            }
        }
        entries.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        entries.into_iter().map(|(_, origin, _)| origin).collect()
    }

    /// Returns the number of registered zones.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .count
    }

    /// Returns `true` when zero zones are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Builds an immutable, lock-free [`FrozenZoneCatalog`] snapshot from the current zones.
    #[must_use]
    pub fn freeze(&self) -> FrozenZoneCatalog {
        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        let mut by_origin = HashMap::with_capacity(inner.by_origin.len());
        for (key, bucket) in &inner.by_origin {
            let frozen_bucket = bucket
                .iter()
                .map(|(class, zone)| (*class, zone.load()))
                .collect();
            let _ = by_origin.insert(key.clone(), frozen_bucket);
        }
        FrozenZoneCatalog {
            by_origin,
            count: inner.count,
        }
    }
}

type FrozenBucket = Vec<(RecordClass, Arc<ZoneSnapshot>)>;

/// Immutable, lock-free snapshot of a [`ZoneCatalog`].
///
/// Lookups read directly from an uncontended hash table without acquiring any `RwLock` or
/// cloning/dropping `Arc<ZoneSnapshot>`.
#[derive(Debug, Clone, Default)]
pub struct FrozenZoneCatalog {
    by_origin: HashMap<Box<[u8]>, FrozenBucket>,
    count: usize,
}

impl FrozenZoneCatalog {
    /// Returns the snapshot matching `(origin, class)` exactly.
    #[must_use]
    pub fn get_exact_for_class(&self, origin: &Name, class: RecordClass) -> Option<&ZoneSnapshot> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        self.by_origin
            .get(key_slice)?
            .iter()
            .find(|(c, _)| *c == class)
            .map(|(_, snap)| snap.as_ref())
    }

    /// Returns the snapshot with the longest matching apex for `(qname, class)`.
    #[must_use]
    pub fn find_zone_for_class(&self, qname: &Name, class: RecordClass) -> Option<&ZoneSnapshot> {
        self.find_ancestor_ref(qname.as_name_ref(), Some(class))
    }

    /// Returns the snapshot with the longest matching apex for borrowed `(qname, class)` with
    /// zero locks, zero heap allocations, and zero `Arc` refcount operations.
    #[must_use]
    pub fn find_zone_ref_for_class(
        &self,
        qname: NameRef<'_>,
        class: RecordClass,
    ) -> Option<&ZoneSnapshot> {
        self.find_ancestor_ref(qname, Some(class))
    }

    /// Returns the snapshot with the longest matching apex for `qname` regardless of class.
    #[must_use]
    pub fn find_zone(&self, qname: &Name) -> Option<&ZoneSnapshot> {
        self.find_ancestor_ref(qname.as_name_ref(), None)
    }

    fn find_ancestor_ref(
        &self,
        qname: NameRef<'_>,
        class: Option<RecordClass>,
    ) -> Option<&ZoneSnapshot> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_ref_into(qname, &mut buf);

        let mut offset = 0usize;
        loop {
            let candidate = buf.get(offset..total_len)?;
            if let Some(bucket) = self.by_origin.get(candidate) {
                let matched = match class {
                    Some(cls) => bucket.iter().find(|(c, _)| *c == cls),
                    None => bucket.first(),
                };
                if let Some((_, snap)) = matched {
                    return Some(snap.as_ref());
                }
            }
            let &label_len = buf.get(offset)?;
            if label_len == 0 {
                return None;
            }
            offset = offset.checked_add(1)?.checked_add(usize::from(label_len))?;
        }
    }

    /// Returns the number of registered zones.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when zero zones are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Copies `name`'s uncompressed wire bytes into `buf` with every label ASCII-lowercased.
fn lowercase_wire_into(name: &Name, buf: &mut [u8; MAX_NAME_LEN]) -> usize {
    lowercase_wire_ref_into(name.as_name_ref(), buf)
}

fn lowercase_wire_ref_into(name: NameRef<'_>, buf: &mut [u8; MAX_NAME_LEN]) -> usize {
    let raw = name.as_wire();
    let len = raw.len().min(MAX_NAME_LEN);
    let mut pos = 0usize;
    while pos < len {
        let Some(&label_len) = raw.get(pos) else {
            break;
        };
        if let Some(dst) = buf.get_mut(pos) {
            *dst = label_len;
        }
        pos = pos.saturating_add(1);
        if label_len == 0 {
            break;
        }
        let end = pos.saturating_add(usize::from(label_len)).min(len);
        if let (Some(src_slice), Some(dst_slice)) = (raw.get(pos..end), buf.get_mut(pos..end)) {
            for (dst_b, &src_b) in dst_slice.iter_mut().zip(src_slice.iter()) {
                *dst_b = src_b.to_ascii_lowercase();
            }
        }
        pos = end;
    }
    pos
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

    #[test]
    fn catalog_ten_thousand_zones_longest_match_root_and_removal() {
        let catalog = ZoneCatalog::new();
        // Insert 10,000 flat zones plus parent, deep child, and root fallback.
        for i in 0..9_997u32 {
            let origin = format!("z{i}.example.");
            catalog
                .insert_or_publish(make_snap(&origin, RecordClass::IN, 0, 1))
                .unwrap();
        }
        catalog
            .insert_or_publish(make_snap("parent.example.", RecordClass::IN, 0, 1))
            .unwrap();
        catalog
            .insert_or_publish(make_snap("deep.parent.example.", RecordClass::IN, 0, 1))
            .unwrap();
        catalog
            .insert_or_publish(make_snap(".", RecordClass::IN, 0, 1))
            .unwrap();
        assert_eq!(catalog.len(), 10_000);

        // Deepest origin match (case-insensitive).
        let deep = catalog
            .find_zone_for_class(
                &Name::from_presentation("HOST.Deep.PARENT.Example.").unwrap(),
                RecordClass::IN,
            )
            .unwrap();
        assert_eq!(
            deep.origin(),
            &Name::from_presentation("deep.parent.example.").unwrap()
        );

        // Parent origin match.
        let parent = catalog
            .find_zone_for_class(
                &Name::from_presentation("other.parent.example.").unwrap(),
                RecordClass::IN,
            )
            .unwrap();
        assert_eq!(
            parent.origin(),
            &Name::from_presentation("parent.example.").unwrap()
        );

        // Root fallback for unmatched name.
        let root_hit = catalog
            .find_zone(&Name::from_presentation("unmatched.tld.").unwrap())
            .unwrap();
        assert_eq!(root_hit.origin(), &Name::root());

        // Removing root turns unmatched lookup into None.
        assert!(catalog.remove(&Name::root()).is_some());
        assert_eq!(catalog.len(), 9_999);
        assert!(
            catalog
                .find_zone(&Name::from_presentation("unmatched.tld.").unwrap())
                .is_none()
        );
    }

    #[test]
    fn frozen_catalog_is_lock_free_case_insensitive_and_isolated_from_updates() {
        let catalog = ZoneCatalog::new();
        assert!(catalog.freeze().is_empty());

        catalog
            .insert_or_publish(make_snap("example.org.", RecordClass::IN, 0, 1))
            .unwrap();
        catalog
            .insert_or_publish(make_snap("sub.example.org.", RecordClass::IN, 0, 1))
            .unwrap();
        catalog
            .insert_or_publish(make_snap("example.org.", RecordClass::CH, 0, 7))
            .unwrap();

        let frozen = catalog.freeze();
        assert_eq!(frozen.len(), 3);
        assert!(!frozen.is_empty());

        // Mutating the source catalog after freeze must not affect the frozen snapshot.
        assert!(
            catalog
                .remove_for_class(
                    &Name::from_presentation("sub.example.org.").unwrap(),
                    RecordClass::IN
                )
                .is_some()
        );
        catalog
            .insert_or_publish(make_snap("new.example.org.", RecordClass::IN, 0, 1))
            .unwrap();

        let mixed = Name::from_presentation("WWW.Sub.EXAMPLE.Org.").unwrap();
        let hit = frozen
            .find_zone_ref_for_class(mixed.as_name_ref(), RecordClass::IN)
            .unwrap();
        assert_eq!(
            hit.origin(),
            &Name::from_presentation("sub.example.org.").unwrap()
        );
        assert_eq!(
            frozen
                .find_zone_for_class(
                    &Name::from_presentation("a.example.org.").unwrap(),
                    RecordClass::CH
                )
                .unwrap()
                .class(),
            RecordClass::CH
        );
        assert!(
            frozen
                .get_exact_for_class(
                    &Name::from_presentation("new.example.org.").unwrap(),
                    RecordClass::IN
                )
                .is_none()
        );
        assert!(
            frozen
                .find_zone(&Name::from_presentation("missing.invalid.").unwrap())
                .is_none()
        );
    }
}
