//! Linear-time canonical diff between two immutable [`ZoneSnapshot`] instances.

use std::cmp::Ordering;
use std::collections::HashSet;

use dnsr_proto::{Name, RData, RecordClass, Serial};

use crate::error::ZoneError;
use crate::rrset::Rrset;
use crate::snapshot::ZoneSnapshot;

/// Single RRset delta between two zone snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RrsetChange {
    /// RRset exists only in the new snapshot.
    Added(Rrset),
    /// RRset exists only in the old snapshot.
    Removed(Rrset),
    /// RRset exists in both snapshots with differing TTL or RDATA.
    Modified {
        /// Prior RRset value.
        before: Rrset,
        /// Updated RRset value.
        after: Rrset,
    },
}

/// Structured RRset diff between two snapshots of the same `(origin, class)` zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneDiff {
    origin: Name,
    class: RecordClass,
    old_serial: Serial,
    new_serial: Serial,
    changes: Vec<RrsetChange>,
}

impl ZoneDiff {
    /// Returns the zone apex origin name.
    #[must_use]
    pub const fn origin(&self) -> &Name {
        &self.origin
    }

    /// Returns the zone record class.
    #[must_use]
    pub const fn class(&self) -> RecordClass {
        self.class
    }

    /// Returns the old snapshot's SOA serial number.
    #[must_use]
    pub const fn old_serial(&self) -> Serial {
        self.old_serial
    }

    /// Returns the new snapshot's SOA serial number.
    #[must_use]
    pub const fn new_serial(&self) -> Serial {
        self.new_serial
    }

    /// Returns all RRset changes in canonical `(owner, rclass, rtype)` order.
    #[must_use]
    pub fn changes(&self) -> &[RrsetChange] {
        &self.changes
    }

    /// Returns `true` when zero RRsets were added, removed, or modified.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Returns `true` when `new_serial` strictly succeeds `old_serial` under RFC 1982 arithmetic.
    #[must_use]
    pub const fn is_serial_advance(&self) -> bool {
        matches!(
            self.old_serial.rfc1982_cmp(self.new_serial),
            Some(Ordering::Less)
        )
    }

    /// Counts added RRsets.
    #[must_use]
    pub fn added_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| matches!(c, RrsetChange::Added(_)))
            .count()
    }

    /// Counts removed RRsets.
    #[must_use]
    pub fn removed_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| matches!(c, RrsetChange::Removed(_)))
            .count()
    }

    /// Counts modified RRsets.
    #[must_use]
    pub fn modified_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| matches!(c, RrsetChange::Modified { .. }))
            .count()
    }
}

/// Computes the canonical RRset diff from `old` to `new` in `O(N + M)` time.
///
/// Requires matching `origin` and `class`; returns [`ZoneError::OwnerMismatch`] or
/// [`ZoneError::ClassMismatch`] otherwise.
pub fn diff_snapshots(old: &ZoneSnapshot, new: &ZoneSnapshot) -> Result<ZoneDiff, ZoneError> {
    if old.origin() != new.origin() {
        return Err(ZoneError::OwnerMismatch {
            expected: old.origin().clone(),
            found: new.origin().clone(),
        });
    }
    if old.class() != new.class() {
        return Err(ZoneError::ClassMismatch {
            expected: old.class(),
            found: new.class(),
        });
    }

    let mut old_iter = iter_rrsets(old);
    let mut new_iter = iter_rrsets(new);
    let mut cur_old = old_iter.next();
    let mut cur_new = new_iter.next();
    let mut changes: Vec<RrsetChange> = Vec::new();

    loop {
        match (cur_old, cur_new) {
            (Some(a), Some(b)) => match a.key().cmp(b.key()) {
                Ordering::Less => {
                    changes.push(RrsetChange::Removed(a.clone()));
                    cur_old = old_iter.next();
                }
                Ordering::Greater => {
                    changes.push(RrsetChange::Added(b.clone()));
                    cur_new = new_iter.next();
                }
                Ordering::Equal => {
                    if !rrset_equal(a, b) {
                        changes.push(RrsetChange::Modified {
                            before: a.clone(),
                            after: b.clone(),
                        });
                    }
                    cur_old = old_iter.next();
                    cur_new = new_iter.next();
                }
            },
            (Some(a), None) => {
                changes.push(RrsetChange::Removed(a.clone()));
                cur_old = old_iter.next();
            }
            (None, Some(b)) => {
                changes.push(RrsetChange::Added(b.clone()));
                cur_new = new_iter.next();
            }
            (None, None) => break,
        }
    }

    Ok(ZoneDiff {
        origin: old.origin().clone(),
        class: old.class(),
        old_serial: old.generation().serial,
        new_serial: new.generation().serial,
        changes,
    })
}

fn rrset_equal(a: &Rrset, b: &Rrset) -> bool {
    if a.ttl() != b.ttl() || a.rdata().len() != b.rdata().len() {
        return false;
    }
    if a.rdata() == b.rdata() {
        return true;
    }
    let a_set: HashSet<&RData> = a.rdata().iter().collect();
    let b_set: HashSet<&RData> = b.rdata().iter().collect();
    a_set == b_set
}

fn iter_rrsets(snapshot: &ZoneSnapshot) -> impl Iterator<Item = &Rrset> {
    snapshot
        .nodes()
        .iter()
        .filter(|node| !node.is_empty_non_terminal)
        .flat_map(|node| node.rrsets.iter())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;

    use dnsr_proto::RecordType;

    use super::*;
    use crate::builder::compile_snapshot;
    use crate::generation::ZoneGeneration;
    use crate::limits::ZoneLimits;
    use crate::parser::parse_zone;

    fn compile_with(
        origin: &str,
        class: RecordClass,
        gen_id: u64,
        serial: u32,
        src: &str,
    ) -> Arc<ZoneSnapshot> {
        let origin_name = Name::from_presentation(origin).unwrap();
        let doc = parse_zone(src, &origin_name, class, ZoneLimits::DEFAULT).unwrap();
        let generation = ZoneGeneration::new(gen_id, Serial::new(serial), 1_700_000_000 + gen_id);
        compile_snapshot(&doc, generation, ZoneLimits::DEFAULT).unwrap()
    }

    #[test]
    fn diff_detects_added_removed_modified_and_rfc1982_wrap_around() {
        let old_src = "\
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 4294967295 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
gone IN A 192.0.2.2
ttlmod 300 IN A 192.0.2.3
datamod IN A 192.0.2.4
";
        let new_src = "\
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 0 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
added IN AAAA 2001:db8::5
ttlmod 60 IN A 192.0.2.3
datamod IN A 192.0.2.40
";
        let old = compile_with("example.my.", RecordClass::IN, 0, u32::MAX, old_src);
        let new = compile_with("example.my.", RecordClass::IN, 1, 0, new_src);
        let diff = diff_snapshots(&old, &new).unwrap();

        assert!(!diff.is_empty());
        assert_eq!(diff.old_serial(), Serial::new(u32::MAX));
        assert_eq!(diff.new_serial(), Serial::new(0));
        assert!(diff.is_serial_advance());
        assert_eq!(diff.added_count(), 1);
        assert_eq!(diff.removed_count(), 1);
        // SOA, ttlmod, and datamod are modified.
        assert_eq!(diff.modified_count(), 3);
        assert!(diff.changes().iter().any(|c| matches!(
            c,
            RrsetChange::Added(r) if r.rtype() == RecordType::AAAA
        )));
        assert!(diff.changes().iter().any(|c| matches!(
            c,
            RrsetChange::Removed(r) if r.owner() == &Name::from_presentation("gone.example.my.").unwrap()
        )));
    }

    #[test]
    fn diff_rejects_mismatched_origin_and_class() {
        let base = "\
$TTL 300
@ IN SOA ns1. hostmaster. 1 3600 900 1209600 300
@ IN NS ns1.
";
        let ch_base = "\
$TTL 300
@ CH SOA ns1. hostmaster. 1 3600 900 1209600 300
@ CH NS ns1.
";
        let a = compile_with("a.my.", RecordClass::IN, 0, 1, base);
        let b = compile_with("b.my.", RecordClass::IN, 1, 2, base);
        let c = compile_with("a.my.", RecordClass::CH, 1, 2, ch_base);
        assert!(matches!(
            diff_snapshots(&a, &b),
            Err(ZoneError::OwnerMismatch { .. })
        ));
        assert!(matches!(
            diff_snapshots(&a, &c),
            Err(ZoneError::ClassMismatch { .. })
        ));
    }

    #[test]
    fn diff_treats_reordered_rrset_rdata_as_equal() {
        let old_src = "\
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
@ IN NS ns2.example.my.
www IN A 192.0.2.1
www IN A 192.0.2.2
";
        let new_src = "\
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns2.example.my.
@ IN NS ns1.example.my.
www IN A 192.0.2.2
www IN A 192.0.2.1
";
        let old = compile_with("example.my.", RecordClass::IN, 0, 1, old_src);
        let new = compile_with("example.my.", RecordClass::IN, 1, 1, new_src);
        let diff = diff_snapshots(&old, &new).unwrap();
        assert!(diff.is_empty());
        assert_eq!(diff.added_count(), 0);
        assert_eq!(diff.removed_count(), 0);
        assert_eq!(diff.modified_count(), 0);
    }
}
