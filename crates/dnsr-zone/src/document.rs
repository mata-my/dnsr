//! Uncompiled zone document preserving input record order and enforcing zone boundaries.

use std::collections::BTreeMap;

use dnsr_proto::{Name, RecordClass, ResourceRecord, Ttl};

use crate::error::ZoneError;
use crate::limits::ZoneLimits;
use crate::rrset::{Rrset, RrsetKey, TtlPolicy};

/// Structured zone document holding records prior to semantic validation and snapshot compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneDocument {
    origin: Name,
    class: RecordClass,
    default_ttl: Option<Ttl>,
    limits: ZoneLimits,
    records: Vec<ResourceRecord>,
}

impl ZoneDocument {
    /// Creates an empty `ZoneDocument` rooted at `origin` with `class` and `limits`.
    #[must_use]
    pub const fn new(origin: Name, class: RecordClass, limits: ZoneLimits) -> Self {
        Self {
            origin,
            class,
            default_ttl: None,
            limits,
            records: Vec::new(),
        }
    }

    /// Returns the zone apex origin domain name.
    #[must_use]
    pub const fn origin(&self) -> &Name {
        &self.origin
    }

    /// Returns the zone record class.
    #[must_use]
    pub const fn class(&self) -> RecordClass {
        self.class
    }

    /// Returns the active `$TTL` default, if set.
    #[must_use]
    pub const fn default_ttl(&self) -> Option<Ttl> {
        self.default_ttl
    }

    /// Sets the active `$TTL` default.
    pub const fn set_default_ttl(&mut self, ttl: Option<Ttl>) {
        self.default_ttl = ttl;
    }

    /// Returns the active [`ZoneLimits`].
    #[must_use]
    pub const fn limits(&self) -> &ZoneLimits {
        &self.limits
    }

    /// Returns all records in insertion order.
    #[must_use]
    pub fn records(&self) -> &[ResourceRecord] {
        &self.records
    }

    /// Returns the number of records in the document.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` when the document holds zero records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Appends `record` after enforcing `max_records`, matching class, and in-zone ownership.
    pub fn push_record(&mut self, record: ResourceRecord) -> Result<(), ZoneError> {
        let next_len =
            self.records
                .len()
                .checked_add(1)
                .ok_or(ZoneError::ResourceLimitExceeded {
                    limit: "max_records",
                })?;
        self.limits.check_records(next_len)?;
        if record.rclass != self.class {
            return Err(ZoneError::ClassMismatch {
                expected: self.class,
                found: record.rclass,
            });
        }
        if !record.name.is_subdomain_of(&self.origin) {
            return Err(ZoneError::OutOfZoneOwner {
                owner: record.name,
                origin: self.origin.clone(),
            });
        }
        self.records.push(record);
        Ok(())
    }

    /// Groups records into canonical [`Rrset`] entries sorted by RFC 4034 owner order.
    pub fn build_rrsets(
        &self,
        ttl_policy: TtlPolicy,
    ) -> Result<BTreeMap<RrsetKey, Rrset>, ZoneError> {
        let mut map: BTreeMap<RrsetKey, Rrset> = BTreeMap::new();
        for record in &self.records {
            let key = RrsetKey::from_record(record);
            if let Some(existing) = map.get_mut(&key) {
                let _ = existing.push(record.clone(), ttl_policy)?;
            } else {
                let next_rrsets =
                    map.len()
                        .checked_add(1)
                        .ok_or(ZoneError::ResourceLimitExceeded {
                            limit: "max_rrsets",
                        })?;
                self.limits.check_rrsets(next_rrsets)?;
                map.insert(key, Rrset::new(record.clone()));
            }
        }
        Ok(map)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr_proto::{RData, RecordType, Serial};

    use super::*;
    use crate::generation::ZoneGeneration;
    use crate::rrset::RrsetInsertOutcome;

    fn a_rr(name: &str, ip: [u8; 4], ttl: u32) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_presentation(name).unwrap(),
            RecordClass::IN,
            Ttl::from_wire(ttl),
            RData::A(Ipv4Addr::from(ip)),
        )
    }

    #[test]
    fn rrset_dedup_case_folding_and_ttl_policies() {
        let mut rrset = Rrset::new(a_rr("WWW.Example.MY.", [192, 0, 2, 1], 300));

        // Duplicate RDATA with lower TTL adjusts TTL and reports Duplicate.
        let dup = rrset
            .push(
                a_rr("www.example.my.", [192, 0, 2, 1], 60),
                TtlPolicy::NormalizeLowest,
            )
            .unwrap();
        assert_eq!(dup, RrsetInsertOutcome::Duplicate { ttl_adjusted: true });
        assert_eq!(rrset.ttl(), Ttl::from_wire(60));
        assert_eq!(rrset.len(), 1);

        // Distinct RDATA with higher TTL keeps lowest TTL (60).
        let ins = rrset
            .push(
                a_rr("www.EXAMPLE.my.", [192, 0, 2, 2], 120),
                TtlPolicy::NormalizeLowest,
            )
            .unwrap();
        assert_eq!(ins, RrsetInsertOutcome::Inserted { ttl_adjusted: true });
        assert_eq!(rrset.ttl(), Ttl::from_wire(60));
        assert_eq!(rrset.len(), 2);
        assert_eq!(rrset.to_records().len(), 2);

        // Strict TTL policy rejects mismatch.
        assert!(matches!(
            rrset.push(
                a_rr("www.example.my.", [192, 0, 2, 3], 300),
                TtlPolicy::Strict
            ),
            Err(ZoneError::TtlMismatch { .. })
        ));

        // Owner, class, and type mismatches rejected.
        assert!(matches!(
            rrset.push(
                a_rr("other.example.my.", [192, 0, 2, 3], 60),
                TtlPolicy::Strict
            ),
            Err(ZoneError::OwnerMismatch { .. })
        ));
        let ch_rr = ResourceRecord::new(
            Name::from_presentation("www.example.my.").unwrap(),
            RecordClass::CH,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(192, 0, 2, 3)),
        );
        assert!(matches!(
            rrset.push(ch_rr, TtlPolicy::Strict),
            Err(ZoneError::ClassMismatch { .. })
        ));
        let ns_rr = ResourceRecord::new(
            Name::from_presentation("www.example.my.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::NS(Name::from_presentation("ns1.example.my.").unwrap()),
        );
        assert!(matches!(
            rrset.push(ns_rr, TtlPolicy::Strict),
            Err(ZoneError::TypeMismatch { .. })
        ));
    }

    #[test]
    fn zone_document_enforces_boundaries_and_canonical_rrset_order() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let limits = ZoneLimits {
            max_records: 3,
            max_rrsets: 2,
            ..ZoneLimits::DEFAULT
        };
        let mut doc = ZoneDocument::new(origin, RecordClass::IN, limits);
        doc.set_default_ttl(Some(Ttl::from_wire(300)));
        assert_eq!(doc.default_ttl(), Some(Ttl::from_wire(300)));

        // Out-of-zone owner rejected.
        assert!(matches!(
            doc.push_record(a_rr("evil.other.my.", [192, 0, 2, 1], 300)),
            Err(ZoneError::OutOfZoneOwner { .. })
        ));
        // Wrong class rejected.
        let ch_rr = ResourceRecord::new(
            Name::from_presentation("a.example.my.").unwrap(),
            RecordClass::CH,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        );
        assert!(matches!(
            doc.push_record(ch_rr),
            Err(ZoneError::ClassMismatch { .. })
        ));

        doc.push_record(a_rr("z.example.my.", [192, 0, 2, 2], 300))
            .unwrap();
        doc.push_record(a_rr("a.example.my.", [192, 0, 2, 1], 300))
            .unwrap();
        doc.push_record(a_rr("A.EXAMPLE.MY.", [192, 0, 2, 3], 60))
            .unwrap();

        // max_records exceeded on 4th record.
        assert!(matches!(
            doc.push_record(a_rr("b.example.my.", [192, 0, 2, 4], 300)),
            Err(ZoneError::ResourceLimitExceeded {
                limit: "max_records"
            })
        ));

        let rrsets = doc.build_rrsets(TtlPolicy::NormalizeLowest).unwrap();
        let keys: Vec<RrsetKey> = rrsets.keys().cloned().collect();
        assert_eq!(keys.len(), 2);
        assert_eq!(
            keys[0].owner,
            Name::from_presentation("a.example.my.").unwrap()
        );
        assert_eq!(keys[0].rtype, RecordType::A);
        assert_eq!(rrsets[&keys[0]].ttl(), Ttl::from_wire(60));
        assert_eq!(rrsets[&keys[0]].len(), 2);
        assert_eq!(
            keys[1].owner,
            Name::from_presentation("z.example.my.").unwrap()
        );
    }

    #[test]
    fn zone_generation_advances_and_rejects_u64_max_overflow() {
        let g0 = ZoneGeneration::new(0, Serial::new(1), 1_700_000_000);
        let g1 = g0.next(Serial::new(2), 1_700_000_060).unwrap();
        assert_eq!(g1.id, 1);
        assert_eq!(g1.serial, Serial::new(2));
        assert_eq!(g1.timestamp_epoch_secs, 1_700_000_060);

        let max_gen = ZoneGeneration::new(u64::MAX, Serial::new(10), 1_700_000_000);
        assert_eq!(max_gen.next(Serial::new(11), 1_700_000_060), None);
    }
}
