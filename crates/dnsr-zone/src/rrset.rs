//! Canonical DNS RRset representation enforcing RFC 2181 section 5.2 invariants.

use dnsr_proto::{Name, RData, RecordClass, RecordType, ResourceRecord, Ttl};

use crate::error::ZoneError;

/// Canonical grouping key for an RRset (`owner`, `rclass`, `rtype`).
///
/// Equality and hashing are ASCII case-insensitive (inherited from [`Name`]), while ordering
/// follows RFC 4034 section 6.1 canonical domain order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RrsetKey {
    /// Owner domain name.
    pub owner: Name,
    /// Record class.
    pub rclass: RecordClass,
    /// Record type.
    pub rtype: RecordType,
}

impl RrsetKey {
    /// Creates a new `RrsetKey`.
    #[must_use]
    pub const fn new(owner: Name, rclass: RecordClass, rtype: RecordType) -> Self {
        Self {
            owner,
            rclass,
            rtype,
        }
    }

    /// Derives the canonical RRset key for `record`.
    #[must_use]
    pub fn from_record(record: &ResourceRecord) -> Self {
        Self {
            owner: record.name.clone(),
            rclass: record.rclass,
            rtype: record.rtype(),
        }
    }
}

/// TTL consistency policy applied when merging records into an [`Rrset`] (RFC 2181 section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TtlPolicy {
    /// Normalize all records in the RRset to the lowest TTL encountered.
    #[default]
    NormalizeLowest,
    /// Reject any record whose TTL differs from the existing RRset TTL.
    Strict,
}

/// Outcome of inserting a [`ResourceRecord`] into an [`Rrset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RrsetInsertOutcome {
    /// The record's RDATA was appended to the RRset.
    Inserted {
        /// `true` when the incoming or existing TTL differed and was normalized.
        ttl_adjusted: bool,
    },
    /// Identical RDATA was already present and deduplicated.
    Duplicate {
        /// `true` when the incoming or existing TTL differed and was normalized.
        ttl_adjusted: bool,
    },
}

/// Grouped DNS resource record set sharing `(owner, rclass, rtype)` and a single TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrset {
    key: RrsetKey,
    ttl: Ttl,
    rdata: Vec<RData>,
}

impl Rrset {
    /// Initializes an `Rrset` containing a single initial record.
    #[must_use]
    pub fn new(record: ResourceRecord) -> Self {
        let key = RrsetKey::from_record(&record);
        let ttl = record.ttl;
        Self {
            key,
            ttl,
            rdata: vec![record.rdata],
        }
    }

    /// Returns the canonical [`RrsetKey`].
    #[must_use]
    pub const fn key(&self) -> &RrsetKey {
        &self.key
    }

    /// Returns the owner domain name.
    #[must_use]
    pub const fn owner(&self) -> &Name {
        &self.key.owner
    }

    /// Returns the record class.
    #[must_use]
    pub const fn rclass(&self) -> RecordClass {
        self.key.rclass
    }

    /// Returns the record type.
    #[must_use]
    pub const fn rtype(&self) -> RecordType {
        self.key.rtype
    }

    /// Returns the normalized RRset TTL.
    #[must_use]
    pub const fn ttl(&self) -> Ttl {
        self.ttl
    }

    /// Returns the deduplicated RDATA payloads belonging to this RRset.
    #[must_use]
    pub fn rdata(&self) -> &[RData] {
        &self.rdata
    }

    /// Returns the number of distinct RDATA values in this RRset.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rdata.len()
    }

    /// Returns `true` when the RRset holds zero RDATA values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rdata.is_empty()
    }

    /// Merges `record` into this RRset under `ttl_policy`, enforcing owner/class/type identity
    /// and deduplicating identical RDATA values.
    pub fn push(
        &mut self,
        record: ResourceRecord,
        ttl_policy: TtlPolicy,
    ) -> Result<RrsetInsertOutcome, ZoneError> {
        if record.name != self.key.owner {
            return Err(ZoneError::OwnerMismatch {
                expected: self.key.owner.clone(),
                found: record.name,
            });
        }
        if record.rclass != self.key.rclass {
            return Err(ZoneError::ClassMismatch {
                expected: self.key.rclass,
                found: record.rclass,
            });
        }
        let found_type = record.rtype();
        if found_type != self.key.rtype {
            return Err(ZoneError::TypeMismatch {
                expected: self.key.rtype,
                found: found_type,
            });
        }

        let ttl_adjusted = if record.ttl != self.ttl {
            match ttl_policy {
                TtlPolicy::Strict => {
                    return Err(ZoneError::TtlMismatch {
                        owner: self.key.owner.clone(),
                        rtype: self.key.rtype,
                        existing: self.ttl,
                        found: record.ttl,
                    });
                }
                TtlPolicy::NormalizeLowest => {
                    if record.ttl < self.ttl {
                        self.ttl = record.ttl;
                    }
                    true
                }
            }
        } else {
            false
        };

        if self.rdata.iter().any(|existing| existing == &record.rdata) {
            return Ok(RrsetInsertOutcome::Duplicate { ttl_adjusted });
        }
        self.rdata.push(record.rdata);
        Ok(RrsetInsertOutcome::Inserted { ttl_adjusted })
    }

    /// Expands this RRset back into individual [`ResourceRecord`] instances sharing `self.ttl`.
    #[must_use]
    pub fn to_records(&self) -> Vec<ResourceRecord> {
        self.rdata
            .iter()
            .cloned()
            .map(|data| {
                ResourceRecord::new(self.key.owner.clone(), self.key.rclass, self.ttl, data)
            })
            .collect()
    }
}
