//! RFC 9432 DNS catalog zones (`version "2"`) for dynamic secondary zone provisioning.
//!
//! Supports deterministic generation, strict validation and parsing, and diff computation
//! over `<unique-id>.zones.<catalog> PTR <member>` entries without requiring runtime I/O.

use std::collections::BTreeSet;
use std::sync::Arc;

use dnsr_proto::{Name, RData, RecordClass, RecordType, ResourceRecord, Serial, Soa, Ttl, Txt};

use crate::builder::compile_snapshot;
use crate::document::ZoneDocument;
use crate::error::ZoneError;
use crate::generation::ZoneGeneration;
use crate::limits::ZoneLimits;
use crate::snapshot::ZoneSnapshot;
use crate::text_codec::parse_presentation_name_with_origin;

/// RFC 9432 catalog schema version required in `version.<catalog> TXT`.
pub const CATALOG_ZONE_VERSION: &str = "2";

/// One member zone entry inside an RFC 9432 catalog zone.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CatalogMember {
    /// Single-label unique identifier below `zones.<catalog>`.
    pub unique_id: String,
    /// Member zone apex origin domain name.
    pub zone: Name,
}

impl CatalogMember {
    /// Creates a new [`CatalogMember`].
    #[must_use]
    pub fn new(unique_id: impl Into<String>, zone: Name) -> Self {
        Self {
            unique_id: unique_id.into(),
            zone,
        }
    }
}

/// Deterministic difference between two sets of [`CatalogMember`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CatalogDiff {
    /// Members present in the new catalog state but absent from the old state.
    pub added: Vec<CatalogMember>,
    /// Members present in the old catalog state but absent from the new state.
    pub removed: Vec<CatalogMember>,
}

fn catalog_err(message: impl Into<String>) -> ZoneError {
    ZoneError::Parse {
        line: 0,
        column: 0,
        message: message.into(),
    }
}

/// Validates an RFC 9432 single-label `<unique-id>` (ASCII LDH label, `1..=63` bytes).
fn validate_unique_id(id: &str) -> Result<String, ZoneError> {
    if id.is_empty() || id.len() > 63 {
        return Err(catalog_err(format!(
            "catalog unique-id `{id}` must be 1..=63 bytes"
        )));
    }
    let bytes = id.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return Err(catalog_err(format!(
            "catalog unique-id `{id}` must not start or end with '-'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return Err(catalog_err(format!(
            "catalog unique-id `{id}` must contain only ASCII alphanumeric characters or '-'"
        )));
    }
    Ok(id.to_ascii_lowercase())
}

/// Generates an RFC 9432 v2 catalog [`ZoneSnapshot`] rooted at `catalog_origin`.
///
/// Emits apex `SOA`, apex `NS invalid.`, `version.<catalog> TXT "2"`, and one
/// `<unique-id>.zones.<catalog> PTR <member>` record per entry. Rejects invalid or duplicate
/// `unique_id` values and duplicate member zone origins.
pub fn generate_catalog_zone(
    catalog_origin: &Name,
    serial: Serial,
    members: &[CatalogMember],
) -> Result<Arc<ZoneSnapshot>, ZoneError> {
    let invalid_name = Name::from_presentation("invalid.")?;
    let version_owner = parse_presentation_name_with_origin("version", catalog_origin)?;
    let zones_apex = parse_presentation_name_with_origin("zones", catalog_origin)?;
    let zero_ttl = Ttl::from_wire(0);

    let mut doc = ZoneDocument::new(catalog_origin.clone(), RecordClass::IN, ZoneLimits::DEFAULT);
    doc.set_default_ttl(Some(zero_ttl));

    doc.push_record(ResourceRecord::new(
        catalog_origin.clone(),
        RecordClass::IN,
        zero_ttl,
        RData::SOA(Soa {
            mname: invalid_name.clone(),
            rname: invalid_name.clone(),
            serial,
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 0,
        }),
    ))?;
    doc.push_record(ResourceRecord::new(
        catalog_origin.clone(),
        RecordClass::IN,
        zero_ttl,
        RData::NS(invalid_name),
    ))?;

    let version_txt = Txt::from_wire(&[1, b'2'])?;
    doc.push_record(ResourceRecord::new(
        version_owner,
        RecordClass::IN,
        zero_ttl,
        RData::TXT(version_txt),
    ))?;

    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_zones: BTreeSet<Name> = BTreeSet::new();

    for member in members {
        let norm_id = validate_unique_id(&member.unique_id)?;
        if member.zone.is_root() {
            return Err(catalog_err(format!(
                "catalog member `{norm_id}` cannot reference root zone `.`"
            )));
        }
        if !seen_ids.insert(norm_id.clone()) {
            return Err(catalog_err(format!(
                "duplicate catalog unique-id `{norm_id}`"
            )));
        }
        if !seen_zones.insert(member.zone.clone()) {
            return Err(catalog_err(format!(
                "duplicate catalog member zone `{}`",
                member.zone
            )));
        }
        let owner = parse_presentation_name_with_origin(&norm_id, &zones_apex)?;
        doc.push_record(ResourceRecord::new(
            owner,
            RecordClass::IN,
            zero_ttl,
            RData::PTR(member.zone.clone()),
        ))?;
    }

    compile_snapshot(&doc, ZoneGeneration::new(0, serial, 0), ZoneLimits::DEFAULT)
}

/// Validates and extracts [`CatalogMember`] entries from an RFC 9432 v2 catalog [`ZoneSnapshot`].
///
/// Requires `version.<catalog> TXT` to equal `"2"` exactly, extracts single-label
/// `<unique-id>.zones.<catalog> PTR <member>` entries, and rejects malformed owners, multiple
/// PTR targets per `unique-id`, duplicate `unique-id` values, or duplicate member targets.
pub fn parse_catalog_members(snapshot: &ZoneSnapshot) -> Result<Vec<CatalogMember>, ZoneError> {
    let origin = snapshot.origin();
    let version_owner = parse_presentation_name_with_origin("version", origin)?;
    let zones_apex = parse_presentation_name_with_origin("zones", origin)?;
    let zones_apex_ref = zones_apex.as_name_ref();
    let expected_labels = zones_apex.label_count().saturating_add(1);

    let version_node = snapshot
        .find_node(&version_owner)
        .ok_or_else(|| catalog_err("missing catalog version TXT record"))?;
    let version_rrset = version_node
        .rrsets
        .iter()
        .find(|r| r.rtype() == RecordType::TXT)
        .ok_or_else(|| catalog_err("missing catalog version TXT record"))?;
    if version_rrset.len() != 1 {
        return Err(catalog_err(
            "catalog version TXT RRset must contain exactly one record",
        ));
    }
    let Some(RData::TXT(version_txt)) = version_rrset.rdata().first() else {
        return Err(catalog_err("catalog version record is not valid TXT"));
    };
    let chunks: Vec<&[u8]> = version_txt.iter().collect();
    if chunks.len() != 1 || chunks.first().copied() != Some(CATALOG_ZONE_VERSION.as_bytes()) {
        return Err(catalog_err(format!(
            "unsupported catalog zone version (expected \"{CATALOG_ZONE_VERSION}\")"
        )));
    }

    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_zones: BTreeSet<Name> = BTreeSet::new();
    let mut members: Vec<CatalogMember> = Vec::new();

    for node in snapshot.nodes() {
        let owner_ref = node.owner.as_name_ref();
        if owner_ref == zones_apex_ref || !owner_ref.is_subdomain_of(zones_apex_ref) {
            continue;
        }
        let Some(ptr_rrset) = node.rrsets.iter().find(|r| r.rtype() == RecordType::PTR) else {
            continue;
        };
        if node.owner.label_count() != expected_labels {
            return Err(catalog_err(format!(
                "catalog PTR owner `{}` must be a single label below `{zones_apex}`",
                node.owner
            )));
        }
        if ptr_rrset.len() != 1 {
            return Err(catalog_err(format!(
                "catalog member `{}` must have exactly one PTR target",
                node.owner
            )));
        }
        let first_label = owner_ref
            .labels()
            .next()
            .ok_or_else(|| catalog_err("empty catalog member owner"))?;
        let raw_id = std::str::from_utf8(first_label.as_bytes())
            .map_err(|_| catalog_err("catalog unique-id must be valid ASCII"))?;
        let norm_id = validate_unique_id(raw_id)?;

        let Some(RData::PTR(target)) = ptr_rrset.rdata().first() else {
            return Err(catalog_err(format!(
                "catalog member `{norm_id}` PTR target is malformed"
            )));
        };
        if target.is_root() {
            return Err(catalog_err(format!(
                "catalog member `{norm_id}` cannot point to root zone `.`"
            )));
        }
        if !seen_ids.insert(norm_id.clone()) {
            return Err(catalog_err(format!(
                "duplicate catalog unique-id `{norm_id}`"
            )));
        }
        if !seen_zones.insert(target.clone()) {
            return Err(catalog_err(format!(
                "duplicate catalog member zone `{target}`"
            )));
        }
        members.push(CatalogMember {
            unique_id: norm_id,
            zone: target.clone(),
        });
    }

    members.sort_by(|a, b| a.unique_id.cmp(&b.unique_id));
    Ok(members)
}

/// Computes deterministic additions and removals between `old` and `new` catalog member lists.
///
/// Comparisons normalize `unique_id` to lowercase ASCII and use case-insensitive [`Name`] equality
/// for member origins.
#[must_use]
pub fn diff_catalog_members(old: &[CatalogMember], new: &[CatalogMember]) -> CatalogDiff {
    let normalize = |m: &CatalogMember| (m.unique_id.to_ascii_lowercase(), m.zone.clone());
    let old_set: BTreeSet<(String, Name)> = old.iter().map(normalize).collect();
    let new_set: BTreeSet<(String, Name)> = new.iter().map(normalize).collect();

    let mut added: Vec<CatalogMember> = new_set
        .difference(&old_set)
        .map(|(id, zone)| CatalogMember {
            unique_id: id.clone(),
            zone: zone.clone(),
        })
        .collect();
    let mut removed: Vec<CatalogMember> = old_set
        .difference(&new_set)
        .map(|(id, zone)| CatalogMember {
            unique_id: id.clone(),
            zone: zone.clone(),
        })
        .collect();

    added.sort();
    removed.sort();
    CatalogDiff { added, removed }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(s: &str) -> Name {
        Name::from_presentation(s).unwrap()
    }

    #[test]
    fn catalog_zone_generate_parse_and_diff_round_trip() {
        let origin = name("catalog.example.");
        let v1 = vec![
            CatalogMember::new("alpha", name("one.example.")),
            CatalogMember::new("beta", name("two.example.")),
        ];
        let snap = generate_catalog_zone(&origin, Serial::new(10), &v1).unwrap();
        let parsed = parse_catalog_members(&snap).unwrap();
        assert_eq!(parsed, v1);

        let v2 = vec![
            CatalogMember::new("beta", name("two.example.")),
            CatalogMember::new("gamma", name("three.example.")),
        ];
        let diff = diff_catalog_members(&parsed, &v2);
        assert_eq!(
            diff.added,
            vec![CatalogMember::new("gamma", name("three.example."))]
        );
        assert_eq!(
            diff.removed,
            vec![CatalogMember::new("alpha", name("one.example."))]
        );
    }

    #[test]
    fn catalog_zone_rejects_bad_version_missing_version_and_duplicates() {
        let origin = name("catalog.example.");
        let zero = Ttl::from_wire(0);

        // Wrong version ("1")
        let mut bad_doc = ZoneDocument::new(origin.clone(), RecordClass::IN, ZoneLimits::DEFAULT);
        bad_doc
            .push_record(ResourceRecord::new(
                origin.clone(),
                RecordClass::IN,
                zero,
                RData::SOA(Soa {
                    mname: name("invalid."),
                    rname: name("invalid."),
                    serial: Serial::new(1),
                    refresh: 3600,
                    retry: 600,
                    expire: 604_800,
                    minimum: 0,
                }),
            ))
            .unwrap();
        bad_doc
            .push_record(ResourceRecord::new(
                origin.clone(),
                RecordClass::IN,
                zero,
                RData::NS(name("invalid.")),
            ))
            .unwrap();
        bad_doc
            .push_record(ResourceRecord::new(
                name("version.catalog.example."),
                RecordClass::IN,
                zero,
                RData::TXT(Txt::from_wire(&[1, b'1']).unwrap()),
            ))
            .unwrap();
        let bad_snap = compile_snapshot(
            &bad_doc,
            ZoneGeneration::new(0, Serial::new(1), 0),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(parse_catalog_members(&bad_snap).is_err());

        // Missing version record
        let mut no_ver_doc =
            ZoneDocument::new(origin.clone(), RecordClass::IN, ZoneLimits::DEFAULT);
        no_ver_doc
            .push_record(ResourceRecord::new(
                origin.clone(),
                RecordClass::IN,
                zero,
                RData::SOA(Soa {
                    mname: name("invalid."),
                    rname: name("invalid."),
                    serial: Serial::new(1),
                    refresh: 3600,
                    retry: 600,
                    expire: 604_800,
                    minimum: 0,
                }),
            ))
            .unwrap();
        no_ver_doc
            .push_record(ResourceRecord::new(
                origin.clone(),
                RecordClass::IN,
                zero,
                RData::NS(name("invalid.")),
            ))
            .unwrap();
        let no_ver_snap = compile_snapshot(
            &no_ver_doc,
            ZoneGeneration::new(0, Serial::new(1), 0),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(parse_catalog_members(&no_ver_snap).is_err());

        // Duplicate unique_id
        let dup_id = vec![
            CatalogMember::new("dup", name("a.example.")),
            CatalogMember::new("DUP", name("b.example.")),
        ];
        assert!(generate_catalog_zone(&origin, Serial::new(2), &dup_id).is_err());

        // Duplicate member zone
        let dup_zone = vec![
            CatalogMember::new("id1", name("same.example.")),
            CatalogMember::new("id2", name("SAME.example.")),
        ];
        assert!(generate_catalog_zone(&origin, Serial::new(2), &dup_zone).is_err());

        // Malformed unique_id
        let bad_id = vec![CatalogMember::new("-bad", name("a.example."))];
        assert!(generate_catalog_zone(&origin, Serial::new(2), &bad_id).is_err());

        // Multi-label PTR under zones.<catalog>
        let mut deep_doc = ZoneDocument::new(origin.clone(), RecordClass::IN, ZoneLimits::DEFAULT);
        deep_doc
            .push_record(ResourceRecord::new(
                origin.clone(),
                RecordClass::IN,
                zero,
                RData::SOA(Soa {
                    mname: name("invalid."),
                    rname: name("invalid."),
                    serial: Serial::new(1),
                    refresh: 3600,
                    retry: 600,
                    expire: 604_800,
                    minimum: 0,
                }),
            ))
            .unwrap();
        deep_doc
            .push_record(ResourceRecord::new(
                origin,
                RecordClass::IN,
                zero,
                RData::NS(name("invalid.")),
            ))
            .unwrap();
        deep_doc
            .push_record(ResourceRecord::new(
                name("version.catalog.example."),
                RecordClass::IN,
                zero,
                RData::TXT(Txt::from_wire(&[1, b'2']).unwrap()),
            ))
            .unwrap();
        deep_doc
            .push_record(ResourceRecord::new(
                name("sub.id1.zones.catalog.example."),
                RecordClass::IN,
                zero,
                RData::PTR(name("deep.example.")),
            ))
            .unwrap();
        let deep_snap = compile_snapshot(
            &deep_doc,
            ZoneGeneration::new(0, Serial::new(1), 0),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(parse_catalog_members(&deep_snap).is_err());
    }
}
