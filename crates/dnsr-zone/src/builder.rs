//! Compiler transforming a validated [`ZoneDocument`] into an immutable [`ZoneSnapshot`].

use std::collections::BTreeMap;
use std::sync::Arc;

use dnsr_proto::{Name, RecordType};

use crate::document::ZoneDocument;
use crate::error::ZoneError;
use crate::generation::ZoneGeneration;
use crate::limits::ZoneLimits;
use crate::rrset::{Rrset, TtlPolicy};
use crate::snapshot::{ZoneNode, ZoneSnapshot};
use crate::validate::validate_zone;

/// Validates `doc` under `limits` and compiles it into an immutable [`ZoneSnapshot`].
///
/// Materializes empty non-terminals between `doc.origin()` and every record owner, marks
/// delegation cuts strictly below the apex, and sorts nodes in canonical RFC 4034 order.
pub fn compile_snapshot(
    doc: &ZoneDocument,
    generation: ZoneGeneration,
    limits: ZoneLimits,
) -> Result<Arc<ZoneSnapshot>, ZoneError> {
    let validation = validate_zone(doc, limits);
    if !validation.is_valid() {
        return Err(ZoneError::ValidationFailed(Box::new(validation)));
    }

    let rrsets_map = doc.build_rrsets(TtlPolicy::NormalizeLowest)?;
    limits.check_rrsets(rrsets_map.len())?;

    let origin = doc.origin();
    let origin_ref = origin.as_name_ref();

    let mut by_owner: BTreeMap<Name, Vec<Rrset>> = BTreeMap::new();
    let mut apex_soa: Option<Rrset> = None;

    for (key, rrset) in rrsets_map {
        if key.owner == *origin && key.rtype == RecordType::SOA {
            apex_soa = Some(rrset.clone());
        }
        by_owner.entry(key.owner).or_default().push(rrset);
    }

    let Some(soa) = apex_soa else {
        return Err(ZoneError::ValidationFailed(Box::new(validation)));
    };

    // Materialize empty non-terminals strictly between apex origin and every owner.
    let owners: Vec<Name> = by_owner.keys().cloned().collect();
    for owner in owners {
        let mut cursor = owner.parent();
        while let Some(ancestor) = cursor {
            if ancestor == origin_ref || !ancestor.is_subdomain_of(origin_ref) {
                break;
            }
            by_owner.entry(ancestor.to_owned_name()).or_default();
            cursor = ancestor.parent();
        }
    }
    by_owner.entry(origin.clone()).or_default();

    let mut nodes: Vec<ZoneNode> = Vec::with_capacity(by_owner.len());
    let mut rrset_count: usize = 0;

    for (owner, mut rrsets) in by_owner {
        let is_empty_non_terminal = rrsets.is_empty();
        rrsets.sort_by_key(|r| (r.rclass(), r.rtype()));
        let is_delegation = owner != *origin && rrsets.iter().any(|r| r.rtype() == RecordType::NS);
        rrset_count = rrset_count.saturating_add(rrsets.len());
        nodes.push(ZoneNode {
            owner,
            is_empty_non_terminal,
            is_delegation,
            rrsets,
        });
    }

    Ok(Arc::new(ZoneSnapshot::new(
        origin.clone(),
        doc.class(),
        generation,
        soa,
        nodes,
        rrset_count,
    )))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use dnsr_proto::{RecordClass, Serial};

    use super::*;
    use crate::parser::parse_zone;
    use crate::snapshot::LookupOutcome;

    fn name(s: &str) -> Name {
        Name::from_presentation(s).unwrap()
    }

    fn gen0() -> ZoneGeneration {
        ZoneGeneration::new(0, Serial::new(2026123101), 1_700_000_000)
    }

    fn compile(src: &str) -> Arc<ZoneSnapshot> {
        let doc = parse_zone(
            src,
            &name("example.my."),
            RecordClass::IN,
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        compile_snapshot(&doc, gen0(), ZoneLimits::DEFAULT).unwrap()
    }

    #[test]
    fn rfc4592_wildcard_ent_literal_and_cname_semantics() {
        let src = "\
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
*.example.my. IN TXT \"wild-txt\"
*.example.my. IN RRSIG TXT 13 2 300 20261231235959 20260101000000 12345 example.my. AQIDBA==
b.example.my. IN TXT \"explicit\"
sub.ent.example.my. IN A 192.0.2.2
sub.*.wc-ent.example.my. IN A 192.0.2.3
*.wc-ent.example.my. IN RRSIG A 13 3 300 20261231235959 20260101000000 12345 example.my. BQYHCA==
*.cwild.example.my. IN CNAME target.example.net.
";
        let snap = compile(src);

        // Wildcard matches single and multi-label names with owner rewritten to qname.
        let q1 = name("a.example.my.");
        match snap.lookup(&q1, RecordType::TXT) {
            LookupOutcome::Wildcard {
                source_of_synthesis,
                synthesized,
                rrsig,
            } => {
                assert_eq!(source_of_synthesis, name("*.example.my."));
                assert_eq!(synthesized.owner(), &q1);
                assert_eq!(rrsig.unwrap().owner(), &q1);
            }
            other => panic!("expected Wildcard, got {other:?}"),
        }
        assert!(matches!(
            snap.lookup(&name("x.y.example.my."), RecordType::TXT),
            LookupOutcome::Wildcard { .. }
        ));

        // Wildcard exists but lacks requested type -> WildcardNoData.
        assert!(matches!(
            snap.lookup(&name("a.example.my."), RecordType::MX),
            LookupOutcome::WildcardNoData { .. }
        ));

        // Explicit node bypasses wildcard; wrong type returns NoData.
        assert!(matches!(
            snap.lookup(&name("b.example.my."), RecordType::TXT),
            LookupOutcome::Exact { .. }
        ));
        assert!(matches!(
            snap.lookup(&name("b.example.my."), RecordType::MX),
            LookupOutcome::NoData { .. }
        ));

        // Subdomain under explicit node suppresses *.example.my. -> NxDomain.
        assert!(matches!(
            snap.lookup(&name("a.b.example.my."), RecordType::TXT),
            LookupOutcome::NxDomain { .. }
        ));

        // ENT returns NoData and suppresses *.example.my. for descendants.
        let ent = name("ent.example.my.");
        assert!(snap.find_node(&ent).unwrap().is_empty_non_terminal);
        assert!(matches!(
            snap.lookup(&ent, RecordType::A),
            LookupOutcome::NoData { .. }
        ));
        assert!(matches!(
            snap.lookup(&name("other.ent.example.my."), RecordType::TXT),
            LookupOutcome::NxDomain { .. }
        ));

        // RFC 4592 §2.2.2: sub.*.wc-ent.example.my. turns *.wc-ent.example.my. into a matching
        // node that has no A RRset (only RRSIG) -> WildcardNoData.
        assert!(matches!(
            snap.lookup(&name("foo.wc-ent.example.my."), RecordType::A),
            LookupOutcome::WildcardNoData {
                source_of_synthesis,
                ..
            } if source_of_synthesis == name("*.wc-ent.example.my.")
        ));

        // Pure wildcard ENT (no RRsets on *.pure.example.my.).
        let pure_src = "\
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
sub.*.pure.example.my. IN A 192.0.2.9
";
        let pure_snap = compile(pure_src);
        assert!(
            pure_snap
                .find_node(&name("*.pure.example.my."))
                .unwrap()
                .is_empty_non_terminal
        );
        assert!(matches!(
            pure_snap.lookup(&name("foo.pure.example.my."), RecordType::A),
            LookupOutcome::WildcardNoData {
                source_of_synthesis,
                ..
            } if source_of_synthesis == name("*.pure.example.my.")
        ));

        // Literal query for *.example.my. hits Exact (not Wildcard).
        assert!(matches!(
            snap.lookup(&name("*.example.my."), RecordType::TXT),
            LookupOutcome::Exact { .. }
        ));

        // Wildcard CNAME rewrites owner to qname.
        let qc = name("foo.cwild.example.my.");
        match snap.lookup(&qc, RecordType::A) {
            LookupOutcome::WildcardCname {
                source_of_synthesis,
                synthesized,
                ..
            } => {
                assert_eq!(source_of_synthesis, name("*.cwild.example.my."));
                assert_eq!(synthesized.owner(), &qc);
            }
            other => panic!("expected WildcardCname, got {other:?}"),
        }

        // Out-of-zone lookup.
        assert_eq!(
            snap.lookup(&name("example.org."), RecordType::A),
            LookupOutcome::OutOfZone
        );
    }

    #[test]
    fn rfc9471_glue_ds_at_cut_occlusion_and_dname_semantics() {
        let src = "\
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
sub IN NS ns1.sub.example.my.
sub IN NS ns1.sib.example.my.
sub IN NS ns1.external.org.
sub IN DS 12345 13 2 DEADBEEF
ns1.sub IN A 198.51.100.1
ns1.sub IN AAAA 2001:db8::1
hidden.sub IN TXT \"shadowed\"
sib IN NS ns1.sib.example.my.
ns1.sib IN A 203.0.113.1
unsigned-cut IN NS ns1.external.org.
alias IN CNAME ns1.example.my.
alias IN RRSIG CNAME 13 2 300 20261231235959 20260101000000 12345 example.my. AQIDBA==
moved IN DNAME target.example.net.
";
        let snap = compile(src);

        // Referral includes DS, in-domain A/AAAA, sibling A, and excludes external NS.
        match snap.lookup(&name("www.sub.example.my."), RecordType::A) {
            LookupOutcome::Delegation(ref_data) => {
                assert_eq!(ref_data.zone_cut, name("sub.example.my."));
                assert!(ref_data.ds.is_some());
                assert_eq!(ref_data.glue.len(), 3);
                assert!(ref_data.glue.iter().any(
                    |g| g.owner() == &name("ns1.sub.example.my.") && g.rtype() == RecordType::A
                ));
                assert!(
                    ref_data
                        .glue
                        .iter()
                        .any(|g| g.owner() == &name("ns1.sub.example.my.")
                            && g.rtype() == RecordType::AAAA)
                );
                assert!(ref_data.glue.iter().any(
                    |g| g.owner() == &name("ns1.sib.example.my.") && g.rtype() == RecordType::A
                ));
            }
            other => panic!("expected Delegation, got {other:?}"),
        }

        // Occluded record below delegation cut is shadowed by Delegation.
        assert!(matches!(
            snap.lookup(&name("hidden.sub.example.my."), RecordType::TXT),
            LookupOutcome::Delegation(_)
        ));

        // RFC 4035 §3.1.4.1: DS at delegation cut answered authoritatively (Exact or NoData).
        assert!(matches!(
            snap.lookup(&name("sub.example.my."), RecordType::DS),
            LookupOutcome::Exact { .. }
        ));
        assert!(matches!(
            snap.lookup(&name("unsigned-cut.example.my."), RecordType::DS),
            LookupOutcome::NoData { .. }
        ));
        assert!(matches!(
            snap.lookup(&name("sub.example.my."), RecordType::A),
            LookupOutcome::Delegation(_)
        ));

        // DNAME matches descendants, not exact owner.
        assert!(matches!(
            snap.lookup(&name("child.moved.example.my."), RecordType::A),
            LookupOutcome::Dname { owner, .. } if owner == name("moved.example.my.")
        ));
        assert!(matches!(
            snap.lookup(&name("moved.example.my."), RecordType::DNAME),
            LookupOutcome::Exact { .. }
        ));

        // CNAME returned for non-CNAME/non-RRSIG query; Exact for CNAME and RRSIG.
        assert!(matches!(
            snap.lookup(&name("alias.example.my."), RecordType::A),
            LookupOutcome::Cname { rrsig: Some(_), .. }
        ));
        assert!(matches!(
            snap.lookup(&name("alias.example.my."), RecordType::CNAME),
            LookupOutcome::Exact { rrsig: Some(_), .. }
        ));
        assert!(matches!(
            snap.lookup(&name("alias.example.my."), RecordType::RRSIG),
            LookupOutcome::Exact { rrsig: None, .. }
        ));
    }

    #[test]
    fn compile_snapshot_rejects_invalid_zone() {
        let empty = ZoneDocument::new(name("example.my."), RecordClass::IN, ZoneLimits::DEFAULT);
        assert!(matches!(
            compile_snapshot(&empty, gen0(), ZoneLimits::DEFAULT),
            Err(ZoneError::ValidationFailed(_))
        ));
    }
}
