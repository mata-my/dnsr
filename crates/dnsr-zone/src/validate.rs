//! Semantic zone validation and bounded structured diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use dnsr_proto::{Name, NameRef, RData, RecordType};

use crate::document::ZoneDocument;
use crate::limits::ZoneLimits;
use crate::rrset::{Rrset, RrsetInsertOutcome, RrsetKey, TtlPolicy};

/// Maximum recommended SOA negative-caching `MINIMUM` interval in seconds (1 day).
const MAX_RECOMMENDED_SOA_MINIMUM: u32 = 86_400;

/// Severity level of a [`ZoneDiagnostic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticSeverity {
    /// Non-fatal issue; the zone remains usable.
    Warning,
    /// Fatal semantic violation; the zone must not be published.
    Error,
}

impl fmt::Display for DiagnosticSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Warning => f.write_str("warning"),
            Self::Error => f.write_str("error"),
        }
    }
}

/// Machine-readable identifier for a zone validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagnosticCode {
    /// Zone apex has no `SOA` record.
    MissingApexSoa,
    /// Zone apex has more than one `SOA` record.
    MultipleApexSoa,
    /// Zone apex has no `NS` record.
    MissingApexNs,
    /// Zone apex owns a `CNAME` record (forbidden by RFC 1034 section 3.6.2 / RFC 2181).
    ApexCnameForbidden,
    /// Owner has multiple `CNAME` records or mixes `CNAME` with forbidden RRtypes.
    CnameCoexistence,
    /// Owner has more than one `DNAME` record (RFC 6672 section 2.4).
    DnameSingleton,
    /// Record lies strictly beneath a `DNAME` owner (RFC 6672 section 2.4).
    DnameHasDescendants,
    /// Authoritative record is shadowed at or beneath a delegation zone cut.
    OccludedRecord,
    /// Records belonging to the same RRset had differing TTLs (RFC 2181 section 5.2).
    TtlInconsistency,
    /// `SOA` timer intervals violate standard operational sanity guidelines.
    SoaTimerSanity,
    /// Wildcard owner name owns an `NS` delegation record.
    WildcardWithNs,
    /// Distinct RRset count exceeded [`ZoneLimits::max_rrsets`].
    RrsetLimitExceeded,
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::MissingApexSoa => "missing_apex_soa",
            Self::MultipleApexSoa => "multiple_apex_soa",
            Self::MissingApexNs => "missing_apex_ns",
            Self::ApexCnameForbidden => "apex_cname_forbidden",
            Self::CnameCoexistence => "cname_coexistence",
            Self::DnameSingleton => "dname_singleton",
            Self::DnameHasDescendants => "dname_has_descendants",
            Self::OccludedRecord => "occluded_record",
            Self::TtlInconsistency => "ttl_inconsistency",
            Self::SoaTimerSanity => "soa_timer_sanity",
            Self::WildcardWithNs => "wildcard_with_ns",
            Self::RrsetLimitExceeded => "rrset_limit_exceeded",
        };
        f.write_str(name)
    }
}

/// Structured finding produced by [`validate_zone`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneDiagnostic {
    /// Finding severity (`Warning` or `Error`).
    pub severity: DiagnosticSeverity,
    /// Stable machine-readable diagnostic code.
    pub code: DiagnosticCode,
    /// Associated owner domain name, when applicable.
    pub owner: Option<Name>,
    /// Human-readable diagnostic explanation.
    pub message: String,
}

/// Result of running [`validate_zone`] on a [`ZoneDocument`].
///
/// Tracks `has_error` independently of [`ZoneLimits::max_diagnostics`] so an error occurring
/// after diagnostic truncation still marks [`Self::is_valid`] as `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneValidation {
    diagnostics: Vec<ZoneDiagnostic>,
    truncated: bool,
    has_error: bool,
}

impl ZoneValidation {
    /// Creates an empty validation report.
    const fn new() -> Self {
        Self {
            diagnostics: Vec::new(),
            truncated: false,
            has_error: false,
        }
    }

    /// Returns `true` when zero `Error` diagnostics were encountered (even if truncated).
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        !self.has_error
    }

    /// Returns `true` when additional diagnostics were dropped due to `max_diagnostics`.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Returns all retained diagnostics in emission order.
    #[must_use]
    pub fn diagnostics(&self) -> &[ZoneDiagnostic] {
        &self.diagnostics
    }

    /// Iterates over retained `Error` diagnostics.
    pub fn errors(&self) -> impl Iterator<Item = &ZoneDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
    }

    /// Iterates over retained `Warning` diagnostics.
    pub fn warnings(&self) -> impl Iterator<Item = &ZoneDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
    }

    fn push(
        &mut self,
        limits: ZoneLimits,
        severity: DiagnosticSeverity,
        code: DiagnosticCode,
        owner: Option<Name>,
        message: impl Into<String>,
    ) {
        if severity == DiagnosticSeverity::Error {
            self.has_error = true;
        }
        let next_len = self.diagnostics.len().saturating_add(1);
        if limits.check_diagnostics(next_len).is_err() {
            self.truncated = true;
            return;
        }
        self.diagnostics.push(ZoneDiagnostic {
            severity,
            code,
            owner,
            message: message.into(),
        });
    }
}

/// Validates semantic DNS invariants for `doc` and returns bounded diagnostics under `limits`.
///
/// Checks apex `SOA`/`NS`/`CNAME`, `SOA` timer sanity, RFC 2181 section 5.2 RRset TTL
/// consistency, `CNAME` coexistence, `DNAME` singleton and descendant rules, wildcard `NS`
/// delegation, and zone-cut record occlusion.
#[must_use]
pub fn validate_zone(doc: &ZoneDocument, limits: ZoneLimits) -> ZoneValidation {
    let mut report = ZoneValidation::new();
    let rrsets = build_rrsets_with_diagnostics(doc, limits, &mut report);

    let mut by_owner: BTreeMap<&Name, BTreeMap<RecordType, &Rrset>> = BTreeMap::new();
    for (key, rrset) in &rrsets {
        by_owner
            .entry(&key.owner)
            .or_default()
            .insert(key.rtype, rrset);
    }

    let origin = doc.origin();
    check_apex(origin, by_owner.get(origin), limits, &mut report);
    check_cname_coexistence(&by_owner, limits, &mut report);
    check_dname_rules(&by_owner, limits, &mut report);
    check_delegations_and_occlusion(origin, &by_owner, limits, &mut report);

    report
}

fn build_rrsets_with_diagnostics(
    doc: &ZoneDocument,
    limits: ZoneLimits,
    report: &mut ZoneValidation,
) -> BTreeMap<RrsetKey, Rrset> {
    let mut map: BTreeMap<RrsetKey, Rrset> = BTreeMap::new();
    let mut ttl_warned: BTreeSet<RrsetKey> = BTreeSet::new();

    for record in doc.records() {
        let key = RrsetKey::from_record(record);
        if let Some(existing) = map.get_mut(&key) {
            if let Ok(outcome) = existing.push(record.clone(), TtlPolicy::NormalizeLowest) {
                let adjusted = matches!(
                    outcome,
                    RrsetInsertOutcome::Inserted { ttl_adjusted: true }
                        | RrsetInsertOutcome::Duplicate { ttl_adjusted: true }
                );
                if adjusted && ttl_warned.insert(key.clone()) {
                    report.push(
                        limits,
                        DiagnosticSeverity::Warning,
                        DiagnosticCode::TtlInconsistency,
                        Some(key.owner.clone()),
                        format!(
                            "RRset {} {} contains mixed TTLs; normalized to lowest TTL {}",
                            key.owner,
                            key.rtype,
                            existing.ttl()
                        ),
                    );
                }
            }
        } else {
            let next_count = map.len().saturating_add(1);
            if limits.check_rrsets(next_count).is_err() {
                report.push(
                    limits,
                    DiagnosticSeverity::Error,
                    DiagnosticCode::RrsetLimitExceeded,
                    Some(key.owner),
                    format!(
                        "distinct RRset count exceeds max_rrsets ({})",
                        limits.max_rrsets
                    ),
                );
                break;
            }
            map.insert(key, Rrset::new(record.clone()));
        }
    }

    map
}

fn check_apex(
    origin: &Name,
    apex: Option<&BTreeMap<RecordType, &Rrset>>,
    limits: ZoneLimits,
    report: &mut ZoneValidation,
) {
    match apex.and_then(|types| types.get(&RecordType::SOA)) {
        None => {
            report.push(
                limits,
                DiagnosticSeverity::Error,
                DiagnosticCode::MissingApexSoa,
                Some(origin.clone()),
                format!("zone apex {origin} is missing an SOA record"),
            );
        }
        Some(soa_rrset) => {
            if soa_rrset.len() > 1 {
                report.push(
                    limits,
                    DiagnosticSeverity::Error,
                    DiagnosticCode::MultipleApexSoa,
                    Some(origin.clone()),
                    format!(
                        "zone apex {origin} contains {} SOA records (expected exactly 1)",
                        soa_rrset.len()
                    ),
                );
            }
            for data in soa_rrset.rdata() {
                if let RData::SOA(soa) = data {
                    if soa.retry >= soa.refresh {
                        report.push(
                            limits,
                            DiagnosticSeverity::Warning,
                            DiagnosticCode::SoaTimerSanity,
                            Some(origin.clone()),
                            format!(
                                "SOA retry ({}) should be smaller than refresh ({})",
                                soa.retry, soa.refresh
                            ),
                        );
                    }
                    let min_expire = soa.refresh.saturating_add(soa.retry);
                    if soa.expire < min_expire {
                        report.push(
                            limits,
                            DiagnosticSeverity::Warning,
                            DiagnosticCode::SoaTimerSanity,
                            Some(origin.clone()),
                            format!(
                                "SOA expire ({}) is less than refresh + retry ({min_expire})",
                                soa.expire
                            ),
                        );
                    }
                    if soa.minimum > MAX_RECOMMENDED_SOA_MINIMUM {
                        report.push(
                            limits,
                            DiagnosticSeverity::Warning,
                            DiagnosticCode::SoaTimerSanity,
                            Some(origin.clone()),
                            format!(
                                "SOA minimum ({}) exceeds recommended maximum ({MAX_RECOMMENDED_SOA_MINIMUM})",
                                soa.minimum
                            ),
                        );
                    }
                }
            }
        }
    }

    let has_ns = apex
        .and_then(|types| types.get(&RecordType::NS))
        .is_some_and(|rrset| !rrset.is_empty());
    if !has_ns {
        report.push(
            limits,
            DiagnosticSeverity::Error,
            DiagnosticCode::MissingApexNs,
            Some(origin.clone()),
            format!("zone apex {origin} is missing an NS record"),
        );
    }

    if apex.is_some_and(|types| types.contains_key(&RecordType::CNAME)) {
        report.push(
            limits,
            DiagnosticSeverity::Error,
            DiagnosticCode::ApexCnameForbidden,
            Some(origin.clone()),
            format!("zone apex {origin} must not own a CNAME record"),
        );
    }
}

fn check_cname_coexistence(
    by_owner: &BTreeMap<&Name, BTreeMap<RecordType, &Rrset>>,
    limits: ZoneLimits,
    report: &mut ZoneValidation,
) {
    for (&owner, types) in by_owner {
        let Some(cname_rrset) = types.get(&RecordType::CNAME) else {
            continue;
        };
        if cname_rrset.len() > 1 {
            report.push(
                limits,
                DiagnosticSeverity::Error,
                DiagnosticCode::CnameCoexistence,
                Some(owner.clone()),
                format!(
                    "owner {owner} has {} CNAME records (expected 1)",
                    cname_rrset.len()
                ),
            );
        }
        for &rtype in types.keys() {
            if !matches!(
                rtype,
                RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
            ) {
                report.push(
                    limits,
                    DiagnosticSeverity::Error,
                    DiagnosticCode::CnameCoexistence,
                    Some(owner.clone()),
                    format!("owner {owner} cannot combine CNAME with {rtype}"),
                );
            }
        }
    }
}

fn check_dname_rules(
    by_owner: &BTreeMap<&Name, BTreeMap<RecordType, &Rrset>>,
    limits: ZoneLimits,
    report: &mut ZoneValidation,
) {
    let mut dname_owners: BTreeSet<NameRef<'_>> = BTreeSet::new();
    for (&owner, types) in by_owner {
        if let Some(dname_rrset) = types.get(&RecordType::DNAME) {
            dname_owners.insert(owner.as_name_ref());
            if dname_rrset.len() > 1 {
                report.push(
                    limits,
                    DiagnosticSeverity::Error,
                    DiagnosticCode::DnameSingleton,
                    Some(owner.clone()),
                    format!(
                        "owner {owner} has {} DNAME records (expected 1)",
                        dname_rrset.len()
                    ),
                );
            }
        }
    }

    if dname_owners.is_empty() {
        return;
    }

    for &owner in by_owner.keys() {
        let mut cursor = owner.parent();
        while let Some(ancestor) = cursor {
            if dname_owners.contains(&ancestor) {
                report.push(
                    limits,
                    DiagnosticSeverity::Error,
                    DiagnosticCode::DnameHasDescendants,
                    Some(owner.clone()),
                    format!("owner {owner} lies strictly beneath DNAME owner {ancestor}"),
                );
                break;
            }
            cursor = ancestor.parent();
        }
    }
}

fn check_delegations_and_occlusion(
    origin: &Name,
    by_owner: &BTreeMap<&Name, BTreeMap<RecordType, &Rrset>>,
    limits: ZoneLimits,
    report: &mut ZoneValidation,
) {
    let origin_ref = origin.as_name_ref();
    let mut cuts: BTreeSet<NameRef<'_>> = BTreeSet::new();

    for (&owner, types) in by_owner {
        if owner == origin {
            continue;
        }
        if types.contains_key(&RecordType::NS) {
            cuts.insert(owner.as_name_ref());
            if is_wildcard_owner(owner) {
                report.push(
                    limits,
                    DiagnosticSeverity::Warning,
                    DiagnosticCode::WildcardWithNs,
                    Some(owner.clone()),
                    format!("wildcard owner {owner} owns an NS record"),
                );
            }
        }
    }

    if cuts.is_empty() {
        return;
    }

    for (&owner, types) in by_owner {
        if owner == origin {
            continue;
        }
        let owner_ref = owner.as_name_ref();
        let mut highest_cut: Option<NameRef<'_>> = None;
        let mut cursor = owner_ref.parent();
        while let Some(ancestor) = cursor {
            if ancestor == origin_ref || !ancestor.is_subdomain_of(origin_ref) {
                break;
            }
            if cuts.contains(&ancestor) {
                highest_cut = Some(ancestor);
            }
            cursor = ancestor.parent();
        }

        if let Some(cut) = highest_cut {
            for &rtype in types.keys() {
                if !matches!(rtype, RecordType::A | RecordType::AAAA) {
                    report.push(
                        limits,
                        DiagnosticSeverity::Warning,
                        DiagnosticCode::OccludedRecord,
                        Some(owner.clone()),
                        format!("record {owner} {rtype} is occluded below delegation cut {cut}"),
                    );
                }
            }
        } else if cuts.contains(&owner_ref) {
            for &rtype in types.keys() {
                if !matches!(
                    rtype,
                    RecordType::NS
                        | RecordType::DS
                        | RecordType::RRSIG
                        | RecordType::NSEC
                        | RecordType::A
                        | RecordType::AAAA
                ) {
                    report.push(
                        limits,
                        DiagnosticSeverity::Warning,
                        DiagnosticCode::OccludedRecord,
                        Some(owner.clone()),
                        format!("record {owner} {rtype} is occluded at delegation cut"),
                    );
                }
            }
        }
    }
}

fn is_wildcard_owner(owner: &Name) -> bool {
    owner
        .as_name_ref()
        .labels()
        .next()
        .is_some_and(|label| label.as_bytes() == b"*")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use dnsr_proto::RecordClass;

    use super::*;
    use crate::parser::parse_zone;

    fn origin() -> Name {
        Name::from_presentation("example.my.").unwrap()
    }

    fn has_code(report: &ZoneValidation, code: DiagnosticCode) -> bool {
        report.diagnostics().iter().any(|d| d.code == code)
    }

    #[test]
    fn valid_authoritative_zone_passes_with_zero_errors() {
        let src = "\
$TTL 3600
@ IN SOA ns1.example.my. hostmaster.example.my. 2026123101 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
mail IN MX 10 ns1.example.my.
alias IN CNAME ns1.example.my.
alias IN RRSIG CNAME 13 2 3600 20261231235959 20260101000000 12345 example.my. AQIDBA==
alias IN NSEC mail.example.my. CNAME RRSIG NSEC
sub IN NS ns1.sub.example.my.
sub IN DS 12345 13 2 DEADBEEF
ns1.sub IN A 198.51.100.1
moved IN DNAME target.example.net.
";
        let doc = parse_zone(src, &origin(), RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let report = validate_zone(&doc, ZoneLimits::DEFAULT);
        assert!(report.is_valid());
        assert!(!report.is_truncated());
        assert_eq!(report.errors().count(), 0);
        assert_eq!(report.warnings().count(), 0);
    }

    #[test]
    fn apex_violations_and_soa_timer_warnings_detected() {
        let empty = ZoneDocument::new(origin(), RecordClass::IN, ZoneLimits::DEFAULT);
        let r_empty = validate_zone(&empty, ZoneLimits::DEFAULT);
        assert!(!r_empty.is_valid());
        assert!(has_code(&r_empty, DiagnosticCode::MissingApexSoa));
        assert!(has_code(&r_empty, DiagnosticCode::MissingApexNs));

        let src = "\
$TTL 3600
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 3600 4000 90000
@ IN SOA ns1.example.my. hostmaster.example.my. 2 3600 900 1209600 300
@ IN NS ns1.example.my.
@ IN CNAME target.example.net.
";
        let doc = parse_zone(src, &origin(), RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let report = validate_zone(&doc, ZoneLimits::DEFAULT);
        assert!(!report.is_valid());
        assert!(has_code(&report, DiagnosticCode::MultipleApexSoa));
        assert!(has_code(&report, DiagnosticCode::ApexCnameForbidden));
        assert_eq!(
            report
                .warnings()
                .filter(|d| d.code == DiagnosticCode::SoaTimerSanity)
                .count(),
            3
        );
    }

    #[test]
    fn cname_dname_occlusion_wildcard_ns_and_mixed_ttl_detected() {
        let src = "\
$TTL 3600
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 3600 IN A 192.0.2.1
ns1 60 IN A 192.0.2.2
dup IN CNAME a.example.my.
dup IN CNAME b.example.my.
badc IN CNAME a.example.my.
badc IN A 192.0.2.3
d1 IN DNAME t1.example.net.
d1 IN DNAME t2.example.net.
child.d1 IN A 192.0.2.4
sub IN NS ns1.sub.example.my.
sub IN TXT \"not allowed at cut\"
ns1.sub IN A 198.51.100.1
hidden.sub IN TXT \"occluded below cut\"
*.wild IN NS ns1.wild.example.net.
";
        let doc = parse_zone(src, &origin(), RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let report = validate_zone(&doc, ZoneLimits::DEFAULT);
        assert!(!report.is_valid());
        assert!(has_code(&report, DiagnosticCode::TtlInconsistency));
        assert!(has_code(&report, DiagnosticCode::CnameCoexistence));
        assert!(has_code(&report, DiagnosticCode::DnameSingleton));
        assert!(has_code(&report, DiagnosticCode::DnameHasDescendants));
        assert!(has_code(&report, DiagnosticCode::WildcardWithNs));
        assert_eq!(
            report
                .warnings()
                .filter(|d| d.code == DiagnosticCode::OccludedRecord)
                .count(),
            2
        );
    }

    #[test]
    fn diagnostic_truncation_preserves_has_error_flag() {
        // Mixed TTL emits a Warning first (filling max_diagnostics = 1),
        // followed by MissingApexSoa and MissingApexNs Errors which must still flip is_valid() to false.
        let src = "\
$TTL 3600
a 3600 IN A 192.0.2.1
a 60 IN A 192.0.2.2
";
        let doc = parse_zone(src, &origin(), RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let limits = ZoneLimits {
            max_diagnostics: 1,
            ..ZoneLimits::DEFAULT
        };
        let report = validate_zone(&doc, limits);
        assert!(report.is_truncated());
        assert!(!report.is_valid());
        assert_eq!(report.diagnostics().len(), 1);
        assert_eq!(
            report.diagnostics()[0].code,
            DiagnosticCode::TtlInconsistency
        );
    }

    #[test]
    fn rrset_limit_exceeded_emits_error() {
        let src = "\
$TTL 3600
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
a IN A 192.0.2.1
";
        let doc = parse_zone(src, &origin(), RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let limits = ZoneLimits {
            max_rrsets: 2,
            ..ZoneLimits::DEFAULT
        };
        let report = validate_zone(&doc, limits);
        assert!(!report.is_valid());
        assert!(has_code(&report, DiagnosticCode::RrsetLimitExceeded));
    }
}
