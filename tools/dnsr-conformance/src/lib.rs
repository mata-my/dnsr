//! RFC standards registry, obligation ledger validation, and scoreboard generation for **dnsr**.

use core::fmt;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned while loading or checking the RFC registry and obligation ledger.
#[derive(Debug, Error)]
pub enum ConformanceError {
    /// Failed to read a ledger file from disk.
    #[error("failed to read {path}: {source}")]
    Io {
        /// File path that failed to read.
        path: String,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Failed to parse TOML content.
    #[error("failed to parse TOML in {path}: {source}")]
    Parse {
        /// File path that failed to parse.
        path: String,
        /// Underlying TOML parser error.
        source: toml::de::Error,
    },
    /// One or more semantic integrity violations were detected in the ledger.
    #[error("conformance ledger validation failed with {} error(s):\n{}", .0.len(), .0.join("\n"))]
    Validation(Vec<String>),
}

/// Canonical public scoreboard categories for tracked RFC obligations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreboardCategory {
    /// Wire format, names, types, EDNS, unknown records.
    Protocol,
    /// Zone parsing, wildcards, delegations, glue, snapshots.
    Zone,
    /// Authoritative serving semantics.
    Authoritative,
    /// AXFR, IXFR, NOTIFY, and replication.
    Transfers,
    /// Iterative resolution, negative caching, failure caching.
    Recursive,
    /// DNSSEC validation, signed serving, TSIG.
    Dnssec,
    /// UDP, TCP, DoT, DoH, DoQ framing and fragmentation avoidance.
    Transport,
    /// Protective DNS policy and RPZ behavior.
    Policy,
}

impl fmt::Display for ScoreboardCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol => f.write_str("protocol"),
            Self::Zone => f.write_str("zone"),
            Self::Authoritative => f.write_str("authoritative"),
            Self::Transfers => f.write_str("transfers"),
            Self::Recursive => f.write_str("recursive"),
            Self::Dnssec => f.write_str("dnssec"),
            Self::Transport => f.write_str("transport"),
            Self::Policy => f.write_str("policy"),
        }
    }
}

/// DNS role governed by an RFC or obligation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRole {
    /// Shared protocol layer (`dnsr-proto`).
    Protocol,
    /// Zone representation and publication (`dnsr-zone`).
    Zone,
    /// Authoritative server role (`dnsr-authoritative`).
    Authoritative,
    /// Primary/secondary transfer role.
    Transfers,
    /// Recursive resolver role (`dnsr-recursor`).
    Recursive,
    /// DNSSEC and authentication role (`dnsr-dnssec`).
    Dnssec,
    /// Transport and framing role (`dnsr-net`).
    Transport,
    /// Policy evaluation role (`dnsr-policy`).
    Policy,
}

/// Top-level `coverage/rfc/registry.toml` document.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RfcRegistry {
    /// Registered RFC entries.
    pub rfc: Vec<RfcEntry>,
}

/// Single RFC metadata record.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RfcEntry {
    /// Numeric RFC identifier (for example, `1035`).
    pub number: u32,
    /// Protocol family label.
    pub family: String,
    /// Official RFC title.
    pub title: String,
    /// DNS roles governed by this RFC.
    pub roles: Vec<DnsRole>,
}

/// Top-level `coverage/rfc/obligations.toml` document.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ObligationLedger {
    /// Tracked protocol obligations.
    pub obligation: Vec<Obligation>,
}

/// Normative requirement level of an obligation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequirementLevel {
    /// Mandatory for the role's conformance claim.
    Required,
    /// Optional capability or extension.
    Optional,
}

/// Lifecycle status of a tracked RFC obligation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationStatus {
    /// Applicable, not yet implemented.
    Planned,
    /// Production code exists.
    Implemented,
    /// Automated unit/property tests pass.
    Tested,
    /// Independent interoperability demonstrated.
    Interoperable,
    /// All required implementation, test, and evidence checks pass.
    Verified,
    /// Explicit applicable capability gap (counted in denominator).
    Unsupported,
    /// Role-specific exclusion (excluded from applicable denominator).
    NotApplicable,
    /// Replaced by a newer requirement with traceability (excluded from applicable denominator).
    Superseded,
}

impl ObligationStatus {
    /// Returns `true` when this status counts toward the applicable denominator.
    #[must_use]
    pub const fn is_applicable(self) -> bool {
        !matches!(self, Self::NotApplicable | Self::Superseded)
    }
}

/// Single traceable RFC requirement record.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Obligation {
    /// Stable obligation identifier (for example, `DNSR-PROTO-001`).
    pub id: String,
    /// Public scoreboard category.
    pub category: ScoreboardCategory,
    /// Referenced RFC number.
    pub rfc: u32,
    /// RFC section reference.
    pub section: String,
    /// DNS role governed by the obligation.
    pub role: DnsRole,
    /// Mandatory or optional requirement level.
    pub level: RequirementLevel,
    /// Current lifecycle status.
    pub status: ObligationStatus,
    /// Concise statement of the requirement.
    pub summary: String,
    /// Repository-relative paths implementing the requirement.
    #[serde(default)]
    pub implementation: Vec<String>,
    /// Automated positive test identifiers.
    #[serde(default)]
    pub positive_tests: Vec<String>,
    /// Automated negative/rejection test identifiers.
    #[serde(default)]
    pub negative_tests: Vec<String>,
    /// Independent interoperability test identifiers.
    #[serde(default)]
    pub interop_tests: Vec<String>,
    /// Evidence artifacts or references supporting `verified` status.
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// Aggregated scoreboard metrics for one category and requirement level.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CategoryScore {
    /// Total applicable obligations (including `unsupported`).
    pub applicable: usize,
    /// Obligations in `verified` state.
    pub verified: usize,
    /// Obligations in `tested` or `interoperable` state.
    pub tested_or_interop: usize,
    /// Obligations explicitly marked `unsupported`.
    pub unsupported: usize,
    /// Obligations in `planned` or `implemented` state.
    pub remaining: usize,
}

impl CategoryScore {
    /// Computes `verified / applicable * 100.0`, or `0.0` when `applicable == 0`.
    #[must_use]
    pub fn verified_coverage_pct(&self) -> f64 {
        if self.applicable == 0 {
            return 0.0;
        }
        (self.verified as f64 / self.applicable as f64) * 100.0
    }
}

/// Loads `coverage/rfc/registry.toml` and `coverage/rfc/obligations.toml` from `repo_root`.
pub fn load_from_repo(
    repo_root: &Path,
) -> Result<(RfcRegistry, ObligationLedger), ConformanceError> {
    let registry_path = repo_root.join("coverage/rfc/registry.toml");
    let obligations_path = repo_root.join("coverage/rfc/obligations.toml");

    let registry_raw =
        fs::read_to_string(&registry_path).map_err(|source| ConformanceError::Io {
            path: registry_path.display().to_string(),
            source,
        })?;
    let obligations_raw =
        fs::read_to_string(&obligations_path).map_err(|source| ConformanceError::Io {
            path: obligations_path.display().to_string(),
            source,
        })?;

    let registry: RfcRegistry =
        toml::from_str(&registry_raw).map_err(|source| ConformanceError::Parse {
            path: registry_path.display().to_string(),
            source,
        })?;
    let ledger: ObligationLedger =
        toml::from_str(&obligations_raw).map_err(|source| ConformanceError::Parse {
            path: obligations_path.display().to_string(),
            source,
        })?;

    Ok((registry, ledger))
}

fn looks_like_repo_path(value: &str) -> bool {
    !value.starts_with("http://")
        && !value.starts_with("https://")
        && (value.contains('/')
            || value.ends_with(".md")
            || value.ends_with(".toml")
            || value.ends_with(".json"))
}

/// Checks semantic integrity of the RFC registry and obligation ledger.
pub fn validate(
    repo_root: &Path,
    registry: &RfcRegistry,
    ledger: &ObligationLedger,
) -> Result<(), ConformanceError> {
    let mut errors = Vec::new();
    let mut registered_rfcs = HashSet::new();

    for entry in &registry.rfc {
        if !registered_rfcs.insert(entry.number) {
            errors.push(format!("duplicate RFC {} in registry.toml", entry.number));
        }
        if entry.title.trim().is_empty() {
            errors.push(format!("RFC {} has an empty title", entry.number));
        }
        if entry.roles.is_empty() {
            errors.push(format!(
                "RFC {} must declare at least one role",
                entry.number
            ));
        }
    }

    let mut seen_ids = HashSet::new();
    for ob in &ledger.obligation {
        if ob.id.trim().is_empty() {
            errors.push("obligation has an empty ID".into());
        } else if !seen_ids.insert(ob.id.as_str()) {
            errors.push(format!("duplicate obligation ID '{}'", ob.id));
        }
        if !registered_rfcs.contains(&ob.rfc) {
            errors.push(format!(
                "obligation '{}' references unregistered RFC {}",
                ob.id, ob.rfc
            ));
        }
        if ob.section.trim().is_empty() {
            errors.push(format!("obligation '{}' has an empty RFC section", ob.id));
        }
        if ob.summary.trim().is_empty() {
            errors.push(format!("obligation '{}' has an empty summary", ob.id));
        }

        let needs_impl = matches!(
            ob.status,
            ObligationStatus::Implemented
                | ObligationStatus::Tested
                | ObligationStatus::Interoperable
                | ObligationStatus::Verified
        );
        if needs_impl && ob.implementation.is_empty() {
            errors.push(format!(
                "obligation '{}' with status {:?} requires at least one implementation path",
                ob.id, ob.status
            ));
        }
        for rel in &ob.implementation {
            if !repo_root.join(rel).exists() {
                errors.push(format!(
                    "obligation '{}' references missing implementation file '{rel}'",
                    ob.id
                ));
            }
        }

        let needs_tests = matches!(
            ob.status,
            ObligationStatus::Tested | ObligationStatus::Interoperable | ObligationStatus::Verified
        );
        if needs_tests && ob.positive_tests.is_empty() && ob.negative_tests.is_empty() {
            errors.push(format!(
                "obligation '{}' with status {:?} requires at least one automated test",
                ob.id, ob.status
            ));
        }

        if matches!(ob.status, ObligationStatus::Interoperable) && ob.interop_tests.is_empty() {
            errors.push(format!(
                "obligation '{}' with status Interoperable requires interop_tests",
                ob.id
            ));
        }

        if matches!(ob.status, ObligationStatus::Verified) && ob.evidence.is_empty() {
            errors.push(format!(
                "obligation '{}' with status Verified requires non-empty evidence",
                ob.id
            ));
        }

        for ev in &ob.evidence {
            if looks_like_repo_path(ev) && !repo_root.join(ev).exists() {
                errors.push(format!(
                    "obligation '{}' references missing evidence path '{ev}'",
                    ob.id
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ConformanceError::Validation(errors))
    }
}

/// Validates schema integrity and obligation cross-references for every JSON evidence file
/// referenced by a [`ObligationStatus::Verified`] obligation.
///
/// Required schema v1 fields: `schema_version == 1`, non-empty `kind`,
/// `reference_implementation`, `commit`, `command`, `outcome == "pass"`, non-empty `tests`, and
/// the claiming obligation ID present in `obligations`.
pub fn validate_evidence(
    repo_root: &Path,
    ledger: &ObligationLedger,
) -> Result<usize, Vec<String>> {
    let mut errors = Vec::new();
    let mut validated_files: HashSet<String> = HashSet::new();

    for ob in &ledger.obligation {
        if !matches!(ob.status, ObligationStatus::Verified) {
            continue;
        }
        for ev in &ob.evidence {
            if !looks_like_repo_path(ev) || !ev.ends_with(".json") {
                continue;
            }
            let full = repo_root.join(ev);
            let raw = match fs::read_to_string(&full) {
                Ok(text) => text,
                Err(err) => {
                    errors.push(format!(
                        "obligation '{}' failed to read evidence '{ev}': {err}",
                        ob.id
                    ));
                    continue;
                }
            };
            let value: serde_json::Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(err) => {
                    errors.push(format!(
                        "obligation '{}' references invalid JSON evidence '{ev}': {err}",
                        ob.id
                    ));
                    continue;
                }
            };
            let Some(obj) = value.as_object() else {
                errors.push(format!("evidence '{ev}' must be a JSON object"));
                continue;
            };

            if obj
                .get("schema_version")
                .and_then(serde_json::Value::as_u64)
                != Some(1)
            {
                errors.push(format!("evidence '{ev}' must set schema_version = 1"));
            }
            for field in ["kind", "reference_implementation", "commit", "command"] {
                let valid = obj
                    .get(field)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !valid {
                    errors.push(format!(
                        "evidence '{ev}' requires non-empty string field '{field}'"
                    ));
                }
            }
            if obj.get("outcome").and_then(serde_json::Value::as_str) != Some("pass") {
                errors.push(format!("evidence '{ev}' must set outcome = \"pass\""));
            }
            let has_tests = obj
                .get("tests")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            if !has_tests {
                errors.push(format!("evidence '{ev}' requires non-empty 'tests' array"));
            }
            let lists_obligation = obj
                .get("obligations")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| arr.iter().any(|item| item.as_str() == Some(ob.id.as_str())));
            if !lists_obligation {
                errors.push(format!(
                    "evidence '{ev}' does not list claiming obligation '{}'",
                    ob.id
                ));
            }
            let _ = validated_files.insert(ev.clone());
        }
    }

    if errors.is_empty() {
        Ok(validated_files.len())
    } else {
        Err(errors)
    }
}

/// Computes per-category conformance scores for a specific requirement level.
#[must_use]
pub fn score_by_category(
    ledger: &ObligationLedger,
    level: RequirementLevel,
) -> BTreeMap<ScoreboardCategory, CategoryScore> {
    let mut scores: BTreeMap<ScoreboardCategory, CategoryScore> = BTreeMap::new();
    for ob in &ledger.obligation {
        if ob.level != level || !ob.status.is_applicable() {
            continue;
        }
        let entry = scores.entry(ob.category).or_default();
        entry.applicable += 1;
        match ob.status {
            ObligationStatus::Verified => entry.verified += 1,
            ObligationStatus::Tested | ObligationStatus::Interoperable => {
                entry.tested_or_interop += 1;
            }
            ObligationStatus::Unsupported => entry.unsupported += 1,
            ObligationStatus::Planned | ObligationStatus::Implemented => entry.remaining += 1,
            ObligationStatus::NotApplicable | ObligationStatus::Superseded => {}
        }
    }
    scores
}

/// Formats a Markdown scoreboard splitting required and optional obligations.
#[must_use]
pub fn render_markdown_scoreboard(ledger: &ObligationLedger) -> String {
    let mut out = String::new();
    out.push_str("### Required RFC obligations\n\n");
    append_table(
        &mut out,
        &score_by_category(ledger, RequirementLevel::Required),
    );
    out.push_str("\n### Optional RFC obligations\n\n");
    append_table(
        &mut out,
        &score_by_category(ledger, RequirementLevel::Optional),
    );
    out
}

fn append_table(out: &mut String, rows: &BTreeMap<ScoreboardCategory, CategoryScore>) {
    out.push_str(
        "| Category | Applicable | Verified | Tested/Interop | Unsupported | Verified Coverage |\n",
    );
    out.push_str("|---|---:|---:|---:|---:|---:|\n");
    for (category, score) in rows {
        out.push_str(&format!(
            "| {category} | {} | {} | {} | {} | {:.1}% |\n",
            score.applicable,
            score.verified,
            score.tested_or_interop,
            score.unsupported,
            score.verified_coverage_pct()
        ));
    }
}

/// Top-level `coverage/security/invariants.toml` document.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SecurityInvariantsFile {
    /// Registered formal security invariants.
    pub invariant: Vec<SecurityInvariant>,
}

/// Single formal security invariant entry in `coverage/security/invariants.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SecurityInvariant {
    /// Unique identifier (`INV-NNN`).
    pub id: String,
    /// Permanent security domain (`S01` through `S12`).
    pub domain: String,
    /// Verification state under the 8-state discipline.
    pub status: SecurityState,
    /// Primary crate or workspace owner.
    pub owning_crate: String,
    /// Concise invariant statement.
    pub statement: String,
    /// Verification evidence note.
    pub evidence_note: String,
}

/// Eight-state verification discipline for formal security invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityState {
    /// Not yet evaluated.
    Unassessed,
    /// Known missing or incomplete control.
    Gap,
    /// Code exists, awaiting comprehensive test coverage.
    Implemented,
    /// Covered by unit or integration tests.
    Tested,
    /// Verified interoperable against independent implementations.
    Interoperable,
    /// Independently verified with recorded evidence artifacts.
    Verified,
    /// Previously passing control regressed.
    Regressed,
    /// Explicitly out of scope.
    NotApplicable,
}

fn validate_security_invariants_toml(raw: &str) -> Result<usize, Vec<String>> {
    let parsed: SecurityInvariantsFile = match toml::from_str(raw) {
        Ok(doc) => doc,
        Err(err) => return Err(vec![format!("invalid invariants TOML: {err}")]),
    };
    let valid_domains: HashSet<&str> = [
        "S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09", "S10", "S11", "S12",
    ]
    .into_iter()
    .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut errors: Vec<String> = Vec::new();
    for item in &parsed.invariant {
        if !item.id.starts_with("INV-") || item.id.len() < 5 {
            errors.push(format!("invalid invariant id `{}`", item.id));
        }
        if !seen.insert(item.id.clone()) {
            errors.push(format!("duplicate invariant id `{}`", item.id));
        }
        if !valid_domains.contains(item.domain.as_str()) {
            errors.push(format!(
                "invariant `{}` has invalid domain `{}` (expected S01..S12)",
                item.id, item.domain
            ));
        }
        if item.owning_crate.trim().is_empty() {
            errors.push(format!("invariant `{}` has empty owning_crate", item.id));
        }
        if item.statement.trim().is_empty() {
            errors.push(format!("invariant `{}` has empty statement", item.id));
        }
        if item.evidence_note.trim().is_empty() {
            errors.push(format!("invariant `{}` has empty evidence_note", item.id));
        }
    }
    if errors.is_empty() {
        Ok(parsed.invariant.len())
    } else {
        Err(errors)
    }
}

/// Validates `coverage/security/invariants.toml` under `repo_root`.
pub fn validate_security_invariants(repo_root: &Path) -> Result<usize, Vec<String>> {
    let path = repo_root.join("coverage/security/invariants.toml");
    let raw = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            return Err(vec![format!("failed to read {}: {err}", path.display())]);
        }
    };
    validate_security_invariants_toml(&raw)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from("../.."))
    }

    #[test]
    fn repository_ledger_is_valid() {
        let root = workspace_root();
        let loaded = load_from_repo(&root);
        assert!(loaded.is_ok(), "failed to load ledger: {loaded:?}");
        if let Ok((registry, ledger)) = loaded {
            assert!(registry.rfc.len() >= 30);
            let check = validate(&root, &registry, &ledger);
            assert!(check.is_ok(), "ledger validation failed: {check:?}");
            let required = score_by_category(&ledger, RequirementLevel::Required);
            assert!(required.contains_key(&ScoreboardCategory::Protocol));
        }
    }

    #[test]
    fn rejects_empty_section_and_missing_evidence_path() {
        let root = workspace_root();
        let registry = RfcRegistry {
            rfc: vec![RfcEntry {
                number: 1035,
                family: "fundamentals".into(),
                title: "DNS".into(),
                roles: vec![DnsRole::Protocol],
            }],
        };
        let ledger = ObligationLedger {
            obligation: vec![Obligation {
                id: "T-BAD".into(),
                category: ScoreboardCategory::Protocol,
                rfc: 1035,
                section: "   ".into(),
                role: DnsRole::Protocol,
                level: RequirementLevel::Required,
                status: ObligationStatus::Verified,
                summary: "bad entry".into(),
                implementation: vec!["crates/dnsr-proto/src/lib.rs".into()],
                positive_tests: vec!["test".into()],
                negative_tests: vec![],
                interop_tests: vec![],
                evidence: vec!["coverage/nonexistent.md".into()],
            }],
        };
        let res = validate(&root, &registry, &ledger);
        assert!(res.is_err());
    }

    #[test]
    fn unsupported_stays_in_coverage_denominator() {
        let ledger = ObligationLedger {
            obligation: vec![
                Obligation {
                    id: "T-1".into(),
                    category: ScoreboardCategory::Protocol,
                    rfc: 1035,
                    section: "1".into(),
                    role: DnsRole::Protocol,
                    level: RequirementLevel::Required,
                    status: ObligationStatus::Verified,
                    summary: "verified".into(),
                    implementation: vec![],
                    positive_tests: vec![],
                    negative_tests: vec![],
                    interop_tests: vec![],
                    evidence: vec!["ci".into()],
                },
                Obligation {
                    id: "T-2".into(),
                    category: ScoreboardCategory::Protocol,
                    rfc: 1035,
                    section: "2".into(),
                    role: DnsRole::Protocol,
                    level: RequirementLevel::Required,
                    status: ObligationStatus::Unsupported,
                    summary: "gap".into(),
                    implementation: vec![],
                    positive_tests: vec![],
                    negative_tests: vec![],
                    interop_tests: vec![],
                    evidence: vec![],
                },
            ],
        };
        let scores = score_by_category(&ledger, RequirementLevel::Required);
        let proto = scores.get(&ScoreboardCategory::Protocol);
        assert!(proto.is_some());
        if let Some(s) = proto {
            assert_eq!(s.applicable, 2);
            assert_eq!(s.verified, 1);
            assert_eq!(s.unsupported, 1);
            assert!((s.verified_coverage_pct() - 50.0).abs() < f64::EPSILON);
        }
    }

    #[test]
    fn repository_evidence_files_pass_strict_schema_check() {
        let root = workspace_root();
        let loaded = load_from_repo(&root);
        assert!(loaded.is_ok(), "failed to load ledger: {loaded:?}");
        if let Ok((_registry, ledger)) = loaded {
            let res = validate_evidence(&root, &ledger);
            assert!(res.is_ok(), "evidence validation failed: {res:?}");
            assert!(res.unwrap_or(0) >= 2);
        }
    }

    #[test]
    fn validate_evidence_rejects_missing_fields_wrong_outcome_and_mismatched_id() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("dnsr-conformance-ev-test-{}", std::process::id())),
        );
        let _ = fs::create_dir_all(&dir.0);

        let write_and_check = |name: &str, json: &str, ob_id: &str| -> Result<usize, Vec<String>> {
            let rel = format!("{name}.json");
            let _ = fs::write(dir.0.join(&rel), json);
            let ledger = ObligationLedger {
                obligation: vec![Obligation {
                    id: ob_id.into(),
                    category: ScoreboardCategory::Protocol,
                    rfc: 1035,
                    section: "1".into(),
                    role: DnsRole::Protocol,
                    level: RequirementLevel::Required,
                    status: ObligationStatus::Verified,
                    summary: "test".into(),
                    implementation: vec![],
                    positive_tests: vec![],
                    negative_tests: vec![],
                    interop_tests: vec![],
                    evidence: vec![rel],
                }],
            };
            validate_evidence(&dir.0, &ledger)
        };

        // Missing required fields (`commit`, `command`).
        let missing = write_and_check(
            "missing",
            r#"{"schema_version":1,"kind":"wire","reference_implementation":"ref","outcome":"pass","obligations":["T-1"],"tests":["t"]}"#,
            "T-1",
        );
        assert!(missing.is_err());

        // Wrong outcome (`fail`).
        let wrong_outcome = write_and_check(
            "wrong_outcome",
            r#"{"schema_version":1,"kind":"wire","reference_implementation":"ref","commit":"abc","command":"cmd","outcome":"fail","obligations":["T-1"],"tests":["t"]}"#,
            "T-1",
        );
        assert!(wrong_outcome.is_err());

        // Claiming obligation absent from `obligations`.
        let mismatch = write_and_check(
            "mismatch",
            r#"{"schema_version":1,"kind":"wire","reference_implementation":"ref","commit":"abc","command":"cmd","outcome":"pass","obligations":["OTHER"],"tests":["t"]}"#,
            "T-1",
        );
        assert!(mismatch.is_err());
    }

    #[test]
    fn validates_security_invariants_registry_and_rejects_bad_entries() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert_eq!(validate_security_invariants(&root), Ok(20));

        // Reject invalid status value, invalid domain, and duplicate ID.
        let bad_toml = r#"
[[invariant]]
id = "INV-001"
domain = "S99"
status = "pass"
owning_crate = "dnsr-proto"
statement = "bad"
evidence_note = "bad"

[[invariant]]
id = "INV-001"
domain = "S01"
status = "tested"
owning_crate = ""
statement = "dup"
evidence_note = "dup"
"#;
        let errs = validate_security_invariants_toml(bad_toml);
        assert!(errs.is_err());
    }
}
