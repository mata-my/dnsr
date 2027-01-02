//! Public audit report models, entry points, and human-readable formatter for BIND migration.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde::Serialize;

use super::bundle::{UnresolvedDependency, load_bundle};
use super::emit::{
    DEFAULT_MAX_SELECTOR_PROBES, SelectorBehaviourDiff, SelectorCoverageSummary, emit_starter_toml,
};
use super::lexer::{SourceLocation, tokenize};
use super::migration::{
    ClassificationBreakdown, ClassificationContext, ClassifiedDirective, DirectiveCategory,
    classify_all,
};
use super::parser::Parser;
use super::semantic::{
    BindKeySummary, BindViewSummary, BindZoneSummary, SharedZoneCandidate, extract_semantic_model,
};

/// Explicit four-level assurance grade assigned to a [`BindAuditReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationAssuranceLevel {
    /// Configuration parsed, but starter TOML failed namespace-matrix verification.
    Parsed,
    /// Valid starter TOML emitted with verified namespace matrix, but review or selector diffs remain.
    Translated,
    /// Namespace matrix, exact structural selector equivalence, and targeted boundary probes all passed.
    ProbeVerified,
    /// Reserved for external live differential verification against BIND 9.
    DifferentiallyVerified,
}

/// Options controlling read-only BIND configuration bundle auditing.
#[derive(Debug, Clone)]
pub struct BindAuditOptions<'a> {
    /// Optional root directory bounding recursive `include` resolution.
    pub root: Option<&'a Path>,
    /// Maximum deterministic selector probes to evaluate (`None` or `Some(0)` runs full
    /// unbounded qualification; defaults to `Some(DEFAULT_MAX_SELECTOR_PROBES)`).
    pub max_probes: Option<usize>,
    /// Optional cooperative cancellation flag checked inside the selector probe loop.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for BindAuditOptions<'_> {
    fn default() -> Self {
        Self {
            root: None,
            max_probes: Some(DEFAULT_MAX_SELECTOR_PROBES),
            cancel: None,
        }
    }
}

/// One classified item inside [`MigrationCompleteness`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationItem {
    /// Item category (`acl`, `key`, `view`, `zone`, `forwarder`, `shared_zone_set`, `directive`).
    pub category: String,
    /// Item identifier or directive name.
    pub name: String,
    /// Optional source location relative to `--root`.
    pub location: Option<SourceLocation>,
    /// Concise migration note or manual conversion guidance.
    pub note: String,
}

/// Structured migration completeness breakdown emitted alongside [`BindAuditReport`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MigrationCompleteness {
    /// Configuration files read during audit (relative to `--root`).
    pub included_files: Vec<String>,
    /// Items mapped automatically (with or without transformation).
    pub supported_items: Vec<MigrationItem>,
    /// Directives requiring manual intervention, unsupported, or unrecognized.
    pub manual_conversion_items: Vec<MigrationItem>,
    /// Full 5-category classification list for every encountered directive.
    pub classified_directives: Vec<ClassifiedDirective>,
    /// Summary counts across all 5 directive classification buckets.
    pub breakdown: ClassificationBreakdown,
    /// Missing includes, cycles, escapes, limits, and undefined ACL/key references.
    pub unresolved_dependencies: Vec<UnresolvedDependency>,
    /// Percentage of total encountered directives + unresolved dependencies transferable.
    pub completeness_pct: f64,
    /// Number of exact-membership `[zone_sets.*]` tables emitted.
    pub zone_set_count: usize,
    /// `true` when emitted starter TOML matches the original BIND view-zone matrix exactly.
    pub namespace_matrix_verified: bool,
    /// `true` when exact `O(V + CIDRs)` structural selector equivalence passed.
    pub structural_equivalence_verified: bool,
    /// `true` when BIND and emitted `dnsrd.toml` select identical views across all probes.
    pub selector_equivalence_verified: bool,
    /// Total deterministic selector probes evaluated.
    pub selector_probes_evaluated: usize,
    /// Every probe where BIND and emitted `dnsrd.toml` selected different views.
    pub selector_diffs: Vec<SelectorBehaviourDiff>,
    /// `true` when matrix/selector verification failed, unresolved deps exist, or review items exist.
    pub requires_manual_review: bool,
}

/// Structured output emitted by `dnsr bind-audit`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BindAuditReport {
    /// Schema version (`1`).
    pub schema_version: u32,
    /// Path inspected (read-only).
    pub source_path: String,
    /// Discovered top-level ACL definitions (raw entries preserved).
    pub acls: BTreeMap<String, Vec<String>>,
    /// Discovered TSIG keys (shared secrets are always redacted).
    pub keys: Vec<BindKeySummary>,
    /// Ordered views parsed from the configuration bundle.
    pub views: Vec<BindViewSummary>,
    /// Top-level zones defined outside any `view` block.
    pub top_level_zones: Vec<BindZoneSummary>,
    /// Zone origins referenced across two or more views (`[zone_sets]` candidates).
    pub shared_zones: Vec<SharedZoneCandidate>,
    /// Actionable migration diagnostics (shadowing, overlaps, unknown refs, includes).
    pub diagnostics: Vec<String>,
    /// Directive keywords requiring manual intervention, unsupported, or unrecognized.
    pub unsupported_directives: Vec<String>,
    /// Four-level migration assurance grade derived strictly from verified checks.
    pub assurance_level: MigrationAssuranceLevel,
    /// Per-view positive/negative probe coverage and shadowing ledger.
    pub selector_coverage: SelectorCoverageSummary,
    /// Structured migration completeness report with `file:line` provenance.
    pub completeness: MigrationCompleteness,
    /// Comment-annotated starter `dnsrd.toml` skeleton derived from the parsed inventory.
    pub starter_toml: String,
}

fn build_report(
    source_path: &str,
    model: super::semantic::SemanticModel,
    included_files: Vec<String>,
    includes_followed: bool,
    options: &BindAuditOptions<'_>,
) -> BindAuditReport {
    let emitted = emit_starter_toml(
        &model.keys,
        &model.views,
        &model.top_level_zones,
        &model.namespace_matrix,
        model.global_recursion,
        options.max_probes,
        options.cancel.as_deref(),
    );
    let class_ctx = ClassificationContext {
        views: &model.views,
        includes_followed,
        emitted_global_recursion: emitted.emitted_global_recursion,
        namespace_matrix_verified: emitted.namespace_matrix_verified,
        selector_equivalence_verified: emitted.selector_equivalence.selector_equivalence_verified,
    };
    let (classified_directives, breakdown, unsupported_directives, completeness_pct) =
        classify_all(&model.raw_directives, &model.unresolved, &class_ctx);

    let mut supported_items = Vec::new();
    let mut manual_conversion_items = Vec::new();
    for d in &classified_directives {
        let item = MigrationItem {
            category: d.keyword.clone(),
            name: d.name.clone(),
            location: d.location.clone(),
            note: d.guidance.clone(),
        };
        if d.category.needs_review() {
            manual_conversion_items.push(item);
        } else if matches!(
            d.category,
            DirectiveCategory::AutomaticallyTransferable
                | DirectiveCategory::TransferableWithTransformation
        ) {
            supported_items.push(item);
        }
    }

    let mut diagnostics = model.diagnostics;
    if !emitted.namespace_matrix_verified {
        diagnostics.push(String::from(
            "emitted starter TOML failed namespace matrix equivalence check; manual review required",
        ));
    }
    if !emitted.selector_equivalence.selector_equivalence_verified {
        diagnostics.push(format!(
            "emitted starter TOML failed selector behavioural equivalence check ({} mismatch(es) across {} probe(s)); manual review required",
            emitted.selector_equivalence.selector_diffs.len(),
            emitted.selector_equivalence.probes_evaluated
        ));
    }
    let requires_manual_review = !emitted.namespace_matrix_verified
        || !emitted.selector_equivalence.selector_equivalence_verified
        || !model.unresolved.is_empty()
        || breakdown.has_review_items();
    let assurance_level = if !emitted.namespace_matrix_verified {
        MigrationAssuranceLevel::Parsed
    } else if emitted.selector_equivalence.selector_equivalence_verified && !requires_manual_review
    {
        MigrationAssuranceLevel::ProbeVerified
    } else {
        MigrationAssuranceLevel::Translated
    };

    BindAuditReport {
        schema_version: 1,
        source_path: source_path.to_owned(),
        acls: model.acls,
        keys: model.keys,
        views: model.views,
        top_level_zones: model.top_level_zones,
        shared_zones: model.shared_zones,
        diagnostics,
        unsupported_directives,
        assurance_level,
        selector_coverage: emitted.selector_equivalence.selector_coverage,
        completeness: MigrationCompleteness {
            included_files,
            supported_items,
            manual_conversion_items,
            classified_directives,
            breakdown,
            unresolved_dependencies: model.unresolved,
            completeness_pct,
            zone_set_count: emitted.zone_set_count,
            namespace_matrix_verified: emitted.namespace_matrix_verified,
            structural_equivalence_verified: emitted
                .selector_equivalence
                .structural_equivalence_verified,
            selector_equivalence_verified: emitted
                .selector_equivalence
                .selector_equivalence_verified,
            selector_probes_evaluated: emitted.selector_equivalence.probes_evaluated,
            selector_diffs: emitted.selector_equivalence.selector_diffs,
            requires_manual_review,
        },
        starter_toml: emitted.toml,
    }
}

/// Audits a single in-memory BIND `named.conf` string without following `include` directives,
/// using default [`BindAuditOptions`].
pub fn audit_named_conf_text(source_path: &str, text: &str) -> Result<BindAuditReport, String> {
    audit_named_conf_text_with_options(source_path, text, BindAuditOptions::default())
}

/// Audits a single in-memory BIND `named.conf` string with explicit [`BindAuditOptions`]
/// (including `max_probes` qualification budget and cooperative `cancel` flag).
pub fn audit_named_conf_text_with_options(
    source_path: &str,
    text: &str,
    options: BindAuditOptions<'_>,
) -> Result<BindAuditReport, String> {
    let tokens = tokenize(text)?;
    let mut parser = Parser::new(&tokens, source_path);
    let statements = parser.parse_statements(false)?;
    let model = extract_semantic_model(&statements, Vec::new(), Vec::new(), false);
    Ok(build_report(
        source_path,
        model,
        vec![source_path.to_owned()],
        false,
        &options,
    ))
}

/// Audits a multi-file BIND configuration bundle bounded strictly within `options.root`.
pub fn audit_bind_bundle(
    named_conf: &Path,
    options: BindAuditOptions<'_>,
) -> Result<BindAuditReport, String> {
    let bundle = load_bundle(named_conf, options.root)?;
    let model = extract_semantic_model(
        &bundle.statements,
        bundle.diagnostics,
        bundle.unresolved,
        true,
    );
    Ok(build_report(
        &bundle.source_label,
        model,
        bundle.included_files,
        true,
        &options,
    ))
}

/// Formats a concise human-readable summary of [`BindAuditReport`].
#[must_use]
pub fn format_bind_audit_human(report: &BindAuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "BIND Audit: {}", report.source_path);
    let _ = writeln!(
        out,
        "  Files: {}  ACLs: {}  Keys: {} (secrets redacted)  Views: {}  Shared zones: {}  Zone sets: {}",
        report.completeness.included_files.len(),
        report.acls.len(),
        report.keys.len(),
        report.views.len(),
        report.shared_zones.len(),
        report.completeness.zone_set_count
    );
    let b = report.completeness.breakdown;
    let _ = writeln!(
        out,
        "\nMigration Completeness: {:.1}% (auto={} transform={} manual={} unsupported={} unrecognized={} unresolved={})",
        report.completeness.completeness_pct,
        b.automatically_transferable,
        b.transferable_with_transformation,
        b.manual_intervention_required,
        b.unsupported,
        b.unrecognized,
        report.completeness.unresolved_dependencies.len()
    );
    let _ = writeln!(
        out,
        "  Assurance level: {:?}  Namespace matrix verified: {}  Structural: {}  Selector equivalence verified: {} ({} probes, {} diffs)  Requires manual review: {}",
        report.assurance_level,
        report.completeness.namespace_matrix_verified,
        report.completeness.structural_equivalence_verified,
        report.completeness.selector_equivalence_verified,
        report.completeness.selector_probes_evaluated,
        report.completeness.selector_diffs.len(),
        report.completeness.requires_manual_review
    );
    let sc = &report.selector_coverage;
    let _ = writeln!(
        out,
        "  Selector coverage: views={} reachable={} pos={} neg={} shadowed={} partial_shadowed={} unexercised={} neg_cov_complete={} mismatches={}",
        sc.total_views,
        sc.reachable_views,
        sc.positively_exercised_views,
        sc.negatively_exercised_views,
        sc.fully_shadowed_views.len(),
        sc.partially_shadowed_views.len(),
        sc.unexercised_views.len(),
        sc.predicate_negative_coverage_complete,
        sc.mismatched_decisions
    );
    if !sc.fully_shadowed_views.is_empty() {
        let _ = writeln!(
            out,
            "  Fully shadowed views: {}",
            sc.fully_shadowed_views.join(", ")
        );
    }
    if !sc.partially_shadowed_views.is_empty() {
        let _ = writeln!(
            out,
            "  Partially shadowed views: {}",
            sc.partially_shadowed_views.join(", ")
        );
    }
    if !sc.views_missing_predicate_negative_coverage.is_empty() {
        let _ = writeln!(
            out,
            "  Missing predicate negative coverage: {}",
            sc.views_missing_predicate_negative_coverage.join(", ")
        );
    }
    if !sc.unexercised_views.is_empty() {
        let _ = writeln!(
            out,
            "  Unexercised views: {}",
            sc.unexercised_views.join(", ")
        );
    }
    if !report.completeness.selector_diffs.is_empty() {
        let _ = writeln!(
            out,
            "\nSelector behavioural mismatches (BIND OR vs dnsr AND):"
        );
        for diff in report.completeness.selector_diffs.iter().take(16) {
            let _ = writeln!(
                out,
                "  ! client={} dest={:?} tsig={:?} rd={} -> bind={:?} dnsr={:?} ({})",
                diff.client_ip,
                diff.destination_ip,
                diff.tsig_key,
                diff.rd,
                diff.bind_view,
                diff.dnsr_view,
                diff.reason
            );
        }
    }
    if !report.completeness.included_files.is_empty() {
        let _ = writeln!(
            out,
            "  Included files: {}",
            report.completeness.included_files.join(", ")
        );
    }
    if !report.views.is_empty() {
        let _ = writeln!(out, "\nViews:");
        for v in &report.views {
            let loc = v
                .location
                .as_ref()
                .map_or_else(String::new, |l| format!(" [{l}]"));
            let _ = writeln!(
                out,
                "  - {}{loc} (clients={} dests={} tsig={} zones={} rpz={} rd_only={:?} recursion={:?})",
                v.name,
                v.clients.len(),
                v.destinations.len(),
                v.tsig_keys.len(),
                v.zones.len(),
                v.rpz_zones.len(),
                v.match_recursive_only,
                v.recursion
            );
        }
    }
    if !report.shared_zones.is_empty() {
        let _ = writeln!(out, "\nShared [zone_sets] candidates:");
        for s in &report.shared_zones {
            let _ = writeln!(
                out,
                "  - {} ({} views, same_file={})",
                s.origin,
                s.views.len(),
                s.same_file
            );
        }
    }
    if !report.completeness.manual_conversion_items.is_empty() {
        let _ = writeln!(out, "\nManual conversion items:");
        for item in &report.completeness.manual_conversion_items {
            let loc = item
                .location
                .as_ref()
                .map_or_else(String::new, |l| format!(" [{l}]"));
            let _ = writeln!(out, "  * {}{loc}: {}", item.name, item.note);
        }
    }
    if !report.completeness.unresolved_dependencies.is_empty() {
        let _ = writeln!(out, "\nUnresolved dependencies:");
        for dep in &report.completeness.unresolved_dependencies {
            let loc = dep
                .location
                .as_ref()
                .map_or_else(String::new, |l| format!(" [{l}]"));
            let _ = writeln!(out, "  ! {}{loc}: {}", dep.kind, dep.detail);
        }
    }
    if !report.diagnostics.is_empty() {
        let _ = writeln!(out, "\nDiagnostics:");
        for d in &report.diagnostics {
            let _ = writeln!(out, "  ! {d}");
        }
    }
    if !report.unsupported_directives.is_empty() {
        let _ = writeln!(
            out,
            "\nUnsupported/review directives: {}",
            report.unsupported_directives.join(", ")
        );
    }
    out.trim_end().to_owned()
}
