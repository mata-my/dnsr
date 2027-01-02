//! Reusable, read-only multi-file BIND configuration bundle auditor and migration engine.

mod bundle;
mod emit;
mod lexer;
mod migration;
mod parser;
mod report;
mod semantic;

pub use bundle::UnresolvedDependency;
pub use emit::{
    DEFAULT_MAX_SELECTOR_PROBES, SelectorBehaviourDiff, SelectorCoverageSummary,
    SelectorEquivalenceReport, verify_namespace_matrix, verify_selector_equivalence,
};
pub use lexer::SourceLocation;
pub use migration::{
    ClassificationBreakdown, ClassifiedDirective, DirectiveCategory, DirectiveScope,
};
pub use report::{
    BindAuditOptions, BindAuditReport, MigrationAssuranceLevel, MigrationCompleteness,
    MigrationItem, audit_bind_bundle, audit_named_conf_text, audit_named_conf_text_with_options,
    format_bind_audit_human,
};
pub use semantic::{
    BindKeySummary, BindViewSummary, BindZoneSummary, NamespaceMatrix, SharedZoneCandidate,
};
