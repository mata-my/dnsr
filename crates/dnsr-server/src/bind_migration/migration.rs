//! Honest 5-category BIND directive classifier with zero silent drops.

use std::collections::BTreeSet;

use serde::Serialize;

use super::bundle::UnresolvedDependency;
use super::lexer::SourceLocation;
use super::semantic::RawDirective;

/// Five-category migration classification for every encountered BIND directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectiveCategory {
    /// Maps directly into `dnsrd.toml` with equivalent semantics.
    AutomaticallyTransferable,
    /// Maps into `dnsrd.toml` after syntax/concept transformation.
    TransferableWithTransformation,
    /// Requires operator decision or manual configuration review before cutover.
    ManualInterventionRequired,
    /// Recognized BIND feature not yet supported by `dnsrd`.
    Unsupported,
    /// Unknown or vendor-specific directive encountered in any block scope.
    Unrecognized,
}

impl DirectiveCategory {
    /// Returns `true` when the directive requires manual review before migration cutover.
    #[must_use]
    pub const fn needs_review(self) -> bool {
        matches!(
            self,
            Self::ManualInterventionRequired | Self::Unsupported | Self::Unrecognized
        )
    }
}

/// One classified directive with scope and `file:line` provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassifiedDirective {
    /// Classification assigned to this directive.
    pub category: DirectiveCategory,
    /// Block scope (`top`, `options`, `view(<name>)`, `<scope>:zone(<origin>)`).
    pub scope: String,
    /// Lowercase directive keyword.
    pub keyword: String,
    /// Scoped display identifier.
    pub name: String,
    /// Exact source provenance.
    pub location: Option<SourceLocation>,
    /// Concise migration guidance.
    pub guidance: String,
}

/// Summary counts across all 5 [`DirectiveCategory`] buckets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ClassificationBreakdown {
    /// Count of [`DirectiveCategory::AutomaticallyTransferable`] directives.
    pub automatically_transferable: usize,
    /// Count of [`DirectiveCategory::TransferableWithTransformation`] directives.
    pub transferable_with_transformation: usize,
    /// Count of [`DirectiveCategory::ManualInterventionRequired`] directives.
    pub manual_intervention_required: usize,
    /// Count of [`DirectiveCategory::Unsupported`] directives.
    pub unsupported: usize,
    /// Count of [`DirectiveCategory::Unrecognized`] directives.
    pub unrecognized: usize,
}

impl ClassificationBreakdown {
    /// Total directives classified across all 5 buckets.
    #[must_use]
    pub const fn total(self) -> usize {
        self.automatically_transferable
            .saturating_add(self.transferable_with_transformation)
            .saturating_add(self.manual_intervention_required)
            .saturating_add(self.unsupported)
            .saturating_add(self.unrecognized)
    }

    /// Count of directives that map automatically (with or without transformation).
    #[must_use]
    pub const fn transferable_total(self) -> usize {
        self.automatically_transferable
            .saturating_add(self.transferable_with_transformation)
    }

    /// `true` when any directive requires manual intervention, is unsupported, or unrecognized.
    #[must_use]
    pub const fn has_review_items(self) -> bool {
        self.manual_intervention_required > 0 || self.unsupported > 0 || self.unrecognized > 0
    }
}

fn classify_directive(kw: &str, includes_followed: bool) -> (DirectiveCategory, &'static str) {
    match kw {
        "acl"
        | "key"
        | "view"
        | "zone"
        | "match-clients"
        | "match-destinations"
        | "match-recursive-only"
        | "recursion"
        | "type"
        | "file" => (
            DirectiveCategory::AutomaticallyTransferable,
            "Emitted directly into starter `dnsrd.toml`.",
        ),
        "include" if includes_followed => (
            DirectiveCategory::AutomaticallyTransferable,
            "Expanded recursively within `--root`.",
        ),
        "include" => (
            DirectiveCategory::ManualInterventionRequired,
            "Pass `--root <DIR>` to expand recursive `include` directives safely.",
        ),
        "listen-on" | "listen-on-v6" | "directory" | "pid-file" | "minimal-responses"
        | "notify" | "dump-file" | "statistics-file" | "memstatistics-file" | "session-keyfile" => {
            (
                DirectiveCategory::ManualInterventionRequired,
                "Not auto-emitted into starter `dnsrd.toml`; review and configure explicitly.",
            )
        }
        "forwarders" | "forward" | "response-policy" | "allow-query" | "allow-recursion"
        | "allow-transfer" | "dnssec-validation" => (
            DirectiveCategory::ManualInterventionRequired,
            "Not auto-emitted into starter `dnsrd.toml`; map manually to forwarding, access_control, policy_sets, or DNSSEC config.",
        ),
        "dns64" => (
            DirectiveCategory::ManualInterventionRequired,
            "Map manually to `[dns64]` prefix synthesis configuration in `dnsrd.toml`.",
        ),
        "rate-limit" => (
            DirectiveCategory::ManualInterventionRequired,
            "Map manually to `[security.rrl]` response rate limiting settings.",
        ),
        "controls" | "rndc" => (
            DirectiveCategory::ManualInterventionRequired,
            "Replace with `dnsrd` authenticated admin HTTP endpoint.",
        ),
        "allow-update" | "update-policy" => (
            DirectiveCategory::ManualInterventionRequired,
            "Map manually to `[[update_acls]]` with TSIG key and owner scope.",
        ),
        "auto-dnssec" | "inline-signing" | "key-directory" => (
            DirectiveCategory::ManualInterventionRequired,
            "Configure `dnsrd` inline DNSSEC signing keys and rollover policy explicitly.",
        ),
        "also-notify" | "masters" | "primaries" => (
            DirectiveCategory::ManualInterventionRequired,
            "Map manually to `[[secondary_zones]]` primary/notify settings.",
        ),
        "check-names" | "zone-statistics" | "max-transfer-time-in" => (
            DirectiveCategory::ManualInterventionRequired,
            "Review policy equivalence in `dnsrd` zone validation and transfer limits.",
        ),
        "logging"
        | "dlz"
        | "dyndb"
        | "geoip-directory"
        | "server"
        | "trusted-keys"
        | "managed-keys"
        | "attach-cache"
        | "plugin"
        | "statistics-channels"
        | "lwres" => (
            DirectiveCategory::Unsupported,
            "Not directly supported by `dnsrd`; replace with equivalent architecture.",
        ),
        _ => (
            DirectiveCategory::Unrecognized,
            "Unrecognized BIND directive; review manually before cutover.",
        ),
    }
}

pub(crate) fn classify_all(
    raw_directives: &[RawDirective],
    unresolved: &[UnresolvedDependency],
    includes_followed: bool,
) -> (
    Vec<ClassifiedDirective>,
    ClassificationBreakdown,
    Vec<String>,
    f64,
) {
    let mut classified = Vec::with_capacity(raw_directives.len());
    let mut breakdown = ClassificationBreakdown::default();
    let mut unsupported_set: BTreeSet<String> = BTreeSet::new();

    for raw in raw_directives {
        let (category, guidance) = classify_directive(&raw.keyword, includes_followed);
        match category {
            DirectiveCategory::AutomaticallyTransferable => {
                breakdown.automatically_transferable =
                    breakdown.automatically_transferable.saturating_add(1);
            }
            DirectiveCategory::TransferableWithTransformation => {
                breakdown.transferable_with_transformation =
                    breakdown.transferable_with_transformation.saturating_add(1);
            }
            DirectiveCategory::ManualInterventionRequired => {
                breakdown.manual_intervention_required =
                    breakdown.manual_intervention_required.saturating_add(1);
                unsupported_set.insert(raw.keyword.clone());
            }
            DirectiveCategory::Unsupported => {
                breakdown.unsupported = breakdown.unsupported.saturating_add(1);
                unsupported_set.insert(raw.keyword.clone());
            }
            DirectiveCategory::Unrecognized => {
                breakdown.unrecognized = breakdown.unrecognized.saturating_add(1);
                unsupported_set.insert(raw.keyword.clone());
            }
        }
        classified.push(ClassifiedDirective {
            category,
            scope: raw.scope.clone(),
            keyword: raw.keyword.clone(),
            name: raw.detail_name.clone(),
            location: Some(raw.location.clone()),
            guidance: String::from(guidance),
        });
    }

    let total = breakdown.total().saturating_add(unresolved.len());
    let completeness_pct = if total == 0 {
        100.0
    } else {
        ((breakdown.transferable_total() as f64) / (total as f64) * 1000.0).round() / 10.0
    };
    (
        classified,
        breakdown,
        unsupported_set.into_iter().collect(),
        completeness_pct,
    )
}
