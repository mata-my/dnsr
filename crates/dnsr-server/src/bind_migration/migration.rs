//! Scope-aware 5-category BIND directive classifier with zero silent drops.

use std::collections::BTreeSet;

use serde::Serialize;

use super::bundle::UnresolvedDependency;
use super::lexer::SourceLocation;
use super::semantic::{BindViewSummary, RawDirective};

/// Block scope where a BIND directive appeared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectiveScope {
    /// Top-level `named.conf` scope.
    TopLevel,
    /// Inside an `options { ... };` block.
    Options,
    /// Inside a `view "..." { ... };` block.
    View,
    /// Inside a `zone "..." { ... };` block.
    Zone,
}

/// Five-category migration classification for every encountered BIND directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectiveCategory {
    /// Maps directly into `dnsrd.toml` with verified equivalent semantics.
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

/// One classified directive with typed scope, emitted/verified flags, and `file:line` provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassifiedDirective {
    /// Classification assigned to this directive.
    pub category: DirectiveCategory,
    /// Typed block scope where this directive appeared.
    pub scope: DirectiveScope,
    /// Full scoped path (`top`, `options`, `view(<name>)`, `<scope>:zone(<origin>)`).
    pub scope_path: String,
    /// Lowercase directive keyword.
    pub keyword: String,
    /// Scoped display identifier.
    pub name: String,
    /// `true` when starter `dnsrd.toml` emitted a corresponding setting.
    pub emitted: bool,
    /// `true` when emitted semantics were verified automatically against BIND behaviour.
    pub verified: bool,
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

pub(crate) struct ClassificationContext<'a> {
    pub(crate) views: &'a [BindViewSummary],
    pub(crate) includes_followed: bool,
    pub(crate) emitted_global_recursion: bool,
    pub(crate) namespace_matrix_verified: bool,
    pub(crate) selector_equivalence_verified: bool,
}

fn is_unsupported_keyword(kw: &str) -> bool {
    matches!(
        kw,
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
            | "lwres"
    )
}

fn is_known_manual_keyword(kw: &str) -> bool {
    matches!(
        kw,
        "listen-on"
            | "listen-on-v6"
            | "directory"
            | "pid-file"
            | "minimal-responses"
            | "notify"
            | "dump-file"
            | "statistics-file"
            | "memstatistics-file"
            | "session-keyfile"
            | "forwarders"
            | "forward"
            | "response-policy"
            | "allow-query"
            | "allow-recursion"
            | "allow-transfer"
            | "dnssec-validation"
            | "dns64"
            | "rate-limit"
            | "controls"
            | "rndc"
            | "allow-update"
            | "update-policy"
            | "auto-dnssec"
            | "inline-signing"
            | "key-directory"
            | "also-notify"
            | "masters"
            | "primaries"
            | "check-names"
            | "zone-statistics"
            | "max-transfer-time-in"
    )
}

fn classify_directive(
    raw: &RawDirective,
    ctx: &ClassificationContext<'_>,
) -> (DirectiveCategory, bool, bool, &'static str) {
    let kw = raw.keyword.as_str();
    let owner_view = raw
        .owner_view
        .as_deref()
        .and_then(|name| ctx.views.iter().find(|v| v.name == name));
    let view_selector_ok = owner_view.is_none_or(|v| {
        !v.has_untranslatable_client
            && !v.has_mixed_or_tsig_selector
            && v.match_destination_keys.is_empty()
            && ctx.selector_equivalence_verified
    });

    match raw.scope_kind {
        DirectiveScope::TopLevel => match kw {
            "acl" => (
                DirectiveCategory::AutomaticallyTransferable,
                true,
                ctx.selector_equivalence_verified,
                "Expanded into view selector entries.",
            ),
            "key" => (
                DirectiveCategory::TransferableWithTransformation,
                true,
                false,
                "Emitted as redacted `[[tsig_keys]]` placeholder; replace `secret_b64` manually.",
            ),
            "view" => {
                if view_selector_ok && ctx.namespace_matrix_verified {
                    (
                        DirectiveCategory::AutomaticallyTransferable,
                        true,
                        true,
                        "Emitted directly into starter `dnsrd.toml`.",
                    )
                } else {
                    (
                        DirectiveCategory::ManualInterventionRequired,
                        true,
                        false,
                        "View selectors or namespace matrix require manual review before cutover.",
                    )
                }
            }
            "zone" => {
                if matches!(raw.owner_zone_type.as_deref(), Some("forward" | "hint")) {
                    (
                        DirectiveCategory::ManualInterventionRequired,
                        false,
                        false,
                        "Forward/hint zones are not emitted as authoritative zones; configure explicitly.",
                    )
                } else {
                    (
                        DirectiveCategory::AutomaticallyTransferable,
                        true,
                        ctx.namespace_matrix_verified,
                        "Emitted directly into starter `dnsrd.toml`.",
                    )
                }
            }
            "include" if ctx.includes_followed => (
                DirectiveCategory::AutomaticallyTransferable,
                true,
                true,
                "Expanded recursively within `--root`.",
            ),
            "include" => (
                DirectiveCategory::ManualInterventionRequired,
                false,
                false,
                "Pass `--root <DIR>` to expand recursive `include` directives safely.",
            ),
            _ if is_unsupported_keyword(kw) => (
                DirectiveCategory::Unsupported,
                false,
                false,
                "Not directly supported by `dnsrd`; replace with equivalent architecture.",
            ),
            _ if is_known_manual_keyword(kw) => (
                DirectiveCategory::ManualInterventionRequired,
                false,
                false,
                "Not auto-emitted into starter `dnsrd.toml`; review and configure explicitly.",
            ),
            _ => (
                DirectiveCategory::Unrecognized,
                false,
                false,
                "Unrecognized BIND directive; review manually before cutover.",
            ),
        },
        DirectiveScope::Options => match kw {
            "recursion" if ctx.emitted_global_recursion => (
                DirectiveCategory::AutomaticallyTransferable,
                true,
                true,
                "Inherited as effective `[views.resolution] recursion` default for views without an override.",
            ),
            "recursion" => (
                DirectiveCategory::ManualInterventionRequired,
                false,
                false,
                "Global `options { recursion ...; }` was not emitted into starter `dnsrd.toml`; set explicitly.",
            ),
            "include" if ctx.includes_followed => (
                DirectiveCategory::AutomaticallyTransferable,
                true,
                true,
                "Expanded recursively within `--root`.",
            ),
            "include" => (
                DirectiveCategory::ManualInterventionRequired,
                false,
                false,
                "Pass `--root <DIR>` to expand recursive `include` directives safely.",
            ),
            _ if is_unsupported_keyword(kw) => (
                DirectiveCategory::Unsupported,
                false,
                false,
                "Not directly supported by `dnsrd`; replace with equivalent architecture.",
            ),
            _ if is_known_manual_keyword(kw) => (
                DirectiveCategory::ManualInterventionRequired,
                false,
                false,
                "Not auto-emitted from `options`; configure explicitly in `dnsrd.toml`.",
            ),
            _ => (
                DirectiveCategory::Unrecognized,
                false,
                false,
                "Unrecognized `options` directive; review manually before cutover.",
            ),
        },
        DirectiveScope::View => match kw {
            "match-clients" | "match-destinations" | "match-recursive-only" => {
                if view_selector_ok {
                    (
                        DirectiveCategory::AutomaticallyTransferable,
                        true,
                        true,
                        "Emitted into starter `dnsrd.toml` and verified against BIND view order.",
                    )
                } else {
                    (
                        DirectiveCategory::ManualInterventionRequired,
                        true,
                        false,
                        "Selector semantics differ from BIND (mixed OR/AND or untranslatable ACL); review manually.",
                    )
                }
            }
            "recursion" => (
                DirectiveCategory::AutomaticallyTransferable,
                true,
                true,
                "Emitted directly into `[views.resolution]`.",
            ),
            "zone" => {
                if matches!(raw.owner_zone_type.as_deref(), Some("forward" | "hint")) {
                    (
                        DirectiveCategory::ManualInterventionRequired,
                        false,
                        false,
                        "Forward/hint zones are not emitted as authoritative zones; configure explicitly.",
                    )
                } else {
                    (
                        DirectiveCategory::AutomaticallyTransferable,
                        true,
                        ctx.namespace_matrix_verified,
                        "Emitted directly into starter `dnsrd.toml`.",
                    )
                }
            }
            "include" if ctx.includes_followed => (
                DirectiveCategory::AutomaticallyTransferable,
                true,
                true,
                "Expanded recursively within `--root`.",
            ),
            "include" => (
                DirectiveCategory::ManualInterventionRequired,
                false,
                false,
                "Pass `--root <DIR>` to expand recursive `include` directives safely.",
            ),
            _ if is_unsupported_keyword(kw) => (
                DirectiveCategory::Unsupported,
                false,
                false,
                "Not directly supported by `dnsrd`; replace with equivalent architecture.",
            ),
            _ if is_known_manual_keyword(kw) => (
                DirectiveCategory::ManualInterventionRequired,
                false,
                false,
                "Not auto-emitted from `view`; configure explicitly in `dnsrd.toml`.",
            ),
            _ => (
                DirectiveCategory::Unrecognized,
                false,
                false,
                "Unrecognized `view` directive; review manually before cutover.",
            ),
        },
        DirectiveScope::Zone => match kw {
            "type" | "file" => {
                if matches!(raw.owner_zone_type.as_deref(), Some("forward" | "hint")) {
                    (
                        DirectiveCategory::ManualInterventionRequired,
                        false,
                        false,
                        "Forward/hint zone settings are not auto-emitted as authoritative zones.",
                    )
                } else {
                    (
                        DirectiveCategory::AutomaticallyTransferable,
                        true,
                        ctx.namespace_matrix_verified,
                        "Emitted directly into starter `dnsrd.toml`.",
                    )
                }
            }
            _ if is_unsupported_keyword(kw) => (
                DirectiveCategory::Unsupported,
                false,
                false,
                "Not directly supported by `dnsrd`; replace with equivalent architecture.",
            ),
            _ if is_known_manual_keyword(kw) => (
                DirectiveCategory::ManualInterventionRequired,
                false,
                false,
                "Not auto-emitted from `zone`; configure explicitly in `dnsrd.toml`.",
            ),
            _ => (
                DirectiveCategory::Unrecognized,
                false,
                false,
                "Unrecognized `zone` directive; review manually before cutover.",
            ),
        },
    }
}

pub(crate) fn classify_all(
    raw_directives: &[RawDirective],
    unresolved: &[UnresolvedDependency],
    ctx: &ClassificationContext<'_>,
) -> (
    Vec<ClassifiedDirective>,
    ClassificationBreakdown,
    Vec<String>,
    f64,
) {
    let mut classified = Vec::with_capacity(raw_directives.len());
    let mut breakdown = ClassificationBreakdown::default();
    let mut unsupported_set: BTreeSet<String> = BTreeSet::new();
    let mut verified_count: usize = 0;

    for raw in raw_directives {
        let (category, emitted, verified, guidance) = classify_directive(raw, ctx);
        if emitted && verified {
            verified_count = verified_count.saturating_add(1);
        }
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
            scope: raw.scope_kind,
            scope_path: raw.scope.clone(),
            keyword: raw.keyword.clone(),
            name: raw.detail_name.clone(),
            emitted,
            verified,
            location: Some(raw.location.clone()),
            guidance: String::from(guidance),
        });
    }

    let total = breakdown.total().saturating_add(unresolved.len());
    let completeness_pct = if total == 0 {
        100.0
    } else {
        ((verified_count as f64) / (total as f64) * 1000.0).round() / 10.0
    };
    (
        classified,
        breakdown,
        unsupported_set.into_iter().collect(),
        completeness_pct,
    )
}
