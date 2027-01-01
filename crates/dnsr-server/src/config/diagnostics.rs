//! Static conflict, shadowing, and selector diagnostics for multi-view configurations.

use super::schema::{ResolvedConfig, ResolvedViewConfig};

/// Classification of a static diagnostic reported by [`diagnose_view_conflicts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewDiagnosticKind {
    /// An earlier view completely subsumes a later view, making it unreachable.
    ShadowedView,
    /// Two non-default views share overlapping client/destination/TSIG space, creating
    /// order-dependent matching precedence.
    OverlappingClients,
    /// A non-default view defines no selector clauses and can never match.
    EmptyNonDefaultView,
}

/// One static conflict or shadowing diagnostic emitted for a [`ResolvedConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewDiagnostic {
    /// Diagnostic category.
    pub kind: ViewDiagnosticKind,
    /// Name of the affected view.
    pub view: String,
    /// Earlier view responsible for shadowing or overlapping, when applicable.
    pub shadowed_by: Option<String>,
    /// Human-readable explanation of the conflict.
    pub message: String,
}

fn is_empty_selector(v: &ResolvedViewConfig) -> bool {
    v.match_clients.is_empty()
        && v.match_destinations.is_empty()
        && v.match_tsig_keys.is_empty()
        && !v.match_recursive_only
}

fn view_subsumes(outer: &ResolvedViewConfig, inner: &ResolvedViewConfig) -> bool {
    if is_empty_selector(outer) || is_empty_selector(inner) {
        return false;
    }
    let clients_cover = outer.match_clients.is_empty()
        || (!inner.match_clients.is_empty()
            && inner
                .match_clients
                .iter()
                .all(|bc| outer.match_clients.iter().any(|ac| ac.covers(bc))));
    let dests_cover = outer.match_destinations.is_empty()
        || (!inner.match_destinations.is_empty()
            && inner
                .match_destinations
                .iter()
                .all(|bd| outer.match_destinations.iter().any(|ad| ad.covers(bd))));
    let tsig_cover = outer.match_tsig_keys.is_empty()
        || (!inner.match_tsig_keys.is_empty()
            && inner
                .match_tsig_keys
                .iter()
                .all(|bk| outer.match_tsig_keys.iter().any(|ak| ak == bk)));
    let rd_cover = !outer.match_recursive_only || inner.match_recursive_only;
    clients_cover && dests_cover && tsig_cover && rd_cover
}

fn views_overlap(a: &ResolvedViewConfig, b: &ResolvedViewConfig) -> bool {
    if is_empty_selector(a) || is_empty_selector(b) {
        return false;
    }
    // Split recursive-only vs unrestricted views are intentional RD=1 / RD=0 routing patterns.
    if a.match_recursive_only != b.match_recursive_only {
        return false;
    }
    let clients_overlap = a.match_clients.is_empty()
        || b.match_clients.is_empty()
        || a.match_clients
            .iter()
            .any(|ac| b.match_clients.iter().any(|bc| ac.overlaps(bc)));
    let dests_overlap = a.match_destinations.is_empty()
        || b.match_destinations.is_empty()
        || a.match_destinations
            .iter()
            .any(|ad| b.match_destinations.iter().any(|bd| ad.overlaps(bd)));
    let tsig_overlap = a.match_tsig_keys.is_empty()
        || b.match_tsig_keys.is_empty()
        || a.match_tsig_keys
            .iter()
            .any(|ak| b.match_tsig_keys.iter().any(|bk| ak == bk));
    clients_overlap && dests_overlap && tsig_overlap
}

/// Evaluates ordered non-default views for unreachable shadowing, overlapping selectors, and empty
/// non-default definitions.
#[must_use]
pub fn diagnose_view_conflicts(cfg: &ResolvedConfig) -> Vec<ViewDiagnostic> {
    let non_default: Vec<&ResolvedViewConfig> =
        cfg.views.iter().filter(|v| !v.is_default).collect();
    let mut diagnostics = Vec::new();

    for (idx, view) in non_default.iter().enumerate() {
        if is_empty_selector(view) {
            diagnostics.push(ViewDiagnostic {
                kind: ViewDiagnosticKind::EmptyNonDefaultView,
                view: view.name.clone(),
                shadowed_by: None,
                message: format!(
                    "non-default view `{}` defines no match selectors and can never match",
                    view.name
                ),
            });
            continue;
        }
        let mut shadowed = false;
        for earlier in non_default.iter().take(idx) {
            if view_subsumes(earlier, view) {
                diagnostics.push(ViewDiagnostic {
                    kind: ViewDiagnosticKind::ShadowedView,
                    view: view.name.clone(),
                    shadowed_by: Some(earlier.name.clone()),
                    message: format!(
                        "view `{}` is completely shadowed by earlier view `{}`",
                        view.name, earlier.name
                    ),
                });
                shadowed = true;
                break;
            }
        }
        if shadowed {
            continue;
        }
        for earlier in non_default.iter().take(idx) {
            if views_overlap(earlier, view) {
                diagnostics.push(ViewDiagnostic {
                    kind: ViewDiagnosticKind::OverlappingClients,
                    view: view.name.clone(),
                    shadowed_by: Some(earlier.name.clone()),
                    message: format!(
                        "view `{}` overlaps earlier view `{}` (first-match order determines selection)",
                        view.name, earlier.name
                    ),
                });
            }
        }
    }

    diagnostics
}
