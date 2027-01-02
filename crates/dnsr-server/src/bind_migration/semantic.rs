//! Semantic extraction across flattened BIND statements: cross-file ACL expansion, redacted
//! TSIG key collection, view/zone/directive inventory, overlap diagnostics, and canonical
//! `(view_name -> zone_origin -> file_path)` namespace matrix.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use super::bundle::UnresolvedDependency;
use super::lexer::SourceLocation;
use super::migration::DirectiveScope;
use super::parser::Statement;

/// Canonical per-view namespace matrix: `view_name -> (normalized_zone_origin -> file_path)`.
pub type NamespaceMatrix = BTreeMap<String, BTreeMap<String, Option<String>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CidrNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrNet {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let (addr_str, prefix_str) = match raw.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (raw, None),
        };
        let ip: IpAddr = addr_str.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_str {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 32,
                };
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Some(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_str {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 128,
                };
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Some(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub(crate) const fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    network: a,
                    mask: ma,
                },
                Self::V4 {
                    network: b,
                    mask: mb,
                },
            ) => {
                let common = ma & mb;
                (a & common) == (b & common)
            }
            (
                Self::V6 {
                    network: a,
                    mask: ma,
                },
                Self::V6 {
                    network: b,
                    mask: mb,
                },
            ) => {
                let common = ma & mb;
                (a & common) == (b & common)
            }
            _ => false,
        }
    }

    pub(crate) const fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (v4.to_bits() & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (v6.to_bits() & mask) == network,
            _ => false,
        }
    }

    pub(crate) const fn sample_ip(self) -> IpAddr {
        match self {
            Self::V4 { network, mask } => {
                let addr = if mask.count_ones() <= 30 {
                    network | 1
                } else {
                    network
                };
                IpAddr::V4(Ipv4Addr::from_bits(addr))
            }
            Self::V6 { network, mask } => {
                let addr = if mask.count_ones() <= 126 {
                    network | 1
                } else {
                    network
                };
                IpAddr::V6(Ipv6Addr::from_bits(addr))
            }
        }
    }

    /// Returns the inclusive `(start, end)` integer interval for IPv4 prefixes.
    pub(crate) const fn v4_range(self) -> Option<(u32, u32)> {
        match self {
            Self::V4 { network, mask } => Some((network, network | !mask)),
            Self::V6 { .. } => None,
        }
    }

    /// Returns the inclusive `(start, end)` integer interval for IPv6 prefixes.
    pub(crate) const fn v6_range(self) -> Option<(u128, u128)> {
        match self {
            Self::V6 { network, mask } => Some((network, network | !mask)),
            Self::V4 { .. } => None,
        }
    }
}

/// Finds an IP address inside `target` not covered by any prefix in `blockers`.
pub(crate) fn find_uncovered_ip(target: CidrNet, blockers: &[CidrNet]) -> Option<IpAddr> {
    if let Some((start, end)) = target.v4_range() {
        let mut cuts: Vec<(u32, u32)> = blockers
            .iter()
            .filter_map(|b| b.v4_range())
            .filter(|&(bs, be)| be >= start && bs <= end)
            .map(|(bs, be)| (bs.max(start), be.min(end)))
            .collect();
        cuts.sort_unstable_by_key(|&(s, e)| (s, e));
        let mut cursor = start;
        for (bs, be) in cuts {
            if bs > cursor {
                let pick = if cursor == start && bs.saturating_sub(cursor) > 1 {
                    cursor.saturating_add(1)
                } else {
                    cursor
                };
                return Some(IpAddr::V4(Ipv4Addr::from_bits(pick)));
            }
            if be == u32::MAX {
                return None;
            }
            cursor = cursor.max(be.saturating_add(1));
            if cursor > end {
                return None;
            }
        }
        let pick = if cursor == start && end.saturating_sub(cursor) > 1 {
            cursor.saturating_add(1)
        } else {
            cursor
        };
        return Some(IpAddr::V4(Ipv4Addr::from_bits(pick)));
    }
    if let Some((start, end)) = target.v6_range() {
        let mut cuts: Vec<(u128, u128)> = blockers
            .iter()
            .filter_map(|b| b.v6_range())
            .filter(|&(bs, be)| be >= start && bs <= end)
            .map(|(bs, be)| (bs.max(start), be.min(end)))
            .collect();
        cuts.sort_unstable_by_key(|&(s, e)| (s, e));
        let mut cursor = start;
        for (bs, be) in cuts {
            if bs > cursor {
                let pick = if cursor == start && bs.saturating_sub(cursor) > 1 {
                    cursor.saturating_add(1)
                } else {
                    cursor
                };
                return Some(IpAddr::V6(Ipv6Addr::from_bits(pick)));
            }
            if be == u128::MAX {
                return None;
            }
            cursor = cursor.max(be.saturating_add(1));
            if cursor > end {
                return None;
            }
        }
        let pick = if cursor == start && end.saturating_sub(cursor) > 1 {
            cursor.saturating_add(1)
        } else {
            cursor
        };
        return Some(IpAddr::V6(Ipv6Addr::from_bits(pick)));
    }
    None
}

impl std::fmt::Display for CidrNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::V4 { network, mask } => {
                write!(f, "{}/{}", Ipv4Addr::from(network), mask.count_ones())
            }
            Self::V6 { network, mask } => {
                write!(f, "{}/{}", Ipv6Addr::from(network), mask.count_ones())
            }
        }
    }
}

/// Redacted summary of one BIND `key` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BindKeySummary {
    /// TSIG key owner name.
    pub name: String,
    /// Configured HMAC algorithm (`"unknown"` if omitted).
    pub algorithm: String,
    /// Always `true`; raw secrets are never stored or printed.
    pub secret_redacted: bool,
    /// Source location of this `key` block.
    pub location: Option<SourceLocation>,
}

/// Summary of one BIND `zone` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BindZoneSummary {
    /// Zone origin name.
    pub origin: String,
    /// Zone type (`primary`, `master`, `secondary`, `slave`, `forward`, etc.).
    pub zone_type: String,
    /// Optional master/backing file path.
    pub file: Option<String>,
    /// Zone-level forwarders (for `type forward` zones).
    pub forwarders: Vec<String>,
    /// Source location of this `zone` block.
    pub location: Option<SourceLocation>,
}

/// Parsed inventory for one BIND `view` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BindViewSummary {
    /// View name.
    pub name: String,
    /// Expanded client selector entries (named ACLs expanded recursively).
    pub clients: Vec<String>,
    /// Expanded destination selector entries (named ACLs expanded recursively).
    pub destinations: Vec<String>,
    /// TSIG key names referenced inside `match-destinations` (unsupported in `dnsr`).
    pub match_destination_keys: Vec<String>,
    /// TSIG key names referenced inside `match-clients`.
    pub tsig_keys: Vec<String>,
    /// Optional `match-recursive-only` flag.
    pub match_recursive_only: Option<bool>,
    /// Optional `recursion` setting.
    pub recursion: Option<bool>,
    /// Upstream forwarders declared on the view (if any).
    pub forwarders: Vec<String>,
    /// RPZ zone names declared inside `response-policy`.
    pub rpz_zones: Vec<String>,
    /// Zones declared inside the view.
    pub zones: Vec<BindZoneSummary>,
    /// `true` when at least one `match-clients` entry could not be translated directly (e.g.
    /// negated ACL `!10.0.0.0/8`, `localhost`, `localnets`, `none`, or unknown ACL).
    pub has_untranslatable_client: bool,
    /// `true` when `match-clients` (or `match-destinations`) mixes IP/CIDR and TSIG key entries,
    /// where BIND evaluates OR semantics and `dnsr` evaluates AND semantics.
    pub has_mixed_or_tsig_selector: bool,
    /// Source location of this `view` block.
    pub location: Option<SourceLocation>,
}

/// Zone origin referenced across two or more views (candidate for `[zone_sets]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedZoneCandidate {
    /// Normalized zone origin.
    pub origin: String,
    /// Views referencing this origin.
    pub views: Vec<String>,
    /// `true` when every referencing view uses the exact same backing file path.
    pub same_file: bool,
    /// Common backing file path when `same_file` is `true`.
    pub common_file: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct RawDirective {
    pub(crate) scope_kind: DirectiveScope,
    pub(crate) scope: String,
    pub(crate) keyword: String,
    pub(crate) detail_name: String,
    pub(crate) location: SourceLocation,
    pub(crate) owner_view: Option<String>,
    pub(crate) owner_zone_type: Option<String>,
}

pub(crate) struct SemanticModel {
    pub(crate) acls: BTreeMap<String, Vec<String>>,
    pub(crate) keys: Vec<BindKeySummary>,
    pub(crate) views: Vec<BindViewSummary>,
    pub(crate) top_level_zones: Vec<BindZoneSummary>,
    pub(crate) shared_zones: Vec<SharedZoneCandidate>,
    pub(crate) raw_directives: Vec<RawDirective>,
    pub(crate) namespace_matrix: NamespaceMatrix,
    pub(crate) global_recursion: Option<bool>,
    pub(crate) diagnostics: Vec<String>,
    pub(crate) unresolved: Vec<UnresolvedDependency>,
}

pub(crate) fn parse_ip_or_net(raw: &str) -> Option<CidrNet> {
    if raw.eq_ignore_ascii_case("any") {
        return CidrNet::parse("0.0.0.0/0");
    }
    CidrNet::parse(raw)
}

pub(crate) fn normalize_origin(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if !s.is_empty() && !s.ends_with('.') {
        s.push('.');
    }
    s
}

fn parse_yes_no(val: &str) -> Option<bool> {
    match val.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn flatten_statement_words(stmts: &[Statement]) -> Vec<String> {
    stmts.iter().map(|s| s.head.join(" ")).collect()
}

fn parse_zone_stmt(
    stmt: &Statement,
    scope: &str,
    owner_view: Option<&str>,
    raw_directives: &mut Vec<RawDirective>,
) -> BindZoneSummary {
    let origin = stmt.head.get(1).cloned().unwrap_or_default();
    let zone_scope = format!("{scope}:zone({})", normalize_origin(&origin));
    let mut zone_type = String::from("unknown");
    let mut file: Option<String> = None;
    let mut forwarders = Vec::new();
    let pending_start = raw_directives.len();
    if let Some(ref body) = stmt.body {
        for sub in body {
            let kw = sub
                .head
                .first()
                .map_or("", String::as_str)
                .to_ascii_lowercase();
            if kw.is_empty() {
                continue;
            }
            raw_directives.push(RawDirective {
                scope_kind: DirectiveScope::Zone,
                scope: zone_scope.clone(),
                keyword: kw.clone(),
                detail_name: format!("{zone_scope}:{kw}"),
                location: sub.location.clone(),
                owner_view: owner_view.map(str::to_owned),
                owner_zone_type: None,
            });
            match kw.as_str() {
                "type" => {
                    if let Some(t) = sub.head.get(1) {
                        zone_type = t.to_ascii_lowercase();
                    }
                }
                "file" => {
                    if let Some(f) = sub.head.get(1) {
                        file = Some(f.clone());
                    }
                }
                "forwarders" => {
                    if let Some(ref fbody) = sub.body {
                        forwarders = flatten_statement_words(fbody);
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(slice) = raw_directives.get_mut(pending_start..) {
        for item in slice {
            item.owner_zone_type = Some(zone_type.clone());
        }
    }
    BindZoneSummary {
        origin,
        zone_type,
        file,
        forwarders,
        location: Some(stmt.location.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_match_entries(
    raw_entries: &[String],
    acls: &BTreeMap<String, Vec<String>>,
    known_keys: &BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    out_addrs: &mut Vec<String>,
    out_keys: &mut Vec<String>,
    diagnostics: &mut Vec<String>,
    unresolved: &mut Vec<UnresolvedDependency>,
    untranslatable: &mut bool,
    view_name: &str,
    clause: &str,
    loc: &SourceLocation,
) {
    for entry in raw_entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.first().is_some_and(|p| p.eq_ignore_ascii_case("key"))
            && let Some(key_name) = parts.get(1)
        {
            let norm_key = normalize_origin(key_name);
            if !known_keys.contains(&norm_key) {
                let detail = format!(
                    "view `{view_name}` `{clause}` references unknown TSIG key `{key_name}`"
                );
                diagnostics.push(format!("{loc}: {detail}"));
                unresolved.push(UnresolvedDependency {
                    kind: String::from("unknown_tsig_key"),
                    target: (*key_name).to_owned(),
                    location: Some(loc.clone()),
                    detail,
                });
                *untranslatable = true;
            }
            let owned = (*key_name).to_owned();
            if !out_keys.contains(&owned) {
                out_keys.push(owned);
            }
            continue;
        }
        if let Some(acl_entries) = acls.get(trimmed) {
            if visited.insert(trimmed.to_owned()) {
                expand_match_entries(
                    acl_entries,
                    acls,
                    known_keys,
                    visited,
                    out_addrs,
                    out_keys,
                    diagnostics,
                    unresolved,
                    untranslatable,
                    view_name,
                    clause,
                    loc,
                );
                visited.remove(trimmed);
            } else {
                diagnostics.push(format!(
                    "{loc}: view `{view_name}` `{clause}` has cyclic ACL reference `{trimmed}`"
                ));
                *untranslatable = true;
            }
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.starts_with('!') {
            let detail = format!(
                "view `{view_name}` `{clause}` contains negated ACL entry `{trimmed}` requiring manual conversion"
            );
            diagnostics.push(format!("{loc}: {detail}"));
            unresolved.push(UnresolvedDependency {
                kind: String::from("negated_acl"),
                target: trimmed.to_owned(),
                location: Some(loc.clone()),
                detail,
            });
            *untranslatable = true;
            out_addrs.push(trimmed.to_owned());
            continue;
        }
        if matches!(lower.as_str(), "none" | "localhost" | "localnets") {
            let detail = format!(
                "view `{view_name}` `{clause}` contains special BIND ACL keyword `{trimmed}` requiring manual conversion"
            );
            diagnostics.push(format!("{loc}: {detail}"));
            unresolved.push(UnresolvedDependency {
                kind: String::from("special_acl_keyword"),
                target: trimmed.to_owned(),
                location: Some(loc.clone()),
                detail,
            });
            *untranslatable = true;
            out_addrs.push(trimmed.to_owned());
            continue;
        }
        if lower != "any" && parse_ip_or_net(trimmed).is_none() {
            let detail = format!(
                "view `{view_name}` `{clause}` references unknown ACL or non-CIDR token `{trimmed}`"
            );
            diagnostics.push(format!("{loc}: {detail}"));
            unresolved.push(UnresolvedDependency {
                kind: String::from("undefined_acl"),
                target: trimmed.to_owned(),
                location: Some(loc.clone()),
                detail,
            });
            *untranslatable = true;
        }
        out_addrs.push(trimmed.to_owned());
    }
}

pub(crate) fn extract_semantic_model(
    top_stmts: &[Statement],
    mut diagnostics: Vec<String>,
    mut unresolved: Vec<UnresolvedDependency>,
    includes_followed: bool,
) -> SemanticModel {
    let mut acls: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut keys: Vec<BindKeySummary> = Vec::new();
    let mut known_keys: BTreeSet<String> = BTreeSet::new();
    let mut raw_directives: Vec<RawDirective> = Vec::new();
    let mut top_level_zones: Vec<BindZoneSummary> = Vec::new();
    let mut global_recursion: Option<bool> = None;

    // Pass 1: collect ACLs, keys, and top-level / options directives across the flattened bundle.
    for stmt in top_stmts {
        let Some(raw_kw) = stmt.head.first() else {
            continue;
        };
        let kw = raw_kw.to_ascii_lowercase();
        match kw.as_str() {
            "acl" => {
                if let Some(name) = stmt.head.get(1)
                    && let Some(ref body) = stmt.body
                {
                    acls.insert(name.clone(), flatten_statement_words(body));
                    raw_directives.push(RawDirective {
                        scope_kind: DirectiveScope::TopLevel,
                        scope: String::from("top"),
                        keyword: kw,
                        detail_name: format!("acl:{name}"),
                        location: stmt.location.clone(),
                        owner_view: None,
                        owner_zone_type: None,
                    });
                }
            }
            "key" => {
                if let Some(name) = stmt.head.get(1) {
                    let mut algorithm = String::from("unknown");
                    if let Some(ref body) = stmt.body {
                        for sub in body {
                            if sub
                                .head
                                .first()
                                .is_some_and(|w| w.eq_ignore_ascii_case("algorithm"))
                                && let Some(alg) = sub.head.get(1)
                            {
                                algorithm = alg.to_ascii_lowercase();
                            }
                            // Never copy or store raw `secret` values.
                        }
                    }
                    known_keys.insert(normalize_origin(name));
                    keys.push(BindKeySummary {
                        name: name.clone(),
                        algorithm,
                        secret_redacted: true,
                        location: Some(stmt.location.clone()),
                    });
                    raw_directives.push(RawDirective {
                        scope_kind: DirectiveScope::TopLevel,
                        scope: String::from("top"),
                        keyword: kw,
                        detail_name: format!("key:{name}"),
                        location: stmt.location.clone(),
                        owner_view: None,
                        owner_zone_type: None,
                    });
                }
            }
            "include" if !includes_followed => {
                let target = stmt.head.get(1).map_or("<unknown>", String::as_str);
                let detail = format!(
                    "directive `include \"{target}\"` was not followed (read-only single-file audit)"
                );
                diagnostics.push(format!("{}: {detail}", stmt.location));
                unresolved.push(UnresolvedDependency {
                    kind: String::from("missing_include"),
                    target: target.to_owned(),
                    location: Some(stmt.location.clone()),
                    detail,
                });
                raw_directives.push(RawDirective {
                    scope_kind: DirectiveScope::TopLevel,
                    scope: String::from("top"),
                    keyword: kw,
                    detail_name: format!("include \"{target}\""),
                    location: stmt.location.clone(),
                    owner_view: None,
                    owner_zone_type: None,
                });
            }
            "options" => {
                if let Some(ref body) = stmt.body {
                    for sub in body {
                        let okw = sub
                            .head
                            .first()
                            .map_or("", String::as_str)
                            .to_ascii_lowercase();
                        if !okw.is_empty() {
                            if okw == "recursion"
                                && let Some(v) = sub.head.get(1)
                            {
                                global_recursion = parse_yes_no(v);
                            }
                            if okw == "include" && !includes_followed {
                                let target = sub.head.get(1).map_or("<unknown>", String::as_str);
                                let detail = format!(
                                    "directive `include \"{target}\"` inside `options` was not followed"
                                );
                                diagnostics.push(format!("{}: {detail}", sub.location));
                                unresolved.push(UnresolvedDependency {
                                    kind: String::from("missing_include"),
                                    target: target.to_owned(),
                                    location: Some(sub.location.clone()),
                                    detail,
                                });
                            }
                            raw_directives.push(RawDirective {
                                scope_kind: DirectiveScope::Options,
                                scope: String::from("options"),
                                keyword: okw.clone(),
                                detail_name: format!("options:{okw}"),
                                location: sub.location.clone(),
                                owner_view: None,
                                owner_zone_type: None,
                            });
                        }
                    }
                }
            }
            "view" | "zone" => {}
            other => {
                raw_directives.push(RawDirective {
                    scope_kind: DirectiveScope::TopLevel,
                    scope: String::from("top"),
                    keyword: other.to_owned(),
                    detail_name: other.to_owned(),
                    location: stmt.location.clone(),
                    owner_view: None,
                    owner_zone_type: None,
                });
            }
        }
    }

    // Pass 2: parse views and top-level zones with expanded ACLs and TSIG keys.
    let mut views: Vec<BindViewSummary> = Vec::new();
    let mut namespace_matrix: NamespaceMatrix = BTreeMap::new();
    for stmt in top_stmts {
        let kw = stmt
            .head
            .first()
            .map_or("", String::as_str)
            .to_ascii_lowercase();
        match kw.as_str() {
            "zone" => {
                let z = parse_zone_stmt(stmt, "top", None, &mut raw_directives);
                raw_directives.push(RawDirective {
                    scope_kind: DirectiveScope::TopLevel,
                    scope: String::from("top"),
                    keyword: String::from("zone"),
                    detail_name: format!("zone:{}", normalize_origin(&z.origin)),
                    location: stmt.location.clone(),
                    owner_view: None,
                    owner_zone_type: Some(z.zone_type.clone()),
                });
                top_level_zones.push(z);
            }
            "view" => {
                let name = stmt.head.get(1).cloned().unwrap_or_default();
                let view_scope = format!("view({name})");
                let mut raw_clients = Vec::new();
                let mut raw_dests = Vec::new();
                let mut match_recursive_only: Option<bool> = None;
                let mut recursion: Option<bool> = None;
                let mut forwarders = Vec::new();
                let mut rpz_zones = Vec::new();
                let mut zones = Vec::new();
                let mut clients_loc = stmt.location.clone();
                let mut dests_loc = stmt.location.clone();

                if let Some(ref body) = stmt.body {
                    for sub in body {
                        let skw = sub
                            .head
                            .first()
                            .map_or("", String::as_str)
                            .to_ascii_lowercase();
                        if skw.is_empty() {
                            continue;
                        }
                        if skw == "zone" {
                            let z =
                                parse_zone_stmt(sub, &view_scope, Some(&name), &mut raw_directives);
                            raw_directives.push(RawDirective {
                                scope_kind: DirectiveScope::View,
                                scope: view_scope.clone(),
                                keyword: String::from("zone"),
                                detail_name: format!("{name}:zone:{}", normalize_origin(&z.origin)),
                                location: sub.location.clone(),
                                owner_view: Some(name.clone()),
                                owner_zone_type: Some(z.zone_type.clone()),
                            });
                            zones.push(z);
                            continue;
                        }
                        if skw == "include" && !includes_followed {
                            let target = sub.head.get(1).map_or("<unknown>", String::as_str);
                            let detail = format!(
                                "directive `include \"{target}\"` inside view `{name}` was not followed"
                            );
                            diagnostics.push(format!("{}: {detail}", sub.location));
                            unresolved.push(UnresolvedDependency {
                                kind: String::from("missing_include"),
                                target: target.to_owned(),
                                location: Some(sub.location.clone()),
                                detail,
                            });
                        }
                        raw_directives.push(RawDirective {
                            scope_kind: DirectiveScope::View,
                            scope: view_scope.clone(),
                            keyword: skw.clone(),
                            detail_name: format!("{name}:{skw}"),
                            location: sub.location.clone(),
                            owner_view: Some(name.clone()),
                            owner_zone_type: None,
                        });
                        match skw.as_str() {
                            "match-clients" => {
                                clients_loc = sub.location.clone();
                                if let Some(ref mbody) = sub.body {
                                    raw_clients.extend(flatten_statement_words(mbody));
                                }
                            }
                            "match-destinations" => {
                                dests_loc = sub.location.clone();
                                if let Some(ref mbody) = sub.body {
                                    raw_dests.extend(flatten_statement_words(mbody));
                                }
                            }
                            "match-recursive-only" => {
                                if let Some(v) = sub.head.get(1) {
                                    match_recursive_only = parse_yes_no(v);
                                }
                            }
                            "recursion" => {
                                if let Some(v) = sub.head.get(1) {
                                    recursion = parse_yes_no(v);
                                }
                            }
                            "forwarders" => {
                                if let Some(ref fbody) = sub.body {
                                    forwarders.extend(flatten_statement_words(fbody));
                                }
                            }
                            "response-policy" => {
                                if let Some(ref rbody) = sub.body {
                                    for rsub in rbody {
                                        if rsub
                                            .head
                                            .first()
                                            .is_some_and(|w| w.eq_ignore_ascii_case("zone"))
                                            && let Some(zname) = rsub.head.get(1)
                                        {
                                            rpz_zones.push(zname.clone());
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }

                let mut clients = Vec::new();
                let mut tsig_keys = Vec::new();
                let mut visited = BTreeSet::new();
                let mut has_untranslatable_client = false;
                expand_match_entries(
                    &raw_clients,
                    &acls,
                    &known_keys,
                    &mut visited,
                    &mut clients,
                    &mut tsig_keys,
                    &mut diagnostics,
                    &mut unresolved,
                    &mut has_untranslatable_client,
                    &name,
                    "match-clients",
                    &clients_loc,
                );

                let mut destinations = Vec::new();
                let mut ignored_dest_keys = Vec::new();
                let mut dest_untranslatable = false;
                visited.clear();
                expand_match_entries(
                    &raw_dests,
                    &acls,
                    &known_keys,
                    &mut visited,
                    &mut destinations,
                    &mut ignored_dest_keys,
                    &mut diagnostics,
                    &mut unresolved,
                    &mut dest_untranslatable,
                    &name,
                    "match-destinations",
                    &dests_loc,
                );
                has_untranslatable_client |= dest_untranslatable;

                let mut has_mixed_or_tsig_selector = false;
                if !clients.is_empty() && !tsig_keys.is_empty() {
                    has_mixed_or_tsig_selector = true;
                    let detail = format!(
                        "view `{name}` `match-clients` mixes IP/CIDR and TSIG key entries; BIND evaluates entries as OR whereas dnsr evaluates `match_clients` and `match_tsig_keys` as AND"
                    );
                    diagnostics.push(format!("{clients_loc}: {detail}"));
                    unresolved.push(UnresolvedDependency {
                        kind: String::from("selector_or_and_mismatch"),
                        target: name.clone(),
                        location: Some(clients_loc.clone()),
                        detail,
                    });
                }
                if !ignored_dest_keys.is_empty() {
                    has_untranslatable_client = true;
                    let detail = format!(
                        "view `{name}` `match-destinations` references TSIG key(s) {:?}; dnsr does not support TSIG keys inside `match_destinations`",
                        ignored_dest_keys
                    );
                    diagnostics.push(format!("{dests_loc}: {detail}"));
                    unresolved.push(UnresolvedDependency {
                        kind: String::from("destination_tsig_unsupported"),
                        target: name.clone(),
                        location: Some(dests_loc.clone()),
                        detail,
                    });
                    if !destinations.is_empty() {
                        has_mixed_or_tsig_selector = true;
                        let mix_detail = format!(
                            "view `{name}` `match-destinations` mixes IP/CIDR and TSIG key entries; BIND evaluates entries as OR"
                        );
                        diagnostics.push(format!("{dests_loc}: {mix_detail}"));
                        unresolved.push(UnresolvedDependency {
                            kind: String::from("selector_or_and_mismatch"),
                            target: name.clone(),
                            location: Some(dests_loc.clone()),
                            detail: mix_detail,
                        });
                    }
                }

                raw_directives.push(RawDirective {
                    scope_kind: DirectiveScope::TopLevel,
                    scope: String::from("top"),
                    keyword: String::from("view"),
                    detail_name: format!("view:{name}"),
                    location: stmt.location.clone(),
                    owner_view: Some(name.clone()),
                    owner_zone_type: None,
                });

                let mut view_zones = BTreeMap::new();
                for z in &zones {
                    if !matches!(z.zone_type.as_str(), "forward" | "hint") {
                        view_zones.insert(normalize_origin(&z.origin), z.file.clone());
                    }
                }
                namespace_matrix.insert(name.clone(), view_zones);

                views.push(BindViewSummary {
                    name,
                    clients,
                    destinations,
                    match_destination_keys: ignored_dest_keys,
                    tsig_keys,
                    match_recursive_only,
                    recursion,
                    forwarders,
                    rpz_zones,
                    zones,
                    has_untranslatable_client,
                    has_mixed_or_tsig_selector,
                    location: Some(stmt.location.clone()),
                });
            }
            _ => {}
        }
    }

    if !views.is_empty() && !top_level_zones.is_empty() {
        for z in &top_level_zones {
            let detail = format!(
                "top-level zone `{}` declared alongside explicit `view` blocks requires manual placement",
                normalize_origin(&z.origin)
            );
            diagnostics.push(detail.clone());
            unresolved.push(UnresolvedDependency {
                kind: String::from("top_level_zone_with_views"),
                target: normalize_origin(&z.origin),
                location: z.location.clone(),
                detail,
            });
        }
    }

    // Shared zone summary (`>= 2` views referencing the same normalized origin).
    let mut zone_usage: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
    for v in &views {
        for z in &v.zones {
            if matches!(z.zone_type.as_str(), "forward" | "hint") {
                continue;
            }
            zone_usage
                .entry(normalize_origin(&z.origin))
                .or_default()
                .push((v.name.clone(), z.file.clone()));
        }
    }
    let mut shared_zones = Vec::new();
    for (origin, refs) in zone_usage {
        if refs.len() < 2 {
            continue;
        }
        let first_file = refs.first().and_then(|(_, f)| f.clone());
        let same_file =
            first_file.is_some() && refs.iter().all(|(_, f)| f.as_ref() == first_file.as_ref());
        let view_names: Vec<String> = refs.into_iter().map(|(vn, _)| vn).collect();
        shared_zones.push(SharedZoneCandidate {
            origin,
            views: view_names,
            same_file,
            common_file: if same_file { first_file } else { None },
        });
    }

    // Detect shadowing / overlapping CIDRs across ordered views.
    let mut seen_catch_all: Option<String> = None;
    for (idx, v) in views.iter().enumerate() {
        if let Some(ref earlier) = seen_catch_all {
            diagnostics.push(format!(
                "view `{}` is shadowed by earlier catch-all view `{earlier}`",
                v.name
            ));
        }
        let is_catch_all = v.clients.iter().any(|c| c.eq_ignore_ascii_case("any"))
            && v.destinations.is_empty()
            && v.tsig_keys.is_empty()
            && v.match_recursive_only != Some(true);
        if is_catch_all && seen_catch_all.is_none() {
            seen_catch_all = Some(v.name.clone());
        }
        let cur_nets: Vec<CidrNet> = v
            .clients
            .iter()
            .filter_map(|c| parse_ip_or_net(c))
            .collect();
        for earlier in views.iter().take(idx) {
            if !v.tsig_keys.is_empty()
                || !earlier.tsig_keys.is_empty()
                || v.match_recursive_only != earlier.match_recursive_only
            {
                continue;
            }
            let prev_nets: Vec<CidrNet> = earlier
                .clients
                .iter()
                .filter_map(|c| parse_ip_or_net(c))
                .collect();
            let overlaps = cur_nets
                .iter()
                .any(|cn| prev_nets.iter().any(|pn| pn.overlaps(*cn)));
            if overlaps && seen_catch_all.as_deref() != Some(earlier.name.as_str()) {
                diagnostics.push(format!(
                    "view `{}` has client CIDRs overlapping earlier view `{}` (first-match order applies)",
                    v.name, earlier.name
                ));
            }
        }
    }

    SemanticModel {
        acls,
        keys,
        views,
        top_level_zones,
        shared_zones,
        raw_directives,
        namespace_matrix,
        global_recursion,
        diagnostics,
        unresolved,
    }
}
