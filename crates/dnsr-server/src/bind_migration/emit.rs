//! Starter `dnsrd.toml` emitter with exact view-membership `[zone_sets]` partitioning and
//! mandatory namespace-matrix equivalence verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, DnsView, IpNet, ViewMatch, ViewRouter,
    ViewSelectContext,
};
use dnsr_proto::Name;
use dnsr_zone::ZoneCatalog;
use serde::Serialize;

use super::semantic::{
    BindKeySummary, BindViewSummary, BindZoneSummary, NamespaceMatrix, normalize_origin,
    parse_ip_or_net,
};
use crate::config::ServerFileConfig;

fn toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c == '\u{7F}' => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn sanitize_toml_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        String::from("view")
    } else {
        out
    }
}

fn unique_view_names(views: &[BindViewSummary]) -> BTreeMap<String, String> {
    let mut used = BTreeSet::new();
    let mut map = BTreeMap::new();
    for v in views {
        let base = sanitize_toml_ident(&v.name);
        let mut candidate = base.clone();
        let mut suffix = 2usize;
        while !used.insert(candidate.clone()) {
            candidate = format!("{base}_{suffix}");
            suffix = suffix.saturating_add(1);
        }
        map.insert(v.name.clone(), candidate);
    }
    map
}

fn zone_set_name_for_members(
    members: &BTreeSet<String>,
    view_names: &BTreeMap<String, String>,
    used: &mut BTreeSet<String>,
) -> String {
    let joined: Vec<String> = members
        .iter()
        .map(|m| {
            view_names
                .get(m)
                .cloned()
                .unwrap_or_else(|| sanitize_toml_ident(m))
        })
        .collect();
    let mut base = format!("shared_{}", joined.join("_"));
    if base.len() > 64 {
        base.truncate(64);
    }
    let mut candidate = base.clone();
    let mut suffix = 2usize;
    while !used.insert(candidate.clone()) {
        candidate = format!("{base}_{suffix}");
        suffix = suffix.saturating_add(1);
    }
    candidate
}

/// One deterministic probe where BIND and emitted `dnsrd.toml` select different views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelectorBehaviourDiff {
    /// Probed client IP address.
    pub client_ip: String,
    /// Optional probed local destination IP address.
    pub destination_ip: Option<String>,
    /// Optional probed verified TSIG key name.
    pub tsig_key: Option<String>,
    /// Probed recursion-desired (`RD`) flag.
    pub rd: bool,
    /// View name selected under BIND ordered disjunctive match-list semantics.
    pub bind_view: Option<String>,
    /// View name selected by the emitted `dnsrd.toml` [`ViewRouter`].
    pub dnsr_view: Option<String>,
    /// Explanation of the behavioural mismatch.
    pub reason: String,
}

/// Per-view positive/negative probe coverage and shadowing ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SelectorCoverageSummary {
    /// Total BIND views inspected.
    pub total_views: usize,
    /// Reachable views (`total_views - shadowed_views.len()`).
    pub reachable_views: usize,
    /// Views positively selected by at least one evaluated probe in BIND semantics.
    pub positively_exercised_views: usize,
    /// Views rejected on at least one evaluated probe in BIND semantics.
    pub negatively_exercised_views: usize,
    /// Views whose own positive probe(s) were intercepted by an earlier view.
    pub shadowed_views: Vec<String>,
    /// Reachable non-shadowed views never positively selected by any evaluated probe.
    pub unexercised_views: Vec<String>,
    /// Total structural and probe decision mismatches (`selector_diffs.len()`).
    pub mismatched_decisions: usize,
}

/// Behavioural selector equivalence check comparing BIND match-list order against emitted TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelectorEquivalenceReport {
    /// `true` when exact structural check passed, every targeted probe matched, every reachable
    /// view was positively exercised, and no truncation occurred.
    pub selector_equivalence_verified: bool,
    /// `true` when exact `O(V + CIDRs)` structural selector equivalence passed.
    pub structural_equivalence_verified: bool,
    /// Total deterministic client probes evaluated.
    pub probes_evaluated: usize,
    /// Every probe or structural check where BIND and emitted `dnsrd.toml` diverged.
    pub selector_diffs: Vec<SelectorBehaviourDiff>,
    /// Per-view positive/negative probe coverage and shadowing ledger.
    pub selector_coverage: SelectorCoverageSummary,
}

pub(crate) struct EmittedConfig {
    pub(crate) toml: String,
    pub(crate) zone_set_count: usize,
    pub(crate) emitted_global_recursion: bool,
    pub(crate) namespace_matrix_verified: bool,
    pub(crate) selector_equivalence: SelectorEquivalenceReport,
}

/// Emits starter `dnsrd.toml`, partitioning shared `(origin, file)` pairs strictly by their
/// exact canonical view-membership set so no view ever gains a zone it lacked in BIND.
pub(crate) fn emit_starter_toml(
    keys: &[BindKeySummary],
    views: &[BindViewSummary],
    top_level_zones: &[BindZoneSummary],
    original_matrix: &NamespaceMatrix,
    global_recursion: Option<bool>,
) -> EmittedConfig {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Generated read-only starter skeleton from `dnsr bind-audit`."
    );
    let _ = writeln!(
        out,
        "# Review selectors, replace secret placeholders, and verify paths before deployment."
    );
    let _ = writeln!(out, "schema_version = 1\n");
    let _ = writeln!(out, "[listeners]");
    let _ = writeln!(out, "udp = [\"127.0.0.1:5353\"]");
    let _ = writeln!(out, "tcp = [\"127.0.0.1:5353\"]\n");

    for k in keys {
        let _ = writeln!(out, "[[tsig_keys]]");
        let _ = writeln!(
            out,
            "name = {}",
            toml_basic_string(&normalize_origin(&k.name))
        );
        let _ = writeln!(out, "algorithm = {}", toml_basic_string(&k.algorithm));
        let _ = writeln!(out, "secret_b64 = \"REPLACE_WITH_SECRET_B64\"\n");
    }

    if views.is_empty() {
        let mut emitted_global_recursion = false;
        let _ = writeln!(out, "[[views]]");
        let _ = writeln!(out, "name = \"default\"");
        let _ = writeln!(out, "default = true");
        if let Some(rec) = global_recursion {
            let _ = writeln!(out, "\n[views.resolution]");
            let _ = writeln!(out, "recursion = {rec}");
            emitted_global_recursion = true;
        }
        let _ = writeln!(out);
        let mut expected_default: BTreeMap<String, Option<String>> = BTreeMap::new();
        for z in top_level_zones {
            let norm = normalize_origin(&z.origin);
            if z.zone_type == "forward" {
                let _ = writeln!(
                    out,
                    "# TODO: migrate forward zone `{norm}` -> forwarding group {:?}",
                    z.forwarders
                );
                continue;
            }
            if z.zone_type == "hint" {
                let _ = writeln!(
                    out,
                    "# TODO: root hint zone `{norm}` is not an authoritative zone"
                );
                continue;
            }
            let file_val = z.file.as_deref().unwrap_or("ZONE_FILE");
            expected_default.insert(norm.clone(), Some(file_val.to_owned()));
            let _ = writeln!(out, "[[views.zones]]");
            let _ = writeln!(out, "origin = {}", toml_basic_string(&norm));
            let _ = writeln!(out, "file = {}\n", toml_basic_string(file_val));
        }
        let mut expected_matrix = NamespaceMatrix::new();
        expected_matrix.insert(String::from("default"), expected_default);
        let namespace_matrix_verified = verify_namespace_matrix(&expected_matrix, &out);
        return EmittedConfig {
            toml: out,
            zone_set_count: 0,
            emitted_global_recursion,
            namespace_matrix_verified,
            selector_equivalence: SelectorEquivalenceReport {
                selector_equivalence_verified: namespace_matrix_verified,
                structural_equivalence_verified: namespace_matrix_verified,
                probes_evaluated: 0,
                selector_diffs: Vec::new(),
                selector_coverage: SelectorCoverageSummary::default(),
            },
        };
    }

    let view_names = unique_view_names(views);

    // Collect exact canonical view-membership set for every authoritative `(origin, file)` pair.
    let mut zone_members: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for v in views {
        for z in &v.zones {
            if matches!(z.zone_type.as_str(), "forward" | "hint") {
                continue;
            }
            if let Some(ref file) = z.file {
                zone_members
                    .entry((normalize_origin(&z.origin), file.clone()))
                    .or_default()
                    .insert(v.name.clone());
            }
        }
    }

    // Partition ONLY multi-view zones (`members.len() >= 2`) by exact membership signature.
    let mut by_membership: BTreeMap<BTreeSet<String>, Vec<(String, String)>> = BTreeMap::new();
    for ((origin, file), members) in zone_members {
        if members.len() >= 2 {
            by_membership
                .entry(members)
                .or_default()
                .push((origin, file));
        }
    }

    let mut used_names = BTreeSet::new();
    let mut zone_set_count = 0usize;
    let mut view_to_zone_sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut assigned_to_set: BTreeMap<(String, String, String), String> = BTreeMap::new();

    for (members, zones) in by_membership {
        let set_name = zone_set_name_for_members(&members, &view_names, &mut used_names);
        for (origin, file) in &zones {
            let _ = writeln!(out, "[[zone_sets.{set_name}]]");
            let _ = writeln!(out, "origin = {}", toml_basic_string(origin));
            let _ = writeln!(out, "file = {}\n", toml_basic_string(file));
            for m in &members {
                assigned_to_set.insert((m.clone(), origin.clone(), file.clone()), set_name.clone());
            }
        }
        for m in &members {
            view_to_zone_sets
                .entry(m.clone())
                .or_default()
                .push(set_name.clone());
        }
        zone_set_count = zone_set_count.saturating_add(1);
    }

    for v in views {
        let emitted_name = view_names
            .get(&v.name)
            .cloned()
            .unwrap_or_else(|| sanitize_toml_ident(&v.name));
        let _ = writeln!(out, "[[views]]");
        let _ = writeln!(out, "name = {}", toml_basic_string(&emitted_name));
        let cidrs: Vec<String> = v
            .clients
            .iter()
            .filter_map(|c| {
                if c.eq_ignore_ascii_case("any") || c.starts_with('!') {
                    None
                } else {
                    parse_ip_or_net(c).map(|n| toml_basic_string(&n.to_string()))
                }
            })
            .collect();
        let is_default = !v.has_untranslatable_client
            && !v.has_mixed_or_tsig_selector
            && v.match_destination_keys.is_empty()
            && v.clients.iter().any(|c| c.eq_ignore_ascii_case("any"))
            && v.destinations.is_empty()
            && v.tsig_keys.is_empty()
            && v.match_recursive_only != Some(true);
        if !v.match_destination_keys.is_empty() {
            let _ = writeln!(
                out,
                "# WARNING: BIND match-destinations contains TSIG key entries (unsupported in dnsr) — manual conversion required"
            );
        }
        if v.has_mixed_or_tsig_selector {
            let _ = writeln!(
                out,
                "# WARNING: BIND match-clients/match-destinations mixes IP/CIDR and TSIG key entries (OR semantics); dnsr evaluates match_clients AND match_tsig_keys (AND semantics) — split into separate ordered views"
            );
        }
        if v.has_untranslatable_client {
            let _ = writeln!(
                out,
                "# TODO: manual selector review required (negated/special/unknown ACL entry)"
            );
        }
        if is_default {
            let _ = writeln!(out, "default = true");
        } else {
            if !cidrs.is_empty() {
                let _ = writeln!(out, "match_clients = [{}]", cidrs.join(", "));
            }
            let dests: Vec<String> = v
                .destinations
                .iter()
                .filter_map(|d| {
                    if d.starts_with('!') {
                        None
                    } else {
                        parse_ip_or_net(d).map(|n| toml_basic_string(&n.to_string()))
                    }
                })
                .collect();
            if !dests.is_empty() {
                let _ = writeln!(out, "match_destinations = [{}]", dests.join(", "));
            }
            if !v.tsig_keys.is_empty() {
                let klist: Vec<String> = v
                    .tsig_keys
                    .iter()
                    .map(|k| toml_basic_string(&normalize_origin(k)))
                    .collect();
                let _ = writeln!(out, "match_tsig_keys = [{}]", klist.join(", "));
            }
            if v.match_recursive_only == Some(true) {
                let _ = writeln!(out, "match_recursive_only = true");
            }
        }
        if let Some(sets) = view_to_zone_sets.get(&v.name) {
            let quoted: Vec<String> = sets.iter().map(|s| toml_basic_string(s)).collect();
            let _ = writeln!(out, "zone_sets = [{}]", quoted.join(", "));
        }
        if let Some(rec) = v.recursion.or(global_recursion) {
            let _ = writeln!(out, "\n[views.resolution]");
            let _ = writeln!(out, "recursion = {rec}");
        }
        let _ = writeln!(out);
        for z in &v.zones {
            let norm = normalize_origin(&z.origin);
            if z.zone_type == "forward" {
                let _ = writeln!(
                    out,
                    "# TODO: migrate forward zone `{norm}` -> forwarding group {:?}",
                    z.forwarders
                );
                continue;
            }
            if z.zone_type == "hint" {
                let _ = writeln!(
                    out,
                    "# TODO: root hint zone `{norm}` is not an authoritative zone"
                );
                continue;
            }
            if let Some(ref file) = z.file
                && assigned_to_set.contains_key(&(v.name.clone(), norm.clone(), file.clone()))
            {
                continue;
            }
            let _ = writeln!(out, "[[views.zones]]");
            let _ = writeln!(out, "origin = {}", toml_basic_string(&norm));
            let _ = writeln!(
                out,
                "file = {}\n",
                toml_basic_string(z.file.as_deref().unwrap_or("ZONE_FILE"))
            );
        }
    }

    let expected_mapped: NamespaceMatrix = original_matrix
        .iter()
        .map(|(k, v)| {
            let mapped = view_names
                .get(k)
                .cloned()
                .unwrap_or_else(|| sanitize_toml_ident(k));
            (mapped, v.clone())
        })
        .collect();
    let emitted_global_recursion = global_recursion.is_some();
    let namespace_matrix_verified = verify_namespace_matrix(&expected_mapped, &out);
    let selector_equivalence = verify_selector_equivalence_with_names(views, &view_names, &out);
    EmittedConfig {
        toml: out,
        zone_set_count,
        emitted_global_recursion,
        namespace_matrix_verified,
        selector_equivalence,
    }
}

fn eval_bind_view(
    bind_views: &[BindViewSummary],
    client_ip: IpAddr,
    dest_ip: Option<IpAddr>,
    tsig_key: Option<&str>,
    rd: bool,
) -> Option<String> {
    for v in bind_views {
        let clients_ok = if v.clients.is_empty() && v.tsig_keys.is_empty() {
            true
        } else {
            let addr_match = v.clients.iter().any(|entry| {
                if entry.eq_ignore_ascii_case("any") {
                    true
                } else if entry.starts_with('!') {
                    false
                } else {
                    parse_ip_or_net(entry).is_some_and(|net| net.contains(client_ip))
                }
            });
            let key_match = tsig_key.is_some_and(|probe_key| {
                v.tsig_keys.iter().any(|k| normalize_origin(k) == probe_key)
            });
            addr_match || key_match
        };
        let dests_ok = if v.destinations.is_empty() && v.match_destination_keys.is_empty() {
            true
        } else {
            let addr_match = dest_ip.is_some_and(|dip| {
                v.destinations.iter().any(|entry| {
                    if entry.eq_ignore_ascii_case("any") {
                        true
                    } else if entry.starts_with('!') {
                        false
                    } else {
                        parse_ip_or_net(entry).is_some_and(|net| net.contains(dip))
                    }
                })
            });
            let key_match = tsig_key.is_some_and(|probe_key| {
                v.match_destination_keys
                    .iter()
                    .any(|k| normalize_origin(k) == probe_key)
            });
            addr_match || key_match
        };
        let rd_ok = v.match_recursive_only != Some(true) || rd;
        if clients_ok && dests_ok && rd_ok {
            return Some(v.name.clone());
        }
    }
    None
}

fn build_router_from_toml(emitted_toml: &str) -> Option<ViewRouter> {
    let parsed = toml::from_str::<ServerFileConfig>(emitted_toml).ok()?;
    let mut named_views = Vec::new();
    let mut default_view: Option<DnsView> = None;
    for v in &parsed.views {
        let clients: Vec<IpNet> = v
            .match_clients
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .collect();
        let destinations: Vec<IpNet> = v
            .match_destinations
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .collect();
        let tsig_keys: Vec<Name> = v
            .match_tsig_keys
            .iter()
            .filter_map(|k| Name::from_presentation(k).ok())
            .collect();
        let engine = AuthoritativeEngine::new(ZoneCatalog::new(), AuthoritativeConfig::default());
        let dns_view = DnsView::with_match(
            v.name.clone(),
            ViewMatch {
                clients,
                destinations,
                tsig_keys,
                match_recursive_only: v.match_recursive_only,
            },
            engine,
        );
        if v.default {
            default_view = Some(dns_view);
        } else {
            named_views.push(dns_view);
        }
    }
    Some(ViewRouter::new(named_views, default_view))
}

fn check_structural_selector_equivalence(
    bind_views: &[BindViewSummary],
    view_names: &BTreeMap<String, String>,
    parsed: &ServerFileConfig,
) -> Vec<SelectorBehaviourDiff> {
    let mut diffs = Vec::new();
    let parsed_by_name: BTreeMap<&str, &crate::config::ViewConfig> =
        parsed.views.iter().map(|v| (v.name.as_str(), v)).collect();
    if bind_views.len() != parsed.views.len() {
        diffs.push(SelectorBehaviourDiff {
            client_ip: String::from("*"),
            destination_ip: None,
            tsig_key: None,
            rd: false,
            bind_view: None,
            dnsr_view: None,
            reason: format!(
                "view count mismatch: BIND has {} views, emitted TOML has {}",
                bind_views.len(),
                parsed.views.len()
            ),
        });
        return diffs;
    }

    let mut seen_default = false;
    for (idx, bv) in bind_views.iter().enumerate() {
        let mapped_name = view_names
            .get(&bv.name)
            .cloned()
            .unwrap_or_else(|| sanitize_toml_ident(&bv.name));
        let Some(dv) = parsed_by_name.get(mapped_name.as_str()) else {
            diffs.push(SelectorBehaviourDiff {
                client_ip: String::from("*"),
                destination_ip: None,
                tsig_key: None,
                rd: false,
                bind_view: Some(mapped_name),
                dnsr_view: None,
                reason: String::from("view missing from emitted TOML"),
            });
            continue;
        };
        if !bv.match_destination_keys.is_empty() {
            diffs.push(SelectorBehaviourDiff {
                client_ip: String::from("*"),
                destination_ip: None,
                tsig_key: bv
                    .match_destination_keys
                    .first()
                    .map(|k| normalize_origin(k)),
                rd: false,
                bind_view: Some(mapped_name),
                dnsr_view: Some(dv.name.clone()),
                reason: String::from("match-destinations contains unsupported TSIG key selector"),
            });
            continue;
        }
        if bv.has_untranslatable_client || bv.has_mixed_or_tsig_selector {
            diffs.push(SelectorBehaviourDiff {
                client_ip: String::from("*"),
                destination_ip: None,
                tsig_key: None,
                rd: false,
                bind_view: Some(mapped_name),
                dnsr_view: Some(dv.name.clone()),
                reason: String::from(
                    "view selector contains untranslatable or mixed OR/AND entries",
                ),
            });
            continue;
        }
        let bind_is_any_only = bv.clients.iter().any(|c| c.eq_ignore_ascii_case("any"))
            && bv.destinations.is_empty()
            && bv.tsig_keys.is_empty()
            && bv.match_recursive_only != Some(true);
        if bind_is_any_only {
            if !dv.default {
                diffs.push(SelectorBehaviourDiff {
                    client_ip: String::from("*"),
                    destination_ip: None,
                    tsig_key: None,
                    rd: false,
                    bind_view: Some(mapped_name.clone()),
                    dnsr_view: Some(dv.name.clone()),
                    reason: String::from("BIND catch-all view was not emitted as `default = true`"),
                });
            }
            seen_default = true;
        } else if seen_default {
            diffs.push(SelectorBehaviourDiff {
                client_ip: String::from("*"),
                destination_ip: None,
                tsig_key: None,
                rd: false,
                bind_view: Some(mapped_name.clone()),
                dnsr_view: Some(dv.name.clone()),
                reason: String::from("view appears after catch-all default view (shadowed order)"),
            });
        }

        if !bind_is_any_only {
            let bind_clients_any =
                !bv.clients.is_empty() && bv.clients.iter().all(|c| c.eq_ignore_ascii_case("any"));
            let bind_clients: BTreeSet<String> = bv
                .clients
                .iter()
                .filter_map(|c| parse_ip_or_net(c).map(|n| n.to_string()))
                .collect();
            let dnsr_clients: BTreeSet<String> = dv
                .match_clients
                .iter()
                .filter_map(|c| parse_ip_or_net(c).map(|n| n.to_string()))
                .collect();
            let clients_eq = if bind_clients_any {
                dnsr_clients.is_empty() || dnsr_clients == bind_clients
            } else {
                bind_clients == dnsr_clients
            };
            let bind_dests: BTreeSet<String> = bv
                .destinations
                .iter()
                .filter_map(|d| parse_ip_or_net(d).map(|n| n.to_string()))
                .collect();
            let dnsr_dests: BTreeSet<String> = dv
                .match_destinations
                .iter()
                .filter_map(|d| parse_ip_or_net(d).map(|n| n.to_string()))
                .collect();
            let bind_keys: BTreeSet<String> =
                bv.tsig_keys.iter().map(|k| normalize_origin(k)).collect();
            let dnsr_keys: BTreeSet<String> = dv
                .match_tsig_keys
                .iter()
                .map(|k| normalize_origin(k))
                .collect();
            let bind_rd = bv.match_recursive_only == Some(true);
            if !clients_eq
                || bind_dests != dnsr_dests
                || bind_keys != dnsr_keys
                || bind_rd != dv.match_recursive_only
            {
                diffs.push(SelectorBehaviourDiff {
                    client_ip: String::from("*"),
                    destination_ip: None,
                    tsig_key: None,
                    rd: bind_rd,
                    bind_view: Some(mapped_name.clone()),
                    dnsr_view: Some(dv.name.clone()),
                    reason: String::from("structural selector fields differ from BIND view"),
                });
            }
            if let Some(pos) = parsed.views.iter().position(|pv| pv.name == dv.name)
                && !seen_default
                && pos != idx
            {
                diffs.push(SelectorBehaviourDiff {
                    client_ip: String::from("*"),
                    destination_ip: None,
                    tsig_key: None,
                    rd: bind_rd,
                    bind_view: Some(mapped_name),
                    dnsr_view: Some(dv.name.clone()),
                    reason: String::from("named view order differs from BIND view order"),
                });
            }
        }
    }
    diffs
}

fn verify_selector_equivalence_with_names(
    bind_views: &[BindViewSummary],
    view_names: &BTreeMap<String, String>,
    emitted_toml: &str,
) -> SelectorEquivalenceReport {
    let has_untranslatable = bind_views
        .iter()
        .any(|v| v.has_untranslatable_client || !v.match_destination_keys.is_empty());
    let Ok(parsed) = toml::from_str::<ServerFileConfig>(emitted_toml) else {
        let diffs = vec![SelectorBehaviourDiff {
            client_ip: String::from("0.0.0.0"),
            destination_ip: None,
            tsig_key: None,
            rd: false,
            bind_view: None,
            dnsr_view: None,
            reason: String::from("failed to parse emitted TOML"),
        }];
        let unexercised_views: Vec<String> = bind_views.iter().map(|v| v.name.clone()).collect();
        let coverage = SelectorCoverageSummary {
            total_views: bind_views.len(),
            reachable_views: bind_views.len(),
            positively_exercised_views: 0,
            negatively_exercised_views: 0,
            shadowed_views: Vec::new(),
            unexercised_views,
            mismatched_decisions: diffs.len(),
        };
        return SelectorEquivalenceReport {
            selector_equivalence_verified: false,
            structural_equivalence_verified: false,
            probes_evaluated: 0,
            selector_diffs: diffs,
            selector_coverage: coverage,
        };
    };
    let Some(router) = build_router_from_toml(emitted_toml) else {
        let diffs = vec![SelectorBehaviourDiff {
            client_ip: String::from("0.0.0.0"),
            destination_ip: None,
            tsig_key: None,
            rd: false,
            bind_view: None,
            dnsr_view: None,
            reason: String::from("failed to parse emitted TOML into ViewRouter"),
        }];
        let unexercised_views: Vec<String> = bind_views.iter().map(|v| v.name.clone()).collect();
        let coverage = SelectorCoverageSummary {
            total_views: bind_views.len(),
            reachable_views: bind_views.len(),
            positively_exercised_views: 0,
            negatively_exercised_views: 0,
            shadowed_views: Vec::new(),
            unexercised_views,
            mismatched_decisions: diffs.len(),
        };
        return SelectorEquivalenceReport {
            selector_equivalence_verified: false,
            structural_equivalence_verified: false,
            probes_evaluated: 0,
            selector_diffs: diffs,
            selector_coverage: coverage,
        };
    };

    // 1. Exact O(V + CIDRs) structural selector equivalence check.
    let mut selector_diffs = check_structural_selector_equivalence(bind_views, view_names, &parsed);
    let structural_equivalence_verified = selector_diffs.is_empty() && !has_untranslatable;

    // 2. Linear O(V) per-view targeted positive & negative probes for every selector type
    //    (destination-only, TSIG-only, RD-only, client-only, combined, and default).
    let outside_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250));
    let outside_dest = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 251));
    type ProbeKey = (IpAddr, Option<IpAddr>, Option<String>, bool);
    let mut probe_set: BTreeSet<ProbeKey> = BTreeSet::new();
    let mut positive_owners: BTreeMap<ProbeKey, Vec<usize>> = BTreeMap::new();
    probe_set.insert((outside_ip, None, None, false));
    probe_set.insert((outside_ip, None, None, true));

    let mut has_any_mixed = false;
    for (v_idx, v) in bind_views.iter().enumerate() {
        has_any_mixed |= v.has_mixed_or_tsig_selector;
        let in_ip = v
            .clients
            .iter()
            .filter(|c| !c.eq_ignore_ascii_case("any") && !c.starts_with('!'))
            .find_map(|c| parse_ip_or_net(c).map(super::semantic::CidrNet::sample_ip));
        let in_dest = v
            .destinations
            .iter()
            .filter(|d| !d.eq_ignore_ascii_case("any") && !d.starts_with('!'))
            .find_map(|d| parse_ip_or_net(d).map(super::semantic::CidrNet::sample_ip));
        let in_key = v
            .tsig_keys
            .first()
            .or_else(|| v.match_destination_keys.first())
            .map(|k| normalize_origin(k));
        let rd_only = v.match_recursive_only == Some(true);

        // Positive probe satisfying every active predicate on this view (covers destination-only,
        // TSIG-only, RD-only, client-only, combined, and default views).
        let pos_client = in_ip.unwrap_or(outside_ip);
        let pos_probe = (pos_client, in_dest, in_key.clone(), rd_only);
        probe_set.insert(pos_probe.clone());
        positive_owners.entry(pos_probe).or_default().push(v_idx);
        if !rd_only {
            probe_set.insert((pos_client, in_dest, in_key.clone(), true));
        }

        // Additional positive/mixed probes for OR-vs-AND mismatch detection.
        if let Some(ip) = in_ip {
            probe_set.insert((ip, in_dest, None, false));
            probe_set.insert((ip, in_dest, None, true));
        }
        if let Some(ref k) = in_key {
            probe_set.insert((outside_ip, in_dest, Some(k.clone()), false));
            probe_set.insert((outside_ip, in_dest, Some(k.clone()), true));
            if let Some(ip) = in_ip {
                probe_set.insert((ip, in_dest, Some(k.clone()), rd_only));
            }
        }

        // Negative probes failing each active predicate on this view.
        if in_ip.is_some() {
            probe_set.insert((outside_ip, in_dest, None, rd_only));
        }
        if in_dest.is_some() {
            probe_set.insert((pos_client, Some(outside_dest), in_key.clone(), rd_only));
        }
        if in_key.is_some() {
            probe_set.insert((pos_client, in_dest, None, rd_only));
        }
        if rd_only {
            probe_set.insert((pos_client, in_dest, in_key.clone(), false));
        }
    }

    let view_pos_by_name: BTreeMap<&str, usize> = bind_views
        .iter()
        .enumerate()
        .map(|(i, v)| (v.name.as_str(), i))
        .collect();
    let mut positively_exercised = vec![false; bind_views.len()];
    let mut negatively_exercised = vec![false; bind_views.len()];
    let mut positive_intercepted = vec![false; bind_views.len()];

    const MAX_PROBES: usize = 4_000;
    let mut probes_evaluated = 0usize;
    let mut truncated = false;
    for probe in probe_set {
        if probes_evaluated >= MAX_PROBES {
            truncated = true;
            break;
        }
        probes_evaluated = probes_evaluated.saturating_add(1);
        let (client_ip, dest_ip, key_opt, rd) = probe;
        let tsig_name = key_opt
            .as_deref()
            .and_then(|k| Name::from_presentation(k).ok());
        let bind_raw = eval_bind_view(bind_views, client_ip, dest_ip, key_opt.as_deref(), rd);
        let selected_idx = bind_raw
            .as_deref()
            .and_then(|n| view_pos_by_name.get(n).copied());
        if let Some(sel_idx) = selected_idx {
            if let Some(slot) = positively_exercised.get_mut(sel_idx) {
                *slot = true;
            }
            for (idx, neg_slot) in negatively_exercised.iter_mut().enumerate() {
                if idx != sel_idx {
                    *neg_slot = true;
                }
            }
            if let Some(owners) = positive_owners.get(&(client_ip, dest_ip, key_opt.clone(), rd)) {
                for &owner_idx in owners {
                    if sel_idx < owner_idx
                        && let Some(slot) = positive_intercepted.get_mut(owner_idx)
                    {
                        *slot = true;
                    }
                }
            }
        } else {
            negatively_exercised.fill(true);
        }

        let bind_mapped = bind_raw.as_ref().map(|n| {
            view_names
                .get(n)
                .cloned()
                .unwrap_or_else(|| sanitize_toml_ident(n))
        });
        let dnsr_view = router
            .select_context(&ViewSelectContext {
                client_ip,
                destination_ip: dest_ip,
                tsig_key: tsig_name.as_ref(),
                rd,
            })
            .map(|v| v.name().to_owned());
        if bind_mapped != dnsr_view {
            let reason = if has_any_mixed {
                String::from("BIND OR match-list differs from dnsr AND selector conjunction")
            } else {
                String::from("view selection mismatch between BIND and emitted TOML")
            };
            selector_diffs.push(SelectorBehaviourDiff {
                client_ip: client_ip.to_string(),
                destination_ip: dest_ip.map(|ip| ip.to_string()),
                tsig_key: key_opt,
                rd,
                bind_view: bind_mapped,
                dnsr_view,
                reason,
            });
        }
    }

    if truncated {
        selector_diffs.push(SelectorBehaviourDiff {
            client_ip: String::from("*"),
            destination_ip: None,
            tsig_key: None,
            rd: false,
            bind_view: None,
            dnsr_view: None,
            reason: format!(
                "selector probe budget exceeded ({MAX_PROBES} probes); verification incomplete — manual review required"
            ),
        });
    }

    let mut shadowed_views = Vec::new();
    let mut unexercised_views = Vec::new();
    let mut positively_exercised_views = 0usize;
    let mut negatively_exercised_views = 0usize;
    for (idx, v) in bind_views.iter().enumerate() {
        let pos = positively_exercised.get(idx).copied().unwrap_or(false);
        let neg = negatively_exercised.get(idx).copied().unwrap_or(false);
        let intercepted = positive_intercepted.get(idx).copied().unwrap_or(false);
        if pos {
            positively_exercised_views = positively_exercised_views.saturating_add(1);
        } else if intercepted {
            shadowed_views.push(v.name.clone());
        } else {
            unexercised_views.push(v.name.clone());
        }
        if neg {
            negatively_exercised_views = negatively_exercised_views.saturating_add(1);
        }
    }
    let total_views = bind_views.len();
    let reachable_views = total_views.saturating_sub(shadowed_views.len());
    let unexercised_empty = unexercised_views.is_empty();
    let selector_coverage = SelectorCoverageSummary {
        total_views,
        reachable_views,
        positively_exercised_views,
        negatively_exercised_views,
        shadowed_views,
        unexercised_views,
        mismatched_decisions: selector_diffs.len(),
    };

    SelectorEquivalenceReport {
        selector_equivalence_verified: selector_diffs.is_empty()
            && structural_equivalence_verified
            && unexercised_empty
            && !has_untranslatable
            && !truncated,
        structural_equivalence_verified,
        probes_evaluated,
        selector_diffs,
        selector_coverage,
    }
}

/// Evaluates deterministic client probes comparing BIND's ordered disjunctive view selection
/// against the parsed emitted `dnsrd.toml` [`ViewRouter`].
#[must_use]
pub fn verify_selector_equivalence(
    bind_views: &[BindViewSummary],
    emitted_toml: &str,
) -> SelectorEquivalenceReport {
    let view_names = unique_view_names(bind_views);
    verify_selector_equivalence_with_names(bind_views, &view_names, emitted_toml)
}

/// Parses `emitted_toml` with [`ServerFileConfig`], reconstructs every view's effective
/// `(origin -> file)` namespace map, and verifies exact equality against `original`.
#[must_use]
pub fn verify_namespace_matrix(original: &NamespaceMatrix, emitted_toml: &str) -> bool {
    let Ok(parsed) = toml::from_str::<ServerFileConfig>(emitted_toml) else {
        return false;
    };
    let mut reconstructed: NamespaceMatrix = BTreeMap::new();
    for view in &parsed.views {
        let mut effective: BTreeMap<String, Option<String>> = BTreeMap::new();
        for set_name in &view.zone_sets {
            let Some(entries) = parsed.zone_sets.get(set_name) else {
                return false;
            };
            for z in entries {
                effective.insert(
                    normalize_origin(&z.origin),
                    Some(z.file.display().to_string()),
                );
            }
        }
        for z in &view.zones {
            effective.insert(
                normalize_origin(&z.origin),
                Some(z.file.display().to_string()),
            );
        }
        reconstructed.insert(view.name.clone(), effective);
    }

    reconstructed == *original
}
