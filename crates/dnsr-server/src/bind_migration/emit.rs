//! Starter `dnsrd.toml` emitter with exact view-membership `[zone_sets]` partitioning and
//! mandatory namespace-matrix equivalence verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, DnsView, IpNet, ViewMatch, ViewRouter,
    ViewSelectContext,
};
use dnsr_proto::Name;
use dnsr_zone::ZoneCatalog;
use serde::Serialize;

use super::semantic::{
    BindKeySummary, BindViewSummary, BindZoneSummary, CidrNet, NamespaceMatrix, find_uncovered_ip,
    normalize_origin, parse_ip_or_net,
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

/// Default interactive selector probe budget evaluated during `dnsr bind-audit`.
pub const DEFAULT_MAX_SELECTOR_PROBES: usize = 4_000;

/// Per-view positive/negative probe coverage and shadowing ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SelectorCoverageSummary {
    /// Total BIND views inspected.
    pub total_views: usize,
    /// Reachable views (`total_views - fully_shadowed_views.len()`).
    pub reachable_views: usize,
    /// Views positively selected by at least one evaluated probe in BIND semantics.
    pub positively_exercised_views: usize,
    /// Views whose every active predicate passed an independent single-predicate negative probe.
    pub negatively_exercised_views: usize,
    /// Views proven completely intercepted by earlier views across all selector alternatives.
    pub fully_shadowed_views: Vec<String>,
    /// Views with at least one selector alternative intercepted while still reachable.
    pub partially_shadowed_views: Vec<String>,
    /// Alias of `fully_shadowed_views` preserving backward compatibility.
    pub shadowed_views: Vec<String>,
    /// Reachable non-fully-shadowed views never positively selected by any evaluated probe.
    pub unexercised_views: Vec<String>,
    /// `true` when every view passed independent negative probes for every active predicate.
    pub predicate_negative_coverage_complete: bool,
    /// Views missing independent negative probe coverage for at least one active predicate.
    pub views_missing_predicate_negative_coverage: Vec<String>,
    /// Total structural and probe decision mismatches (`selector_diffs.len()`).
    pub mismatched_decisions: usize,
    /// `true` when cooperative cancellation stopped probe evaluation before completion.
    pub cancelled: bool,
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
    max_probes: Option<usize>,
    cancel: Option<&AtomicBool>,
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
                selector_coverage: SelectorCoverageSummary {
                    predicate_negative_coverage_complete: true,
                    ..SelectorCoverageSummary::default()
                },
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
    let selector_equivalence =
        verify_selector_equivalence_with_names(views, &view_names, &out, max_probes, cancel);
    EmittedConfig {
        toml: out,
        zone_set_count,
        emitted_global_recursion,
        namespace_matrix_verified,
        selector_equivalence,
    }
}

#[derive(Default)]
struct MergedIntervals {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    dirty: bool,
}

impl MergedIntervals {
    fn push(&mut self, net: CidrNet) {
        if let Some(r) = net.v4_range() {
            self.v4.push(r);
            self.dirty = true;
        } else if let Some(r) = net.v6_range() {
            self.v6.push(r);
            self.dirty = true;
        }
    }

    fn compact(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        if self.v4.len() > 1 {
            self.v4.sort_unstable_by_key(|&(s, e)| (s, e));
            let mut out: Vec<(u32, u32)> = Vec::with_capacity(self.v4.len());
            for (s, e) in self.v4.drain(..) {
                if let Some(last) = out.last_mut()
                    && s <= last.1.saturating_add(1)
                {
                    last.1 = last.1.max(e);
                    continue;
                }
                out.push((s, e));
            }
            self.v4 = out;
        }
        if self.v6.len() > 1 {
            self.v6.sort_unstable_by_key(|&(s, e)| (s, e));
            let mut out: Vec<(u128, u128)> = Vec::with_capacity(self.v6.len());
            for (s, e) in self.v6.drain(..) {
                if let Some(last) = out.last_mut()
                    && s <= last.1.saturating_add(1)
                {
                    last.1 = last.1.max(e);
                    continue;
                }
                out.push((s, e));
            }
            self.v6 = out;
        }
    }

    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    fn first_overlap_ip(&mut self, target: CidrNet) -> Option<IpAddr> {
        self.compact();
        if let Some((start, end)) = target.v4_range() {
            let idx = self.v4.partition_point(|&(_, be)| be < start);
            let &(bs, _) = self.v4.get(idx)?;
            if bs <= end {
                return Some(IpAddr::V4(std::net::Ipv4Addr::from_bits(start.max(bs))));
            }
            return None;
        }
        if let Some((start, end)) = target.v6_range() {
            let idx = self.v6.partition_point(|&(_, be)| be < start);
            let &(bs, _) = self.v6.get(idx)?;
            if bs <= end {
                return Some(IpAddr::V6(std::net::Ipv6Addr::from_bits(start.max(bs))));
            }
        }
        None
    }

    fn first_uncovered_ip(&mut self, target: CidrNet) -> Option<IpAddr> {
        self.compact();
        if let Some((start, end)) = target.v4_range() {
            let mut idx = self.v4.partition_point(|&(_, be)| be < start);
            let mut cursor = start;
            while let Some(&(bs, be)) = self.v4.get(idx) {
                if bs > end {
                    break;
                }
                if bs > cursor {
                    let pick = if cursor == start && bs.saturating_sub(cursor) > 1 {
                        cursor.saturating_add(1)
                    } else {
                        cursor
                    };
                    return Some(IpAddr::V4(std::net::Ipv4Addr::from_bits(pick)));
                }
                if be == u32::MAX {
                    return None;
                }
                cursor = cursor.max(be.saturating_add(1));
                if cursor > end {
                    return None;
                }
                idx = idx.saturating_add(1);
            }
            let pick = if cursor == start && end.saturating_sub(cursor) > 1 {
                cursor.saturating_add(1)
            } else {
                cursor
            };
            return Some(IpAddr::V4(std::net::Ipv4Addr::from_bits(pick)));
        }
        if let Some((start, end)) = target.v6_range() {
            let mut idx = self.v6.partition_point(|&(_, be)| be < start);
            let mut cursor = start;
            while let Some(&(bs, be)) = self.v6.get(idx) {
                if bs > end {
                    break;
                }
                if bs > cursor {
                    let pick = if cursor == start && bs.saturating_sub(cursor) > 1 {
                        cursor.saturating_add(1)
                    } else {
                        cursor
                    };
                    return Some(IpAddr::V6(std::net::Ipv6Addr::from_bits(pick)));
                }
                if be == u128::MAX {
                    return None;
                }
                cursor = cursor.max(be.saturating_add(1));
                if cursor > end {
                    return None;
                }
                idx = idx.saturating_add(1);
            }
            let pick = if cursor == start && end.saturating_sub(cursor) > 1 {
                cursor.saturating_add(1)
            } else {
                cursor
            };
            return Some(IpAddr::V6(std::net::Ipv6Addr::from_bits(pick)));
        }
        None
    }
}

struct ParsedBindView<'a> {
    name: &'a str,
    clients_empty_and_no_keys: bool,
    clients_any: bool,
    client_nets: Vec<CidrNet>,
    tsig_keys: Vec<String>,
    dests_empty_and_no_keys: bool,
    dests_any: bool,
    dest_nets: Vec<CidrNet>,
    dest_keys: Vec<String>,
    rd_only: bool,
}

impl<'a> ParsedBindView<'a> {
    fn from_summary(v: &'a BindViewSummary) -> Self {
        let clients_any = v.clients.iter().any(|c| c.eq_ignore_ascii_case("any"));
        let client_nets = v
            .clients
            .iter()
            .filter(|c| !c.eq_ignore_ascii_case("any") && !c.starts_with('!'))
            .filter_map(|c| parse_ip_or_net(c))
            .collect();
        let tsig_keys: Vec<String> = v.tsig_keys.iter().map(|k| normalize_origin(k)).collect();
        let dests_any = v.destinations.iter().any(|d| d.eq_ignore_ascii_case("any"));
        let dest_nets = v
            .destinations
            .iter()
            .filter(|d| !d.eq_ignore_ascii_case("any") && !d.starts_with('!'))
            .filter_map(|d| parse_ip_or_net(d))
            .collect();
        let dest_keys: Vec<String> = v
            .match_destination_keys
            .iter()
            .map(|k| normalize_origin(k))
            .collect();
        Self {
            name: v.name.as_str(),
            clients_empty_and_no_keys: v.clients.is_empty() && tsig_keys.is_empty(),
            clients_any,
            client_nets,
            tsig_keys,
            dests_empty_and_no_keys: v.destinations.is_empty() && dest_keys.is_empty(),
            dests_any,
            dest_nets,
            dest_keys,
            rd_only: v.match_recursive_only == Some(true),
        }
    }
}

fn eval_bind_view_parsed<'a>(
    views: &[ParsedBindView<'a>],
    client_ip: IpAddr,
    dest_ip: Option<IpAddr>,
    tsig_key: Option<&str>,
    rd: bool,
) -> Option<&'a str> {
    for v in views {
        let clients_ok = if v.clients_empty_and_no_keys {
            true
        } else {
            let addr_match =
                v.clients_any || v.client_nets.iter().any(|net| net.contains(client_ip));
            let key_match = tsig_key.is_some_and(|pk| v.tsig_keys.iter().any(|k| k == pk));
            addr_match || key_match
        };
        let dests_ok = if v.dests_empty_and_no_keys {
            true
        } else {
            let addr_match = dest_ip
                .is_some_and(|dip| v.dests_any || v.dest_nets.iter().any(|net| net.contains(dip)));
            let key_match = tsig_key.is_some_and(|pk| v.dest_keys.iter().any(|k| k == pk));
            addr_match || key_match
        };
        let rd_ok = !v.rd_only || rd;
        if clients_ok && dests_ok && rd_ok {
            return Some(v.name);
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
    max_probes: Option<usize>,
    cancel: Option<&AtomicBool>,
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
            fully_shadowed_views: Vec::new(),
            partially_shadowed_views: Vec::new(),
            shadowed_views: Vec::new(),
            unexercised_views,
            predicate_negative_coverage_complete: bind_views.is_empty(),
            views_missing_predicate_negative_coverage: bind_views
                .iter()
                .map(|v| v.name.clone())
                .collect(),
            mismatched_decisions: diffs.len(),
            cancelled: false,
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
            fully_shadowed_views: Vec::new(),
            partially_shadowed_views: Vec::new(),
            shadowed_views: Vec::new(),
            unexercised_views,
            predicate_negative_coverage_complete: bind_views.is_empty(),
            views_missing_predicate_negative_coverage: bind_views
                .iter()
                .map(|v| v.name.clone())
                .collect(),
            mismatched_decisions: diffs.len(),
            cancelled: false,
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

    // 2. Targeted positive probes across EVERY selector alternative (plus residual uncovered
    //    CIDR probes and overlap probes) and single-predicate-flip negative probes.
    let v4_all = CidrNet::parse("0.0.0.0/0");
    let v6_all = CidrNet::parse("::/0");
    let pick_outside_ip = |preferred: IpAddr, nets: &[CidrNet]| -> Option<IpAddr> {
        if !nets.iter().any(|n| n.contains(preferred)) {
            return Some(preferred);
        }
        v4_all
            .and_then(|t| find_uncovered_ip(t, nets))
            .or_else(|| v6_all.and_then(|t| find_uncovered_ip(t, nets)))
    };

    let all_client_nets: Vec<CidrNet> = bind_views
        .iter()
        .flat_map(|v| v.clients.iter())
        .filter(|c| !c.eq_ignore_ascii_case("any") && !c.starts_with('!'))
        .filter_map(|c| parse_ip_or_net(c))
        .collect();
    let all_dest_nets: Vec<CidrNet> = bind_views
        .iter()
        .flat_map(|v| v.destinations.iter())
        .filter(|d| !d.eq_ignore_ascii_case("any") && !d.starts_with('!'))
        .filter_map(|d| parse_ip_or_net(d))
        .collect();
    let global_outside_client = pick_outside_ip(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250)),
        &all_client_nets,
    );
    let global_outside_dest =
        pick_outside_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 251)), &all_dest_nets);
    let neutral_client_ip =
        global_outside_client.unwrap_or(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250)));

    type ProbeKey = (IpAddr, Option<IpAddr>, Option<String>, bool);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum PredKind {
        Client,
        Destination,
        TsigKey,
        RdOnly,
    }
    let mut probe_set: BTreeSet<ProbeKey> = BTreeSet::new();
    let mut positive_owners: BTreeMap<ProbeKey, Vec<usize>> = BTreeMap::new();
    let mut negative_requirements: BTreeMap<ProbeKey, Vec<(usize, PredKind)>> = BTreeMap::new();
    let mut active_predicates: Vec<Vec<PredKind>> = vec![Vec::new(); bind_views.len()];
    let mut satisfied_neg_preds: Vec<BTreeSet<PredKind>> = vec![BTreeSet::new(); bind_views.len()];
    if let Some(out_ip) = global_outside_client {
        probe_set.insert((out_ip, None, None, false));
        probe_set.insert((out_ip, None, None, true));
    }

    let parsed_views: Vec<ParsedBindView<'_>> = bind_views
        .iter()
        .map(ParsedBindView::from_summary)
        .collect();
    let mut plain_earlier = MergedIntervals::default();
    let mut non_plain_earlier: Vec<usize> = Vec::new();

    let mut has_any_mixed = false;
    for (v_idx, v) in bind_views.iter().enumerate() {
        has_any_mixed |= v.has_mixed_or_tsig_selector;
        let pv = match parsed_views.get(v_idx) {
            Some(p) => p,
            None => continue,
        };
        let has_client_any = pv.clients_any;
        let client_nets = &pv.client_nets;
        let has_dest_any = pv.dests_any;
        let dest_nets = &pv.dest_nets;
        let all_keys: Vec<String> = pv
            .tsig_keys
            .iter()
            .chain(pv.dest_keys.iter())
            .cloned()
            .collect();
        let rd_only = pv.rd_only;

        let client_samples: Vec<IpAddr> = if client_nets.is_empty() {
            vec![neutral_client_ip]
        } else {
            client_nets.iter().map(|n| n.sample_ip()).collect()
        };
        let dest_samples: Vec<Option<IpAddr>> = if dest_nets.is_empty() {
            vec![None]
        } else {
            dest_nets.iter().map(|n| Some(n.sample_ip())).collect()
        };
        let key_samples: Vec<Option<String>> = if all_keys.is_empty() {
            vec![None]
        } else {
            all_keys.iter().cloned().map(Some).collect()
        };

        let base_client = client_samples.first().copied().unwrap_or(neutral_client_ip);
        let base_dest = dest_samples.first().copied().flatten();
        let base_key = key_samples.first().cloned().flatten();

        // Register positive probe for every selector alternative.
        for &cip in &client_samples {
            let p = (cip, base_dest, base_key.clone(), rd_only);
            probe_set.insert(p.clone());
            positive_owners.entry(p).or_default().push(v_idx);
        }
        for &dip in &dest_samples {
            let p = (base_client, dip, base_key.clone(), rd_only);
            probe_set.insert(p.clone());
            positive_owners.entry(p).or_default().push(v_idx);
        }
        for kopt in &key_samples {
            let p = (base_client, base_dest, kopt.clone(), rd_only);
            probe_set.insert(p.clone());
            positive_owners.entry(p).or_default().push(v_idx);
        }
        if !rd_only {
            probe_set.insert((base_client, base_dest, base_key.clone(), true));
        }

        // Compute residual uncovered IPs and overlap probes using merged sorted disjoint
        // intervals (O(log M) per target prefix instead of O(V * C * T)).
        let effective_targets: Vec<CidrNet> = if !client_nets.is_empty() {
            client_nets.clone()
        } else if has_client_any || (v.clients.is_empty() && all_keys.is_empty()) {
            v4_all.into_iter().collect()
        } else {
            Vec::new()
        };
        let mut extra_blockers = MergedIntervals::default();
        for &e_idx in &non_plain_earlier {
            let Some(ev) = parsed_views.get(e_idx) else {
                continue;
            };
            let ev_dest_covers = ev.dests_empty_and_no_keys
                || ev.dests_any
                || base_dest.is_some_and(|dip| ev.dest_nets.iter().any(|dn| dn.contains(dip)));
            let ev_key_covers = (ev.tsig_keys.is_empty() && ev.dest_keys.is_empty())
                || base_key.as_deref().is_some_and(|bk| {
                    ev.tsig_keys
                        .iter()
                        .chain(ev.dest_keys.iter())
                        .any(|k| k == bk)
                });
            let ev_rd_covers = !ev.rd_only || rd_only;
            if ev_dest_covers && ev_key_covers && ev_rd_covers {
                for &enet in &ev.client_nets {
                    extra_blockers.push(enet);
                }
            }
        }
        let has_plain = !plain_earlier.is_empty();
        let has_extra = !extra_blockers.is_empty();
        if has_plain || has_extra {
            if !has_extra {
                for &tnet in &effective_targets {
                    if let Some(overlap_ip) = plain_earlier.first_overlap_ip(tnet) {
                        let op = (overlap_ip, base_dest, base_key.clone(), rd_only);
                        probe_set.insert(op.clone());
                        positive_owners.entry(op).or_default().push(v_idx);
                    }
                    if let Some(uncov_ip) = plain_earlier.first_uncovered_ip(tnet) {
                        let rp = (uncov_ip, base_dest, base_key.clone(), rd_only);
                        probe_set.insert(rp.clone());
                        positive_owners.entry(rp).or_default().push(v_idx);
                    }
                }
            } else {
                let mut combined = MergedIntervals::default();
                plain_earlier.compact();
                combined.v4.extend_from_slice(&plain_earlier.v4);
                combined.v6.extend_from_slice(&plain_earlier.v6);
                combined.v4.extend_from_slice(&extra_blockers.v4);
                combined.v6.extend_from_slice(&extra_blockers.v6);
                combined.dirty = true;
                for &tnet in &effective_targets {
                    if let Some(overlap_ip) = combined.first_overlap_ip(tnet) {
                        let op = (overlap_ip, base_dest, base_key.clone(), rd_only);
                        probe_set.insert(op.clone());
                        positive_owners.entry(op).or_default().push(v_idx);
                    }
                    if let Some(uncov_ip) = combined.first_uncovered_ip(tnet) {
                        let rp = (uncov_ip, base_dest, base_key.clone(), rd_only);
                        probe_set.insert(rp.clone());
                        positive_owners.entry(rp).or_default().push(v_idx);
                    }
                }
            }
        }

        // Advance cumulative earlier-view index.
        let is_plain_client_only =
            pv.dests_empty_and_no_keys && pv.tsig_keys.is_empty() && !pv.rd_only;
        if is_plain_client_only {
            for &cnet in &pv.client_nets {
                plain_earlier.push(cnet);
            }
            if pv.clients_any {
                if let Some(a4) = v4_all {
                    plain_earlier.push(a4);
                }
                if let Some(a6) = v6_all {
                    plain_earlier.push(a6);
                }
            }
        } else {
            non_plain_earlier.push(v_idx);
        }

        // Additional positive/mixed probes for OR-vs-AND mismatch detection.
        if !client_nets.is_empty() {
            probe_set.insert((base_client, base_dest, None, false));
            probe_set.insert((base_client, base_dest, None, true));
        }
        if let Some(ref k) = base_key {
            if let Some(out_ip) = global_outside_client {
                probe_set.insert((out_ip, base_dest, Some(k.clone()), false));
                probe_set.insert((out_ip, base_dest, Some(k.clone()), true));
            }
            if !client_nets.is_empty() {
                probe_set.insert((base_client, base_dest, Some(k.clone()), rd_only));
            }
        }

        // Single-predicate-flip negative probes for every active falsifiable predicate.
        let active_client = !client_nets.is_empty() && !has_client_any;
        let active_dest = !dest_nets.is_empty() && !has_dest_any;
        let active_key = !all_keys.is_empty();
        if let Some(preds) = active_predicates.get_mut(v_idx) {
            if active_client
                && let Some(out_c) = global_outside_client.or_else(|| {
                    pick_outside_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250)), client_nets)
                })
            {
                preds.push(PredKind::Client);
                let np = (out_c, base_dest, base_key.clone(), rd_only);
                probe_set.insert(np.clone());
                negative_requirements
                    .entry(np)
                    .or_default()
                    .push((v_idx, PredKind::Client));
            }
            if active_dest
                && let Some(out_d) = global_outside_dest.or_else(|| {
                    pick_outside_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 251)), dest_nets)
                })
            {
                preds.push(PredKind::Destination);
                let np = (base_client, Some(out_d), base_key.clone(), rd_only);
                probe_set.insert(np.clone());
                negative_requirements
                    .entry(np)
                    .or_default()
                    .push((v_idx, PredKind::Destination));
            }
            if active_key {
                preds.push(PredKind::TsigKey);
                let np = (base_client, base_dest, None, rd_only);
                probe_set.insert(np.clone());
                negative_requirements
                    .entry(np)
                    .or_default()
                    .push((v_idx, PredKind::TsigKey));
            }
            if rd_only {
                preds.push(PredKind::RdOnly);
                let np = (base_client, base_dest, base_key.clone(), false);
                probe_set.insert(np.clone());
                negative_requirements
                    .entry(np)
                    .or_default()
                    .push((v_idx, PredKind::RdOnly));
            }
        }
    }

    let view_pos_by_name: BTreeMap<&str, usize> = bind_views
        .iter()
        .enumerate()
        .map(|(i, v)| (v.name.as_str(), i))
        .collect();
    let mut positively_exercised = vec![false; bind_views.len()];
    let mut positive_intercepted = vec![false; bind_views.len()];

    let effective_limit = max_probes.filter(|&n| n > 0);
    let mut probes_evaluated = 0usize;
    let mut truncated = false;
    let mut cancelled = false;
    for probe in probe_set {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
            break;
        }
        if let Some(limit) = effective_limit
            && probes_evaluated >= limit
        {
            truncated = true;
            break;
        }
        probes_evaluated = probes_evaluated.saturating_add(1);
        let (client_ip, dest_ip, key_opt, rd) = probe;
        let tsig_name = key_opt
            .as_deref()
            .and_then(|k| Name::from_presentation(k).ok());
        let bind_raw =
            eval_bind_view_parsed(&parsed_views, client_ip, dest_ip, key_opt.as_deref(), rd);
        let selected_idx = bind_raw.and_then(|n| view_pos_by_name.get(n).copied());
        let lookup_key = (client_ip, dest_ip, key_opt.clone(), rd);
        if let Some(sel_idx) = selected_idx {
            if let Some(slot) = positively_exercised.get_mut(sel_idx) {
                *slot = true;
            }
            if let Some(owners) = positive_owners.get(&lookup_key) {
                for &owner_idx in owners {
                    if sel_idx < owner_idx
                        && let Some(slot) = positive_intercepted.get_mut(owner_idx)
                    {
                        *slot = true;
                    }
                }
            }
        }
        if let Some(reqs) = negative_requirements.get(&lookup_key) {
            for &(owner_idx, pred_kind) in reqs {
                if selected_idx != Some(owner_idx)
                    && let Some(sat) = satisfied_neg_preds.get_mut(owner_idx)
                {
                    sat.insert(pred_kind);
                }
            }
        }

        let bind_mapped = bind_raw.map(|n| {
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

    if cancelled {
        selector_diffs.push(SelectorBehaviourDiff {
            client_ip: String::from("*"),
            destination_ip: None,
            tsig_key: None,
            rd: false,
            bind_view: None,
            dnsr_view: None,
            reason: String::from(
                "selector verification cancelled cooperatively before completion; manual review required",
            ),
        });
    } else if truncated {
        let limit_label = effective_limit.unwrap_or(DEFAULT_MAX_SELECTOR_PROBES);
        selector_diffs.push(SelectorBehaviourDiff {
            client_ip: String::from("*"),
            destination_ip: None,
            tsig_key: None,
            rd: false,
            bind_view: None,
            dnsr_view: None,
            reason: format!(
                "selector probe budget exceeded ({limit_label} probes); verification incomplete — manual review required"
            ),
        });
    }

    let mut fully_shadowed_views = Vec::new();
    let mut partially_shadowed_views = Vec::new();
    let mut unexercised_views = Vec::new();
    let mut views_missing_predicate_negative_coverage = Vec::new();
    let mut positively_exercised_views = 0usize;
    let mut negatively_exercised_views = 0usize;
    for (idx, v) in bind_views.iter().enumerate() {
        let pos = positively_exercised.get(idx).copied().unwrap_or(false);
        let intercepted = positive_intercepted.get(idx).copied().unwrap_or(false);
        if pos {
            positively_exercised_views = positively_exercised_views.saturating_add(1);
            if intercepted {
                partially_shadowed_views.push(v.name.clone());
            }
        } else if intercepted {
            fully_shadowed_views.push(v.name.clone());
        } else {
            unexercised_views.push(v.name.clone());
        }
        let reqs = active_predicates.get(idx).map_or(&[][..], Vec::as_slice);
        let sat_ok = satisfied_neg_preds
            .get(idx)
            .is_some_and(|sat| reqs.iter().all(|p| sat.contains(p)));
        if sat_ok {
            negatively_exercised_views = negatively_exercised_views.saturating_add(1);
        } else {
            views_missing_predicate_negative_coverage.push(v.name.clone());
        }
    }
    let total_views = bind_views.len();
    let reachable_views = total_views.saturating_sub(fully_shadowed_views.len());
    let shadowed_views = fully_shadowed_views.clone();
    let unexercised_empty = unexercised_views.is_empty();
    let predicate_negative_coverage_complete = views_missing_predicate_negative_coverage.is_empty();
    let selector_coverage = SelectorCoverageSummary {
        total_views,
        reachable_views,
        positively_exercised_views,
        negatively_exercised_views,
        fully_shadowed_views,
        partially_shadowed_views,
        shadowed_views,
        unexercised_views,
        predicate_negative_coverage_complete,
        views_missing_predicate_negative_coverage,
        mismatched_decisions: selector_diffs.len(),
        cancelled,
    };

    SelectorEquivalenceReport {
        selector_equivalence_verified: selector_diffs.is_empty()
            && structural_equivalence_verified
            && unexercised_empty
            && predicate_negative_coverage_complete
            && !has_untranslatable
            && !truncated
            && !cancelled,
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
    verify_selector_equivalence_with_names(
        bind_views,
        &view_names,
        emitted_toml,
        Some(DEFAULT_MAX_SELECTOR_PROBES),
        None,
    )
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
