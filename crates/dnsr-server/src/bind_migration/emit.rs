//! Starter `dnsrd.toml` emitter with exact view-membership `[zone_sets]` partitioning and
//! mandatory namespace-matrix equivalence verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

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

pub(crate) struct EmittedConfig {
    pub(crate) toml: String,
    pub(crate) zone_set_count: usize,
    pub(crate) namespace_matrix_verified: bool,
}

/// Emits starter `dnsrd.toml`, partitioning shared `(origin, file)` pairs strictly by their
/// exact canonical view-membership set so no view ever gains a zone it lacked in BIND.
pub(crate) fn emit_starter_toml(
    keys: &[BindKeySummary],
    views: &[BindViewSummary],
    top_level_zones: &[BindZoneSummary],
    original_matrix: &NamespaceMatrix,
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
        let _ = writeln!(out, "[[views]]");
        let _ = writeln!(out, "name = \"default\"");
        let _ = writeln!(out, "default = true\n");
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
            namespace_matrix_verified,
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
            && v.clients.iter().any(|c| c.eq_ignore_ascii_case("any"))
            && v.destinations.is_empty()
            && v.tsig_keys.is_empty()
            && v.match_recursive_only != Some(true);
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
        if let Some(rec) = v.recursion {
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
    let namespace_matrix_verified = verify_namespace_matrix(&expected_mapped, &out);
    EmittedConfig {
        toml: out,
        zone_set_count,
        namespace_matrix_verified,
    }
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
