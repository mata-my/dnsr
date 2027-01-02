//! Configuration loading, parsing, validation, and atomic LKG persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write;
use std::path::Path;

use dnsr_authoritative::IpNet;
use dnsr_policy::{ClientCidr, RebindingConfig};
use dnsr_proto::{Name, RecordClass};
use dnsr_service::{Dns64Config, EcsConfig, UnmatchedClientPolicy};
use dnsr_zone::parse_record_class;

use super::compile::read_bounded_utf8;
use super::schema::{
    CONFIG_SCHEMA_VERSION, MAX_CONFIG_FILE_BYTES, MAX_UDP_WORKERS, MAX_WORKER_THREADS,
    ReloadSerialPolicy, ResolvedAccessControl, ResolvedConfig, ResolvedPolicySetConfig,
    ResolvedProfileConfig, ResolvedSecondaryZoneConfig, ResolvedSecurityConfig,
    ResolvedTsigKeyConfig, ResolvedUpdateAclConfig, ResolvedViewConfig, ResolvedZoneEntry,
    RollbackSerialPolicy, SerialPolicy, ServerFileConfig, TomlDecisionLogMode,
    TomlUnmatchedClientPolicy,
};
use crate::error::ServerError;

/// Loads `primary_path`, falling back to `lkg_path` if loading or validating `primary_path`
/// fails. Supports both self-contained [`crate::LkgBundle`] files and raw TOML LKG snapshots.
/// Returns `(config, used_lkg)`.
pub fn load_config_with_lkg_fallback(
    primary_path: &Path,
    lkg_path: &Path,
) -> Result<(ResolvedConfig, bool), ServerError> {
    match load_config(primary_path) {
        Ok(cfg) => Ok((cfg, false)),
        Err(primary_err) => {
            if let Ok(bundle) = crate::recovery::read_lkg_bundle(lkg_path)
                && let Ok(cfg) = parse_config_str(&bundle.config_toml, Path::new("."))
            {
                return Ok((cfg, true));
            }
            match load_config(lkg_path) {
                Ok(lkg_cfg) => Ok((lkg_cfg, true)),
                Err(_) => Err(primary_err),
            }
        }
    }
}

/// Atomically persists `cfg` to `path` via sibling temp file, `sync_all`, and rename.
pub fn write_lkg_atomic(path: &Path, cfg: &ResolvedConfig) -> Result<(), ServerError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let body = cfg.to_toml_string()?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dnsrd-lkg.toml");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ServerError::Io(err));
    }
    Ok(())
}

/// Loads, bounds-checks, parses, and validates a TOML configuration file from disk.
pub fn load_config(path: &Path) -> Result<ResolvedConfig, ServerError> {
    load_config_with_token_override(path, None)
}

/// Loads and validates a TOML configuration file, injecting `admin_auth_token_override` when
/// provided so bearer secrets can be supplied via environment variable instead of on disk.
pub fn load_config_with_token_override(
    path: &Path,
    admin_auth_token_override: Option<&str>,
) -> Result<ResolvedConfig, ServerError> {
    let text = read_bounded_utf8(path, MAX_CONFIG_FILE_BYTES).map_err(|msg| {
        ServerError::ConfigParse(format!("failed to read `{}`: {msg}", path.display()))
    })?;
    let base_dir = path.parent().unwrap_or(Path::new("."));
    parse_config_str_with_token_override(&text, base_dir, admin_auth_token_override)
}

/// Parses and validates a TOML configuration string, anchoring relative zone paths to `base_dir`.
pub fn parse_config_str(text: &str, base_dir: &Path) -> Result<ResolvedConfig, ServerError> {
    parse_config_str_with_token_override(text, base_dir, None)
}

pub(crate) fn parse_config_str_with_token_override(
    text: &str,
    base_dir: &Path,
    admin_auth_token_override: Option<&str>,
) -> Result<ResolvedConfig, ServerError> {
    let mut raw: ServerFileConfig =
        toml::from_str(text).map_err(|err| ServerError::ConfigParse(err.to_string()))?;
    if let Some(tok) = admin_auth_token_override
        && !tok.trim().is_empty()
    {
        raw.observability.admin_auth_token = Some(tok.to_owned());
    }
    resolve_config(raw, base_dir)
}

pub(super) fn resolve_config(
    mut raw: ServerFileConfig,
    base_dir: &Path,
) -> Result<ResolvedConfig, ServerError> {
    if raw.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ServerError::ConfigValidation(format!(
            "unsupported schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
            raw.schema_version
        )));
    }
    if raw.listeners.max_in_flight == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.max_in_flight must be greater than zero",
        )));
    }
    if raw.listeners.max_tcp_connections == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.max_tcp_connections must be greater than zero",
        )));
    }
    if raw.listeners.tcp_idle_timeout_ms == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.tcp_idle_timeout_ms must be greater than zero",
        )));
    }
    if raw.listeners.tcp_read_timeout_ms == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.tcp_read_timeout_ms must be greater than zero",
        )));
    }
    if raw.listeners.udp_workers == 0 || raw.listeners.udp_workers > MAX_UDP_WORKERS {
        return Err(ServerError::ConfigValidation(format!(
            "listeners.udp_workers must be between 1 and {MAX_UDP_WORKERS}"
        )));
    }
    if let Some(worker_threads) = raw.listeners.worker_threads
        && (worker_threads == 0 || worker_threads > MAX_WORKER_THREADS)
    {
        return Err(ServerError::ConfigValidation(format!(
            "listeners.worker_threads must be between 1 and {MAX_WORKER_THREADS}"
        )));
    }
    if !raw.listeners.dot.is_empty()
        && (raw.listeners.dot_cert_file.is_none() || raw.listeners.dot_key_file.is_none())
    {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.dot requires both listeners.dot_cert_file and listeners.dot_key_file",
        )));
    }
    if let Some(p) = raw.listeners.dot_cert_file.take() {
        raw.listeners.dot_cert_file = Some(if p.is_absolute() { p } else { base_dir.join(p) });
    }
    if let Some(p) = raw.listeners.dot_key_file.take() {
        raw.listeners.dot_key_file = Some(if p.is_absolute() { p } else { base_dir.join(p) });
    }
    if let Some(ref mut doh) = raw.listeners.doh {
        if doh.path.is_empty()
            || !doh.path.starts_with('/')
            || doh
                .path
                .chars()
                .any(|c| c == '?' || c == '#' || c.is_whitespace())
        {
            return Err(ServerError::ConfigValidation(format!(
                "listeners.doh.path `{}` must be non-empty, start with '/', and contain no query/fragment/whitespace",
                doh.path
            )));
        }
        if doh.cert_pem.is_some() != doh.key_pem.is_some() {
            return Err(ServerError::ConfigValidation(String::from(
                "listeners.doh.cert_pem and listeners.doh.key_pem must both be set or both omitted",
            )));
        }
        if let Some(p) = doh.cert_pem.take() {
            doh.cert_pem = Some(if p.is_absolute() { p } else { base_dir.join(p) });
        }
        if let Some(p) = doh.key_pem.take() {
            doh.key_pem = Some(if p.is_absolute() { p } else { base_dir.join(p) });
        }
    }

    let mut resolved_zone_sets: BTreeMap<String, Vec<ResolvedZoneEntry>> = BTreeMap::new();
    for (set_name, entries) in raw.zone_sets {
        if set_name.trim().is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "zone_sets key must not be empty",
            )));
        }
        let mut resolved_entries = Vec::with_capacity(entries.len());
        for z in entries {
            let origin = Name::from_presentation(&z.origin).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "zone_sets.{set_name} has invalid zone origin `{}`: {err}",
                    z.origin
                ))
            })?;
            let class = match z.class {
                Some(ref raw_class) => parse_record_class(raw_class).map_err(|msg| {
                    ServerError::ConfigValidation(format!(
                        "zone_sets.{set_name} zone `{}` has invalid class: {msg}",
                        z.origin
                    ))
                })?,
                None => RecordClass::IN,
            };
            let file = if z.file.is_absolute() {
                z.file
            } else {
                base_dir.join(z.file)
            };
            resolved_entries.push(ResolvedZoneEntry {
                origin,
                file,
                class,
            });
        }
        resolved_zone_sets.insert(set_name, resolved_entries);
    }

    let mut resolved_policy_sets: BTreeMap<String, ResolvedPolicySetConfig> = BTreeMap::new();
    for (set_name, ps) in raw.policy_sets {
        if set_name.trim().is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "policy_sets key must not be empty",
            )));
        }
        let rpz_files = ps
            .rpz_files
            .into_iter()
            .map(|p| if p.is_absolute() { p } else { base_dir.join(p) })
            .collect();
        let mut blocked_domains = Vec::with_capacity(ps.blocked_domains.len());
        for raw_domain in ps.blocked_domains {
            let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "policy_sets.{set_name} has invalid blocked_domains entry `{raw_domain}`: {err}"
                ))
            })?;
            blocked_domains.push(parsed);
        }
        let mut allowed_domains = Vec::with_capacity(ps.allowed_domains.len());
        for raw_domain in ps.allowed_domains {
            let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "policy_sets.{set_name} has invalid allowed_domains entry `{raw_domain}`: {err}"
                ))
            })?;
            allowed_domains.push(parsed);
        }
        resolved_policy_sets.insert(
            set_name,
            ResolvedPolicySetConfig {
                rpz_files,
                blocked_domains,
                allowed_domains,
            },
        );
    }

    let mut seen_views: BTreeSet<String> = BTreeSet::new();
    let mut default_count: usize = 0;
    let mut resolved_views: Vec<ResolvedViewConfig> = Vec::with_capacity(raw.views.len());

    for view in raw.views {
        if view.name.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "view name must not be empty",
            )));
        }
        if !seen_views.insert(view.name.clone()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate view name `{}`",
                view.name
            )));
        }
        if view.default {
            default_count = default_count.saturating_add(1);
            if default_count > 1 {
                return Err(ServerError::ConfigValidation(String::from(
                    "at most one view may set default = true",
                )));
            }
        }

        let mut match_clients = Vec::with_capacity(view.match_clients.len());
        for raw_cidr in view.match_clients {
            let parsed: IpNet = raw_cidr.parse().map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "view `{}` has invalid match_clients CIDR `{raw_cidr}`: {err}",
                    view.name
                ))
            })?;
            match_clients.push(parsed);
        }

        let mut match_destinations = Vec::with_capacity(view.match_destinations.len());
        for raw_cidr in view.match_destinations {
            let parsed: IpNet = raw_cidr.parse().map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "view `{}` has invalid match_destinations CIDR `{raw_cidr}`: {err}",
                    view.name
                ))
            })?;
            match_destinations.push(parsed);
        }

        let mut match_tsig_keys = Vec::with_capacity(view.match_tsig_keys.len());
        for raw_key in view.match_tsig_keys {
            let parsed = Name::from_presentation(&raw_key).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "view `{}` has invalid match_tsig_keys name `{raw_key}`: {err}",
                    view.name
                ))
            })?;
            match_tsig_keys.push(parsed);
        }

        for zs in &view.zone_sets {
            if !resolved_zone_sets.contains_key(zs) {
                return Err(ServerError::ConfigValidation(format!(
                    "view `{}` references unknown zone_set `{zs}`",
                    view.name
                )));
            }
        }
        for ps in &view.policy_sets {
            if !resolved_policy_sets.contains_key(ps) {
                return Err(ServerError::ConfigValidation(format!(
                    "view `{}` references unknown policy_set `{ps}`",
                    view.name
                )));
            }
        }

        let mut zones = Vec::with_capacity(view.zones.len());
        for z in view.zones {
            let origin = Name::from_presentation(&z.origin).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "view `{}` has invalid zone origin `{}`: {err}",
                    view.name, z.origin
                ))
            })?;
            let class = match z.class {
                Some(ref raw_class) => parse_record_class(raw_class).map_err(|msg| {
                    ServerError::ConfigValidation(format!(
                        "view `{}` zone `{}` has invalid class: {msg}",
                        view.name, z.origin
                    ))
                })?,
                None => RecordClass::IN,
            };
            let file = if z.file.is_absolute() {
                z.file
            } else {
                base_dir.join(z.file)
            };
            zones.push(ResolvedZoneEntry {
                origin,
                file,
                class,
            });
        }

        if let Some(ref res) = view.resolution {
            if let Some(ref group_name) = res.resolver_group {
                if group_name.trim().is_empty() {
                    return Err(ServerError::ConfigValidation(format!(
                        "view `{}` resolution.resolver_group must not be empty",
                        view.name
                    )));
                }
                let known = raw
                    .forwarding
                    .as_ref()
                    .is_some_and(|fwd| fwd.groups.contains_key(group_name));
                if !known {
                    return Err(ServerError::ConfigValidation(format!(
                        "view `{}` resolution.resolver_group references unknown upstream group `{group_name}`",
                        view.name
                    )));
                }
            }
            if let Some(ref partition) = res.cache_partition
                && partition.trim().is_empty()
            {
                return Err(ServerError::ConfigValidation(format!(
                    "view `{}` resolution.cache_partition must not be empty",
                    view.name
                )));
            }
            for rule in &res.conditional_forward {
                let _ = Name::from_presentation(&rule.suffix).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "view `{}` resolution.conditional_forward suffix `{}` is invalid: {err}",
                        view.name, rule.suffix
                    ))
                })?;
                let known = raw
                    .forwarding
                    .as_ref()
                    .is_some_and(|fwd| fwd.groups.contains_key(&rule.group));
                if !known {
                    return Err(ServerError::ConfigValidation(format!(
                        "view `{}` resolution.conditional_forward references unknown upstream group `{}`",
                        view.name, rule.group
                    )));
                }
            }
        }

        resolved_views.push(ResolvedViewConfig {
            name: view.name,
            match_clients,
            match_destinations,
            match_tsig_keys,
            match_recursive_only: view.match_recursive_only,
            is_default: view.default,
            zone_sets: view.zone_sets,
            policy_sets: view.policy_sets,
            resolution: view.resolution,
            zones,
        });
    }

    if let Some(ref mut fwd) = raw.forwarding {
        for spec in fwd
            .upstreams
            .iter_mut()
            .chain(fwd.groups.values_mut().flat_map(|g| g.upstreams.iter_mut()))
        {
            spec.resolve_relative_paths(base_dir);
        }
    }
    if let Some(ref fwd) = raw.forwarding {
        if fwd.upstreams.is_empty() && fwd.groups.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding requires non-empty `upstreams` or at least one entry in `groups`",
            )));
        }
        if fwd.timeout_ms == 0 {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding.timeout_ms must be greater than zero",
            )));
        }
        if fwd.cache_max_entries == 0 {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding.cache_max_entries must be greater than zero",
            )));
        }
        for (gname, gcfg) in &fwd.groups {
            if gname.trim().is_empty() {
                return Err(ServerError::ConfigValidation(String::from(
                    "forwarding.groups key must not be empty",
                )));
            }
            if gcfg.upstreams.is_empty() {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.upstreams must not be empty"
                )));
            }
            if gcfg.timeout_ms == Some(0) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.timeout_ms must be greater than zero"
                )));
            }
            if gcfg.cache_max_entries == Some(0) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.cache_max_entries must be greater than zero"
                )));
            }
        }
        for rule in &fwd.rules {
            let _ = Name::from_presentation(&rule.suffix).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "forwarding.rules suffix `{}` is invalid: {err}",
                    rule.suffix
                ))
            })?;
            if !fwd.groups.contains_key(&rule.group) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.rules references unknown upstream group `{}`",
                    rule.group
                )));
            }
        }
    }

    let mut seen_profiles: BTreeSet<String> = BTreeSet::new();
    let mut resolved_profiles: Vec<ResolvedProfileConfig> = Vec::with_capacity(raw.profiles.len());
    for profile in raw.profiles {
        if profile.name.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "profile name must not be empty",
            )));
        }
        if !seen_profiles.insert(profile.name.clone()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate profile name `{}`",
                profile.name
            )));
        }
        let mut networks = Vec::with_capacity(profile.networks.len());
        for raw_cidr in profile.networks {
            let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "profile `{}` has invalid network CIDR `{raw_cidr}`: {err}",
                    profile.name
                ))
            })?;
            networks.push(parsed);
        }
        let rpz_file = profile
            .rpz_file
            .map(|p| if p.is_absolute() { p } else { base_dir.join(p) });
        let mut blocked_domains = Vec::with_capacity(profile.blocked_domains.len());
        for raw_domain in profile.blocked_domains {
            let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "profile `{}` has invalid blocked_domains entry `{raw_domain}`: {err}",
                    profile.name
                ))
            })?;
            blocked_domains.push(parsed);
        }
        let mut allowed_domains = Vec::with_capacity(profile.allowed_domains.len());
        for raw_domain in profile.allowed_domains {
            let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "profile `{}` has invalid allowed_domains entry `{raw_domain}`: {err}",
                    profile.name
                ))
            })?;
            allowed_domains.push(parsed);
        }
        let effective_group = profile
            .resolver_group
            .as_deref()
            .or(profile.resolver_profile.as_deref());
        if let Some(group_name) = effective_group {
            if group_name.trim().is_empty() {
                return Err(ServerError::ConfigValidation(format!(
                    "profile `{}` resolver_group must not be empty",
                    profile.name
                )));
            }
            let known = raw
                .forwarding
                .as_ref()
                .is_some_and(|fwd| fwd.groups.contains_key(group_name));
            if !known {
                return Err(ServerError::ConfigValidation(format!(
                    "profile `{}` references unknown resolver_group `{group_name}`",
                    profile.name
                )));
            }
        }
        if let Some(ref partition) = profile.cache_partition
            && partition.trim().is_empty()
        {
            return Err(ServerError::ConfigValidation(format!(
                "profile `{}` cache_partition must not be empty",
                profile.name
            )));
        }
        resolved_profiles.push(ResolvedProfileConfig {
            name: profile.name,
            networks,
            rpz_file,
            blocked_domains,
            allowed_domains,
            resolver_group: profile.resolver_group,
            cache_partition: profile.cache_partition,
            resolver_profile: profile.resolver_profile,
        });
    }

    // Validate shadowed/unreachable profiles (every network covered by earlier profiles).
    let mut prior_networks: Vec<ClientCidr> = Vec::new();
    for profile in &resolved_profiles {
        let effective = effective_profile_networks(&profile.networks)?;
        if !prior_networks.is_empty()
            && effective.iter().all(|inner| {
                prior_networks
                    .iter()
                    .any(|outer| cidr_covers(*outer, *inner))
            })
        {
            return Err(ServerError::ConfigValidation(format!(
                "profile `{}` is shadowed by earlier profiles and unreachable",
                profile.name
            )));
        }
        prior_networks.extend(effective);
    }

    let mut permitted_authoritative_clients =
        Vec::with_capacity(raw.access_control.permitted_authoritative_clients.len());
    for raw_cidr in raw.access_control.permitted_authoritative_clients {
        let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
            ServerError::ConfigValidation(format!(
                "access_control.permitted_authoritative_clients has invalid CIDR `{raw_cidr}`: {err}"
            ))
        })?;
        permitted_authoritative_clients.push(parsed);
    }
    let mut permitted_recursive_clients =
        Vec::with_capacity(raw.access_control.permitted_recursive_clients.len());
    for raw_cidr in raw.access_control.permitted_recursive_clients {
        let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
            ServerError::ConfigValidation(format!(
                "access_control.permitted_recursive_clients has invalid CIDR `{raw_cidr}`: {err}"
            ))
        })?;
        permitted_recursive_clients.push(parsed);
    }
    if let Some(ref default_name) = raw.access_control.default_profile
        && !seen_profiles.contains(default_name)
    {
        return Err(ServerError::ConfigValidation(format!(
            "access_control.default_profile `{default_name}` does not match any configured profile"
        )));
    }
    let unmatched_client_policy = match raw.access_control.unmatched_client_policy {
        Some(TomlUnmatchedClientPolicy::Refuse) => UnmatchedClientPolicy::Refuse,
        Some(TomlUnmatchedClientPolicy::AuthoritativeOnly) => {
            UnmatchedClientPolicy::AuthoritativeOnly
        }
        Some(TomlUnmatchedClientPolicy::AllowForwarding) => UnmatchedClientPolicy::AllowForwarding,
        None if resolved_profiles.is_empty() && raw.forwarding.is_some() => {
            UnmatchedClientPolicy::AllowForwarding
        }
        None => UnmatchedClientPolicy::AuthoritativeOnly,
    };
    let access_control = ResolvedAccessControl {
        permitted_authoritative_clients,
        permitted_recursive_clients,
        unmatched_client_policy,
        default_profile: raw.access_control.default_profile,
    };

    if raw.observability.decision_log_mode == Some(TomlDecisionLogMode::Sampled)
        && raw.observability.decision_sample_rate == 0
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.decision_sample_rate must be greater than zero when decision_log_mode = \"sampled\"",
        )));
    }
    if raw.observability.admin_tls_cert_pem.is_some()
        != raw.observability.admin_tls_key_pem.is_some()
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.admin_tls_cert_pem and observability.admin_tls_key_pem must both be configured together",
        )));
    }
    if let Some(p) = raw.observability.admin_tls_cert_pem.take() {
        raw.observability.admin_tls_cert_pem =
            Some(if p.is_absolute() { p } else { base_dir.join(p) });
    }
    if let Some(p) = raw.observability.admin_tls_key_pem.take() {
        raw.observability.admin_tls_key_pem =
            Some(if p.is_absolute() { p } else { base_dir.join(p) });
    }
    if let Some(admin_addr) = raw.listeners.admin_http
        && !admin_addr.ip().is_loopback()
        && raw
            .observability
            .admin_auth_token
            .as_deref()
            .is_none_or(|t| t.trim().is_empty())
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.admin_auth_token is required when listeners.admin_http binds a non-loopback address",
        )));
    }

    if raw.security.rrl.ipv4_prefix > 32 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.rrl.ipv4_prefix must be between 0 and 32",
        )));
    }
    if raw.security.rrl.ipv6_prefix > 128 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.rrl.ipv6_prefix must be between 0 and 128",
        )));
    }
    if raw.security.rrl.max_buckets == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.rrl.max_buckets must be greater than zero",
        )));
    }
    let mut rebinding_allow_domains =
        Vec::with_capacity(raw.security.rebinding.allow_domains.len());
    for raw_domain in raw.security.rebinding.allow_domains {
        let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "security.rebinding.allow_domains has invalid domain `{raw_domain}`: {err}"
            ))
        })?;
        rebinding_allow_domains.push(parsed);
    }
    let mut rebinding_allow_cidrs = Vec::with_capacity(raw.security.rebinding.allow_cidrs.len());
    for raw_cidr in raw.security.rebinding.allow_cidrs {
        let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
            ServerError::ConfigValidation(format!(
                "security.rebinding.allow_cidrs has invalid CIDR `{raw_cidr}`: {err}"
            ))
        })?;
        rebinding_allow_cidrs.push(parsed);
    }
    if raw.security.ecs.ipv4_prefix > 32 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.ecs.ipv4_prefix must be between 0 and 32",
        )));
    }
    if raw.security.ecs.ipv6_prefix > 128 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.ecs.ipv6_prefix must be between 0 and 128",
        )));
    }
    let mut ecs_allow_domains = Vec::with_capacity(raw.security.ecs.allow_domains.len());
    for raw_domain in raw.security.ecs.allow_domains {
        let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "security.ecs.allow_domains has invalid domain `{raw_domain}`: {err}"
            ))
        })?;
        ecs_allow_domains.push(parsed);
    }
    let mut ecs_allow_clients = Vec::with_capacity(raw.security.ecs.allow_clients.len());
    for raw_cidr in raw.security.ecs.allow_clients {
        let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
            ServerError::ConfigValidation(format!(
                "security.ecs.allow_clients has invalid CIDR `{raw_cidr}`: {err}"
            ))
        })?;
        ecs_allow_clients.push(parsed);
    }
    let security = ResolvedSecurityConfig {
        rrl: raw.security.rrl,
        cookies: raw.security.cookies,
        rebinding: RebindingConfig {
            enabled: raw.security.rebinding.enabled,
            allow_domains: rebinding_allow_domains,
            allow_cidrs: rebinding_allow_cidrs,
        },
        ecs: EcsConfig {
            enabled: raw.security.ecs.enabled,
            ipv4_prefix: raw.security.ecs.ipv4_prefix,
            ipv6_prefix: raw.security.ecs.ipv6_prefix,
            allow_domains: ecs_allow_domains,
            allow_clients: ecs_allow_clients,
        },
    };

    let mut secondary_zones = Vec::with_capacity(raw.secondary_zones.len());
    let mut seen_secondary: BTreeSet<(Option<String>, Name)> = BTreeSet::new();
    for sz in raw.secondary_zones {
        let origin = Name::from_presentation(&sz.origin).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "secondary_zones has invalid origin `{}`: {err}",
                sz.origin
            ))
        })?;
        if sz.primaries.is_empty() {
            return Err(ServerError::ConfigValidation(format!(
                "secondary_zones entry `{origin}` must list at least one primary address"
            )));
        }
        match sz.view {
            Some(ref vname) if !seen_views.contains(vname) => {
                return Err(ServerError::ConfigValidation(format!(
                    "secondary_zones `{origin}` references unknown view `{vname}`"
                )));
            }
            None if !resolved_views.is_empty() && default_count == 0 => {
                return Err(ServerError::ConfigValidation(format!(
                    "secondary_zones `{origin}` omits view, but no view sets default = true"
                )));
            }
            _ => {}
        }
        if !seen_secondary.insert((sz.view.clone(), origin.clone())) {
            let view_desc = sz.view.as_deref().unwrap_or("<default>");
            return Err(ServerError::ConfigValidation(format!(
                "duplicate secondary_zones entry for view `{view_desc}` and origin `{origin}`"
            )));
        }
        let tsig_key_name = match sz.tsig_key_name {
            Some(ref raw_name) => {
                let parsed = Name::from_presentation(raw_name).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "secondary_zones `{origin}` has invalid tsig_key_name `{raw_name}`: {err}"
                    ))
                })?;
                if sz.tsig_algorithm.is_none() {
                    return Err(ServerError::ConfigValidation(format!(
                        "secondary_zones `{origin}` requires tsig_algorithm when tsig_key_name is set"
                    )));
                }
                if let Some(ref alg) = sz.tsig_algorithm {
                    let norm = alg.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !matches!(norm.as_str(), "hmac-sha256" | "hmac-sha384" | "hmac-sha512") {
                        return Err(ServerError::ConfigValidation(format!(
                            "secondary_zones `{origin}` has unsupported tsig_algorithm `{alg}`"
                        )));
                    }
                }
                if let Some(ref b64) = sz.tsig_secret_b64 {
                    let decoded = dnsr_zone::decode_base64(b64).map_err(|err| {
                        ServerError::ConfigValidation(format!(
                            "secondary_zones `{origin}` has invalid tsig_secret_b64: {err}"
                        ))
                    })?;
                    if decoded.is_empty() {
                        return Err(ServerError::ConfigValidation(format!(
                            "secondary_zones `{origin}` tsig_secret_b64 must not be empty"
                        )));
                    }
                }
                Some(parsed)
            }
            None => {
                if sz.tsig_algorithm.is_some() || sz.tsig_secret_b64.is_some() {
                    return Err(ServerError::ConfigValidation(format!(
                        "secondary_zones `{origin}` sets tsig_algorithm or tsig_secret_b64 without tsig_key_name"
                    )));
                }
                None
            }
        };
        let storage_dir = if sz.storage_dir.is_absolute() {
            sz.storage_dir
        } else {
            base_dir.join(sz.storage_dir)
        };
        secondary_zones.push(ResolvedSecondaryZoneConfig {
            origin,
            primaries: sz.primaries,
            view: sz.view,
            tsig_key_name,
            tsig_algorithm: sz.tsig_algorithm,
            tsig_secret_b64: sz.tsig_secret_b64,
            storage_dir,
            refresh_override_secs: sz.refresh_override_secs,
        });
    }

    let mut update_acls = Vec::with_capacity(raw.update_acls.len());
    for acl in raw.update_acls {
        let zone = Name::from_presentation(&acl.zone).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "update_acls has invalid zone `{}`: {err}",
                acl.zone
            ))
        })?;
        if let Some(ref vname) = acl.view
            && !seen_views.contains(vname)
        {
            return Err(ServerError::ConfigValidation(format!(
                "update_acls `{zone}` references unknown view `{vname}`"
            )));
        }
        let key_name = Name::from_presentation(&acl.key_name).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "update_acls `{zone}` has invalid key_name `{}`: {err}",
                acl.key_name
            ))
        })?;
        let alg_norm = acl
            .tsig_algorithm
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !matches!(
            alg_norm.as_str(),
            "hmac-sha256" | "hmac-sha384" | "hmac-sha512"
        ) {
            return Err(ServerError::ConfigValidation(format!(
                "update_acls `{zone}` has unsupported tsig_algorithm `{}`",
                acl.tsig_algorithm
            )));
        }
        if let Some(ref b64) = acl.tsig_secret_b64 {
            let decoded = dnsr_zone::decode_base64(b64).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "update_acls `{zone}` has invalid tsig_secret_b64: {err}"
                ))
            })?;
            if decoded.is_empty() {
                return Err(ServerError::ConfigValidation(format!(
                    "update_acls `{zone}` tsig_secret_b64 must not be empty"
                )));
            }
        }
        let scope = match acl.scope.trim().to_ascii_lowercase().as_str() {
            "zonesub" => {
                if acl.owner.is_some() {
                    return Err(ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` scope `zonesub` must not specify `owner`"
                    )));
                }
                dnsr_authoritative::UpdateOwnerScope::ZoneSub
            }
            "exact" => {
                let raw_owner = acl.owner.as_deref().ok_or_else(|| {
                    ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` scope `exact` requires `owner`"
                    ))
                })?;
                let parsed = Name::from_presentation(raw_owner).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` has invalid owner `{raw_owner}`: {err}"
                    ))
                })?;
                if !parsed.as_name_ref().is_subdomain_of(zone.as_name_ref()) {
                    return Err(ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` owner `{parsed}` is outside zone"
                    )));
                }
                dnsr_authoritative::UpdateOwnerScope::ExactOwner(parsed)
            }
            "subdomain" => {
                let raw_owner = acl.owner.as_deref().ok_or_else(|| {
                    ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` scope `subdomain` requires `owner`"
                    ))
                })?;
                let parsed = Name::from_presentation(raw_owner).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` has invalid owner `{raw_owner}`: {err}"
                    ))
                })?;
                if !parsed.as_name_ref().is_subdomain_of(zone.as_name_ref()) {
                    return Err(ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` owner `{parsed}` is outside zone"
                    )));
                }
                dnsr_authoritative::UpdateOwnerScope::Subdomain(parsed)
            }
            other => {
                return Err(ServerError::ConfigValidation(format!(
                    "update_acls `{zone}` has unsupported scope `{other}` (expected zonesub|exact|subdomain)"
                )));
            }
        };
        let mut allowed_types = Vec::with_capacity(acl.allowed_types.len());
        for raw_t in &acl.allowed_types {
            let rt = dnsr_zone::parse_record_type(raw_t).map_err(|msg| {
                ServerError::ConfigValidation(format!(
                    "update_acls `{zone}` has invalid allowed_types entry `{raw_t}`: {msg}"
                ))
            })?;
            allowed_types.push(rt);
        }
        update_acls.push(ResolvedUpdateAclConfig {
            zone,
            view: acl.view,
            key_name,
            tsig_algorithm: alg_norm,
            tsig_secret_b64: acl.tsig_secret_b64,
            scope,
            allowed_types,
        });
    }

    let mut seen_tsig_keys: BTreeSet<Name> = BTreeSet::new();
    let mut tsig_keys: Vec<ResolvedTsigKeyConfig> = Vec::with_capacity(raw.tsig_keys.len());
    for tk in raw.tsig_keys {
        let name = Name::from_presentation(&tk.name).map_err(|err| {
            ServerError::ConfigValidation(format!("tsig_keys invalid name `{}`: {err}", tk.name))
        })?;
        if !seen_tsig_keys.insert(name.clone()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate tsig_keys entry `{name}`"
            )));
        }
        let alg_norm = tk
            .algorithm
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !matches!(
            alg_norm.as_str(),
            "hmac-sha256" | "hmac-sha384" | "hmac-sha512"
        ) {
            return Err(ServerError::ConfigValidation(format!(
                "tsig_keys `{name}` unsupported algorithm `{alg_norm}`"
            )));
        }
        dnsr_zone::decode_base64(&tk.secret_b64).map_err(|err| {
            ServerError::ConfigValidation(format!("tsig_keys `{name}` invalid secret_b64: {err}"))
        })?;
        tsig_keys.push(ResolvedTsigKeyConfig {
            name,
            algorithm: alg_norm,
            secret_b64: tk.secret_b64,
        });
    }

    let dns64 = match raw.dns64 {
        Some(d) => {
            let prefix_raw = d.prefix.trim();
            let prefix_no_len = prefix_raw.strip_suffix("/96").unwrap_or(prefix_raw);
            let prefix: std::net::Ipv6Addr = prefix_no_len.parse().map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "dns64.prefix `{}` is not a valid IPv6 /96 prefix: {err}",
                    d.prefix
                ))
            })?;
            let mut clients = Vec::with_capacity(d.clients.len());
            for c in &d.clients {
                let parsed: ClientCidr = c.parse().map_err(|err| {
                    ServerError::ConfigValidation(format!("dns64.clients invalid `{c}`: {err}"))
                })?;
                clients.push(parsed);
            }
            let mut exclude_suffixes = Vec::with_capacity(d.exclude_suffixes.len());
            for s in &d.exclude_suffixes {
                let parsed = Name::from_presentation(s).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "dns64.exclude_suffixes invalid `{s}`: {err}"
                    ))
                })?;
                exclude_suffixes.push(parsed);
            }
            let mut exclude_mapped = Vec::with_capacity(d.exclude_mapped.len());
            for m in &d.exclude_mapped {
                let parsed: ClientCidr = m.parse().map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "dns64.exclude_mapped invalid `{m}`: {err}"
                    ))
                })?;
                exclude_mapped.push(parsed);
            }
            let cfg = Dns64Config {
                enabled: d.enabled,
                prefix,
                clients,
                exclude_suffixes,
                exclude_mapped,
            };
            if !cfg.is_valid_prefix() {
                return Err(ServerError::ConfigValidation(format!(
                    "dns64.prefix `{}` must have bottom 32 bits zero (/96)",
                    d.prefix
                )));
            }
            Some(cfg)
        }
        None => None,
    };

    let lkg_state_path = raw
        .lkg_state_path
        .map(|p| if p.is_absolute() { p } else { base_dir.join(p) });
    let dynamic_state_dir = raw
        .dynamic_state_dir
        .map(|p| if p.is_absolute() { p } else { base_dir.join(p) });

    let reload_serial_policy = raw.reload_serial_policy.unwrap_or(match raw.serial_policy {
        SerialPolicy::MonotonicEnforce => ReloadSerialPolicy::MonotonicEnforce,
        SerialPolicy::AcceptDocument | SerialPolicy::AutoBumpOnRollback => {
            ReloadSerialPolicy::AcceptDocument
        }
    });
    let rollback_serial_policy = raw
        .rollback_serial_policy
        .unwrap_or(match raw.serial_policy {
            SerialPolicy::AutoBumpOnRollback => RollbackSerialPolicy::AutoBump,
            SerialPolicy::AcceptDocument | SerialPolicy::MonotonicEnforce => {
                RollbackSerialPolicy::Preserve
            }
        });

    Ok(ResolvedConfig {
        schema_version: raw.schema_version,
        listeners: raw.listeners,
        views: resolved_views,
        zone_sets: resolved_zone_sets,
        policy_sets: resolved_policy_sets,
        observability: raw.observability,
        forwarding: raw.forwarding,
        profiles: resolved_profiles,
        access_control,
        lkg_state_path,
        dynamic_state_dir,
        serial_policy: raw.serial_policy,
        reload_serial_policy,
        rollback_serial_policy,
        security,
        identity: raw.identity,
        secondary_zones,
        update_acls,
        tsig_keys,
        dns64,
    })
}

pub(super) fn effective_profile_networks(
    networks: &[ClientCidr],
) -> Result<Vec<ClientCidr>, ServerError> {
    if networks.is_empty() {
        Ok(vec![
            "0.0.0.0/0".parse().map_err(|err| {
                ServerError::ConfigValidation(format!("internal IPv4 wildcard CIDR: {err}"))
            })?,
            "::/0".parse().map_err(|err| {
                ServerError::ConfigValidation(format!("internal IPv6 wildcard CIDR: {err}"))
            })?,
        ])
    } else {
        Ok(networks.to_vec())
    }
}

pub(super) fn cidr_covers(outer: ClientCidr, inner: ClientCidr) -> bool {
    match (outer, inner) {
        (
            ClientCidr::V4 { prefix: out_p, .. },
            ClientCidr::V4 {
                addr: in_addr,
                prefix: in_p,
            },
        ) => out_p <= in_p && outer.contains(std::net::IpAddr::V4(in_addr)),
        (
            ClientCidr::V6 { prefix: out_p, .. },
            ClientCidr::V6 {
                addr: in_addr,
                prefix: in_p,
            },
        ) => out_p <= in_p && outer.contains(std::net::IpAddr::V6(in_addr)),
        _ => false,
    }
}
