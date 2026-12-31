//! Versioned TOML server configuration, semantic diffing, and dry-run zone validation.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{AuthoritativeConfig, AuthoritativeEngine, DnsView, IpNet, ViewRouter};
use dnsr_proto::{Name, RData, RecordClass, RecordType, Serial};
use dnsr_zone::{
    ZoneCatalog, ZoneDocument, ZoneGeneration, ZoneLimits, compile_snapshot, parse_record_class,
    parse_zone, validate_zone,
};
use serde::Deserialize;

use crate::error::ServerError;

/// Current supported server configuration schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted server configuration file size in bytes (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;

const fn default_max_in_flight() -> usize {
    1024
}

const fn default_max_tcp_connections() -> usize {
    256
}

const fn default_tcp_idle_timeout_ms() -> u64 {
    10_000
}

const fn default_tcp_read_timeout_ms() -> u64 {
    5_000
}

const fn default_event_queue_capacity() -> usize {
    1024
}

/// Raw versioned TOML configuration schema for `dnsrd`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerFileConfig {
    /// Configuration schema version (must equal [`CONFIG_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Network listener bindings and concurrency limits.
    pub listeners: ListenersConfig,
    /// Ordered list of isolated DNS views.
    #[serde(default)]
    pub views: Vec<ViewConfig>,
    /// Optional observability configuration (disabled by default).
    #[serde(default)]
    pub observability: ObservabilityConfig,
}

/// Listener bind addresses and bounded concurrency parameters.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListenersConfig {
    /// UDP bind socket addresses.
    #[serde(default)]
    pub udp: Vec<SocketAddr>,
    /// TCP bind socket addresses.
    #[serde(default)]
    pub tcp: Vec<SocketAddr>,
    /// Maximum concurrent in-flight queries.
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: usize,
    /// Maximum concurrent active TCP connections.
    #[serde(default = "default_max_tcp_connections")]
    pub max_tcp_connections: usize,
    /// TCP idle timeout between persistent queries in milliseconds.
    #[serde(default = "default_tcp_idle_timeout_ms")]
    pub tcp_idle_timeout_ms: u64,
    /// TCP read/write deadline in milliseconds.
    #[serde(default = "default_tcp_read_timeout_ms")]
    pub tcp_read_timeout_ms: u64,
}

/// One DNS view declaration in the TOML configuration.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ViewConfig {
    /// Unique view identifier.
    pub name: String,
    /// Client CIDR prefixes selecting this view.
    #[serde(default)]
    pub match_clients: Vec<String>,
    /// Marks this view as the fallback default view (at most one allowed).
    #[serde(default)]
    pub default: bool,
    /// Authoritative zones served by this view.
    #[serde(default)]
    pub zones: Vec<ZoneEntry>,
}

/// One authoritative zone file declaration inside a [`ViewConfig`].
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ZoneEntry {
    /// Zone apex origin name.
    pub origin: String,
    /// Zone master file path (relative paths resolve from the config file's parent directory).
    pub file: PathBuf,
    /// Optional record class mnemonic (`IN` by default).
    #[serde(default)]
    pub class: Option<String>,
}

/// Optional observability configuration (disabled by default per invariant #29).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    /// Enables lock-free metrics collection when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Maximum buffered operational events before dropping excess entries.
    #[serde(default = "default_event_queue_capacity")]
    pub event_queue_capacity: usize,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            event_queue_capacity: default_event_queue_capacity(),
        }
    }
}

/// Validated, normalized zone entry with resolved filesystem path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedZoneEntry {
    /// Validated zone apex origin name.
    pub origin: Name,
    /// Resolved zone master file path.
    pub file: PathBuf,
    /// Validated record class.
    pub class: RecordClass,
}

/// Validated, normalized DNS view configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedViewConfig {
    /// Unique view identifier.
    pub name: String,
    /// Validated client CIDR prefixes.
    pub match_clients: Vec<IpNet>,
    /// `true` when this view serves unmatched clients.
    pub is_default: bool,
    /// Validated authoritative zone entries.
    pub zones: Vec<ResolvedZoneEntry>,
}

/// Fully validated server configuration with resolved paths and parsed CIDRs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConfig {
    /// Schema version (guaranteed equal to [`CONFIG_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Validated listener configuration.
    pub listeners: ListenersConfig,
    /// Validated ordered views.
    pub views: Vec<ResolvedViewConfig>,
    /// Validated observability configuration.
    pub observability: ObservabilityConfig,
}

impl ResolvedConfig {
    /// Returns the configured TCP idle timeout as a [`Duration`].
    #[must_use]
    pub const fn tcp_idle_timeout(&self) -> Duration {
        Duration::from_millis(self.listeners.tcp_idle_timeout_ms)
    }

    /// Returns the configured TCP read/write timeout as a [`Duration`].
    #[must_use]
    pub const fn tcp_read_timeout(&self) -> Duration {
        Duration::from_millis(self.listeners.tcp_read_timeout_ms)
    }
}

/// Reloadability classification for a [`ConfigDiff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReloadClass {
    /// Both configurations are semantically identical.
    NoChange,
    /// Every difference can be applied atomically without restarting listeners.
    HotReload,
    /// At least one startup-only field changed and requires a full daemon restart.
    RestartRequired,
}

/// Semantic difference between two [`ResolvedConfig`] instances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDiff {
    /// `true` when `schema_version` changed.
    pub schema_version_changed: bool,
    /// `true` when UDP or TCP listener bind addresses changed.
    pub listeners_changed: bool,
    /// `true` when connection or in-flight concurrency limits changed.
    pub limits_changed: bool,
    /// `true` when TCP timeout settings changed.
    pub timeouts_changed: bool,
    /// `true` when observability enablement or queue capacity changed.
    pub observability_changed: bool,
    /// Exact field names requiring a full restart before taking effect.
    pub restart_required_fields: Vec<&'static str>,
    /// View names added in the new configuration.
    pub views_added: Vec<String>,
    /// View names removed from the old configuration.
    pub views_removed: Vec<String>,
    /// View names present in both configurations with changed selectors or zones.
    pub views_modified: Vec<String>,
    /// `true` when the relative order of views present in both configurations changed.
    pub views_reordered: bool,
}

impl ConfigDiff {
    /// Returns `true` when both configurations are semantically identical.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.schema_version_changed
            && !self.listeners_changed
            && !self.limits_changed
            && !self.timeouts_changed
            && !self.observability_changed
            && self.restart_required_fields.is_empty()
            && self.views_added.is_empty()
            && self.views_removed.is_empty()
            && self.views_modified.is_empty()
            && !self.views_reordered
    }

    /// Returns `true` when any startup-only field changed and requires a restart.
    #[must_use]
    pub fn requires_restart(&self) -> bool {
        !self.restart_required_fields.is_empty()
    }

    /// Returns the names of fields that require a restart before taking effect.
    #[must_use]
    pub fn restart_required_fields(&self) -> &[&'static str] {
        &self.restart_required_fields
    }

    /// Classifies this diff as [`ReloadClass::NoChange`], [`ReloadClass::HotReload`], or
    /// [`ReloadClass::RestartRequired`].
    #[must_use]
    pub fn classification(&self) -> ReloadClass {
        if self.requires_restart() {
            ReloadClass::RestartRequired
        } else if self.is_empty() {
            ReloadClass::NoChange
        } else {
            ReloadClass::HotReload
        }
    }
}

/// Loads, bounds-checks, parses, and validates a TOML configuration file from disk.
pub fn load_config(path: &Path) -> Result<ResolvedConfig, ServerError> {
    let text = read_bounded_utf8(path, MAX_CONFIG_FILE_BYTES).map_err(|msg| {
        ServerError::ConfigParse(format!("failed to read `{}`: {msg}", path.display()))
    })?;
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    parse_config_str(&text, base_dir)
}

/// Parses and validates a TOML configuration string, anchoring relative zone paths to `base_dir`.
pub fn parse_config_str(text: &str, base_dir: &Path) -> Result<ResolvedConfig, ServerError> {
    let raw: ServerFileConfig =
        toml::from_str(text).map_err(|err| ServerError::ConfigParse(err.to_string()))?;
    resolve_config(raw, base_dir)
}

fn resolve_config(raw: ServerFileConfig, base_dir: &Path) -> Result<ResolvedConfig, ServerError> {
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

        resolved_views.push(ResolvedViewConfig {
            name: view.name,
            match_clients,
            is_default: view.default,
            zones,
        });
    }

    Ok(ResolvedConfig {
        schema_version: raw.schema_version,
        listeners: raw.listeners,
        views: resolved_views,
        observability: raw.observability,
    })
}

/// Computes a semantic diff between two validated configurations.
#[must_use]
pub fn diff_configs(old: &ResolvedConfig, new: &ResolvedConfig) -> ConfigDiff {
    let ResolvedConfig {
        schema_version: old_schema_version,
        listeners: old_listeners,
        views: old_views,
        observability: old_observability,
    } = old;
    let ResolvedConfig {
        schema_version: new_schema_version,
        listeners: new_listeners,
        views: new_views,
        observability: new_observability,
    } = new;

    let ListenersConfig {
        udp: old_udp,
        tcp: old_tcp,
        max_in_flight: old_max_in_flight,
        max_tcp_connections: old_max_tcp_connections,
        tcp_idle_timeout_ms: old_tcp_idle_timeout_ms,
        tcp_read_timeout_ms: old_tcp_read_timeout_ms,
    } = old_listeners;
    let ListenersConfig {
        udp: new_udp,
        tcp: new_tcp,
        max_in_flight: new_max_in_flight,
        max_tcp_connections: new_max_tcp_connections,
        tcp_idle_timeout_ms: new_tcp_idle_timeout_ms,
        tcp_read_timeout_ms: new_tcp_read_timeout_ms,
    } = new_listeners;

    let ObservabilityConfig {
        enabled: old_obs_enabled,
        event_queue_capacity: old_obs_cap,
    } = old_observability;
    let ObservabilityConfig {
        enabled: new_obs_enabled,
        event_queue_capacity: new_obs_cap,
    } = new_observability;

    let mut restart_required_fields = Vec::new();
    let schema_version_changed = old_schema_version != new_schema_version;
    if schema_version_changed {
        restart_required_fields.push("schema_version");
    }

    let udp_changed = old_udp != new_udp;
    if udp_changed {
        restart_required_fields.push("listeners.udp");
    }
    let tcp_changed = old_tcp != new_tcp;
    if tcp_changed {
        restart_required_fields.push("listeners.tcp");
    }
    let listeners_changed = udp_changed || tcp_changed;

    let max_in_flight_changed = old_max_in_flight != new_max_in_flight;
    if max_in_flight_changed {
        restart_required_fields.push("listeners.max_in_flight");
    }
    let max_tcp_conns_changed = old_max_tcp_connections != new_max_tcp_connections;
    if max_tcp_conns_changed {
        restart_required_fields.push("listeners.max_tcp_connections");
    }
    let limits_changed = max_in_flight_changed || max_tcp_conns_changed;

    let idle_timeout_changed = old_tcp_idle_timeout_ms != new_tcp_idle_timeout_ms;
    if idle_timeout_changed {
        restart_required_fields.push("listeners.tcp_idle_timeout_ms");
    }
    let read_timeout_changed = old_tcp_read_timeout_ms != new_tcp_read_timeout_ms;
    if read_timeout_changed {
        restart_required_fields.push("listeners.tcp_read_timeout_ms");
    }
    let timeouts_changed = idle_timeout_changed || read_timeout_changed;

    let obs_enabled_changed = old_obs_enabled != new_obs_enabled;
    if obs_enabled_changed {
        restart_required_fields.push("observability.enabled");
    }
    let obs_cap_changed = old_obs_cap != new_obs_cap;
    if obs_cap_changed {
        restart_required_fields.push("observability.event_queue_capacity");
    }
    let observability_changed = obs_enabled_changed || obs_cap_changed;

    let mut views_added = Vec::new();
    let mut views_removed = Vec::new();
    let mut views_modified = Vec::new();

    for old_view in old_views {
        match new_views.iter().find(|v| v.name == old_view.name) {
            None => views_removed.push(old_view.name.clone()),
            Some(new_view) if new_view != old_view => views_modified.push(old_view.name.clone()),
            Some(_) => {}
        }
    }
    for new_view in new_views {
        if !old_views.iter().any(|v| v.name == new_view.name) {
            views_added.push(new_view.name.clone());
        }
    }

    let old_shared: Vec<&str> = old_views
        .iter()
        .map(|v| v.name.as_str())
        .filter(|name| new_views.iter().any(|nv| nv.name == *name))
        .collect();
    let new_shared: Vec<&str> = new_views
        .iter()
        .map(|v| v.name.as_str())
        .filter(|name| old_views.iter().any(|ov| ov.name == *name))
        .collect();
    let views_reordered = old_shared != new_shared;

    ConfigDiff {
        schema_version_changed,
        listeners_changed,
        limits_changed,
        timeouts_changed,
        observability_changed,
        restart_required_fields,
        views_added,
        views_removed,
        views_modified,
        views_reordered,
    }
}

/// Per-zone generation tracking map keyed by `(view_name, origin, class)`.
pub type ZoneGenMap = HashMap<(String, Name, RecordClass), ZoneGeneration>;

pub(crate) fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Loads, parses, validates, and compiles every configured zone into a candidate [`ViewRouter`]
/// while maintaining monotonic per-zone [`ZoneGeneration`] identifiers.
///
/// New zones start at generation `1` with `timestamp_epoch_secs = now_epoch_secs`. Zones present
/// in `prev` advance to `prev.id.saturating_add(1)` with `timestamp_epoch_secs = now_epoch_secs`.
/// Performs no live state mutation so failed validation leaves active snapshots untouched.
pub fn dry_run_validate_with_history(
    cfg: &ResolvedConfig,
    prev: Option<&ZoneGenMap>,
    now_epoch_secs: u64,
) -> Result<(ViewRouter, ZoneGenMap), ServerError> {
    let limits = ZoneLimits::DEFAULT;
    let mut named_views: Vec<DnsView> = Vec::new();
    let mut default_view: Option<DnsView> = None;
    let mut next_gens: ZoneGenMap = HashMap::new();

    for view_cfg in &cfg.views {
        let catalog = ZoneCatalog::new();
        for zone_entry in &view_cfg.zones {
            let content =
                read_bounded_utf8(&zone_entry.file, limits.max_file_bytes).map_err(|message| {
                    ServerError::ZoneLoad {
                        path: zone_entry.file.clone(),
                        message,
                    }
                })?;
            let doc = parse_zone(&content, &zone_entry.origin, zone_entry.class, limits).map_err(
                |err| ServerError::ZoneLoad {
                    path: zone_entry.file.clone(),
                    message: err.to_string(),
                },
            )?;
            let validation = validate_zone(&doc, limits);
            if !validation.is_valid() {
                let first_msg = validation
                    .errors()
                    .next()
                    .map_or("validation failed", |d| d.message.as_str());
                return Err(ServerError::ZoneLoad {
                    path: zone_entry.file.clone(),
                    message: format!("invalid zone: {first_msg}"),
                });
            }
            let serial = extract_soa_serial(&doc).unwrap_or(Serial::new(0));
            let key = (
                view_cfg.name.clone(),
                zone_entry.origin.clone(),
                zone_entry.class,
            );
            let next_id = prev
                .and_then(|map| map.get(&key))
                .map_or(1, |g| g.id.saturating_add(1));
            let generation = ZoneGeneration::new(next_id, serial, now_epoch_secs);
            let snapshot = compile_snapshot(&doc, generation, limits).map_err(|err| {
                ServerError::ZoneLoad {
                    path: zone_entry.file.clone(),
                    message: err.to_string(),
                }
            })?;
            catalog
                .insert_or_publish(snapshot)
                .map_err(|err| ServerError::ZoneLoad {
                    path: zone_entry.file.clone(),
                    message: err.to_string(),
                })?;
            next_gens.insert(key, generation);
        }

        let engine = AuthoritativeEngine::new(catalog, AuthoritativeConfig::default());
        let dns_view = DnsView::new(
            view_cfg.name.clone(),
            view_cfg.match_clients.clone(),
            engine,
        );
        if view_cfg.is_default {
            default_view = Some(dns_view);
        } else {
            named_views.push(dns_view);
        }
    }

    Ok((ViewRouter::new(named_views, default_view), next_gens))
}

/// Loads, parses, validates, and compiles every configured zone into a candidate [`ViewRouter`].
///
/// Performs no live state mutation so failed dry-run validation leaves active snapshots untouched.
/// Returns `(router, total_zone_count)`.
pub fn dry_run_validate(cfg: &ResolvedConfig) -> Result<(ViewRouter, usize), ServerError> {
    dry_run_validate_with_history(cfg, None, current_epoch_secs())
        .map(|(router, gens)| (router, gens.len()))
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
    let file = File::open(path).map_err(|err| err.to_string())?;
    let max_u64 = max_bytes as u64;
    if let Ok(meta) = file.metadata()
        && meta.len() > max_u64
    {
        return Err(format!(
            "file size ({} bytes) exceeds limit ({max_bytes} bytes)",
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    if bytes.len() > max_bytes {
        return Err(format!("file exceeds limit ({max_bytes} bytes)"));
    }
    String::from_utf8(bytes).map_err(|err| format!("file is not valid UTF-8: {err}"))
}

fn extract_soa_serial(doc: &ZoneDocument) -> Option<Serial> {
    doc.records().iter().find_map(|rr| {
        if rr.name == *doc.origin()
            && rr.rclass == doc.class()
            && rr.rtype() == RecordType::SOA
            && let RData::SOA(soa) = &rr.rdata
        {
            Some(soa.serial)
        } else {
            None
        }
    })
}
