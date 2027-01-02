//! Zone compilation, invariant checks, dry-run validation, and resolver construction.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, ChaosIdentity, DnsView, ViewMatch, ViewRouter,
};
use dnsr_cache::{DnsCache, MonotonicSystemClock};
use dnsr_net::{
    EncryptedProtocol, EncryptedUpstream, EncryptedUpstreamConfig, RoutedTransport, TcpTransport,
    TlsClientConfig, TransportLimits, UdpTransport,
};
use dnsr_policy::{
    ClientCidr, DEFAULT_RPZ_MAX_FILE_BYTES, DomainMatch, PolicyAction, PolicyRule, PolicySnapshot,
    RpzLimits, parse_rpz,
};
use dnsr_proto::{
    ExtendedDnsErrorCode, HeaderFlags, MessageBuilder, MessageView, Name, Question, RData,
    RDataRef, RecordClass, RecordType, ResourceLimits, ResponseCode, Serial, WireWriter,
};
use dnsr_resolver::{EmbeddedResolver, ResolverConfig};
use dnsr_service::{
    AccessControl, ClientProfile, ConditionalForwardRule, ResolutionEnvironment, ViewContext,
    build_profile_cidr_index,
};
use dnsr_zone::{
    ZoneCatalog, ZoneDocument, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot,
    parse_zone, validate_zone,
};

use super::load::{cidr_covers, effective_profile_networks};
use super::schema::{
    CONFIG_SCHEMA_VERSION, ForwardingConfig, MAX_UDP_WORKERS, MAX_WORKER_THREADS,
    ReloadSerialPolicy, ResolvedConfig, ResolvedViewConfig, ResolvedZoneEntry, TomlDecisionLogMode,
    ZoneOwnership,
};
use super::upstream::{
    EncryptedScheme, EncryptedTarget, UpstreamBootstrapMode, UpstreamBootstrapStatus, UpstreamSpec,
    UpstreamTarget,
};
use crate::error::ServerError;

/// Per-zone generation tracking map keyed by `(view_name, origin, class)`.
pub type ZoneGenMap = HashMap<(String, Name, RecordClass), ZoneGeneration>;

/// Cached compiled zone state enabling unchanged zone reuse across hot reloads.
#[derive(Debug, Clone)]
pub struct CompiledZoneState {
    /// Exact zone file source used to detect unchanged zones without recompiling.
    pub content: Arc<str>,
    /// Active publication generation metadata for this zone.
    pub generation: ZoneGeneration,
    /// Immutable compiled zone snapshot (reused by `Arc` when source is unchanged).
    pub snapshot: Arc<ZoneSnapshot>,
}

/// Map of compiled zone states keyed by `(view_name, origin, class)`.
pub type ZoneStateMap = HashMap<(String, Name, RecordClass), CompiledZoneState>;

/// Map of last-compiled static seed file contents for `DynamicPrimary` zones.
pub(crate) type DynamicSeedMap = BTreeMap<(String, Name, RecordClass), Arc<str>>;

type CompiledZoneTuple = (Arc<ZoneSnapshot>, ZoneGeneration, Arc<str>);
type SharedZoneCache = BTreeMap<(String, Name, RecordClass), CompiledZoneTuple>;
type CompiledPolicySetOutput = (Option<Arc<PolicySnapshot>>, BTreeMap<String, String>);

/// Compatibility key governing whether a warm [`DnsCache`] survives a hot reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ForwardingCacheKey {
    pub upstreams: Vec<UpstreamSpec>,
    pub cache_max_entries: usize,
    pub serve_stale: bool,
    pub serve_stale_max_secs: u32,
}

impl ForwardingCacheKey {
    pub(crate) fn from_config(fwd: &ForwardingConfig) -> Self {
        Self {
            upstreams: fwd.upstreams.clone(),
            cache_max_entries: fwd.cache_max_entries,
            serve_stale: fwd.serve_stale,
            serve_stale_max_secs: if fwd.serve_stale {
                fwd.serve_stale_max_secs
            } else {
                0
            },
        }
    }
}

pub(crate) fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Map of compiled per-view composable policy snapshots keyed by view name.
pub type ViewPolicyMap = BTreeMap<String, Arc<PolicySnapshot>>;

/// Fully validated, compiled serving candidate produced by [`compile_candidate`].
#[derive(Debug)]
pub struct CompiledCandidate {
    /// Compiled authoritative view router ready for atomic publication.
    pub router: Arc<ViewRouter>,
    /// Per-zone compiled snapshot cache enabling unchanged zone reuse across reloads.
    pub zone_states: ZoneStateMap,
    /// Per-zone publication generation metadata.
    pub zone_generations: ZoneGenMap,
    /// Compiled CIDR-scoped protective client profiles (including parsed RPZ policies).
    pub profiles: Vec<ClientProfile>,
    /// Pre-compiled composable `[policy_sets]` snapshots keyed by view name.
    pub compiled_view_policies: Arc<ViewPolicyMap>,
    /// Unified immutable resolution environment shared by live serving and simulators.
    pub env: Arc<ResolutionEnvironment>,
    /// Inlined zone file contents keyed by normalized resolved path string.
    pub inlined_zones: BTreeMap<String, String>,
    /// Inlined RPZ file contents keyed by normalized resolved path string.
    pub inlined_rpz: BTreeMap<String, String>,
}

/// Source backing zone and RPZ file reads during candidate compilation.
#[derive(Debug, Clone, Copy)]
pub enum CompilationSource<'a> {
    /// Read zone and RPZ master files from the live filesystem.
    Filesystem,
    /// Read exclusively from inlined bundle maps (never falls back to live disk files).
    Embedded {
        /// Inlined zone master file contents keyed by [`normalize_bundle_key`].
        zones: &'a BTreeMap<String, String>,
        /// Inlined RPZ master file contents keyed by [`normalize_bundle_key`].
        rpz: &'a BTreeMap<String, String>,
    },
}

/// Validated deployment combining resolved configuration, compiled candidate, and startup
/// revision/recovery provenance.
#[derive(Debug)]
pub struct ValidatedDeployment {
    config: ResolvedConfig,
    candidate: CompiledCandidate,
    initial_publication_revision: u64,
    initial_content_revision: u64,
    recovered_from_lkg: bool,
    fallback_reason: Option<String>,
    lkg_resolved_endpoints: BTreeMap<String, Vec<SocketAddr>>,
}

impl ValidatedDeployment {
    /// Constructs a validated deployment exclusively within `dnsr-server`.
    pub(crate) fn from_compiled(
        config: ResolvedConfig,
        candidate: CompiledCandidate,
        initial_publication_revision: u64,
        initial_content_revision: u64,
        recovered_from_lkg: bool,
        fallback_reason: Option<String>,
    ) -> Self {
        Self {
            config,
            candidate,
            initial_publication_revision,
            initial_content_revision,
            recovered_from_lkg,
            fallback_reason,
            lkg_resolved_endpoints: BTreeMap::new(),
        }
    }

    /// Attaches previously persisted LKG upstream endpoints used by `lkg` bootstrap mode.
    pub(crate) fn with_lkg_resolved_endpoints(
        mut self,
        endpoints: BTreeMap<String, Vec<SocketAddr>>,
    ) -> Self {
        self.lkg_resolved_endpoints = endpoints;
        self
    }

    /// Returns the validated server configuration.
    #[must_use]
    pub const fn config(&self) -> &ResolvedConfig {
        &self.config
    }

    /// Returns the pre-compiled serving candidate.
    #[must_use]
    pub const fn candidate(&self) -> &CompiledCandidate {
        &self.candidate
    }

    /// Returns the initial publication revision (`1` on fresh start, preserved on LKG recovery).
    #[must_use]
    pub const fn initial_publication_revision(&self) -> u64 {
        self.initial_publication_revision
    }

    /// Returns the initial content revision (`1` on fresh start, preserved on LKG recovery).
    #[must_use]
    pub const fn initial_content_revision(&self) -> u64 {
        self.initial_content_revision
    }

    /// Returns `true` when loaded from a last-known-good recovery bundle.
    #[must_use]
    pub const fn recovered_from_lkg(&self) -> bool {
        self.recovered_from_lkg
    }

    /// Returns the diagnostic error summary explaining why primary startup failed, if recovered.
    #[must_use]
    pub fn fallback_reason(&self) -> Option<&str> {
        self.fallback_reason.as_deref()
    }

    /// Applies an explicit CLI/env LKG bundle path override without exposing mutable config.
    pub fn set_lkg_state_path(&mut self, path: Option<std::path::PathBuf>) {
        self.config.lkg_state_path = path;
    }

    /// Unwraps the deployment into its validated components for [`crate::DnsRuntime`] startup.
    pub(crate) fn into_parts(self) -> DeploymentParts {
        (
            self.config,
            self.candidate,
            self.initial_publication_revision,
            self.initial_content_revision,
            self.recovered_from_lkg,
            self.fallback_reason,
            self.lkg_resolved_endpoints,
        )
    }
}

pub(crate) type DeploymentParts = (
    ResolvedConfig,
    CompiledCandidate,
    u64,
    u64,
    bool,
    Option<String>,
    BTreeMap<String, Vec<SocketAddr>>,
);

pub(super) struct CandidateParts {
    router: Arc<ViewRouter>,
    zone_states: ZoneStateMap,
    zone_generations: ZoneGenMap,
    profiles: Vec<ClientProfile>,
    compiled_view_policies: Arc<ViewPolicyMap>,
    env: Arc<ResolutionEnvironment>,
    inlined_zones: BTreeMap<String, String>,
    inlined_rpz: BTreeMap<String, String>,
}

/// Compiles the single immutable [`ResolutionEnvironment`] shared identically by live sync/async
/// query serving and offline/live deterministic simulators.
///
/// Populates one [`ViewContext`] per configured view (never skipping plain views that omit
/// `[views.resolution]` and `policy_sets`), sorts all conditional forwarding rules longest-suffix
/// first, and captures known named resolver groups.
pub(crate) fn compile_resolution_environment(
    cfg: &ResolvedConfig,
    router: Arc<ViewRouter>,
    profiles: &[ClientProfile],
    compiled_view_policies: &ViewPolicyMap,
) -> Result<Arc<ResolutionEnvironment>, ServerError> {
    let mut view_contexts = Vec::with_capacity(cfg.views.len());
    for view_cfg in &cfg.views {
        let policy = compiled_view_policies.get(&view_cfg.name).cloned();
        let (recursion, resolver_group, cache_partition, conditional_forwards) =
            match view_cfg.resolution {
                Some(ref res) => {
                    let mut conds = Vec::with_capacity(res.conditional_forward.len());
                    for rule in &res.conditional_forward {
                        let suffix = Name::from_presentation(&rule.suffix)
                            .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;
                        conds.push(ConditionalForwardRule {
                            suffix,
                            group: rule.group.clone(),
                            no_cache: rule.no_cache,
                            no_edns: rule.no_edns,
                        });
                    }
                    conds.sort_by_key(|rule| std::cmp::Reverse(rule.suffix.label_count()));
                    (
                        res.recursion,
                        res.resolver_group.clone(),
                        res.cache_partition.clone(),
                        conds,
                    )
                }
                None => (None, None, None, Vec::new()),
            };
        view_contexts.push(ViewContext {
            name: view_cfg.name.clone(),
            view_match: ViewMatch {
                clients: view_cfg.match_clients.clone(),
                destinations: view_cfg.match_destinations.clone(),
                tsig_keys: view_cfg.match_tsig_keys.clone(),
                match_recursive_only: view_cfg.match_recursive_only,
            },
            recursion,
            resolver_group,
            cache_partition,
            policy,
            conditional_forwards,
        });
    }

    let mut conditional_rules = Vec::new();
    let mut known_resolver_groups = BTreeSet::new();
    let mut has_default_resolver = false;
    if let Some(ref fwd) = cfg.forwarding {
        has_default_resolver = !fwd.upstreams.is_empty();
        known_resolver_groups.extend(fwd.groups.keys().cloned());
        conditional_rules.reserve(fwd.rules.len());
        for rule in &fwd.rules {
            let suffix = Name::from_presentation(&rule.suffix)
                .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;
            conditional_rules.push(ConditionalForwardRule {
                suffix,
                group: rule.group.clone(),
                no_cache: rule.no_cache,
                no_edns: rule.no_edns,
            });
        }
        conditional_rules.sort_by_key(|rule| std::cmp::Reverse(rule.suffix.label_count()));
    }

    let access_control = AccessControl {
        permitted_authoritative_clients: cfg.access_control.permitted_authoritative_clients.clone(),
        permitted_recursive_clients: cfg.access_control.permitted_recursive_clients.clone(),
        unmatched_client_policy: cfg.access_control.unmatched_client_policy,
        default_profile: cfg.access_control.default_profile.clone(),
    };
    let rebinding = cfg
        .security
        .rebinding
        .enabled
        .then(|| Arc::new(cfg.security.rebinding.clone()));
    let dns64 = cfg.dns64.clone().filter(|d| d.enabled).map(Arc::new);

    let profile_cidr_index = Arc::new(build_profile_cidr_index(profiles));
    Ok(Arc::new(ResolutionEnvironment {
        router,
        view_contexts: Arc::from(view_contexts),
        profiles: Arc::from(profiles),
        profile_cidr_index,
        default_policy: None,
        access_control,
        conditional_rules: Arc::from(conditional_rules),
        default_resolver_profile: String::from("default"),
        has_default_resolver,
        known_resolver_groups: Arc::new(known_resolver_groups),
        rebinding,
        dns64,
    }))
}

/// Normalizes a filesystem path into a canonical `/`-separated bundle key with `.` and `..`
/// components resolved lexically.
#[must_use]
pub fn normalize_bundle_key(path: &Path) -> String {
    use std::path::Component;

    let mut parts: Vec<String> = Vec::new();
    let mut prefix = String::new();
    let mut is_abs = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix = p.as_os_str().to_string_lossy().replace('\\', "/");
            }
            Component::RootDir => {
                is_abs = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = parts.last()
                    && last != ".."
                {
                    let _ = parts.pop();
                } else if !is_abs {
                    parts.push(String::from(".."));
                }
            }
            Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
        }
    }
    let joined = parts.join("/");
    if is_abs {
        format!("{prefix}/{joined}")
    } else if !prefix.is_empty() {
        format!("{prefix}{joined}")
    } else {
        joined
    }
}

pub(super) fn validate_resolved_invariants(cfg: &ResolvedConfig) -> Result<(), ServerError> {
    if cfg.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ServerError::ConfigValidation(format!(
            "unsupported schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
            cfg.schema_version
        )));
    }
    if cfg.listeners.max_in_flight == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.max_in_flight must be greater than zero",
        )));
    }
    if cfg.listeners.max_tcp_connections == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.max_tcp_connections must be greater than zero",
        )));
    }
    if cfg.listeners.tcp_idle_timeout_ms == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.tcp_idle_timeout_ms must be greater than zero",
        )));
    }
    if cfg.listeners.tcp_read_timeout_ms == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.tcp_read_timeout_ms must be greater than zero",
        )));
    }
    if cfg.listeners.udp_workers == 0 || cfg.listeners.udp_workers > MAX_UDP_WORKERS {
        return Err(ServerError::ConfigValidation(format!(
            "listeners.udp_workers must be between 1 and {MAX_UDP_WORKERS}"
        )));
    }
    if let Some(worker_threads) = cfg.listeners.worker_threads
        && (worker_threads == 0 || worker_threads > MAX_WORKER_THREADS)
    {
        return Err(ServerError::ConfigValidation(format!(
            "listeners.worker_threads must be between 1 and {MAX_WORKER_THREADS}"
        )));
    }

    let mut seen_views: BTreeSet<&str> = BTreeSet::new();
    let mut default_count: usize = 0;
    for view in &cfg.views {
        if view.name.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "view name must not be empty",
            )));
        }
        if !seen_views.insert(view.name.as_str()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate view name `{}`",
                view.name
            )));
        }
        if view.is_default {
            default_count = default_count.saturating_add(1);
            if default_count > 1 {
                return Err(ServerError::ConfigValidation(String::from(
                    "at most one view may set default = true",
                )));
            }
        }
    }

    if let Some(ref fwd) = cfg.forwarding {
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

    let mut seen_profiles: BTreeSet<&str> = BTreeSet::new();
    let mut prior_networks: Vec<ClientCidr> = Vec::new();
    for profile in &cfg.profiles {
        if profile.name.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "profile name must not be empty",
            )));
        }
        if !seen_profiles.insert(profile.name.as_str()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate profile name `{}`",
                profile.name
            )));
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
            let known = cfg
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

    if let Some(ref default_name) = cfg.access_control.default_profile
        && !seen_profiles.contains(default_name.as_str())
    {
        return Err(ServerError::ConfigValidation(format!(
            "access_control.default_profile `{default_name}` does not match any configured profile"
        )));
    }

    if cfg.observability.decision_log_mode == Some(TomlDecisionLogMode::Sampled)
        && cfg.observability.decision_sample_rate == 0
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.decision_sample_rate must be greater than zero when decision_log_mode = \"sampled\"",
        )));
    }
    if let Some(admin_addr) = cfg.listeners.admin_http
        && !admin_addr.ip().is_loopback()
        && cfg
            .observability
            .admin_auth_token
            .as_deref()
            .is_none_or(|t| t.trim().is_empty())
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.admin_auth_token is required when listeners.admin_http binds a non-loopback address",
        )));
    }

    Ok(())
}

pub(super) fn compile_candidate_inner(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    prev_gens: Option<&ZoneGenMap>,
    active_dynamic_seeds: Option<&DynamicSeedMap>,
    now_epoch_secs: u64,
    source: CompilationSource<'_>,
) -> Result<CandidateParts, ServerError> {
    validate_resolved_invariants(cfg)?;

    let limits = ZoneLimits::DEFAULT;
    let mut named_views: Vec<DnsView> = Vec::new();
    let mut default_view: Option<DnsView> = None;
    let mut next_states: ZoneStateMap = HashMap::new();
    let mut next_gens: ZoneGenMap = HashMap::new();
    let mut inlined_zones: BTreeMap<String, String> = BTreeMap::new();
    // Shared zone cache keyed by (bundle_key, origin, class) so each `[zone_sets]` file is
    // parsed, validated, and compiled ONCE and shared across every referencing view via Arc.
    let mut shared_zone_cache: SharedZoneCache = BTreeMap::new();

    let load_zone = |zone_entry: &ResolvedZoneEntry,
                     view_name: &str,
                     prev_zones: Option<&ZoneStateMap>,
                     prev_gens: Option<&ZoneGenMap>,
                     inlined: &mut BTreeMap<String, String>|
     -> Result<CompiledZoneTuple, ServerError> {
        let override_key = normalize_bundle_key(&zone_entry.file);
        let content = match source {
            CompilationSource::Filesystem => {
                read_bounded_utf8(&zone_entry.file, limits.max_file_bytes).map_err(|message| {
                    ServerError::ZoneLoad {
                        path: zone_entry.file.clone(),
                        message,
                    }
                })?
            }
            CompilationSource::Embedded { zones, .. } => zones
                .get(&override_key)
                .cloned()
                .ok_or_else(|| ServerError::ZoneLoad {
                    path: zone_entry.file.clone(),
                    message: format!("missing embedded zone content for key `{override_key}`"),
                })?,
        };
        let key = (
            view_name.to_owned(),
            zone_entry.origin.clone(),
            zone_entry.class,
        );
        let (snapshot, generation, stored_content) = if let Some(prev_entry) =
            prev_zones.and_then(|map| map.get(&key))
            && prev_entry.content.as_ref() == content.as_str()
        {
            (
                Arc::clone(&prev_entry.snapshot),
                prev_entry.generation,
                Arc::clone(&prev_entry.content),
            )
        } else {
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
            let untouched_dynamic_seed = cfg.zone_ownership(view_name, &zone_entry.origin)
                == ZoneOwnership::DynamicPrimary
                && active_dynamic_seeds
                    .and_then(|seeds| seeds.get(&key))
                    .is_some_and(|prev_seed| prev_seed.as_ref() == content.as_str());
            if cfg.reload_serial_policy == ReloadSerialPolicy::MonotonicEnforce
                && !untouched_dynamic_seed
                && let Some(prev_entry) = prev_zones.and_then(|map| map.get(&key))
                && serial.rfc1982_cmp(prev_entry.generation.serial)
                    != Some(std::cmp::Ordering::Greater)
            {
                return Err(ServerError::ConfigValidation(format!(
                    "view `{view_name}` zone `{}` SOA serial {} is not strictly greater than previous serial {} (RFC 1982)",
                    zone_entry.origin,
                    serial.to_u32(),
                    prev_entry.generation.serial.to_u32(),
                )));
            }
            let next_id = prev_zones
                .and_then(|map| map.get(&key))
                .map(|entry| entry.generation.id.saturating_add(1))
                .or_else(|| {
                    prev_gens
                        .and_then(|map| map.get(&key))
                        .map(|g| g.id.saturating_add(1))
                })
                .unwrap_or(1);
            let generation = ZoneGeneration::new(next_id, serial, now_epoch_secs);
            let snapshot = compile_snapshot(&doc, generation, limits).map_err(|err| {
                ServerError::ZoneLoad {
                    path: zone_entry.file.clone(),
                    message: err.to_string(),
                }
            })?;
            (snapshot, generation, Arc::<str>::from(content))
        };
        inlined.insert(override_key, stored_content.as_ref().to_owned());
        Ok((snapshot, generation, stored_content))
    };

    for view_cfg in &cfg.views {
        // Merge shared `zone_sets` entries in order, then let view-local `zones` override same
        // `(origin, class)`.
        let mut effective_zones: BTreeMap<(Name, RecordClass), (&ResolvedZoneEntry, bool)> =
            BTreeMap::new();
        for set_name in &view_cfg.zone_sets {
            let entries = cfg.zone_sets.get(set_name).ok_or_else(|| {
                ServerError::ConfigValidation(format!(
                    "view `{}` references unknown zone_set `{set_name}`",
                    view_cfg.name
                ))
            })?;
            for entry in entries {
                effective_zones.insert((entry.origin.clone(), entry.class), (entry, true));
            }
        }
        for entry in &view_cfg.zones {
            effective_zones.insert((entry.origin.clone(), entry.class), (entry, false));
        }

        let catalog = ZoneCatalog::new();
        for (zone_entry, from_shared_set) in effective_zones.into_values() {
            let key = (
                view_cfg.name.clone(),
                zone_entry.origin.clone(),
                zone_entry.class,
            );
            let (snapshot, generation, stored_content) = if from_shared_set {
                let cache_key = (
                    normalize_bundle_key(&zone_entry.file),
                    zone_entry.origin.clone(),
                    zone_entry.class,
                );
                if let Some((snap, zone_gen, content)) = shared_zone_cache.get(&cache_key) {
                    (Arc::clone(snap), *zone_gen, Arc::clone(content))
                } else {
                    let compiled = load_zone(
                        zone_entry,
                        &view_cfg.name,
                        prev_zones,
                        prev_gens,
                        &mut inlined_zones,
                    )?;
                    shared_zone_cache.insert(
                        cache_key,
                        (Arc::clone(&compiled.0), compiled.1, Arc::clone(&compiled.2)),
                    );
                    compiled
                }
            } else {
                load_zone(
                    zone_entry,
                    &view_cfg.name,
                    prev_zones,
                    prev_gens,
                    &mut inlined_zones,
                )?
            };
            catalog
                .insert_or_publish(Arc::clone(&snapshot))
                .map_err(|err| ServerError::ZoneLoad {
                    path: zone_entry.file.clone(),
                    message: err.to_string(),
                })?;
            next_gens.insert(key.clone(), generation);
            next_states.insert(
                key,
                CompiledZoneState {
                    content: stored_content,
                    generation,
                    snapshot,
                },
            );
        }

        let engine = AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default())
            .with_identity(ChaosIdentity {
                version: cfg.identity.chaos_version.clone(),
                hostname: cfg.identity.chaos_hostname.clone(),
            });
        let dns_view = DnsView::with_match(
            view_cfg.name.clone(),
            ViewMatch {
                clients: view_cfg.match_clients.clone(),
                destinations: view_cfg.match_destinations.clone(),
                tsig_keys: view_cfg.match_tsig_keys.clone(),
                match_recursive_only: view_cfg.match_recursive_only,
            },
            engine,
        );
        if view_cfg.is_default {
            default_view = Some(dns_view);
        } else {
            named_views.push(dns_view);
        }
    }

    let (profiles, mut inlined_rpz) = compile_profiles_with_source(cfg, 1, source)?;
    // Compile every view's composable `policy_sets` ONCE here using `source` and capture all
    // RPZ file contents into `inlined_rpz` so LKG recovery, rollback, and simulation never hit disk.
    let mut compiled_view_policies = ViewPolicyMap::new();
    for view_cfg in &cfg.views {
        if !view_cfg.policy_sets.is_empty() {
            let (snap, view_inlined) =
                compile_view_policy_sets_with_source(cfg, view_cfg, 1, source)?;
            if let Some(pol) = snap {
                compiled_view_policies.insert(view_cfg.name.clone(), pol);
            }
            inlined_rpz.extend(view_inlined);
        }
    }
    let router = ViewRouter::new(named_views, default_view);
    let router_arc = Arc::new(router);
    let compiled_view_policies = Arc::new(compiled_view_policies);
    let env = compile_resolution_environment(
        cfg,
        Arc::clone(&router_arc),
        &profiles,
        &compiled_view_policies,
    )?;
    Ok(CandidateParts {
        router: router_arc,
        zone_states: next_states,
        zone_generations: next_gens,
        profiles,
        compiled_view_policies,
        env,
        inlined_zones,
        inlined_rpz,
    })
}

/// Validates and compiles all views, zones, profiles, RPZ files, forwarding, access control, and
/// observability invariants from the filesystem into one canonical [`CompiledCandidate`], reusing
/// unchanged [`Arc<ZoneSnapshot>`] instances from `prev_zones`.
pub fn compile_candidate(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    now_epoch_secs: u64,
) -> Result<CompiledCandidate, ServerError> {
    compile_candidate_from_source(
        cfg,
        prev_zones,
        now_epoch_secs,
        CompilationSource::Filesystem,
    )
}

/// Compiles `cfg` from the filesystem into a fresh [`ValidatedDeployment`] at revision `1`.
pub fn compile_deployment(
    cfg: ResolvedConfig,
    now_epoch_secs: u64,
) -> Result<ValidatedDeployment, ServerError> {
    let candidate = compile_candidate(&cfg, None, now_epoch_secs)?;
    Ok(ValidatedDeployment::from_compiled(
        cfg, candidate, 1, 1, false, None,
    ))
}

/// Validates and compiles a [`CompiledCandidate`] from the filesystem for live config reloads,
/// skipping `MonotonicEnforce` rejection only for `DynamicPrimary` zones whose static seed file
/// matches `active_dynamic_seeds` byte-for-byte.
pub(crate) fn compile_candidate_for_reload(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    active_dynamic_seeds: Option<&DynamicSeedMap>,
    now_epoch_secs: u64,
) -> Result<CompiledCandidate, ServerError> {
    let parts = compile_candidate_inner(
        cfg,
        prev_zones,
        None,
        active_dynamic_seeds,
        now_epoch_secs,
        CompilationSource::Filesystem,
    )?;
    Ok(CompiledCandidate {
        router: parts.router,
        zone_states: parts.zone_states,
        zone_generations: parts.zone_generations,
        profiles: parts.profiles,
        compiled_view_policies: parts.compiled_view_policies,
        env: parts.env,
        inlined_zones: parts.inlined_zones,
        inlined_rpz: parts.inlined_rpz,
    })
}

/// Validates and compiles a [`CompiledCandidate`] from an explicit [`CompilationSource`].
pub fn compile_candidate_from_source(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    now_epoch_secs: u64,
    source: CompilationSource<'_>,
) -> Result<CompiledCandidate, ServerError> {
    let parts = compile_candidate_inner(cfg, prev_zones, None, None, now_epoch_secs, source)?;
    Ok(CompiledCandidate {
        router: parts.router,
        zone_states: parts.zone_states,
        zone_generations: parts.zone_generations,
        profiles: parts.profiles,
        compiled_view_policies: parts.compiled_view_policies,
        env: parts.env,
        inlined_zones: parts.inlined_zones,
        inlined_rpz: parts.inlined_rpz,
    })
}

/// Validates and compiles a [`CompiledCandidate`] using optional inlined zone and RPZ file
/// content overrides keyed by normalized path string.
///
/// When both maps are `Some`, compiles strictly under [`CompilationSource::Embedded`] without
/// touching the filesystem.
pub fn compile_candidate_with_inlined(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    now_epoch_secs: u64,
    zone_overrides: Option<&BTreeMap<String, String>>,
    rpz_overrides: Option<&BTreeMap<String, String>>,
) -> Result<CompiledCandidate, ServerError> {
    let source = match (zone_overrides, rpz_overrides) {
        (Some(zones), Some(rpz)) => CompilationSource::Embedded { zones, rpz },
        (None, None) => CompilationSource::Filesystem,
        _ => {
            return Err(ServerError::ConfigValidation(String::from(
                "inlined zone and RPZ overrides must both be provided together",
            )));
        }
    };
    compile_candidate_from_source(cfg, prev_zones, now_epoch_secs, source)
}

/// Loads, validates, and compiles every configured zone while reusing unchanged [`Arc<ZoneSnapshot>`]
/// instances and preserving their existing [`ZoneGeneration`] metadata.
pub fn dry_run_validate_with_state(
    cfg: &ResolvedConfig,
    prev: Option<&ZoneStateMap>,
    now_epoch_secs: u64,
) -> Result<(ViewRouter, ZoneStateMap, ZoneGenMap), ServerError> {
    let parts = compile_candidate_inner(
        cfg,
        prev,
        None,
        None,
        now_epoch_secs,
        CompilationSource::Filesystem,
    )?;
    Ok((
        Arc::try_unwrap(parts.router).unwrap_or_else(|arc| (*arc).clone()),
        parts.zone_states,
        parts.zone_generations,
    ))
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
    let parts = compile_candidate_inner(
        cfg,
        None,
        prev,
        None,
        now_epoch_secs,
        CompilationSource::Filesystem,
    )?;
    Ok((
        Arc::try_unwrap(parts.router).unwrap_or_else(|arc| (*arc).clone()),
        parts.zone_generations,
    ))
}

/// Compiles every configured [`ResolvedProfileConfig`](super::ResolvedProfileConfig) (including any RPZ master file) into
/// runtime [`ClientProfile`] instances at `generation`.
#[cfg(test)]
pub(crate) fn compile_profiles(
    cfg: &ResolvedConfig,
    generation: u64,
) -> Result<Vec<ClientProfile>, ServerError> {
    compile_profiles_with_source(cfg, generation, CompilationSource::Filesystem)
        .map(|(profiles, _)| profiles)
}

/// Compiles the ordered composable `[policy_sets]` referenced by `view` into a single
/// [`PolicySnapshot`] (later sets carry higher priority so they override earlier sets).
pub fn compile_view_policy_sets(
    cfg: &ResolvedConfig,
    view: &ResolvedViewConfig,
    generation: u64,
) -> Result<Option<Arc<PolicySnapshot>>, ServerError> {
    compile_view_policy_sets_with_source(cfg, view, generation, CompilationSource::Filesystem)
        .map(|(snap, _)| snap)
}

pub(super) fn compile_view_policy_sets_with_source(
    cfg: &ResolvedConfig,
    view: &ResolvedViewConfig,
    generation: u64,
    source: CompilationSource<'_>,
) -> Result<CompiledPolicySetOutput, ServerError> {
    let mut rules: Vec<PolicyRule> = Vec::new();
    let mut inlined_rpz: BTreeMap<String, String> = BTreeMap::new();
    let rpz_origin = Name::from_presentation("rpz.local.")
        .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;

    for (set_idx, set_name) in view.policy_sets.iter().enumerate() {
        let ps = cfg.policy_sets.get(set_name).ok_or_else(|| {
            ServerError::ConfigValidation(format!(
                "view `{}` references unknown policy_set `{set_name}`",
                view.name
            ))
        })?;
        // Later policy sets receive higher priority so they cleanly override earlier sets.
        let priority = u32::try_from(set_idx)
            .unwrap_or(u32::MAX / 20)
            .saturating_mul(10)
            .saturating_add(100);
        for rpz_path in &ps.rpz_files {
            let override_key = normalize_bundle_key(rpz_path);
            let text = match source {
                CompilationSource::Filesystem => {
                    read_bounded_utf8(rpz_path, DEFAULT_RPZ_MAX_FILE_BYTES).map_err(|message| {
                        ServerError::ZoneLoad {
                            path: rpz_path.clone(),
                            message,
                        }
                    })?
                }
                CompilationSource::Embedded { rpz, .. } => rpz
                    .get(&override_key)
                    .cloned()
                    .ok_or_else(|| ServerError::ZoneLoad {
                        path: rpz_path.clone(),
                        message: format!("missing embedded RPZ content for key `{override_key}`"),
                    })?,
            };
            let rpz_snap =
                parse_rpz(&text, &rpz_origin, generation, RpzLimits::DEFAULT).map_err(|err| {
                    ServerError::ZoneLoad {
                        path: rpz_path.clone(),
                        message: format!("invalid RPZ file: {err}"),
                    }
                })?;
            inlined_rpz.insert(override_key, text);
            for mut r in rpz_snap.rules().iter().cloned() {
                r.priority = priority;
                r.tags.push(set_name.clone());
                rules.push(r);
            }
        }
        for (idx, domain) in ps.blocked_domains.iter().enumerate() {
            rules.push(PolicyRule {
                id: format!("{set_name}-block-{:04}", idx.saturating_add(1)),
                priority,
                is_exception: false,
                domain: Some(DomainMatch::Suffix(domain.clone())),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::NxDomain,
                ede: Some(ExtendedDnsErrorCode::BLOCKED),
                tags: vec![set_name.clone(), String::from("policy-set-block")],
            });
        }
        for (idx, domain) in ps.allowed_domains.iter().enumerate() {
            rules.push(PolicyRule {
                id: format!("{set_name}-allow-{:04}", idx.saturating_add(1)),
                priority,
                is_exception: true,
                domain: Some(DomainMatch::Suffix(domain.clone())),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::Allow,
                ede: None,
                tags: vec![set_name.clone(), String::from("policy-set-allow")],
            });
        }
    }

    let snap = if rules.is_empty() {
        None
    } else {
        Some(PolicySnapshot::compile(generation, rules))
    };
    Ok((snap, inlined_rpz))
}

pub(super) fn compile_profiles_with_source(
    cfg: &ResolvedConfig,
    generation: u64,
    source: CompilationSource<'_>,
) -> Result<(Vec<ClientProfile>, BTreeMap<String, String>), ServerError> {
    let mut compiled = Vec::with_capacity(cfg.profiles.len());
    let mut inlined_rpz: BTreeMap<String, String> = BTreeMap::new();
    let rpz_origin = Name::from_presentation("rpz.local.")
        .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;

    for profile in &cfg.profiles {
        let mut rules: Vec<PolicyRule> = Vec::new();
        if let Some(ref rpz_path) = profile.rpz_file {
            let override_key = normalize_bundle_key(rpz_path);
            let text = match source {
                CompilationSource::Filesystem => {
                    read_bounded_utf8(rpz_path, DEFAULT_RPZ_MAX_FILE_BYTES).map_err(|message| {
                        ServerError::ZoneLoad {
                            path: rpz_path.clone(),
                            message,
                        }
                    })?
                }
                CompilationSource::Embedded { rpz, .. } => rpz
                    .get(&override_key)
                    .cloned()
                    .ok_or_else(|| ServerError::ZoneLoad {
                        path: rpz_path.clone(),
                        message: format!("missing embedded RPZ content for key `{override_key}`"),
                    })?,
            };
            let rpz_snap =
                parse_rpz(&text, &rpz_origin, generation, RpzLimits::DEFAULT).map_err(|err| {
                    ServerError::ZoneLoad {
                        path: rpz_path.clone(),
                        message: format!("invalid RPZ file: {err}"),
                    }
                })?;
            inlined_rpz.insert(override_key, text);
            rules.extend(rpz_snap.rules().iter().cloned());
        }
        for (idx, domain) in profile.blocked_domains.iter().enumerate() {
            rules.push(PolicyRule {
                id: format!("{}-block-{:04}", profile.name, idx.saturating_add(1)),
                priority: 100,
                is_exception: false,
                domain: Some(DomainMatch::Suffix(domain.clone())),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::NxDomain,
                ede: Some(ExtendedDnsErrorCode::BLOCKED),
                tags: vec![String::from("config-block")],
            });
        }
        for (idx, domain) in profile.allowed_domains.iter().enumerate() {
            rules.push(PolicyRule {
                id: format!("{}-allow-{:04}", profile.name, idx.saturating_add(1)),
                priority: 100,
                is_exception: true,
                domain: Some(DomainMatch::Suffix(domain.clone())),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::Allow,
                ede: None,
                tags: vec![String::from("config-allow")],
            });
        }
        let networks = effective_profile_networks(&profile.networks)?;
        let policy = if rules.is_empty() {
            None
        } else {
            Some(PolicySnapshot::compile(generation, rules))
        };
        compiled.push(ClientProfile {
            name: profile.name.clone(),
            networks,
            policy,
            resolver_group: profile.resolver_group.clone(),
            cache_partition: profile.cache_partition.clone(),
            resolver_profile: profile.resolver_profile.clone(),
        });
    }

    Ok((compiled, inlined_rpz))
}

/// Per-group warm cache map keyed by group name (`""` denotes the default resolver).
pub(crate) type ResolverCacheMap = BTreeMap<String, (ForwardingCacheKey, Arc<DnsCache>)>;

pub(super) const DEFAULT_RESOLVER_CACHE_KEY: &str = "";

/// UDP slot of a forwarding resolver: plain UDP, or DoT/DoH for encrypted upstream addresses.
pub type UpstreamUdpTransport = RoutedTransport<UdpTransport>;
/// TCP slot of a forwarding resolver: plain TCP, or DoT/DoH for encrypted upstream addresses.
pub type UpstreamTcpTransport = RoutedTransport<TcpTransport>;
/// Forwarding resolver type built from `[forwarding]`.
pub type ForwardingResolver = EmbeddedResolver<UpstreamUdpTransport, UpstreamTcpTransport>;

type EncryptedRoutes = HashMap<SocketAddr, Arc<EncryptedUpstream>>;

/// Maximum addresses used from a system-resolver lookup of an encrypted upstream's hostname.
const MAX_RESOLVED_UPSTREAM_ADDRS: usize = 4;

/// Expands `specs` into the ordered resolver upstream address list plus the encrypted clients
/// keyed by address.
fn build_upstream_routes(
    specs: &[UpstreamSpec],
    label: &str,
    lkg_endpoints: &BTreeMap<String, Vec<SocketAddr>>,
) -> Result<
    (
        Vec<SocketAddr>,
        EncryptedRoutes,
        Vec<UpstreamBootstrapStatus>,
    ),
    ServerError,
> {
    let invalid = |msg: String| ServerError::ConfigValidation(format!("{label}: {msg}"));
    let mut addrs = Vec::with_capacity(specs.len());
    let mut routes = EncryptedRoutes::new();
    let mut statuses = Vec::new();
    let now = current_epoch_secs();
    for spec in specs {
        match spec.target() {
            UpstreamTarget::Plain(addr) => {
                if routes.contains_key(addr) {
                    return Err(invalid(format!(
                        "`{addr}` is configured both as a plain and as an encrypted upstream"
                    )));
                }
                addrs.push(*addr);
            }
            UpstreamTarget::Encrypted(target) => {
                let client = Arc::new(
                    build_encrypted_upstream(target)
                        .map_err(|e| invalid(format!("upstream `{spec}`: {e}")))?,
                );
                let (resolved_addrs, status) =
                    resolve_encrypted_target(target, lkg_endpoints, now).map_err(invalid)?;
                for addr in resolved_addrs {
                    if routes.contains_key(&addr) || addrs.contains(&addr) {
                        return Err(invalid(format!(
                            "upstream `{spec}` resolves to `{addr}`, which another upstream already uses"
                        )));
                    }
                    addrs.push(addr);
                    routes.insert(addr, Arc::clone(&client));
                }
                statuses.push(status);
            }
        }
    }
    Ok((addrs, routes, statuses))
}

const MAX_CA_FILE_BYTES: usize = 1024 * 1024;

fn format_doh_host_header(tls_name: &str, port: u16) -> String {
    let authority_host = if tls_name.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{tls_name}]")
    } else {
        tls_name.to_owned()
    };
    if port == 443 {
        authority_host
    } else {
        format!("{authority_host}:{port}")
    }
}

fn build_encrypted_upstream(target: &EncryptedTarget) -> Result<EncryptedUpstream, String> {
    let mut tls = TlsClientConfig::new(target.tls_name.clone());
    if let Some(ref path) = target.ca_file {
        let ca_pem = read_bounded_utf8(path, MAX_CA_FILE_BYTES)
            .map_err(|e| format!("cannot read ca_file `{}`: {e}", path.display()))?;
        tls.custom_ca_pem = Some(ca_pem.into_bytes());
    }
    let protocol = match target.scheme {
        EncryptedScheme::Tls => EncryptedProtocol::Dot,
        EncryptedScheme::Https { ref path } => EncryptedProtocol::Doh {
            host: format_doh_host_header(&target.tls_name, target.port),
            path: path.clone(),
        },
    };
    EncryptedUpstream::new(&EncryptedUpstreamConfig::new(protocol, tls)).map_err(|e| e.to_string())
}

fn bootstrap_resolve_host(
    host: &str,
    port: u16,
    bootstrap_resolvers: &[String],
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    let qname_str = if host.ends_with('.') {
        host.to_owned()
    } else {
        format!("{host}.")
    };
    let qname = Name::from_presentation(&qname_str)
        .map_err(|e| format!("invalid bootstrap hostname `{host}`: {e}"))?;
    let mut resolvers = Vec::with_capacity(bootstrap_resolvers.len());
    for raw in bootstrap_resolvers {
        let addr: SocketAddr = raw
            .parse()
            .map_err(|e| format!("invalid bootstrap resolver `{raw}`: {e}"))?;
        resolvers.push(addr);
    }
    let mut out: Vec<SocketAddr> = Vec::new();
    let mut last_err = String::from("no bootstrap resolvers configured");

    for resolver in resolvers {
        let bind_addr: SocketAddr = if resolver.is_ipv6() {
            "[::]:0"
                .parse()
                .map_err(|_| String::from("internal bind error"))?
        } else {
            "0.0.0.0:0"
                .parse()
                .map_err(|_| String::from("internal bind error"))?
        };
        let sock = match UdpSocket::bind(bind_addr) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("bind bootstrap socket for `{resolver}`: {e}");
                continue;
            }
        };
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
        if let Err(e) = sock.connect(resolver) {
            last_err = format!("connect bootstrap socket to `{resolver}`: {e}");
            continue;
        }
        for qtype in [RecordType::A, RecordType::AAAA] {
            let mut txid_bytes = [0u8; 2];
            if getrandom::fill(&mut txid_bytes).is_err() {
                last_err = String::from("CSPRNG failure generating bootstrap TXID");
                continue;
            }
            let txid = u16::from_be_bytes(txid_bytes);
            let mut qbuf = [0u8; 512];
            let Ok(mut builder) = MessageBuilder::new(
                WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
                txid,
                HeaderFlags::query(true),
                false,
            ) else {
                continue;
            };
            if builder
                .push_question(&Question::new(qname.clone(), qtype, RecordClass::IN))
                .is_err()
            {
                continue;
            }
            let Ok(qlen) = builder.finish() else {
                continue;
            };
            let Some(qslice) = qbuf.get(..qlen) else {
                continue;
            };
            if let Err(e) = sock.send(qslice) {
                last_err = format!("send bootstrap query to `{resolver}`: {e}");
                continue;
            }
            let mut rbuf = [0u8; 2048];
            let (n, src) = match sock.recv_from(&mut rbuf) {
                Ok(v) => v,
                Err(e) => {
                    last_err = format!("bootstrap query to `{resolver}` failed: {e}");
                    continue;
                }
            };
            if src != resolver {
                last_err = format!("bootstrap reply from unexpected source `{src}`");
                continue;
            }
            let Some(rslice) = rbuf.get(..n) else {
                continue;
            };
            let Ok(view) = MessageView::parse(rslice, ResourceLimits::DEFAULT) else {
                continue;
            };
            if view.header().id != txid || view.header().flags.rcode() != ResponseCode::NOERROR {
                continue;
            }
            for rr in view.answers() {
                let ip = match rr.rdata() {
                    RDataRef::A(v4) => IpAddr::V4(v4),
                    RDataRef::AAAA(v6) => IpAddr::V6(v6),
                    _ => continue,
                };
                let sa = SocketAddr::new(ip, port);
                if !out.contains(&sa) {
                    out.push(sa);
                    if out.len() == MAX_RESOLVED_UPSTREAM_ADDRS {
                        return Ok(out);
                    }
                }
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }
    Err(format!(
        "bootstrap resolution of `{host}` failed ({last_err})"
    ))
}

fn system_resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    // why: a hostname without pinned `addresses` is looked up once per load/reload. If the
    // system resolver is this daemon, that lookup cannot succeed at boot, hence the hint.
    let resolved = std::net::ToSocketAddrs::to_socket_addrs(&(host, port)).map_err(|e| {
        format!("cannot resolve `{host}` ({e}); pin its addresses with `addresses = [...]`")
    })?;
    let mut out: Vec<SocketAddr> = Vec::new();
    for addr in resolved {
        if !out.contains(&addr) {
            out.push(addr);
        }
        if out.len() == MAX_RESOLVED_UPSTREAM_ADDRS {
            break;
        }
    }
    if out.is_empty() {
        return Err(format!("`{host}` resolved to no addresses"));
    }
    Ok(out)
}

fn resolve_encrypted_target(
    target: &EncryptedTarget,
    lkg_endpoints: &BTreeMap<String, Vec<SocketAddr>>,
    now_epoch_secs: u64,
) -> Result<(Vec<SocketAddr>, UpstreamBootstrapStatus), String> {
    let mode = target.effective_bootstrap_mode();
    let key = target.bootstrap_key();
    let pinned_addrs = || -> Vec<SocketAddr> {
        target
            .addresses
            .iter()
            .map(|ip| SocketAddr::new(*ip, target.port))
            .collect()
    };

    let addrs = match mode {
        UpstreamBootstrapMode::Pinned => {
            if target.addresses.is_empty() {
                return Err(format!(
                    "upstream `{}`: bootstrap_mode = \"pinned\" requires non-empty `addresses`",
                    target.host
                ));
            }
            pinned_addrs()
        }
        UpstreamBootstrapMode::Bootstrap => {
            if !target.addresses.is_empty() {
                pinned_addrs()
            } else {
                bootstrap_resolve_host(
                    &target.host,
                    target.port,
                    &target.bootstrap_resolvers,
                    Duration::from_secs(2),
                )?
            }
        }
        UpstreamBootstrapMode::System => {
            if !target.addresses.is_empty() {
                pinned_addrs()
            } else {
                system_resolve_host(&target.host, target.port)?
            }
        }
        UpstreamBootstrapMode::Lkg => {
            if !target.addresses.is_empty() {
                pinned_addrs()
            } else {
                let primary = if !target.bootstrap_resolvers.is_empty() {
                    bootstrap_resolve_host(
                        &target.host,
                        target.port,
                        &target.bootstrap_resolvers,
                        Duration::from_secs(2),
                    )
                } else {
                    system_resolve_host(&target.host, target.port)
                };
                match primary {
                    Ok(v) => v,
                    Err(primary_err) => lkg_endpoints
                        .get(&key)
                        .filter(|v| !v.is_empty())
                        .cloned()
                        .ok_or_else(|| {
                            format!(
                                "{primary_err}; no persisted LKG endpoints available for `{key}`"
                            )
                        })?,
                }
            }
        }
    };

    let status = UpstreamBootstrapStatus {
        upstream: key,
        mode,
        resolved_addresses: addrs.clone(),
        last_resolved_epoch_secs: now_epoch_secs,
    };
    Ok((addrs, status))
}

fn build_forwarding_resolver(
    rcfg: ResolverConfig,
    cache: Arc<DnsCache>,
    routes: EncryptedRoutes,
) -> Result<ForwardingResolver, ServerError> {
    let limits = TransportLimits::DEFAULT;
    let routes = Arc::new(routes);
    EmbeddedResolver::with_shared_cache(
        rcfg,
        cache,
        RoutedTransport::new(UdpTransport::new(limits), Arc::clone(&routes)),
        RoutedTransport::new(TcpTransport::new(limits), routes),
    )
    .map_err(|err| ServerError::ConfigValidation(err.to_string()))
}

pub(super) type BuiltResolvers = (
    Option<Arc<ForwardingResolver>>,
    HashMap<String, Arc<ForwardingResolver>>,
    Vec<ConditionalForwardRule>,
    ResolverCacheMap,
    Vec<UpstreamBootstrapStatus>,
);

/// Builds the default resolver, all named upstream resolver groups, and conditional suffix rules
/// while preserving warm [`DnsCache`] instances for every group whose [`ForwardingCacheKey`]
/// still matches.
pub(crate) fn build_resolvers_with_lkg(
    cfg: &ResolvedConfig,
    prev_caches: &ResolverCacheMap,
    lkg_endpoints: &BTreeMap<String, Vec<SocketAddr>>,
) -> Result<BuiltResolvers, ServerError> {
    let Some(ref fwd) = cfg.forwarding else {
        return Ok((
            None,
            HashMap::new(),
            Vec::new(),
            BTreeMap::new(),
            Vec::new(),
        ));
    };

    let mut next_caches = ResolverCacheMap::new();
    let mut bootstrap_statuses = Vec::new();
    let default_resolver = if !fwd.upstreams.is_empty() {
        let key = ForwardingCacheKey::from_config(fwd);
        let (upstream_addrs, routes, statuses) =
            build_upstream_routes(&fwd.upstreams, "forwarding", lkg_endpoints)?;
        bootstrap_statuses.extend(statuses);
        let mut rcfg = ResolverConfig::new(upstream_addrs);
        rcfg.timeout = Duration::from_millis(fwd.timeout_ms);
        rcfg.failover_on_servfail = fwd.failover_on_servfail;
        rcfg.allow_stale_on_error = fwd.serve_stale;
        rcfg.cache_config.max_positive_entries = fwd.cache_max_entries;
        rcfg.cache_config.max_stale_secs = if fwd.serve_stale {
            fwd.serve_stale_max_secs
        } else {
            0
        };
        let cache = match prev_caches.get(DEFAULT_RESOLVER_CACHE_KEY) {
            Some((existing_key, existing_cache)) if *existing_key == key => {
                Arc::clone(existing_cache)
            }
            _ => Arc::new(DnsCache::new(
                rcfg.cache_config,
                Arc::new(MonotonicSystemClock::new()),
            )),
        };
        let resolver = build_forwarding_resolver(rcfg, Arc::clone(&cache), routes)?;
        next_caches.insert(String::from(DEFAULT_RESOLVER_CACHE_KEY), (key, cache));
        Some(Arc::new(resolver))
    } else {
        None
    };

    let mut named_resolvers = HashMap::with_capacity(fwd.groups.len());
    for (gname, gcfg) in &fwd.groups {
        let timeout_ms = gcfg.timeout_ms.unwrap_or(fwd.timeout_ms);
        let failover_on_servfail = gcfg
            .failover_on_servfail
            .unwrap_or(fwd.failover_on_servfail);
        let serve_stale = gcfg.serve_stale.unwrap_or(fwd.serve_stale);
        let serve_stale_max_secs = gcfg
            .serve_stale_max_secs
            .unwrap_or(fwd.serve_stale_max_secs);
        let cache_max_entries = gcfg.cache_max_entries.unwrap_or(fwd.cache_max_entries);
        let key = ForwardingCacheKey {
            upstreams: gcfg.upstreams.clone(),
            cache_max_entries,
            serve_stale,
            serve_stale_max_secs: if serve_stale { serve_stale_max_secs } else { 0 },
        };
        let (upstream_addrs, routes, statuses) = build_upstream_routes(
            &gcfg.upstreams,
            &format!("forwarding.groups.{gname}"),
            lkg_endpoints,
        )?;
        bootstrap_statuses.extend(statuses);
        let mut rcfg = ResolverConfig::new(upstream_addrs);
        rcfg.timeout = Duration::from_millis(timeout_ms);
        rcfg.failover_on_servfail = failover_on_servfail;
        rcfg.allow_stale_on_error = serve_stale;
        rcfg.cache_config.max_positive_entries = cache_max_entries;
        rcfg.cache_config.max_stale_secs = key.serve_stale_max_secs;
        let cache = match prev_caches.get(gname) {
            Some((existing_key, existing_cache)) if *existing_key == key => {
                Arc::clone(existing_cache)
            }
            _ => Arc::new(DnsCache::new(
                rcfg.cache_config,
                Arc::new(MonotonicSystemClock::new()),
            )),
        };
        let resolver = build_forwarding_resolver(rcfg, Arc::clone(&cache), routes)?;
        named_resolvers.insert(gname.clone(), Arc::new(resolver));
        next_caches.insert(gname.clone(), (key, cache));
    }

    let mut conditional_rules = Vec::with_capacity(fwd.rules.len());
    for rule in &fwd.rules {
        let suffix = Name::from_presentation(&rule.suffix)
            .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;
        conditional_rules.push(ConditionalForwardRule {
            suffix,
            group: rule.group.clone(),
            no_cache: rule.no_cache,
            no_edns: rule.no_edns,
        });
    }

    Ok((
        default_resolver,
        named_resolvers,
        conditional_rules,
        next_caches,
        bootstrap_statuses,
    ))
}

/// Loads, parses, validates, and compiles every configured zone into a candidate [`ViewRouter`].
///
/// Performs no live state mutation so failed dry-run validation leaves active snapshots untouched.
/// Returns `(router, total_zone_count)`.
pub fn dry_run_validate(cfg: &ResolvedConfig) -> Result<(ViewRouter, usize), ServerError> {
    dry_run_validate_with_history(cfg, None, current_epoch_secs())
        .map(|(router, gens)| (router, gens.len()))
}

pub(crate) fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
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

pub(super) fn extract_soa_serial(doc: &ZoneDocument) -> Option<Serial> {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod encrypted_host_header_tests {
    use super::format_doh_host_header;

    #[test]
    fn brackets_ipv6_literals_for_doh_host_header() {
        assert_eq!(format_doh_host_header("2001:db8::1", 443), "[2001:db8::1]");
        assert_eq!(
            format_doh_host_header("2001:db8::1", 8443),
            "[2001:db8::1]:8443"
        );
        assert_eq!(format_doh_host_header("192.0.2.53", 443), "192.0.2.53");
        assert_eq!(
            format_doh_host_header("192.0.2.53", 8443),
            "192.0.2.53:8443"
        );
        assert_eq!(format_doh_host_header("dns.example", 443), "dns.example");
        assert_eq!(
            format_doh_host_header("dns.example", 8443),
            "dns.example:8443"
        );
    }
}
