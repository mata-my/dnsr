//! Semantic configuration diffing and reloadability classification.

use super::schema::{ListenersConfig, ObservabilityConfig, ResolvedConfig};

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
    /// `true` when upstream forwarding configuration changed (hot-reloadable).
    pub forwarding_changed: bool,
    /// `true` when protective policy profiles changed (hot-reloadable).
    pub profiles_changed: bool,
    /// `true` when client admission rules changed (hot-reloadable).
    pub access_control_changed: bool,
    /// `true` when `lkg_state_path` changed (hot-reloadable).
    pub lkg_state_path_changed: bool,
    /// `true` when `serial_policy` changed (hot-reloadable).
    pub serial_policy_changed: bool,
    /// `true` when `security.rebinding` changed (hot-reloadable).
    pub rebinding_changed: bool,
    /// `true` when `security.ecs` changed (hot-reloadable).
    pub ecs_changed: bool,
    /// `true` when `identity` changed (hot-reloadable).
    pub identity_changed: bool,
    /// `true` when `secondary_zones` topology changed (restart-required).
    pub secondary_zones_changed: bool,
    /// `true` when `update_acls` changed (hot-reloadable).
    pub update_acls_changed: bool,
    /// `true` when shared `tsig_keys` changed (hot-reloadable).
    pub tsig_keys_changed: bool,
    /// `true` when `dns64` changed (hot-reloadable).
    pub dns64_changed: bool,
    /// `true` when shared `zone_sets` changed (hot-reloadable).
    pub zone_sets_changed: bool,
    /// `true` when composable `policy_sets` changed (hot-reloadable).
    pub policy_sets_changed: bool,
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
            && !self.forwarding_changed
            && !self.profiles_changed
            && !self.access_control_changed
            && !self.lkg_state_path_changed
            && !self.serial_policy_changed
            && !self.rebinding_changed
            && !self.ecs_changed
            && !self.identity_changed
            && !self.secondary_zones_changed
            && !self.update_acls_changed
            && !self.tsig_keys_changed
            && !self.dns64_changed
            && !self.zone_sets_changed
            && !self.policy_sets_changed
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

/// Computes a semantic diff between two validated configurations.
#[must_use]
pub fn diff_configs(old: &ResolvedConfig, new: &ResolvedConfig) -> ConfigDiff {
    let ResolvedConfig {
        schema_version: old_schema_version,
        listeners: old_listeners,
        views: old_views,
        zone_sets: old_zone_sets,
        policy_sets: old_policy_sets,
        observability: old_observability,
        forwarding: old_forwarding,
        profiles: old_profiles,
        access_control: old_access_control,
        lkg_state_path: old_lkg_state_path,
        dynamic_state_dir: old_dynamic_state_dir,
        serial_policy: old_serial_policy,
        reload_serial_policy: old_reload_serial_policy,
        rollback_serial_policy: old_rollback_serial_policy,
        security: old_security,
        identity: old_identity,
        secondary_zones: old_secondary_zones,
        update_acls: old_update_acls,
        tsig_keys: old_tsig_keys,
        dns64: old_dns64,
    } = old;
    let ResolvedConfig {
        schema_version: new_schema_version,
        listeners: new_listeners,
        views: new_views,
        zone_sets: new_zone_sets,
        policy_sets: new_policy_sets,
        observability: new_observability,
        forwarding: new_forwarding,
        profiles: new_profiles,
        access_control: new_access_control,
        lkg_state_path: new_lkg_state_path,
        dynamic_state_dir: new_dynamic_state_dir,
        serial_policy: new_serial_policy,
        reload_serial_policy: new_reload_serial_policy,
        rollback_serial_policy: new_rollback_serial_policy,
        security: new_security,
        identity: new_identity,
        secondary_zones: new_secondary_zones,
        update_acls: new_update_acls,
        tsig_keys: new_tsig_keys,
        dns64: new_dns64,
    } = new;

    let ListenersConfig {
        udp: old_udp,
        tcp: old_tcp,
        dot: old_dot,
        dot_cert_file: _,
        dot_key_file: _,
        doh: old_doh,
        admin_http: old_admin_http,
        max_in_flight: old_max_in_flight,
        max_tcp_connections: old_max_tcp_connections,
        tcp_idle_timeout_ms: old_tcp_idle_timeout_ms,
        tcp_read_timeout_ms: old_tcp_read_timeout_ms,
        udp_workers: old_udp_workers,
        worker_threads: old_worker_threads,
    } = old_listeners;
    let ListenersConfig {
        udp: new_udp,
        tcp: new_tcp,
        dot: new_dot,
        dot_cert_file: _,
        dot_key_file: _,
        doh: new_doh,
        admin_http: new_admin_http,
        max_in_flight: new_max_in_flight,
        max_tcp_connections: new_max_tcp_connections,
        tcp_idle_timeout_ms: new_tcp_idle_timeout_ms,
        tcp_read_timeout_ms: new_tcp_read_timeout_ms,
        udp_workers: new_udp_workers,
        worker_threads: new_worker_threads,
    } = new_listeners;

    let ObservabilityConfig {
        enabled: old_obs_enabled,
        global_histograms: old_global_histograms,
        view_metrics: old_view_metrics,
        view_histograms: old_view_histograms,
        event_queue_capacity: old_obs_cap,
        diagnostics_enabled: old_diag_enabled,
        decision_log_mode: old_dec_mode,
        decision_sample_rate: old_dec_sample,
        client_redaction: old_client_redaction,
        redact_qname: old_redact_qname,
        admin_auth_token: old_auth_token,
        admin_operator_token: old_operator_token,
        admin_readonly_token: old_readonly_token,
        admin_tls_cert_pem: old_admin_tls_cert,
        admin_tls_key_pem: old_admin_tls_key,
    } = old_observability;
    let ObservabilityConfig {
        enabled: new_obs_enabled,
        global_histograms: new_global_histograms,
        view_metrics: new_view_metrics,
        view_histograms: new_view_histograms,
        event_queue_capacity: new_obs_cap,
        diagnostics_enabled: new_diag_enabled,
        decision_log_mode: new_dec_mode,
        decision_sample_rate: new_dec_sample,
        client_redaction: new_client_redaction,
        redact_qname: new_redact_qname,
        admin_auth_token: new_auth_token,
        admin_operator_token: new_operator_token,
        admin_readonly_token: new_readonly_token,
        admin_tls_cert_pem: new_admin_tls_cert,
        admin_tls_key_pem: new_admin_tls_key,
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
    let dot_changed = old_dot != new_dot;
    if dot_changed {
        restart_required_fields.push("listeners.dot");
    }
    let doh_changed = old_doh
        .as_ref()
        .map(|d| (d.listen, d.path.as_str(), d.cert_pem.is_some()))
        != new_doh
            .as_ref()
            .map(|d| (d.listen, d.path.as_str(), d.cert_pem.is_some()));
    if doh_changed {
        restart_required_fields.push("listeners.doh");
    }
    let admin_http_changed = old_admin_http != new_admin_http;
    if admin_http_changed {
        restart_required_fields.push("listeners.admin_http");
    }
    let listeners_changed = udp_changed || tcp_changed || admin_http_changed;

    if old.uses_async_pipeline() != new.uses_async_pipeline() {
        restart_required_fields.push("pipeline_mode");
    }
    let forwarding_changed = old_forwarding != new_forwarding;
    let profiles_changed = old_profiles != new_profiles;
    let access_control_changed = old_access_control != new_access_control;
    let lkg_state_path_changed = old_lkg_state_path != new_lkg_state_path;
    if old_dynamic_state_dir != new_dynamic_state_dir {
        restart_required_fields.push("dynamic_state_dir");
    }
    let serial_policy_changed = old_serial_policy != new_serial_policy
        || old_reload_serial_policy != new_reload_serial_policy
        || old_rollback_serial_policy != new_rollback_serial_policy;
    if old_security.rrl != new_security.rrl {
        restart_required_fields.push("security.rrl");
    }
    if old_security.cookies != new_security.cookies {
        restart_required_fields.push("security.cookies");
    }
    let rebinding_changed = old_security.rebinding != new_security.rebinding;
    let ecs_changed = old_security.ecs != new_security.ecs;
    let identity_changed = old_identity != new_identity;
    let secondary_zones_changed = old_secondary_zones != new_secondary_zones;
    if secondary_zones_changed {
        restart_required_fields.push("secondary_zones");
    }
    let update_acls_changed = old_update_acls != new_update_acls;
    let tsig_keys_changed = old_tsig_keys != new_tsig_keys;
    let dns64_changed = old_dns64 != new_dns64;
    let zone_sets_changed = old_zone_sets != new_zone_sets;
    let policy_sets_changed = old_policy_sets != new_policy_sets;

    let max_in_flight_changed = old_max_in_flight != new_max_in_flight;
    if max_in_flight_changed {
        restart_required_fields.push("listeners.max_in_flight");
    }
    let max_tcp_conns_changed = old_max_tcp_connections != new_max_tcp_connections;
    if max_tcp_conns_changed {
        restart_required_fields.push("listeners.max_tcp_connections");
    }
    let udp_workers_changed = old_udp_workers != new_udp_workers;
    if udp_workers_changed {
        restart_required_fields.push("listeners.udp_workers");
    }
    let worker_threads_changed = old_worker_threads != new_worker_threads;
    if worker_threads_changed {
        restart_required_fields.push("listeners.worker_threads");
    }
    let limits_changed = max_in_flight_changed
        || max_tcp_conns_changed
        || udp_workers_changed
        || worker_threads_changed;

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
    let global_histograms_changed = old_global_histograms != new_global_histograms;
    if global_histograms_changed {
        restart_required_fields.push("observability.global_histograms");
    }
    let view_metrics_changed = old_view_metrics != new_view_metrics;
    if view_metrics_changed {
        restart_required_fields.push("observability.view_metrics");
    }
    let view_histograms_changed = old_view_histograms != new_view_histograms;
    if view_histograms_changed {
        restart_required_fields.push("observability.view_histograms");
    }
    let obs_cap_changed = old_obs_cap != new_obs_cap;
    if obs_cap_changed {
        restart_required_fields.push("observability.event_queue_capacity");
    }
    let diag_changed = old_diag_enabled != new_diag_enabled;
    if diag_changed {
        restart_required_fields.push("observability.diagnostics_enabled");
    }
    let dec_mode_changed = old_dec_mode != new_dec_mode;
    if dec_mode_changed {
        restart_required_fields.push("observability.decision_log_mode");
    }
    let dec_sample_changed = old_dec_sample != new_dec_sample;
    if dec_sample_changed {
        restart_required_fields.push("observability.decision_sample_rate");
    }
    let redaction_changed = old_client_redaction != new_client_redaction;
    if redaction_changed {
        restart_required_fields.push("observability.client_redaction");
    }
    let redact_qname_changed = old_redact_qname != new_redact_qname;
    if redact_qname_changed {
        restart_required_fields.push("observability.redact_qname");
    }
    let auth_token_changed = old_auth_token != new_auth_token;
    if auth_token_changed {
        restart_required_fields.push("observability.admin_auth_token");
    }
    let operator_token_changed = old_operator_token != new_operator_token;
    if operator_token_changed {
        restart_required_fields.push("observability.admin_operator_token");
    }
    let readonly_token_changed = old_readonly_token != new_readonly_token;
    if readonly_token_changed {
        restart_required_fields.push("observability.admin_readonly_token");
    }
    let admin_tls_changed =
        old_admin_tls_cert != new_admin_tls_cert || old_admin_tls_key != new_admin_tls_key;
    let observability_changed = obs_enabled_changed
        || global_histograms_changed
        || view_metrics_changed
        || view_histograms_changed
        || obs_cap_changed
        || diag_changed
        || dec_mode_changed
        || dec_sample_changed
        || redaction_changed
        || redact_qname_changed
        || auth_token_changed
        || operator_token_changed
        || readonly_token_changed
        || admin_tls_changed;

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
        forwarding_changed,
        profiles_changed,
        access_control_changed,
        lkg_state_path_changed,
        serial_policy_changed,
        rebinding_changed,
        ecs_changed,
        identity_changed,
        secondary_zones_changed,
        update_acls_changed,
        tsig_keys_changed,
        dns64_changed,
        zone_sets_changed,
        policy_sets_changed,
        restart_required_fields,
        views_added,
        views_removed,
        views_modified,
        views_reordered,
    }
}
