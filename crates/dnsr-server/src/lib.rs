//! L8 server runtime, versioned TOML configuration, atomic reload, and readiness state.
//!
//! Wires atomic [`ServingSnapshot`] publication and [`dnsr_observe::MetricsRegistry`] to dual
//! UDP and RFC 7766 TCP listeners with bounded concurrency, dry-run validation prior to reload,
//! and graceful shutdown.

#[cfg(feature = "bind-migration")]
pub mod bind_migration;
pub mod config;
pub mod doh;
pub mod error;
mod handlers;
mod http;
mod publish;
pub mod recovery;
pub mod runtime;
pub mod secondary;
pub mod simulate;
mod update;

#[cfg(feature = "bind-migration")]
pub use bind_migration::{
    BindAuditOptions, BindAuditReport, BindKeySummary, BindViewSummary, BindZoneSummary,
    ClassificationBreakdown, ClassifiedDirective, DEFAULT_MAX_SELECTOR_PROBES, DirectiveCategory,
    DirectiveScope, MigrationAssuranceLevel, MigrationCompleteness, MigrationItem, NamespaceMatrix,
    SelectorBehaviourDiff, SelectorCoverageSummary, SelectorEquivalenceReport, SharedZoneCandidate,
    SourceLocation, UnresolvedDependency, audit_bind_bundle, audit_named_conf_text,
    audit_named_conf_text_with_options, format_bind_audit_human, verify_namespace_matrix,
    verify_selector_equivalence,
};
pub use config::{
    AccessControlConfig, CONFIG_SCHEMA_VERSION, CompilationSource, CompiledCandidate,
    CompiledZoneState, ConditionalForwardConfig, ConfigDiff, ForwardingConfig, IdentityConfig,
    ListenersConfig, MAX_CONFIG_FILE_BYTES, MAX_UDP_WORKERS, MAX_WORKER_THREADS,
    ObservabilityConfig, PolicySetConfig, ProfileConfig, ReloadClass, ReloadSerialPolicy,
    ResolvedAccessControl, ResolvedConfig, ResolvedPolicySetConfig, ResolvedProfileConfig,
    ResolvedSecondaryZoneConfig, ResolvedSecurityConfig, ResolvedUpdateAclConfig,
    ResolvedViewConfig, ResolvedZoneEntry, RollbackSerialPolicy, SecondaryZoneConfig,
    SecurityConfig, SerialPolicy, ServerFileConfig, TomlClientRedaction, TomlCookieConfig,
    TomlDecisionLogMode, TomlDohConfig, TomlEcsConfig, TomlRebindingConfig, TomlRrlConfig,
    TomlUnmatchedClientPolicy, UpdateAclConfig, UpstreamBootstrapMode, UpstreamBootstrapStatus,
    UpstreamGroupConfig, ValidatedDeployment, ViewConfig, ViewDiagnostic, ViewDiagnosticKind,
    ViewPolicyMap, ViewResolutionConfig, ZoneEntry, ZoneGenMap, ZoneOwnership, ZoneStateMap,
    compile_candidate, compile_candidate_from_source, compile_candidate_with_inlined,
    compile_deployment, compile_view_policy_sets, diagnose_view_conflicts, diff_configs,
    dry_run_validate, dry_run_validate_with_history, dry_run_validate_with_state, load_config,
    load_config_with_lkg_fallback, load_config_with_token_override, normalize_bundle_key,
    parse_config_str, write_lkg_atomic,
};
pub use doh::{
    BoundDohServer, DOH_MEDIA_TYPE, DOH_READ_TIMEOUT, DohListenerConfig, MAX_DOH_BODY_BYTES,
    MAX_DOH_CONNECTIONS, MAX_DOH_HEADER_BYTES, RunningDohServer, decode_base64url_no_pad,
};
pub use error::ServerError;
pub use http::AdminCommandCallback;
pub use recovery::{
    LKG_BUNDLE_SCHEMA_VERSION, LkgBundle, MAX_LKG_BUNDLE_BYTES, compile_lkg_bundle,
    load_and_compile_with_lkg_fallback, parse_lkg_bundle_str, read_lkg_bundle,
    write_lkg_bundle_atomic, write_lkg_bundle_atomic_with_limit,
};
pub use runtime::{DnsRuntime, ReadinessState, ServingSnapshot};
pub use secondary::{
    SecondaryContext, SecondaryExpirationState, SecondaryRuntimeHandle, SecondaryZoneMeta,
    handle_inbound_notify, parse_tsig_key, sanitized_zone_filename, spawn_secondary_scheduler,
    zone_file_path, zone_meta_path,
};
pub use simulate::{
    CompareMode, SimulationRequest, SimulationResult, ViewComparisonRow,
    compare_all_views_for_deployment, compare_all_views_with_mode_for_deployment,
    simulate_query_for_deployment,
};
