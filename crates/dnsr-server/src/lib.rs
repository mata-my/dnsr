//! L8 server runtime, versioned TOML configuration, atomic reload, and readiness state.
//!
//! Wires atomic [`ServingSnapshot`] publication and [`dnsr_observe::MetricsRegistry`] to dual
//! UDP and RFC 7766 TCP listeners with bounded concurrency, dry-run validation prior to reload,
//! and graceful shutdown.

pub mod config;
pub mod error;
mod http;
pub mod recovery;
pub mod runtime;
pub mod secondary;
mod update;

pub use config::{
    AccessControlConfig, CONFIG_SCHEMA_VERSION, CompilationSource, CompiledCandidate,
    CompiledZoneState, ConditionalForwardConfig, ConfigDiff, ForwardingConfig, IdentityConfig,
    ListenersConfig, MAX_CONFIG_FILE_BYTES, ObservabilityConfig, ProfileConfig, ReloadClass,
    ResolvedAccessControl, ResolvedConfig, ResolvedProfileConfig, ResolvedSecondaryZoneConfig,
    ResolvedSecurityConfig, ResolvedUpdateAclConfig, ResolvedViewConfig, ResolvedZoneEntry,
    SecondaryZoneConfig, SecurityConfig, SerialPolicy, ServerFileConfig, TomlClientRedaction,
    TomlCookieConfig, TomlDecisionLogMode, TomlEcsConfig, TomlRebindingConfig, TomlRrlConfig,
    TomlUnmatchedClientPolicy, UpdateAclConfig, UpstreamGroupConfig, ValidatedDeployment,
    ViewConfig, ZoneEntry, ZoneGenMap, ZoneStateMap, compile_candidate,
    compile_candidate_from_source, compile_candidate_with_inlined, compile_deployment,
    diff_configs, dry_run_validate, dry_run_validate_with_history, dry_run_validate_with_state,
    load_config, load_config_with_lkg_fallback, load_config_with_token_override,
    normalize_bundle_key, parse_config_str, write_lkg_atomic,
};
pub use error::ServerError;
pub use recovery::{
    LKG_BUNDLE_SCHEMA_VERSION, LkgBundle, MAX_LKG_BUNDLE_BYTES, compile_lkg_bundle,
    load_and_compile_with_lkg_fallback, parse_lkg_bundle_str, read_lkg_bundle,
    write_lkg_bundle_atomic, write_lkg_bundle_atomic_with_limit,
};
pub use runtime::{DnsRuntime, ReadinessState, ServingSnapshot};
pub use secondary::{
    SecondaryContext, SecondaryRuntimeHandle, handle_inbound_notify, parse_tsig_key,
    sanitized_zone_filename, spawn_secondary_scheduler, zone_file_path,
};
