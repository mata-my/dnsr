//! Versioned TOML server configuration, semantic diffing, and dry-run zone validation.

mod compile;
mod diagnostics;
mod diff;
mod load;
mod schema;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
mod upstream;

#[cfg(test)]
pub(crate) use compile::compile_profiles;
pub use compile::{
    CompilationSource, CompiledCandidate, CompiledZoneState, ForwardingResolver,
    UpstreamTcpTransport, UpstreamUdpTransport, ValidatedDeployment, ViewPolicyMap, ZoneGenMap,
    ZoneStateMap, compile_candidate, compile_candidate_from_source, compile_candidate_with_inlined,
    compile_deployment, compile_view_policy_sets, dry_run_validate, dry_run_validate_with_history,
    dry_run_validate_with_state, normalize_bundle_key,
};
pub(crate) use compile::{
    DynamicSeedMap, ResolverCacheMap, build_resolvers_with_lkg, compile_candidate_for_reload,
    current_epoch_secs, read_bounded_utf8,
};
pub use diagnostics::{ViewDiagnostic, ViewDiagnosticKind, diagnose_view_conflicts};
pub use diff::{ConfigDiff, ReloadClass, diff_configs};
pub(crate) use load::parse_config_str_with_token_override;
pub use load::{
    load_config, load_config_with_lkg_fallback, load_config_with_token_override, parse_config_str,
    write_lkg_atomic,
};
pub use schema::{
    AccessControlConfig, CONFIG_SCHEMA_VERSION, ConditionalForwardConfig, ForwardingConfig,
    IdentityConfig, ListenersConfig, MAX_CONFIG_FILE_BYTES, MAX_UDP_WORKERS, MAX_WORKER_THREADS,
    ObservabilityConfig, PolicySetConfig, ProfileConfig, ReloadSerialPolicy, ResolvedAccessControl,
    ResolvedConfig, ResolvedPolicySetConfig, ResolvedProfileConfig, ResolvedSecondaryZoneConfig,
    ResolvedSecurityConfig, ResolvedTsigKeyConfig, ResolvedUpdateAclConfig, ResolvedViewConfig,
    ResolvedZoneEntry, RollbackSerialPolicy, SecondaryZoneConfig, SecurityConfig, SerialPolicy,
    ServerFileConfig, TomlClientRedaction, TomlCookieConfig, TomlDecisionLogMode, TomlDohConfig,
    TomlEcsConfig, TomlRebindingConfig, TomlRrlConfig, TomlUnmatchedClientPolicy, TsigKeyConfig,
    UpdateAclConfig, UpstreamGroupConfig, ViewConfig, ViewResolutionConfig, ZoneEntry,
    ZoneOwnership,
};
pub use upstream::{
    EncryptedScheme, EncryptedTarget, UpstreamBootstrapMode, UpstreamBootstrapStatus, UpstreamSpec,
    UpstreamTarget,
};
