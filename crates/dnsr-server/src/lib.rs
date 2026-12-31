//! L8 server runtime, versioned TOML configuration, atomic reload, and readiness state.
//!
//! Wires atomic [`ServingSnapshot`] publication and [`dnsr_observe::MetricsRegistry`] to dual
//! UDP and RFC 7766 TCP listeners with bounded concurrency, dry-run validation prior to reload,
//! and graceful shutdown.

pub mod config;
pub mod error;
mod http;
pub mod runtime;

pub use config::{
    AccessControlConfig, CONFIG_SCHEMA_VERSION, CompiledCandidate, CompiledZoneState,
    ConditionalForwardConfig, ConfigDiff, ForwardingConfig, ListenersConfig, MAX_CONFIG_FILE_BYTES,
    ObservabilityConfig, ProfileConfig, ReloadClass, ResolvedAccessControl, ResolvedConfig,
    ResolvedProfileConfig, ResolvedViewConfig, ResolvedZoneEntry, ServerFileConfig,
    TomlClientRedaction, TomlDecisionLogMode, TomlUnmatchedClientPolicy, UpstreamGroupConfig,
    ViewConfig, ZoneEntry, ZoneGenMap, ZoneStateMap, compile_candidate,
    compile_candidate_with_inlined, diff_configs, dry_run_validate, dry_run_validate_with_history,
    dry_run_validate_with_state, load_config, load_config_with_lkg_fallback, parse_config_str,
    write_lkg_atomic,
};
pub use error::ServerError;
pub use runtime::{DnsRuntime, ReadinessState, ServingSnapshot};
