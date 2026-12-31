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
    CONFIG_SCHEMA_VERSION, ConfigDiff, ForwardingConfig, ListenersConfig, MAX_CONFIG_FILE_BYTES,
    ObservabilityConfig, ProfileConfig, ReloadClass, ResolvedConfig, ResolvedProfileConfig,
    ResolvedViewConfig, ResolvedZoneEntry, ServerFileConfig, ViewConfig, ZoneEntry, ZoneGenMap,
    diff_configs, dry_run_validate, dry_run_validate_with_history, load_config, parse_config_str,
};
pub use error::ServerError;
pub use runtime::{DnsRuntime, ReadinessState, ServingSnapshot};
