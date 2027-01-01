//! Runtime-independent DNS query service composition (`L7`).
//!
//! Defines the [`QueryService`] and [`AsyncQueryService`] contracts, bounded [`DecisionLog`],
//! and feature-gated engine adapters (such as [`AuthoritativeService`] and [`DnsPipeline`]) that
//! execute DNS resolution independently of sockets while emitting fixed-cardinality observations
//! to [`dnsr_observe::Observer`].

#[cfg(feature = "authoritative")]
pub mod authoritative;
pub mod decisions;
#[cfg(feature = "pipeline")]
pub mod dns64;
#[cfg(feature = "pipeline")]
pub mod pipeline;
pub mod service;
pub mod validated;

#[cfg(feature = "authoritative")]
pub use authoritative::AuthoritativeService;
pub use decisions::{
    ClientRedaction, DecisionLog, DecisionLogConfig, DecisionLogMode, DecisionRecord,
    redact_client_ip,
};
#[cfg(feature = "pipeline")]
pub use dns64::{DEFAULT_DNS64_PREFIX, Dns64Config};
#[cfg(feature = "pipeline")]
pub use pipeline::{
    AccessControl, ClientProfile, ConditionalForwardRule, DnsPipeline, EcsConfig, PipelineConfig,
    PlanInputs, PlanResolutionMode, ResolutionEnvironment, ResolutionPlan, SyncFastPathMeta,
    UnmatchedClientPolicy, ViewContext, build_profile_cidr_index, plan_resolution_for_forced_view,
    plan_resolution_inputs, select_cache_partition, select_profile,
};
pub use service::{AsyncQueryService, QueryContext, QueryService, ServiceFuture, ServiceResponse};
pub use validated::{QueryValidationError, ValidatedQuery};
