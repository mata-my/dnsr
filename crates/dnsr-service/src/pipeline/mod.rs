//! Composed L7 async DNS query pipeline uniting client profiles, protective policy/RPZ,
//! authoritative zones, forwarding resolution, [`DecisionLog`](crate::DecisionLog), and
//! [`Observer`](dnsr_observe::Observer) telemetry.

mod async_dispatch;
mod decision;
mod encode;
mod environment;
mod sync_fast_path;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests;
mod types;

pub use decision::{
    PlanInputs, PlanResolutionMode, ResolutionPlan, plan_resolution_for_forced_view,
    plan_resolution_inputs, select_cache_partition, select_profile,
};
pub use environment::{ResolutionEnvironment, build_profile_cidr_index};
pub use types::{
    AccessControl, ClientProfile, ConditionalForwardRule, DnsPipeline, EcsConfig, PipelineConfig,
    SyncFastPathMeta, UnmatchedClientPolicy, ViewContext,
};
