//! Runtime-independent protective DNS policy engine (`L5`) with `O(1)` exact matching,
//! `O(label_count)` suffix matching, client-CIDR/qtype scoping, RFC 8914 Extended DNS Errors,
//! explainable decisions, and poison-safe atomic policy generation reload.

pub mod error;
pub mod rebinding;
pub mod rpz;
pub mod snapshot;
pub mod store;
pub mod types;

pub use error::PolicyError;
pub use rebinding::{RebindingConfig, is_private_or_reserved_ip};
pub use rpz::{DEFAULT_RPZ_MAX_FILE_BYTES, DEFAULT_RPZ_MAX_RULES, RpzLimits, parse_rpz};
pub use snapshot::PolicySnapshot;
pub use store::AtomicPolicy;
pub use types::{
    ClientCidr, DomainMatch, PolicyAction, PolicyDecision, PolicyQuery, PolicyResponseContext,
    PolicyRule, ResponseTrigger,
};
