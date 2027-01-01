//! Runtime-independent embedded DNS resolver (`L6`) with profile-isolated caching, upstream
//! failover, POSIX `ndots` search-domain expansion, and optional Tokio in-flight coalescing.

pub mod config;
pub mod error;
pub mod outcome;
pub mod resolver;
pub mod trace;

pub use config::{
    DEFAULT_MAX_IN_FLIGHT_COALESCED, DEFAULT_MAX_UDP_RETRIES, DEFAULT_NDOTS,
    DEFAULT_OVERALL_RESOLVER_TIMEOUT, DEFAULT_RESOLVER_TIMEOUT, DEFAULT_RESOLVER_UDP_PAYLOAD_SIZE,
    MAX_SEARCH_DOMAINS, ResolverConfig,
};
pub use dnsr_cache::{
    CacheValidationMeta, CachedValidation, CachedWireTemplate, SharedPositiveHit,
};
pub use error::ResolverError;
pub use outcome::{ResolveOutcome, ResolveStatus};
pub use resolver::{EmbeddedResolver, ResolveRequest};
pub use trace::{CacheTraceStatus, ResolutionTrace};
