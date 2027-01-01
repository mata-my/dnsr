//! Runtime-independent DNS caching (`L5`) with strict profile isolation, RFC 2308 negative
//! caching, RFC 9520 failure caching, optional RFC 8767 serve-stale, and deterministic clocks.

pub mod clock;
pub mod config;
pub mod stats;
pub mod store;

pub use clock::{CacheClock, ManualClock, MonotonicSystemClock};
pub use config::CacheConfig;
pub use stats::{CacheStats, CacheStatsSnapshot, StoreStatsSnapshot};
pub use store::{
    CacheKey, CacheLookup, CacheValidationMeta, CachedValidation, CachedWireTemplate, DnsCache,
    FailureHit, FailureKind, NegativeHit, NegativeKind, PositiveHit, RecordCredibility,
    RecordSourceKind, SharedPositiveHit,
};
