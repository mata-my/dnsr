//! Strictly separated, bounded LRU positive, RFC 2308 negative, and RFC 9520 failure caches.

mod cache;
mod entry;
mod shard;
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests;

pub use cache::DnsCache;
pub use entry::{
    CacheKey, CacheLookup, CacheValidationMeta, CachedValidation, CachedWireTemplate, FailureHit,
    FailureKind, NegativeHit, NegativeKind, PositiveHit, RecordCredibility, RecordSourceKind,
    SharedPositiveHit,
};
