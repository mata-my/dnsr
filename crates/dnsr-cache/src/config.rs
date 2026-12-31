//! Capacity, memory, TTL, and serve-stale configuration for [`crate::DnsCache`].

/// Maximum RFC 9520 section 3 failure cache TTL cap in seconds (5 minutes).
pub const RFC9520_MAX_FAILURE_TTL_SECS: u32 = 300;

/// Default maximum positive cache entries.
pub const DEFAULT_MAX_POSITIVE_ENTRIES: usize = 10_000;

/// Default maximum negative cache entries (RFC 2308).
pub const DEFAULT_MAX_NEGATIVE_ENTRIES: usize = 4_096;

/// Default maximum failure cache entries (RFC 9520).
pub const DEFAULT_MAX_FAILURE_ENTRIES: usize = 2_048;

/// Default approximate memory budget across all three cache stores (16 MiB).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum TTL for positive entries in seconds (24 hours).
pub const DEFAULT_MAX_POSITIVE_TTL_SECS: u32 = 86_400;

/// Default maximum TTL for negative entries in seconds (1 hour).
pub const DEFAULT_MAX_NEGATIVE_TTL_SECS: u32 = 3_600;

/// Default maximum TTL for failure entries in seconds.
pub const DEFAULT_MAX_FAILURE_TTL_SECS: u32 = 30;

/// Default serve-stale grace window in seconds (disabled by default).
pub const DEFAULT_MAX_STALE_SECS: u32 = 0;

/// Default clamped TTL returned for serve-stale responses (RFC 8767).
pub const DEFAULT_STALE_TTL_SECS: u32 = 30;

/// Default number of independent cache shards (power of two).
pub const DEFAULT_SHARD_COUNT: usize = 16;

/// Bounded capacity, memory, TTL, and RFC 8767 serve-stale configuration for [`crate::DnsCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Maximum entries retained in the positive RRset cache.
    pub max_positive_entries: usize,
    /// Maximum entries retained in the RFC 2308 negative cache.
    pub max_negative_entries: usize,
    /// Maximum entries retained in the RFC 9520 failure cache.
    pub max_failure_entries: usize,
    /// Approximate total byte budget across positive, negative, and failure stores.
    pub max_memory_bytes: usize,
    /// Upper bound applied to positive record TTLs in seconds.
    pub max_positive_ttl_secs: u32,
    /// Upper bound applied to RFC 2308 negative cache TTLs in seconds.
    pub max_negative_ttl_secs: u32,
    /// Upper bound applied to RFC 9520 failure cache TTLs in seconds (always clamped `<= 300`).
    pub max_failure_ttl_secs: u32,
    /// Maximum elapsed seconds past expiration during which stale entries may be served (`0` disables).
    pub max_stale_secs: u32,
    /// Clamped TTL returned on stale hits (RFC 8767).
    pub stale_ttl_secs: u32,
    /// Number of independent shards reducing mutex contention (rounded up to a power of two).
    pub shard_count: usize,
}

impl CacheConfig {
    /// Default bounded cache configuration.
    pub const DEFAULT: Self = Self {
        max_positive_entries: DEFAULT_MAX_POSITIVE_ENTRIES,
        max_negative_entries: DEFAULT_MAX_NEGATIVE_ENTRIES,
        max_failure_entries: DEFAULT_MAX_FAILURE_ENTRIES,
        max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
        max_positive_ttl_secs: DEFAULT_MAX_POSITIVE_TTL_SECS,
        max_negative_ttl_secs: DEFAULT_MAX_NEGATIVE_TTL_SECS,
        max_failure_ttl_secs: DEFAULT_MAX_FAILURE_TTL_SECS,
        max_stale_secs: DEFAULT_MAX_STALE_SECS,
        stale_ttl_secs: DEFAULT_STALE_TTL_SECS,
        shard_count: DEFAULT_SHARD_COUNT,
    };

    /// Constructs a `CacheConfig` with default bounds.
    #[must_use]
    pub const fn new() -> Self {
        Self::DEFAULT
    }

    /// Returns the effective power-of-two shard count (always `>= 1`).
    #[must_use]
    pub const fn effective_shard_count(&self) -> usize {
        if self.shard_count <= 1 {
            return 1;
        }
        let max_pow2 = 1usize << (usize::BITS - 1);
        if self.shard_count >= max_pow2 {
            return max_pow2;
        }
        self.shard_count.next_power_of_two()
    }

    /// Returns the effective RFC 9520 failure TTL ceiling in seconds (never exceeding `300`).
    #[must_use]
    pub const fn rfc9520_failure_cap_secs(&self) -> u32 {
        if self.max_failure_ttl_secs > RFC9520_MAX_FAILURE_TTL_SECS {
            RFC9520_MAX_FAILURE_TTL_SECS
        } else {
            self.max_failure_ttl_secs
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}
