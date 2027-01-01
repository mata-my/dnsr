//! Configuration types and defaults for [`crate::EmbeddedResolver`].

use std::net::SocketAddr;
use std::time::Duration;

use dnsr_cache::CacheConfig;
use dnsr_net::DEFAULT_UDP_PAYLOAD_SIZE;
use dnsr_proto::Name;

/// Default per-upstream query timeout.
pub const DEFAULT_RESOLVER_TIMEOUT: Duration = Duration::from_secs(5);

/// Default overall timeout bounding failover, retries, and search-domain expansion.
pub const DEFAULT_OVERALL_RESOLVER_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum UDP retry attempts per upstream after a timeout.
pub const DEFAULT_MAX_UDP_RETRIES: usize = 2;

/// Default maximum concurrent coalesced in-flight entries tracked by the resolver.
pub const DEFAULT_MAX_IN_FLIGHT_COALESCED: usize = 4096;

/// Default POSIX `ndots` threshold for search-domain expansion.
pub const DEFAULT_NDOTS: usize = 1;

/// Maximum number of configured search domains expanded in `resolve_with_search`.
pub const MAX_SEARCH_DOMAINS: usize = 16;

/// Default EDNS(0) UDP payload size advertised by the resolver (RFC 9715).
pub const DEFAULT_RESOLVER_UDP_PAYLOAD_SIZE: u16 = DEFAULT_UDP_PAYLOAD_SIZE;

/// Configuration governing upstream selection, retries, search domains, caching, and coalescing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverConfig {
    /// Ordered list of upstream DNS server addresses tried during failover.
    pub upstreams: Vec<SocketAddr>,
    /// Ordered list of search domains appended for relative names.
    pub search_domains: Vec<Name>,
    /// Dot-count threshold governing whether a relative name tries search domains first.
    pub ndots: usize,
    /// Per-attempt upstream timeout.
    pub timeout: Duration,
    /// Overall wall-clock timeout bounding failover, retries, and search-domain expansion.
    pub overall_timeout: Duration,
    /// Maximum UDP retries after a transient timeout per upstream.
    pub max_udp_retries: usize,
    /// Bounded positive, RFC 2308 negative, and RFC 9520 failure cache configuration.
    pub cache_config: CacheConfig,
    /// Coalesces concurrent identical cache misses within the same profile (requires `tokio`).
    pub coalesce_in_flight: bool,
    /// Maximum tracked coalesced in-flight entries before bypassing coalescing.
    pub max_in_flight: usize,
    /// Serves stale cached entries within `cache_config.max_stale_secs` when all upstreams fail.
    pub allow_stale_on_error: bool,
    /// Sets the EDNS(0) DNSSEC OK (`DO`) flag on outgoing queries.
    pub dnssec_ok: bool,
    /// Optional EDNS(0) UDP payload size advertised to upstreams.
    pub edns_udp_payload_size: Option<u16>,
    /// Enables RFC 0x20 mixed-case query name randomization and response checking.
    pub verify_0x20: bool,
    /// Retries remaining upstreams when an upstream returns `SERVFAIL`.
    pub failover_on_servfail: bool,
    /// Retries remaining upstreams when an upstream returns `REFUSED`.
    pub failover_on_refused: bool,
}

impl ResolverConfig {
    /// Creates a `ResolverConfig` with RFC 9715 defaults targeting `upstreams`.
    #[must_use]
    pub fn new(upstreams: Vec<SocketAddr>) -> Self {
        Self {
            upstreams,
            search_domains: Vec::new(),
            ndots: DEFAULT_NDOTS,
            timeout: DEFAULT_RESOLVER_TIMEOUT,
            overall_timeout: DEFAULT_OVERALL_RESOLVER_TIMEOUT,
            max_udp_retries: DEFAULT_MAX_UDP_RETRIES,
            cache_config: CacheConfig::default(),
            coalesce_in_flight: true,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT_COALESCED,
            allow_stale_on_error: false,
            dnssec_ok: false,
            edns_udp_payload_size: Some(DEFAULT_RESOLVER_UDP_PAYLOAD_SIZE),
            verify_0x20: false,
            failover_on_servfail: true,
            failover_on_refused: true,
        }
    }
}
