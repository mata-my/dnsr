//! Root hints and configuration parameters for [`crate::IterativeRecursor`].

use std::net::IpAddr;
use std::time::Duration;

use dnsr_cache::CacheConfig;
use dnsr_dnssec::TrustAnchorStore;
use dnsr_proto::Name;

/// Default total outgoing query budget per resolution.
pub const DEFAULT_MAX_QUERIES: usize = 32;

/// Default maximum `CNAME` chain hops per resolution.
pub const DEFAULT_MAX_CNAME_DEPTH: usize = 8;

/// Default maximum delegation referral hops per resolution.
pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 16;

/// Default per-hop upstream query timeout.
pub const DEFAULT_RECURSOR_TIMEOUT: Duration = Duration::from_secs(5);

/// Default overall wall-clock deadline across an entire iterative resolution.
pub const DEFAULT_OVERALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Single root nameserver hint pairing its domain name with bootstrap IP addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootHint {
    /// Root nameserver hostname (for example `a.root-servers.net.`).
    pub name: Name,
    /// IPv4 and/or IPv6 bootstrap addresses.
    pub addrs: Vec<IpAddr>,
}

impl RootHint {
    /// Creates a new `RootHint`.
    #[must_use]
    pub const fn new(name: Name, addrs: Vec<IpAddr>) -> Self {
        Self { name, addrs }
    }
}

/// Collection of bootstrap root nameserver hints.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RootHints {
    /// Ordered list of root nameserver entries.
    pub servers: Vec<RootHint>,
}

impl RootHints {
    /// Creates a `RootHints` list from caller-supplied root server entries.
    #[must_use]
    pub const fn new(servers: Vec<RootHint>) -> Self {
        Self { servers }
    }

    /// Returns `true` when no bootstrap addresses are available.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.servers.iter().all(|hint| hint.addrs.is_empty())
    }

    /// Collects all bootstrap IP addresses in order.
    #[must_use]
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.servers
            .iter()
            .flat_map(|hint| hint.addrs.iter().copied())
            .collect()
    }
}

/// Configuration controlling iterative resolution budgets, RFC 9156 minimisation, caching, and
/// DNSSEC validation.
#[derive(Debug, Clone)]
pub struct RecursorConfig {
    /// Bootstrap root server hints.
    pub root_hints: RootHints,
    /// Maximum outgoing queries allowed per resolution (including sub-queries).
    pub max_queries: usize,
    /// Maximum `CNAME` hops followed during a resolution.
    pub max_cname_depth: usize,
    /// Maximum delegation referral hops followed during a resolution.
    pub max_delegation_depth: usize,
    /// Enables RFC 9156 QNAME minimisation when querying ancestor servers.
    pub qname_minimisation: bool,
    /// When `true`, strict RFC 9156 mode falls back to full QNAME only on `NXDOMAIN`/`FORMERR`,
    /// avoiding full QNAME disclosure on `SERVFAIL`/`REFUSED`.
    pub strict_qname_minimisation: bool,
    /// Enables RFC 4035 DNSSEC validation against `trust_anchors`.
    pub validate_dnssec: bool,
    /// Enables optional `0x20` ASCII case randomization on outbound query names, requiring exact
    /// case-sensitive echo in responses.
    pub enable_0x20: bool,
    /// Allows outbound queries to loopback, private, link-local, metadata, and reserved IPs.
    /// Defaults to `false` (fail-closed SSRF protection).
    pub allow_private_egress: bool,
    /// Configured DNSSEC trust anchors.
    pub trust_anchors: TrustAnchorStore,
    /// Per-hop exchange deadline.
    pub timeout: Duration,
    /// Shared overall deadline across all hops and retries in one resolution.
    pub overall_timeout: Duration,
    /// Bounded cache configuration used for positive, negative, and failure entries.
    pub cache_config: CacheConfig,
}

impl RecursorConfig {
    /// Creates a `RecursorConfig` with safe defaults seeded from `root_hints`.
    #[must_use]
    pub fn new(root_hints: RootHints) -> Self {
        Self {
            root_hints,
            max_queries: DEFAULT_MAX_QUERIES,
            max_cname_depth: DEFAULT_MAX_CNAME_DEPTH,
            max_delegation_depth: DEFAULT_MAX_DELEGATION_DEPTH,
            qname_minimisation: true,
            strict_qname_minimisation: false,
            validate_dnssec: false,
            enable_0x20: false,
            allow_private_egress: false,
            trust_anchors: TrustAnchorStore::new(),
            timeout: DEFAULT_RECURSOR_TIMEOUT,
            overall_timeout: DEFAULT_OVERALL_TIMEOUT,
            cache_config: CacheConfig::default(),
        }
    }
}
