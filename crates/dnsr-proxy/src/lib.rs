//! Runtime-independent DNS traffic proxy (`L6`) providing backend pools, routing policies
//! (`RoundRobin`, `Weighted`, `LeastOutstanding`, `LowestLatency`), health transitions, bounded
//! admission quotas, graceful draining, and RAII in-flight accounting.

pub mod error;
pub mod pool;
pub mod proxy;

pub use error::ProxyError;
pub use pool::{
    BackendConfig, BackendPool, BackendState, BackendStatsSnapshot, DEFAULT_FAILURE_THRESHOLD,
    DEFAULT_RECOVERY_THRESHOLD, MAX_EWMA_SAMPLE_US, RoutingPolicy,
};
pub use proxy::{
    DEFAULT_MAX_FAILOVER_ATTEMPTS, DEFAULT_PROXY_MAX_IN_FLIGHT,
    DEFAULT_PROXY_MAX_INFLIGHT_PER_CLIENT, DEFAULT_PROXY_OVERALL_TIMEOUT, DEFAULT_PROXY_TIMEOUT,
    DnsProxy, ProxyConfig, ProxyResponse,
};
