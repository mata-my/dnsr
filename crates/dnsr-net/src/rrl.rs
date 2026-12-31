//! Bounded per-subnet token-bucket Response Rate Limiting (RRL) with `SLIP` truncation.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Instant;

/// Default RRL sustained responses per second per subnet.
pub const DEFAULT_RRL_RPS: u32 = 20;

/// Default RRL token bucket burst size per subnet.
pub const DEFAULT_RRL_BURST: u32 = 40;

/// Default RRL IPv4 subnet prefix length.
pub const DEFAULT_RRL_IPV4_PREFIX: u8 = 24;

/// Default RRL IPv6 subnet prefix length.
pub const DEFAULT_RRL_IPV6_PREFIX: u8 = 56;

/// Default RRL `SLIP` ratio (`2` means every 2nd limited response emits `TC=1`).
pub const DEFAULT_RRL_SLIP: u32 = 2;

/// Default maximum number of tracked subnet buckets.
pub const DEFAULT_RRL_MAX_BUCKETS: usize = 65_536;

/// Configuration for per-subnet UDP Response Rate Limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RrlConfig {
    /// Enables response rate limiting when `true`.
    pub enabled: bool,
    /// Sustained permitted responses per second per masked client subnet.
    pub responses_per_second: u32,
    /// Maximum token burst accumulated per masked client subnet.
    pub burst: u32,
    /// IPv4 prefix length used for subnet aggregation (`0..=32`, default `24`).
    pub ipv4_prefix: u8,
    /// IPv6 prefix length used for subnet aggregation (`0..=128`, default `56`).
    pub ipv6_prefix: u8,
    /// Every Nth limited response slips `TC=1` to TCP (`0` drops all limited responses).
    pub slip: u32,
    /// Hard upper bound on simultaneously tracked subnet buckets.
    pub max_buckets: usize,
}

impl Default for RrlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            responses_per_second: DEFAULT_RRL_RPS,
            burst: DEFAULT_RRL_BURST,
            ipv4_prefix: DEFAULT_RRL_IPV4_PREFIX,
            ipv6_prefix: DEFAULT_RRL_IPV6_PREFIX,
            slip: DEFAULT_RRL_SLIP,
            max_buckets: DEFAULT_RRL_MAX_BUCKETS,
        }
    }
}

/// Rate-limit disposition returned for a candidate UDP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrlDecision {
    /// Send the full UDP response normally.
    Allow,
    /// Replace the UDP response with a minimal `TC=1` reply so the client retries over TCP.
    Slip,
    /// Drop the UDP response silently.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubnetKey {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl SubnetKey {
    fn from_ip(ip: IpAddr, v4_prefix: u8, v6_prefix: u8) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from_be_bytes(v4.octets()) & ipv4_mask(v4_prefix);
                Self::V4(Ipv4Addr::from_bits(bits).octets())
            }
            IpAddr::V6(v6) => {
                let bits = u128::from_be_bytes(v6.octets()) & ipv6_mask(v6_prefix);
                Self::V6(Ipv6Addr::from_bits(bits).octets())
            }
        }
    }
}

const fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        (!0u32) << (32 - prefix)
    }
}

const fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        (!0u128) << (128 - prefix)
    }
}

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    /// Token balance scaled by 1,000 (1,000 = 1 response token).
    tokens_milli: u64,
    last_refill_ms: u64,
    limited_count: u32,
}

#[derive(Debug)]
struct RrlInner {
    buckets: HashMap<SubnetKey, TokenBucket>,
    order: VecDeque<SubnetKey>,
}

/// Thread-safe, memory-bounded per-subnet token-bucket response rate limiter.
#[derive(Debug)]
pub struct ResponseRateLimiter {
    config: RrlConfig,
    epoch: Instant,
    inner: Mutex<RrlInner>,
}

impl ResponseRateLimiter {
    /// Constructs a new `ResponseRateLimiter` governed by `config`.
    #[must_use]
    pub fn new(config: RrlConfig) -> Self {
        Self {
            config,
            epoch: Instant::now(),
            inner: Mutex::new(RrlInner {
                buckets: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    /// Returns the active [`RrlConfig`].
    #[must_use]
    pub const fn config(&self) -> RrlConfig {
        self.config
    }

    /// Evaluates `client_ip` against the limiter using monotonic elapsed time.
    #[must_use]
    pub fn check(&self, client_ip: IpAddr) -> RrlDecision {
        if !self.config.enabled {
            return RrlDecision::Allow;
        }
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.check_at(client_ip, now_ms)
    }

    /// Evaluates `client_ip` at caller-supplied monotonic timestamp `now_ms` (deterministic).
    #[must_use]
    pub fn check_at(&self, client_ip: IpAddr, now_ms: u64) -> RrlDecision {
        if !self.config.enabled {
            return RrlDecision::Allow;
        }
        let max_buckets = self.config.max_buckets.max(1);
        let burst_milli = u64::from(self.config.burst.max(1)).saturating_mul(1_000);
        let rps = u64::from(self.config.responses_per_second);
        let key = SubnetKey::from_ip(client_ip, self.config.ipv4_prefix, self.config.ipv6_prefix);

        let mut inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        if !inner.buckets.contains_key(&key) {
            while inner.buckets.len() >= max_buckets {
                if let Some(oldest) = inner.order.pop_front() {
                    let _ = inner.buckets.remove(&oldest);
                } else {
                    break;
                }
            }
            let _ = inner.buckets.insert(
                key,
                TokenBucket {
                    tokens_milli: burst_milli,
                    last_refill_ms: now_ms,
                    limited_count: 0,
                },
            );
            inner.order.push_back(key);
        }

        let Some(bucket) = inner.buckets.get_mut(&key) else {
            return RrlDecision::Allow;
        };
        let elapsed_ms = now_ms.saturating_sub(bucket.last_refill_ms);
        if elapsed_ms > 0 {
            let refill = elapsed_ms.saturating_mul(rps);
            bucket.tokens_milli = bucket.tokens_milli.saturating_add(refill).min(burst_milli);
            bucket.last_refill_ms = now_ms;
        }

        if bucket.tokens_milli >= 1_000 {
            bucket.tokens_milli = bucket.tokens_milli.saturating_sub(1_000);
            bucket.limited_count = 0;
            return RrlDecision::Allow;
        }

        bucket.limited_count = bucket.limited_count.wrapping_add(1);
        if self.config.slip > 0 && bucket.limited_count.is_multiple_of(self.config.slip) {
            RrlDecision::Slip
        } else {
            RrlDecision::Drop
        }
    }

    /// Returns the number of currently tracked subnet buckets.
    #[must_use]
    pub fn tracked_buckets(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .buckets
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rrl_limits_single_subnet_with_slip_and_isolates_other_subnets() {
        let limiter = ResponseRateLimiter::new(RrlConfig {
            enabled: true,
            responses_per_second: 10,
            burst: 2,
            ipv4_prefix: 24,
            ipv6_prefix: 56,
            slip: 2,
            max_buckets: 16,
        });
        let ip_a1: IpAddr = "198.51.100.1"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let ip_a2: IpAddr = "198.51.100.200"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let ip_b: IpAddr = "203.0.113.5"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // Burst of 2 allowed within same /24.
        assert_eq!(limiter.check_at(ip_a1, 0), RrlDecision::Allow);
        assert_eq!(limiter.check_at(ip_a2, 0), RrlDecision::Allow);

        // Next 4 responses alternate Drop/Slip (slip=2).
        assert_eq!(limiter.check_at(ip_a1, 0), RrlDecision::Drop);
        assert_eq!(limiter.check_at(ip_a2, 0), RrlDecision::Slip);
        assert_eq!(limiter.check_at(ip_a1, 0), RrlDecision::Drop);
        assert_eq!(limiter.check_at(ip_a2, 0), RrlDecision::Slip);

        // Different /24 stays fully allowed.
        assert_eq!(limiter.check_at(ip_b, 0), RrlDecision::Allow);
        assert_eq!(limiter.check_at(ip_b, 0), RrlDecision::Allow);

        // After 100ms at 10 rps, 1 token refills for subnet A.
        assert_eq!(limiter.check_at(ip_a1, 100), RrlDecision::Allow);
        assert_eq!(limiter.check_at(ip_a1, 100), RrlDecision::Drop);
    }

    #[test]
    fn rrl_enforces_max_buckets_bound_and_handles_slip_zero() {
        let limiter = ResponseRateLimiter::new(RrlConfig {
            enabled: true,
            responses_per_second: 1,
            burst: 1,
            ipv4_prefix: 32,
            ipv6_prefix: 128,
            slip: 0,
            max_buckets: 4,
        });
        for host in 1..=20u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, host));
            assert_eq!(limiter.check_at(ip, 0), RrlDecision::Allow);
            assert_eq!(limiter.check_at(ip, 0), RrlDecision::Drop);
            assert!(limiter.tracked_buckets() <= 4);
        }
    }
}
