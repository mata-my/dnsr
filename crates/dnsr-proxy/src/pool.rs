//! Backend pools, health state machine, EWMA latency tracking, and routing policies.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dnsr_net::TransportProtocol;

use crate::error::ProxyError;

/// Upper bound applied to individual EWMA latency samples (5 seconds in microseconds).
pub const MAX_EWMA_SAMPLE_US: u64 = 5_000_000;

/// Returns `true` when `ip` falls in a loopback, private, link-local, CGNAT, NAT64, transition,
/// multicast, or reserved range that should be blocked when `allow_private_backends == false`.
const fn is_disallowed_backend_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            a == 0
                || a == 10
                || (a == 100 && (b & 0xc0) == 64)
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (b & 0xf0) == 16)
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 168)
                || (a == 198 && (b & 0xfe) == 18)
                || (a & 0xf0) == 224
                || (a & 0xf0) == 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_backend_ip(IpAddr::V4(mapped));
            }
            let s = v6.octets();
            v6.is_unspecified()
                || v6.is_loopback()
                || (s[0] == 0
                    && s[1] == 0
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0
                    && s[6] == 0
                    && s[7] == 0
                    && s[8] == 0
                    && s[9] == 0
                    && s[10] == 0
                    && s[11] == 0)
                || (s[0] == 0x00
                    && s[1] == 0x64
                    && s[2] == 0xff
                    && s[3] == 0x9b
                    && s[4] == 0
                    && s[5] == 0
                    && s[6] == 0
                    && s[7] == 0
                    && s[8] == 0
                    && s[9] == 0
                    && s[10] == 0
                    && s[11] == 0)
                || (s[0] == 0x00
                    && s[1] == 0x64
                    && s[2] == 0xff
                    && s[3] == 0x9b
                    && s[4] == 0x00
                    && s[5] == 0x01)
                || (s[0] == 0x20 && s[1] == 0x01 && s[2] == 0x00 && s[3] == 0x00)
                || (s[0] == 0x20 && s[1] == 0x02)
                || (s[0] & 0xfe) == 0xfc
                || (s[0] == 0xfe && (s[1] & 0xc0) == 0x80)
                || s[0] == 0xff
        }
    }
}

/// Default consecutive failures required to mark a backend [`BackendState::Unhealthy`].
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Default consecutive successes required to restore a backend to [`BackendState::Healthy`].
pub const DEFAULT_RECOVERY_THRESHOLD: u32 = 2;

/// Default cooldown before an [`BackendState::Unhealthy`] backend enters [`BackendState::HalfOpen`].
pub const DEFAULT_UNHEALTHY_COOLDOWN: Duration = Duration::from_secs(30);

/// Static configuration for one upstream backend node in a [`BackendPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendConfig {
    /// Unique identifier for this backend.
    pub id: String,
    /// Upstream socket address.
    pub addr: SocketAddr,
    /// Positive scheduling weight used by [`RoutingPolicy::Weighted`].
    pub weight: u32,
    /// Upstream transport protocol.
    pub protocol: TransportProtocol,
    /// Consecutive failures before transitioning to [`BackendState::Unhealthy`].
    pub failure_threshold: u32,
    /// Consecutive successes before recovering to [`BackendState::Healthy`].
    pub recovery_threshold: u32,
    /// Cooldown duration before an [`BackendState::Unhealthy`] backend allows one probe.
    pub unhealthy_cooldown: Duration,
}

impl BackendConfig {
    /// Creates a `BackendConfig` with default health thresholds (`failure = 3`, `recovery = 2`,
    /// `cooldown = 30s`).
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        addr: SocketAddr,
        weight: u32,
        protocol: TransportProtocol,
    ) -> Self {
        Self {
            id: id.into(),
            addr,
            weight,
            protocol,
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            recovery_threshold: DEFAULT_RECOVERY_THRESHOLD,
            unhealthy_cooldown: DEFAULT_UNHEALTHY_COOLDOWN,
        }
    }
}

/// Operational health state of a backend node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendState {
    /// Fully eligible for traffic.
    Healthy,
    /// Eligible only when zero [`Self::Healthy`] backends are available.
    Degraded,
    /// Excluded from routing until cooldown elapses or health checks recover.
    Unhealthy,
    /// Cooldown elapsed and a single recovery probe request is permitted in flight.
    HalfOpen,
    /// Excluded from new traffic while existing in-flight exchanges finish.
    Draining,
}

/// Backend selection policy applied by [`BackendPool::select`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RoutingPolicy {
    /// Cycles evenly across eligible backends.
    #[default]
    RoundRobin,
    /// Distributes traffic proportionally to [`BackendConfig::weight`].
    Weighted,
    /// Picks the eligible backend with the fewest active in-flight queries.
    LeastOutstanding,
    /// Picks the eligible backend with the lowest integer EWMA latency.
    LowestLatency,
}

/// Point-in-time telemetry snapshot for one backend node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendStatsSnapshot {
    /// Backend identifier.
    pub id: String,
    /// Backend socket address.
    pub addr: SocketAddr,
    /// Current operational health state.
    pub state: BackendState,
    /// Configured routing weight.
    pub weight: u32,
    /// Current active in-flight exchanges.
    pub active_in_flight: usize,
    /// Total requests dispatched to this backend.
    pub total_requests: u64,
    /// Total failed exchanges recorded on this backend.
    pub total_errors: u64,
    /// Exponentially weighted moving average latency in microseconds (`(old * 3 + sample) / 4`).
    pub ewma_latency_us: u64,
}

#[derive(Debug)]
struct HealthState {
    state: BackendState,
    consecutive_failures: u32,
    consecutive_successes: u32,
    unhealthy_since: Option<Instant>,
    probe_in_flight: bool,
}

#[derive(Debug)]
struct BackendSlot {
    config: BackendConfig,
    health: RwLock<HealthState>,
    active_in_flight: AtomicUsize,
    total_requests: AtomicU64,
    total_errors: AtomicU64,
    ewma_latency_us: AtomicU64,
}

/// Thread-safe upstream backend pool with lock-free counters and poison-safe health transitions.
#[derive(Debug)]
pub struct BackendPool {
    slots: Vec<BackendSlot>,
    rr_cursor: AtomicU64,
}

impl BackendPool {
    /// Validates `backends` and constructs a new `BackendPool` with all nodes [`BackendState::Healthy`].
    pub fn new(backends: Vec<BackendConfig>) -> Result<Self, ProxyError> {
        Self::new_with_address_policy(backends, true)
    }

    /// Validates `backends` against an explicit address policy and constructs a [`BackendPool`].
    ///
    /// When `allow_private_backends` is `false`, rejects loopback, RFC 1918, link-local, CGNAT,
    /// metadata, ULA, NAT64, transition, multicast, and reserved backend IP addresses.
    pub fn new_with_address_policy(
        backends: Vec<BackendConfig>,
        allow_private_backends: bool,
    ) -> Result<Self, ProxyError> {
        if backends.is_empty() {
            return Err(ProxyError::InvalidConfig(
                "backend pool requires at least one backend",
            ));
        }
        let mut seen = HashSet::with_capacity(backends.len());
        let mut slots = Vec::with_capacity(backends.len());
        for cfg in backends {
            if !allow_private_backends && is_disallowed_backend_ip(cfg.addr.ip()) {
                return Err(ProxyError::InvalidConfig(
                    "backend address falls in disallowed private/reserved range",
                ));
            }
            if cfg.weight == 0 {
                return Err(ProxyError::InvalidConfig(
                    "backend weight must be greater than zero",
                ));
            }
            if cfg.failure_threshold == 0 || cfg.recovery_threshold == 0 {
                return Err(ProxyError::InvalidConfig(
                    "backend health thresholds must be greater than zero",
                ));
            }
            if !seen.insert(cfg.id.clone()) {
                return Err(ProxyError::InvalidConfig(
                    "backend pool contains duplicate backend id",
                ));
            }
            slots.push(BackendSlot {
                config: cfg,
                health: RwLock::new(HealthState {
                    state: BackendState::Healthy,
                    consecutive_failures: 0,
                    consecutive_successes: 0,
                    unhealthy_since: None,
                    probe_in_flight: false,
                }),
                active_in_flight: AtomicUsize::new(0),
                total_requests: AtomicU64::new(0),
                total_errors: AtomicU64::new(0),
                ewma_latency_us: AtomicU64::new(0),
            });
        }

        Ok(Self {
            slots,
            rr_cursor: AtomicU64::new(0),
        })
    }

    /// Selects an eligible backend index according to `policy`, skipping `excluded` indices.
    ///
    /// Prefers [`BackendState::Healthy`] backends and falls back to [`BackendState::Degraded`]
    /// only when zero healthy candidates remain. Once an [`BackendState::Unhealthy`] backend's
    /// cooldown elapses, permits at most one [`BackendState::HalfOpen`] probe request.
    #[must_use]
    pub fn select(&self, policy: RoutingPolicy, excluded: &[usize]) -> Option<usize> {
        self.select_at(policy, excluded, Instant::now())
    }

    /// Selects an eligible backend at caller-supplied timestamp `now` (deterministic recovery).
    #[must_use]
    pub fn select_at(
        &self,
        policy: RoutingPolicy,
        excluded: &[usize],
        now: Instant,
    ) -> Option<usize> {
        let mut healthy = Vec::with_capacity(self.slots.len());
        let mut degraded = Vec::with_capacity(self.slots.len());

        for (idx, slot) in self.slots.iter().enumerate() {
            if excluded.contains(&idx) {
                continue;
            }
            let state = {
                let guard = slot.health.read().unwrap_or_else(|err| err.into_inner());
                guard.state
            };
            match state {
                BackendState::Healthy => healthy.push(idx),
                BackendState::Degraded => degraded.push(idx),
                BackendState::Unhealthy => {
                    let mut guard = slot.health.write().unwrap_or_else(|err| err.into_inner());
                    if guard.state == BackendState::Unhealthy
                        && !guard.probe_in_flight
                        && guard.unhealthy_since.is_some_and(|t| {
                            now.saturating_duration_since(t) >= slot.config.unhealthy_cooldown
                        })
                    {
                        guard.state = BackendState::HalfOpen;
                        guard.probe_in_flight = true;
                        return Some(idx);
                    }
                }
                BackendState::HalfOpen | BackendState::Draining => {}
            }
        }

        let candidates = if !healthy.is_empty() {
            &healthy
        } else if !degraded.is_empty() {
            &degraded
        } else {
            return None;
        };

        let cursor = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
        match policy {
            RoutingPolicy::RoundRobin => {
                let pick = usize::try_from(cursor % u64::try_from(candidates.len()).unwrap_or(1))
                    .unwrap_or(0);
                candidates.get(pick).copied()
            }
            RoutingPolicy::Weighted => {
                let total_weight: u64 = candidates
                    .iter()
                    .filter_map(|&idx| self.slots.get(idx))
                    .map(|slot| u64::from(slot.config.weight))
                    .sum();
                if total_weight == 0 {
                    return candidates.first().copied();
                }
                let mut target = cursor % total_weight;
                for &idx in candidates {
                    let Some(slot) = self.slots.get(idx) else {
                        continue;
                    };
                    let weight = u64::from(slot.config.weight);
                    if target < weight {
                        return Some(idx);
                    }
                    target = target.saturating_sub(weight);
                }
                candidates.last().copied()
            }
            RoutingPolicy::LeastOutstanding => {
                let mut best_idx: Option<usize> = None;
                let mut best_count = usize::MAX;
                let len = candidates.len();
                let start = usize::try_from(cursor % u64::try_from(len).unwrap_or(1)).unwrap_or(0);
                for offset in 0..len {
                    let pos = (start.saturating_add(offset)) % len;
                    let Some(&idx) = candidates.get(pos) else {
                        continue;
                    };
                    let Some(slot) = self.slots.get(idx) else {
                        continue;
                    };
                    let active = slot.active_in_flight.load(Ordering::Relaxed);
                    if active < best_count {
                        best_count = active;
                        best_idx = Some(idx);
                    }
                }
                best_idx
            }
            RoutingPolicy::LowestLatency => {
                let mut best_idx: Option<usize> = None;
                let mut best_latency = u64::MAX;
                let len = candidates.len();
                let start = usize::try_from(cursor % u64::try_from(len).unwrap_or(1)).unwrap_or(0);
                for offset in 0..len {
                    let pos = (start.saturating_add(offset)) % len;
                    let Some(&idx) = candidates.get(pos) else {
                        continue;
                    };
                    let Some(slot) = self.slots.get(idx) else {
                        continue;
                    };
                    let ewma = slot.ewma_latency_us.load(Ordering::Relaxed);
                    if ewma < best_latency {
                        best_latency = ewma;
                        best_idx = Some(idx);
                    }
                }
                best_idx
            }
        }
    }

    /// Marks backend `id` as [`BackendState::Draining`] so new requests bypass it while active
    /// exchanges finish cleanly.
    pub fn drain_backend(&self, id: &str) -> Result<(), ProxyError> {
        self.set_backend_state(id, BackendState::Draining)
    }

    /// Explicitly sets the operational state for backend `id`.
    pub fn set_backend_state(&self, id: &str, state: BackendState) -> Result<(), ProxyError> {
        let Some(slot) = self.find_slot(id) else {
            return Err(ProxyError::BackendNotFound(id.to_owned()));
        };
        let mut guard = slot.health.write().unwrap_or_else(|err| err.into_inner());
        guard.state = state;
        guard.consecutive_failures = 0;
        guard.consecutive_successes = 0;
        guard.probe_in_flight = false;
        guard.unhealthy_since = if state == BackendState::Unhealthy {
            Some(Instant::now())
        } else {
            None
        };
        Ok(())
    }

    /// Records a health probe or request outcome for backend `id`.
    ///
    /// Never overrides [`BackendState::Draining`].
    pub fn record_health_result(&self, id: &str, ok: bool) {
        self.record_health_result_at(id, ok, Instant::now());
    }

    /// Records a health probe or request outcome at caller-supplied timestamp `now`.
    ///
    /// On [`BackendState::HalfOpen`], a single success restores [`BackendState::Healthy`] while a
    /// failure returns the backend to [`BackendState::Unhealthy`] and resets the cooldown timer.
    /// Never overrides [`BackendState::Draining`].
    pub fn record_health_result_at(&self, id: &str, ok: bool, now: Instant) {
        let Some(slot) = self.find_slot(id) else {
            return;
        };
        let mut guard = slot.health.write().unwrap_or_else(|err| err.into_inner());
        if guard.state == BackendState::Draining {
            return;
        }
        if guard.state == BackendState::HalfOpen {
            guard.probe_in_flight = false;
            if ok {
                guard.state = BackendState::Healthy;
                guard.consecutive_failures = 0;
                guard.consecutive_successes = slot.config.recovery_threshold;
                guard.unhealthy_since = None;
            } else {
                guard.state = BackendState::Unhealthy;
                guard.consecutive_successes = 0;
                guard.consecutive_failures = slot.config.failure_threshold;
                guard.unhealthy_since = Some(now);
            }
            return;
        }
        if ok {
            guard.consecutive_failures = 0;
            guard.consecutive_successes = guard.consecutive_successes.saturating_add(1);
            if guard.state != BackendState::Healthy
                && guard.consecutive_successes >= slot.config.recovery_threshold
            {
                guard.state = BackendState::Healthy;
                guard.unhealthy_since = None;
                guard.probe_in_flight = false;
            }
        } else {
            guard.consecutive_successes = 0;
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            if guard.consecutive_failures >= slot.config.failure_threshold {
                guard.state = BackendState::Unhealthy;
                guard.unhealthy_since = Some(now);
                guard.probe_in_flight = false;
            } else if guard.state == BackendState::Healthy {
                guard.state = BackendState::Degraded;
            }
        }
    }

    /// Updates integer EWMA latency `(old * 3 + clamped_sample_us) / 4` for backend `id`.
    ///
    /// Clamps outlier samples to [`MAX_EWMA_SAMPLE_US`] (5 seconds) so a single stall cannot skew
    /// `LowestLatency` routing indefinitely.
    pub fn record_latency_us(&self, id: &str, sample_us: u64) {
        let Some(slot) = self.find_slot(id) else {
            return;
        };
        let clamped = sample_us.min(MAX_EWMA_SAMPLE_US);
        let mut current = slot.ewma_latency_us.load(Ordering::Relaxed);
        loop {
            let next = if current == 0 {
                clamped
            } else {
                current.saturating_mul(3).saturating_add(clamped) / 4
            };
            match slot.ewma_latency_us.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }

    /// Captures telemetry snapshots across all backends in declaration order.
    #[must_use]
    pub fn snapshots(&self) -> Vec<BackendStatsSnapshot> {
        self.slots
            .iter()
            .map(|slot| BackendStatsSnapshot {
                id: slot.config.id.clone(),
                addr: slot.config.addr,
                state: slot
                    .health
                    .read()
                    .unwrap_or_else(|err| err.into_inner())
                    .state,
                weight: slot.config.weight,
                active_in_flight: slot.active_in_flight.load(Ordering::Relaxed),
                total_requests: slot.total_requests.load(Ordering::Relaxed),
                total_errors: slot.total_errors.load(Ordering::Relaxed),
                ewma_latency_us: slot.ewma_latency_us.load(Ordering::Relaxed),
            })
            .collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    pub(crate) fn backend_meta(&self, idx: usize) -> Option<(&str, SocketAddr, TransportProtocol)> {
        self.slots
            .get(idx)
            .map(|s| (s.config.id.as_str(), s.config.addr, s.config.protocol))
    }

    pub(crate) fn begin_request(&self, idx: usize) -> Option<BackendGuard<'_>> {
        let slot = self.slots.get(idx)?;
        let is_probe = {
            let guard = slot.health.read().unwrap_or_else(|err| err.into_inner());
            guard.state == BackendState::HalfOpen && guard.probe_in_flight
        };
        let _ = slot.active_in_flight.fetch_add(1, Ordering::AcqRel);
        let _ = slot.total_requests.fetch_add(1, Ordering::Relaxed);
        Some(BackendGuard {
            slot,
            is_probe,
            outcome_recorded: false,
        })
    }

    pub(crate) fn record_error(&self, idx: usize) {
        if let Some(slot) = self.slots.get(idx) {
            let _ = slot.total_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn find_slot(&self, id: &str) -> Option<&BackendSlot> {
        self.slots.iter().find(|s| s.config.id == id)
    }
}

pub(crate) struct BackendGuard<'a> {
    slot: &'a BackendSlot,
    is_probe: bool,
    outcome_recorded: bool,
}

impl BackendGuard<'_> {
    pub(crate) const fn mark_recorded(&mut self) {
        self.outcome_recorded = true;
    }
}

impl Drop for BackendGuard<'_> {
    fn drop(&mut self) {
        let _ = self.slot.active_in_flight.fetch_sub(1, Ordering::AcqRel);
        if self.is_probe && !self.outcome_recorded {
            let mut guard = self
                .slot
                .health
                .write()
                .unwrap_or_else(|err| err.into_inner());
            if guard.state == BackendState::HalfOpen {
                guard.state = BackendState::Unhealthy;
                guard.probe_in_flight = false;
                guard.consecutive_successes = 0;
                guard.consecutive_failures = self.slot.config.failure_threshold;
                guard.unhealthy_since = Some(Instant::now());
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn cfg(id: &str, port: u16, weight: u32) -> BackendConfig {
        BackendConfig::new(
            id,
            SocketAddr::new("192.0.2.1".parse().unwrap(), port),
            weight,
            TransportProtocol::Udp,
        )
    }

    #[test]
    fn validates_pool_config() {
        assert!(BackendPool::new(Vec::new()).is_err());
        assert!(BackendPool::new(vec![cfg("a", 53, 0)]).is_err());
        assert!(BackendPool::new(vec![cfg("dup", 53, 1), cfg("dup", 54, 1)]).is_err());
    }

    #[test]
    fn routing_policies_round_robin_weighted_least_and_latency() {
        let pool = BackendPool::new(vec![cfg("b0", 53, 3), cfg("b1", 54, 1)]).unwrap();

        // RoundRobin alternates evenly.
        assert_eq!(pool.select(RoutingPolicy::RoundRobin, &[]), Some(0));
        assert_eq!(pool.select(RoutingPolicy::RoundRobin, &[]), Some(1));

        // Weighted yields exact 3:1 ratio over 4 selections.
        let mut counts = [0usize; 2];
        for _ in 0..4 {
            let idx = pool.select(RoutingPolicy::Weighted, &[]).unwrap();
            counts[idx] += 1;
        }
        assert_eq!(counts, [3, 1]);

        // LeastOutstanding avoids busy backend.
        let _guard0 = pool.begin_request(0).unwrap();
        assert_eq!(pool.select(RoutingPolicy::LeastOutstanding, &[]), Some(1));
        drop(_guard0);

        // LowestLatency prefers lower EWMA backend.
        pool.record_latency_us("b0", 500);
        pool.record_latency_us("b1", 50);
        assert_eq!(pool.select(RoutingPolicy::LowestLatency, &[]), Some(1));
    }

    #[test]
    fn health_transitions_and_draining_preserved() {
        let pool = BackendPool::new(vec![cfg("b0", 53, 1), cfg("b1", 54, 1)]).unwrap();

        // 1 failure -> Degraded (still skipped while b1 is Healthy).
        pool.record_health_result("b0", false);
        assert_eq!(pool.snapshots()[0].state, BackendState::Degraded);
        assert_eq!(pool.select(RoutingPolicy::RoundRobin, &[]), Some(1));

        // 3 consecutive failures -> Unhealthy.
        pool.record_health_result("b0", false);
        pool.record_health_result("b0", false);
        assert_eq!(pool.snapshots()[0].state, BackendState::Unhealthy);

        // 2 consecutive successes -> Healthy.
        pool.record_health_result("b0", true);
        assert_eq!(pool.snapshots()[0].state, BackendState::Unhealthy);
        pool.record_health_result("b0", true);
        assert_eq!(pool.snapshots()[0].state, BackendState::Healthy);

        // Draining stops routing and is never overridden by health probes.
        pool.drain_backend("b0").unwrap();
        pool.record_health_result("b0", true);
        pool.record_health_result("b0", true);
        assert_eq!(pool.snapshots()[0].state, BackendState::Draining);
        assert_eq!(pool.select(RoutingPolicy::RoundRobin, &[]), Some(1));
        assert!(matches!(
            pool.drain_backend("missing"),
            Err(ProxyError::BackendNotFound(_))
        ));
    }

    #[test]
    fn half_open_cooldown_single_probe_reset_and_recovery() {
        let mut b0 = cfg("b0", 53, 1);
        b0.failure_threshold = 2;
        b0.unhealthy_cooldown = Duration::from_secs(10);
        let pool = BackendPool::new(vec![b0]).unwrap();
        let t0 = Instant::now();

        // Healthy -> Unhealthy at t0.
        pool.record_health_result_at("b0", false, t0);
        pool.record_health_result_at("b0", false, t0);
        assert_eq!(pool.snapshots()[0].state, BackendState::Unhealthy);

        // Before cooldown elapses: no probe selected.
        assert_eq!(
            pool.select_at(RoutingPolicy::RoundRobin, &[], t0 + Duration::from_secs(9)),
            None
        );

        // After cooldown elapses: exactly one HalfOpen probe is selected.
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(pool.select_at(RoutingPolicy::RoundRobin, &[], t1), Some(0));
        assert_eq!(pool.snapshots()[0].state, BackendState::HalfOpen);
        assert_eq!(pool.select_at(RoutingPolicy::RoundRobin, &[], t1), None);

        // Probe failure resets cooldown back to Unhealthy.
        pool.record_health_result_at("b0", false, t1);
        assert_eq!(pool.snapshots()[0].state, BackendState::Unhealthy);
        assert_eq!(
            pool.select_at(RoutingPolicy::RoundRobin, &[], t1 + Duration::from_secs(9)),
            None
        );

        // Next cooldown elapses -> HalfOpen probe succeeds -> Healthy.
        let t2 = t1 + Duration::from_secs(10);
        assert_eq!(pool.select_at(RoutingPolicy::RoundRobin, &[], t2), Some(0));
        assert_eq!(pool.snapshots()[0].state, BackendState::HalfOpen);
        pool.record_health_result_at("b0", true, t2);
        assert_eq!(pool.snapshots()[0].state, BackendState::Healthy);
        assert_eq!(pool.select_at(RoutingPolicy::RoundRobin, &[], t2), Some(0));
    }
}
