//! Backend pools, health state machine, EWMA latency tracking, and routing policies.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use dnsr_net::TransportProtocol;

use crate::error::ProxyError;

/// Default consecutive failures required to mark a backend [`BackendState::Unhealthy`].
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Default consecutive successes required to restore a backend to [`BackendState::Healthy`].
pub const DEFAULT_RECOVERY_THRESHOLD: u32 = 2;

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
}

impl BackendConfig {
    /// Creates a `BackendConfig` with default health thresholds (`failure = 3`, `recovery = 2`).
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
    /// Excluded from routing until health checks recover.
    Unhealthy,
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
        if backends.is_empty() {
            return Err(ProxyError::InvalidConfig(
                "backend pool requires at least one backend",
            ));
        }
        let mut seen = HashSet::with_capacity(backends.len());
        let mut slots = Vec::with_capacity(backends.len());
        for cfg in backends {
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
    /// only when zero healthy candidates remain. Never selects `Unhealthy` or `Draining` nodes.
    #[must_use]
    pub fn select(&self, policy: RoutingPolicy, excluded: &[usize]) -> Option<usize> {
        let mut healthy = Vec::with_capacity(self.slots.len());
        let mut degraded = Vec::with_capacity(self.slots.len());

        for (idx, slot) in self.slots.iter().enumerate() {
            if excluded.contains(&idx) {
                continue;
            }
            let state = slot
                .health
                .read()
                .unwrap_or_else(|err| err.into_inner())
                .state;
            match state {
                BackendState::Healthy => healthy.push(idx),
                BackendState::Degraded => degraded.push(idx),
                BackendState::Unhealthy | BackendState::Draining => {}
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
        Ok(())
    }

    /// Records a health probe or request outcome for backend `id`.
    ///
    /// Never overrides [`BackendState::Draining`].
    pub fn record_health_result(&self, id: &str, ok: bool) {
        let Some(slot) = self.find_slot(id) else {
            return;
        };
        let mut guard = slot.health.write().unwrap_or_else(|err| err.into_inner());
        if guard.state == BackendState::Draining {
            return;
        }
        if ok {
            guard.consecutive_failures = 0;
            guard.consecutive_successes = guard.consecutive_successes.saturating_add(1);
            if guard.state != BackendState::Healthy
                && guard.consecutive_successes >= slot.config.recovery_threshold
            {
                guard.state = BackendState::Healthy;
            }
        } else {
            guard.consecutive_successes = 0;
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            if guard.consecutive_failures >= slot.config.failure_threshold {
                guard.state = BackendState::Unhealthy;
            } else if guard.state == BackendState::Healthy {
                guard.state = BackendState::Degraded;
            }
        }
    }

    /// Updates integer EWMA latency `(old * 3 + sample_us) / 4` for backend `id`.
    pub fn record_latency_us(&self, id: &str, sample_us: u64) {
        let Some(slot) = self.find_slot(id) else {
            return;
        };
        let mut current = slot.ewma_latency_us.load(Ordering::Relaxed);
        loop {
            let next = if current == 0 {
                sample_us
            } else {
                current.saturating_mul(3).saturating_add(sample_us) / 4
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
        let _ = slot.active_in_flight.fetch_add(1, Ordering::AcqRel);
        let _ = slot.total_requests.fetch_add(1, Ordering::Relaxed);
        Some(BackendGuard { slot })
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
}

impl Drop for BackendGuard<'_> {
    fn drop(&mut self) {
        let _ = self.slot.active_in_flight.fetch_sub(1, Ordering::AcqRel);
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
}
