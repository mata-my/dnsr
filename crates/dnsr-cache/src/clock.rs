//! Deterministic and monotonic clock abstractions for cache expiration and TTL tracking.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Monotonic millisecond clock powering [`crate::DnsCache`] expiration and TTL decrementing.
///
/// Implementations must never move backward.
pub trait CacheClock: Send + Sync {
    /// Returns the current monotonic timestamp in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Thread-safe manually controlled clock for deterministic unit and simulation tests.
#[derive(Debug, Default)]
pub struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    /// Creates a `ManualClock` initialized at `initial_ms`.
    #[must_use]
    pub const fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    /// Advances the clock by `delta_ms` milliseconds with saturation and returns the new value.
    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        let mut current = self.now_ms.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(delta_ms);
            match self.now_ms.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    /// Advances the clock by `delta_secs` seconds with saturation and returns the new value in ms.
    pub fn advance_secs(&self, delta_secs: u64) -> u64 {
        self.advance_ms(delta_secs.saturating_mul(1_000))
    }

    /// Sets the clock directly to `value_ms`.
    pub fn set_ms(&self, value_ms: u64) {
        self.now_ms.store(value_ms, Ordering::Release);
    }
}

impl CacheClock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::Acquire)
    }
}

/// Production monotonic clock anchored to an initial [`Instant`] (never reads wall-clock time).
#[derive(Debug)]
pub struct MonotonicSystemClock {
    origin: Instant,
}

impl MonotonicSystemClock {
    /// Creates a new monotonic clock anchored at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for MonotonicSystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl CacheClock for MonotonicSystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}
