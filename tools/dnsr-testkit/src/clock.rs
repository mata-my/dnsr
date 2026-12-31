//! Clock contract and deterministic [`VirtualClock`].

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Time source injected into DNS caches, DNSSEC validators, and transfer schedulers.
pub trait Clock: Send + Sync {
    /// Returns monotonic elapsed milliseconds since clock creation.
    fn monotonic_millis(&self) -> u64;

    /// Returns wall-clock time as whole seconds since the Unix epoch.
    fn unix_seconds(&self) -> u64;

    /// Returns monotonic elapsed time as a [`Duration`].
    fn monotonic_elapsed(&self) -> Duration {
        Duration::from_millis(self.monotonic_millis())
    }
}

/// Production wall-clock and monotonic implementation backed by `std::time`.
#[derive(Debug)]
pub struct SystemClock {
    origin: std::time::Instant,
}

impl SystemClock {
    /// Creates a new `SystemClock` anchored at `Instant::now()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn monotonic_millis(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn unix_seconds(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

#[derive(Debug, Clone, Copy)]
struct ClockState {
    monotonic_ms: u64,
    unix_ms: u64,
}

/// Thread-safe, deterministic virtual clock for reproducible TTL, DNSSEC, and timer tests.
///
/// Tracks monotonic and wall-clock time together at millisecond precision so repeated
/// sub-second advances accumulate cleanly and readers never observe torn timestamps.
#[derive(Debug)]
pub struct VirtualClock {
    state: Mutex<ClockState>,
}

impl VirtualClock {
    /// Creates a virtual clock starting at `initial_unix_seconds` and monotonic `0 ms`.
    #[must_use]
    pub const fn new(initial_unix_seconds: u64) -> Self {
        Self {
            state: Mutex::new(ClockState {
                monotonic_ms: 0,
                unix_ms: initial_unix_seconds.saturating_mul(1_000),
            }),
        }
    }

    /// Advances both monotonic and wall-clock time by `delta`.
    pub fn advance(&self, delta: Duration) {
        let delta_ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.monotonic_ms = guard.monotonic_ms.saturating_add(delta_ms);
        guard.unix_ms = guard.unix_ms.saturating_add(delta_ms);
    }

    /// Adjusts wall-clock Unix time independently (simulating an NTP clock step) while preserving
    /// monotonic progression.
    pub fn set_unix_seconds(&self, unix_seconds: u64) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.unix_ms = unix_seconds.saturating_mul(1_000);
    }
}

impl Clock for VirtualClock {
    fn monotonic_millis(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .monotonic_ms
    }

    fn unix_seconds(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unix_ms
            / 1_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_clock_accumulates_subsecond_advances_and_tolerates_wall_steps() {
        let clock = VirtualClock::new(1_700_000_000);
        assert_eq!(clock.monotonic_millis(), 0);
        assert_eq!(clock.unix_seconds(), 1_700_000_000);

        clock.advance(Duration::from_millis(500));
        assert_eq!(clock.monotonic_millis(), 500);
        assert_eq!(clock.unix_seconds(), 1_700_000_000);

        clock.advance(Duration::from_millis(500));
        assert_eq!(clock.monotonic_millis(), 1_000);
        assert_eq!(clock.unix_seconds(), 1_700_000_001);

        // Simulate backward wall-clock jump; monotonic stays untouched.
        clock.set_unix_seconds(1_699_999_000);
        assert_eq!(clock.monotonic_millis(), 1_000);
        assert_eq!(clock.unix_seconds(), 1_699_999_000);
    }
}
