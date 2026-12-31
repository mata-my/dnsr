//! Clock contract and deterministic [`VirtualClock`].

use std::sync::atomic::{AtomicU64, Ordering};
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

/// Thread-safe, deterministic virtual clock for reproducible TTL, DNSSEC, and timer tests.
#[derive(Debug)]
pub struct VirtualClock {
    monotonic_ms: AtomicU64,
    unix_secs: AtomicU64,
}

impl VirtualClock {
    /// Creates a virtual clock starting at `initial_unix_seconds` and monotonic `0 ms`.
    #[must_use]
    pub const fn new(initial_unix_seconds: u64) -> Self {
        Self {
            monotonic_ms: AtomicU64::new(0),
            unix_secs: AtomicU64::new(initial_unix_seconds),
        }
    }

    /// Advances both monotonic and wall-clock time by `delta`.
    pub fn advance(&self, delta: Duration) {
        let delta_ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
        saturating_fetch_add(&self.monotonic_ms, delta_ms);
        saturating_fetch_add(&self.unix_secs, delta.as_secs());
    }

    /// Adjusts wall-clock Unix time independently (simulating NTP clock step) while preserving
    /// monotonic progression.
    pub fn set_unix_seconds(&self, unix_seconds: u64) {
        self.unix_secs.store(unix_seconds, Ordering::SeqCst);
    }
}

fn saturating_fetch_add(atom: &AtomicU64, delta: u64) {
    let mut current = atom.load(Ordering::SeqCst);
    loop {
        let next = current.saturating_add(delta);
        match atom.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

impl Clock for VirtualClock {
    fn monotonic_millis(&self) -> u64 {
        self.monotonic_ms.load(Ordering::SeqCst)
    }

    fn unix_seconds(&self) -> u64 {
        self.unix_secs.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_clock_advances_deterministically_and_tolerates_wall_steps() {
        let clock = VirtualClock::new(1_700_000_000);
        assert_eq!(clock.monotonic_millis(), 0);
        assert_eq!(clock.unix_seconds(), 1_700_000_000);

        clock.advance(Duration::from_millis(1_500));
        assert_eq!(clock.monotonic_millis(), 1_500);
        assert_eq!(clock.unix_seconds(), 1_700_000_001);

        // Simulate backward wall-clock jump; monotonic stays untouched.
        clock.set_unix_seconds(1_699_999_000);
        assert_eq!(clock.monotonic_millis(), 1_500);
        assert_eq!(clock.unix_seconds(), 1_699_999_000);
    }
}
