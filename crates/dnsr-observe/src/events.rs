//! Bounded operational event queue that drops excess events instead of growing unboundedly.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::metrics::MetricsRegistry;

/// Severity level for an [`OperationalEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventLevel {
    /// Informational lifecycle event.
    Info,
    /// Non-fatal anomaly or degradation.
    Warn,
    /// Fatal or action-required error condition.
    Error,
}

impl fmt::Display for EventLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => f.write_str("info"),
            Self::Warn => f.write_str("warn"),
            Self::Error => f.write_str("error"),
        }
    }
}

/// Structured operational event (excludes raw query domains and secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalEvent {
    /// Caller-supplied event timestamp in Unix epoch seconds.
    pub timestamp_epoch_secs: u64,
    /// Event severity level.
    pub level: EventLevel,
    /// Static subsystem category (e.g. `"reload"`, `"listener"`).
    pub category: &'static str,
    /// Concise human-readable event summary.
    pub message: String,
}

/// Thread-safe FIFO operational event queue with a strict maximum capacity.
///
/// When full, new events are dropped and counted rather than blocking callers or allocating
/// unbounded memory.
#[derive(Debug)]
pub struct BoundedEventQueue {
    capacity: usize,
    queue: Mutex<VecDeque<OperationalEvent>>,
    dropped_total: AtomicU64,
    metrics: Option<Arc<MetricsRegistry>>,
}

impl BoundedEventQueue {
    /// Creates a bounded queue holding at most `capacity` events.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            queue: Mutex::new(VecDeque::with_capacity(capacity.min(256))),
            dropped_total: AtomicU64::new(0),
            metrics: None,
        }
    }

    /// Creates a bounded queue that also increments `metrics.telemetry_dropped_events` on drop.
    #[must_use]
    pub fn with_metrics(capacity: usize, metrics: Arc<MetricsRegistry>) -> Self {
        Self {
            capacity,
            queue: Mutex::new(VecDeque::with_capacity(capacity.min(256))),
            dropped_total: AtomicU64::new(0),
            metrics: Some(metrics),
        }
    }

    /// Returns the configured maximum queue capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current number of buffered events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len()
    }

    /// Returns `true` when zero events are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the total number of events dropped due to saturation.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    /// Attempts to enqueue `event`. Returns `false` and increments drop counters when full.
    pub fn push(&self, event: OperationalEvent) -> bool {
        if self.capacity == 0 {
            self.record_drop();
            return false;
        }
        let mut guard = self.queue.lock().unwrap_or_else(|err| err.into_inner());
        if guard.len() >= self.capacity {
            drop(guard);
            self.record_drop();
            return false;
        }
        guard.push_back(event);
        true
    }

    /// Drains and returns all currently buffered events in FIFO order.
    #[must_use]
    pub fn drain(&self) -> Vec<OperationalEvent> {
        let mut guard = self.queue.lock().unwrap_or_else(|err| err.into_inner());
        guard.drain(..).collect()
    }

    /// Returns a cloned snapshot of all currently buffered events in FIFO order without draining.
    #[must_use]
    pub fn snapshot(&self) -> Vec<OperationalEvent> {
        let guard = self.queue.lock().unwrap_or_else(|err| err.into_inner());
        guard.iter().cloned().collect()
    }

    fn record_drop(&self) {
        self.dropped_total.fetch_add(1, Ordering::Relaxed);
        if let Some(metrics) = &self.metrics {
            metrics.record_dropped_event();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn ev(msg: &str) -> OperationalEvent {
        OperationalEvent {
            timestamp_epoch_secs: 1_700_000_000,
            level: EventLevel::Info,
            category: "reload",
            message: String::from(msg),
        }
    }

    #[test]
    fn bounded_queue_enforces_capacity_and_tracks_drops() {
        let metrics = Arc::new(MetricsRegistry::new());
        let queue = BoundedEventQueue::with_metrics(2, Arc::clone(&metrics));
        assert_eq!(queue.capacity(), 2);
        assert!(queue.is_empty());

        assert!(queue.push(ev("first")));
        assert!(queue.push(ev("second")));
        assert!(!queue.push(ev("third")));
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.dropped_total(), 1);
        assert_eq!(metrics.snapshot().telemetry_dropped_events, 1);

        let drained = queue.drain();
        assert_eq!(drained.len(), 2);
        assert!(queue.is_empty());
        assert_eq!(drained.first().unwrap().message, "first");

        // Zero-capacity queue always drops cleanly.
        let zero = BoundedEventQueue::new(0);
        assert!(!zero.push(ev("dropped")));
        assert_eq!(zero.dropped_total(), 1);
        assert!(zero.is_empty());
    }
}
