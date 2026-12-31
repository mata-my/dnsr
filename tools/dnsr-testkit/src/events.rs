//! Ordered operational event recorder for deterministic scenario assertions.

use std::sync::{Mutex, PoisonError};

/// Single timestamped event emitted during a deterministic scenario run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedEvent {
    /// Monotonic millisecond timestamp when the event occurred.
    pub timestamp_ms: u64,
    /// Structured event category (for example, `cache.hit`, `net.exchange`).
    pub kind: String,
    /// Human- and machine-readable event detail.
    pub detail: String,
}

/// Bounded in-memory event recorder that never drops silently without tracking drop count.
#[derive(Debug)]
pub struct EventRecorder {
    capacity: usize,
    inner: Mutex<RecorderState>,
}

#[derive(Debug, Default)]
struct RecorderState {
    events: Vec<RecordedEvent>,
    dropped: usize,
}

impl EventRecorder {
    /// Creates a bounded event recorder retaining at most `capacity` events.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            inner: Mutex::new(RecorderState {
                events: Vec::with_capacity(capacity.min(256)),
                dropped: 0,
            }),
        }
    }

    /// Appends an event or increments the dropped counter if capacity is full.
    pub fn record(&self, timestamp_ms: u64, kind: impl Into<String>, detail: impl Into<String>) {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.events.len() < self.capacity {
            state.events.push(RecordedEvent {
                timestamp_ms,
                kind: kind.into(),
                detail: detail.into(),
            });
        } else {
            state.dropped = state.dropped.saturating_add(1);
        }
    }

    /// Returns a cloned snapshot of all recorded events in arrival order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<RecordedEvent> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .events
            .clone()
    }

    /// Returns the number of events dropped due to bounded capacity.
    #[must_use]
    pub fn dropped_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_bounded_capacity_and_tracks_drops() {
        let rec = EventRecorder::with_capacity(2);
        rec.record(10, "query.start", "example.com");
        rec.record(12, "cache.miss", "example.com");
        rec.record(15, "net.send", "192.0.2.1");

        assert_eq!(rec.snapshot().len(), 2);
        assert_eq!(rec.dropped_count(), 1);
    }
}
