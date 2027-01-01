//! Runtime-independent observability primitives for **dnsr** (`L8`).
//!
//! Provides fixed-cardinality lock-free query metrics, bounded operational event queues,
//! zero-cost [`NoopObserver`], and Prometheus text exposition without requiring remote telemetry
//! consumers or async runtimes.

pub mod events;
pub mod metrics;
pub mod observer;
pub mod prometheus;

pub use events::{BoundedEventQueue, EventLevel, OperationalEvent};
pub use metrics::{
    LATENCY_BUCKET_BOUNDS_US, LATENCY_BUCKET_COUNT, MetricsRegistry, MetricsSnapshot,
    PolicyOutcome, QtypeCounts, RcodeCounts, VIEW_LATENCY_BUCKET_BOUNDS_US,
    VIEW_LATENCY_BUCKET_COUNT, ViewCacheOutcome, ViewMetricSlot, ViewMetricsRegistry,
    ViewMetricsSnapshot,
};
pub use observer::{MetricsObserver, NoopObserver, Observer, QueryObservation, TransportKind};
pub use prometheus::render_prometheus;
