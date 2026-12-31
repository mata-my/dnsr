//! Deterministic testing infrastructure for **dnsr**.
//!
//! Provides injected time ([`Clock`], [`VirtualClock`]), reproducible pseudo-random streams
//! ([`DeterministicRng`]), ordered operational event capture ([`EventRecorder`]), and explicit
//! resource accounting ([`ResourceBudget`]).
//!
//! # Example
//!
//! ```
//! use std::time::Duration;
//! use dnsr_testkit::{Clock, VirtualClock};
//!
//! let clock = VirtualClock::new(1_700_000_000);
//! assert_eq!(clock.unix_seconds(), 1_700_000_000);
//! clock.advance(Duration::from_secs(60));
//! assert_eq!(clock.unix_seconds(), 1_700_000_060);
//! ```

pub mod budget;
pub mod clock;
pub mod events;
pub mod rng;

pub use budget::{BudgetExceeded, ResourceBudget, ResourceUsage};
pub use clock::{Clock, SystemClock, VirtualClock};
pub use events::{EventRecorder, RecordedEvent};
pub use rng::DeterministicRng;
