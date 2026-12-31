//! Public library facade for the **dnsr** DNS infrastructure framework.
//!
//! Applications that want ergonomic access to `dnsr` depend on this crate with explicit feature
//! flags. Specialist integrations can depend directly on individual layer crates such as
//! [`dnsr_proto`].
//!
//! # Example
//!
//! ```
//! use dnsr::proto::{Name, Serial};
//!
//! let zone: Name = "mata.my.".parse().expect("valid zone name");
//! assert_eq!(zone.label_count(), 2);
//! assert!(Serial::new(10) < Serial::new(11));
//! ```

#![no_std]

#[cfg(feature = "proto")]
pub use dnsr_proto as proto;

#[cfg(feature = "net")]
pub use dnsr_net as net;

#[cfg(feature = "zone")]
pub use dnsr_zone as zone;

#[cfg(feature = "cache")]
pub use dnsr_cache as cache;

#[cfg(feature = "policy")]
pub use dnsr_policy as policy;

#[cfg(feature = "resolver")]
pub use dnsr_resolver as resolver;

#[cfg(feature = "recursor")]
pub use dnsr_recursor as recursor;

#[cfg(feature = "proxy")]
pub use dnsr_proxy as proxy;

#[cfg(feature = "authoritative")]
pub use dnsr_authoritative as authoritative;

#[cfg(feature = "dnssec")]
pub use dnsr_dnssec as dnssec;

#[cfg(feature = "observe")]
pub use dnsr_observe as observe;

#[cfg(feature = "service")]
pub use dnsr_service as service;

#[cfg(feature = "server")]
pub use dnsr_server as server;

#[cfg(feature = "axp")]
pub use dnsr_axp as axp;
