//! Runtime-independent DNS query service composition (`L7`).
//!
//! Defines the [`QueryService`] contract and feature-gated engine adapters (such as
//! [`AuthoritativeService`]) that execute DNS resolution independently of sockets or async
//! runtimes while emitting fixed-cardinality observations to [`dnsr_observe::Observer`].

#[cfg(feature = "authoritative")]
pub mod authoritative;
pub mod service;

#[cfg(feature = "authoritative")]
pub use authoritative::AuthoritativeService;
pub use service::{QueryContext, QueryService, ServiceResponse};
