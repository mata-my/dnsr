//! Typed errors returned by [`crate::BackendPool`] and [`crate::DnsProxy`].

use dnsr_net::TransportError;
use thiserror::Error;

/// Error returned while configuring a backend pool or forwarding a DNS query.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Zero eligible healthy or degraded backends remained for selection.
    #[error("no healthy backends available")]
    NoHealthyBackends,
    /// Global in-flight admission quota was reached.
    #[error("proxy admission queue full")]
    QueueFull,
    /// Named backend identifier does not exist in the pool.
    #[error("backend `{0}` not found")]
    BackendNotFound(String),
    /// Underlying network or framing transport error.
    #[error("proxy transport error: {0}")]
    Transport(#[from] TransportError),
    /// Invalid backend or proxy configuration.
    #[error("invalid proxy configuration: {0}")]
    InvalidConfig(&'static str),
}
