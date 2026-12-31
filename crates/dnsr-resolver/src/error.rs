//! Typed error values returned by [`crate::EmbeddedResolver`].

use dnsr_net::TransportError;
use dnsr_proto::DecodeError;
use thiserror::Error;

/// Error returned while constructing or executing a query through [`crate::EmbeddedResolver`].
#[derive(Debug, Error)]
pub enum ResolverError {
    /// Resolver configuration specified zero upstream servers.
    #[error("resolver configuration requires at least one upstream server")]
    NoUpstreams,
    /// Underlying network or framing transport error.
    #[error("resolver transport error: {0}")]
    Transport(#[from] TransportError),
    /// Upstream response failed DNS wire decoding.
    #[error("resolver protocol decode error: {0}")]
    Protocol(#[from] DecodeError),
    /// Caller supplied an invalid DNS domain name.
    #[error("invalid query domain name: {0}")]
    InvalidName(DecodeError),
    /// Every configured upstream failed without producing a usable response.
    #[error("all configured upstreams failed")]
    ExhaustedUpstreams,
    /// Coalesced leader query failed with the recorded error message.
    #[error("coalesced query failed: {0}")]
    Coalesced(String),
}
