//! DNS transport contracts, RFC 7766 TCP framing, and deterministic in-memory transport (`L2`).

pub mod client;
pub mod config;
pub mod error;
pub mod framing;
pub mod memory;
#[cfg(feature = "tokio")]
pub mod tcp;
pub mod transport;
#[cfg(feature = "tokio")]
pub mod udp;

pub use client::{Client, ClientConfig, ClientStats, ClientStatsSnapshot, QueryMode};
pub use config::{DEFAULT_TIMEOUT, DEFAULT_UDP_PAYLOAD_SIZE, TransportLimits, TransportProtocol};
pub use error::TransportError;
pub use framing::{TCP_LEN_PREFIX_BYTES, decode_tcp_frame, encode_tcp_frame, read_tcp_frame_len};
pub use memory::InMemoryTransport;
#[cfg(feature = "tokio")]
pub use tcp::{DEFAULT_TCP_IDLE_TIMEOUT, TcpTransport};
pub use transport::{DnsTransport, ExchangeRequest, ExchangeResponse};
#[cfg(feature = "tokio")]
pub use udp::UdpTransport;
