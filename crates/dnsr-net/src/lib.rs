//! DNS transport contracts, RFC 7766 TCP framing, and deterministic in-memory transport (`L2`).

pub mod client;
pub mod config;
pub mod cookies;
#[cfg(feature = "tokio")]
pub mod dual;
pub mod ecs;
#[cfg(feature = "tls")]
pub mod encrypted;
pub mod error;
pub mod framing;
pub mod memory;
pub mod nsid;
pub mod rrl;
#[cfg(feature = "tokio")]
pub mod server;
#[cfg(feature = "tokio")]
pub mod tcp;
#[cfg(feature = "tls")]
pub mod tls;
pub mod transport;
#[cfg(feature = "tokio")]
pub mod udp;

pub use client::{Client, ClientConfig, ClientStats, ClientStatsSnapshot, QueryMode};
pub use config::{DEFAULT_TIMEOUT, DEFAULT_UDP_PAYLOAD_SIZE, TransportLimits, TransportProtocol};
pub use cookies::{
    CLIENT_COOKIE_LEN, COOKIE_OPTION_LEN, CookieConfig, CookieEngine, CookieVerifyOutcome,
    SERVER_COOKIE_LEN, apply_cookie_echo,
};
#[cfg(feature = "tokio")]
pub use dual::DualTransport;
pub use ecs::ClientSubnet;
#[cfg(feature = "tls")]
pub use encrypted::{
    DEFAULT_ENCRYPTED_IDLE_TIMEOUT, DEFAULT_ENCRYPTED_MAX_IDLE, DEFAULT_ENCRYPTED_MAX_IN_FLIGHT,
    EncryptedProtocol, EncryptedUpstream, EncryptedUpstreamConfig, RoutedTransport,
};
pub use error::TransportError;
pub use framing::{TCP_LEN_PREFIX_BYTES, decode_tcp_frame, encode_tcp_frame, read_tcp_frame_len};
pub use memory::InMemoryTransport;
pub use nsid::apply_nsid_echo;
pub use rrl::{
    DEFAULT_RRL_BURST, DEFAULT_RRL_IPV4_PREFIX, DEFAULT_RRL_IPV6_PREFIX, DEFAULT_RRL_MAX_BUCKETS,
    DEFAULT_RRL_RPS, DEFAULT_RRL_SLIP, ResponseRateLimiter, RrlConfig, RrlDecision,
};
#[cfg(feature = "tokio")]
pub use server::{
    AsyncDnsServerHandler, BoundDnsServer, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_TCP_CONNECTIONS,
    DEFAULT_TCP_IDLE_TIMEOUT as DEFAULT_SERVER_TCP_IDLE_TIMEOUT, DEFAULT_TCP_READ_TIMEOUT,
    DEFAULT_UDP_BUF_BYTES, DEFAULT_UDP_WORKERS, DnsServerHandler, RunningDnsServer,
    ServerHandlerFuture, ServerListenerConfig, SyncFastPath, TcpFrameStream, TcpQueryOutcome,
    WorkerHealth,
};
#[cfg(feature = "tokio")]
pub use tcp::{DEFAULT_TCP_IDLE_TIMEOUT, TcpTransport};
#[cfg(feature = "tls")]
pub use tls::{
    BoundDotServer, DotListenerConfig, PreparedTlsConfig, ReloadableTlsAcceptor, RunningDotServer,
    TlsClientConfig, TlsError, TlsServerCertConfig, TlsTransport,
};
pub use transport::{DnsTransport, ExchangeRequest, ExchangeResponse};
#[cfg(feature = "tokio")]
pub use udp::UdpTransport;
