//! Transport protocol identifiers and explicit resource limits.

use std::time::Duration;

use dnsr_proto::{DEFAULT_EDNS_UDP_PAYLOAD_SIZE, ResourceLimits};

use crate::error::TransportError;

/// Default UDP payload size aligned with RFC 9715 fragmentation avoidance (`1232` bytes).
pub const DEFAULT_UDP_PAYLOAD_SIZE: u16 = DEFAULT_EDNS_UDP_PAYLOAD_SIZE;

/// Default per-exchange deadline (`5` seconds).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// DNS transport protocol selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    /// Connectionless UDP (RFC 1035 / RFC 9715).
    Udp,
    /// Length-prefixed TCP (RFC 7766).
    Tcp,
    /// Deterministic in-memory test transport.
    InMemory,
}

/// Explicit processing and concurrency bounds for DNS transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportLimits {
    /// Maximum UDP payload size in bytes (default `1232`, RFC 9715).
    pub max_udp_payload: u16,
    /// Maximum TCP frame payload size in bytes (default `65535`, RFC 7766).
    pub max_tcp_frame: usize,
    /// Maximum idle pooled TCP connections retained.
    pub max_idle_connections: usize,
    /// Maximum concurrent in-flight exchanges.
    pub max_in_flight: usize,
    /// Default timeout applied to exchanges.
    pub default_timeout: Duration,
    /// Maximum retry attempts after transient errors.
    pub max_retries: usize,
    /// Protocol decode limits passed to `dnsr-proto`.
    pub decode_limits: ResourceLimits,
}

impl TransportLimits {
    /// Standard transport limits aligned with RFC 7766 and RFC 9715.
    pub const DEFAULT: Self = Self {
        max_udp_payload: DEFAULT_UDP_PAYLOAD_SIZE,
        max_tcp_frame: u16::MAX as usize,
        max_idle_connections: 64,
        max_in_flight: 256,
        default_timeout: DEFAULT_TIMEOUT,
        max_retries: 2,
        decode_limits: ResourceLimits::DEFAULT,
    };

    /// Stricter transport limits suited for untrusted edge clients.
    pub const STRICT: Self = Self {
        max_udp_payload: DEFAULT_UDP_PAYLOAD_SIZE,
        max_tcp_frame: 16_384,
        max_idle_connections: 16,
        max_in_flight: 64,
        default_timeout: Duration::from_secs(2),
        max_retries: 1,
        decode_limits: ResourceLimits::STRICT_UDP,
    };

    /// Checks whether a TCP frame payload length is within `1..=min(max_tcp_frame, 65535)`.
    pub const fn check_tcp_frame_len(&self, len: usize) -> Result<(), TransportError> {
        if len == 0 {
            return Err(TransportError::EmptyFrame);
        }
        let hard_max = u16::MAX as usize;
        let effective_max = if self.max_tcp_frame < hard_max {
            self.max_tcp_frame
        } else {
            hard_max
        };
        if len > effective_max {
            return Err(TransportError::FrameTooLarge {
                len,
                max: effective_max,
            });
        }
        Ok(())
    }

    /// Checks whether a UDP payload length is within `1..=max_udp_payload`.
    pub const fn check_udp_payload_len(&self, len: usize) -> Result<(), TransportError> {
        if len == 0 {
            return Err(TransportError::EmptyFrame);
        }
        let max = self.max_udp_payload as usize;
        if len > max {
            return Err(TransportError::FrameTooLarge { len, max });
        }
        Ok(())
    }
}

impl Default for TransportLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}
