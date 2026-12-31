//! Configuration parameters for [`crate::AuthoritativeEngine`].

use dnsr_proto::ResourceLimits;

/// Default maximum `CNAME`/`DNAME` alias chain steps followed within authoritative zones.
pub const DEFAULT_MAX_CNAME_DEPTH: usize = 8;

/// Default advertised EDNS(0) UDP payload size in bytes (RFC 9715 fragmentation-safe default).
pub const DEFAULT_UDP_PAYLOAD_SIZE: u16 = 1232;

/// Minimum legal DNS UDP payload size in bytes (RFC 1035 section 2.3.4).
pub const MIN_UDP_PAYLOAD_SIZE: u16 = 512;

/// Maximum server-clamped EDNS(0) UDP payload size in bytes.
pub const MAX_UDP_PAYLOAD_SIZE: u16 = 4096;

/// Explicit policy and buffer configuration for [`crate::AuthoritativeEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthoritativeConfig {
    /// Maximum number of `CNAME`/`DNAME` redirections chased inside served zones.
    pub max_cname_depth: usize,
    /// Server-advertised EDNS(0) UDP payload size (clamped to `512..=4096`).
    pub default_udp_payload_size: u16,
    /// When `true`, omits optional additional glue records on responses.
    pub minimal_responses: bool,
    /// Wire decode limits applied to incoming DNS queries.
    pub decode_limits: ResourceLimits,
}

impl AuthoritativeConfig {
    /// Returns [`Self::default_udp_payload_size`] clamped to `512..=4096`.
    #[must_use]
    pub const fn clamped_udp_payload_size(&self) -> u16 {
        if self.default_udp_payload_size < MIN_UDP_PAYLOAD_SIZE {
            MIN_UDP_PAYLOAD_SIZE
        } else if self.default_udp_payload_size > MAX_UDP_PAYLOAD_SIZE {
            MAX_UDP_PAYLOAD_SIZE
        } else {
            self.default_udp_payload_size
        }
    }
}

impl Default for AuthoritativeConfig {
    fn default() -> Self {
        Self {
            max_cname_depth: DEFAULT_MAX_CNAME_DEPTH,
            default_udp_payload_size: DEFAULT_UDP_PAYLOAD_SIZE,
            minimal_responses: false,
            decode_limits: ResourceLimits::DEFAULT,
        }
    }
}
