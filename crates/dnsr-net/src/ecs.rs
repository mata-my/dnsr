//! RFC 7871 EDNS Client Subnet (ECS) option masking and wire encoding.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Masked RFC 7871 EDNS Client Subnet (option code `8`) with `SCOPE PREFIX-LENGTH = 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientSubnet {
    /// Network address with host bits strictly zeroed beyond `source_prefix`.
    pub addr: IpAddr,
    /// Source prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    pub source_prefix: u8,
}

impl ClientSubnet {
    /// Masks `ip` to `ipv4_prefix` (clamped to `0..=32`) or `ipv6_prefix` (clamped to `0..=128`).
    #[must_use]
    pub const fn masked(ip: IpAddr, ipv4_prefix: u8, ipv6_prefix: u8) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let p = if ipv4_prefix > 32 { 32 } else { ipv4_prefix };
                let bits = u32::from_be_bytes(v4.octets()) & ipv4_mask(p);
                Self {
                    addr: IpAddr::V4(Ipv4Addr::from_bits(bits)),
                    source_prefix: p,
                }
            }
            IpAddr::V6(v6) => {
                let p = if ipv6_prefix > 128 { 128 } else { ipv6_prefix };
                let bits = u128::from_be_bytes(v6.octets()) & ipv6_mask(p);
                Self {
                    addr: IpAddr::V6(Ipv6Addr::from_bits(bits)),
                    source_prefix: p,
                }
            }
        }
    }

    /// Encodes the RFC 7871 section 6 option payload:
    /// `[FAMILY:2B][SOURCE_PREFIX:1B][SCOPE_PREFIX=0:1B][TRUNCATED_ADDR]`.
    #[must_use]
    pub fn to_wire_option(&self) -> Vec<u8> {
        let addr_bytes = usize::from(self.source_prefix.div_ceil(8));
        let (family, full_octets): (u16, &[u8]) = match &self.addr {
            IpAddr::V4(v4) => (1u16, &v4.octets()),
            IpAddr::V6(v6) => (2u16, &v6.octets()),
        };
        let mut out = Vec::with_capacity(4 + addr_bytes);
        out.extend_from_slice(&family.to_be_bytes());
        out.push(self.source_prefix);
        out.push(0); // SCOPE PREFIX-LENGTH = 0 on outbound queries (RFC 7871 §6).
        let take = addr_bytes.min(full_octets.len());
        if let Some(slice) = full_octets.get(..take) {
            out.extend_from_slice(slice);
        }
        out
    }
}

impl fmt::Display for ClientSubnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.source_prefix)
    }
}

const fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        (!0u32) << (32 - prefix)
    }
}

const fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        (!0u128) << (128 - prefix)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_encodes_ipv4_and_ipv6_ecs_options() {
        let v4 = ClientSubnet::masked("198.51.100.77".parse().unwrap(), 24, 56);
        assert_eq!(v4.to_string(), "198.51.100.0/24");
        assert_eq!(v4.to_wire_option(), vec![0, 1, 24, 0, 198, 51, 100]);

        let v4_20 = ClientSubnet::masked("198.51.111.255".parse().unwrap(), 20, 56);
        assert_eq!(v4_20.to_string(), "198.51.96.0/20");
        assert_eq!(v4_20.to_wire_option(), vec![0, 1, 20, 0, 198, 51, 96]);

        let v6 = ClientSubnet::masked("2001:db8:abcd:1234::9".parse().unwrap(), 24, 56);
        assert_eq!(v6.to_string(), "2001:db8:abcd:1200::/56");
        assert_eq!(
            v6.to_wire_option(),
            vec![0, 2, 56, 0, 0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0x12]
        );
    }
}
