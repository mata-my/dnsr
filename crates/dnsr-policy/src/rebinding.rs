//! Response-phase DNS rebinding protection blocking private/reserved external answers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dnsr_proto::{Name, NameRef, RData, ResourceRecord, SvcParamKey, Svcb};

use crate::types::ClientCidr;

/// Configuration for response-phase DNS rebinding protection on forwarded external answers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RebindingConfig {
    /// Enables DNS rebinding protection when `true`.
    pub enabled: bool,
    /// Domain suffixes exempt from rebinding blocking (matched via [`NameRef::is_subdomain_of`]).
    pub allow_domains: Vec<Name>,
    /// Specific destination IP CIDRs exempt from rebinding blocking.
    pub allow_cidrs: Vec<ClientCidr>,
}

impl RebindingConfig {
    /// Returns `true` when `ip` in an answer for `qname` must be blocked as a rebinding attempt.
    #[must_use]
    pub fn is_ip_blocked(&self, qname: NameRef<'_>, ip: IpAddr) -> bool {
        if !self.enabled || !is_private_or_reserved_ip(ip) {
            return false;
        }
        if self
            .allow_domains
            .iter()
            .any(|suffix| qname.is_subdomain_of(suffix.as_name_ref()))
        {
            return false;
        }
        if self.allow_cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return false;
        }
        true
    }

    /// Returns `true` when any `A`, `AAAA`, or RFC 9460 `HTTPS`/`SVCB` IP hint record in `records`
    /// violates rebinding policy.
    #[must_use]
    pub fn any_blocked(&self, qname: NameRef<'_>, records: &[ResourceRecord]) -> bool {
        self.response_triggers_rebinding_with_additionals(qname, records, &[])
    }

    /// Returns `true` when any `A`, `AAAA`, or RFC 9460 `HTTPS`/`SVCB` `ipv4hint`/`ipv6hint`
    /// address in `answers` or `additionals` violates rebinding policy.
    #[must_use]
    pub fn response_triggers_rebinding_with_additionals(
        &self,
        qname: NameRef<'_>,
        answers: &[ResourceRecord],
        additionals: &[ResourceRecord],
    ) -> bool {
        if !self.enabled {
            return false;
        }
        answers
            .iter()
            .chain(additionals.iter())
            .any(|rr| self.rdata_blocked(qname, &rr.rdata))
    }

    fn rdata_blocked(&self, qname: NameRef<'_>, rdata: &RData) -> bool {
        match rdata {
            RData::A(v4) => self.is_ip_blocked(qname, IpAddr::V4(*v4)),
            RData::AAAA(v6) => self.is_ip_blocked(qname, IpAddr::V6(*v6)),
            RData::HTTPS(svcb) | RData::SVCB(svcb) => self.svcb_hints_blocked(qname, svcb),
            _ => false,
        }
    }

    fn svcb_hints_blocked(&self, qname: NameRef<'_>, svcb: &Svcb) -> bool {
        for param in svcb.params.iter() {
            match param.key {
                SvcParamKey::IPV4_HINT => {
                    for &octets in param.value.as_chunks::<4>().0 {
                        if self.is_ip_blocked(qname, IpAddr::V4(Ipv4Addr::from(octets))) {
                            return true;
                        }
                    }
                }
                SvcParamKey::IPV6_HINT => {
                    for &octets in param.value.as_chunks::<16>().0 {
                        if self.is_ip_blocked(qname, IpAddr::V6(Ipv6Addr::from(octets))) {
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }
}

/// Returns `true` when `ip` belongs to a private, loopback, link-local, CGNAT, special-purpose,
/// or unspecified range commonly targeted by DNS rebinding attacks.
#[must_use]
pub const fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            // 0.0.0.0/8 (unspecified / "this host")
            a == 0
                // 10.0.0.0/8 (RFC 1918)
                || a == 10
                // 100.64.0.0/10 (RFC 6598 CGNAT)
                || (a == 100 && (b & 0xc0) == 64)
                // 127.0.0.0/8 (loopback)
                || a == 127
                // 169.254.0.0/16 (link-local)
                || (a == 169 && b == 254)
                // 172.16.0.0/12 (RFC 1918)
                || (a == 172 && (b & 0xf0) == 16)
                // 192.0.0.0/24 (IETF protocol assignments, RFC 6890)
                || (a == 192 && b == 0 && c == 0)
                // 192.168.0.0/16 (RFC 1918)
                || (a == 192 && b == 168)
                // 198.18.0.0/15 (benchmarking, RFC 2544)
                || (a == 198 && (b & 0xfe) == 18)
                // 224.0.0.0/4 (multicast)
                || (a & 0xf0) == 224
                // 240.0.0.0/4 (Class E reserved) including 255.255.255.255/32 (limited broadcast)
                || (a & 0xf0) == 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_ip(IpAddr::V4(mapped));
            }
            let s = v6.octets();
            // :: and ::1
            v6.is_unspecified()
                || v6.is_loopback()
                // ::/96 (deprecated IPv4-compatible IPv6)
                || (s[0] == 0
                    && s[1] == 0
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0
                    && s[6] == 0
                    && s[7] == 0
                    && s[8] == 0
                    && s[9] == 0
                    && s[10] == 0
                    && s[11] == 0)
                // 64:ff9b::/96 (NAT64 well-known prefix, RFC 6052)
                || (s[0] == 0x00
                    && s[1] == 0x64
                    && s[2] == 0xff
                    && s[3] == 0x9b
                    && s[4] == 0
                    && s[5] == 0
                    && s[6] == 0
                    && s[7] == 0
                    && s[8] == 0
                    && s[9] == 0
                    && s[10] == 0
                    && s[11] == 0)
                // 64:ff9b:1::/48 (NAT64 local-use prefix, RFC 8215)
                || (s[0] == 0x00
                    && s[1] == 0x64
                    && s[2] == 0xff
                    && s[3] == 0x9b
                    && s[4] == 0x00
                    && s[5] == 0x01)
                // 2001::/32 (Teredo, RFC 4380)
                || (s[0] == 0x20 && s[1] == 0x01 && s[2] == 0x00 && s[3] == 0x00)
                // 2002::/16 (6to4, RFC 3056)
                || (s[0] == 0x20 && s[1] == 0x02)
                // fc00::/7 (ULA)
                || (s[0] & 0xfe) == 0xfc
                // fe80::/10 (link-local)
                || (s[0] == 0xfe && (s[1] & 0xc0) == 0x80)
                // ff00::/8 (multicast)
                || s[0] == 0xff
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use dnsr_proto::Ttl;

    use super::*;

    #[test]
    fn classifies_private_reserved_and_public_ips() {
        for raw in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.10.20",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "224.0.0.1",
            "239.255.255.250",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
        ] {
            let ip: IpAddr = raw.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            assert!(is_private_or_reserved_ip(ip), "expected blocked: {raw}");
        }

        for raw in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.2.10",
            "203.0.113.5",
            "2001:db8::1",
            "2606:4700:4700::1111",
            "::ffff:192.0.2.10",
        ] {
            let ip: IpAddr = raw.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert!(!is_private_or_reserved_ip(ip), "expected public: {raw}");
        }
    }

    #[test]
    fn rebinding_config_honors_allow_domains_and_allow_cidrs() {
        let allow_domain = Name::from_presentation("corp.internal.").unwrap();
        let allow_cidr: ClientCidr = "10.99.0.0/16".parse().unwrap();
        let cfg = RebindingConfig {
            enabled: true,
            allow_domains: vec![allow_domain],
            allow_cidrs: vec![allow_cidr],
        };
        let evil = Name::from_presentation("evil.example.").unwrap();
        let corp = Name::from_presentation("app.corp.internal.").unwrap();

        let rr_priv = ResourceRecord::new(
            evil.clone(),
            dnsr_proto::RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(192, 168, 1, 5)),
        );
        let rr_allowed_cidr = ResourceRecord::new(
            evil.clone(),
            dnsr_proto::RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(10, 99, 1, 5)),
        );
        let rr_v6_ula = ResourceRecord::new(
            evil.clone(),
            dnsr_proto::RecordClass::IN,
            Ttl::from_wire(60),
            RData::AAAA(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        );

        assert!(cfg.any_blocked(evil.as_name_ref(), std::slice::from_ref(&rr_priv)));
        assert!(cfg.any_blocked(evil.as_name_ref(), std::slice::from_ref(&rr_v6_ula)));
        assert!(!cfg.any_blocked(corp.as_name_ref(), std::slice::from_ref(&rr_priv)));
        assert!(!cfg.any_blocked(evil.as_name_ref(), std::slice::from_ref(&rr_allowed_cidr)));
    }

    #[test]
    fn rebinding_blocks_multicast_additionals_and_https_svcb_hints() {
        let cfg = RebindingConfig {
            enabled: true,
            allow_domains: Vec::new(),
            allow_cidrs: Vec::new(),
        };
        let evil = Name::from_presentation("evil.example.").unwrap();

        // Multicast answer blocked.
        let rr_mcast = ResourceRecord::new(
            evil.clone(),
            dnsr_proto::RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(224, 0, 0, 1)),
        );
        assert!(cfg.response_triggers_rebinding_with_additionals(
            evil.as_name_ref(),
            std::slice::from_ref(&rr_mcast),
            &[],
        ));

        // Additional section private IP blocked even when answer is public.
        let rr_pub = ResourceRecord::new(
            evil.clone(),
            dnsr_proto::RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(93, 184, 216, 34)),
        );
        let rr_add_priv = ResourceRecord::new(
            Name::from_presentation("ns1.evil.example.").unwrap(),
            dnsr_proto::RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(10, 0, 0, 5)),
        );
        assert!(cfg.response_triggers_rebinding_with_additionals(
            evil.as_name_ref(),
            std::slice::from_ref(&rr_pub),
            std::slice::from_ref(&rr_add_priv),
        ));

        // RFC 9460 HTTPS ipv4hint=127.0.0.1 (key=4, len=4, value=127.0.0.1).
        let params = dnsr_proto::SvcParams::from_wire(&[0, 4, 0, 4, 127, 0, 0, 1]).unwrap();
        let rr_https = ResourceRecord::new(
            evil.clone(),
            dnsr_proto::RecordClass::IN,
            Ttl::from_wire(60),
            RData::HTTPS(Svcb {
                svc_priority: 1,
                target_name: evil.clone(),
                params,
            }),
        );
        assert!(cfg.response_triggers_rebinding_with_additionals(
            evil.as_name_ref(),
            std::slice::from_ref(&rr_https),
            &[],
        ));
    }
}
