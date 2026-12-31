//! RFC 6147 DNS64 `AAAA` synthesis from IPv4 `A` records using a configured `/96` prefix.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dnsr_policy::ClientCidr;
use dnsr_proto::{Name, NameRef, RData, RecordClass, RecordType, ResourceRecord};

/// Well-known RFC 6052 / RFC 6147 NAT64 prefix (`64:ff9b::/96`).
pub const DEFAULT_DNS64_PREFIX: Ipv6Addr = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0);

/// RFC 6147 DNS64 synthesis configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns64Config {
    /// Enables DNS64 synthesis when `true`.
    pub enabled: bool,
    /// `/96` IPv6 synthesis prefix (bottom 32 bits must be zero).
    pub prefix: Ipv6Addr,
    /// Optional client CIDR allowlist; empty enables synthesis for all clients.
    pub clients: Vec<ClientCidr>,
    /// Domain suffixes excluded from DNS64 synthesis.
    pub exclude_suffixes: Vec<Name>,
    /// IPv4 CIDRs excluded from being synthesized into `AAAA` records.
    pub exclude_mapped: Vec<ClientCidr>,
}

impl Default for Dns64Config {
    fn default() -> Self {
        Self {
            enabled: false,
            prefix: DEFAULT_DNS64_PREFIX,
            clients: Vec::new(),
            exclude_suffixes: Vec::new(),
            exclude_mapped: Vec::new(),
        }
    }
}

impl Dns64Config {
    /// Validates that `prefix` is a canonical `/96` IPv6 prefix (bottom 32 bits zero).
    pub const fn is_valid_prefix(&self) -> bool {
        (u128::from_be_bytes(self.prefix.octets()) & 0xffff_ffff) == 0
    }

    /// Returns `true` when DNS64 synthesis is eligible for this query per RFC 6147 section 5.5.
    #[must_use]
    pub fn should_apply(
        &self,
        client_ip: IpAddr,
        qname: NameRef<'_>,
        qtype: RecordType,
        dnssec_ok: bool,
        checking_disabled: bool,
    ) -> bool {
        if !self.enabled || qtype != RecordType::AAAA {
            return false;
        }
        // RFC 6147 §5.5: validating clients sending DO=1 & CD=1 receive raw un-synthesized data.
        if dnssec_ok && checking_disabled {
            return false;
        }
        if !self.clients.is_empty() && !self.clients.iter().any(|c| c.contains(client_ip)) {
            return false;
        }
        if self
            .exclude_suffixes
            .iter()
            .any(|suffix| qname.is_subdomain_of(suffix.as_name_ref()))
        {
            return false;
        }
        true
    }

    /// Synthesizes an IPv6 address from `ipv4` by placing `ipv4` in the low 32 bits of `prefix`.
    #[must_use]
    pub fn synthesize_addr(&self, ipv4: Ipv4Addr) -> Ipv6Addr {
        let mut octets = self.prefix.octets();
        let v4 = ipv4.octets();
        if let Some(dst) = octets.get_mut(12..16) {
            dst.copy_from_slice(&v4);
        }
        Ipv6Addr::from(octets)
    }

    /// Returns `true` when `ipv4` is excluded from DNS64 mapping by `exclude_mapped`.
    #[must_use]
    pub fn is_mapped_excluded(&self, ipv4: Ipv4Addr) -> bool {
        let ip = IpAddr::V4(ipv4);
        self.exclude_mapped.iter().any(|c| c.contains(ip))
    }

    /// Converts eligible `A` records into synthesized `AAAA` records owned by `owner`.
    #[must_use]
    pub fn synthesize_records(
        &self,
        owner: &Name,
        a_records: &[ResourceRecord],
    ) -> Vec<ResourceRecord> {
        let mut out = Vec::new();
        for rr in a_records {
            let RData::A(v4) = rr.rdata else {
                continue;
            };
            if self.is_mapped_excluded(v4) {
                continue;
            }
            out.push(ResourceRecord::new(
                owner.clone(),
                RecordClass::IN,
                rr.ttl,
                RData::AAAA(self.synthesize_addr(v4)),
            ));
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dnsr_proto::Ttl;

    use super::*;

    #[test]
    fn dns64_synthesis_prefix_exclusions_and_do_cd_bypass() {
        let cfg = Dns64Config {
            enabled: true,
            prefix: DEFAULT_DNS64_PREFIX,
            clients: vec!["2001:db8::/32".parse().unwrap()],
            exclude_suffixes: vec![Name::from_presentation("native.example.").unwrap()],
            exclude_mapped: vec!["198.51.100.0/24".parse().unwrap()],
        };
        assert!(cfg.is_valid_prefix());

        let bad = Dns64Config {
            prefix: "64:ff9b::1".parse().unwrap(),
            ..Dns64Config::default()
        };
        assert!(!bad.is_valid_prefix());

        let client: IpAddr = "2001:db8::10".parse().unwrap();
        let other: IpAddr = "2001:db9::10".parse().unwrap();
        let target = Name::from_presentation("v4only.example.").unwrap();
        let excluded = Name::from_presentation("a.native.example.").unwrap();

        assert!(cfg.should_apply(client, target.as_name_ref(), RecordType::AAAA, false, false));
        assert!(cfg.should_apply(client, target.as_name_ref(), RecordType::AAAA, true, false));
        // RFC 6147 §5.5 DO=1 && CD=1 bypass.
        assert!(!cfg.should_apply(client, target.as_name_ref(), RecordType::AAAA, true, true));
        assert!(!cfg.should_apply(client, target.as_name_ref(), RecordType::A, false, false));
        assert!(!cfg.should_apply(other, target.as_name_ref(), RecordType::AAAA, false, false));
        assert!(!cfg.should_apply(
            client,
            excluded.as_name_ref(),
            RecordType::AAAA,
            false,
            false
        ));

        let a_ok = ResourceRecord::new(
            target.clone(),
            RecordClass::IN,
            Ttl::from_wire(180),
            RData::A(Ipv4Addr::new(192, 0, 2, 33)),
        );
        let a_excl = ResourceRecord::new(
            target.clone(),
            RecordClass::IN,
            Ttl::from_wire(180),
            RData::A(Ipv4Addr::new(198, 51, 100, 7)),
        );
        let syn = cfg.synthesize_records(&target, &[a_ok, a_excl]);
        assert_eq!(syn.len(), 1);
        assert_eq!(
            syn.first().map(|rr| &rr.rdata),
            Some(&RData::AAAA("64:ff9b::192.0.2.33".parse().unwrap()))
        );
        assert_eq!(syn.first().map(|rr| rr.ttl.as_seconds()), Some(180));
    }
}
