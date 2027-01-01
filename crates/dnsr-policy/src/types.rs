//! Policy rule, matcher, action, query, and explainable decision data types.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use dnsr_proto::{ExtendedDnsErrorCode, Name, RData, RecordType};

use crate::error::PolicyError;

/// Enforcement action produced when a [`PolicyRule`] matches a [`PolicyQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAction {
    /// Permit normal resolution or forwarding.
    Allow,
    /// Refuse the query (`REFUSED`).
    Refuse,
    /// Synthesize `NXDOMAIN`.
    NxDomain,
    /// Synthesize `NODATA` (`NOERROR` with empty answer section).
    NoData,
    /// Rewrite answer section with synthetic RDATA records (walled garden / sinkhole).
    Redirect(Vec<RData>),
    /// Route query to a named upstream forwarding profile.
    Forward(String),
    /// Annotate query with a logical policy tag while allowing resolution.
    Tag(String),
    /// Synthesize an empty `NOERROR` response with `TC=1` (`AD=0`; `rpz-tcp-only.` / DAF).
    Truncate,
    /// Record an audit mirror target without mutating the served response.
    Mirror(String),
    /// Record telemetry/audit observation without altering resolution.
    Observe,
}

/// Response-phase matcher evaluated after upstream or cache resolution.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResponseTrigger {
    /// Matches any `A` or `AAAA` address in the answer section (`rpz-ip`).
    Ip(ClientCidr),
    /// Matches any `A` or `AAAA` glue address in the additional section (`rpz-nsip`).
    NsIp(ClientCidr),
    /// Matches any authoritative `NS` hostname in the authority section (`rpz-nsdname`).
    NsDname(DomainMatch),
    /// Matches any `CNAME` target hostname in the answer section.
    CnameTarget(DomainMatch),
}

/// Domain matching mode for a [`PolicyRule`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DomainMatch {
    /// Matches only the exact domain name (ASCII case-insensitive).
    Exact(Name),
    /// Matches the domain name itself or any strict subdomain beneath it.
    Suffix(Name),
    /// Matches strictly beneath the domain name, never the apex domain itself.
    StrictSubdomain(Name),
}

/// Normalized IPv4 or IPv6 CIDR prefix for strict family-preserving client scoping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientCidr {
    /// IPv4 network prefix (`0..=32`).
    V4 {
        /// Masked network address with host bits cleared.
        addr: Ipv4Addr,
        /// Prefix length in bits (`0..=32`).
        prefix: u8,
    },
    /// IPv6 network prefix (`0..=128`).
    V6 {
        /// Masked network address with host bits cleared.
        addr: Ipv6Addr,
        /// Prefix length in bits (`0..=128`).
        prefix: u8,
    },
}

impl ClientCidr {
    /// Creates a normalized IPv4 CIDR prefix after checking `prefix <= 32`.
    pub fn new_v4(addr: Ipv4Addr, prefix: u8) -> Result<Self, PolicyError> {
        if prefix > 32 {
            return Err(PolicyError::InvalidCidr(format!("{addr}/{prefix}")));
        }
        let mask = v4_mask(prefix);
        let masked = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self::V4 {
            addr: masked,
            prefix,
        })
    }

    /// Creates a normalized IPv6 CIDR prefix after checking `prefix <= 128`.
    pub fn new_v6(addr: Ipv6Addr, prefix: u8) -> Result<Self, PolicyError> {
        if prefix > 128 {
            return Err(PolicyError::InvalidCidr(format!("{addr}/{prefix}")));
        }
        let mask = v6_mask(prefix);
        let masked = Ipv6Addr::from(u128::from(addr) & mask);
        Ok(Self::V6 {
            addr: masked,
            prefix,
        })
    }

    /// Returns `true` when `ip` matches this prefix within the same address family.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { addr, prefix }, IpAddr::V4(candidate)) => {
                (u32::from(candidate) & v4_mask(prefix)) == u32::from(addr)
            }
            (Self::V6 { addr, prefix }, IpAddr::V6(candidate)) => {
                (u128::from(candidate) & v6_mask(prefix)) == u128::from(addr)
            }
            (Self::V4 { .. }, IpAddr::V6(_)) | (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

impl FromStr for ClientCidr {
    type Err = PolicyError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let Some((ip_part, prefix_part)) = raw.split_once('/') else {
            return Err(PolicyError::InvalidCidr(raw.to_owned()));
        };
        let ip = ip_part
            .parse::<IpAddr>()
            .map_err(|_| PolicyError::InvalidCidr(raw.to_owned()))?;
        let prefix = prefix_part
            .parse::<u8>()
            .map_err(|_| PolicyError::InvalidCidr(raw.to_owned()))?;
        match ip {
            IpAddr::V4(addr) => Self::new_v4(addr, prefix),
            IpAddr::V6(addr) => Self::new_v6(addr, prefix),
        }
    }
}

impl fmt::Display for ClientCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Self::V6 { addr, prefix } => write!(f, "{addr}/{prefix}"),
        }
    }
}

const fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// One protective DNS policy rule evaluated by [`crate::PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    /// Stable human-readable rule identifier returned in [`PolicyDecision`].
    pub id: String,
    /// Rule precedence (higher value wins).
    pub priority: u32,
    /// When `true`, this exception rule beats non-exception rules at the same priority.
    pub is_exception: bool,
    /// Optional domain exact/suffix matcher (`None` matches every domain).
    pub domain: Option<DomainMatch>,
    /// Optional client IP CIDR restriction (`None` matches every client).
    pub client_cidr: Option<ClientCidr>,
    /// Optional query type restriction (`None` matches every record type).
    pub qtype: Option<RecordType>,
    /// Optional response-phase trigger (`rpz-ip`, `rpz-nsip`, `rpz-nsdname`, `CNAME` target).
    pub response_trigger: Option<ResponseTrigger>,
    /// Action applied when this rule wins.
    pub action: PolicyAction,
    /// Optional RFC 8914 Extended DNS Error code attached to blocked/filtered/forged answers.
    pub ede: Option<ExtendedDnsErrorCode>,
    /// Descriptive tags attached to matching decisions.
    pub tags: Vec<String>,
}

/// Response sections evaluated against response-phase policy rules.
#[derive(Debug, Clone, Copy)]
pub struct PolicyResponseContext<'a> {
    /// Source IP address of the DNS client.
    pub client_ip: IpAddr,
    /// Original queried domain name.
    pub qname: &'a Name,
    /// Original queried record type.
    pub qtype: RecordType,
    /// Resolved answer resource records.
    pub answers: &'a [dnsr_proto::ResourceRecord],
    /// Resolved authority resource records.
    pub authorities: &'a [dnsr_proto::ResourceRecord],
    /// Resolved additional resource records.
    pub additionals: &'a [dnsr_proto::ResourceRecord],
}

/// Incoming query attributes evaluated against a [`crate::PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyQuery {
    /// Source IP address of the DNS client.
    pub client_ip: IpAddr,
    /// Queried domain name.
    pub qname: Name,
    /// Queried DNS record type.
    pub qtype: RecordType,
}

/// Explainable outcome emitted by [`crate::PolicySnapshot::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    /// Selected enforcement action.
    pub action: PolicyAction,
    /// Winning rule identifier, or `None` when default `Allow` applied.
    pub matched_rule_id: Option<String>,
    /// Optional RFC 8914 Extended DNS Error code from the winning rule.
    pub ede: Option<ExtendedDnsErrorCode>,
    /// Tags copied from the winning rule.
    pub tags: Vec<String>,
    /// Human-readable explanation of why this decision was chosen.
    pub reason: String,
}
