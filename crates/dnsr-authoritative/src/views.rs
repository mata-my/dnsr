//! Isolated DNS views and client-subnet routing (`IpNet`, `DnsView`, `ViewRouter`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use dnsr_proto::{EncodeError, Name, NameRef, RecordClass, ResourceLimits};

use crate::cidr_index::{CidrIndex, CidrIndexBuilder};
use crate::config::DEFAULT_UDP_PAYLOAD_SIZE;
use crate::engine::{AuthoritativeEngine, QueryResponseMeta, write_refused_query_with_meta};

/// Error returned when parsing or constructing an [`IpNet`] CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNetError {
    /// Input was missing `/` or contained multiple `/` separators.
    InvalidFormat,
    /// Network IP address failed to parse.
    InvalidAddress,
    /// Prefix length was not a valid unsigned integer.
    InvalidPrefixSyntax,
    /// Prefix length exceeded the address family maximum (`32` or `128`).
    PrefixOutOfRange {
        /// Supplied prefix length.
        value: u8,
        /// Maximum valid prefix length for the address family.
        max: u8,
    },
}

impl fmt::Display for IpNetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("invalid CIDR format (expected <addr>/<prefix>)"),
            Self::InvalidAddress => f.write_str("invalid IP address in CIDR prefix"),
            Self::InvalidPrefixSyntax => f.write_str("invalid prefix length syntax in CIDR prefix"),
            Self::PrefixOutOfRange { value, max } => {
                write!(f, "CIDR prefix length {value} exceeds maximum {max}")
            }
        }
    }
}

impl std::error::Error for IpNetError {}

/// Normalized IPv4 or IPv6 CIDR prefix with strict address-family containment matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpNet {
    /// IPv4 network prefix (`0..=32`) with host bits masked to zero.
    V4 {
        /// Masked network address.
        addr: Ipv4Addr,
        /// Prefix length in bits (`0..=32`).
        prefix: u8,
    },
    /// IPv6 network prefix (`0..=128`) with host bits masked to zero.
    V6 {
        /// Masked network address.
        addr: Ipv6Addr,
        /// Prefix length in bits (`0..=128`).
        prefix: u8,
    },
}

impl IpNet {
    /// Constructs a normalized IPv4 CIDR prefix, rejecting `prefix > 32`.
    pub const fn new_v4(addr: Ipv4Addr, prefix: u8) -> Result<Self, IpNetError> {
        if prefix > 32 {
            return Err(IpNetError::PrefixOutOfRange {
                value: prefix,
                max: 32,
            });
        }
        let masked = u32::from_be_bytes(addr.octets()) & v4_mask(prefix);
        Ok(Self::V4 {
            addr: Ipv4Addr::from_bits(masked),
            prefix,
        })
    }

    /// Constructs a normalized IPv6 CIDR prefix, rejecting `prefix > 128`.
    pub const fn new_v6(addr: Ipv6Addr, prefix: u8) -> Result<Self, IpNetError> {
        if prefix > 128 {
            return Err(IpNetError::PrefixOutOfRange {
                value: prefix,
                max: 128,
            });
        }
        let masked = u128::from_be_bytes(addr.octets()) & v6_mask(prefix);
        Ok(Self::V6 {
            addr: Ipv6Addr::from_bits(masked),
            prefix,
        })
    }

    /// Returns `true` when `self` completely subsumes `inner` within the same address family.
    #[must_use]
    pub const fn covers(&self, inner: &Self) -> bool {
        match (*self, *inner) {
            (
                Self::V4 { prefix: out_p, .. },
                Self::V4 {
                    addr: in_addr,
                    prefix: in_p,
                },
            ) => out_p <= in_p && self.contains(IpAddr::V4(in_addr)),
            (
                Self::V6 { prefix: out_p, .. },
                Self::V6 {
                    addr: in_addr,
                    prefix: in_p,
                },
            ) => out_p <= in_p && self.contains(IpAddr::V6(in_addr)),
            _ => false,
        }
    }

    /// Returns `true` when two prefixes share at least one IP address.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.covers(other) || other.covers(self)
    }

    /// Returns `true` when `ip` matches this prefix within the exact same address family.
    ///
    /// IPv4-mapped IPv6 addresses are never implicitly matched against IPv4 prefixes.
    #[must_use]
    pub const fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { addr, prefix }, IpAddr::V4(candidate)) => {
                let mask = v4_mask(prefix);
                (u32::from_be_bytes(candidate.octets()) & mask) == u32::from_be_bytes(addr.octets())
            }
            (Self::V6 { addr, prefix }, IpAddr::V6(candidate)) => {
                let mask = v6_mask(prefix);
                (u128::from_be_bytes(candidate.octets()) & mask)
                    == u128::from_be_bytes(addr.octets())
            }
            _ => false,
        }
    }
}

const fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        (!0u32) << (32 - prefix)
    }
}

const fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        (!0u128) << (128 - prefix)
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Self::V6 { addr, prefix } => write!(f, "{addr}/{prefix}"),
        }
    }
}

impl FromStr for IpNet {
    type Err = IpNetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some((addr_str, prefix_str)) = s.split_once('/') else {
            return Err(IpNetError::InvalidFormat);
        };
        if prefix_str.contains('/') {
            return Err(IpNetError::InvalidFormat);
        }
        let addr: IpAddr = addr_str.parse().map_err(|_| IpNetError::InvalidAddress)?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| IpNetError::InvalidPrefixSyntax)?;
        match addr {
            IpAddr::V4(v4) => Self::new_v4(v4, prefix),
            IpAddr::V6(v6) => Self::new_v6(v6, prefix),
        }
    }
}

/// Query attributes evaluated against [`ViewMatch`] selectors during view selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewSelectContext<'a> {
    /// Client source IP address.
    pub client_ip: IpAddr,
    /// Local listener destination IP address, when known.
    pub destination_ip: Option<IpAddr>,
    /// Verified TSIG key name, when present.
    pub tsig_key: Option<&'a Name>,
    /// Recursion Desired (`RD`) flag from the DNS query header.
    pub rd: bool,
}

/// Multi-attribute selector evaluated against an inbound query's [`ViewSelectContext`].
///
/// Every non-empty clause is ANDed together. An empty [`ViewMatch`] (no clients, destinations,
/// TSIG keys, and `match_recursive_only == false`) never matches as a named view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViewMatch {
    /// Client source CIDR prefixes (`match-clients`). Empty matches any client when another clause is set.
    pub clients: Vec<IpNet>,
    /// Listener destination CIDR prefixes (`match-destinations`). Empty matches any destination.
    pub destinations: Vec<IpNet>,
    /// Authenticated TSIG key names (`match-clients { key ...; }`). Empty matches any key or unsigned.
    pub tsig_keys: Vec<Name>,
    /// When `true`, matches only queries with `RD = 1`.
    pub match_recursive_only: bool,
}

impl ViewMatch {
    /// Constructs a legacy client-CIDR-only selector.
    #[must_use]
    pub const fn from_clients(clients: Vec<IpNet>) -> Self {
        Self {
            clients,
            destinations: Vec::new(),
            tsig_keys: Vec::new(),
            match_recursive_only: false,
        }
    }

    /// Returns `true` when no match clauses are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
            && self.destinations.is_empty()
            && self.tsig_keys.is_empty()
            && !self.match_recursive_only
    }

    /// Returns `true` when `ctx` satisfies every non-client selector clause (`destinations`,
    /// `tsig_keys`, and `match_recursive_only`).
    #[must_use]
    pub fn matches_non_client(&self, ctx: &ViewSelectContext<'_>) -> bool {
        if !self.destinations.is_empty()
            && !ctx
                .destination_ip
                .is_some_and(|dst| self.destinations.iter().any(|net| net.contains(dst)))
        {
            return false;
        }
        if !self.tsig_keys.is_empty()
            && !ctx
                .tsig_key
                .is_some_and(|key| self.tsig_keys.iter().any(|allowed| allowed == key))
        {
            return false;
        }
        if self.match_recursive_only && !ctx.rd {
            return false;
        }
        true
    }

    /// Returns `true` when `ctx` satisfies every non-empty selector clause.
    #[must_use]
    pub fn matches(&self, ctx: &ViewSelectContext<'_>) -> bool {
        if self.is_empty() {
            return false;
        }
        if !self.clients.is_empty() && !self.clients.iter().any(|net| net.contains(ctx.client_ip)) {
            return false;
        }
        self.matches_non_client(ctx)
    }
}

/// Named DNS view pairing [`ViewMatch`] selectors with an isolated [`AuthoritativeEngine`].
#[derive(Debug, Clone)]
pub struct DnsView {
    name: String,
    view_match: ViewMatch,
    engine: AuthoritativeEngine,
}

impl DnsView {
    /// Creates a new `DnsView` with client CIDR selectors and its own [`AuthoritativeEngine`].
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        match_clients: Vec<IpNet>,
        engine: AuthoritativeEngine,
    ) -> Self {
        Self::with_match(name, ViewMatch::from_clients(match_clients), engine)
    }

    /// Creates a new `DnsView` with full multi-attribute [`ViewMatch`] selectors.
    #[must_use]
    pub fn with_match(
        name: impl Into<String>,
        view_match: ViewMatch,
        engine: AuthoritativeEngine,
    ) -> Self {
        Self {
            name: name.into(),
            view_match,
            engine,
        }
    }

    /// Returns the view identifier.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the full [`ViewMatch`] selector configured on this view.
    #[must_use]
    pub const fn view_match(&self) -> &ViewMatch {
        &self.view_match
    }

    /// Returns the client CIDR prefixes matched by this view.
    #[must_use]
    pub fn match_clients(&self) -> &[IpNet] {
        &self.view_match.clients
    }

    /// Returns the view's isolated [`AuthoritativeEngine`].
    #[must_use]
    pub const fn engine(&self) -> &AuthoritativeEngine {
        &self.engine
    }

    /// Returns a cloned `DnsView` whose engine serves from a frozen lock-free zone index.
    #[must_use]
    pub fn freeze(&self) -> Self {
        Self {
            name: self.name.clone(),
            view_match: self.view_match.clone(),
            engine: self.engine.freeze(),
        }
    }

    /// Returns `true` when `client_ip` matches using client-only defaults (`dest=None, tsig=None, rd=false`).
    #[must_use]
    pub fn matches(&self, client_ip: IpAddr) -> bool {
        self.matches_context(&ViewSelectContext {
            client_ip,
            destination_ip: None,
            tsig_key: None,
            rd: false,
        })
    }

    /// Returns `true` when `ctx` satisfies all configured selector clauses on this view.
    #[must_use]
    pub fn matches_context(&self, ctx: &ViewSelectContext<'_>) -> bool {
        self.view_match.matches(ctx)
    }
}

/// Ordered multi-view router dispatching queries to isolated [`DnsView`] engines.
///
/// Views are evaluated in insertion order (first match wins), falling back to `default_view`
/// when configured. Queries from unmatched clients receive `REFUSED` (`AA=0, RA=0`).
#[derive(Debug, Clone)]
pub struct ViewRouter {
    views: Vec<DnsView>,
    default_view: Option<DnsView>,
    cidr_index: CidrIndex,
}

fn build_view_cidr_index(views: &[DnsView]) -> CidrIndex {
    let mut builder = CidrIndexBuilder::new();
    for (idx, view) in views.iter().enumerate() {
        let Ok(rule_idx) = u32::try_from(idx) else {
            break;
        };
        let m = view.view_match();
        if m.is_empty() {
            continue;
        }
        let unconditional =
            m.destinations.is_empty() && m.tsig_keys.is_empty() && !m.match_recursive_only;
        if m.clients.is_empty() {
            builder.insert_unconstrained(rule_idx, unconditional);
        } else {
            for &net in &m.clients {
                builder.insert(net, rule_idx, unconditional);
            }
        }
    }
    builder.build()
}

impl ViewRouter {
    /// Constructs a `ViewRouter` with ordered `views` and an optional `default_view`, compiling
    /// a flat-arena IPv4/IPv6 [`CidrIndex`] preserving exact first-match precedence.
    #[must_use]
    pub fn new(views: Vec<DnsView>, default_view: Option<DnsView>) -> Self {
        let cidr_index = build_view_cidr_index(&views);
        Self {
            views,
            default_view,
            cidr_index,
        }
    }

    /// Wraps a single [`AuthoritativeEngine`] as the default view for all clients.
    #[must_use]
    pub fn single(engine: AuthoritativeEngine) -> Self {
        Self {
            views: Vec::new(),
            default_view: Some(DnsView::new("default", Vec::new(), engine)),
            cidr_index: CidrIndex::default(),
        }
    }

    /// Returns the ordered slice of named views.
    #[must_use]
    pub fn views(&self) -> &[DnsView] {
        &self.views
    }

    /// Returns the fallback default view, if configured.
    #[must_use]
    pub const fn default_view(&self) -> Option<&DnsView> {
        self.default_view.as_ref()
    }

    /// Returns a cloned `ViewRouter` whose views serve from frozen lock-free zone indexes.
    #[must_use]
    pub fn freeze(&self) -> Self {
        Self {
            views: self.views.iter().map(DnsView::freeze).collect(),
            default_view: self.default_view.as_ref().map(DnsView::freeze),
            cidr_index: self.cidr_index.clone(),
        }
    }

    /// Looks up a configured named or default [`DnsView`] by exact name.
    #[must_use]
    pub fn find_view(&self, name: &str) -> Option<&DnsView> {
        self.views
            .iter()
            .find(|v| v.name() == name)
            .or_else(|| self.default_view.as_ref().filter(|dv| dv.name() == name))
    }

    /// Looks up the fixed router slot index of a named or default [`DnsView`] by exact name.
    ///
    /// Named views occupy `0..views.len()` and `default_view` (when present) occupies `views.len()`.
    #[must_use]
    pub fn find_view_index(&self, name: &str) -> Option<usize> {
        self.views
            .iter()
            .position(|v| v.name() == name)
            .or_else(|| {
                self.default_view
                    .as_ref()
                    .filter(|dv| dv.name() == name)
                    .map(|_| self.views.len())
            })
    }

    /// Selects the first matching [`DnsView`] and its fixed router slot index for `ctx`.
    ///
    /// Named views occupy `0..views.len()` and `default_view` (when present) occupies `views.len()`.
    #[must_use]
    pub fn select_context_with_index(
        &self,
        ctx: &ViewSelectContext<'_>,
    ) -> Option<(usize, &DnsView)> {
        let matched_idx = self.cidr_index.find_first_match(ctx.client_ip, |rule_idx| {
            self.views
                .get(rule_idx as usize)
                .is_some_and(|view| view.view_match.matches_non_client(ctx))
        });
        if let Some(i) = matched_idx {
            let idx = i as usize;
            if let Some(view) = self.views.get(idx) {
                return Some((idx, view));
            }
        }
        self.default_view.as_ref().map(|dv| (self.views.len(), dv))
    }

    /// Selects the first matching [`DnsView`] for `ctx`, falling back to `default_view`.
    #[must_use]
    pub fn select_context(&self, ctx: &ViewSelectContext<'_>) -> Option<&DnsView> {
        self.select_context_with_index(ctx).map(|(_, view)| view)
    }

    /// Returns `true` when any named view uses `destinations`, `tsig_keys`, or
    /// `match_recursive_only` selectors.
    #[must_use]
    pub fn uses_extended_selectors(&self) -> bool {
        self.views.iter().any(|v| {
            let m = v.view_match();
            !m.destinations.is_empty() || !m.tsig_keys.is_empty() || m.match_recursive_only
        })
    }

    /// Returns `true` when any named view matches on TSIG key name.
    #[must_use]
    pub fn uses_tsig_selectors(&self) -> bool {
        self.views
            .iter()
            .any(|v| !v.view_match().tsig_keys.is_empty())
    }

    /// Selects the first matching [`DnsView`] for `client_ip`, or `default_view` if none match.
    #[must_use]
    pub fn select(&self, client_ip: IpAddr) -> Option<&DnsView> {
        self.select_context(&ViewSelectContext {
            client_ip,
            destination_ip: None,
            tsig_key: None,
            rd: false,
        })
    }

    /// Returns `true` when the view selected for `client_ip` owns an authoritative zone covering
    /// `(qname, qclass)`.
    #[must_use]
    pub fn has_authoritative_zone(
        &self,
        client_ip: IpAddr,
        qname: &Name,
        qclass: RecordClass,
    ) -> bool {
        self.matched_authoritative_zone_label_count(client_ip, qname, qclass)
            .is_some()
    }

    /// Returns the label count of the most specific authoritative zone covering `(qname, qclass)`
    /// in the view selected for `client_ip`, if any.
    #[must_use]
    pub fn matched_authoritative_zone_label_count(
        &self,
        client_ip: IpAddr,
        qname: &Name,
        qclass: RecordClass,
    ) -> Option<usize> {
        self.matched_authoritative_zone_label_count_ref(client_ip, qname.as_name_ref(), qclass)
    }

    /// Returns the label count of the most specific authoritative zone covering borrowed
    /// `(qname, qclass)` in the view selected for `client_ip`, if any.
    #[must_use]
    pub fn matched_authoritative_zone_label_count_ref(
        &self,
        client_ip: IpAddr,
        qname: NameRef<'_>,
        qclass: RecordClass,
    ) -> Option<usize> {
        self.select(client_ip)
            .and_then(|view| view.engine().find_zone_label_count(qname, qclass))
    }

    /// Returns the label count of the most specific authoritative zone covering borrowed
    /// `(qname, qclass)` in the view selected for `ctx`, if any.
    #[must_use]
    pub fn matched_authoritative_zone_label_count_context(
        &self,
        ctx: &ViewSelectContext<'_>,
        qname: NameRef<'_>,
        qclass: RecordClass,
    ) -> Option<usize> {
        self.select_context(ctx)
            .and_then(|view| view.engine().find_zone_label_count(qname, qclass))
    }

    /// Dispatches `query_wire` to the isolated view matching `ctx` and returns encoded response
    /// metadata directly without reparsing the output buffer.
    pub fn handle_query_for_context_with_meta(
        &self,
        ctx: &ViewSelectContext<'_>,
        query_wire: &[u8],
        out_buf: &mut [u8],
        is_tcp: bool,
    ) -> Result<Option<QueryResponseMeta>, EncodeError> {
        if let Some(view) = self.select_context(ctx) {
            view.engine()
                .handle_query_with_meta(query_wire, out_buf, is_tcp)
        } else {
            write_refused_query_with_meta(
                query_wire,
                out_buf,
                is_tcp,
                ResourceLimits::DEFAULT,
                DEFAULT_UDP_PAYLOAD_SIZE,
            )
        }
    }

    /// Dispatches `query_wire` to the isolated view matching `client_ip`.
    ///
    /// Returns `Ok(None)` for runt packets shorter than 12 bytes. When no view matches, emits
    /// `REFUSED` (`QR=1, AA=0, RA=0`) without querying any other view's zones.
    pub fn handle_query_for(
        &self,
        client_ip: IpAddr,
        query_wire: &[u8],
        out_buf: &mut [u8],
        is_tcp: bool,
    ) -> Result<Option<usize>, EncodeError> {
        self.handle_query_for_with_meta(client_ip, query_wire, out_buf, is_tcp)
            .map(|opt| opt.map(|meta| meta.len))
    }

    /// Dispatches `query_wire` to the isolated view matching `client_ip` and returns encoded
    /// response metadata directly without reparsing the output buffer.
    pub fn handle_query_for_with_meta(
        &self,
        client_ip: IpAddr,
        query_wire: &[u8],
        out_buf: &mut [u8],
        is_tcp: bool,
    ) -> Result<Option<QueryResponseMeta>, EncodeError> {
        if let Some(view) = self.select(client_ip) {
            view.engine()
                .handle_query_with_meta(query_wire, out_buf, is_tcp)
        } else {
            write_refused_query_with_meta(
                query_wire,
                out_buf,
                is_tcp,
                ResourceLimits::DEFAULT,
                DEFAULT_UDP_PAYLOAD_SIZE,
            )
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use dnsr_proto::{
        HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RDataRef, RecordClass,
        RecordType, ResponseCode, Serial, WireWriter,
    };
    use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};

    use super::*;
    use crate::config::AuthoritativeConfig;

    fn make_engine_with_zones(zones: &[(&str, &str)]) -> AuthoritativeEngine {
        let catalog = ZoneCatalog::new();
        for &(origin_str, body) in zones {
            let origin = Name::from_presentation(origin_str).unwrap();
            let doc = parse_zone(body, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
            let snap = compile_snapshot(
                &doc,
                ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
                ZoneLimits::DEFAULT,
            )
            .unwrap();
            catalog.insert_or_publish(snap).unwrap();
        }
        AuthoritativeEngine::new(catalog, AuthoritativeConfig::default())
    }

    fn build_query(qname: &str, opt: Option<OptRecord>) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x2026,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation(qname).unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        if let Some(o) = opt {
            b.set_edns(&o).unwrap();
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[test]
    fn ip_net_normalization_bounds_and_family_isolation() {
        let v4_0: IpNet = "192.0.2.55/0".parse().unwrap();
        assert_eq!(v4_0.to_string(), "0.0.0.0/0");
        assert!(v4_0.contains("203.0.113.9".parse().unwrap()));
        assert!(!v4_0.contains("2001:db8::1".parse().unwrap()));

        let v4_24: IpNet = "10.20.30.40/24".parse().unwrap();
        assert_eq!(v4_24.to_string(), "10.20.30.0/24");
        assert!(v4_24.contains("10.20.30.255".parse().unwrap()));
        assert!(!v4_24.contains("10.20.31.1".parse().unwrap()));
        // IPv4-mapped IPv6 must not match an IPv4 prefix.
        assert!(!v4_24.contains("::ffff:10.20.30.1".parse().unwrap()));

        let v4_32: IpNet = "192.0.2.1/32".parse().unwrap();
        assert!(v4_32.contains("192.0.2.1".parse().unwrap()));
        assert!(!v4_32.contains("192.0.2.2".parse().unwrap()));

        let v6_0: IpNet = "2001:db8::1/0".parse().unwrap();
        assert_eq!(v6_0.to_string(), "::/0");
        assert!(v6_0.contains("fe80::1".parse().unwrap()));
        assert!(!v6_0.contains("127.0.0.1".parse().unwrap()));

        let v6_48: IpNet = "2001:db8:abcd:1234::1/48".parse().unwrap();
        assert_eq!(v6_48.to_string(), "2001:db8:abcd::/48");
        assert!(v6_48.contains("2001:db8:abcd:ffff::9".parse().unwrap()));
        assert!(!v6_48.contains("2001:db8:abce::1".parse().unwrap()));

        let v6_128: IpNet = "2001:db8::42/128".parse().unwrap();
        assert!(v6_128.contains("2001:db8::42".parse().unwrap()));
        assert!(!v6_128.contains("2001:db8::43".parse().unwrap()));

        assert!(matches!(
            "10.0.0.1/33".parse::<IpNet>(),
            Err(IpNetError::PrefixOutOfRange { value: 33, max: 32 })
        ));
        assert!(matches!(
            "2001:db8::/129".parse::<IpNet>(),
            Err(IpNetError::PrefixOutOfRange {
                value: 129,
                max: 128
            })
        ));
        assert_eq!("10.0.0.1".parse::<IpNet>(), Err(IpNetError::InvalidFormat));
        assert_eq!(
            "10.0.0.1/8/1".parse::<IpNet>(),
            Err(IpNetError::InvalidFormat)
        );
        assert_eq!(
            "not-an-ip/24".parse::<IpNet>(),
            Err(IpNetError::InvalidAddress)
        );
        assert_eq!(
            "10.0.0.1/abc".parse::<IpNet>(),
            Err(IpNetError::InvalidPrefixSyntax)
        );
    }

    #[test]
    fn split_horizon_views_isolate_zones_and_refuse_unmatched_clients() {
        let internal_engine = make_engine_with_zones(&[
            (
                "example.my.",
                "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\napp IN A 10.0.0.10\n",
            ),
            (
                "corp.internal.",
                "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\nsecret IN A 10.0.0.99\n",
            ),
        ]);
        let narrow_engine = make_engine_with_zones(&[(
            "example.my.",
            "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\napp IN A 10.1.0.10\n",
        )]);
        let external_engine = make_engine_with_zones(&[(
            "example.my.",
            "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\napp IN A 198.51.100.10\n",
        )]);

        // Narrow view precedes broad 10.0.0.0/8 view -> first match wins.
        let router = ViewRouter::new(
            vec![
                DnsView::new("ops", vec!["10.1.0.0/16".parse().unwrap()], narrow_engine),
                DnsView::new(
                    "internal",
                    vec!["10.0.0.0/8".parse().unwrap()],
                    internal_engine,
                ),
            ],
            Some(DnsView::new("external", Vec::new(), external_engine)),
        );

        let q_app = build_query("app.example.my.", None);
        let q_secret = build_query("secret.corp.internal.", None);
        let mut out = [0u8; 512];

        // 10.1.0.5 matches "ops" first.
        let len = router
            .handle_query_for("10.1.0.5".parse().unwrap(), &q_app, &mut out, false)
            .unwrap()
            .unwrap();
        let v_ops = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v_ops.answers().next().unwrap().rdata(),
            RDataRef::A("10.1.0.10".parse().unwrap())
        );

        // 10.2.0.5 matches "internal".
        let len = router
            .handle_query_for("10.2.0.5".parse().unwrap(), &q_app, &mut out, false)
            .unwrap()
            .unwrap();
        let v_int = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v_int.answers().next().unwrap().rdata(),
            RDataRef::A("10.0.0.10".parse().unwrap())
        );

        // External client sees external IP and gets REFUSED for internal-only zone.
        let len = router
            .handle_query_for("203.0.113.5".parse().unwrap(), &q_app, &mut out, false)
            .unwrap()
            .unwrap();
        let v_ext = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v_ext.answers().next().unwrap().rdata(),
            RDataRef::A("198.51.100.10".parse().unwrap())
        );

        let len = router
            .handle_query_for("203.0.113.5".parse().unwrap(), &q_secret, &mut out, false)
            .unwrap()
            .unwrap();
        let v_ref = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v_ref.header().flags.rcode(), ResponseCode::REFUSED);
        assert!(!v_ref.header().flags.is_authoritative());
        assert!(!v_ref.header().flags.recursion_available());

        // Router without default_view refuses unmatched clients, drops runts, and answers BADVERS.
        let closed_router = ViewRouter::new(Vec::new(), None);
        assert_eq!(
            closed_router.handle_query_for("192.0.2.1".parse().unwrap(), &[1, 2], &mut out, false),
            Ok(None)
        );
        let q_edns = build_query(
            "app.example.my.",
            Some(OptRecord::default().with_dnssec_ok(true)),
        );
        let len = closed_router
            .handle_query_for("192.0.2.1".parse().unwrap(), &q_edns, &mut out, false)
            .unwrap()
            .unwrap();
        let v_closed = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v_closed.header().flags.rcode(), ResponseCode::REFUSED);
        assert!(v_closed.edns().is_some());

        let q_bv = build_query(
            "app.example.my.",
            Some(OptRecord::default().with_version(1)),
        );
        let len = closed_router
            .handle_query_for("192.0.2.1".parse().unwrap(), &q_bv, &mut out, false)
            .unwrap()
            .unwrap();
        let v_bv = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        let opt = v_bv.edns().unwrap();
        assert_eq!(
            v_bv.header().extended_rcode(opt.extended_rcode()),
            ResponseCode::BADVERS
        );
    }

    #[test]
    fn view_select_context_ands_clients_destinations_tsig_and_rd() {
        let eng_tsig = make_engine_with_zones(&[]);
        let eng_dest = make_engine_with_zones(&[]);
        let eng_rd = make_engine_with_zones(&[]);
        let eng_default = make_engine_with_zones(&[]);

        let key_ops = Name::from_presentation("ops-key.").unwrap();
        let key_ops_upper = Name::from_presentation("OPS-KEY.").unwrap();
        let key_other = Name::from_presentation("other-key.").unwrap();

        let router = ViewRouter::new(
            vec![
                DnsView::with_match(
                    "ops-tsig",
                    ViewMatch {
                        clients: vec!["10.0.0.0/8".parse().unwrap()],
                        destinations: vec!["192.0.2.53/32".parse().unwrap()],
                        tsig_keys: vec![key_ops],
                        match_recursive_only: true,
                    },
                    eng_tsig,
                ),
                DnsView::with_match(
                    "dest-only",
                    ViewMatch {
                        clients: Vec::new(),
                        destinations: vec!["198.51.100.53/32".parse().unwrap()],
                        tsig_keys: Vec::new(),
                        match_recursive_only: false,
                    },
                    eng_dest,
                ),
                DnsView::with_match(
                    "recursive-only",
                    ViewMatch {
                        clients: vec!["10.0.0.0/8".parse().unwrap()],
                        destinations: Vec::new(),
                        tsig_keys: Vec::new(),
                        match_recursive_only: true,
                    },
                    eng_rd,
                ),
            ],
            Some(DnsView::new("fallback", Vec::new(), eng_default)),
        );

        let full_hit = ViewSelectContext {
            client_ip: "10.1.2.3".parse().unwrap(),
            destination_ip: Some("192.0.2.53".parse().unwrap()),
            tsig_key: Some(&key_ops_upper),
            rd: true,
        };
        assert_eq!(router.select_context(&full_hit).unwrap().name(), "ops-tsig");

        // Wrong TSIG key misses ops-tsig and matches recursive-only (RD=1).
        let wrong_key = ViewSelectContext {
            tsig_key: Some(&key_other),
            ..full_hit
        };
        assert_eq!(
            router.select_context(&wrong_key).unwrap().name(),
            "recursive-only"
        );

        // RD=0 misses both ops-tsig and recursive-only, falls back to default.
        let non_rec = ViewSelectContext {
            rd: false,
            ..full_hit
        };
        assert_eq!(router.select_context(&non_rec).unwrap().name(), "fallback");

        // Destination-only view matches any client IP hitting 198.51.100.53.
        let dest_hit = ViewSelectContext {
            client_ip: "203.0.113.9".parse().unwrap(),
            destination_ip: Some("198.51.100.53".parse().unwrap()),
            tsig_key: None,
            rd: false,
        };
        assert_eq!(
            router.select_context(&dest_hit).unwrap().name(),
            "dest-only"
        );
        assert!(router.find_view("dest-only").is_some());
        assert!(router.find_view("fallback").is_some());
        assert!(router.find_view("missing").is_none());
    }

    #[test]
    fn cidr_index_matches_linear_scan_across_overlapping_v4_v6_and_predicates() {
        struct XorShift64(u64);
        impl XorShift64 {
            fn next(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn next_u128(&mut self) -> u128 {
                (u128::from(self.next()) << 64) | u128::from(self.next())
            }
        }

        let mut rng = XorShift64(0xD15E_A5E5_C0DE_2027);
        let shared_eng = make_engine_with_zones(&[]);
        let key_a = Name::from_presentation("key-a.").unwrap();
        let key_b = Name::from_presentation("key-b.").unwrap();
        let dst_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let dst_b = IpAddr::V6("2001:db8::53".parse().unwrap());

        let mut views = Vec::new();
        // Force deep overlap across /0..=/32 and /0..=/128, plus unconstrained and conditional rules.
        for i in 0..2_200usize {
            let mut clients = Vec::new();
            let roll = rng.next() % 100;
            if roll < 5 {
                // Unconstrained view requiring a secondary predicate.
            } else if roll < 55 {
                let count = 1 + (rng.next() % 2) as usize;
                for _ in 0..count {
                    let prefix = match i % 11 {
                        0 => 0,
                        1 => 32,
                        _ => (rng.next() % 33) as u8,
                    };
                    let addr = Ipv4Addr::from_bits(rng.next() as u32);
                    clients.push(IpNet::new_v4(addr, prefix).unwrap());
                }
            } else {
                let count = 1 + (rng.next() % 2) as usize;
                for _ in 0..count {
                    let prefix = match i % 13 {
                        0 => 0,
                        1 => 128,
                        _ => (rng.next() % 129) as u8,
                    };
                    let addr = Ipv6Addr::from_bits(rng.next_u128());
                    clients.push(IpNet::new_v6(addr, prefix).unwrap());
                }
            }
            // Place explicit high-priority overlapping /0 catch-alls late so pruning must stay exact.
            if i == 1_900 {
                clients.push("0.0.0.0/0".parse().unwrap());
            } else if i == 1_901 {
                clients.push("::/0".parse().unwrap());
            }

            let destinations = match rng.next() % 6 {
                0 => vec![IpNet::new_v4(Ipv4Addr::new(192, 0, 2, 1), 32).unwrap()],
                1 => vec![IpNet::new_v6("2001:db8::53".parse().unwrap(), 128).unwrap()],
                _ => Vec::new(),
            };
            let tsig_keys = match rng.next() % 7 {
                0 => vec![key_a.clone()],
                1 => vec![key_b.clone()],
                _ => Vec::new(),
            };
            let match_recursive_only = rng.next().is_multiple_of(5);
            let vm = ViewMatch {
                clients,
                destinations,
                tsig_keys,
                match_recursive_only,
            };
            // Ensure unconstrained entries always carry at least one predicate or skip empty.
            if vm.is_empty() {
                continue;
            }
            views.push(DnsView::with_match(format!("v{i}"), vm, shared_eng.clone()));
        }
        let default_view = DnsView::new("default", Vec::new(), shared_eng);
        let router = ViewRouter::new(views, Some(default_view));

        // Check duplicate/exact-prefix, ancestor/descendant splits, and IPv4-mapped IPv6 isolation.
        let mut probe_ips: Vec<IpAddr> = vec![
            "0.0.0.0".parse().unwrap(),
            "255.255.255.255".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "::".parse().unwrap(),
            "::1".parse().unwrap(),
            "::ffff:10.0.0.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
        ];
        // Include exact network addresses from random rules to hit leaf & internal nodes heavily.
        for (idx, v) in router.views().iter().enumerate() {
            if idx % 3 == 0 {
                for net in v.match_clients() {
                    match *net {
                        IpNet::V4 { addr, .. } => probe_ips.push(IpAddr::V4(addr)),
                        IpNet::V6 { addr, .. } => probe_ips.push(IpAddr::V6(addr)),
                    }
                }
            }
        }
        for _ in 0..500 {
            if (rng.next() & 1) == 0 {
                probe_ips.push(IpAddr::V4(Ipv4Addr::from_bits(rng.next() as u32)));
            } else {
                probe_ips.push(IpAddr::V6(Ipv6Addr::from_bits(rng.next_u128())));
            }
        }

        let dests = [None, Some(dst_a), Some(dst_b)];
        let keys = [None, Some(&key_a), Some(&key_b)];
        let rds = [false, true];
        for (pidx, ip) in probe_ips.iter().enumerate() {
            let ctx = ViewSelectContext {
                client_ip: *ip,
                destination_ip: dests[pidx % dests.len()],
                tsig_key: keys[(pidx / 3) % keys.len()],
                rd: rds[(pidx / 9) % rds.len()],
            };
            let indexed = router.select_context(&ctx).map(DnsView::name);
            let linear = router
                .views()
                .iter()
                .find(|v| v.matches_context(&ctx))
                .or_else(|| router.default_view())
                .map(DnsView::name);
            assert_eq!(
                indexed, linear,
                "mismatch for ctx={ctx:?}: indexed={indexed:?}, linear={linear:?}"
            );
        }
    }
}
