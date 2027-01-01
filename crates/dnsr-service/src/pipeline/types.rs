//! Pipeline configuration, client profile, access-control, and metadata types.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use dnsr_authoritative::{ViewMatch, ViewRouter};
use dnsr_net::ClientSubnet;
use dnsr_observe::Observer;
use dnsr_policy::{ClientCidr, PolicySnapshot, RebindingConfig};
use dnsr_proto::{DEFAULT_EDNS_UDP_PAYLOAD_SIZE, Name, NameRef};
use dnsr_resolver::EmbeddedResolver;

use crate::decisions::DecisionLog;
use crate::dns64::Dns64Config;
use crate::service::ServiceResponse;

pub(super) const MIN_UDP_PAYLOAD_SIZE: u16 = 512;
pub(super) const REDIRECT_TTL_SECS: u32 = 60;
pub(super) const BASE_OPT_WIRE_LEN: usize = 11;
pub(super) const EDE_OPTION_HEADER_LEN: usize = 6; // 2-byte option code + 2-byte length + 2-byte info-code
pub(super) const MAX_EDE_TEXT_BYTES: usize = 64;

/// CIDR-scoped client profile selecting a protective policy snapshot, optional upstream resolver
/// group, and optional cache partition key.
#[derive(Debug, Clone)]
pub struct ClientProfile {
    /// Human-readable profile name recorded in [`DecisionRecord`](crate::DecisionRecord).
    pub name: String,
    /// Client CIDR prefixes matching this profile (strict address-family matching).
    pub networks: Vec<ClientCidr>,
    /// Optional per-profile protective policy overriding the pipeline default policy.
    pub policy: Option<Arc<PolicySnapshot>>,
    /// Optional named upstream resolver group selecting which upstream pool handles queries.
    pub resolver_group: Option<String>,
    /// Optional cache partition key isolating cached entries independently from upstream group.
    pub cache_partition: Option<String>,
    /// Backwards-compatible fallback alias for `resolver_group` and `cache_partition`.
    pub resolver_profile: Option<String>,
}

impl ClientProfile {
    /// Returns `true` when `client_ip` matches any CIDR prefix in this profile.
    #[must_use]
    pub fn matches(&self, client_ip: IpAddr) -> bool {
        self.networks.iter().any(|cidr| cidr.contains(client_ip))
    }

    /// Returns the effective explicit upstream resolver group, if configured.
    #[must_use]
    pub fn effective_resolver_group(&self) -> Option<&str> {
        self.resolver_group
            .as_deref()
            .or(self.resolver_profile.as_deref())
    }

    /// Returns the effective cache partition key, defaulting to [`Self::name`].
    #[must_use]
    pub fn effective_cache_partition(&self) -> &str {
        self.cache_partition
            .as_deref()
            .or(self.resolver_profile.as_deref())
            .unwrap_or(self.name.as_str())
    }
}

/// Disposition applied to clients that do not match any configured [`ClientProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnmatchedClientPolicy {
    /// Refuse all queries from unmatched clients (`REFUSED`).
    Refuse,
    /// Answer local authoritative zones for unmatched clients while refusing forwarding.
    #[default]
    AuthoritativeOnly,
    /// Permit both local authoritative queries and forwarding for unmatched clients.
    AllowForwarding,
}

/// Explicit client admission rules enforced by [`DnsPipeline`] before engine dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessControl {
    /// Optional CIDRs permitted to query local authoritative zones (`empty` = allow all).
    pub permitted_authoritative_clients: Vec<ClientCidr>,
    /// Optional CIDRs permitted to trigger forwarding resolution (`empty` = allow all).
    pub permitted_recursive_clients: Vec<ClientCidr>,
    /// Disposition applied when no [`ClientProfile`] matches `client_ip`.
    pub unmatched_client_policy: UnmatchedClientPolicy,
    /// Optional fallback profile name selected when no profile CIDR matches.
    pub default_profile: Option<String>,
}

impl Default for AccessControl {
    fn default() -> Self {
        Self {
            permitted_authoritative_clients: Vec::new(),
            permitted_recursive_clients: Vec::new(),
            unmatched_client_policy: UnmatchedClientPolicy::AuthoritativeOnly,
            default_profile: None,
        }
    }
}

/// Privacy-first selective RFC 7871 EDNS Client Subnet configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcsConfig {
    /// Enables outbound ECS emission when `true` (default `false`).
    pub enabled: bool,
    /// IPv4 prefix length emitted to upstreams (`0..=32`, default `24`).
    pub ipv4_prefix: u8,
    /// IPv6 prefix length emitted to upstreams (`0..=128`, default `56`).
    pub ipv6_prefix: u8,
    /// Domain suffixes permitted to carry masked ECS.
    pub allow_domains: Vec<Name>,
    /// Client CIDRs permitted to emit masked ECS.
    pub allow_clients: Vec<ClientCidr>,
}

impl Default for EcsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv4_prefix: 24,
            ipv6_prefix: 56,
            allow_domains: Vec::new(),
            allow_clients: Vec::new(),
        }
    }
}

impl EcsConfig {
    /// Returns a masked [`ClientSubnet`] when ECS is enabled and matches either `allow_domains`
    /// or `allow_clients`.
    #[must_use]
    pub fn select_subnet(&self, client_ip: IpAddr, qname: NameRef<'_>) -> Option<ClientSubnet> {
        if !self.enabled {
            return None;
        }
        let domain_ok = self
            .allow_domains
            .iter()
            .any(|suffix| qname.is_subdomain_of(suffix.as_name_ref()));
        let client_ok = self
            .allow_clients
            .iter()
            .any(|cidr| cidr.contains(client_ip));
        (domain_ok || client_ok)
            .then(|| ClientSubnet::masked(client_ip, self.ipv4_prefix, self.ipv6_prefix))
    }
}

/// Configuration knobs controlling [`DnsPipeline`] defaults and bounds.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Default upstream resolver profile used when no matching [`ClientProfile`] specifies one.
    pub default_resolver_profile: String,
    /// Maximum EDNS(0) UDP payload size advertised by this pipeline.
    pub max_udp_payload_size: u16,
    /// Capacity of the bounded [`DecisionLog`] ring buffer.
    pub decision_log_capacity: usize,
    /// Client admission rules applied before authoritative or forwarding execution.
    pub access_control: AccessControl,
    /// Optional response-phase DNS rebinding protection for external forwarded answers.
    pub rebinding: Option<RebindingConfig>,
    /// Optional privacy-first selective RFC 7871 EDNS Client Subnet configuration.
    pub ecs: Option<EcsConfig>,
    /// Optional RFC 6147 DNS64 synthesis configuration.
    pub dns64: Option<Dns64Config>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            default_resolver_profile: String::from("default"),
            max_udp_payload_size: DEFAULT_EDNS_UDP_PAYLOAD_SIZE,
            decision_log_capacity: 256,
            access_control: AccessControl::default(),
            rebinding: None,
            ecs: None,
            dns64: None,
        }
    }
}

/// Suffix-based conditional forwarding rule routing matching domains to a named resolver group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalForwardRule {
    /// Domain suffix matched via [`Name::is_subdomain_of`].
    pub suffix: Name,
    /// Target named upstream resolver group.
    pub group: String,
    /// When `true`, bypasses both cache lookup and cache insertion for matching queries.
    pub no_cache: bool,
    /// When `true`, omits the outbound EDNS(0) `OPT` record on upstream queries.
    pub no_edns: bool,
}

/// Per-view resolution context uniting policy composition, recursion permission, upstream
/// resolver selection, cache partition isolation, and per-view conditional forwarding.
#[derive(Debug, Clone)]
pub struct ViewContext {
    /// View identifier matching [`dnsr_authoritative::DnsView::name`].
    pub name: String,
    /// Selector matching inbound query context.
    pub view_match: ViewMatch,
    /// Optional per-view recursion permission (`Some(false)` refuses non-authoritative forwarding).
    pub recursion: Option<bool>,
    /// Optional named upstream resolver group overriding the pipeline default resolver.
    pub resolver_group: Option<String>,
    /// Optional cache partition key isolating cached responses for this view.
    pub cache_partition: Option<String>,
    /// Optional composed `[policy_sets]` snapshot evaluated for queries matching this view.
    pub policy: Option<Arc<PolicySnapshot>>,
    /// Per-view conditional forwarding rules (sorted longest-suffix first).
    pub conditional_forwards: Vec<ConditionalForwardRule>,
}

/// Frozen immutable L7 async DNS query pipeline uniting client admission, protective policy/RPZ,
/// authoritative zones, forwarding resolution with caching and serve-stale, structured decision
/// logs, and telemetry.
///
/// Contains no interior mutability on routing, profiles, policy, or admission state so published
/// execution always matches its owning snapshot revision.
pub struct DnsPipeline<U, T> {
    pub(super) profiles: Arc<[ClientProfile]>,
    pub(super) view_contexts: Arc<[ViewContext]>,
    pub(super) default_policy: Option<Arc<PolicySnapshot>>,
    pub(super) access_control: AccessControl,
    pub(super) rebinding: Option<Arc<RebindingConfig>>,
    pub(super) ecs: Option<Arc<EcsConfig>>,
    pub(super) dns64: Option<Arc<Dns64Config>>,
    pub(super) router: Arc<ViewRouter>,
    pub(super) resolver: Option<Arc<EmbeddedResolver<U, T>>>,
    pub(super) named_resolvers: Arc<HashMap<String, Arc<EmbeddedResolver<U, T>>>>,
    pub(super) conditional_rules: Arc<[ConditionalForwardRule]>,
    pub(super) observer: Arc<dyn Observer>,
    pub(super) decisions: Arc<DecisionLog>,
    pub(super) default_resolver_profile: String,
    pub(super) max_udp_payload_size: u16,
}

/// Outcome of [`DnsPipeline::try_handle_sync_with_meta`], carrying response metadata for
/// exact telemetry without reparsing the encoded wire packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncFastPathMeta {
    /// Query was handled synchronously without async I/O or task spawning.
    Handled(Option<ServiceResponse>),
    /// Query requires async execution (cache miss, stale/negative check, or upstream I/O).
    NeedsAsync,
}

pub(super) struct DecisionMeta<'a> {
    pub(super) profile: &'a str,
    pub(super) qname: Option<NameRef<'a>>,
    pub(super) action: &'static str,
    pub(super) matched_rule_id: Option<String>,
    pub(super) ede_code: Option<u16>,
    pub(super) served_stale: bool,
}
