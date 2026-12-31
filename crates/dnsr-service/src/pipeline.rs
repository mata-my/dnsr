//! Composed L7 async DNS query pipeline uniting client profiles, protective policy/RPZ,
//! authoritative zones, forwarding resolution, [`DecisionLog`], and [`Observer`] telemetry.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dnsr_authoritative::ViewRouter;
use dnsr_net::{ClientSubnet, DnsTransport, SyncFastPath};
use dnsr_observe::{Observer, QueryObservation, TransportKind};
use dnsr_policy::{
    ClientCidr, PolicyAction, PolicyDecision, PolicyQuery, PolicyResponseContext, PolicySnapshot,
    RebindingConfig,
};
use dnsr_proto::{
    DEFAULT_EDNS_UDP_PAYLOAD_SIZE, EdnsOption, EncodeError, ExtendedDnsError, ExtendedDnsErrorCode,
    HEADER_LEN, HeaderFlags, MAX_NAME_LEN, MessageBuilder, MessageView, Name, NameRef,
    OperationCode, OptRecord, Question, RecordClass, RecordType, ResourceLimits, ResourceRecord,
    ResponseCode, Ttl, WireWriter,
};
use dnsr_resolver::{EmbeddedResolver, ResolveRequest, ResolveStatus};

use crate::decisions::{DecisionLog, DecisionRecord, redact_client_ip};
use crate::dns64::Dns64Config;
use crate::service::{AsyncQueryService, QueryContext, ServiceFuture, ServiceResponse};
use crate::validated::{QueryValidationError, ValidatedQuery};

const MIN_UDP_PAYLOAD_SIZE: u16 = 512;
const REDIRECT_TTL_SECS: u32 = 60;
const BASE_OPT_WIRE_LEN: usize = 11;
const EDE_OPTION_HEADER_LEN: usize = 6; // 2-byte option code + 2-byte length + 2-byte info-code
const MAX_EDE_TEXT_BYTES: usize = 64;

/// CIDR-scoped client profile selecting a protective policy snapshot, optional upstream resolver
/// group, and optional cache partition key.
#[derive(Debug, Clone)]
pub struct ClientProfile {
    /// Human-readable profile name recorded in [`DecisionRecord`].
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
            unmatched_client_policy: UnmatchedClientPolicy::AllowForwarding,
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

/// Frozen immutable L7 async DNS query pipeline uniting client admission, protective policy/RPZ,
/// authoritative zones, forwarding resolution with caching and serve-stale, structured decision
/// logs, and telemetry.
///
/// Contains no interior mutability on routing, profiles, policy, or admission state so published
/// execution always matches its owning snapshot revision.
pub struct DnsPipeline<U, T> {
    profiles: Arc<[ClientProfile]>,
    default_policy: Option<Arc<PolicySnapshot>>,
    access_control: AccessControl,
    rebinding: Option<Arc<RebindingConfig>>,
    ecs: Option<Arc<EcsConfig>>,
    dns64: Option<Arc<Dns64Config>>,
    router: Arc<ViewRouter>,
    resolver: Option<Arc<EmbeddedResolver<U, T>>>,
    named_resolvers: Arc<HashMap<String, Arc<EmbeddedResolver<U, T>>>>,
    conditional_rules: Arc<[ConditionalForwardRule]>,
    observer: Arc<dyn Observer>,
    decisions: Arc<DecisionLog>,
    default_resolver_profile: String,
    max_udp_payload_size: u16,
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

struct DecisionMeta<'a> {
    profile: &'a str,
    qname: Option<NameRef<'a>>,
    action: &'static str,
    matched_rule_id: Option<String>,
    ede_code: Option<u16>,
    served_stale: bool,
}

impl<U, T> DnsPipeline<U, T>
where
    U: DnsTransport + 'static,
    T: DnsTransport + 'static,
{
    /// Constructs a new `DnsPipeline` from a [`ViewRouter`], optional [`EmbeddedResolver`],
    /// optional default [`PolicySnapshot`], ordered [`ClientProfile`]s, and an [`Observer`].
    #[must_use]
    pub fn new(
        config: PipelineConfig,
        router: ViewRouter,
        resolver: Option<Arc<EmbeddedResolver<U, T>>>,
        default_policy: Option<Arc<PolicySnapshot>>,
        profiles: Vec<ClientProfile>,
        observer: Arc<dyn Observer>,
    ) -> Self {
        let decisions = Arc::new(DecisionLog::new(config.decision_log_capacity));
        Self::with_shared_state(
            config,
            Arc::new(router),
            resolver,
            default_policy,
            profiles,
            observer,
            decisions,
        )
    }

    /// Constructs a `DnsPipeline` sharing caller-owned `router`, `observer`, and `decisions`
    /// handles so atomic runtime snapshot reloads preserve metrics and decision history.
    #[must_use]
    pub fn with_shared_state(
        config: PipelineConfig,
        router: Arc<ViewRouter>,
        resolver: Option<Arc<EmbeddedResolver<U, T>>>,
        default_policy: Option<Arc<PolicySnapshot>>,
        profiles: Vec<ClientProfile>,
        observer: Arc<dyn Observer>,
        decisions: Arc<DecisionLog>,
    ) -> Self {
        Self::with_named_resolvers(
            config,
            router,
            resolver,
            HashMap::new(),
            Vec::new(),
            default_policy,
            profiles,
            observer,
            decisions,
        )
    }

    /// Constructs a frozen `DnsPipeline` with named upstream resolver groups and conditional
    /// suffix forwarding rules (sorted longest-suffix first for deterministic matching).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn with_named_resolvers(
        config: PipelineConfig,
        router: Arc<ViewRouter>,
        resolver: Option<Arc<EmbeddedResolver<U, T>>>,
        named_resolvers: HashMap<String, Arc<EmbeddedResolver<U, T>>>,
        mut conditional_rules: Vec<ConditionalForwardRule>,
        default_policy: Option<Arc<PolicySnapshot>>,
        profiles: Vec<ClientProfile>,
        observer: Arc<dyn Observer>,
        decisions: Arc<DecisionLog>,
    ) -> Self {
        conditional_rules.sort_by_key(|rule| std::cmp::Reverse(rule.suffix.label_count()));
        Self {
            profiles: Arc::from(profiles),
            default_policy,
            access_control: config.access_control,
            rebinding: config.rebinding.map(Arc::new),
            ecs: config.ecs.map(Arc::new),
            dns64: config.dns64.map(Arc::new),
            router,
            resolver,
            named_resolvers: Arc::new(named_resolvers),
            conditional_rules: Arc::from(conditional_rules),
            observer,
            decisions,
            default_resolver_profile: config.default_resolver_profile,
            max_udp_payload_size: config.max_udp_payload_size.max(MIN_UDP_PAYLOAD_SIZE),
        }
    }

    /// Returns a cloned handle to the frozen [`ViewRouter`].
    #[must_use]
    pub fn router(&self) -> Arc<ViewRouter> {
        Arc::clone(&self.router)
    }

    /// Returns a reference to the bounded [`DecisionLog`].
    #[must_use]
    pub const fn decisions(&self) -> &Arc<DecisionLog> {
        &self.decisions
    }

    /// Returns a reference to the attached [`Observer`].
    #[must_use]
    pub const fn observer(&self) -> &Arc<dyn Observer> {
        &self.observer
    }

    fn select_profile(&self, client_ip: IpAddr) -> Option<&ClientProfile> {
        self.profiles
            .iter()
            .find(|p| p.matches(client_ip))
            .or_else(|| {
                self.access_control
                    .default_profile
                    .as_deref()
                    .and_then(|name| self.profiles.iter().find(|p| p.name == name))
            })
    }

    fn active_default_policy(&self) -> Option<Arc<PolicySnapshot>> {
        self.default_policy.clone()
    }

    fn is_authoritative_permitted(&self, client_ip: IpAddr) -> bool {
        self.access_control
            .permitted_authoritative_clients
            .is_empty()
            || self
                .access_control
                .permitted_authoritative_clients
                .iter()
                .any(|cidr| cidr.contains(client_ip))
    }

    fn is_recursive_permitted(&self, client_ip: IpAddr) -> bool {
        self.access_control.permitted_recursive_clients.is_empty()
            || self
                .access_control
                .permitted_recursive_clients
                .iter()
                .any(|cidr| cidr.contains(client_ip))
    }

    fn record_and_observe(
        &self,
        ctx: &QueryContext,
        elapsed_us: u64,
        resp: ServiceResponse,
        meta: DecisionMeta<'_>,
        reason: impl FnOnce() -> String,
    ) {
        let is_blocked = matches!(meta.action, "refuse" | "nxdomain" | "nodata" | "redirect");
        if self.decisions.should_record(is_blocked) {
            let cfg = self.decisions.config();
            let ts = if ctx.received_at_us > 0 {
                ctx.received_at_us / 1_000_000
            } else {
                current_epoch_secs()
            };
            let qname = if cfg.redact_qname {
                String::from("[redacted]")
            } else {
                meta.qname
                    .as_ref()
                    .map_or_else(String::new, ToString::to_string)
            };
            let matched_rule_id = if cfg.redact_qname {
                meta.matched_rule_id.map(|_| String::from("[redacted]"))
            } else {
                meta.matched_rule_id
            };
            self.decisions.record(DecisionRecord {
                timestamp_epoch_secs: ts,
                client_ip: redact_client_ip(ctx.client_ip, cfg.client_redaction),
                profile: meta.profile.to_owned(),
                qname,
                qtype: resp.qtype,
                action: meta.action,
                matched_rule_id,
                ede_code: meta.ede_code,
                rcode: resp.rcode,
                served_stale: meta.served_stale,
                reason: reason(),
            });
        }
        self.observer.on_query(&QueryObservation {
            transport: ctx.transport,
            qtype: resp.qtype,
            rcode: resp.rcode,
            truncated: resp.truncated,
            latency_us: elapsed_us,
            response_bytes: resp.bytes_written,
        });
    }

    /// Attempts to answer `query_wire` synchronously without spawning a task or allocating
    /// per-query `Vec<ResourceRecord>` buffers on warm positive cache hits.
    pub fn try_handle_sync(
        &self,
        ctx: &QueryContext,
        query_wire: &[u8],
        out_buf: &mut [u8],
    ) -> SyncFastPath {
        match self.try_handle_sync_with_meta(ctx, query_wire, out_buf) {
            SyncFastPathMeta::Handled(Some(resp)) => {
                SyncFastPath::Handled(Some(resp.bytes_written))
            }
            SyncFastPathMeta::Handled(None) => SyncFastPath::Handled(None),
            SyncFastPathMeta::NeedsAsync => SyncFastPath::NeedsAsync,
        }
    }

    /// Attempts to answer `query_wire` synchronously, returning encoded [`ServiceResponse`]
    /// metadata for exact metrics reporting.
    pub fn try_handle_sync_with_meta(
        &self,
        ctx: &QueryContext,
        query_wire: &[u8],
        out_buf: &mut [u8],
    ) -> SyncFastPathMeta {
        let is_tcp = ctx.transport == TransportKind::Tcp;
        if query_wire.len() < HEADER_LEN {
            return SyncFastPathMeta::Handled(None);
        }
        let qview = match MessageView::parse(query_wire, ResourceLimits::DEFAULT) {
            Ok(v) => v,
            Err(_) => {
                let id = read_u16_be_sync(query_wire, 0).unwrap_or(0);
                let flags = HeaderFlags::from_u16(read_u16_be_sync(query_wire, 2).unwrap_or(0));
                let Ok(resp) = encode_error_only(out_buf, id, flags, ResponseCode::FORMERR, None)
                else {
                    return SyncFastPathMeta::NeedsAsync;
                };
                self.record_and_observe(
                    ctx,
                    0,
                    resp,
                    DecisionMeta {
                        profile: "default",
                        qname: None,
                        action: "local_error",
                        matched_rule_id: None,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("malformed_query"),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }
        };

        let header = qview.header();
        let id = header.id;
        let qflags = header.flags;
        if qflags.is_response() {
            return SyncFastPathMeta::Handled(None);
        }
        if qflags.opcode() != OperationCode::QUERY {
            let Ok(resp) = encode_error_only(out_buf, id, qflags, ResponseCode::NOTIMP, None)
            else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: "default",
                    qname: None,
                    action: "local_error",
                    matched_rule_id: None,
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("unsupported_opcode"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        }
        if header.qdcount != 1 {
            let Ok(resp) = encode_error_only(out_buf, id, qflags, ResponseCode::FORMERR, None)
            else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: "default",
                    qname: None,
                    action: "local_error",
                    matched_rule_id: None,
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("malformed_query"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        }

        let client_edns = qview.edns();
        if let Some(opt) = client_edns
            && opt.version() > 0
        {
            let Ok(resp) = encode_badvers(out_buf, id, qflags, self.max_udp_payload_size) else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: "default",
                    qname: None,
                    action: "local_error",
                    matched_rule_id: None,
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("unsupported_edns_version"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        }

        let Some(qref) = qview.questions().next() else {
            let Ok(resp) = encode_error_only(out_buf, id, qflags, ResponseCode::FORMERR, None)
            else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: "default",
                    qname: None,
                    action: "local_error",
                    matched_rule_id: None,
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("malformed_query"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        };

        let mut qname_stack = [0u8; MAX_NAME_LEN];
        let Ok(qname_len) = qref.qname().write_uncompressed(&mut qname_stack) else {
            return SyncFastPathMeta::NeedsAsync;
        };
        let Some(qname_bytes) = qname_stack.get(..qname_len) else {
            return SyncFastPathMeta::NeedsAsync;
        };
        let Ok(qname_ref) = NameRef::from_wire_uncompressed(qname_bytes) else {
            return SyncFastPathMeta::NeedsAsync;
        };
        let qtype = qref.qtype();
        let qclass = qref.qclass();
        let cd = qflags.checking_disabled();
        let do_bit = client_edns.is_some_and(|opt| opt.dnssec_ok());
        let client_edns_udp_size = client_edns.map(|opt| opt.udp_payload_size());
        let client_has_edns = client_edns_udp_size.is_some();
        let budget = effective_payload_budget(
            is_tcp,
            client_edns_udp_size,
            self.max_udp_payload_size,
            out_buf.len(),
        );

        // Zero-allocation fast path when no profiles, policy snapshots, conditional rules, or ECS exist.
        if self.profiles.is_empty()
            && self.default_policy.is_none()
            && self.conditional_rules.is_empty()
            && self.ecs.is_none()
            && self.access_control.unmatched_client_policy != UnmatchedClientPolicy::Refuse
        {
            let auth_label_count = self.router.matched_authoritative_zone_label_count_ref(
                ctx.client_ip,
                qname_ref,
                qclass,
            );
            if auth_label_count.is_some() {
                if !self.is_authoritative_permitted(ctx.client_ip) {
                    let Ok(resp) =
                        encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))
                    else {
                        return SyncFastPathMeta::NeedsAsync;
                    };
                    self.record_and_observe(
                        ctx,
                        0,
                        resp,
                        DecisionMeta {
                            profile: "default",
                            qname: Some(qname_ref),
                            action: "refuse",
                            matched_rule_id: None,
                            ede_code: None,
                            served_stale: false,
                        },
                        || String::from("admission_refused"),
                    );
                    return SyncFastPathMeta::Handled(Some(resp));
                }
                return match self.router.handle_query_for_with_meta(
                    ctx.client_ip,
                    query_wire,
                    out_buf,
                    is_tcp,
                ) {
                    Ok(Some(meta)) => {
                        let resp = ServiceResponse {
                            bytes_written: meta.len,
                            rcode: meta.rcode,
                            truncated: meta.truncated,
                            qtype: meta.qtype,
                        };
                        self.record_and_observe(
                            ctx,
                            0,
                            resp,
                            DecisionMeta {
                                profile: "default",
                                qname: Some(qname_ref),
                                action: "authoritative",
                                matched_rule_id: None,
                                ede_code: None,
                                served_stale: false,
                            },
                            || String::from("authoritative_answer"),
                        );
                        SyncFastPathMeta::Handled(Some(resp))
                    }
                    Ok(None) => SyncFastPathMeta::Handled(None),
                    Err(_) => SyncFastPathMeta::NeedsAsync,
                };
            }

            let unmatched_disallows_forward = self.access_control.unmatched_client_policy
                == UnmatchedClientPolicy::AuthoritativeOnly;
            if unmatched_disallows_forward || !self.is_recursive_permitted(ctx.client_ip) {
                let Ok(resp) =
                    encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))
                else {
                    return SyncFastPathMeta::NeedsAsync;
                };
                self.record_and_observe(
                    ctx,
                    0,
                    resp,
                    DecisionMeta {
                        profile: "default",
                        qname: Some(qname_ref),
                        action: "refuse",
                        matched_rule_id: None,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("admission_refused"),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }

            let Some(resolver) = self.resolver.as_ref() else {
                let Ok(resp) =
                    encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))
                else {
                    return SyncFastPathMeta::NeedsAsync;
                };
                self.record_and_observe(
                    ctx,
                    0,
                    resp,
                    DecisionMeta {
                        profile: "default",
                        qname: Some(qname_ref),
                        action: "refuse",
                        matched_rule_id: None,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("no_forwarding_resolver"),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            };

            if self.dns64.is_some() && qtype == RecordType::AAAA {
                return SyncFastPathMeta::NeedsAsync;
            }
            let Some(hit) = resolver.try_resolve_cached_shared(
                self.default_resolver_profile.as_str(),
                qname_ref,
                qtype,
                qclass,
                cd,
                do_bit,
            ) else {
                return SyncFastPathMeta::NeedsAsync;
            };

            if self.rebinding.as_ref().is_some_and(|r| {
                r.response_triggers_rebinding_with_additionals(
                    qname_ref,
                    &hit.records,
                    &hit.additionals,
                )
            }) {
                let question = Question::new(qname_ref.to_owned_name(), qtype, qclass);
                let Ok(resp) = encode_policy_response(
                    out_buf,
                    budget,
                    id,
                    qflags,
                    &question,
                    ResponseCode::REFUSED,
                    &[],
                    client_has_edns,
                    self.max_udp_payload_size,
                    Some(ExtendedDnsErrorCode::BLOCKED),
                    "DNS rebinding blocked",
                ) else {
                    return SyncFastPathMeta::NeedsAsync;
                };
                self.record_and_observe(
                    ctx,
                    0,
                    resp,
                    DecisionMeta {
                        profile: "default",
                        qname: Some(qname_ref),
                        action: "refuse",
                        matched_rule_id: None,
                        ede_code: client_has_edns.then_some(ExtendedDnsErrorCode::BLOCKED.to_u16()),
                        served_stale: false,
                    },
                    || String::from("rebinding_blocked"),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }

            let (opt, opt_reserve) =
                build_opt_and_reserve(client_has_edns, self.max_udp_payload_size, None, "");
            let Ok(resp) = encode_shared_positive_response(
                out_buf,
                budget,
                id,
                qflags,
                qname_ref,
                qtype,
                qclass,
                &hit,
                opt.as_ref(),
                opt_reserve,
            ) else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: "default",
                    qname: Some(qname_ref),
                    action: "forward",
                    matched_rule_id: None,
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("cache_hit"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        }

        // General path with profiles, policy/RPZ, conditional forwarding, or Refuse admission.
        let qname = qref.qname().to_owned_name();
        let question = Question::new(qname.clone(), qtype, qclass);

        let matched_profile = self.select_profile(ctx.client_ip);
        if matched_profile.is_none()
            && self.access_control.unmatched_client_policy == UnmatchedClientPolicy::Refuse
        {
            let Ok(resp) =
                encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))
            else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: "unmatched",
                    qname: Some(qname.as_name_ref()),
                    action: "refuse",
                    matched_rule_id: None,
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("admission_refused"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        }

        let profile_name = matched_profile.map_or("default", |p| p.name.as_str());
        let policy = matched_profile
            .and_then(|p| p.policy.clone())
            .or_else(|| self.active_default_policy());
        let cache_partition = matched_profile.map_or(
            self.default_resolver_profile.as_str(),
            ClientProfile::effective_cache_partition,
        );

        let mut policy_decision: Option<PolicyDecision> = None;
        let mut policy_forward_group: Option<String> = None;
        let mut force_forward = false;

        if let Some(snapshot) = policy {
            let decision = snapshot.evaluate(&PolicyQuery {
                client_ip: ctx.client_ip,
                qname: qname.clone(),
                qtype,
            });
            match &decision.action {
                PolicyAction::Allow
                | PolicyAction::Observe
                | PolicyAction::Tag(_)
                | PolicyAction::Mirror(_) => {
                    policy_decision = Some(decision);
                }
                PolicyAction::Truncate => {
                    let Ok(resp) = encode_truncate_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    ) else {
                        return SyncFastPathMeta::NeedsAsync;
                    };
                    self.record_and_observe(
                        ctx,
                        0,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "truncate",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_truncated"),
                    );
                    return SyncFastPathMeta::Handled(Some(resp));
                }
                PolicyAction::Forward(group) => {
                    policy_forward_group = Some(group.clone());
                    force_forward = true;
                    policy_decision = Some(decision);
                }
                PolicyAction::Refuse => {
                    let Ok(resp) = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::REFUSED,
                        &[],
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    ) else {
                        return SyncFastPathMeta::NeedsAsync;
                    };
                    self.record_and_observe(
                        ctx,
                        0,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "refuse",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_refused"),
                    );
                    return SyncFastPathMeta::Handled(Some(resp));
                }
                PolicyAction::NxDomain => {
                    let Ok(resp) = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::NXDOMAIN,
                        &[],
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    ) else {
                        return SyncFastPathMeta::NeedsAsync;
                    };
                    self.record_and_observe(
                        ctx,
                        0,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "nxdomain",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_blocked"),
                    );
                    return SyncFastPathMeta::Handled(Some(resp));
                }
                PolicyAction::NoData => {
                    let Ok(resp) = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::NOERROR,
                        &[],
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    ) else {
                        return SyncFastPathMeta::NeedsAsync;
                    };
                    self.record_and_observe(
                        ctx,
                        0,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "nodata",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_blocked"),
                    );
                    return SyncFastPathMeta::Handled(Some(resp));
                }
                PolicyAction::Redirect(rdatas) => {
                    let answers: Vec<ResourceRecord> = rdatas
                        .iter()
                        .cloned()
                        .map(|rdata| {
                            ResourceRecord::new(
                                qname.clone(),
                                qclass,
                                Ttl::from_wire(REDIRECT_TTL_SECS),
                                rdata,
                            )
                        })
                        .collect();
                    let Ok(resp) = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::NOERROR,
                        &answers,
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    ) else {
                        return SyncFastPathMeta::NeedsAsync;
                    };
                    self.record_and_observe(
                        ctx,
                        0,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "redirect",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_redirected"),
                    );
                    return SyncFastPathMeta::Handled(Some(resp));
                }
            }
        }

        let matched_conditional = if force_forward {
            None
        } else {
            self.conditional_rules
                .iter()
                .find(|r| qname.is_subdomain_of(&r.suffix))
        };
        let auth_label_count = if force_forward {
            None
        } else {
            self.router
                .matched_authoritative_zone_label_count_ref(ctx.client_ip, qname_ref, qclass)
        };
        let conditional_overrides_auth = matched_conditional
            .zip(auth_label_count)
            .is_some_and(|(rule, auth_labels)| rule.suffix.label_count() > auth_labels);

        if !force_forward && !conditional_overrides_auth && auth_label_count.is_some() {
            if !self.is_authoritative_permitted(ctx.client_ip) {
                let Ok(resp) =
                    encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))
                else {
                    return SyncFastPathMeta::NeedsAsync;
                };
                self.record_and_observe(
                    ctx,
                    0,
                    resp,
                    DecisionMeta {
                        profile: profile_name,
                        qname: Some(qname.as_name_ref()),
                        action: "refuse",
                        matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("admission_refused"),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }
            return match self.router.handle_query_for_with_meta(
                ctx.client_ip,
                query_wire,
                out_buf,
                is_tcp,
            ) {
                Ok(Some(meta)) => {
                    let resp = ServiceResponse {
                        bytes_written: meta.len,
                        rcode: meta.rcode,
                        truncated: meta.truncated,
                        qtype: meta.qtype,
                    };
                    let rule_id = policy_decision
                        .as_ref()
                        .and_then(|d| d.matched_rule_id.clone());
                    let is_mirror = policy_decision
                        .as_ref()
                        .is_some_and(|d| matches!(d.action, PolicyAction::Mirror(_)));
                    let has_policy = policy_decision.is_some();
                    let action_label = if is_mirror { "mirror" } else { "authoritative" };
                    self.record_and_observe(
                        ctx,
                        0,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: action_label,
                            matched_rule_id: rule_id,
                            ede_code: None,
                            served_stale: false,
                        },
                        || {
                            if is_mirror {
                                String::from("policy_mirrored")
                            } else if has_policy {
                                String::from("policy_allowed")
                            } else {
                                String::from("authoritative_answer")
                            }
                        },
                    );
                    SyncFastPathMeta::Handled(Some(resp))
                }
                Ok(None) => SyncFastPathMeta::Handled(None),
                Err(_) => SyncFastPathMeta::NeedsAsync,
            };
        }

        let unmatched_disallows_forward = matched_profile.is_none()
            && self.access_control.unmatched_client_policy
                == UnmatchedClientPolicy::AuthoritativeOnly;
        if unmatched_disallows_forward || !self.is_recursive_permitted(ctx.client_ip) {
            let Ok(resp) =
                encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))
            else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: profile_name,
                    qname: Some(qname.as_name_ref()),
                    action: "refuse",
                    matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("admission_refused"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        }

        let explicit_group: Option<&str> = policy_forward_group
            .as_deref()
            .or_else(|| matched_conditional.map(|r| r.group.as_str()))
            .or_else(|| matched_profile.and_then(ClientProfile::effective_resolver_group));

        let selected_resolver: Option<&EmbeddedResolver<U, T>> = if let Some(group) = explicit_group
        {
            match self.named_resolvers.get(group) {
                Some(r) => Some(r.as_ref()),
                None => {
                    let Ok(resp) =
                        encode_error_only(out_buf, id, qflags, ResponseCode::SERVFAIL, Some(qtype))
                    else {
                        return SyncFastPathMeta::NeedsAsync;
                    };
                    self.record_and_observe(
                        ctx,
                        0,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "servfail",
                            matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                            ede_code: None,
                            served_stale: false,
                        },
                        || String::from("missing_resolver_group"),
                    );
                    return SyncFastPathMeta::Handled(Some(resp));
                }
            }
        } else {
            self.resolver.as_ref().map(Arc::as_ref)
        };

        let Some(resolver) = selected_resolver else {
            let Ok(resp) =
                encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))
            else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: profile_name,
                    qname: Some(qname.as_name_ref()),
                    action: "refuse",
                    matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("no_forwarding_resolver"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        };

        if matched_conditional.is_some_and(|r| r.no_cache || r.no_edns)
            || matched_profile
                .and_then(|p| p.policy.as_ref())
                .is_some_and(|p| p.has_response_rules())
            || self
                .active_default_policy()
                .is_some_and(|p| p.has_response_rules())
            || (self.dns64.is_some() && qtype == RecordType::AAAA)
            || self
                .ecs
                .as_deref()
                .and_then(|cfg| cfg.select_subnet(ctx.client_ip, qname_ref))
                .is_some()
        {
            return SyncFastPathMeta::NeedsAsync;
        }

        let Some(hit) = resolver.try_resolve_cached_shared(
            cache_partition,
            qname_ref,
            qtype,
            qclass,
            cd,
            do_bit,
        ) else {
            return SyncFastPathMeta::NeedsAsync;
        };

        if self.rebinding.as_ref().is_some_and(|r| {
            r.response_triggers_rebinding_with_additionals(
                qname_ref,
                &hit.records,
                &hit.additionals,
            )
        }) {
            let Ok(resp) = encode_policy_response(
                out_buf,
                budget,
                id,
                qflags,
                &question,
                ResponseCode::REFUSED,
                &[],
                client_has_edns,
                self.max_udp_payload_size,
                Some(ExtendedDnsErrorCode::BLOCKED),
                "DNS rebinding blocked",
            ) else {
                return SyncFastPathMeta::NeedsAsync;
            };
            self.record_and_observe(
                ctx,
                0,
                resp,
                DecisionMeta {
                    profile: profile_name,
                    qname: Some(qname_ref),
                    action: "refuse",
                    matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                    ede_code: client_has_edns.then_some(ExtendedDnsErrorCode::BLOCKED.to_u16()),
                    served_stale: false,
                },
                || String::from("rebinding_blocked"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        }

        let rule_id = policy_decision
            .as_ref()
            .and_then(|d| d.matched_rule_id.clone());
        let (opt, opt_reserve) =
            build_opt_and_reserve(client_has_edns, self.max_udp_payload_size, None, "");
        let Ok(resp) = encode_shared_positive_response(
            out_buf,
            budget,
            id,
            qflags,
            qname_ref,
            qtype,
            qclass,
            &hit,
            opt.as_ref(),
            opt_reserve,
        ) else {
            return SyncFastPathMeta::NeedsAsync;
        };
        let is_req_mirror = policy_decision
            .as_ref()
            .is_some_and(|d| matches!(d.action, PolicyAction::Mirror(_)));
        self.record_and_observe(
            ctx,
            0,
            resp,
            DecisionMeta {
                profile: profile_name,
                qname: Some(qname.as_name_ref()),
                action: if is_req_mirror { "mirror" } else { "forward" },
                matched_rule_id: rule_id,
                ede_code: None,
                served_stale: false,
            },
            || {
                if is_req_mirror {
                    String::from("policy_mirrored")
                } else {
                    String::from("cache_hit")
                }
            },
        );
        SyncFastPathMeta::Handled(Some(resp))
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &self,
        ctx: &QueryContext,
        query_wire: &[u8],
        out_buf: &mut [u8],
        elapsed_us: u64,
    ) -> Result<Option<ServiceResponse>, EncodeError> {
        let is_tcp = ctx.transport == TransportKind::Tcp;
        let vq = match ValidatedQuery::parse(query_wire) {
            Ok(Some(v)) => v,
            Ok(None) | Err(QueryValidationError::DropResponsePacket) => return Ok(None),
            Err(QueryValidationError::FormErr { id, flags }) => {
                let resp = encode_error_only(out_buf, id, flags, ResponseCode::FORMERR, None)?;
                self.record_and_observe(
                    ctx,
                    elapsed_us,
                    resp,
                    DecisionMeta {
                        profile: "default",
                        qname: None,
                        action: "local_error",
                        matched_rule_id: None,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("malformed_query"),
                );
                return Ok(Some(resp));
            }
            Err(QueryValidationError::NotImp { id, flags }) => {
                let resp = encode_error_only(out_buf, id, flags, ResponseCode::NOTIMP, None)?;
                self.record_and_observe(
                    ctx,
                    elapsed_us,
                    resp,
                    DecisionMeta {
                        profile: "default",
                        qname: None,
                        action: "local_error",
                        matched_rule_id: None,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("unsupported_opcode"),
                );
                return Ok(Some(resp));
            }
            Err(QueryValidationError::BadVers { id, flags }) => {
                let resp = encode_badvers(out_buf, id, flags, self.max_udp_payload_size)?;
                self.record_and_observe(
                    ctx,
                    elapsed_us,
                    resp,
                    DecisionMeta {
                        profile: "default",
                        qname: None,
                        action: "local_error",
                        matched_rule_id: None,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("unsupported_edns_version"),
                );
                return Ok(Some(resp));
            }
        };

        let id = vq.id;
        let qflags = vq.qflags;
        let client_has_edns = vq.client_edns_udp_size.is_some();
        let budget = effective_payload_budget(
            is_tcp,
            vq.client_edns_udp_size,
            self.max_udp_payload_size,
            out_buf.len(),
        );

        let qname = vq.qname;
        let qtype = vq.qtype;
        let qclass = vq.qclass;
        let question = Question::new(qname.clone(), qtype, qclass);

        let matched_profile = self.select_profile(ctx.client_ip);
        if matched_profile.is_none()
            && self.access_control.unmatched_client_policy == UnmatchedClientPolicy::Refuse
        {
            let resp = encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))?;
            self.record_and_observe(
                ctx,
                elapsed_us,
                resp,
                DecisionMeta {
                    profile: "unmatched",
                    qname: Some(qname.as_name_ref()),
                    action: "refuse",
                    matched_rule_id: None,
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("admission_refused"),
            );
            return Ok(Some(resp));
        }

        let profile_name = matched_profile.map_or("default", |p| p.name.as_str());
        let policy = matched_profile
            .and_then(|p| p.policy.clone())
            .or_else(|| self.active_default_policy());
        let cache_partition = matched_profile.map_or(
            self.default_resolver_profile.as_str(),
            ClientProfile::effective_cache_partition,
        );

        let mut policy_decision: Option<PolicyDecision> = None;
        let mut policy_forward_group: Option<String> = None;
        let mut force_forward = false;

        let active_policy = policy.clone();
        if let Some(snapshot) = policy {
            let decision = snapshot.evaluate(&PolicyQuery {
                client_ip: ctx.client_ip,
                qname: qname.clone(),
                qtype,
            });
            match &decision.action {
                PolicyAction::Allow
                | PolicyAction::Observe
                | PolicyAction::Tag(_)
                | PolicyAction::Mirror(_) => {
                    policy_decision = Some(decision);
                }
                PolicyAction::Truncate => {
                    let resp = encode_truncate_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    )?;
                    self.record_and_observe(
                        ctx,
                        elapsed_us,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "truncate",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_truncated"),
                    );
                    return Ok(Some(resp));
                }
                PolicyAction::Forward(group) => {
                    policy_forward_group = Some(group.clone());
                    force_forward = true;
                    policy_decision = Some(decision);
                }
                PolicyAction::Refuse => {
                    let resp = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::REFUSED,
                        &[],
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    )?;
                    self.record_and_observe(
                        ctx,
                        elapsed_us,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "refuse",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_refused"),
                    );
                    return Ok(Some(resp));
                }
                PolicyAction::NxDomain => {
                    let resp = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::NXDOMAIN,
                        &[],
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    )?;
                    self.record_and_observe(
                        ctx,
                        elapsed_us,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "nxdomain",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_blocked"),
                    );
                    return Ok(Some(resp));
                }
                PolicyAction::NoData => {
                    let resp = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::NOERROR,
                        &[],
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    )?;
                    self.record_and_observe(
                        ctx,
                        elapsed_us,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "nodata",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_blocked"),
                    );
                    return Ok(Some(resp));
                }
                PolicyAction::Redirect(rdatas) => {
                    let answers: Vec<ResourceRecord> = rdatas
                        .iter()
                        .cloned()
                        .map(|rdata| {
                            ResourceRecord::new(
                                qname.clone(),
                                qclass,
                                Ttl::from_wire(REDIRECT_TTL_SECS),
                                rdata,
                            )
                        })
                        .collect();
                    let resp = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::NOERROR,
                        &answers,
                        client_has_edns,
                        self.max_udp_payload_size,
                        decision.ede,
                        &decision.reason,
                    )?;
                    self.record_and_observe(
                        ctx,
                        elapsed_us,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "redirect",
                            matched_rule_id: decision.matched_rule_id,
                            ede_code: decision.ede.map(ExtendedDnsErrorCode::to_u16),
                            served_stale: false,
                        },
                        || String::from("policy_redirected"),
                    );
                    return Ok(Some(resp));
                }
            }
        }

        let matched_conditional = if force_forward {
            None
        } else {
            self.conditional_rules
                .iter()
                .find(|r| qname.is_subdomain_of(&r.suffix))
        };
        let auth_label_count = if force_forward {
            None
        } else {
            self.router
                .matched_authoritative_zone_label_count(ctx.client_ip, &qname, qclass)
        };
        let conditional_overrides_auth = matched_conditional
            .zip(auth_label_count)
            .is_some_and(|(rule, auth_labels)| rule.suffix.label_count() > auth_labels);

        // Local authoritative zone resolution (unless a policy forced forwarding or a more
        // specific conditional forwarding rule overrides the covering local zone).
        if !force_forward && !conditional_overrides_auth && auth_label_count.is_some() {
            if !self.is_authoritative_permitted(ctx.client_ip) {
                let resp =
                    encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))?;
                self.record_and_observe(
                    ctx,
                    elapsed_us,
                    resp,
                    DecisionMeta {
                        profile: profile_name,
                        qname: Some(qname.as_name_ref()),
                        action: "refuse",
                        matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("admission_refused"),
                );
                return Ok(Some(resp));
            }
            if let Some(meta) = self.router.handle_query_for_with_meta(
                ctx.client_ip,
                query_wire,
                out_buf,
                is_tcp,
            )? {
                let resp = ServiceResponse {
                    bytes_written: meta.len,
                    rcode: meta.rcode,
                    truncated: meta.truncated,
                    qtype: meta.qtype,
                };
                let rule_id = policy_decision
                    .as_ref()
                    .and_then(|d| d.matched_rule_id.clone());
                let is_mirror = policy_decision
                    .as_ref()
                    .is_some_and(|d| matches!(d.action, PolicyAction::Mirror(_)));
                let has_policy = policy_decision.is_some();
                self.record_and_observe(
                    ctx,
                    elapsed_us,
                    resp,
                    DecisionMeta {
                        profile: profile_name,
                        qname: Some(qname.as_name_ref()),
                        action: if is_mirror { "mirror" } else { "authoritative" },
                        matched_rule_id: rule_id,
                        ede_code: None,
                        served_stale: false,
                    },
                    || {
                        if is_mirror {
                            String::from("policy_mirrored")
                        } else if has_policy {
                            String::from("policy_allowed")
                        } else {
                            String::from("authoritative_answer")
                        }
                    },
                );
                return Ok(Some(resp));
            }
        }

        // Admission check for forwarding resolution (applies deterministically regardless of
        // whether profiles is empty or non-empty).
        let unmatched_disallows_forward = matched_profile.is_none()
            && self.access_control.unmatched_client_policy
                == UnmatchedClientPolicy::AuthoritativeOnly;
        if unmatched_disallows_forward || !self.is_recursive_permitted(ctx.client_ip) {
            let resp = encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))?;
            self.record_and_observe(
                ctx,
                elapsed_us,
                resp,
                DecisionMeta {
                    profile: profile_name,
                    qname: Some(qname.as_name_ref()),
                    action: "refuse",
                    matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("admission_refused"),
            );
            return Ok(Some(resp));
        }

        // Forwarding resolution path (explicit resolver group fails closed if missing):
        // 1. Explicit PolicyAction::Forward(group)
        // 2. Longest-suffix matching ConditionalForwardRule
        // 3. Matched ClientProfile::resolver_group (or legacy resolver_profile)
        // 4. Default resolver when no explicit group is selected
        let explicit_group: Option<&str> = policy_forward_group
            .as_deref()
            .or_else(|| matched_conditional.map(|r| r.group.as_str()))
            .or_else(|| matched_profile.and_then(ClientProfile::effective_resolver_group));

        let selected_resolver: Option<&EmbeddedResolver<U, T>> = if let Some(group) = explicit_group
        {
            match self.named_resolvers.get(group) {
                Some(r) => Some(r.as_ref()),
                None => {
                    let resp = encode_error_only(
                        out_buf,
                        id,
                        qflags,
                        ResponseCode::SERVFAIL,
                        Some(qtype),
                    )?;
                    self.record_and_observe(
                        ctx,
                        elapsed_us,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "servfail",
                            matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                            ede_code: None,
                            served_stale: false,
                        },
                        || String::from("missing_resolver_group"),
                    );
                    return Ok(Some(resp));
                }
            }
        } else {
            self.resolver.as_ref().map(Arc::as_ref)
        };

        let Some(resolver) = selected_resolver else {
            let resp = encode_error_only(out_buf, id, qflags, ResponseCode::REFUSED, Some(qtype))?;
            self.record_and_observe(
                ctx,
                elapsed_us,
                resp,
                DecisionMeta {
                    profile: profile_name,
                    qname: Some(qname.as_name_ref()),
                    action: "refuse",
                    matched_rule_id: policy_decision.and_then(|d| d.matched_rule_id),
                    ede_code: None,
                    served_stale: false,
                },
                || String::from("no_forwarding_resolver"),
            );
            return Ok(Some(resp));
        };

        let rule_id = policy_decision
            .as_ref()
            .and_then(|d| d.matched_rule_id.clone());

        let no_cache = matched_conditional.is_some_and(|r| r.no_cache);
        let no_edns = matched_conditional.is_some_and(|r| r.no_edns);
        let ecs = if no_edns {
            None
        } else {
            self.ecs
                .as_deref()
                .and_then(|cfg| cfg.select_subnet(ctx.client_ip, qname.as_name_ref()))
        };
        let req = ResolveRequest {
            profile: cache_partition,
            qname: &qname,
            qtype,
            qclass,
            recursion_desired: vq.rd,
            checking_disabled: vq.cd,
            dnssec_ok: vq.do_bit,
            udp_payload_size: vq.client_edns_udp_size,
            no_cache,
            no_edns,
            ecs,
        };
        match resolver.resolve_request(&req).await {
            Ok(outcome) => {
                let rcode = match outcome.status {
                    ResolveStatus::Answer | ResolveStatus::NoData => ResponseCode::NOERROR,
                    ResolveStatus::NxDomain => ResponseCode::NXDOMAIN,
                    ResolveStatus::ServFail => ResponseCode::SERVFAIL,
                    ResolveStatus::Refused => ResponseCode::REFUSED,
                };
                let (ede_code, ede_text) = if outcome.is_stale {
                    (
                        Some(ExtendedDnsErrorCode::STALE_ANSWER),
                        "stale cache entry",
                    )
                } else {
                    (None, "")
                };
                let mut mirror_hit: Option<PolicyDecision> = None;
                if let Some(ref snap) = active_policy
                    && let Some(resp_dec) = snap.evaluate_response(&PolicyResponseContext {
                        client_ip: ctx.client_ip,
                        qname: &qname,
                        qtype,
                        answers: &outcome.records,
                        authorities: &outcome.authority,
                        additionals: &outcome.additionals,
                    })
                {
                    match &resp_dec.action {
                        PolicyAction::Mirror(_) => {
                            mirror_hit = Some(resp_dec);
                        }
                        PolicyAction::Allow | PolicyAction::Observe | PolicyAction::Tag(_) => {}
                        PolicyAction::Forward(_) => {}
                        PolicyAction::Refuse
                        | PolicyAction::NxDomain
                        | PolicyAction::NoData
                        | PolicyAction::Truncate
                        | PolicyAction::Redirect(_) => {
                            let resp = match &resp_dec.action {
                                PolicyAction::Refuse => encode_policy_response(
                                    out_buf,
                                    budget,
                                    id,
                                    qflags,
                                    &question,
                                    ResponseCode::REFUSED,
                                    &[],
                                    client_has_edns,
                                    self.max_udp_payload_size,
                                    resp_dec.ede,
                                    &resp_dec.reason,
                                )?,
                                PolicyAction::NxDomain => encode_policy_response(
                                    out_buf,
                                    budget,
                                    id,
                                    qflags,
                                    &question,
                                    ResponseCode::NXDOMAIN,
                                    &[],
                                    client_has_edns,
                                    self.max_udp_payload_size,
                                    resp_dec.ede,
                                    &resp_dec.reason,
                                )?,
                                PolicyAction::NoData => encode_policy_response(
                                    out_buf,
                                    budget,
                                    id,
                                    qflags,
                                    &question,
                                    ResponseCode::NOERROR,
                                    &[],
                                    client_has_edns,
                                    self.max_udp_payload_size,
                                    resp_dec.ede,
                                    &resp_dec.reason,
                                )?,
                                PolicyAction::Truncate => encode_truncate_response(
                                    out_buf,
                                    budget,
                                    id,
                                    qflags,
                                    &question,
                                    client_has_edns,
                                    self.max_udp_payload_size,
                                    resp_dec.ede,
                                    &resp_dec.reason,
                                )?,
                                PolicyAction::Redirect(rdatas) => {
                                    let answers: Vec<ResourceRecord> = rdatas
                                        .iter()
                                        .cloned()
                                        .map(|rdata| {
                                            ResourceRecord::new(
                                                qname.clone(),
                                                qclass,
                                                Ttl::from_wire(REDIRECT_TTL_SECS),
                                                rdata,
                                            )
                                        })
                                        .collect();
                                    encode_policy_response(
                                        out_buf,
                                        budget,
                                        id,
                                        qflags,
                                        &question,
                                        ResponseCode::NOERROR,
                                        &answers,
                                        client_has_edns,
                                        self.max_udp_payload_size,
                                        resp_dec.ede,
                                        &resp_dec.reason,
                                    )?
                                }
                                _ => {
                                    return Err(EncodeError::BufferTooSmall {
                                        required: 0,
                                        available: out_buf.len(),
                                    });
                                }
                            };
                            let action_label = match resp_dec.action {
                                PolicyAction::Refuse => "refuse",
                                PolicyAction::NxDomain => "nxdomain",
                                PolicyAction::NoData => "nodata",
                                PolicyAction::Truncate => "truncate",
                                _ => "redirect",
                            };
                            self.record_and_observe(
                                ctx,
                                elapsed_us,
                                resp,
                                DecisionMeta {
                                    profile: profile_name,
                                    qname: Some(qname.as_name_ref()),
                                    action: action_label,
                                    matched_rule_id: resp_dec.matched_rule_id,
                                    ede_code: resp_dec.ede.map(ExtendedDnsErrorCode::to_u16),
                                    served_stale: false,
                                },
                                || String::from("response_policy"),
                            );
                            return Ok(Some(resp));
                        }
                    }
                }
                if self.rebinding.as_ref().is_some_and(|r| {
                    r.response_triggers_rebinding_with_additionals(
                        qname.as_name_ref(),
                        &outcome.records,
                        &outcome.additionals,
                    )
                }) {
                    let resp = encode_policy_response(
                        out_buf,
                        budget,
                        id,
                        qflags,
                        &question,
                        ResponseCode::REFUSED,
                        &[],
                        client_has_edns,
                        self.max_udp_payload_size,
                        Some(ExtendedDnsErrorCode::BLOCKED),
                        "DNS rebinding blocked",
                    )?;
                    self.record_and_observe(
                        ctx,
                        elapsed_us,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: "refuse",
                            matched_rule_id: rule_id,
                            ede_code: client_has_edns
                                .then_some(ExtendedDnsErrorCode::BLOCKED.to_u16()),
                            served_stale: false,
                        },
                        || String::from("rebinding_blocked"),
                    );
                    return Ok(Some(resp));
                }
                // RFC 6147 DNS64 synthesis when AAAA query yielded NOERROR without any AAAA answer.
                if let Some(dns64) = self.dns64.as_deref()
                    && dns64.should_apply(
                        ctx.client_ip,
                        qname.as_name_ref(),
                        qtype,
                        vq.do_bit,
                        vq.cd,
                    )
                    && matches!(
                        outcome.status,
                        ResolveStatus::NoData | ResolveStatus::Answer
                    )
                    && !outcome
                        .records
                        .iter()
                        .any(|rr| rr.rtype() == RecordType::AAAA)
                {
                    let mut target_name = qname.clone();
                    let mut cname_chain: Vec<ResourceRecord> = Vec::new();
                    for rr in &outcome.records {
                        if let dnsr_proto::RData::CNAME(ref t) = rr.rdata {
                            cname_chain.push(rr.clone());
                            target_name = t.clone();
                        }
                    }
                    let a_req = ResolveRequest {
                        profile: cache_partition,
                        qname: &target_name,
                        qtype: RecordType::A,
                        qclass,
                        recursion_desired: vq.rd,
                        checking_disabled: vq.cd,
                        dnssec_ok: vq.do_bit,
                        udp_payload_size: vq.client_edns_udp_size,
                        no_cache,
                        no_edns,
                        ecs,
                    };
                    if let Ok(a_outcome) = resolver.resolve_request(&a_req).await {
                        let a_blocked_by_policy = active_policy.as_ref().is_some_and(|snap| {
                            snap.evaluate_response(&PolicyResponseContext {
                                client_ip: ctx.client_ip,
                                qname: &target_name,
                                qtype: RecordType::A,
                                answers: &a_outcome.records,
                                authorities: &a_outcome.authority,
                                additionals: &a_outcome.additionals,
                            })
                            .is_some_and(|d| {
                                !matches!(
                                    d.action,
                                    PolicyAction::Allow
                                        | PolicyAction::Observe
                                        | PolicyAction::Tag(_)
                                        | PolicyAction::Mirror(_)
                                )
                            })
                        });
                        let a_blocked_by_rebind = self.rebinding.as_ref().is_some_and(|r| {
                            r.response_triggers_rebinding_with_additionals(
                                target_name.as_name_ref(),
                                &a_outcome.records,
                                &a_outcome.additionals,
                            )
                        });
                        if !a_blocked_by_policy && !a_blocked_by_rebind {
                            let syn_aaaa =
                                dns64.synthesize_records(&target_name, &a_outcome.records);
                            if !syn_aaaa.is_empty() {
                                let mut answers = cname_chain;
                                answers.extend(syn_aaaa);
                                let (opt, opt_reserve) = build_opt_and_reserve(
                                    client_has_edns,
                                    self.max_udp_payload_size,
                                    None,
                                    "",
                                );
                                // RFC 6147: synthesized AAAA answers must never assert AD=1.
                                let resp = encode_response_with_sections(
                                    out_buf,
                                    budget,
                                    id,
                                    qflags,
                                    &question,
                                    ResponseCode::NOERROR,
                                    false,
                                    true,
                                    false,
                                    &answers,
                                    &[],
                                    &[],
                                    opt.as_ref(),
                                    opt_reserve,
                                )?;
                                let req_mirror = policy_decision
                                    .as_ref()
                                    .filter(|d| matches!(d.action, PolicyAction::Mirror(_)));
                                let (d64_action, d64_rule_id, d64_reason) =
                                    if let Some(m) = mirror_hit {
                                        (
                                            "mirror",
                                            m.matched_rule_id,
                                            String::from("dns64_synthesized_mirrored"),
                                        )
                                    } else if let Some(m) = req_mirror {
                                        (
                                            "mirror",
                                            m.matched_rule_id.clone(),
                                            String::from("dns64_synthesized_mirrored"),
                                        )
                                    } else {
                                        ("dns64", rule_id, String::from("dns64_synthesized"))
                                    };
                                self.record_and_observe(
                                    ctx,
                                    elapsed_us,
                                    resp,
                                    DecisionMeta {
                                        profile: profile_name,
                                        qname: Some(qname.as_name_ref()),
                                        action: d64_action,
                                        matched_rule_id: d64_rule_id,
                                        ede_code: None,
                                        served_stale: false,
                                    },
                                    || d64_reason,
                                );
                                return Ok(Some(resp));
                            }
                        }
                    }
                }
                let (opt, opt_reserve) = build_opt_and_reserve(
                    client_has_edns,
                    self.max_udp_payload_size,
                    ede_code,
                    ede_text,
                );
                let resp = encode_response_with_sections(
                    out_buf,
                    budget,
                    id,
                    qflags,
                    &question,
                    rcode,
                    false,
                    true,
                    outcome.authentic_data,
                    &outcome.records,
                    &outcome.authority,
                    &outcome.additionals,
                    opt.as_ref(),
                    opt_reserve,
                )?;
                let req_mirror = policy_decision
                    .as_ref()
                    .filter(|d| matches!(d.action, PolicyAction::Mirror(_)));
                let (final_action, final_rule_id, final_reason) = if let Some(m) = mirror_hit {
                    ("mirror", m.matched_rule_id, String::from("policy_mirrored"))
                } else if let Some(m) = req_mirror {
                    (
                        "mirror",
                        m.matched_rule_id.clone(),
                        String::from("policy_mirrored"),
                    )
                } else {
                    (
                        "forward",
                        rule_id,
                        if outcome.is_stale {
                            String::from("served_stale")
                        } else if outcome.from_cache {
                            String::from("cache_hit")
                        } else {
                            String::from("forwarded_upstream")
                        },
                    )
                };
                self.record_and_observe(
                    ctx,
                    elapsed_us,
                    resp,
                    DecisionMeta {
                        profile: profile_name,
                        qname: Some(qname.as_name_ref()),
                        action: final_action,
                        matched_rule_id: final_rule_id,
                        ede_code: ede_code.map(ExtendedDnsErrorCode::to_u16),
                        served_stale: outcome.is_stale,
                    },
                    || final_reason,
                );
                Ok(Some(resp))
            }
            Err(_) => {
                let resp =
                    encode_error_only(out_buf, id, qflags, ResponseCode::SERVFAIL, Some(qtype))?;
                self.record_and_observe(
                    ctx,
                    elapsed_us,
                    resp,
                    DecisionMeta {
                        profile: profile_name,
                        qname: Some(qname.as_name_ref()),
                        action: "forward",
                        matched_rule_id: rule_id,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from("upstream_error"),
                );
                Ok(Some(resp))
            }
        }
    }
}

impl<U, T> AsyncQueryService for DnsPipeline<U, T>
where
    U: DnsTransport + 'static,
    T: DnsTransport + 'static,
{
    fn handle_async<'a>(
        &'a self,
        ctx: &'a QueryContext,
        query_wire: &'a [u8],
        out_buf: &'a mut [u8],
        elapsed_us: u64,
    ) -> ServiceFuture<'a, Result<Option<ServiceResponse>, EncodeError>> {
        Box::pin(self.execute(ctx, query_wire, out_buf, elapsed_us))
    }
}

fn read_u16_be_sync(buf: &[u8], offset: usize) -> Option<u16> {
    let hi = *buf.get(offset)?;
    let lo = *buf.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([hi, lo]))
}

#[allow(clippy::too_many_arguments)]
fn encode_shared_positive_response(
    out_buf: &mut [u8],
    budget: usize,
    id: u16,
    qflags: HeaderFlags,
    qname_ref: NameRef<'_>,
    qtype: RecordType,
    qclass: RecordClass,
    hit: &dnsr_resolver::SharedPositiveHit,
    opt: Option<&OptRecord>,
    opt_reserve: usize,
) -> Result<ServiceResponse, EncodeError> {
    let available = out_buf.len();
    let max_msg = budget.min(available);
    let body_cap = if opt.is_some() {
        max_msg.saturating_sub(opt_reserve)
    } else {
        max_msg
    };
    let authentic_data = hit.validation.status == dnsr_resolver::CachedValidation::Secure;
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    flags.set_authentic_data(authentic_data);

    let elapsed_secs = hit.elapsed_secs;
    let rem_cap = hit.remaining_ttl.as_seconds();

    let (body_len, truncated) = {
        let body_slice = out_buf
            .get_mut(..body_cap)
            .ok_or(EncodeError::BufferTooSmall {
                required: body_cap,
                available,
            })?;
        let mut builder = MessageBuilder::new(
            WireWriter::new(body_slice, ResourceLimits::DEFAULT),
            id,
            flags,
            true,
        )?;
        builder.push_question_ref(qname_ref, qtype, qclass)?;
        let mut tc = false;
        for rr in hit.records.iter() {
            let rem = rr
                .ttl
                .as_seconds()
                .saturating_sub(elapsed_secs)
                .min(rem_cap);
            if !builder.try_push_answer_ref(
                rr.name.as_name_ref(),
                rr.rclass,
                Ttl::from_wire(rem),
                &rr.rdata,
            )? {
                tc = true;
                break;
            }
        }
        if !tc {
            for rr in hit.authority.iter() {
                let orig = rr.ttl.as_seconds();
                if orig <= elapsed_secs {
                    continue;
                }
                let rem = orig.saturating_sub(elapsed_secs);
                if !builder.try_push_authority_ref(
                    rr.name.as_name_ref(),
                    rr.rclass,
                    Ttl::from_wire(rem),
                    &rr.rdata,
                )? {
                    tc = true;
                    break;
                }
            }
        }
        if !tc {
            for rr in hit.additionals.iter() {
                let orig = rr.ttl.as_seconds();
                if orig <= elapsed_secs {
                    continue;
                }
                let rem = orig.saturating_sub(elapsed_secs);
                if !builder.try_push_additional_ref(
                    rr.name.as_name_ref(),
                    rr.rclass,
                    Ttl::from_wire(rem),
                    &rr.rdata,
                )? {
                    tc = true;
                    break;
                }
            }
        }
        let len = builder.finish()?;
        (len, tc)
    };

    let bytes_written = if let Some(opt_rec) = opt {
        let tail = out_buf
            .get_mut(body_len..max_msg)
            .ok_or(EncodeError::BufferTooSmall {
                required: max_msg,
                available,
            })?;
        let mut tw = WireWriter::new(tail, ResourceLimits::DEFAULT);
        opt_rec.encode(&mut tw)?;
        let opt_len = tw.position();
        let ar_slice = out_buf.get_mut(10..12).ok_or(EncodeError::BufferTooSmall {
            required: HEADER_LEN,
            available,
        })?;
        let (hi, lo) = match ar_slice {
            [a, b] => (*a, *b),
            _ => {
                return Err(EncodeError::BufferTooSmall {
                    required: HEADER_LEN,
                    available,
                });
            }
        };
        let next_ar = u16::from_be_bytes([hi, lo])
            .checked_add(1)
            .ok_or(EncodeError::ResourceLimitExceeded { limit: "arcount" })?;
        ar_slice.copy_from_slice(&next_ar.to_be_bytes());
        body_len.saturating_add(opt_len)
    } else {
        body_len
    };

    Ok(ServiceResponse {
        bytes_written,
        rcode: ResponseCode::NOERROR,
        truncated,
        qtype: Some(qtype),
    })
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn effective_payload_budget(
    is_tcp: bool,
    client_edns_udp_size: Option<u16>,
    server_max: u16,
    buf_len: usize,
) -> usize {
    if is_tcp {
        buf_len.min(usize::from(u16::MAX))
    } else if let Some(size) = client_edns_udp_size {
        usize::from(size.clamp(MIN_UDP_PAYLOAD_SIZE, server_max)).min(buf_len)
    } else {
        usize::from(MIN_UDP_PAYLOAD_SIZE).min(buf_len)
    }
}

fn clamp_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

fn build_opt_and_reserve(
    emit_opt: bool,
    udp_payload_size: u16,
    ede_code: Option<ExtendedDnsErrorCode>,
    ede_text: &str,
) -> (Option<OptRecord>, usize) {
    if !emit_opt {
        return (None, 0);
    }
    let mut opt = OptRecord::new(udp_payload_size);
    let mut reserve = BASE_OPT_WIRE_LEN;
    if let Some(code) = ede_code {
        let clamped = clamp_utf8_prefix(ede_text, MAX_EDE_TEXT_BYTES);
        opt.push_option(EdnsOption::ExtendedDnsError(ExtendedDnsError::new(
            code,
            Box::from(clamped.as_bytes()),
        )));
        reserve = reserve
            .saturating_add(EDE_OPTION_HEADER_LEN)
            .saturating_add(clamped.len());
    }
    (Some(opt), reserve)
}

#[allow(clippy::too_many_arguments)]
fn encode_policy_response(
    out_buf: &mut [u8],
    budget: usize,
    id: u16,
    qflags: HeaderFlags,
    question: &Question,
    rcode: ResponseCode,
    answers: &[ResourceRecord],
    client_has_edns: bool,
    server_max_udp: u16,
    ede_code: Option<ExtendedDnsErrorCode>,
    reason: &str,
) -> Result<ServiceResponse, EncodeError> {
    let (opt, opt_reserve) =
        build_opt_and_reserve(client_has_edns, server_max_udp, ede_code, reason);
    encode_response_with_sections(
        out_buf,
        budget,
        id,
        qflags,
        question,
        rcode,
        false,
        true,
        false,
        answers,
        &[],
        &[],
        opt.as_ref(),
        opt_reserve,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_truncate_response(
    out_buf: &mut [u8],
    budget: usize,
    id: u16,
    qflags: HeaderFlags,
    question: &Question,
    client_has_edns: bool,
    server_max_udp: u16,
    ede_code: Option<ExtendedDnsErrorCode>,
    reason: &str,
) -> Result<ServiceResponse, EncodeError> {
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    flags.set_authentic_data(false);
    flags.set_truncated(true);

    let effective_limit = budget.min(out_buf.len());
    let try_encode =
        |buf: &mut [u8], include_opt: bool, include_ede: bool| -> Result<usize, EncodeError> {
            let mut builder = MessageBuilder::new(
                WireWriter::new(buf, ResourceLimits::DEFAULT),
                id,
                flags,
                false,
            )?;
            builder.push_question(question)?;
            if include_opt {
                let mut opt = OptRecord::new(server_max_udp);
                if include_ede && let Some(code) = ede_code {
                    opt.push_option(EdnsOption::ExtendedDnsError(ExtendedDnsError::new(
                        code,
                        reason.as_bytes().to_vec().into_boxed_slice(),
                    )));
                }
                builder.set_edns(&opt)?;
            }
            builder.finish()
        };

    let bytes_written = if client_has_edns && ede_code.is_some() {
        match try_encode(out_buf, true, true) {
            Ok(n) if n <= effective_limit => n,
            _ => match try_encode(out_buf, true, false) {
                Ok(n) if n <= effective_limit => n,
                _ => try_encode(out_buf, false, false)?,
            },
        }
    } else if client_has_edns {
        match try_encode(out_buf, true, false) {
            Ok(n) if n <= effective_limit => n,
            _ => try_encode(out_buf, false, false)?,
        }
    } else {
        try_encode(out_buf, false, false)?
    };
    if bytes_written > effective_limit {
        return Err(EncodeError::BufferTooSmall {
            required: bytes_written,
            available: effective_limit,
        });
    }
    Ok(ServiceResponse {
        bytes_written,
        rcode: ResponseCode::NOERROR,
        truncated: true,
        qtype: Some(question.qtype),
    })
}

fn encode_badvers(
    out_buf: &mut [u8],
    id: u16,
    qflags: HeaderFlags,
    server_max_udp: u16,
) -> Result<ServiceResponse, EncodeError> {
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    let mut builder = MessageBuilder::new(
        WireWriter::new(out_buf, ResourceLimits::DEFAULT),
        id,
        flags,
        false,
    )?;
    let opt = OptRecord::new(server_max_udp)
        .with_version(0)
        .with_extended_rcode(ResponseCode::BADVERS.extended_part());
    builder.set_edns(&opt)?;
    let bytes_written = builder.finish()?;
    Ok(ServiceResponse {
        bytes_written,
        rcode: ResponseCode::BADVERS,
        truncated: false,
        qtype: None,
    })
}

fn encode_error_only(
    out_buf: &mut [u8],
    id: u16,
    qflags: HeaderFlags,
    rcode: ResponseCode,
    qtype: Option<RecordType>,
) -> Result<ServiceResponse, EncodeError> {
    let mut flags = HeaderFlags::response_from(qflags, rcode);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    let builder = MessageBuilder::new(
        WireWriter::new(out_buf, ResourceLimits::DEFAULT),
        id,
        flags,
        false,
    )?;
    let bytes_written = builder.finish()?;
    Ok(ServiceResponse {
        bytes_written,
        rcode,
        truncated: false,
        qtype,
    })
}

#[allow(clippy::too_many_arguments)]
fn encode_response_with_sections(
    out_buf: &mut [u8],
    budget: usize,
    id: u16,
    qflags: HeaderFlags,
    question: &Question,
    rcode: ResponseCode,
    authoritative: bool,
    recursion_available: bool,
    authentic_data: bool,
    answers: &[ResourceRecord],
    authority: &[ResourceRecord],
    additionals: &[ResourceRecord],
    opt: Option<&OptRecord>,
    opt_reserve: usize,
) -> Result<ServiceResponse, EncodeError> {
    let available = out_buf.len();
    let max_msg = budget.min(available);
    let body_cap = if opt.is_some() {
        max_msg.saturating_sub(opt_reserve)
    } else {
        max_msg
    };
    let mut flags = HeaderFlags::response_from(qflags, rcode);
    flags.set_authoritative(authoritative);
    flags.set_recursion_available(recursion_available);
    flags.set_authentic_data(authentic_data);

    let (body_len, truncated) = {
        let body_slice = out_buf
            .get_mut(..body_cap)
            .ok_or(EncodeError::BufferTooSmall {
                required: body_cap,
                available,
            })?;
        let mut builder = MessageBuilder::new(
            WireWriter::new(body_slice, ResourceLimits::DEFAULT),
            id,
            flags,
            true,
        )?;
        builder.push_question(question)?;
        let mut tc = false;
        for rr in answers {
            if !builder.try_push_answer(rr)? {
                tc = true;
                break;
            }
        }
        if !tc {
            for rr in authority {
                if !builder.try_push_authority(rr)? {
                    tc = true;
                    break;
                }
            }
        }
        if !tc {
            for rr in additionals {
                if !builder.try_push_additional(rr)? {
                    tc = true;
                    break;
                }
            }
        }
        let len = builder.finish()?;
        (len, tc)
    };

    let bytes_written = if let Some(opt_rec) = opt {
        let tail = out_buf
            .get_mut(body_len..max_msg)
            .ok_or(EncodeError::BufferTooSmall {
                required: max_msg,
                available,
            })?;
        let mut tw = WireWriter::new(tail, ResourceLimits::DEFAULT);
        opt_rec.encode(&mut tw)?;
        let opt_len = tw.position();
        let ar_slice = out_buf.get_mut(10..12).ok_or(EncodeError::BufferTooSmall {
            required: HEADER_LEN,
            available,
        })?;
        let (hi, lo) = match ar_slice {
            [a, b] => (*a, *b),
            _ => {
                return Err(EncodeError::BufferTooSmall {
                    required: HEADER_LEN,
                    available,
                });
            }
        };
        let next_ar = u16::from_be_bytes([hi, lo])
            .checked_add(1)
            .ok_or(EncodeError::ResourceLimitExceeded { limit: "arcount" })?;
        ar_slice.copy_from_slice(&next_ar.to_be_bytes());
        body_len.saturating_add(opt_len)
    } else {
        body_len
    };

    Ok(ServiceResponse {
        bytes_written,
        rcode,
        truncated,
        qtype: Some(question.qtype),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use dnsr_authoritative::{AuthoritativeConfig, AuthoritativeEngine};
    use dnsr_observe::{MetricsObserver, MetricsRegistry};
    use dnsr_policy::{DomainMatch, PolicyRule};
    use dnsr_proto::{EdnsOptionRef, MessageView, OperationCode, RData, RDataRef, RecordClass};
    use dnsr_resolver::ResolverConfig;
    use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};
    use tokio::net::UdpSocket;

    use super::*;

    fn make_local_router() -> ViewRouter {
        let origin = Name::from_presentation("local.test.").unwrap();
        let src = "\
$TTL 300
@ IN SOA ns1.local.test. hm.local.test. 1 3600 900 1209600 300
@ IN NS ns1.local.test.
app IN A 192.0.2.50
";
        let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(1, dnsr_proto::Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let cat = ZoneCatalog::new();
        cat.insert_or_publish(snap).unwrap();
        ViewRouter::single(AuthoritativeEngine::new(
            cat,
            AuthoritativeConfig::default(),
        ))
    }

    fn build_query(qname: &str, qtype: RecordType, edns_size: Option<u16>) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x1234,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation(qname).unwrap(),
            qtype,
            RecordClass::IN,
        ))
        .unwrap();
        if let Some(sz) = edns_size {
            b.set_edns(&OptRecord::new(sz)).unwrap();
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    async fn spawn_mock_upstream(
        answer_ip: Ipv4Addr,
        ttl_secs: u32,
        fail_mode: Arc<AtomicBool>,
        hits: Arc<AtomicUsize>,
        many_records: usize,
    ) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                hits.fetch_add(1, Ordering::Relaxed);
                let Ok(view) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                    continue;
                };
                let Some(q) = view.questions().next() else {
                    continue;
                };
                let qowned = Question::new(q.qname().to_owned_name(), q.qtype(), q.qclass());
                if fail_mode.load(Ordering::Relaxed) {
                    let mut b = MessageBuilder::new(
                        WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                        view.header().id,
                        HeaderFlags::response_from(view.header().flags, ResponseCode::SERVFAIL),
                        true,
                    )
                    .unwrap();
                    b.push_question(&qowned).unwrap();
                    let len = b.finish().unwrap();
                    let _ = sock.send_to(&out[..len], peer).await;
                    continue;
                }
                let mut b = MessageBuilder::new(
                    WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                    view.header().id,
                    HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                    true,
                )
                .unwrap();
                b.push_question(&qowned).unwrap();
                let count = many_records.max(1);
                for i in 0..count {
                    let octets = answer_ip.octets();
                    let ip = Ipv4Addr::new(
                        octets[0],
                        octets[1],
                        octets[2],
                        octets[3].wrapping_add(i as u8),
                    );
                    let rr = ResourceRecord::new(
                        qowned.qname.clone(),
                        RecordClass::IN,
                        Ttl::from_wire(ttl_secs),
                        RData::A(ip),
                    );
                    let _ = b.try_push_answer(&rr).unwrap();
                }
                let len = b.finish().unwrap();
                let _ = sock.send_to(&out[..len], peer).await;
            }
        });
        addr
    }

    fn extract_ede_code(view: &MessageView<'_>) -> Option<ExtendedDnsErrorCode> {
        let opt = view.edns()?;
        for o in opt.options() {
            if let EdnsOptionRef::ExtendedDnsError(ede) = o {
                return Some(ede.info_code());
            }
        }
        None
    }

    #[tokio::test]
    async fn pipeline_routes_local_zone_and_forwards_external_domain() {
        let fail_mode = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream = spawn_mock_upstream(
            Ipv4Addr::new(203, 0, 113, 7),
            60,
            fail_mode,
            Arc::clone(&hits),
            1,
        )
        .await;

        let mut rcfg = ResolverConfig::new(vec![upstream]);
        rcfg.max_udp_retries = 0;
        let resolver = Arc::new(EmbeddedResolver::new(rcfg).unwrap());
        let metrics = Arc::new(MetricsRegistry::new());
        let pipeline = DnsPipeline::new(
            PipelineConfig::default(),
            make_local_router(),
            Some(resolver),
            None,
            Vec::new(),
            Arc::new(MetricsObserver::new(Arc::clone(&metrics))),
        );

        let ctx = QueryContext::new(
            "10.0.0.5".parse().unwrap(),
            TransportKind::Udp,
            1_700_000_000_000_000,
        );
        let mut out = [0u8; 4096];

        // Local zone answered authoritatively without hitting upstream.
        let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
        let r_local = pipeline
            .handle_async(&ctx, &q_local, &mut out, 10)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_local.rcode, ResponseCode::NOERROR);
        let v_local =
            MessageView::parse(&out[..r_local.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert!(v_local.header().flags.is_authoritative());
        assert_eq!(
            v_local.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 50))
        );
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // External domain forwarded upstream with AA=0, RA=1.
        let q_ext = build_query("www.external.test.", RecordType::A, Some(1232));
        let r_ext = pipeline
            .handle_async(&ctx, &q_ext, &mut out, 20)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_ext.rcode, ResponseCode::NOERROR);
        let v_ext =
            MessageView::parse(&out[..r_ext.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert!(!v_ext.header().flags.is_authoritative());
        assert!(v_ext.header().flags.recursion_available());
        assert_eq!(
            v_ext.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(203, 0, 113, 7))
        );
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        let decisions = pipeline.decisions().snapshot();
        assert_eq!(decisions.len(), 2);
        assert_eq!(decisions[0].action, "authoritative");
        assert_eq!(decisions[1].action, "forward");
        assert_eq!(metrics.snapshot().queries_total, 2);
    }

    #[tokio::test]
    async fn pipeline_enforces_student_block_staff_allow_redirect_refuse_and_exceptions() {
        let upstream = spawn_mock_upstream(
            Ipv4Addr::new(203, 0, 113, 42),
            60,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
            1,
        )
        .await;
        let resolver =
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());

        let student_policy = PolicySnapshot::compile(
            1,
            vec![
                PolicyRule {
                    id: String::from("block-social"),
                    priority: 10,
                    is_exception: false,
                    domain: Some(DomainMatch::Suffix(
                        Name::from_presentation("social.test.").unwrap(),
                    )),
                    client_cidr: None,
                    qtype: None,
                    response_trigger: None,
                    action: PolicyAction::NxDomain,
                    ede: Some(ExtendedDnsErrorCode::BLOCKED),
                    tags: vec![String::from("safety")],
                },
                PolicyRule {
                    id: String::from("allow-edu-social"),
                    priority: 10,
                    is_exception: true,
                    domain: Some(DomainMatch::Exact(
                        Name::from_presentation("edu.social.test.").unwrap(),
                    )),
                    client_cidr: None,
                    qtype: None,
                    response_trigger: None,
                    action: PolicyAction::Allow,
                    ede: None,
                    tags: Vec::new(),
                },
                PolicyRule {
                    id: String::from("redirect-portal"),
                    priority: 10,
                    is_exception: false,
                    domain: Some(DomainMatch::Exact(
                        Name::from_presentation("portal.test.").unwrap(),
                    )),
                    client_cidr: None,
                    qtype: Some(RecordType::A),
                    response_trigger: None,
                    action: PolicyAction::Redirect(vec![RData::A(Ipv4Addr::new(10, 99, 0, 1))]),
                    ede: Some(ExtendedDnsErrorCode::FORGED_ANSWER),
                    tags: Vec::new(),
                },
                PolicyRule {
                    id: String::from("refuse-bad"),
                    priority: 10,
                    is_exception: false,
                    domain: Some(DomainMatch::Exact(
                        Name::from_presentation("bad.test.").unwrap(),
                    )),
                    client_cidr: None,
                    qtype: None,
                    response_trigger: None,
                    action: PolicyAction::Refuse,
                    ede: Some(ExtendedDnsErrorCode::PROHIBITED),
                    tags: Vec::new(),
                },
            ],
        );

        let profiles = vec![
            ClientProfile {
                name: String::from("student"),
                networks: vec!["10.10.0.0/16".parse().unwrap()],
                policy: Some(student_policy),
                resolver_group: None,
                cache_partition: Some(String::from("student")),
                resolver_profile: None,
            },
            ClientProfile {
                name: String::from("staff"),
                networks: vec!["10.20.0.0/16".parse().unwrap()],
                policy: None,
                resolver_group: None,
                cache_partition: Some(String::from("staff")),
                resolver_profile: None,
            },
        ];

        let pipeline = DnsPipeline::new(
            PipelineConfig::default(),
            make_local_router(),
            Some(resolver),
            None,
            profiles,
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        );

        let student_ctx = QueryContext::new(
            "10.10.1.2".parse().unwrap(),
            TransportKind::Udp,
            1_700_000_000_000_000,
        );
        let staff_ctx = QueryContext::new(
            "10.20.1.2".parse().unwrap(),
            TransportKind::Udp,
            1_700_000_000_000_000,
        );
        let mut out = [0u8; 4096];

        // Student blocked -> NXDOMAIN + EDE(BLOCKED).
        let q_soc = build_query("chat.social.test.", RecordType::A, Some(1232));
        let r_blk = pipeline
            .handle_async(&student_ctx, &q_soc, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_blk.rcode, ResponseCode::NXDOMAIN);
        let v_blk =
            MessageView::parse(&out[..r_blk.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            extract_ede_code(&v_blk),
            Some(ExtendedDnsErrorCode::BLOCKED)
        );

        // Staff allowed -> forwarded.
        let r_staff = pipeline
            .handle_async(&staff_ctx, &q_soc, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_staff.rcode, ResponseCode::NOERROR);
        let v_staff =
            MessageView::parse(&out[..r_staff.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v_staff.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(203, 0, 113, 42))
        );

        // Exception rule allows edu.social.test. even for student.
        let q_exc = build_query("edu.social.test.", RecordType::A, Some(1232));
        let r_exc = pipeline
            .handle_async(&student_ctx, &q_exc, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_exc.rcode, ResponseCode::NOERROR);

        // Redirect rule synthesizes walled-garden A record + EDE(FORGED_ANSWER).
        let q_red = build_query("portal.test.", RecordType::A, Some(1232));
        let r_red = pipeline
            .handle_async(&student_ctx, &q_red, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_red.rcode, ResponseCode::NOERROR);
        let v_red =
            MessageView::parse(&out[..r_red.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v_red.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(10, 99, 0, 1))
        );
        assert_eq!(
            extract_ede_code(&v_red),
            Some(ExtendedDnsErrorCode::FORGED_ANSWER)
        );

        // Refuse rule returns REFUSED + EDE(PROHIBITED).
        let q_ref = build_query("bad.test.", RecordType::A, Some(1232));
        let r_ref = pipeline
            .handle_async(&student_ctx, &q_ref, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_ref.rcode, ResponseCode::REFUSED);
        let v_ref =
            MessageView::parse(&out[..r_ref.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            extract_ede_code(&v_ref),
            Some(ExtendedDnsErrorCode::PROHIBITED)
        );

        // Non-EDNS blocked query must not receive an unsolicited OPT record (RFC 6891 §6.1.1 / §7),
        // while DecisionRecord still retains ede_code for diagnostics.
        let q_no_edns = build_query("chat.social.test.", RecordType::A, None);
        let r_no_edns = pipeline
            .handle_async(&student_ctx, &q_no_edns, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_no_edns.rcode, ResponseCode::NXDOMAIN);
        let v_no_edns =
            MessageView::parse(&out[..r_no_edns.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert!(v_no_edns.edns().is_none());

        let recs = pipeline.decisions().snapshot();
        assert_eq!(recs.len(), 6);
        assert_eq!(recs[0].matched_rule_id.as_deref(), Some("block-social"));
        assert_eq!(
            recs[0].ede_code,
            Some(ExtendedDnsErrorCode::BLOCKED.to_u16())
        );
        assert_eq!(recs[1].profile, "staff");
        assert_eq!(recs[2].matched_rule_id.as_deref(), Some("allow-edu-social"));
        assert_eq!(
            recs[5].ede_code,
            Some(ExtendedDnsErrorCode::BLOCKED.to_u16())
        );
    }

    #[tokio::test]
    async fn pipeline_serves_stale_with_ede_on_upstream_outage_and_truncates_udp() {
        let fail_mode = Arc::new(AtomicBool::new(false));
        let upstream = spawn_mock_upstream(
            Ipv4Addr::new(198, 51, 100, 1),
            1,
            Arc::clone(&fail_mode),
            Arc::new(AtomicUsize::new(0)),
            1,
        )
        .await;

        let mut rcfg = ResolverConfig::new(vec![upstream]);
        rcfg.allow_stale_on_error = true;
        rcfg.max_udp_retries = 0;
        rcfg.failover_on_servfail = true;
        rcfg.cache_config.max_stale_secs = 60;
        rcfg.cache_config.stale_ttl_secs = 30;
        let resolver = Arc::new(EmbeddedResolver::new(rcfg).unwrap());
        let pipeline = DnsPipeline::new(
            PipelineConfig::default(),
            make_local_router(),
            Some(resolver),
            None,
            Vec::new(),
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        );

        let ctx = QueryContext::new(
            "10.0.0.9".parse().unwrap(),
            TransportKind::Udp,
            1_700_000_000_000_000,
        );
        let q = build_query("stale.test.", RecordType::A, Some(1232));
        let mut out = [0u8; 4096];

        // Prime cache with TTL=1s.
        let r1 = pipeline
            .handle_async(&ctx, &q, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r1.rcode, ResponseCode::NOERROR);

        // Upstream starts returning SERVFAIL and cached TTL expires.
        fail_mode.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1150)).await;

        let r2 = pipeline
            .handle_async(&ctx, &q, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r2.rcode, ResponseCode::NOERROR);
        let v2 = MessageView::parse(&out[..r2.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v2.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(198, 51, 100, 1))
        );
        assert_eq!(
            extract_ede_code(&v2),
            Some(ExtendedDnsErrorCode::STALE_ANSWER)
        );
        let recs = pipeline.decisions().snapshot();
        assert!(recs.last().unwrap().served_stale);

        // Verify UDP 512-byte payload budget triggers TC=1 cleanly on large answer.
        let big_upstream = spawn_mock_upstream(
            Ipv4Addr::new(198, 51, 100, 1),
            60,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
            40,
        )
        .await;
        let big_pipeline = DnsPipeline::new(
            PipelineConfig::default(),
            make_local_router(),
            Some(Arc::new(
                EmbeddedResolver::new(ResolverConfig::new(vec![big_upstream])).unwrap(),
            )),
            None,
            Vec::new(),
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        );
        let q_big = build_query("many.test.", RecordType::A, Some(512));
        let r_big = big_pipeline
            .handle_async(&ctx, &q_big, &mut out, 5)
            .await
            .unwrap()
            .unwrap();
        assert!(r_big.truncated);
        assert!(r_big.bytes_written <= 512);
    }

    #[tokio::test]
    async fn pipeline_validates_query_invariants_and_drops_response_packets() {
        let pipeline = DnsPipeline::<dnsr_net::UdpTransport, dnsr_net::TcpTransport>::new(
            PipelineConfig::default(),
            make_local_router(),
            None,
            None,
            Vec::new(),
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        );
        let ctx = QueryContext::new(
            "10.0.0.1".parse().unwrap(),
            TransportKind::Udp,
            1_700_000_000_000_000,
        );
        let mut out = [0u8; 4096];

        // 1. QR=1 packet dropped silently (Ok(None)).
        let mut qr1_flags = HeaderFlags::query(true);
        qr1_flags.set_response(true);
        let mut qr1_buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut qr1_buf, ResourceLimits::DEFAULT),
            0x0101,
            qr1_flags,
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation("app.local.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let len = b.finish().unwrap();
        assert_eq!(
            pipeline
                .handle_async(&ctx, &qr1_buf[..len], &mut out, 1)
                .await
                .unwrap(),
            None
        );

        // 2. Non-QUERY opcode -> NOTIMP.
        let mut ni_flags = HeaderFlags::query(false);
        ni_flags.set_opcode(OperationCode::IQUERY);
        let mut ni_buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut ni_buf, ResourceLimits::DEFAULT),
            0x0202,
            ni_flags,
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation("app.local.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let len = b.finish().unwrap();
        let r_ni = pipeline
            .handle_async(&ctx, &ni_buf[..len], &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_ni.rcode, ResponseCode::NOTIMP);

        // 3. QDCOUNT == 0 -> FORMERR.
        let mut q0_buf = vec![0u8; 512];
        let b = MessageBuilder::new(
            WireWriter::new(&mut q0_buf, ResourceLimits::DEFAULT),
            0x0303,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        let len = b.finish().unwrap();
        let r_q0 = pipeline
            .handle_async(&ctx, &q0_buf[..len], &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_q0.rcode, ResponseCode::FORMERR);

        // 4. QDCOUNT == 2 -> FORMERR.
        let mut q2_buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut q2_buf, ResourceLimits::DEFAULT),
            0x0404,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        let q = Question::new(
            Name::from_presentation("app.local.test.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        b.push_question(&q).unwrap();
        b.push_question(&q).unwrap();
        let len = b.finish().unwrap();
        let r_q2 = pipeline
            .handle_async(&ctx, &q2_buf[..len], &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_q2.rcode, ResponseCode::FORMERR);

        // 5. EDNS version 1 -> BADVERS with EDNS version 0 OPT record.
        let mut bv_buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut bv_buf, ResourceLimits::DEFAULT),
            0x0505,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        b.set_edns(&OptRecord::new(1232).with_version(1)).unwrap();
        let len = b.finish().unwrap();
        let r_bv = pipeline
            .handle_async(&ctx, &bv_buf[..len], &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_bv.rcode, ResponseCode::BADVERS);
        let v_bv = MessageView::parse(&out[..r_bv.bytes_written], ResourceLimits::DEFAULT).unwrap();
        let opt = v_bv.edns().unwrap();
        assert_eq!(opt.version(), 0);
        assert_eq!(
            v_bv.header().extended_rcode(opt.extended_rcode()),
            ResponseCode::BADVERS
        );
    }

    #[tokio::test]
    async fn pipeline_enforces_unmatched_authoritative_only_and_recursive_allowlist() {
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream = spawn_mock_upstream(
            Ipv4Addr::new(203, 0, 113, 88),
            60,
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&hits),
            1,
        )
        .await;
        let resolver =
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());

        let profiles = vec![ClientProfile {
            name: String::from("staff"),
            networks: vec!["10.20.0.0/16".parse().unwrap()],
            policy: None,
            resolver_group: None,
            cache_partition: None,
            resolver_profile: None,
        }];
        let cfg = PipelineConfig {
            access_control: AccessControl {
                permitted_authoritative_clients: Vec::new(),
                permitted_recursive_clients: vec!["10.20.0.0/24".parse().unwrap()],
                unmatched_client_policy: UnmatchedClientPolicy::AuthoritativeOnly,
                default_profile: None,
            },
            ..PipelineConfig::default()
        };
        let pipeline = DnsPipeline::new(
            cfg,
            make_local_router(),
            Some(resolver),
            None,
            profiles,
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        );

        let mut out = [0u8; 4096];
        let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
        let q_ext = build_query("ext.test.", RecordType::A, Some(1232));

        // Unmatched client can query local authoritative zone, but forwarding is refused.
        let unmatched = QueryContext::new("192.168.1.5".parse().unwrap(), TransportKind::Udp, 10);
        let r_ul = pipeline
            .handle_async(&unmatched, &q_local, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_ul.rcode, ResponseCode::NOERROR);
        let r_ue = pipeline
            .handle_async(&unmatched, &q_ext, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_ue.rcode, ResponseCode::REFUSED);

        // Matched staff client outside permitted_recursive_clients is refused forwarding.
        let staff_denied = QueryContext::new("10.20.9.5".parse().unwrap(), TransportKind::Udp, 10);
        let r_sd = pipeline
            .handle_async(&staff_denied, &q_ext, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_sd.rcode, ResponseCode::REFUSED);

        // Matched staff client inside permitted_recursive_clients forwards cleanly.
        let staff_ok = QueryContext::new("10.20.0.5".parse().unwrap(), TransportKind::Udp, 10);
        let r_ok = pipeline
            .handle_async(&staff_ok, &q_ext, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_ok.rcode, ResponseCode::NOERROR);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn pipeline_redacts_qname_when_configured() {
        let log = Arc::new(DecisionLog::with_config(
            crate::decisions::DecisionLogConfig {
                capacity: 16,
                mode: crate::decisions::DecisionLogMode::Full,
                client_redaction: crate::decisions::ClientRedaction::SubnetPrefix,
                redact_qname: true,
            },
        ));
        let pipeline =
            DnsPipeline::<dnsr_net::UdpTransport, dnsr_net::TcpTransport>::with_shared_state(
                PipelineConfig::default(),
                Arc::new(make_local_router()),
                None,
                None,
                Vec::new(),
                Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
                Arc::clone(&log),
            );
        let ctx = QueryContext::new("192.0.2.44".parse().unwrap(), TransportKind::Udp, 10);
        let q = build_query("app.local.test.", RecordType::A, Some(1232));
        let mut out = [0u8; 4096];
        let resp = pipeline
            .handle_async(&ctx, &q, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.rcode, ResponseCode::NOERROR);

        let entries = log.snapshot();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].qname, "[redacted]");
        assert_eq!(entries[0].client_ip, "192.0.2.0/24");
    }

    #[tokio::test]
    async fn pipeline_admission_matrix_is_deterministic_with_empty_and_non_empty_profiles() {
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream = spawn_mock_upstream(
            Ipv4Addr::new(203, 0, 113, 77),
            60,
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&hits),
            1,
        )
        .await;
        let resolver =
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());

        let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
        let q_ext = build_query("ext.example.", RecordType::A, Some(1232));
        let mut out = [0u8; 4096];

        // Row 1-3: profiles = [] x (Refuse, AuthoritativeOnly, AllowForwarding) on local + external.
        for (policy, exp_local, exp_ext, exp_hits_delta) in [
            (
                UnmatchedClientPolicy::Refuse,
                ResponseCode::REFUSED,
                ResponseCode::REFUSED,
                0usize,
            ),
            (
                UnmatchedClientPolicy::AuthoritativeOnly,
                ResponseCode::NOERROR,
                ResponseCode::REFUSED,
                0usize,
            ),
            (
                UnmatchedClientPolicy::AllowForwarding,
                ResponseCode::NOERROR,
                ResponseCode::NOERROR,
                1usize,
            ),
        ] {
            let before = hits.load(Ordering::Relaxed);
            let pipeline = DnsPipeline::new(
                PipelineConfig {
                    access_control: AccessControl {
                        unmatched_client_policy: policy,
                        ..AccessControl::default()
                    },
                    ..PipelineConfig::default()
                },
                make_local_router(),
                Some(Arc::clone(&resolver)),
                None,
                Vec::new(),
                Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
            );
            let ctx = QueryContext::new("192.168.50.1".parse().unwrap(), TransportKind::Udp, 10);
            let rl = pipeline
                .handle_async(&ctx, &q_local, &mut out, 1)
                .await
                .unwrap()
                .unwrap();
            let re = pipeline
                .handle_async(&ctx, &q_ext, &mut out, 1)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rl.rcode, exp_local, "profiles=[] policy={policy:?} local");
            assert_eq!(re.rcode, exp_ext, "profiles=[] policy={policy:?} ext");
            assert_eq!(hits.load(Ordering::Relaxed) - before, exp_hits_delta);
        }

        // Row 4-5: profiles = [student] unmatched client x (Refuse, AuthoritativeOnly).
        let student_profile = || {
            vec![ClientProfile {
                name: String::from("student"),
                networks: vec!["10.10.0.0/16".parse().unwrap()],
                policy: None,
                resolver_group: None,
                cache_partition: Some(String::from("student")),
                resolver_profile: None,
            }]
        };
        for (policy, exp_local, exp_ext) in [
            (
                UnmatchedClientPolicy::Refuse,
                ResponseCode::REFUSED,
                ResponseCode::REFUSED,
            ),
            (
                UnmatchedClientPolicy::AuthoritativeOnly,
                ResponseCode::NOERROR,
                ResponseCode::REFUSED,
            ),
        ] {
            let pipeline = DnsPipeline::new(
                PipelineConfig {
                    access_control: AccessControl {
                        unmatched_client_policy: policy,
                        ..AccessControl::default()
                    },
                    ..PipelineConfig::default()
                },
                make_local_router(),
                Some(Arc::clone(&resolver)),
                None,
                student_profile(),
                Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
            );
            let unmatched =
                QueryContext::new("192.168.99.5".parse().unwrap(), TransportKind::Udp, 10);
            let rl = pipeline
                .handle_async(&unmatched, &q_local, &mut out, 1)
                .await
                .unwrap()
                .unwrap();
            let re = pipeline
                .handle_async(&unmatched, &q_ext, &mut out, 1)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                rl.rcode, exp_local,
                "profiles=[student] unmatched {policy:?} local"
            );
            assert_eq!(
                re.rcode, exp_ext,
                "profiles=[student] unmatched {policy:?} ext"
            );
        }

        // Row 6: profiles = [student] matched client respects permitted_authoritative_clients /
        // permitted_recursive_clients.
        let pipeline = DnsPipeline::new(
            PipelineConfig {
                access_control: AccessControl {
                    permitted_authoritative_clients: vec!["10.10.1.0/24".parse().unwrap()],
                    permitted_recursive_clients: vec!["10.10.2.0/24".parse().unwrap()],
                    unmatched_client_policy: UnmatchedClientPolicy::Refuse,
                    default_profile: None,
                },
                ..PipelineConfig::default()
            },
            make_local_router(),
            Some(resolver),
            None,
            student_profile(),
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
        );
        let auth_only = QueryContext::new("10.10.1.5".parse().unwrap(), TransportKind::Udp, 10);
        let rec_only = QueryContext::new("10.10.2.5".parse().unwrap(), TransportKind::Udp, 10);

        assert_eq!(
            pipeline
                .handle_async(&auth_only, &q_local, &mut out, 1)
                .await
                .unwrap()
                .unwrap()
                .rcode,
            ResponseCode::NOERROR
        );
        assert_eq!(
            pipeline
                .handle_async(&auth_only, &q_ext, &mut out, 1)
                .await
                .unwrap()
                .unwrap()
                .rcode,
            ResponseCode::REFUSED
        );
        assert_eq!(
            pipeline
                .handle_async(&rec_only, &q_local, &mut out, 1)
                .await
                .unwrap()
                .unwrap()
                .rcode,
            ResponseCode::REFUSED
        );
        assert_eq!(
            pipeline
                .handle_async(&rec_only, &q_ext, &mut out, 1)
                .await
                .unwrap()
                .unwrap()
                .rcode,
            ResponseCode::NOERROR
        );
    }

    #[tokio::test]
    async fn decision_json_privacy_redacts_domain_rule_id_and_client_ip() {
        let policy = PolicySnapshot::compile(
            1,
            vec![PolicyRule {
                id: String::from("custom-secret-tenant.example-block"),
                priority: 10,
                is_exception: false,
                domain: Some(DomainMatch::Suffix(
                    Name::from_presentation("secret-tenant.example.").unwrap(),
                )),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::NxDomain,
                ede: Some(ExtendedDnsErrorCode::BLOCKED),
                tags: Vec::new(),
            }],
        );
        let q = build_query("secret-tenant.example.", RecordType::A, Some(1232));
        let ctx = QueryContext::new("127.0.0.1".parse().unwrap(), TransportKind::Udp, 100);
        let mut out = [0u8; 4096];

        for (redaction, expected_ip) in [
            (
                crate::decisions::ClientRedaction::SubnetPrefix,
                "127.0.0.0/24",
            ),
            (crate::decisions::ClientRedaction::Omitted, "[redacted]"),
        ] {
            let log = Arc::new(DecisionLog::with_config(
                crate::decisions::DecisionLogConfig {
                    capacity: 16,
                    mode: crate::decisions::DecisionLogMode::Full,
                    client_redaction: redaction,
                    redact_qname: true,
                },
            ));
            let pipeline =
                DnsPipeline::<dnsr_net::UdpTransport, dnsr_net::TcpTransport>::with_shared_state(
                    PipelineConfig::default(),
                    Arc::new(make_local_router()),
                    None,
                    Some(Arc::clone(&policy)),
                    Vec::new(),
                    Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
                    Arc::clone(&log),
                );
            let resp = pipeline
                .handle_async(&ctx, &q, &mut out, 1)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp.rcode, ResponseCode::NXDOMAIN);

            let payload = log.to_json_recent(100);
            assert!(
                !payload.contains("secret-tenant.example"),
                "leaked domain: {payload}"
            );
            assert!(!payload.contains("127.0.0.1"), "leaked raw ip: {payload}");
            assert!(payload.contains(&format!("\"client_ip\":\"{expected_ip}\"")));
            assert!(payload.contains("\"qname\":\"[redacted]\""));
            assert!(payload.contains("\"matched_rule_id\":\"[redacted]\""));
            assert!(payload.contains("\"reason\":\"policy_blocked\""));
        }
    }

    #[tokio::test]
    async fn pipeline_resolver_group_fails_closed_and_separates_cache_partitions() {
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream = spawn_mock_upstream(
            Ipv4Addr::new(198, 51, 100, 9),
            300,
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&hits),
            1,
        )
        .await;
        let shared_pool =
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());
        let mut named = HashMap::new();
        named.insert(String::from("shared_pool"), shared_pool);

        let profiles = vec![
            ClientProfile {
                name: String::from("student"),
                networks: vec!["10.10.0.0/16".parse().unwrap()],
                policy: None,
                resolver_group: Some(String::from("shared_pool")),
                cache_partition: Some(String::from("part_student")),
                resolver_profile: None,
            },
            ClientProfile {
                name: String::from("staff"),
                networks: vec!["10.20.0.0/16".parse().unwrap()],
                policy: None,
                resolver_group: Some(String::from("shared_pool")),
                cache_partition: Some(String::from("part_staff")),
                resolver_profile: None,
            },
            ClientProfile {
                name: String::from("broken"),
                networks: vec!["10.30.0.0/16".parse().unwrap()],
                policy: None,
                resolver_group: Some(String::from("nonexistent_group")),
                cache_partition: Some(String::from("part_broken")),
                resolver_profile: None,
            },
        ];

        let default_hits = Arc::new(AtomicUsize::new(0));
        let default_upstream = spawn_mock_upstream(
            Ipv4Addr::new(203, 0, 113, 250),
            300,
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&default_hits),
            1,
        )
        .await;
        let default_resolver =
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![default_upstream])).unwrap());

        let pipeline = DnsPipeline::with_named_resolvers(
            PipelineConfig::default(),
            Arc::new(make_local_router()),
            Some(default_resolver),
            named,
            Vec::new(),
            None,
            profiles,
            Arc::new(MetricsObserver::new(Arc::new(MetricsRegistry::new()))),
            Arc::new(DecisionLog::new(32)),
        );

        let q = build_query("shared.example.", RecordType::A, Some(1232));
        let mut out = [0u8; 4096];

        let student_ctx = QueryContext::new("10.10.0.1".parse().unwrap(), TransportKind::Udp, 1);
        let staff_ctx = QueryContext::new("10.20.0.1".parse().unwrap(), TransportKind::Udp, 2);
        let broken_ctx = QueryContext::new("10.30.0.1".parse().unwrap(), TransportKind::Udp, 3);

        // First query for student populates part_student (miss -> upstream hit 1).
        let r1 = pipeline
            .handle_async(&student_ctx, &q, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r1.rcode, ResponseCode::NOERROR);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Second query for student hits part_student cache (still 1 upstream hit).
        let r2 = pipeline
            .handle_async(&student_ctx, &q, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r2.rcode, ResponseCode::NOERROR);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Query for staff uses the SAME resolver_group but distinct cache_partition -> miss (hit 2).
        let r3 = pipeline
            .handle_async(&staff_ctx, &q, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r3.rcode, ResponseCode::NOERROR);
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        // Missing explicit resolver_group fails closed with SERVFAIL (never hits default_resolver).
        let r4 = pipeline
            .handle_async(&broken_ctx, &q, &mut out, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r4.rcode, ResponseCode::SERVFAIL);
        assert_eq!(default_hits.load(Ordering::Relaxed), 0);

        let recs = pipeline.decisions().snapshot();
        assert_eq!(recs[0].reason, "forwarded_upstream");
        assert_eq!(recs[1].reason, "cache_hit");
        assert_eq!(recs[2].reason, "forwarded_upstream");
        assert_eq!(recs[3].reason, "missing_resolver_group");
    }

    #[tokio::test]
    async fn try_handle_sync_matches_handle_async_wire_bytes_across_all_paths() {
        let clock = Arc::new(dnsr_cache::ManualClock::new(10_000));
        let cache = Arc::new(dnsr_cache::DnsCache::new(
            dnsr_cache::CacheConfig::default(),
            clock.clone(),
        ));
        let fail_mode = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream = spawn_mock_upstream(
            Ipv4Addr::new(192, 0, 2, 44),
            300,
            fail_mode,
            hits.clone(),
            1,
        )
        .await;
        let resolver_cfg = ResolverConfig::new(vec![upstream]);
        let resolver = Arc::new(
            EmbeddedResolver::with_shared_cache(
                resolver_cfg,
                Arc::clone(&cache),
                dnsr_net::UdpTransport::new(dnsr_net::TransportLimits::DEFAULT),
                dnsr_net::TcpTransport::new(dnsr_net::TransportLimits::DEFAULT),
            )
            .unwrap(),
        );

        let blocked_name = Name::from_presentation("blocked.example.").unwrap();
        let policy = PolicySnapshot::compile(
            1,
            vec![PolicyRule {
                id: String::from("rpz-0001"),
                priority: 1,
                is_exception: false,
                domain: Some(DomainMatch::Exact(blocked_name.clone())),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::NxDomain,
                ede: Some(ExtendedDnsErrorCode::BLOCKED),
                tags: Vec::new(),
            }],
        );
        let profile = ClientProfile {
            name: String::from("corp"),
            networks: vec!["10.0.0.0/8".parse().unwrap()],
            policy: Some(policy),
            resolver_group: None,
            cache_partition: Some(String::from("corp")),
            resolver_profile: None,
        };
        let pipeline = DnsPipeline::new(
            PipelineConfig {
                access_control: AccessControl {
                    unmatched_client_policy: UnmatchedClientPolicy::Refuse,
                    ..AccessControl::default()
                },
                ..PipelineConfig::default()
            },
            make_local_router(),
            Some(Arc::clone(&resolver)),
            None,
            vec![profile],
            Arc::new(dnsr_observe::NoopObserver),
        );

        let corp_ctx = QueryContext::new("10.0.0.10".parse().unwrap(), TransportKind::Udp, 1);
        let denied_ctx = QueryContext::new("203.0.113.5".parse().unwrap(), TransportKind::Udp, 1);
        let mut sync_buf = [0u8; 4096];
        let mut async_buf = [0u8; 4096];

        // 1. Validation: runt, QR=1 drop, NOTIMP, FORMERR, BADVERS.
        assert_eq!(
            pipeline.try_handle_sync(&corp_ctx, &[1, 2, 3], &mut sync_buf),
            SyncFastPath::Handled(None)
        );
        let mut qr_resp = build_query("www.example.", RecordType::A, None);
        qr_resp[2] |= 0x80;
        assert_eq!(
            pipeline.try_handle_sync(&corp_ctx, &qr_resp, &mut sync_buf),
            SyncFastPath::Handled(None)
        );

        let mut notimp = build_query("www.example.", RecordType::A, None);
        notimp[2] = (OperationCode::UPDATE.to_u8()) << 3;
        let bad_form = [
            0x11, 0x22, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut badvers = vec![0u8; 512];
        {
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut badvers, ResourceLimits::DEFAULT),
                0x4444,
                HeaderFlags::query(true),
                false,
            )
            .unwrap();
            b.push_question(&Question::new(
                Name::from_presentation("www.example.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            ))
            .unwrap();
            b.set_edns(&OptRecord::new(1232).with_version(1)).unwrap();
            let n = b.finish().unwrap();
            badvers.truncate(n);
        }
        for wire in [notimp.as_slice(), bad_form.as_slice(), badvers.as_slice()] {
            let sr = pipeline.try_handle_sync(&corp_ctx, wire, &mut sync_buf);
            assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
            let SyncFastPath::Handled(Some(sl)) = sr else {
                return;
            };
            let al = pipeline
                .handle_async(&corp_ctx, wire, &mut async_buf, 0)
                .await
                .unwrap()
                .unwrap()
                .bytes_written;
            assert_eq!(&sync_buf[..sl], &async_buf[..al]);
        }

        // 2. Admission refusal, RPZ block, local authoritative hit.
        let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
        let q_block = build_query("blocked.example.", RecordType::A, Some(1232));
        for (ctx, wire) in [
            (&denied_ctx, q_local.as_slice()),
            (&corp_ctx, q_block.as_slice()),
            (&corp_ctx, q_local.as_slice()),
        ] {
            let sr = pipeline.try_handle_sync(ctx, wire, &mut sync_buf);
            assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
            let SyncFastPath::Handled(Some(sl)) = sr else {
                return;
            };
            let al = pipeline
                .handle_async(ctx, wire, &mut async_buf, 0)
                .await
                .unwrap()
                .unwrap()
                .bytes_written;
            assert_eq!(&sync_buf[..sl], &async_buf[..al]);
        }

        // 3. Cache miss returns NeedsAsync.
        let q_ext = build_query("cached.example.", RecordType::A, Some(1232));
        let q_ext_no_edns = build_query("cached.example.", RecordType::A, None);
        assert_eq!(
            pipeline.try_handle_sync(&corp_ctx, &q_ext, &mut sync_buf),
            SyncFastPath::NeedsAsync
        );

        // 4. Warm positive cache hit with mixed-TTL authority/additionals matches byte-for-byte.
        let cached_name = Name::from_presentation("cached.example.").unwrap();
        let k = dnsr_cache::CacheKey::new("corp", cached_name, RecordType::A, RecordClass::IN);
        assert!(cache.insert_positive_with_sections(
            k,
            vec![ResourceRecord::new(
                Name::from_presentation("cached.example.").unwrap(),
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::A(Ipv4Addr::new(192, 0, 2, 99)),
            )],
            vec![ResourceRecord::new(
                Name::from_presentation("example.").unwrap(),
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::NS(Name::from_presentation("ns1.example.").unwrap()),
            )],
            vec![ResourceRecord::new(
                Name::from_presentation("ns1.example.").unwrap(),
                RecordClass::IN,
                Ttl::from_wire(20),
                RData::A(Ipv4Addr::new(192, 0, 2, 2)),
            )],
            None,
            dnsr_cache::CacheValidationMeta {
                status: dnsr_cache::CachedValidation::Secure,
                trust_anchor_gen: 1,
                sig_expires_at: None,
                credibility: dnsr_cache::RecordCredibility::ValidatedAnswer,
                source_kind: dnsr_cache::RecordSourceKind::Forwarded,
            },
        ));
        // Advance past additional TTL (20s) while keeping authority (60s) and answer (300s) fresh.
        clock.advance_secs(25);
        for wire in [q_ext.as_slice(), q_ext_no_edns.as_slice()] {
            let sr = pipeline.try_handle_sync(&corp_ctx, wire, &mut sync_buf);
            assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
            let SyncFastPath::Handled(Some(sl)) = sr else {
                return;
            };
            let al = pipeline
                .handle_async(&corp_ctx, wire, &mut async_buf, 0)
                .await
                .unwrap()
                .unwrap()
                .bytes_written;
            assert_eq!(&sync_buf[..sl], &async_buf[..al]);
            let parsed = MessageView::parse(&sync_buf[..sl], ResourceLimits::DEFAULT).unwrap();
            assert!(parsed.header().flags.authentic_data());
            assert_eq!(parsed.header().ancount, 1);
            assert_eq!(parsed.header().nscount, 1);
            // Expired additional record omitted; OPT only present when client advertised EDNS.
            assert_eq!(parsed.edns().is_some(), wire == q_ext.as_slice());
        }

        // 5. Zero-profile fast path preserves DecisionRecord::qname when redact_qname = false.
        let unredacted_log = Arc::new(DecisionLog::with_config(
            crate::decisions::DecisionLogConfig {
                mode: crate::decisions::DecisionLogMode::Full,
                redact_qname: false,
                ..crate::decisions::DecisionLogConfig::default()
            },
        ));
        let default_key = dnsr_cache::CacheKey::new(
            "default",
            Name::from_presentation("fast.example.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        assert!(cache.insert_positive(
            default_key,
            vec![ResourceRecord::new(
                Name::from_presentation("fast.example.").unwrap(),
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::A(Ipv4Addr::new(192, 0, 2, 123)),
            )],
            None,
        ));
        let zero_profile_pipeline = DnsPipeline::with_shared_state(
            PipelineConfig::default(),
            Arc::new(make_local_router()),
            Some(Arc::clone(&resolver)),
            None,
            Vec::new(),
            Arc::new(dnsr_observe::NoopObserver),
            Arc::clone(&unredacted_log),
        );
        let q_fast = build_query("fast.example.", RecordType::A, Some(1232));
        for wire in [q_local.as_slice(), q_fast.as_slice()] {
            let sr = zero_profile_pipeline.try_handle_sync(&corp_ctx, wire, &mut sync_buf);
            assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
            let al = zero_profile_pipeline
                .handle_async(&corp_ctx, wire, &mut async_buf, 0)
                .await
                .unwrap()
                .unwrap()
                .bytes_written;
            let SyncFastPath::Handled(Some(sl)) = sr else {
                return;
            };
            assert_eq!(&sync_buf[..sl], &async_buf[..al]);
        }
        let fast_recs = unredacted_log.snapshot();
        assert_eq!(fast_recs.len(), 4);
        assert_eq!(fast_recs[0].qname, "app.local.test.");
        assert_eq!(fast_recs[0].qname, fast_recs[1].qname);
        assert_eq!(fast_recs[2].qname, "fast.example.");
        assert_eq!(fast_recs[2].qname, fast_recs[3].qname);
    }

    #[tokio::test]
    async fn rebinding_protection_blocks_private_external_answers_on_async_and_sync_paths() {
        let fail_mode = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        // Upstream returns RFC 1918 IP 10.20.30.40 for external domains.
        let upstream =
            spawn_mock_upstream(Ipv4Addr::new(10, 20, 30, 40), 300, fail_mode, hits, 1).await;
        let resolver =
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());
        let decisions = Arc::new(DecisionLog::with_config(
            crate::decisions::DecisionLogConfig {
                mode: crate::decisions::DecisionLogMode::Full,
                redact_qname: false,
                ..crate::decisions::DecisionLogConfig::default()
            },
        ));
        let pipeline = DnsPipeline::with_shared_state(
            PipelineConfig {
                rebinding: Some(RebindingConfig {
                    enabled: true,
                    allow_domains: vec![Name::from_presentation("trusted.internal.").unwrap()],
                    allow_cidrs: Vec::new(),
                }),
                ..PipelineConfig::default()
            },
            Arc::new(make_local_router()),
            Some(resolver),
            None,
            Vec::new(),
            Arc::new(dnsr_observe::NoopObserver),
            Arc::clone(&decisions),
        );
        let ctx = QueryContext::new("203.0.113.10".parse().unwrap(), TransportKind::Udp, 1);
        let mut out = [0u8; 4096];

        // 1. External domain returning 10.20.30.40 is blocked on async miss path (with EDE).
        let q_evil = build_query("evil.example.", RecordType::A, Some(1232));
        let r_async = pipeline
            .handle_async(&ctx, &q_evil, &mut out, 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_async.rcode, ResponseCode::REFUSED);
        let view =
            MessageView::parse(&out[..r_async.bytes_written], ResourceLimits::DEFAULT).unwrap();
        let has_blocked_ede = view.edns().is_some_and(|opt| {
            opt.options().any(|entry| {
                matches!(
                    entry,
                    EdnsOptionRef::ExtendedDnsError(ede)
                        if ede.info_code() == ExtendedDnsErrorCode::BLOCKED
                )
            })
        });
        assert!(has_blocked_ede);

        // 2. Non-EDNS client gets REFUSED with no OPT record on warm-cache sync fast path.
        let q_evil_no_edns = build_query("evil.example.", RecordType::A, None);
        let sr = pipeline.try_handle_sync(&ctx, &q_evil_no_edns, &mut out);
        assert!(matches!(sr, SyncFastPath::Handled(Some(_))));
        let SyncFastPath::Handled(Some(sl)) = sr else {
            return;
        };
        let view_no_edns = MessageView::parse(&out[..sl], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_no_edns.header().flags.rcode(), ResponseCode::REFUSED);
        assert!(view_no_edns.edns().is_none());

        // 3. Allowlisted domain passes through cleanly.
        let q_ok = build_query("app.trusted.internal.", RecordType::A, Some(1232));
        let r_ok = pipeline
            .handle_async(&ctx, &q_ok, &mut out, 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r_ok.rcode, ResponseCode::NOERROR);

        // 4. Local authoritative zone returning RFC 1918 / RFC 5737 is unaffected.
        let q_local = build_query("app.local.test.", RecordType::A, Some(1232));
        let sr_local = pipeline.try_handle_sync(&ctx, &q_local, &mut out);
        assert!(matches!(sr_local, SyncFastPath::Handled(Some(_))));
        let SyncFastPath::Handled(Some(ll)) = sr_local else {
            return;
        };
        let view_local = MessageView::parse(&out[..ll], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_local.header().flags.rcode(), ResponseCode::NOERROR);

        let log = decisions.snapshot();
        assert_eq!(log[0].reason, "rebinding_blocked");
        assert_eq!(log[1].reason, "rebinding_blocked");
    }

    #[tokio::test]
    async fn conditional_no_cache_no_edns_and_selective_ecs_subnet_isolation() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = sock.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let saw_opt = Arc::new(AtomicBool::new(false));
        let saw_ecs = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let calls_t = Arc::clone(&calls);
        let saw_opt_t = Arc::clone(&saw_opt);
        let saw_ecs_t = Arc::clone(&saw_ecs);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                calls_t.fetch_add(1, Ordering::Relaxed);
                let Ok(view) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                    continue;
                };
                saw_opt_t.store(view.edns().is_some(), Ordering::Relaxed);
                if let Some(opt) = view.edns() {
                    let mut found_ecs = Vec::new();
                    for entry in opt.options() {
                        if let EdnsOptionRef::ClientSubnet(raw) = entry {
                            found_ecs = raw.to_vec();
                        }
                    }
                    saw_ecs_t
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(found_ecs);
                }
                let Some(q) = view.questions().next() else {
                    continue;
                };
                let qowned = q.to_owned_question();
                let mut b = MessageBuilder::new(
                    WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                    view.header().id,
                    HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
                    true,
                )
                .unwrap();
                b.push_question(&qowned).unwrap();
                assert!(
                    b.try_push_answer(&ResourceRecord::new(
                        qowned.qname,
                        RecordClass::IN,
                        Ttl::from_wire(300),
                        RData::A(Ipv4Addr::new(192, 0, 2, 55)),
                    ))
                    .unwrap()
                );
                let len = b.finish().unwrap();
                let _ = sock.send_to(&out[..len], peer).await;
            }
        });

        let default_res =
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());
        let mut named = HashMap::new();
        named.insert(
            String::from("k8s"),
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap()),
        );
        let pipeline = DnsPipeline::with_named_resolvers(
            PipelineConfig {
                ecs: Some(EcsConfig {
                    enabled: true,
                    ipv4_prefix: 24,
                    ipv6_prefix: 56,
                    allow_domains: vec![Name::from_presentation("cdn.example.").unwrap()],
                    allow_clients: Vec::new(),
                }),
                ..PipelineConfig::default()
            },
            Arc::new(make_local_router()),
            Some(default_res),
            named,
            vec![ConditionalForwardRule {
                suffix: Name::from_presentation("cluster.local.").unwrap(),
                group: String::from("k8s"),
                no_cache: true,
                no_edns: true,
            }],
            None,
            Vec::new(),
            Arc::new(dnsr_observe::NoopObserver),
            Arc::new(DecisionLog::new(32)),
        );

        let cli_a = QueryContext::new("198.51.100.12".parse().unwrap(), TransportKind::Udp, 1);
        let cli_b = QueryContext::new("203.0.113.99".parse().unwrap(), TransportKind::Udp, 2);
        let mut out = [0u8; 4096];

        // 1. cluster.local. bypasses cache every time and sends ZERO OPT.
        let q_k8s = build_query("svc.cluster.local.", RecordType::A, Some(1232));
        let _ = pipeline
            .handle_async(&cli_a, &q_k8s, &mut out, 0)
            .await
            .unwrap();
        assert!(!saw_opt.load(Ordering::Relaxed));
        assert_eq!(
            pipeline.try_handle_sync(&cli_a, &q_k8s, &mut out),
            SyncFastPath::NeedsAsync
        );
        let _ = pipeline
            .handle_async(&cli_a, &q_k8s, &mut out, 0)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // 2. other.example. emits NO ECS option.
        let q_other = build_query("other.example.", RecordType::A, Some(1232));
        let _ = pipeline
            .handle_async(&cli_a, &q_other, &mut out, 0)
            .await
            .unwrap();
        assert_eq!(saw_ecs.lock().unwrap().last().unwrap(), &Vec::<u8>::new());

        // 3. video.cdn.example. emits masked /24 ECS and isolates caches between /24 subnets.
        let q_cdn = build_query("video.cdn.example.", RecordType::A, Some(1232));
        let _ = pipeline
            .handle_async(&cli_a, &q_cdn, &mut out, 0)
            .await
            .unwrap();
        assert_eq!(
            saw_ecs.lock().unwrap().last().unwrap(),
            &vec![0, 1, 24, 0, 198, 51, 100]
        );
        let calls_after_a = calls.load(Ordering::Relaxed);
        // Same subnet cli_a hits cache (no extra upstream call).
        let _ = pipeline
            .handle_async(&cli_a, &q_cdn, &mut out, 0)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), calls_after_a);
        // Different /24 subnet cli_b misses cache and emits its own masked /24 ECS.
        let _ = pipeline
            .handle_async(&cli_b, &q_cdn, &mut out, 0)
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), calls_after_a + 1);
        assert_eq!(
            saw_ecs.lock().unwrap().last().unwrap(),
            &vec![0, 1, 24, 0, 203, 0, 113]
        );
    }

    #[tokio::test]
    async fn mirror_action_preserves_response_and_logs_mirror_on_request_and_response_phases() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = sock.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(qv) = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT) else {
                    continue;
                };
                let Some(q) = qv.questions().next() else {
                    continue;
                };
                let qname = q.qname().to_owned_name();
                let Ok(mut mb) = MessageBuilder::new(
                    WireWriter::new(&mut out, ResourceLimits::DEFAULT),
                    qv.header().id,
                    HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR),
                    false,
                ) else {
                    continue;
                };
                let _ = mb.push_question(&q.to_owned_question());
                let ip = if qname == Name::from_presentation("resp-mirror.example.").unwrap() {
                    Ipv4Addr::new(192, 0, 2, 77)
                } else {
                    Ipv4Addr::new(192, 0, 2, 1)
                };
                let _ = mb.try_push_answer(&ResourceRecord::new(
                    qname,
                    RecordClass::IN,
                    Ttl::from_wire(120),
                    RData::A(ip),
                ));
                if let Ok(len) = mb.finish() {
                    let _ = sock.send_to(&out[..len], peer).await;
                }
            }
        });

        let router = Arc::new(make_local_router());
        let resolver =
            Arc::new(EmbeddedResolver::new(ResolverConfig::new(vec![upstream])).unwrap());
        let decisions = Arc::new(DecisionLog::with_config(
            crate::decisions::DecisionLogConfig {
                capacity: 16,
                mode: crate::decisions::DecisionLogMode::Full,
                client_redaction: crate::decisions::ClientRedaction::None,
                redact_qname: false,
            },
        ));
        let policy = PolicySnapshot::compile(
            1,
            vec![
                PolicyRule {
                    id: String::from("req-mirror-rule"),
                    priority: 10,
                    is_exception: false,
                    domain: Some(DomainMatch::Exact(
                        Name::from_presentation("req-mirror.example.").unwrap(),
                    )),
                    client_cidr: None,
                    qtype: None,
                    response_trigger: None,
                    action: PolicyAction::Mirror(String::from("tap-a")),
                    ede: None,
                    tags: Vec::new(),
                },
                PolicyRule {
                    id: String::from("resp-mirror-rule"),
                    priority: 10,
                    is_exception: false,
                    domain: None,
                    client_cidr: None,
                    qtype: None,
                    response_trigger: Some(dnsr_policy::ResponseTrigger::Ip(
                        "192.0.2.77/32".parse().unwrap(),
                    )),
                    action: PolicyAction::Mirror(String::from("tap-b")),
                    ede: None,
                    tags: Vec::new(),
                },
            ],
        );
        let profile = ClientProfile {
            name: String::from("corp"),
            networks: vec!["10.0.0.0/8".parse().unwrap()],
            policy: Some(policy),
            resolver_group: None,
            cache_partition: None,
            resolver_profile: None,
        };
        let pipeline = DnsPipeline::with_named_resolvers(
            PipelineConfig::default(),
            router,
            Some(resolver),
            HashMap::new(),
            Vec::new(),
            None,
            vec![profile],
            Arc::new(dnsr_observe::NoopObserver),
            Arc::clone(&decisions),
        );

        let ctx = QueryContext::new("10.0.0.5".parse().unwrap(), TransportKind::Udp, 100);
        let mut out = [0u8; 512];

        // 1. Request-phase Mirror (async miss).
        let q_req = build_query("req-mirror.example.", RecordType::A, None);
        let r1 = pipeline
            .handle_async(&ctx, &q_req, &mut out, 0)
            .await
            .unwrap()
            .unwrap();
        let v1 = MessageView::parse(&out[..r1.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v1.header().flags.rcode(), ResponseCode::NOERROR);
        assert!(v1.answers().next().is_some());

        // 2. Response-phase Mirror (async).
        let q_resp = build_query("resp-mirror.example.", RecordType::A, None);
        let r2 = pipeline
            .handle_async(&ctx, &q_resp, &mut out, 0)
            .await
            .unwrap()
            .unwrap();
        let v2 = MessageView::parse(&out[..r2.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v2.header().flags.rcode(), ResponseCode::NOERROR);
        assert!(v2.answers().next().is_some());

        let log = decisions.snapshot();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].action, "mirror");
        assert_eq!(log[0].matched_rule_id.as_deref(), Some("req-mirror-rule"));
        assert_eq!(log[0].reason, "policy_mirrored");
        assert_eq!(log[1].action, "mirror");
        assert_eq!(log[1].matched_rule_id.as_deref(), Some("resp-mirror-rule"));
        assert_eq!(log[1].reason, "policy_mirrored");

        task.abort();
    }
}
