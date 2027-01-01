//! Synchronous constructors, helpers, and cache/authoritative fast path for [`DnsPipeline`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use dnsr_authoritative::{ViewRouter, ViewSelectContext};
use dnsr_net::{DnsTransport, SyncFastPath};
use dnsr_observe::{Observer, QueryObservation, TransportKind};
use dnsr_policy::{PolicyAction, PolicyDecision, PolicyQuery, PolicySnapshot};
use dnsr_proto::{
    ExtendedDnsErrorCode, HEADER_LEN, HeaderFlags, MAX_NAME_LEN, MessageView, NameRef,
    OperationCode, Question, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl,
};
use dnsr_resolver::EmbeddedResolver;

use super::encode::{
    build_opt_and_reserve, current_epoch_secs, effective_payload_budget, encode_badvers,
    encode_error_only, encode_policy_response, encode_shared_positive_response,
    encode_truncate_response, read_u16_be_sync,
};
use super::types::{
    ClientProfile, ConditionalForwardRule, DecisionMeta, DnsPipeline, MIN_UDP_PAYLOAD_SIZE,
    PipelineConfig, REDIRECT_TTL_SECS, SyncFastPathMeta, UnmatchedClientPolicy, ViewContext,
};
use crate::decisions::{DecisionLog, DecisionRecord, redact_client_ip};
use crate::service::{QueryContext, ServiceResponse};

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
            view_contexts: Arc::from(Vec::new()),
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

    /// Attaches per-view [`ViewContext`] resolution entries (sorting each view's conditional
    /// forwarding rules longest-suffix first).
    #[must_use]
    pub fn with_view_contexts(mut self, mut contexts: Vec<ViewContext>) -> Self {
        for vc in &mut contexts {
            vc.conditional_forwards
                .sort_by_key(|rule| std::cmp::Reverse(rule.suffix.label_count()));
        }
        self.view_contexts = Arc::from(contexts);
        self
    }

    pub(super) fn select_view_context(
        &self,
        view_ctx: &ViewSelectContext<'_>,
    ) -> Option<&ViewContext> {
        if self.view_contexts.is_empty() {
            return None;
        }
        let view = self.router.select_context(view_ctx)?;
        self.view_contexts.iter().find(|vc| vc.name == view.name())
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

    pub(super) fn select_profile(&self, client_ip: IpAddr) -> Option<&ClientProfile> {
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

    pub(super) fn active_default_policy(&self) -> Option<Arc<PolicySnapshot>> {
        self.default_policy.clone()
    }

    pub(super) fn is_authoritative_permitted(&self, client_ip: IpAddr) -> bool {
        self.access_control
            .permitted_authoritative_clients
            .is_empty()
            || self
                .access_control
                .permitted_authoritative_clients
                .iter()
                .any(|cidr| cidr.contains(client_ip))
    }

    pub(super) fn is_recursive_permitted(&self, client_ip: IpAddr) -> bool {
        self.access_control.permitted_recursive_clients.is_empty()
            || self
                .access_control
                .permitted_recursive_clients
                .iter()
                .any(|cidr| cidr.contains(client_ip))
    }

    pub(super) fn record_and_observe(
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
        self.try_handle_sync_with_context(ctx, None, query_wire, out_buf)
    }

    /// Attempts to answer `query_wire` synchronously with optional parsed TSIG key name for
    /// `match_tsig_keys` view routing.
    pub fn try_handle_sync_with_context(
        &self,
        ctx: &QueryContext,
        tsig_key: Option<&dnsr_proto::Name>,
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

        // Zero-allocation fast path when no profiles, view contexts, extended selectors, policy
        // snapshots, conditional rules, or ECS exist.
        if self.profiles.is_empty()
            && self.view_contexts.is_empty()
            && !self.router.uses_extended_selectors()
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

        // General path with profiles, view contexts, policy/RPZ, conditional forwarding, or Refuse admission.
        let qname = qref.qname().to_owned_name();
        let question = Question::new(qname.clone(), qtype, qclass);
        let view_select_ctx = ViewSelectContext {
            client_ip: ctx.client_ip,
            destination_ip: ctx.destination_ip,
            tsig_key,
            rd: qflags.recursion_desired(),
        };
        let matched_view_ctx = self.select_view_context(&view_select_ctx);

        let matched_profile = self.select_profile(ctx.client_ip);
        if matched_profile.is_none()
            && matched_view_ctx.is_none()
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

        let profile_name = matched_view_ctx
            .map(|v| v.name.as_str())
            .or_else(|| matched_profile.map(|p| p.name.as_str()))
            .unwrap_or("default");
        let policy = matched_view_ctx
            .and_then(|v| v.policy.clone())
            .or_else(|| matched_profile.and_then(|p| p.policy.clone()))
            .or_else(|| self.active_default_policy());
        let cache_partition_owned: std::borrow::Cow<'_, str> =
            if let Some(part) = matched_view_ctx.and_then(|v| v.cache_partition.as_deref()) {
                std::borrow::Cow::Borrowed(part)
            } else if let Some(part) = matched_profile.and_then(|p| p.cache_partition.as_deref()) {
                std::borrow::Cow::Borrowed(part)
            } else if let Some(v) = matched_view_ctx {
                std::borrow::Cow::Owned(format!("view::{}", v.name))
            } else {
                std::borrow::Cow::Borrowed(matched_profile.map_or(
                    self.default_resolver_profile.as_str(),
                    ClientProfile::effective_cache_partition,
                ))
            };
        let cache_partition = cache_partition_owned.as_ref();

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
            matched_view_ctx
                .and_then(|v| {
                    v.conditional_forwards
                        .iter()
                        .find(|r| qname.is_subdomain_of(&r.suffix))
                })
                .or_else(|| {
                    self.conditional_rules
                        .iter()
                        .find(|r| qname.is_subdomain_of(&r.suffix))
                })
        };
        let auth_label_count = if force_forward {
            None
        } else {
            self.router.matched_authoritative_zone_label_count_context(
                &view_select_ctx,
                qname_ref,
                qclass,
            )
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
            return match self.router.handle_query_for_context_with_meta(
                &view_select_ctx,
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

        let view_recursion = matched_view_ctx.and_then(|v| v.recursion);
        if view_recursion == Some(false) {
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
                || String::from("view_recursion_disabled"),
            );
            return SyncFastPathMeta::Handled(Some(resp));
        }

        let unmatched_disallows_forward = view_recursion != Some(true)
            && matched_profile.is_none()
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
            .or_else(|| matched_view_ctx.and_then(|v| v.resolver_group.as_deref()))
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
            || active_policy
                .as_ref()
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
}
