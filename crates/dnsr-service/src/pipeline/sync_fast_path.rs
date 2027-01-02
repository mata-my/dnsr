//! Synchronous constructors, helpers, and cache/authoritative fast path for [`DnsPipeline`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use dnsr_authoritative::{ViewRouter, ViewSelectContext};
use dnsr_net::{DnsTransport, SyncFastPath};
use dnsr_observe::{
    Observer, PolicyOutcome, QueryObservation, TransportKind, ViewCacheOutcome, ViewMetricsRegistry,
};
use dnsr_policy::{PolicyAction, PolicySnapshot};
use dnsr_proto::{
    ExtendedDnsErrorCode, HEADER_LEN, HeaderFlags, MAX_NAME_LEN, MessageView, NameRef,
    OperationCode, Question, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl,
};
use dnsr_resolver::EmbeddedResolver;

use super::decision::{PlanResolutionMode, policy_outcome_from_action};
use super::encode::{
    build_opt_and_reserve, current_epoch_secs, effective_payload_budget, encode_badvers,
    encode_error_only, encode_policy_response, encode_shared_positive_response,
    encode_truncate_response, read_u16_be_sync,
};
use super::environment::{ResolutionEnvironment, build_profile_cidr_index};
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
        let known_resolver_groups = Arc::new(named_resolvers.keys().cloned().collect());
        let profile_cidr_index = Arc::new(build_profile_cidr_index(&profiles));
        let env = Arc::new(ResolutionEnvironment {
            router,
            view_contexts: Arc::from(Vec::new()),
            profiles: Arc::from(profiles),
            profile_cidr_index,
            default_policy,
            access_control: config.access_control,
            conditional_rules: Arc::from(conditional_rules),
            default_resolver_profile: config.default_resolver_profile,
            has_default_resolver: resolver.is_some(),
            known_resolver_groups,
            rebinding: config.rebinding.map(Arc::new),
            dns64: config.dns64.map(Arc::new),
        });
        Self::from_environment(
            env,
            config.ecs.map(Arc::new),
            config.max_udp_payload_size,
            resolver,
            Arc::new(named_resolvers),
            observer,
            decisions,
        )
    }

    /// Constructs a frozen `DnsPipeline` directly from a pre-compiled
    /// [`ResolutionEnvironment`], sharing it without cloning or rebuilding.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_environment(
        env: Arc<ResolutionEnvironment>,
        ecs: Option<Arc<super::types::EcsConfig>>,
        max_udp_payload_size: u16,
        resolver: Option<Arc<EmbeddedResolver<U, T>>>,
        named_resolvers: Arc<HashMap<String, Arc<EmbeddedResolver<U, T>>>>,
        observer: Arc<dyn Observer>,
        decisions: Arc<DecisionLog>,
    ) -> Self {
        Self {
            env,
            ecs,
            resolver,
            named_resolvers,
            observer,
            view_metrics: None,
            decisions,
            max_udp_payload_size: max_udp_payload_size.max(MIN_UDP_PAYLOAD_SIZE),
        }
    }

    /// Attaches an immutable-index [`ViewMetricsRegistry`] for lock-free per-view metrics.
    #[must_use]
    pub fn with_view_metrics(mut self, view_metrics: Option<Arc<ViewMetricsRegistry>>) -> Self {
        self.view_metrics = view_metrics;
        self
    }

    /// Returns a cloned pipeline sharing all immutable state while replacing `view_metrics`.
    #[must_use]
    pub fn cloned_with_view_metrics(&self, view_metrics: Option<Arc<ViewMetricsRegistry>>) -> Self {
        Self {
            env: Arc::clone(&self.env),
            ecs: self.ecs.clone(),
            resolver: self.resolver.clone(),
            named_resolvers: Arc::clone(&self.named_resolvers),
            observer: Arc::clone(&self.observer),
            view_metrics,
            decisions: Arc::clone(&self.decisions),
            max_udp_payload_size: self.max_udp_payload_size,
        }
    }

    /// Returns the attached [`ViewMetricsRegistry`], if configured.
    #[must_use]
    pub const fn view_metrics(&self) -> Option<&Arc<ViewMetricsRegistry>> {
        self.view_metrics.as_ref()
    }

    /// Attaches per-view [`ViewContext`] resolution entries (sorting each view's conditional
    /// forwarding rules longest-suffix first).
    #[must_use]
    pub fn with_view_contexts(mut self, mut contexts: Vec<ViewContext>) -> Self {
        for vc in &mut contexts {
            vc.conditional_forwards
                .sort_by_key(|rule| std::cmp::Reverse(rule.suffix.label_count()));
        }
        Arc::make_mut(&mut self.env).view_contexts = Arc::from(contexts);
        self
    }

    /// Returns a cloned handle to the immutable [`ResolutionEnvironment`].
    #[must_use]
    pub fn environment(&self) -> &Arc<ResolutionEnvironment> {
        &self.env
    }

    /// Returns a cloned handle to the frozen [`ViewRouter`].
    #[must_use]
    pub fn router(&self) -> Arc<ViewRouter> {
        Arc::clone(&self.env.router)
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

    pub(super) fn is_authoritative_permitted(&self, client_ip: IpAddr) -> bool {
        self.env.is_authoritative_permitted(client_ip)
    }

    pub(super) fn is_recursive_permitted(&self, client_ip: IpAddr) -> bool {
        self.env.is_recursive_permitted(client_ip)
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

    pub(super) fn record_view_metric(
        &self,
        view_idx: Option<usize>,
        started: Option<Instant>,
        elapsed_us: u64,
        cache: Option<ViewCacheOutcome>,
        policy: Option<PolicyOutcome>,
    ) {
        if let (Some(vm), Some(idx)) = (self.view_metrics.as_ref(), view_idx) {
            let latency_us = if elapsed_us > 0 {
                elapsed_us
            } else {
                started.map_or(0, |s| {
                    u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
                })
            };
            vm.record(idx, latency_us, cache, policy);
        }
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
        let view_started = self
            .view_metrics
            .as_ref()
            .is_some_and(|vm| vm.histograms_enabled())
            .then(Instant::now);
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
        if self.env.profiles.is_empty()
            && self.env.view_contexts.is_empty()
            && !self.env.router.uses_extended_selectors()
            && self.env.default_policy.is_none()
            && self.env.conditional_rules.is_empty()
            && self.ecs.is_none()
            && self.env.access_control.unmatched_client_policy != UnmatchedClientPolicy::Refuse
        {
            let fast_view_idx = self
                .view_metrics
                .is_some()
                .then(|| {
                    self.env
                        .router
                        .select_context_with_index(&ViewSelectContext {
                            client_ip: ctx.client_ip,
                            destination_ip: ctx.destination_ip,
                            tsig_key,
                            rd: qflags.recursion_desired(),
                        })
                        .map(|(idx, _)| idx)
                })
                .flatten();
            let auth_label_count = self.env.router.matched_authoritative_zone_label_count_ref(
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
                return match self.env.router.handle_query_for_with_meta(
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
                        self.record_view_metric(fast_view_idx, view_started, 0, None, None);
                        SyncFastPathMeta::Handled(Some(resp))
                    }
                    Ok(None) => SyncFastPathMeta::Handled(None),
                    Err(_) => SyncFastPathMeta::NeedsAsync,
                };
            }

            let unmatched_disallows_forward = self.env.access_control.unmatched_client_policy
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

            if self.env.dns64.is_some() && qtype == RecordType::AAAA {
                return SyncFastPathMeta::NeedsAsync;
            }
            let Some(hit) = resolver.try_resolve_cached_shared(
                self.env.default_resolver_profile.as_str(),
                qname_ref,
                qtype,
                qclass,
                cd,
                do_bit,
            ) else {
                return SyncFastPathMeta::NeedsAsync;
            };

            if self.env.rebinding.as_ref().is_some_and(|r| {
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
                self.record_view_metric(
                    fast_view_idx,
                    view_started,
                    0,
                    Some(ViewCacheOutcome::Hit),
                    Some(PolicyOutcome::Block),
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
            self.record_view_metric(
                fast_view_idx,
                view_started,
                0,
                Some(ViewCacheOutcome::Hit),
                None,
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
        let plan = self.plan_resolution(&view_select_ctx, &qname, qtype, qclass);
        let view_idx = plan.matched_view_idx;
        let req_policy_outcome = plan
            .policy_decision
            .as_ref()
            .map(|d| policy_outcome_from_action(&d.action));
        let profile_name = plan.profile_label;
        let cache_partition = plan.cache_partition.as_ref();
        let active_policy = plan.active_policy.clone();
        let matched_conditional = plan.conditional_match;
        let policy_decision = plan.policy_decision.clone();

        match plan.resolution_mode {
            PlanResolutionMode::PolicyTruncate => {
                let Some(decision) = plan.policy_decision else {
                    return SyncFastPathMeta::NeedsAsync;
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    0,
                    None,
                    Some(PolicyOutcome::Block),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }
            PlanResolutionMode::PolicyRefuse => {
                let Some(decision) = plan.policy_decision else {
                    return SyncFastPathMeta::NeedsAsync;
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    0,
                    None,
                    Some(PolicyOutcome::Block),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }
            PlanResolutionMode::PolicyBlock => {
                let Some(decision) = plan.policy_decision else {
                    return SyncFastPathMeta::NeedsAsync;
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    0,
                    None,
                    Some(PolicyOutcome::Block),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }
            PlanResolutionMode::PolicyNoData => {
                let Some(decision) = plan.policy_decision else {
                    return SyncFastPathMeta::NeedsAsync;
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    0,
                    None,
                    Some(PolicyOutcome::Block),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }
            PlanResolutionMode::PolicyRedirect => {
                let Some(decision) = plan.policy_decision else {
                    return SyncFastPathMeta::NeedsAsync;
                };
                let answers: Vec<ResourceRecord> = match &decision.action {
                    PolicyAction::Redirect(rdatas) => rdatas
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
                        // why: RPZ local data answers only its own type (or CNAME); other qtypes get NODATA
                        // instead of e.g. an `A` record in the answer to an `AAAA` question.
                        .filter(|rr| {
                            qtype == RecordType::ANY
                                || rr.rtype() == qtype
                                || rr.rtype() == RecordType::CNAME
                        })
                        .collect(),
                    _ => Vec::new(),
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    0,
                    None,
                    Some(PolicyOutcome::Redirect),
                );
                return SyncFastPathMeta::Handled(Some(resp));
            }
            PlanResolutionMode::Refused => {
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
                        matched_rule_id: plan.matched_rule_id,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(view_idx, view_started, 0, None, None);
                return SyncFastPathMeta::Handled(Some(resp));
            }
            PlanResolutionMode::Authoritative => {
                return match self.env.router.handle_query_for_context_with_meta(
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
                        let is_mirror = plan
                            .policy_decision
                            .as_ref()
                            .is_some_and(|d| matches!(d.action, PolicyAction::Mirror(_)));
                        let action_label = if is_mirror { "mirror" } else { "authoritative" };
                        self.record_and_observe(
                            ctx,
                            0,
                            resp,
                            DecisionMeta {
                                profile: profile_name,
                                qname: Some(qname.as_name_ref()),
                                action: action_label,
                                matched_rule_id: plan.matched_rule_id,
                                ede_code: None,
                                served_stale: false,
                            },
                            || String::from(plan.decision_reason),
                        );
                        self.record_view_metric(
                            view_idx,
                            view_started,
                            0,
                            None,
                            req_policy_outcome,
                        );
                        SyncFastPathMeta::Handled(Some(resp))
                    }
                    Ok(None) => SyncFastPathMeta::Handled(None),
                    Err(_) => SyncFastPathMeta::NeedsAsync,
                };
            }
            PlanResolutionMode::ConditionalForward | PlanResolutionMode::Forward => {}
        }

        let explicit_group: Option<&str> = plan.resolver_group.as_deref();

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
                    self.record_view_metric(view_idx, view_started, 0, None, req_policy_outcome);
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
            self.record_view_metric(view_idx, view_started, 0, None, req_policy_outcome);
            return SyncFastPathMeta::Handled(Some(resp));
        };

        if matched_conditional.is_some_and(|r| r.no_cache || r.no_edns)
            || active_policy
                .as_ref()
                .is_some_and(|p| p.has_response_rules())
            || (self.env.dns64.is_some() && qtype == RecordType::AAAA)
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

        if active_policy
            .as_ref()
            .is_some_and(|p| p.has_cname_domain_matching())
            && hit.records.iter().any(|rr| rr.rtype() == RecordType::CNAME)
        {
            return SyncFastPathMeta::NeedsAsync;
        }

        if self.env.rebinding.as_ref().is_some_and(|r| {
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
            self.record_view_metric(
                view_idx,
                view_started,
                0,
                Some(ViewCacheOutcome::Hit),
                Some(PolicyOutcome::Block),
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
        self.record_view_metric(
            view_idx,
            view_started,
            0,
            Some(ViewCacheOutcome::Hit),
            if is_req_mirror {
                Some(PolicyOutcome::Log)
            } else {
                req_policy_outcome
            },
        );
        SyncFastPathMeta::Handled(Some(resp))
    }
}
