//! Async query execution and [`AsyncQueryService`] implementation for [`DnsPipeline`].

use std::sync::Arc;
use std::time::Instant;

use dnsr_authoritative::ViewSelectContext;
use dnsr_net::DnsTransport;
use dnsr_observe::{PolicyOutcome, TransportKind, ViewCacheOutcome};
use dnsr_policy::{PolicyAction, PolicyDecision, PolicyResponseContext};
use dnsr_proto::{
    EncodeError, ExtendedDnsErrorCode, Question, RecordType, ResourceRecord, ResponseCode, Ttl,
};
use dnsr_resolver::{EmbeddedResolver, ResolveRequest, ResolveStatus};

use super::decision::{PlanResolutionMode, policy_outcome_from_action};
use super::encode::{
    build_opt_and_reserve, effective_payload_budget, encode_badvers, encode_error_only,
    encode_policy_response, encode_response_with_sections, encode_truncate_response,
};
use super::types::{DecisionMeta, DnsPipeline, REDIRECT_TTL_SECS};
use crate::service::{AsyncQueryService, QueryContext, ServiceFuture, ServiceResponse};
use crate::validated::{QueryValidationError, ValidatedQuery};

impl<U, T> DnsPipeline<U, T>
where
    U: DnsTransport + 'static,
    T: DnsTransport + 'static,
{
    /// Processes `query_wire` under `ctx` with an optional parsed TSIG key name for view
    /// selection.
    pub async fn handle_async_with_tsig(
        &self,
        ctx: &QueryContext,
        tsig_key: Option<&dnsr_proto::Name>,
        query_wire: &[u8],
        out_buf: &mut [u8],
        elapsed_us: u64,
    ) -> Result<Option<ServiceResponse>, EncodeError> {
        self.execute_with_tsig(ctx, tsig_key, query_wire, out_buf, elapsed_us)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute(
        &self,
        ctx: &QueryContext,
        query_wire: &[u8],
        out_buf: &mut [u8],
        elapsed_us: u64,
    ) -> Result<Option<ServiceResponse>, EncodeError> {
        self.execute_with_tsig(ctx, None, query_wire, out_buf, elapsed_us)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_with_tsig(
        &self,
        ctx: &QueryContext,
        tsig_key: Option<&dnsr_proto::Name>,
        query_wire: &[u8],
        out_buf: &mut [u8],
        elapsed_us: u64,
    ) -> Result<Option<ServiceResponse>, EncodeError> {
        let is_tcp = ctx.transport == TransportKind::Tcp;
        let view_started = (self
            .view_metrics
            .as_ref()
            .is_some_and(|vm| vm.histograms_enabled())
            && elapsed_us == 0)
            .then(Instant::now);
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
        let view_select_ctx = ViewSelectContext {
            client_ip: ctx.client_ip,
            destination_ip: ctx.destination_ip,
            tsig_key,
            rd: vq.rd,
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
                    return Ok(None);
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    elapsed_us,
                    None,
                    Some(PolicyOutcome::Block),
                );
                return Ok(Some(resp));
            }
            PlanResolutionMode::PolicyRefuse => {
                let Some(decision) = plan.policy_decision else {
                    return Ok(None);
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    elapsed_us,
                    None,
                    Some(PolicyOutcome::Block),
                );
                return Ok(Some(resp));
            }
            PlanResolutionMode::PolicyBlock => {
                let Some(decision) = plan.policy_decision else {
                    return Ok(None);
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    elapsed_us,
                    None,
                    Some(PolicyOutcome::Block),
                );
                return Ok(Some(resp));
            }
            PlanResolutionMode::PolicyNoData => {
                let Some(decision) = plan.policy_decision else {
                    return Ok(None);
                };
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    elapsed_us,
                    None,
                    Some(PolicyOutcome::Block),
                );
                return Ok(Some(resp));
            }
            PlanResolutionMode::PolicyRedirect => {
                let Some(decision) = plan.policy_decision else {
                    return Ok(None);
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
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(
                    view_idx,
                    view_started,
                    elapsed_us,
                    None,
                    Some(PolicyOutcome::Redirect),
                );
                return Ok(Some(resp));
            }
            PlanResolutionMode::Refused => {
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
                        matched_rule_id: plan.matched_rule_id,
                        ede_code: None,
                        served_stale: false,
                    },
                    || String::from(plan.decision_reason),
                );
                self.record_view_metric(view_idx, view_started, elapsed_us, None, None);
                return Ok(Some(resp));
            }
            PlanResolutionMode::Authoritative => {
                if let Some(meta) = self.env.router.handle_query_for_context_with_meta(
                    &view_select_ctx,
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
                    let is_mirror = plan
                        .policy_decision
                        .as_ref()
                        .is_some_and(|d| matches!(d.action, PolicyAction::Mirror(_)));
                    self.record_and_observe(
                        ctx,
                        elapsed_us,
                        resp,
                        DecisionMeta {
                            profile: profile_name,
                            qname: Some(qname.as_name_ref()),
                            action: if is_mirror { "mirror" } else { "authoritative" },
                            matched_rule_id: plan.matched_rule_id,
                            ede_code: None,
                            served_stale: false,
                        },
                        || String::from(plan.decision_reason),
                    );
                    self.record_view_metric(
                        view_idx,
                        view_started,
                        elapsed_us,
                        None,
                        req_policy_outcome,
                    );
                    return Ok(Some(resp));
                }
            }
            PlanResolutionMode::ConditionalForward | PlanResolutionMode::Forward => {}
        }

        let explicit_group: Option<&str> = plan.resolver_group.as_deref();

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
                    self.record_view_metric(
                        view_idx,
                        view_started,
                        elapsed_us,
                        None,
                        req_policy_outcome,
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
            self.record_view_metric(view_idx, view_started, elapsed_us, None, req_policy_outcome);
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
                let cache_outcome = if outcome.is_stale {
                    ViewCacheOutcome::Stale
                } else if outcome.from_cache {
                    ViewCacheOutcome::Hit
                } else {
                    ViewCacheOutcome::Miss
                };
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
                                        // why: RPZ local data answers only its own type (or CNAME); other qtypes get NODATA
                                        // instead of e.g. an `A` record in the answer to an `AAAA` question.
                                        .filter(|rr| {
                                            qtype == RecordType::ANY
                                                || rr.rtype() == qtype
                                                || rr.rtype() == RecordType::CNAME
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
                            let resp_policy_outcome = policy_outcome_from_action(&resp_dec.action);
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
                            self.record_view_metric(
                                view_idx,
                                view_started,
                                elapsed_us,
                                Some(cache_outcome),
                                Some(resp_policy_outcome),
                            );
                            return Ok(Some(resp));
                        }
                    }
                }
                if self.env.rebinding.as_ref().is_some_and(|r| {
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
                    self.record_view_metric(
                        view_idx,
                        view_started,
                        elapsed_us,
                        Some(cache_outcome),
                        Some(PolicyOutcome::Block),
                    );
                    return Ok(Some(resp));
                }
                // RFC 6147 DNS64 synthesis when AAAA query yielded NOERROR without any AAAA answer.
                if let Some(dns64) = self.env.dns64.as_deref()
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
                        let a_blocked_by_rebind = self.env.rebinding.as_ref().is_some_and(|r| {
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
                                self.record_view_metric(
                                    view_idx,
                                    view_started,
                                    elapsed_us,
                                    Some(cache_outcome),
                                    if d64_action == "mirror" {
                                        Some(PolicyOutcome::Log)
                                    } else {
                                        req_policy_outcome
                                    },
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
                self.record_view_metric(
                    view_idx,
                    view_started,
                    elapsed_us,
                    Some(cache_outcome),
                    if final_action == "mirror" {
                        Some(PolicyOutcome::Log)
                    } else {
                        req_policy_outcome
                    },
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
                self.record_view_metric(
                    view_idx,
                    view_started,
                    elapsed_us,
                    Some(ViewCacheOutcome::Miss),
                    req_policy_outcome,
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
