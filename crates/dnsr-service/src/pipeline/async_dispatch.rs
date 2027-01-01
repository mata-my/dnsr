//! Async query execution and [`AsyncQueryService`] implementation for [`DnsPipeline`].

use std::sync::Arc;

use dnsr_authoritative::ViewSelectContext;
use dnsr_net::DnsTransport;
use dnsr_observe::TransportKind;
use dnsr_policy::{PolicyAction, PolicyDecision, PolicyQuery, PolicyResponseContext};
use dnsr_proto::{
    EncodeError, ExtendedDnsErrorCode, Question, RecordType, ResourceRecord, ResponseCode, Ttl,
};
use dnsr_resolver::{EmbeddedResolver, ResolveRequest, ResolveStatus};

use super::encode::{
    build_opt_and_reserve, effective_payload_budget, encode_badvers, encode_error_only,
    encode_policy_response, encode_response_with_sections, encode_truncate_response,
};
use super::types::{
    ClientProfile, DecisionMeta, DnsPipeline, REDIRECT_TTL_SECS, UnmatchedClientPolicy,
};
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
        let matched_view_ctx = self.select_view_context(&view_select_ctx);

        let matched_profile = self.select_profile(ctx.client_ip);
        if matched_profile.is_none()
            && matched_view_ctx.is_none()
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
                qname.as_name_ref(),
                qclass,
            )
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
            if let Some(meta) = self.router.handle_query_for_context_with_meta(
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

        let view_recursion = matched_view_ctx.and_then(|v| v.recursion);
        if view_recursion == Some(false) {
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
                || String::from("view_recursion_disabled"),
            );
            return Ok(Some(resp));
        }

        // Admission check for forwarding resolution (applies deterministically regardless of
        // whether profiles is empty or non-empty).
        let unmatched_disallows_forward = view_recursion != Some(true)
            && matched_profile.is_none()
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
        // 3. Matched ViewContext::resolver_group
        // 4. Matched ClientProfile::resolver_group (or legacy resolver_profile)
        // 5. Default resolver when no explicit group is selected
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
