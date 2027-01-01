//! Single canonical, pure, zero-I/O query resolution planner shared by the sync fast path,
//! async pipeline dispatch, and offline/live deterministic simulator.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;

use dnsr_authoritative::{CidrIndex, ViewRouter, ViewSelectContext};
use dnsr_observe::PolicyOutcome;
use dnsr_policy::{PolicyAction, PolicyDecision, PolicyQuery, PolicySnapshot};
use dnsr_proto::{Name, RecordClass, RecordType};

use super::types::{
    AccessControl, ClientProfile, ConditionalForwardRule, DnsPipeline, UnmatchedClientPolicy,
    ViewContext,
};

/// High-level resolution disposition decided by [`plan_resolution_inputs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanResolutionMode {
    /// Request policy returned `NXDOMAIN` block.
    PolicyBlock,
    /// Request policy returned `NOERROR` empty (`NODATA`) block.
    PolicyNoData,
    /// Request policy returned synthetic redirect records.
    PolicyRedirect,
    /// Request policy returned `REFUSED`.
    PolicyRefuse,
    /// Request policy returned truncated (`TC=1`) response.
    PolicyTruncate,
    /// Refused by admission ACL, view `recursion = false`, or missing resolver.
    Refused,
    /// Served locally from the matched view's authoritative catalog.
    Authoritative,
    /// Forwarded via a matching conditional forwarding rule.
    ConditionalForward,
    /// Forwarded via policy, view, profile, or default resolver group.
    Forward,
}

impl PlanResolutionMode {
    /// Returns the canonical lowercase label emitted by simulators and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyBlock => "policy_block",
            Self::PolicyNoData => "policy_nodata",
            Self::PolicyRedirect => "policy_redirect",
            Self::PolicyRefuse => "policy_refuse",
            Self::PolicyTruncate => "policy_truncate",
            Self::Refused => "refused",
            Self::Authoritative => "authoritative",
            Self::ConditionalForward => "conditional_forward",
            Self::Forward => "forward",
        }
    }
}

/// Complete deterministic resolution plan consumed identically by live dispatch and simulation.
#[derive(Debug, Clone)]
pub struct ResolutionPlan<'a> {
    /// Fixed router slot index of the matched DNS view (`0..views.len()`, `views.len()` for default).
    pub matched_view_idx: Option<usize>,
    /// Matched DNS view name, if any.
    pub matched_view_name: Option<&'a str>,
    /// Matched [`ClientProfile`] (including `access_control.default_profile` fallback).
    pub matched_profile: Option<&'a ClientProfile>,
    /// Label recorded in decision logs and metrics.
    pub profile_label: &'a str,
    /// Active policy snapshot selected for this query (view policy overrides profile/default).
    pub active_policy: Option<Arc<PolicySnapshot>>,
    /// Evaluated request-phase policy decision, if `active_policy` was present.
    pub policy_decision: Option<PolicyDecision>,
    /// Matched conditional forwarding rule (longest suffix wins).
    pub conditional_match: Option<&'a ConditionalForwardRule>,
    /// Label count of the covering authoritative zone in the matched view, if any.
    pub auth_label_count: Option<usize>,
    /// Effective cache partition (`view.cache_partition` -> `profile.cache_partition` ->
    /// `view::<name>` -> profile/default).
    pub cache_partition: Cow<'a, str>,
    /// Effective explicit upstream resolver group (`PolicyAction::Forward` -> conditional ->
    /// view -> profile). `None` selects the default resolver.
    pub resolver_group: Option<Cow<'a, str>>,
    /// Final resolution disposition.
    pub resolution_mode: PlanResolutionMode,
    /// Stable reason label explaining the plan.
    pub decision_reason: &'static str,
    /// Matched policy rule ID, if any.
    pub matched_rule_id: Option<String>,
    /// Refusal reason when `resolution_mode == PlanResolutionMode::Refused`.
    pub admission_refusal: Option<&'static str>,
}

/// Inputs passed to [`plan_resolution_inputs`] / [`plan_resolution_for_forced_view`].
#[derive(Clone, Copy)]
pub struct PlanInputs<'a> {
    /// Authoritative multi-view router.
    pub router: &'a ViewRouter,
    /// Per-view resolution contexts.
    pub view_contexts: &'a [ViewContext],
    /// Ordered client profiles.
    pub profiles: &'a [ClientProfile],
    /// Optional flat-arena CIDR index matching `profiles` in first-match order.
    pub profile_cidr_index: Option<&'a CidrIndex>,
    /// Optional pipeline-wide fallback policy snapshot.
    pub default_policy: Option<&'a Arc<PolicySnapshot>>,
    /// Client admission rules.
    pub access_control: &'a AccessControl,
    /// Global conditional forwarding rules (longest suffix wins regardless of slice order).
    pub global_conditional_rules: &'a [ConditionalForwardRule],
    /// Fallback resolver profile / cache partition label when no view or profile matches.
    pub default_resolver_profile: &'a str,
    /// Whether a default upstream forwarding resolver is configured.
    pub has_default_resolver: bool,
    /// Inbound view selection context.
    pub view_select_ctx: &'a ViewSelectContext<'a>,
    /// Queried domain name.
    pub qname: &'a Name,
    /// Queried DNS record type.
    pub qtype: RecordType,
    /// Queried DNS record class.
    pub qclass: RecordClass,
}

/// Selects the matching [`ClientProfile`] with `access_control.default_profile` fallback.
#[must_use]
pub fn select_profile<'a>(
    profiles: &'a [ClientProfile],
    access_control: &AccessControl,
    client_ip: IpAddr,
) -> Option<&'a ClientProfile> {
    profiles.iter().find(|p| p.matches(client_ip)).or_else(|| {
        access_control
            .default_profile
            .as_deref()
            .and_then(|name| profiles.iter().find(|p| p.name == name))
    })
}

/// Computes the canonical cache partition obeying per-view default isolation:
/// 1. Explicit `view.cache_partition`
/// 2. Explicit `profile.cache_partition`
/// 3. Default `view::<matched_view_name>` for any matched view
/// 4. Fallback `profile.effective_cache_partition()` / `default_resolver_profile`
#[must_use]
pub fn select_cache_partition<'a>(
    matched_view_ctx: Option<&'a ViewContext>,
    matched_view_name: Option<&'a str>,
    matched_profile: Option<&'a ClientProfile>,
    default_resolver_profile: &'a str,
) -> Cow<'a, str> {
    if let Some(part) = matched_view_ctx.and_then(|v| v.cache_partition.as_deref()) {
        Cow::Borrowed(part)
    } else if let Some(part) = matched_profile.and_then(|p| p.cache_partition.as_deref()) {
        Cow::Borrowed(part)
    } else if let Some(name) = matched_view_name {
        Cow::Owned(format!("view::{name}"))
    } else {
        Cow::Borrowed(matched_profile.map_or(
            default_resolver_profile,
            ClientProfile::effective_cache_partition,
        ))
    }
}

fn find_longest_conditional<'a>(
    rules: &'a [ConditionalForwardRule],
    qname: &Name,
) -> Option<&'a ConditionalForwardRule> {
    rules
        .iter()
        .filter(|r| qname.is_subdomain_of(&r.suffix))
        .max_by_key(|r| r.suffix.label_count())
}

fn is_authoritative_permitted(ac: &AccessControl, client_ip: IpAddr) -> bool {
    ac.permitted_authoritative_clients.is_empty()
        || ac
            .permitted_authoritative_clients
            .iter()
            .any(|cidr| cidr.contains(client_ip))
}

fn is_recursive_permitted(ac: &AccessControl, client_ip: IpAddr) -> bool {
    ac.permitted_recursive_clients.is_empty()
        || ac
            .permitted_recursive_clients
            .iter()
            .any(|cidr| cidr.contains(client_ip))
}

/// Computes the canonical [`ResolutionPlan`] by selecting the matching view from `inputs.router`.
#[must_use]
pub fn plan_resolution_inputs<'a>(inputs: PlanInputs<'a>) -> ResolutionPlan<'a> {
    let matched = inputs
        .router
        .select_context_with_index(inputs.view_select_ctx);
    let matched_view_idx = matched.map(|(idx, _)| idx);
    let matched_view_name = matched.map(|(_, view)| view.name());
    plan_for_selected_view(inputs, matched_view_idx, matched_view_name)
}

/// Computes the canonical [`ResolutionPlan`] forcing evaluation inside `view_name` (used by
/// `CompareMode::Namespaces` so every view is evaluated through the exact same rule engine).
#[must_use]
pub fn plan_resolution_for_forced_view<'a>(
    inputs: PlanInputs<'a>,
    view_name: &'a str,
) -> ResolutionPlan<'a> {
    let matched_view_idx = inputs.router.find_view_index(view_name);
    plan_for_selected_view(inputs, matched_view_idx, Some(view_name))
}

pub(super) const fn policy_outcome_from_action(action: &PolicyAction) -> PolicyOutcome {
    match action {
        PolicyAction::Allow | PolicyAction::Forward(_) => PolicyOutcome::Allow,
        PolicyAction::NxDomain
        | PolicyAction::NoData
        | PolicyAction::Refuse
        | PolicyAction::Truncate => PolicyOutcome::Block,
        PolicyAction::Redirect(_) => PolicyOutcome::Redirect,
        PolicyAction::Observe | PolicyAction::Mirror(_) | PolicyAction::Tag(_) => {
            PolicyOutcome::Log
        }
    }
}

fn plan_for_selected_view<'a>(
    inputs: PlanInputs<'a>,
    matched_view_idx: Option<usize>,
    matched_view_name: Option<&'a str>,
) -> ResolutionPlan<'a> {
    let client_ip = inputs.view_select_ctx.client_ip;
    let matched_view_ctx =
        matched_view_name.and_then(|name| inputs.view_contexts.iter().find(|vc| vc.name == name));
    let matched_profile = if let Some(idx) = inputs.profile_cidr_index {
        idx.find_first_match(client_ip, |_| true)
            .and_then(|i| inputs.profiles.get(i as usize))
            .or_else(|| {
                inputs
                    .access_control
                    .default_profile
                    .as_deref()
                    .and_then(|name| inputs.profiles.iter().find(|p| p.name == name))
            })
    } else {
        select_profile(inputs.profiles, inputs.access_control, client_ip)
    };

    let profile_label = matched_profile
        .map(|p| p.name.as_str())
        .or_else(|| matched_view_ctx.map(|v| v.name.as_str()))
        .unwrap_or("default");

    let active_policy = matched_view_ctx
        .and_then(|v| v.policy.clone())
        .or_else(|| matched_profile.and_then(|p| p.policy.clone()))
        .or_else(|| inputs.default_policy.cloned());

    // Keep the plain non-view fast path on `default_resolver_profile` (zero-alloc) so
    // `try_handle_sync`, `handle_async`, and `simulate` always address the exact same cache key.
    let isolate_view_name =
        if !inputs.view_contexts.is_empty() || inputs.router.uses_extended_selectors() {
            matched_view_name
        } else {
            None
        };
    let cache_partition = select_cache_partition(
        matched_view_ctx,
        isolate_view_name,
        matched_profile,
        inputs.default_resolver_profile,
    );

    // A catch-all default view (`view_match.is_empty()`) does not explicitly admit a client when
    // `unmatched_client_policy = Refuse`; only a matching profile or explicitly selected view does.
    let explicitly_matched_view = matched_view_ctx.is_some_and(|vc| !vc.view_match.is_empty());
    if matched_profile.is_none()
        && !explicitly_matched_view
        && inputs.access_control.unmatched_client_policy == UnmatchedClientPolicy::Refuse
    {
        return ResolutionPlan {
            matched_view_idx,
            matched_view_name,
            matched_profile: None,
            profile_label: "unmatched",
            active_policy,
            policy_decision: None,
            conditional_match: None,
            auth_label_count: None,
            cache_partition,
            resolver_group: None,
            resolution_mode: PlanResolutionMode::Refused,
            decision_reason: "admission_refused",
            matched_rule_id: None,
            admission_refusal: Some("unmatched_refused"),
        };
    }

    let mut policy_decision: Option<PolicyDecision> = None;
    let mut policy_forward_group: Option<String> = None;
    let mut force_forward = false;

    if let Some(ref snapshot) = active_policy {
        let decision = snapshot.evaluate(&PolicyQuery {
            client_ip,
            qname: inputs.qname.clone(),
            qtype: inputs.qtype,
        });
        let matched_rule_id = decision.matched_rule_id.clone();
        match &decision.action {
            PolicyAction::Allow
            | PolicyAction::Observe
            | PolicyAction::Tag(_)
            | PolicyAction::Mirror(_) => {
                policy_decision = Some(decision);
            }
            PolicyAction::Forward(group) => {
                policy_forward_group = Some(group.clone());
                force_forward = true;
                policy_decision = Some(decision);
            }
            PolicyAction::NxDomain => {
                return ResolutionPlan {
                    matched_view_idx,
                    matched_view_name,
                    matched_profile,
                    profile_label,
                    active_policy,
                    policy_decision: Some(decision),
                    conditional_match: None,
                    auth_label_count: None,
                    cache_partition,
                    resolver_group: None,
                    resolution_mode: PlanResolutionMode::PolicyBlock,
                    decision_reason: "policy_blocked",
                    matched_rule_id,
                    admission_refusal: None,
                };
            }
            PolicyAction::NoData => {
                return ResolutionPlan {
                    matched_view_idx,
                    matched_view_name,
                    matched_profile,
                    profile_label,
                    active_policy,
                    policy_decision: Some(decision),
                    conditional_match: None,
                    auth_label_count: None,
                    cache_partition,
                    resolver_group: None,
                    resolution_mode: PlanResolutionMode::PolicyNoData,
                    decision_reason: "policy_blocked",
                    matched_rule_id,
                    admission_refusal: None,
                };
            }
            PolicyAction::Redirect(_) => {
                return ResolutionPlan {
                    matched_view_idx,
                    matched_view_name,
                    matched_profile,
                    profile_label,
                    active_policy,
                    policy_decision: Some(decision),
                    conditional_match: None,
                    auth_label_count: None,
                    cache_partition,
                    resolver_group: None,
                    resolution_mode: PlanResolutionMode::PolicyRedirect,
                    decision_reason: "policy_redirected",
                    matched_rule_id,
                    admission_refusal: None,
                };
            }
            PolicyAction::Refuse => {
                return ResolutionPlan {
                    matched_view_idx,
                    matched_view_name,
                    matched_profile,
                    profile_label,
                    active_policy,
                    policy_decision: Some(decision),
                    conditional_match: None,
                    auth_label_count: None,
                    cache_partition,
                    resolver_group: None,
                    resolution_mode: PlanResolutionMode::PolicyRefuse,
                    decision_reason: "policy_refused",
                    matched_rule_id,
                    admission_refusal: None,
                };
            }
            PolicyAction::Truncate => {
                return ResolutionPlan {
                    matched_view_idx,
                    matched_view_name,
                    matched_profile,
                    profile_label,
                    active_policy,
                    policy_decision: Some(decision),
                    conditional_match: None,
                    auth_label_count: None,
                    cache_partition,
                    resolver_group: None,
                    resolution_mode: PlanResolutionMode::PolicyTruncate,
                    decision_reason: "policy_truncated",
                    matched_rule_id,
                    admission_refusal: None,
                };
            }
        }
    }

    let conditional_match = if force_forward {
        None
    } else {
        matched_view_ctx
            .and_then(|v| find_longest_conditional(&v.conditional_forwards, inputs.qname))
            .or_else(|| find_longest_conditional(inputs.global_conditional_rules, inputs.qname))
    };

    let auth_label_count = if force_forward {
        None
    } else {
        matched_view_name
            .and_then(|name| inputs.router.find_view(name))
            .and_then(|v| {
                v.engine()
                    .find_zone_label_count(inputs.qname.as_name_ref(), inputs.qclass)
            })
    };

    let conditional_overrides_auth = conditional_match
        .zip(auth_label_count)
        .is_some_and(|(rule, auth_labels)| rule.suffix.label_count() > auth_labels);

    let matched_rule_id = policy_decision
        .as_ref()
        .and_then(|d| d.matched_rule_id.clone());

    if !force_forward && !conditional_overrides_auth && auth_label_count.is_some() {
        if !is_authoritative_permitted(inputs.access_control, client_ip) {
            return ResolutionPlan {
                matched_view_idx,
                matched_view_name,
                matched_profile,
                profile_label,
                active_policy,
                policy_decision,
                conditional_match,
                auth_label_count,
                cache_partition,
                resolver_group: None,
                resolution_mode: PlanResolutionMode::Refused,
                decision_reason: "admission_refused",
                matched_rule_id,
                admission_refusal: Some("authoritative_denied"),
            };
        }
        let is_mirror = policy_decision
            .as_ref()
            .is_some_and(|d| matches!(d.action, PolicyAction::Mirror(_)));
        let reason = if is_mirror {
            "policy_mirrored"
        } else if policy_decision.is_some() {
            "policy_allowed"
        } else {
            "authoritative_answer"
        };
        return ResolutionPlan {
            matched_view_idx,
            matched_view_name,
            matched_profile,
            profile_label,
            active_policy,
            policy_decision,
            conditional_match,
            auth_label_count,
            cache_partition,
            resolver_group: None,
            resolution_mode: PlanResolutionMode::Authoritative,
            decision_reason: reason,
            matched_rule_id,
            admission_refusal: None,
        };
    }

    let view_recursion = matched_view_ctx.and_then(|v| v.recursion);
    if view_recursion == Some(false) {
        return ResolutionPlan {
            matched_view_idx,
            matched_view_name,
            matched_profile,
            profile_label,
            active_policy,
            policy_decision,
            conditional_match,
            auth_label_count,
            cache_partition,
            resolver_group: None,
            resolution_mode: PlanResolutionMode::Refused,
            decision_reason: "view_recursion_disabled",
            matched_rule_id,
            admission_refusal: Some("view_recursion_disabled"),
        };
    }

    let unmatched_disallows_forward = view_recursion != Some(true)
        && matched_profile.is_none()
        && inputs.access_control.unmatched_client_policy
            == UnmatchedClientPolicy::AuthoritativeOnly;
    if unmatched_disallows_forward || !is_recursive_permitted(inputs.access_control, client_ip) {
        return ResolutionPlan {
            matched_view_idx,
            matched_view_name,
            matched_profile,
            profile_label,
            active_policy,
            policy_decision,
            conditional_match,
            auth_label_count,
            cache_partition,
            resolver_group: None,
            resolution_mode: PlanResolutionMode::Refused,
            decision_reason: "admission_refused",
            matched_rule_id,
            admission_refusal: Some("recursion_denied"),
        };
    }

    let resolver_group: Option<Cow<'a, str>> = if let Some(grp) = policy_forward_group {
        Some(Cow::Owned(grp))
    } else if let Some(rule) = conditional_match {
        Some(Cow::Borrowed(rule.group.as_str()))
    } else if let Some(grp) = matched_view_ctx.and_then(|v| v.resolver_group.as_deref()) {
        Some(Cow::Borrowed(grp))
    } else {
        matched_profile
            .and_then(ClientProfile::effective_resolver_group)
            .map(Cow::Borrowed)
    };

    if resolver_group.is_none() && !inputs.has_default_resolver {
        return ResolutionPlan {
            matched_view_idx,
            matched_view_name,
            matched_profile,
            profile_label,
            active_policy,
            policy_decision,
            conditional_match,
            auth_label_count,
            cache_partition,
            resolver_group: None,
            resolution_mode: PlanResolutionMode::Refused,
            decision_reason: "no_forwarding_resolver",
            matched_rule_id,
            admission_refusal: Some("no_forwarding_resolver"),
        };
    }

    let resolution_mode = if conditional_match.is_some() && !force_forward {
        PlanResolutionMode::ConditionalForward
    } else {
        PlanResolutionMode::Forward
    };
    ResolutionPlan {
        matched_view_idx,
        matched_view_name,
        matched_profile,
        profile_label,
        active_policy,
        policy_decision,
        conditional_match,
        auth_label_count,
        cache_partition,
        resolver_group,
        resolution_mode,
        decision_reason: "forwarded_upstream",
        matched_rule_id,
        admission_refusal: None,
    }
}

impl<U, T> DnsPipeline<U, T> {
    /// Computes the canonical [`ResolutionPlan`] using this pipeline's immutable routing,
    /// profile, view-context, policy, and conditional-forwarding state.
    #[must_use]
    pub fn plan_resolution<'a>(
        &'a self,
        view_select_ctx: &'a ViewSelectContext<'a>,
        qname: &'a Name,
        qtype: RecordType,
        qclass: RecordClass,
    ) -> ResolutionPlan<'a> {
        plan_resolution_inputs(self.env.plan_inputs(view_select_ctx, qname, qtype, qclass))
    }
}
