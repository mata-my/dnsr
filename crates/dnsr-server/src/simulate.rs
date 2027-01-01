//! Pure in-memory deterministic DNS resolution simulator and cross-view comparison engine.
//!
//! Delegates all view/profile/policy/ACL/conditional-forwarding/cache-partition decisions to
//! [`dnsr_service::plan_resolution_inputs`] / [`dnsr_service::plan_resolution_for_forced_view`]
//! so simulation results match live sync and async runtime execution identically with zero I/O.

use std::net::IpAddr;

use dnsr_authoritative::{DnsView, ViewMatch, ViewRouter, ViewSelectContext};
use dnsr_policy::PolicyAction;
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RDataRef, RecordClass,
    RecordType, ResourceLimits, WireWriter,
};
use dnsr_service::{
    AccessControl, ClientProfile, ConditionalForwardRule, PlanInputs, PlanResolutionMode,
    ViewContext, plan_resolution_for_forced_view, plan_resolution_inputs,
};
use serde::{Deserialize, Serialize};

use crate::config::{ResolvedConfig, ResolvedViewConfig, ValidatedDeployment, ViewPolicyMap};

/// Controls how multi-view comparison evaluates each configured view.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareMode {
    /// Evaluates every view independently as if selected (namespace/zone/policy comparison).
    #[default]
    Namespaces,
    /// Evaluates every view against the supplied request context, marking `selected` and
    /// `shadowed` views according to actual first-match precedence.
    Effective,
}

/// Deterministic query simulation input evaluated purely in memory (zero network I/O).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulationRequest {
    /// Client source IP address.
    pub client_ip: IpAddr,
    /// Optional local listener destination IP address (`match_destinations`).
    pub destination_ip: Option<IpAddr>,
    /// Queried domain name.
    pub qname: Name,
    /// Queried DNS record type.
    pub qtype: RecordType,
    /// Transport label (`"udp"`, `"tcp"`, `"dot"`, or `"doh"`).
    pub transport: String,
    /// Recursion Desired (`RD`) flag.
    pub rd: bool,
    /// Optional authenticated TSIG key name (`match_tsig_keys`).
    pub tsig_key: Option<Name>,
}

impl SimulationRequest {
    /// Parses string-typed simulation inputs (reused by CLI and HTTP AXP handlers).
    pub fn from_strings(
        client_ip: IpAddr,
        destination_ip: Option<IpAddr>,
        qname: &str,
        qtype: &str,
        transport: String,
        rd: bool,
        tsig_key: Option<&str>,
    ) -> Result<Self, String> {
        let qname = Name::from_presentation(qname)
            .map_err(|err| format!("invalid qname `{qname}`: {err}"))?;
        let qtype = dnsr_zone::parse_record_type(qtype)
            .map_err(|err| format!("invalid qtype `{qtype}`: {err}"))?;
        let tsig_key = match tsig_key {
            Some(raw) => Some(
                Name::from_presentation(raw)
                    .map_err(|err| format!("invalid tsig_key `{raw}`: {err}"))?,
            ),
            None => None,
        };
        Ok(Self {
            client_ip,
            destination_ip,
            qname,
            qtype,
            transport,
            rd,
            tsig_key,
        })
    }
}

/// Complete explainable result returned by deterministic query simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationResult {
    /// Name of the matched DNS view, if any.
    pub matched_view: Option<String>,
    /// Name of the matched client profile, if any.
    pub matched_profile: Option<String>,
    /// Ordered `[policy_sets]` applied to the matched view.
    pub applied_policy_sets: Vec<String>,
    /// Most specific authoritative zone covering `qname`, if selected.
    pub selected_zone: Option<String>,
    /// Resolution path (`"authoritative"`, `"conditional_forward"`, `"forward"`,
    /// `"policy_block"`, `"policy_redirect"`, `"policy_refuse"`, `"policy_nodata"`,
    /// `"policy_truncate"`, or `"refused"`).
    pub resolution_mode: String,
    /// Resulting DNS response code (or `"FORWARD"` when forwarded upstream).
    pub rcode: String,
    /// Formatted answer summaries.
    pub answers: Vec<String>,
    /// Minimum answer TTL in seconds, when answers exist.
    pub min_ttl: Option<u32>,
    /// Effective cache partition key for forwarding, when applicable.
    pub cache_partition: Option<String>,
    /// Effective upstream resolver group for forwarding, when applicable.
    pub resolver_group: Option<String>,
    /// Config deployment revision evaluated.
    pub config_revision: u64,
    /// Publication revision evaluated.
    pub publication_revision: u64,
    /// Deterministic ordered trace steps explaining every routing decision.
    pub trace: Vec<String>,
}

/// One row emitted by side-by-side multi-view comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewComparisonRow {
    /// Evaluated view name.
    pub view_name: String,
    /// Whether this view's selector matches the request context (`true` for all in `namespaces`
    /// mode).
    pub eligible: bool,
    /// Whether this view is the winning selected view for the request.
    pub selected: bool,
    /// Whether this view was eligible but shadowed by an earlier matching view.
    pub shadowed: bool,
    /// Human-readable reason describing selection, shadowing, or mismatch.
    pub match_reason: String,
    /// Most specific authoritative zone covering `qname` in this view, if any.
    pub matched_zone: Option<String>,
    /// Resolution path taken in this view.
    pub resolution_mode: String,
    /// Resulting DNS response code (or `"FORWARD"`).
    pub rcode: String,
    /// Formatted answer summaries.
    pub answers: Vec<String>,
    /// Ordered `[policy_sets]` configured on this view.
    pub applied_policy_sets: Vec<String>,
    /// Effective upstream resolver group when forwarded, if any.
    pub resolver_group: Option<String>,
    /// Effective cache partition key when forwarded, if any.
    pub cache_partition: Option<String>,
}

fn format_rdata_summary(rdata: RDataRef<'_>) -> String {
    match rdata {
        RDataRef::A(ip) => ip.to_string(),
        RDataRef::AAAA(ip) => ip.to_string(),
        RDataRef::CNAME(n) => n.to_string(),
        RDataRef::NS(n) => n.to_string(),
        RDataRef::PTR(n) => n.to_string(),
        RDataRef::MX(mx) => format!("{} {}", mx.preference(), mx.exchange()),
        RDataRef::SOA(soa) => format!("{} {} {}", soa.mname(), soa.rname(), soa.serial().to_u32()),
        other => format!("{other:?}"),
    }
}

fn format_owned_rdata_summary(rdata: &RData) -> String {
    match rdata {
        RData::A(ip) => ip.to_string(),
        RData::AAAA(ip) => ip.to_string(),
        RData::CNAME(n) => n.to_string(),
        RData::NS(n) => n.to_string(),
        RData::PTR(n) => n.to_string(),
        RData::MX(mx) => format!("{} {}", mx.preference, mx.exchange),
        RData::SOA(soa) => format!("{} {} {}", soa.mname, soa.rname, soa.serial.to_u32()),
        other => format!("{other:?}"),
    }
}

fn build_synthetic_query(qname: &Name, qtype: RecordType, rd: bool) -> Option<Vec<u8>> {
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x514D,
        HeaderFlags::query(rd),
        false,
    )
    .ok()?;
    mb.push_question(&Question::new(qname.clone(), qtype, RecordClass::IN))
        .ok()?;
    let len = mb.finish().ok()?;
    buf.get(..len).map(<[u8]>::to_vec)
}

fn evaluate_authoritative_in_view(
    view: &DnsView,
    qname: &Name,
    qtype: RecordType,
    rd: bool,
    is_tcp: bool,
) -> (Option<String>, String, Vec<String>, Option<u32>) {
    let qref = qname.as_name_ref();
    let label_count = view.engine().find_zone_label_count(qref, RecordClass::IN);
    let selected_zone = label_count.and_then(|_| {
        view.engine()
            .catalog()
            .origins()
            .into_iter()
            .filter(|origin| qref.is_subdomain_of(origin.as_name_ref()))
            .max_by_key(Name::label_count)
            .map(|o| o.to_string())
    });

    let Some(query_wire) = build_synthetic_query(qname, qtype, rd) else {
        return (selected_zone, String::from("SERVFAIL"), Vec::new(), None);
    };
    let mut out = vec![0u8; 4096];
    let Ok(Some(meta)) = view
        .engine()
        .handle_query_with_meta(&query_wire, &mut out, is_tcp)
    else {
        return (selected_zone, String::from("SERVFAIL"), Vec::new(), None);
    };
    let Some(wire) = out.get(..meta.len) else {
        return (selected_zone, String::from("SERVFAIL"), Vec::new(), None);
    };
    let Ok(msg) = MessageView::parse(wire, ResourceLimits::DEFAULT) else {
        return (selected_zone, String::from("SERVFAIL"), Vec::new(), None);
    };
    let mut answers = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for rr in msg.answers() {
        let ttl = rr.ttl().as_seconds();
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        answers.push(format_rdata_summary(rr.rdata()));
    }
    let rcode = msg.extended_rcode().to_string();
    (selected_zone, rcode, answers, min_ttl)
}

fn build_view_contexts(
    cfg: &ResolvedConfig,
    compiled_view_policies: &ViewPolicyMap,
) -> Vec<ViewContext> {
    let mut contexts = Vec::with_capacity(cfg.views.len());
    for view_cfg in &cfg.views {
        let policy = compiled_view_policies.get(&view_cfg.name).cloned();
        let (recursion, resolver_group, cache_partition, conditional_forwards) =
            match view_cfg.resolution {
                Some(ref res) => {
                    let mut conds = Vec::with_capacity(res.conditional_forward.len());
                    for rule in &res.conditional_forward {
                        if let Ok(suffix) = Name::from_presentation(&rule.suffix) {
                            conds.push(ConditionalForwardRule {
                                suffix,
                                group: rule.group.clone(),
                                no_cache: rule.no_cache,
                                no_edns: rule.no_edns,
                            });
                        }
                    }
                    (
                        res.recursion,
                        res.resolver_group.clone(),
                        res.cache_partition.clone(),
                        conds,
                    )
                }
                None => (None, None, None, Vec::new()),
            };
        contexts.push(ViewContext {
            name: view_cfg.name.clone(),
            view_match: ViewMatch {
                clients: view_cfg.match_clients.clone(),
                destinations: view_cfg.match_destinations.clone(),
                tsig_keys: view_cfg.match_tsig_keys.clone(),
                match_recursive_only: view_cfg.match_recursive_only,
            },
            recursion,
            resolver_group,
            cache_partition,
            policy,
            conditional_forwards,
        });
    }
    contexts
}

fn build_global_conditionals(cfg: &ResolvedConfig) -> Vec<ConditionalForwardRule> {
    let Some(ref fwd) = cfg.forwarding else {
        return Vec::new();
    };
    let mut rules = Vec::with_capacity(fwd.rules.len());
    for rule in &fwd.rules {
        if let Ok(suffix) = Name::from_presentation(&rule.suffix) {
            rules.push(ConditionalForwardRule {
                suffix,
                group: rule.group.clone(),
                no_cache: rule.no_cache,
                no_edns: rule.no_edns,
            });
        }
    }
    rules
}

fn build_access_control(cfg: &ResolvedConfig) -> AccessControl {
    AccessControl {
        permitted_authoritative_clients: cfg.access_control.permitted_authoritative_clients.clone(),
        permitted_recursive_clients: cfg.access_control.permitted_recursive_clients.clone(),
        unmatched_client_policy: cfg.access_control.unmatched_client_policy,
        default_profile: cfg.access_control.default_profile.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn materialize_plan(
    cfg: &ResolvedConfig,
    router: &ViewRouter,
    view_cfg: Option<&ResolvedViewConfig>,
    plan: &dnsr_service::ResolutionPlan<'_>,
    req: &SimulationRequest,
    config_revision: u64,
    publication_revision: u64,
    mut trace: Vec<String>,
) -> SimulationResult {
    let matched_view = plan.matched_view_name.map(str::to_owned);
    let matched_profile = plan.matched_profile.map(|p| p.name.clone());
    let applied_policy_sets = view_cfg.map(|v| v.policy_sets.clone()).unwrap_or_default();

    trace.push(match plan.matched_view_name {
        Some(name) => format!("view_select: matched `{name}`"),
        None => String::from("view_select: no matching view"),
    });
    trace.push(match matched_profile.as_deref() {
        Some(name) => format!("profile_select: matched `{name}`"),
        None => String::from("profile_select: none"),
    });
    if let Some(ref dec) = plan.policy_decision {
        trace.push(format!(
            "policy_eval: sets={applied_policy_sets:?} action={:?}",
            dec.action
        ));
    }

    let is_tcp = matches!(
        req.transport.to_ascii_lowercase().as_str(),
        "tcp" | "dot" | "doh"
    );

    match plan.resolution_mode {
        PlanResolutionMode::PolicyBlock => SimulationResult {
            matched_view,
            matched_profile,
            applied_policy_sets,
            selected_zone: None,
            resolution_mode: String::from(plan.resolution_mode.as_str()),
            rcode: String::from("NXDOMAIN"),
            answers: Vec::new(),
            min_ttl: None,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        },
        PlanResolutionMode::PolicyNoData => SimulationResult {
            matched_view,
            matched_profile,
            applied_policy_sets,
            selected_zone: None,
            resolution_mode: String::from(plan.resolution_mode.as_str()),
            rcode: String::from("NOERROR"),
            answers: Vec::new(),
            min_ttl: None,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        },
        PlanResolutionMode::PolicyTruncate => SimulationResult {
            matched_view,
            matched_profile,
            applied_policy_sets,
            selected_zone: None,
            resolution_mode: String::from(plan.resolution_mode.as_str()),
            rcode: String::from("NOERROR"),
            answers: Vec::new(),
            min_ttl: None,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        },
        PlanResolutionMode::PolicyRefuse => SimulationResult {
            matched_view,
            matched_profile,
            applied_policy_sets,
            selected_zone: None,
            resolution_mode: String::from(plan.resolution_mode.as_str()),
            rcode: String::from("REFUSED"),
            answers: Vec::new(),
            min_ttl: None,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        },
        PlanResolutionMode::PolicyRedirect => {
            let answers = plan
                .policy_decision
                .as_ref()
                .and_then(|d| match &d.action {
                    PolicyAction::Redirect(rdatas) => {
                        Some(rdatas.iter().map(format_owned_rdata_summary).collect())
                    }
                    _ => None,
                })
                .unwrap_or_default();
            SimulationResult {
                matched_view,
                matched_profile,
                applied_policy_sets,
                selected_zone: None,
                resolution_mode: String::from(plan.resolution_mode.as_str()),
                rcode: String::from("NOERROR"),
                answers,
                min_ttl: Some(60),
                cache_partition: None,
                resolver_group: None,
                config_revision,
                publication_revision,
                trace,
            }
        }
        PlanResolutionMode::Refused => {
            trace.push(format!(
                "refused: {}",
                plan.admission_refusal.unwrap_or(plan.decision_reason)
            ));
            SimulationResult {
                matched_view,
                matched_profile,
                applied_policy_sets,
                selected_zone: None,
                resolution_mode: String::from(plan.resolution_mode.as_str()),
                rcode: String::from("REFUSED"),
                answers: Vec::new(),
                min_ttl: None,
                cache_partition: None,
                resolver_group: None,
                config_revision,
                publication_revision,
                trace,
            }
        }
        PlanResolutionMode::Authoritative => {
            let (selected_zone, rcode, answers, min_ttl) = plan
                .matched_view_name
                .and_then(|n| router.find_view(n))
                .map_or_else(
                    || (None, String::from("SERVFAIL"), Vec::new(), None),
                    |v| evaluate_authoritative_in_view(v, &req.qname, req.qtype, req.rd, is_tcp),
                );
            trace.push(format!(
                "authoritative: zone={} rcode={rcode} answers={}",
                selected_zone.as_deref().unwrap_or("<none>"),
                answers.len()
            ));
            SimulationResult {
                matched_view,
                matched_profile,
                applied_policy_sets,
                selected_zone,
                resolution_mode: String::from(plan.resolution_mode.as_str()),
                rcode,
                answers,
                min_ttl,
                cache_partition: None,
                resolver_group: None,
                config_revision,
                publication_revision,
                trace,
            }
        }
        PlanResolutionMode::ConditionalForward | PlanResolutionMode::Forward => {
            let resolver_group = plan.resolver_group.as_deref().map(str::to_owned);
            let cache_partition = Some(plan.cache_partition.as_ref().to_owned());
            if let Some(ref grp) = resolver_group {
                let exists = cfg
                    .forwarding
                    .as_ref()
                    .is_some_and(|f| f.groups.contains_key(grp));
                if !exists {
                    trace.push(format!("missing_resolver_group: group={grp}"));
                    return SimulationResult {
                        matched_view,
                        matched_profile,
                        applied_policy_sets,
                        selected_zone: None,
                        resolution_mode: String::from("servfail"),
                        rcode: String::from("SERVFAIL"),
                        answers: Vec::new(),
                        min_ttl: None,
                        cache_partition,
                        resolver_group,
                        config_revision,
                        publication_revision,
                        trace,
                    };
                }
            }
            trace.push(format!(
                "{}: group={} cache_partition={}",
                plan.resolution_mode.as_str(),
                resolver_group.as_deref().unwrap_or("<default>"),
                cache_partition.as_deref().unwrap_or("<default>")
            ));
            SimulationResult {
                matched_view,
                matched_profile,
                applied_policy_sets,
                selected_zone: None,
                resolution_mode: String::from(plan.resolution_mode.as_str()),
                rcode: String::from("FORWARD"),
                answers: Vec::new(),
                min_ttl: None,
                cache_partition,
                resolver_group,
                config_revision,
                publication_revision,
                trace,
            }
        }
    }
}

pub(crate) fn simulate_query_for_state(
    cfg: &ResolvedConfig,
    router: &ViewRouter,
    profiles: &[ClientProfile],
    compiled_view_policies: &ViewPolicyMap,
    config_revision: u64,
    publication_revision: u64,
    req: &SimulationRequest,
) -> SimulationResult {
    let view_contexts = build_view_contexts(cfg, compiled_view_policies);
    let global_conditionals = build_global_conditionals(cfg);
    let access_control = build_access_control(cfg);
    let has_default_resolver = cfg
        .forwarding
        .as_ref()
        .is_some_and(|f| !f.upstreams.is_empty());
    let vctx = ViewSelectContext {
        client_ip: req.client_ip,
        destination_ip: req.destination_ip,
        tsig_key: req.tsig_key.as_ref(),
        rd: req.rd,
    };
    let plan = plan_resolution_inputs(PlanInputs {
        router,
        view_contexts: &view_contexts,
        profiles,
        default_policy: None,
        access_control: &access_control,
        global_conditional_rules: &global_conditionals,
        default_resolver_profile: "default",
        has_default_resolver,
        view_select_ctx: &vctx,
        qname: &req.qname,
        qtype: req.qtype,
        qclass: RecordClass::IN,
    });
    let view_cfg = plan
        .matched_view_name
        .and_then(|name| cfg.views.iter().find(|v| v.name == name));
    materialize_plan(
        cfg,
        router,
        view_cfg,
        &plan,
        req,
        config_revision,
        publication_revision,
        Vec::new(),
    )
}

fn selector_mismatch_reason(view: &DnsView, vctx: &ViewSelectContext<'_>) -> String {
    let m = view.view_match();
    if m.is_empty() {
        return String::from("empty_selector");
    }
    if !m.clients.is_empty() && !m.clients.iter().any(|net| net.contains(vctx.client_ip)) {
        return String::from("client_mismatch");
    }
    if !m.destinations.is_empty()
        && !vctx
            .destination_ip
            .is_some_and(|dst| m.destinations.iter().any(|net| net.contains(dst)))
    {
        return String::from("destination_mismatch");
    }
    if !m.tsig_keys.is_empty()
        && !vctx
            .tsig_key
            .is_some_and(|k| m.tsig_keys.iter().any(|allowed| allowed == k))
    {
        return String::from("tsig_mismatch");
    }
    if m.match_recursive_only && !vctx.rd {
        return String::from("rd_required");
    }
    String::from("selector_mismatch")
}

pub(crate) fn compare_all_views_with_mode_for_state(
    cfg: &ResolvedConfig,
    router: &ViewRouter,
    profiles: &[ClientProfile],
    compiled_view_policies: &ViewPolicyMap,
    req: &SimulationRequest,
    mode: CompareMode,
) -> Vec<ViewComparisonRow> {
    let view_contexts = build_view_contexts(cfg, compiled_view_policies);
    let global_conditionals = build_global_conditionals(cfg);
    let access_control = build_access_control(cfg);
    let has_default_resolver = cfg
        .forwarding
        .as_ref()
        .is_some_and(|f| !f.upstreams.is_empty());
    let vctx = ViewSelectContext {
        client_ip: req.client_ip,
        destination_ip: req.destination_ip,
        tsig_key: req.tsig_key.as_ref(),
        rd: req.rd,
    };
    let inputs = PlanInputs {
        router,
        view_contexts: &view_contexts,
        profiles,
        default_policy: None,
        access_control: &access_control,
        global_conditional_rules: &global_conditionals,
        default_resolver_profile: "default",
        has_default_resolver,
        view_select_ctx: &vctx,
        qname: &req.qname,
        qtype: req.qtype,
        qclass: RecordClass::IN,
    };

    let selected_view_name = router.select_context(&vctx).map(DnsView::name);
    let mut rows = Vec::with_capacity(cfg.views.len());
    for view_cfg in &cfg.views {
        let Some(view) = router.find_view(&view_cfg.name) else {
            continue;
        };
        let (eligible, selected, shadowed, match_reason) = match mode {
            CompareMode::Namespaces => (true, false, false, String::from("namespace_eval")),
            CompareMode::Effective => {
                let is_selected = selected_view_name == Some(view_cfg.name.as_str());
                if view_cfg.is_default {
                    if is_selected {
                        (true, true, false, String::from("default_fallback"))
                    } else {
                        (true, false, true, String::from("shadowed_by_named_view"))
                    }
                } else if view.matches_context(&vctx) {
                    if is_selected {
                        (true, true, false, String::from("first_match"))
                    } else {
                        (true, false, true, String::from("shadowed_by_earlier_view"))
                    }
                } else {
                    (false, false, false, selector_mismatch_reason(view, &vctx))
                }
            }
        };
        let plan = plan_resolution_for_forced_view(inputs, &view_cfg.name);
        let res = materialize_plan(cfg, router, Some(view_cfg), &plan, req, 0, 0, Vec::new());
        rows.push(ViewComparisonRow {
            view_name: view_cfg.name.clone(),
            eligible,
            selected,
            shadowed,
            match_reason,
            matched_zone: res.selected_zone,
            resolution_mode: res.resolution_mode,
            rcode: res.rcode,
            answers: res.answers,
            applied_policy_sets: res.applied_policy_sets,
            resolver_group: res.resolver_group,
            cache_partition: res.cache_partition,
        });
    }
    rows
}

/// Evaluates `req` purely in memory against a pre-validated offline [`ValidatedDeployment`].
#[must_use]
pub fn simulate_query_for_deployment(
    deployment: &ValidatedDeployment,
    req: &SimulationRequest,
) -> SimulationResult {
    let cand = deployment.candidate();
    simulate_query_for_state(
        deployment.config(),
        &cand.router,
        &cand.profiles,
        &cand.compiled_view_policies,
        1,
        deployment.initial_publication_revision(),
        req,
    )
}

/// Evaluates `(qname, qtype, rd)` across every view in an offline [`ValidatedDeployment`] using
/// [`CompareMode::Namespaces`].
#[must_use]
pub fn compare_all_views_for_deployment(
    deployment: &ValidatedDeployment,
    qname: &Name,
    qtype: RecordType,
    rd: bool,
) -> Vec<ViewComparisonRow> {
    let req = SimulationRequest {
        client_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        destination_ip: None,
        qname: qname.clone(),
        qtype,
        transport: String::from("udp"),
        rd,
        tsig_key: None,
    };
    compare_all_views_with_mode_for_deployment(deployment, &req, CompareMode::Namespaces)
}

/// Evaluates `req` across every view in an offline [`ValidatedDeployment`] under `mode`.
#[must_use]
pub fn compare_all_views_with_mode_for_deployment(
    deployment: &ValidatedDeployment,
    req: &SimulationRequest,
    mode: CompareMode,
) -> Vec<ViewComparisonRow> {
    let cand = deployment.candidate();
    compare_all_views_with_mode_for_state(
        deployment.config(),
        &cand.router,
        &cand.profiles,
        &cand.compiled_view_policies,
        req,
        mode,
    )
}
