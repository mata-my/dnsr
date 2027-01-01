//! Pure in-memory deterministic DNS resolution simulator and cross-view comparison engine.

use std::net::IpAddr;

use dnsr_authoritative::{DnsView, ViewRouter, ViewSelectContext};
use dnsr_policy::{PolicyAction, PolicyQuery};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RDataRef, RecordClass, RecordType,
    ResourceLimits, WireWriter,
};
use serde::{Deserialize, Serialize};

use crate::config::{ResolvedConfig, ResolvedViewConfig, ValidatedDeployment, ViewPolicyMap};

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
    /// Resolution path (`"authoritative"`, `"forward"`, `"policy_block"`, `"policy_redirect"`,
    /// `"policy_refuse"`, `"policy_nodata"`, or `"refused"`).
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

#[allow(clippy::too_many_arguments)]
fn simulate_single_view(
    cfg: &ResolvedConfig,
    view_cfg: &ResolvedViewConfig,
    view: &DnsView,
    compiled_view_policies: &ViewPolicyMap,
    req: &SimulationRequest,
    config_revision: u64,
    publication_revision: u64,
    mut trace: Vec<String>,
) -> SimulationResult {
    let matched_profile = cfg
        .profiles
        .iter()
        .find(|p| p.networks.iter().any(|cidr| cidr.contains(req.client_ip)));
    let matched_profile_name = matched_profile.map(|p| p.name.clone());
    if let Some(ref pname) = matched_profile_name {
        trace.push(format!("profile_select: matched `{pname}`"));
    } else {
        trace.push(String::from("profile_select: none"));
    }

    let applied_policy_sets = view_cfg.policy_sets.clone();
    let mut force_forward_group: Option<String> = None;
    if !view_cfg.policy_sets.is_empty() {
        if let Some(pol) = compiled_view_policies.get(&view_cfg.name) {
            let dec = pol.evaluate(&PolicyQuery {
                client_ip: req.client_ip,
                qname: req.qname.clone(),
                qtype: req.qtype,
            });
            trace.push(format!(
                "policy_eval: sets={:?} action={:?}",
                view_cfg.policy_sets, dec.action
            ));
            match dec.action {
                PolicyAction::Allow
                | PolicyAction::Observe
                | PolicyAction::Tag(_)
                | PolicyAction::Mirror(_) => {}
                PolicyAction::Forward(group) => {
                    force_forward_group = Some(group);
                }
                PolicyAction::NxDomain => {
                    return SimulationResult {
                        matched_view: Some(view_cfg.name.clone()),
                        matched_profile: matched_profile_name,
                        applied_policy_sets,
                        selected_zone: None,
                        resolution_mode: String::from("policy_block"),
                        rcode: String::from("NXDOMAIN"),
                        answers: Vec::new(),
                        min_ttl: None,
                        cache_partition: None,
                        resolver_group: None,
                        config_revision,
                        publication_revision,
                        trace,
                    };
                }
                PolicyAction::NoData => {
                    return SimulationResult {
                        matched_view: Some(view_cfg.name.clone()),
                        matched_profile: matched_profile_name,
                        applied_policy_sets,
                        selected_zone: None,
                        resolution_mode: String::from("policy_nodata"),
                        rcode: String::from("NOERROR"),
                        answers: Vec::new(),
                        min_ttl: None,
                        cache_partition: None,
                        resolver_group: None,
                        config_revision,
                        publication_revision,
                        trace,
                    };
                }
                PolicyAction::Refuse => {
                    return SimulationResult {
                        matched_view: Some(view_cfg.name.clone()),
                        matched_profile: matched_profile_name,
                        applied_policy_sets,
                        selected_zone: None,
                        resolution_mode: String::from("policy_refuse"),
                        rcode: String::from("REFUSED"),
                        answers: Vec::new(),
                        min_ttl: None,
                        cache_partition: None,
                        resolver_group: None,
                        config_revision,
                        publication_revision,
                        trace,
                    };
                }
                PolicyAction::Truncate => {
                    return SimulationResult {
                        matched_view: Some(view_cfg.name.clone()),
                        matched_profile: matched_profile_name,
                        applied_policy_sets,
                        selected_zone: None,
                        resolution_mode: String::from("policy_truncate"),
                        rcode: String::from("NOERROR"),
                        answers: Vec::new(),
                        min_ttl: None,
                        cache_partition: None,
                        resolver_group: None,
                        config_revision,
                        publication_revision,
                        trace,
                    };
                }
                PolicyAction::Redirect(rdatas) => {
                    let answers = rdatas.into_iter().map(|rd| format!("{rd:?}")).collect();
                    return SimulationResult {
                        matched_view: Some(view_cfg.name.clone()),
                        matched_profile: matched_profile_name,
                        applied_policy_sets,
                        selected_zone: None,
                        resolution_mode: String::from("policy_redirect"),
                        rcode: String::from("NOERROR"),
                        answers,
                        min_ttl: Some(60),
                        cache_partition: None,
                        resolver_group: None,
                        config_revision,
                        publication_revision,
                        trace,
                    };
                }
            }
        }
    } else if let Some(prof) = matched_profile {
        let blocked = prof
            .blocked_domains
            .iter()
            .any(|d| req.qname.is_subdomain_of(d));
        let allowed = prof
            .allowed_domains
            .iter()
            .any(|d| req.qname.is_subdomain_of(d));
        if blocked && !allowed {
            trace.push(format!(
                "policy_eval: profile `{}` blocked qname",
                prof.name
            ));
            return SimulationResult {
                matched_view: Some(view_cfg.name.clone()),
                matched_profile: matched_profile_name,
                applied_policy_sets,
                selected_zone: None,
                resolution_mode: String::from("policy_block"),
                rcode: String::from("NXDOMAIN"),
                answers: Vec::new(),
                min_ttl: None,
                cache_partition: None,
                resolver_group: None,
                config_revision,
                publication_revision,
                trace,
            };
        }
    }

    let cond_rule = view_cfg
        .resolution
        .as_ref()
        .and_then(|res| {
            res.conditional_forward.iter().find(|r| {
                Name::from_presentation(&r.suffix).is_ok_and(|s| req.qname.is_subdomain_of(&s))
            })
        })
        .or_else(|| {
            cfg.forwarding.as_ref().and_then(|fwd| {
                fwd.rules.iter().find(|r| {
                    Name::from_presentation(&r.suffix).is_ok_and(|s| req.qname.is_subdomain_of(&s))
                })
            })
        });
    let auth_labels = view
        .engine()
        .find_zone_label_count(req.qname.as_name_ref(), RecordClass::IN);
    let cond_labels = cond_rule
        .and_then(|r| Name::from_presentation(&r.suffix).ok())
        .map(|s| s.label_count());
    let cond_overrides_auth = cond_labels.zip(auth_labels).is_some_and(|(cl, al)| cl > al);

    let is_tcp = matches!(
        req.transport.to_ascii_lowercase().as_str(),
        "tcp" | "dot" | "doh"
    );

    if force_forward_group.is_none() && !cond_overrides_auth && auth_labels.is_some() {
        let (selected_zone, rcode, answers, min_ttl) =
            evaluate_authoritative_in_view(view, &req.qname, req.qtype, req.rd, is_tcp);
        trace.push(format!(
            "authoritative: zone={} rcode={rcode} answers={}",
            selected_zone.as_deref().unwrap_or("<none>"),
            answers.len()
        ));
        return SimulationResult {
            matched_view: Some(view_cfg.name.clone()),
            matched_profile: matched_profile_name,
            applied_policy_sets,
            selected_zone,
            resolution_mode: String::from("authoritative"),
            rcode,
            answers,
            min_ttl,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        };
    }

    let view_recursion = view_cfg.resolution.as_ref().and_then(|r| r.recursion);
    if view_recursion == Some(false) {
        trace.push(String::from(
            "recursion_check: denied by view.resolution.recursion = false",
        ));
        return SimulationResult {
            matched_view: Some(view_cfg.name.clone()),
            matched_profile: matched_profile_name,
            applied_policy_sets,
            selected_zone: None,
            resolution_mode: String::from("refused"),
            rcode: String::from("REFUSED"),
            answers: Vec::new(),
            min_ttl: None,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        };
    }

    let resolver_group = force_forward_group
        .or_else(|| cond_rule.map(|r| r.group.clone()))
        .or_else(|| {
            view_cfg
                .resolution
                .as_ref()
                .and_then(|r| r.resolver_group.clone())
        })
        .or_else(|| {
            matched_profile.and_then(|p| {
                p.resolver_group
                    .clone()
                    .or_else(|| p.resolver_profile.clone())
            })
        });
    let cache_partition = view_cfg
        .resolution
        .as_ref()
        .and_then(|r| r.cache_partition.clone())
        .or_else(|| matched_profile.and_then(|p| p.cache_partition.clone()))
        .or_else(|| Some(format!("view::{}", view_cfg.name)));

    if cfg.forwarding.is_none() && resolver_group.is_none() {
        trace.push(String::from(
            "forward_plan: no forwarding configured -> REFUSED",
        ));
        return SimulationResult {
            matched_view: Some(view_cfg.name.clone()),
            matched_profile: matched_profile_name,
            applied_policy_sets,
            selected_zone: None,
            resolution_mode: String::from("refused"),
            rcode: String::from("REFUSED"),
            answers: Vec::new(),
            min_ttl: None,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        };
    }

    trace.push(format!(
        "forward_plan: group={} cache_partition={}",
        resolver_group.as_deref().unwrap_or("<default>"),
        cache_partition.as_deref().unwrap_or("<default>")
    ));
    SimulationResult {
        matched_view: Some(view_cfg.name.clone()),
        matched_profile: matched_profile_name,
        applied_policy_sets,
        selected_zone: None,
        resolution_mode: String::from("forward"),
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

pub(crate) fn simulate_query_for_state(
    cfg: &ResolvedConfig,
    router: &ViewRouter,
    compiled_view_policies: &ViewPolicyMap,
    config_revision: u64,
    publication_revision: u64,
    req: &SimulationRequest,
) -> SimulationResult {
    let mut trace = Vec::new();
    let vctx = ViewSelectContext {
        client_ip: req.client_ip,
        destination_ip: req.destination_ip,
        tsig_key: req.tsig_key.as_ref(),
        rd: req.rd,
    };
    let Some(view) = router.select_context(&vctx) else {
        trace.push(String::from("view_select: no matching view -> REFUSED"));
        return SimulationResult {
            matched_view: None,
            matched_profile: None,
            applied_policy_sets: Vec::new(),
            selected_zone: None,
            resolution_mode: String::from("refused"),
            rcode: String::from("REFUSED"),
            answers: Vec::new(),
            min_ttl: None,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        };
    };
    trace.push(format!("view_select: matched `{}`", view.name()));
    let Some(view_cfg) = cfg.views.iter().find(|v| v.name == view.name()) else {
        trace.push(String::from(
            "view_select: view missing from ResolvedConfig",
        ));
        return SimulationResult {
            matched_view: Some(view.name().to_owned()),
            matched_profile: None,
            applied_policy_sets: Vec::new(),
            selected_zone: None,
            resolution_mode: String::from("refused"),
            rcode: String::from("REFUSED"),
            answers: Vec::new(),
            min_ttl: None,
            cache_partition: None,
            resolver_group: None,
            config_revision,
            publication_revision,
            trace,
        };
    };
    simulate_single_view(
        cfg,
        view_cfg,
        view,
        compiled_view_policies,
        req,
        config_revision,
        publication_revision,
        trace,
    )
}

pub(crate) fn compare_all_views_for_state(
    cfg: &ResolvedConfig,
    router: &ViewRouter,
    compiled_view_policies: &ViewPolicyMap,
    qname: &Name,
    qtype: RecordType,
    rd: bool,
) -> Vec<ViewComparisonRow> {
    let mut rows = Vec::with_capacity(cfg.views.len());
    for view_cfg in &cfg.views {
        let Some(view) = router.find_view(&view_cfg.name) else {
            continue;
        };
        let req = SimulationRequest {
            client_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            destination_ip: None,
            qname: qname.clone(),
            qtype,
            transport: String::from("udp"),
            rd,
            tsig_key: None,
        };
        let res = simulate_single_view(
            cfg,
            view_cfg,
            view,
            compiled_view_policies,
            &req,
            0,
            0,
            Vec::new(),
        );
        rows.push(ViewComparisonRow {
            view_name: view_cfg.name.clone(),
            matched_zone: res.selected_zone,
            resolution_mode: res.resolution_mode,
            rcode: res.rcode,
            answers: res.answers,
            applied_policy_sets: res.applied_policy_sets,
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
    simulate_query_for_state(
        deployment.config(),
        &deployment.candidate().router,
        &deployment.candidate().compiled_view_policies,
        1,
        deployment.initial_publication_revision(),
        req,
    )
}

/// Evaluates `(qname, qtype, rd)` across every view in an offline [`ValidatedDeployment`].
#[must_use]
pub fn compare_all_views_for_deployment(
    deployment: &ValidatedDeployment,
    qname: &Name,
    qtype: RecordType,
    rd: bool,
) -> Vec<ViewComparisonRow> {
    compare_all_views_for_state(
        deployment.config(),
        &deployment.candidate().router,
        &deployment.candidate().compiled_view_policies,
        qname,
        qtype,
        rd,
    )
}
