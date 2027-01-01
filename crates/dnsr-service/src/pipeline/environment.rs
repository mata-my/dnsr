//! Immutable, `Arc`-shared resolution environment consumed identically by the live sync fast
//! path, async pipeline dispatch, and offline/live deterministic simulators.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use dnsr_authoritative::{CidrIndex, CidrIndexBuilder, IpNet, ViewRouter, ViewSelectContext};
use dnsr_policy::{ClientCidr, PolicySnapshot, RebindingConfig};
use dnsr_proto::{Name, RecordClass, RecordType};

use super::decision::PlanInputs;
use super::types::{AccessControl, ClientProfile, ConditionalForwardRule, ViewContext};
use crate::dns64::Dns64Config;

/// Builds a flat-arena [`CidrIndex`] over ordered [`ClientProfile`] networks preserving exact
/// first-match precedence.
#[must_use]
pub fn build_profile_cidr_index(profiles: &[ClientProfile]) -> CidrIndex {
    let mut builder = CidrIndexBuilder::new();
    for (idx, profile) in profiles.iter().enumerate() {
        let Ok(rule_idx) = u32::try_from(idx) else {
            break;
        };
        for cidr in &profile.networks {
            let net = match *cidr {
                ClientCidr::V4 { addr, prefix } => IpNet::new_v4(addr, prefix),
                ClientCidr::V6 { addr, prefix } => IpNet::new_v6(addr, prefix),
            };
            if let Ok(ip_net) = net {
                builder.insert(ip_net, rule_idx, true);
            }
        }
    }
    builder.build()
}

/// Immutable compiled resolution environment shared via [`Arc`] across live serving and
/// deterministic simulation so both evaluate the exact same routing, view-context, policy,
/// admission, and conditional-forwarding state with zero per-query reconstruction.
#[derive(Debug, Clone)]
pub struct ResolutionEnvironment {
    /// Compiled authoritative multi-view router.
    pub router: Arc<ViewRouter>,
    /// Per-view resolution contexts populated uniformly for every configured view.
    pub view_contexts: Arc<[ViewContext]>,
    /// Ordered client profiles.
    pub profiles: Arc<[ClientProfile]>,
    /// Flat-arena IPv4/IPv6 CIDR index matching `profiles` in exact first-match order.
    pub profile_cidr_index: Arc<CidrIndex>,
    /// Optional environment-wide fallback policy snapshot.
    pub default_policy: Option<Arc<PolicySnapshot>>,
    /// Client admission rules.
    pub access_control: AccessControl,
    /// Global conditional forwarding rules (sorted longest-suffix first).
    pub conditional_rules: Arc<[ConditionalForwardRule]>,
    /// Fallback resolver profile / cache partition label when no view or profile matches.
    pub default_resolver_profile: String,
    /// Whether a default upstream forwarding resolver is configured.
    pub has_default_resolver: bool,
    /// Known named upstream resolver groups for deterministic validation and simulation.
    pub known_resolver_groups: Arc<BTreeSet<String>>,
    /// Optional DNS rebinding protection policy.
    pub rebinding: Option<Arc<RebindingConfig>>,
    /// Optional DNS64 synthesis configuration.
    pub dns64: Option<Arc<Dns64Config>>,
}

impl ResolutionEnvironment {
    /// Returns a cloned environment reusing all compiled policy, profile, admission,
    /// conditional-forwarding, and view-context state while swapping only `router`.
    #[must_use]
    pub fn with_router(&self, router: Arc<ViewRouter>) -> Self {
        let mut next = self.clone();
        next.router = router;
        next
    }

    /// Borrows [`PlanInputs`] directly from this environment without heap allocation.
    #[must_use]
    pub fn plan_inputs<'a>(
        &'a self,
        view_select_ctx: &'a ViewSelectContext<'a>,
        qname: &'a Name,
        qtype: RecordType,
        qclass: RecordClass,
    ) -> PlanInputs<'a> {
        PlanInputs {
            router: &self.router,
            view_contexts: &self.view_contexts,
            profiles: &self.profiles,
            profile_cidr_index: Some(&self.profile_cidr_index),
            default_policy: self.default_policy.as_ref(),
            access_control: &self.access_control,
            global_conditional_rules: &self.conditional_rules,
            default_resolver_profile: &self.default_resolver_profile,
            has_default_resolver: self.has_default_resolver,
            view_select_ctx,
            qname,
            qtype,
            qclass,
        }
    }

    /// Returns `true` when `client_ip` is permitted to query authoritative zones.
    #[must_use]
    pub fn is_authoritative_permitted(&self, client_ip: IpAddr) -> bool {
        self.access_control
            .permitted_authoritative_clients
            .is_empty()
            || self
                .access_control
                .permitted_authoritative_clients
                .iter()
                .any(|cidr| cidr.contains(client_ip))
    }

    /// Returns `true` when `client_ip` is permitted to use recursive/forwarding resolution.
    #[must_use]
    pub fn is_recursive_permitted(&self, client_ip: IpAddr) -> bool {
        self.access_control.permitted_recursive_clients.is_empty()
            || self
                .access_control
                .permitted_recursive_clients
                .iter()
                .any(|cidr| cidr.contains(client_ip))
    }
}
