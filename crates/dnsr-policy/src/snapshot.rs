//! Immutable compiled [`PolicySnapshot`] providing `O(1)` exact and `O(label_count)` suffix
//! evaluation without linear rule scans.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dnsr_proto::{Name, RData};

use crate::types::{
    DomainMatch, PolicyAction, PolicyDecision, PolicyQuery, PolicyResponseContext, PolicyRule,
    ResponseTrigger,
};

/// Immutable, compiled policy generation safe to share across query worker threads.
#[derive(Debug)]
pub struct PolicySnapshot {
    generation: u64,
    rules: Vec<PolicyRule>,
    rule_id_index: HashMap<String, usize>,
    exact_map: HashMap<Name, Vec<usize>>,
    suffix_map: HashMap<Name, Vec<usize>>,
    strict_subdomain_map: HashMap<Name, Vec<usize>>,
    global_rules: Vec<usize>,
    ip_rules: Vec<usize>,
    nsip_rules: Vec<usize>,
    nsdname_rules: Vec<usize>,
    cname_rules: Vec<usize>,
    match_cname_against_domain_rules: bool,
    hit_counters: Box<[AtomicU64]>,
    suspended: Box<[AtomicBool]>,
}

impl Clone for PolicySnapshot {
    fn clone(&self) -> Self {
        let hit_counters: Vec<AtomicU64> = self
            .hit_counters
            .iter()
            .map(|c| AtomicU64::new(c.load(Ordering::Relaxed)))
            .collect();
        let suspended: Vec<AtomicBool> = self
            .suspended
            .iter()
            .map(|s| AtomicBool::new(s.load(Ordering::Relaxed)))
            .collect();
        Self {
            generation: self.generation,
            rules: self.rules.clone(),
            rule_id_index: self.rule_id_index.clone(),
            exact_map: self.exact_map.clone(),
            suffix_map: self.suffix_map.clone(),
            strict_subdomain_map: self.strict_subdomain_map.clone(),
            global_rules: self.global_rules.clone(),
            ip_rules: self.ip_rules.clone(),
            nsip_rules: self.nsip_rules.clone(),
            nsdname_rules: self.nsdname_rules.clone(),
            cname_rules: self.cname_rules.clone(),
            match_cname_against_domain_rules: self.match_cname_against_domain_rules,
            hit_counters: hit_counters.into_boxed_slice(),
            suspended: suspended.into_boxed_slice(),
        }
    }
}

impl PolicySnapshot {
    /// Creates an empty `PolicySnapshot` at `generation` that defaults to `Allow`.
    #[must_use]
    pub fn empty(generation: u64) -> Arc<Self> {
        Self::compile(generation, Vec::new())
    }

    /// Compiles `rules` into indexed exact, suffix, global, and response-phase lookup tables.
    #[must_use]
    pub fn compile(generation: u64, rules: Vec<PolicyRule>) -> Arc<Self> {
        let mut rule_id_index: HashMap<String, usize> = HashMap::with_capacity(rules.len());
        let mut exact_map: HashMap<Name, Vec<usize>> = HashMap::new();
        let mut suffix_map: HashMap<Name, Vec<usize>> = HashMap::new();
        let mut strict_subdomain_map: HashMap<Name, Vec<usize>> = HashMap::new();
        let mut global_rules: Vec<usize> = Vec::new();
        let mut ip_rules: Vec<usize> = Vec::new();
        let mut nsip_rules: Vec<usize> = Vec::new();
        let mut nsdname_rules: Vec<usize> = Vec::new();
        let mut cname_rules: Vec<usize> = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            rule_id_index.insert(rule.id.clone(), idx);
            if let Some(ref rt) = rule.response_trigger {
                match rt {
                    ResponseTrigger::Ip(_) => ip_rules.push(idx),
                    ResponseTrigger::NsIp(_) => nsip_rules.push(idx),
                    ResponseTrigger::NsDname(_) => nsdname_rules.push(idx),
                    ResponseTrigger::CnameTarget(_) => cname_rules.push(idx),
                }
                continue;
            }
            match &rule.domain {
                Some(DomainMatch::Exact(name)) => {
                    exact_map.entry(name.clone()).or_default().push(idx);
                }
                Some(DomainMatch::Suffix(name)) => {
                    suffix_map.entry(name.clone()).or_default().push(idx);
                }
                Some(DomainMatch::StrictSubdomain(name)) => {
                    strict_subdomain_map
                        .entry(name.clone())
                        .or_default()
                        .push(idx);
                }
                None => {
                    global_rules.push(idx);
                }
            }
        }

        let hit_counters: Vec<AtomicU64> = (0..rules.len()).map(|_| AtomicU64::new(0)).collect();
        let suspended: Vec<AtomicBool> = (0..rules.len()).map(|_| AtomicBool::new(false)).collect();

        Arc::new(Self {
            generation,
            rules,
            rule_id_index,
            exact_map,
            suffix_map,
            strict_subdomain_map,
            global_rules,
            ip_rules,
            nsip_rules,
            nsdname_rules,
            cname_rules,
            match_cname_against_domain_rules: true,
            hit_counters: hit_counters.into_boxed_slice(),
            suspended: suspended.into_boxed_slice(),
        })
    }

    /// Returns a cloned snapshot with CNAME-target matching against domain rules toggled.
    #[must_use]
    pub fn with_cname_domain_matching(&self, enabled: bool) -> Arc<Self> {
        let mut cloned = self.clone();
        cloned.match_cname_against_domain_rules = enabled;
        Arc::new(cloned)
    }

    /// Returns `true` when any explicit response-phase policy trigger is active in this snapshot.
    #[must_use]
    pub fn has_response_rules(&self) -> bool {
        !self.ip_rules.is_empty()
            || !self.nsip_rules.is_empty()
            || !self.nsdname_rules.is_empty()
            || !self.cname_rules.is_empty()
    }

    /// Returns `true` when CNAME targets must be checked against request-phase domain rules.
    #[must_use]
    pub fn has_cname_domain_matching(&self) -> bool {
        self.match_cname_against_domain_rules
            && (!self.exact_map.is_empty()
                || !self.suffix_map.is_empty()
                || !self.strict_subdomain_map.is_empty())
    }

    /// Dynamically suspends rule `id` without recompiling the snapshot.
    pub fn suspend_rule(&self, id: &str) -> bool {
        let Some(&idx) = self.rule_id_index.get(id) else {
            return false;
        };
        if let Some(flag) = self.suspended.get(idx) {
            flag.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Dynamically resumes a previously suspended rule `id`.
    pub fn resume_rule(&self, id: &str) -> bool {
        let Some(&idx) = self.rule_id_index.get(id) else {
            return false;
        };
        if let Some(flag) = self.suspended.get(idx) {
            flag.store(false, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Returns whether rule `id` is currently suspended, or `None` if unknown.
    #[must_use]
    pub fn is_suspended(&self, id: &str) -> Option<bool> {
        let &idx = self.rule_id_index.get(id)?;
        Some(self.suspended.get(idx)?.load(Ordering::Relaxed))
    }

    /// Returns the total lock-free hit count recorded for rule `id`, or `None` if unknown.
    #[must_use]
    pub fn rule_hit_count(&self, id: &str) -> Option<u64> {
        let &idx = self.rule_id_index.get(id)?;
        Some(self.hit_counters.get(idx)?.load(Ordering::Relaxed))
    }

    /// Evaluates response sections against response-phase triggers (`rpz-ip`, `rpz-nsip`,
    /// `rpz-nsdname`, `CNAME` targets), skipping suspended rules and recording hits.
    #[must_use]
    pub fn evaluate_response(&self, ctx: &PolicyResponseContext<'_>) -> Option<PolicyDecision> {
        if !self.has_response_rules() && !self.has_cname_domain_matching() {
            return None;
        }
        let mut best: Option<(u32, bool, Reverse<usize>, usize, &PolicyRule)> = None;
        let query = PolicyQuery {
            client_ip: ctx.client_ip,
            qname: ctx.qname.clone(),
            qtype: ctx.qtype,
        };

        // 1. rpz-ip against answer A/AAAA records.
        if !self.ip_rules.is_empty() {
            for rr in ctx.answers {
                let ip = match rr.rdata {
                    RData::A(v4) => IpAddr::V4(v4),
                    RData::AAAA(v6) => IpAddr::V6(v6),
                    _ => continue,
                };
                for &idx in &self.ip_rules {
                    if self.is_idx_suspended(idx) {
                        continue;
                    }
                    let Some(rule) = self.rules.get(idx) else {
                        continue;
                    };
                    if let Some(ResponseTrigger::Ip(cidr)) = rule.response_trigger
                        && cidr.contains(ip)
                        && matches_scope(rule, &query)
                    {
                        consider_ranked(idx, rule, &mut best);
                    }
                }
            }
        }

        // 2. rpz-nsip against additional A/AAAA glue records.
        if !self.nsip_rules.is_empty() {
            for rr in ctx.additionals {
                let ip = match rr.rdata {
                    RData::A(v4) => IpAddr::V4(v4),
                    RData::AAAA(v6) => IpAddr::V6(v6),
                    _ => continue,
                };
                for &idx in &self.nsip_rules {
                    if self.is_idx_suspended(idx) {
                        continue;
                    }
                    let Some(rule) = self.rules.get(idx) else {
                        continue;
                    };
                    if let Some(ResponseTrigger::NsIp(cidr)) = rule.response_trigger
                        && cidr.contains(ip)
                        && matches_scope(rule, &query)
                    {
                        consider_ranked(idx, rule, &mut best);
                    }
                }
            }
        }

        // 3. rpz-nsdname against authority NS hostnames.
        if !self.nsdname_rules.is_empty() {
            for rr in ctx.authorities {
                let RData::NS(ref ns_name) = rr.rdata else {
                    continue;
                };
                for &idx in &self.nsdname_rules {
                    if self.is_idx_suspended(idx) {
                        continue;
                    }
                    let Some(rule) = self.rules.get(idx) else {
                        continue;
                    };
                    if let Some(ResponseTrigger::NsDname(ref dm)) = rule.response_trigger
                        && domain_match_hits(dm, ns_name)
                        && matches_scope(rule, &query)
                    {
                        consider_ranked(idx, rule, &mut best);
                    }
                }
            }
        }

        // 4. CNAME target matching against answer CNAME targets.
        if !self.cname_rules.is_empty() || self.match_cname_against_domain_rules {
            for rr in ctx.answers {
                let RData::CNAME(ref target) = rr.rdata else {
                    continue;
                };
                for &idx in &self.cname_rules {
                    if self.is_idx_suspended(idx) {
                        continue;
                    }
                    let Some(rule) = self.rules.get(idx) else {
                        continue;
                    };
                    if let Some(ResponseTrigger::CnameTarget(ref dm)) = rule.response_trigger
                        && domain_match_hits(dm, target)
                        && matches_scope(rule, &query)
                    {
                        consider_ranked(idx, rule, &mut best);
                    }
                }
                if self.match_cname_against_domain_rules {
                    let target_query = PolicyQuery {
                        client_ip: ctx.client_ip,
                        qname: target.clone(),
                        qtype: ctx.qtype,
                    };
                    let mut dom_best = None;
                    if let Some(indices) = self.exact_map.get(target) {
                        self.consider_indices(indices, &target_query, &mut dom_best);
                    }
                    if !self.suffix_map.is_empty() {
                        let mut cursor = Some(target.as_name_ref());
                        while let Some(name_ref) = cursor {
                            let candidate_name = name_ref.to_owned_name();
                            if let Some(indices) = self.suffix_map.get(&candidate_name) {
                                self.consider_indices(indices, &target_query, &mut dom_best);
                            }
                            cursor = name_ref.parent();
                        }
                    }
                    if !self.strict_subdomain_map.is_empty() {
                        let mut cursor = target.as_name_ref().parent();
                        while let Some(name_ref) = cursor {
                            let candidate_name = name_ref.to_owned_name();
                            if let Some(indices) = self.strict_subdomain_map.get(&candidate_name) {
                                self.consider_indices(indices, &target_query, &mut dom_best);
                            }
                            cursor = name_ref.parent();
                        }
                    }
                    if let Some((bp, be, bi, widx, rule)) = dom_best {
                        let replace = match best {
                            Some((cp, ce, ci, _, _)) => (bp, be, bi) > (cp, ce, ci),
                            None => true,
                        };
                        if replace {
                            best = Some((bp, be, bi, widx, rule));
                        }
                    }
                }
            }
        }

        let (_, _, _, win_idx, rule) = best?;
        if let Some(counter) = self.hit_counters.get(win_idx) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        let exc_label = if rule.is_exception { ", exception" } else { "" };
        Some(PolicyDecision {
            action: rule.action.clone(),
            matched_rule_id: Some(rule.id.clone()),
            ede: rule.ede,
            tags: rule.tags.clone(),
            reason: format!(
                "matched response rule `{}` (priority {}{exc_label})",
                rule.id, rule.priority
            ),
        })
    }

    fn is_idx_suspended(&self, idx: usize) -> bool {
        self.suspended
            .get(idx)
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    /// Returns the monotonic generation identifier of this snapshot.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the total number of compiled rules.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Returns the compiled rule slice in declaration order.
    #[must_use]
    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    /// Evaluates `query` and returns an explainable [`PolicyDecision`].
    ///
    /// Precedence selects the highest `(priority, is_exception, Reverse(rule_index))` among
    /// matching candidates. Returns [`PolicyAction::Allow`] when no rule matches.
    #[must_use]
    pub fn evaluate(&self, query: &PolicyQuery) -> PolicyDecision {
        let mut best: Option<(u32, bool, Reverse<usize>, usize, &PolicyRule)> = None;

        if let Some(indices) = self.exact_map.get(&query.qname) {
            self.consider_indices(indices, query, &mut best);
        }

        if !self.suffix_map.is_empty() {
            let mut cursor = Some(query.qname.as_name_ref());
            while let Some(name_ref) = cursor {
                let candidate_name = name_ref.to_owned_name();
                if let Some(indices) = self.suffix_map.get(&candidate_name) {
                    self.consider_indices(indices, query, &mut best);
                }
                cursor = name_ref.parent();
            }
        }

        if !self.strict_subdomain_map.is_empty() {
            let mut cursor = query.qname.as_name_ref().parent();
            while let Some(name_ref) = cursor {
                let candidate_name = name_ref.to_owned_name();
                if let Some(indices) = self.strict_subdomain_map.get(&candidate_name) {
                    self.consider_indices(indices, query, &mut best);
                }
                cursor = name_ref.parent();
            }
        }

        if !self.global_rules.is_empty() {
            self.consider_indices(&self.global_rules, query, &mut best);
        }

        match best {
            Some((_, _, _, win_idx, rule)) => {
                if let Some(counter) = self.hit_counters.get(win_idx) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                let exc_label = if rule.is_exception { ", exception" } else { "" };
                PolicyDecision {
                    action: rule.action.clone(),
                    matched_rule_id: Some(rule.id.clone()),
                    ede: rule.ede,
                    tags: rule.tags.clone(),
                    reason: format!(
                        "matched rule `{}` (priority {}{exc_label})",
                        rule.id, rule.priority
                    ),
                }
            }
            None => PolicyDecision {
                action: PolicyAction::Allow,
                matched_rule_id: None,
                ede: None,
                tags: Vec::new(),
                reason: String::from("no matching policy rule"),
            },
        }
    }

    fn consider_indices<'a>(
        &'a self,
        indices: &[usize],
        query: &PolicyQuery,
        best: &mut Option<(u32, bool, Reverse<usize>, usize, &'a PolicyRule)>,
    ) {
        for &idx in indices {
            if self.is_idx_suspended(idx) {
                continue;
            }
            let Some(rule) = self.rules.get(idx) else {
                continue;
            };
            if !matches_scope(rule, query) {
                continue;
            }
            consider_ranked(idx, rule, best);
        }
    }
}

fn consider_ranked<'a>(
    idx: usize,
    rule: &'a PolicyRule,
    best: &mut Option<(u32, bool, Reverse<usize>, usize, &'a PolicyRule)>,
) {
    let rank = (rule.priority, rule.is_exception, Reverse(idx));
    let replace = match best {
        Some((bp, be, bi, _, _)) => rank > (*bp, *be, *bi),
        None => true,
    };
    if replace {
        *best = Some((rank.0, rank.1, rank.2, idx, rule));
    }
}

fn domain_match_hits(dm: &DomainMatch, candidate: &Name) -> bool {
    match dm {
        DomainMatch::Exact(exact) => candidate == exact,
        DomainMatch::Suffix(suffix) => candidate
            .as_name_ref()
            .is_subdomain_of(suffix.as_name_ref()),
        DomainMatch::StrictSubdomain(suffix) => {
            candidate != suffix
                && candidate
                    .as_name_ref()
                    .is_subdomain_of(suffix.as_name_ref())
        }
    }
}

fn matches_scope(rule: &PolicyRule, query: &PolicyQuery) -> bool {
    if let Some(cidr) = rule.client_cidr
        && !cidr.contains(query.client_ip)
    {
        return false;
    }
    if let Some(expected_qtype) = rule.qtype
        && expected_qtype != query.qtype
    {
        return false;
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use dnsr_proto::{ExtendedDnsErrorCode, RData, RecordType};

    use super::*;
    use crate::types::ClientCidr;

    fn name(s: &str) -> Name {
        Name::from_presentation(s).unwrap()
    }

    fn rule(
        id: &str,
        priority: u32,
        is_exception: bool,
        domain: Option<DomainMatch>,
        action: PolicyAction,
        ede: Option<ExtendedDnsErrorCode>,
    ) -> PolicyRule {
        PolicyRule {
            id: String::from(id),
            priority,
            is_exception,
            domain,
            client_cidr: None,
            qtype: None,
            response_trigger: None,
            action,
            ede,
            tags: Vec::new(),
        }
    }

    fn query(ip: &str, qname: &str, qtype: RecordType) -> PolicyQuery {
        PolicyQuery {
            client_ip: ip.parse().unwrap(),
            qname: name(qname),
            qtype,
        }
    }

    #[test]
    fn exact_suffix_ancestor_and_default_allow() {
        let snap = PolicySnapshot::compile(
            1,
            vec![
                rule(
                    "block-suffix",
                    10,
                    false,
                    Some(DomainMatch::Suffix(name("ads.example.my."))),
                    PolicyAction::NxDomain,
                    Some(ExtendedDnsErrorCode::FILTERED),
                ),
                rule(
                    "redirect-exact",
                    20,
                    false,
                    Some(DomainMatch::Exact(name("portal.ads.example.my."))),
                    PolicyAction::Redirect(vec![RData::A(Ipv4Addr::new(192, 0, 2, 1))]),
                    Some(ExtendedDnsErrorCode::FORGED_ANSWER),
                ),
            ],
        );

        assert_eq!(snap.rule_count(), 2);

        // Multi-level subdomain matches ancestor suffix (case-insensitive).
        let d_sub = snap.evaluate(&query("10.0.0.5", "A.B.ADS.EXAMPLE.MY.", RecordType::A));
        assert_eq!(d_sub.action, PolicyAction::NxDomain);
        assert_eq!(d_sub.matched_rule_id.as_deref(), Some("block-suffix"));
        assert_eq!(d_sub.ede, Some(ExtendedDnsErrorCode::FILTERED));

        // Exact apex matches suffix rule too.
        let d_apex = snap.evaluate(&query("10.0.0.5", "ads.example.my.", RecordType::A));
        assert_eq!(d_apex.matched_rule_id.as_deref(), Some("block-suffix"));

        // Exact rule with higher priority beats suffix rule.
        let d_exact = snap.evaluate(&query("10.0.0.5", "portal.ads.example.my.", RecordType::A));
        assert_eq!(d_exact.matched_rule_id.as_deref(), Some("redirect-exact"));
        assert_eq!(d_exact.ede, Some(ExtendedDnsErrorCode::FORGED_ANSWER));

        // Unmatched domain defaults to Allow.
        let d_miss = snap.evaluate(&query("10.0.0.5", "clean.example.my.", RecordType::A));
        assert_eq!(d_miss.action, PolicyAction::Allow);
        assert_eq!(d_miss.matched_rule_id, None);
        assert_eq!(d_miss.reason, "no matching policy rule");
    }

    #[test]
    fn exception_beats_block_at_equal_priority_and_higher_priority_wins() {
        let snap = PolicySnapshot::compile(
            1,
            vec![
                rule(
                    "block-all",
                    50,
                    false,
                    Some(DomainMatch::Suffix(name("bad.example.my."))),
                    PolicyAction::Refuse,
                    Some(ExtendedDnsErrorCode::BLOCKED),
                ),
                rule(
                    "allow-exception",
                    50,
                    true,
                    Some(DomainMatch::Exact(name("safe.bad.example.my."))),
                    PolicyAction::Allow,
                    None,
                ),
                rule(
                    "censor-override",
                    100,
                    false,
                    Some(DomainMatch::Exact(name("legal.bad.example.my."))),
                    PolicyAction::NoData,
                    Some(ExtendedDnsErrorCode::CENSORED),
                ),
            ],
        );

        let exc = snap.evaluate(&query("192.0.2.10", "safe.bad.example.my.", RecordType::A));
        assert_eq!(exc.action, PolicyAction::Allow);
        assert_eq!(exc.matched_rule_id.as_deref(), Some("allow-exception"));
        assert!(exc.reason.contains("exception"));

        let ov = snap.evaluate(&query("192.0.2.10", "legal.bad.example.my.", RecordType::A));
        assert_eq!(ov.action, PolicyAction::NoData);
        assert_eq!(ov.ede, Some(ExtendedDnsErrorCode::CENSORED));
    }

    #[test]
    fn client_cidr_and_qtype_scoping() {
        let mut scoped = rule(
            "corp-block-aaaa",
            10,
            false,
            Some(DomainMatch::Suffix(name("example.my."))),
            PolicyAction::NoData,
            Some(ExtendedDnsErrorCode::BLOCKED),
        );
        scoped.client_cidr = Some("10.0.0.0/8".parse::<ClientCidr>().unwrap());
        scoped.qtype = Some(RecordType::AAAA);
        scoped.tags = vec![String::from("corp-v6-guard")];

        let snap = PolicySnapshot::compile(1, vec![scoped]);

        // Matching client + qtype triggers rule.
        let hit = snap.evaluate(&query("10.12.34.56", "www.example.my.", RecordType::AAAA));
        assert_eq!(hit.action, PolicyAction::NoData);
        assert_eq!(hit.tags, vec![String::from("corp-v6-guard")]);

        // Different qtype misses.
        assert_eq!(
            snap.evaluate(&query("10.12.34.56", "www.example.my.", RecordType::A))
                .action,
            PolicyAction::Allow
        );

        // Different client subnet or IPv6 family misses.
        assert_eq!(
            snap.evaluate(&query("192.0.2.1", "www.example.my.", RecordType::AAAA))
                .action,
            PolicyAction::Allow
        );
        let v6_ip: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(
            snap.evaluate(&PolicyQuery {
                client_ip: v6_ip,
                qname: name("www.example.my."),
                qtype: RecordType::AAAA,
            })
            .action,
            PolicyAction::Allow
        );

        // Invalid CIDR prefixes rejected.
        assert!("10.0.0.1/33".parse::<ClientCidr>().is_err());
        assert!("2001:db8::/129".parse::<ClientCidr>().is_err());
    }
}
