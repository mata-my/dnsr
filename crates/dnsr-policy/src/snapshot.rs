//! Immutable compiled [`PolicySnapshot`] providing `O(1)` exact and `O(label_count)` suffix
//! evaluation without linear rule scans.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dnsr_proto::{MAX_NAME_LEN, Name, RData};

use crate::types::{
    DomainMatch, PolicyAction, PolicyDecision, PolicyQuery, PolicyResponseContext, PolicyRule,
    ResponseTrigger,
};

type DomainIndex = HashMap<Box<[u8]>, Vec<usize>>;

fn lowercase_wire_key(name: &Name) -> Box<[u8]> {
    let raw = name.as_name_ref().as_wire();
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while let Some(&label_len) = raw.get(pos) {
        out.push(label_len);
        pos = pos.saturating_add(1);
        if label_len == 0 {
            break;
        }
        let end = pos.saturating_add(usize::from(label_len));
        if let Some(label) = raw.get(pos..end) {
            out.extend(label.iter().map(u8::to_ascii_lowercase));
        }
        pos = end;
    }
    out.into_boxed_slice()
}

fn fill_lowercase_wire(name: &Name, dst: &mut [u8; MAX_NAME_LEN]) -> usize {
    let raw = name.as_name_ref().as_wire();
    let len = raw.len().min(MAX_NAME_LEN);
    let mut pos = 0usize;
    while pos < len {
        let Some(&label_len) = raw.get(pos) else {
            break;
        };
        if let Some(slot) = dst.get_mut(pos) {
            *slot = label_len;
        }
        pos = pos.saturating_add(1);
        if label_len == 0 {
            break;
        }
        let end = pos.saturating_add(usize::from(label_len)).min(len);
        if let (Some(src), Some(out)) = (raw.get(pos..end), dst.get_mut(pos..end)) {
            for (d, &s) in out.iter_mut().zip(src.iter()) {
                *d = s.to_ascii_lowercase();
            }
        }
        pos = end;
    }
    pos
}

fn insert_domain_index(
    dm: &DomainMatch,
    idx: usize,
    exact: &mut DomainIndex,
    suffix: &mut DomainIndex,
    strict: &mut DomainIndex,
) {
    match dm {
        DomainMatch::Exact(name) => {
            exact.entry(lowercase_wire_key(name)).or_default().push(idx);
        }
        DomainMatch::Suffix(name) => {
            suffix
                .entry(lowercase_wire_key(name))
                .or_default()
                .push(idx);
        }
        DomainMatch::StrictSubdomain(name) => {
            strict
                .entry(lowercase_wire_key(name))
                .or_default()
                .push(idx);
        }
    }
}

fn visit_domain_indexes(
    name: &Name,
    exact: &DomainIndex,
    suffix: &DomainIndex,
    strict: &DomainIndex,
    mut visit: impl FnMut(&[usize]),
) {
    if exact.is_empty() && suffix.is_empty() && strict.is_empty() {
        return;
    }
    let mut wire_buf = [0u8; MAX_NAME_LEN];
    let len = fill_lowercase_wire(name, &mut wire_buf);
    let Some(full) = wire_buf.get(..len) else {
        return;
    };
    if let Some(indices) = exact.get(full) {
        visit(indices);
    }
    if suffix.is_empty() && strict.is_empty() {
        return;
    }
    let mut offset = 0usize;
    let mut is_first = true;
    while let Some(slice) = full.get(offset..) {
        if let Some(indices) = suffix.get(slice) {
            visit(indices);
        }
        if !is_first && let Some(indices) = strict.get(slice) {
            visit(indices);
        }
        let Some(&label_len) = slice.first() else {
            break;
        };
        if label_len == 0 {
            break;
        }
        offset = offset
            .saturating_add(1)
            .saturating_add(usize::from(label_len));
        is_first = false;
    }
}

/// Immutable, compiled policy generation safe to share across query worker threads.
#[derive(Debug)]
pub struct PolicySnapshot {
    generation: u64,
    rules: Vec<PolicyRule>,
    rule_id_index: HashMap<String, usize>,
    exact_map: DomainIndex,
    suffix_map: DomainIndex,
    strict_subdomain_map: DomainIndex,
    global_rules: Vec<usize>,
    ip_rules: Vec<usize>,
    nsip_rules: Vec<usize>,
    nsdname_exact_map: DomainIndex,
    nsdname_suffix_map: DomainIndex,
    nsdname_strict_map: DomainIndex,
    cname_exact_map: DomainIndex,
    cname_suffix_map: DomainIndex,
    cname_strict_map: DomainIndex,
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
            nsdname_exact_map: self.nsdname_exact_map.clone(),
            nsdname_suffix_map: self.nsdname_suffix_map.clone(),
            nsdname_strict_map: self.nsdname_strict_map.clone(),
            cname_exact_map: self.cname_exact_map.clone(),
            cname_suffix_map: self.cname_suffix_map.clone(),
            cname_strict_map: self.cname_strict_map.clone(),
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
        let mut exact_map: DomainIndex = HashMap::new();
        let mut suffix_map: DomainIndex = HashMap::new();
        let mut strict_subdomain_map: DomainIndex = HashMap::new();
        let mut global_rules: Vec<usize> = Vec::new();
        let mut ip_rules: Vec<usize> = Vec::new();
        let mut nsip_rules: Vec<usize> = Vec::new();
        let mut nsdname_exact_map: DomainIndex = HashMap::new();
        let mut nsdname_suffix_map: DomainIndex = HashMap::new();
        let mut nsdname_strict_map: DomainIndex = HashMap::new();
        let mut cname_exact_map: DomainIndex = HashMap::new();
        let mut cname_suffix_map: DomainIndex = HashMap::new();
        let mut cname_strict_map: DomainIndex = HashMap::new();

        for (idx, rule) in rules.iter().enumerate() {
            rule_id_index.insert(rule.id.clone(), idx);
            if let Some(ref rt) = rule.response_trigger {
                match rt {
                    ResponseTrigger::Ip(_) => ip_rules.push(idx),
                    ResponseTrigger::NsIp(_) => nsip_rules.push(idx),
                    ResponseTrigger::NsDname(dm) => insert_domain_index(
                        dm,
                        idx,
                        &mut nsdname_exact_map,
                        &mut nsdname_suffix_map,
                        &mut nsdname_strict_map,
                    ),
                    ResponseTrigger::CnameTarget(dm) => insert_domain_index(
                        dm,
                        idx,
                        &mut cname_exact_map,
                        &mut cname_suffix_map,
                        &mut cname_strict_map,
                    ),
                }
                continue;
            }
            match &rule.domain {
                Some(dm) => insert_domain_index(
                    dm,
                    idx,
                    &mut exact_map,
                    &mut suffix_map,
                    &mut strict_subdomain_map,
                ),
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
            nsdname_exact_map,
            nsdname_suffix_map,
            nsdname_strict_map,
            cname_exact_map,
            cname_suffix_map,
            cname_strict_map,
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

    fn has_nsdname_rules(&self) -> bool {
        !self.nsdname_exact_map.is_empty()
            || !self.nsdname_suffix_map.is_empty()
            || !self.nsdname_strict_map.is_empty()
    }

    fn has_cname_rules(&self) -> bool {
        !self.cname_exact_map.is_empty()
            || !self.cname_suffix_map.is_empty()
            || !self.cname_strict_map.is_empty()
    }

    /// Returns `true` when any explicit response-phase policy trigger is active in this snapshot.
    #[must_use]
    pub fn has_response_rules(&self) -> bool {
        !self.ip_rules.is_empty()
            || !self.nsip_rules.is_empty()
            || self.has_nsdname_rules()
            || self.has_cname_rules()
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

        // 3. rpz-nsdname against authority NS hostnames (indexed O(label_count), zero heap alloc).
        if self.has_nsdname_rules() {
            for rr in ctx.authorities {
                let RData::NS(ref ns_name) = rr.rdata else {
                    continue;
                };
                visit_domain_indexes(
                    ns_name,
                    &self.nsdname_exact_map,
                    &self.nsdname_suffix_map,
                    &self.nsdname_strict_map,
                    |indices| self.consider_indices(indices, &query, &mut best),
                );
            }
        }

        // 4. CNAME target matching against answer CNAME targets (indexed O(label_count), zero heap alloc).
        if self.has_cname_rules() || self.match_cname_against_domain_rules {
            for rr in ctx.answers {
                let RData::CNAME(ref target) = rr.rdata else {
                    continue;
                };
                visit_domain_indexes(
                    target,
                    &self.cname_exact_map,
                    &self.cname_suffix_map,
                    &self.cname_strict_map,
                    |indices| self.consider_indices(indices, &query, &mut best),
                );
                if self.match_cname_against_domain_rules {
                    visit_domain_indexes(
                        target,
                        &self.exact_map,
                        &self.suffix_map,
                        &self.strict_subdomain_map,
                        |indices| self.consider_indices(indices, &query, &mut best),
                    );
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

        visit_domain_indexes(
            &query.qname,
            &self.exact_map,
            &self.suffix_map,
            &self.strict_subdomain_map,
            |indices| self.consider_indices(indices, query, &mut best),
        );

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
