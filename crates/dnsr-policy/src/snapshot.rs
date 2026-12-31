//! Immutable compiled [`PolicySnapshot`] providing `O(1)` exact and `O(label_count)` suffix
//! evaluation without linear rule scans.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::Arc;

use dnsr_proto::Name;

use crate::types::{DomainMatch, PolicyAction, PolicyDecision, PolicyQuery, PolicyRule};

/// Immutable, compiled policy generation safe to share across query worker threads.
#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    generation: u64,
    rules: Vec<PolicyRule>,
    exact_map: HashMap<Name, Vec<usize>>,
    suffix_map: HashMap<Name, Vec<usize>>,
    global_rules: Vec<usize>,
}

impl PolicySnapshot {
    /// Creates an empty `PolicySnapshot` at `generation` that defaults to `Allow`.
    #[must_use]
    pub fn empty(generation: u64) -> Arc<Self> {
        Self::compile(generation, Vec::new())
    }

    /// Compiles `rules` into indexed exact, suffix, and global lookup tables.
    #[must_use]
    pub fn compile(generation: u64, rules: Vec<PolicyRule>) -> Arc<Self> {
        let mut exact_map: HashMap<Name, Vec<usize>> = HashMap::new();
        let mut suffix_map: HashMap<Name, Vec<usize>> = HashMap::new();
        let mut global_rules: Vec<usize> = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            match &rule.domain {
                Some(DomainMatch::Exact(name)) => {
                    exact_map.entry(name.clone()).or_default().push(idx);
                }
                Some(DomainMatch::Suffix(name)) => {
                    suffix_map.entry(name.clone()).or_default().push(idx);
                }
                None => {
                    global_rules.push(idx);
                }
            }
        }

        Arc::new(Self {
            generation,
            rules,
            exact_map,
            suffix_map,
            global_rules,
        })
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
        let mut best: Option<(u32, bool, Reverse<usize>, &PolicyRule)> = None;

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

        if !self.global_rules.is_empty() {
            self.consider_indices(&self.global_rules, query, &mut best);
        }

        match best {
            Some((_, _, _, rule)) => {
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
        best: &mut Option<(u32, bool, Reverse<usize>, &'a PolicyRule)>,
    ) {
        for &idx in indices {
            let Some(rule) = self.rules.get(idx) else {
                continue;
            };
            if !matches_scope(rule, query) {
                continue;
            }
            let rank = (rule.priority, rule.is_exception, Reverse(idx));
            let replace = match best {
                Some((bp, be, bi, _)) => rank > (*bp, *be, *bi),
                None => true,
            };
            if replace {
                *best = Some((rank.0, rank.1, rank.2, rule));
            }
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
