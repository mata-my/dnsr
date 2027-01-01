//! Flat-arena compressed IPv4/IPv6 Patricia trie for first-match CIDR selection.
//!
//! Preserves exact first-match rule precedence across arbitrary overlapping prefixes, `/0`
//! catch-alls, unconstrained rules, and secondary predicates while performing zero heap
//! allocations on lookup.

use std::net::IpAddr;

use crate::views::IpNet;

const NONE: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
struct TrieNode<P: Copy> {
    prefix: P,
    prefix_len: u8,
    left: u32,
    right: u32,
    rules_start: u32,
    rules_len: u32,
    subtree_min_rule: u32,
}

#[derive(Debug, Clone)]
struct FamilyTrie<P: Copy> {
    root: u32,
    nodes: Vec<TrieNode<P>>,
    rule_indices: Vec<u32>,
}

impl<P: Copy> Default for FamilyTrie<P> {
    fn default() -> Self {
        Self {
            root: NONE,
            nodes: Vec::new(),
            rule_indices: Vec::new(),
        }
    }
}

trait PrefixBits:
    Copy + Eq + std::ops::BitXor<Output = Self> + std::ops::BitAnd<Output = Self>
{
    const BITS: u8;

    fn mask(prefix_len: u8) -> Self;
    fn bit_at(self, idx: u8) -> u8;
    fn common_prefix_len(a: Self, a_len: u8, b: Self, b_len: u8) -> u8;
}

impl PrefixBits for u32 {
    const BITS: u8 = 32;

    #[inline]
    fn mask(prefix_len: u8) -> Self {
        if prefix_len == 0 {
            0
        } else if prefix_len >= 32 {
            Self::MAX
        } else {
            Self::MAX << (32 - prefix_len)
        }
    }

    #[inline]
    fn bit_at(self, idx: u8) -> u8 {
        ((self >> (31 - idx)) & 1) as u8
    }

    #[inline]
    fn common_prefix_len(a: Self, a_len: u8, b: Self, b_len: u8) -> u8 {
        let max_len = a_len.min(b_len);
        let diff = (a ^ b) & Self::mask(max_len);
        if diff == 0 {
            max_len
        } else {
            (diff.leading_zeros() as u8).min(max_len)
        }
    }
}

impl PrefixBits for u128 {
    const BITS: u8 = 128;

    #[inline]
    fn mask(prefix_len: u8) -> Self {
        if prefix_len == 0 {
            0
        } else if prefix_len >= 128 {
            Self::MAX
        } else {
            Self::MAX << (128 - prefix_len)
        }
    }

    #[inline]
    fn bit_at(self, idx: u8) -> u8 {
        ((self >> (127 - idx)) & 1) as u8
    }

    #[inline]
    fn common_prefix_len(a: Self, a_len: u8, b: Self, b_len: u8) -> u8 {
        let max_len = a_len.min(b_len);
        let diff = (a ^ b) & Self::mask(max_len);
        if diff == 0 {
            max_len
        } else {
            (diff.leading_zeros() as u8).min(max_len)
        }
    }
}

impl<P: PrefixBits> FamilyTrie<P> {
    #[inline]
    fn find_first_match(&self, addr: P, best: &mut u32, predicate: &mut impl FnMut(u32) -> bool) {
        let mut curr = self.root;
        while curr != NONE {
            let Some(node) = self.nodes.get(curr as usize) else {
                break;
            };
            if node.subtree_min_rule >= *best {
                break;
            }
            if node.prefix_len > 0 && (addr & P::mask(node.prefix_len)) != node.prefix {
                break;
            }
            if node.rules_len > 0 {
                let start = node.rules_start as usize;
                let end = start.saturating_add(node.rules_len as usize);
                if let Some(rules) = self.rule_indices.get(start..end) {
                    for &rule in rules {
                        if rule >= *best {
                            break;
                        }
                        if predicate(rule) {
                            *best = rule;
                            break;
                        }
                    }
                }
            }
            if node.prefix_len >= P::BITS {
                break;
            }
            curr = if addr.bit_at(node.prefix_len) == 0 {
                node.left
            } else {
                node.right
            };
        }
    }
}

struct FamilyTrieBuilder<P: PrefixBits> {
    root: u32,
    nodes: Vec<TrieNode<P>>,
    node_rules: Vec<Vec<(u32, bool)>>,
}

impl<P: PrefixBits> Default for FamilyTrieBuilder<P> {
    fn default() -> Self {
        Self {
            root: NONE,
            nodes: Vec::new(),
            node_rules: Vec::new(),
        }
    }
}

impl<P: PrefixBits> FamilyTrieBuilder<P> {
    fn alloc_node(&mut self, prefix: P, prefix_len: u8, left: u32, right: u32) -> Option<u32> {
        let idx = u32::try_from(self.nodes.len()).ok()?;
        if idx == NONE {
            return None;
        }
        self.nodes.push(TrieNode {
            prefix,
            prefix_len,
            left,
            right,
            rules_start: 0,
            rules_len: 0,
            subtree_min_rule: NONE,
        });
        self.node_rules.push(Vec::new());
        Some(idx)
    }

    fn push_rule(&mut self, node_idx: u32, rule_idx: u32, is_unconditional: bool) {
        if let Some(rules) = self.node_rules.get_mut(node_idx as usize) {
            rules.push((rule_idx, is_unconditional));
        }
    }

    fn insert(&mut self, raw_prefix: P, prefix_len: u8, rule_idx: u32, is_unconditional: bool) {
        if rule_idx == NONE {
            return;
        }
        let prefix = raw_prefix & P::mask(prefix_len);
        if self.root == NONE {
            if let Some(idx) = self.alloc_node(prefix, prefix_len, NONE, NONE) {
                self.root = idx;
                self.push_rule(idx, rule_idx, is_unconditional);
            }
            return;
        }

        let mut parent: u32 = NONE;
        let mut parent_is_right = false;
        let mut curr = self.root;

        loop {
            let Some(node) = self.nodes.get(curr as usize).copied() else {
                return;
            };
            let lcp = P::common_prefix_len(node.prefix, node.prefix_len, prefix, prefix_len);

            if lcp == node.prefix_len && lcp == prefix_len {
                self.push_rule(curr, rule_idx, is_unconditional);
                return;
            }

            if lcp == node.prefix_len && prefix_len > node.prefix_len {
                let is_right = prefix.bit_at(node.prefix_len) == 1;
                let child = if is_right { node.right } else { node.left };
                if child == NONE {
                    if let Some(leaf) = self.alloc_node(prefix, prefix_len, NONE, NONE) {
                        self.push_rule(leaf, rule_idx, is_unconditional);
                        if let Some(curr_mut) = self.nodes.get_mut(curr as usize) {
                            if is_right {
                                curr_mut.right = leaf;
                            } else {
                                curr_mut.left = leaf;
                            }
                        }
                    }
                    return;
                }
                parent = curr;
                parent_is_right = is_right;
                curr = child;
                continue;
            }

            if lcp == prefix_len && node.prefix_len > prefix_len {
                let curr_is_right = node.prefix.bit_at(prefix_len) == 1;
                let (left, right) = if curr_is_right {
                    (NONE, curr)
                } else {
                    (curr, NONE)
                };
                if let Some(new_parent) = self.alloc_node(prefix, prefix_len, left, right) {
                    self.push_rule(new_parent, rule_idx, is_unconditional);
                    self.replace_link(parent, parent_is_right, new_parent);
                }
                return;
            }

            // Diverged at bit `lcp`: insert an internal split node with no rules of its own.
            let split_prefix = prefix & P::mask(lcp);
            let curr_is_right = node.prefix.bit_at(lcp) == 1;
            let Some(leaf) = self.alloc_node(prefix, prefix_len, NONE, NONE) else {
                return;
            };
            self.push_rule(leaf, rule_idx, is_unconditional);
            let (left, right) = if curr_is_right {
                (leaf, curr)
            } else {
                (curr, leaf)
            };
            if let Some(split) = self.alloc_node(split_prefix, lcp, left, right) {
                self.replace_link(parent, parent_is_right, split);
            }
            return;
        }
    }

    fn replace_link(&mut self, parent: u32, is_right: bool, new_child: u32) {
        if parent == NONE {
            self.root = new_child;
        } else if let Some(p) = self.nodes.get_mut(parent as usize) {
            if is_right {
                p.right = new_child;
            } else {
                p.left = new_child;
            }
        }
    }

    fn build(mut self) -> FamilyTrie<P> {
        let mut rule_indices = Vec::new();
        for (node, raw_rules) in self.nodes.iter_mut().zip(self.node_rules.iter_mut()) {
            if raw_rules.is_empty() {
                continue;
            }
            raw_rules.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
            raw_rules.dedup_by(|a, b| {
                if a.0 == b.0 {
                    b.1 |= a.1;
                    true
                } else {
                    false
                }
            });
            let Ok(start) = u32::try_from(rule_indices.len()) else {
                continue;
            };
            let mut added = 0u32;
            for &(rule_idx, is_unconditional) in raw_rules.iter() {
                rule_indices.push(rule_idx);
                added = added.saturating_add(1);
                if is_unconditional {
                    break;
                }
            }
            node.rules_start = start;
            node.rules_len = added;
        }

        // Iterative post-order pass computing `subtree_min_rule` without recursion.
        if self.root != NONE {
            let mut stack: Vec<(u32, bool)> = Vec::with_capacity(64);
            stack.push((self.root, false));
            while let Some((idx, expanded)) = stack.pop() {
                let Some(node) = self.nodes.get(idx as usize).copied() else {
                    continue;
                };
                if !expanded {
                    stack.push((idx, true));
                    if node.right != NONE {
                        stack.push((node.right, false));
                    }
                    if node.left != NONE {
                        stack.push((node.left, false));
                    }
                } else {
                    let mut min_rule = if node.rules_len > 0 {
                        rule_indices
                            .get(node.rules_start as usize)
                            .copied()
                            .unwrap_or(NONE)
                    } else {
                        NONE
                    };
                    if node.left != NONE
                        && let Some(left) = self.nodes.get(node.left as usize)
                    {
                        min_rule = min_rule.min(left.subtree_min_rule);
                    }
                    if node.right != NONE
                        && let Some(right) = self.nodes.get(node.right as usize)
                    {
                        min_rule = min_rule.min(right.subtree_min_rule);
                    }
                    if let Some(node_mut) = self.nodes.get_mut(idx as usize) {
                        node_mut.subtree_min_rule = min_rule;
                    }
                }
            }
        }

        FamilyTrie {
            root: self.root,
            nodes: self.nodes,
            rule_indices,
        }
    }
}

/// Builder for a flat-arena compressed IPv4/IPv6 [`CidrIndex`].
#[derive(Default)]
pub struct CidrIndexBuilder {
    v4: FamilyTrieBuilder<u32>,
    v6: FamilyTrieBuilder<u128>,
    unconstrained: Vec<(u32, bool)>,
}

impl CidrIndexBuilder {
    /// Creates an empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a CIDR prefix bound to `rule_idx`.
    ///
    /// When `is_unconditional` is `true`, no secondary predicate can reject `rule_idx`, so later
    /// rules attached to the exact same prefix are pruned during finalization.
    pub fn insert(&mut self, net: IpNet, rule_idx: u32, is_unconditional: bool) {
        match net {
            IpNet::V4 { addr, prefix } => {
                self.v4.insert(
                    u32::from_be_bytes(addr.octets()),
                    prefix,
                    rule_idx,
                    is_unconditional,
                );
            }
            IpNet::V6 { addr, prefix } => {
                self.v6.insert(
                    u128::from_be_bytes(addr.octets()),
                    prefix,
                    rule_idx,
                    is_unconditional,
                );
            }
        }
    }

    /// Inserts a rule that places no client-CIDR constraint (matches every IPv4 and IPv6 address).
    pub fn insert_unconstrained(&mut self, rule_idx: u32, is_unconditional: bool) {
        if rule_idx != NONE {
            self.unconstrained.push((rule_idx, is_unconditional));
        }
    }

    /// Finalizes the flat-arena [`CidrIndex`].
    #[must_use]
    pub fn build(mut self) -> CidrIndex {
        self.unconstrained
            .sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        self.unconstrained.dedup_by(|a, b| {
            if a.0 == b.0 {
                b.1 |= a.1;
                true
            } else {
                false
            }
        });
        let mut unconstrained_rules = Vec::with_capacity(self.unconstrained.len());
        for (rule_idx, is_unconditional) in self.unconstrained {
            unconstrained_rules.push(rule_idx);
            if is_unconditional {
                break;
            }
        }
        CidrIndex {
            v4: self.v4.build(),
            v6: self.v6.build(),
            unconstrained_rules,
        }
    }
}

/// Flat-arena compressed IPv4/IPv6 Patricia trie preserving exact first-match rule precedence
/// with zero heap allocations on lookup.
#[derive(Debug, Clone, Default)]
pub struct CidrIndex {
    v4: FamilyTrie<u32>,
    v6: FamilyTrie<u128>,
    unconstrained_rules: Vec<u32>,
}

impl CidrIndex {
    /// Returns a new [`CidrIndexBuilder`].
    #[must_use]
    pub fn builder() -> CidrIndexBuilder {
        CidrIndexBuilder::new()
    }

    /// Returns `true` when the index contains no CIDR or unconstrained entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4.root == NONE && self.v6.root == NONE && self.unconstrained_rules.is_empty()
    }

    /// Returns the lowest rule index matching `ip` and satisfying `predicate`, or `None`.
    ///
    /// Guarantees identical semantics to scanning rules in ascending index order across arbitrary
    /// overlapping CIDRs, `/0` catch-alls, unconstrained rules, and secondary predicates.
    #[must_use]
    pub fn find_first_match(
        &self,
        ip: IpAddr,
        mut predicate: impl FnMut(u32) -> bool,
    ) -> Option<u32> {
        let mut best = NONE;
        for &rule in &self.unconstrained_rules {
            if rule >= best {
                break;
            }
            if predicate(rule) {
                best = rule;
                break;
            }
        }
        match ip {
            IpAddr::V4(v4) => {
                if self.v4.root != NONE {
                    self.v4.find_first_match(
                        u32::from_be_bytes(v4.octets()),
                        &mut best,
                        &mut predicate,
                    );
                }
            }
            IpAddr::V6(v6) => {
                if self.v6.root != NONE {
                    self.v6.find_first_match(
                        u128::from_be_bytes(v6.octets()),
                        &mut best,
                        &mut predicate,
                    );
                }
            }
        }
        (best != NONE).then_some(best)
    }
}
