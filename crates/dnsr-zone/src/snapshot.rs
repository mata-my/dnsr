//! Immutable compiled zone snapshot with canonical lookup, RFC 4592 wildcards, and RFC 9471 glue.

use std::collections::BTreeSet;
use std::sync::Arc;

use dnsr_proto::{
    MAX_NAME_LEN, Name, NameRef, Nsec3Param, RData, RecordClass, RecordType, ResourceRecord, Serial,
};

use crate::error::ZoneError;
use crate::generation::ZoneGeneration;
use crate::rrset::{Rrset, TtlPolicy};
use crate::text_codec::decode_base32hex;

/// One domain-name node inside a [`ZoneSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneNode {
    /// Owner domain name.
    pub owner: Name,
    /// `true` when this node exists solely as an ancestor of deeper records (no RRsets of its own).
    pub is_empty_non_terminal: bool,
    /// `true` when this node is a delegation cut strictly below the zone apex owning `NS`.
    pub is_delegation: bool,
    /// RRsets owned by this node, sorted by `(rclass, rtype)`.
    pub rrsets: Vec<Rrset>,
}

impl ZoneNode {
    /// Finds the RRset with record type `rtype`, if present at this node.
    #[must_use]
    pub fn rrset(&self, rtype: RecordType) -> Option<&Rrset> {
        self.rrsets.iter().find(|rrset| rrset.rtype() == rtype)
    }

    /// Extracts an `RRSIG` RRset covering `type_covered` from this node, if any signatures match.
    #[must_use]
    pub fn rrsig_for(&self, type_covered: RecordType) -> Option<Rrset> {
        let sig_rrset = self.rrset(RecordType::RRSIG)?;
        let mut collected: Option<Rrset> = None;
        for data in sig_rrset.rdata() {
            if let RData::RRSIG(sig) = data
                && sig.type_covered == type_covered
            {
                let rr = ResourceRecord::new(
                    self.owner.clone(),
                    sig_rrset.rclass(),
                    sig_rrset.ttl(),
                    data.clone(),
                );
                if let Some(existing) = collected.as_mut() {
                    let _ = existing.push(rr, TtlPolicy::NormalizeLowest);
                } else {
                    collected = Some(Rrset::new(rr));
                }
            }
        }
        collected
    }
}

/// Referral payload returned when a query hits or descends beneath a delegation zone cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationReferral {
    /// Delegation zone cut owner domain name.
    pub zone_cut: Name,
    /// Delegation `NS` RRset.
    pub ns: Rrset,
    /// Optional `DS` RRset present at the zone cut.
    pub ds: Option<Rrset>,
    /// Deduplicated in-domain and sibling glue `A`/`AAAA` RRsets (RFC 9471 section 3).
    pub glue: Vec<Rrset>,
}

/// Outcome of an authoritative lookup against a [`ZoneSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupOutcome {
    /// Exact owner and type match (or authoritative `DS` at a zone cut per RFC 4035 section 3.1.4.1).
    Exact {
        /// Matching RRset.
        rrset: Rrset,
        /// Covering `RRSIG` RRset, if signed.
        rrsig: Option<Rrset>,
    },
    /// Exact owner holds a `CNAME` instead of the queried type.
    Cname {
        /// Owner name holding the `CNAME`.
        owner: Name,
        /// `CNAME` RRset.
        rrset: Rrset,
        /// Covering `RRSIG` RRset for `CNAME`, if signed.
        rrsig: Option<Rrset>,
    },
    /// Owner exists (including empty non-terminals) but lacks the queried type.
    NoData {
        /// Queried owner name.
        owner: Name,
        /// Zone apex `SOA` RRset for negative caching.
        soa: Rrset,
        /// Closest existing encloser name.
        closest_encloser: Name,
    },
    /// Synthesized match from a wildcard owner (RFC 4592 section 2.2).
    Wildcard {
        /// Wildcard source of synthesis (`*.<closest_encloser>`).
        source_of_synthesis: Name,
        /// Synthesized RRset with owner rewritten to `qname`.
        synthesized: Rrset,
        /// Covering `RRSIG` RRset with owner rewritten to `qname`, if signed.
        rrsig: Option<Rrset>,
    },
    /// Synthesized `CNAME` match from a wildcard owner (RFC 4592 section 2.2).
    WildcardCname {
        /// Wildcard source of synthesis (`*.<closest_encloser>`).
        source_of_synthesis: Name,
        /// Synthesized `CNAME` RRset with owner rewritten to `qname`.
        synthesized: Rrset,
        /// Covering `RRSIG` RRset with owner rewritten to `qname`, if signed.
        rrsig: Option<Rrset>,
    },
    /// Wildcard matched (or is an ENT such as `sub.*.example.`) but lacks the queried type.
    WildcardNoData {
        /// Wildcard source of synthesis (`*.<closest_encloser>`).
        source_of_synthesis: Name,
        /// Zone apex `SOA` RRset for negative caching.
        soa: Rrset,
    },
    /// Referral to a child zone delegation cut with optional `DS` and RFC 9471 glue.
    Delegation(DelegationReferral),
    /// Query lies strictly beneath an ancestor `DNAME` owner (RFC 6672).
    Dname {
        /// Owner name holding the `DNAME`.
        owner: Name,
        /// `DNAME` RRset.
        rrset: Rrset,
        /// Covering `RRSIG` RRset for `DNAME`, if signed.
        rrsig: Option<Rrset>,
    },
    /// Name does not exist in the zone and no wildcard applies.
    NxDomain {
        /// Zone apex `SOA` RRset for negative caching.
        soa: Rrset,
        /// Longest existing ancestor domain name (including empty non-terminals).
        closest_encloser: Name,
    },
    /// Query name falls outside the zone apex origin.
    OutOfZone,
}

/// Immutable, thread-safe authoritative zone snapshot backed by canonical RFC 4034 node order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneSnapshot {
    origin: Name,
    class: RecordClass,
    generation: ZoneGeneration,
    soa: Rrset,
    nodes: Vec<ZoneNode>,
    nsec_indices: Vec<usize>,
    nsec3_indices: Vec<([u8; 20], usize)>,
    rrset_count: usize,
}

fn decode_nsec3_node_hash(origin: &Name, owner: &Name) -> Option<[u8; 20]> {
    if owner.label_count() != origin.label_count().saturating_add(1)
        || !owner.as_name_ref().is_subdomain_of(origin.as_name_ref())
    {
        return None;
    }
    let first = owner.as_name_ref().labels().next()?;
    let label = core::str::from_utf8(first.as_bytes()).ok()?;
    let bytes = decode_base32hex(label).ok()?;
    <[u8; 20]>::try_from(bytes.as_slice()).ok()
}

impl ZoneSnapshot {
    pub(crate) fn new(
        origin: Name,
        class: RecordClass,
        generation: ZoneGeneration,
        soa: Rrset,
        nodes: Vec<ZoneNode>,
        rrset_count: usize,
    ) -> Self {
        let nsec_indices = nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, node)| node.rrset(RecordType::NSEC).map(|_| idx))
            .collect();
        let mut nsec3_indices: Vec<([u8; 20], usize)> = nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, node)| {
                node.rrset(RecordType::NSEC3)?;
                let digest = decode_nsec3_node_hash(&origin, &node.owner)?;
                Some((digest, idx))
            })
            .collect();
        nsec3_indices.sort_by_key(|a| a.0);
        Self {
            origin,
            class,
            generation,
            soa,
            nodes,
            nsec_indices,
            nsec3_indices,
            rrset_count,
        }
    }

    /// Returns the zone apex origin name.
    #[must_use]
    pub const fn origin(&self) -> &Name {
        &self.origin
    }

    /// Returns the zone record class.
    #[must_use]
    pub const fn class(&self) -> RecordClass {
        self.class
    }

    /// Returns the snapshot publication generation.
    #[must_use]
    pub const fn generation(&self) -> ZoneGeneration {
        self.generation
    }

    /// Returns the apex `SOA` RRset.
    #[must_use]
    pub const fn soa(&self) -> &Rrset {
        &self.soa
    }

    /// Rebuilds this snapshot with the apex `SOA` serial replaced by `new_serial` and generation
    /// metadata set to `new_generation`, preserving all other records and `NSEC` indices.
    pub fn with_soa_serial(
        &self,
        new_serial: Serial,
        new_generation: ZoneGeneration,
    ) -> Result<Arc<Self>, ZoneError> {
        let Some(RData::SOA(orig_soa)) = self.soa.rdata().first() else {
            return Err(ZoneError::InvalidGeneration);
        };
        let mut updated_soa = orig_soa.clone();
        updated_soa.serial = new_serial;
        let new_soa_rrset = Rrset::new(ResourceRecord::new(
            self.origin.clone(),
            self.class,
            self.soa.ttl(),
            RData::SOA(updated_soa),
        ));

        let mut nodes = self.nodes.clone();
        let mut updated_apex = false;
        if let Ok(idx) =
            nodes.binary_search_by(|node| node.owner.as_name_ref().cmp(&self.origin.as_name_ref()))
            && let Some(apex_node) = nodes.get_mut(idx)
            && let Some(rrset_slot) = apex_node
                .rrsets
                .iter_mut()
                .find(|rs| rs.rtype() == RecordType::SOA && rs.rclass() == self.class)
        {
            *rrset_slot = new_soa_rrset.clone();
            updated_apex = true;
        }
        if !updated_apex {
            return Err(ZoneError::InvalidGeneration);
        }

        Ok(Arc::new(Self {
            origin: self.origin.clone(),
            class: self.class,
            generation: new_generation,
            soa: new_soa_rrset,
            nodes,
            nsec_indices: self.nsec_indices.clone(),
            nsec3_indices: self.nsec3_indices.clone(),
            rrset_count: self.rrset_count,
        }))
    }

    /// Returns the total number of nodes (including empty non-terminals).
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the total number of RRsets across all nodes.
    #[must_use]
    pub const fn rrset_count(&self) -> usize {
        self.rrset_count
    }

    /// Returns all nodes in canonical RFC 4034 section 6.1 owner order.
    #[must_use]
    pub fn nodes(&self) -> &[ZoneNode] {
        &self.nodes
    }

    /// Looks up a node by owner name in `O(log N)` using canonical binary search.
    #[must_use]
    pub fn find_node(&self, owner: &Name) -> Option<&ZoneNode> {
        self.find_node_ref(owner.as_name_ref())
    }

    /// Zero-allocation exact-hit lookup for borrowed `qname`.
    ///
    /// Returns `Some(rrset)` only when `qname` lies inside the zone, no strict ancestor of `qname`
    /// is a delegation cut or `DNAME` owner (RFC 6672), `qname` itself is not a delegation cut
    /// (unless `qtype == RecordType::DS`), and the exact node owns `qtype` directly (no `CNAME`
    /// substitution).
    #[must_use]
    pub fn lookup_exact_borrowed(&self, qname: NameRef<'_>, qtype: RecordType) -> Option<&Rrset> {
        let origin_ref = self.origin.as_name_ref();
        if !qname.is_subdomain_of(origin_ref) {
            return None;
        }

        // Check strict ancestors to never bypass a delegation cut or RFC 6672 DNAME above qname.
        if qname != origin_ref {
            let mut cursor = qname.parent();
            while let Some(anc) = cursor {
                if let Some(node) = self.find_node_ref(anc) {
                    if anc != origin_ref && node.is_delegation {
                        return None;
                    }
                    if node.rrset(RecordType::DNAME).is_some() {
                        return None;
                    }
                }
                if anc == origin_ref {
                    break;
                }
                cursor = anc.parent();
            }
        }

        let node = self.find_node_ref(qname)?;
        if node.is_empty_non_terminal {
            return None;
        }
        if qname != origin_ref && node.is_delegation && qtype != RecordType::DS {
            return None;
        }
        if qtype != RecordType::CNAME
            && qtype != RecordType::RRSIG
            && node.rrset(RecordType::CNAME).is_some()
        {
            return None;
        }
        node.rrset(qtype)
    }

    fn find_node_ref(&self, owner: NameRef<'_>) -> Option<&ZoneNode> {
        let idx = self
            .nodes
            .binary_search_by(|node| node.owner.as_name_ref().cmp(&owner))
            .ok()?;
        self.nodes.get(idx)
    }

    /// Extracts an `RRSIG` RRset covering `covered` at `owner`, if present.
    #[must_use]
    pub fn rrsig_for_type(&self, owner: &Name, covered: RecordType) -> Option<Rrset> {
        self.find_node(owner)?.rrsig_for(covered)
    }

    /// Returns the exact owner `NSEC` RRset and its covering `RRSIG(NSEC)` RRset, if present.
    #[must_use]
    pub fn nsec_with_sig(&self, owner: &Name) -> Option<(Rrset, Option<Rrset>)> {
        let node = self.find_node(owner)?;
        let nsec = node.rrset(RecordType::NSEC)?.clone();
        let sig = node.rrsig_for(RecordType::NSEC);
        Some((nsec, sig))
    }

    /// Returns the zone apex `NSEC3PARAM` parameters when signed with `NSEC3`.
    #[must_use]
    pub fn nsec3_param(&self) -> Option<&Nsec3Param> {
        let apex = self.find_node(&self.origin)?;
        let rrset = apex.rrset(RecordType::NSEC3PARAM)?;
        match rrset.rdata().first()? {
            RData::NSEC3PARAM(p) => Some(p),
            _ => None,
        }
    }

    /// Returns the `NSEC3` RRset and its covering `RRSIG(NSEC3)` matching exact 20-byte
    /// `target_hash` using `O(log M)` binary search over sorted `nsec3_indices`.
    #[must_use]
    pub fn nsec3_by_hash(&self, target_hash: &[u8; 20]) -> Option<(Rrset, Option<Rrset>)> {
        let idx = self
            .nsec3_indices
            .binary_search_by(|(h, _)| h.cmp(target_hash))
            .ok()?;
        let &(_, node_idx) = self.nsec3_indices.get(idx)?;
        let node = self.nodes.get(node_idx)?;
        let nsec3 = node.rrset(RecordType::NSEC3)?.clone();
        let sig = node.rrsig_for(RecordType::NSEC3);
        Some((nsec3, sig))
    }

    /// Finds the canonical `NSEC3` RRset whose circular `(owner_hash, next_hash)` interval
    /// strictly covers `target_hash` per RFC 5155 section 7.1 using `O(log M)` binary search.
    #[must_use]
    pub fn covering_nsec3_with_sig(
        &self,
        target_hash: &[u8; 20],
    ) -> Option<(Rrset, Option<Rrset>)> {
        if self.nsec3_indices.is_empty() {
            return None;
        }
        let pos = self.nsec3_indices.partition_point(|(h, _)| h < target_hash);
        let candidate_pos = if pos == 0 {
            self.nsec3_indices.len().checked_sub(1)?
        } else {
            pos.checked_sub(1)?
        };
        let (owner_hash, node_idx) = self.nsec3_indices.get(candidate_pos)?;
        let node = self.nodes.get(*node_idx)?;
        let nsec3 = node.rrset(RecordType::NSEC3)?;
        let RData::NSEC3(n3) = nsec3.rdata().first()? else {
            return None;
        };
        let next_hash = n3.next_hashed_owner_name.as_ref();
        let covers = if owner_hash.as_slice() == next_hash {
            target_hash.as_slice() != owner_hash.as_slice()
        } else if owner_hash.as_slice() < next_hash {
            target_hash.as_slice() > owner_hash.as_slice() && target_hash.as_slice() < next_hash
        } else {
            target_hash.as_slice() > owner_hash.as_slice() || target_hash.as_slice() < next_hash
        };
        if covers {
            Some((nsec3.clone(), node.rrsig_for(RecordType::NSEC3)))
        } else {
            None
        }
    }

    /// Finds the canonical `NSEC` RRset whose `(owner, next_domain_name)` interval strictly covers
    /// `target` per RFC 4034 section 6.1 using `O(log M)` binary search over precomputed
    /// `nsec_indices`, handling zone-end wrap-around and skipping nodes without `NSEC`.
    #[must_use]
    pub fn covering_nsec_with_sig(&self, target: &Name) -> Option<(Rrset, Option<Rrset>)> {
        let target_ref = target.as_name_ref();
        if !target_ref.is_subdomain_of(self.origin.as_name_ref()) || self.nsec_indices.is_empty() {
            return None;
        }
        let pos = self.nsec_indices.partition_point(|&node_idx| {
            self.nodes
                .get(node_idx)
                .is_some_and(|node| node.owner.as_name_ref() < target_ref)
        });
        let candidate_pos = if pos == 0 {
            self.nsec_indices.len().checked_sub(1)?
        } else {
            pos.checked_sub(1)?
        };
        let &node_idx = self.nsec_indices.get(candidate_pos)?;
        let node = self.nodes.get(node_idx)?;
        let nsec = node.rrset(RecordType::NSEC)?;
        let RData::NSEC(nsec_data) = nsec.rdata().first()? else {
            return None;
        };
        let owner_ref = node.owner.as_name_ref();
        let next_ref = nsec_data.next_domain_name.as_name_ref();
        let covers = if owner_ref < next_ref {
            owner_ref < target_ref && target_ref < next_ref
        } else {
            // Zone-end wrap-around (including single-node zones where owner == next).
            target_ref > owner_ref || target_ref < next_ref
        };
        if covers {
            Some((nsec.clone(), node.rrsig_for(RecordType::NSEC)))
        } else {
            None
        }
    }

    /// Returns the longest existing ancestor node name (including empty non-terminals) for `qname`,
    /// defaulting to the zone apex `origin`.
    #[must_use]
    pub fn closest_encloser(&self, qname: &Name) -> Name {
        let origin_ref = self.origin.as_name_ref();
        let mut cursor = Some(qname.as_name_ref());
        while let Some(name) = cursor {
            if self.find_node_ref(name).is_some() {
                return name.to_owned_name();
            }
            if name == origin_ref {
                break;
            }
            cursor = name.parent();
        }
        self.origin.clone()
    }

    /// Performs an authoritative lookup for `(qname, qtype)` applying RFC 1034 section 4.3.2,
    /// RFC 4035 section 3.1.4.1, RFC 4592 section 2.2, RFC 6672, and RFC 9471 section 3.
    #[must_use]
    pub fn lookup(&self, qname: &Name, qtype: RecordType) -> LookupOutcome {
        let origin_ref = self.origin.as_name_ref();
        let qname_ref = qname.as_name_ref();
        if !qname_ref.is_subdomain_of(origin_ref) {
            return LookupOutcome::OutOfZone;
        }

        // Collect ancestor chain from origin down to qname (inclusive).
        let mut ancestors: Vec<NameRef<'_>> = Vec::new();
        let mut cursor = Some(qname_ref);
        while let Some(name) = cursor {
            ancestors.push(name);
            if name == origin_ref {
                break;
            }
            cursor = name.parent();
        }
        ancestors.reverse();

        // Walk top-down to catch zone cuts and ancestor DNAMEs before exact/wildcard checks.
        for &ancestor in &ancestors {
            let Some(node) = self.find_node_ref(ancestor) else {
                continue;
            };
            if ancestor != origin_ref && node.is_delegation {
                if ancestor == qname_ref && qtype == RecordType::DS {
                    return match node.rrset(RecordType::DS) {
                        Some(ds) => LookupOutcome::Exact {
                            rrset: ds.clone(),
                            rrsig: node.rrsig_for(RecordType::DS),
                        },
                        None => LookupOutcome::NoData {
                            owner: qname.clone(),
                            soa: self.soa.clone(),
                            closest_encloser: qname.clone(),
                        },
                    };
                }
                if let Some(referral) = self.build_referral(node) {
                    return LookupOutcome::Delegation(referral);
                }
            }
            if ancestor != qname_ref
                && let Some(dname) = node.rrset(RecordType::DNAME)
            {
                return LookupOutcome::Dname {
                    owner: node.owner.clone(),
                    rrset: dname.clone(),
                    rrsig: node.rrsig_for(RecordType::DNAME),
                };
            }
        }

        // Exact node lookup (including empty non-terminals and literal wildcard queries).
        if let Some(node) = self.find_node_ref(qname_ref) {
            if node.is_empty_non_terminal {
                return LookupOutcome::NoData {
                    owner: qname.clone(),
                    soa: self.soa.clone(),
                    closest_encloser: qname.clone(),
                };
            }
            if qtype != RecordType::CNAME
                && qtype != RecordType::RRSIG
                && let Some(cname) = node.rrset(RecordType::CNAME)
            {
                return LookupOutcome::Cname {
                    owner: node.owner.clone(),
                    rrset: cname.clone(),
                    rrsig: node.rrsig_for(RecordType::CNAME),
                };
            }
            if let Some(rrset) = node.rrset(qtype) {
                let rrsig = if qtype == RecordType::RRSIG {
                    None
                } else {
                    node.rrsig_for(qtype)
                };
                return LookupOutcome::Exact {
                    rrset: rrset.clone(),
                    rrsig,
                };
            }
            return LookupOutcome::NoData {
                owner: qname.clone(),
                soa: self.soa.clone(),
                closest_encloser: qname.clone(),
            };
        }

        // Missing exact match: locate closest existing encloser (including ENTs).
        let closest_encloser = ancestors
            .iter()
            .rev()
            .skip(1)
            .find_map(|&anc| self.find_node_ref(anc).map(|n| n.owner.clone()))
            .unwrap_or_else(|| self.origin.clone());

        let Some(wildcard) = make_wildcard_name(&closest_encloser) else {
            return LookupOutcome::NxDomain {
                soa: self.soa.clone(),
                closest_encloser,
            };
        };

        if let Some(wc_node) = self.find_node(&wildcard) {
            if wc_node.is_empty_non_terminal {
                return LookupOutcome::WildcardNoData {
                    source_of_synthesis: wildcard,
                    soa: self.soa.clone(),
                };
            }
            if qtype != RecordType::CNAME
                && qtype != RecordType::RRSIG
                && let Some(cname) = wc_node.rrset(RecordType::CNAME)
            {
                return LookupOutcome::WildcardCname {
                    source_of_synthesis: wildcard,
                    synthesized: synthesize_rrset(cname, qname),
                    rrsig: wc_node
                        .rrsig_for(RecordType::CNAME)
                        .map(|sig| synthesize_rrset(&sig, qname)),
                };
            }
            if let Some(rrset) = wc_node.rrset(qtype) {
                let rrsig = if qtype == RecordType::RRSIG {
                    None
                } else {
                    wc_node
                        .rrsig_for(qtype)
                        .map(|sig| synthesize_rrset(&sig, qname))
                };
                return LookupOutcome::Wildcard {
                    source_of_synthesis: wildcard,
                    synthesized: synthesize_rrset(rrset, qname),
                    rrsig,
                };
            }
            return LookupOutcome::WildcardNoData {
                source_of_synthesis: wildcard,
                soa: self.soa.clone(),
            };
        }

        LookupOutcome::NxDomain {
            soa: self.soa.clone(),
            closest_encloser,
        }
    }

    fn build_referral(&self, cut_node: &ZoneNode) -> Option<DelegationReferral> {
        let ns = cut_node.rrset(RecordType::NS)?.clone();
        let ds = cut_node.rrset(RecordType::DS).cloned();
        let mut glue: Vec<Rrset> = Vec::new();
        let mut seen: BTreeSet<(NameRef<'_>, RecordType)> = BTreeSet::new();

        for data in ns.rdata() {
            let RData::NS(target) = data else {
                continue;
            };
            if !target.is_subdomain_of(&self.origin) {
                continue;
            }
            let Some(target_node) = self.find_node(target) else {
                continue;
            };
            for glue_type in [RecordType::A, RecordType::AAAA] {
                if let Some(glue_rrset) = target_node.rrset(glue_type)
                    && seen.insert((glue_rrset.owner().as_name_ref(), glue_type))
                {
                    glue.push(glue_rrset.clone());
                }
            }
        }

        Some(DelegationReferral {
            zone_cut: cut_node.owner.clone(),
            ns,
            ds,
            glue,
        })
    }
}

fn make_wildcard_name(closest_encloser: &Name) -> Option<Name> {
    let enc_wire = closest_encloser.as_wire();
    let total_len = enc_wire.len().checked_add(2)?;
    if total_len > MAX_NAME_LEN {
        return None;
    }
    let mut wire = Vec::with_capacity(total_len);
    wire.push(1);
    wire.push(b'*');
    wire.extend_from_slice(enc_wire);
    Name::from_wire_uncompressed(&wire).ok()
}

fn synthesize_rrset(source: &Rrset, qname: &Name) -> Rrset {
    let mut iter = source.rdata().iter();
    let Some(first) = iter.next() else {
        return source.clone();
    };
    let mut synthesized = Rrset::new(ResourceRecord::new(
        qname.clone(),
        source.rclass(),
        source.ttl(),
        first.clone(),
    ));
    for data in iter {
        let _ = synthesized.push(
            ResourceRecord::new(qname.clone(), source.rclass(), source.ttl(), data.clone()),
            TtlPolicy::NormalizeLowest,
        );
    }
    synthesized
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use dnsr_proto::Serial;

    use crate::{ZoneLimits, compile_snapshot, parse_zone};

    use super::*;

    fn n(s: &str) -> Name {
        Name::from_presentation(s).unwrap()
    }

    #[test]
    fn canonical_nsec_covering_wrap_around_ent_and_closest_encloser() {
        let origin = n("example.my.");
        let src = "\
$TTL 300
@ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
@ IN NSEC a.example.my. NS SOA NSEC
a IN A 192.0.2.1
a IN NSEC sub.ent.example.my. A NSEC
sub.ent IN A 192.0.2.2
sub.ent IN NSEC z.example.my. A NSEC
z IN A 192.0.2.3
z IN NSEC example.my. A NSEC
";
        let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();

        // Middle interval: `b.example.my.` is covered by `a.example.my. -> sub.ent.example.my.`.
        let (mid, _) = snap.covering_nsec_with_sig(&n("b.example.my.")).unwrap();
        assert_eq!(mid.owner(), &n("a.example.my."));

        // Empty non-terminal `ent.example.my.` has no own NSEC, so covering_nsec_with_sig skips it.
        assert!(snap.nsec_with_sig(&n("ent.example.my.")).is_none());
        let (ent_cov, _) = snap.covering_nsec_with_sig(&n("ent.example.my.")).unwrap();
        assert_eq!(ent_cov.owner(), &n("a.example.my."));

        // Zone-end wrap-around: `zz.example.my.` is covered by `z.example.my. -> example.my.`.
        let (wrap, _) = snap.covering_nsec_with_sig(&n("zz.example.my.")).unwrap();
        assert_eq!(wrap.owner(), &n("z.example.my."));

        // Out-of-zone returns None.
        assert!(snap.covering_nsec_with_sig(&n("other.org.")).is_none());

        // Exact node match is not strictly covered.
        assert_eq!(
            snap.nsec_with_sig(&n("a.example.my.")).unwrap().0.owner(),
            &n("a.example.my.")
        );

        // Closest encloser finds ENT and falls back to origin.
        assert_eq!(
            snap.closest_encloser(&n("miss.ent.example.my.")),
            n("ent.example.my.")
        );
        assert_eq!(
            snap.closest_encloser(&n("miss.deep.example.my.")),
            n("example.my.")
        );

        // Single-node zone wrap-around (`origin -> origin`).
        let single_src = "\
$TTL 300
@ IN SOA ns1.single.my. hm.single.my. 1 3600 900 1209600 300
@ IN NS ns1.single.my.
@ IN NSEC single.my. NS SOA NSEC
";
        let single_doc = parse_zone(
            single_src,
            &n("single.my."),
            RecordClass::IN,
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let single_snap = compile_snapshot(
            &single_doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let (s_cov, _) = single_snap
            .covering_nsec_with_sig(&n("anything.single.my."))
            .unwrap();
        assert_eq!(s_cov.owner(), &n("single.my."));
    }

    #[test]
    fn indexed_nsec_covering_ten_thousand_nodes_wrap_ent_and_unsigned() {
        // Unsigned zone returns None cleanly.
        let unsigned_src = "\
$TTL 300
@ IN SOA ns1.plain.my. hm.plain.my. 1 3600 900 1209600 300
@ IN NS ns1.plain.my.
a IN A 192.0.2.1
";
        let unsigned_doc = parse_zone(
            unsigned_src,
            &n("plain.my."),
            RecordClass::IN,
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let unsigned_snap = compile_snapshot(
            &unsigned_doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(
            unsigned_snap
                .covering_nsec_with_sig(&n("b.plain.my."))
                .is_none()
        );

        // 10,000-node signed zone sorted in canonical RFC 4034 §6.1 order:
        // `big.my.` < `ent.big.my.` (ENT) < `sub.ent.big.my.` < `h0000.big.my.` .. `h9998.big.my.`
        let origin = n("big.my.");
        let mut src = String::from(
            "$TTL 300\n\
             @ IN SOA ns1.big.my. hm.big.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.big.my.\n\
             @ IN NSEC sub.ent.big.my. NS SOA NSEC\n\
             sub.ent IN A 10.0.0.2\n\
             sub.ent IN NSEC h0000.big.my. A NSEC\n",
        );
        for i in 0..9_999u32 {
            let next = if i == 9_998 {
                String::from("big.my.")
            } else {
                format!("h{:04}.big.my.", i + 1)
            };
            src.push_str(&format!(
                "h{i:04} IN A 10.0.0.1\nh{i:04} IN NSEC {next} A NSEC\n"
            ));
        }
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(snap.node_count() >= 10_000);

        // Middle gap strictly between `h5000` and `h5001`.
        let (mid, _) = snap.covering_nsec_with_sig(&n("h5000x.big.my.")).unwrap();
        assert_eq!(mid.owner(), &n("h5000.big.my."));

        // ENT `ent.big.my.` has no own NSEC, so predecessor `big.my.` -> `sub.ent.big.my.` covers it.
        let (ent_cov, _) = snap.covering_nsec_with_sig(&n("ent.big.my.")).unwrap();
        assert_eq!(ent_cov.owner(), &n("big.my."));

        // Wrap-around past `h9998.big.my.` (`zzz.big.my.`).
        let (wrap, _) = snap.covering_nsec_with_sig(&n("zzz.big.my.")).unwrap();
        assert_eq!(wrap.owner(), &n("h9998.big.my."));

        // Exact existing NSEC owner is not strictly covered.
        assert!(snap.covering_nsec_with_sig(&n("h5000.big.my.")).is_none());
    }

    #[test]
    fn with_soa_serial_updates_apex_soa_and_generation_preserving_records() {
        let origin = n("example.my.");
        let src = "\
$TTL 300
@ IN SOA ns1.example.my. hm.example.my. 10 3600 900 1209600 300
@ IN NS ns1.example.my.
www IN A 192.0.2.1
";
        let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(1, Serial::new(10), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();

        let new_gen = ZoneGeneration::new(2, Serial::new(12), 1_700_000_100);
        let bumped = snap.with_soa_serial(Serial::new(12), new_gen).unwrap();
        assert_eq!(bumped.generation(), new_gen);
        assert_eq!(bumped.rrset_count(), snap.rrset_count());
        assert_eq!(bumped.node_count(), snap.node_count());
        assert!(matches!(
            bumped.soa().rdata().first(),
            Some(RData::SOA(soa)) if soa.serial == Serial::new(12) && soa.refresh == 3600
        ));
        assert!(matches!(
            bumped.lookup(&n("www.example.my."), RecordType::A),
            LookupOutcome::Exact { .. }
        ));
    }
}
