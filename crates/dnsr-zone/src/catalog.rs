//! Multi-zone catalog supporting `O(label_count)` longest-matching apex lookup and atomic swaps.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use dnsr_proto::{
    HEADER_LEN, HeaderFlags, MAX_NAME_LEN, MessageBuilder, Name, NameRef, Question, RData,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, WireWriter,
};
use rustc_hash::FxHashMap;

use crate::error::ZoneError;
use crate::generation::ZoneGeneration;
use crate::rrset::Rrset;
use crate::snapshot::ZoneSnapshot;
use crate::store::AtomicZone;

/// Byte length of the packed wire-template lookup key header (`qtype` + `qclass`).
const TEMPLATE_KEY_HEADER_LEN: usize = 4;
/// Maximum pre-encoded template length encoded in a `u16`.
const MAX_WIRE_TEMPLATE_BYTES: usize = u16::MAX as usize;

/// Zero-copy view of a pre-encoded exact-match authoritative DNS response template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireTemplateRef<'a> {
    /// Complete wire response (`QR=1`, `AA=1`, `RD=0`, `RA=0`, `ARCOUNT=0`) with a
    /// lowercased uncompressed question and `0xC00C`-compressed answer owner names.
    pub bytes: &'a [u8],
    /// Number of answer records encoded in `bytes`.
    pub answer_count: u16,
}

#[derive(Debug, Clone, Copy)]
struct WireTemplateEntry {
    offset: u32,
    len: u16,
    answer_count: u16,
}

/// Flat-arena pre-encoded response table built once when freezing a [`ZoneCatalog`].
#[derive(Debug, Clone, Default)]
struct WireTemplateTable {
    arena: Box<[u8]>,
    /// Keyed by `[qtype_hi, qtype_lo, qclass_hi, qclass_lo, ...lower_wire_qname]` so lookups
    /// probe a stack buffer with zero heap allocations.
    entries: FxHashMap<Box<[u8]>, WireTemplateEntry>,
}

impl WireTemplateTable {
    fn lookup(
        &self,
        lower_wire_qname: &[u8],
        qtype: u16,
        qclass: u16,
    ) -> Option<WireTemplateRef<'_>> {
        if self.entries.is_empty() || lower_wire_qname.len() > MAX_NAME_LEN {
            return None;
        }
        let mut key_buf = [0u8; TEMPLATE_KEY_HEADER_LEN + MAX_NAME_LEN];
        let [t_hi, t_lo] = qtype.to_be_bytes();
        let [c_hi, c_lo] = qclass.to_be_bytes();
        let header = key_buf.get_mut(..TEMPLATE_KEY_HEADER_LEN)?;
        header.copy_from_slice(&[t_hi, t_lo, c_hi, c_lo]);
        let key_len = TEMPLATE_KEY_HEADER_LEN.checked_add(lower_wire_qname.len())?;
        let name_dst = key_buf.get_mut(TEMPLATE_KEY_HEADER_LEN..key_len)?;
        name_dst.copy_from_slice(lower_wire_qname);
        let key_slice = key_buf.get(..key_len)?;
        let entry = self.entries.get(key_slice)?;
        let start = usize::try_from(entry.offset).ok()?;
        let end = start.checked_add(usize::from(entry.len))?;
        let bytes = self.arena.get(start..end)?;
        Some(WireTemplateRef {
            bytes,
            answer_count: entry.answer_count,
        })
    }

    fn build(by_origin: &HashMap<Box<[u8]>, FrozenBucket>) -> Self {
        let mut zones: Vec<&ZoneSnapshot> = Vec::new();
        for bucket in by_origin.values() {
            for (class, snap) in bucket {
                if *class == RecordClass::IN {
                    zones.push(snap.as_ref());
                }
            }
        }
        // Populate parent (shorter) zones first so deeper child zones overwrite shadowed names.
        zones.sort_by_key(|snap| snap.origin().label_count());

        let mut arena: Vec<u8> = Vec::new();
        let mut entries: FxHashMap<Box<[u8]>, WireTemplateEntry> = FxHashMap::default();
        let mut lower_buf = [0u8; MAX_NAME_LEN];
        let mut key_buf = [0u8; TEMPLATE_KEY_HEADER_LEN + MAX_NAME_LEN];
        let mut encode_buf = [0u8; 4096];

        for snap in zones {
            let zone_label_count = snap.origin().label_count();
            let mut delegation_cuts: Vec<NameRef<'_>> = Vec::new();
            let mut dname_cuts: Vec<NameRef<'_>> = Vec::new();
            for node in snap.nodes() {
                if node.is_delegation {
                    delegation_cuts.push(node.owner.as_name_ref());
                    continue;
                }
                if node.is_empty_non_terminal {
                    continue;
                }
                let owner_wire = node.owner.as_wire();
                // Skip wildcard owners so RFC 4592 synthesis runs on the full engine path.
                if owner_wire.starts_with(b"\x01*") {
                    continue;
                }
                // Skip glue records strictly beneath a delegation cut or DNAME owner.
                let owner_ref = node.owner.as_name_ref();
                if delegation_cuts
                    .iter()
                    .chain(dname_cuts.iter())
                    .any(|&cut| owner_ref != cut && owner_ref.is_subdomain_of(cut))
                {
                    continue;
                }
                if node.rrsets.iter().any(|rr| rr.rtype() == RecordType::DNAME) {
                    dname_cuts.push(owner_ref);
                    continue;
                }
                // Skip owners holding CNAME so RFC 1034 chains run in full.
                if node.rrsets.iter().any(|rr| rr.rtype() == RecordType::CNAME) {
                    continue;
                }

                let qname_len = lowercase_wire_ref_into(owner_ref, &mut lower_buf);
                let Some(lower_qname) = lower_buf.get(..qname_len) else {
                    continue;
                };
                // Skip parent records shadowed by any deeper child IN zone origin (even when the
                // child omits the name or serves a CNAME/DNAME/wildcard/non-template RRset).
                if is_shadowed_by_deeper_zone(
                    lower_qname,
                    owner_ref.label_count(),
                    zone_label_count,
                    by_origin,
                ) {
                    continue;
                }
                let Ok(lower_name) = Name::from_wire_uncompressed(lower_qname) else {
                    continue;
                };

                for rrset in &node.rrsets {
                    if rrset.rclass() != RecordClass::IN
                        || !is_template_eligible_type(rrset.rtype())
                    {
                        continue;
                    }
                    let Ok(answer_count) = u16::try_from(rrset.rdata().len()) else {
                        continue;
                    };
                    if answer_count == 0 {
                        continue;
                    }
                    let Some(encoded_len) =
                        encode_wire_template(&lower_name, lower_qname, rrset, &mut encode_buf)
                    else {
                        continue;
                    };
                    let Some(encoded_slice) = encode_buf.get(..encoded_len) else {
                        continue;
                    };
                    if !(HEADER_LEN..=MAX_WIRE_TEMPLATE_BYTES).contains(&encoded_len) {
                        continue;
                    }
                    let Ok(offset) = u32::try_from(arena.len()) else {
                        break;
                    };
                    let Ok(len_u16) = u16::try_from(encoded_len) else {
                        continue;
                    };
                    let [t_hi, t_lo] = rrset.rtype().to_u16().to_be_bytes();
                    let [c_hi, c_lo] = RecordClass::IN.to_u16().to_be_bytes();
                    let Some(key_len) = TEMPLATE_KEY_HEADER_LEN.checked_add(qname_len) else {
                        continue;
                    };
                    let Some(hdr_dst) = key_buf.get_mut(..TEMPLATE_KEY_HEADER_LEN) else {
                        continue;
                    };
                    hdr_dst.copy_from_slice(&[t_hi, t_lo, c_hi, c_lo]);
                    let Some(name_dst) = key_buf.get_mut(TEMPLATE_KEY_HEADER_LEN..key_len) else {
                        continue;
                    };
                    name_dst.copy_from_slice(lower_qname);
                    let Some(key_slice) = key_buf.get(..key_len) else {
                        continue;
                    };

                    arena.extend_from_slice(encoded_slice);
                    let _ = entries.insert(
                        Box::from(key_slice),
                        WireTemplateEntry {
                            offset,
                            len: len_u16,
                            answer_count,
                        },
                    );
                }
            }
        }

        Self {
            arena: arena.into_boxed_slice(),
            entries,
        }
    }
}

fn is_shadowed_by_deeper_zone(
    lower_owner: &[u8],
    owner_label_count: usize,
    zone_label_count: usize,
    by_origin: &HashMap<Box<[u8]>, FrozenBucket>,
) -> bool {
    if owner_label_count <= zone_label_count {
        return false;
    }
    let mut offset = 0usize;
    let mut remaining_labels = owner_label_count;
    while remaining_labels > zone_label_count {
        let Some(candidate) = lower_owner.get(offset..) else {
            return false;
        };
        if let Some(bucket) = by_origin.get(candidate)
            && bucket.iter().any(|(c, _)| *c == RecordClass::IN)
        {
            return true;
        }
        let Some(&label_len) = lower_owner.get(offset) else {
            return false;
        };
        if label_len == 0 {
            return false;
        }
        let Some(next) = offset
            .checked_add(1)
            .and_then(|v| v.checked_add(usize::from(label_len)))
        else {
            return false;
        };
        offset = next;
        remaining_labels = remaining_labels.saturating_sub(1);
    }
    false
}

const fn is_template_eligible_type(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::A
            | RecordType::AAAA
            | RecordType::TXT
            | RecordType::PTR
            | RecordType::CAA
            | RecordType::SOA
            | RecordType::HTTPS
            | RecordType::SVCB
    )
}

fn encode_wire_template(
    lower_owner: &Name,
    lower_qname: &[u8],
    rrset: &Rrset,
    out_buf: &mut [u8],
) -> Option<usize> {
    let rtype = rrset.rtype();
    // Fast direct wire encoder for fixed-layout A / AAAA RRsets (avoids MessageBuilder overhead).
    if matches!(rtype, RecordType::A | RecordType::AAAA) {
        let rdata_len = if rtype == RecordType::A {
            4usize
        } else {
            16usize
        };
        let rr_len = 12usize.checked_add(rdata_len)?;
        let ans_count = rrset.rdata().len();
        let ans_bytes = rr_len.checked_mul(ans_count)?;
        let total_len = HEADER_LEN
            .checked_add(lower_qname.len())?
            .checked_add(4)?
            .checked_add(ans_bytes)?;
        if total_len > out_buf.len() {
            return None;
        }
        let ans_u16 = u16::try_from(ans_count).ok()?;
        let [an_hi, an_lo] = ans_u16.to_be_bytes();
        let [t_hi, t_lo] = rtype.to_u16().to_be_bytes();
        let [ttl0, ttl1, ttl2, ttl3] = rrset.ttl().as_seconds().to_be_bytes();
        let [rd_hi, rd_lo] = u16::try_from(rdata_len).ok()?.to_be_bytes();

        // Header: ID=0, QR=1|AA=1 (0x84), flags2=0x00, QDCOUNT=1, ANCOUNT=n, NSCOUNT=0, ARCOUNT=0.
        out_buf
            .get_mut(..HEADER_LEN)?
            .copy_from_slice(&[0, 0, 0x84, 0x00, 0, 1, an_hi, an_lo, 0, 0, 0, 0]);
        let mut pos = HEADER_LEN;
        let q_end = pos.checked_add(lower_qname.len())?;
        out_buf.get_mut(pos..q_end)?.copy_from_slice(lower_qname);
        pos = q_end;
        let qc_end = pos.checked_add(4)?;
        out_buf
            .get_mut(pos..qc_end)?
            .copy_from_slice(&[t_hi, t_lo, 0, 1]);
        pos = qc_end;

        for data in rrset.rdata() {
            let rr_end = pos.checked_add(rr_len)?;
            let slot = out_buf.get_mut(pos..rr_end)?;
            slot.get_mut(..12)?.copy_from_slice(&[
                0xC0, 0x0C, t_hi, t_lo, 0, 1, ttl0, ttl1, ttl2, ttl3, rd_hi, rd_lo,
            ]);
            match data {
                RData::A(ip) => slot.get_mut(12..16)?.copy_from_slice(&ip.octets()),
                RData::AAAA(ip) => slot.get_mut(12..28)?.copy_from_slice(&ip.octets()),
                _ => return None,
            }
            pos = rr_end;
        }
        return Some(pos);
    }

    // Encode all other eligible RRsets with MessageBuilder for guaranteed wire equivalence.
    let mut rflags = HeaderFlags::response_from(HeaderFlags::query(false), ResponseCode::NOERROR);
    rflags.set_authoritative(true);
    rflags.set_recursion_available(false);
    let mut builder = MessageBuilder::new(
        WireWriter::new(out_buf, ResourceLimits::DEFAULT),
        0,
        rflags,
        true,
    )
    .ok()?;
    let question = Question::new(lower_owner.clone(), rtype, RecordClass::IN);
    builder.push_question(&question).ok()?;
    for data in rrset.rdata() {
        let rr = ResourceRecord::new(
            lower_owner.clone(),
            RecordClass::IN,
            rrset.ttl(),
            data.clone(),
        );
        if !builder.try_push_answer(&rr).ok()? {
            return None;
        }
    }
    builder.finish().ok()
}

#[derive(Debug, Default)]
struct CatalogInner {
    /// Keyed by canonical ASCII-lowercased wire bytes so lookups probe a stack buffer with zero
    /// heap allocations.
    by_origin: HashMap<Box<[u8]>, Vec<(RecordClass, AtomicZone)>>,
    count: usize,
}

/// Thread-safe registry of authoritative [`AtomicZone`] handles.
///
/// Zones are hash-indexed by canonical ASCII-lowercased wire origin bytes. Longest-matching apex
/// lookup performs at most `label_count + 1` hash probes using a stack buffer with zero heap
/// allocations per lookup.
#[derive(Debug, Clone, Default)]
pub struct ZoneCatalog {
    inner: Arc<RwLock<CatalogInner>>,
}

impl ZoneCatalog {
    /// Creates an empty `ZoneCatalog`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a new zone or atomically publishes `snapshot` to the existing `(origin, class)` entry.
    pub fn insert_or_publish(
        &self,
        snapshot: Arc<ZoneSnapshot>,
    ) -> Result<ZoneGeneration, ZoneError> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(snapshot.origin(), &mut buf);
        let Some(key_slice) = buf.get(..total_len) else {
            return Err(ZoneError::InvalidGeneration);
        };
        let class = snapshot.class();

        let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
        if let Some(bucket) = inner.by_origin.get_mut(key_slice) {
            if let Some((_, existing)) = bucket.iter().find(|(c, _)| *c == class) {
                return existing.publish_snapshot(snapshot);
            }
            let generation = snapshot.generation();
            bucket.push((class, AtomicZone::new(snapshot)));
            bucket.sort_by_key(|(c, _)| *c);
            inner.count = inner.count.saturating_add(1);
            return Ok(generation);
        }

        let generation = snapshot.generation();
        let _ = inner.by_origin.insert(
            Box::from(key_slice),
            vec![(class, AtomicZone::new(snapshot))],
        );
        inner.count = inner.count.saturating_add(1);
        Ok(generation)
    }

    /// Removes the zone matching `(origin, class)` and returns its last active snapshot.
    #[must_use]
    pub fn remove_for_class(&self, origin: &Name, class: RecordClass) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
        let bucket = inner.by_origin.get_mut(key_slice)?;
        let pos = bucket.iter().position(|(c, _)| *c == class)?;
        let (_, removed) = bucket.remove(pos);
        if bucket.is_empty() {
            let _ = inner.by_origin.remove(key_slice);
        }
        inner.count = inner.count.saturating_sub(1);
        Some(removed.load())
    }

    /// Removes the first zone matching `origin` regardless of class.
    #[must_use]
    pub fn remove(&self, origin: &Name) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
        let bucket = inner.by_origin.get_mut(key_slice)?;
        let (_, removed) = bucket.remove(0);
        if bucket.is_empty() {
            let _ = inner.by_origin.remove(key_slice);
        }
        inner.count = inner.count.saturating_sub(1);
        Some(removed.load())
    }

    /// Returns the active snapshot matching `(origin, class)` exactly.
    #[must_use]
    pub fn get_exact_for_class(
        &self,
        origin: &Name,
        class: RecordClass,
    ) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        inner
            .by_origin
            .get(key_slice)?
            .iter()
            .find(|(c, _)| *c == class)
            .map(|(_, zone)| zone.load())
    }

    /// Returns the active snapshot matching `origin` exactly regardless of class.
    #[must_use]
    pub fn get_exact(&self, origin: &Name) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        inner
            .by_origin
            .get(key_slice)?
            .first()
            .map(|(_, zone)| zone.load())
    }

    /// Returns the active snapshot with the longest matching apex for `(qname, class)`.
    #[must_use]
    pub fn find_zone_for_class(
        &self,
        qname: &Name,
        class: RecordClass,
    ) -> Option<Arc<ZoneSnapshot>> {
        self.find_ancestor_ref(qname.as_name_ref(), Some(class))
    }

    /// Returns the active snapshot with the longest matching apex for borrowed `(qname, class)`
    /// using zero heap allocations.
    #[must_use]
    pub fn find_zone_ref_for_class(
        &self,
        qname: NameRef<'_>,
        class: RecordClass,
    ) -> Option<Arc<ZoneSnapshot>> {
        self.find_ancestor_ref(qname, Some(class))
    }

    /// Returns the active snapshot with the longest matching apex for `qname` regardless of class.
    #[must_use]
    pub fn find_zone(&self, qname: &Name) -> Option<Arc<ZoneSnapshot>> {
        self.find_ancestor_ref(qname.as_name_ref(), None)
    }

    fn find_ancestor_ref(
        &self,
        qname: NameRef<'_>,
        class: Option<RecordClass>,
    ) -> Option<Arc<ZoneSnapshot>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_ref_into(qname, &mut buf);
        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());

        let mut offset = 0usize;
        loop {
            let candidate = buf.get(offset..total_len)?;
            if let Some(bucket) = inner.by_origin.get(candidate) {
                let matched = match class {
                    Some(cls) => bucket.iter().find(|(c, _)| *c == cls),
                    None => bucket.first(),
                };
                if let Some((_, zone)) = matched {
                    return Some(zone.load());
                }
            }
            let &label_len = buf.get(offset)?;
            if label_len == 0 {
                return None;
            }
            offset = offset.checked_add(1)?.checked_add(usize::from(label_len))?;
        }
    }

    /// Returns all registered zone apex origins in descending label-count order.
    #[must_use]
    pub fn origins(&self) -> Vec<Name> {
        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        let mut entries: Vec<(usize, Name, RecordClass)> = Vec::with_capacity(inner.count);
        for bucket in inner.by_origin.values() {
            for (class, zone) in bucket {
                let snap = zone.load();
                let origin = snap.origin().clone();
                entries.push((origin.label_count(), origin, *class));
            }
        }
        entries.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        entries.into_iter().map(|(_, origin, _)| origin).collect()
    }

    /// Returns the number of registered zones.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .count
    }

    /// Returns `true` when zero zones are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Builds an immutable, lock-free [`FrozenZoneCatalog`] snapshot from the current zones.
    #[must_use]
    pub fn freeze(&self) -> FrozenZoneCatalog {
        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        let mut by_origin = HashMap::with_capacity(inner.by_origin.len());
        for (key, bucket) in &inner.by_origin {
            let frozen_bucket = bucket
                .iter()
                .map(|(class, zone)| (*class, zone.load()))
                .collect();
            let _ = by_origin.insert(key.clone(), frozen_bucket);
        }
        let wire_templates = WireTemplateTable::build(&by_origin);
        FrozenZoneCatalog {
            by_origin,
            wire_templates,
            count: inner.count,
        }
    }
}

type FrozenBucket = Vec<(RecordClass, Arc<ZoneSnapshot>)>;

/// Immutable, lock-free snapshot of a [`ZoneCatalog`].
///
/// Lookups read directly from an uncontended hash table without acquiring any `RwLock` or
/// cloning/dropping `Arc<ZoneSnapshot>`.
#[derive(Debug, Clone, Default)]
pub struct FrozenZoneCatalog {
    by_origin: HashMap<Box<[u8]>, FrozenBucket>,
    wire_templates: WireTemplateTable,
    count: usize,
}

impl FrozenZoneCatalog {
    /// Looks up a pre-encoded exact-match response template for `(lower_wire_qname, qtype, qclass)`
    /// using one hash probe and zero heap allocations.
    #[must_use]
    pub fn lookup_wire_template(
        &self,
        lower_wire_qname: &[u8],
        qtype: u16,
        qclass: u16,
    ) -> Option<WireTemplateRef<'_>> {
        self.wire_templates.lookup(lower_wire_qname, qtype, qclass)
    }
    /// Returns the snapshot matching `(origin, class)` exactly.
    #[must_use]
    pub fn get_exact_for_class(&self, origin: &Name, class: RecordClass) -> Option<&ZoneSnapshot> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_into(origin, &mut buf);
        let key_slice = buf.get(..total_len)?;

        self.by_origin
            .get(key_slice)?
            .iter()
            .find(|(c, _)| *c == class)
            .map(|(_, snap)| snap.as_ref())
    }

    /// Returns the snapshot with the longest matching apex for `(qname, class)`.
    #[must_use]
    pub fn find_zone_for_class(&self, qname: &Name, class: RecordClass) -> Option<&ZoneSnapshot> {
        self.find_ancestor_ref(qname.as_name_ref(), Some(class))
    }

    /// Returns the snapshot with the longest matching apex for borrowed `(qname, class)` with
    /// zero locks, zero heap allocations, and zero `Arc` refcount operations.
    #[must_use]
    pub fn find_zone_ref_for_class(
        &self,
        qname: NameRef<'_>,
        class: RecordClass,
    ) -> Option<&ZoneSnapshot> {
        self.find_ancestor_ref(qname, Some(class))
    }

    /// Returns the snapshot with the longest matching apex for `qname` regardless of class.
    #[must_use]
    pub fn find_zone(&self, qname: &Name) -> Option<&ZoneSnapshot> {
        self.find_ancestor_ref(qname.as_name_ref(), None)
    }

    fn find_ancestor_ref(
        &self,
        qname: NameRef<'_>,
        class: Option<RecordClass>,
    ) -> Option<&ZoneSnapshot> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let total_len = lowercase_wire_ref_into(qname, &mut buf);

        let mut offset = 0usize;
        loop {
            let candidate = buf.get(offset..total_len)?;
            if let Some(bucket) = self.by_origin.get(candidate) {
                let matched = match class {
                    Some(cls) => bucket.iter().find(|(c, _)| *c == cls),
                    None => bucket.first(),
                };
                if let Some((_, snap)) = matched {
                    return Some(snap.as_ref());
                }
            }
            let &label_len = buf.get(offset)?;
            if label_len == 0 {
                return None;
            }
            offset = offset.checked_add(1)?.checked_add(usize::from(label_len))?;
        }
    }

    /// Returns the number of registered zones.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when zero zones are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Copies `name`'s uncompressed wire bytes into `buf` with every label ASCII-lowercased.
fn lowercase_wire_into(name: &Name, buf: &mut [u8; MAX_NAME_LEN]) -> usize {
    lowercase_wire_ref_into(name.as_name_ref(), buf)
}

fn lowercase_wire_ref_into(name: NameRef<'_>, buf: &mut [u8; MAX_NAME_LEN]) -> usize {
    let raw = name.as_wire();
    let len = raw.len().min(MAX_NAME_LEN);
    let mut pos = 0usize;
    while pos < len {
        let Some(&label_len) = raw.get(pos) else {
            break;
        };
        if let Some(dst) = buf.get_mut(pos) {
            *dst = label_len;
        }
        pos = pos.saturating_add(1);
        if label_len == 0 {
            break;
        }
        let end = pos.saturating_add(usize::from(label_len)).min(len);
        if let (Some(src_slice), Some(dst_slice)) = (raw.get(pos..end), buf.get_mut(pos..end)) {
            for (dst_b, &src_b) in dst_slice.iter_mut().zip(src_slice.iter()) {
                *dst_b = src_b.to_ascii_lowercase();
            }
        }
        pos = end;
    }
    pos
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dnsr_proto::Serial;

    use super::*;
    use crate::builder::compile_snapshot;
    use crate::limits::ZoneLimits;
    use crate::parser::parse_zone;

    fn make_snap(origin: &str, class: RecordClass, id: u64, serial: u32) -> Arc<ZoneSnapshot> {
        let o = Name::from_presentation(origin).unwrap();
        let src = format!(
            "$TTL 300\n\
             @ {class} SOA ns1. hostmaster. {serial} 3600 900 1209600 300\n\
             @ {class} NS ns1.\n"
        );
        let doc = parse_zone(&src, &o, class, ZoneLimits::DEFAULT).unwrap();
        compile_snapshot(
            &doc,
            ZoneGeneration::new(id, Serial::new(serial), 1_700_000_000 + id),
            ZoneLimits::DEFAULT,
        )
        .unwrap()
    }

    #[test]
    fn catalog_longest_match_publish_and_remove() {
        let catalog = ZoneCatalog::new();
        assert!(catalog.is_empty());

        let parent = make_snap("example.my.", RecordClass::IN, 0, 1);
        let child = make_snap("sub.example.my.", RecordClass::IN, 0, 1);
        catalog.insert_or_publish(parent).unwrap();
        catalog.insert_or_publish(child).unwrap();
        assert_eq!(catalog.len(), 2);

        // Longest matching apex picks sub.example.my. over example.my.
        let found = catalog
            .find_zone(&Name::from_presentation("a.sub.example.my.").unwrap())
            .unwrap();
        assert_eq!(
            found.origin(),
            &Name::from_presentation("sub.example.my.").unwrap()
        );
        let found_parent = catalog
            .find_zone(&Name::from_presentation("a.example.my.").unwrap())
            .unwrap();
        assert_eq!(
            found_parent.origin(),
            &Name::from_presentation("example.my.").unwrap()
        );
        assert!(
            catalog
                .find_zone(&Name::from_presentation("unrelated.org.").unwrap())
                .is_none()
        );

        // Publishing newer generation updates existing zone; stale rejected.
        let child_v2 = make_snap("sub.example.my.", RecordClass::IN, 1, 2);
        assert_eq!(catalog.insert_or_publish(child_v2).unwrap().id, 1);
        assert_eq!(
            catalog
                .get_exact(&Name::from_presentation("sub.example.my.").unwrap())
                .unwrap()
                .generation()
                .serial,
            Serial::new(2)
        );
        let child_stale = make_snap("sub.example.my.", RecordClass::IN, 1, 3);
        assert!(matches!(
            catalog.insert_or_publish(child_stale),
            Err(ZoneError::InvalidGeneration)
        ));

        // Class isolation and removal.
        let ch = make_snap("example.my.", RecordClass::CH, 0, 10);
        catalog.insert_or_publish(ch).unwrap();
        assert_eq!(
            catalog
                .find_zone_for_class(
                    &Name::from_presentation("x.example.my.").unwrap(),
                    RecordClass::CH
                )
                .unwrap()
                .class(),
            RecordClass::CH
        );
        assert!(
            catalog
                .remove_for_class(
                    &Name::from_presentation("sub.example.my.").unwrap(),
                    RecordClass::IN
                )
                .is_some()
        );
        assert_eq!(catalog.len(), 2);
        assert!(
            catalog
                .get_exact(&Name::from_presentation("sub.example.my.").unwrap())
                .is_none()
        );
        assert_eq!(catalog.origins().len(), 2);
    }

    #[test]
    fn catalog_ten_thousand_zones_longest_match_root_and_removal() {
        let catalog = ZoneCatalog::new();
        // Insert 10,000 flat zones plus parent, deep child, and root fallback.
        for i in 0..9_997u32 {
            let origin = format!("z{i}.example.");
            catalog
                .insert_or_publish(make_snap(&origin, RecordClass::IN, 0, 1))
                .unwrap();
        }
        catalog
            .insert_or_publish(make_snap("parent.example.", RecordClass::IN, 0, 1))
            .unwrap();
        catalog
            .insert_or_publish(make_snap("deep.parent.example.", RecordClass::IN, 0, 1))
            .unwrap();
        catalog
            .insert_or_publish(make_snap(".", RecordClass::IN, 0, 1))
            .unwrap();
        assert_eq!(catalog.len(), 10_000);

        // Deepest origin match (case-insensitive).
        let deep = catalog
            .find_zone_for_class(
                &Name::from_presentation("HOST.Deep.PARENT.Example.").unwrap(),
                RecordClass::IN,
            )
            .unwrap();
        assert_eq!(
            deep.origin(),
            &Name::from_presentation("deep.parent.example.").unwrap()
        );

        // Parent origin match.
        let parent = catalog
            .find_zone_for_class(
                &Name::from_presentation("other.parent.example.").unwrap(),
                RecordClass::IN,
            )
            .unwrap();
        assert_eq!(
            parent.origin(),
            &Name::from_presentation("parent.example.").unwrap()
        );

        // Root fallback for unmatched name.
        let root_hit = catalog
            .find_zone(&Name::from_presentation("unmatched.tld.").unwrap())
            .unwrap();
        assert_eq!(root_hit.origin(), &Name::root());

        // Removing root turns unmatched lookup into None.
        assert!(catalog.remove(&Name::root()).is_some());
        assert_eq!(catalog.len(), 9_999);
        assert!(
            catalog
                .find_zone(&Name::from_presentation("unmatched.tld.").unwrap())
                .is_none()
        );
    }

    #[test]
    fn frozen_catalog_is_lock_free_case_insensitive_and_isolated_from_updates() {
        let catalog = ZoneCatalog::new();
        assert!(catalog.freeze().is_empty());

        catalog
            .insert_or_publish(make_snap("example.org.", RecordClass::IN, 0, 1))
            .unwrap();
        catalog
            .insert_or_publish(make_snap("sub.example.org.", RecordClass::IN, 0, 1))
            .unwrap();
        catalog
            .insert_or_publish(make_snap("example.org.", RecordClass::CH, 0, 7))
            .unwrap();

        let frozen = catalog.freeze();
        assert_eq!(frozen.len(), 3);
        assert!(!frozen.is_empty());

        // Mutating the source catalog after freeze must not affect the frozen snapshot.
        assert!(
            catalog
                .remove_for_class(
                    &Name::from_presentation("sub.example.org.").unwrap(),
                    RecordClass::IN
                )
                .is_some()
        );
        catalog
            .insert_or_publish(make_snap("new.example.org.", RecordClass::IN, 0, 1))
            .unwrap();

        let mixed = Name::from_presentation("WWW.Sub.EXAMPLE.Org.").unwrap();
        let hit = frozen
            .find_zone_ref_for_class(mixed.as_name_ref(), RecordClass::IN)
            .unwrap();
        assert_eq!(
            hit.origin(),
            &Name::from_presentation("sub.example.org.").unwrap()
        );
        assert_eq!(
            frozen
                .find_zone_for_class(
                    &Name::from_presentation("a.example.org.").unwrap(),
                    RecordClass::CH
                )
                .unwrap()
                .class(),
            RecordClass::CH
        );
        assert!(
            frozen
                .get_exact_for_class(
                    &Name::from_presentation("new.example.org.").unwrap(),
                    RecordClass::IN
                )
                .is_none()
        );
        assert!(
            frozen
                .find_zone(&Name::from_presentation("missing.invalid.").unwrap())
                .is_none()
        );
    }
}
