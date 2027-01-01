//! RFC 2136 Dynamic DNS Update validation, TSIG authentication, granular ACL enforcement,
//! atomic prerequisite checking, and immutable [`ZoneSnapshot`] publication.

use std::collections::BTreeMap;
use std::sync::Arc;

use dnsr_dnssec::{TsigKey, sign_message, verify_message};
use dnsr_proto::{
    Header, HeaderFlags, MessageBuilder, Name, OperationCode, Question, RData, RDataRef,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Serial, Ttl, WireCursor,
    WireWriter,
};
use dnsr_zone::{
    ZoneDiff, ZoneDocument, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot,
    diff_snapshots,
};

const MAX_UPDATE_RESPONSE_BYTES: usize = 4096;

/// Maximum number of resource records allowed in a single RFC 2136 `UPDATE` message.
pub const MAX_UPDATE_RECORDS: usize = 1024;

/// Absolute minimum wire size of a single DNS resource record (root + TYPE + CLASS + TTL + RDLEN).
const MIN_UPDATE_RR_WIRE_BYTES: usize = 11;

/// Conservative divisor used when pre-allocating record vectors from remaining wire bytes.
const UPDATE_RR_ALLOC_DIVISOR: usize = 12;

/// Owner matching constraint for an [`UpdateAcl`] rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOwnerScope {
    /// Allows updating any owner name equal to or beneath the rule's `zone`.
    ZoneSub,
    /// Allows updating only the exact owner domain name (ideal for ACME DNS-01).
    ExactOwner(Name),
    /// Allows updating any owner name equal to or beneath the given subdomain.
    Subdomain(Name),
}

impl UpdateOwnerScope {
    /// Returns `true` when `owner` is permitted by this scope within `zone`.
    #[must_use]
    pub fn permits(&self, zone: &Name, owner: &Name) -> bool {
        match self {
            Self::ZoneSub => owner.as_name_ref().is_subdomain_of(zone.as_name_ref()),
            Self::ExactOwner(exact) => owner == exact,
            Self::Subdomain(sub) => owner.as_name_ref().is_subdomain_of(sub.as_name_ref()),
        }
    }
}

/// Granular RFC 2136 update authorization policy bound to a single zone and TSIG key name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateAcl {
    /// Authoritative zone apex governed by this rule.
    pub zone: Name,
    /// TSIG key name required to authenticate requests matching this rule.
    pub key_name: Name,
    /// Owner name scope permitted for updates.
    pub scope: UpdateOwnerScope,
    /// Permitted record types; empty slice permits `ANY` type.
    pub allowed_types: Vec<RecordType>,
}

impl UpdateAcl {
    /// Returns `true` when this ACL authorizes modifying `(owner, rtype)`.
    #[must_use]
    pub fn permits_update(&self, owner: &Name, rtype: RecordType) -> bool {
        if !self.scope.permits(&self.zone, owner) {
            return false;
        }
        self.allowed_types.is_empty() || self.allowed_types.contains(&rtype)
    }
}

/// Outcome returned by [`apply_rfc2136_update`].
#[derive(Debug, Clone)]
pub struct UpdateOutcome {
    /// RFC 2136 wire response code (`NOERROR`, `FORMERR`, `NOTAUTH`, `NOTZONE`, `REFUSED`,
    /// `YXDOMAIN`, `YXRRSET`, `NXDOMAIN`, `NXRRSET`, or `SERVFAIL`).
    pub rcode: ResponseCode,
    /// Encoded DNS `UPDATE` response wire packet (TSIG-signed when request TSIG verified).
    pub response_wire: Vec<u8>,
    /// Newly compiled immutable zone snapshot when `rcode == NOERROR` and updates applied.
    pub updated_snapshot: Option<Arc<ZoneSnapshot>>,
    /// Computed diff between old and updated snapshots when `updated_snapshot` is `Some`.
    pub diff: Option<ZoneDiff>,
}

#[derive(Debug)]
struct ParsedUpdateRecord {
    name: Name,
    rtype: RecordType,
    rclass: RecordClass,
    ttl: u32,
    rdata: Option<RData>,
}

#[derive(Debug)]
struct ParsedUpdateMessage {
    zone_name: Name,
    zone_type: RecordType,
    zone_class: RecordClass,
    prerequisites: Vec<ParsedUpdateRecord>,
    updates: Vec<ParsedUpdateRecord>,
    tsig_key_name: Option<Name>,
}

fn parse_update_record(cursor: &mut WireCursor<'_>) -> Result<ParsedUpdateRecord, ResponseCode> {
    let name = cursor
        .read_name()
        .map_err(|_| ResponseCode::FORMERR)?
        .to_owned_name();
    let rtype = RecordType::from_u16(cursor.read_u16_be().map_err(|_| ResponseCode::FORMERR)?);
    let rclass = RecordClass::from_u16(cursor.read_u16_be().map_err(|_| ResponseCode::FORMERR)?);
    let ttl = cursor.read_u32_be().map_err(|_| ResponseCode::FORMERR)?;
    let rdlen = usize::from(cursor.read_u16_be().map_err(|_| ResponseCode::FORMERR)?);

    let rdata = if rdlen == 0 && (rclass == RecordClass::ANY || rclass == RecordClass::NONE) {
        None
    } else if rdlen == 0 {
        // Zero-length RDATA on class IN is only valid for types that allow empty RDATA.
        let rd = RDataRef::decode(rtype, cursor, 0)
            .map_err(|_| ResponseCode::FORMERR)?
            .to_owned_rdata();
        Some(rd)
    } else {
        let rd = RDataRef::decode(rtype, cursor, rdlen)
            .map_err(|_| ResponseCode::FORMERR)?
            .to_owned_rdata();
        Some(rd)
    };

    Ok(ParsedUpdateRecord {
        name,
        rtype,
        rclass,
        ttl,
        rdata,
    })
}

fn parse_update_message(wire_msg: &[u8]) -> Result<(Header, ParsedUpdateMessage), ResponseCode> {
    let mut cursor =
        WireCursor::new(wire_msg, ResourceLimits::DEFAULT).map_err(|_| ResponseCode::FORMERR)?;
    let header = Header::decode(&mut cursor).map_err(|_| ResponseCode::FORMERR)?;
    if header.flags.is_response() || header.flags.opcode() != OperationCode::UPDATE {
        return Err(ResponseCode::FORMERR);
    }
    if header.qdcount != 1 {
        return Err(ResponseCode::FORMERR);
    }
    let zone_name = cursor
        .read_name()
        .map_err(|_| ResponseCode::FORMERR)?
        .to_owned_name();
    let zone_type = RecordType::from_u16(cursor.read_u16_be().map_err(|_| ResponseCode::FORMERR)?);
    let zone_class =
        RecordClass::from_u16(cursor.read_u16_be().map_err(|_| ResponseCode::FORMERR)?);

    let pr_count = usize::from(header.ancount);
    let upd_count = usize::from(header.nscount);
    let add_count = usize::from(header.arcount);
    let total_count = pr_count
        .checked_add(upd_count)
        .and_then(|n| n.checked_add(add_count))
        .ok_or(ResponseCode::FORMERR)?;
    if pr_count > MAX_UPDATE_RECORDS
        || upd_count > MAX_UPDATE_RECORDS
        || total_count > MAX_UPDATE_RECORDS
    {
        return Err(ResponseCode::FORMERR);
    }
    if total_count
        .checked_mul(MIN_UPDATE_RR_WIRE_BYTES)
        .is_none_or(|need| need > cursor.remaining())
    {
        return Err(ResponseCode::FORMERR);
    }

    let prereq_cap = pr_count
        .min(cursor.remaining() / UPDATE_RR_ALLOC_DIVISOR)
        .min(MAX_UPDATE_RECORDS);
    let mut prerequisites = Vec::with_capacity(prereq_cap);
    for _ in 0..header.ancount {
        prerequisites.push(parse_update_record(&mut cursor)?);
    }
    let upd_cap = upd_count
        .min(cursor.remaining() / UPDATE_RR_ALLOC_DIVISOR)
        .min(MAX_UPDATE_RECORDS);
    let mut updates = Vec::with_capacity(upd_cap);
    for _ in 0..header.nscount {
        updates.push(parse_update_record(&mut cursor)?);
    }
    let mut tsig_key_name = None;
    for idx in 0..header.arcount {
        let rec = parse_update_record(&mut cursor)?;
        if rec.rtype == RecordType::TSIG {
            if idx.saturating_add(1) != header.arcount {
                return Err(ResponseCode::FORMERR);
            }
            tsig_key_name = Some(rec.name);
        }
    }
    if cursor.remaining() != 0 {
        return Err(ResponseCode::FORMERR);
    }
    Ok((
        header,
        ParsedUpdateMessage {
            zone_name,
            zone_type,
            zone_class,
            prerequisites,
            updates,
            tsig_key_name,
        },
    ))
}

fn encode_update_reply(
    id: u16,
    req_flags: HeaderFlags,
    rcode: ResponseCode,
    tsig: Option<(&TsigKey, &[u8], u64)>,
) -> Vec<u8> {
    let mut flags = HeaderFlags::response_from(req_flags, rcode);
    flags.set_opcode(OperationCode::UPDATE);
    flags.set_authoritative(false);
    flags.set_recursion_available(false);

    let mut raw = [0u8; MAX_UPDATE_RESPONSE_BYTES];
    let raw_len = match MessageBuilder::new(
        WireWriter::new(&mut raw, ResourceLimits::DEFAULT),
        id,
        flags,
        false,
    )
    .and_then(MessageBuilder::finish)
    {
        Ok(n) => n,
        Err(_) => return Vec::new(),
    };
    let unsigned = raw.get(..raw_len).unwrap_or(&[]);

    if let Some((key, req_mac, now_secs)) = tsig {
        let mut signed = [0u8; MAX_UPDATE_RESPONSE_BYTES];
        if let Ok((slen, _)) =
            sign_message(unsigned, key, now_secs, 300, Some(req_mac), &mut signed)
        {
            return signed.get(..slen).unwrap_or(unsigned).to_vec();
        }
    }
    unsigned.to_vec()
}

fn reject_outcome(
    id: u16,
    flags: HeaderFlags,
    rcode: ResponseCode,
    tsig: Option<(&TsigKey, &[u8], u64)>,
) -> UpdateOutcome {
    UpdateOutcome {
        rcode,
        response_wire: encode_update_reply(id, flags, rcode, tsig),
        updated_snapshot: None,
        diff: None,
    }
}

/// Validates and atomically applies an RFC 2136 dynamic DNS `UPDATE` message to `snapshot`.
///
/// Requires valid RFC 8945 TSIG authentication matching a configured [`UpdateAcl`], checks every
/// update record against owner scope and allowed types, evaluates all RFC 2136 §2.4 prerequisites
/// before mutating, bumps the apex `SOA` serial, and returns a TSIG-signed response.
#[must_use]
pub fn apply_rfc2136_update(
    snapshot: &ZoneSnapshot,
    wire_msg: &[u8],
    acls: &[UpdateAcl],
    tsig_keys: &[TsigKey],
    now_epoch_secs: u64,
    new_gen_id: u64,
) -> UpdateOutcome {
    let fallback_id = wire_msg
        .get(..2)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, u16::from_be_bytes);
    let fallback_flags = HeaderFlags::query(false);

    let (header, msg) = match parse_update_message(wire_msg) {
        Ok(parsed) => parsed,
        Err(rcode) => return reject_outcome(fallback_id, fallback_flags, rcode, None),
    };

    if msg.zone_type != RecordType::SOA || msg.zone_class != RecordClass::IN {
        return reject_outcome(header.id, header.flags, ResponseCode::FORMERR, None);
    }
    if msg.zone_name != *snapshot.origin() {
        return reject_outcome(header.id, header.flags, ResponseCode::NOTAUTH, None);
    }

    let Some(ref key_name) = msg.tsig_key_name else {
        return reject_outcome(header.id, header.flags, ResponseCode::NOTAUTH, None);
    };
    let Some(tsig_key) = tsig_keys.iter().find(|k| k.name() == key_name) else {
        return reject_outcome(header.id, header.flags, ResponseCode::NOTAUTH, None);
    };
    let Ok(verified_tsig) = verify_message(wire_msg, tsig_key, now_epoch_secs, None) else {
        return reject_outcome(header.id, header.flags, ResponseCode::NOTAUTH, None);
    };
    let sign_ctx = Some((tsig_key, verified_tsig.mac.as_slice(), now_epoch_secs));

    let matching_acls: Vec<&UpdateAcl> = acls
        .iter()
        .filter(|a| a.zone == *snapshot.origin() && a.key_name == *tsig_key.name())
        .collect();
    if matching_acls.is_empty() {
        return reject_outcome(header.id, header.flags, ResponseCode::REFUSED, sign_ctx);
    }

    // Check prerequisites (RFC 2136 section 2.4).
    for prereq in &msg.prerequisites {
        if !prereq
            .name
            .as_name_ref()
            .is_subdomain_of(snapshot.origin().as_name_ref())
        {
            return reject_outcome(header.id, header.flags, ResponseCode::NOTZONE, sign_ctx);
        }
        match (prereq.rclass, prereq.rtype, &prereq.rdata) {
            (RecordClass::ANY, RecordType::ANY, None) => {
                if snapshot.find_node(&prereq.name).is_none() {
                    return reject_outcome(
                        header.id,
                        header.flags,
                        ResponseCode::NXDOMAIN,
                        sign_ctx,
                    );
                }
            }
            (RecordClass::ANY, rtype, None) => {
                if snapshot
                    .lookup_exact_borrowed(prereq.name.as_name_ref(), rtype)
                    .is_none()
                {
                    return reject_outcome(
                        header.id,
                        header.flags,
                        ResponseCode::NXRRSET,
                        sign_ctx,
                    );
                }
            }
            (RecordClass::NONE, RecordType::ANY, None) => {
                if snapshot.find_node(&prereq.name).is_some() {
                    return reject_outcome(
                        header.id,
                        header.flags,
                        ResponseCode::YXDOMAIN,
                        sign_ctx,
                    );
                }
            }
            (RecordClass::NONE, rtype, None) => {
                if snapshot
                    .lookup_exact_borrowed(prereq.name.as_name_ref(), rtype)
                    .is_some()
                {
                    return reject_outcome(
                        header.id,
                        header.flags,
                        ResponseCode::YXRRSET,
                        sign_ctx,
                    );
                }
            }
            (RecordClass::IN, rtype, Some(rd)) => {
                let present = snapshot
                    .lookup_exact_borrowed(prereq.name.as_name_ref(), rtype)
                    .is_some_and(|set| set.rdata().iter().any(|existing| existing == rd));
                if !present {
                    return reject_outcome(
                        header.id,
                        header.flags,
                        ResponseCode::NXRRSET,
                        sign_ctx,
                    );
                }
            }
            _ => {
                return reject_outcome(header.id, header.flags, ResponseCode::FORMERR, sign_ctx);
            }
        }
    }

    // Authorize every update record against matching ACLs before mutating zone state.
    for upd in &msg.updates {
        if !upd
            .name
            .as_name_ref()
            .is_subdomain_of(snapshot.origin().as_name_ref())
        {
            return reject_outcome(header.id, header.flags, ResponseCode::NOTZONE, sign_ctx);
        }
        let allowed = matching_acls
            .iter()
            .any(|acl| acl.permits_update(&upd.name, upd.rtype));
        if !allowed {
            return reject_outcome(header.id, header.flags, ResponseCode::REFUSED, sign_ctx);
        }
        if upd.rclass == RecordClass::IN
            && matches!(
                upd.rtype,
                RecordType::OPT
                    | RecordType::TSIG
                    | RecordType::AXFR
                    | RecordType::IXFR
                    | RecordType::ANY
            )
        {
            return reject_outcome(header.id, header.flags, ResponseCode::FORMERR, sign_ctx);
        }
    }

    // Stage mutable RR map cloned from current snapshot, keyed by (owner, rtype).
    let mut staged: BTreeMap<(Name, RecordType), Vec<ResourceRecord>> = BTreeMap::new();
    for node in snapshot.nodes() {
        for rrset in &node.rrsets {
            staged
                .entry((node.owner.clone(), rrset.rtype()))
                .or_default()
                .extend(rrset.to_records());
        }
    }

    let origin = snapshot.origin();
    let mut mutated = false;
    for upd in &msg.updates {
        match (upd.rclass, upd.rtype, &upd.rdata) {
            (RecordClass::IN, rtype, Some(rd)) => {
                let bucket = staged.entry((upd.name.clone(), rtype)).or_default();
                let duplicate = bucket.iter().any(|rr| rr.rdata == *rd);
                if !duplicate {
                    bucket.push(ResourceRecord::new(
                        upd.name.clone(),
                        RecordClass::IN,
                        Ttl::from_wire(upd.ttl),
                        rd.clone(),
                    ));
                    mutated = true;
                }
            }
            (RecordClass::ANY, RecordType::ANY, None) => {
                let start = (upd.name.clone(), RecordType::from_u16(0));
                let end = (upd.name.clone(), RecordType::from_u16(u16::MAX));
                let to_remove: Vec<(Name, RecordType)> = staged
                    .range(start..=end)
                    .filter_map(|((name, rt), bucket)| {
                        if bucket.is_empty() {
                            return None;
                        }
                        // RFC 2136 §2.5.3: preserve apex SOA and apex NS.
                        if *name == *origin && matches!(*rt, RecordType::SOA | RecordType::NS) {
                            return None;
                        }
                        Some((name.clone(), *rt))
                    })
                    .collect();
                for key in to_remove {
                    if staged.remove(&key).is_some() {
                        mutated = true;
                    }
                }
            }
            (RecordClass::ANY, rtype, None) => {
                if upd.name == *origin && matches!(rtype, RecordType::SOA | RecordType::NS) {
                    continue;
                }
                if staged
                    .remove(&(upd.name.clone(), rtype))
                    .is_some_and(|bucket| !bucket.is_empty())
                {
                    mutated = true;
                }
            }
            (RecordClass::NONE, rtype, Some(rd)) => {
                if upd.name == *origin && rtype == RecordType::SOA {
                    continue;
                }
                let key = (upd.name.clone(), rtype);
                let mut remove_empty = false;
                if let Some(bucket) = staged.get_mut(&key) {
                    if upd.name == *origin && rtype == RecordType::NS && bucket.len() <= 1 {
                        continue;
                    }
                    let before = bucket.len();
                    bucket.retain(|rr| rr.rdata != *rd);
                    if bucket.len() != before {
                        mutated = true;
                    }
                    remove_empty = bucket.is_empty();
                }
                if remove_empty {
                    staged.remove(&key);
                }
            }
            _ => {
                return reject_outcome(header.id, header.flags, ResponseCode::FORMERR, sign_ctx);
            }
        }
    }

    if !mutated {
        return UpdateOutcome {
            rcode: ResponseCode::NOERROR,
            response_wire: encode_update_reply(
                header.id,
                header.flags,
                ResponseCode::NOERROR,
                sign_ctx,
            ),
            updated_snapshot: None,
            diff: None,
        };
    }

    // Bump apex SOA serial (RFC 1982 wrapping increment).
    let mut new_serial: Option<Serial> = None;
    if let Some(soa_bucket) = staged.get_mut(&(origin.clone(), RecordType::SOA)) {
        for rr in soa_bucket {
            if let RData::SOA(ref mut soa) = rr.rdata {
                let next = Serial::new(soa.serial.to_u32().wrapping_add(1));
                soa.serial = next;
                new_serial = Some(next);
                break;
            }
        }
    }
    let Some(serial) = new_serial else {
        return reject_outcome(header.id, header.flags, ResponseCode::SERVFAIL, sign_ctx);
    };

    // Compile immutable snapshot directly from the ordered staged RR map.
    let mut doc = ZoneDocument::new(origin.clone(), snapshot.class(), ZoneLimits::DEFAULT);
    for (_, group) in staged {
        for rr in group {
            if doc.push_record(rr).is_err() {
                return reject_outcome(header.id, header.flags, ResponseCode::SERVFAIL, sign_ctx);
            }
        }
    }

    let next_snap = match compile_snapshot(
        &doc,
        ZoneGeneration::new(new_gen_id, serial, now_epoch_secs),
        ZoneLimits::DEFAULT,
    ) {
        Ok(s) => s,
        Err(_) => {
            return reject_outcome(header.id, header.flags, ResponseCode::SERVFAIL, sign_ctx);
        }
    };
    let diff = diff_snapshots(snapshot, &next_snap).ok();

    UpdateOutcome {
        rcode: ResponseCode::NOERROR,
        response_wire: encode_update_reply(
            header.id,
            header.flags,
            ResponseCode::NOERROR,
            sign_ctx,
        ),
        updated_snapshot: Some(next_snap),
        diff,
    }
}

/// Builds a wire-encoded RFC 2136 `UPDATE` message (optionally TSIG-signed) for callers and tests.
pub fn build_update_message(
    id: u16,
    zone: &Name,
    prerequisites: &[ResourceRecord],
    updates: &[ResourceRecord],
    tsig: Option<(&TsigKey, u64)>,
) -> Result<Vec<u8>, dnsr_proto::EncodeError> {
    let mut buf = [0u8; MAX_UPDATE_RESPONSE_BYTES];
    let mut flags = HeaderFlags::query(false);
    flags.set_opcode(OperationCode::UPDATE);
    let mut builder = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        flags,
        false,
    )?;
    builder.push_question(&Question::new(
        zone.clone(),
        RecordType::SOA,
        RecordClass::IN,
    ))?;
    for rr in prerequisites {
        if !builder.try_push_answer(rr)? {
            return Err(dnsr_proto::EncodeError::BufferTooSmall {
                required: MAX_UPDATE_RESPONSE_BYTES.saturating_add(1),
                available: MAX_UPDATE_RESPONSE_BYTES,
            });
        }
    }
    for rr in updates {
        if !builder.try_push_authority(rr)? {
            return Err(dnsr_proto::EncodeError::BufferTooSmall {
                required: MAX_UPDATE_RESPONSE_BYTES.saturating_add(1),
                available: MAX_UPDATE_RESPONSE_BYTES,
            });
        }
    }
    let len = builder.finish()?;
    let unsigned = buf.get(..len).unwrap_or(&[]);
    if let Some((key, now_secs)) = tsig {
        let mut signed = [0u8; MAX_UPDATE_RESPONSE_BYTES];
        let (slen, _) =
            sign_message(unsigned, key, now_secs, 300, None, &mut signed).map_err(|_| {
                dnsr_proto::EncodeError::BufferTooSmall {
                    required: signed.len().saturating_add(1),
                    available: signed.len(),
                }
            })?;
        return Ok(signed.get(..slen).unwrap_or(unsigned).to_vec());
    }
    Ok(unsigned.to_vec())
}
