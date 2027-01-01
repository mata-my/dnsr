//! Pure RFC 1034 section 4.3.2 authoritative DNS query processor.

use std::ops::Deref;
use std::sync::Arc;

use dnsr_proto::{
    EncodeError, HEADER_LEN, HeaderFlags, MAX_NAME_LEN, MessageBuilder, MessageView, Name, NameRef,
    OperationCode, OptRecord, Question, RData, RecordClass, RecordType, ResourceLimits,
    ResourceRecord, ResponseCode, Ttl, WireWriter,
};
use dnsr_zone::{FrozenZoneCatalog, LookupOutcome, Rrset, ZoneCatalog, ZoneSnapshot};

use crate::config::{AuthoritativeConfig, MIN_UDP_PAYLOAD_SIZE};

/// Fixed wire size of an empty EDNS(0) `OPT` pseudo-record (`0x00` + type + class + ttl + rdlen).
const EDNS_OPT_WIRE_LEN: usize = 11;

/// Metadata captured directly while encoding an authoritative DNS response, avoiding reparsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryResponseMeta {
    /// Total bytes written into the caller's output buffer.
    pub len: usize,
    /// Final response code (including EDNS extended codes such as `BADVERS`).
    pub rcode: ResponseCode,
    /// Queried record type when a single question was decoded.
    pub qtype: Option<RecordType>,
    /// `true` when the header truncation flag (`TC`) was set.
    pub truncated: bool,
}

enum ZoneHit<'a> {
    Borrowed(&'a ZoneSnapshot),
    Owned(Arc<ZoneSnapshot>),
}

impl Deref for ZoneHit<'_> {
    type Target = ZoneSnapshot;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(snap) => snap,
            Self::Owned(snap) => snap.as_ref(),
        }
    }
}

/// Optional CHAOS (`CH TXT`) identity answers for `version.bind.`, `version.server.`,
/// `hostname.bind.`, and `id.server.`.
///
/// Unset fields return `REFUSED` by default to prevent fingerprinting.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChaosIdentity {
    /// Optional `CH TXT` answer for `version.bind.` and `version.server.`.
    pub version: Option<String>,
    /// Optional `CH TXT` answer for `hostname.bind.` and `id.server.`.
    pub hostname: Option<String>,
}

/// Pure, socket-free authoritative DNS query engine backed by a [`ZoneCatalog`].
#[derive(Debug, Clone)]
pub struct AuthoritativeEngine {
    catalog: ZoneCatalog,
    config: AuthoritativeConfig,
    frozen: Option<FrozenZoneCatalog>,
    identity: Option<Arc<ChaosIdentity>>,
}

impl AuthoritativeEngine {
    /// Constructs a new `AuthoritativeEngine` serving zones from `catalog` under `config`.
    #[must_use]
    pub const fn new(catalog: ZoneCatalog, config: AuthoritativeConfig) -> Self {
        Self {
            catalog,
            config,
            frozen: None,
            identity: None,
        }
    }

    /// Constructs a new `AuthoritativeEngine` backed by a pre-frozen lock-free zone snapshot.
    ///
    /// Subsequent mutations to `catalog` are not observed on query lookups.
    #[must_use]
    pub fn new_frozen(catalog: ZoneCatalog, config: AuthoritativeConfig) -> Self {
        let frozen = catalog.freeze();
        Self {
            catalog,
            config,
            frozen: Some(frozen),
            identity: None,
        }
    }

    /// Attaches optional CHAOS (`CH TXT`) identity answers to this engine.
    #[must_use]
    pub fn with_identity(mut self, identity: ChaosIdentity) -> Self {
        if identity.version.is_some() || identity.hostname.is_some() {
            self.identity = Some(Arc::new(identity));
        } else {
            self.identity = None;
        }
        self
    }

    /// Returns a cloned `AuthoritativeEngine` with a frozen lock-free zone lookup index.
    #[must_use]
    pub fn freeze(&self) -> Self {
        Self {
            catalog: self.catalog.clone(),
            config: self.config,
            frozen: Some(self.catalog.freeze()),
            identity: self.identity.clone(),
        }
    }

    /// Returns a reference to the backing [`ZoneCatalog`].
    #[must_use]
    pub const fn catalog(&self) -> &ZoneCatalog {
        &self.catalog
    }

    /// Returns the active [`AuthoritativeConfig`].
    #[must_use]
    pub const fn config(&self) -> &AuthoritativeConfig {
        &self.config
    }

    fn find_zone_borrowed<'a>(
        &'a self,
        qname: NameRef<'_>,
        class: RecordClass,
    ) -> Option<ZoneHit<'a>> {
        if let Some(ref frozen) = self.frozen {
            frozen
                .find_zone_ref_for_class(qname, class)
                .map(ZoneHit::Borrowed)
        } else {
            self.catalog
                .find_zone_ref_for_class(qname, class)
                .map(ZoneHit::Owned)
        }
    }

    /// Returns the label count of the most specific authoritative zone covering `(qname, class)`.
    #[must_use]
    pub fn find_zone_label_count(&self, qname: NameRef<'_>, class: RecordClass) -> Option<usize> {
        self.find_zone_borrowed(qname, class)
            .map(|snap| snap.origin().label_count())
    }

    /// Handles a raw wire DNS query, writing the authoritative response into `out_buf`.
    ///
    /// Returns `Ok(None)` for runt packets shorter than 12 bytes (RFC 1035 silent drop).
    /// Malformed packets with a readable 12-byte header return a `FORMERR` response.
    pub fn handle_query(
        &self,
        query_wire: &[u8],
        out_buf: &mut [u8],
        is_tcp: bool,
    ) -> Result<Option<usize>, EncodeError> {
        self.handle_query_with_meta(query_wire, out_buf, is_tcp)
            .map(|opt| opt.map(|meta| meta.len))
    }

    /// Handles a raw wire DNS query and returns encoded response metadata without reparsing.
    pub fn handle_query_with_meta(
        &self,
        query_wire: &[u8],
        out_buf: &mut [u8],
        is_tcp: bool,
    ) -> Result<Option<QueryResponseMeta>, EncodeError> {
        if query_wire.len() < HEADER_LEN {
            return Ok(None);
        }
        if let Some(meta) = self.try_handle_wire_template(query_wire, out_buf, is_tcp) {
            return Ok(Some(meta));
        }
        let view = match MessageView::parse(query_wire, self.config.decode_limits) {
            Ok(v) => v,
            Err(_) => {
                let id = read_u16_be(query_wire, 0).unwrap_or(0);
                let qflags = HeaderFlags::from_u16(read_u16_be(query_wire, 2).unwrap_or(0));
                let meta = write_simple_error(out_buf, id, qflags, ResponseCode::FORMERR, None)?;
                return Ok(Some(meta));
            }
        };
        self.handle_query_view_with_meta(&view, out_buf, is_tcp)
            .map(Some)
    }

    /// Zero-parse, zero-allocation hot path serving pre-encoded exact-match `IN` responses from
    /// [`FrozenZoneCatalog`] with byte-for-byte wire equivalence to the full engine path.
    ///
    /// Returns `None` for any query requiring full parsing, EDNS options, `DO=1`, DNSSEC proofs,
    /// `NS`/`MX`/`SRV`/`CNAME`/`DNAME`/wildcards, truncation, or negative answers.
    fn try_handle_wire_template(
        &self,
        query_wire: &[u8],
        out_buf: &mut [u8],
        is_tcp: bool,
    ) -> Option<QueryResponseMeta> {
        let frozen = self.frozen.as_ref()?;
        // Minimum: 12-byte header + 1-byte root label + 2-byte qtype + 2-byte qclass.
        if query_wire.len() < 17 {
            return None;
        }
        let f0 = *query_wire.get(2)?;
        let f1 = *query_wire.get(3)?;
        // Require QR=0 (0x80), OPCODE=0 (0x78), TC=0 (0x02). Allow AA (ignored) and RD (echoed).
        if (f0 & 0xFA) != 0 {
            return None;
        }
        // Require QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT<=1.
        let qdcount = u16::from_be_bytes([*query_wire.get(4)?, *query_wire.get(5)?]);
        let ancount = u16::from_be_bytes([*query_wire.get(6)?, *query_wire.get(7)?]);
        let nscount = u16::from_be_bytes([*query_wire.get(8)?, *query_wire.get(9)?]);
        let arcount = u16::from_be_bytes([*query_wire.get(10)?, *query_wire.get(11)?]);
        if qdcount != 1 || ancount != 0 || nscount != 0 || arcount > 1 {
            return None;
        }

        // Single-pass uncompressed QNAME scan and ASCII lowercase into stack buffer.
        let mut lower_buf = [0u8; MAX_NAME_LEN];
        let mut had_uppercase = false;
        let mut offset = HEADER_LEN;
        let mut out_pos = 0usize;
        loop {
            let label_len = *query_wire.get(offset)?;
            // Reject compression pointers and reserved label tags (0x40, 0x80, 0xC0).
            if label_len >= 64 {
                return None;
            }
            let len_usize = usize::from(label_len);
            let dst_len = out_pos.checked_add(1)?.checked_add(len_usize)?;
            if dst_len > MAX_NAME_LEN {
                return None;
            }
            *lower_buf.get_mut(out_pos)? = label_len;
            offset = offset.checked_add(1)?;
            out_pos = out_pos.checked_add(1)?;
            if label_len == 0 {
                break;
            }
            let src_end = offset.checked_add(len_usize)?;
            let src_label = query_wire.get(offset..src_end)?;
            let dst_label = lower_buf.get_mut(out_pos..dst_len)?;
            for (dst_b, &src_b) in dst_label.iter_mut().zip(src_label.iter()) {
                if src_b.is_ascii_uppercase() {
                    had_uppercase = true;
                    *dst_b = src_b.to_ascii_lowercase();
                } else {
                    *dst_b = src_b;
                }
            }
            offset = src_end;
            out_pos = dst_len;
        }

        let qname_len = out_pos;
        let qtype_hi = *query_wire.get(offset)?;
        let qtype_lo = *query_wire.get(offset.checked_add(1)?)?;
        let qclass_hi = *query_wire.get(offset.checked_add(2)?)?;
        let qclass_lo = *query_wire.get(offset.checked_add(3)?)?;
        let qtype = u16::from_be_bytes([qtype_hi, qtype_lo]);
        let qclass = u16::from_be_bytes([qclass_hi, qclass_lo]);
        if qclass != 1 {
            return None;
        }
        offset = offset.checked_add(4)?;

        let server_udp_size = self.config.clamped_udp_payload_size();
        let (has_edns, opt_extra, udp_cap) = if arcount == 1 {
            let opt_end = offset.checked_add(EDNS_OPT_WIRE_LEN)?;
            if opt_end != query_wire.len() {
                return None;
            }
            let opt = query_wire.get(offset..opt_end)?;
            // Require owner=0x00, rtype=41 (OPT), version=0, DO=0, rdlen=0.
            if opt.first().copied()? != 0x00
                || opt.get(1).copied()? != 0x00
                || opt.get(2).copied()? != 0x29
                || opt.get(6).copied()? != 0x00
                || (opt.get(7).copied()? & 0x80) != 0x00
                || opt.get(9).copied()? != 0x00
                || opt.get(10).copied()? != 0x00
            {
                return None;
            }
            let client_udp_size = u16::from_be_bytes([opt.get(3).copied()?, opt.get(4).copied()?]);
            let negotiated = client_udp_size.clamp(MIN_UDP_PAYLOAD_SIZE, server_udp_size);
            (true, EDNS_OPT_WIRE_LEN, usize::from(negotiated))
        } else {
            if offset != query_wire.len() {
                return None;
            }
            (false, 0usize, usize::from(MIN_UDP_PAYLOAD_SIZE))
        };

        let effective_cap = if is_tcp {
            out_buf.len().min(usize::from(u16::MAX))
        } else {
            out_buf.len().min(udp_cap)
        };

        let lower_qname = lower_buf.get(..qname_len)?;
        let tmpl = frozen.lookup_wire_template(lower_qname, qtype, qclass)?;
        let tmpl_len = tmpl.bytes.len();
        let total_len = tmpl_len.checked_add(opt_extra)?;
        if total_len > effective_cap {
            return None;
        }

        let dst = out_buf.get_mut(..tmpl_len)?;
        dst.copy_from_slice(tmpl.bytes);
        // Patch QID and echo RD (0x01) + CD (0x10).
        *dst.first_mut()? = *query_wire.first()?;
        *dst.get_mut(1)? = *query_wire.get(1)?;
        *dst.get_mut(2)? = 0x84 | (f0 & 0x01);
        *dst.get_mut(3)? = f1 & 0x10;

        if had_uppercase {
            let qname_end = HEADER_LEN.checked_add(qname_len)?;
            dst.get_mut(HEADER_LEN..qname_end)?
                .copy_from_slice(query_wire.get(HEADER_LEN..qname_end)?);
        }

        if has_edns {
            *dst.get_mut(11)? = 1;
            let [u_hi, u_lo] = server_udp_size.to_be_bytes();
            out_buf.get_mut(tmpl_len..total_len)?.copy_from_slice(&[
                0x00, 0x00, 0x29, u_hi, u_lo, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]);
        }

        Some(QueryResponseMeta {
            len: total_len,
            rcode: ResponseCode::NOERROR,
            qtype: Some(RecordType::from_u16(qtype)),
            truncated: false,
        })
    }

    /// Handles an already-parsed [`MessageView`], writing the authoritative response into `out_buf`.
    pub fn handle_query_view(
        &self,
        query: &MessageView<'_>,
        out_buf: &mut [u8],
        is_tcp: bool,
    ) -> Result<usize, EncodeError> {
        self.handle_query_view_with_meta(query, out_buf, is_tcp)
            .map(|meta| meta.len)
    }

    /// Handles an already-parsed [`MessageView`] and returns encoded response metadata directly.
    pub fn handle_query_view_with_meta(
        &self,
        query: &MessageView<'_>,
        out_buf: &mut [u8],
        is_tcp: bool,
    ) -> Result<QueryResponseMeta, EncodeError> {
        let qheader = query.header();
        let qflags = qheader.flags;
        let server_udp_size = self.config.clamped_udp_payload_size();

        let (response_opt, udp_cap, dnssec_ok) =
            match negotiate_edns(query, out_buf, server_udp_size)? {
                EdnsDecision::Ready {
                    response_opt,
                    udp_cap,
                    dnssec_ok,
                } => (response_opt, udp_cap, dnssec_ok),
                EdnsDecision::BadVers(meta) => return Ok(meta),
            };

        let effective_cap = if is_tcp {
            out_buf.len().min(usize::from(u16::MAX))
        } else {
            out_buf.len().min(udp_cap)
        };
        let available = out_buf.len();
        let effective_buf =
            out_buf
                .get_mut(..effective_cap)
                .ok_or(EncodeError::BufferTooSmall {
                    required: effective_cap,
                    available,
                })?;

        if qflags.opcode() != OperationCode::QUERY {
            let question = if qheader.qdcount == 1 {
                query.questions().next().map(|q| q.to_owned_question())
            } else {
                None
            };
            return write_simple_error_with_opt(
                effective_buf,
                qheader.id,
                qflags,
                ResponseCode::NOTIMP,
                question.as_ref(),
                response_opt.as_ref(),
            );
        }

        if qheader.qdcount != 1 {
            return write_simple_error_with_opt(
                effective_buf,
                qheader.id,
                qflags,
                ResponseCode::FORMERR,
                None,
                response_opt.as_ref(),
            );
        }

        let Some(qref) = query.questions().next() else {
            return write_simple_error_with_opt(
                effective_buf,
                qheader.id,
                qflags,
                ResponseCode::FORMERR,
                None,
                response_opt.as_ref(),
            );
        };
        let qtype = qref.qtype();
        let qclass = qref.qclass();

        if !is_tcp && matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
            let question = qref.to_owned_question();
            return write_simple_error_with_opt(
                effective_buf,
                qheader.id,
                qflags,
                ResponseCode::NOTIMP,
                Some(&question),
                response_opt.as_ref(),
            );
        }

        // CHAOS identity hardening: refuse version/hostname/id queries unless explicitly configured.
        if qclass == RecordClass::CH
            && let Some(meta) = maybe_handle_chaos_identity(
                self.identity.as_deref(),
                effective_buf,
                qheader.id,
                qflags,
                &qref,
                response_opt.as_ref(),
            )?
        {
            return Ok(meta);
        }

        // Zero-allocation borrowed fast path for direct exact-hit responses without DNSSEC OK
        // or additional-section glue synthesis.
        if !dnssec_ok
            && !matches!(
                qtype,
                RecordType::NS
                    | RecordType::MX
                    | RecordType::SRV
                    | RecordType::CNAME
                    | RecordType::DNAME
                    | RecordType::ANY
                    | RecordType::AXFR
                    | RecordType::IXFR
            )
        {
            let mut qname_stack = [0u8; MAX_NAME_LEN];
            if let Ok(qname_len) = qref.qname().write_uncompressed(&mut qname_stack)
                && let Some(qname_bytes) = qname_stack.get(..qname_len)
                && let Ok(qname_ref) = NameRef::from_wire_uncompressed(qname_bytes)
                && let Some(snap) = self.find_zone_borrowed(qname_ref, qclass)
                && let Some(rrset) = snap.lookup_exact_borrowed(qname_ref, qtype)
            {
                let mut rflags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
                rflags.set_authoritative(true);
                rflags.set_recursion_available(false);
                return write_exact_borrowed_response(
                    effective_buf,
                    qheader.id,
                    rflags,
                    qname_ref,
                    qtype,
                    qclass,
                    rrset,
                    response_opt.as_ref(),
                );
            }
        }

        let question = qref.to_owned_question();
        let assembled = self.resolve_authoritative(&question, dnssec_ok);
        let mut rflags = HeaderFlags::response_from(qflags, assembled.rcode);
        rflags.set_authoritative(assembled.authoritative);
        rflags.set_recursion_available(false);

        write_response(
            effective_buf,
            qheader.id,
            rflags,
            Some(&question),
            &assembled.answers,
            &assembled.authorities,
            &assembled.additionals,
            response_opt.as_ref(),
        )
    }

    fn resolve_authoritative(&self, question: &Question, dnssec_ok: bool) -> AssembledResponse {
        let mut current_qname = question.qname.clone();
        let qtype = question.qtype;
        let qclass = question.qclass;

        let mut visited: Vec<Name> = Vec::with_capacity(self.config.max_cname_depth.min(16));
        let mut answers: Vec<Vec<ResourceRecord>> = Vec::new();
        let mut authorities: Vec<Vec<ResourceRecord>> = Vec::new();
        let mut additionals: Vec<Vec<ResourceRecord>> = Vec::new();
        let mut authoritative = false;
        let mut rcode = ResponseCode::NOERROR;

        for step in 0..=self.config.max_cname_depth {
            let Some(snap) = self.find_zone_borrowed(current_qname.as_name_ref(), qclass) else {
                if step == 0 {
                    rcode = ResponseCode::REFUSED;
                    authoritative = false;
                }
                break;
            };

            match snap.lookup(&current_qname, qtype) {
                LookupOutcome::OutOfZone => {
                    if step == 0 {
                        rcode = ResponseCode::REFUSED;
                        authoritative = false;
                    }
                    break;
                }
                LookupOutcome::Exact { rrset, rrsig } => {
                    authoritative = true;
                    answers.push(rrset.to_records());
                    if dnssec_ok && let Some(sig) = rrsig {
                        answers.push(sig.to_records());
                    }
                    break;
                }
                LookupOutcome::Wildcard {
                    synthesized, rrsig, ..
                } => {
                    authoritative = true;
                    answers.push(synthesized.to_records());
                    if dnssec_ok {
                        if let Some(sig) = rrsig {
                            answers.push(sig.to_records());
                        }
                        let mut seen = Vec::new();
                        if let Some(param) = snap.nsec3_param() {
                            let ce = snap.closest_encloser(&current_qname);
                            push_nsec3_exact(&mut authorities, &mut seen, &snap, param, &ce);
                            if let Some(nc) = next_closer_name(&current_qname, &ce) {
                                push_nsec3_covering(&mut authorities, &mut seen, &snap, param, &nc);
                            }
                        } else {
                            push_nsec_proof(
                                &mut authorities,
                                &mut seen,
                                snap.covering_nsec_with_sig(&current_qname),
                            );
                        }
                    }
                    break;
                }
                LookupOutcome::NoData { owner, soa, .. } => {
                    authoritative = true;
                    rcode = ResponseCode::NOERROR;
                    push_negative_soa(&mut authorities, &snap, &soa, dnssec_ok);
                    if dnssec_ok {
                        let mut seen = Vec::new();
                        if let Some(param) = snap.nsec3_param() {
                            if !push_nsec3_exact(&mut authorities, &mut seen, &snap, param, &owner)
                            {
                                let ce = snap.closest_encloser(&owner);
                                push_nsec3_exact(&mut authorities, &mut seen, &snap, param, &ce);
                                if let Some(nc) = next_closer_name(&owner, &ce) {
                                    push_nsec3_covering(
                                        &mut authorities,
                                        &mut seen,
                                        &snap,
                                        param,
                                        &nc,
                                    );
                                }
                            }
                        } else {
                            let proof = snap
                                .nsec_with_sig(&owner)
                                .or_else(|| snap.covering_nsec_with_sig(&owner));
                            push_nsec_proof(&mut authorities, &mut seen, proof);
                        }
                    }
                    break;
                }
                LookupOutcome::WildcardNoData {
                    source_of_synthesis,
                    soa,
                } => {
                    authoritative = true;
                    rcode = ResponseCode::NOERROR;
                    push_negative_soa(&mut authorities, &snap, &soa, dnssec_ok);
                    if dnssec_ok {
                        let mut seen = Vec::new();
                        if let Some(param) = snap.nsec3_param() {
                            let ce = snap.closest_encloser(&current_qname);
                            push_nsec3_exact(&mut authorities, &mut seen, &snap, param, &ce);
                            if let Some(nc) = next_closer_name(&current_qname, &ce) {
                                push_nsec3_covering(&mut authorities, &mut seen, &snap, param, &nc);
                            }
                            push_nsec3_exact(
                                &mut authorities,
                                &mut seen,
                                &snap,
                                param,
                                &source_of_synthesis,
                            );
                        } else {
                            push_nsec_proof(
                                &mut authorities,
                                &mut seen,
                                snap.nsec_with_sig(&source_of_synthesis),
                            );
                            push_nsec_proof(
                                &mut authorities,
                                &mut seen,
                                snap.covering_nsec_with_sig(&current_qname),
                            );
                        }
                    }
                    break;
                }
                LookupOutcome::NxDomain {
                    soa,
                    closest_encloser,
                } => {
                    authoritative = true;
                    rcode = ResponseCode::NXDOMAIN;
                    push_negative_soa(&mut authorities, &snap, &soa, dnssec_ok);
                    if dnssec_ok {
                        let mut seen = Vec::new();
                        if let Some(param) = snap.nsec3_param() {
                            push_nsec3_exact(
                                &mut authorities,
                                &mut seen,
                                &snap,
                                param,
                                &closest_encloser,
                            );
                            if let Some(nc) = next_closer_name(&current_qname, &closest_encloser) {
                                push_nsec3_covering(&mut authorities, &mut seen, &snap, param, &nc);
                            }
                            if let Some(wildcard) = make_wildcard_name(&closest_encloser) {
                                push_nsec3_covering(
                                    &mut authorities,
                                    &mut seen,
                                    &snap,
                                    param,
                                    &wildcard,
                                );
                            }
                        } else {
                            push_nsec_proof(
                                &mut authorities,
                                &mut seen,
                                snap.covering_nsec_with_sig(&current_qname),
                            );
                            if let Some(wildcard) = make_wildcard_name(&closest_encloser) {
                                push_nsec_proof(
                                    &mut authorities,
                                    &mut seen,
                                    snap.covering_nsec_with_sig(&wildcard),
                                );
                            }
                        }
                    }
                    break;
                }
                LookupOutcome::Delegation(referral) => {
                    if step == 0 {
                        authoritative = false;
                        rcode = ResponseCode::NOERROR;
                        authorities.push(referral.ns.to_records());
                        if let Some(ds) = referral.ds {
                            authorities.push(ds.to_records());
                            if dnssec_ok
                                && let Some(ds_sig) =
                                    snap.rrsig_for_type(&referral.zone_cut, RecordType::DS)
                            {
                                authorities.push(ds_sig.to_records());
                            }
                        } else if dnssec_ok {
                            let mut seen = Vec::new();
                            if let Some(param) = snap.nsec3_param() {
                                if !push_nsec3_exact(
                                    &mut authorities,
                                    &mut seen,
                                    &snap,
                                    param,
                                    &referral.zone_cut,
                                ) {
                                    let ce = snap.closest_encloser(&referral.zone_cut);
                                    push_nsec3_exact(
                                        &mut authorities,
                                        &mut seen,
                                        &snap,
                                        param,
                                        &ce,
                                    );
                                    if let Some(nc) = next_closer_name(&referral.zone_cut, &ce) {
                                        push_nsec3_covering(
                                            &mut authorities,
                                            &mut seen,
                                            &snap,
                                            param,
                                            &nc,
                                        );
                                    }
                                }
                            } else {
                                push_nsec_proof(
                                    &mut authorities,
                                    &mut seen,
                                    snap.nsec_with_sig(&referral.zone_cut),
                                );
                            }
                        }
                        if !self.config.minimal_responses {
                            for glue_rrset in referral.glue {
                                additionals.push(glue_rrset.to_records());
                            }
                        }
                    }
                    break;
                }
                LookupOutcome::Cname { rrset, rrsig, .. }
                | LookupOutcome::WildcardCname {
                    synthesized: rrset,
                    rrsig,
                    ..
                } => {
                    authoritative = true;
                    answers.push(rrset.to_records());
                    if dnssec_ok && let Some(sig) = rrsig {
                        answers.push(sig.to_records());
                    }
                    let Some(target) = extract_cname_target(&rrset) else {
                        break;
                    };
                    if step == self.config.max_cname_depth
                        || target == current_qname
                        || visited.iter().any(|n| n == &target)
                    {
                        break;
                    }
                    visited.push(current_qname);
                    current_qname = target;
                }
                LookupOutcome::Dname {
                    owner,
                    rrset,
                    rrsig,
                } => {
                    authoritative = true;
                    answers.push(rrset.to_records());
                    if dnssec_ok && let Some(sig) = rrsig {
                        answers.push(sig.to_records());
                    }
                    let Some(dname_target) = extract_dname_target(&rrset) else {
                        break;
                    };
                    let Some(cname_target) =
                        substitute_dname(&current_qname, &owner, &dname_target)
                    else {
                        rcode = ResponseCode::YXDOMAIN;
                        break;
                    };
                    let synth_cname = ResourceRecord::new(
                        current_qname.clone(),
                        qclass,
                        rrset.ttl(),
                        RData::CNAME(cname_target.clone()),
                    );
                    answers.push(vec![synth_cname]);
                    if qtype == RecordType::CNAME
                        || step == self.config.max_cname_depth
                        || cname_target == current_qname
                        || visited.iter().any(|n| n == &cname_target)
                    {
                        break;
                    }
                    visited.push(current_qname);
                    current_qname = cname_target;
                }
            }
        }

        AssembledResponse {
            rcode,
            authoritative,
            answers,
            authorities,
            additionals,
        }
    }
}

struct AssembledResponse {
    rcode: ResponseCode,
    authoritative: bool,
    answers: Vec<Vec<ResourceRecord>>,
    authorities: Vec<Vec<ResourceRecord>>,
    additionals: Vec<Vec<ResourceRecord>>,
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let b0 = bytes.get(offset).copied()?;
    let b1 = bytes.get(offset.checked_add(1)?).copied()?;
    Some(u16::from_be_bytes([b0, b1]))
}

fn cap_negative_soa(soa: &Rrset) -> Vec<ResourceRecord> {
    soa.to_records()
        .into_iter()
        .map(|mut rr| {
            if let RData::SOA(ref s) = rr.rdata {
                rr.ttl = rr.ttl.min(s.minimum_ttl());
            }
            rr
        })
        .collect()
}

fn push_negative_soa(
    authorities: &mut Vec<Vec<ResourceRecord>>,
    snap: &dnsr_zone::ZoneSnapshot,
    soa: &Rrset,
    dnssec_ok: bool,
) {
    let capped = cap_negative_soa(soa);
    let capped_ttl = capped.first().map(|rr| rr.ttl);
    authorities.push(capped);
    if dnssec_ok && let Some(soa_sig) = snap.rrsig_for_type(snap.origin(), RecordType::SOA) {
        let mut recs = soa_sig.to_records();
        if let Some(ttl) = capped_ttl {
            for rr in &mut recs {
                rr.ttl = rr.ttl.min(ttl);
            }
        }
        authorities.push(recs);
    }
}

fn push_nsec_proof(
    authorities: &mut Vec<Vec<ResourceRecord>>,
    seen_owners: &mut Vec<Name>,
    proof: Option<(Rrset, Option<Rrset>)>,
) {
    let Some((nsec, sig)) = proof else {
        return;
    };
    if seen_owners.iter().any(|n| n == nsec.owner()) {
        return;
    }
    seen_owners.push(nsec.owner().clone());
    authorities.push(nsec.to_records());
    if let Some(rrsig) = sig {
        authorities.push(rrsig.to_records());
    }
}

fn push_nsec3_exact(
    authorities: &mut Vec<Vec<ResourceRecord>>,
    seen_owners: &mut Vec<Name>,
    snap: &dnsr_zone::ZoneSnapshot,
    param: &dnsr_proto::Nsec3Param,
    name: &Name,
) -> bool {
    let Ok(digest) =
        dnsr_dnssec::nsec3_hash(name, param.hash_algorithm, param.iterations, &param.salt)
    else {
        return false;
    };
    let proof = snap.nsec3_by_hash(&digest);
    let found = proof.is_some();
    push_nsec_proof(authorities, seen_owners, proof);
    found
}

fn push_nsec3_covering(
    authorities: &mut Vec<Vec<ResourceRecord>>,
    seen_owners: &mut Vec<Name>,
    snap: &dnsr_zone::ZoneSnapshot,
    param: &dnsr_proto::Nsec3Param,
    name: &Name,
) {
    let Ok(digest) =
        dnsr_dnssec::nsec3_hash(name, param.hash_algorithm, param.iterations, &param.salt)
    else {
        return;
    };
    push_nsec_proof(
        authorities,
        seen_owners,
        snap.covering_nsec3_with_sig(&digest),
    );
}

fn next_closer_name(qname: &Name, closest_encloser: &Name) -> Option<Name> {
    let q_labels = qname.label_count();
    let ce_labels = closest_encloser.label_count();
    if q_labels <= ce_labels {
        return None;
    }
    let skip = q_labels.saturating_sub(ce_labels.saturating_add(1));
    let mut wire = Vec::with_capacity(qname.wire_len());
    for label in qname.as_name_ref().labels().skip(skip) {
        let raw = label.as_bytes();
        wire.push(u8::try_from(raw.len()).ok()?);
        wire.extend_from_slice(raw);
    }
    wire.push(0);
    Name::from_wire_uncompressed(&wire).ok()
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

fn extract_cname_target(rrset: &Rrset) -> Option<Name> {
    rrset.rdata().iter().find_map(|d| match d {
        RData::CNAME(target) => Some(target.clone()),
        _ => None,
    })
}

fn extract_dname_target(rrset: &Rrset) -> Option<Name> {
    rrset.rdata().iter().find_map(|d| match d {
        RData::DNAME(target) => Some(target.clone()),
        _ => None,
    })
}

/// Replaces the `dname_owner` suffix of `qname` with `dname_target` per RFC 6672 section 2.2.
///
/// Returns `None` if the synthesized domain name exceeds 255 wire octets (`YXDOMAIN`).
fn substitute_dname(qname: &Name, dname_owner: &Name, dname_target: &Name) -> Option<Name> {
    if qname == dname_owner || !qname.is_subdomain_of(dname_owner) {
        return None;
    }
    let owner_wire = dname_owner.as_wire();
    let qname_wire = qname.as_wire();
    if qname_wire.len() < owner_wire.len() {
        return None;
    }
    let prefix_len = qname_wire.len().checked_sub(owner_wire.len())?;
    let target_wire = dname_target.as_wire();
    let total_len = prefix_len.checked_add(target_wire.len())?;
    if total_len > MAX_NAME_LEN {
        return None;
    }
    let prefix = qname_wire.get(..prefix_len)?;
    let mut wire = Vec::with_capacity(total_len);
    wire.extend_from_slice(prefix);
    wire.extend_from_slice(target_wire);
    Name::from_wire_uncompressed(&wire).ok()
}

/// Handles a query when no DNS view matches the client IP.
///
/// Drops runt packets shorter than 12 bytes (`Ok(None)`). Otherwise emits `REFUSED`
/// (`QR=1, AA=0, RA=0`), echoing the query ID, question (when decodable), and EDNS(0)
/// `OPT` / `BADVERS` when applicable.
pub(crate) fn write_refused_query_with_meta(
    query_wire: &[u8],
    out_buf: &mut [u8],
    is_tcp: bool,
    limits: ResourceLimits,
    server_udp_size: u16,
) -> Result<Option<QueryResponseMeta>, EncodeError> {
    if query_wire.len() < HEADER_LEN {
        return Ok(None);
    }
    let view = match MessageView::parse(query_wire, limits) {
        Ok(v) => v,
        Err(_) => {
            let id = read_u16_be(query_wire, 0).unwrap_or(0);
            let qflags = HeaderFlags::from_u16(read_u16_be(query_wire, 2).unwrap_or(0));
            let meta = write_simple_error(out_buf, id, qflags, ResponseCode::REFUSED, None)?;
            return Ok(Some(meta));
        }
    };
    let qheader = view.header();
    let qflags = qheader.flags;
    let (response_opt, udp_cap) = match negotiate_edns(&view, out_buf, server_udp_size)? {
        EdnsDecision::Ready {
            response_opt,
            udp_cap,
            ..
        } => (response_opt, udp_cap),
        EdnsDecision::BadVers(meta) => return Ok(Some(meta)),
    };
    let effective_cap = if is_tcp {
        out_buf.len().min(usize::from(u16::MAX))
    } else {
        out_buf.len().min(udp_cap)
    };
    let available = out_buf.len();
    let effective_buf = out_buf
        .get_mut(..effective_cap)
        .ok_or(EncodeError::BufferTooSmall {
            required: effective_cap,
            available,
        })?;
    let question = if qheader.qdcount == 1 {
        view.questions().next().map(|q| q.to_owned_question())
    } else {
        None
    };
    let meta = write_simple_error_with_opt(
        effective_buf,
        qheader.id,
        qflags,
        ResponseCode::REFUSED,
        question.as_ref(),
        response_opt.as_ref(),
    )?;
    Ok(Some(meta))
}

enum EdnsDecision {
    Ready {
        response_opt: Option<OptRecord>,
        udp_cap: usize,
        dnssec_ok: bool,
    },
    BadVers(QueryResponseMeta),
}

fn negotiate_edns(
    query: &MessageView<'_>,
    out_buf: &mut [u8],
    server_udp_size: u16,
) -> Result<EdnsDecision, EncodeError> {
    let qheader = query.header();
    let qflags = qheader.flags;
    let client_opt = query.edns();
    let dnssec_ok = client_opt.is_some_and(|opt| opt.dnssec_ok());

    match client_opt {
        Some(opt) => {
            if opt.version() > 0 {
                let badvers_opt = OptRecord::default()
                    .with_udp_payload_size(server_udp_size)
                    .with_extended_rcode(ResponseCode::BADVERS.extended_part())
                    .with_dnssec_ok(dnssec_ok);
                let question = if qheader.qdcount == 1 {
                    query.questions().next().map(|q| q.to_owned_question())
                } else {
                    None
                };
                let mut meta =
                    write_badvers(out_buf, qheader.id, qflags, question.as_ref(), &badvers_opt)?;
                meta.rcode = ResponseCode::BADVERS;
                return Ok(EdnsDecision::BadVers(meta));
            }
            let negotiated = opt
                .udp_payload_size()
                .clamp(MIN_UDP_PAYLOAD_SIZE, server_udp_size);
            let resp_opt = OptRecord::default()
                .with_udp_payload_size(server_udp_size)
                .with_dnssec_ok(dnssec_ok);
            Ok(EdnsDecision::Ready {
                response_opt: Some(resp_opt),
                udp_cap: usize::from(negotiated),
                dnssec_ok,
            })
        }
        None => Ok(EdnsDecision::Ready {
            response_opt: None,
            udp_cap: usize::from(MIN_UDP_PAYLOAD_SIZE),
            dnssec_ok,
        }),
    }
}

fn write_simple_error(
    out_buf: &mut [u8],
    id: u16,
    qflags: HeaderFlags,
    rcode: ResponseCode,
    question: Option<&Question>,
) -> Result<QueryResponseMeta, EncodeError> {
    write_simple_error_with_opt(out_buf, id, qflags, rcode, question, None)
}

fn write_simple_error_with_opt(
    out_buf: &mut [u8],
    id: u16,
    qflags: HeaderFlags,
    rcode: ResponseCode,
    question: Option<&Question>,
    opt: Option<&OptRecord>,
) -> Result<QueryResponseMeta, EncodeError> {
    let mut flags = HeaderFlags::response_from(qflags, rcode);
    flags.set_authoritative(false);
    flags.set_recursion_available(false);
    write_response(out_buf, id, flags, question, &[], &[], &[], opt)
}

fn maybe_handle_chaos_identity(
    identity: Option<&ChaosIdentity>,
    out_buf: &mut [u8],
    id: u16,
    qflags: HeaderFlags,
    qref: &dnsr_proto::QuestionRef<'_>,
    response_opt: Option<&OptRecord>,
) -> Result<Option<QueryResponseMeta>, EncodeError> {
    let mut name_buf = [0u8; MAX_NAME_LEN];
    let Ok(nlen) = qref.qname().write_uncompressed(&mut name_buf) else {
        return Ok(None);
    };
    let Some(raw) = name_buf.get_mut(..nlen) else {
        return Ok(None);
    };
    for b in raw.iter_mut() {
        *b = b.to_ascii_lowercase();
    }
    let kind = match &*raw {
        b"\x07version\x04bind\x00" | b"\x07version\x06server\x00" => ChaosField::Version,
        b"\x08hostname\x04bind\x00" | b"\x02id\x06server\x00" => ChaosField::Hostname,
        _ => return Ok(None),
    };
    let qtype = qref.qtype();
    let question = qref.to_owned_question();
    let configured = identity.and_then(|id_cfg| match kind {
        ChaosField::Version => id_cfg.version.as_deref(),
        ChaosField::Hostname => id_cfg.hostname.as_deref(),
    });
    let Some(text) = configured else {
        return write_simple_error_with_opt(
            out_buf,
            id,
            qflags,
            ResponseCode::REFUSED,
            Some(&question),
            response_opt,
        )
        .map(Some);
    };
    if !matches!(qtype, RecordType::TXT | RecordType::ANY) {
        let mut rflags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
        rflags.set_authoritative(true);
        rflags.set_recursion_available(false);
        return write_response(
            out_buf,
            id,
            rflags,
            Some(&question),
            &[],
            &[],
            &[],
            response_opt,
        )
        .map(Some);
    }
    let mut txt_wire = Vec::with_capacity(text.len().saturating_add(4));
    if text.is_empty() {
        txt_wire.push(0);
    } else {
        for chunk in text.as_bytes().chunks(255) {
            let Ok(len_u8) = u8::try_from(chunk.len()) else {
                return Ok(None);
            };
            txt_wire.push(len_u8);
            txt_wire.extend_from_slice(chunk);
        }
    }
    let Ok(txt) = dnsr_proto::Txt::from_wire(&txt_wire) else {
        return Ok(None);
    };
    let answer = ResourceRecord::new(
        question.qname.clone(),
        RecordClass::CH,
        Ttl::from_wire(0),
        RData::TXT(txt),
    );
    let mut rflags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    rflags.set_authoritative(true);
    rflags.set_recursion_available(false);
    write_response(
        out_buf,
        id,
        rflags,
        Some(&question),
        &[vec![answer]],
        &[],
        &[],
        response_opt,
    )
    .map(Some)
}

enum ChaosField {
    Version,
    Hostname,
}

fn write_badvers(
    out_buf: &mut [u8],
    id: u16,
    qflags: HeaderFlags,
    question: Option<&Question>,
    opt: &OptRecord,
) -> Result<QueryResponseMeta, EncodeError> {
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(false);
    write_response(out_buf, id, flags, question, &[], &[], &[], Some(opt))
}

#[allow(clippy::too_many_arguments)]
fn write_response(
    out_buf: &mut [u8],
    id: u16,
    flags: HeaderFlags,
    question: Option<&Question>,
    answers: &[Vec<ResourceRecord>],
    authorities: &[Vec<ResourceRecord>],
    additionals: &[Vec<ResourceRecord>],
    opt: Option<&OptRecord>,
) -> Result<QueryResponseMeta, EncodeError> {
    let body_cap = if opt.is_some() {
        if out_buf.len() < EDNS_OPT_WIRE_LEN {
            return Err(EncodeError::BufferTooSmall {
                required: EDNS_OPT_WIRE_LEN,
                available: out_buf.len(),
            });
        }
        out_buf.len().saturating_sub(EDNS_OPT_WIRE_LEN)
    } else {
        out_buf.len()
    };

    let (body_len, truncated) = {
        let available = out_buf.len();
        let body_slice = out_buf
            .get_mut(..body_cap)
            .ok_or(EncodeError::BufferTooSmall {
                required: body_cap,
                available,
            })?;
        let writer = WireWriter::new(body_slice, ResourceLimits::DEFAULT);
        let mut builder = MessageBuilder::new(writer, id, flags, true)?;
        if let Some(q) = question {
            builder.push_question(q)?;
        }
        let mut truncated = false;
        for rrset in answers {
            if !builder.try_push_answer_rrset(rrset)? {
                truncated = true;
                break;
            }
        }
        if !truncated {
            for rrset in authorities {
                if !builder.try_push_authority_rrset(rrset)? {
                    truncated = true;
                    break;
                }
            }
        }
        if !truncated {
            for rrset in additionals {
                if !builder.try_push_additional_rrset(rrset)? {
                    break;
                }
            }
        }
        let len = builder.finish()?;
        (len, truncated)
    };

    let total_len = append_opt_trailer(out_buf, body_len, opt)?;

    Ok(QueryResponseMeta {
        len: total_len,
        rcode: flags.rcode(),
        qtype: question.map(|q| q.qtype),
        truncated,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_exact_borrowed_response(
    out_buf: &mut [u8],
    id: u16,
    flags: HeaderFlags,
    qname: NameRef<'_>,
    qtype: RecordType,
    qclass: RecordClass,
    rrset: &Rrset,
    opt: Option<&OptRecord>,
) -> Result<QueryResponseMeta, EncodeError> {
    let body_cap = if opt.is_some() {
        if out_buf.len() < EDNS_OPT_WIRE_LEN {
            return Err(EncodeError::BufferTooSmall {
                required: EDNS_OPT_WIRE_LEN,
                available: out_buf.len(),
            });
        }
        out_buf.len().saturating_sub(EDNS_OPT_WIRE_LEN)
    } else {
        out_buf.len()
    };

    let (body_len, truncated) = {
        let available = out_buf.len();
        let body_slice = out_buf
            .get_mut(..body_cap)
            .ok_or(EncodeError::BufferTooSmall {
                required: body_cap,
                available,
            })?;
        let writer = WireWriter::new(body_slice, ResourceLimits::DEFAULT);
        let mut builder = MessageBuilder::new(writer, id, flags, true)?;
        builder.push_question_ref(qname, qtype, qclass)?;
        let truncated = !builder.try_push_answer_rrset_ref(
            rrset.owner().as_name_ref(),
            rrset.rclass(),
            rrset.ttl(),
            rrset.rdata(),
        )?;
        let len = builder.finish()?;
        (len, truncated)
    };

    let total_len = append_opt_trailer(out_buf, body_len, opt)?;

    Ok(QueryResponseMeta {
        len: total_len,
        rcode: flags.rcode(),
        qtype: Some(qtype),
        truncated,
    })
}

fn append_opt_trailer(
    out_buf: &mut [u8],
    body_len: usize,
    opt: Option<&OptRecord>,
) -> Result<usize, EncodeError> {
    let Some(opt_rec) = opt else {
        return Ok(body_len);
    };
    let tail = out_buf
        .get_mut(body_len..)
        .ok_or(EncodeError::BufferTooSmall {
            required: EDNS_OPT_WIRE_LEN,
            available: 0,
        })?;
    let mut opt_writer = WireWriter::new(tail, ResourceLimits::DEFAULT);
    opt_rec.encode(&mut opt_writer)?;
    let opt_len = opt_writer.position();
    let existing_ar = read_u16_be(out_buf, 10).unwrap_or(0);
    let new_ar = existing_ar
        .checked_add(1)
        .ok_or(EncodeError::ResourceLimitExceeded {
            limit: "max_section_records",
        })?;
    let [ar_hi, ar_lo] = new_ar.to_be_bytes();
    if let Some(slot) = out_buf.get_mut(10) {
        *slot = ar_hi;
    }
    if let Some(slot) = out_buf.get_mut(11) {
        *slot = ar_lo;
    }
    Ok(body_len.saturating_add(opt_len))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr_proto::{RDataRef, RecordClass, Serial};
    use dnsr_zone::{ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};

    use super::*;

    fn make_engine(minimal_responses: bool) -> AuthoritativeEngine {
        let origin = Name::from_presentation("example.my.").unwrap();
        let src = "\
$TTL 600
@ IN SOA ns1.example.my. hostmaster.example.my. 2026123101 3600 900 1209600 120
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
www IN A 192.0.2.10
www IN RRSIG A 13 2 600 20261231235959 20260101000000 12345 example.my. AQIDBA==
*.wild IN TXT \"wild-answer\"
sub.ent IN A 192.0.2.20
sub IN NS ns1.sub.example.my.
sub IN NS ns1.sib.example.my.
sub IN DS 12345 13 2 DEADBEEF
ns1.sub IN A 198.51.100.1
sib IN NS ns1.sib.example.my.
ns1.sib IN A 203.0.113.1
c1 IN CNAME c2.example.my.
c2 IN CNAME www.example.my.
loop1 IN CNAME loop2.example.my.
loop2 IN CNAME loop1.example.my.
ext IN CNAME target.external.org.
d1 IN DNAME dest.example.my.
dest IN A 192.0.2.30
sub.dest IN A 192.0.2.31
";
        let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(2026123101), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert_or_publish(snap).unwrap();
        let cfg = AuthoritativeConfig {
            minimal_responses,
            ..AuthoritativeConfig::default()
        };
        AuthoritativeEngine::new(catalog, cfg)
    }

    fn build_query(
        qname: &str,
        qtype: RecordType,
        opcode: OperationCode,
        opt: Option<OptRecord>,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut flags = HeaderFlags::query(true);
        flags.set_opcode(opcode);
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x4242,
            flags,
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation(qname).unwrap(),
            qtype,
            RecordClass::IN,
        ))
        .unwrap();
        if let Some(o) = opt {
            b.set_edns(&o).unwrap();
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn query_and_parse(engine: &AuthoritativeEngine, query: &[u8], is_tcp: bool) -> Vec<u8> {
        let mut out = vec![0u8; 4096];
        let len = engine
            .handle_query(query, &mut out, is_tcp)
            .unwrap()
            .unwrap();
        out.truncate(len);
        out
    }

    #[test]
    fn exact_wildcard_ent_and_dnssec_do_bit() {
        let engine = make_engine(false);

        // Exact A without DO omits RRSIG; AA=1, RA=0.
        let q = build_query("www.example.my.", RecordType::A, OperationCode::QUERY, None);
        let raw = query_and_parse(&engine, &q, false);
        let view = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
        assert!(view.header().flags.is_authoritative());
        assert!(!view.header().flags.recursion_available());
        assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
        assert_eq!(view.answers().count(), 1);

        // Exact A with DO=1 includes covering RRSIG and echoes OPT.
        let q_do = build_query(
            "www.example.my.",
            RecordType::A,
            OperationCode::QUERY,
            Some(OptRecord::default().with_dnssec_ok(true)),
        );
        let raw_do = query_and_parse(&engine, &q_do, false);
        let view_do = MessageView::parse(&raw_do, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_do.answers().count(), 2);
        assert!(view_do.edns().unwrap().dnssec_ok());

        // Wildcard synthesis rewrites owner to qname.
        let qw = build_query(
            "hit.wild.example.my.",
            RecordType::TXT,
            OperationCode::QUERY,
            None,
        );
        let raw_w = query_and_parse(&engine, &qw, false);
        let view_w = MessageView::parse(&raw_w, ResourceLimits::DEFAULT).unwrap();
        assert!(view_w.header().flags.is_authoritative());
        assert_eq!(
            view_w.answers().next().unwrap().name(),
            Name::from_presentation("hit.wild.example.my.").unwrap()
        );

        // ENT returns NOERROR + SOA (RFC 2308 negative TTL capped to minimum=120).
        let qent = build_query("ent.example.my.", RecordType::A, OperationCode::QUERY, None);
        let raw_ent = query_and_parse(&engine, &qent, false);
        let view_ent = MessageView::parse(&raw_ent, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_ent.header().flags.rcode(), ResponseCode::NOERROR);
        assert_eq!(view_ent.answers().count(), 0);
        let soa = view_ent.authorities().next().unwrap();
        assert_eq!(soa.ttl().as_seconds(), 120);

        // NXDOMAIN returns NXDOMAIN + capped SOA.
        let qnx = build_query(
            "missing.example.my.",
            RecordType::A,
            OperationCode::QUERY,
            None,
        );
        let raw_nx = query_and_parse(&engine, &qnx, false);
        let view_nx = MessageView::parse(&raw_nx, ResourceLimits::DEFAULT).unwrap();
        assert!(view_nx.header().flags.is_authoritative());
        assert_eq!(view_nx.header().flags.rcode(), ResponseCode::NXDOMAIN);
        assert_eq!(
            view_nx.authorities().next().unwrap().ttl().as_seconds(),
            120
        );
    }

    #[test]
    fn delegation_glue_ds_at_cut_and_minimal_responses() {
        let engine = make_engine(false);
        let q = build_query(
            "www.sub.example.my.",
            RecordType::A,
            OperationCode::QUERY,
            None,
        );
        let raw = query_and_parse(&engine, &q, false);
        let view = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
        assert!(!view.header().flags.is_authoritative());
        assert!(!view.header().flags.recursion_available());
        assert_eq!(view.answers().count(), 0);
        assert_eq!(view.authorities().count(), 3); // 2 NS + 1 DS
        assert_eq!(view.additionals().count(), 2); // in-domain + sibling glue

        // DS at delegation cut answered authoritatively (AA=1).
        let qds = build_query(
            "sub.example.my.",
            RecordType::DS,
            OperationCode::QUERY,
            None,
        );
        let raw_ds = query_and_parse(&engine, &qds, false);
        let view_ds = MessageView::parse(&raw_ds, ResourceLimits::DEFAULT).unwrap();
        assert!(view_ds.header().flags.is_authoritative());
        assert_eq!(view_ds.answers().count(), 1);

        // minimal_responses omits additional glue.
        let minimal = make_engine(true);
        let raw_m = query_and_parse(&minimal, &q, false);
        let view_m = MessageView::parse(&raw_m, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_m.additionals().count(), 0);
    }

    #[test]
    fn cname_chaining_loop_external_and_dname_yxdomain() {
        let engine = make_engine(false);

        // In-zone CNAME chain resolves to www A record.
        let q = build_query("c1.example.my.", RecordType::A, OperationCode::QUERY, None);
        let raw = query_and_parse(&engine, &q, false);
        let view = MessageView::parse(&raw, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
        assert_eq!(view.answers().count(), 3); // c1 CNAME c2, c2 CNAME www, www A
        let last = view.answers().last().unwrap();
        assert_eq!(last.rdata(), RDataRef::A(Ipv4Addr::new(192, 0, 2, 10)));

        // CNAME loop terminates cleanly with 2 records.
        let qloop = build_query(
            "loop1.example.my.",
            RecordType::A,
            OperationCode::QUERY,
            None,
        );
        let raw_l = query_and_parse(&engine, &qloop, false);
        let view_l = MessageView::parse(&raw_l, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_l.answers().count(), 2);

        // Out-of-zone CNAME target stops without recursing (AA=1, RA=0).
        let qext = build_query("ext.example.my.", RecordType::A, OperationCode::QUERY, None);
        let raw_e = query_and_parse(&engine, &qext, false);
        let view_e = MessageView::parse(&raw_e, ResourceLimits::DEFAULT).unwrap();
        assert!(view_e.header().flags.is_authoritative());
        assert!(!view_e.header().flags.recursion_available());
        assert_eq!(view_e.answers().count(), 1);

        // DNAME synthesizes CNAME and chases in-zone target for non-CNAME queries.
        let qd = build_query(
            "sub.d1.example.my.",
            RecordType::A,
            OperationCode::QUERY,
            None,
        );
        let raw_d = query_and_parse(&engine, &qd, false);
        let view_d = MessageView::parse(&raw_d, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_d.header().flags.rcode(), ResponseCode::NOERROR);
        assert_eq!(view_d.answers().count(), 3); // DNAME + synthesized CNAME + sub.dest A

        // RFC 6672 §2.2: querying CNAME under DNAME stops after DNAME + synthesized CNAME.
        let qd_cname = build_query(
            "sub.d1.example.my.",
            RecordType::CNAME,
            OperationCode::QUERY,
            None,
        );
        let raw_dc = query_and_parse(&engine, &qd_cname, false);
        let view_dc = MessageView::parse(&raw_dc, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_dc.header().flags.rcode(), ResponseCode::NOERROR);
        assert_eq!(view_dc.answers().count(), 2); // DNAME + synthesized CNAME only

        // DNAME synthesis exceeding 255 octets returns YXDOMAIN.
        let lbl = "a".repeat(60);
        let long_target = format!("{lbl}.{lbl}.{lbl}.org.");
        let yx_origin = Name::from_presentation("example.my.").unwrap();
        let yx_src = format!(
            "$TTL 300\n\
             @ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             longdname IN DNAME {long_target}\n"
        );
        let yx_doc = parse_zone(&yx_src, &yx_origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let yx_snap = compile_snapshot(
            &yx_doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let yx_cat = ZoneCatalog::new();
        yx_cat.insert_or_publish(yx_snap).unwrap();
        let yx_engine = AuthoritativeEngine::new(yx_cat, AuthoritativeConfig::default());

        let long_qname = format!("{lbl}.{lbl}.longdname.example.my.");
        let q_long = build_query(&long_qname, RecordType::A, OperationCode::QUERY, None);
        let raw_long = query_and_parse(&yx_engine, &q_long, false);
        let view_long = MessageView::parse(&raw_long, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_long.header().flags.rcode(), ResponseCode::YXDOMAIN);
    }

    #[test]
    fn errors_badvers_runt_drop_and_udp_truncation_keeps_opt() {
        let engine = make_engine(false);

        // Out-of-zone -> REFUSED.
        let qref = build_query("other.org.", RecordType::A, OperationCode::QUERY, None);
        let raw_ref = query_and_parse(&engine, &qref, false);
        let view_ref = MessageView::parse(&raw_ref, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_ref.header().flags.rcode(), ResponseCode::REFUSED);
        assert!(!view_ref.header().flags.is_authoritative());

        // Non-QUERY opcode -> NOTIMP.
        let qni = build_query(
            "www.example.my.",
            RecordType::A,
            OperationCode::NOTIFY,
            None,
        );
        let raw_ni = query_and_parse(&engine, &qni, false);
        let view_ni = MessageView::parse(&raw_ni, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_ni.header().flags.rcode(), ResponseCode::NOTIMP);

        // EDNS version 1 -> BADVERS.
        let qbv = build_query(
            "www.example.my.",
            RecordType::A,
            OperationCode::QUERY,
            Some(OptRecord::default().with_version(1)),
        );
        let raw_bv = query_and_parse(&engine, &qbv, false);
        let view_bv = MessageView::parse(&raw_bv, ResourceLimits::DEFAULT).unwrap();
        let opt = view_bv.edns().unwrap();
        assert_eq!(
            view_bv.header().extended_rcode(opt.extended_rcode()),
            ResponseCode::BADVERS
        );
        assert_eq!(opt.version(), 0);

        // Runt packet (< 12 bytes) -> Ok(None).
        let mut out = [0u8; 512];
        assert_eq!(engine.handle_query(&[1, 2, 3], &mut out, false), Ok(None));

        // 12+-byte malformed packet -> FORMERR echoing ID.
        let bad = [0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x05];
        let raw_bad = query_and_parse(&engine, &bad, false);
        let view_bad = MessageView::parse(&raw_bad, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view_bad.header().id, 0x1122);
        assert_eq!(view_bad.header().flags.rcode(), ResponseCode::FORMERR);

        // UDP TC=1 truncation preserves OPT when buffer is tight, while TCP returns full answer.
        let origin = Name::from_presentation("big.my.").unwrap();
        let mut src = String::from(
            "$TTL 300\n@ IN SOA ns1.big.my. hm.big.my. 1 3600 900 1209600 300\n@ IN NS ns1.big.my.\n",
        );
        for i in 0..40u8 {
            src.push_str(&format!("big IN A 10.0.0.{}\n", i + 1));
        }
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let cat = ZoneCatalog::new();
        cat.insert_or_publish(snap).unwrap();
        let big_engine = AuthoritativeEngine::new(cat, AuthoritativeConfig::default());

        let qbig = build_query(
            "big.big.my.",
            RecordType::A,
            OperationCode::QUERY,
            Some(OptRecord::default().with_udp_payload_size(512)),
        );
        let mut small_udp = [0u8; 512];
        let udp_len = big_engine
            .handle_query(&qbig, &mut small_udp, false)
            .unwrap()
            .unwrap();
        let udp_view = MessageView::parse(&small_udp[..udp_len], ResourceLimits::DEFAULT).unwrap();
        assert!(udp_view.header().flags.is_truncated());
        assert!(udp_view.edns().is_some());

        let tcp_raw = query_and_parse(&big_engine, &qbig, true);
        let tcp_view = MessageView::parse(&tcp_raw, ResourceLimits::DEFAULT).unwrap();
        assert!(!tcp_view.header().flags.is_truncated());
        assert_eq!(tcp_view.answers().count(), 40);
    }

    #[test]
    fn dnssec_negative_wildcard_and_delegation_proofs_with_do_flag() {
        let origin = Name::from_presentation("signed.my.").unwrap();
        let dummy_sig = "AAAA";
        let ds_digest = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        let src = format!(
            "$TTL 300\n\
             @ IN SOA ns1.signed.my. hm.signed.my. 1 3600 900 1209600 120\n\
             @ IN RRSIG SOA 13 2 300 20270101000000 20260101000000 12345 signed.my. {dummy_sig}\n\
             @ IN NS ns1.signed.my.\n\
             @ IN NSEC a.signed.my. NS SOA NSEC RRSIG\n\
             @ IN RRSIG NSEC 13 2 300 20270101000000 20260101000000 12345 signed.my. {dummy_sig}\n\
             *.wild IN TXT \"wc\"\n\
             *.wild IN RRSIG TXT 13 3 300 20270101000000 20260101000000 12345 signed.my. {dummy_sig}\n\
             *.wild IN NSEC signed.my. TXT NSEC RRSIG\n\
             *.wild IN RRSIG NSEC 13 3 300 20270101000000 20260101000000 12345 signed.my. {dummy_sig}\n\
             a IN A 192.0.2.10\n\
             a IN NSEC sub.ent.signed.my. A NSEC RRSIG\n\
             a IN RRSIG NSEC 13 3 300 20270101000000 20260101000000 12345 signed.my. {dummy_sig}\n\
             sub.ent IN A 192.0.2.20\n\
             sub.ent IN NSEC secured.signed.my. A NSEC RRSIG\n\
             sub.ent IN RRSIG NSEC 13 4 300 20270101000000 20260101000000 12345 signed.my. {dummy_sig}\n\
             secured IN NS ns1.secured.signed.my.\n\
             secured IN DS 12345 13 2 {ds_digest}\n\
             secured IN RRSIG DS 13 3 300 20270101000000 20260101000000 12345 signed.my. {dummy_sig}\n\
             ns1.secured IN A 198.51.100.1\n\
             unsigned IN NS ns1.unsigned.signed.my.\n\
             unsigned IN NSEC *.wild.signed.my. NS NSEC RRSIG\n\
             unsigned IN RRSIG NSEC 13 3 300 20270101000000 20260101000000 12345 signed.my. {dummy_sig}\n\
             ns1.unsigned IN A 198.51.100.2\n"
        );
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let cat = ZoneCatalog::new();
        cat.insert_or_publish(snap).unwrap();
        let engine = AuthoritativeEngine::new(cat, AuthoritativeConfig::default());
        let do_opt = Some(OptRecord::default().with_dnssec_ok(true));

        let count_types = |view: &MessageView<'_>, rt: RecordType| -> usize {
            view.authorities().filter(|r| r.rtype() == rt).count()
        };

        // 1. NoData (DO=1 -> SOA + RRSIG(SOA) + owner NSEC + RRSIG(NSEC); DO=0 -> SOA only).
        let q_nd = build_query(
            "a.signed.my.",
            RecordType::AAAA,
            OperationCode::QUERY,
            do_opt.clone(),
        );
        let raw_nd = query_and_parse(&engine, &q_nd, false);
        let v_nd = MessageView::parse(&raw_nd, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(count_types(&v_nd, RecordType::SOA), 1);
        assert_eq!(count_types(&v_nd, RecordType::NSEC), 1);
        assert_eq!(count_types(&v_nd, RecordType::RRSIG), 2);

        let q_nd0 = build_query("a.signed.my.", RecordType::AAAA, OperationCode::QUERY, None);
        let raw_nd0 = query_and_parse(&engine, &q_nd0, false);
        let v_nd0 = MessageView::parse(&raw_nd0, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(count_types(&v_nd0, RecordType::SOA), 1);
        assert_eq!(count_types(&v_nd0, RecordType::NSEC), 0);
        assert_eq!(count_types(&v_nd0, RecordType::RRSIG), 0);

        // 2. ENT NoData (DO=1 -> covering NSEC + RRSIG(NSEC)).
        let q_ent = build_query(
            "ent.signed.my.",
            RecordType::A,
            OperationCode::QUERY,
            do_opt.clone(),
        );
        let raw_ent = query_and_parse(&engine, &q_ent, false);
        let v_ent = MessageView::parse(&raw_ent, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(count_types(&v_ent, RecordType::NSEC), 1);
        assert_eq!(count_types(&v_ent, RecordType::RRSIG), 2);

        // 3. NxDomain (DO=1 -> qname covering NSEC + wildcard covering NSEC).
        let q_nx = build_query(
            "b.signed.my.",
            RecordType::A,
            OperationCode::QUERY,
            do_opt.clone(),
        );
        let raw_nx = query_and_parse(&engine, &q_nx, false);
        let v_nx = MessageView::parse(&raw_nx, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v_nx.header().flags.rcode(), ResponseCode::NXDOMAIN);
        assert_eq!(count_types(&v_nx, RecordType::SOA), 1);
        assert_eq!(count_types(&v_nx, RecordType::NSEC), 2);
        assert_eq!(count_types(&v_nx, RecordType::RRSIG), 3);

        // 4. WildcardNoData (DO=1 -> wildcard NSEC + covering NSEC deduplicated to 1).
        let q_wnd = build_query(
            "hit.wild.signed.my.",
            RecordType::A,
            OperationCode::QUERY,
            do_opt.clone(),
        );
        let raw_wnd = query_and_parse(&engine, &q_wnd, false);
        let v_wnd = MessageView::parse(&raw_wnd, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(count_types(&v_wnd, RecordType::SOA), 1);
        assert_eq!(count_types(&v_wnd, RecordType::NSEC), 1);
        assert_eq!(count_types(&v_wnd, RecordType::RRSIG), 2);

        // 5. Wildcard positive (DO=1 -> answer + RRSIG + authority covering NSEC + RRSIG(NSEC)).
        let q_wc = build_query(
            "hit.wild.signed.my.",
            RecordType::TXT,
            OperationCode::QUERY,
            do_opt.clone(),
        );
        let raw_wc = query_and_parse(&engine, &q_wc, false);
        let v_wc = MessageView::parse(&raw_wc, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v_wc.answers().count(), 2); // TXT + RRSIG
        assert_eq!(count_types(&v_wc, RecordType::NSEC), 1);
        assert_eq!(count_types(&v_wc, RecordType::RRSIG), 1);

        // 6. Signed delegation (DS + RRSIG(DS)) vs unsigned delegation (NSEC + RRSIG(NSEC)).
        let q_sd = build_query(
            "www.secured.signed.my.",
            RecordType::A,
            OperationCode::QUERY,
            do_opt.clone(),
        );
        let raw_sd = query_and_parse(&engine, &q_sd, false);
        let v_sd = MessageView::parse(&raw_sd, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(count_types(&v_sd, RecordType::DS), 1);
        assert_eq!(count_types(&v_sd, RecordType::RRSIG), 1);
        assert_eq!(count_types(&v_sd, RecordType::NSEC), 0);

        let q_ud = build_query(
            "www.unsigned.signed.my.",
            RecordType::A,
            OperationCode::QUERY,
            do_opt,
        );
        let raw_ud = query_and_parse(&engine, &q_ud, false);
        let v_ud = MessageView::parse(&raw_ud, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(count_types(&v_ud, RecordType::DS), 0);
        assert_eq!(count_types(&v_ud, RecordType::NSEC), 1);
        assert_eq!(count_types(&v_ud, RecordType::RRSIG), 1);
    }

    #[test]
    fn borrowed_fast_path_matches_full_path_byte_for_byte_and_respects_dname_and_delegation() {
        let origin = Name::from_presentation("equiv.test.").unwrap();
        let mut src = String::from(
            "$ORIGIN equiv.test.\n\
             $TTL 300\n\
             @ IN SOA ns1.equiv.test. hm.equiv.test. 42 3600 900 1209600 300\n\
             @ IN NS ns1.equiv.test.\n\
             ns1 IN A 192.0.2.1\n\
             www IN A 192.0.2.10\n\
             www IN AAAA 2001:db8::10\n\
             info IN TXT \"hello world\"\n\
             caa IN CAA 0 issue \"ca.example\"\n\
             sub IN NS ns1.sub.equiv.test.\n\
             ns1.sub IN A 192.0.2.200\n\
             hidden.sub IN A 192.0.2.201\n\
             alias IN DNAME target.example.\n",
        );
        // Large A RRset triggering UDP TC=1 truncation (exceeds 512 bytes).
        for i in 0..40u8 {
            src.push_str(&format!("big IN A 198.51.100.{i}\n"));
        }
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(1, Serial::new(42), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert_or_publish(snap.clone()).unwrap();
        let engine = AuthoritativeEngine::new(catalog, AuthoritativeConfig::default());

        let run_full_path = |qwire: &[u8], is_tcp: bool| -> Vec<u8> {
            let view = MessageView::parse(qwire, ResourceLimits::DEFAULT).unwrap();
            let server_udp = engine.config().clamped_udp_payload_size();
            let mut scratch = [0u8; 4096];
            let (opt, udp_cap, dnssec_ok) =
                match negotiate_edns(&view, &mut scratch, server_udp).unwrap() {
                    EdnsDecision::Ready {
                        response_opt,
                        udp_cap,
                        dnssec_ok,
                    } => (response_opt, udp_cap, dnssec_ok),
                    EdnsDecision::BadVers(_) => return Vec::new(),
                };
            let cap = if is_tcp {
                scratch.len()
            } else {
                scratch.len().min(udp_cap)
            };
            let question = view.questions().next().unwrap().to_owned_question();
            let assembled = engine.resolve_authoritative(&question, dnssec_ok);
            let mut flags = HeaderFlags::response_from(view.header().flags, assembled.rcode);
            flags.set_authoritative(assembled.authoritative);
            flags.set_recursion_available(false);
            let meta = write_response(
                &mut scratch[..cap],
                view.header().id,
                flags,
                Some(&question),
                &assembled.answers,
                &assembled.authorities,
                &assembled.additionals,
                opt.as_ref(),
            )
            .unwrap();
            scratch[..meta.len].to_vec()
        };

        let cases = [
            ("www.equiv.test.", RecordType::A),
            ("WwW.EqUiV.TeSt.", RecordType::A),
            ("www.equiv.test.", RecordType::AAAA),
            ("info.equiv.test.", RecordType::TXT),
            ("equiv.test.", RecordType::SOA),
            ("caa.equiv.test.", RecordType::CAA),
            ("big.equiv.test.", RecordType::A),
        ];
        for (name, rtype) in cases {
            for is_tcp in [false, true] {
                for opt in [None, Some(OptRecord::new(1232))] {
                    let q = build_query(name, rtype, OperationCode::QUERY, opt);
                    let fast = query_and_parse(&engine, &q, is_tcp);
                    let full = run_full_path(&q, is_tcp);
                    assert_eq!(fast, full, "mismatch for {name} {rtype} tcp={is_tcp}");
                }
            }
        }

        // DNAME ancestor above qname MUST NOT hit fast path.
        assert!(
            snap.lookup_exact_borrowed(
                Name::from_presentation("under.alias.equiv.test.")
                    .unwrap()
                    .as_name_ref(),
                RecordType::A
            )
            .is_none()
        );
        let q_dname = build_query(
            "under.alias.equiv.test.",
            RecordType::A,
            OperationCode::QUERY,
            None,
        );
        let r_dname = query_and_parse(&engine, &q_dname, false);
        let v_dname = MessageView::parse(&r_dname, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v_dname
                .answers()
                .filter(|r| r.rtype() == RecordType::DNAME)
                .count(),
            1
        );

        // Delegation NS cut above qname MUST NOT hit fast path.
        assert!(
            snap.lookup_exact_borrowed(
                Name::from_presentation("hidden.sub.equiv.test.")
                    .unwrap()
                    .as_name_ref(),
                RecordType::A
            )
            .is_none()
        );
        let q_del = build_query(
            "hidden.sub.equiv.test.",
            RecordType::A,
            OperationCode::QUERY,
            None,
        );
        let r_del = query_and_parse(&engine, &q_del, false);
        let v_del = MessageView::parse(&r_del, ResourceLimits::DEFAULT).unwrap();
        assert!(!v_del.header().flags.is_authoritative());
        assert_eq!(
            v_del
                .authorities()
                .filter(|r| r.rtype() == RecordType::NS)
                .count(),
            1
        );
    }

    #[test]
    fn chaos_identity_refuses_by_default_and_serves_configured_txt() {
        let cat = ZoneCatalog::new();
        let default_engine = AuthoritativeEngine::new(cat.clone(), AuthoritativeConfig::default());
        let configured_engine = AuthoritativeEngine::new(cat, AuthoritativeConfig::default())
            .with_identity(ChaosIdentity {
                version: Some(String::from("dnsr-test")),
                hostname: Some(String::from("edge-01")),
            });

        let make_ch_query = |qname: &str| -> Vec<u8> {
            let mut buf = vec![0u8; 512];
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                0x3333,
                HeaderFlags::query(false),
                false,
            )
            .unwrap();
            b.push_question(&Question::new(
                Name::from_presentation(qname).unwrap(),
                RecordType::TXT,
                RecordClass::CH,
            ))
            .unwrap();
            let len = b.finish().unwrap();
            buf.truncate(len);
            buf
        };

        for qname in [
            "version.bind.",
            "VERSION.SERVER.",
            "hostname.bind.",
            "id.server.",
        ] {
            let q = make_ch_query(qname);
            let r_def = query_and_parse(&default_engine, &q, false);
            let v_def = MessageView::parse(&r_def, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(v_def.header().flags.rcode(), ResponseCode::REFUSED);
        }

        let r_ver = query_and_parse(&configured_engine, &make_ch_query("version.bind."), false);
        let v_ver = MessageView::parse(&r_ver, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v_ver.header().flags.rcode(), ResponseCode::NOERROR);
        assert_eq!(v_ver.answers().count(), 1);
        assert!(matches!(
            v_ver.answers().next().unwrap().rdata(),
            RDataRef::TXT(raw) if raw.as_wire() == b"\x09dnsr-test"
        ));

        let r_host = query_and_parse(&configured_engine, &make_ch_query("ID.SERVER."), false);
        let v_host = MessageView::parse(&r_host, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(v_host.header().flags.rcode(), ResponseCode::NOERROR);
        assert!(matches!(
            v_host.answers().next().unwrap().rdata(),
            RDataRef::TXT(raw) if raw.as_wire() == b"\x07edge-01"
        ));
    }

    #[test]
    fn wire_template_fast_path_matches_full_engine_byte_for_byte() {
        let origin = Name::from_presentation("example.org.").unwrap();
        let src = "\
$TTL 300
@ IN SOA ns1.example.org. hostmaster.example.org. 1 3600 900 1209600 300
@ IN NS ns1.example.org.
@ IN MX 10 mail.example.org.
ns1 IN A 192.0.2.1
mail IN A 192.0.2.2
www IN A 192.0.2.10
www IN A 192.0.2.11
www IN AAAA 2001:db8::10
txt IN TXT \"hello-world\"
alias IN CNAME www.example.org.
*.wild IN A 192.0.2.99
sub IN NS ns1.sub.example.org.
ns1.sub IN A 192.0.2.53
";
        let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(1, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert_or_publish(snap).unwrap();

        let full_engine = AuthoritativeEngine::new(catalog.clone(), AuthoritativeConfig::default());
        let frozen_engine =
            AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default());

        let build_q =
            |name: &str, qtype: RecordType, id: u16, rd: bool, cd: bool, opt: Option<OptRecord>| {
                let mut buf = vec![0u8; 512];
                let mut flags = HeaderFlags::query(rd);
                flags.set_checking_disabled(cd);
                let mut b = MessageBuilder::new(
                    WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                    id,
                    flags,
                    false,
                )
                .unwrap();
                b.push_question(&Question::new(
                    Name::from_presentation(name).unwrap(),
                    qtype,
                    RecordClass::IN,
                ))
                .unwrap();
                if let Some(o) = opt {
                    b.set_edns(&o).unwrap();
                }
                let len = b.finish().unwrap();
                buf.truncate(len);
                buf
            };

        let cases = vec![
            // Template hits: A, AAAA, TXT, SOA, mixed-case 0x20, RD/CD combinations, empty EDNS.
            build_q("www.example.org.", RecordType::A, 0x1234, true, false, None),
            build_q("WwW.ExAmPlE.oRg.", RecordType::A, 0xABCD, false, true, None),
            build_q(
                "www.example.org.",
                RecordType::AAAA,
                0x2222,
                true,
                true,
                None,
            ),
            build_q(
                "TXT.example.org.",
                RecordType::TXT,
                0x3333,
                false,
                false,
                None,
            ),
            build_q("example.org.", RecordType::SOA, 0x4444, true, false, None),
            build_q(
                "WwW.EXAMPLE.org.",
                RecordType::A,
                0x5555,
                true,
                false,
                Some(OptRecord::new(1232)),
            ),
            // Fallbacks: DO=1, EDNS options, NS, MX, CNAME, wildcard, delegation, glue, NXDOMAIN, NODATA.
            build_q(
                "www.example.org.",
                RecordType::A,
                0x6666,
                true,
                false,
                Some(OptRecord::new(1232).with_dnssec_ok(true)),
            ),
            build_q(
                "www.example.org.",
                RecordType::A,
                0x7777,
                true,
                false,
                Some({
                    let mut opt = OptRecord::new(1232);
                    opt.push_option(dnsr_proto::EdnsOption::Nsid(Box::from(&b""[..])));
                    opt
                }),
            ),
            build_q("example.org.", RecordType::NS, 0x8881, true, false, None),
            build_q("example.org.", RecordType::MX, 0x8882, true, false, None),
            build_q(
                "alias.example.org.",
                RecordType::A,
                0x8883,
                true,
                false,
                None,
            ),
            build_q(
                "foo.wild.example.org.",
                RecordType::A,
                0x8884,
                true,
                false,
                None,
            ),
            build_q(
                "sub.example.org.",
                RecordType::NS,
                0x8885,
                true,
                false,
                None,
            ),
            build_q(
                "ns1.sub.example.org.",
                RecordType::A,
                0x8886,
                true,
                false,
                None,
            ),
            build_q(
                "missing.example.org.",
                RecordType::A,
                0x8887,
                true,
                false,
                None,
            ),
            build_q(
                "www.example.org.",
                RecordType::TXT,
                0x8888,
                true,
                false,
                None,
            ),
        ];

        let mut full_buf = [0u8; 4096];
        let mut fast_buf = [0u8; 4096];
        for (idx, q) in cases.iter().enumerate() {
            for is_tcp in [false, true] {
                let full_meta = full_engine
                    .handle_query_with_meta(q, &mut full_buf, is_tcp)
                    .unwrap()
                    .unwrap();
                let fast_meta = frozen_engine
                    .handle_query_with_meta(q, &mut fast_buf, is_tcp)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    fast_meta, full_meta,
                    "case {idx} (is_tcp={is_tcp}) meta mismatch"
                );
                assert_eq!(
                    &fast_buf[..fast_meta.len],
                    &full_buf[..full_meta.len],
                    "case {idx} (is_tcp={is_tcp}) wire mismatch"
                );
            }
        }
        // Small UDP buffer forcing TC=1 truncation falls back identically.
        let big_q = build_q("www.example.org.", RecordType::A, 0x9999, true, false, None);
        let mut small_full = [0u8; 40];
        let mut small_fast = [0u8; 40];
        let sf = full_engine
            .handle_query_with_meta(&big_q, &mut small_full, false)
            .unwrap()
            .unwrap();
        let ss = frozen_engine
            .handle_query_with_meta(&big_q, &mut small_fast, false)
            .unwrap()
            .unwrap();
        assert_eq!(ss, sf);
        assert!(ss.truncated);
        assert_eq!(&small_fast[..ss.len], &small_full[..sf.len]);
    }

    #[test]
    fn wire_template_respects_deeper_child_zone_shadowing() {
        let parent_origin = Name::from_presentation("example.org.").unwrap();
        let parent_src = "\
$TTL 300
@ IN SOA ns1.example.org. hm.example.org. 1 3600 900 1209600 300
@ IN NS ns1.example.org.
ns1 IN A 192.0.2.1
other IN A 192.0.2.2
cname-shadow.sub IN A 192.0.2.10
nx-shadow.sub IN A 192.0.2.11
nodata-shadow.sub IN A 192.0.2.12
sub IN A 192.0.2.13
";
        let child_origin = Name::from_presentation("sub.example.org.").unwrap();
        let child_src = "\
$TTL 300
@ IN SOA ns1.sub.example.org. hm.sub.example.org. 1 3600 900 1209600 300
@ IN NS ns1.sub.example.org.
ns1 IN A 192.0.2.21
live IN A 192.0.2.22
cname-shadow IN CNAME other.example.org.
nodata-shadow IN TXT \"only-txt\"
";
        let parent_doc = parse_zone(
            parent_src,
            &parent_origin,
            RecordClass::IN,
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let child_doc = parse_zone(
            child_src,
            &child_origin,
            RecordClass::IN,
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog
            .insert_or_publish(
                compile_snapshot(
                    &parent_doc,
                    ZoneGeneration::new(1, Serial::new(1), 1_700_000_000),
                    ZoneLimits::DEFAULT,
                )
                .unwrap(),
            )
            .unwrap();
        catalog
            .insert_or_publish(
                compile_snapshot(
                    &child_doc,
                    ZoneGeneration::new(1, Serial::new(1), 1_700_000_000),
                    ZoneLimits::DEFAULT,
                )
                .unwrap(),
            )
            .unwrap();

        let full_engine = AuthoritativeEngine::new(catalog.clone(), AuthoritativeConfig::default());
        let frozen_engine =
            AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default());

        let mut full_buf = [0u8; 4096];
        let mut fast_buf = [0u8; 4096];
        for (idx, qname) in [
            "other.example.org.",
            "live.sub.example.org.",
            "cname-shadow.sub.example.org.",
            "nx-shadow.sub.example.org.",
            "nodata-shadow.sub.example.org.",
            "sub.example.org.",
        ]
        .iter()
        .enumerate()
        {
            let mut qbuf = vec![0u8; 512];
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
                0x2000 + (idx as u16),
                HeaderFlags::query(true),
                false,
            )
            .unwrap();
            b.push_question(&Question::new(
                Name::from_presentation(qname).unwrap(),
                RecordType::A,
                RecordClass::IN,
            ))
            .unwrap();
            let qlen = b.finish().unwrap();
            qbuf.truncate(qlen);

            let fm = full_engine
                .handle_query_with_meta(&qbuf, &mut full_buf, false)
                .unwrap()
                .unwrap();
            let sm = frozen_engine
                .handle_query_with_meta(&qbuf, &mut fast_buf, false)
                .unwrap()
                .unwrap();
            assert_eq!(sm, fm, "shadowing meta mismatch for {qname}");
            assert_eq!(
                &fast_buf[..sm.len],
                &full_buf[..fm.len],
                "shadowing wire mismatch for {qname}"
            );
        }
    }
}
