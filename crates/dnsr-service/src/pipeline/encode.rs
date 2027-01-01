//! Wire-format response encoders for [`DnsPipeline`](super::DnsPipeline).

use std::time::{SystemTime, UNIX_EPOCH};

use dnsr_proto::{
    EdnsOption, EncodeError, ExtendedDnsError, ExtendedDnsErrorCode, HEADER_LEN, HeaderFlags,
    MessageBuilder, NameRef, OptRecord, Question, RecordClass, RecordType, ResourceLimits,
    ResourceRecord, ResponseCode, Ttl, WireWriter,
};

use super::types::{
    BASE_OPT_WIRE_LEN, EDE_OPTION_HEADER_LEN, MAX_EDE_TEXT_BYTES, MIN_UDP_PAYLOAD_SIZE,
};
use crate::service::ServiceResponse;

#[allow(clippy::too_many_arguments)]
fn try_encode_cached_wire_template(
    out_buf: &mut [u8],
    max_msg: usize,
    id: u16,
    qflags: HeaderFlags,
    qname_ref: NameRef<'_>,
    tmpl: &dnsr_resolver::CachedWireTemplate,
    elapsed_secs: u32,
    rem_cap: u32,
    authentic_data: bool,
    opt: Option<&OptRecord>,
) -> Option<ServiceResponse> {
    let qname_wire = qname_ref.as_wire();
    let qname_len = usize::from(tmpl.qname_len);
    if qname_wire.len() != qname_len {
        return None;
    }
    let opt_extra = if opt.is_some() {
        BASE_OPT_WIRE_LEN
    } else {
        0usize
    };
    let tmpl_len = tmpl.bytes.len();
    let total_len = tmpl_len.checked_add(opt_extra)?;
    if total_len > max_msg || tmpl_len < HEADER_LEN {
        return None;
    }

    let dst = out_buf.get_mut(..tmpl_len)?;
    dst.copy_from_slice(&tmpl.bytes);

    // Patch QID and flags (QR=1, AA=0, RD/CD echoed, RA=1, AD=authentic_data, RCODE=0).
    let [id_hi, id_lo] = id.to_be_bytes();
    *dst.first_mut()? = id_hi;
    *dst.get_mut(1)? = id_lo;
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    flags.set_authentic_data(authentic_data);
    let [f0, f1] = flags.to_u16().to_be_bytes();
    *dst.get_mut(2)? = f0;
    *dst.get_mut(3)? = f1;

    // Preserve incoming 0x20 question casing when any label contains uppercase ASCII.
    if qname_wire.iter().any(u8::is_ascii_uppercase) {
        let qname_end = HEADER_LEN.checked_add(qname_len)?;
        dst.get_mut(HEADER_LEN..qname_end)?
            .copy_from_slice(qname_wire);
    }

    // Patch every encoded RR TTL in place (answer RRs capped to rem_cap).
    let answer_count = usize::from(tmpl.answer_count);
    for (idx, &(off_u16, orig_ttl)) in tmpl.ttl_patches.iter().enumerate() {
        let off = usize::from(off_u16);
        let end = off.checked_add(4)?;
        let rem = if idx < answer_count {
            orig_ttl.saturating_sub(elapsed_secs).min(rem_cap)
        } else {
            orig_ttl.saturating_sub(elapsed_secs)
        };
        dst.get_mut(off..end)?.copy_from_slice(&rem.to_be_bytes());
    }

    if let Some(opt_rec) = opt {
        let ar_slice = dst.get_mut(10..12)?;
        let next_ar = u16::from_be_bytes([*ar_slice.first()?, *ar_slice.get(1)?]).checked_add(1)?;
        ar_slice.copy_from_slice(&next_ar.to_be_bytes());

        let [u_hi, u_lo] = opt_rec.udp_payload_size().to_be_bytes();
        out_buf.get_mut(tmpl_len..total_len)?.copy_from_slice(&[
            0x00, 0x00, 0x29, u_hi, u_lo, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
    }

    let qtype_off = HEADER_LEN.checked_add(qname_len)?;
    let qtype = RecordType::from_u16(read_u16_be_sync(out_buf, qtype_off)?);
    Some(ServiceResponse {
        bytes_written: total_len,
        rcode: ResponseCode::NOERROR,
        truncated: false,
        qtype: Some(qtype),
    })
}

pub(super) fn read_u16_be_sync(buf: &[u8], offset: usize) -> Option<u16> {
    let hi = *buf.get(offset)?;
    let lo = *buf.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([hi, lo]))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_shared_positive_response(
    out_buf: &mut [u8],
    budget: usize,
    id: u16,
    qflags: HeaderFlags,
    qname_ref: NameRef<'_>,
    qtype: RecordType,
    qclass: RecordClass,
    hit: &dnsr_resolver::SharedPositiveHit,
    opt: Option<&OptRecord>,
    opt_reserve: usize,
) -> Result<ServiceResponse, EncodeError> {
    let available = out_buf.len();
    let max_msg = budget.min(available);
    let authentic_data = hit.validation.status == dnsr_resolver::CachedValidation::Secure;
    let elapsed_secs = hit.elapsed_secs;
    let rem_cap = hit.remaining_ttl.as_seconds();

    // Fast path: serve pre-encoded cache wire template when no answer, authority, or additional
    // record has expired (`elapsed_secs < tmpl.min_ttl`) and no EDNS options / DO bit are present.
    if let Some(ref tmpl) = hit.wire_template
        && elapsed_secs < tmpl.min_ttl
        && opt.is_none_or(|o| !o.dnssec_ok() && o.options().is_empty())
        && let Some(resp) = try_encode_cached_wire_template(
            out_buf,
            max_msg,
            id,
            qflags,
            qname_ref,
            tmpl,
            elapsed_secs,
            rem_cap,
            authentic_data,
            opt,
        )
    {
        return Ok(resp);
    }

    let body_cap = if opt.is_some() {
        max_msg.saturating_sub(opt_reserve)
    } else {
        max_msg
    };
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    flags.set_authentic_data(authentic_data);

    let (body_len, truncated) = {
        let body_slice = out_buf
            .get_mut(..body_cap)
            .ok_or(EncodeError::BufferTooSmall {
                required: body_cap,
                available,
            })?;
        let mut builder = MessageBuilder::new(
            WireWriter::new(body_slice, ResourceLimits::DEFAULT),
            id,
            flags,
            true,
        )?;
        builder.push_question_ref(qname_ref, qtype, qclass)?;
        let mut tc = false;
        for rr in hit.records.iter() {
            let rem = rr
                .ttl
                .as_seconds()
                .saturating_sub(elapsed_secs)
                .min(rem_cap);
            if !builder.try_push_answer_ref(
                rr.name.as_name_ref(),
                rr.rclass,
                Ttl::from_wire(rem),
                &rr.rdata,
            )? {
                tc = true;
                break;
            }
        }
        if !tc {
            for rr in hit.authority.iter() {
                let orig = rr.ttl.as_seconds();
                if orig <= elapsed_secs {
                    continue;
                }
                let rem = orig.saturating_sub(elapsed_secs);
                if !builder.try_push_authority_ref(
                    rr.name.as_name_ref(),
                    rr.rclass,
                    Ttl::from_wire(rem),
                    &rr.rdata,
                )? {
                    tc = true;
                    break;
                }
            }
        }
        if !tc {
            for rr in hit.additionals.iter() {
                let orig = rr.ttl.as_seconds();
                if orig <= elapsed_secs {
                    continue;
                }
                let rem = orig.saturating_sub(elapsed_secs);
                if !builder.try_push_additional_ref(
                    rr.name.as_name_ref(),
                    rr.rclass,
                    Ttl::from_wire(rem),
                    &rr.rdata,
                )? {
                    tc = true;
                    break;
                }
            }
        }
        let len = builder.finish()?;
        (len, tc)
    };

    let bytes_written = if let Some(opt_rec) = opt {
        let tail = out_buf
            .get_mut(body_len..max_msg)
            .ok_or(EncodeError::BufferTooSmall {
                required: max_msg,
                available,
            })?;
        let mut tw = WireWriter::new(tail, ResourceLimits::DEFAULT);
        opt_rec.encode(&mut tw)?;
        let opt_len = tw.position();
        let ar_slice = out_buf.get_mut(10..12).ok_or(EncodeError::BufferTooSmall {
            required: HEADER_LEN,
            available,
        })?;
        let (hi, lo) = match ar_slice {
            [a, b] => (*a, *b),
            _ => {
                return Err(EncodeError::BufferTooSmall {
                    required: HEADER_LEN,
                    available,
                });
            }
        };
        let next_ar = u16::from_be_bytes([hi, lo])
            .checked_add(1)
            .ok_or(EncodeError::ResourceLimitExceeded { limit: "arcount" })?;
        ar_slice.copy_from_slice(&next_ar.to_be_bytes());
        body_len.saturating_add(opt_len)
    } else {
        body_len
    };

    Ok(ServiceResponse {
        bytes_written,
        rcode: ResponseCode::NOERROR,
        truncated,
        qtype: Some(qtype),
    })
}

pub(super) fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn effective_payload_budget(
    is_tcp: bool,
    client_edns_udp_size: Option<u16>,
    server_max: u16,
    buf_len: usize,
) -> usize {
    if is_tcp {
        buf_len.min(usize::from(u16::MAX))
    } else if let Some(size) = client_edns_udp_size {
        usize::from(size.clamp(MIN_UDP_PAYLOAD_SIZE, server_max)).min(buf_len)
    } else {
        usize::from(MIN_UDP_PAYLOAD_SIZE).min(buf_len)
    }
}

pub(super) fn clamp_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

pub(super) fn build_opt_and_reserve(
    emit_opt: bool,
    udp_payload_size: u16,
    ede_code: Option<ExtendedDnsErrorCode>,
    ede_text: &str,
) -> (Option<OptRecord>, usize) {
    if !emit_opt {
        return (None, 0);
    }
    let mut opt = OptRecord::new(udp_payload_size);
    let mut reserve = BASE_OPT_WIRE_LEN;
    if let Some(code) = ede_code {
        let clamped = clamp_utf8_prefix(ede_text, MAX_EDE_TEXT_BYTES);
        opt.push_option(EdnsOption::ExtendedDnsError(ExtendedDnsError::new(
            code,
            Box::from(clamped.as_bytes()),
        )));
        reserve = reserve
            .saturating_add(EDE_OPTION_HEADER_LEN)
            .saturating_add(clamped.len());
    }
    (Some(opt), reserve)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_policy_response(
    out_buf: &mut [u8],
    budget: usize,
    id: u16,
    qflags: HeaderFlags,
    question: &Question,
    rcode: ResponseCode,
    answers: &[ResourceRecord],
    client_has_edns: bool,
    server_max_udp: u16,
    ede_code: Option<ExtendedDnsErrorCode>,
    reason: &str,
) -> Result<ServiceResponse, EncodeError> {
    let (opt, opt_reserve) =
        build_opt_and_reserve(client_has_edns, server_max_udp, ede_code, reason);
    encode_response_with_sections(
        out_buf,
        budget,
        id,
        qflags,
        question,
        rcode,
        false,
        true,
        false,
        answers,
        &[],
        &[],
        opt.as_ref(),
        opt_reserve,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_truncate_response(
    out_buf: &mut [u8],
    budget: usize,
    id: u16,
    qflags: HeaderFlags,
    question: &Question,
    client_has_edns: bool,
    server_max_udp: u16,
    ede_code: Option<ExtendedDnsErrorCode>,
    reason: &str,
) -> Result<ServiceResponse, EncodeError> {
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    flags.set_authentic_data(false);
    flags.set_truncated(true);

    let effective_limit = budget.min(out_buf.len());
    let try_encode =
        |buf: &mut [u8], include_opt: bool, include_ede: bool| -> Result<usize, EncodeError> {
            let mut builder = MessageBuilder::new(
                WireWriter::new(buf, ResourceLimits::DEFAULT),
                id,
                flags,
                false,
            )?;
            builder.push_question(question)?;
            if include_opt {
                let mut opt = OptRecord::new(server_max_udp);
                if include_ede && let Some(code) = ede_code {
                    let clamped = clamp_utf8_prefix(reason, MAX_EDE_TEXT_BYTES);
                    opt.push_option(EdnsOption::ExtendedDnsError(ExtendedDnsError::new(
                        code,
                        clamped.as_bytes().to_vec().into_boxed_slice(),
                    )));
                }
                builder.set_edns(&opt)?;
            }
            builder.finish()
        };

    let bytes_written = if client_has_edns && ede_code.is_some() {
        match try_encode(out_buf, true, true) {
            Ok(n) if n <= effective_limit => n,
            _ => match try_encode(out_buf, true, false) {
                Ok(n) if n <= effective_limit => n,
                _ => try_encode(out_buf, false, false)?,
            },
        }
    } else if client_has_edns {
        match try_encode(out_buf, true, false) {
            Ok(n) if n <= effective_limit => n,
            _ => try_encode(out_buf, false, false)?,
        }
    } else {
        try_encode(out_buf, false, false)?
    };
    if bytes_written > effective_limit {
        return Err(EncodeError::BufferTooSmall {
            required: bytes_written,
            available: effective_limit,
        });
    }
    Ok(ServiceResponse {
        bytes_written,
        rcode: ResponseCode::NOERROR,
        truncated: true,
        qtype: Some(question.qtype),
    })
}

pub(super) fn encode_badvers(
    out_buf: &mut [u8],
    id: u16,
    qflags: HeaderFlags,
    server_max_udp: u16,
) -> Result<ServiceResponse, EncodeError> {
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOERROR);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    let mut builder = MessageBuilder::new(
        WireWriter::new(out_buf, ResourceLimits::DEFAULT),
        id,
        flags,
        false,
    )?;
    let opt = OptRecord::new(server_max_udp)
        .with_version(0)
        .with_extended_rcode(ResponseCode::BADVERS.extended_part());
    builder.set_edns(&opt)?;
    let bytes_written = builder.finish()?;
    Ok(ServiceResponse {
        bytes_written,
        rcode: ResponseCode::BADVERS,
        truncated: false,
        qtype: None,
    })
}

pub(super) fn encode_error_only(
    out_buf: &mut [u8],
    id: u16,
    qflags: HeaderFlags,
    rcode: ResponseCode,
    qtype: Option<RecordType>,
) -> Result<ServiceResponse, EncodeError> {
    let mut flags = HeaderFlags::response_from(qflags, rcode);
    flags.set_authoritative(false);
    flags.set_recursion_available(true);
    let builder = MessageBuilder::new(
        WireWriter::new(out_buf, ResourceLimits::DEFAULT),
        id,
        flags,
        false,
    )?;
    let bytes_written = builder.finish()?;
    Ok(ServiceResponse {
        bytes_written,
        rcode,
        truncated: false,
        qtype,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_response_with_sections(
    out_buf: &mut [u8],
    budget: usize,
    id: u16,
    qflags: HeaderFlags,
    question: &Question,
    rcode: ResponseCode,
    authoritative: bool,
    recursion_available: bool,
    authentic_data: bool,
    answers: &[ResourceRecord],
    authority: &[ResourceRecord],
    additionals: &[ResourceRecord],
    opt: Option<&OptRecord>,
    opt_reserve: usize,
) -> Result<ServiceResponse, EncodeError> {
    let available = out_buf.len();
    let max_msg = budget.min(available);
    let body_cap = if opt.is_some() {
        max_msg.saturating_sub(opt_reserve)
    } else {
        max_msg
    };
    let mut flags = HeaderFlags::response_from(qflags, rcode);
    flags.set_authoritative(authoritative);
    flags.set_recursion_available(recursion_available);
    flags.set_authentic_data(authentic_data);

    let (body_len, truncated) = {
        let body_slice = out_buf
            .get_mut(..body_cap)
            .ok_or(EncodeError::BufferTooSmall {
                required: body_cap,
                available,
            })?;
        let mut builder = MessageBuilder::new(
            WireWriter::new(body_slice, ResourceLimits::DEFAULT),
            id,
            flags,
            true,
        )?;
        builder.push_question(question)?;
        let mut tc = false;
        for rr in answers {
            if !builder.try_push_answer(rr)? {
                tc = true;
                break;
            }
        }
        if !tc {
            for rr in authority {
                if !builder.try_push_authority(rr)? {
                    tc = true;
                    break;
                }
            }
        }
        if !tc {
            for rr in additionals {
                if !builder.try_push_additional(rr)? {
                    tc = true;
                    break;
                }
            }
        }
        let len = builder.finish()?;
        (len, tc)
    };

    let bytes_written = if let Some(opt_rec) = opt {
        let tail = out_buf
            .get_mut(body_len..max_msg)
            .ok_or(EncodeError::BufferTooSmall {
                required: max_msg,
                available,
            })?;
        let mut tw = WireWriter::new(tail, ResourceLimits::DEFAULT);
        opt_rec.encode(&mut tw)?;
        let opt_len = tw.position();
        let ar_slice = out_buf.get_mut(10..12).ok_or(EncodeError::BufferTooSmall {
            required: HEADER_LEN,
            available,
        })?;
        let (hi, lo) = match ar_slice {
            [a, b] => (*a, *b),
            _ => {
                return Err(EncodeError::BufferTooSmall {
                    required: HEADER_LEN,
                    available,
                });
            }
        };
        let next_ar = u16::from_be_bytes([hi, lo])
            .checked_add(1)
            .ok_or(EncodeError::ResourceLimitExceeded { limit: "arcount" })?;
        ar_slice.copy_from_slice(&next_ar.to_be_bytes());
        body_len.saturating_add(opt_len)
    } else {
        body_len
    };

    Ok(ServiceResponse {
        bytes_written,
        rcode,
        truncated,
        qtype: Some(question.qtype),
    })
}
