//! RFC 1035 section 5 master file parser with strict resource limits and RFC 3597 support.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use dnsr_proto::{
    Caa, Dnskey, Ds, Mx, Name, Naptr, Nsec, Nsec3, Nsec3Param, RData, RecordClass, RecordType,
    ResourceRecord, Rrsig, Serial, Soa, Srv, Sshfp, Tlsa, Ttl, Txt, UnknownRData,
};

use crate::document::ZoneDocument;
use crate::error::ZoneError;
use crate::limits::ZoneLimits;
use crate::text_codec::{
    decode_base32hex, decode_base64, decode_escape_at, decode_hex, encode_type_bitmap,
    parse_presentation_name_with_origin, parse_record_class, parse_record_type,
    parse_rrsig_timestamp, parse_ttl_duration, parse_u32_duration, unescape_presentation_bytes,
};

/// Maximum `TXT` or character-string chunk length in octets (RFC 1035 section 3.3).
const MAX_CHAR_STRING_LEN: usize = 255;

/// Maximum `NSEC3`/`NSEC3PARAM` salt or hash length in octets (RFC 5155).
const MAX_NSEC3_FIELD_LEN: usize = 255;

#[derive(Debug, Clone)]
struct Token {
    bytes: Vec<u8>,
    quoted: bool,
    line: usize,
    column: usize,
}

impl Token {
    fn as_str(&self) -> Result<&str, ZoneError> {
        std::str::from_utf8(&self.bytes)
            .map_err(|_| parse_err(self.line, self.column, "non-UTF-8 token"))
    }

    fn require_unquoted(&self, context: &str) -> Result<&str, ZoneError> {
        if self.quoted {
            return Err(parse_err(
                self.line,
                self.column,
                format!("unexpected quoted string for {context}"),
            ));
        }
        self.as_str()
    }

    fn raw_bytes(&self) -> Result<Vec<u8>, ZoneError> {
        if self.quoted {
            Ok(self.bytes.clone())
        } else {
            unescape_presentation_bytes(&self.bytes)
                .map_err(|msg| parse_err(self.line, self.column, msg))
        }
    }
}

struct LogicalLine {
    starts_with_ws: bool,
    tokens: Vec<Token>,
}

/// Parses an RFC 1035 section 5 master file into a [`ZoneDocument`] enforcing `limits`.
///
/// Supports `$ORIGIN`, `$TTL`, multi-line `( ... )` grouping (depth `<= 1`), `;` comments,
/// `"..."` quoted strings with `\"`, `\\`, and `\DDD` escapes, owner/TTL/class inheritance,
/// P0/P1 record types, and RFC 3597 generic `TYPE<N>` / `\# <len> <hex...>` syntax.
pub fn parse_zone(
    source: &str,
    default_origin: &Name,
    class: RecordClass,
    limits: ZoneLimits,
) -> Result<ZoneDocument, ZoneError> {
    limits.check_file_bytes(source.len())?;
    for line in source.lines() {
        limits.check_line_bytes(line.len())?;
    }

    let logical_lines = tokenize(source, limits)?;
    let mut doc = ZoneDocument::new(default_origin.clone(), class, limits);

    let mut current_origin = default_origin.clone();
    let mut active_default_ttl: Option<Ttl> = None;
    let mut last_owner: Option<Name> = None;
    let mut last_ttl: Option<Ttl> = None;

    for entry in logical_lines {
        let Some(first) = entry.tokens.first() else {
            continue;
        };

        if !entry.starts_with_ws && !first.quoted && first.bytes.starts_with(b"$") {
            let directive = first.as_str()?.to_ascii_uppercase();
            handle_directive(
                &directive,
                &entry.tokens,
                first,
                &mut current_origin,
                &mut active_default_ttl,
                &mut doc,
                limits,
            )?;
            continue;
        }

        let mut cursor = 0usize;
        let owner = if entry.starts_with_ws {
            last_owner.clone().ok_or_else(|| {
                parse_err(
                    first.line,
                    first.column,
                    "record omits owner name but no previous owner is set",
                )
            })?
        } else {
            let owner_tok = entry
                .tokens
                .get(cursor)
                .ok_or_else(|| parse_err(first.line, first.column, "missing owner name"))?;
            let owner_str = owner_tok.require_unquoted("owner name")?;
            let parsed = parse_presentation_name_with_origin(owner_str, &current_origin)
                .map_err(|err| parse_err(owner_tok.line, owner_tok.column, err.to_string()))?;
            cursor = cursor.saturating_add(1);
            last_owner = Some(parsed.clone());
            parsed
        };

        let mut explicit_ttl: Option<Ttl> = None;
        let mut explicit_class: Option<RecordClass> = None;
        for _ in 0..2 {
            let Some(tok) = entry.tokens.get(cursor) else {
                break;
            };
            if tok.quoted {
                break;
            }
            let text = tok.as_str()?;
            if explicit_ttl.is_none() && text.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                let parsed_ttl =
                    parse_ttl_duration(text).map_err(|msg| parse_err(tok.line, tok.column, msg))?;
                explicit_ttl = Some(parsed_ttl);
                cursor = cursor.saturating_add(1);
                continue;
            }
            if explicit_class.is_none() && is_unambiguous_class_token(text) {
                let parsed_class =
                    parse_record_class(text).map_err(|msg| parse_err(tok.line, tok.column, msg))?;
                explicit_class = Some(parsed_class);
                cursor = cursor.saturating_add(1);
                continue;
            }
            break;
        }

        let rec_class = explicit_class.unwrap_or(class);
        if rec_class != class {
            return Err(ZoneError::ClassMismatch {
                expected: class,
                found: rec_class,
            });
        }

        let rec_ttl = explicit_ttl
            .or(active_default_ttl)
            .or(last_ttl)
            .ok_or_else(|| {
                parse_err(
                    first.line,
                    first.column,
                    "record omits TTL and no $TTL or previous record TTL is set",
                )
            })?;
        last_ttl = Some(rec_ttl);

        let type_tok = entry
            .tokens
            .get(cursor)
            .ok_or_else(|| parse_err(first.line, first.column, "missing record type"))?;
        let type_str = type_tok.require_unquoted("record type")?;
        let rtype = parse_record_type(type_str)
            .map_err(|msg| parse_err(type_tok.line, type_tok.column, msg))?;
        cursor = cursor.saturating_add(1);

        let rdata_tokens = entry.tokens.get(cursor..).unwrap_or(&[]);
        let rdata = parse_rdata(rtype, rdata_tokens, &current_origin, type_tok)?;
        doc.push_record(ResourceRecord::new(owner, rec_class, rec_ttl, rdata))?;
    }

    Ok(doc)
}

fn handle_directive(
    directive: &str,
    tokens: &[Token],
    first: &Token,
    current_origin: &mut Name,
    active_default_ttl: &mut Option<Ttl>,
    doc: &mut ZoneDocument,
    limits: ZoneLimits,
) -> Result<(), ZoneError> {
    match directive {
        "$ORIGIN" => {
            if tokens.len() != 2 {
                return Err(parse_err(
                    first.line,
                    first.column,
                    "$ORIGIN requires exactly one domain name argument",
                ));
            }
            let arg = tokens
                .get(1)
                .ok_or_else(|| parse_err(first.line, first.column, "missing $ORIGIN argument"))?;
            let name_str = arg.require_unquoted("$ORIGIN")?;
            let new_origin = parse_presentation_name_with_origin(name_str, current_origin)
                .map_err(|err| parse_err(arg.line, arg.column, err.to_string()))?;
            *current_origin = new_origin;
            Ok(())
        }
        "$TTL" => {
            if tokens.len() != 2 {
                return Err(parse_err(
                    first.line,
                    first.column,
                    "$TTL requires exactly one TTL argument",
                ));
            }
            let arg = tokens
                .get(1)
                .ok_or_else(|| parse_err(first.line, first.column, "missing $TTL argument"))?;
            let ttl_str = arg.require_unquoted("$TTL")?;
            let ttl =
                parse_ttl_duration(ttl_str).map_err(|msg| parse_err(arg.line, arg.column, msg))?;
            *active_default_ttl = Some(ttl);
            doc.set_default_ttl(Some(ttl));
            Ok(())
        }
        "$INCLUDE" => {
            if limits.max_include_depth == 0 {
                Err(parse_err(
                    first.line,
                    first.column,
                    "$INCLUDE is disabled by ZoneLimits (max_include_depth == 0)",
                ))
            } else {
                Err(parse_err(
                    first.line,
                    first.column,
                    "$INCLUDE is not supported when parsing an in-memory string",
                ))
            }
        }
        _ => Err(parse_err(
            first.line,
            first.column,
            format!("unsupported directive '{directive}'"),
        )),
    }
}

fn is_unambiguous_class_token(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    if matches!(upper.as_str(), "IN" | "CH" | "HS" | "NONE") {
        return true;
    }
    upper
        .strip_prefix("CLASS")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn tokenize(source: &str, limits: ZoneLimits) -> Result<Vec<LogicalLine>, ZoneError> {
    let raw = source.as_bytes();
    let max_logical_lines = limits.max_records.saturating_mul(2).saturating_add(64);
    let mut lines = Vec::new();
    let mut cur_tokens: Vec<Token> = Vec::new();
    let mut cur_starts_with_ws = false;
    let mut line_started_with_ws = false;
    let mut at_line_start = true;
    let mut paren_depth = 0usize;
    let mut paren_open = (1usize, 1usize);

    let mut idx = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;

    while let Some(&b) = raw.get(idx) {
        match b {
            b'\r' => {
                idx = idx.saturating_add(1);
                continue;
            }
            b'\n' => {
                if paren_depth == 0 && !cur_tokens.is_empty() {
                    if lines.len() >= max_logical_lines {
                        return Err(ZoneError::ResourceLimitExceeded {
                            limit: "max_records",
                        });
                    }
                    lines.push(LogicalLine {
                        starts_with_ws: cur_starts_with_ws,
                        tokens: std::mem::take(&mut cur_tokens),
                    });
                }
                idx = idx.saturating_add(1);
                line = line.saturating_add(1);
                col = 1;
                at_line_start = true;
                line_started_with_ws = false;
            }
            b' ' | b'\t' => {
                if at_line_start {
                    line_started_with_ws = true;
                }
                idx = idx.saturating_add(1);
                col = col.saturating_add(1);
            }
            b';' => {
                while let Some(&cb) = raw.get(idx) {
                    if cb == b'\n' {
                        break;
                    }
                    idx = idx.saturating_add(1);
                }
            }
            b'(' => {
                if paren_depth >= 1 {
                    return Err(parse_err(line, col, "nested '(' is not allowed"));
                }
                if cur_tokens.is_empty() {
                    cur_starts_with_ws = line_started_with_ws;
                }
                at_line_start = false;
                paren_depth = 1;
                paren_open = (line, col);
                idx = idx.saturating_add(1);
                col = col.saturating_add(1);
            }
            b')' => {
                if paren_depth == 0 {
                    return Err(parse_err(line, col, "unmatched ')'"));
                }
                paren_depth = 0;
                at_line_start = false;
                idx = idx.saturating_add(1);
                col = col.saturating_add(1);
            }
            b'"' => {
                if cur_tokens.is_empty() && paren_depth == 0 {
                    cur_starts_with_ws = line_started_with_ws;
                }
                at_line_start = false;
                let start_line = line;
                let start_col = col;
                idx = idx.saturating_add(1);
                col = col.saturating_add(1);
                let mut bytes = Vec::new();
                let mut closed = false;
                while let Some(&qb) = raw.get(idx) {
                    if qb == b'"' {
                        closed = true;
                        idx = idx.saturating_add(1);
                        col = col.saturating_add(1);
                        break;
                    }
                    if qb == b'\\' {
                        let (octet, consumed) =
                            decode_escape_at(raw, idx).map_err(|msg| parse_err(line, col, msg))?;
                        bytes.push(octet);
                        idx = idx.saturating_add(consumed);
                        col = col.saturating_add(consumed);
                    } else if qb == b'\n' {
                        bytes.push(qb);
                        idx = idx.saturating_add(1);
                        line = line.saturating_add(1);
                        col = 1;
                    } else {
                        bytes.push(qb);
                        idx = idx.saturating_add(1);
                        col = col.saturating_add(1);
                    }
                }
                if !closed {
                    return Err(parse_err(
                        start_line,
                        start_col,
                        "unterminated quoted string",
                    ));
                }
                cur_tokens.push(Token {
                    bytes,
                    quoted: true,
                    line: start_line,
                    column: start_col,
                });
            }
            _ => {
                if cur_tokens.is_empty() && paren_depth == 0 {
                    cur_starts_with_ws = line_started_with_ws;
                }
                at_line_start = false;
                let start_line = line;
                let start_col = col;
                let mut bytes = Vec::new();
                while let Some(&tb) = raw.get(idx) {
                    if matches!(tb, b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(' | b')' | b'"') {
                        break;
                    }
                    if tb == b'\\' {
                        let (octet_count, err_opt) = escape_span(raw, idx);
                        if let Some(msg) = err_opt {
                            return Err(parse_err(line, col, msg));
                        }
                        let end = idx.saturating_add(octet_count);
                        if let Some(slice) = raw.get(idx..end) {
                            bytes.extend_from_slice(slice);
                        }
                        idx = end;
                        col = col.saturating_add(octet_count);
                    } else {
                        bytes.push(tb);
                        idx = idx.saturating_add(1);
                        col = col.saturating_add(1);
                    }
                }
                cur_tokens.push(Token {
                    bytes,
                    quoted: false,
                    line: start_line,
                    column: start_col,
                });
            }
        }
    }

    if paren_depth != 0 {
        return Err(parse_err(
            paren_open.0,
            paren_open.1,
            "unclosed '(' at end of file",
        ));
    }
    if !cur_tokens.is_empty() {
        if lines.len() >= max_logical_lines {
            return Err(ZoneError::ResourceLimitExceeded {
                limit: "max_records",
            });
        }
        lines.push(LogicalLine {
            starts_with_ws: cur_starts_with_ws,
            tokens: cur_tokens,
        });
    }
    Ok(lines)
}

fn escape_span(raw: &[u8], idx: usize) -> (usize, Option<String>) {
    match decode_escape_at(raw, idx) {
        Ok((_octet, consumed)) => (consumed, None),
        Err(msg) => (1, Some(msg)),
    }
}

fn parse_rdata(
    rtype: RecordType,
    tokens: &[Token],
    origin: &Name,
    type_tok: &Token,
) -> Result<RData, ZoneError> {
    if let Some(first) = tokens.first()
        && !first.quoted
        && first.bytes == b"\\#"
    {
        return parse_generic_rdata(rtype, tokens, first);
    }

    match rtype {
        RecordType::A => {
            let tok = require_exact_count(rtype, tokens, 1, type_tok)?
                .first()
                .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing A address"))?;
            let ip = Ipv4Addr::from_str(tok.require_unquoted("A address")?)
                .map_err(|_| parse_err(tok.line, tok.column, "invalid IPv4 address"))?;
            Ok(RData::A(ip))
        }
        RecordType::AAAA => {
            let tok = require_exact_count(rtype, tokens, 1, type_tok)?
                .first()
                .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing AAAA address"))?;
            let ip = Ipv6Addr::from_str(tok.require_unquoted("AAAA address")?)
                .map_err(|_| parse_err(tok.line, tok.column, "invalid IPv6 address"))?;
            Ok(RData::AAAA(ip))
        }
        RecordType::NS => Ok(RData::NS(parse_single_name(
            rtype, tokens, origin, type_tok,
        )?)),
        RecordType::CNAME => Ok(RData::CNAME(parse_single_name(
            rtype, tokens, origin, type_tok,
        )?)),
        RecordType::PTR => Ok(RData::PTR(parse_single_name(
            rtype, tokens, origin, type_tok,
        )?)),
        RecordType::DNAME => Ok(RData::DNAME(parse_single_name(
            rtype, tokens, origin, type_tok,
        )?)),
        RecordType::SOA => parse_soa(tokens, origin, type_tok),
        RecordType::MX => parse_mx(tokens, origin, type_tok),
        RecordType::TXT => parse_txt(tokens, type_tok),
        RecordType::DNSKEY => parse_dnskey(tokens, type_tok).map(RData::DNSKEY),
        RecordType::CDNSKEY => parse_dnskey(tokens, type_tok).map(RData::CDNSKEY),
        RecordType::DS => parse_ds(tokens, type_tok).map(RData::DS),
        RecordType::CDS => parse_ds(tokens, type_tok).map(RData::CDS),
        RecordType::RRSIG => parse_rrsig(tokens, origin, type_tok),
        RecordType::NSEC => parse_nsec(tokens, origin, type_tok),
        RecordType::NSEC3 => parse_nsec3(tokens, type_tok),
        RecordType::SRV => parse_srv(tokens, origin, type_tok),
        RecordType::CAA => parse_caa(tokens, type_tok),
        RecordType::NAPTR => parse_naptr(tokens, origin, type_tok),
        RecordType::TLSA => parse_tlsa(tokens, type_tok),
        RecordType::SSHFP => parse_sshfp(tokens, type_tok),
        RecordType::NSEC3PARAM => parse_nsec3param(tokens, type_tok),
        _ => Err(parse_err(
            type_tok.line,
            type_tok.column,
            format!("unsupported record type {rtype} without RFC 3597 generic syntax (\\#)"),
        )),
    }
}

fn parse_generic_rdata(
    rtype: RecordType,
    tokens: &[Token],
    marker: &Token,
) -> Result<RData, ZoneError> {
    let len_tok = tokens.get(1).ok_or_else(|| {
        parse_err(
            marker.line,
            marker.column,
            "RFC 3597 generic RDATA '\\#' requires a byte length",
        )
    })?;
    let expected_len = parse_int::<usize>(len_tok, "RFC 3597 RDATA length")?;
    if expected_len > usize::from(u16::MAX) {
        return Err(parse_err(
            len_tok.line,
            len_tok.column,
            format!("RFC 3597 RDATA length {expected_len} exceeds 65535"),
        ));
    }
    let hex_str = join_unquoted(tokens.get(2..).unwrap_or(&[]), "RFC 3597 hex data")?;
    let decoded = decode_hex(&hex_str).map_err(|msg| parse_err(marker.line, marker.column, msg))?;
    if decoded.len() != expected_len {
        return Err(parse_err(
            len_tok.line,
            len_tok.column,
            format!(
                "RFC 3597 RDATA length mismatch: declared {expected_len}, decoded {}",
                decoded.len()
            ),
        ));
    }
    Ok(RData::Unknown(UnknownRData::new(
        rtype,
        decoded.into_boxed_slice(),
    )))
}

fn parse_single_name(
    rtype: RecordType,
    tokens: &[Token],
    origin: &Name,
    type_tok: &Token,
) -> Result<Name, ZoneError> {
    let tok = require_exact_count(rtype, tokens, 1, type_tok)?
        .first()
        .ok_or_else(|| {
            parse_err(
                type_tok.line,
                type_tok.column,
                format!("missing {rtype} target"),
            )
        })?;
    parse_name_token(tok, origin)
}

fn parse_soa(tokens: &[Token], origin: &Name, type_tok: &Token) -> Result<RData, ZoneError> {
    let fields = require_exact_count(RecordType::SOA, tokens, 7, type_tok)?;
    let [m_tok, r_tok, s_tok, rf_tok, rt_tok, ex_tok, mn_tok] = fields else {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "SOA requires 7 fields",
        ));
    };
    let mname = parse_name_token(m_tok, origin)?;
    let rname = parse_name_token(r_tok, origin)?;
    let serial = Serial::new(parse_int::<u32>(s_tok, "SOA serial")?);
    let refresh = parse_duration_token(rf_tok, "SOA refresh")?;
    let retry = parse_duration_token(rt_tok, "SOA retry")?;
    let expire = parse_duration_token(ex_tok, "SOA expire")?;
    let minimum = parse_duration_token(mn_tok, "SOA minimum")?;
    Ok(RData::SOA(Soa {
        mname,
        rname,
        serial,
        refresh,
        retry,
        expire,
        minimum,
    }))
}

fn parse_mx(tokens: &[Token], origin: &Name, type_tok: &Token) -> Result<RData, ZoneError> {
    let fields = require_exact_count(RecordType::MX, tokens, 2, type_tok)?;
    let [pref_tok, exch_tok] = fields else {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "MX requires 2 fields",
        ));
    };
    let preference = parse_int::<u16>(pref_tok, "MX preference")?;
    let exchange = parse_name_token(exch_tok, origin)?;
    Ok(RData::MX(Mx::new(preference, exchange)))
}

fn parse_txt(tokens: &[Token], type_tok: &Token) -> Result<RData, ZoneError> {
    if tokens.is_empty() {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "TXT record requires at least one character string",
        ));
    }
    let mut wire = Vec::new();
    for tok in tokens {
        let chunk = tok.raw_bytes()?;
        if chunk.len() > MAX_CHAR_STRING_LEN {
            return Err(parse_err(
                tok.line,
                tok.column,
                format!(
                    "TXT character string length {} exceeds 255 octets",
                    chunk.len()
                ),
            ));
        }
        let next_len = wire
            .len()
            .checked_add(1)
            .and_then(|v| v.checked_add(chunk.len()))
            .ok_or_else(|| parse_err(tok.line, tok.column, "TXT RDATA length overflow"))?;
        if next_len > usize::from(u16::MAX) {
            return Err(parse_err(
                tok.line,
                tok.column,
                "TXT RDATA exceeds 65535 bytes",
            ));
        }
        wire.push(chunk.len() as u8);
        wire.extend_from_slice(&chunk);
    }
    let txt = Txt::from_wire(&wire)
        .map_err(|err| parse_err(type_tok.line, type_tok.column, err.to_string()))?;
    Ok(RData::TXT(txt))
}

fn check_rdata_wire_len(wire_len: usize, type_tok: &Token, label: &str) -> Result<(), ZoneError> {
    if wire_len > usize::from(u16::MAX) {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            format!("{label} wire length {wire_len} exceeds 65535 octets"),
        ));
    }
    Ok(())
}

fn parse_dnskey(tokens: &[Token], type_tok: &Token) -> Result<Dnskey, ZoneError> {
    if tokens.len() < 4 {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "DNSKEY requires flags, protocol, algorithm, and public key",
        ));
    }
    let flags = parse_int_at::<u16>(tokens, 0, "DNSKEY flags", type_tok)?;
    let protocol = parse_int_at::<u8>(tokens, 1, "DNSKEY protocol", type_tok)?;
    let algorithm = parse_int_at::<u8>(tokens, 2, "DNSKEY algorithm", type_tok)?;
    let key_b64 = join_unquoted(tokens.get(3..).unwrap_or(&[]), "DNSKEY public key")?;
    let public_key =
        decode_base64(&key_b64).map_err(|msg| parse_err(type_tok.line, type_tok.column, msg))?;
    check_rdata_wire_len(4usize.saturating_add(public_key.len()), type_tok, "DNSKEY")?;
    Ok(Dnskey::new(
        flags,
        protocol,
        algorithm,
        public_key.into_boxed_slice(),
    ))
}

fn parse_ds(tokens: &[Token], type_tok: &Token) -> Result<Ds, ZoneError> {
    if tokens.len() < 4 {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "DS requires key tag, algorithm, digest type, and digest",
        ));
    }
    let key_tag = parse_int_at::<u16>(tokens, 0, "DS key tag", type_tok)?;
    let algorithm = parse_int_at::<u8>(tokens, 1, "DS algorithm", type_tok)?;
    let digest_type = parse_int_at::<u8>(tokens, 2, "DS digest type", type_tok)?;
    let hex = join_unquoted(tokens.get(3..).unwrap_or(&[]), "DS digest")?;
    let digest = decode_hex(&hex).map_err(|msg| parse_err(type_tok.line, type_tok.column, msg))?;
    check_rdata_wire_len(4usize.saturating_add(digest.len()), type_tok, "DS")?;
    Ok(Ds::new(
        key_tag,
        algorithm,
        digest_type,
        digest.into_boxed_slice(),
    ))
}

fn parse_rrsig(tokens: &[Token], origin: &Name, type_tok: &Token) -> Result<RData, ZoneError> {
    if tokens.len() < 9 {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "RRSIG requires at least 9 fields",
        ));
    }
    let covered_tok = tokens
        .first()
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing RRSIG type covered"))?;
    let type_covered = parse_record_type(covered_tok.require_unquoted("RRSIG type covered")?)
        .map_err(|msg| parse_err(covered_tok.line, covered_tok.column, msg))?;
    let algorithm = parse_int_at::<u8>(tokens, 1, "RRSIG algorithm", type_tok)?;
    let labels = parse_int_at::<u8>(tokens, 2, "RRSIG labels", type_tok)?;
    let orig_ttl_tok = tokens
        .get(3)
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing RRSIG original TTL"))?;
    let original_ttl = parse_duration_token(orig_ttl_tok, "RRSIG original TTL")?;
    let exp_tok = tokens
        .get(4)
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing RRSIG expiration"))?;
    let signature_expiration = parse_rrsig_timestamp(exp_tok.require_unquoted("RRSIG expiration")?)
        .map_err(|msg| parse_err(exp_tok.line, exp_tok.column, msg))?;
    let inc_tok = tokens
        .get(5)
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing RRSIG inception"))?;
    let signature_inception = parse_rrsig_timestamp(inc_tok.require_unquoted("RRSIG inception")?)
        .map_err(|msg| parse_err(inc_tok.line, inc_tok.column, msg))?;
    let key_tag = parse_int_at::<u16>(tokens, 6, "RRSIG key tag", type_tok)?;
    let signer_tok = tokens
        .get(7)
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing RRSIG signer name"))?;
    let signer_name = parse_name_token(signer_tok, origin)?;
    let sig_b64 = join_unquoted(tokens.get(8..).unwrap_or(&[]), "RRSIG signature")?;
    let signature =
        decode_base64(&sig_b64).map_err(|msg| parse_err(type_tok.line, type_tok.column, msg))?;
    check_rdata_wire_len(
        18usize
            .saturating_add(signer_name.wire_len())
            .saturating_add(signature.len()),
        type_tok,
        "RRSIG",
    )?;
    Ok(RData::RRSIG(Rrsig {
        type_covered,
        algorithm,
        labels,
        original_ttl,
        signature_expiration,
        signature_inception,
        key_tag,
        signer_name,
        signature: signature.into_boxed_slice(),
    }))
}

fn parse_nsec(tokens: &[Token], origin: &Name, type_tok: &Token) -> Result<RData, ZoneError> {
    if tokens.len() < 2 {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "NSEC requires next domain name and at least one record type",
        ));
    }
    let next_tok = tokens
        .first()
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing NSEC next domain"))?;
    let next_domain_name = parse_name_token(next_tok, origin)?;
    let types = parse_type_list(tokens.get(1..).unwrap_or(&[]))?;
    let type_bitmaps = encode_type_bitmap(&types, false)
        .map_err(|msg| parse_err(type_tok.line, type_tok.column, msg))?;
    Ok(RData::NSEC(Nsec {
        next_domain_name,
        type_bitmaps,
    }))
}

fn parse_nsec3(tokens: &[Token], type_tok: &Token) -> Result<RData, ZoneError> {
    if tokens.len() < 5 {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "NSEC3 requires hash algorithm, flags, iterations, salt, and next hashed owner name",
        ));
    }
    let hash_algorithm = parse_int_at::<u8>(tokens, 0, "NSEC3 hash algorithm", type_tok)?;
    let flags = parse_int_at::<u8>(tokens, 1, "NSEC3 flags", type_tok)?;
    let iterations = parse_int_at::<u16>(tokens, 2, "NSEC3 iterations", type_tok)?;
    let salt_tok = tokens
        .get(3)
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing NSEC3 salt"))?;
    let salt = parse_salt_token(salt_tok)?;
    let hash_tok = tokens
        .get(4)
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, "missing NSEC3 next hash"))?;
    let next_hashed_owner_name = decode_base32hex(hash_tok.require_unquoted("NSEC3 next hash")?)
        .map_err(|msg| parse_err(hash_tok.line, hash_tok.column, msg))?;
    if next_hashed_owner_name.len() > MAX_NSEC3_FIELD_LEN {
        return Err(parse_err(
            hash_tok.line,
            hash_tok.column,
            "NSEC3 next hashed owner name exceeds 255 bytes",
        ));
    }
    let types = parse_type_list(tokens.get(5..).unwrap_or(&[]))?;
    let type_bitmaps = encode_type_bitmap(&types, true)
        .map_err(|msg| parse_err(type_tok.line, type_tok.column, msg))?;
    Ok(RData::NSEC3(Nsec3 {
        hash_algorithm,
        flags,
        iterations,
        salt: salt.into_boxed_slice(),
        next_hashed_owner_name: next_hashed_owner_name.into_boxed_slice(),
        type_bitmaps,
    }))
}

fn parse_nsec3param(tokens: &[Token], type_tok: &Token) -> Result<RData, ZoneError> {
    let fields = require_exact_count(RecordType::NSEC3PARAM, tokens, 4, type_tok)?;
    let [alg_tok, flags_tok, iter_tok, salt_tok] = fields else {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "NSEC3PARAM requires 4 fields",
        ));
    };
    let hash_algorithm = parse_int::<u8>(alg_tok, "NSEC3PARAM hash algorithm")?;
    let flags = parse_int::<u8>(flags_tok, "NSEC3PARAM flags")?;
    let iterations = parse_int::<u16>(iter_tok, "NSEC3PARAM iterations")?;
    let salt = parse_salt_token(salt_tok)?;
    Ok(RData::NSEC3PARAM(Nsec3Param::new(
        hash_algorithm,
        flags,
        iterations,
        salt.into_boxed_slice(),
    )))
}

fn parse_salt_token(tok: &Token) -> Result<Vec<u8>, ZoneError> {
    let s = tok.require_unquoted("NSEC3 salt")?;
    if s == "-" {
        return Ok(Vec::new());
    }
    let salt = decode_hex(s).map_err(|msg| parse_err(tok.line, tok.column, msg))?;
    if salt.len() > MAX_NSEC3_FIELD_LEN {
        return Err(parse_err(
            tok.line,
            tok.column,
            format!("NSEC3 salt length {} exceeds 255 octets", salt.len()),
        ));
    }
    Ok(salt)
}

fn parse_srv(tokens: &[Token], origin: &Name, type_tok: &Token) -> Result<RData, ZoneError> {
    let fields = require_exact_count(RecordType::SRV, tokens, 4, type_tok)?;
    let [prio_tok, weight_tok, port_tok, target_tok] = fields else {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "SRV requires 4 fields",
        ));
    };
    let priority = parse_int::<u16>(prio_tok, "SRV priority")?;
    let weight = parse_int::<u16>(weight_tok, "SRV weight")?;
    let port = parse_int::<u16>(port_tok, "SRV port")?;
    let target = parse_name_token(target_tok, origin)?;
    Ok(RData::SRV(Srv::new(priority, weight, port, target)))
}

fn parse_caa(tokens: &[Token], type_tok: &Token) -> Result<RData, ZoneError> {
    let fields = require_exact_count(RecordType::CAA, tokens, 3, type_tok)?;
    let [flags_tok, tag_tok, val_tok] = fields else {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "CAA requires 3 fields",
        ));
    };
    let flags = parse_int::<u8>(flags_tok, "CAA flags")?;
    let tag_str = tag_tok.require_unquoted("CAA tag")?;
    if tag_str.is_empty() || tag_str.len() > MAX_CHAR_STRING_LEN {
        return Err(parse_err(
            tag_tok.line,
            tag_tok.column,
            "CAA tag length must be in 1..=255",
        ));
    }
    if !tag_str.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(parse_err(
            tag_tok.line,
            tag_tok.column,
            "CAA tag must contain only ASCII alphanumeric characters",
        ));
    }
    let value = val_tok.raw_bytes()?;
    check_rdata_wire_len(
        2usize
            .saturating_add(tag_str.len())
            .saturating_add(value.len()),
        type_tok,
        "CAA",
    )?;
    Ok(RData::CAA(Caa::new(
        flags,
        tag_str.as_bytes().to_vec().into_boxed_slice(),
        value.into_boxed_slice(),
    )))
}

fn parse_naptr(tokens: &[Token], origin: &Name, type_tok: &Token) -> Result<RData, ZoneError> {
    let fields = require_exact_count(RecordType::NAPTR, tokens, 6, type_tok)?;
    let [order_tok, pref_tok, flags_tok, svc_tok, re_tok, repl_tok] = fields else {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "NAPTR requires 6 fields",
        ));
    };
    let order = parse_int::<u16>(order_tok, "NAPTR order")?;
    let preference = parse_int::<u16>(pref_tok, "NAPTR preference")?;
    let flags = parse_bounded_bytes(flags_tok, "NAPTR flags")?;
    let services = parse_bounded_bytes(svc_tok, "NAPTR services")?;
    let regexp = parse_bounded_bytes(re_tok, "NAPTR regexp")?;
    let replacement = parse_name_token(repl_tok, origin)?;
    Ok(RData::NAPTR(Naptr {
        order,
        preference,
        flags: flags.into_boxed_slice(),
        services: services.into_boxed_slice(),
        regexp: regexp.into_boxed_slice(),
        replacement,
    }))
}

fn parse_tlsa(tokens: &[Token], type_tok: &Token) -> Result<RData, ZoneError> {
    if tokens.len() < 4 {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "TLSA requires usage, selector, matching type, and certificate data",
        ));
    }
    let usage = parse_int_at::<u8>(tokens, 0, "TLSA usage", type_tok)?;
    let selector = parse_int_at::<u8>(tokens, 1, "TLSA selector", type_tok)?;
    let matching_type = parse_int_at::<u8>(tokens, 2, "TLSA matching type", type_tok)?;
    let hex = join_unquoted(tokens.get(3..).unwrap_or(&[]), "TLSA certificate data")?;
    let cert_data =
        decode_hex(&hex).map_err(|msg| parse_err(type_tok.line, type_tok.column, msg))?;
    check_rdata_wire_len(3usize.saturating_add(cert_data.len()), type_tok, "TLSA")?;
    Ok(RData::TLSA(Tlsa::new(
        usage,
        selector,
        matching_type,
        cert_data.into_boxed_slice(),
    )))
}

fn parse_sshfp(tokens: &[Token], type_tok: &Token) -> Result<RData, ZoneError> {
    if tokens.len() < 3 {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            "SSHFP requires algorithm, fingerprint type, and fingerprint",
        ));
    }
    let algorithm = parse_int_at::<u8>(tokens, 0, "SSHFP algorithm", type_tok)?;
    let fp_type = parse_int_at::<u8>(tokens, 1, "SSHFP fingerprint type", type_tok)?;
    let hex = join_unquoted(tokens.get(2..).unwrap_or(&[]), "SSHFP fingerprint")?;
    let fingerprint =
        decode_hex(&hex).map_err(|msg| parse_err(type_tok.line, type_tok.column, msg))?;
    check_rdata_wire_len(2usize.saturating_add(fingerprint.len()), type_tok, "SSHFP")?;
    Ok(RData::SSHFP(Sshfp::new(
        algorithm,
        fp_type,
        fingerprint.into_boxed_slice(),
    )))
}

fn parse_type_list(tokens: &[Token]) -> Result<Vec<RecordType>, ZoneError> {
    let mut types = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let rt = parse_record_type(tok.require_unquoted("type bitmap entry")?)
            .map_err(|msg| parse_err(tok.line, tok.column, msg))?;
        types.push(rt);
    }
    Ok(types)
}

fn parse_bounded_bytes(tok: &Token, label: &str) -> Result<Vec<u8>, ZoneError> {
    let bytes = tok.raw_bytes()?;
    if bytes.len() > MAX_CHAR_STRING_LEN {
        return Err(parse_err(
            tok.line,
            tok.column,
            format!("{label} length {} exceeds 255 octets", bytes.len()),
        ));
    }
    Ok(bytes)
}

fn parse_name_token(tok: &Token, origin: &Name) -> Result<Name, ZoneError> {
    let s = tok.require_unquoted("domain name")?;
    parse_presentation_name_with_origin(s, origin)
        .map_err(|err| parse_err(tok.line, tok.column, err.to_string()))
}

fn parse_duration_token(tok: &Token, label: &str) -> Result<u32, ZoneError> {
    parse_u32_duration(tok.require_unquoted(label)?)
        .map_err(|msg| parse_err(tok.line, tok.column, format!("invalid {label}: {msg}")))
}

fn parse_int<T: FromStr>(tok: &Token, label: &str) -> Result<T, ZoneError> {
    let s = tok.require_unquoted(label)?;
    s.parse::<T>()
        .map_err(|_| parse_err(tok.line, tok.column, format!("invalid {label} '{s}'")))
}

fn parse_int_at<T: FromStr>(
    tokens: &[Token],
    idx: usize,
    label: &str,
    type_tok: &Token,
) -> Result<T, ZoneError> {
    let tok = tokens
        .get(idx)
        .ok_or_else(|| parse_err(type_tok.line, type_tok.column, format!("missing {label}")))?;
    parse_int(tok, label)
}

fn join_unquoted(tokens: &[Token], context: &str) -> Result<String, ZoneError> {
    let mut out = String::new();
    for tok in tokens {
        out.push_str(tok.require_unquoted(context)?);
    }
    Ok(out)
}

fn require_exact_count<'a>(
    rtype: RecordType,
    tokens: &'a [Token],
    expected: usize,
    type_tok: &Token,
) -> Result<&'a [Token], ZoneError> {
    if tokens.len() != expected {
        return Err(parse_err(
            type_tok.line,
            type_tok.column,
            format!("{rtype} requires {expected} fields, found {}", tokens.len()),
        ));
    }
    Ok(tokens)
}

fn parse_err(line: usize, column: usize, message: impl Into<String>) -> ZoneError {
    ZoneError::Parse {
        line,
        column,
        message: message.into(),
    }
}
