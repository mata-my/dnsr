//! Self-contained text encodings and presentation-format helpers for DNS master files.

use dnsr_proto::{DecodeError, MAX_NAME_LEN, Name, RecordClass, RecordType, Ttl, TypeBitmap};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE32HEX_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

/// Encodes `bytes` as uppercase hexadecimal (`0-9A-F`).
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let Some(&c) = HEX_UPPER.get(hi) {
            out.push(char::from(c));
        }
        if let Some(&c) = HEX_UPPER.get(lo) {
            out.push(char::from(c));
        }
    }
    out
}

/// Decodes a case-insensitive hexadecimal string into raw bytes.
pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(format!("hex input has odd length ({})", raw.len()));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut idx = 0usize;
    while idx < raw.len() {
        let hi_b = raw
            .get(idx)
            .copied()
            .ok_or_else(|| String::from("truncated hex input"))?;
        let lo_b = raw
            .get(idx.saturating_add(1))
            .copied()
            .ok_or_else(|| String::from("truncated hex input"))?;
        let hi = hex_value(hi_b)
            .ok_or_else(|| format!("invalid hex character '{}'", char::from(hi_b)))?;
        let lo = hex_value(lo_b)
            .ok_or_else(|| format!("invalid hex character '{}'", char::from(lo_b)))?;
        out.push((hi << 4) | lo);
        idx = idx.saturating_add(2);
    }
    Ok(out)
}

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes `bytes` as standard padded Base64 (RFC 4648 section 4).
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    let groups = bytes.len().div_ceil(3);
    let mut out = String::with_capacity(groups.saturating_mul(4));
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b0 = bytes.get(idx).copied().unwrap_or(0);
        let b1_opt = bytes.get(idx.saturating_add(1)).copied();
        let b2_opt = bytes.get(idx.saturating_add(2)).copied();
        let b1 = b1_opt.unwrap_or(0);
        let b2 = b2_opt.unwrap_or(0);

        let v0 = usize::from(b0 >> 2);
        let v1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let v2 = usize::from(((b1 & 0x0F) << 2) | (b2 >> 6));
        let v3 = usize::from(b2 & 0x3F);

        if let Some(&c) = BASE64_ALPHABET.get(v0) {
            out.push(char::from(c));
        }
        if let Some(&c) = BASE64_ALPHABET.get(v1) {
            out.push(char::from(c));
        }
        if b1_opt.is_some() {
            if let Some(&c) = BASE64_ALPHABET.get(v2) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
        if b2_opt.is_some() {
            if let Some(&c) = BASE64_ALPHABET.get(v3) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
        idx = idx.saturating_add(3);
    }
    out
}

/// Decodes standard padded Base64 (RFC 4648 section 4) with strict alphabet, padding, and
/// canonical trailing-bit checks.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let raw = input.as_bytes();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if !raw.len().is_multiple_of(4) {
        return Err(format!(
            "base64 input length {} is not a multiple of 4",
            raw.len()
        ));
    }
    let max_out = (raw.len() / 4).saturating_mul(3);
    let mut out = Vec::with_capacity(max_out);
    let mut idx = 0usize;
    let last_quantum_start = raw.len().saturating_sub(4);

    while idx < raw.len() {
        let c0 = raw
            .get(idx)
            .copied()
            .ok_or_else(|| String::from("truncated base64"))?;
        let c1 = raw
            .get(idx.saturating_add(1))
            .copied()
            .ok_or_else(|| String::from("truncated base64"))?;
        let c2 = raw
            .get(idx.saturating_add(2))
            .copied()
            .ok_or_else(|| String::from("truncated base64"))?;
        let c3 = raw
            .get(idx.saturating_add(3))
            .copied()
            .ok_or_else(|| String::from("truncated base64"))?;

        let v0 = base64_value(c0)
            .ok_or_else(|| format!("invalid base64 character '{}'", char::from(c0)))?;
        let v1 = base64_value(c1)
            .ok_or_else(|| format!("invalid base64 character '{}'", char::from(c1)))?;

        let is_last = idx == last_quantum_start;
        match (c2, c3) {
            (b'=', b'=') => {
                if !is_last {
                    return Err(String::from(
                        "base64 padding is valid only in final quantum",
                    ));
                }
                if (v1 & 0x0F) != 0 {
                    return Err(String::from(
                        "base64 padded quantum has non-zero trailing bits",
                    ));
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (_, b'=') => {
                if !is_last {
                    return Err(String::from(
                        "base64 padding is valid only in final quantum",
                    ));
                }
                let v2 = base64_value(c2)
                    .ok_or_else(|| format!("invalid base64 character '{}'", char::from(c2)))?;
                if (v2 & 0x03) != 0 {
                    return Err(String::from(
                        "base64 padded quantum has non-zero trailing bits",
                    ));
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            }
            (b'=', _) => {
                return Err(String::from("invalid base64 padding sequence"));
            }
            _ => {
                let v2 = base64_value(c2)
                    .ok_or_else(|| format!("invalid base64 character '{}'", char::from(c2)))?;
                let v3 = base64_value(c3)
                    .ok_or_else(|| format!("invalid base64 character '{}'", char::from(c3)))?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
                out.push(((v2 & 0x03) << 6) | v3);
            }
        }
        idx = idx.saturating_add(4);
    }
    Ok(out)
}

const fn base64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encodes `bytes` as uppercase unpadded Base32hex (RFC 4648 section 7, used by `NSEC3`).
#[must_use]
pub fn encode_base32hex(bytes: &[u8]) -> String {
    let out_len = bytes.len().saturating_mul(8).div_ceil(5);
    let mut out = String::with_capacity(out_len);
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u16::from(b);
        bits = bits.saturating_add(8);
        while bits >= 5 {
            bits = bits.saturating_sub(5);
            let idx = usize::from((buffer >> bits) & 0x1F);
            if let Some(&c) = BASE32HEX_ALPHABET.get(idx) {
                out.push(char::from(c));
            }
        }
    }
    if bits > 0 {
        let idx = usize::from((buffer << (5 - bits)) & 0x1F);
        if let Some(&c) = BASE32HEX_ALPHABET.get(idx) {
            out.push(char::from(c));
        }
    }
    out
}

/// Decodes case-insensitive unpadded Base32hex (RFC 4648 section 7) into raw bytes.
pub fn decode_base32hex(input: &str) -> Result<Vec<u8>, String> {
    let raw = input.as_bytes();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if matches!(raw.len() % 8, 1 | 3 | 6) {
        return Err(format!("invalid unpadded base32hex length ({})", raw.len()));
    }
    let out_len = raw.len().saturating_mul(5) / 8;
    let mut out = Vec::with_capacity(out_len);
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for &b in raw {
        if b == b'=' {
            return Err(String::from(
                "padding '=' is not allowed in unpadded base32hex",
            ));
        }
        let val = base32hex_value(b)
            .ok_or_else(|| format!("invalid base32hex character '{}'", char::from(b)))?;
        buffer = (buffer << 5) | u16::from(val);
        bits = bits.saturating_add(5);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push((buffer >> bits) as u8);
            let keep_mask = (1u16 << bits) - 1;
            buffer &= keep_mask;
        }
    }
    if bits > 0 && buffer != 0 {
        return Err(String::from("base32hex input has non-zero trailing bits"));
    }
    Ok(out)
}

const fn base32hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'V' => Some(b - b'A' + 10),
        b'a'..=b'v' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Parses a plain seconds integer or BIND-style duration (`w`, `d`, `h`, `m`, `s`,
/// case-insensitive) into an unsigned 32-bit second count using checked arithmetic.
pub fn parse_u32_duration(input: &str) -> Result<u32, String> {
    let raw = input.as_bytes();
    if raw.is_empty() {
        return Err(String::from("empty duration value"));
    }
    let mut idx = 0usize;
    let mut total: u32 = 0;
    while idx < raw.len() {
        let start = idx;
        let mut num: u32 = 0;
        while let Some(&b) = raw.get(idx) {
            if !b.is_ascii_digit() {
                break;
            }
            let digit = u32::from(b - b'0');
            num = num
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| format!("duration '{input}' overflows u32"))?;
            idx = idx.saturating_add(1);
        }
        if idx == start {
            return Err(format!("invalid duration '{input}'"));
        }
        let mult: u32 = match raw.get(idx).copied() {
            Some(u) => {
                idx = idx.saturating_add(1);
                match u.to_ascii_lowercase() {
                    b's' => 1,
                    b'm' => 60,
                    b'h' => 3_600,
                    b'd' => 86_400,
                    b'w' => 604_800,
                    other => {
                        return Err(format!(
                            "unknown duration unit '{}' in '{input}'",
                            char::from(other)
                        ));
                    }
                }
            }
            None => 1,
        };
        let term = num
            .checked_mul(mult)
            .ok_or_else(|| format!("duration '{input}' overflows u32"))?;
        total = total
            .checked_add(term)
            .ok_or_else(|| format!("duration '{input}' overflows u32"))?;
    }
    Ok(total)
}

/// Parses a plain seconds integer or BIND-style duration into an RFC 2181 bounded [`Ttl`].
pub fn parse_ttl_duration(input: &str) -> Result<Ttl, String> {
    let secs = parse_u32_duration(input)?;
    Ttl::from_seconds_checked(secs).map_err(|err| err.to_string())
}

/// Parses a presentation domain name resolved relative to `origin`.
///
/// - `@` resolves to `origin`.
/// - A name ending with an unescaped `.` is parsed as absolute.
/// - Any other name is appended to `origin`, enforcing the 255-byte DNS name limit.
pub fn parse_presentation_name_with_origin(
    token: &str,
    origin: &Name,
) -> Result<Name, DecodeError> {
    if token.is_empty() {
        return Err(DecodeError::EmptyLabel);
    }
    if token == "@" {
        return Ok(origin.clone());
    }
    if has_unescaped_trailing_dot(token) {
        return Name::from_presentation(token);
    }
    let rel = Name::from_presentation(token)?;
    if rel.is_root() {
        return Ok(origin.clone());
    }
    let rel_wire = rel.as_wire();
    let rel_prefix_len = rel_wire.len().saturating_sub(1);
    let rel_prefix = rel_wire.get(..rel_prefix_len).unwrap_or(&[]);
    let origin_wire = origin.as_wire();
    let total_len =
        rel_prefix
            .len()
            .checked_add(origin_wire.len())
            .ok_or(DecodeError::NameTooLong {
                len: MAX_NAME_LEN + 1,
            })?;
    if total_len > MAX_NAME_LEN {
        return Err(DecodeError::NameTooLong { len: total_len });
    }
    let mut combined = Vec::with_capacity(total_len);
    combined.extend_from_slice(rel_prefix);
    combined.extend_from_slice(origin_wire);
    Name::from_wire_uncompressed(&combined)
}

fn has_unescaped_trailing_dot(input: &str) -> bool {
    let raw = input.as_bytes();
    if raw.last().copied() != Some(b'.') {
        return false;
    }
    let mut backslashes = 0usize;
    let mut idx = raw.len().saturating_sub(1);
    while idx > 0 {
        idx = idx.saturating_sub(1);
        if raw.get(idx).copied() == Some(b'\\') {
            backslashes = backslashes.saturating_add(1);
        } else {
            break;
        }
    }
    backslashes.is_multiple_of(2)
}

/// Encodes a slice of [`RecordType`] values into a sorted, deduplicated, validated [`TypeBitmap`].
pub fn encode_type_bitmap(types: &[RecordType], allow_empty: bool) -> Result<TypeBitmap, String> {
    if types.is_empty() {
        return TypeBitmap::from_wire_nsec3(&[])
            .map_err(|err| err.to_string())
            .and_then(|bm| {
                if allow_empty {
                    Ok(bm)
                } else {
                    Err(String::from("NSEC type bitmap must not be empty"))
                }
            });
    }
    let mut sorted: Vec<u16> = types.iter().map(|t| t.to_u16()).collect();
    sorted.sort_unstable();
    sorted.dedup();

    let mut wire = Vec::new();
    let mut idx = 0usize;
    while idx < sorted.len() {
        let Some(&first_code) = sorted.get(idx) else {
            break;
        };
        let window = (first_code >> 8) as u8;
        let mut bitmap = [0u8; 32];
        let mut max_byte = 0usize;
        while let Some(&code) = sorted.get(idx) {
            if (code >> 8) as u8 != window {
                break;
            }
            let low = usize::from((code & 0x00FF) as u8);
            let byte_idx = low / 8;
            let bit_mask = 0x80u8 >> (low % 8);
            if let Some(slot) = bitmap.get_mut(byte_idx) {
                *slot |= bit_mask;
            }
            if byte_idx > max_byte {
                max_byte = byte_idx;
            }
            idx = idx.saturating_add(1);
        }
        let block_len = max_byte.saturating_add(1);
        let Ok(block_len_u8) = u8::try_from(block_len) else {
            return Err(String::from("type bitmap block length exceeds 32 bytes"));
        };
        wire.push(window);
        wire.push(block_len_u8);
        if let Some(slice) = bitmap.get(..block_len) {
            wire.extend_from_slice(slice);
        }
    }

    let result = if allow_empty {
        TypeBitmap::from_wire_nsec3(&wire)
    } else {
        TypeBitmap::from_wire_nsec(&wire)
    };
    result.map_err(|err| err.to_string())
}

/// Parses an `RRSIG` timestamp formatted as either `YYYYMMDDHHMMSS` UTC (RFC 4034 section 3.2)
/// or raw `u32` Unix epoch seconds.
pub fn parse_rrsig_timestamp(input: &str) -> Result<u32, String> {
    let raw = input.as_bytes();
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return Err(format!("invalid RRSIG timestamp '{input}'"));
    }
    if raw.len() == 14 {
        let year = parse_fixed_digits(raw, 0, 4)?;
        let month = parse_fixed_digits(raw, 4, 2)?;
        let day = parse_fixed_digits(raw, 6, 2)?;
        let hour = parse_fixed_digits(raw, 8, 2)?;
        let minute = parse_fixed_digits(raw, 10, 2)?;
        let second = parse_fixed_digits(raw, 12, 2)?;

        if !(1..=12).contains(&month) {
            return Err(format!(
                "invalid month {month} in RRSIG timestamp '{input}'"
            ));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(format!("invalid day {day} in RRSIG timestamp '{input}'"));
        }
        if hour > 23 || minute > 59 || second > 59 {
            return Err(format!("invalid time-of-day in RRSIG timestamp '{input}'"));
        }
        let days = days_from_civil(i64::from(year), month, day);
        let secs = days
            .checked_mul(86_400)
            .and_then(|v| v.checked_add(i64::from(hour).saturating_mul(3_600)))
            .and_then(|v| v.checked_add(i64::from(minute).saturating_mul(60)))
            .and_then(|v| v.checked_add(i64::from(second)))
            .ok_or_else(|| format!("RRSIG timestamp '{input}' overflows"))?;
        return u32::try_from(secs)
            .map_err(|_| format!("RRSIG timestamp '{input}' is outside u32 Unix epoch range"));
    }
    input
        .parse::<u32>()
        .map_err(|_| format!("invalid RRSIG epoch timestamp '{input}'"))
}

/// Formats a `u32` Unix epoch timestamp as `YYYYMMDDHHMMSS` UTC (RFC 4034 section 3.2).
#[must_use]
pub fn format_rrsig_timestamp(epoch_secs: u32) -> String {
    let total = i64::from(epoch_secs);
    let days = total.div_euclid(86_400);
    let sod = total.rem_euclid(86_400) as u32;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}")
}

fn parse_fixed_digits(raw: &[u8], start: usize, len: usize) -> Result<u32, String> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| String::from("timestamp slice overflow"))?;
    let slice = raw
        .get(start..end)
        .ok_or_else(|| String::from("truncated timestamp field"))?;
    let mut val = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err(String::from("non-digit in timestamp field"));
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or_else(|| String::from("timestamp field overflow"))?;
    }
    Ok(val)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a proleptic Gregorian calendar date to days since 1970-01-01.
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Converts days since 1970-01-01 to a proleptic Gregorian `(year, month, day)`.
const fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Parses a DNS record type mnemonic (case-insensitive) or RFC 3597 `TYPE<N>` token.
pub fn parse_record_type(input: &str) -> Result<RecordType, String> {
    if input.is_empty() {
        return Err(String::from("empty record type"));
    }
    let upper = input.to_ascii_uppercase();
    let known = match upper.as_str() {
        "A" => Some(RecordType::A),
        "NS" => Some(RecordType::NS),
        "CNAME" => Some(RecordType::CNAME),
        "SOA" => Some(RecordType::SOA),
        "PTR" => Some(RecordType::PTR),
        "MX" => Some(RecordType::MX),
        "TXT" => Some(RecordType::TXT),
        "AAAA" => Some(RecordType::AAAA),
        "SRV" => Some(RecordType::SRV),
        "NAPTR" => Some(RecordType::NAPTR),
        "DNAME" => Some(RecordType::DNAME),
        "OPT" => Some(RecordType::OPT),
        "DS" => Some(RecordType::DS),
        "SSHFP" => Some(RecordType::SSHFP),
        "RRSIG" => Some(RecordType::RRSIG),
        "NSEC" => Some(RecordType::NSEC),
        "DNSKEY" => Some(RecordType::DNSKEY),
        "NSEC3" => Some(RecordType::NSEC3),
        "NSEC3PARAM" => Some(RecordType::NSEC3PARAM),
        "TLSA" => Some(RecordType::TLSA),
        "CDS" => Some(RecordType::CDS),
        "CDNSKEY" => Some(RecordType::CDNSKEY),
        "SVCB" => Some(RecordType::SVCB),
        "HTTPS" => Some(RecordType::HTTPS),
        "TSIG" => Some(RecordType::TSIG),
        "IXFR" => Some(RecordType::IXFR),
        "AXFR" => Some(RecordType::AXFR),
        "ANY" => Some(RecordType::ANY),
        "CAA" => Some(RecordType::CAA),
        _ => None,
    };
    if let Some(rtype) = known {
        return Ok(rtype);
    }
    if let Some(digits) = upper.strip_prefix("TYPE")
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        let code = digits
            .parse::<u16>()
            .map_err(|_| format!("TYPE number out of u16 range in '{input}'"))?;
        return Ok(RecordType::from_u16(code));
    }
    Err(format!("unknown record type '{input}'"))
}

/// Parses a DNS record class mnemonic (case-insensitive) or RFC 3597 `CLASS<N>` token.
pub fn parse_record_class(input: &str) -> Result<RecordClass, String> {
    if input.is_empty() {
        return Err(String::from("empty record class"));
    }
    let upper = input.to_ascii_uppercase();
    match upper.as_str() {
        "IN" => Ok(RecordClass::IN),
        "CH" => Ok(RecordClass::CH),
        "HS" => Ok(RecordClass::HS),
        "NONE" => Ok(RecordClass::NONE),
        "ANY" => Ok(RecordClass::ANY),
        _ => {
            if let Some(digits) = upper.strip_prefix("CLASS")
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
            {
                let code = digits
                    .parse::<u16>()
                    .map_err(|_| format!("CLASS number out of u16 range in '{input}'"))?;
                return Ok(RecordClass::from_u16(code));
            }
            Err(format!("unknown record class '{input}'"))
        }
    }
}

/// Appends `bytes` as a double-quoted RFC 1035 character-string with `\"`, `\\`, and `\DDD`
/// escapes for non-printable or non-ASCII octets.
pub fn write_quoted_bytes(bytes: &[u8], out: &mut String) {
    out.push('"');
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7E => out.push(char::from(b)),
            other => {
                let d1 = other / 100;
                let d2 = (other % 100) / 10;
                let d3 = other % 10;
                out.push('\\');
                out.push(char::from(b'0' + d1));
                out.push(char::from(b'0' + d2));
                out.push(char::from(b'0' + d3));
            }
        }
    }
    out.push('"');
}

/// Unescapes RFC 1035 `\DDD` and `\X` escape sequences inside raw presentation bytes.
pub(crate) fn unescape_presentation_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0usize;
    while let Some(&b) = raw.get(idx) {
        if b == b'\\' {
            let (octet, consumed) = decode_escape_at(raw, idx)?;
            out.push(octet);
            idx = idx.saturating_add(consumed);
        } else {
            out.push(b);
            idx = idx.saturating_add(1);
        }
    }
    Ok(out)
}

/// Decodes one RFC 1035 escape starting at the `\` byte at `idx`, returning `(octet, total_bytes)`.
pub(crate) fn decode_escape_at(raw: &[u8], idx: usize) -> Result<(u8, usize), String> {
    let next = raw
        .get(idx.saturating_add(1))
        .copied()
        .ok_or_else(|| String::from("trailing backslash escape"))?;
    if next.is_ascii_digit() {
        let d2 = raw
            .get(idx.saturating_add(2))
            .copied()
            .ok_or_else(|| String::from("incomplete decimal escape sequence"))?;
        let d3 = raw
            .get(idx.saturating_add(3))
            .copied()
            .ok_or_else(|| String::from("incomplete decimal escape sequence"))?;
        if !d2.is_ascii_digit() || !d3.is_ascii_digit() {
            return Err(String::from("invalid decimal escape sequence"));
        }
        let val = u16::from(next - b'0')
            .saturating_mul(100)
            .saturating_add(u16::from(d2 - b'0').saturating_mul(10))
            .saturating_add(u16::from(d3 - b'0'));
        let octet =
            u8::try_from(val).map_err(|_| format!("decimal escape \\{val:03} exceeds 255"))?;
        Ok((octet, 4))
    } else {
        Ok((next, 2))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn hex_base64_and_base32hex_round_trips() {
        let sample = b"\x00\x01\x02\xAB\xCD\xEFdnsr";
        let hex = encode_hex(sample);
        assert_eq!(hex, "000102ABCDEF646E7372");
        assert_eq!(decode_hex(&hex.to_ascii_lowercase()).unwrap(), sample);
        assert!(decode_hex("ABC").is_err());
        assert!(decode_hex("ZZ").is_err());

        for input in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
        ] {
            let b64 = encode_base64(input);
            assert_eq!(decode_base64(&b64).unwrap(), input);
            let b32 = encode_base32hex(input);
            assert_eq!(decode_base32hex(&b32).unwrap(), input);
            assert_eq!(decode_base32hex(&b32.to_ascii_lowercase()).unwrap(), input);
        }
        assert!(decode_base64("AB=").is_err());
        assert!(decode_base64("AB=C").is_err());
        assert!(decode_base64("AB==AAAA").is_err());
        assert!(decode_base64("AB==").is_err()); // non-zero trailing bits in 'B' (0x01)
        assert!(decode_base32hex("A").is_err());
        assert!(decode_base32hex("CO======").is_err());
        assert!(decode_base32hex("CR").is_err()); // non-zero trailing bits
    }

    #[test]
    fn duration_and_ttl_parsing() {
        assert_eq!(parse_ttl_duration("300").unwrap().as_seconds(), 300);
        assert_eq!(parse_ttl_duration("1h").unwrap().as_seconds(), 3_600);
        assert_eq!(
            parse_ttl_duration("1W2d3H4m5S").unwrap().as_seconds(),
            788_645
        );
        assert!(parse_ttl_duration("").is_err());
        assert!(parse_ttl_duration("10x").is_err());
        assert!(parse_ttl_duration("2147483648").is_err());
        assert!(parse_u32_duration("9999999w").is_err());
    }

    #[test]
    fn origin_resolution_and_type_bitmap_encoding() {
        let origin = Name::from_presentation("example.my.").unwrap();
        assert_eq!(
            parse_presentation_name_with_origin("@", &origin).unwrap(),
            origin
        );
        assert_eq!(
            parse_presentation_name_with_origin("www", &origin).unwrap(),
            Name::from_presentation("www.example.my.").unwrap()
        );
        assert_eq!(
            parse_presentation_name_with_origin("other.org.", &origin).unwrap(),
            Name::from_presentation("other.org.").unwrap()
        );
        assert_eq!(
            parse_presentation_name_with_origin(".", &origin).unwrap(),
            Name::root()
        );
        let escaped_dot = parse_presentation_name_with_origin("a\\.", &origin).unwrap();
        assert_eq!(escaped_dot.label_count(), 3);

        let bm = encode_type_bitmap(
            &[
                RecordType::RRSIG,
                RecordType::A,
                RecordType::CAA,
                RecordType::A,
            ],
            false,
        )
        .unwrap();
        let types: Vec<RecordType> = bm.iter().collect();
        assert_eq!(
            types,
            vec![RecordType::A, RecordType::RRSIG, RecordType::CAA]
        );
        assert!(encode_type_bitmap(&[], false).is_err());
        assert!(encode_type_bitmap(&[], true).unwrap().is_empty());
    }

    #[test]
    fn rrsig_timestamp_round_trips() {
        for ts in [0u32, 1_700_000_000, 1_767_225_599, u32::MAX] {
            let formatted = format_rrsig_timestamp(ts);
            assert_eq!(parse_rrsig_timestamp(&formatted).unwrap(), ts);
        }
        assert_eq!(parse_rrsig_timestamp("1700000000").unwrap(), 1_700_000_000);
        assert_eq!(parse_rrsig_timestamp("19700101000000").unwrap(), 0);
        assert!(parse_rrsig_timestamp("20240230000000").is_err());
        assert!(parse_rrsig_timestamp("20241301000000").is_err());
        assert!(parse_rrsig_timestamp("22000101000000").is_err());
    }
}
