//! EDNS(0) option codes, Extended DNS Errors (RFC 8914), and zero-allocation option iterators.

use alloc::boxed::Box;
use core::fmt;
use core::str;

use crate::error::{DecodeError, EncodeError};
use crate::wire::encode::WireWriter;

/// Minimum length of an RFC 7873 DNS Cookie option (client cookie only).
const COOKIE_CLIENT_LEN: usize = 8;
/// Minimum length of a DNS Cookie containing both client and server cookies (RFC 7873).
const COOKIE_WITH_SERVER_MIN_LEN: usize = 16;
/// Maximum length of a DNS Cookie containing client and server cookies (RFC 7873).
const COOKIE_WITH_SERVER_MAX_LEN: usize = 40;
/// Minimum length of an RFC 8914 Extended DNS Error option (`INFO-CODE` only).
const EDE_HEADER_LEN: usize = 2;

/// 16-bit EDNS(0) option code (`OPTION-CODE`, RFC 6891 section 6.1.2).
///
/// Unknown numeric codes are preserved losslessly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EdnsOptionCode(u16);

impl EdnsOptionCode {
    /// Name Server Identifier (`NSID`, RFC 5001).
    pub const NSID: Self = Self(3);
    /// EDNS Client Subnet (`ECS`, RFC 7871).
    pub const CLIENT_SUBNET: Self = Self(8);
    /// DNS Cookies (RFC 7873).
    pub const COOKIE: Self = Self(10);
    /// EDNS TCP Keepalive (RFC 7828).
    pub const TCP_KEEPALIVE: Self = Self(11);
    /// EDNS Padding (RFC 7830).
    pub const PADDING: Self = Self(12);
    /// Extended DNS Errors (`EDE`, RFC 8914).
    pub const EXTENDED_DNS_ERROR: Self = Self(15);

    /// Wraps a raw 16-bit EDNS option code.
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        Self(code)
    }

    /// Returns the raw 16-bit EDNS option code.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }
}

impl fmt::Display for EdnsOptionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NSID => f.write_str("NSID"),
            Self::CLIENT_SUBNET => f.write_str("CLIENT_SUBNET"),
            Self::COOKIE => f.write_str("COOKIE"),
            Self::TCP_KEEPALIVE => f.write_str("TCP_KEEPALIVE"),
            Self::PADDING => f.write_str("PADDING"),
            Self::EXTENDED_DNS_ERROR => f.write_str("EXTENDED_DNS_ERROR"),
            Self(code) => write!(f, "OPTION{code}"),
        }
    }
}

/// 16-bit Extended DNS Error information code (`INFO-CODE`, RFC 8914).
///
/// Unknown numeric codes are preserved losslessly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtendedDnsErrorCode(u16);

impl ExtendedDnsErrorCode {
    /// Other Error (RFC 8914).
    pub const OTHER: Self = Self(0);
    /// Unsupported DNSKEY Algorithm (RFC 8914).
    pub const UNSUPPORTED_DNSKEY_ALGORITHM: Self = Self(1);
    /// Unsupported DS Digest Type (RFC 8914).
    pub const UNSUPPORTED_DS_DIGEST_TYPE: Self = Self(2);
    /// Stale Answer (RFC 8914).
    pub const STALE_ANSWER: Self = Self(3);
    /// Forged Answer (RFC 8914).
    pub const FORGED_ANSWER: Self = Self(4);
    /// DNSSEC Indeterminate (RFC 8914).
    pub const DNSSEC_INDETERMINATE: Self = Self(5);
    /// DNSSEC Bogus (RFC 8914).
    pub const DNSSEC_BOGUS: Self = Self(6);
    /// Signature Expired (RFC 8914).
    pub const SIGNATURE_EXPIRED: Self = Self(7);
    /// Signature Not Yet Valid (RFC 8914).
    pub const SIGNATURE_NOT_YET_VALID: Self = Self(8);
    /// DNSKEY Missing (RFC 8914).
    pub const DNSKEY_MISSING: Self = Self(9);
    /// RRSIGs Missing (RFC 8914).
    pub const RRSIGS_MISSING: Self = Self(10);
    /// No Zone Key Bit Set (RFC 8914).
    pub const NO_ZONE_KEY_BIT_SET: Self = Self(11);
    /// NSEC Missing (RFC 8914).
    pub const NSEC_MISSING: Self = Self(12);
    /// Cached Error (RFC 8914).
    pub const CACHED_ERROR: Self = Self(13);
    /// Not Ready (RFC 8914).
    pub const NOT_READY: Self = Self(14);
    /// Blocked (RFC 8914).
    pub const BLOCKED: Self = Self(15);
    /// Censored (RFC 8914).
    pub const CENSORED: Self = Self(16);
    /// Filtered (RFC 8914).
    pub const FILTERED: Self = Self(17);
    /// Prohibited (RFC 8914).
    pub const PROHIBITED: Self = Self(18);
    /// Stale NXDomain Answer (RFC 8914).
    pub const STALE_NXDOMAIN_ANSWER: Self = Self(19);
    /// Not Authoritative (RFC 8914).
    pub const NOT_AUTHORITATIVE: Self = Self(20);
    /// Not Supported (RFC 8914).
    pub const NOT_SUPPORTED: Self = Self(21);
    /// No Reachable Authority (RFC 8914).
    pub const NO_REACHABLE_AUTHORITY: Self = Self(22);
    /// Network Error (RFC 8914).
    pub const NETWORK_ERROR: Self = Self(23);
    /// Invalid Data (RFC 8914).
    pub const INVALID_DATA: Self = Self(24);

    /// Wraps a raw 16-bit EDE info code.
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        Self(code)
    }

    /// Returns the raw 16-bit EDE info code.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }
}

impl fmt::Display for ExtendedDnsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EDE{}", self.0)
    }
}

/// Borrowed, zero-allocation RFC 8914 Extended DNS Error option payload (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedDnsErrorRef<'a> {
    info_code: ExtendedDnsErrorCode,
    extra_text: &'a [u8],
}

impl<'a> ExtendedDnsErrorRef<'a> {
    /// Parses an `EXTENDED_DNS_ERROR` option value slice.
    pub fn parse(data: &'a [u8]) -> Result<Self, DecodeError> {
        let Some(head) = data.get(..EDE_HEADER_LEN) else {
            return Err(DecodeError::InvalidEdnsOption {
                code: EdnsOptionCode::EXTENDED_DNS_ERROR.to_u16(),
                reason: "extended DNS error shorter than 2 bytes",
            });
        };
        let bytes: [u8; 2] = head.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
        let info_code = ExtendedDnsErrorCode::from_u16(u16::from_be_bytes(bytes));
        let extra_text = data.get(EDE_HEADER_LEN..).unwrap_or(&[]);
        Ok(Self {
            info_code,
            extra_text,
        })
    }

    /// Returns the 16-bit error information code.
    #[must_use]
    pub const fn info_code(&self) -> ExtendedDnsErrorCode {
        self.info_code
    }

    /// Returns the raw `EXTRA-TEXT` bytes.
    #[must_use]
    pub const fn extra_text(&self) -> &'a [u8] {
        self.extra_text
    }

    /// Returns `EXTRA-TEXT` as UTF-8 when valid.
    #[must_use]
    pub fn extra_text_str(&self) -> Option<&'a str> {
        str::from_utf8(self.extra_text).ok()
    }

    /// Returns the encoded option data length (`2 + extra_text.len()`).
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        EDE_HEADER_LEN.saturating_add(self.extra_text.len())
    }

    /// Copies this payload into an owned [`ExtendedDnsError`].
    #[must_use]
    pub fn to_owned_ede(&self) -> ExtendedDnsError {
        ExtendedDnsError {
            info_code: self.info_code,
            extra_text: Box::from(self.extra_text),
        }
    }
}

impl PartialEq<ExtendedDnsError> for ExtendedDnsErrorRef<'_> {
    fn eq(&self, other: &ExtendedDnsError) -> bool {
        self.info_code == other.info_code && self.extra_text == &*other.extra_text
    }
}

impl PartialEq<ExtendedDnsErrorRef<'_>> for ExtendedDnsError {
    fn eq(&self, other: &ExtendedDnsErrorRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned RFC 8914 Extended DNS Error option payload.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtendedDnsError {
    /// 16-bit error information code.
    pub info_code: ExtendedDnsErrorCode,
    /// Raw `EXTRA-TEXT` bytes (conventionally UTF-8).
    pub extra_text: Box<[u8]>,
}

impl ExtendedDnsError {
    /// Creates an owned Extended DNS Error option payload.
    #[must_use]
    pub const fn new(info_code: ExtendedDnsErrorCode, extra_text: Box<[u8]>) -> Self {
        Self {
            info_code,
            extra_text,
        }
    }

    /// Borrows this payload as an [`ExtendedDnsErrorRef`].
    #[must_use]
    pub fn as_ref_ede(&self) -> ExtendedDnsErrorRef<'_> {
        ExtendedDnsErrorRef {
            info_code: self.info_code,
            extra_text: &self.extra_text,
        }
    }

    /// Returns `EXTRA-TEXT` as UTF-8 when valid.
    #[must_use]
    pub fn extra_text_str(&self) -> Option<&str> {
        self.as_ref_ede().extra_text_str()
    }

    /// Returns the encoded option data length (`2 + extra_text.len()`).
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.as_ref_ede().wire_len()
    }
}

/// Borrowed, zero-allocation EDNS(0) option (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdnsOptionRef<'a> {
    /// Name Server Identifier (`NSID`, RFC 5001).
    Nsid(&'a [u8]),
    /// EDNS Client Subnet (`ECS`, RFC 7871).
    ClientSubnet(&'a [u8]),
    /// DNS Cookie (RFC 7873: 8-byte client cookie or 16..=40 client+server cookie).
    Cookie(&'a [u8]),
    /// Extended DNS Error (RFC 8914).
    ExtendedDnsError(ExtendedDnsErrorRef<'a>),
    /// Lossless unknown EDNS option.
    Unknown {
        /// Numeric option code.
        code: EdnsOptionCode,
        /// Raw option payload bytes.
        data: &'a [u8],
    },
}

impl<'a> EdnsOptionRef<'a> {
    /// Parses and validates one EDNS option from its `code` and raw `data` slice.
    pub fn parse(code: EdnsOptionCode, data: &'a [u8]) -> Result<Self, DecodeError> {
        match code {
            EdnsOptionCode::NSID => Ok(Self::Nsid(data)),
            EdnsOptionCode::CLIENT_SUBNET => {
                // RFC 7871 §6: family (2) + source_prefix (1) + scope_prefix (1) + ceil(source/8).
                if data.len() < 4 {
                    return Err(DecodeError::InvalidEdnsOption {
                        code: code.to_u16(),
                        reason: "CLIENT_SUBNET must be at least 4 bytes",
                    });
                }
                let f0 = data.first().copied().unwrap_or(0);
                let f1 = data.get(1).copied().unwrap_or(0);
                let family = u16::from_be_bytes([f0, f1]);
                let src_prefix = data.get(2).copied().unwrap_or(0);
                let scope_prefix = data.get(3).copied().unwrap_or(0);
                let max_bits = match family {
                    1 => 32u8,
                    2 => 128u8,
                    _ => {
                        return Err(DecodeError::InvalidEdnsOption {
                            code: code.to_u16(),
                            reason: "CLIENT_SUBNET family must be 1 (IPv4) or 2 (IPv6)",
                        });
                    }
                };
                if src_prefix > max_bits || scope_prefix > max_bits {
                    return Err(DecodeError::InvalidEdnsOption {
                        code: code.to_u16(),
                        reason: "CLIENT_SUBNET prefix length out of range",
                    });
                }
                let expected_addr_len = usize::from(src_prefix.div_ceil(8));
                if data.len().saturating_sub(4) != expected_addr_len {
                    return Err(DecodeError::InvalidEdnsOption {
                        code: code.to_u16(),
                        reason: "CLIENT_SUBNET address length does not match source prefix",
                    });
                }
                Ok(Self::ClientSubnet(data))
            }
            EdnsOptionCode::TCP_KEEPALIVE => {
                // RFC 7828 §3.1: OPTION-LENGTH must be 0 (query) or 2 (timeout in 100ms units).
                if !data.is_empty() && data.len() != 2 {
                    return Err(DecodeError::InvalidEdnsOption {
                        code: code.to_u16(),
                        reason: "TCP_KEEPALIVE length must be 0 or 2 bytes",
                    });
                }
                Ok(Self::Unknown { code, data })
            }
            EdnsOptionCode::COOKIE => {
                let len = data.len();
                let valid = len == COOKIE_CLIENT_LEN
                    || (COOKIE_WITH_SERVER_MIN_LEN..=COOKIE_WITH_SERVER_MAX_LEN).contains(&len);
                if !valid {
                    return Err(DecodeError::InvalidEdnsOption {
                        code: code.to_u16(),
                        reason: "COOKIE length must be 8 or 16..=40 bytes",
                    });
                }
                Ok(Self::Cookie(data))
            }
            EdnsOptionCode::EXTENDED_DNS_ERROR => {
                Ok(Self::ExtendedDnsError(ExtendedDnsErrorRef::parse(data)?))
            }
            _ => Ok(Self::Unknown { code, data }),
        }
    }

    /// Returns the numeric [`EdnsOptionCode`] of this option.
    #[must_use]
    pub const fn code(&self) -> EdnsOptionCode {
        match self {
            Self::Nsid(_) => EdnsOptionCode::NSID,
            Self::ClientSubnet(_) => EdnsOptionCode::CLIENT_SUBNET,
            Self::Cookie(_) => EdnsOptionCode::COOKIE,
            Self::ExtendedDnsError(_) => EdnsOptionCode::EXTENDED_DNS_ERROR,
            Self::Unknown { code, .. } => *code,
        }
    }

    /// Returns the encoded `OPTION-LENGTH` in bytes (excluding the 4-byte TLV header).
    #[must_use]
    pub const fn data_len(&self) -> usize {
        match self {
            Self::Nsid(d) | Self::ClientSubnet(d) | Self::Cookie(d) => d.len(),
            Self::ExtendedDnsError(ede) => ede.wire_len(),
            Self::Unknown { data, .. } => data.len(),
        }
    }

    /// Encodes this option TLV atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let len = self.data_len();
        let len_u16 = u16::try_from(len).map_err(|_| EncodeError::RDataTooLong { len })?;
        let start_pos = writer.position();
        let result = (|| {
            writer.write_u16_be(self.code().to_u16())?;
            writer.write_u16_be(len_u16)?;
            match self {
                Self::Nsid(d) | Self::ClientSubnet(d) | Self::Cookie(d) => writer.write_bytes(d),
                Self::ExtendedDnsError(ede) => {
                    writer.write_u16_be(ede.info_code.to_u16())?;
                    writer.write_bytes(ede.extra_text)
                }
                Self::Unknown { data, .. } => writer.write_bytes(data),
            }
        })();
        if result.is_err() {
            writer.truncate(start_pos);
        }
        result
    }

    /// Copies this borrowed option into an owned [`EdnsOption`].
    #[must_use]
    pub fn to_owned_option(&self) -> EdnsOption {
        match self {
            Self::Nsid(d) => EdnsOption::Nsid(Box::from(*d)),
            Self::ClientSubnet(d) => EdnsOption::ClientSubnet(Box::from(*d)),
            Self::Cookie(d) => EdnsOption::Cookie(Box::from(*d)),
            Self::ExtendedDnsError(ede) => EdnsOption::ExtendedDnsError(ede.to_owned_ede()),
            Self::Unknown { code, data } => EdnsOption::Unknown {
                code: *code,
                data: Box::from(*data),
            },
        }
    }
}

impl PartialEq<EdnsOption> for EdnsOptionRef<'_> {
    fn eq(&self, other: &EdnsOption) -> bool {
        match (self, other) {
            (Self::Nsid(a), EdnsOption::Nsid(b))
            | (Self::ClientSubnet(a), EdnsOption::ClientSubnet(b))
            | (Self::Cookie(a), EdnsOption::Cookie(b)) => *a == &**b,
            (Self::ExtendedDnsError(a), EdnsOption::ExtendedDnsError(b)) => a == b,
            (Self::Unknown { code: c1, data: d1 }, EdnsOption::Unknown { code: c2, data: d2 }) => {
                c1 == c2 && *d1 == &**d2
            }
            _ => false,
        }
    }
}

impl PartialEq<EdnsOptionRef<'_>> for EdnsOption {
    fn eq(&self, other: &EdnsOptionRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned EDNS(0) option.
///
/// Variant ordering matches [`EdnsOptionRef`] so derived [`core::hash::Hash`] outputs are
/// identical for equal borrowed and owned values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EdnsOption {
    /// Name Server Identifier (`NSID`, RFC 5001).
    Nsid(Box<[u8]>),
    /// EDNS Client Subnet (`ECS`, RFC 7871).
    ClientSubnet(Box<[u8]>),
    /// DNS Cookie (RFC 7873).
    Cookie(Box<[u8]>),
    /// Extended DNS Error (RFC 8914).
    ExtendedDnsError(ExtendedDnsError),
    /// Lossless unknown EDNS option.
    Unknown {
        /// Numeric option code.
        code: EdnsOptionCode,
        /// Raw option payload bytes.
        data: Box<[u8]>,
    },
}

impl EdnsOption {
    /// Returns the numeric [`EdnsOptionCode`] of this option.
    #[must_use]
    pub const fn code(&self) -> EdnsOptionCode {
        match self {
            Self::Nsid(_) => EdnsOptionCode::NSID,
            Self::ClientSubnet(_) => EdnsOptionCode::CLIENT_SUBNET,
            Self::Cookie(_) => EdnsOptionCode::COOKIE,
            Self::ExtendedDnsError(_) => EdnsOptionCode::EXTENDED_DNS_ERROR,
            Self::Unknown { code, .. } => *code,
        }
    }

    /// Returns the encoded `OPTION-LENGTH` in bytes (excluding the 4-byte TLV header).
    #[must_use]
    pub fn data_len(&self) -> usize {
        self.as_ref_option().data_len()
    }

    /// Borrows this option as an [`EdnsOptionRef`].
    #[must_use]
    pub fn as_ref_option(&self) -> EdnsOptionRef<'_> {
        match self {
            Self::Nsid(d) => EdnsOptionRef::Nsid(d),
            Self::ClientSubnet(d) => EdnsOptionRef::ClientSubnet(d),
            Self::Cookie(d) => EdnsOptionRef::Cookie(d),
            Self::ExtendedDnsError(ede) => EdnsOptionRef::ExtendedDnsError(ede.as_ref_ede()),
            Self::Unknown { code, data } => EdnsOptionRef::Unknown { code: *code, data },
        }
    }

    /// Encodes this option TLV atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_option().encode(writer)
    }
}

/// Bounded zero-allocation iterator over validated EDNS(0) options in an `OPT` RDATA slice.
#[derive(Debug, Clone)]
pub struct EdnsOptionIter<'a> {
    raw: &'a [u8],
    offset: usize,
}

impl<'a> EdnsOptionIter<'a> {
    pub(crate) const fn new(raw: &'a [u8]) -> Self {
        Self { raw, offset: 0 }
    }
}

impl<'a> Iterator for EdnsOptionIter<'a> {
    type Item = EdnsOptionRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let header_end = self.offset.checked_add(4)?;
        let header = self.raw.get(self.offset..header_end)?;
        let code_bytes: [u8; 2] = header.get(0..2)?.try_into().ok()?;
        let len_bytes: [u8; 2] = header.get(2..4)?.try_into().ok()?;
        let code = EdnsOptionCode::from_u16(u16::from_be_bytes(code_bytes));
        let opt_len = usize::from(u16::from_be_bytes(len_bytes));
        let data_end = header_end.checked_add(opt_len)?;
        let data = self.raw.get(header_end..data_end)?;
        self.offset = data_end;
        EdnsOptionRef::parse(code, data).ok()
    }
}

/// Validates every `(code, len, data)` TLV, option count bound, duplicate-option rules
/// (`COOKIE`, `CLIENT_SUBNET`), and option-specific length rules inside `OPT` RDATA.
pub(crate) fn validate_options_rdata(raw: &[u8], max_options: u16) -> Result<(), DecodeError> {
    let mut offset = 0usize;
    let mut count = 0usize;
    let mut saw_cookie = false;
    let mut saw_ecs = false;
    while offset < raw.len() {
        count = count.saturating_add(1);
        if count > usize::from(max_options) {
            return Err(DecodeError::ResourceLimitExceeded {
                limit: "max_edns_options",
            });
        }
        let header_end = offset.checked_add(4).ok_or(DecodeError::UnexpectedEof)?;
        let header = raw
            .get(offset..header_end)
            .ok_or(DecodeError::UnexpectedEof)?;
        let code_bytes: [u8; 2] = header
            .get(0..2)
            .ok_or(DecodeError::UnexpectedEof)?
            .try_into()
            .map_err(|_| DecodeError::UnexpectedEof)?;
        let len_bytes: [u8; 2] = header
            .get(2..4)
            .ok_or(DecodeError::UnexpectedEof)?
            .try_into()
            .map_err(|_| DecodeError::UnexpectedEof)?;
        let code = EdnsOptionCode::from_u16(u16::from_be_bytes(code_bytes));
        if code == EdnsOptionCode::COOKIE {
            if saw_cookie {
                return Err(DecodeError::InvalidEdnsOption {
                    code: code.to_u16(),
                    reason: "duplicate COOKIE option",
                });
            }
            saw_cookie = true;
        } else if code == EdnsOptionCode::CLIENT_SUBNET {
            if saw_ecs {
                return Err(DecodeError::InvalidEdnsOption {
                    code: code.to_u16(),
                    reason: "duplicate CLIENT_SUBNET option",
                });
            }
            saw_ecs = true;
        }
        let opt_len = usize::from(u16::from_be_bytes(len_bytes));
        let data_end = header_end
            .checked_add(opt_len)
            .ok_or(DecodeError::UnexpectedEof)?;
        let data = raw
            .get(header_end..data_end)
            .ok_or(DecodeError::UnexpectedEof)?;
        let _ = EdnsOptionRef::parse(code, data)?;
        offset = data_end;
    }
    Ok(())
}
