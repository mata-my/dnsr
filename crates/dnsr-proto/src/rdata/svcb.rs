//! DNS `SVCB` and `HTTPS` service binding record data (RFC 9460 section 2.2, RFC 3597 section 4).
//!
//! `target_name` must never use wire name compression on encode or decode, and preserves case in
//! canonical wire form (post-RFC 4034 type). Service parameters are eagerly validated to have
//! strictly ascending numeric keys with zero heap allocation on borrowed views.

use alloc::boxed::Box;
use core::fmt;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::name::{Name, NameRef};
use crate::rdata::types::{encode_atomic, read_uncompressed_name};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Fixed prefix size before `target_name` (`svc_priority`).
const SVCB_HEADER_LEN: usize = 2;

fn validate_svc_param_value(key: u16, val: &[u8]) -> Result<(), DecodeError> {
    match SvcParamKey::from_u16(key) {
        SvcParamKey::MANDATORY => {
            if val.is_empty() || !val.len().is_multiple_of(2) {
                return Err(DecodeError::InvalidSvcParam {
                    reason: "mandatory value must be non-empty even-length key list",
                });
            }
            let mut prev: Option<u16> = None;
            let mut off = 0usize;
            while off < val.len() {
                let b0 = *val.get(off).ok_or(DecodeError::UnexpectedEof)?;
                let b1 = *val.get(off + 1).ok_or(DecodeError::UnexpectedEof)?;
                let k = u16::from_be_bytes([b0, b1]);
                if k == SvcParamKey::MANDATORY.to_u16() {
                    return Err(DecodeError::InvalidSvcParam {
                        reason: "mandatory key 0 cannot list itself",
                    });
                }
                if let Some(p) = prev
                    && k <= p
                {
                    return Err(DecodeError::InvalidSvcParam {
                        reason: "mandatory keys must be strictly ascending",
                    });
                }
                prev = Some(k);
                off = off.saturating_add(2);
            }
        }
        SvcParamKey::ALPN => {
            if val.is_empty() {
                return Err(DecodeError::InvalidSvcParam {
                    reason: "alpn value must contain at least one protocol ID",
                });
            }
            let mut off = 0usize;
            while off < val.len() {
                let slen = usize::from(*val.get(off).ok_or(DecodeError::UnexpectedEof)?);
                if slen == 0 {
                    return Err(DecodeError::InvalidSvcParam {
                        reason: "alpn protocol ID must be non-empty",
                    });
                }
                off = off
                    .checked_add(1)
                    .and_then(|v| v.checked_add(slen))
                    .ok_or(DecodeError::UnexpectedEof)?;
                if off > val.len() {
                    return Err(DecodeError::InvalidSvcParam {
                        reason: "alpn protocol ID exceeds parameter length",
                    });
                }
            }
        }
        SvcParamKey::NO_DEFAULT_ALPN if !val.is_empty() => {
            return Err(DecodeError::InvalidSvcParam {
                reason: "no-default-alpn must have empty value",
            });
        }
        SvcParamKey::PORT if val.len() != 2 => {
            return Err(DecodeError::InvalidSvcParam {
                reason: "port value must be exactly 2 bytes",
            });
        }
        SvcParamKey::IPV4_HINT if val.is_empty() || !val.len().is_multiple_of(4) => {
            return Err(DecodeError::InvalidSvcParam {
                reason: "ipv4hint value must be non-empty multiple of 4 bytes",
            });
        }
        SvcParamKey::IPV6_HINT if val.is_empty() || !val.len().is_multiple_of(16) => {
            return Err(DecodeError::InvalidSvcParam {
                reason: "ipv6hint value must be non-empty multiple of 16 bytes",
            });
        }
        _ => {}
    }
    Ok(())
}

/// 16-bit `SvcParamKey` identifier (RFC 9460 section 2.1).
///
/// Unknown numeric keys are preserved losslessly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SvcParamKey(u16);

impl SvcParamKey {
    /// Mandatory keys in this RR (RFC 9460).
    pub const MANDATORY: Self = Self(0);
    /// Additional supported protocols (RFC 9460).
    pub const ALPN: Self = Self(1);
    /// No support for default protocol (RFC 9460).
    pub const NO_DEFAULT_ALPN: Self = Self(2);
    /// Port for alternative endpoint (RFC 9460).
    pub const PORT: Self = Self(3);
    /// IPv4 address hints (RFC 9460).
    pub const IPV4_HINT: Self = Self(4);
    /// Encrypted ClientHello configuration (RFC 9460 / ECH).
    pub const ECH: Self = Self(5);
    /// IPv6 address hints (RFC 9460).
    pub const IPV6_HINT: Self = Self(6);

    /// Wraps a raw 16-bit `SvcParamKey`.
    #[must_use]
    pub const fn from_u16(key: u16) -> Self {
        Self(key)
    }

    /// Returns the raw 16-bit `SvcParamKey`.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }
}

impl fmt::Display for SvcParamKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MANDATORY => f.write_str("mandatory"),
            Self::ALPN => f.write_str("alpn"),
            Self::NO_DEFAULT_ALPN => f.write_str("no-default-alpn"),
            Self::PORT => f.write_str("port"),
            Self::IPV4_HINT => f.write_str("ipv4hint"),
            Self::ECH => f.write_str("ech"),
            Self::IPV6_HINT => f.write_str("ipv6hint"),
            Self(k) => write!(f, "key{k}"),
        }
    }
}

/// Borrowed single `SVCB`/`HTTPS` service parameter (`key`, `value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SvcParamRef<'a> {
    /// Numeric service parameter key.
    pub key: SvcParamKey,
    /// Raw parameter value bytes.
    pub value: &'a [u8],
}

/// Borrowed, eagerly validated `SVCB`/`HTTPS` service parameter block (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SvcParamsRef<'a>(&'a [u8]);

impl<'a> SvcParamsRef<'a> {
    /// Returns an empty service parameter block.
    #[must_use]
    pub const fn empty() -> Self {
        Self(&[])
    }

    /// Validates TLV framing and strictly ascending `SvcParamKey` order (RFC 9460 section 2.2).
    pub fn parse(raw: &'a [u8]) -> Result<Self, DecodeError> {
        let mut offset = 0usize;
        let mut prev_key: Option<u16> = None;
        while offset < raw.len() {
            let header_end = offset.checked_add(4).ok_or(DecodeError::UnexpectedEof)?;
            let header = raw
                .get(offset..header_end)
                .ok_or(DecodeError::UnexpectedEof)?;
            let key_bytes: [u8; 2] = header
                .get(0..2)
                .ok_or(DecodeError::UnexpectedEof)?
                .try_into()
                .map_err(|_| DecodeError::UnexpectedEof)?;
            let len_bytes: [u8; 2] = header
                .get(2..4)
                .ok_or(DecodeError::UnexpectedEof)?
                .try_into()
                .map_err(|_| DecodeError::UnexpectedEof)?;
            let key = u16::from_be_bytes(key_bytes);
            let val_len = usize::from(u16::from_be_bytes(len_bytes));

            if let Some(prev) = prev_key
                && key <= prev
            {
                return Err(DecodeError::InvalidSvcParam {
                    reason: "service parameter keys must be strictly ascending",
                });
            }

            let val_end = header_end
                .checked_add(val_len)
                .ok_or(DecodeError::UnexpectedEof)?;
            let val = raw
                .get(header_end..val_end)
                .ok_or(DecodeError::UnexpectedEof)?;
            validate_svc_param_value(key, val)?;
            prev_key = Some(key);
            offset = val_end;
        }
        Ok(Self(raw))
    }

    /// Returns the raw validated wire bytes.
    #[must_use]
    pub const fn as_wire(&self) -> &'a [u8] {
        self.0
    }

    /// Returns `true` when zero service parameters are present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns a zero-allocation iterator over the service parameters in ascending key order.
    #[must_use]
    pub const fn iter(&self) -> SvcParamIter<'a> {
        SvcParamIter {
            raw: self.0,
            offset: 0,
        }
    }

    /// Copies the validated parameter block into an owned [`SvcParams`].
    #[must_use]
    pub fn to_owned_params(&self) -> SvcParams {
        SvcParams(Box::from(self.0))
    }
}

impl PartialEq<SvcParams> for SvcParamsRef<'_> {
    fn eq(&self, other: &SvcParams) -> bool {
        self.0 == &*other.0
    }
}

impl PartialEq<SvcParamsRef<'_>> for SvcParams {
    fn eq(&self, other: &SvcParamsRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Bounded zero-allocation iterator over validated [`SvcParamRef`] entries.
#[derive(Debug, Clone)]
pub struct SvcParamIter<'a> {
    raw: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for SvcParamIter<'a> {
    type Item = SvcParamRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let header_end = self.offset.checked_add(4)?;
        let header = self.raw.get(self.offset..header_end)?;
        let key_bytes: [u8; 2] = header.get(0..2)?.try_into().ok()?;
        let len_bytes: [u8; 2] = header.get(2..4)?.try_into().ok()?;
        let key = SvcParamKey::from_u16(u16::from_be_bytes(key_bytes));
        let val_len = usize::from(u16::from_be_bytes(len_bytes));
        let val_end = header_end.checked_add(val_len)?;
        let value = self.raw.get(header_end..val_end)?;
        self.offset = val_end;
        Some(SvcParamRef { key, value })
    }
}

/// Owned, validated `SVCB`/`HTTPS` service parameter block stored in a single boxed slice.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SvcParams(Box<[u8]>);

impl SvcParams {
    /// Returns an empty service parameter block.
    #[must_use]
    pub fn empty() -> Self {
        Self(Box::from(&[][..]))
    }

    /// Validates raw TLV wire bytes and copies them into an owned `SvcParams`.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(SvcParamsRef::parse(bytes)?.to_owned_params())
    }

    /// Borrows this parameter block as a [`SvcParamsRef`].
    #[must_use]
    pub fn as_ref_params(&self) -> SvcParamsRef<'_> {
        SvcParamsRef(&self.0)
    }

    /// Returns the raw validated wire bytes.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    /// Returns `true` when zero service parameters are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns an iterator over the service parameters in ascending key order.
    #[must_use]
    pub fn iter(&self) -> SvcParamIter<'_> {
        self.as_ref_params().iter()
    }
}

/// Borrowed, zero-allocation `SVCB`/`HTTPS` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SvcbRef<'a> {
    svc_priority: u16,
    target_name: NameRef<'a>,
    params: SvcParamsRef<'a>,
}

impl<'a> SvcbRef<'a> {
    /// Decodes an `SVCB` or `HTTPS` record from `cursor`, enforcing uncompressed `target_name`
    /// and strictly ascending `SvcParamKey` order.
    pub fn decode(rtype: RecordType, cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let rem = cursor.remaining();
        if rem < SVCB_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype,
                expected: SVCB_HEADER_LEN,
                actual: rem,
            });
        }
        let svc_priority = cursor.read_u16_be()?;
        let target_name = read_uncompressed_name(cursor)?;
        let param_len = cursor.remaining();
        let raw_params = cursor.read_slice(param_len)?;
        let params = SvcParamsRef::parse(raw_params)?;
        Ok(Self {
            svc_priority,
            target_name,
            params,
        })
    }

    /// Returns the 16-bit service priority (`0` indicates AliasMode).
    #[must_use]
    pub const fn svc_priority(&self) -> u16 {
        self.svc_priority
    }

    /// Returns `true` when `svc_priority == 0` (AliasMode, RFC 9460 section 2.4.2).
    #[must_use]
    pub const fn is_alias_mode(&self) -> bool {
        self.svc_priority == 0
    }

    /// Returns the uncompressed target domain name.
    #[must_use]
    pub const fn target_name(&self) -> NameRef<'a> {
        self.target_name
    }

    /// Returns the validated service parameters block.
    #[must_use]
    pub const fn params(&self) -> SvcParamsRef<'a> {
        self.params
    }

    /// Encodes this record atomically with uncompressed `target_name` preserving case.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        writer.write_u16_be(self.svc_priority)?;
        writer.write_name_uncompressed(self.target_name)?;
        writer.write_bytes(self.params.as_wire())
    }

    /// Copies this value into an owned [`Svcb`].
    #[must_use]
    pub fn to_owned_svcb(&self) -> Svcb {
        Svcb {
            svc_priority: self.svc_priority,
            target_name: self.target_name.to_owned_name(),
            params: self.params.to_owned_params(),
        }
    }
}

impl PartialEq<Svcb> for SvcbRef<'_> {
    fn eq(&self, other: &Svcb) -> bool {
        self.svc_priority == other.svc_priority
            && self.target_name == other.target_name.as_name_ref()
            && self.params == other.params
    }
}

impl PartialEq<SvcbRef<'_>> for Svcb {
    fn eq(&self, other: &SvcbRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `SVCB`/`HTTPS` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Svcb {
    /// 16-bit service priority (`0` indicates AliasMode).
    pub svc_priority: u16,
    /// Uncompressed target domain name (case preserved in canonical wire form).
    pub target_name: Name,
    /// Validated service parameters block.
    pub params: SvcParams,
}

impl Svcb {
    /// Creates an owned `SVCB`/`HTTPS` RDATA value.
    #[must_use]
    pub const fn new(svc_priority: u16, target_name: Name, params: SvcParams) -> Self {
        Self {
            svc_priority,
            target_name,
            params,
        }
    }

    /// Returns `true` when `svc_priority == 0` (AliasMode).
    #[must_use]
    pub const fn is_alias_mode(&self) -> bool {
        self.svc_priority == 0
    }

    /// Borrows this value as an [`SvcbRef`].
    #[must_use]
    pub fn as_ref_svcb(&self) -> SvcbRef<'_> {
        SvcbRef {
            svc_priority: self.svc_priority,
            target_name: self.target_name.as_name_ref(),
            params: self.params.as_ref_params(),
        }
    }

    /// Encodes this record atomically with uncompressed `target_name` preserving case.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_svcb().encode(writer)
    }
}
