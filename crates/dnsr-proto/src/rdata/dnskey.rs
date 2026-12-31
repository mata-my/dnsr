//! DNSSEC `DNSKEY` record data (RFC 4034 section 2.1).

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::rdata::types::encode_atomic;
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// `DNSKEY` Zone Key flag bit (bit 7 in RFC 4034 numbering, wire `0x0100`).
pub const DNSKEY_FLAG_ZONE_KEY: u16 = 0x0100;
/// `DNSKEY` Secure Entry Point flag bit (bit 15 in RFC 4034 numbering, wire `0x0001`).
pub const DNSKEY_FLAG_SEP: u16 = 0x0001;
/// Standard RFC 4034 `DNSKEY` protocol value (`3`).
pub const DNSKEY_PROTOCOL_DNSSEC: u8 = 3;

/// Fixed prefix size before `public_key` (`flags` + `protocol` + `algorithm`).
const DNSKEY_HEADER_LEN: usize = 4;

/// Borrowed, zero-allocation `DNSKEY` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnskeyRef<'a> {
    flags: u16,
    protocol: u8,
    algorithm: u8,
    public_key: &'a [u8],
}

impl<'a> DnskeyRef<'a> {
    /// Decodes `rdlength` bytes of `DNSKEY` RDATA from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>, rdlength: usize) -> Result<Self, DecodeError> {
        if rdlength < DNSKEY_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::DNSKEY,
                expected: DNSKEY_HEADER_LEN,
                actual: rdlength,
            });
        }
        let flags = cursor.read_u16_be()?;
        let protocol = cursor.read_u8()?;
        let algorithm = cursor.read_u8()?;
        let key_len = rdlength.saturating_sub(DNSKEY_HEADER_LEN);
        let public_key = cursor.read_slice(key_len)?;
        Ok(Self {
            flags,
            protocol,
            algorithm,
            public_key,
        })
    }

    /// Returns the 16-bit flags field.
    #[must_use]
    pub const fn flags(&self) -> u16 {
        self.flags
    }

    /// Returns `true` when the Zone Key bit (`0x0100`) is set.
    #[must_use]
    pub const fn is_zone_key(&self) -> bool {
        (self.flags & DNSKEY_FLAG_ZONE_KEY) != 0
    }

    /// Returns `true` when the Secure Entry Point bit (`0x0001`) is set.
    #[must_use]
    pub const fn is_sep(&self) -> bool {
        (self.flags & DNSKEY_FLAG_SEP) != 0
    }

    /// Returns the raw protocol octet.
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        self.protocol
    }

    /// Returns `true` when `protocol` equals the RFC 4034 DNSSEC value (`3`).
    #[must_use]
    pub const fn is_dnssec_protocol(&self) -> bool {
        self.protocol == DNSKEY_PROTOCOL_DNSSEC
    }

    /// Returns the DNSSEC algorithm identifier.
    #[must_use]
    pub const fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// Returns the raw public key bytes.
    #[must_use]
    pub const fn public_key(&self) -> &'a [u8] {
        self.public_key
    }

    /// Encodes this `DNSKEY` RDATA atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let worst_case = self.public_key.len().saturating_add(DNSKEY_HEADER_LEN);
        encode_atomic(writer, None, Some(worst_case), |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        writer.write_u16_be(self.flags)?;
        writer.write_u8(self.protocol)?;
        writer.write_u8(self.algorithm)?;
        writer.write_bytes(self.public_key)
    }

    /// Copies this value into an owned [`Dnskey`].
    #[must_use]
    pub fn to_owned_dnskey(&self) -> Dnskey {
        Dnskey {
            flags: self.flags,
            protocol: self.protocol,
            algorithm: self.algorithm,
            public_key: Box::from(self.public_key),
        }
    }
}

impl PartialEq<Dnskey> for DnskeyRef<'_> {
    fn eq(&self, other: &Dnskey) -> bool {
        self.flags == other.flags
            && self.protocol == other.protocol
            && self.algorithm == other.algorithm
            && self.public_key == &*other.public_key
    }
}

impl PartialEq<DnskeyRef<'_>> for Dnskey {
    fn eq(&self, other: &DnskeyRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `DNSKEY` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dnskey {
    /// 16-bit flags field.
    pub flags: u16,
    /// Protocol octet (`3` for DNSSEC per RFC 4034).
    pub protocol: u8,
    /// DNSSEC algorithm identifier.
    pub algorithm: u8,
    /// Raw public key material.
    pub public_key: Box<[u8]>,
}

impl Dnskey {
    /// Creates an owned `DNSKEY` RDATA value.
    #[must_use]
    pub const fn new(flags: u16, protocol: u8, algorithm: u8, public_key: Box<[u8]>) -> Self {
        Self {
            flags,
            protocol,
            algorithm,
            public_key,
        }
    }

    /// Borrows this value as a [`DnskeyRef`].
    #[must_use]
    pub fn as_ref_dnskey(&self) -> DnskeyRef<'_> {
        DnskeyRef {
            flags: self.flags,
            protocol: self.protocol,
            algorithm: self.algorithm,
            public_key: &self.public_key,
        }
    }

    /// Returns `true` when the Zone Key bit (`0x0100`) is set.
    #[must_use]
    pub const fn is_zone_key(&self) -> bool {
        (self.flags & DNSKEY_FLAG_ZONE_KEY) != 0
    }

    /// Returns `true` when the Secure Entry Point bit (`0x0001`) is set.
    #[must_use]
    pub const fn is_sep(&self) -> bool {
        (self.flags & DNSKEY_FLAG_SEP) != 0
    }

    /// Returns `true` when `protocol` equals the RFC 4034 DNSSEC value (`3`).
    #[must_use]
    pub const fn is_dnssec_protocol(&self) -> bool {
        self.protocol == DNSKEY_PROTOCOL_DNSSEC
    }

    /// Encodes this `DNSKEY` RDATA atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_dnskey().encode(writer)
    }
}
