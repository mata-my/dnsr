//! DNS `CAA` (Certification Authority Authorization) record data (RFC 8659 section 4.1).

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::rdata::types::encode_atomic;
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// `CAA` issuer-critical flag bit (RFC 8659 section 4.1.1).
pub const CAA_FLAG_CRITICAL: u8 = 0x80;

/// Borrowed, zero-allocation `CAA` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CaaRef<'a> {
    flags: u8,
    tag: &'a [u8],
    value: &'a [u8],
}

impl<'a> CaaRef<'a> {
    /// Decodes a `CAA` record from `cursor`, rejecting zero-length property tags.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let flags = cursor.read_u8()?;
        let tag_len = usize::from(cursor.read_u8()?);
        if tag_len == 0 {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::CAA,
                expected: 1,
                actual: 0,
            });
        }
        let tag = cursor.read_slice(tag_len)?;
        let val_len = cursor.remaining();
        let value = cursor.read_slice(val_len)?;
        Ok(Self { flags, tag, value })
    }

    /// Returns the raw flags octet.
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns `true` when the issuer-critical flag (`0x80`) is set.
    #[must_use]
    pub const fn is_critical(&self) -> bool {
        (self.flags & CAA_FLAG_CRITICAL) != 0
    }

    /// Returns the raw property tag bytes.
    #[must_use]
    pub const fn tag(&self) -> &'a [u8] {
        self.tag
    }

    /// Returns the raw property value bytes (may be empty).
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    /// Encodes this `CAA` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        if self.tag.is_empty() {
            return Err(EncodeError::ResourceLimitExceeded {
                limit: "caa_tag_len",
            });
        }
        let tag_len =
            u8::try_from(self.tag.len()).map_err(|_| EncodeError::ResourceLimitExceeded {
                limit: "caa_tag_len",
            })?;
        writer.write_u8(self.flags)?;
        writer.write_u8(tag_len)?;
        writer.write_bytes(self.tag)?;
        writer.write_bytes(self.value)
    }

    /// Copies this value into an owned [`Caa`].
    #[must_use]
    pub fn to_owned_caa(&self) -> Caa {
        Caa {
            flags: self.flags,
            tag: Box::from(self.tag),
            value: Box::from(self.value),
        }
    }
}

impl PartialEq<Caa> for CaaRef<'_> {
    fn eq(&self, other: &Caa) -> bool {
        self.flags == other.flags && self.tag == &*other.tag && self.value == &*other.value
    }
}

impl PartialEq<CaaRef<'_>> for Caa {
    fn eq(&self, other: &CaaRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `CAA` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Caa {
    /// Raw flags octet (`0x80` = critical).
    pub flags: u8,
    /// Property tag bytes (`1..=255` octets).
    pub tag: Box<[u8]>,
    /// Property value bytes (may be empty).
    pub value: Box<[u8]>,
}

impl Caa {
    /// Creates an owned `CAA` RDATA value.
    #[must_use]
    pub const fn new(flags: u8, tag: Box<[u8]>, value: Box<[u8]>) -> Self {
        Self { flags, tag, value }
    }

    /// Borrows this value as a [`CaaRef`].
    #[must_use]
    pub fn as_ref_caa(&self) -> CaaRef<'_> {
        CaaRef {
            flags: self.flags,
            tag: &self.tag,
            value: &self.value,
        }
    }

    /// Returns `true` when the issuer-critical flag (`0x80`) is set.
    #[must_use]
    pub const fn is_critical(&self) -> bool {
        (self.flags & CAA_FLAG_CRITICAL) != 0
    }

    /// Encodes this `CAA` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_caa().encode(writer)
    }
}
