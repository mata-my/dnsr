//! Lossless unknown DNS resource record data (RFC 3597 section 4).
//!
//! Raw RDATA bytes are preserved verbatim and never compressed or decompressed.

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Borrowed, zero-allocation lossless unknown RDATA payload (`RFC 3597`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnknownRDataRef<'a> {
    rtype: RecordType,
    bytes: &'a [u8],
}

impl<'a> UnknownRDataRef<'a> {
    /// Wraps raw RDATA bytes for an unknown record type without interpretation.
    #[must_use]
    pub const fn new(rtype: RecordType, bytes: &'a [u8]) -> Self {
        Self { rtype, bytes }
    }

    /// Reads exactly `rdlength` opaque bytes from `cursor` without decompression.
    pub fn decode(
        rtype: RecordType,
        cursor: &mut WireCursor<'a>,
        rdlength: usize,
    ) -> Result<Self, DecodeError> {
        let bytes = cursor.read_slice(rdlength)?;
        Ok(Self { rtype, bytes })
    }

    /// Returns the numeric record type associated with this RDATA payload.
    #[must_use]
    pub const fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// Returns the raw RDATA octets verbatim.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns the payload length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the payload has zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Writes the raw RDATA octets verbatim into `writer`.
    ///
    /// Rejects payloads exceeding the 16-bit wire `RDLENGTH` limit (`65535`).
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        if self.bytes.len() > usize::from(u16::MAX) {
            return Err(EncodeError::RDataTooLong {
                len: self.bytes.len(),
            });
        }
        writer.write_bytes(self.bytes)
    }

    /// Copies this payload into an owned [`UnknownRData`].
    #[must_use]
    pub fn to_owned_unknown(&self) -> UnknownRData {
        UnknownRData {
            rtype: self.rtype,
            bytes: Box::from(self.bytes),
        }
    }
}

impl PartialEq<UnknownRData> for UnknownRDataRef<'_> {
    fn eq(&self, other: &UnknownRData) -> bool {
        self.rtype == other.rtype && self.bytes == &*other.bytes
    }
}

impl PartialEq<UnknownRDataRef<'_>> for UnknownRData {
    fn eq(&self, other: &UnknownRDataRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned lossless unknown RDATA payload (`RFC 3597`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnknownRData {
    rtype: RecordType,
    bytes: Box<[u8]>,
}

impl UnknownRData {
    /// Creates an owned unknown RDATA value from a record type and boxed payload bytes.
    #[must_use]
    pub const fn new(rtype: RecordType, bytes: Box<[u8]>) -> Self {
        Self { rtype, bytes }
    }

    /// Creates an owned unknown RDATA value by copying `bytes`.
    #[must_use]
    pub fn from_slice(rtype: RecordType, bytes: &[u8]) -> Self {
        Self {
            rtype,
            bytes: Box::from(bytes),
        }
    }

    /// Borrows this payload as an [`UnknownRDataRef`].
    #[must_use]
    pub fn as_ref_unknown(&self) -> UnknownRDataRef<'_> {
        UnknownRDataRef {
            rtype: self.rtype,
            bytes: &self.bytes,
        }
    }

    /// Returns the numeric record type associated with this RDATA payload.
    #[must_use]
    pub const fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// Returns the raw RDATA octets verbatim.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the payload length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the payload has zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Writes the raw RDATA octets verbatim into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_unknown().encode(writer)
    }
}
