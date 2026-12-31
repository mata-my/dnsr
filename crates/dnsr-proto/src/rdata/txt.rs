//! DNS `TXT` record data (RFC 1035 section 3.3.14).
//!
//! Wire format consists of one or more length-prefixed character-strings (`0..=255` raw octets
//! each). Binary octets are preserved verbatim without UTF-8 assumptions.

use alloc::boxed::Box;

use crate::error::{DecodeError, EncodeError};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Borrowed, eagerly validated `TXT` RDATA payload (pure `core`, zero heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TxtRef<'a>(&'a [u8]);

impl<'a> TxtRef<'a> {
    /// Validates raw wire bytes as one or more RFC 1035 character-strings.
    ///
    /// Rejects empty RDATA (`len == 0`) with [`DecodeError::InvalidTxtLength`]. A single empty
    /// character-string is represented as `&[0x00]`.
    pub fn parse(raw: &'a [u8]) -> Result<Self, DecodeError> {
        if raw.is_empty() {
            return Err(DecodeError::InvalidTxtLength);
        }
        let mut offset = 0usize;
        while offset < raw.len() {
            let &chunk_len = raw.get(offset).ok_or(DecodeError::UnexpectedEof)?;
            let start = offset.checked_add(1).ok_or(DecodeError::UnexpectedEof)?;
            let end = start
                .checked_add(usize::from(chunk_len))
                .ok_or(DecodeError::UnexpectedEof)?;
            if end > raw.len() {
                return Err(DecodeError::UnexpectedEof);
            }
            offset = end;
        }
        Ok(Self(raw))
    }

    /// Reads and validates `rdlength` bytes of `TXT` RDATA from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>, rdlength: usize) -> Result<Self, DecodeError> {
        let raw = cursor.read_slice(rdlength)?;
        Self::parse(raw)
    }

    /// Returns the raw length-prefixed wire bytes.
    #[must_use]
    pub const fn as_wire(&self) -> &'a [u8] {
        self.0
    }

    /// Returns a bounded, zero-allocation iterator yielding each character-string slice.
    #[must_use]
    pub const fn iter(&self) -> TxtIter<'a> {
        TxtIter {
            wire: self.0,
            offset: 0,
        }
    }

    /// Writes the raw length-prefixed `TXT` wire bytes into `writer`.
    ///
    /// Rejects payloads exceeding the 16-bit wire `RDLENGTH` limit (`65535`).
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        if self.0.len() > usize::from(u16::MAX) {
            return Err(EncodeError::RDataTooLong { len: self.0.len() });
        }
        writer.write_bytes(self.0)
    }

    /// Copies the validated wire bytes into an owned [`Txt`].
    #[must_use]
    pub fn to_owned_txt(&self) -> Txt {
        Txt(Box::from(self.0))
    }
}

impl PartialEq<Txt> for TxtRef<'_> {
    fn eq(&self, other: &Txt) -> bool {
        self.0 == &*other.0
    }
}

impl PartialEq<TxtRef<'_>> for Txt {
    fn eq(&self, other: &TxtRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Bounded zero-allocation iterator over the character-strings in a [`TxtRef`].
#[derive(Debug, Clone)]
pub struct TxtIter<'a> {
    wire: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for TxtIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let &chunk_len = self.wire.get(self.offset)?;
        let start = self.offset.checked_add(1)?;
        let end = start.checked_add(usize::from(chunk_len))?;
        let slice = self.wire.get(start..end)?;
        self.offset = end;
        Some(slice)
    }
}

/// Owned, validated `TXT` RDATA storing raw wire bytes in a single boxed allocation.
///
/// Preserves exact character-string chunk boundaries and binary octets on round-trip.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Txt(Box<[u8]>);

impl Txt {
    /// Validates raw wire bytes and copies them into an owned `Txt`.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(TxtRef::parse(bytes)?.to_owned_txt())
    }

    /// Borrows this value as a [`TxtRef`].
    #[must_use]
    pub fn as_ref(&self) -> TxtRef<'_> {
        TxtRef(&self.0)
    }

    /// Returns the raw length-prefixed wire bytes.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    /// Returns an iterator yielding each character-string slice.
    #[must_use]
    pub fn iter(&self) -> TxtIter<'_> {
        self.as_ref().iter()
    }

    /// Writes the raw length-prefixed `TXT` wire bytes into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref().encode(writer)
    }
}
