//! DNSSEC `NSEC` record data (RFC 4034 section 4.1, RFC 6840 section 5.1).
//!
//! `next_domain_name` must never use wire name compression on encode or decode, and is **not**
//! lowercased in canonical wire form per RFC 6840 section 5.1.

use crate::error::{DecodeError, EncodeError};
use crate::name::{Name, NameRef};
use crate::rdata::type_bitmap::{TypeBitmap, TypeBitmapRef};
use crate::rdata::types::{encode_atomic, read_uncompressed_name};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Borrowed, zero-allocation `NSEC` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NsecRef<'a> {
    next_domain_name: NameRef<'a>,
    type_bitmaps: TypeBitmapRef<'a>,
}

impl<'a> NsecRef<'a> {
    /// Decodes an `NSEC` record from `cursor`, rejecting compressed names and empty bit maps.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let next_domain_name = read_uncompressed_name(cursor)?;
        let rem = cursor.remaining();
        let bitmap_bytes = cursor.read_slice(rem)?;
        let type_bitmaps = TypeBitmapRef::parse_nsec(bitmap_bytes)?;
        Ok(Self {
            next_domain_name,
            type_bitmaps,
        })
    }

    /// Returns the uncompressed next owner domain name.
    #[must_use]
    pub const fn next_domain_name(&self) -> NameRef<'a> {
        self.next_domain_name
    }

    /// Returns the non-empty type bit map.
    #[must_use]
    pub const fn type_bitmaps(&self) -> TypeBitmapRef<'a> {
        self.type_bitmaps
    }

    /// Encodes this `NSEC` record atomically with uncompressed `next_domain_name` preserving case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_inner(w)).map(|_| ())
    }

    /// Encodes this `NSEC` record atomically in canonical form.
    ///
    /// Per RFC 6840 section 5.1, `NSEC.next_domain_name` is not lowercased and is never
    /// compressed.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.encode_uncompressed(writer)
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        writer.write_name_uncompressed(self.next_domain_name)?;
        writer.write_bytes(self.type_bitmaps.as_wire())
    }

    /// Copies this value into an owned [`Nsec`].
    #[must_use]
    pub fn to_owned_nsec(&self) -> Nsec {
        Nsec {
            next_domain_name: self.next_domain_name.to_owned_name(),
            type_bitmaps: self.type_bitmaps.to_owned_bitmap(),
        }
    }
}

impl PartialEq<Nsec> for NsecRef<'_> {
    fn eq(&self, other: &Nsec) -> bool {
        self.next_domain_name == other.next_domain_name.as_name_ref()
            && self.type_bitmaps == other.type_bitmaps
    }
}

impl PartialEq<NsecRef<'_>> for Nsec {
    fn eq(&self, other: &NsecRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `NSEC` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec {
    /// Uncompressed next owner domain name (case preserved per RFC 6840 section 5.1).
    pub next_domain_name: Name,
    /// Non-empty DNSSEC type bit map.
    pub type_bitmaps: TypeBitmap,
}

impl Nsec {
    /// Borrows this value as an [`NsecRef`].
    #[must_use]
    pub fn as_ref_nsec(&self) -> NsecRef<'_> {
        NsecRef {
            next_domain_name: self.next_domain_name.as_name_ref(),
            type_bitmaps: self.type_bitmaps.as_ref_bitmap(),
        }
    }

    /// Encodes this `NSEC` record atomically with uncompressed `next_domain_name` preserving case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_nsec().encode_uncompressed(writer)
    }

    /// Encodes this `NSEC` record atomically in canonical form (case preserved per RFC 6840
    /// section 5.1).
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_nsec().encode_canonical(writer)
    }
}
