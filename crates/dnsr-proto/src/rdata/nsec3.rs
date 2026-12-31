//! DNSSEC `NSEC3` record data (RFC 5155 section 3.1).

use alloc::boxed::Box;

use crate::error::{DecodeError, EncodeError};
use crate::rdata::type_bitmap::{TypeBitmap, TypeBitmapRef};
use crate::rdata::types::encode_atomic;
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// `NSEC3` opt-out flag bit (RFC 5155 section 3.1.2).
pub const NSEC3_FLAG_OPT_OUT: u8 = 0x01;

/// Borrowed, zero-allocation `NSEC3` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nsec3Ref<'a> {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: &'a [u8],
    next_hashed_owner_name: &'a [u8],
    type_bitmaps: TypeBitmapRef<'a>,
}

impl<'a> Nsec3Ref<'a> {
    /// Decodes an `NSEC3` record from `cursor`, permitting empty type bit maps for empty
    /// non-terminals (RFC 5155 section 3.1.2).
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let hash_algorithm = cursor.read_u8()?;
        let flags = cursor.read_u8()?;
        let iterations = cursor.read_u16_be()?;
        let salt_len = usize::from(cursor.read_u8()?);
        let salt = cursor.read_slice(salt_len)?;
        let hash_len = usize::from(cursor.read_u8()?);
        let next_hashed_owner_name = cursor.read_slice(hash_len)?;
        let rem = cursor.remaining();
        let bitmap_bytes = cursor.read_slice(rem)?;
        let type_bitmaps = TypeBitmapRef::parse_nsec3(bitmap_bytes)?;
        Ok(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_hashed_owner_name,
            type_bitmaps,
        })
    }

    /// Returns the hash algorithm identifier (e.g. `1` for SHA-1).
    #[must_use]
    pub const fn hash_algorithm(&self) -> u8 {
        self.hash_algorithm
    }

    /// Returns the raw flags octet.
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns `true` when the opt-out bit (`0x01`) is set.
    #[must_use]
    pub const fn is_opt_out(&self) -> bool {
        (self.flags & NSEC3_FLAG_OPT_OUT) != 0
    }

    /// Returns the additional hash iteration count.
    #[must_use]
    pub const fn iterations(&self) -> u16 {
        self.iterations
    }

    /// Returns the salt bytes (may be empty).
    #[must_use]
    pub const fn salt(&self) -> &'a [u8] {
        self.salt
    }

    /// Returns the next hashed owner name bytes.
    #[must_use]
    pub const fn next_hashed_owner_name(&self) -> &'a [u8] {
        self.next_hashed_owner_name
    }

    /// Returns the type bit map (may be empty for empty non-terminals).
    #[must_use]
    pub const fn type_bitmaps(&self) -> TypeBitmapRef<'a> {
        self.type_bitmaps
    }

    /// Encodes this `NSEC3` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let salt_len =
            u8::try_from(self.salt.len()).map_err(|_| EncodeError::ResourceLimitExceeded {
                limit: "nsec3_salt_len",
            })?;
        let hash_len = u8::try_from(self.next_hashed_owner_name.len()).map_err(|_| {
            EncodeError::ResourceLimitExceeded {
                limit: "nsec3_hash_len",
            }
        })?;
        writer.write_u8(self.hash_algorithm)?;
        writer.write_u8(self.flags)?;
        writer.write_u16_be(self.iterations)?;
        writer.write_u8(salt_len)?;
        writer.write_bytes(self.salt)?;
        writer.write_u8(hash_len)?;
        writer.write_bytes(self.next_hashed_owner_name)?;
        writer.write_bytes(self.type_bitmaps.as_wire())
    }

    /// Copies this value into an owned [`Nsec3`].
    #[must_use]
    pub fn to_owned_nsec3(&self) -> Nsec3 {
        Nsec3 {
            hash_algorithm: self.hash_algorithm,
            flags: self.flags,
            iterations: self.iterations,
            salt: Box::from(self.salt),
            next_hashed_owner_name: Box::from(self.next_hashed_owner_name),
            type_bitmaps: self.type_bitmaps.to_owned_bitmap(),
        }
    }
}

impl PartialEq<Nsec3> for Nsec3Ref<'_> {
    fn eq(&self, other: &Nsec3) -> bool {
        self.hash_algorithm == other.hash_algorithm
            && self.flags == other.flags
            && self.iterations == other.iterations
            && self.salt == &*other.salt
            && self.next_hashed_owner_name == &*other.next_hashed_owner_name
            && self.type_bitmaps == other.type_bitmaps
    }
}

impl PartialEq<Nsec3Ref<'_>> for Nsec3 {
    fn eq(&self, other: &Nsec3Ref<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `NSEC3` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec3 {
    /// Hash algorithm identifier.
    pub hash_algorithm: u8,
    /// Raw flags octet.
    pub flags: u8,
    /// Additional hash iteration count.
    pub iterations: u16,
    /// Salt bytes (may be empty).
    pub salt: Box<[u8]>,
    /// Next hashed owner name bytes.
    pub next_hashed_owner_name: Box<[u8]>,
    /// Type bit map (may be empty for empty non-terminals).
    pub type_bitmaps: TypeBitmap,
}

impl Nsec3 {
    /// Borrows this value as an [`Nsec3Ref`].
    #[must_use]
    pub fn as_ref_nsec3(&self) -> Nsec3Ref<'_> {
        Nsec3Ref {
            hash_algorithm: self.hash_algorithm,
            flags: self.flags,
            iterations: self.iterations,
            salt: &self.salt,
            next_hashed_owner_name: &self.next_hashed_owner_name,
            type_bitmaps: self.type_bitmaps.as_ref_bitmap(),
        }
    }

    /// Returns `true` when the opt-out bit (`0x01`) is set.
    #[must_use]
    pub const fn is_opt_out(&self) -> bool {
        (self.flags & NSEC3_FLAG_OPT_OUT) != 0
    }

    /// Encodes this `NSEC3` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_nsec3().encode(writer)
    }
}
