//! DNSSEC `NSEC3PARAM` record data (RFC 5155 section 4.2).

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::rdata::types::encode_atomic;
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Minimum wire size (`hash_algorithm` + `flags` + `iterations` + `salt_len`).
const NSEC3PARAM_HEADER_LEN: usize = 5;

/// Borrowed, zero-allocation `NSEC3PARAM` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nsec3ParamRef<'a> {
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: &'a [u8],
}

impl<'a> Nsec3ParamRef<'a> {
    /// Decodes an `NSEC3PARAM` record from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let rem = cursor.remaining();
        if rem < NSEC3PARAM_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::NSEC3PARAM,
                expected: NSEC3PARAM_HEADER_LEN,
                actual: rem,
            });
        }
        let hash_algorithm = cursor.read_u8()?;
        let flags = cursor.read_u8()?;
        let iterations = cursor.read_u16_be()?;
        let salt_len = usize::from(cursor.read_u8()?);
        let salt = cursor.read_slice(salt_len)?;
        Ok(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
        })
    }

    /// Returns the hash algorithm identifier.
    #[must_use]
    pub const fn hash_algorithm(&self) -> u8 {
        self.hash_algorithm
    }

    /// Returns the raw flags octet.
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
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

    /// Encodes this `NSEC3PARAM` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let salt_len =
            u8::try_from(self.salt.len()).map_err(|_| EncodeError::ResourceLimitExceeded {
                limit: "nsec3param_salt_len",
            })?;
        writer.write_u8(self.hash_algorithm)?;
        writer.write_u8(self.flags)?;
        writer.write_u16_be(self.iterations)?;
        writer.write_u8(salt_len)?;
        writer.write_bytes(self.salt)
    }

    /// Copies this value into an owned [`Nsec3Param`].
    #[must_use]
    pub fn to_owned_nsec3param(&self) -> Nsec3Param {
        Nsec3Param {
            hash_algorithm: self.hash_algorithm,
            flags: self.flags,
            iterations: self.iterations,
            salt: Box::from(self.salt),
        }
    }
}

impl PartialEq<Nsec3Param> for Nsec3ParamRef<'_> {
    fn eq(&self, other: &Nsec3Param) -> bool {
        self.hash_algorithm == other.hash_algorithm
            && self.flags == other.flags
            && self.iterations == other.iterations
            && self.salt == &*other.salt
    }
}

impl PartialEq<Nsec3ParamRef<'_>> for Nsec3Param {
    fn eq(&self, other: &Nsec3ParamRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `NSEC3PARAM` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec3Param {
    /// Hash algorithm identifier.
    pub hash_algorithm: u8,
    /// Raw flags octet.
    pub flags: u8,
    /// Additional hash iteration count.
    pub iterations: u16,
    /// Salt bytes (`<= 255`).
    pub salt: Box<[u8]>,
}

impl Nsec3Param {
    /// Creates an owned `NSEC3PARAM` RDATA value.
    #[must_use]
    pub const fn new(hash_algorithm: u8, flags: u8, iterations: u16, salt: Box<[u8]>) -> Self {
        Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
        }
    }

    /// Borrows this value as an [`Nsec3ParamRef`].
    #[must_use]
    pub fn as_ref_nsec3param(&self) -> Nsec3ParamRef<'_> {
        Nsec3ParamRef {
            hash_algorithm: self.hash_algorithm,
            flags: self.flags,
            iterations: self.iterations,
            salt: &self.salt,
        }
    }

    /// Encodes this `NSEC3PARAM` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_nsec3param().encode(writer)
    }
}
