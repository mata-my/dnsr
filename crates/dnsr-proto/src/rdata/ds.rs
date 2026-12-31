//! DNSSEC `DS` (delegation signer) record data (RFC 4034 section 5.1).

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::rdata::types::encode_atomic;
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Fixed prefix size before `digest` (`key_tag` + `algorithm` + `digest_type`).
const DS_HEADER_LEN: usize = 4;

/// Borrowed, zero-allocation `DS` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DsRef<'a> {
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest: &'a [u8],
}

impl<'a> DsRef<'a> {
    /// Decodes `rdlength` bytes of `DS` RDATA from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>, rdlength: usize) -> Result<Self, DecodeError> {
        if rdlength < DS_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::DS,
                expected: DS_HEADER_LEN,
                actual: rdlength,
            });
        }
        let key_tag = cursor.read_u16_be()?;
        let algorithm = cursor.read_u8()?;
        let digest_type = cursor.read_u8()?;
        let digest_len = rdlength.saturating_sub(DS_HEADER_LEN);
        let digest = cursor.read_slice(digest_len)?;
        Ok(Self {
            key_tag,
            algorithm,
            digest_type,
            digest,
        })
    }

    /// Returns the 16-bit key tag of the referenced `DNSKEY`.
    #[must_use]
    pub const fn key_tag(&self) -> u16 {
        self.key_tag
    }

    /// Returns the DNSSEC algorithm identifier.
    #[must_use]
    pub const fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// Returns the digest algorithm identifier (e.g. `2` for SHA-256).
    #[must_use]
    pub const fn digest_type(&self) -> u8 {
        self.digest_type
    }

    /// Returns the raw digest bytes.
    #[must_use]
    pub const fn digest(&self) -> &'a [u8] {
        self.digest
    }

    /// Encodes this `DS` RDATA atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let worst_case = self.digest.len().saturating_add(DS_HEADER_LEN);
        encode_atomic(writer, None, Some(worst_case), |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        writer.write_u16_be(self.key_tag)?;
        writer.write_u8(self.algorithm)?;
        writer.write_u8(self.digest_type)?;
        writer.write_bytes(self.digest)
    }

    /// Copies this value into an owned [`Ds`].
    #[must_use]
    pub fn to_owned_ds(&self) -> Ds {
        Ds {
            key_tag: self.key_tag,
            algorithm: self.algorithm,
            digest_type: self.digest_type,
            digest: Box::from(self.digest),
        }
    }
}

impl PartialEq<Ds> for DsRef<'_> {
    fn eq(&self, other: &Ds) -> bool {
        self.key_tag == other.key_tag
            && self.algorithm == other.algorithm
            && self.digest_type == other.digest_type
            && self.digest == &*other.digest
    }
}

impl PartialEq<DsRef<'_>> for Ds {
    fn eq(&self, other: &DsRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `DS` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ds {
    /// 16-bit key tag of the referenced `DNSKEY`.
    pub key_tag: u16,
    /// DNSSEC algorithm identifier.
    pub algorithm: u8,
    /// Digest algorithm identifier.
    pub digest_type: u8,
    /// Raw digest bytes.
    pub digest: Box<[u8]>,
}

impl Ds {
    /// Creates an owned `DS` RDATA value.
    #[must_use]
    pub const fn new(key_tag: u16, algorithm: u8, digest_type: u8, digest: Box<[u8]>) -> Self {
        Self {
            key_tag,
            algorithm,
            digest_type,
            digest,
        }
    }

    /// Borrows this value as a [`DsRef`].
    #[must_use]
    pub fn as_ref_ds(&self) -> DsRef<'_> {
        DsRef {
            key_tag: self.key_tag,
            algorithm: self.algorithm,
            digest_type: self.digest_type,
            digest: &self.digest,
        }
    }

    /// Encodes this `DS` RDATA atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_ds().encode(writer)
    }
}
