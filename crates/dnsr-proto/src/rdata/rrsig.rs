//! DNSSEC `RRSIG` record data (RFC 4034 section 3.1, RFC 3597 section 4).
//!
//! `signer_name` must never use wire name compression on encode or decode. Canonical encoding
//! lowercases ASCII uppercase letters in `signer_name` per RFC 4034 section 6.2.

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::name::{Name, NameRef};
use crate::rdata::types::{encode_atomic, read_uncompressed_name};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Fixed prefix size before `signer_name`.
const RRSIG_HEADER_LEN: usize = 18;

/// Borrowed, zero-allocation `RRSIG` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RrsigRef<'a> {
    type_covered: RecordType,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    signature_expiration: u32,
    signature_inception: u32,
    key_tag: u16,
    signer_name: NameRef<'a>,
    signature: &'a [u8],
}

impl<'a> RrsigRef<'a> {
    /// Decodes an `RRSIG` record from `cursor`, rejecting compressed `signer_name` pointers.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let rem = cursor.remaining();
        if rem < RRSIG_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::RRSIG,
                expected: RRSIG_HEADER_LEN,
                actual: rem,
            });
        }
        let type_covered = RecordType::from_u16(cursor.read_u16_be()?);
        let algorithm = cursor.read_u8()?;
        let labels = cursor.read_u8()?;
        let original_ttl = cursor.read_u32_be()?;
        let signature_expiration = cursor.read_u32_be()?;
        let signature_inception = cursor.read_u32_be()?;
        let key_tag = cursor.read_u16_be()?;
        let signer_name = read_uncompressed_name(cursor)?;
        let sig_len = cursor.remaining();
        let signature = cursor.read_slice(sig_len)?;
        Ok(Self {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            signature_expiration,
            signature_inception,
            key_tag,
            signer_name,
            signature,
        })
    }

    /// Returns the covered RRset [`RecordType`].
    #[must_use]
    pub const fn type_covered(&self) -> RecordType {
        self.type_covered
    }

    /// Returns the DNSSEC algorithm identifier.
    #[must_use]
    pub const fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// Returns the label count of the original owner name.
    #[must_use]
    pub const fn labels(&self) -> u8 {
        self.labels
    }

    /// Returns the original TTL of the covered RRset in seconds.
    #[must_use]
    pub const fn original_ttl(&self) -> u32 {
        self.original_ttl
    }

    /// Returns the signature expiration timestamp (seconds since Unix epoch, serial arithmetic).
    #[must_use]
    pub const fn signature_expiration(&self) -> u32 {
        self.signature_expiration
    }

    /// Returns the signature inception timestamp (seconds since Unix epoch, serial arithmetic).
    #[must_use]
    pub const fn signature_inception(&self) -> u32 {
        self.signature_inception
    }

    /// Returns the 16-bit key tag of the signing `DNSKEY`.
    #[must_use]
    pub const fn key_tag(&self) -> u16 {
        self.key_tag
    }

    /// Returns the uncompressed signing zone name.
    #[must_use]
    pub const fn signer_name(&self) -> NameRef<'a> {
        self.signer_name
    }

    /// Returns the raw cryptographic signature bytes.
    #[must_use]
    pub const fn signature(&self) -> &'a [u8] {
        self.signature
    }

    /// Encodes this `RRSIG` record atomically with uncompressed `signer_name` preserving case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_uncompressed_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_uncompressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        encode_rrsig_header(
            writer,
            self.type_covered,
            self.algorithm,
            self.labels,
            self.original_ttl,
            self.signature_expiration,
            self.signature_inception,
            self.key_tag,
        )?;
        writer.write_name_uncompressed(self.signer_name)?;
        writer.write_bytes(self.signature)
    }

    /// Encodes this `RRSIG` record atomically in RFC 4034 section 6.2 canonical wire form
    /// (uncompressed ASCII-lowercased `signer_name`).
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_canonical_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_canonical_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        encode_rrsig_header(
            writer,
            self.type_covered,
            self.algorithm,
            self.labels,
            self.original_ttl,
            self.signature_expiration,
            self.signature_inception,
            self.key_tag,
        )?;
        writer.write_name_canonical(self.signer_name)?;
        writer.write_bytes(self.signature)
    }

    /// Copies this value into an owned [`Rrsig`].
    #[must_use]
    pub fn to_owned_rrsig(&self) -> Rrsig {
        Rrsig {
            type_covered: self.type_covered,
            algorithm: self.algorithm,
            labels: self.labels,
            original_ttl: self.original_ttl,
            signature_expiration: self.signature_expiration,
            signature_inception: self.signature_inception,
            key_tag: self.key_tag,
            signer_name: self.signer_name.to_owned_name(),
            signature: Box::from(self.signature),
        }
    }
}

impl PartialEq<Rrsig> for RrsigRef<'_> {
    fn eq(&self, other: &Rrsig) -> bool {
        self.type_covered == other.type_covered
            && self.algorithm == other.algorithm
            && self.labels == other.labels
            && self.original_ttl == other.original_ttl
            && self.signature_expiration == other.signature_expiration
            && self.signature_inception == other.signature_inception
            && self.key_tag == other.key_tag
            && self.signer_name == other.signer_name.as_name_ref()
            && self.signature == &*other.signature
    }
}

impl PartialEq<RrsigRef<'_>> for Rrsig {
    fn eq(&self, other: &RrsigRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `RRSIG` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rrsig {
    /// Covered RRset [`RecordType`].
    pub type_covered: RecordType,
    /// DNSSEC algorithm identifier.
    pub algorithm: u8,
    /// Label count of the original owner name.
    pub labels: u8,
    /// Original TTL of the covered RRset in seconds.
    pub original_ttl: u32,
    /// Signature expiration timestamp.
    pub signature_expiration: u32,
    /// Signature inception timestamp.
    pub signature_inception: u32,
    /// 16-bit key tag of the signing `DNSKEY`.
    pub key_tag: u16,
    /// Uncompressed signing zone name.
    pub signer_name: Name,
    /// Raw cryptographic signature bytes.
    pub signature: Box<[u8]>,
}

impl Rrsig {
    /// Borrows this value as an [`RrsigRef`].
    #[must_use]
    pub fn as_ref_rrsig(&self) -> RrsigRef<'_> {
        RrsigRef {
            type_covered: self.type_covered,
            algorithm: self.algorithm,
            labels: self.labels,
            original_ttl: self.original_ttl,
            signature_expiration: self.signature_expiration,
            signature_inception: self.signature_inception,
            key_tag: self.key_tag,
            signer_name: self.signer_name.as_name_ref(),
            signature: &self.signature,
        }
    }

    /// Encodes this `RRSIG` record atomically with uncompressed `signer_name` preserving case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_rrsig().encode_uncompressed(writer)
    }

    /// Encodes this `RRSIG` record atomically in RFC 4034 section 6.2 canonical wire form.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_rrsig().encode_canonical(writer)
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_rrsig_header(
    writer: &mut WireWriter<'_>,
    type_covered: RecordType,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    signature_expiration: u32,
    signature_inception: u32,
    key_tag: u16,
) -> Result<(), EncodeError> {
    writer.write_u16_be(type_covered.to_u16())?;
    writer.write_u8(algorithm)?;
    writer.write_u8(labels)?;
    writer.write_u32_be(original_ttl)?;
    writer.write_u32_be(signature_expiration)?;
    writer.write_u32_be(signature_inception)?;
    writer.write_u16_be(key_tag)
}
