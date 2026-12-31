//! DNS `SRV` (service locator) record data (RFC 2782, RFC 3597 section 4).
//!
//! `target` must never use wire name compression on encode or decode, and is lowercased in
//! canonical wire form per RFC 4034 section 6.2.

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::name::{Name, NameRef};
use crate::rdata::types::{encode_atomic, read_uncompressed_name};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Fixed prefix size before `target` (`priority` + `weight` + `port`).
const SRV_HEADER_LEN: usize = 6;

/// Borrowed, zero-allocation `SRV` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SrvRef<'a> {
    priority: u16,
    weight: u16,
    port: u16,
    target: NameRef<'a>,
}

impl<'a> SrvRef<'a> {
    /// Decodes an `SRV` record from `cursor`, rejecting compressed `target` pointers.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let rem = cursor.remaining();
        if rem < SRV_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::SRV,
                expected: SRV_HEADER_LEN,
                actual: rem,
            });
        }
        let priority = cursor.read_u16_be()?;
        let weight = cursor.read_u16_be()?;
        let port = cursor.read_u16_be()?;
        let target = read_uncompressed_name(cursor)?;
        Ok(Self {
            priority,
            weight,
            port,
            target,
        })
    }

    /// Returns the priority value (lower values are preferred).
    #[must_use]
    pub const fn priority(&self) -> u16 {
        self.priority
    }

    /// Returns the relative weight for entries with the same priority.
    #[must_use]
    pub const fn weight(&self) -> u16 {
        self.weight
    }

    /// Returns the TCP or UDP port of the target service.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the uncompressed target host domain name.
    #[must_use]
    pub const fn target(&self) -> NameRef<'a> {
        self.target
    }

    /// Encodes this `SRV` record atomically with uncompressed `target` preserving case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_uncompressed_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_uncompressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_u16_be(self.priority)?;
        writer.write_u16_be(self.weight)?;
        writer.write_u16_be(self.port)?;
        writer.write_name_uncompressed(self.target)
    }

    /// Encodes this `SRV` record atomically in RFC 4034 section 6.2 canonical wire form
    /// (uncompressed ASCII-lowercased `target`).
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_canonical_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_canonical_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_u16_be(self.priority)?;
        writer.write_u16_be(self.weight)?;
        writer.write_u16_be(self.port)?;
        writer.write_name_canonical(self.target)
    }

    /// Copies this value into an owned [`Srv`].
    #[must_use]
    pub fn to_owned_srv(&self) -> Srv {
        Srv {
            priority: self.priority,
            weight: self.weight,
            port: self.port,
            target: self.target.to_owned_name(),
        }
    }
}

impl PartialEq<Srv> for SrvRef<'_> {
    fn eq(&self, other: &Srv) -> bool {
        self.priority == other.priority
            && self.weight == other.weight
            && self.port == other.port
            && self.target == other.target.as_name_ref()
    }
}

impl PartialEq<SrvRef<'_>> for Srv {
    fn eq(&self, other: &SrvRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `SRV` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Srv {
    /// Priority value (lower values are preferred).
    pub priority: u16,
    /// Relative weight for entries with the same priority.
    pub weight: u16,
    /// TCP or UDP port of the target service.
    pub port: u16,
    /// Uncompressed target host domain name.
    pub target: Name,
}

impl Srv {
    /// Creates an owned `SRV` RDATA value.
    #[must_use]
    pub const fn new(priority: u16, weight: u16, port: u16, target: Name) -> Self {
        Self {
            priority,
            weight,
            port,
            target,
        }
    }

    /// Borrows this value as an [`SrvRef`].
    #[must_use]
    pub fn as_ref_srv(&self) -> SrvRef<'_> {
        SrvRef {
            priority: self.priority,
            weight: self.weight,
            port: self.port,
            target: self.target.as_name_ref(),
        }
    }

    /// Encodes this `SRV` record atomically with uncompressed `target` preserving case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_srv().encode_uncompressed(writer)
    }

    /// Encodes this `SRV` record atomically in RFC 4034 section 6.2 canonical wire form.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_srv().encode_canonical(writer)
    }
}
