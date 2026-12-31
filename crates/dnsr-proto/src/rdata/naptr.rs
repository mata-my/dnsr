//! DNS `NAPTR` (Naming Authority Pointer) record data (RFC 2915, RFC 3403, RFC 3597 section 4).
//!
//! `replacement` must never use wire name compression on encode or decode, and is lowercased in
//! canonical wire form per RFC 4034 section 6.2.

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::name::{Name, NameRef};
use crate::rdata::types::{encode_atomic, read_uncompressed_name};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Fixed prefix size before `flags` (`order` + `preference`).
const NAPTR_HEADER_LEN: usize = 4;

/// Borrowed, zero-allocation `NAPTR` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NaptrRef<'a> {
    order: u16,
    preference: u16,
    flags: &'a [u8],
    services: &'a [u8],
    regexp: &'a [u8],
    replacement: NameRef<'a>,
}

impl<'a> NaptrRef<'a> {
    /// Decodes a `NAPTR` record from `cursor`, rejecting compressed `replacement` pointers.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let rem = cursor.remaining();
        if rem < NAPTR_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::NAPTR,
                expected: NAPTR_HEADER_LEN,
                actual: rem,
            });
        }
        let order = cursor.read_u16_be()?;
        let preference = cursor.read_u16_be()?;
        let flags_len = usize::from(cursor.read_u8()?);
        let flags = cursor.read_slice(flags_len)?;
        let services_len = usize::from(cursor.read_u8()?);
        let services = cursor.read_slice(services_len)?;
        let regexp_len = usize::from(cursor.read_u8()?);
        let regexp = cursor.read_slice(regexp_len)?;
        let replacement = read_uncompressed_name(cursor)?;
        Ok(Self {
            order,
            preference,
            flags,
            services,
            regexp,
            replacement,
        })
    }

    /// Returns the 16-bit order field.
    #[must_use]
    pub const fn order(&self) -> u16 {
        self.order
    }

    /// Returns the 16-bit preference field.
    #[must_use]
    pub const fn preference(&self) -> u16 {
        self.preference
    }

    /// Returns the raw flags character-string bytes.
    #[must_use]
    pub const fn flags(&self) -> &'a [u8] {
        self.flags
    }

    /// Returns the raw services character-string bytes.
    #[must_use]
    pub const fn services(&self) -> &'a [u8] {
        self.services
    }

    /// Returns the raw regexp character-string bytes.
    #[must_use]
    pub const fn regexp(&self) -> &'a [u8] {
        self.regexp
    }

    /// Returns the uncompressed replacement domain name.
    #[must_use]
    pub const fn replacement(&self) -> NameRef<'a> {
        self.replacement
    }

    /// Encodes this `NAPTR` record atomically with uncompressed `replacement` preserving case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_uncompressed_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_uncompressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        encode_naptr_prefix(
            writer,
            self.order,
            self.preference,
            self.flags,
            self.services,
            self.regexp,
        )?;
        writer.write_name_uncompressed(self.replacement)
    }

    /// Encodes this `NAPTR` record atomically in RFC 4034 section 6.2 canonical wire form
    /// (uncompressed ASCII-lowercased `replacement`).
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_canonical_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_canonical_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        encode_naptr_prefix(
            writer,
            self.order,
            self.preference,
            self.flags,
            self.services,
            self.regexp,
        )?;
        writer.write_name_canonical(self.replacement)
    }

    /// Copies this value into an owned [`Naptr`].
    #[must_use]
    pub fn to_owned_naptr(&self) -> Naptr {
        Naptr {
            order: self.order,
            preference: self.preference,
            flags: Box::from(self.flags),
            services: Box::from(self.services),
            regexp: Box::from(self.regexp),
            replacement: self.replacement.to_owned_name(),
        }
    }
}

impl PartialEq<Naptr> for NaptrRef<'_> {
    fn eq(&self, other: &Naptr) -> bool {
        self.order == other.order
            && self.preference == other.preference
            && self.flags == &*other.flags
            && self.services == &*other.services
            && self.regexp == &*other.regexp
            && self.replacement == other.replacement.as_name_ref()
    }
}

impl PartialEq<NaptrRef<'_>> for Naptr {
    fn eq(&self, other: &NaptrRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `NAPTR` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Naptr {
    /// 16-bit order field.
    pub order: u16,
    /// 16-bit preference field.
    pub preference: u16,
    /// Raw flags character-string bytes (`<= 255`).
    pub flags: Box<[u8]>,
    /// Raw services character-string bytes (`<= 255`).
    pub services: Box<[u8]>,
    /// Raw regexp character-string bytes (`<= 255`).
    pub regexp: Box<[u8]>,
    /// Uncompressed replacement domain name.
    pub replacement: Name,
}

impl Naptr {
    /// Borrows this value as a [`NaptrRef`].
    #[must_use]
    pub fn as_ref_naptr(&self) -> NaptrRef<'_> {
        NaptrRef {
            order: self.order,
            preference: self.preference,
            flags: &self.flags,
            services: &self.services,
            regexp: &self.regexp,
            replacement: self.replacement.as_name_ref(),
        }
    }

    /// Encodes this `NAPTR` record atomically with uncompressed `replacement` preserving case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_naptr().encode_uncompressed(writer)
    }

    /// Encodes this `NAPTR` record atomically in RFC 4034 section 6.2 canonical wire form.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_naptr().encode_canonical(writer)
    }
}

fn encode_naptr_prefix(
    writer: &mut WireWriter<'_>,
    order: u16,
    preference: u16,
    flags: &[u8],
    services: &[u8],
    regexp: &[u8],
) -> Result<(), EncodeError> {
    let flags_len = u8::try_from(flags.len()).map_err(|_| EncodeError::ResourceLimitExceeded {
        limit: "naptr_field_len",
    })?;
    let services_len =
        u8::try_from(services.len()).map_err(|_| EncodeError::ResourceLimitExceeded {
            limit: "naptr_field_len",
        })?;
    let regexp_len =
        u8::try_from(regexp.len()).map_err(|_| EncodeError::ResourceLimitExceeded {
            limit: "naptr_field_len",
        })?;
    writer.write_u16_be(order)?;
    writer.write_u16_be(preference)?;
    writer.write_u8(flags_len)?;
    writer.write_bytes(flags)?;
    writer.write_u8(services_len)?;
    writer.write_bytes(services)?;
    writer.write_u8(regexp_len)?;
    writer.write_bytes(regexp)
}
