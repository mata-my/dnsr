//! DNS `TLSA` (DANE TLS Authentication) record data (RFC 6698 section 2.1).

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::rdata::types::encode_atomic;
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Fixed prefix size before `cert_data` (`usage` + `selector` + `matching_type`).
const TLSA_HEADER_LEN: usize = 3;

/// Borrowed, zero-allocation `TLSA` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TlsaRef<'a> {
    usage: u8,
    selector: u8,
    matching_type: u8,
    cert_data: &'a [u8],
}

impl<'a> TlsaRef<'a> {
    /// Decodes `rdlength` bytes of `TLSA` RDATA from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>, rdlength: usize) -> Result<Self, DecodeError> {
        if rdlength < TLSA_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::TLSA,
                expected: TLSA_HEADER_LEN,
                actual: rdlength,
            });
        }
        let usage = cursor.read_u8()?;
        let selector = cursor.read_u8()?;
        let matching_type = cursor.read_u8()?;
        let data_len = rdlength.saturating_sub(TLSA_HEADER_LEN);
        let cert_data = cursor.read_slice(data_len)?;
        Ok(Self {
            usage,
            selector,
            matching_type,
            cert_data,
        })
    }

    /// Returns the certificate usage field.
    #[must_use]
    pub const fn usage(&self) -> u8 {
        self.usage
    }

    /// Returns the selector field.
    #[must_use]
    pub const fn selector(&self) -> u8 {
        self.selector
    }

    /// Returns the matching type field.
    #[must_use]
    pub const fn matching_type(&self) -> u8 {
        self.matching_type
    }

    /// Returns the raw certificate association data.
    #[must_use]
    pub const fn cert_data(&self) -> &'a [u8] {
        self.cert_data
    }

    /// Encodes this `TLSA` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let worst_case = self.cert_data.len().saturating_add(TLSA_HEADER_LEN);
        encode_atomic(writer, None, Some(worst_case), |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        writer.write_u8(self.usage)?;
        writer.write_u8(self.selector)?;
        writer.write_u8(self.matching_type)?;
        writer.write_bytes(self.cert_data)
    }

    /// Copies this value into an owned [`Tlsa`].
    #[must_use]
    pub fn to_owned_tlsa(&self) -> Tlsa {
        Tlsa {
            usage: self.usage,
            selector: self.selector,
            matching_type: self.matching_type,
            cert_data: Box::from(self.cert_data),
        }
    }
}

impl PartialEq<Tlsa> for TlsaRef<'_> {
    fn eq(&self, other: &Tlsa) -> bool {
        self.usage == other.usage
            && self.selector == other.selector
            && self.matching_type == other.matching_type
            && self.cert_data == &*other.cert_data
    }
}

impl PartialEq<TlsaRef<'_>> for Tlsa {
    fn eq(&self, other: &TlsaRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `TLSA` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tlsa {
    /// Certificate usage field.
    pub usage: u8,
    /// Selector field.
    pub selector: u8,
    /// Matching type field.
    pub matching_type: u8,
    /// Raw certificate association data.
    pub cert_data: Box<[u8]>,
}

impl Tlsa {
    /// Creates an owned `TLSA` RDATA value.
    #[must_use]
    pub const fn new(usage: u8, selector: u8, matching_type: u8, cert_data: Box<[u8]>) -> Self {
        Self {
            usage,
            selector,
            matching_type,
            cert_data,
        }
    }

    /// Borrows this value as a [`TlsaRef`].
    #[must_use]
    pub fn as_ref_tlsa(&self) -> TlsaRef<'_> {
        TlsaRef {
            usage: self.usage,
            selector: self.selector,
            matching_type: self.matching_type,
            cert_data: &self.cert_data,
        }
    }

    /// Encodes this `TLSA` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_tlsa().encode(writer)
    }
}
