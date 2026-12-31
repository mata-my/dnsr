//! DNS `MX` (mail exchange) record data (RFC 1035 section 3.3.9).

use crate::error::{DecodeError, EncodeError};
use crate::name::Name;
use crate::rdata::types::encode_atomic;
use crate::wire::compression::{CompressedNameRef, CompressionTable};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Borrowed, zero-allocation `MX` RDATA (`PREFERENCE`, `EXCHANGE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MxRef<'a> {
    preference: u16,
    exchange: CompressedNameRef<'a>,
}

impl<'a> MxRef<'a> {
    /// Decodes an `MX` record from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let preference = cursor.read_u16_be()?;
        let exchange = cursor.read_name()?;
        Ok(Self {
            preference,
            exchange,
        })
    }

    /// Returns the 16-bit preference value (lower values are preferred).
    #[must_use]
    pub const fn preference(&self) -> u16 {
        self.preference
    }

    /// Returns the mail exchange host domain name.
    #[must_use]
    pub const fn exchange(&self) -> CompressedNameRef<'a> {
        self.exchange
    }

    /// Encodes this `MX` record with an uncompressed `EXCHANGE` name.
    ///
    /// On error, the writer position is restored to its prior value.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_uncompressed_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_uncompressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_u16_be(self.preference)?;
        writer.write_compressed_name_uncompressed(self.exchange)
    }

    /// Encodes this `MX` record using RFC 1035 section 4.1.4 compression for `EXCHANGE`.
    ///
    /// On error, both `writer` and `table` are restored to their prior states.
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        let worst_case = self.exchange.uncompressed_wire_len().saturating_add(2);
        encode_atomic(writer, Some(table), Some(worst_case), |w, t| match t {
            Some(tbl) => self.encode_compressed_inner(w, tbl),
            None => self.encode_uncompressed_inner(w),
        })
        .map(|_| ())
    }

    pub(crate) fn encode_compressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        writer.write_u16_be(self.preference)?;
        writer.write_compressed_name_compressed(self.exchange, table)
    }

    /// Encodes this `MX` record in RFC 4034 section 6.2 canonical wire form.
    ///
    /// On error, the writer position is restored to its prior value.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_canonical_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_canonical_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_u16_be(self.preference)?;
        writer.write_compressed_name_canonical(self.exchange)
    }

    /// Copies this value into an owned [`Mx`].
    #[must_use]
    pub fn to_owned_mx(&self) -> Mx {
        Mx {
            preference: self.preference,
            exchange: self.exchange.to_owned_name(),
        }
    }
}

impl PartialEq<Mx> for MxRef<'_> {
    fn eq(&self, other: &Mx) -> bool {
        self.preference == other.preference && self.exchange == other.exchange
    }
}

impl PartialEq<MxRef<'_>> for Mx {
    fn eq(&self, other: &MxRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `MX` RDATA (`PREFERENCE`, `EXCHANGE`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Mx {
    /// 16-bit preference value (lower values are preferred).
    pub preference: u16,
    /// Mail exchange host domain name.
    pub exchange: Name,
}

impl Mx {
    /// Creates an owned `MX` RDATA value.
    #[must_use]
    pub const fn new(preference: u16, exchange: Name) -> Self {
        Self {
            preference,
            exchange,
        }
    }

    /// Encodes this `MX` record with an uncompressed `EXCHANGE` name.
    ///
    /// On error, the writer position is restored to its prior value.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_uncompressed_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_uncompressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_u16_be(self.preference)?;
        writer.write_name_uncompressed(self.exchange.as_name_ref())
    }

    /// Encodes this `MX` record using RFC 1035 section 4.1.4 compression for `EXCHANGE`.
    ///
    /// On error, both `writer` and `table` are restored to their prior states.
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        let worst_case = self.exchange.wire_len().saturating_add(2);
        encode_atomic(writer, Some(table), Some(worst_case), |w, t| match t {
            Some(tbl) => self.encode_compressed_inner(w, tbl),
            None => self.encode_uncompressed_inner(w),
        })
        .map(|_| ())
    }

    pub(crate) fn encode_compressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        writer.write_u16_be(self.preference)?;
        writer.write_name_compressed(self.exchange.as_name_ref(), table)
    }

    /// Encodes this `MX` record in RFC 4034 section 6.2 canonical wire form.
    ///
    /// On error, the writer position is restored to its prior value.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_canonical_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_canonical_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_u16_be(self.preference)?;
        writer.write_name_canonical(self.exchange.as_name_ref())
    }
}
