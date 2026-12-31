//! DNS `SOA` (start of authority) record data (RFC 1035 section 3.3.13, RFC 2308 section 3).

use crate::error::{DecodeError, EncodeError};
use crate::name::Name;
use crate::rdata::types::encode_atomic;
use crate::serial::Serial;
use crate::ttl::Ttl;
use crate::wire::compression::{CompressedNameRef, CompressionTable};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Borrowed, zero-allocation `SOA` RDATA.
///
/// Stores `minimum` as the raw 32-bit wire integer for lossless round-tripping; call
/// [`SoaRef::minimum_ttl`] to interpret it as an RFC 2181/2308 bounded negative-cache TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SoaRef<'a> {
    mname: CompressedNameRef<'a>,
    rname: CompressedNameRef<'a>,
    serial: Serial,
    refresh: u32,
    retry: u32,
    expire: u32,
    minimum: u32,
}

impl<'a> SoaRef<'a> {
    /// Decodes an `SOA` record from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let mname = cursor.read_name()?;
        let rname = cursor.read_name()?;
        let serial = Serial::new(cursor.read_u32_be()?);
        let refresh = cursor.read_u32_be()?;
        let retry = cursor.read_u32_be()?;
        let expire = cursor.read_u32_be()?;
        let minimum = cursor.read_u32_be()?;
        Ok(Self {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        })
    }

    /// Returns the primary master name server domain (`MNAME`).
    #[must_use]
    pub const fn mname(&self) -> CompressedNameRef<'a> {
        self.mname
    }

    /// Returns the responsible party mailbox domain (`RNAME`).
    #[must_use]
    pub const fn rname(&self) -> CompressedNameRef<'a> {
        self.rname
    }

    /// Returns the RFC 1982 zone serial number (`SERIAL`).
    #[must_use]
    pub const fn serial(&self) -> Serial {
        self.serial
    }

    /// Returns the zone refresh interval in seconds (`REFRESH`).
    #[must_use]
    pub const fn refresh(&self) -> u32 {
        self.refresh
    }

    /// Returns the zone retry interval in seconds (`RETRY`).
    #[must_use]
    pub const fn retry(&self) -> u32 {
        self.retry
    }

    /// Returns the zone expire limit in seconds (`EXPIRE`).
    #[must_use]
    pub const fn expire(&self) -> u32 {
        self.expire
    }

    /// Returns the raw 32-bit `MINIMUM` wire value without clamping.
    #[must_use]
    pub const fn minimum(&self) -> u32 {
        self.minimum
    }

    /// Returns `MINIMUM` interpreted as an RFC 2181/2308 negative-cache [`Ttl`].
    #[must_use]
    pub const fn minimum_ttl(&self) -> Ttl {
        Ttl::from_wire(self.minimum)
    }

    /// Encodes this `SOA` record with uncompressed `MNAME` and `RNAME`.
    ///
    /// On error, the writer position is restored to its prior value.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_uncompressed_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_uncompressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_compressed_name_uncompressed(self.mname)?;
        writer.write_compressed_name_uncompressed(self.rname)?;
        encode_soa_tail(
            writer,
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum,
        )
    }

    /// Encodes this `SOA` record using RFC 1035 section 4.1.4 compression for `MNAME` and `RNAME`.
    ///
    /// On error, both `writer` and `table` are restored to their prior states.
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        encode_atomic(writer, Some(table), None, |w, t| match t {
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
        writer.write_compressed_name_compressed(self.mname, table)?;
        writer.write_compressed_name_compressed(self.rname, table)?;
        encode_soa_tail(
            writer,
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum,
        )
    }

    /// Encodes this `SOA` record in RFC 4034 section 6.2 canonical wire form.
    ///
    /// On error, the writer position is restored to its prior value.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_canonical_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_canonical_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_compressed_name_canonical(self.mname)?;
        writer.write_compressed_name_canonical(self.rname)?;
        encode_soa_tail(
            writer,
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum,
        )
    }

    /// Copies this value into an owned [`Soa`].
    #[must_use]
    pub fn to_owned_soa(&self) -> Soa {
        Soa {
            mname: self.mname.to_owned_name(),
            rname: self.rname.to_owned_name(),
            serial: self.serial,
            refresh: self.refresh,
            retry: self.retry,
            expire: self.expire,
            minimum: self.minimum,
        }
    }
}

impl PartialEq<Soa> for SoaRef<'_> {
    fn eq(&self, other: &Soa) -> bool {
        self.mname == other.mname
            && self.rname == other.rname
            && self.serial == other.serial
            && self.refresh == other.refresh
            && self.retry == other.retry
            && self.expire == other.expire
            && self.minimum == other.minimum
    }
}

impl PartialEq<SoaRef<'_>> for Soa {
    fn eq(&self, other: &SoaRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `SOA` RDATA.
///
/// Stores `minimum` as the raw 32-bit wire integer for lossless round-tripping; call
/// [`Soa::minimum_ttl`] to interpret it as an RFC 2181/2308 bounded negative-cache TTL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Soa {
    /// Primary master name server domain (`MNAME`).
    pub mname: Name,
    /// Responsible party mailbox domain (`RNAME`).
    pub rname: Name,
    /// Zone serial number (`SERIAL`, RFC 1982).
    pub serial: Serial,
    /// Zone refresh interval in seconds (`REFRESH`).
    pub refresh: u32,
    /// Zone retry interval in seconds (`RETRY`).
    pub retry: u32,
    /// Zone expire limit in seconds (`EXPIRE`).
    pub expire: u32,
    /// Raw 32-bit `MINIMUM` wire value.
    pub minimum: u32,
}

impl Soa {
    /// Returns `MINIMUM` interpreted as an RFC 2181/2308 negative-cache [`Ttl`].
    #[must_use]
    pub const fn minimum_ttl(&self) -> Ttl {
        Ttl::from_wire(self.minimum)
    }

    /// Encodes this `SOA` record with uncompressed `MNAME` and `RNAME`.
    ///
    /// On error, the writer position is restored to its prior value.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_uncompressed_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_uncompressed_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_name_uncompressed(self.mname.as_name_ref())?;
        writer.write_name_uncompressed(self.rname.as_name_ref())?;
        encode_soa_tail(
            writer,
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum,
        )
    }

    /// Encodes this `SOA` record using RFC 1035 section 4.1.4 compression for `MNAME` and `RNAME`.
    ///
    /// On error, both `writer` and `table` are restored to their prior states.
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        encode_atomic(writer, Some(table), None, |w, t| match t {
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
        writer.write_name_compressed(self.mname.as_name_ref(), table)?;
        writer.write_name_compressed(self.rname.as_name_ref(), table)?;
        encode_soa_tail(
            writer,
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum,
        )
    }

    /// Encodes this `SOA` record in RFC 4034 section 6.2 canonical wire form.
    ///
    /// On error, the writer position is restored to its prior value.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_canonical_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_canonical_inner(
        &self,
        writer: &mut WireWriter<'_>,
    ) -> Result<(), EncodeError> {
        writer.write_name_canonical(self.mname.as_name_ref())?;
        writer.write_name_canonical(self.rname.as_name_ref())?;
        encode_soa_tail(
            writer,
            self.serial,
            self.refresh,
            self.retry,
            self.expire,
            self.minimum,
        )
    }
}

fn encode_soa_tail(
    writer: &mut WireWriter<'_>,
    serial: Serial,
    refresh: u32,
    retry: u32,
    expire: u32,
    minimum: u32,
) -> Result<(), EncodeError> {
    writer.write_u32_be(serial.to_u32())?;
    writer.write_u32_be(refresh)?;
    writer.write_u32_be(retry)?;
    writer.write_u32_be(expire)?;
    writer.write_u32_be(minimum)
}
