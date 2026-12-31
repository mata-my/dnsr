//! Borrowed (`ResourceRecordRef<'a>`, `ParsedRecord<'a>`) and owned (`ResourceRecord`) DNS
//! resource records (RFC 1035 section 4.1.3).
//!
//! Borrowed record types are pure `core` (`no_std`, zero heap allocations).

use core::hash::{Hash, Hasher};

use crate::codes::{RecordClass, RecordType};
use crate::edns::opt::OptRecordRef;
use crate::error::{DecodeError, EncodeError};
use crate::name::Name;
use crate::rdata::types::{RData, RDataRef};
use crate::ttl::Ttl;
use crate::wire::compression::{CompressedNameRef, CompressionTable};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Borrowed, zero-allocation standard DNS resource record (excluding `OPT`).
///
/// Equality and hashing compare the RFC 2181 clamped [`Ttl`] returned by [`Self::ttl`] so
/// `ResourceRecordRef` and [`ResourceRecord`] agree even when raw wire TTL has its MSB set.
#[derive(Debug, Clone, Copy)]
pub struct ResourceRecordRef<'a> {
    name: CompressedNameRef<'a>,
    rtype: RecordType,
    rclass: RecordClass,
    ttl_raw: u32,
    rdata: RDataRef<'a>,
}

impl<'a> ResourceRecordRef<'a> {
    /// Returns the owner domain name.
    #[must_use]
    pub const fn name(&self) -> CompressedNameRef<'a> {
        self.name
    }

    /// Returns the resource record type.
    #[must_use]
    pub const fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// Returns the resource record class.
    #[must_use]
    pub const fn rclass(&self) -> RecordClass {
        self.rclass
    }

    /// Returns the raw 32-bit wire TTL integer before RFC 2181 clamping.
    #[must_use]
    pub const fn ttl_raw(&self) -> u32 {
        self.ttl_raw
    }

    /// Returns the RFC 2181 section 8 clamped [`Ttl`].
    #[must_use]
    pub const fn ttl(&self) -> Ttl {
        Ttl::from_wire(self.ttl_raw)
    }

    /// Returns the decoded borrowed RDATA payload.
    #[must_use]
    pub const fn rdata(&self) -> RDataRef<'a> {
        self.rdata
    }

    /// Copies this borrowed record into an owned [`ResourceRecord`].
    #[must_use]
    pub fn to_owned_record(&self) -> ResourceRecord {
        ResourceRecord {
            name: self.name.to_owned_name(),
            rclass: self.rclass,
            ttl: self.ttl(),
            rdata: self.rdata.to_owned_rdata(),
        }
    }
}

impl PartialEq for ResourceRecordRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.rtype == other.rtype
            && self.rclass == other.rclass
            && self.ttl() == other.ttl()
            && self.rdata == other.rdata
    }
}

impl Eq for ResourceRecordRef<'_> {}

impl Hash for ResourceRecordRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
        self.rclass.hash(state);
        self.ttl().hash(state);
        self.rdata.hash(state);
    }
}

impl PartialEq<ResourceRecord> for ResourceRecordRef<'_> {
    fn eq(&self, other: &ResourceRecord) -> bool {
        self.name == other.name
            && self.rclass == other.rclass
            && self.ttl() == other.ttl
            && self.rdata == other.rdata
    }
}

impl PartialEq<ResourceRecordRef<'_>> for ResourceRecord {
    fn eq(&self, other: &ResourceRecordRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Decoded wire resource record distinguishing standard RRs from EDNS(0) `OPT` pseudo-records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedRecord<'a> {
    /// Standard resource record (any type other than `OPT`).
    Standard(ResourceRecordRef<'a>),
    /// EDNS(0) `OPT` pseudo-record (RFC 6891).
    Opt(OptRecordRef<'a>),
}

impl<'a> ParsedRecord<'a> {
    /// Decodes one resource record from `cursor`, dispatching `OPT` to [`OptRecordRef::decode`].
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let name = cursor.read_name()?;
        let rtype = RecordType::from_u16(cursor.read_u16_be()?);
        let class_raw = cursor.read_u16_be()?;
        let ttl_raw = cursor.read_u32_be()?;
        let rdlength = usize::from(cursor.read_u16_be()?);

        if rtype == RecordType::OPT {
            let opt = OptRecordRef::decode(name.is_root(), class_raw, ttl_raw, cursor, rdlength)?;
            return Ok(Self::Opt(opt));
        }

        let rdata = RDataRef::decode(rtype, cursor, rdlength)?;
        Ok(Self::Standard(ResourceRecordRef {
            name,
            rtype,
            rclass: RecordClass::from_u16(class_raw),
            ttl_raw,
            rdata,
        }))
    }
}

/// Owned standard DNS resource record.
///
/// The record type is always derived from `rdata.rdata_type()` to prevent type/RDATA mismatches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceRecord {
    /// Owner domain name.
    pub name: Name,
    /// Resource record class.
    pub rclass: RecordClass,
    /// RFC 2181 bounded Time-To-Live.
    pub ttl: Ttl,
    /// Typed resource record data payload.
    pub rdata: RData,
}

impl ResourceRecord {
    /// Creates an owned standard resource record.
    #[must_use]
    pub const fn new(name: Name, rclass: RecordClass, ttl: Ttl, rdata: RData) -> Self {
        Self {
            name,
            rclass,
            ttl,
            rdata,
        }
    }

    /// Returns the record type derived from `self.rdata`.
    #[must_use]
    pub const fn rtype(&self) -> RecordType {
        self.rdata.rdata_type()
    }

    /// Encodes this resource record atomically with uncompressed domain names.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.encode_inner(writer, None, EncodeMode::Uncompressed)
    }

    /// Encodes this resource record atomically using RFC 1035 section 4.1.4 name compression
    /// backed by `table` (never compressing RFC 3597 excluded types).
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        self.encode_inner(writer, Some(table), EncodeMode::Compressed)
    }

    /// Encodes this resource record atomically in RFC 4034 section 6.2 canonical wire form.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.encode_inner(writer, None, EncodeMode::Canonical)
    }

    /// Returns an O(1) upper bound on encoded wire length for common record types, or `None` when
    /// fallback backup cloning should be used.
    #[must_use]
    pub(crate) fn worst_case_wire_len(&self) -> Option<usize> {
        let rdata_len = self.rdata.worst_case_wire_len()?;
        if rdata_len > usize::from(u16::MAX) {
            return None;
        }
        self.name.wire_len().checked_add(10)?.checked_add(rdata_len)
    }

    fn encode_inner(
        &self,
        writer: &mut WireWriter<'_>,
        mut table: Option<&mut CompressionTable>,
        mode: EncodeMode,
    ) -> Result<(), EncodeError> {
        let start_pos = writer.position();
        let needs_backup = match (mode, self.worst_case_wire_len()) {
            (EncodeMode::Compressed, Some(len)) => writer.remaining() < len,
            (EncodeMode::Compressed, None) => true,
            _ => false,
        };
        let table_backup = if needs_backup {
            table.as_ref().map(|t| (**t).clone())
        } else {
            None
        };

        let result: Result<(), EncodeError> = (|| {
            match (mode, table.as_deref_mut()) {
                (EncodeMode::Compressed, Some(tbl)) => {
                    writer.write_name_compressed(self.name.as_name_ref(), tbl)?;
                }
                (EncodeMode::Canonical, _) => {
                    writer.write_name_canonical(self.name.as_name_ref())?;
                }
                _ => {
                    writer.write_name_uncompressed(self.name.as_name_ref())?;
                }
            }
            writer.write_u16_be(self.rtype().to_u16())?;
            writer.write_u16_be(self.rclass.to_u16())?;
            writer.write_u32_be(self.ttl.as_seconds())?;
            let rdlen_offset = writer.position();
            writer.write_u16_be(0)?;
            let rdlen = match (mode, table.as_deref_mut()) {
                (EncodeMode::Compressed, Some(tbl)) => self.rdata.encode_compressed(writer, tbl)?,
                (EncodeMode::Canonical, _) => self.rdata.encode_canonical(writer)?,
                _ => self.rdata.encode_uncompressed(writer)?,
            };
            let rdlen_u16 =
                u16::try_from(rdlen).map_err(|_| EncodeError::RDataTooLong { len: rdlen })?;
            writer.write_u16_be_at(rdlen_offset, rdlen_u16)
        })();

        if result.is_err() {
            writer.truncate(start_pos);
            if let (Some(tbl), Some(backup)) = (table, table_backup) {
                *tbl = backup;
            }
        }
        result
    }
}

#[derive(Debug, Clone, Copy)]
enum EncodeMode {
    Uncompressed,
    Compressed,
    Canonical,
}
