//! Zero-allocation truncating DNS message builder (`MessageBuilder<'a>`).
//!
//! Enforces strict RFC 1035 section ordering (`Questions -> Answers -> Authorities -> Additionals
//! -> Edns`), record limits, and RFC 2181 section 9 RRset-atomic truncation (`TC = 1`).

use crate::edns::opt::OptRecord;
use crate::error::{DecodeError, EncodeError};
use crate::header::{HEADER_LEN, Header, HeaderFlags};
use crate::limits::ResourceLimits;
use crate::question::Question;
use crate::record::ResourceRecord;
use crate::wire::compression::CompressionTable;
use crate::wire::encode::WireWriter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Section {
    Questions,
    Answers,
    Authorities,
    Additionals,
    Edns,
}

/// Zero-allocation DNS message builder operating over a caller-provided [`WireWriter`].
pub struct MessageBuilder<'a> {
    writer: WireWriter<'a>,
    base_offset: usize,
    id: u16,
    flags: HeaderFlags,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
    section: Section,
    edns_set: bool,
    table: Option<CompressionTable>,
}

impl<'a> MessageBuilder<'a> {
    /// Begins building a DNS message inside `writer`, reserving the 12-byte header at the
    /// current write position.
    pub fn new(
        mut writer: WireWriter<'a>,
        id: u16,
        flags: HeaderFlags,
        compress: bool,
    ) -> Result<Self, EncodeError> {
        let base_offset = writer.position();
        Header::default().encode(&mut writer)?;
        Ok(Self {
            writer,
            base_offset,
            id,
            flags,
            qdcount: 0,
            ancount: 0,
            nscount: 0,
            arcount: 0,
            section: Section::Questions,
            edns_set: false,
            table: if compress {
                Some(CompressionTable::new())
            } else {
                None
            },
        })
    }

    /// Returns the current header flags (including `TC` if truncation occurred).
    #[must_use]
    pub const fn flags(&self) -> HeaderFlags {
        self.flags
    }

    /// Sets or clears the header truncation flag (`TC`).
    pub const fn set_truncated(&mut self, truncated: bool) {
        self.flags.set_truncated(truncated);
    }

    /// Returns the current write offset within the underlying buffer.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.writer.position()
    }

    /// Returns remaining writable capacity in bytes.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.writer.remaining()
    }

    /// Returns the active [`ResourceLimits`].
    #[must_use]
    pub const fn limits(&self) -> ResourceLimits {
        self.writer.limits()
    }

    /// Appends a Question section entry.
    ///
    /// Returns [`EncodeError::InvalidSectionOrder`] if any later section has already begun.
    pub fn push_question(&mut self, question: &Question) -> Result<(), EncodeError> {
        if self.section != Section::Questions {
            return Err(EncodeError::InvalidSectionOrder);
        }
        let next_qd = self.checked_inc_section(self.qdcount)?;
        match self.table.as_mut() {
            Some(tbl) => question.encode_compressed(&mut self.writer, tbl)?,
            None => question.encode_uncompressed(&mut self.writer)?,
        }
        self.qdcount = next_qd;
        Ok(())
    }

    /// Attempts to append one Answer record, setting `TC = 1` and rolling back on
    /// [`EncodeError::BufferTooSmall`].
    pub fn try_push_answer(&mut self, record: &ResourceRecord) -> Result<bool, EncodeError> {
        self.try_push_answer_rrset(core::slice::from_ref(record))
    }

    /// Attempts to append an entire Answer RRset atomically (RFC 2181 section 9).
    ///
    /// If any record triggers [`EncodeError::BufferTooSmall`], the entire RRset is rolled back
    /// (both wire position and compression table), `TC = 1` is set, and `Ok(false)` is returned.
    pub fn try_push_answer_rrset(
        &mut self,
        records: &[ResourceRecord],
    ) -> Result<bool, EncodeError> {
        self.try_push_rrset(Section::Answers, records)
    }

    /// Attempts to append one Authority record atomically with truncation handling.
    pub fn try_push_authority(&mut self, record: &ResourceRecord) -> Result<bool, EncodeError> {
        self.try_push_authority_rrset(core::slice::from_ref(record))
    }

    /// Attempts to append an entire Authority RRset atomically (RFC 2181 section 9).
    pub fn try_push_authority_rrset(
        &mut self,
        records: &[ResourceRecord],
    ) -> Result<bool, EncodeError> {
        self.try_push_rrset(Section::Authorities, records)
    }

    /// Attempts to append one Additional record atomically with truncation handling.
    pub fn try_push_additional(&mut self, record: &ResourceRecord) -> Result<bool, EncodeError> {
        self.try_push_additional_rrset(core::slice::from_ref(record))
    }

    /// Attempts to append an entire Additional RRset atomically (RFC 2181 section 9).
    pub fn try_push_additional_rrset(
        &mut self,
        records: &[ResourceRecord],
    ) -> Result<bool, EncodeError> {
        self.try_push_rrset(Section::Additionals, records)
    }

    /// Appends the single EDNS(0) `OPT` pseudo-record to the Additional section.
    ///
    /// Returns [`EncodeError::DuplicateOptRecord`] if an `OPT` record was already added.
    pub fn set_edns(&mut self, opt: &OptRecord) -> Result<(), EncodeError> {
        if self.edns_set {
            return Err(EncodeError::DuplicateOptRecord);
        }
        let next_ar = self.checked_inc_section(self.arcount)?;
        self.check_total_rrs(1)?;
        opt.encode(&mut self.writer)?;
        self.section = Section::Edns;
        self.arcount = next_ar;
        self.edns_set = true;
        Ok(())
    }

    /// Patches the 12-byte header with final flags and section counts and returns total message
    /// bytes written.
    pub fn finish(mut self) -> Result<usize, EncodeError> {
        let end = self
            .base_offset
            .checked_add(HEADER_LEN)
            .ok_or(EncodeError::BufferTooSmall {
                required: HEADER_LEN,
                available: self.writer.position().saturating_sub(self.base_offset),
            })?;
        if end > self.writer.position() {
            return Err(EncodeError::BufferTooSmall {
                required: HEADER_LEN,
                available: self.writer.position().saturating_sub(self.base_offset),
            });
        }
        self.writer.write_u16_be_at(self.base_offset, self.id)?;
        self.writer
            .write_u16_be_at(self.base_offset.saturating_add(2), self.flags.to_u16())?;
        self.writer
            .write_u16_be_at(self.base_offset.saturating_add(4), self.qdcount)?;
        self.writer
            .write_u16_be_at(self.base_offset.saturating_add(6), self.ancount)?;
        self.writer
            .write_u16_be_at(self.base_offset.saturating_add(8), self.nscount)?;
        self.writer
            .write_u16_be_at(self.base_offset.saturating_add(10), self.arcount)?;
        Ok(self.writer.position().saturating_sub(self.base_offset))
    }

    fn try_push_rrset(
        &mut self,
        target: Section,
        records: &[ResourceRecord],
    ) -> Result<bool, EncodeError> {
        if self.section > target {
            return Err(EncodeError::InvalidSectionOrder);
        }
        if records.is_empty() {
            self.section = target;
            return Ok(true);
        }

        let current_count = match target {
            Section::Answers => self.ancount,
            Section::Authorities => self.nscount,
            Section::Additionals => self.arcount,
            _ => return Err(EncodeError::InvalidSectionOrder),
        };
        let add_u16 =
            u16::try_from(records.len()).map_err(|_| EncodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            })?;
        let next_count = current_count.checked_add(add_u16).ok_or({
            EncodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            }
        })?;
        if let Err(DecodeError::ResourceLimitExceeded { limit }) = self
            .writer
            .limits()
            .check_section_records(usize::from(next_count))
        {
            return Err(EncodeError::ResourceLimitExceeded { limit });
        }
        self.check_total_rrs(records.len())?;

        self.section = target;
        let saved_pos = self.writer.position();
        let can_skip_backup = records.len() == 1
            && records
                .first()
                .and_then(ResourceRecord::worst_case_wire_len)
                .is_some_and(|w| self.writer.remaining() >= w);
        let saved_table = if can_skip_backup {
            None
        } else {
            self.table.clone()
        };

        for record in records {
            let res = match self.table.as_mut() {
                Some(tbl) => record.encode_compressed(&mut self.writer, tbl),
                None => record.encode_uncompressed(&mut self.writer),
            };
            match res {
                Ok(()) => {}
                Err(EncodeError::BufferTooSmall { .. }) => {
                    self.writer.truncate(saved_pos);
                    if let Some(backup) = saved_table {
                        self.table = Some(backup);
                    }
                    self.flags.set_truncated(true);
                    return Ok(false);
                }
                Err(err) => {
                    self.writer.truncate(saved_pos);
                    if let Some(backup) = saved_table {
                        self.table = Some(backup);
                    }
                    return Err(err);
                }
            }
        }

        match target {
            Section::Answers => self.ancount = next_count,
            Section::Authorities => self.nscount = next_count,
            Section::Additionals => self.arcount = next_count,
            _ => {}
        }
        Ok(true)
    }

    fn checked_inc_section(&self, current: u16) -> Result<u16, EncodeError> {
        let next = current
            .checked_add(1)
            .ok_or(EncodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            })?;
        if let Err(DecodeError::ResourceLimitExceeded { limit }) = self
            .writer
            .limits()
            .check_section_records(usize::from(next))
        {
            return Err(EncodeError::ResourceLimitExceeded { limit });
        }
        Ok(next)
    }

    fn check_total_rrs(&self, adding: usize) -> Result<(), EncodeError> {
        let existing = usize::from(self.ancount)
            .checked_add(usize::from(self.nscount))
            .and_then(|v| v.checked_add(usize::from(self.arcount)))
            .ok_or(EncodeError::ResourceLimitExceeded {
                limit: "max_total_records",
            })?;
        let projected = existing
            .checked_add(adding)
            .ok_or(EncodeError::ResourceLimitExceeded {
                limit: "max_total_records",
            })?;
        if let Err(DecodeError::ResourceLimitExceeded { limit }) =
            self.writer.limits().check_total_records(projected)
        {
            return Err(EncodeError::ResourceLimitExceeded { limit });
        }
        Ok(())
    }
}
