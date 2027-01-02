//! Owned DNS message representation (`Message`).

use alloc::vec::Vec;

use crate::edns::opt::OptRecord;
use crate::error::{DecodeError, EncodeError};
use crate::header::{HEADER_LEN, Header};
use crate::question::Question;
use crate::record::ResourceRecord;
use crate::wire::compression::CompressionTable;
use crate::wire::encode::WireWriter;

/// Owned DNS wire message containing typed header, sections, and optional EDNS(0) `OPT` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Fixed 12-byte message header (counts reflect encoded sections when serialized).
    pub header: Header,
    /// Question section entries.
    pub questions: Vec<Question>,
    /// Answer section resource records.
    pub answers: Vec<ResourceRecord>,
    /// Authority section resource records.
    pub authorities: Vec<ResourceRecord>,
    /// Standard Additional section resource records (excluding `OPT`).
    pub additionals: Vec<ResourceRecord>,
    /// Optional EDNS(0) `OPT` pseudo-record placed at the end of the Additional section.
    pub edns: Option<OptRecord>,
}

impl Message {
    /// Encodes this message atomically into `writer`, deriving header counts from the section
    /// slices (including the optional EDNS(0) `OPT` record in `ARCOUNT`).
    ///
    /// Returns the number of bytes written. On error, `writer` is restored to its prior position.
    pub fn encode(
        &self,
        writer: &mut WireWriter<'_>,
        compress: bool,
    ) -> Result<usize, EncodeError> {
        let qdcount = checked_section_count(writer, self.questions.len())?;
        let ancount = checked_section_count(writer, self.answers.len())?;
        let nscount = checked_section_count(writer, self.authorities.len())?;
        let ar_len = self
            .additionals
            .len()
            .checked_add(usize::from(self.edns.is_some()))
            .ok_or(EncodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            })?;
        let arcount = checked_section_count(writer, ar_len)?;

        let total_rrs = usize::from(ancount)
            .checked_add(usize::from(nscount))
            .and_then(|v| v.checked_add(usize::from(arcount)))
            .ok_or(EncodeError::ResourceLimitExceeded {
                limit: "max_total_records",
            })?;
        if let Err(DecodeError::ResourceLimitExceeded { limit }) =
            writer.limits().check_total_records(total_rrs)
        {
            return Err(EncodeError::ResourceLimitExceeded { limit });
        }

        let start_pos = writer.position();
        // why: compression offsets are absolute writer positions; only valid when start_pos == 0.
        let mut table = if compress && start_pos == 0 {
            Some(CompressionTable::new())
        } else {
            None
        };

        let result: Result<(), EncodeError> = (|| {
            Header::default().encode(writer)?;
            for question in &self.questions {
                match table.as_mut() {
                    Some(tbl) => question.encode_compressed(writer, tbl)?,
                    None => question.encode_uncompressed(writer)?,
                }
            }
            for section in [&self.answers, &self.authorities, &self.additionals] {
                for record in section {
                    match table.as_mut() {
                        Some(tbl) => record.encode_compressed(writer, tbl)?,
                        None => record.encode_uncompressed(writer)?,
                    }
                }
            }
            if let Some(opt) = &self.edns {
                opt.encode(writer)?;
            }
            let end = start_pos
                .checked_add(HEADER_LEN)
                .ok_or(EncodeError::BufferTooSmall {
                    required: HEADER_LEN,
                    available: writer.position().saturating_sub(start_pos),
                })?;
            if end > writer.position() {
                return Err(EncodeError::BufferTooSmall {
                    required: HEADER_LEN,
                    available: writer.position().saturating_sub(start_pos),
                });
            }
            writer.write_u16_be_at(start_pos, self.header.id)?;
            writer.write_u16_be_at(start_pos.saturating_add(2), self.header.flags.to_u16())?;
            writer.write_u16_be_at(start_pos.saturating_add(4), qdcount)?;
            writer.write_u16_be_at(start_pos.saturating_add(6), ancount)?;
            writer.write_u16_be_at(start_pos.saturating_add(8), nscount)?;
            writer.write_u16_be_at(start_pos.saturating_add(10), arcount)
        })();

        if let Err(err) = result {
            writer.truncate(start_pos);
            return Err(err);
        }
        Ok(writer.position().saturating_sub(start_pos))
    }
}

fn checked_section_count(writer: &WireWriter<'_>, len: usize) -> Result<u16, EncodeError> {
    let count = u16::try_from(len).map_err(|_| EncodeError::ResourceLimitExceeded {
        limit: "max_section_records",
    })?;
    if let Err(DecodeError::ResourceLimitExceeded { limit }) =
        writer.limits().check_section_records(len)
    {
        return Err(EncodeError::ResourceLimitExceeded { limit });
    }
    Ok(count)
}
