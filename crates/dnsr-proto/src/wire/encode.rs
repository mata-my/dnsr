//! Bounds-checked zero-allocation DNS wire writer.

use crate::error::{DecodeError, EncodeError};
use crate::label::LabelRef;
use crate::limits::ResourceLimits;
use crate::name::{MAX_LABEL_COUNT, MAX_NAME_LEN, NameRef};
use crate::wire::compression::{
    CompressedNameRef, CompressionTable, MAX_COMPRESSION_OFFSET, hash_and_count,
};

/// Zero-allocation writer over a caller-provided mutable DNS wire buffer.
///
/// Effective write capacity is bounded by `min(buf.len(), limits.max_message_bytes)`.
pub struct WireWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    limits: ResourceLimits,
}

impl<'a> WireWriter<'a> {
    /// Creates a writer over `buf` governed by `limits`.
    #[must_use]
    pub fn new(buf: &'a mut [u8], limits: ResourceLimits) -> Self {
        Self {
            buf,
            pos: 0,
            limits,
        }
    }

    /// Returns the number of bytes written so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Returns the remaining writable byte capacity within `min(buf.len(), limits.max_message_bytes)`.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.effective_cap().saturating_sub(self.pos)
    }

    /// Returns the active [`ResourceLimits`].
    #[must_use]
    pub const fn limits(&self) -> ResourceLimits {
        self.limits
    }

    /// Returns the slice of bytes written so far.
    #[must_use]
    pub fn written(&self) -> &[u8] {
        self.buf.get(..self.pos).unwrap_or(&[])
    }

    /// Rewinds the write cursor to `pos` if `pos <= position()`.
    pub fn truncate(&mut self, pos: usize) {
        if pos <= self.pos {
            self.pos = pos;
        }
    }

    /// Writes one unsigned byte.
    pub fn write_u8(&mut self, value: u8) -> Result<(), EncodeError> {
        let end = self.reserve(1)?;
        if let Some(slot) = self.buf.get_mut(self.pos) {
            *slot = value;
            self.pos = end;
            Ok(())
        } else {
            Err(EncodeError::BufferTooSmall {
                required: 1,
                available: self.buf.len().saturating_sub(self.pos),
            })
        }
    }

    /// Writes one big-endian `u16`.
    pub fn write_u16_be(&mut self, value: u16) -> Result<(), EncodeError> {
        self.write_bytes(&value.to_be_bytes())
    }

    /// Writes one big-endian `u32`.
    pub fn write_u32_be(&mut self, value: u32) -> Result<(), EncodeError> {
        self.write_bytes(&value.to_be_bytes())
    }

    /// Appends raw `bytes` to the output buffer.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let end = self.reserve(bytes.len())?;
        if let Some(dst) = self.buf.get_mut(self.pos..end) {
            dst.copy_from_slice(bytes);
            self.pos = end;
            Ok(())
        } else {
            Err(EncodeError::BufferTooSmall {
                required: bytes.len(),
                available: self.buf.len().saturating_sub(self.pos),
            })
        }
    }

    /// Patches an already-written big-endian `u16` at `offset`.
    ///
    /// Returns [`EncodeError::BufferTooSmall`] if `offset + 2 > position()`.
    pub fn write_u16_be_at(&mut self, offset: usize, value: u16) -> Result<(), EncodeError> {
        let end = offset.checked_add(2).ok_or(EncodeError::BufferTooSmall {
            required: 2,
            available: self.pos.saturating_sub(offset),
        })?;
        if end > self.pos {
            return Err(EncodeError::BufferTooSmall {
                required: end,
                available: self.pos,
            });
        }
        let Some(dst) = self.buf.get_mut(offset..end) else {
            return Err(EncodeError::BufferTooSmall {
                required: end,
                available: self.pos,
            });
        };
        dst.copy_from_slice(&value.to_be_bytes());
        Ok(())
    }

    /// Writes `name` in uncompressed RFC 1035 wire format.
    pub fn write_name_uncompressed(&mut self, name: NameRef<'_>) -> Result<(), EncodeError> {
        self.check_name_limits(name)?;
        self.write_bytes(name.as_wire())
    }

    /// Writes `name` in uncompressed RFC 4034 section 6.2 canonical form (ASCII lowercase).
    ///
    /// On error, the writer position is restored to its value prior to this call.
    pub fn write_name_canonical(&mut self, name: NameRef<'_>) -> Result<(), EncodeError> {
        self.check_name_limits(name)?;
        self.write_labels_canonical(name.labels())
    }

    /// Writes a borrowed [`CompressedNameRef`] in uncompressed RFC 1035 wire format.
    ///
    /// On error, the writer position is restored to its value prior to this call.
    pub fn write_compressed_name_uncompressed(
        &mut self,
        name: CompressedNameRef<'_>,
    ) -> Result<(), EncodeError> {
        self.check_name_limits_parts(name.uncompressed_wire_len(), name.labels())?;
        let mut name_buf = [0u8; MAX_NAME_LEN];
        let len = name.write_uncompressed(&mut name_buf)?;
        let Some(slice) = name_buf.get(..len) else {
            return Err(EncodeError::ResourceLimitExceeded {
                limit: "max_name_bytes",
            });
        };
        let start_pos = self.pos;
        let result = self.write_bytes(slice);
        if result.is_err() {
            self.truncate(start_pos);
        }
        result
    }

    /// Writes a borrowed [`CompressedNameRef`] in uncompressed RFC 4034 section 6.2 canonical
    /// form (ASCII lowercase).
    ///
    /// On error, the writer position is restored to its value prior to this call.
    pub fn write_compressed_name_canonical(
        &mut self,
        name: CompressedNameRef<'_>,
    ) -> Result<(), EncodeError> {
        self.check_name_limits_parts(name.uncompressed_wire_len(), name.labels())?;
        self.write_labels_canonical(name.labels())
    }

    /// Writes a borrowed [`CompressedNameRef`] using RFC 1035 section 4.1.4 name compression
    /// backed by `table`.
    ///
    /// On error, the writer position is restored and `table` is not modified.
    pub fn write_compressed_name_compressed(
        &mut self,
        name: CompressedNameRef<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        self.check_name_limits_parts(name.uncompressed_wire_len(), name.labels())?;
        let mut name_buf = [0u8; MAX_NAME_LEN];
        let len = name.write_uncompressed(&mut name_buf)?;
        let Some(slice) = name_buf.get(..len) else {
            return Err(EncodeError::ResourceLimitExceeded {
                limit: "max_name_bytes",
            });
        };
        let name_ref = NameRef::from_wire_uncompressed(slice).map_err(|_| {
            EncodeError::ResourceLimitExceeded {
                limit: "max_name_bytes",
            }
        })?;
        self.write_name_compressed(name_ref, table)
    }

    /// Writes `name` using RFC 1035 section 4.1.4 compression backed by `table`.
    ///
    /// On error, the writer position is restored and `table` is not modified.
    pub fn write_name_compressed(
        &mut self,
        name: NameRef<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        self.check_name_limits(name)?;

        if name.is_root() {
            return self.write_u8(0);
        }

        let start_pos = self.pos;
        let lookup_hop_budget = self.limits.max_compression_hops.checked_sub(1);
        let table_empty = table.is_empty();
        // Fast path: check full-name hit before zero-initializing `pending`.
        let first_hash_count = if !table_empty && let Some(remaining_hops) = lookup_hop_budget {
            let hc = hash_and_count(name);
            if let Some((hash, label_count)) = hc
                && let Some(target_offset) = table.lookup_hashed(
                    self.buf.get(..start_pos).unwrap_or(&[]),
                    start_pos,
                    name,
                    hash,
                    label_count,
                    remaining_hops,
                )
            {
                return self.write_u16_be(0xC000u16 | target_offset);
            }
            hc
        } else {
            None
        };

        // Monotonic writer offsets for a strict prefix of `name`'s suffixes (254 bytes).
        let mut pending: [u16; MAX_LABEL_COUNT] = [0u16; MAX_LABEL_COUNT];
        let mut pending_len = 0usize;
        let mut suffix = name;
        let mut first_label_iter = true;

        let result: Result<(), EncodeError> = (|| {
            while !suffix.is_root() {
                if first_label_iter {
                    first_label_iter = false;
                } else if !table_empty
                    && let Some(remaining_hops) = lookup_hop_budget
                    && let Some(target_offset) = table.lookup(
                        self.buf.get(..start_pos).unwrap_or(&[]),
                        start_pos,
                        suffix,
                        remaining_hops,
                    )
                {
                    let pointer = 0xC000u16 | target_offset;
                    return self.write_u16_be(pointer);
                }

                let Some(first_label) = suffix.labels().next() else {
                    break;
                };
                if self.pos <= MAX_COMPRESSION_OFFSET
                    && let (Some(slot), Ok(writer_off)) =
                        (pending.get_mut(pending_len), u16::try_from(self.pos))
                {
                    *slot = writer_off;
                    pending_len = pending_len.saturating_add(1);
                }
                self.write_u8(first_label.len() as u8)?;
                self.write_bytes(first_label.as_bytes())?;

                match suffix.parent() {
                    Some(parent) => suffix = parent,
                    None => break,
                }
            }
            self.write_u8(0)
        })();

        if result.is_err() {
            self.pos = start_pos;
            return result;
        }

        let mut rec_suffix = name;
        let mut start_idx = 0usize;
        if let Some((hash, label_count)) = first_hash_count
            && let Some(&first_off) = pending.first()
            && pending_len > 0
        {
            table.record_hashed(usize::from(first_off), hash, label_count);
            start_idx = 1;
            match rec_suffix.parent() {
                Some(parent) => rec_suffix = parent,
                None => return Ok(()),
            }
        }
        for &writer_off in pending.iter().take(pending_len).skip(start_idx) {
            table.record(usize::from(writer_off), rec_suffix);
            match rec_suffix.parent() {
                Some(parent) => rec_suffix = parent,
                None => break,
            }
        }
        Ok(())
    }

    fn effective_cap(&self) -> usize {
        self.buf.len().min(self.limits.max_message_bytes)
    }

    fn reserve(&self, len: usize) -> Result<usize, EncodeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(EncodeError::BufferTooSmall {
                required: len,
                available: self.remaining(),
            })?;
        if end > self.buf.len() {
            return Err(EncodeError::BufferTooSmall {
                required: len,
                available: self.buf.len().saturating_sub(self.pos),
            });
        }
        if end > self.limits.max_message_bytes {
            return Err(EncodeError::ResourceLimitExceeded {
                limit: "max_message_bytes",
            });
        }
        Ok(end)
    }

    fn write_labels_canonical<'b>(
        &mut self,
        labels: impl Iterator<Item = LabelRef<'b>>,
    ) -> Result<(), EncodeError> {
        let start_pos = self.pos;
        let result: Result<(), EncodeError> = (|| {
            let mut lower = [0u8; crate::label::MAX_LABEL_LEN];
            for label in labels {
                let bytes = label.as_bytes();
                let len = bytes.len();
                let Some(dst) = lower.get_mut(..len) else {
                    return Err(EncodeError::ResourceLimitExceeded {
                        limit: "max_label_bytes",
                    });
                };
                for (out_byte, &in_byte) in dst.iter_mut().zip(bytes.iter()) {
                    *out_byte = in_byte.to_ascii_lowercase();
                }
                self.write_u8(len as u8)?;
                self.write_bytes(dst)?;
            }
            self.write_u8(0)
        })();
        if result.is_err() {
            self.pos = start_pos;
        }
        result
    }

    fn check_name_limits(&self, name: NameRef<'_>) -> Result<(), EncodeError> {
        self.check_name_limits_parts(name.wire_len(), name.labels())
    }

    fn check_name_limits_parts<'b>(
        &self,
        uncompressed_len: usize,
        labels: impl Iterator<Item = LabelRef<'b>>,
    ) -> Result<(), EncodeError> {
        if let Err(DecodeError::ResourceLimitExceeded { limit }) =
            self.limits.check_name_len(uncompressed_len)
        {
            return Err(EncodeError::ResourceLimitExceeded { limit });
        }
        // Validated `NameRef` and `CompressedNameRef` guarantee every label <= `MAX_LABEL_LEN`.
        if self.limits.max_label_bytes < crate::label::MAX_LABEL_LEN {
            for label in labels {
                if let Err(DecodeError::ResourceLimitExceeded { limit }) =
                    self.limits.check_label_len(label.len())
                {
                    return Err(EncodeError::ResourceLimitExceeded { limit });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::name::Name;
    use crate::wire::cursor::WireCursor;

    #[test]
    fn writes_primitives_and_patches_u16() {
        let mut buf = [0u8; 16];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        writer.write_u16_be(0x1234).unwrap(); // offset 0
        writer.write_u8(0xAA).unwrap(); // offset 2
        writer.write_u32_be(0x0102_0304).unwrap(); // offset 3
        writer.write_bytes(&[0xEE, 0xFF]).unwrap(); // offset 7
        writer.write_u16_be_at(0, 0xABCD).unwrap();
        assert_eq!(writer.position(), 9);
        assert_eq!(writer.remaining(), 7);
        assert_eq!(
            writer.written(),
            &[0xAB, 0xCD, 0xAA, 0x01, 0x02, 0x03, 0x04, 0xEE, 0xFF]
        );

        assert_eq!(
            writer.write_u16_be_at(8, 0),
            Err(EncodeError::BufferTooSmall {
                required: 10,
                available: 9,
            })
        );

        writer.truncate(3);
        assert_eq!(writer.position(), 3);
        assert_eq!(writer.written(), &[0xAB, 0xCD, 0xAA]);
    }

    #[test]
    fn compresses_names_case_insensitively_and_chains_pointers() {
        let mut buf = [0u8; 128];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);

        let n1 = Name::from_presentation("www.Example.COM.").unwrap();
        let n2 = Name::from_presentation("mail.example.com.").unwrap();
        let n3 = Name::from_presentation("sub.MAIL.Example.com.").unwrap();
        let root = Name::root();

        writer
            .write_name_compressed(n1.as_name_ref(), &mut table)
            .unwrap();
        let off2 = writer.position();
        writer
            .write_name_compressed(n2.as_name_ref(), &mut table)
            .unwrap();
        let off3 = writer.position();
        writer
            .write_name_compressed(n3.as_name_ref(), &mut table)
            .unwrap();
        let off_root = writer.position();
        writer
            .write_name_compressed(root.as_name_ref(), &mut table)
            .unwrap();

        assert_eq!(off2, 17); // full \3www\7Example\3COM\0
        assert_eq!(off3, 24); // \4mail + 2-byte ptr
        assert_eq!(off_root, 30); // \3sub + 2-byte ptr
        assert_eq!(writer.position(), 31); // root is 1 byte (never compressed)

        let written = writer.written();
        let mut c1 = WireCursor::with_offset(written, 0, ResourceLimits::DEFAULT).unwrap();
        let mut c2 = WireCursor::with_offset(written, off2, ResourceLimits::DEFAULT).unwrap();
        let mut c3 = WireCursor::with_offset(written, off3, ResourceLimits::DEFAULT).unwrap();
        let mut cr = WireCursor::with_offset(written, off_root, ResourceLimits::DEFAULT).unwrap();

        assert_eq!(c1.read_name().unwrap(), n1);
        assert_eq!(c2.read_name().unwrap(), n2);
        assert_eq!(c3.read_name().unwrap(), n3);
        assert_eq!(cr.read_name().unwrap(), root);
    }

    #[test]
    fn compression_table_ignores_offsets_above_14bit_limit() {
        let mut table = CompressionTable::new();
        let name = Name::from_presentation("high.example.").unwrap();
        table.record(MAX_COMPRESSION_OFFSET + 1, name.as_name_ref());
        let buf = vec![0u8; MAX_COMPRESSION_OFFSET + 16];
        assert_eq!(table.lookup(&buf, buf.len(), name.as_name_ref(), 32), None);
    }

    #[test]
    fn enforces_buffer_and_message_limits_atomically() {
        let name = Name::from_presentation("www.example.com.").unwrap();

        let mut small = [0u8; 6];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut small, ResourceLimits::DEFAULT);
        assert_eq!(
            writer.write_name_compressed(name.as_name_ref(), &mut table),
            Err(EncodeError::BufferTooSmall {
                required: 7,
                available: 1,
            })
        );
        assert_eq!(writer.position(), 0);
        // Table must not contain entries from the aborted write.
        let dummy = [0u8; 32];
        assert_eq!(table.lookup(&dummy, 32, name.as_name_ref(), 32), None);

        let mut large = [0u8; 2048];
        let mut limited = WireWriter::new(&mut large, ResourceLimits::STRICT_UDP);
        limited.write_bytes(&[0u8; 1230]).unwrap();
        assert_eq!(
            limited.write_u32_be(1),
            Err(EncodeError::ResourceLimitExceeded {
                limit: "max_message_bytes",
            })
        );
        assert_eq!(limited.position(), 1230);
    }

    #[test]
    fn respects_compression_hop_budget_on_round_trip() {
        let n1 = Name::from_presentation("www.example.com.").unwrap();
        let n2 = Name::from_presentation("mail.example.com.").unwrap();
        let n3 = Name::from_presentation("sub.mail.example.com.").unwrap();

        // max_compression_hops == 0: never emits a pointer.
        let zero_hops = ResourceLimits {
            max_compression_hops: 0,
            ..ResourceLimits::DEFAULT
        };
        let mut buf0 = [0u8; 128];
        let mut t0 = CompressionTable::new();
        let mut w0 = WireWriter::new(&mut buf0, zero_hops);
        w0.write_name_compressed(n1.as_name_ref(), &mut t0).unwrap();
        let off2_0 = w0.position();
        w0.write_name_compressed(n2.as_name_ref(), &mut t0).unwrap();
        assert_eq!(off2_0, n1.wire_len());
        assert_eq!(w0.position(), n1.wire_len() + n2.wire_len());
        let mut c0 = WireCursor::with_offset(w0.written(), off2_0, zero_hops).unwrap();
        assert_eq!(c0.read_name().unwrap(), n2);

        // max_compression_hops == 1: n3 must NOT chain onto n2's pointer (which would take 2 hops).
        let one_hop = ResourceLimits {
            max_compression_hops: 1,
            ..ResourceLimits::DEFAULT
        };
        let mut buf1 = [0u8; 128];
        let mut t1 = CompressionTable::new();
        let mut w1 = WireWriter::new(&mut buf1, one_hop);
        w1.write_name_compressed(n1.as_name_ref(), &mut t1).unwrap();
        let off2_1 = w1.position();
        w1.write_name_compressed(n2.as_name_ref(), &mut t1).unwrap();
        let off3_1 = w1.position();
        w1.write_name_compressed(n3.as_name_ref(), &mut t1).unwrap();
        // n3 writes \3sub + \4mail + ptr(4) = 11 bytes instead of \3sub + ptr(17) = 6 bytes.
        assert_eq!(off3_1 - off2_1, 7);
        assert_eq!(w1.position() - off3_1, 11);
        let written1 = w1.written();
        assert_eq!(
            WireCursor::with_offset(written1, off2_1, one_hop)
                .unwrap()
                .read_name()
                .unwrap(),
            n2
        );
        assert_eq!(
            WireCursor::with_offset(written1, off3_1, one_hop)
                .unwrap()
                .read_name()
                .unwrap(),
            n3
        );
    }

    #[test]
    fn writer_enforces_exact_0x3fff_vs_0x4000_offset_boundary() {
        let a = Name::from_presentation("a.example.").unwrap(); // 11 bytes
        let ex = Name::from_presentation("example.").unwrap();

        // Write `a.example.` at offset 0x3FFF (exact max): `a.example.` is recorded,
        // while suffix `example.` at 0x4001 is not.
        let mut buf_max = vec![0u8; MAX_COMPRESSION_OFFSET + 64];
        let mut table_max = CompressionTable::new();
        let mut writer_max = WireWriter::new(&mut buf_max, ResourceLimits::DEFAULT);
        writer_max
            .write_bytes(&vec![0u8; MAX_COMPRESSION_OFFSET])
            .unwrap();
        writer_max
            .write_name_compressed(a.as_name_ref(), &mut table_max)
            .unwrap();
        let off_a2 = writer_max.position();
        writer_max
            .write_name_compressed(a.as_name_ref(), &mut table_max)
            .unwrap();
        assert_eq!(writer_max.position() - off_a2, 2); // compressed to ptr(0x3FFF)
        let written_max = writer_max.written();
        assert_eq!(
            table_max.lookup(written_max, written_max.len(), a.as_name_ref(), 4),
            Some(MAX_COMPRESSION_OFFSET as u16)
        );
        assert_eq!(
            table_max.lookup(written_max, written_max.len(), ex.as_name_ref(), 4),
            None
        );

        // Write `a.example.` at offset 0x4000 (1 byte past max): nothing is recorded.
        let mut buf_over = vec![0u8; MAX_COMPRESSION_OFFSET + 64];
        let mut table_over = CompressionTable::new();
        let mut writer_over = WireWriter::new(&mut buf_over, ResourceLimits::DEFAULT);
        writer_over
            .write_bytes(&vec![0u8; MAX_COMPRESSION_OFFSET + 1])
            .unwrap();
        writer_over
            .write_name_compressed(a.as_name_ref(), &mut table_over)
            .unwrap();
        let off_over2 = writer_over.position();
        writer_over
            .write_name_compressed(a.as_name_ref(), &mut table_over)
            .unwrap();
        assert_eq!(writer_over.position() - off_over2, a.wire_len()); // uncompressed
        let written_over = writer_over.written();
        assert_eq!(
            table_over.lookup(written_over, written_over.len(), a.as_name_ref(), 4),
            None
        );
    }

    #[test]
    fn write_name_compressed_buffer_too_small_on_pointer_and_root_terminator() {
        let base = Name::from_presentation("example.com.").unwrap();
        let mail = Name::from_presentation("mail.example.com.").unwrap();
        let www = Name::from_presentation("www.").unwrap();

        // Buffer has room for `base` (13) + `\4mail` (5) + 1 byte of the 2-byte pointer = 19 bytes.
        let mut ptr_buf = [0u8; 19];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut ptr_buf, ResourceLimits::DEFAULT);
        writer
            .write_name_compressed(base.as_name_ref(), &mut table)
            .unwrap();
        let pos_before = writer.position();
        assert_eq!(
            writer.write_name_compressed(mail.as_name_ref(), &mut table),
            Err(EncodeError::BufferTooSmall {
                required: 2,
                available: 1,
            })
        );
        assert_eq!(writer.position(), pos_before);
        let dummy = [0u8; 32];
        assert_eq!(table.lookup(&dummy, 32, mail.as_name_ref(), 4), None);

        // Buffer has room for `\3www` (4 bytes) but lacks the trailing `0x00` byte.
        let mut root_buf = [0u8; 4];
        let mut root_table = CompressionTable::new();
        let mut root_writer = WireWriter::new(&mut root_buf, ResourceLimits::DEFAULT);
        assert_eq!(
            root_writer.write_name_compressed(www.as_name_ref(), &mut root_table),
            Err(EncodeError::BufferTooSmall {
                required: 1,
                available: 0,
            })
        );
        assert_eq!(root_writer.position(), 0);
        assert_eq!(root_table.lookup(&dummy, 32, www.as_name_ref(), 4), None);
    }
}
