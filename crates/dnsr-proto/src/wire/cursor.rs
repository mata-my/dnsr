//! Bounds-checked zero-allocation DNS wire reader.

use crate::error::DecodeError;
use crate::limits::ResourceLimits;
use crate::wire::compression::CompressedNameRef;

/// Zero-allocation cursor over a DNS wire message slice.
///
/// Direct reads are strictly bounded to `[pos, end)`, while the cursor retains the full message
/// slice so backward RFC 1035 compression pointers inside RDATA sub-cursors resolve accurately.
#[derive(Debug, Clone, Copy)]
pub struct WireCursor<'a> {
    msg: &'a [u8],
    pos: usize,
    end: usize,
    min_pointer_offset: usize,
    limits: ResourceLimits,
}

impl<'a> WireCursor<'a> {
    /// Creates a cursor starting at offset `0` after validating `limits.max_message_bytes`.
    pub const fn new(msg: &'a [u8], limits: ResourceLimits) -> Result<Self, DecodeError> {
        if let Err(err) = limits.check_message_len(msg.len()) {
            return Err(err);
        }
        Ok(Self {
            msg,
            pos: 0,
            end: msg.len(),
            min_pointer_offset: 0,
            limits,
        })
    }

    /// Creates a cursor starting at `offset` after validating message length and `offset`.
    pub const fn with_offset(
        msg: &'a [u8],
        offset: usize,
        limits: ResourceLimits,
    ) -> Result<Self, DecodeError> {
        if let Err(err) = limits.check_message_len(msg.len()) {
            return Err(err);
        }
        if offset > msg.len() {
            return Err(DecodeError::UnexpectedEof);
        }
        Ok(Self {
            msg,
            pos: offset,
            end: msg.len(),
            min_pointer_offset: 0,
            limits,
        })
    }

    /// Restricts backward compression pointers to offsets `>= min_offset` (for example `12` to
    /// prevent pointers into the DNS message header).
    #[must_use]
    pub const fn with_min_pointer_offset(mut self, min_offset: usize) -> Self {
        self.min_pointer_offset = min_offset;
        self
    }

    /// Returns the full underlying DNS message slice.
    #[must_use]
    pub const fn buffer(&self) -> &'a [u8] {
        self.msg
    }

    /// Returns the current read offset within `buffer()`.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Returns the exclusive end offset governing direct reads on this cursor.
    #[must_use]
    pub const fn end(&self) -> usize {
        self.end
    }

    /// Returns the number of unread bytes remaining within `[position(), end())`.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }

    /// Returns the active [`ResourceLimits`].
    #[must_use]
    pub const fn limits(&self) -> ResourceLimits {
        self.limits
    }

    /// Reads one unsigned byte and advances the cursor by 1.
    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        let next = self.pos.checked_add(1).ok_or(DecodeError::UnexpectedEof)?;
        if next > self.end {
            return Err(DecodeError::UnexpectedEof);
        }
        let &byte = self.msg.get(self.pos).ok_or(DecodeError::UnexpectedEof)?;
        self.pos = next;
        Ok(byte)
    }

    /// Reads one big-endian `u16` and advances the cursor by 2.
    pub fn read_u16_be(&mut self) -> Result<u16, DecodeError> {
        let slice = self.read_slice(2)?;
        let bytes: [u8; 2] = slice.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
        Ok(u16::from_be_bytes(bytes))
    }

    /// Reads one big-endian `u32` and advances the cursor by 4.
    pub fn read_u32_be(&mut self) -> Result<u32, DecodeError> {
        let slice = self.read_slice(4)?;
        let bytes: [u8; 4] = slice.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
        Ok(u32::from_be_bytes(bytes))
    }

    /// Reads a borrowed slice of `len` bytes and advances the cursor by `len`.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let next = self
            .pos
            .checked_add(len)
            .ok_or(DecodeError::UnexpectedEof)?;
        if next > self.end {
            return Err(DecodeError::UnexpectedEof);
        }
        let slice = self
            .msg
            .get(self.pos..next)
            .ok_or(DecodeError::UnexpectedEof)?;
        self.pos = next;
        Ok(slice)
    }

    /// Advances the cursor by `len` bytes without returning a slice.
    pub fn skip(&mut self, len: usize) -> Result<(), DecodeError> {
        let next = self
            .pos
            .checked_add(len)
            .ok_or(DecodeError::UnexpectedEof)?;
        if next > self.end {
            return Err(DecodeError::UnexpectedEof);
        }
        self.pos = next;
        Ok(())
    }

    /// Reserves a bounded sub-cursor covering the next `len` bytes while advancing `self`.
    ///
    /// The returned cursor retains the full message buffer so backward compression pointers into
    /// earlier sections of the packet still resolve, while direct reads cannot cross `old_pos + len`.
    pub fn sub_cursor(&mut self, len: usize) -> Result<Self, DecodeError> {
        let sub_end = self
            .pos
            .checked_add(len)
            .ok_or(DecodeError::UnexpectedEof)?;
        if sub_end > self.end {
            return Err(DecodeError::UnexpectedEof);
        }
        let sub = Self {
            msg: self.msg,
            pos: self.pos,
            end: sub_end,
            min_pointer_offset: self.min_pointer_offset,
            limits: self.limits,
        };
        self.pos = sub_end;
        Ok(sub)
    }

    /// Parses a possibly compressed DNS name starting at `position()` bounded by `end()`.
    ///
    /// Advances `position()` past the name's initial wire representation (stopping after the first
    /// compression pointer's second byte or the terminating `0x00`).
    pub fn read_name(&mut self) -> Result<CompressedNameRef<'a>, DecodeError> {
        let name = CompressedNameRef::parse_with_min_pointer(
            self.msg,
            self.pos,
            self.end,
            self.min_pointer_offset,
            self.limits,
        )?;
        self.pos = name.wire_end();
        Ok(name)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::name::Name;

    #[test]
    fn reads_integers_slices_and_skips() {
        let buf = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xAA, 0xBB];
        let mut cursor = WireCursor::new(&buf, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(cursor.remaining(), 9);
        assert_eq!(cursor.read_u8().unwrap(), 0x01);
        assert_eq!(cursor.read_u16_be().unwrap(), 0x0203);
        assert_eq!(cursor.read_u32_be().unwrap(), 0x0405_0607);
        assert_eq!(cursor.position(), 7);
        assert_eq!(cursor.read_slice(2).unwrap(), &[0xAA, 0xBB]);
        assert_eq!(cursor.remaining(), 0);
        assert_eq!(cursor.read_u8(), Err(DecodeError::UnexpectedEof));
        assert_eq!(cursor.read_slice(1), Err(DecodeError::UnexpectedEof));
        assert_eq!(cursor.skip(1), Err(DecodeError::UnexpectedEof));
    }

    #[test]
    fn enforces_message_limit_and_offset() {
        let oversized = vec![0u8; ResourceLimits::STRICT_UDP.max_message_bytes + 1];
        assert_eq!(
            WireCursor::new(&oversized, ResourceLimits::STRICT_UDP).err(),
            Some(DecodeError::ResourceLimitExceeded {
                limit: "max_message_bytes",
            })
        );
        let small = [0u8; 4];
        assert_eq!(
            WireCursor::with_offset(&small, 5, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::UnexpectedEof)
        );
        let cursor = WireCursor::with_offset(&small, 4, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn sub_cursor_bounds_rdata_while_resolving_backward_pointers() {
        let mut msg = Vec::new();
        // Offset 0: example.com.
        msg.extend_from_slice(b"\x07example\x03com\x00");
        let rdata_offset = msg.len();
        // RDATA: \3www + ptr(0) = 6 bytes.
        msg.extend_from_slice(b"\x03www\xC0\x00");
        // Trailing byte outside RDATA.
        msg.push(0x99);

        let mut cursor =
            WireCursor::with_offset(&msg, rdata_offset, ResourceLimits::DEFAULT).unwrap();
        let mut rdata = cursor.sub_cursor(6).unwrap();
        assert_eq!(cursor.position(), rdata_offset + 6);
        assert_eq!(rdata.end(), rdata_offset + 6);

        let name = rdata.read_name().unwrap();
        assert_eq!(name, Name::from_presentation("www.example.com.").unwrap());
        assert_eq!(rdata.remaining(), 0);
        assert_eq!(rdata.read_u8(), Err(DecodeError::UnexpectedEof));
        // Outer cursor continues right after RDATA.
        assert_eq!(cursor.read_u8().unwrap(), 0x99);

        // Name whose initial wire bytes cross sub_cursor boundary must fail.
        let mut trunc_cursor =
            WireCursor::with_offset(&msg, rdata_offset, ResourceLimits::DEFAULT).unwrap();
        let mut trunc_rdata = trunc_cursor.sub_cursor(5).unwrap();
        assert_eq!(trunc_rdata.read_name(), Err(DecodeError::UnexpectedEof));
    }
}
