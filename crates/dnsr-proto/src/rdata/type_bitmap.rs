//! DNSSEC `NSEC` and `NSEC3` type bit maps (RFC 4034 section 4.1.2, RFC 5155 section 3.1.2).
//!
//! [`TypeBitmapRef`] and [`TypeBitmapIter`] are pure `core` (`no_std`, zero heap allocations).

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::rdata::types::encode_atomic;
use crate::wire::encode::WireWriter;

/// Maximum valid octet length of a single RFC 4034 type bitmap block.
const MAX_BLOCK_LEN: u8 = 32;

/// Borrowed, eagerly validated DNSSEC type bit map (pure `core`, zero heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TypeBitmapRef<'a>(&'a [u8]);

impl<'a> TypeBitmapRef<'a> {
    /// Validates a non-empty `NSEC` type bit map (RFC 4034 section 4.1.2).
    pub fn parse_nsec(raw: &'a [u8]) -> Result<Self, DecodeError> {
        parse_bitmap(raw, false)
    }

    /// Validates an `NSEC3` type bit map, permitting empty bit maps for empty non-terminals
    /// (RFC 5155 section 3.1.2).
    pub fn parse_nsec3(raw: &'a [u8]) -> Result<Self, DecodeError> {
        parse_bitmap(raw, true)
    }

    /// Returns the raw validated wire bytes of the type bit map.
    #[must_use]
    pub const fn as_wire(&self) -> &'a [u8] {
        self.0
    }

    /// Returns `true` when the bit map contains zero type blocks (possible only for `NSEC3`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns `true` when `rtype` is present in this type bit map.
    #[must_use]
    pub fn contains(&self, rtype: RecordType) -> bool {
        let code = rtype.to_u16();
        let target_window = (code >> 8) as u8;
        let low = usize::from((code & 0x00FF) as u8);
        let byte_idx = low / 8;
        let mask = 0x80u8 >> (low % 8);

        let mut offset = 0usize;
        while offset < self.0.len() {
            let Some(&window) = self.0.get(offset) else {
                return false;
            };
            let Some(&block_len) = self.0.get(offset.saturating_add(1)) else {
                return false;
            };
            let start = offset.saturating_add(2);
            let end = start.saturating_add(usize::from(block_len));
            if window == target_window {
                let Some(bitmap) = self.0.get(start..end) else {
                    return false;
                };
                return bitmap
                    .get(byte_idx)
                    .is_some_and(|&octet| (octet & mask) != 0);
            }
            if window > target_window {
                return false;
            }
            offset = end;
        }
        false
    }

    /// Returns a bounded, zero-allocation iterator yielding [`RecordType`] values in strictly
    /// ascending numeric order.
    #[must_use]
    pub const fn iter(&self) -> TypeBitmapIter<'a> {
        TypeBitmapIter {
            wire: self.0,
            next_block: 0,
            window: 0,
            bitmap: &[],
            byte_idx: 0,
            bit_idx: 0,
        }
    }

    /// Writes the raw type bit map wire bytes atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, Some(self.0.len()), |w, _| {
            w.write_bytes(self.0)
        })
        .map(|_| ())
    }

    /// Copies the validated wire bytes into an owned [`TypeBitmap`].
    #[must_use]
    pub fn to_owned_bitmap(&self) -> TypeBitmap {
        TypeBitmap(Box::from(self.0))
    }
}

impl PartialEq<TypeBitmap> for TypeBitmapRef<'_> {
    fn eq(&self, other: &TypeBitmap) -> bool {
        self.0 == &*other.0
    }
}

impl PartialEq<TypeBitmapRef<'_>> for TypeBitmap {
    fn eq(&self, other: &TypeBitmapRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Bounded zero-allocation iterator over set [`RecordType`] bits in a [`TypeBitmapRef`].
#[derive(Debug, Clone)]
pub struct TypeBitmapIter<'a> {
    wire: &'a [u8],
    next_block: usize,
    window: u8,
    bitmap: &'a [u8],
    byte_idx: usize,
    bit_idx: u8,
}

impl<'a> Iterator for TypeBitmapIter<'a> {
    type Item = RecordType;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Some(&octet) = self.bitmap.get(self.byte_idx) else {
                let &window = self.wire.get(self.next_block)?;
                let len_pos = self.next_block.checked_add(1)?;
                let &block_len = self.wire.get(len_pos)?;
                let start = len_pos.checked_add(1)?;
                let end = start.checked_add(usize::from(block_len))?;
                let slice = self.wire.get(start..end)?;
                self.next_block = end;
                self.window = window;
                self.bitmap = slice;
                self.byte_idx = 0;
                self.bit_idx = 0;
                continue;
            };

            let bit = self.bit_idx;
            let cur_byte = self.byte_idx;
            if bit >= 7 {
                self.bit_idx = 0;
                self.byte_idx = self.byte_idx.saturating_add(1);
            } else {
                self.bit_idx = bit.saturating_add(1);
            }

            if (octet & (0x80u8 >> bit)) != 0 {
                let low = (cur_byte.saturating_mul(8)).saturating_add(usize::from(bit));
                let code = (u16::from(self.window) << 8) | (low as u16);
                return Some(RecordType::from_u16(code));
            }
        }
    }
}

/// Owned, validated DNSSEC type bit map backed by a single boxed byte slice.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypeBitmap(Box<[u8]>);

impl TypeBitmap {
    /// Validates non-empty `NSEC` type bit map wire bytes into an owned `TypeBitmap`.
    pub fn from_wire_nsec(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(TypeBitmapRef::parse_nsec(bytes)?.to_owned_bitmap())
    }

    /// Validates `NSEC3` type bit map wire bytes (allowing empty) into an owned `TypeBitmap`.
    pub fn from_wire_nsec3(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(TypeBitmapRef::parse_nsec3(bytes)?.to_owned_bitmap())
    }

    /// Borrows this value as a [`TypeBitmapRef`].
    #[must_use]
    pub fn as_ref_bitmap(&self) -> TypeBitmapRef<'_> {
        TypeBitmapRef(&self.0)
    }

    /// Returns the raw validated wire bytes.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    /// Returns `true` when the bit map contains zero type blocks.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns `true` when `rtype` is present in this type bit map.
    #[must_use]
    pub fn contains(&self, rtype: RecordType) -> bool {
        self.as_ref_bitmap().contains(rtype)
    }

    /// Returns an iterator yielding set [`RecordType`] values in ascending numeric order.
    #[must_use]
    pub fn iter(&self) -> TypeBitmapIter<'_> {
        self.as_ref_bitmap().iter()
    }

    /// Writes the raw type bit map wire bytes atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_bitmap().encode(writer)
    }
}

fn parse_bitmap(raw: &[u8], allow_empty: bool) -> Result<TypeBitmapRef<'_>, DecodeError> {
    if raw.is_empty() {
        if allow_empty {
            return Ok(TypeBitmapRef(raw));
        }
        return Err(DecodeError::InvalidTypeBitmap {
            reason: "empty NSEC type bitmap",
        });
    }

    let mut offset = 0usize;
    let mut prev_window: Option<u8> = None;

    while offset < raw.len() {
        let &window = raw.get(offset).ok_or(DecodeError::UnexpectedEof)?;
        let len_pos = offset.checked_add(1).ok_or(DecodeError::UnexpectedEof)?;
        let &block_len = raw.get(len_pos).ok_or(DecodeError::UnexpectedEof)?;

        if let Some(prev) = prev_window
            && window <= prev
        {
            return Err(DecodeError::InvalidTypeBitmap {
                reason: "window numbers must be strictly increasing",
            });
        }
        if block_len == 0 {
            return Err(DecodeError::InvalidTypeBitmap {
                reason: "zero-length bitmap block",
            });
        }
        if block_len > MAX_BLOCK_LEN {
            return Err(DecodeError::InvalidTypeBitmap {
                reason: "bitmap block length exceeds 32 bytes",
            });
        }

        let start = len_pos.checked_add(1).ok_or(DecodeError::UnexpectedEof)?;
        let end = start
            .checked_add(usize::from(block_len))
            .ok_or(DecodeError::UnexpectedEof)?;
        let bitmap = raw.get(start..end).ok_or(DecodeError::UnexpectedEof)?;
        if bitmap.last().copied() == Some(0) {
            return Err(DecodeError::InvalidTypeBitmap {
                reason: "bitmap block contains trailing zero octet",
            });
        }

        prev_window = Some(window);
        offset = end;
    }

    Ok(TypeBitmapRef(raw))
}
