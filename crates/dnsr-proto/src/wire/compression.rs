//! RFC 1035 section 4.1.4 name compression parsing, iteration, and encoding table.
//!
//! All types in this module are `no_std`-compatible and perform zero heap allocations except
//! [`CompressedNameRef::to_owned_name`].

use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use crate::error::{DecodeError, EncodeError};
use crate::label::{LabelRef, MAX_LABEL_LEN, write_presentation_label};
use crate::limits::ResourceLimits;
use crate::name::{MAX_LABEL_COUNT, MAX_NAME_LEN, Name, NameRef};

/// Maximum valid 14-bit RFC 1035 section 4.1.4 compression pointer offset (`0x3FFF`).
pub const MAX_COMPRESSION_OFFSET: usize = 0x3FFF;

/// Tag mask for RFC 1035 label type bits.
const LABEL_TAG_MASK: u8 = 0xC0;

/// Bit pattern identifying a 14-bit compression pointer.
const COMPRESSION_POINTER_TAG: u8 = 0xC0;

/// Fixed capacity of the stack-allocated compression suffix table (power of two).
const TABLE_CAPACITY: usize = 128;

/// Maximum linear probe distance inside [`CompressionTable`].
const TABLE_MAX_PROBE: usize = 8;

/// Decodes a 14-bit compression pointer target from `msg` starting at `pos`.
///
/// Assumes `first_byte` has `LABEL_TAG_MASK == COMPRESSION_POINTER_TAG`.
fn decode_pointer(
    msg: &[u8],
    pos: usize,
    limit_end: usize,
    first_byte: u8,
) -> Result<u16, DecodeError> {
    let second_pos = pos.checked_add(1).ok_or(DecodeError::UnexpectedEof)?;
    if second_pos >= limit_end {
        return Err(DecodeError::UnexpectedEof);
    }
    let &second_byte = msg.get(second_pos).ok_or(DecodeError::UnexpectedEof)?;
    let high = u16::from(first_byte & !LABEL_TAG_MASK) << 8;
    let low = u16::from(second_byte);
    Ok(high | low)
}

/// Borrowed, eagerly validated DNS domain name inside a wire message (with optional compression).
///
/// Guarantees established at construction:
/// - Initial wire bytes (up to and including the first pointer's second byte or terminating `0x00`)
///   lie strictly inside `[start, end)`.
/// - Every followed pointer jumps strictly backward (`target < current_pos` and `< jump_ceiling`),
///   eliminating cycles structurally and preventing overlapping-label loops.
/// - Every label satisfies both RFC 1035 (`1..=63`) and `limits.max_label_bytes`.
/// - Expanded uncompressed wire length satisfies both RFC 1035 (`1..=255`) and
///   `limits.max_name_bytes`.
/// - Compression hop count satisfies `limits.max_compression_hops`.
///
/// Constructing or inspecting a `CompressedNameRef` performs zero heap allocations.
#[derive(Clone, Copy)]
pub struct CompressedNameRef<'a> {
    msg: &'a [u8],
    start: usize,
    wire_end: usize,
    uncompressed_len: u8,
    label_count: u8,
    max_hops: usize,
}

impl<'a> CompressedNameRef<'a> {
    /// Parses and validates a possibly compressed DNS name starting at `start` in `msg`.
    ///
    /// Initial wire bytes of the name must not exceed `end`, while backward compression pointers
    /// may resolve into earlier offsets of `msg` (`< start`).
    pub fn parse(
        msg: &'a [u8],
        start: usize,
        end: usize,
        limits: ResourceLimits,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_min_pointer(msg, start, end, 0, limits)
    }

    /// Like [`Self::parse`], additionally rejecting any compression pointer targeting an offset
    /// strictly below `min_ptr_offset` (set to `HEADER_LEN` when decoding DNS wire messages).
    pub fn parse_with_min_pointer(
        msg: &'a [u8],
        start: usize,
        end: usize,
        min_ptr_offset: usize,
        limits: ResourceLimits,
    ) -> Result<Self, DecodeError> {
        limits.check_message_len(msg.len())?;
        if start > end || end > msg.len() {
            return Err(DecodeError::UnexpectedEof);
        }

        let mut pos = start;
        let mut wire_end = start;
        let mut jumped = false;
        let mut jump_ceiling = end;
        let mut hops = 0usize;
        let mut label_count = 0usize;
        let mut uncompressed_len = 0usize;

        loop {
            let active_end = if jumped { jump_ceiling } else { end };
            if pos >= active_end {
                return Err(if jumped {
                    DecodeError::CompressionLoop
                } else {
                    DecodeError::UnexpectedEof
                });
            }
            let &tag = msg.get(pos).ok_or(DecodeError::UnexpectedEof)?;

            if tag == 0 {
                let total_len =
                    uncompressed_len
                        .checked_add(1)
                        .ok_or(DecodeError::NameTooLong {
                            len: MAX_NAME_LEN + 1,
                        })?;
                if total_len > MAX_NAME_LEN {
                    return Err(DecodeError::NameTooLong { len: total_len });
                }
                limits.check_name_len(total_len)?;
                if !jumped {
                    wire_end = pos.checked_add(1).ok_or(DecodeError::UnexpectedEof)?;
                }
                return Ok(Self {
                    msg,
                    start,
                    wire_end,
                    uncompressed_len: total_len as u8,
                    label_count: label_count as u8,
                    max_hops: limits.max_compression_hops,
                });
            }

            let tag_bits = tag & LABEL_TAG_MASK;
            if tag_bits == COMPRESSION_POINTER_TAG {
                let target = decode_pointer(msg, pos, active_end, tag).map_err(|err| {
                    if jumped {
                        DecodeError::CompressionLoop
                    } else {
                        err
                    }
                })?;
                let target_usize = usize::from(target);

                if !jumped {
                    wire_end = pos.checked_add(2).ok_or(DecodeError::UnexpectedEof)?;
                    jumped = true;
                }

                if target_usize >= msg.len() || target_usize < min_ptr_offset {
                    return Err(DecodeError::InvalidCompressionPointer { offset: target });
                }
                if target_usize == pos {
                    return Err(DecodeError::CompressionLoop);
                }
                if target_usize > pos {
                    return Err(DecodeError::ForwardCompressionPointer { from: pos, target });
                }

                hops = hops
                    .checked_add(1)
                    .ok_or(DecodeError::ResourceLimitExceeded {
                        limit: "max_compression_hops",
                    })?;
                limits.check_compression_hops(hops)?;

                jump_ceiling = pos;
                pos = target_usize;
                continue;
            }

            if tag_bits != 0 {
                return Err(DecodeError::InvalidLabelTag { tag });
            }

            let label_len = usize::from(tag);
            if label_len > MAX_LABEL_LEN {
                return Err(DecodeError::LabelTooLong { len: label_len });
            }
            limits.check_label_len(label_len)?;

            let label_start = pos.checked_add(1).ok_or(DecodeError::UnexpectedEof)?;
            let label_end = label_start
                .checked_add(label_len)
                .ok_or(DecodeError::UnexpectedEof)?;
            if label_end > active_end {
                return Err(if jumped {
                    DecodeError::CompressionLoop
                } else {
                    DecodeError::UnexpectedEof
                });
            }
            if msg.get(label_start..label_end).is_none() {
                return Err(DecodeError::UnexpectedEof);
            }

            label_count = label_count.checked_add(1).ok_or(DecodeError::NameTooLong {
                len: MAX_NAME_LEN + 1,
            })?;
            if label_count > MAX_LABEL_COUNT {
                return Err(DecodeError::NameTooLong {
                    len: MAX_NAME_LEN + 1,
                });
            }

            // Account for label length octet + label octets, plus room for trailing root octet.
            uncompressed_len = uncompressed_len
                .checked_add(1)
                .and_then(|v| v.checked_add(label_len))
                .ok_or(DecodeError::NameTooLong {
                    len: MAX_NAME_LEN + 1,
                })?;
            let projected_total =
                uncompressed_len
                    .checked_add(1)
                    .ok_or(DecodeError::NameTooLong {
                        len: MAX_NAME_LEN + 1,
                    })?;
            if projected_total > MAX_NAME_LEN {
                return Err(DecodeError::NameTooLong {
                    len: projected_total,
                });
            }
            limits.check_name_len(projected_total)?;

            pos = label_end;
        }
    }

    /// Parses and validates a possibly compressed DNS name starting at `start` up to `msg.len()`.
    pub fn parse_in_message(
        msg: &'a [u8],
        start: usize,
        limits: ResourceLimits,
    ) -> Result<Self, DecodeError> {
        Self::parse(msg, start, msg.len(), limits)
    }

    /// Returns the starting byte offset of this name within the message buffer.
    #[must_use]
    pub const fn wire_start(&self) -> usize {
        self.start
    }

    /// Returns the exclusive ending byte offset of this name's initial wire representation.
    #[must_use]
    pub const fn wire_end(&self) -> usize {
        self.wire_end
    }

    /// Returns the number of bytes occupied directly at `wire_start()` (before any jumped target).
    #[must_use]
    pub const fn wire_len_in_message(&self) -> usize {
        self.wire_end.saturating_sub(self.start)
    }

    /// Returns the total uncompressed wire length in octets (`1..=255`).
    #[must_use]
    pub const fn uncompressed_wire_len(&self) -> usize {
        self.uncompressed_len as usize
    }

    /// Returns the number of non-root labels (`0` for `.`).
    #[must_use]
    pub const fn label_count(&self) -> usize {
        self.label_count as usize
    }

    /// Returns `true` when this name is the DNS root domain (`.`).
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.label_count == 0
    }

    /// Returns a bounded, zero-allocation iterator over non-root labels from leftmost to rightmost.
    #[must_use]
    pub const fn labels(&self) -> CompressionLabelIter<'a> {
        CompressionLabelIter {
            msg: self.msg,
            pos: self.start,
            jump_ceiling: self.wire_end,
            hops_left: self.max_hops,
            labels_left: self.label_count,
            done: self.label_count == 0,
        }
    }

    /// Writes the uncompressed RFC 1035 wire representation (ending with `0x00`) into `out`.
    ///
    /// Returns the number of bytes written (`self.uncompressed_wire_len()`).
    pub fn write_uncompressed(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let required = self.uncompressed_wire_len();
        if out.len() < required {
            return Err(EncodeError::BufferTooSmall {
                required,
                available: out.len(),
            });
        }

        let mut offset = 0usize;
        for label in self.labels() {
            let bytes = label.as_bytes();
            let Some(len_slot) = out.get_mut(offset) else {
                return Err(EncodeError::BufferTooSmall {
                    required,
                    available: out.len(),
                });
            };
            *len_slot = bytes.len() as u8;
            offset = offset.saturating_add(1);
            let end = offset.saturating_add(bytes.len());
            let Some(dst) = out.get_mut(offset..end) else {
                return Err(EncodeError::BufferTooSmall {
                    required,
                    available: out.len(),
                });
            };
            dst.copy_from_slice(bytes);
            offset = end;
        }

        let Some(root_slot) = out.get_mut(offset) else {
            return Err(EncodeError::BufferTooSmall {
                required,
                available: out.len(),
            });
        };
        *root_slot = 0;
        Ok(offset.saturating_add(1))
    }

    /// Expands this name into an owned, uncompressed [`Name`].
    #[must_use]
    pub fn to_owned_name(&self) -> Name {
        let mut wire = Vec::with_capacity(self.uncompressed_wire_len());
        for label in self.labels() {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        Name::from_validated_wire(wire)
    }

    /// Compares two compressed names in RFC 4034 section 6.1 canonical order.
    #[must_use]
    pub fn cmp_canonical(&self, other: &Self) -> Ordering {
        let (left_labels, left_count) = self.collect_labels();
        let (right_labels, right_count) = other.collect_labels();
        cmp_label_slices(&left_labels, left_count, &right_labels, right_count)
    }

    /// Checks ASCII case-insensitive equality against an uncompressed [`NameRef`].
    #[must_use]
    pub fn eq_name_ref(&self, other: NameRef<'_>) -> bool {
        if self.uncompressed_wire_len() != other.wire_len() {
            return false;
        }
        eq_label_iters(self.labels(), other.labels())
    }

    fn collect_labels(&self) -> ([Option<LabelRef<'a>>; MAX_LABEL_COUNT], usize) {
        let mut labels = [None; MAX_LABEL_COUNT];
        let mut count = 0usize;
        for label in self.labels() {
            if let Some(slot) = labels.get_mut(count) {
                *slot = Some(label);
                count = count.saturating_add(1);
            } else {
                break;
            }
        }
        (labels, count)
    }
}

fn eq_label_iters<'a, 'b>(
    mut left: impl Iterator<Item = LabelRef<'a>>,
    mut right: impl Iterator<Item = LabelRef<'b>>,
) -> bool {
    loop {
        match (left.next(), right.next()) {
            (Some(a), Some(b)) => {
                if a != b {
                    return false;
                }
            }
            (None, None) => return true,
            _ => return false,
        }
    }
}

fn cmp_label_slices(
    left: &[Option<LabelRef<'_>>; MAX_LABEL_COUNT],
    left_count: usize,
    right: &[Option<LabelRef<'_>>; MAX_LABEL_COUNT],
    right_count: usize,
) -> Ordering {
    let shared = left_count.min(right_count);
    for i in 1..=shared {
        let l_idx = left_count.saturating_sub(i);
        let r_idx = right_count.saturating_sub(i);
        if let (Some(Some(l_lbl)), Some(Some(r_lbl))) = (left.get(l_idx), right.get(r_idx)) {
            match l_lbl.cmp(r_lbl) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            }
        }
    }
    left_count.cmp(&right_count)
}

impl PartialEq for CompressedNameRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        if self.uncompressed_len != other.uncompressed_len || self.label_count != other.label_count
        {
            return false;
        }
        eq_label_iters(self.labels(), other.labels())
    }
}

impl Eq for CompressedNameRef<'_> {}

impl PartialEq<NameRef<'_>> for CompressedNameRef<'_> {
    fn eq(&self, other: &NameRef<'_>) -> bool {
        self.eq_name_ref(*other)
    }
}

impl PartialEq<CompressedNameRef<'_>> for NameRef<'_> {
    fn eq(&self, other: &CompressedNameRef<'_>) -> bool {
        other.eq_name_ref(*self)
    }
}

impl PartialEq<Name> for CompressedNameRef<'_> {
    fn eq(&self, other: &Name) -> bool {
        self.eq_name_ref(other.as_name_ref())
    }
}

impl PartialEq<CompressedNameRef<'_>> for Name {
    fn eq(&self, other: &CompressedNameRef<'_>) -> bool {
        other.eq_name_ref(self.as_name_ref())
    }
}

impl Hash for CompressedNameRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for label in self.labels() {
            label.hash(state);
        }
        state.write_u8(0);
    }
}

impl Ord for CompressedNameRef<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_canonical(other)
    }
}

impl PartialOrd for CompressedNameRef<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for CompressedNameRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            write_presentation_label(label.as_bytes(), f)?;
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for CompressedNameRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompressedNameRef")
            .field("name", &format_args!("{self}"))
            .field("start", &self.start)
            .field("wire_end", &self.wire_end)
            .field("uncompressed_len", &self.uncompressed_len)
            .finish()
    }
}

/// Bounded zero-allocation iterator over the non-root labels of a [`CompressedNameRef`].
#[derive(Debug, Clone)]
pub struct CompressionLabelIter<'a> {
    msg: &'a [u8],
    pos: usize,
    jump_ceiling: usize,
    hops_left: usize,
    labels_left: u8,
    done: bool,
}

impl<'a> Iterator for CompressionLabelIter<'a> {
    type Item = LabelRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.labels_left == 0 {
            self.done = true;
            return None;
        }

        loop {
            if self.pos >= self.jump_ceiling {
                self.done = true;
                return None;
            }
            let &tag = self.msg.get(self.pos)?;
            if tag == 0 {
                self.done = true;
                return None;
            }
            let tag_bits = tag & LABEL_TAG_MASK;
            if tag_bits == COMPRESSION_POINTER_TAG {
                if self.hops_left == 0 {
                    self.done = true;
                    return None;
                }
                let Ok(target) = decode_pointer(self.msg, self.pos, self.jump_ceiling, tag) else {
                    self.done = true;
                    return None;
                };
                let target_usize = usize::from(target);
                if target_usize >= self.pos || target_usize >= self.jump_ceiling {
                    self.done = true;
                    return None;
                }
                self.hops_left = self.hops_left.saturating_sub(1);
                self.jump_ceiling = self.pos;
                self.pos = target_usize;
                continue;
            }
            if tag_bits != 0 {
                self.done = true;
                return None;
            }

            let label_len = usize::from(tag);
            let label_start = self.pos.checked_add(1)?;
            let label_end = label_start.checked_add(label_len)?;
            if label_end > self.jump_ceiling {
                self.done = true;
                return None;
            }
            let bytes = self.msg.get(label_start..label_end)?;
            let label = LabelRef::from_bytes(bytes).ok()?;
            self.pos = label_end;
            self.labels_left = self.labels_left.saturating_sub(1);
            if self.labels_left == 0 {
                self.done = true;
            }
            return Some(label);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CompressionEntry {
    hash: u32,
    offset: u16,
    label_count: u8,
    occupied: bool,
}

impl CompressionEntry {
    const EMPTY: Self = Self {
        hash: 0,
        offset: 0,
        label_count: 0,
        occupied: false,
    };
}

/// Fixed-capacity stack table recording domain suffix offsets for RFC 1035 name compression.
///
/// Zero heap allocations. Stores only offsets `<= MAX_COMPRESSION_OFFSET` (`0x3FFF`) and always
/// checks exact ASCII case-insensitive wire suffix equality before returning a pointer target.
#[derive(Debug, Clone)]
pub struct CompressionTable {
    entries: [CompressionEntry; TABLE_CAPACITY],
    count: u16,
}

impl CompressionTable {
    /// Creates an empty compression table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [CompressionEntry::EMPTY; TABLE_CAPACITY],
            count: 0,
        }
    }

    /// Returns `true` when zero suffix offsets have been recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Clears all recorded suffix offsets.
    pub fn clear(&mut self) {
        self.entries = [CompressionEntry::EMPTY; TABLE_CAPACITY];
        self.count = 0;
    }

    /// Looks up a previously written occurrence of `suffix` inside `buf[..current_pos]`.
    ///
    /// Returns a 14-bit offset `<= MAX_COMPRESSION_OFFSET` when an exact ASCII case-insensitive
    /// suffix match exists.
    #[must_use]
    pub fn lookup(
        &self,
        buf: &[u8],
        current_pos: usize,
        suffix: NameRef<'_>,
        max_hops: usize,
    ) -> Option<u16> {
        if self.count == 0 || suffix.is_root() {
            return None;
        }
        let (hash, label_count) = hash_and_count(suffix)?;
        self.lookup_hashed(buf, current_pos, suffix, hash, label_count, max_hops)
    }

    /// Looks up a previously written occurrence of `suffix` using a precomputed `(hash, label_count)`.
    #[must_use]
    pub(crate) fn lookup_hashed(
        &self,
        buf: &[u8],
        current_pos: usize,
        suffix: NameRef<'_>,
        hash: u32,
        label_count: u8,
        max_hops: usize,
    ) -> Option<u16> {
        if self.count == 0 || label_count == 0 {
            return None;
        }
        let mask = TABLE_CAPACITY - 1;
        let base = (hash as usize) & mask;

        for probe in 0..TABLE_MAX_PROBE {
            let idx = (base.wrapping_add(probe)) & mask;
            let entry = self.entries.get(idx)?;
            if !entry.occupied {
                return None;
            }
            if entry.hash != hash || entry.label_count != label_count {
                continue;
            }
            let cand = usize::from(entry.offset);
            if cand >= current_pos || cand > MAX_COMPRESSION_OFFSET {
                continue;
            }
            if suffix_matches_wire(buf, cand, current_pos, suffix, max_hops) {
                return Some(entry.offset);
            }
        }
        None
    }

    /// Records the wire `offset` of `suffix` if `offset <= MAX_COMPRESSION_OFFSET`.
    ///
    /// Silently ignores offsets above `0x3FFF`, the root domain, or full probe windows (because
    /// name compression is optional in RFC 1035).
    pub fn record(&mut self, offset: usize, suffix: NameRef<'_>) {
        if suffix.is_root() || offset > MAX_COMPRESSION_OFFSET {
            return;
        }
        let Some((hash, label_count)) = hash_and_count(suffix) else {
            return;
        };
        self.record_hashed(offset, hash, label_count);
    }

    /// Records the wire `offset` using a precomputed `(hash, label_count)`.
    pub(crate) fn record_hashed(&mut self, offset: usize, hash: u32, label_count: u8) {
        if label_count == 0 || offset > MAX_COMPRESSION_OFFSET {
            return;
        }
        let Ok(offset_u16) = u16::try_from(offset) else {
            return;
        };
        let mask = TABLE_CAPACITY - 1;
        let base = (hash as usize) & mask;

        for probe in 0..TABLE_MAX_PROBE {
            let idx = (base.wrapping_add(probe)) & mask;
            let Some(slot) = self.entries.get_mut(idx) else {
                return;
            };
            if !slot.occupied {
                *slot = CompressionEntry {
                    hash,
                    offset: offset_u16,
                    label_count,
                    occupied: true,
                };
                self.count = self.count.saturating_add(1);
                return;
            }
            if slot.offset == offset_u16 {
                return;
            }
        }
    }
}

impl Default for CompressionTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Computes an FNV-1a 32-bit hash (ASCII-lowercased) and non-root label count in a single pass.
pub(crate) fn hash_and_count(name: NameRef<'_>) -> Option<(u32, u8)> {
    let mut hash: u32 = 0x811c_9dc5;
    let mut count = 0usize;
    for label in name.labels() {
        count = count.saturating_add(1);
        hash ^= u32::from(label.len() as u8);
        hash = hash.wrapping_mul(0x0100_0193);
        for &byte in label.as_bytes() {
            hash ^= u32::from(byte.to_ascii_lowercase());
            hash = hash.wrapping_mul(0x0100_0193);
        }
    }
    let count_u8 = u8::try_from(count).ok()?;
    Some((hash, count_u8))
}

/// Verifies that the wire name starting at `candidate` in `buf[..current_pos]` matches `target`
/// label-for-label under ASCII case-insensitive comparison.
fn suffix_matches_wire(
    buf: &[u8],
    candidate: usize,
    current_pos: usize,
    target: NameRef<'_>,
    max_hops: usize,
) -> bool {
    let mut pos = candidate;
    let mut jump_ceiling = current_pos.min(buf.len());
    let mut hops_left = max_hops;
    let mut target_labels = target.labels();

    loop {
        if pos >= jump_ceiling {
            return false;
        }
        let Some(&tag) = buf.get(pos) else {
            return false;
        };

        if tag == 0 {
            return target_labels.next().is_none();
        }

        let tag_bits = tag & LABEL_TAG_MASK;
        if tag_bits == COMPRESSION_POINTER_TAG {
            if hops_left == 0 {
                return false;
            }
            let Ok(next_target) = decode_pointer(buf, pos, jump_ceiling, tag) else {
                return false;
            };
            let next_usize = usize::from(next_target);
            if next_usize >= pos || next_usize >= jump_ceiling {
                return false;
            }
            hops_left = hops_left.saturating_sub(1);
            jump_ceiling = pos;
            pos = next_usize;
            continue;
        }

        if tag_bits != 0 {
            return false;
        }

        let Some(expected_label) = target_labels.next() else {
            return false;
        };
        let label_len = usize::from(tag);
        if label_len != expected_label.len() {
            return false;
        }
        let Some(label_start) = pos.checked_add(1) else {
            return false;
        };
        let Some(label_end) = label_start.checked_add(label_len) else {
            return false;
        };
        if label_end > jump_ceiling {
            return false;
        }
        let Some(wire_label) = buf.get(label_start..label_end) else {
            return false;
        };
        if !wire_label.eq_ignore_ascii_case(expected_label.as_bytes()) {
            return false;
        }
        pos = label_end;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    struct FnvHasher(u64);

    impl FnvHasher {
        const fn new() -> Self {
            Self(0xcbf2_9ce4_8422_2325)
        }
    }

    impl Hasher for FnvHasher {
        fn finish(&self) -> u64 {
            self.0
        }

        fn write(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.0 ^= u64::from(b);
                self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }

    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = FnvHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn parses_root_and_uncompressed_name() {
        let msg = [0x00];
        let root = CompressedNameRef::parse_in_message(&msg, 0, ResourceLimits::DEFAULT).unwrap();
        assert!(root.is_root());
        assert_eq!(root.label_count(), 0);
        assert_eq!(root.wire_len_in_message(), 1);
        assert_eq!(root.uncompressed_wire_len(), 1);
        assert_eq!(format!("{root}"), ".");
        assert_eq!(root, NameRef::root());
        assert_eq!(hash_of(&root), hash_of(&NameRef::root()));

        let wire = b"\x03www\x07example\x03com\x00";
        let name = CompressedNameRef::parse_in_message(wire, 0, ResourceLimits::DEFAULT).unwrap();
        let owned = Name::from_presentation("WWW.Example.COM.").unwrap();
        assert_eq!(name.wire_len_in_message(), wire.len());
        assert_eq!(name.uncompressed_wire_len(), wire.len());
        assert_eq!(name.label_count(), 3);
        assert_eq!(name, owned);
        assert_eq!(owned, name);
        assert_eq!(name, owned.as_name_ref());
        assert_eq!(owned.as_name_ref(), name);
        assert_eq!(hash_of(&name), hash_of(&owned));
        assert_eq!(hash_of(&name), hash_of(&owned.as_name_ref()));
    }

    #[test]
    fn parses_single_and_chained_compression_pointers() {
        // 0..17: \3www\7example\3com\0 (example.com. starts at 4, com. starts at 12)
        // 17..24: \4mail + ptr(4)
        // 24..30: \3sub + ptr(17)
        let mut msg = Vec::new();
        msg.extend_from_slice(b"\x03www\x07example\x03com\x00");
        msg.extend_from_slice(b"\x04mail\xC0\x04");
        msg.extend_from_slice(b"\x03sub\xC0\x11");

        let mail = CompressedNameRef::parse_in_message(&msg, 17, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(mail.wire_len_in_message(), 7);
        assert_eq!(mail.uncompressed_wire_len(), 18);
        assert_eq!(format!("{mail}"), "mail.example.com.");
        let mut buf = [0u8; MAX_NAME_LEN];
        let written = mail.write_uncompressed(&mut buf).unwrap();
        assert_eq!(&buf[..written], b"\x04mail\x07example\x03com\x00");
        assert_eq!(
            mail.to_owned_name(),
            Name::from_presentation("mail.example.com.").unwrap()
        );

        let sub = CompressedNameRef::parse_in_message(&msg, 24, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(sub.wire_len_in_message(), 6);
        assert_eq!(sub.uncompressed_wire_len(), 22);
        assert_eq!(format!("{sub}"), "sub.mail.example.com.");
        assert_eq!(
            sub.to_owned_name(),
            Name::from_presentation("sub.mail.example.com.").unwrap()
        );
    }

    #[test]
    fn accepts_max_14bit_pointer_offset() {
        let mut msg = vec![0xAAu8; MAX_COMPRESSION_OFFSET + 3];
        msg[MAX_COMPRESSION_OFFSET] = 0x00;
        msg[MAX_COMPRESSION_OFFSET + 1] = 0xFF;
        msg[MAX_COMPRESSION_OFFSET + 2] = 0xFF;

        let name = CompressedNameRef::parse_in_message(
            &msg,
            MAX_COMPRESSION_OFFSET + 1,
            ResourceLimits::DEFAULT,
        )
        .unwrap();
        assert!(name.is_root());
        assert_eq!(name.wire_len_in_message(), 2);
        assert_eq!(name.uncompressed_wire_len(), 1);
    }

    #[test]
    fn rejects_loops_forward_oob_truncated_and_reserved_tags() {
        // Self-loop at offset 0.
        assert_eq!(
            CompressedNameRef::parse_in_message(&[0xC0, 0x00], 0, ResourceLimits::DEFAULT),
            Err(DecodeError::CompressionLoop)
        );

        // 2-hop loop: starting at 0 or 2 hits forward edge.
        let two_hop = [0xC0, 0x02, 0xC0, 0x00];
        assert_eq!(
            CompressedNameRef::parse_in_message(&two_hop, 0, ResourceLimits::DEFAULT),
            Err(DecodeError::ForwardCompressionPointer { from: 0, target: 2 })
        );
        assert_eq!(
            CompressedNameRef::parse_in_message(&two_hop, 2, ResourceLimits::DEFAULT),
            Err(DecodeError::ForwardCompressionPointer { from: 0, target: 2 })
        );

        // Overlapping-label loop: pointer at 16 jumps to 12 whose label covers bytes 13..18.
        let mut overlap = vec![0u8; 12];
        overlap.extend_from_slice(&[0x05, b'a', b'b', b'c', 0xC0, 0x0C, 0xC0, 0x0C]);
        assert_eq!(
            CompressedNameRef::parse_in_message(&overlap, 16, ResourceLimits::DEFAULT),
            Err(DecodeError::CompressionLoop)
        );

        // Out-of-bounds pointer.
        assert_eq!(
            CompressedNameRef::parse_in_message(&[0xC0, 0x10], 0, ResourceLimits::DEFAULT),
            Err(DecodeError::InvalidCompressionPointer { offset: 16 })
        );

        // Truncated pointer.
        assert_eq!(
            CompressedNameRef::parse_in_message(&[0xC0], 0, ResourceLimits::DEFAULT),
            Err(DecodeError::UnexpectedEof)
        );

        // Reserved label tags.
        assert_eq!(
            CompressedNameRef::parse_in_message(&[0x40, 0x00], 0, ResourceLimits::DEFAULT),
            Err(DecodeError::InvalidLabelTag { tag: 0x40 })
        );
        assert_eq!(
            CompressedNameRef::parse_in_message(&[0x80, 0x00], 0, ResourceLimits::DEFAULT),
            Err(DecodeError::InvalidLabelTag { tag: 0x80 })
        );
    }

    #[test]
    fn enforces_hop_label_and_expanded_length_limits() {
        // Build 33 backward pointer hops to trigger STRICT_UDP limit (32).
        let mut hop_msg = Vec::new();
        hop_msg.push(0x00); // offset 0
        for prev in 0..33u8 {
            let target = if prev == 0 { 0u8 } else { 1 + (prev - 1) * 2 };
            hop_msg.push(0xC0);
            hop_msg.push(target);
        }
        let last_start = hop_msg.len() - 2;
        assert_eq!(
            CompressedNameRef::parse_in_message(&hop_msg, last_start, ResourceLimits::STRICT_UDP),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_compression_hops",
            })
        );
        assert!(
            CompressedNameRef::parse_in_message(&hop_msg, last_start, ResourceLimits::DEFAULT)
                .is_ok()
        );

        // Valid 255-octet expanded name across a compression pointer.
        let mut max_msg = Vec::new();
        let l63 = [b'a'; 63];
        let l61 = [b'b'; 61];
        // Offset 0: 64 + 62 + 1 = 127 bytes (tail).
        max_msg.push(63);
        max_msg.extend_from_slice(&l63);
        max_msg.push(61);
        max_msg.extend_from_slice(&l61);
        max_msg.push(0);
        // Offset 127: 64 + 64 + ptr(0) -> expanded = 128 + 127 = 255!
        let start_255 = max_msg.len();
        max_msg.push(63);
        max_msg.extend_from_slice(&l63);
        max_msg.push(63);
        max_msg.extend_from_slice(&l63);
        max_msg.extend_from_slice(&[0xC0, 0x00]);
        let name_255 =
            CompressedNameRef::parse_in_message(&max_msg, start_255, ResourceLimits::DEFAULT)
                .unwrap();
        assert_eq!(name_255.uncompressed_wire_len(), 255);

        // Expanded length 256 octets must fail with NameTooLong.
        let mut too_long = Vec::new();
        too_long.push(63);
        too_long.extend_from_slice(&l63);
        too_long.push(62);
        too_long.extend_from_slice(&[b'b'; 62]);
        too_long.push(0);
        let start_256 = too_long.len();
        too_long.push(63);
        too_long.extend_from_slice(&l63);
        too_long.push(63);
        too_long.extend_from_slice(&l63);
        too_long.extend_from_slice(&[0xC0, 0x00]);
        assert_eq!(
            CompressedNameRef::parse_in_message(&too_long, start_256, ResourceLimits::DEFAULT),
            Err(DecodeError::NameTooLong { len: 256 })
        );

        // Label length 64 is rejected as reserved tag 0x40 (0b0100_0000).
        let mut l64 = vec![64u8];
        l64.extend_from_slice(&[b'x'; 64]);
        l64.push(0);
        assert_eq!(
            CompressedNameRef::parse_in_message(&l64, 0, ResourceLimits::DEFAULT),
            Err(DecodeError::InvalidLabelTag { tag: 64 })
        );

        // Custom stricter max_label_bytes returns ResourceLimitExceeded.
        let strict_label = ResourceLimits {
            max_label_bytes: 10,
            ..ResourceLimits::DEFAULT
        };
        let label_11 = b"\x0babcdefghijk\x00";
        assert_eq!(
            CompressedNameRef::parse_in_message(label_11, 0, strict_label),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_label_bytes",
            })
        );
    }

    #[test]
    fn write_uncompressed_rejects_small_buffer() {
        let msg = b"\x03www\x07example\x03com\x00";
        let name = CompressedNameRef::parse_in_message(msg, 0, ResourceLimits::DEFAULT).unwrap();
        let mut small = [0u8; 5];
        assert_eq!(
            name.write_uncompressed(&mut small),
            Err(EncodeError::BufferTooSmall {
                required: msg.len(),
                available: 5,
            })
        );
    }

    #[test]
    fn canonical_ordering_matches_name_ref() {
        let mut msg = Vec::new();
        msg.extend_from_slice(b"\x07example\x00"); // 0
        let a_off = msg.len();
        msg.extend_from_slice(b"\x01a\xC0\x00"); // a.example.
        let z_off = msg.len();
        msg.extend_from_slice(b"\x01Z\x01a\xC0\x00"); // Z.a.example.
        let star_off = msg.len();
        msg.extend_from_slice(b"\x01*\x01z\xC0\x00"); // *.z.example.

        let n_ex = CompressedNameRef::parse_in_message(&msg, 0, ResourceLimits::DEFAULT).unwrap();
        let n_a =
            CompressedNameRef::parse_in_message(&msg, a_off, ResourceLimits::DEFAULT).unwrap();
        let n_za =
            CompressedNameRef::parse_in_message(&msg, z_off, ResourceLimits::DEFAULT).unwrap();
        let n_star =
            CompressedNameRef::parse_in_message(&msg, star_off, ResourceLimits::DEFAULT).unwrap();

        let mut list = vec![n_star, n_za, n_a, n_ex];
        list.sort();
        assert_eq!(list, vec![n_ex, n_a, n_za, n_star]);
    }

    #[test]
    fn parse_bounds_and_127_label_limit() {
        let msg = b"\x03www\x00";
        assert_eq!(
            CompressedNameRef::parse(msg, 4, 2, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::UnexpectedEof)
        );
        assert_eq!(
            CompressedNameRef::parse(msg, 0, msg.len() + 1, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::UnexpectedEof)
        );

        // Custom max_name_bytes exceeded across a pointer jump.
        let mut chain = Vec::new();
        chain.extend_from_slice(b"\x07example\x03com\x00"); // 13 bytes
        let start = chain.len();
        chain.extend_from_slice(b"\x03www\xC0\x00"); // expands to 17 bytes
        let strict_name = ResourceLimits {
            max_name_bytes: 16,
            ..ResourceLimits::DEFAULT
        };
        assert_eq!(
            CompressedNameRef::parse_in_message(&chain, start, strict_name).err(),
            Some(DecodeError::ResourceLimitExceeded {
                limit: "max_name_bytes",
            })
        );

        // 127 single-byte labels => 127 * 2 + 1 = 255 bytes (max valid).
        let mut max_labels = Vec::with_capacity(MAX_NAME_LEN);
        for _ in 0..MAX_LABEL_COUNT {
            max_labels.push(1);
            max_labels.push(b'a');
        }
        max_labels.push(0);
        let parsed =
            CompressedNameRef::parse_in_message(&max_labels, 0, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(parsed.label_count(), MAX_LABEL_COUNT);
        assert_eq!(parsed.uncompressed_wire_len(), MAX_NAME_LEN);

        // 128 single-byte labels => rejected with NameTooLong.
        let mut too_many = Vec::with_capacity(MAX_NAME_LEN + 2);
        for _ in 0..(MAX_LABEL_COUNT + 1) {
            too_many.push(1);
            too_many.push(b'a');
        }
        too_many.push(0);
        assert_eq!(
            CompressedNameRef::parse_in_message(&too_many, 0, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::NameTooLong {
                len: MAX_NAME_LEN + 1,
            })
        );
    }

    #[test]
    fn post_jump_truncated_pointer_reports_compression_loop() {
        // Offset 0: single 0xC0 byte (no second byte before jump_ceiling = 1).
        // Offset 1: pointer to offset 0 (jumps with jump_ceiling = 1, pos = 0 == jump_ceiling - 1).
        let msg = [0xC0, 0xC0, 0x00];
        assert_eq!(
            CompressedNameRef::parse_in_message(&msg, 1, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::CompressionLoop)
        );
    }

    #[test]
    fn compression_table_clear_and_mismatch_verification() {
        let mut table = CompressionTable::new();
        let ex = Name::from_presentation("example.com.").unwrap();
        let sub = Name::from_presentation("sub.example.com.").unwrap();

        let good_buf = b"\x07example\x03com\x00";
        table.record(0, ex.as_name_ref());
        assert_eq!(
            table.lookup(good_buf, good_buf.len(), ex.as_name_ref(), 4),
            Some(0)
        );

        // Stale/mismatched buffer contents must be rejected despite matching hash entry.
        let bad_buf = b"\x07axample\x03com\x00";
        assert_eq!(
            table.lookup(bad_buf, bad_buf.len(), ex.as_name_ref(), 4),
            None
        );

        // clear() removes all recorded entries.
        table.clear();
        assert_eq!(
            table.lookup(good_buf, good_buf.len(), ex.as_name_ref(), 4),
            None
        );

        // Chained-pointer verification: hop budget 0 rejects chained target; mismatch rejects too.
        let mut chained = Vec::new();
        chained.extend_from_slice(b"\x07example\x03com\x00"); // 0
        let sub_off = chained.len();
        chained.extend_from_slice(b"\x03sub\xC0\x00"); // 13 (1 internal hop)
        table.record(sub_off, sub.as_name_ref());
        assert_eq!(
            table.lookup(&chained, chained.len(), sub.as_name_ref(), 0),
            None
        );
        assert_eq!(
            table.lookup(&chained, chained.len(), sub.as_name_ref(), 1),
            Some(sub_off as u16)
        );

        // Mutate the chained target so prefix matches but jumped suffix mismatches.
        chained[1] = b'x';
        assert_eq!(
            table.lookup(&chained, chained.len(), sub.as_name_ref(), 1),
            None
        );
    }
}
