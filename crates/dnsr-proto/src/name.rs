//! DNS domain name representations (`NameRef<'a>` and owned `Name`).
//!
//! Wire storage uses uncompressed length-prefixed labels terminated by the root octet `0x00`.
//! Borrowed inspection performs zero heap allocations. Equality and hashing are ASCII
//! case-insensitive per RFC 1035, while ordering implements RFC 4034 section 6.1 canonical order.

use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::str::FromStr;

use crate::error::DecodeError;
use crate::label::{LabelRef, MAX_LABEL_LEN, write_presentation_label};

/// Maximum uncompressed wire length of a DNS domain name in octets (RFC 1035 section 2.3.4).
pub const MAX_NAME_LEN: usize = 255;

/// Maximum number of non-root labels in a valid 255-octet DNS name (`(255 - 1) / 2 = 127`).
pub(crate) const MAX_LABEL_COUNT: usize = 127;

/// Static root domain wire representation (`"."`).
const ROOT_WIRE: [u8; 1] = [0];

/// Borrowed, validated uncompressed wire-format DNS domain name.
///
/// Guarantees:
/// - Total wire length is in `1..=255`.
/// - Ends with the root label `0x00`.
/// - Contains no compression pointers and every label length is in `1..=63`.
#[derive(Debug, Clone, Copy)]
pub struct NameRef<'a>(&'a [u8]);

impl<'a> NameRef<'a> {
    /// Returns the DNS root name (`.`).
    #[must_use]
    pub const fn root() -> Self {
        Self(&ROOT_WIRE)
    }

    /// Parses one uncompressed wire-format DNS name from the start of `bytes`.
    ///
    /// Returns the borrowed `NameRef` and the number of bytes consumed.
    pub fn parse_wire_prefix(bytes: &'a [u8]) -> Result<(Self, usize), DecodeError> {
        let mut offset = 0usize;
        let mut labels_seen = 0usize;

        loop {
            let Some(&tag) = bytes.get(offset) else {
                return Err(DecodeError::UnexpectedEof);
            };
            if tag == 0 {
                let end = offset.checked_add(1).ok_or(DecodeError::NameTooLong {
                    len: MAX_NAME_LEN + 1,
                })?;
                if end > MAX_NAME_LEN {
                    return Err(DecodeError::NameTooLong { len: end });
                }
                let Some(slice) = bytes.get(..end) else {
                    return Err(DecodeError::UnexpectedEof);
                };
                return Ok((Self(slice), end));
            }
            if (tag & 0xC0) == 0xC0 {
                return Err(DecodeError::CompressionNotAllowed { tag });
            }
            if (tag & 0xC0) != 0 {
                return Err(DecodeError::InvalidLabelTag { tag });
            }

            let label_len = usize::from(tag);
            labels_seen += 1;
            if labels_seen > MAX_LABEL_COUNT {
                return Err(DecodeError::NameTooLong {
                    len: MAX_NAME_LEN + 1,
                });
            }

            let next = offset
                .checked_add(1)
                .and_then(|v| v.checked_add(label_len))
                .ok_or(DecodeError::NameTooLong {
                    len: MAX_NAME_LEN + 1,
                })?;
            if next >= MAX_NAME_LEN {
                return Err(DecodeError::NameTooLong { len: next + 1 });
            }
            if bytes.get(offset + 1..next).is_none() {
                return Err(DecodeError::UnexpectedEof);
            }
            offset = next;
        }
    }

    /// Validates an entire slice as a single uncompressed wire-format DNS name.
    pub fn from_wire_uncompressed(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let (name, consumed) = Self::parse_wire_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(DecodeError::TrailingBytes {
                remaining: bytes.len().saturating_sub(consumed),
            });
        }
        Ok(name)
    }

    /// Returns the raw uncompressed wire bytes, always terminated by `0x00`.
    #[must_use]
    pub const fn as_wire(self) -> &'a [u8] {
        self.0
    }

    /// Returns the total wire length in octets (`1..=255`).
    #[must_use]
    pub const fn wire_len(self) -> usize {
        self.0.len()
    }

    /// Returns `true` when this name is the DNS root (`.`).
    #[must_use]
    pub const fn is_root(self) -> bool {
        self.0.len() == 1
    }

    /// Returns a bounded iterator over non-root labels from leftmost to rightmost.
    #[must_use]
    pub const fn labels(self) -> LabelIter<'a> {
        LabelIter {
            wire: self.0,
            offset: 0,
        }
    }

    /// Counts non-root labels (`0` for the root name `.`).
    #[must_use]
    pub fn label_count(self) -> usize {
        self.labels().count()
    }

    /// Returns the parent domain name, or `None` when already at the root (`.`).
    #[must_use]
    pub fn parent(self) -> Option<Self> {
        let &first_len = self.0.first()?;
        if first_len == 0 {
            return None;
        }
        let next_offset = usize::from(first_len).checked_add(1)?;
        self.0.get(next_offset..).map(Self)
    }

    /// Returns `true` when `self` equals `ancestor` or lies strictly beneath it in the DNS tree.
    #[must_use]
    pub fn is_subdomain_of(self, ancestor: Self) -> bool {
        let self_count = self.label_count();
        let anc_count = ancestor.label_count();
        if self_count < anc_count {
            return false;
        }
        let mut cursor = self;
        for _ in 0..(self_count - anc_count) {
            match cursor.parent() {
                Some(p) => cursor = p,
                None => return false,
            }
        }
        cursor == ancestor
    }

    /// Copies the wire representation into an owned [`Name`].
    #[must_use]
    pub fn to_owned_name(self) -> Name {
        Name {
            wire: self.0.to_vec(),
        }
    }

    /// Collects label byte offsets into a compact stack array (`127` bytes) for zero-allocation
    /// right-to-left comparison. Every offset in a valid 255-octet name fits in `u8`.
    fn collect_label_offsets(self) -> ([u8; MAX_LABEL_COUNT], usize) {
        let mut offsets = [0u8; MAX_LABEL_COUNT];
        let mut count = 0usize;
        let mut offset = 0usize;
        while let Some(&len_byte) = self.0.get(offset) {
            if len_byte == 0 {
                break;
            }
            if let (Some(slot), Ok(off_u8)) = (offsets.get_mut(count), u8::try_from(offset)) {
                *slot = off_u8;
                count += 1;
            } else {
                break;
            }
            offset = offset.saturating_add(1 + usize::from(len_byte));
        }
        (offsets, count)
    }

    fn label_at_offset(self, offset: usize) -> Option<LabelRef<'a>> {
        let &len_byte = self.0.get(offset)?;
        let start = offset.checked_add(1)?;
        let end = start.checked_add(usize::from(len_byte))?;
        let bytes = self.0.get(start..end)?;
        LabelRef::from_bytes(bytes).ok()
    }
}

impl PartialEq for NameRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        let mut left = self.labels();
        let mut right = other.labels();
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
}

impl Eq for NameRef<'_> {}

impl Hash for NameRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for label in self.labels() {
            label.hash(state);
        }
        state.write_u8(0);
    }
}

impl Ord for NameRef<'_> {
    /// Canonical DNS name ordering per RFC 4034 section 6.1 (right-to-left labels, lowercase ASCII).
    fn cmp(&self, other: &Self) -> Ordering {
        let (left_offsets, left_count) = self.collect_label_offsets();
        let (right_offsets, right_count) = other.collect_label_offsets();

        let shared = left_count.min(right_count);
        for i in 1..=shared {
            let l_off = usize::from(left_offsets.get(left_count - i).copied().unwrap_or(0));
            let r_off = usize::from(right_offsets.get(right_count - i).copied().unwrap_or(0));
            if let (Some(l_lbl), Some(r_lbl)) =
                (self.label_at_offset(l_off), other.label_at_offset(r_off))
            {
                match l_lbl.cmp(&r_lbl) {
                    Ordering::Equal => continue,
                    non_eq => return non_eq,
                }
            }
        }
        left_count.cmp(&right_count)
    }
}

impl PartialOrd for NameRef<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for NameRef<'_> {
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

/// Bounded iterator over non-root labels of a [`NameRef`].
#[derive(Debug, Clone)]
pub struct LabelIter<'a> {
    wire: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for LabelIter<'a> {
    type Item = LabelRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let &len_byte = self.wire.get(self.offset)?;
        if len_byte == 0 {
            return None;
        }
        let start = self.offset.checked_add(1)?;
        let end = start.checked_add(usize::from(len_byte))?;
        let slice = self.wire.get(start..end)?;
        self.offset = end;
        LabelRef::from_bytes(slice).ok()
    }
}

/// Owned, validated uncompressed wire-format DNS domain name.
#[derive(Debug, Clone)]
pub struct Name {
    wire: Vec<u8>,
}

impl Name {
    /// Returns the owned DNS root name (`.`).
    #[must_use]
    pub fn root() -> Self {
        Self {
            wire: alloc::vec![0u8],
        }
    }

    /// Parses an uncompressed wire-format DNS name into an owned `Name`.
    pub fn from_wire_uncompressed(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(NameRef::from_wire_uncompressed(bytes)?.to_owned_name())
    }

    /// Wraps an already-validated uncompressed wire-format byte vector.
    pub(crate) fn from_validated_wire(wire: Vec<u8>) -> Self {
        Self { wire }
    }

    /// Parses a presentation domain name (with optional trailing `.` and RFC 1035 escapes).
    ///
    /// Non-ASCII UTF-8 bytes in `input` are preserved verbatim as raw label octets in addition to
    /// supporting `\DDD` decimal octet escapes.
    pub fn from_presentation(input: &str) -> Result<Self, DecodeError> {
        if input.is_empty() {
            return Err(DecodeError::EmptyLabel);
        }
        if input == "." {
            return Ok(Self::root());
        }

        let bytes = input.as_bytes();
        let mut wire = Vec::with_capacity(bytes.len().min(MAX_NAME_LEN) + 2);
        let mut label_buf = [0u8; MAX_LABEL_LEN];
        let mut label_len = 0usize;
        let mut idx = 0usize;

        while let Some(&b) = bytes.get(idx) {
            if b == b'.' {
                if label_len == 0 {
                    return Err(DecodeError::EmptyLabel);
                }
                push_label(&mut wire, label_buf.get(..label_len).unwrap_or(&[]))?;
                label_len = 0;
                idx += 1;
                if idx == bytes.len() {
                    break;
                }
                continue;
            }

            let decoded = if b == b'\\' {
                idx += 1;
                let Some(&next) = bytes.get(idx) else {
                    return Err(DecodeError::InvalidEscape);
                };
                if next.is_ascii_digit() {
                    let Some(&d2) = bytes.get(idx + 1) else {
                        return Err(DecodeError::InvalidEscape);
                    };
                    let Some(&d3) = bytes.get(idx + 2) else {
                        return Err(DecodeError::InvalidEscape);
                    };
                    if !d2.is_ascii_digit() || !d3.is_ascii_digit() {
                        return Err(DecodeError::InvalidEscape);
                    }
                    let val = u16::from(next - b'0') * 100
                        + u16::from(d2 - b'0') * 10
                        + u16::from(d3 - b'0');
                    let Ok(octet) = u8::try_from(val) else {
                        return Err(DecodeError::InvalidEscape);
                    };
                    idx += 3;
                    octet
                } else {
                    idx += 1;
                    next
                }
            } else {
                idx += 1;
                b
            };

            let Some(slot) = label_buf.get_mut(label_len) else {
                return Err(DecodeError::LabelTooLong { len: label_len + 1 });
            };
            *slot = decoded;
            label_len += 1;
        }

        if label_len > 0 {
            push_label(&mut wire, label_buf.get(..label_len).unwrap_or(&[]))?;
        }

        if wire.len() >= MAX_NAME_LEN {
            return Err(DecodeError::NameTooLong {
                len: wire.len() + 1,
            });
        }
        wire.push(0);

        Ok(Self { wire })
    }

    /// Borrows this name as a [`NameRef`].
    #[must_use]
    pub fn as_name_ref(&self) -> NameRef<'_> {
        NameRef(&self.wire)
    }

    /// Returns the raw uncompressed wire bytes, terminated by `0x00`.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    /// Returns the total wire length in octets (`1..=255`).
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.wire.len()
    }

    /// Returns `true` when this name is the root domain (`.`).
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.as_name_ref().is_root()
    }

    /// Counts non-root labels.
    #[must_use]
    pub fn label_count(&self) -> usize {
        self.as_name_ref().label_count()
    }

    /// Returns the parent domain as a borrowed [`NameRef`], or `None` for `.`.
    #[must_use]
    pub fn parent(&self) -> Option<NameRef<'_>> {
        self.as_name_ref().parent()
    }

    /// Returns `true` when `self` equals `ancestor` or lies beneath it.
    #[must_use]
    pub fn is_subdomain_of(&self, ancestor: &Self) -> bool {
        self.as_name_ref().is_subdomain_of(ancestor.as_name_ref())
    }
}

fn push_label(wire: &mut Vec<u8>, label: &[u8]) -> Result<(), DecodeError> {
    if label.is_empty() {
        return Err(DecodeError::EmptyLabel);
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(DecodeError::LabelTooLong { len: label.len() });
    }
    let projected = wire
        .len()
        .checked_add(1)
        .and_then(|v| v.checked_add(label.len()))
        .and_then(|v| v.checked_add(1))
        .ok_or(DecodeError::NameTooLong {
            len: MAX_NAME_LEN + 1,
        })?;
    if projected > MAX_NAME_LEN {
        return Err(DecodeError::NameTooLong { len: projected });
    }
    wire.push(label.len() as u8);
    wire.extend_from_slice(label);
    Ok(())
}

impl FromStr for Name {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_presentation(s)
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.as_name_ref() == other.as_name_ref()
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_name_ref().hash(state);
    }
}

impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_name_ref().cmp(&other.as_name_ref())
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_name_ref().fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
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
    fn accepts_max_valid_label_and_name() {
        let label_63 = "a".repeat(63);
        let max_name = format!("{label_63}.{label_63}.{label_63}.{}.", "b".repeat(61));
        let parsed = Name::from_presentation(&max_name);
        assert!(parsed.is_ok());
        if let Ok(name) = parsed {
            assert_eq!(name.wire_len(), MAX_NAME_LEN);
            assert_eq!(name.label_count(), 4);
            assert_eq!(
                NameRef::from_wire_uncompressed(name.as_wire()),
                Ok(name.as_name_ref())
            );
        }
    }

    #[test]
    fn rejects_oversized_label_and_name() {
        let label_64 = "a".repeat(64);
        assert_eq!(
            Name::from_presentation(&label_64),
            Err(DecodeError::LabelTooLong { len: 64 })
        );

        let label_63 = "a".repeat(63);
        let too_long = format!("{label_63}.{label_63}.{label_63}.{}.", "b".repeat(62));
        assert_eq!(
            Name::from_presentation(&too_long),
            Err(DecodeError::NameTooLong { len: 256 })
        );

        assert_eq!(Name::from_presentation(""), Err(DecodeError::EmptyLabel));
        assert_eq!(
            Name::from_presentation("a..b"),
            Err(DecodeError::EmptyLabel)
        );
        assert_eq!(
            NameRef::from_wire_uncompressed(&[0xC0, 0x0C]),
            Err(DecodeError::CompressionNotAllowed { tag: 0xC0 })
        );
    }

    #[test]
    fn case_insensitive_equality_and_hashing() {
        let a = Name::from_presentation("WWW.Example.MY.");
        let b = Name::from_presentation("www.example.my");
        assert!(a.is_ok());
        assert!(b.is_ok());
        if let (Ok(a), Ok(b)) = (a, b) {
            assert_eq!(a, b);
            assert_eq!(hash_of(&a), hash_of(&b));
            // Original case preserved in presentation and wire bytes.
            assert_eq!(format!("{a}"), "WWW.Example.MY.");
            assert_eq!(format!("{b}"), "www.example.my.");
        }
    }

    #[test]
    fn rfc4034_canonical_ordering() {
        // RFC 4034 Section 6.1 example order:
        let expected = [
            "example.",
            "a.example.",
            "yljkjljk.a.example.",
            "Z.a.example.",
            "zABC.a.EXAMPLE.",
            "z.example.",
            "\\001.z.example.",
            "*.z.example.",
            "\\200.z.example.",
        ];

        let mut parsed: Vec<Name> = Vec::new();
        for s in expected {
            let res = Name::from_presentation(s);
            assert!(res.is_ok(), "failed to parse {s}");
            if let Ok(n) = res {
                parsed.push(n);
            }
        }

        let mut sorted = parsed.clone();
        sorted.reverse();
        sorted.sort();
        assert_eq!(sorted, parsed);
    }

    #[test]
    fn parent_and_subdomain_relationships() {
        let root = Name::root();
        assert!(root.is_root());
        assert_eq!(root.label_count(), 0);
        assert_eq!(root.parent(), None);
        assert_eq!(format!("{root}"), ".");

        let leaf = Name::from_presentation("api.dns.mata.my.");
        let zone = Name::from_presentation("mata.my.");
        let other = Name::from_presentation("other.my.");
        if let (Ok(leaf), Ok(zone), Ok(other)) = (leaf, zone, other) {
            assert!(leaf.is_subdomain_of(&zone));
            assert!(zone.is_subdomain_of(&zone));
            assert!(zone.is_subdomain_of(&root));
            assert!(!leaf.is_subdomain_of(&other));
            let parent = leaf.parent();
            assert_eq!(
                parent.map(|p| format!("{p}")),
                Some(String::from("dns.mata.my."))
            );
        }
    }
}
