//! DNS label representations (`LabelRef<'a>` and stack-compact `Label`).
//!
//! Labels preserve raw octets (including binary octets), never require UTF-8, and implement
//! RFC 1035 ASCII case-insensitive equality and hashing plus RFC 4034 canonical ordering.

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use crate::error::DecodeError;

/// Maximum length of a single DNS label in octets (RFC 1035 section 2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// Borrowed, validated DNS label (`1..=63` raw octets).
///
/// Constructing or inspecting a `LabelRef` performs zero heap allocations.
#[derive(Debug, Clone, Copy)]
pub struct LabelRef<'a>(&'a [u8]);

impl<'a> LabelRef<'a> {
    /// Validates and wraps a raw label octet slice.
    pub const fn from_bytes(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        if bytes.is_empty() {
            return Err(DecodeError::EmptyLabel);
        }
        if bytes.len() > MAX_LABEL_LEN {
            return Err(DecodeError::LabelTooLong { len: bytes.len() });
        }
        Ok(Self(bytes))
    }

    /// Returns the original raw label octets without case folding.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Returns the label length in octets (`1..=63`).
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.len()
    }

    /// Always returns `false` because a validated non-root label is non-empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// Returns `true` when this label is the wildcard label `*`.
    #[must_use]
    pub const fn is_wildcard(self) -> bool {
        matches!(self.0, [b'*'])
    }

    /// Copies the label into a stack-compact owned [`Label`].
    #[must_use]
    pub fn to_owned_label(self) -> Label {
        let mut buf = [0u8; MAX_LABEL_LEN];
        if let Some(dst) = buf.get_mut(..self.0.len()) {
            dst.copy_from_slice(self.0);
        }
        Label {
            bytes: buf,
            len: self.0.len() as u8,
        }
    }
}

impl PartialEq for LabelRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for LabelRef<'_> {}

impl Hash for LabelRef<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u8(self.0.len() as u8);
        for &byte in self.0 {
            state.write_u8(byte.to_ascii_lowercase());
        }
    }
}

impl Ord for LabelRef<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        let mut a = self.0.iter().map(u8::to_ascii_lowercase);
        let mut b = other.0.iter().map(u8::to_ascii_lowercase);
        loop {
            match (a.next(), b.next()) {
                (Some(x), Some(y)) => match x.cmp(&y) {
                    Ordering::Equal => continue,
                    non_eq => return non_eq,
                },
                (None, None) => return Ordering::Equal,
                (None, Some(_)) => return Ordering::Less,
                (Some(_), None) => return Ordering::Greater,
            }
        }
    }
}

impl PartialOrd for LabelRef<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for LabelRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_presentation_label(self.0, f)
    }
}

/// Owned, stack-compact DNS label (`1..=63` raw octets, zero heap allocations).
#[derive(Debug, Clone, Copy)]
pub struct Label {
    bytes: [u8; MAX_LABEL_LEN],
    len: u8,
}

impl Label {
    /// Validates and copies `bytes` into an owned `Label`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(LabelRef::from_bytes(bytes)?.to_owned_label())
    }

    /// Borrows this label as a [`LabelRef`].
    #[must_use]
    pub fn as_ref_label(&self) -> LabelRef<'_> {
        LabelRef(self.as_bytes())
    }

    /// Returns the original raw label octets without case folding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Returns the label length in octets (`1..=63`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Always returns `false` because a validated non-root label is non-empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when this label is the wildcard label `*`.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.as_ref_label().is_wildcard()
    }
}

impl PartialEq for Label {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref_label() == other.as_ref_label()
    }
}

impl Eq for Label {}

impl Hash for Label {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_ref_label().hash(state);
    }
}

impl Ord for Label {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_ref_label().cmp(&other.as_ref_label())
    }
}

impl PartialOrd for Label {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_presentation_label(self.as_bytes(), f)
    }
}

/// Formats raw label octets using RFC 1035 section 5.1 presentation escaping.
pub(crate) fn write_presentation_label(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for &b in bytes {
        match b {
            b'.' | b'\\' | b';' | b'(' | b')' | b'@' | b'"' | b'$' => {
                write!(f, "\\{}", char::from(b))?;
            }
            0x21..=0x7E => {
                write!(f, "{}", char::from(b))?;
            }
            _ => {
                write!(f, "\\{b:03}")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn preserves_binary_octets() {
        let raw = [0x00u8, b'A', 0xFF, b'.'];
        let borrowed = LabelRef::from_bytes(&raw);
        assert!(borrowed.is_ok());
        if let Ok(lbl) = borrowed {
            assert_eq!(lbl.as_bytes(), &raw);
            assert_eq!(format!("{lbl}"), "\\000A\\255\\.");
            let owned = lbl.to_owned_label();
            assert_eq!(owned.as_bytes(), &raw);
            assert_eq!(owned.as_ref_label(), lbl);
        }
    }

    #[test]
    fn enforces_label_length_bounds() {
        assert_eq!(LabelRef::from_bytes(&[]), Err(DecodeError::EmptyLabel));
        assert!(LabelRef::from_bytes(&[b'a'; 63]).is_ok());
        assert_eq!(
            LabelRef::from_bytes(&[b'a'; 64]),
            Err(DecodeError::LabelTooLong { len: 64 })
        );
        assert_eq!(core::mem::size_of::<Label>(), 64);
    }

    #[test]
    fn ascii_case_insensitive_ordering() {
        let upper = Label::from_bytes(b"Example");
        let lower = Label::from_bytes(b"example");
        assert_eq!(upper, lower);
    }
}
