//! RFC 1982 DNS serial number arithmetic.

use core::cmp::Ordering;
use core::fmt;

/// Maximum legal addition increment for 32-bit serial numbers (`2^31 - 1`, RFC 1982 section 3.1).
pub const MAX_SERIAL_INCREMENT: u32 = 0x7FFF_FFFF;

/// Half of the 32-bit serial space (`2^31`, RFC 1982 section 3.2).
const HALF_SPACE: u32 = 0x8000_0000;

/// 32-bit DNS zone SOA serial number with RFC 1982 arithmetic and partial ordering.
///
/// Serial numbers form a circular 32-bit space where `s1` and `s2` separated by exactly
/// `2^31` have an undefined relative order (`PartialOrd::partial_cmp` returns `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Serial(u32);

impl Serial {
    /// Creates a new `Serial` from a raw 32-bit integer.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the raw 32-bit unsigned integer value.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        self.0
    }

    /// Adds `increment` modulo `2^32` per RFC 1982 section 3.1.
    ///
    /// Returns `None` when `increment > 2^31 - 1` (`MAX_SERIAL_INCREMENT`).
    #[must_use]
    pub const fn checked_add(self, increment: u32) -> Option<Self> {
        if increment > MAX_SERIAL_INCREMENT {
            return None;
        }
        Some(Self(self.0.wrapping_add(increment)))
    }

    /// Compares two serial numbers according to RFC 1982 section 3.2.
    ///
    /// Returns `None` when the distance between `self` and `other` is exactly `2^31`.
    #[must_use]
    pub const fn rfc1982_cmp(self, other: Self) -> Option<Ordering> {
        if self.0 == other.0 {
            return Some(Ordering::Equal);
        }
        let diff = other.0.wrapping_sub(self.0);
        if diff == HALF_SPACE {
            None
        } else if diff < HALF_SPACE {
            Some(Ordering::Less)
        } else {
            Some(Ordering::Greater)
        }
    }
}

impl PartialOrd for Serial {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.rfc1982_cmp(*other)
    }
}

impl From<u32> for Serial {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<Serial> for u32 {
    fn from(value: Serial) -> Self {
        value.0
    }
}

impl fmt::Display for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1982_addition_and_ordering_boundaries() {
        let zero = Serial::new(0);
        let one = Serial::new(1);
        let max_u32 = Serial::new(u32::MAX);

        assert_eq!(zero.rfc1982_cmp(zero), Some(Ordering::Equal));
        assert_eq!(zero.rfc1982_cmp(one), Some(Ordering::Less));
        assert_eq!(one.rfc1982_cmp(zero), Some(Ordering::Greater));

        // Wrap-around across u32::MAX -> 0.
        assert_eq!(max_u32.checked_add(1), Some(zero));
        assert_eq!(max_u32.rfc1982_cmp(zero), Some(Ordering::Less));
        assert_eq!(zero.rfc1982_cmp(max_u32), Some(Ordering::Greater));

        // Maximum valid forward step (2^31 - 1) is strictly greater.
        let far = zero.checked_add(MAX_SERIAL_INCREMENT);
        assert_eq!(far, Some(Serial::new(MAX_SERIAL_INCREMENT)));
        assert_eq!(
            zero.rfc1982_cmp(Serial::new(MAX_SERIAL_INCREMENT)),
            Some(Ordering::Less)
        );
        assert_eq!(
            Serial::new(MAX_SERIAL_INCREMENT).rfc1982_cmp(zero),
            Some(Ordering::Greater)
        );

        // One past half space wraps to Less.
        let past_half = Serial::new(HALF_SPACE + 1);
        assert_eq!(zero.rfc1982_cmp(past_half), Some(Ordering::Greater));
        assert_eq!(past_half.rfc1982_cmp(zero), Some(Ordering::Less));
    }

    #[test]
    fn rejects_undefined_half_space_comparison_and_overflow_add() {
        let zero = Serial::new(0);
        let antipode = Serial::new(HALF_SPACE);
        assert_eq!(zero.rfc1982_cmp(antipode), None);
        assert_eq!(antipode.rfc1982_cmp(zero), None);
        assert_eq!(zero.partial_cmp(&antipode), None);

        let arbitrary = Serial::new(42);
        let arbitrary_antipode = Serial::new(42u32.wrapping_add(HALF_SPACE));
        assert_eq!(arbitrary.rfc1982_cmp(arbitrary_antipode), None);

        assert_eq!(zero.checked_add(HALF_SPACE), None);
        assert_eq!(zero.checked_add(u32::MAX), None);
    }
}
