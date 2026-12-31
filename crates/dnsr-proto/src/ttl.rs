//! RFC 2181 DNS Time-To-Live (TTL) representation.

use core::fmt;
use core::time::Duration;

use crate::error::DecodeError;

/// Maximum legal DNS TTL value in seconds (`2^31 - 1`, RFC 2181 section 8).
pub const MAX_TTL_SECONDS: u32 = 0x7FFF_FFFF;

/// DNS resource record Time-To-Live in seconds.
///
/// Per RFC 2181 section 8, TTL values occupy unsigned integers up to `2^31 - 1`.
/// Wire values with the most significant bit set are treated as `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ttl(u32);

impl Ttl {
    /// Zero-second TTL (do not cache).
    pub const ZERO: Self = Self(0);

    /// Maximum legal TTL (`2^31 - 1` seconds).
    pub const MAX: Self = Self(MAX_TTL_SECONDS);

    /// Constructs a `Ttl` from a wire-encoded 32-bit integer per RFC 2181 section 8.
    ///
    /// Values with the most significant bit set (`> 2^31 - 1`) are clamped to `0`.
    #[must_use]
    pub const fn from_wire(raw: u32) -> Self {
        if raw > MAX_TTL_SECONDS {
            Self(0)
        } else {
            Self(raw)
        }
    }

    /// Constructs a `Ttl`, returning an error when `seconds` exceeds [`MAX_TTL_SECONDS`].
    pub const fn from_seconds_checked(seconds: u32) -> Result<Self, DecodeError> {
        if seconds > MAX_TTL_SECONDS {
            return Err(DecodeError::TtlOutOfRange { raw: seconds });
        }
        Ok(Self(seconds))
    }

    /// Returns the TTL value in seconds.
    #[must_use]
    pub const fn as_seconds(self) -> u32 {
        self.0
    }

    /// Returns the TTL as a [`Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        Duration::from_secs(self.0 as u64)
    }

    /// Subtracts `elapsed_seconds` without underflowing below zero.
    #[must_use]
    pub const fn saturating_sub(self, elapsed_seconds: u32) -> Self {
        Self(self.0.saturating_sub(elapsed_seconds))
    }

    /// Returns `true` when the TTL has reached zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for Ttl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_ttl_bounds() {
        assert_eq!(Ttl::from_wire(0), Ttl::ZERO);
        assert_eq!(Ttl::from_wire(300).as_seconds(), 300);
        assert_eq!(Ttl::from_wire(MAX_TTL_SECONDS), Ttl::MAX);
        assert_eq!(Ttl::from_seconds_checked(MAX_TTL_SECONDS), Ok(Ttl::MAX));
        assert_eq!(Ttl::from_wire(10).saturating_sub(25), Ttl::ZERO);
        assert_eq!(Ttl::from_wire(60).as_duration(), Duration::from_secs(60));
    }

    #[test]
    fn clamps_or_rejects_msb_ttl() {
        let msb = MAX_TTL_SECONDS + 1;
        assert_eq!(Ttl::from_wire(msb), Ttl::ZERO);
        assert_eq!(Ttl::from_wire(u32::MAX), Ttl::ZERO);
        assert_eq!(
            Ttl::from_seconds_checked(msb),
            Err(DecodeError::TtlOutOfRange { raw: msb })
        );
    }
}
