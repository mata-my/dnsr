//! Explicit resource bounds for decoding and encoding untrusted DNS inputs.

use crate::error::DecodeError;
use crate::label::MAX_LABEL_LEN;
use crate::name::MAX_NAME_LEN;

/// Explicit processing limits enforced on external DNS inputs.
///
/// Every wire decoder and message parser accepts a `ResourceLimits` instance to guarantee
/// bounded CPU and memory consumption against adversarial packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum accepted DNS message size in bytes.
    pub max_message_bytes: usize,
    /// Maximum uncompressed DNS name length in wire octets (RFC 1035: 255).
    pub max_name_bytes: usize,
    /// Maximum single label length in octets (RFC 1035: 63).
    pub max_label_bytes: usize,
    /// Maximum compression pointer jumps permitted while decoding one name.
    pub max_compression_hops: usize,
    /// Maximum number of resource records permitted in a single message section.
    pub max_section_records: usize,
    /// Maximum total resource records permitted across an entire message.
    pub max_total_records: usize,
    /// Maximum number of EDNS(0) options permitted inside a single `OPT` pseudo-record.
    pub max_edns_options: u16,
}

impl ResourceLimits {
    /// Standard protocol limits aligned with RFC 1035, RFC 6891, and RFC 7766.
    pub const DEFAULT: Self = Self {
        max_message_bytes: 65_535,
        max_name_bytes: MAX_NAME_LEN,
        max_label_bytes: MAX_LABEL_LEN,
        max_compression_hops: 128,
        max_section_records: 4_096,
        max_total_records: 8_192,
        max_edns_options: 64,
    };

    /// Tighter limits suitable for untrusted UDP edge listeners (RFC 9715).
    pub const STRICT_UDP: Self = Self {
        max_message_bytes: 1_232,
        max_name_bytes: MAX_NAME_LEN,
        max_label_bytes: MAX_LABEL_LEN,
        max_compression_hops: 32,
        max_section_records: 256,
        max_total_records: 512,
        max_edns_options: 64,
    };

    /// Checks whether `message_bytes` is within `max_message_bytes`.
    pub const fn check_message_len(&self, message_bytes: usize) -> Result<(), DecodeError> {
        if message_bytes > self.max_message_bytes {
            return Err(DecodeError::ResourceLimitExceeded {
                limit: "max_message_bytes",
            });
        }
        Ok(())
    }

    /// Checks whether `hops` is within `max_compression_hops`.
    pub const fn check_compression_hops(&self, hops: usize) -> Result<(), DecodeError> {
        if hops > self.max_compression_hops {
            return Err(DecodeError::ResourceLimitExceeded {
                limit: "max_compression_hops",
            });
        }
        Ok(())
    }

    /// Checks whether `records` is within `max_section_records`.
    pub const fn check_section_records(&self, records: usize) -> Result<(), DecodeError> {
        if records > self.max_section_records {
            return Err(DecodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            });
        }
        Ok(())
    }

    /// Checks whether `records` is within `max_total_records`.
    pub const fn check_total_records(&self, records: usize) -> Result<(), DecodeError> {
        if records > self.max_total_records {
            return Err(DecodeError::ResourceLimitExceeded {
                limit: "max_total_records",
            });
        }
        Ok(())
    }

    /// Checks whether `name_bytes` is within `max_name_bytes`.
    pub const fn check_name_len(&self, name_bytes: usize) -> Result<(), DecodeError> {
        if name_bytes > self.max_name_bytes {
            return Err(DecodeError::ResourceLimitExceeded {
                limit: "max_name_bytes",
            });
        }
        Ok(())
    }

    /// Checks whether `label_bytes` is within `max_label_bytes`.
    pub const fn check_label_len(&self, label_bytes: usize) -> Result<(), DecodeError> {
        if label_bytes > self.max_label_bytes {
            return Err(DecodeError::ResourceLimitExceeded {
                limit: "max_label_bytes",
            });
        }
        Ok(())
    }

    /// Checks whether `option_count` is within `max_edns_options`.
    pub const fn check_edns_options(&self, option_count: usize) -> Result<(), DecodeError> {
        if option_count > self.max_edns_options as usize {
            return Err(DecodeError::ResourceLimitExceeded {
                limit: "max_edns_options",
            });
        }
        Ok(())
    }
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_strict_limits_enforce_bounds() {
        assert_eq!(ResourceLimits::DEFAULT.max_name_bytes, 255);
        assert_eq!(ResourceLimits::DEFAULT.max_label_bytes, 63);
        assert!(ResourceLimits::STRICT_UDP.check_message_len(1_232).is_ok());
        assert_eq!(
            ResourceLimits::STRICT_UDP.check_message_len(1_233),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_message_bytes",
            })
        );
        assert_eq!(
            ResourceLimits::STRICT_UDP.check_compression_hops(33),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_compression_hops",
            })
        );
        assert_eq!(
            ResourceLimits::STRICT_UDP.check_section_records(257),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            })
        );
        assert!(ResourceLimits::STRICT_UDP.check_total_records(512).is_ok());
        assert_eq!(
            ResourceLimits::STRICT_UDP.check_total_records(513),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_total_records",
            })
        );
        assert!(ResourceLimits::DEFAULT.check_name_len(255).is_ok());
        assert_eq!(
            ResourceLimits::DEFAULT.check_name_len(256),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_name_bytes",
            })
        );
        assert!(ResourceLimits::DEFAULT.check_label_len(63).is_ok());
        assert_eq!(
            ResourceLimits::DEFAULT.check_label_len(64),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_label_bytes",
            })
        );
    }
}
