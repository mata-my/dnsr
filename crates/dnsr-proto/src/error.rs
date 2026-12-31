//! Typed errors for DNS wire decoding, presentation parsing, and encoding.

use core::fmt;

/// Error returned while decoding wire bytes or presentation text into DNS types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Input ended before the expected DNS structure completed.
    UnexpectedEof,
    /// Trailing bytes remained after decoding a complete DNS structure.
    TrailingBytes {
        /// Number of unconsumed bytes remaining.
        remaining: usize,
    },
    /// A label was empty in a non-root position.
    EmptyLabel,
    /// A label exceeded the RFC 1035 maximum of 63 octets.
    LabelTooLong {
        /// Observed label length in octets.
        len: usize,
    },
    /// Total uncompressed wire name exceeded the RFC 1035 maximum of 255 octets.
    NameTooLong {
        /// Observed wire length in octets.
        len: usize,
    },
    /// A compression pointer appeared where an uncompressed name was required.
    CompressionNotAllowed {
        /// Leading octet of the disallowed label length/tag.
        tag: u8,
    },
    /// A compression pointer formed a cycle or referenced itself.
    CompressionLoop,
    /// A compression pointer targeted an offset outside the message bounds.
    InvalidCompressionPointer {
        /// Decoded 14-bit target offset.
        offset: u16,
    },
    /// A compression pointer targeted an offset ahead of the pointer itself.
    ForwardCompressionPointer {
        /// Byte offset of the pointer in the message.
        from: usize,
        /// Decoded 14-bit target offset.
        target: u16,
    },
    /// A reserved label type tag (`0b01xxxxxx` or `0b10xxxxxx`) was encountered.
    InvalidLabelTag {
        /// Raw tag octet.
        tag: u8,
    },
    /// An escape sequence in presentation text was malformed.
    InvalidEscape,
    /// A TTL exceeded the RFC 2181 upper bound (`2^31 - 1`).
    TtlOutOfRange {
        /// Raw 32-bit TTL value.
        raw: u32,
    },
    /// An input violated a configured [`crate::ResourceLimits`] bound.
    ResourceLimitExceeded {
        /// Name of the exceeded resource limit.
        limit: &'static str,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of DNS input"),
            Self::TrailingBytes { remaining } => {
                write!(
                    f,
                    "unexpected trailing bytes in DNS input ({remaining} remaining)"
                )
            }
            Self::EmptyLabel => f.write_str("empty DNS label in non-root position"),
            Self::LabelTooLong { len } => {
                write!(f, "DNS label length {len} exceeds maximum of 63 octets")
            }
            Self::NameTooLong { len } => {
                write!(
                    f,
                    "DNS name wire length {len} exceeds maximum of 255 octets"
                )
            }
            Self::CompressionNotAllowed { tag } => {
                write!(
                    f,
                    "DNS compression pointer (0x{tag:02x}) not allowed in uncompressed name"
                )
            }
            Self::CompressionLoop => f.write_str("DNS compression pointer loop detected"),
            Self::InvalidCompressionPointer { offset } => {
                write!(
                    f,
                    "invalid DNS compression pointer target offset {offset} (out of bounds)"
                )
            }
            Self::ForwardCompressionPointer { from, target } => {
                write!(
                    f,
                    "forward DNS compression pointer from offset {from} to {target}"
                )
            }
            Self::InvalidLabelTag { tag } => {
                write!(f, "invalid DNS label length tag 0x{tag:02x}")
            }
            Self::InvalidEscape => f.write_str("invalid escape sequence in DNS presentation name"),
            Self::TtlOutOfRange { raw } => {
                write!(f, "DNS TTL {raw} exceeds RFC 2181 maximum of 2147483647")
            }
            Self::ResourceLimitExceeded { limit } => {
                write!(f, "DNS resource limit exceeded: {limit}")
            }
        }
    }
}

impl core::error::Error for DecodeError {}

/// Error returned while encoding DNS structures into wire buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// Destination buffer lacked capacity for the encoded bytes.
    BufferTooSmall {
        /// Required capacity in bytes.
        required: usize,
        /// Available capacity in bytes.
        available: usize,
    },
    /// Encoded output exceeded a configured [`crate::ResourceLimits`] bound.
    ResourceLimitExceeded {
        /// Name of the exceeded resource limit.
        limit: &'static str,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall {
                required,
                available,
            } => write!(
                f,
                "output buffer too small: need {required} bytes, have {available} bytes"
            ),
            Self::ResourceLimitExceeded { limit } => {
                write!(f, "DNS encode resource limit exceeded: {limit}")
            }
        }
    }
}

impl core::error::Error for EncodeError {}
