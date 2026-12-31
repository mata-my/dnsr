//! Typed errors for DNS wire decoding, presentation parsing, and encoding.

use core::fmt;

use crate::codes::RecordType;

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
    /// A resource record's RDATA length did not match the fixed length required for its type.
    InvalidRDataLength {
        /// Resource record type being decoded.
        rtype: RecordType,
        /// Required length in bytes.
        expected: usize,
        /// Observed `RDLENGTH` in bytes.
        actual: usize,
    },
    /// A TXT record RDATA payload was empty (RFC 1035 section 3.3.14 requires at least one string).
    InvalidTxtLength,
    /// A DNSSEC `NSEC` or `NSEC3` type bitmap was malformed (RFC 4034 section 4.1.2).
    InvalidTypeBitmap {
        /// Reason the bitmap failed validation.
        reason: &'static str,
    },
    /// An EDNS(0) `OPT` pseudo-record had a non-root owner name (RFC 6891 section 6.1.2).
    InvalidOptOwner,
    /// A `SVCB` or `HTTPS` service parameter block was malformed (RFC 9460 section 2.2).
    InvalidSvcParam {
        /// Reason the service parameter block failed validation.
        reason: &'static str,
    },
    /// An EDNS(0) option inside an `OPT` record was malformed.
    InvalidEdnsOption {
        /// Numeric EDNS option code.
        code: u16,
        /// Reason the option failed validation.
        reason: &'static str,
    },
    /// More than one EDNS(0) `OPT` pseudo-record appeared in the message.
    DuplicateOptRecord,
    /// An EDNS(0) `OPT` pseudo-record appeared outside the Additional section.
    OptInWrongSection {
        /// Section name where the `OPT` record was encountered.
        section: &'static str,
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
            Self::InvalidRDataLength {
                rtype,
                expected,
                actual,
            } => write!(
                f,
                "invalid {rtype} RDATA length: expected {expected} bytes, got {actual} bytes"
            ),
            Self::InvalidTxtLength => {
                f.write_str("TXT RDATA must contain at least one character-string")
            }
            Self::InvalidTypeBitmap { reason } => {
                write!(f, "invalid DNSSEC type bitmap: {reason}")
            }
            Self::InvalidOptOwner => {
                f.write_str("EDNS OPT pseudo-record owner name must be root (.)")
            }
            Self::InvalidSvcParam { reason } => {
                write!(f, "invalid SVCB/HTTPS service parameter: {reason}")
            }
            Self::InvalidEdnsOption { code, reason } => {
                write!(f, "invalid EDNS option {code}: {reason}")
            }
            Self::DuplicateOptRecord => {
                f.write_str("message contains more than one EDNS OPT pseudo-record")
            }
            Self::OptInWrongSection { section } => {
                write!(
                    f,
                    "EDNS OPT pseudo-record not permitted in {section} section"
                )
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
    /// Encoded RDATA exceeded the 16-bit wire `RDLENGTH` limit (`65535` bytes).
    RDataTooLong {
        /// Encoded RDATA length in bytes.
        len: usize,
    },
    /// A message builder method was called out of RFC 1035 section order.
    InvalidSectionOrder,
    /// Attempted to attach more than one EDNS(0) `OPT` pseudo-record to a message.
    DuplicateOptRecord,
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
            Self::RDataTooLong { len } => {
                write!(
                    f,
                    "encoded RDATA length {len} exceeds 16-bit wire limit of 65535 bytes"
                )
            }
            Self::InvalidSectionOrder => {
                f.write_str("DNS message section appended out of RFC 1035 order")
            }
            Self::DuplicateOptRecord => {
                f.write_str("cannot attach more than one EDNS OPT pseudo-record")
            }
            Self::ResourceLimitExceeded { limit } => {
                write!(f, "DNS encode resource limit exceeded: {limit}")
            }
        }
    }
}

impl core::error::Error for EncodeError {}
