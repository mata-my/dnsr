//! DNS `TSIG` (Transaction Signature) record data (RFC 8945 section 4.2, RFC 3597 section 4).
//!
//! `algorithm_name` must never use wire name compression on encode or decode, and preserves case
//! in canonical wire form. Cryptographic MAC verification lives outside `dnsr-proto`.

use alloc::boxed::Box;

use crate::error::{DecodeError, EncodeError};
use crate::name::{Name, NameRef};
use crate::rdata::types::{encode_atomic, read_uncompressed_name};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Maximum 48-bit unsigned `TSIG` `time_signed` timestamp (`2^48 - 1`, RFC 8945 section 4.2).
pub const MAX_TSIG_TIME_SIGNED: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Borrowed, zero-allocation `TSIG` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TsigRef<'a> {
    algorithm_name: NameRef<'a>,
    time_signed: u64,
    fudge: u16,
    mac: &'a [u8],
    original_id: u16,
    error: u16,
    other: &'a [u8],
}

impl<'a> TsigRef<'a> {
    /// Decodes a `TSIG` record from `cursor`, rejecting compressed `algorithm_name` pointers.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let algorithm_name = read_uncompressed_name(cursor)?;
        let time_bytes = cursor.read_slice(6)?;
        let mut padded = [0u8; 8];
        if let Some(dst) = padded.get_mut(2..8) {
            dst.copy_from_slice(time_bytes);
        }
        let time_signed = u64::from_be_bytes(padded);
        let fudge = cursor.read_u16_be()?;
        let mac_len = usize::from(cursor.read_u16_be()?);
        let mac = cursor.read_slice(mac_len)?;
        let original_id = cursor.read_u16_be()?;
        let error = cursor.read_u16_be()?;
        let other_len = usize::from(cursor.read_u16_be()?);
        let other = cursor.read_slice(other_len)?;
        Ok(Self {
            algorithm_name,
            time_signed,
            fudge,
            mac,
            original_id,
            error,
            other,
        })
    }

    /// Returns the uncompressed TSIG algorithm domain name.
    #[must_use]
    pub const fn algorithm_name(&self) -> NameRef<'a> {
        self.algorithm_name
    }

    /// Returns the 48-bit signing timestamp (seconds since Unix epoch).
    #[must_use]
    pub const fn time_signed(&self) -> u64 {
        self.time_signed
    }

    /// Returns the permitted clock skew in seconds (`Fudge`).
    #[must_use]
    pub const fn fudge(&self) -> u16 {
        self.fudge
    }

    /// Returns the raw MAC bytes.
    #[must_use]
    pub const fn mac(&self) -> &'a [u8] {
        self.mac
    }

    /// Returns the original DNS header message ID.
    #[must_use]
    pub const fn original_id(&self) -> u16 {
        self.original_id
    }

    /// Returns the 16-bit TSIG error code.
    #[must_use]
    pub const fn error(&self) -> u16 {
        self.error
    }

    /// Returns the raw `Other Data` bytes (e.g. 6-byte server time on `BADTIME`).
    #[must_use]
    pub const fn other(&self) -> &'a [u8] {
        self.other
    }

    /// Encodes this `TSIG` record atomically into `writer`.
    ///
    /// Rejects `time_signed > MAX_TSIG_TIME_SIGNED` and `mac`/`other` lengths exceeding `u16::MAX`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        encode_atomic(writer, None, None, |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        if self.time_signed > MAX_TSIG_TIME_SIGNED {
            return Err(EncodeError::ResourceLimitExceeded {
                limit: "tsig_time_signed",
            });
        }
        let mac_len = u16::try_from(self.mac.len()).map_err(|_| EncodeError::RDataTooLong {
            len: self.mac.len(),
        })?;
        let other_len = u16::try_from(self.other.len()).map_err(|_| EncodeError::RDataTooLong {
            len: self.other.len(),
        })?;
        let time_bytes = self.time_signed.to_be_bytes();
        let Some(time_48) = time_bytes.get(2..8) else {
            return Err(EncodeError::ResourceLimitExceeded {
                limit: "tsig_time_signed",
            });
        };

        writer.write_name_uncompressed(self.algorithm_name)?;
        writer.write_bytes(time_48)?;
        writer.write_u16_be(self.fudge)?;
        writer.write_u16_be(mac_len)?;
        writer.write_bytes(self.mac)?;
        writer.write_u16_be(self.original_id)?;
        writer.write_u16_be(self.error)?;
        writer.write_u16_be(other_len)?;
        writer.write_bytes(self.other)
    }

    /// Copies this value into an owned [`Tsig`].
    #[must_use]
    pub fn to_owned_tsig(&self) -> Tsig {
        Tsig {
            algorithm_name: self.algorithm_name.to_owned_name(),
            time_signed: self.time_signed,
            fudge: self.fudge,
            mac: Box::from(self.mac),
            original_id: self.original_id,
            error: self.error,
            other: Box::from(self.other),
        }
    }
}

impl PartialEq<Tsig> for TsigRef<'_> {
    fn eq(&self, other: &Tsig) -> bool {
        self.algorithm_name == other.algorithm_name.as_name_ref()
            && self.time_signed == other.time_signed
            && self.fudge == other.fudge
            && self.mac == &*other.mac
            && self.original_id == other.original_id
            && self.error == other.error
            && self.other == &*other.other
    }
}

impl PartialEq<TsigRef<'_>> for Tsig {
    fn eq(&self, other: &TsigRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `TSIG` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tsig {
    /// Uncompressed TSIG algorithm domain name.
    pub algorithm_name: Name,
    /// 48-bit signing timestamp (`<= MAX_TSIG_TIME_SIGNED`).
    pub time_signed: u64,
    /// Permitted clock skew in seconds.
    pub fudge: u16,
    /// Raw MAC bytes (`<= 65535`).
    pub mac: Box<[u8]>,
    /// Original DNS header message ID.
    pub original_id: u16,
    /// 16-bit TSIG error code.
    pub error: u16,
    /// Raw `Other Data` bytes (`<= 65535`).
    pub other: Box<[u8]>,
}

impl Tsig {
    /// Borrows this value as a [`TsigRef`].
    #[must_use]
    pub fn as_ref_tsig(&self) -> TsigRef<'_> {
        TsigRef {
            algorithm_name: self.algorithm_name.as_name_ref(),
            time_signed: self.time_signed,
            fudge: self.fudge,
            mac: &self.mac,
            original_id: self.original_id,
            error: self.error,
            other: &self.other,
        }
    }

    /// Encodes this `TSIG` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_tsig().encode(writer)
    }
}
