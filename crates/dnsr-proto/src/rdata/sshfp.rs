//! DNS `SSHFP` (SSH Fingerprint) record data (RFC 4255 section 3.1).

use alloc::boxed::Box;

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::rdata::types::encode_atomic;
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Fixed prefix size before `fingerprint` (`algorithm` + `fp_type`).
const SSHFP_HEADER_LEN: usize = 2;

/// Borrowed, zero-allocation `SSHFP` RDATA (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SshfpRef<'a> {
    algorithm: u8,
    fp_type: u8,
    fingerprint: &'a [u8],
}

impl<'a> SshfpRef<'a> {
    /// Decodes `rdlength` bytes of `SSHFP` RDATA from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>, rdlength: usize) -> Result<Self, DecodeError> {
        if rdlength < SSHFP_HEADER_LEN {
            return Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::SSHFP,
                expected: SSHFP_HEADER_LEN,
                actual: rdlength,
            });
        }
        let algorithm = cursor.read_u8()?;
        let fp_type = cursor.read_u8()?;
        let fp_len = rdlength.saturating_sub(SSHFP_HEADER_LEN);
        let fingerprint = cursor.read_slice(fp_len)?;
        Ok(Self {
            algorithm,
            fp_type,
            fingerprint,
        })
    }

    /// Returns the SSH public key algorithm identifier.
    #[must_use]
    pub const fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// Returns the fingerprint hash type identifier.
    #[must_use]
    pub const fn fp_type(&self) -> u8 {
        self.fp_type
    }

    /// Returns the raw fingerprint bytes.
    #[must_use]
    pub const fn fingerprint(&self) -> &'a [u8] {
        self.fingerprint
    }

    /// Encodes this `SSHFP` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let worst_case = self.fingerprint.len().saturating_add(SSHFP_HEADER_LEN);
        encode_atomic(writer, None, Some(worst_case), |w, _| self.encode_inner(w)).map(|_| ())
    }

    pub(crate) fn encode_inner(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        writer.write_u8(self.algorithm)?;
        writer.write_u8(self.fp_type)?;
        writer.write_bytes(self.fingerprint)
    }

    /// Copies this value into an owned [`Sshfp`].
    #[must_use]
    pub fn to_owned_sshfp(&self) -> Sshfp {
        Sshfp {
            algorithm: self.algorithm,
            fp_type: self.fp_type,
            fingerprint: Box::from(self.fingerprint),
        }
    }
}

impl PartialEq<Sshfp> for SshfpRef<'_> {
    fn eq(&self, other: &Sshfp) -> bool {
        self.algorithm == other.algorithm
            && self.fp_type == other.fp_type
            && self.fingerprint == &*other.fingerprint
    }
}

impl PartialEq<SshfpRef<'_>> for Sshfp {
    fn eq(&self, other: &SshfpRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned `SSHFP` RDATA.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sshfp {
    /// SSH public key algorithm identifier.
    pub algorithm: u8,
    /// Fingerprint hash type identifier.
    pub fp_type: u8,
    /// Raw fingerprint bytes.
    pub fingerprint: Box<[u8]>,
}

impl Sshfp {
    /// Creates an owned `SSHFP` RDATA value.
    #[must_use]
    pub const fn new(algorithm: u8, fp_type: u8, fingerprint: Box<[u8]>) -> Self {
        Self {
            algorithm,
            fp_type,
            fingerprint,
        }
    }

    /// Borrows this value as an [`SshfpRef`].
    #[must_use]
    pub fn as_ref_sshfp(&self) -> SshfpRef<'_> {
        SshfpRef {
            algorithm: self.algorithm,
            fp_type: self.fp_type,
            fingerprint: &self.fingerprint,
        }
    }

    /// Encodes this `SSHFP` record atomically into `writer`.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        self.as_ref_sshfp().encode(writer)
    }
}
