//! EDNS(0) `OPT` pseudo-record codecs (RFC 6891 section 6.1).
//!
//! [`OptRecordRef`] and [`OptFlags`] are pure `core` (`no_std`, zero heap allocations).

use alloc::vec::Vec;

use crate::codes::{RecordType, ResponseCode};
use crate::edns::option::{EdnsOption, EdnsOptionIter, validate_options_rdata};
use crate::error::{DecodeError, EncodeError};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Default EDNS(0) UDP payload size aligned with RFC 9715 / DNS Flag Day 2020.
pub const DEFAULT_EDNS_UDP_PAYLOAD_SIZE: u16 = 1232;

/// Bit mask for the EDNS(0) DNSSEC OK (`DO`) flag bit (RFC 3225 / RFC 6891).
const OPT_FLAG_DO: u16 = 0x8000;

/// Packed 16-bit EDNS(0) flags word (`Z` field in `OPT` TTL bytes 2..4).
///
/// Preserves all reserved bits losslessly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OptFlags(u16);

impl OptFlags {
    /// Wraps a raw 16-bit EDNS flags word.
    #[must_use]
    pub const fn from_u16(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the raw 16-bit EDNS flags word.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }

    /// Returns `true` when the DNSSEC OK (`DO`, `0x8000`) bit is set.
    #[must_use]
    pub const fn dnssec_ok(self) -> bool {
        (self.0 & OPT_FLAG_DO) != 0
    }

    /// Sets or clears the DNSSEC OK (`DO`, `0x8000`) bit.
    pub const fn set_dnssec_ok(&mut self, enabled: bool) {
        if enabled {
            self.0 |= OPT_FLAG_DO;
        } else {
            self.0 &= !OPT_FLAG_DO;
        }
    }
}

/// Borrowed, eagerly validated EDNS(0) `OPT` pseudo-record (pure `core`, zero heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptRecordRef<'a> {
    udp_payload_size: u16,
    extended_rcode: u8,
    version: u8,
    flags: OptFlags,
    raw_rdata: &'a [u8],
}

impl<'a> OptRecordRef<'a> {
    /// Decodes an `OPT` pseudo-record from its owner check, class/TTL fields, and RDATA cursor.
    ///
    /// Rejects non-root owner names with [`DecodeError::InvalidOptOwner`] and validates all
    /// enclosed option TLVs within a bounded `rdlength` sub-cursor.
    pub fn decode(
        owner_is_root: bool,
        udp_payload_size: u16,
        ttl_raw: u32,
        cursor: &mut WireCursor<'a>,
        rdlength: usize,
    ) -> Result<Self, DecodeError> {
        if !owner_is_root {
            return Err(DecodeError::InvalidOptOwner);
        }
        let mut sub = cursor.sub_cursor(rdlength)?;
        let raw_rdata = sub.read_slice(rdlength)?;
        validate_options_rdata(raw_rdata, cursor.limits().max_edns_options)?;
        let remaining = sub.remaining();
        if remaining != 0 {
            return Err(DecodeError::TrailingBytes { remaining });
        }
        let [extended_rcode, version, flags_hi, flags_lo] = ttl_raw.to_be_bytes();
        let flags = OptFlags::from_u16(u16::from_be_bytes([flags_hi, flags_lo]));
        Ok(Self {
            udp_payload_size,
            extended_rcode,
            version,
            flags,
            raw_rdata,
        })
    }

    /// Returns the advertised UDP payload size (`CLASS` field).
    #[must_use]
    pub const fn udp_payload_size(&self) -> u16 {
        self.udp_payload_size
    }

    /// Returns the advertised UDP payload size clamped to `512..=max_cap.max(512)` (RFC 6891).
    #[must_use]
    pub const fn effective_udp_payload_size(&self, max_cap: u16) -> u16 {
        let hi = if max_cap < 512 { 512 } else { max_cap };
        if self.udp_payload_size < 512 {
            512
        } else if self.udp_payload_size > hi {
            hi
        } else {
            self.udp_payload_size
        }
    }

    /// Returns the upper 8 bits of the extended `RCODE`.
    #[must_use]
    pub const fn extended_rcode(&self) -> u8 {
        self.extended_rcode
    }

    /// Combines a header low 4-bit `RCODE` with this record's upper 8-bit extended `RCODE`.
    #[must_use]
    pub const fn full_rcode(&self, header_rcode: u8) -> ResponseCode {
        ResponseCode::from_header_and_edns(header_rcode, self.extended_rcode)
    }

    /// Returns the EDNS version octet (`0` for EDNS(0)).
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the packed 16-bit EDNS flags word.
    #[must_use]
    pub const fn flags(&self) -> OptFlags {
        self.flags
    }

    /// Returns `true` when the DNSSEC OK (`DO`) flag is set.
    #[must_use]
    pub const fn dnssec_ok(&self) -> bool {
        self.flags.dnssec_ok()
    }

    /// Packs `(extended_rcode, version, flags)` into the 32-bit wire `TTL` field.
    #[must_use]
    pub const fn packed_ttl(&self) -> u32 {
        let [flags_hi, flags_lo] = self.flags.to_u16().to_be_bytes();
        u32::from_be_bytes([self.extended_rcode, self.version, flags_hi, flags_lo])
    }

    /// Returns the raw validated option RDATA bytes.
    #[must_use]
    pub const fn raw_rdata(&self) -> &'a [u8] {
        self.raw_rdata
    }

    /// Returns a zero-allocation iterator over the enclosed EDNS options.
    #[must_use]
    pub const fn options(&self) -> EdnsOptionIter<'a> {
        EdnsOptionIter::new(self.raw_rdata)
    }

    /// Encodes this `OPT` pseudo-record atomically into `writer`.
    ///
    /// Writes `[0x00]`, `RecordType::OPT`, `udp_payload_size`, `packed_ttl`, `rdlength`, and
    /// `raw_rdata`. Rejects `raw_rdata.len() > u16::MAX` with [`EncodeError::RDataTooLong`].
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let rdlen = self.raw_rdata.len();
        let rdlen_u16 =
            u16::try_from(rdlen).map_err(|_| EncodeError::RDataTooLong { len: rdlen })?;
        let start_pos = writer.position();
        let result = (|| {
            writer.write_u8(0)?; // root owner name (RFC 6891 section 6.1.2)
            writer.write_u16_be(RecordType::OPT.to_u16())?;
            writer.write_u16_be(self.udp_payload_size)?;
            writer.write_u32_be(self.packed_ttl())?;
            writer.write_u16_be(rdlen_u16)?;
            writer.write_bytes(self.raw_rdata)
        })();
        if result.is_err() {
            writer.truncate(start_pos);
        }
        result
    }

    /// Copies this borrowed pseudo-record into an owned [`OptRecord`].
    #[must_use]
    pub fn to_owned_opt(&self) -> OptRecord {
        OptRecord {
            udp_payload_size: self.udp_payload_size,
            extended_rcode: self.extended_rcode,
            version: self.version,
            flags: self.flags,
            options: self.options().map(|o| o.to_owned_option()).collect(),
        }
    }
}

/// Owned EDNS(0) `OPT` pseudo-record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OptRecord {
    udp_payload_size: u16,
    extended_rcode: u8,
    version: u8,
    flags: OptFlags,
    options: Vec<EdnsOption>,
}

impl Default for OptRecord {
    fn default() -> Self {
        Self::new(DEFAULT_EDNS_UDP_PAYLOAD_SIZE)
    }
}

impl OptRecord {
    /// Creates an EDNS(0) `OPT` record with the given UDP payload size and zeroed flags/options.
    #[must_use]
    pub const fn new(udp_payload_size: u16) -> Self {
        Self {
            udp_payload_size,
            extended_rcode: 0,
            version: 0,
            flags: OptFlags(0),
            options: Vec::new(),
        }
    }

    /// Sets the advertised UDP payload size.
    #[must_use]
    pub const fn with_udp_payload_size(mut self, udp_payload_size: u16) -> Self {
        self.udp_payload_size = udp_payload_size;
        self
    }

    /// Sets the upper 8 bits of the extended `RCODE`.
    #[must_use]
    pub const fn with_extended_rcode(mut self, extended_rcode: u8) -> Self {
        self.extended_rcode = extended_rcode;
        self
    }

    /// Sets the EDNS version octet.
    #[must_use]
    pub const fn with_version(mut self, version: u8) -> Self {
        self.version = version;
        self
    }

    /// Sets the packed 16-bit EDNS flags word.
    #[must_use]
    pub const fn with_flags(mut self, flags: OptFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Sets or clears the DNSSEC OK (`DO`) flag bit.
    #[must_use]
    pub const fn with_dnssec_ok(mut self, enabled: bool) -> Self {
        self.flags.set_dnssec_ok(enabled);
        self
    }

    /// Sets or clears the DNSSEC OK (`DO`) flag bit in place.
    pub const fn set_dnssec_ok(&mut self, enabled: bool) {
        self.flags.set_dnssec_ok(enabled);
    }

    /// Appends an [`EdnsOption`] to this `OPT` record.
    pub fn push_option(&mut self, option: EdnsOption) {
        self.options.push(option);
    }

    /// Returns the advertised UDP payload size.
    #[must_use]
    pub const fn udp_payload_size(&self) -> u16 {
        self.udp_payload_size
    }

    /// Returns the advertised UDP payload size clamped to `512..=max_cap.max(512)` (RFC 6891).
    #[must_use]
    pub const fn effective_udp_payload_size(&self, max_cap: u16) -> u16 {
        let hi = if max_cap < 512 { 512 } else { max_cap };
        if self.udp_payload_size < 512 {
            512
        } else if self.udp_payload_size > hi {
            hi
        } else {
            self.udp_payload_size
        }
    }

    /// Returns the upper 8 bits of the extended `RCODE`.
    #[must_use]
    pub const fn extended_rcode(&self) -> u8 {
        self.extended_rcode
    }

    /// Returns the EDNS version octet.
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the packed 16-bit EDNS flags word.
    #[must_use]
    pub const fn flags(&self) -> OptFlags {
        self.flags
    }

    /// Returns `true` when the DNSSEC OK (`DO`) flag is set.
    #[must_use]
    pub const fn dnssec_ok(&self) -> bool {
        self.flags.dnssec_ok()
    }

    /// Packs `(extended_rcode, version, flags)` into the 32-bit wire `TTL` field.
    #[must_use]
    pub const fn packed_ttl(&self) -> u32 {
        let [flags_hi, flags_lo] = self.flags.to_u16().to_be_bytes();
        u32::from_be_bytes([self.extended_rcode, self.version, flags_hi, flags_lo])
    }

    /// Returns the enclosed EDNS options slice.
    #[must_use]
    pub fn options(&self) -> &[EdnsOption] {
        &self.options
    }

    /// Encodes this `OPT` pseudo-record atomically into `writer`.
    ///
    /// Checks each option length and the summed `RDLENGTH` against `u16::MAX` before writing.
    /// On error, `writer` is restored to its prior position.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let mut total_rdlen = 0usize;
        for opt in &self.options {
            let opt_data_len = opt.data_len();
            if opt_data_len > usize::from(u16::MAX) {
                return Err(EncodeError::RDataTooLong { len: opt_data_len });
            }
            let entry_len = opt_data_len
                .checked_add(4)
                .ok_or(EncodeError::RDataTooLong { len: usize::MAX })?;
            total_rdlen = total_rdlen
                .checked_add(entry_len)
                .ok_or(EncodeError::RDataTooLong { len: usize::MAX })?;
        }
        let rdlen_u16 = u16::try_from(total_rdlen)
            .map_err(|_| EncodeError::RDataTooLong { len: total_rdlen })?;

        let start_pos = writer.position();
        let result = (|| {
            writer.write_u8(0)?; // root owner name
            writer.write_u16_be(RecordType::OPT.to_u16())?;
            writer.write_u16_be(self.udp_payload_size)?;
            writer.write_u32_be(self.packed_ttl())?;
            writer.write_u16_be(rdlen_u16)?;
            for opt in &self.options {
                opt.encode(writer)?;
            }
            Ok(())
        })();
        if result.is_err() {
            writer.truncate(start_pos);
        }
        result
    }
}

impl PartialEq<OptRecord> for OptRecordRef<'_> {
    fn eq(&self, other: &OptRecord) -> bool {
        if self.udp_payload_size != other.udp_payload_size
            || self.extended_rcode != other.extended_rcode
            || self.version != other.version
            || self.flags != other.flags
        {
            return false;
        }
        let mut left = self.options();
        let mut right = other.options.iter();
        loop {
            match (left.next(), right.next()) {
                (Some(a), Some(b)) => {
                    if a != *b {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    }
}

impl PartialEq<OptRecordRef<'_>> for OptRecord {
    fn eq(&self, other: &OptRecordRef<'_>) -> bool {
        other.eq(self)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::hash::{Hash, Hasher};

    use super::*;
    use crate::edns::option::{
        EdnsOptionCode, EdnsOptionRef, ExtendedDnsError, ExtendedDnsErrorCode,
    };
    use crate::limits::ResourceLimits;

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

    fn decode_full_opt(wire: &[u8]) -> Result<OptRecordRef<'_>, DecodeError> {
        let mut cursor = WireCursor::new(wire, ResourceLimits::DEFAULT)?;
        let owner = cursor.read_name()?;
        let rtype = RecordType::from_u16(cursor.read_u16_be()?);
        assert_eq!(rtype, RecordType::OPT);
        let payload = cursor.read_u16_be()?;
        let ttl = cursor.read_u32_be()?;
        let rdlen = usize::from(cursor.read_u16_be()?);
        OptRecordRef::decode(owner.is_root(), payload, ttl, &mut cursor, rdlen)
    }

    #[test]
    fn minimal_opt_and_badvers_extended_rcode() {
        let opt = OptRecord::default()
            .with_extended_rcode(1)
            .with_dnssec_ok(true);
        assert_eq!(opt.udp_payload_size(), DEFAULT_EDNS_UDP_PAYLOAD_SIZE);
        assert!(opt.dnssec_ok());

        let mut buf = [0u8; 32];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        opt.encode(&mut writer).unwrap();
        assert_eq!(
            writer.written(),
            &[
                0x00, // root
                0x00, 0x29, // TYPE OPT (41)
                0x04, 0xD0, // 1232
                0x01, 0x00, 0x80, 0x00, // ext_rcode=1, version=0, DO=1
                0x00, 0x00, // rdlength=0
            ]
        );

        let decoded = decode_full_opt(writer.written()).unwrap();
        assert_eq!(decoded, opt);
        assert_eq!(opt, decoded);
        assert_eq!(decoded.full_rcode(0), ResponseCode::BADVERS);
        assert_eq!(decoded.options().count(), 0);
        assert_eq!(decoded.to_owned_opt(), opt);
    }

    #[test]
    fn multiple_options_round_trip_and_hash_parity() {
        // RFC 7873 permits at most one COOKIE option per OPT record; verify 16/40-byte forms in
        // separate OPT records alongside the combined multi-option round-trip.
        for cookie_len in [8usize, 16, 40] {
            let mut single = OptRecord::new(1400);
            single.push_option(EdnsOption::Cookie(Box::from(vec![0x22u8; cookie_len])));
            let mut cbuf = [0u8; 64];
            let mut cw = WireWriter::new(&mut cbuf, ResourceLimits::DEFAULT);
            single.encode(&mut cw).unwrap();
            let cdec = decode_full_opt(cw.written()).unwrap();
            assert_eq!(cdec, single);
        }

        let mut opt = OptRecord::new(1400).with_dnssec_ok(true);
        opt.push_option(EdnsOption::Nsid(Box::from(&b"kul-01"[..])));
        opt.push_option(EdnsOption::Cookie(Box::from(&[0x11; 8][..])));
        opt.push_option(EdnsOption::ExtendedDnsError(ExtendedDnsError::new(
            ExtendedDnsErrorCode::FILTERED,
            Box::from(&b"policy block"[..]),
        )));
        opt.push_option(EdnsOption::Unknown {
            code: EdnsOptionCode::from_u16(65_001),
            data: Box::from(&[0xDE, 0xAD, 0xBE, 0xEF][..]),
        });

        let mut buf = [0u8; 256];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        opt.encode(&mut writer).unwrap();

        let decoded = decode_full_opt(writer.written()).unwrap();
        assert_eq!(decoded, opt);
        let opts_ref: Vec<EdnsOptionRef<'_>> = decoded.options().collect();
        assert_eq!(opts_ref.len(), opt.options().len());
        for (r, o) in opts_ref.iter().zip(opt.options().iter()) {
            assert_eq!(*r, *o);
            assert_eq!(hash_of(r), hash_of(o));
        }

        if let EdnsOptionRef::ExtendedDnsError(ede) = opts_ref[2] {
            assert_eq!(ede.info_code(), ExtendedDnsErrorCode::FILTERED);
            assert_eq!(ede.extra_text_str(), Some("policy block"));
        } else {
            panic!("expected ExtendedDnsError");
        }

        // Re-encode borrowed OptRecordRef and verify byte-for-byte identity.
        let mut out = [0u8; 256];
        let mut ow = WireWriter::new(&mut out, ResourceLimits::DEFAULT);
        decoded.encode(&mut ow).unwrap();
        assert_eq!(ow.written(), writer.written());
    }

    #[test]
    fn rejects_invalid_owner_truncated_tlv_cookie_and_ede_lengths() {
        let empty = [];
        let mut c = WireCursor::new(&empty, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            OptRecordRef::decode(false, 1232, 0, &mut c, 0),
            Err(DecodeError::InvalidOptOwner)
        );

        // Truncated option header (< 4 bytes).
        let short_hdr = [0x00, 0x03, 0x00];
        let mut sh = WireCursor::new(&short_hdr, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            OptRecordRef::decode(true, 1232, 0, &mut sh, short_hdr.len()),
            Err(DecodeError::UnexpectedEof)
        );

        // Option length exceeding remaining RDATA.
        let overrun = [0x00, 0x03, 0x00, 0x05, 0xAA, 0xBB];
        let mut ov = WireCursor::new(&overrun, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            OptRecordRef::decode(true, 1232, 0, &mut ov, overrun.len()),
            Err(DecodeError::UnexpectedEof)
        );

        // Invalid COOKIE lengths: 7, 12, 41.
        for bad_len in [7usize, 12usize, 41usize] {
            let mut rdata = Vec::with_capacity(4 + bad_len);
            rdata.extend_from_slice(&EdnsOptionCode::COOKIE.to_u16().to_be_bytes());
            rdata.extend_from_slice(&(bad_len as u16).to_be_bytes());
            rdata.extend_from_slice(&vec![0xAA; bad_len]);
            let mut cc = WireCursor::new(&rdata, ResourceLimits::DEFAULT).unwrap();
            assert!(matches!(
                OptRecordRef::decode(true, 1232, 0, &mut cc, rdata.len()),
                Err(DecodeError::InvalidEdnsOption { code: 10, .. })
            ));
        }

        // EXTENDED_DNS_ERROR < 2 bytes.
        let bad_ede = [0x00, 0x0F, 0x00, 0x01, 0x05];
        let mut ec = WireCursor::new(&bad_ede, ResourceLimits::DEFAULT).unwrap();
        assert!(matches!(
            OptRecordRef::decode(true, 1232, 0, &mut ec, bad_ede.len()),
            Err(DecodeError::InvalidEdnsOption { code: 15, .. })
        ));
    }

    #[test]
    fn atomic_encode_rollback_and_rdlength_overflow() {
        let mut opt = OptRecord::new(1232);
        opt.push_option(EdnsOption::Nsid(Box::from(&b"abcde"[..])));

        let mut tiny = [0u8; 15]; // header is 11 + 4 opt hdr = 15, needs 20
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(opt.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);

        // Summed option bytes > u16::MAX.
        let mut huge = OptRecord::new(1232);
        huge.push_option(EdnsOption::Unknown {
            code: EdnsOptionCode::from_u16(65_001),
            data: Box::from(vec![0u8; 40_000]),
        });
        huge.push_option(EdnsOption::Unknown {
            code: EdnsOptionCode::from_u16(65_002),
            data: Box::from(vec![0u8; 40_000]),
        });
        let mut buf = [0u8; 64];
        let mut w = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        assert_eq!(
            huge.encode(&mut w),
            Err(EncodeError::RDataTooLong { len: 80_008 })
        );
        assert_eq!(w.position(), 0);
    }
}
