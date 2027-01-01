//! Fixed 12-byte DNS message header and flags (RFC 1035 section 4.1.1, RFC 4035, RFC 6895).
//!
//! All types in this module are pure `core` (`no_std`, zero heap allocations).

use crate::codes::{OperationCode, ResponseCode};
use crate::error::{DecodeError, EncodeError};
use crate::limits::ResourceLimits;
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Fixed wire size of a DNS message header in bytes (RFC 1035 section 4.1.1).
pub const HEADER_LEN: usize = 12;

/// Bit mask for the query/response bit (`QR`, bit 15).
const FLAG_QR: u16 = 0x8000;
/// Bit mask for the 4-bit operation code (`OPCODE`, bits 14..=11).
const FLAG_OPCODE_MASK: u16 = 0x7800;
/// Shift for the `OPCODE` field.
const FLAG_OPCODE_SHIFT: u32 = 11;
/// Bit mask for the authoritative answer bit (`AA`, bit 10).
const FLAG_AA: u16 = 0x0400;
/// Bit mask for the truncation bit (`TC`, bit 9).
const FLAG_TC: u16 = 0x0200;
/// Bit mask for the recursion desired bit (`RD`, bit 8).
const FLAG_RD: u16 = 0x0100;
/// Bit mask for the recursion available bit (`RA`, bit 7).
const FLAG_RA: u16 = 0x0080;
/// Bit mask for the reserved zero bit (`Z`, bit 6).
const FLAG_Z: u16 = 0x0040;
/// Bit mask for the authentic data bit (`AD`, bit 5, RFC 4035).
const FLAG_AD: u16 = 0x0020;
/// Bit mask for the checking disabled bit (`CD`, bit 4, RFC 4035).
const FLAG_CD: u16 = 0x0010;
/// Bit mask for the low 4-bit response code (`RCODE`, bits 3..=0).
const FLAG_RCODE_MASK: u16 = 0x000F;

/// Sets or clears `mask` in `raw` based on `enabled`.
const fn set_flag_bit(raw: u16, mask: u16, enabled: bool) -> u16 {
    if enabled { raw | mask } else { raw & !mask }
}

/// Packed 16-bit DNS header flags word.
///
/// Preserves the reserved `Z` bit and unknown `OPCODE` / `RCODE` values losslessly on round-trip
/// per RFC 6895.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HeaderFlags(u16);

impl HeaderFlags {
    /// Wraps a raw 16-bit big-endian wire flags word without clearing reserved or unknown bits.
    #[must_use]
    pub const fn from_u16(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the raw 16-bit wire flags word.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }

    /// Constructs flags for a standard `QUERY` message (`QR = 0`, `OPCODE = QUERY`).
    #[must_use]
    pub const fn query(rd: bool) -> Self {
        Self(set_flag_bit(0, FLAG_RD, rd))
    }

    /// Constructs response flags derived from `query`.
    ///
    /// Sets `QR = 1` and `rcode.header_part()`, copies `OPCODE`, `RD`, and `CD` (RFC 4035), and
    /// clears `AA`, `TC`, `RA`, `Z`, and `AD`.
    #[must_use]
    pub const fn response_from(query: Self, rcode: ResponseCode) -> Self {
        let copied = query.0 & (FLAG_OPCODE_MASK | FLAG_RD | FLAG_CD);
        Self(FLAG_QR | copied | (rcode.header_part() as u16))
    }

    /// Returns `true` when `QR = 1` (response).
    #[must_use]
    pub const fn is_response(self) -> bool {
        (self.0 & FLAG_QR) != 0
    }

    /// Sets the `QR` bit.
    pub const fn set_response(&mut self, value: bool) {
        self.0 = set_flag_bit(self.0, FLAG_QR, value);
    }

    /// Returns the 4-bit `OPCODE` field.
    #[must_use]
    pub const fn opcode(self) -> OperationCode {
        OperationCode::from_u8(((self.0 & FLAG_OPCODE_MASK) >> FLAG_OPCODE_SHIFT) as u8)
    }

    /// Sets the 4-bit `OPCODE` field (masked to low 4 bits).
    pub const fn set_opcode(&mut self, opcode: OperationCode) {
        let bits = ((opcode.to_u8() & 0x0F) as u16) << FLAG_OPCODE_SHIFT;
        self.0 = (self.0 & !FLAG_OPCODE_MASK) | bits;
    }

    /// Returns `true` when `AA = 1` (authoritative answer).
    #[must_use]
    pub const fn is_authoritative(self) -> bool {
        (self.0 & FLAG_AA) != 0
    }

    /// Sets the `AA` bit.
    pub const fn set_authoritative(&mut self, value: bool) {
        self.0 = set_flag_bit(self.0, FLAG_AA, value);
    }

    /// Returns `true` when `TC = 1` (message truncated).
    #[must_use]
    pub const fn is_truncated(self) -> bool {
        (self.0 & FLAG_TC) != 0
    }

    /// Sets the `TC` bit.
    pub const fn set_truncated(&mut self, value: bool) {
        self.0 = set_flag_bit(self.0, FLAG_TC, value);
    }

    /// Returns `true` when `RD = 1` (recursion desired).
    #[must_use]
    pub const fn recursion_desired(self) -> bool {
        (self.0 & FLAG_RD) != 0
    }

    /// Sets the `RD` bit.
    pub const fn set_recursion_desired(&mut self, value: bool) {
        self.0 = set_flag_bit(self.0, FLAG_RD, value);
    }

    /// Returns `true` when `RA = 1` (recursion available).
    #[must_use]
    pub const fn recursion_available(self) -> bool {
        (self.0 & FLAG_RA) != 0
    }

    /// Sets the `RA` bit.
    pub const fn set_recursion_available(&mut self, value: bool) {
        self.0 = set_flag_bit(self.0, FLAG_RA, value);
    }

    /// Returns the reserved `Z` bit (RFC 6895).
    #[must_use]
    pub const fn z(self) -> bool {
        (self.0 & FLAG_Z) != 0
    }

    /// Sets the reserved `Z` bit.
    pub const fn set_z(&mut self, value: bool) {
        self.0 = set_flag_bit(self.0, FLAG_Z, value);
    }

    /// Returns `true` when `AD = 1` (authentic data, RFC 4035).
    #[must_use]
    pub const fn authentic_data(self) -> bool {
        (self.0 & FLAG_AD) != 0
    }

    /// Sets the `AD` bit.
    pub const fn set_authentic_data(&mut self, value: bool) {
        self.0 = set_flag_bit(self.0, FLAG_AD, value);
    }

    /// Returns `true` when `CD = 1` (checking disabled, RFC 4035).
    #[must_use]
    pub const fn checking_disabled(self) -> bool {
        (self.0 & FLAG_CD) != 0
    }

    /// Sets the `CD` bit.
    pub const fn set_checking_disabled(&mut self, value: bool) {
        self.0 = set_flag_bit(self.0, FLAG_CD, value);
    }

    /// Returns the low 4-bit `RCODE` field.
    #[must_use]
    pub const fn rcode(self) -> ResponseCode {
        ResponseCode::from_u16(self.0 & FLAG_RCODE_MASK)
    }

    /// Writes `rcode.header_part()` (low 4 bits) into the `RCODE` field.
    pub const fn set_rcode(&mut self, rcode: ResponseCode) {
        self.0 = (self.0 & !FLAG_RCODE_MASK) | (rcode.header_part() as u16);
    }
}

/// Fixed 12-byte DNS message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Header {
    /// 16-bit transaction identifier.
    pub id: u16,
    /// Packed 16-bit header flags word.
    pub flags: HeaderFlags,
    /// Number of entries in the Question section (`QDCOUNT`).
    pub qdcount: u16,
    /// Number of resource records in the Answer section (`ANCOUNT`).
    pub ancount: u16,
    /// Number of resource records in the Authority section (`NSCOUNT`).
    pub nscount: u16,
    /// Number of resource records in the Additional section (`ARCOUNT`).
    pub arcount: u16,
}

impl Header {
    /// Decodes a 12-byte header from `cursor` and enforces section and total record limits.
    ///
    /// Checks each of `qdcount`, `ancount`, `nscount`, and `arcount` against
    /// [`ResourceLimits::check_section_records`], and checks the sum of resource records
    /// (`ancount + nscount + arcount`) against [`ResourceLimits::check_total_records`].
    pub fn decode(cursor: &mut WireCursor<'_>) -> Result<Self, DecodeError> {
        let id = cursor.read_u16_be()?;
        let flags = HeaderFlags::from_u16(cursor.read_u16_be()?);
        let qdcount = cursor.read_u16_be()?;
        let ancount = cursor.read_u16_be()?;
        let nscount = cursor.read_u16_be()?;
        let arcount = cursor.read_u16_be()?;

        let limits = cursor.limits();
        limits.check_section_records(usize::from(qdcount))?;
        limits.check_section_records(usize::from(ancount))?;
        limits.check_section_records(usize::from(nscount))?;
        limits.check_section_records(usize::from(arcount))?;

        let total_entries = usize::from(qdcount)
            .checked_add(usize::from(ancount))
            .and_then(|v| v.checked_add(usize::from(nscount)))
            .and_then(|v| v.checked_add(usize::from(arcount)))
            .ok_or(DecodeError::ResourceLimitExceeded {
                limit: "max_total_records",
            })?;
        limits.check_total_records(total_entries)?;

        Ok(Self {
            id,
            flags,
            qdcount,
            ancount,
            nscount,
            arcount,
        })
    }

    /// Decodes the leading 12-byte header from `bytes` under `limits`.
    ///
    /// Trailing bytes after the header are permitted because DNS messages carry body sections.
    pub fn decode_bytes(bytes: &[u8], limits: ResourceLimits) -> Result<Self, DecodeError> {
        let mut cursor = WireCursor::new(bytes, limits)?;
        Self::decode(&mut cursor)
    }

    /// Encodes this header as 12 big-endian bytes into `writer`.
    ///
    /// On error, the writer position is restored to its value prior to this call.
    pub fn encode(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let start_pos = writer.position();
        let result = (|| {
            writer.write_u16_be(self.id)?;
            writer.write_u16_be(self.flags.to_u16())?;
            writer.write_u16_be(self.qdcount)?;
            writer.write_u16_be(self.ancount)?;
            writer.write_u16_be(self.nscount)?;
            writer.write_u16_be(self.arcount)
        })();
        if result.is_err() {
            writer.truncate(start_pos);
        }
        result
    }

    /// Combines the header's low 4-bit `RCODE` with an EDNS(0) upper 8-bit extended `RCODE`.
    #[must_use]
    pub const fn extended_rcode(&self, edns_high: u8) -> ResponseCode {
        ResponseCode::from_header_and_edns(self.flags.rcode().header_part(), edns_high)
    }

    /// Returns the checked sum of resource record counts (`ancount + nscount + arcount`).
    #[must_use]
    pub const fn total_resource_records(&self) -> Option<usize> {
        let Some(sum) = (self.ancount as usize).checked_add(self.nscount as usize) else {
            return None;
        };
        sum.checked_add(self.arcount as usize)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn flags_individual_bits_and_reserved_z_round_trip() {
        let mut flags = HeaderFlags::from_u16(0);
        assert!(!flags.is_response());
        assert_eq!(flags.opcode(), OperationCode::QUERY);
        assert!(!flags.is_authoritative());
        assert!(!flags.is_truncated());
        assert!(!flags.recursion_desired());
        assert!(!flags.recursion_available());
        assert!(!flags.z());
        assert!(!flags.authentic_data());
        assert!(!flags.checking_disabled());
        assert_eq!(flags.rcode(), ResponseCode::NOERROR);

        flags.set_response(true);
        assert_eq!(flags.to_u16(), 0x8000);
        flags.set_opcode(OperationCode::from_u8(13)); // unknown opcode preserved
        assert_eq!(flags.opcode(), OperationCode::from_u8(13));
        assert_eq!(flags.to_u16(), 0xE800);
        flags.set_authoritative(true);
        flags.set_truncated(true);
        flags.set_recursion_desired(true);
        flags.set_recursion_available(true);
        flags.set_z(true);
        flags.set_authentic_data(true);
        flags.set_checking_disabled(true);
        flags.set_rcode(ResponseCode::from_u16(14)); // unknown rcode preserved
        assert_eq!(flags.to_u16(), 0xEFFE);

        let rt = HeaderFlags::from_u16(flags.to_u16());
        assert!(rt.is_response());
        assert_eq!(rt.opcode(), OperationCode::from_u8(13));
        assert!(rt.is_authoritative());
        assert!(rt.is_truncated());
        assert!(rt.recursion_desired());
        assert!(rt.recursion_available());
        assert!(rt.z());
        assert!(rt.authentic_data());
        assert!(rt.checking_disabled());
        assert_eq!(rt.rcode(), ResponseCode::from_u16(14));
    }

    #[test]
    fn query_and_response_from_flags() {
        let mut query = HeaderFlags::query(true);
        query.set_opcode(OperationCode::NOTIFY);
        query.set_checking_disabled(true);
        query.set_authentic_data(true);
        query.set_z(true);
        query.set_truncated(true);
        query.set_authoritative(true);
        query.set_recursion_available(true);

        let resp = HeaderFlags::response_from(query, ResponseCode::NXDOMAIN);
        assert!(resp.is_response());
        assert_eq!(resp.opcode(), OperationCode::NOTIFY);
        assert!(resp.recursion_desired());
        assert!(resp.checking_disabled());
        assert!(!resp.is_authoritative());
        assert!(!resp.is_truncated());
        assert!(!resp.recursion_available());
        assert!(!resp.z());
        assert!(!resp.authentic_data());
        assert_eq!(resp.rcode(), ResponseCode::NXDOMAIN);
    }

    #[test]
    fn standard_query_and_authoritative_response_round_trip() {
        let query = Header {
            id: 0x1234,
            flags: HeaderFlags::query(true),
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        };
        let mut buf = [0u8; HEADER_LEN];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        query.encode(&mut writer).unwrap();
        assert_eq!(
            writer.written(),
            &[
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
            ]
        );
        let decoded = Header::decode_bytes(writer.written(), ResourceLimits::DEFAULT).unwrap();
        assert_eq!(decoded, query);
        assert_eq!(decoded.total_resource_records(), Some(0));

        let mut resp_flags = HeaderFlags::response_from(query.flags, ResponseCode::NXDOMAIN);
        resp_flags.set_authoritative(true);
        resp_flags.set_authentic_data(true);
        resp_flags.set_checking_disabled(true);
        let resp = Header {
            id: 0xABCD,
            flags: resp_flags,
            qdcount: 1,
            ancount: 2,
            nscount: 1,
            arcount: 1,
        };
        let mut rbuf = [0u8; HEADER_LEN + 4];
        let mut rwriter = WireWriter::new(&mut rbuf, ResourceLimits::DEFAULT);
        resp.encode(&mut rwriter).unwrap();
        rwriter.write_u32_be(0xDEADBEEF).unwrap(); // trailing body bytes allowed
        let rdecoded = Header::decode_bytes(rwriter.written(), ResourceLimits::DEFAULT).unwrap();
        assert_eq!(rdecoded, resp);
        assert_eq!(rdecoded.total_resource_records(), Some(4));
    }

    #[test]
    fn extended_rcode_combines_header_and_edns() {
        let header = Header {
            id: 1,
            flags: HeaderFlags::from_u16(0x8000), // QR=1, header RCODE=0
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 1,
        };
        assert_eq!(header.extended_rcode(1), ResponseCode::BADVERS);
    }

    #[test]
    fn enforces_strict_udp_section_and_total_rr_bounds() {
        // Exact boundary: qdcount+ancount+nscount+arcount=512 (max_total_records).
        let exact = Header {
            id: 0x0042,
            flags: HeaderFlags::query(true),
            qdcount: 256,
            ancount: 256,
            nscount: 0,
            arcount: 0,
        };
        let mut buf = [0u8; HEADER_LEN];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        exact.encode(&mut writer).unwrap();
        assert_eq!(
            Header::decode_bytes(writer.written(), ResourceLimits::STRICT_UDP).unwrap(),
            exact
        );

        // qdcount=257 exceeds max_section_records.
        let mut bad_qd = exact;
        bad_qd.qdcount = 257;
        writer.truncate(0);
        bad_qd.encode(&mut writer).unwrap();
        assert_eq!(
            Header::decode_bytes(writer.written(), ResourceLimits::STRICT_UDP),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            })
        );

        // ancount=257 exceeds max_section_records.
        let mut bad_an = exact;
        bad_an.ancount = 257;
        bad_an.nscount = 0;
        writer.truncate(0);
        bad_an.encode(&mut writer).unwrap();
        assert_eq!(
            Header::decode_bytes(writer.written(), ResourceLimits::STRICT_UDP),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            })
        );

        // qdcount + ancount + nscount + arcount = 513 exceeds max_total_records (512).
        let mut bad_total = exact;
        bad_total.arcount = 1;
        writer.truncate(0);
        bad_total.encode(&mut writer).unwrap();
        assert_eq!(
            Header::decode_bytes(writer.written(), ResourceLimits::STRICT_UDP),
            Err(DecodeError::ResourceLimitExceeded {
                limit: "max_total_records",
            })
        );
    }

    #[test]
    fn rejects_truncated_header_and_small_encode_buffer() {
        let full = [0u8; HEADER_LEN];
        for len in 0..HEADER_LEN {
            assert_eq!(
                Header::decode_bytes(&full[..len], ResourceLimits::DEFAULT),
                Err(DecodeError::UnexpectedEof)
            );
        }

        let header = Header::default();
        let mut small = [0u8; HEADER_LEN - 1];
        let mut writer = WireWriter::new(&mut small, ResourceLimits::DEFAULT);
        assert_eq!(
            header.encode(&mut writer),
            Err(EncodeError::BufferTooSmall {
                required: 2,
                available: 1,
            })
        );
        assert_eq!(writer.position(), 0);
    }
}
