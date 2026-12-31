//! Borrowed (`RDataRef<'a>`) and owned (`RData`) P0 DNS resource record data enums.

use core::net::{Ipv4Addr, Ipv6Addr};

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::name::Name;
use crate::rdata::mx::{Mx, MxRef};
use crate::rdata::soa::{Soa, SoaRef};
use crate::rdata::txt::{Txt, TxtRef};
use crate::rdata::unknown::{UnknownRData, UnknownRDataRef};
use crate::wire::compression::{CompressedNameRef, CompressionTable};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Borrowed, zero-allocation DNS resource record data (pure `core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RDataRef<'a> {
    /// IPv4 address (`A`, RFC 1035).
    A(Ipv4Addr),
    /// IPv6 address (`AAAA`, RFC 3596).
    AAAA(Ipv6Addr),
    /// Authoritative name server (`NS`, RFC 1035).
    NS(CompressedNameRef<'a>),
    /// Start of authority (`SOA`, RFC 1035).
    SOA(SoaRef<'a>),
    /// Canonical name alias (`CNAME`, RFC 1035).
    CNAME(CompressedNameRef<'a>),
    /// Domain name pointer (`PTR`, RFC 1035).
    PTR(CompressedNameRef<'a>),
    /// Mail exchange (`MX`, RFC 1035).
    MX(MxRef<'a>),
    /// Character-string text (`TXT`, RFC 1035).
    TXT(TxtRef<'a>),
    /// Lossless unknown record data (RFC 3597).
    Unknown(UnknownRDataRef<'a>),
}

impl<'a> RDataRef<'a> {
    /// Returns the DNS [`RecordType`] represented by this value.
    #[must_use]
    pub const fn rdata_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::AAAA(_) => RecordType::AAAA,
            Self::NS(_) => RecordType::NS,
            Self::SOA(_) => RecordType::SOA,
            Self::CNAME(_) => RecordType::CNAME,
            Self::PTR(_) => RecordType::PTR,
            Self::MX(_) => RecordType::MX,
            Self::TXT(_) => RecordType::TXT,
            Self::Unknown(u) => u.rtype(),
        }
    }

    /// Decodes exactly `rdlength` bytes of RDATA for `rtype` from `cursor`.
    ///
    /// Uses a bounded sub-cursor so backward compression pointers inside well-known RFC 1035
    /// types resolve against the full message while direct reads cannot cross `rdlength`.
    /// Returns [`DecodeError::TrailingBytes`] if any bytes inside `rdlength` remain unconsumed.
    pub fn decode(
        rtype: RecordType,
        cursor: &mut WireCursor<'a>,
        rdlength: usize,
    ) -> Result<Self, DecodeError> {
        let mut sub = cursor.sub_cursor(rdlength)?;
        let value = match rtype {
            RecordType::A => {
                if rdlength != 4 {
                    return Err(DecodeError::InvalidRDataLength {
                        rtype,
                        expected: 4,
                        actual: rdlength,
                    });
                }
                let octets: [u8; 4] = sub
                    .read_slice(4)?
                    .try_into()
                    .map_err(|_| DecodeError::UnexpectedEof)?;
                Self::A(Ipv4Addr::from(octets))
            }
            RecordType::AAAA => {
                if rdlength != 16 {
                    return Err(DecodeError::InvalidRDataLength {
                        rtype,
                        expected: 16,
                        actual: rdlength,
                    });
                }
                let octets: [u8; 16] = sub
                    .read_slice(16)?
                    .try_into()
                    .map_err(|_| DecodeError::UnexpectedEof)?;
                Self::AAAA(Ipv6Addr::from(octets))
            }
            RecordType::NS => Self::NS(sub.read_name()?),
            RecordType::SOA => Self::SOA(SoaRef::decode(&mut sub)?),
            RecordType::CNAME => Self::CNAME(sub.read_name()?),
            RecordType::PTR => Self::PTR(sub.read_name()?),
            RecordType::MX => Self::MX(MxRef::decode(&mut sub)?),
            RecordType::TXT => Self::TXT(TxtRef::decode(&mut sub, rdlength)?),
            _ => Self::Unknown(UnknownRDataRef::decode(rtype, &mut sub, rdlength)?),
        };
        let remaining = sub.remaining();
        if remaining != 0 {
            return Err(DecodeError::TrailingBytes { remaining });
        }
        Ok(value)
    }

    /// Encodes this RDATA with uncompressed domain names preserving original case.
    ///
    /// Returns the number of RDATA bytes written. On error, `writer` is restored to its prior
    /// position.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<usize, EncodeError> {
        encode_atomic(writer, None, None, |w, _| match self {
            Self::A(ip) => w.write_bytes(&ip.octets()),
            Self::AAAA(ip) => w.write_bytes(&ip.octets()),
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => w.write_compressed_name_uncompressed(*n),
            Self::SOA(soa) => soa.encode_uncompressed_inner(w),
            Self::MX(mx) => mx.encode_uncompressed_inner(w),
            Self::TXT(txt) => txt.encode(w),
            Self::Unknown(u) => u.encode(w),
        })
    }

    /// Encodes this RDATA using RFC 1035 section 4.1.4 compression only for well-known RFC 1035
    /// types (`NS`, `CNAME`, `PTR`, `SOA`, `MX`). `Unknown` payloads are written verbatim.
    ///
    /// Returns the number of RDATA bytes written. On error, both `writer` and `table` are
    /// restored to their prior states.
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<usize, EncodeError> {
        let worst_case = match self {
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => Some(n.uncompressed_wire_len()),
            Self::MX(mx) => Some(mx.exchange().uncompressed_wire_len().saturating_add(2)),
            Self::SOA(_) => None,
            Self::A(_) | Self::AAAA(_) | Self::TXT(_) | Self::Unknown(_) => Some(0),
        };
        encode_atomic(writer, Some(table), worst_case, |w, t| match self {
            Self::A(ip) => w.write_bytes(&ip.octets()),
            Self::AAAA(ip) => w.write_bytes(&ip.octets()),
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => match t {
                Some(tbl) => w.write_compressed_name_compressed(*n, tbl),
                None => w.write_compressed_name_uncompressed(*n),
            },
            Self::SOA(soa) => match t {
                Some(tbl) => soa.encode_compressed_inner(w, tbl),
                None => soa.encode_uncompressed_inner(w),
            },
            Self::MX(mx) => match t {
                Some(tbl) => mx.encode_compressed_inner(w, tbl),
                None => mx.encode_uncompressed_inner(w),
            },
            Self::TXT(txt) => txt.encode(w),
            Self::Unknown(u) => u.encode(w),
        })
    }

    /// Encodes this RDATA in RFC 4034 section 6.2 canonical wire form (uncompressed lowercase
    /// domain names for well-known RFC 1035 types).
    ///
    /// Returns the number of RDATA bytes written. On error, `writer` is restored to its prior
    /// position.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<usize, EncodeError> {
        encode_atomic(writer, None, None, |w, _| match self {
            Self::A(ip) => w.write_bytes(&ip.octets()),
            Self::AAAA(ip) => w.write_bytes(&ip.octets()),
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => w.write_compressed_name_canonical(*n),
            Self::SOA(soa) => soa.encode_canonical_inner(w),
            Self::MX(mx) => mx.encode_canonical_inner(w),
            Self::TXT(txt) => txt.encode(w),
            Self::Unknown(u) => u.encode(w),
        })
    }

    /// Copies this borrowed value into an owned [`RData`].
    #[must_use]
    pub fn to_owned_rdata(&self) -> RData {
        match self {
            Self::A(ip) => RData::A(*ip),
            Self::AAAA(ip) => RData::AAAA(*ip),
            Self::NS(n) => RData::NS(n.to_owned_name()),
            Self::SOA(soa) => RData::SOA(soa.to_owned_soa()),
            Self::CNAME(n) => RData::CNAME(n.to_owned_name()),
            Self::PTR(n) => RData::PTR(n.to_owned_name()),
            Self::MX(mx) => RData::MX(mx.to_owned_mx()),
            Self::TXT(txt) => RData::TXT(txt.to_owned_txt()),
            Self::Unknown(u) => RData::Unknown(u.to_owned_unknown()),
        }
    }
}

impl PartialEq<RData> for RDataRef<'_> {
    fn eq(&self, other: &RData) -> bool {
        match (self, other) {
            (Self::A(a), RData::A(b)) => a == b,
            (Self::AAAA(a), RData::AAAA(b)) => a == b,
            (Self::NS(a), RData::NS(b))
            | (Self::CNAME(a), RData::CNAME(b))
            | (Self::PTR(a), RData::PTR(b)) => a == b,
            (Self::SOA(a), RData::SOA(b)) => a == b,
            (Self::MX(a), RData::MX(b)) => a == b,
            (Self::TXT(a), RData::TXT(b)) => a == b,
            (Self::Unknown(a), RData::Unknown(b)) => a == b,
            _ => false,
        }
    }
}

impl PartialEq<RDataRef<'_>> for RData {
    fn eq(&self, other: &RDataRef<'_>) -> bool {
        other.eq(self)
    }
}

/// Owned DNS resource record data.
///
/// Variant ordering matches [`RDataRef`] so derived [`core::hash::Hash`] outputs are identical
/// for equal borrowed and owned values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RData {
    /// IPv4 address (`A`, RFC 1035).
    A(Ipv4Addr),
    /// IPv6 address (`AAAA`, RFC 3596).
    AAAA(Ipv6Addr),
    /// Authoritative name server (`NS`, RFC 1035).
    NS(Name),
    /// Start of authority (`SOA`, RFC 1035).
    SOA(Soa),
    /// Canonical name alias (`CNAME`, RFC 1035).
    CNAME(Name),
    /// Domain name pointer (`PTR`, RFC 1035).
    PTR(Name),
    /// Mail exchange (`MX`, RFC 1035).
    MX(Mx),
    /// Character-string text (`TXT`, RFC 1035).
    TXT(Txt),
    /// Lossless unknown record data (RFC 3597).
    Unknown(UnknownRData),
}

impl RData {
    /// Returns the DNS [`RecordType`] represented by this value.
    #[must_use]
    pub const fn rdata_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::AAAA(_) => RecordType::AAAA,
            Self::NS(_) => RecordType::NS,
            Self::SOA(_) => RecordType::SOA,
            Self::CNAME(_) => RecordType::CNAME,
            Self::PTR(_) => RecordType::PTR,
            Self::MX(_) => RecordType::MX,
            Self::TXT(_) => RecordType::TXT,
            Self::Unknown(u) => u.rtype(),
        }
    }

    /// Encodes this RDATA with uncompressed domain names preserving original case.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<usize, EncodeError> {
        encode_atomic(writer, None, None, |w, _| match self {
            Self::A(ip) => w.write_bytes(&ip.octets()),
            Self::AAAA(ip) => w.write_bytes(&ip.octets()),
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => {
                w.write_name_uncompressed(n.as_name_ref())
            }
            Self::SOA(soa) => soa.encode_uncompressed_inner(w),
            Self::MX(mx) => mx.encode_uncompressed_inner(w),
            Self::TXT(txt) => txt.encode(w),
            Self::Unknown(u) => u.encode(w),
        })
    }

    /// Encodes this RDATA using RFC 1035 section 4.1.4 compression only for well-known RFC 1035
    /// types (`NS`, `CNAME`, `PTR`, `SOA`, `MX`). `Unknown` payloads are written verbatim.
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<usize, EncodeError> {
        let worst_case = match self {
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => Some(n.wire_len()),
            Self::MX(mx) => Some(mx.exchange.wire_len().saturating_add(2)),
            Self::SOA(_) => None,
            Self::A(_) | Self::AAAA(_) | Self::TXT(_) | Self::Unknown(_) => Some(0),
        };
        encode_atomic(writer, Some(table), worst_case, |w, t| match self {
            Self::A(ip) => w.write_bytes(&ip.octets()),
            Self::AAAA(ip) => w.write_bytes(&ip.octets()),
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => match t {
                Some(tbl) => w.write_name_compressed(n.as_name_ref(), tbl),
                None => w.write_name_uncompressed(n.as_name_ref()),
            },
            Self::SOA(soa) => match t {
                Some(tbl) => soa.encode_compressed_inner(w, tbl),
                None => soa.encode_uncompressed_inner(w),
            },
            Self::MX(mx) => match t {
                Some(tbl) => mx.encode_compressed_inner(w, tbl),
                None => mx.encode_uncompressed_inner(w),
            },
            Self::TXT(txt) => txt.encode(w),
            Self::Unknown(u) => u.encode(w),
        })
    }

    /// Encodes this RDATA in RFC 4034 section 6.2 canonical wire form.
    pub fn encode_canonical(&self, writer: &mut WireWriter<'_>) -> Result<usize, EncodeError> {
        encode_atomic(writer, None, None, |w, _| match self {
            Self::A(ip) => w.write_bytes(&ip.octets()),
            Self::AAAA(ip) => w.write_bytes(&ip.octets()),
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => w.write_name_canonical(n.as_name_ref()),
            Self::SOA(soa) => soa.encode_canonical_inner(w),
            Self::MX(mx) => mx.encode_canonical_inner(w),
            Self::TXT(txt) => txt.encode(w),
            Self::Unknown(u) => u.encode(w),
        })
    }
}

/// Runs an RDATA write atomically, restoring `writer` and `table` on any error or `> u16::MAX`
/// output. When `worst_case_len` is `Some(n)` and fits within remaining capacity and `u16::MAX`,
/// skips cloning `CompressionTable` (valid for single-name and fixed-size payloads).
pub(crate) fn encode_atomic<F>(
    writer: &mut WireWriter<'_>,
    mut table: Option<&mut CompressionTable>,
    worst_case_len: Option<usize>,
    encode_fn: F,
) -> Result<usize, EncodeError>
where
    F: FnOnce(&mut WireWriter<'_>, Option<&mut CompressionTable>) -> Result<(), EncodeError>,
{
    let start_pos = writer.position();
    let needs_backup = match worst_case_len {
        Some(len) => writer.remaining() < len || len > usize::from(u16::MAX),
        None => true,
    };
    let table_backup = if needs_backup {
        table.as_ref().map(|t| (**t).clone())
    } else {
        None
    };
    let result = encode_fn(writer, table.as_deref_mut());
    if let Err(err) = result {
        writer.truncate(start_pos);
        if let (Some(tbl), Some(backup)) = (table, table_backup) {
            *tbl = backup;
        }
        return Err(err);
    }

    let written = writer.position().saturating_sub(start_pos);
    if written > usize::from(u16::MAX) {
        writer.truncate(start_pos);
        if let (Some(tbl), Some(backup)) = (table, table_backup) {
            *tbl = backup;
        }
        return Err(EncodeError::RDataTooLong { len: written });
    }
    Ok(written)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::hash::{Hash, Hasher};

    use super::*;
    use crate::limits::ResourceLimits;
    use crate::serial::Serial;
    use crate::ttl::Ttl;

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

    #[test]
    fn a_and_aaaa_round_trip_and_length_checks() {
        let a_owned = RData::A(Ipv4Addr::new(192, 0, 2, 1));
        let mut buf = [0u8; 32];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let a_len = a_owned.encode_uncompressed(&mut writer).unwrap();
        assert_eq!(a_len, 4);
        assert_eq!(writer.written(), &[192, 0, 2, 1]);
        let mut cursor = WireCursor::new(writer.written(), ResourceLimits::DEFAULT).unwrap();
        let a_ref = RDataRef::decode(RecordType::A, &mut cursor, 4).unwrap();
        assert_eq!(a_ref, a_owned);
        assert_eq!(a_owned, a_ref);
        assert_eq!(hash_of(&a_ref), hash_of(&a_owned));
        assert_eq!(a_ref.to_owned_rdata(), a_owned);

        // Wrong A lengths.
        for bad_len in [3usize, 5usize] {
            let raw = vec![0u8; bad_len];
            let mut c = WireCursor::new(&raw, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(
                RDataRef::decode(RecordType::A, &mut c, bad_len),
                Err(DecodeError::InvalidRDataLength {
                    rtype: RecordType::A,
                    expected: 4,
                    actual: bad_len,
                })
            );
        }

        let aaaa_owned = RData::AAAA("2001:db8::1".parse().unwrap());
        writer.truncate(0);
        let aaaa_len = aaaa_owned.encode_uncompressed(&mut writer).unwrap();
        assert_eq!(aaaa_len, 16);
        let mut c6 = WireCursor::new(writer.written(), ResourceLimits::DEFAULT).unwrap();
        let aaaa_ref = RDataRef::decode(RecordType::AAAA, &mut c6, 16).unwrap();
        assert_eq!(aaaa_ref, aaaa_owned);
        assert_eq!(hash_of(&aaaa_ref), hash_of(&aaaa_owned));

        for bad_len in [15usize, 17usize] {
            let raw = vec![0u8; bad_len];
            let mut c = WireCursor::new(&raw, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(
                RDataRef::decode(RecordType::AAAA, &mut c, bad_len),
                Err(DecodeError::InvalidRDataLength {
                    rtype: RecordType::AAAA,
                    expected: 16,
                    actual: bad_len,
                })
            );
        }
    }

    #[test]
    fn name_rdata_compression_canonical_and_trailing_check() {
        for rtype in [RecordType::NS, RecordType::CNAME, RecordType::PTR] {
            let name = Name::from_presentation("NS1.Example.COM.").unwrap();
            let owned = match rtype {
                RecordType::NS => RData::NS(name.clone()),
                RecordType::CNAME => RData::CNAME(name.clone()),
                _ => RData::PTR(name.clone()),
            };

            // Compressed encode referencing earlier `example.com.`.
            let mut buf = [0u8; 64];
            let mut table = CompressionTable::new();
            let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
            let ex = Name::from_presentation("example.com.").unwrap();
            writer
                .write_name_compressed(ex.as_name_ref(), &mut table)
                .unwrap();
            let rd_off = writer.position();
            let rd_len = owned.encode_compressed(&mut writer, &mut table).unwrap();
            // \3NS1 (4) + ptr(0) (2) = 6 bytes.
            assert_eq!(rd_len, 6);

            let mut cursor =
                WireCursor::with_offset(writer.written(), rd_off, ResourceLimits::DEFAULT).unwrap();
            let rref = RDataRef::decode(rtype, &mut cursor, rd_len).unwrap();
            assert_eq!(rref.rdata_type(), rtype);
            assert_eq!(rref, owned);
            assert_eq!(hash_of(&rref), hash_of(&owned));

            // Canonical lowercase uncompressed encode.
            let mut canon = [0u8; 64];
            let mut cwriter = WireWriter::new(&mut canon, ResourceLimits::DEFAULT);
            rref.encode_canonical(&mut cwriter).unwrap();
            assert_eq!(cwriter.written(), b"\x03ns1\x07example\x03com\x00");

            // Trailing byte inside rdlength must fail.
            let mut with_trailing = writer.written().to_vec();
            with_trailing.push(0xFF);
            let mut tc =
                WireCursor::with_offset(&with_trailing, rd_off, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(
                RDataRef::decode(rtype, &mut tc, rd_len + 1),
                Err(DecodeError::TrailingBytes { remaining: 1 })
            );

            // Forward pointer escaping rdlength must fail.
            let mut esc =
                WireCursor::with_offset(writer.written(), rd_off, ResourceLimits::DEFAULT).unwrap();
            assert_eq!(
                RDataRef::decode(rtype, &mut esc, rd_len - 1),
                Err(DecodeError::UnexpectedEof)
            );
        }
    }

    #[test]
    fn soa_compressed_canonical_and_msb_minimum_round_trip() {
        let msb_minimum = 0x8000_0123u32;
        let soa = Soa {
            mname: Name::from_presentation("NS1.Example.COM.").unwrap(),
            rname: Name::from_presentation("HostMaster.Example.COM.").unwrap(),
            serial: Serial::new(2026123101),
            refresh: 7200,
            retry: 900,
            expire: 1_209_600,
            minimum: msb_minimum,
        };
        assert_eq!(soa.minimum_ttl(), Ttl::ZERO);
        let owned = RData::SOA(soa.clone());

        let mut buf = [0u8; 128];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let rd_len = owned.encode_compressed(&mut writer, &mut table).unwrap();
        // mname (17) + `\10HostMaster` (11) + ptr(4) (2) + 20-byte tail = 50.
        assert_eq!(rd_len, 50);

        let mut cursor = WireCursor::new(writer.written(), ResourceLimits::DEFAULT).unwrap();
        let rref = RDataRef::decode(RecordType::SOA, &mut cursor, rd_len).unwrap();
        assert_eq!(rref, owned);
        assert_eq!(hash_of(&rref), hash_of(&owned));
        if let RDataRef::SOA(s) = rref {
            assert_eq!(s.minimum(), msb_minimum);
            assert_eq!(s.minimum_ttl(), Ttl::ZERO);
            assert_eq!(s.serial(), Serial::new(2026123101));
        } else {
            panic!("expected SOA variant");
        }

        // Canonical lowercase uncompressed encode.
        let mut canon = [0u8; 128];
        let mut cwriter = WireWriter::new(&mut canon, ResourceLimits::DEFAULT);
        let canon_len = rref.encode_canonical(&mut cwriter).unwrap();
        let expected_mname = b"\x03ns1\x07example\x03com\x00";
        let expected_rname = b"\x0ahostmaster\x07example\x03com\x00";
        assert_eq!(canon_len, expected_mname.len() + expected_rname.len() + 20);
        assert!(cwriter.written().starts_with(expected_mname));
        assert!(cwriter.written()[expected_mname.len()..].starts_with(expected_rname));

        // Truncated inside 20-byte fixed tail.
        let mut tc =
            WireCursor::new(&writer.written()[..rd_len - 1], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::SOA, &mut tc, rd_len - 1),
            Err(DecodeError::UnexpectedEof)
        );
    }

    #[test]
    fn mx_compressed_canonical_and_truncated() {
        let mx = Mx::new(10, Name::from_presentation("MAIL.Example.COM.").unwrap());
        let owned = RData::MX(mx);

        let mut buf = [0u8; 64];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let ex = Name::from_presentation("example.com.").unwrap();
        writer
            .write_name_compressed(ex.as_name_ref(), &mut table)
            .unwrap();
        let rd_off = writer.position();
        let rd_len = owned.encode_compressed(&mut writer, &mut table).unwrap();
        // preference (2) + `\4MAIL` (5) + ptr(0) (2) = 9.
        assert_eq!(rd_len, 9);

        let mut cursor =
            WireCursor::with_offset(writer.written(), rd_off, ResourceLimits::DEFAULT).unwrap();
        let rref = RDataRef::decode(RecordType::MX, &mut cursor, rd_len).unwrap();
        assert_eq!(rref, owned);
        assert_eq!(hash_of(&rref), hash_of(&owned));

        let mut canon = [0u8; 64];
        let mut cwriter = WireWriter::new(&mut canon, ResourceLimits::DEFAULT);
        rref.encode_canonical(&mut cwriter).unwrap();
        assert_eq!(cwriter.written(), b"\x00\x0a\x04mail\x07example\x03com\x00");

        let mut trunc = WireCursor::new(&[0x00], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::MX, &mut trunc, 1),
            Err(DecodeError::UnexpectedEof)
        );
    }

    #[test]
    fn txt_chunks_empty_string_binary_and_errors() {
        // Multi-string > 255 bytes total via two chunks.
        let mut raw = Vec::new();
        raw.push(200);
        raw.extend_from_slice(&[b'a'; 200]);
        raw.push(100);
        raw.extend_from_slice(&[b'b'; 100]);
        let mut cursor = WireCursor::new(&raw, ResourceLimits::DEFAULT).unwrap();
        let rref = RDataRef::decode(RecordType::TXT, &mut cursor, raw.len()).unwrap();
        let owned = rref.to_owned_rdata();
        assert_eq!(rref, owned);
        assert_eq!(hash_of(&rref), hash_of(&owned));
        if let RDataRef::TXT(t) = rref {
            let chunks: Vec<&[u8]> = t.iter().collect();
            assert_eq!(chunks.len(), 2);
            assert_eq!(chunks[0].len(), 200);
            assert_eq!(chunks[1].len(), 100);
        } else {
            panic!("expected TXT variant");
        }

        // Single empty string `[0x00]`.
        let empty_str = [0x00];
        let mut c_empty = WireCursor::new(&empty_str, ResourceLimits::DEFAULT).unwrap();
        let t_empty = RDataRef::decode(RecordType::TXT, &mut c_empty, 1).unwrap();
        if let RDataRef::TXT(t) = t_empty {
            let chunks: Vec<&[u8]> = t.iter().collect();
            assert_eq!(chunks, vec![&[][..]]);
        } else {
            panic!("expected TXT variant");
        }

        // Binary octets preserved verbatim.
        let binary = [0x03, 0x00, 0xFF, 0xC0];
        let txt_owned = Txt::from_wire(&binary).unwrap();
        assert_eq!(txt_owned.as_wire(), &binary);
        assert_eq!(
            txt_owned.as_ref().iter().collect::<Vec<_>>(),
            vec![&[0x00, 0xFF, 0xC0][..]]
        );

        // Empty TXT RDATA (`rdlength == 0`) rejected.
        let mut c_zero = WireCursor::new(&[], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::TXT, &mut c_zero, 0),
            Err(DecodeError::InvalidTxtLength)
        );

        // Truncated chunk claiming 10 bytes when 5 remain.
        let truncated = [10, b'a', b'b', b'c', b'd', b'e'];
        let mut c_trunc = WireCursor::new(&truncated, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::TXT, &mut c_trunc, truncated.len()),
            Err(DecodeError::UnexpectedEof)
        );
    }

    #[test]
    fn unknown_preserves_pointer_like_bytes_verbatim_and_rejects_oversize() {
        let rtype = RecordType::from_u16(65_000);
        let payload = [0xC0, 0x0C, 0x01, 0x02];
        let owned = RData::Unknown(UnknownRData::from_slice(rtype, &payload));

        let mut buf = [0u8; 32];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let ex = Name::from_presentation("example.com.").unwrap();
        writer
            .write_name_compressed(ex.as_name_ref(), &mut table)
            .unwrap();
        let off = writer.position();
        let written = owned.encode_compressed(&mut writer, &mut table).unwrap();
        assert_eq!(written, payload.len());
        assert_eq!(&writer.written()[off..], &payload);

        let mut cursor =
            WireCursor::with_offset(writer.written(), off, ResourceLimits::DEFAULT).unwrap();
        let rref = RDataRef::decode(rtype, &mut cursor, payload.len()).unwrap();
        assert_eq!(rref.rdata_type(), rtype);
        assert_eq!(rref, owned);
        assert_eq!(hash_of(&rref), hash_of(&owned));

        // Oversized RDATA (> u16::MAX) rejected on encode.
        let too_big = UnknownRData::from_slice(rtype, &vec![0u8; usize::from(u16::MAX) + 1]);
        let mut huge_buf = vec![0u8; usize::from(u16::MAX) + 16];
        let mut huge_writer = WireWriter::new(&mut huge_buf, ResourceLimits::DEFAULT);
        assert_eq!(
            too_big.encode(&mut huge_writer),
            Err(EncodeError::RDataTooLong {
                len: usize::from(u16::MAX) + 1,
            })
        );
    }

    #[test]
    fn encode_atomic_rollback_restores_writer_and_table() {
        let soa = Soa {
            mname: Name::from_presentation("ns1.example.com.").unwrap(),
            rname: Name::from_presentation("admin.example.com.").unwrap(),
            serial: Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 1,
        };
        let rdata_soa = RData::SOA(soa.clone());
        let ex = Name::from_presentation("example.com.").unwrap();
        let dummy = [0u8; 64];

        let mut small = [0u8; 20];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut small, ResourceLimits::DEFAULT);
        assert!(
            rdata_soa
                .encode_compressed(&mut writer, &mut table)
                .is_err()
        );
        assert_eq!(writer.position(), 0);
        assert_eq!(table.lookup(&dummy, dummy.len(), ex.as_name_ref(), 4), None);

        // Direct Soa::encode_compressed rollback.
        let mut soa_buf = [0u8; 20];
        let mut soa_table = CompressionTable::new();
        let mut soa_writer = WireWriter::new(&mut soa_buf, ResourceLimits::DEFAULT);
        assert!(
            soa.encode_compressed(&mut soa_writer, &mut soa_table)
                .is_err()
        );
        assert_eq!(soa_writer.position(), 0);
        assert_eq!(
            soa_table.lookup(&dummy, dummy.len(), ex.as_name_ref(), 4),
            None
        );

        // Direct Mx::encode_compressed rollback (leaves neither preference bytes nor table entries).
        let mx = Mx::new(10, Name::from_presentation("mail.example.com.").unwrap());
        let mut mx_buf = [0u8; 10];
        let mut mx_table = CompressionTable::new();
        let mut mx_writer = WireWriter::new(&mut mx_buf, ResourceLimits::DEFAULT);
        assert!(mx.encode_compressed(&mut mx_writer, &mut mx_table).is_err());
        assert_eq!(mx_writer.position(), 0);
        assert_eq!(
            mx_table.lookup(&dummy, dummy.len(), ex.as_name_ref(), 4),
            None
        );
    }
}
