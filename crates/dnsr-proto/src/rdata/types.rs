//! Borrowed (`RDataRef<'a>`) and owned (`RData`) P0 DNS resource record data enums.

use core::net::{Ipv4Addr, Ipv6Addr};

use crate::codes::RecordType;
use crate::error::{DecodeError, EncodeError};
use crate::name::{Name, NameRef};
use crate::rdata::caa::{Caa, CaaRef};
use crate::rdata::dnskey::{Dnskey, DnskeyRef};
use crate::rdata::ds::{Ds, DsRef};
use crate::rdata::mx::{Mx, MxRef};
use crate::rdata::naptr::{Naptr, NaptrRef};
use crate::rdata::nsec::{Nsec, NsecRef};
use crate::rdata::nsec3::{Nsec3, Nsec3Ref};
use crate::rdata::nsec3param::{Nsec3Param, Nsec3ParamRef};
use crate::rdata::rrsig::{Rrsig, RrsigRef};
use crate::rdata::soa::{Soa, SoaRef};
use crate::rdata::srv::{Srv, SrvRef};
use crate::rdata::sshfp::{Sshfp, SshfpRef};
use crate::rdata::svcb::{Svcb, SvcbRef};
use crate::rdata::tlsa::{Tlsa, TlsaRef};
use crate::rdata::tsig::{Tsig, TsigRef};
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
    /// DNSSEC public key (`DNSKEY`, RFC 4034).
    DNSKEY(DnskeyRef<'a>),
    /// Delegation signer (`DS`, RFC 4034).
    DS(DsRef<'a>),
    /// DNSSEC signature (`RRSIG`, RFC 4034).
    RRSIG(RrsigRef<'a>),
    /// Next secure record (`NSEC`, RFC 4034).
    NSEC(NsecRef<'a>),
    /// Next secure record v3 (`NSEC3`, RFC 5155).
    NSEC3(Nsec3Ref<'a>),
    /// Service locator (`SRV`, RFC 2782).
    SRV(SrvRef<'a>),
    /// Certification authority authorization (`CAA`, RFC 8659).
    CAA(CaaRef<'a>),
    /// Delegation name (`DNAME`, RFC 6672).
    DNAME(NameRef<'a>),
    /// Naming authority pointer (`NAPTR`, RFC 2915 / RFC 3403).
    NAPTR(NaptrRef<'a>),
    /// DANE TLS certificate association (`TLSA`, RFC 6698).
    TLSA(TlsaRef<'a>),
    /// SSH public key fingerprint (`SSHFP`, RFC 4255).
    SSHFP(SshfpRef<'a>),
    /// Service binding (`SVCB`, RFC 9460).
    SVCB(SvcbRef<'a>),
    /// HTTPS service binding (`HTTPS`, RFC 9460).
    HTTPS(SvcbRef<'a>),
    /// NSEC3 parameters (`NSEC3PARAM`, RFC 5155).
    NSEC3PARAM(Nsec3ParamRef<'a>),
    /// Child DS (`CDS`, RFC 7344).
    CDS(DsRef<'a>),
    /// Child DNSKEY (`CDNSKEY`, RFC 7344).
    CDNSKEY(DnskeyRef<'a>),
    /// Transaction signature (`TSIG`, RFC 8945).
    TSIG(TsigRef<'a>),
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
            Self::DNSKEY(_) => RecordType::DNSKEY,
            Self::DS(_) => RecordType::DS,
            Self::RRSIG(_) => RecordType::RRSIG,
            Self::NSEC(_) => RecordType::NSEC,
            Self::NSEC3(_) => RecordType::NSEC3,
            Self::SRV(_) => RecordType::SRV,
            Self::CAA(_) => RecordType::CAA,
            Self::DNAME(_) => RecordType::DNAME,
            Self::NAPTR(_) => RecordType::NAPTR,
            Self::TLSA(_) => RecordType::TLSA,
            Self::SSHFP(_) => RecordType::SSHFP,
            Self::SVCB(_) => RecordType::SVCB,
            Self::HTTPS(_) => RecordType::HTTPS,
            Self::NSEC3PARAM(_) => RecordType::NSEC3PARAM,
            Self::CDS(_) => RecordType::CDS,
            Self::CDNSKEY(_) => RecordType::CDNSKEY,
            Self::TSIG(_) => RecordType::TSIG,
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
            RecordType::DNSKEY => Self::DNSKEY(DnskeyRef::decode(&mut sub, rdlength)?),
            RecordType::DS => Self::DS(DsRef::decode(&mut sub, rdlength)?),
            RecordType::RRSIG => Self::RRSIG(RrsigRef::decode(&mut sub)?),
            RecordType::NSEC => Self::NSEC(NsecRef::decode(&mut sub)?),
            RecordType::NSEC3 => Self::NSEC3(Nsec3Ref::decode(&mut sub)?),
            RecordType::SRV => Self::SRV(SrvRef::decode(&mut sub)?),
            RecordType::CAA => Self::CAA(CaaRef::decode(&mut sub)?),
            RecordType::DNAME => Self::DNAME(read_uncompressed_name(&mut sub)?),
            RecordType::NAPTR => Self::NAPTR(NaptrRef::decode(&mut sub)?),
            RecordType::TLSA => Self::TLSA(TlsaRef::decode(&mut sub, rdlength)?),
            RecordType::SSHFP => Self::SSHFP(SshfpRef::decode(&mut sub, rdlength)?),
            RecordType::SVCB => Self::SVCB(SvcbRef::decode(rtype, &mut sub)?),
            RecordType::HTTPS => Self::HTTPS(SvcbRef::decode(rtype, &mut sub)?),
            RecordType::NSEC3PARAM => Self::NSEC3PARAM(Nsec3ParamRef::decode(&mut sub)?),
            RecordType::CDS => {
                Self::CDS(DsRef::decode(&mut sub, rdlength).map_err(|err| match err {
                    DecodeError::InvalidRDataLength {
                        expected, actual, ..
                    } => DecodeError::InvalidRDataLength {
                        rtype: RecordType::CDS,
                        expected,
                        actual,
                    },
                    other => other,
                })?)
            }
            RecordType::CDNSKEY => Self::CDNSKEY(DnskeyRef::decode(&mut sub, rdlength).map_err(
                |err| match err {
                    DecodeError::InvalidRDataLength {
                        expected, actual, ..
                    } => DecodeError::InvalidRDataLength {
                        rtype: RecordType::CDNSKEY,
                        expected,
                        actual,
                    },
                    other => other,
                },
            )?),
            RecordType::TSIG => Self::TSIG(TsigRef::decode(&mut sub)?),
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
            Self::DNSKEY(k) => k.encode_inner(w),
            Self::DS(d) => d.encode_inner(w),
            Self::RRSIG(r) => r.encode_uncompressed_inner(w),
            Self::NSEC(n) => n.encode_inner(w),
            Self::NSEC3(n) => n.encode_inner(w),
            Self::SRV(s) => s.encode_uncompressed_inner(w),
            Self::CAA(c) => c.encode_inner(w),
            Self::DNAME(d) => w.write_name_uncompressed(*d),
            Self::NAPTR(n) => n.encode_uncompressed_inner(w),
            Self::TLSA(t) => t.encode_inner(w),
            Self::SSHFP(s) => s.encode_inner(w),
            Self::SVCB(s) | Self::HTTPS(s) => s.encode_inner(w),
            Self::NSEC3PARAM(n) => n.encode_inner(w),
            Self::CDS(d) => d.encode_inner(w),
            Self::CDNSKEY(k) => k.encode_inner(w),
            Self::TSIG(t) => t.encode_inner(w),
            Self::Unknown(u) => u.encode(w),
        })
    }

    /// Encodes this RDATA using RFC 1035 section 4.1.4 compression only for well-known RFC 1035
    /// types (`NS`, `CNAME`, `PTR`, `SOA`, `MX`). DNSSEC, P1, and `Unknown` payloads are never
    /// compressed (RFC 3597 section 4).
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
            Self::A(_)
            | Self::AAAA(_)
            | Self::TXT(_)
            | Self::DNSKEY(_)
            | Self::DS(_)
            | Self::RRSIG(_)
            | Self::NSEC(_)
            | Self::NSEC3(_)
            | Self::SRV(_)
            | Self::CAA(_)
            | Self::DNAME(_)
            | Self::NAPTR(_)
            | Self::TLSA(_)
            | Self::SSHFP(_)
            | Self::SVCB(_)
            | Self::HTTPS(_)
            | Self::NSEC3PARAM(_)
            | Self::CDS(_)
            | Self::CDNSKEY(_)
            | Self::TSIG(_)
            | Self::Unknown(_) => Some(0),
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
            Self::DNSKEY(k) | Self::CDNSKEY(k) => k.encode_inner(w),
            Self::DS(d) | Self::CDS(d) => d.encode_inner(w),
            Self::RRSIG(r) => r.encode_uncompressed_inner(w),
            Self::NSEC(n) => n.encode_inner(w),
            Self::NSEC3(n) => n.encode_inner(w),
            Self::SRV(s) => s.encode_uncompressed_inner(w),
            Self::CAA(c) => c.encode_inner(w),
            Self::DNAME(d) => w.write_name_uncompressed(*d),
            Self::NAPTR(n) => n.encode_uncompressed_inner(w),
            Self::TLSA(t) => t.encode_inner(w),
            Self::SSHFP(s) => s.encode_inner(w),
            Self::SVCB(s) | Self::HTTPS(s) => s.encode_inner(w),
            Self::NSEC3PARAM(n) => n.encode_inner(w),
            Self::TSIG(t) => t.encode_inner(w),
            Self::Unknown(u) => u.encode(w),
        })
    }

    /// Encodes this RDATA in RFC 4034 section 6.2 canonical wire form (uncompressed lowercase
    /// domain names for well-known RFC 1035 types, `RRSIG.signer_name`, `SRV.target`, `DNAME`,
    /// and `NAPTR.replacement`; `NSEC.next_domain_name`, `SVCB`/`HTTPS.target_name`, and
    /// `TSIG.algorithm_name` preserve case).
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
            Self::DNSKEY(k) | Self::CDNSKEY(k) => k.encode_inner(w),
            Self::DS(d) | Self::CDS(d) => d.encode_inner(w),
            Self::RRSIG(r) => r.encode_canonical_inner(w),
            Self::NSEC(n) => n.encode_inner(w),
            Self::NSEC3(n) => n.encode_inner(w),
            Self::SRV(s) => s.encode_canonical_inner(w),
            Self::CAA(c) => c.encode_inner(w),
            Self::DNAME(d) => w.write_name_canonical(*d),
            Self::NAPTR(n) => n.encode_canonical_inner(w),
            Self::TLSA(t) => t.encode_inner(w),
            Self::SSHFP(s) => s.encode_inner(w),
            Self::SVCB(s) | Self::HTTPS(s) => s.encode_inner(w),
            Self::NSEC3PARAM(n) => n.encode_inner(w),
            Self::TSIG(t) => t.encode_inner(w),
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
            Self::DNSKEY(k) => RData::DNSKEY(k.to_owned_dnskey()),
            Self::DS(d) => RData::DS(d.to_owned_ds()),
            Self::RRSIG(r) => RData::RRSIG(r.to_owned_rrsig()),
            Self::NSEC(n) => RData::NSEC(n.to_owned_nsec()),
            Self::NSEC3(n) => RData::NSEC3(n.to_owned_nsec3()),
            Self::SRV(s) => RData::SRV(s.to_owned_srv()),
            Self::CAA(c) => RData::CAA(c.to_owned_caa()),
            Self::DNAME(d) => RData::DNAME(d.to_owned_name()),
            Self::NAPTR(n) => RData::NAPTR(n.to_owned_naptr()),
            Self::TLSA(t) => RData::TLSA(t.to_owned_tlsa()),
            Self::SSHFP(s) => RData::SSHFP(s.to_owned_sshfp()),
            Self::SVCB(s) => RData::SVCB(s.to_owned_svcb()),
            Self::HTTPS(s) => RData::HTTPS(s.to_owned_svcb()),
            Self::NSEC3PARAM(n) => RData::NSEC3PARAM(n.to_owned_nsec3param()),
            Self::CDS(d) => RData::CDS(d.to_owned_ds()),
            Self::CDNSKEY(k) => RData::CDNSKEY(k.to_owned_dnskey()),
            Self::TSIG(t) => RData::TSIG(t.to_owned_tsig()),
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
            (Self::DNSKEY(a), RData::DNSKEY(b)) | (Self::CDNSKEY(a), RData::CDNSKEY(b)) => a == b,
            (Self::DS(a), RData::DS(b)) | (Self::CDS(a), RData::CDS(b)) => a == b,
            (Self::RRSIG(a), RData::RRSIG(b)) => a == b,
            (Self::NSEC(a), RData::NSEC(b)) => a == b,
            (Self::NSEC3(a), RData::NSEC3(b)) => a == b,
            (Self::SRV(a), RData::SRV(b)) => a == b,
            (Self::CAA(a), RData::CAA(b)) => a == b,
            (Self::DNAME(a), RData::DNAME(b)) => *a == b.as_name_ref(),
            (Self::NAPTR(a), RData::NAPTR(b)) => a == b,
            (Self::TLSA(a), RData::TLSA(b)) => a == b,
            (Self::SSHFP(a), RData::SSHFP(b)) => a == b,
            (Self::SVCB(a), RData::SVCB(b)) | (Self::HTTPS(a), RData::HTTPS(b)) => a == b,
            (Self::NSEC3PARAM(a), RData::NSEC3PARAM(b)) => a == b,
            (Self::TSIG(a), RData::TSIG(b)) => a == b,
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
    /// DNSSEC public key (`DNSKEY`, RFC 4034).
    DNSKEY(Dnskey),
    /// Delegation signer (`DS`, RFC 4034).
    DS(Ds),
    /// DNSSEC signature (`RRSIG`, RFC 4034).
    RRSIG(Rrsig),
    /// Next secure record (`NSEC`, RFC 4034).
    NSEC(Nsec),
    /// Next secure record v3 (`NSEC3`, RFC 5155).
    NSEC3(Nsec3),
    /// Service locator (`SRV`, RFC 2782).
    SRV(Srv),
    /// Certification authority authorization (`CAA`, RFC 8659).
    CAA(Caa),
    /// Delegation name (`DNAME`, RFC 6672).
    DNAME(Name),
    /// Naming authority pointer (`NAPTR`, RFC 2915 / RFC 3403).
    NAPTR(Naptr),
    /// DANE TLS certificate association (`TLSA`, RFC 6698).
    TLSA(Tlsa),
    /// SSH public key fingerprint (`SSHFP`, RFC 4255).
    SSHFP(Sshfp),
    /// Service binding (`SVCB`, RFC 9460).
    SVCB(Svcb),
    /// HTTPS service binding (`HTTPS`, RFC 9460).
    HTTPS(Svcb),
    /// NSEC3 parameters (`NSEC3PARAM`, RFC 5155).
    NSEC3PARAM(Nsec3Param),
    /// Child DS (`CDS`, RFC 7344).
    CDS(Ds),
    /// Child DNSKEY (`CDNSKEY`, RFC 7344).
    CDNSKEY(Dnskey),
    /// Transaction signature (`TSIG`, RFC 8945).
    TSIG(Tsig),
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
            Self::DNSKEY(_) => RecordType::DNSKEY,
            Self::DS(_) => RecordType::DS,
            Self::RRSIG(_) => RecordType::RRSIG,
            Self::NSEC(_) => RecordType::NSEC,
            Self::NSEC3(_) => RecordType::NSEC3,
            Self::SRV(_) => RecordType::SRV,
            Self::CAA(_) => RecordType::CAA,
            Self::DNAME(_) => RecordType::DNAME,
            Self::NAPTR(_) => RecordType::NAPTR,
            Self::TLSA(_) => RecordType::TLSA,
            Self::SSHFP(_) => RecordType::SSHFP,
            Self::SVCB(_) => RecordType::SVCB,
            Self::HTTPS(_) => RecordType::HTTPS,
            Self::NSEC3PARAM(_) => RecordType::NSEC3PARAM,
            Self::CDS(_) => RecordType::CDS,
            Self::CDNSKEY(_) => RecordType::CDNSKEY,
            Self::TSIG(_) => RecordType::TSIG,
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
            Self::DNSKEY(k) | Self::CDNSKEY(k) => k.as_ref_dnskey().encode_inner(w),
            Self::DS(d) | Self::CDS(d) => d.as_ref_ds().encode_inner(w),
            Self::RRSIG(r) => r.as_ref_rrsig().encode_uncompressed_inner(w),
            Self::NSEC(n) => n.as_ref_nsec().encode_inner(w),
            Self::NSEC3(n) => n.as_ref_nsec3().encode_inner(w),
            Self::SRV(s) => s.as_ref_srv().encode_uncompressed_inner(w),
            Self::CAA(c) => c.as_ref_caa().encode_inner(w),
            Self::DNAME(d) => w.write_name_uncompressed(d.as_name_ref()),
            Self::NAPTR(n) => n.as_ref_naptr().encode_uncompressed_inner(w),
            Self::TLSA(t) => t.as_ref_tlsa().encode_inner(w),
            Self::SSHFP(s) => s.as_ref_sshfp().encode_inner(w),
            Self::SVCB(s) | Self::HTTPS(s) => s.as_ref_svcb().encode_inner(w),
            Self::NSEC3PARAM(n) => n.as_ref_nsec3param().encode_inner(w),
            Self::TSIG(t) => t.as_ref_tsig().encode_inner(w),
            Self::Unknown(u) => u.encode(w),
        })
    }

    /// Returns an O(1) upper bound on encoded wire length for common record types, allowing
    /// callers to skip cloning [`CompressionTable`] when remaining buffer capacity is sufficient.
    #[must_use]
    pub(crate) fn worst_case_wire_len(&self) -> Option<usize> {
        match self {
            Self::A(_) => Some(4),
            Self::AAAA(_) => Some(16),
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) | Self::DNAME(n) => Some(n.wire_len()),
            Self::MX(mx) => mx.exchange.wire_len().checked_add(2),
            Self::SOA(soa) => soa
                .mname
                .wire_len()
                .checked_add(soa.rname.wire_len())
                .and_then(|v| v.checked_add(20)),
            Self::SRV(srv) => srv.target.wire_len().checked_add(6),
            Self::TXT(txt) => Some(txt.as_wire().len()),
            Self::Unknown(u) => Some(u.as_bytes().len()),
            _ => None,
        }
    }

    /// Encodes this RDATA using RFC 1035 section 4.1.4 compression only for well-known RFC 1035
    /// types (`NS`, `CNAME`, `PTR`, `SOA`, `MX`). DNSSEC, P1, and `Unknown` payloads are never
    /// compressed (RFC 3597 section 4).
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<usize, EncodeError> {
        let worst_case = match self {
            Self::NS(n) | Self::CNAME(n) | Self::PTR(n) => Some(n.wire_len()),
            Self::MX(mx) => Some(mx.exchange.wire_len().saturating_add(2)),
            Self::SOA(soa) => soa
                .mname
                .wire_len()
                .checked_add(soa.rname.wire_len())
                .and_then(|v| v.checked_add(20)),
            Self::A(_)
            | Self::AAAA(_)
            | Self::TXT(_)
            | Self::DNSKEY(_)
            | Self::DS(_)
            | Self::RRSIG(_)
            | Self::NSEC(_)
            | Self::NSEC3(_)
            | Self::SRV(_)
            | Self::CAA(_)
            | Self::DNAME(_)
            | Self::NAPTR(_)
            | Self::TLSA(_)
            | Self::SSHFP(_)
            | Self::SVCB(_)
            | Self::HTTPS(_)
            | Self::NSEC3PARAM(_)
            | Self::CDS(_)
            | Self::CDNSKEY(_)
            | Self::TSIG(_)
            | Self::Unknown(_) => Some(0),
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
            Self::DNSKEY(k) | Self::CDNSKEY(k) => k.as_ref_dnskey().encode_inner(w),
            Self::DS(d) | Self::CDS(d) => d.as_ref_ds().encode_inner(w),
            Self::RRSIG(r) => r.as_ref_rrsig().encode_uncompressed_inner(w),
            Self::NSEC(n) => n.as_ref_nsec().encode_inner(w),
            Self::NSEC3(n) => n.as_ref_nsec3().encode_inner(w),
            Self::SRV(s) => s.as_ref_srv().encode_uncompressed_inner(w),
            Self::CAA(c) => c.as_ref_caa().encode_inner(w),
            Self::DNAME(d) => w.write_name_uncompressed(d.as_name_ref()),
            Self::NAPTR(n) => n.as_ref_naptr().encode_uncompressed_inner(w),
            Self::TLSA(t) => t.as_ref_tlsa().encode_inner(w),
            Self::SSHFP(s) => s.as_ref_sshfp().encode_inner(w),
            Self::SVCB(s) | Self::HTTPS(s) => s.as_ref_svcb().encode_inner(w),
            Self::NSEC3PARAM(n) => n.as_ref_nsec3param().encode_inner(w),
            Self::TSIG(t) => t.as_ref_tsig().encode_inner(w),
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
            Self::DNSKEY(k) | Self::CDNSKEY(k) => k.as_ref_dnskey().encode_inner(w),
            Self::DS(d) | Self::CDS(d) => d.as_ref_ds().encode_inner(w),
            Self::RRSIG(r) => r.as_ref_rrsig().encode_canonical_inner(w),
            Self::NSEC(n) => n.as_ref_nsec().encode_inner(w),
            Self::NSEC3(n) => n.as_ref_nsec3().encode_inner(w),
            Self::SRV(s) => s.as_ref_srv().encode_canonical_inner(w),
            Self::CAA(c) => c.as_ref_caa().encode_inner(w),
            Self::DNAME(d) => w.write_name_canonical(d.as_name_ref()),
            Self::NAPTR(n) => n.as_ref_naptr().encode_canonical_inner(w),
            Self::TLSA(t) => t.as_ref_tlsa().encode_inner(w),
            Self::SSHFP(s) => s.as_ref_sshfp().encode_inner(w),
            Self::SVCB(s) | Self::HTTPS(s) => s.as_ref_svcb().encode_inner(w),
            Self::NSEC3PARAM(n) => n.as_ref_nsec3param().encode_inner(w),
            Self::TSIG(t) => t.as_ref_tsig().encode_inner(w),
            Self::Unknown(u) => u.encode(w),
        })
    }
}

/// Parses an uncompressed wire-format DNS name within `cursor`'s remaining slice, enforcing
/// `cursor.limits()` and rejecting compression pointers per RFC 3597 section 4.
pub(crate) fn read_uncompressed_name<'a>(
    cursor: &mut WireCursor<'a>,
) -> Result<NameRef<'a>, DecodeError> {
    let remaining = cursor
        .buffer()
        .get(cursor.position()..cursor.end())
        .ok_or(DecodeError::UnexpectedEof)?;
    let (name, consumed) = NameRef::parse_wire_prefix(remaining)?;
    let limits = cursor.limits();
    limits.check_name_len(name.wire_len())?;
    for label in name.labels() {
        limits.check_label_len(label.len())?;
    }
    cursor.skip(consumed)?;
    Ok(name)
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

    #[test]
    fn type_bitmap_multi_window_contains_iter_and_errors() {
        use crate::rdata::type_bitmap::{TypeBitmap, TypeBitmapRef};

        // Window 0, len 7: bits for A(1), NS(2), SOA(6), RRSIG(46), NSEC(47), DNSKEY(48)
        // Byte 0: A(1)=0x40, NS(2)=0x20, SOA(6)=0x02 => 0x62
        // Byte 5 (40..47): RRSIG(46)=0x02, NSEC(47)=0x01 => 0x03
        // Byte 6 (48..55): DNSKEY(48)=0x80 => 0x80
        // Window 1 (256..511), len 1: CAA(257 = 256 + 1) => 0x40
        let wire = [0, 7, 0x62, 0x00, 0x00, 0x00, 0x00, 0x03, 0x80, 1, 1, 0x40];
        let bm_ref = TypeBitmapRef::parse_nsec(&wire).unwrap();
        let bm_owned = TypeBitmap::from_wire_nsec(&wire).unwrap();
        assert_eq!(bm_ref, bm_owned);
        assert_eq!(hash_of(&bm_ref), hash_of(&bm_owned));
        assert!(bm_ref.contains(RecordType::A));
        assert!(bm_ref.contains(RecordType::DNSKEY));
        assert!(bm_ref.contains(RecordType::CAA));
        assert!(!bm_ref.contains(RecordType::AAAA));
        assert!(!bm_ref.contains(RecordType::MX));
        assert_eq!(
            bm_ref.iter().collect::<Vec<_>>(),
            vec![
                RecordType::A,
                RecordType::NS,
                RecordType::SOA,
                RecordType::RRSIG,
                RecordType::NSEC,
                RecordType::DNSKEY,
                RecordType::CAA,
            ]
        );

        // NSEC3 permits empty bitmap.
        let empty = TypeBitmapRef::parse_nsec3(&[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.iter().count(), 0);
        // NSEC rejects empty bitmap.
        assert!(matches!(
            TypeBitmapRef::parse_nsec(&[]),
            Err(DecodeError::InvalidTypeBitmap { .. })
        ));
        // len = 0
        assert!(matches!(
            TypeBitmapRef::parse_nsec(&[0, 0]),
            Err(DecodeError::InvalidTypeBitmap { .. })
        ));
        // len = 33
        let mut too_wide = vec![0u8, 33];
        too_wide.extend_from_slice(&[0xFF; 33]);
        assert!(matches!(
            TypeBitmapRef::parse_nsec(&too_wide),
            Err(DecodeError::InvalidTypeBitmap { .. })
        ));
        // Trailing zero octet
        assert!(matches!(
            TypeBitmapRef::parse_nsec(&[0, 2, 0x40, 0x00]),
            Err(DecodeError::InvalidTypeBitmap { .. })
        ));
        // Duplicate window
        assert!(matches!(
            TypeBitmapRef::parse_nsec(&[0, 1, 0x40, 0, 1, 0x20]),
            Err(DecodeError::InvalidTypeBitmap { .. })
        ));
        // Decreasing window
        assert!(matches!(
            TypeBitmapRef::parse_nsec(&[1, 1, 0x40, 0, 1, 0x40]),
            Err(DecodeError::InvalidTypeBitmap { .. })
        ));
        // Truncated bitmap
        assert_eq!(
            TypeBitmapRef::parse_nsec(&[0, 3, 0x40, 0x00]),
            Err(DecodeError::UnexpectedEof)
        );
    }

    #[test]
    fn dnskey_and_ds_round_trip_flags_and_errors() {
        use alloc::boxed::Box;

        use crate::rdata::dnskey::{DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY};

        let key = Dnskey::new(
            DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP,
            3,
            13,
            Box::from(&[0xAA, 0xBB, 0xCC, 0xDD][..]),
        );
        assert!(key.is_zone_key());
        assert!(key.is_sep());
        assert!(key.is_dnssec_protocol());
        let key_rdata = RData::DNSKEY(key.clone());

        let mut buf = [0u8; 64];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let klen = key_rdata.encode_uncompressed(&mut writer).unwrap();
        assert_eq!(klen, 8);
        let mut kc = WireCursor::new(writer.written(), ResourceLimits::DEFAULT).unwrap();
        let kref = RDataRef::decode(RecordType::DNSKEY, &mut kc, klen).unwrap();
        assert_eq!(kref, key_rdata);
        assert_eq!(hash_of(&kref), hash_of(&key_rdata));

        let mut bad_k = WireCursor::new(&[0u8; 3], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::DNSKEY, &mut bad_k, 3),
            Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::DNSKEY,
                expected: 4,
                actual: 3,
            })
        );

        let ds = Ds::new(12345, 13, 2, Box::from(&[0x11; 32][..]));
        let ds_rdata = RData::DS(ds.clone());
        writer.truncate(0);
        let dlen = ds_rdata.encode_uncompressed(&mut writer).unwrap();
        assert_eq!(dlen, 36);
        let mut dc = WireCursor::new(writer.written(), ResourceLimits::DEFAULT).unwrap();
        let dref = RDataRef::decode(RecordType::DS, &mut dc, dlen).unwrap();
        assert_eq!(dref, ds_rdata);
        assert_eq!(hash_of(&dref), hash_of(&ds_rdata));

        let mut bad_d = WireCursor::new(&[0u8; 3], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::DS, &mut bad_d, 3),
            Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::DS,
                expected: 4,
                actual: 3,
            })
        );

        // Direct encode atomicity on tight buffer.
        let mut tiny = [0u8; 5];
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(key.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);
        tw.truncate(0);
        assert!(ds.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);
    }

    #[test]
    fn rrsig_uncompressed_canonical_and_rejects_compression() {
        use alloc::boxed::Box;

        let rrsig = Rrsig {
            type_covered: RecordType::A,
            algorithm: 13,
            labels: 2,
            original_ttl: 300,
            signature_expiration: 1_800_000_000,
            signature_inception: 1_799_000_000,
            key_tag: 54321,
            signer_name: Name::from_presentation("Example.COM.").unwrap(),
            signature: Box::from(&[0xDE, 0xAD, 0xBE, 0xEF][..]),
        };
        let owned = RData::RRSIG(rrsig.clone());

        let mut buf = [0u8; 128];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        // Pre-seed table with example.com. — RRSIG must still NOT compress signer_name!
        writer
            .write_name_compressed(rrsig.signer_name.as_name_ref(), &mut table)
            .unwrap();
        let off = writer.position();
        let rlen = owned.encode_compressed(&mut writer, &mut table).unwrap();
        assert_eq!(rlen, 18 + rrsig.signer_name.wire_len() + 4);

        let mut cursor =
            WireCursor::with_offset(writer.written(), off, ResourceLimits::DEFAULT).unwrap();
        let rref = RDataRef::decode(RecordType::RRSIG, &mut cursor, rlen).unwrap();
        assert_eq!(rref, owned);
        assert_eq!(hash_of(&rref), hash_of(&owned));

        // Canonical encoding lowercases signer_name.
        let mut canon = [0u8; 128];
        let mut cw = WireWriter::new(&mut canon, ResourceLimits::DEFAULT);
        rref.encode_canonical(&mut cw).unwrap();
        assert_eq!(&cw.written()[18..18 + 13], b"\x07example\x03com\x00");

        // Reject truncated fixed header (17 bytes).
        let mut trunc = WireCursor::new(&[0u8; 17], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::RRSIG, &mut trunc, 17),
            Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::RRSIG,
                expected: 18,
                actual: 17,
            })
        );

        // Reject compressed signer_name pointer.
        let mut comp = vec![0u8; 18];
        comp.extend_from_slice(&[0xC0, 0x0C]);
        let mut cc = WireCursor::new(&comp, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::RRSIG, &mut cc, comp.len()),
            Err(DecodeError::CompressionNotAllowed { tag: 0xC0 })
        );

        // Direct encode atomicity on tight buffer.
        let mut tiny = [0u8; 22];
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(rrsig.encode_uncompressed(&mut tw).is_err());
        assert_eq!(tw.position(), 0);
    }

    #[test]
    fn nsec_preserves_case_in_canonical_and_rejects_compression_and_empty() {
        use crate::rdata::type_bitmap::TypeBitmap;

        let nsec = Nsec {
            next_domain_name: Name::from_presentation("Next.Example.COM.").unwrap(),
            type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(), // A
        };
        let owned = RData::NSEC(nsec.clone());

        let mut buf = [0u8; 64];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let ex = Name::from_presentation("example.com.").unwrap();
        writer
            .write_name_compressed(ex.as_name_ref(), &mut table)
            .unwrap();
        let off = writer.position();
        let nlen = owned.encode_compressed(&mut writer, &mut table).unwrap();
        assert_eq!(nlen, nsec.next_domain_name.wire_len() + 3);

        let mut cursor =
            WireCursor::with_offset(writer.written(), off, ResourceLimits::DEFAULT).unwrap();
        let nref = RDataRef::decode(RecordType::NSEC, &mut cursor, nlen).unwrap();
        assert_eq!(nref, owned);
        assert_eq!(hash_of(&nref), hash_of(&owned));

        // Canonical form MUST preserve case per RFC 6840 section 5.1!
        let mut canon = [0u8; 64];
        let mut cw = WireWriter::new(&mut canon, ResourceLimits::DEFAULT);
        nref.encode_canonical(&mut cw).unwrap();
        assert_eq!(
            &cw.written()[..nsec.next_domain_name.wire_len()],
            nsec.next_domain_name.as_wire()
        );

        // Reject compressed next_domain_name.
        let comp = [0xC0, 0x0C, 0, 1, 0x40];
        let mut cc = WireCursor::new(&comp, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::NSEC, &mut cc, comp.len()),
            Err(DecodeError::CompressionNotAllowed { tag: 0xC0 })
        );

        // Reject empty bitmap.
        let empty_bm = b"\x04next\x00";
        let mut ec = WireCursor::new(empty_bm, ResourceLimits::DEFAULT).unwrap();
        assert!(matches!(
            RDataRef::decode(RecordType::NSEC, &mut ec, empty_bm.len()),
            Err(DecodeError::InvalidTypeBitmap { .. })
        ));

        // Direct encode atomicity on tight buffer.
        let mut tiny = [0u8; 10];
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(nsec.encode_uncompressed(&mut tw).is_err());
        assert_eq!(tw.position(), 0);
    }

    #[test]
    fn nsec3_empty_and_non_empty_salt_and_ent_bitmap() {
        use alloc::boxed::Box;

        use crate::rdata::nsec3::NSEC3_FLAG_OPT_OUT;
        use crate::rdata::type_bitmap::TypeBitmap;

        // Empty salt + empty bitmap (empty non-terminal).
        let ent = Nsec3 {
            hash_algorithm: 1,
            flags: NSEC3_FLAG_OPT_OUT,
            iterations: 0,
            salt: Box::from(&[][..]),
            next_hashed_owner_name: Box::from(&[0x01; 20][..]),
            type_bitmaps: TypeBitmap::from_wire_nsec3(&[]).unwrap(),
        };
        assert!(ent.is_opt_out());
        let owned_ent = RData::NSEC3(ent.clone());
        let mut buf = [0u8; 64];
        let mut w = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let elen = owned_ent.encode_uncompressed(&mut w).unwrap();
        assert_eq!(elen, 4 + 1 + 1 + 20);
        let mut ec = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let eref = RDataRef::decode(RecordType::NSEC3, &mut ec, elen).unwrap();
        assert_eq!(eref, owned_ent);
        assert_eq!(hash_of(&eref), hash_of(&owned_ent));

        // Non-empty salt + bitmap.
        let full = Nsec3 {
            hash_algorithm: 1,
            flags: 0,
            iterations: 5,
            salt: Box::from(&[0xAA, 0xBB][..]),
            next_hashed_owner_name: Box::from(&[0x02; 20][..]),
            type_bitmaps: TypeBitmap::from_wire_nsec3(&[0, 1, 0x40]).unwrap(),
        };
        assert!(!full.is_opt_out());
        let owned_full = RData::NSEC3(full.clone());
        w.truncate(0);
        let flen = owned_full.encode_uncompressed(&mut w).unwrap();
        let mut fc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let fref = RDataRef::decode(RecordType::NSEC3, &mut fc, flen).unwrap();
        assert_eq!(fref, owned_full);
        assert_eq!(hash_of(&fref), hash_of(&owned_full));

        // Truncated salt length.
        let bad_salt = [1, 0, 0, 0, 5, 0xAA, 0xBB];
        let mut bs = WireCursor::new(&bad_salt, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::NSEC3, &mut bs, bad_salt.len()),
            Err(DecodeError::UnexpectedEof)
        );

        // Truncated hash length.
        let bad_hash = [1, 0, 0, 0, 0, 20, 0x01, 0x02];
        let mut bh = WireCursor::new(&bad_hash, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::NSEC3, &mut bh, bad_hash.len()),
            Err(DecodeError::UnexpectedEof)
        );

        // Direct encode atomicity on tight buffer.
        let mut tiny = [0u8; 8];
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(full.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);
    }

    #[test]
    fn srv_dname_naptr_round_trip_canonical_and_reject_compression() {
        use alloc::boxed::Box;

        // SRV
        let srv = Srv::new(
            10,
            20,
            443,
            Name::from_presentation("App.Example.COM.").unwrap(),
        );
        let srv_rdata = RData::SRV(srv.clone());
        let mut buf = [0u8; 64];
        let mut table = CompressionTable::new();
        let mut w = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let ex = Name::from_presentation("example.com.").unwrap();
        w.write_name_compressed(ex.as_name_ref(), &mut table)
            .unwrap();
        let off = w.position();
        let slen = srv_rdata.encode_compressed(&mut w, &mut table).unwrap();
        assert_eq!(slen, 6 + srv.target.wire_len());
        let mut sc = WireCursor::with_offset(w.written(), off, ResourceLimits::DEFAULT).unwrap();
        let sref = RDataRef::decode(RecordType::SRV, &mut sc, slen).unwrap();
        assert_eq!(sref, srv_rdata);
        assert_eq!(hash_of(&sref), hash_of(&srv_rdata));
        let mut canon = [0u8; 64];
        let mut cw = WireWriter::new(&mut canon, ResourceLimits::DEFAULT);
        sref.encode_canonical(&mut cw).unwrap();
        assert_eq!(&cw.written()[6..], b"\x03app\x07example\x03com\x00");
        let mut comp_srv = vec![0u8; 6];
        comp_srv.extend_from_slice(&[0xC0, 0x0C]);
        let mut cs = WireCursor::new(&comp_srv, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::SRV, &mut cs, comp_srv.len()),
            Err(DecodeError::CompressionNotAllowed { tag: 0xC0 })
        );
        let mut tiny = [0u8; 8];
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(srv.encode_uncompressed(&mut tw).is_err());
        assert_eq!(tw.position(), 0);

        // DNAME
        let dname = RData::DNAME(Name::from_presentation("Sub.Example.COM.").unwrap());
        w.truncate(0);
        let dlen = dname.encode_compressed(&mut w, &mut table).unwrap();
        let mut dc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let dref = RDataRef::decode(RecordType::DNAME, &mut dc, dlen).unwrap();
        assert_eq!(dref, dname);
        assert_eq!(hash_of(&dref), hash_of(&dname));
        cw.truncate(0);
        dref.encode_canonical(&mut cw).unwrap();
        assert_eq!(cw.written(), b"\x03sub\x07example\x03com\x00");
        let mut cd = WireCursor::new(&[0xC0, 0x0C], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::DNAME, &mut cd, 2),
            Err(DecodeError::CompressionNotAllowed { tag: 0xC0 })
        );

        // NAPTR
        let naptr = Naptr {
            order: 100,
            preference: 10,
            flags: Box::from(&b"u"[..]),
            services: Box::from(&[][..]),
            regexp: Box::from(&[][..]),
            replacement: Name::from_presentation("SIP.Example.COM.").unwrap(),
        };
        let naptr_rdata = RData::NAPTR(naptr.clone());
        w.truncate(0);
        let nlen = naptr_rdata.encode_compressed(&mut w, &mut table).unwrap();
        let mut nc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let nref = RDataRef::decode(RecordType::NAPTR, &mut nc, nlen).unwrap();
        assert_eq!(nref, naptr_rdata);
        assert_eq!(hash_of(&nref), hash_of(&naptr_rdata));
        cw.truncate(0);
        nref.encode_canonical(&mut cw).unwrap();
        assert_eq!(&cw.written()[8..], b"\x03sip\x07example\x03com\x00");
        let mut bad_naptr = vec![0x00, 0x01, 0x00, 0x02, 5, b'a'];
        let mut bn = WireCursor::new(&bad_naptr, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::NAPTR, &mut bn, bad_naptr.len()),
            Err(DecodeError::UnexpectedEof)
        );
        bad_naptr = vec![0x00, 0x01, 0x00, 0x02, 0, 0, 0, 0xC0, 0x0C];
        let mut bn2 = WireCursor::new(&bad_naptr, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::NAPTR, &mut bn2, bad_naptr.len()),
            Err(DecodeError::CompressionNotAllowed { tag: 0xC0 })
        );
        tw.truncate(0);
        assert!(naptr.encode_uncompressed(&mut tw).is_err());
        assert_eq!(tw.position(), 0);
    }

    #[test]
    fn caa_tlsa_sshfp_round_trip_and_errors() {
        use alloc::boxed::Box;

        use crate::rdata::caa::CAA_FLAG_CRITICAL;

        // CAA critical + empty value.
        let caa = Caa::new(
            CAA_FLAG_CRITICAL,
            Box::from(&b"issue"[..]),
            Box::from(&[][..]),
        );
        assert!(caa.is_critical());
        let caa_rdata = RData::CAA(caa.clone());
        let mut buf = [0u8; 64];
        let mut w = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let clen = caa_rdata.encode_uncompressed(&mut w).unwrap();
        assert_eq!(clen, 7);
        let mut cc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let cref = RDataRef::decode(RecordType::CAA, &mut cc, clen).unwrap();
        assert_eq!(cref, caa_rdata);
        assert_eq!(hash_of(&cref), hash_of(&caa_rdata));
        let mut empty_tag = WireCursor::new(&[0x80, 0x00], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::CAA, &mut empty_tag, 2),
            Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::CAA,
                expected: 1,
                actual: 0,
            })
        );
        let mut trunc_tag =
            WireCursor::new(&[0x00, 0x05, b'a', b'b'], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::CAA, &mut trunc_tag, 4),
            Err(DecodeError::UnexpectedEof)
        );
        let mut tiny = [0u8; 4];
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(caa.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);

        // TLSA
        let tlsa = Tlsa::new(3, 1, 1, Box::from(&[0xAB; 32][..]));
        let tlsa_rdata = RData::TLSA(tlsa.clone());
        w.truncate(0);
        let tlen = tlsa_rdata.encode_uncompressed(&mut w).unwrap();
        assert_eq!(tlen, 35);
        let mut tc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let tref = RDataRef::decode(RecordType::TLSA, &mut tc, tlen).unwrap();
        assert_eq!(tref, tlsa_rdata);
        assert_eq!(hash_of(&tref), hash_of(&tlsa_rdata));
        let mut short_tlsa = WireCursor::new(&[0u8; 2], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::TLSA, &mut short_tlsa, 2),
            Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::TLSA,
                expected: 3,
                actual: 2,
            })
        );
        tw.truncate(0);
        assert!(tlsa.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);

        // SSHFP
        let sshfp = Sshfp::new(4, 2, Box::from(&[0xCD; 32][..]));
        let sshfp_rdata = RData::SSHFP(sshfp.clone());
        w.truncate(0);
        let flen = sshfp_rdata.encode_uncompressed(&mut w).unwrap();
        assert_eq!(flen, 34);
        let mut fc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let fref = RDataRef::decode(RecordType::SSHFP, &mut fc, flen).unwrap();
        assert_eq!(fref, sshfp_rdata);
        assert_eq!(hash_of(&fref), hash_of(&sshfp_rdata));
        let mut short_sshfp = WireCursor::new(&[0u8; 1], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::SSHFP, &mut short_sshfp, 1),
            Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::SSHFP,
                expected: 2,
                actual: 1,
            })
        );
        tw.truncate(0);
        assert!(sshfp.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);
    }

    #[test]
    fn svcb_https_ascending_keys_and_errors() {
        use crate::rdata::svcb::{SvcParamKey, SvcParams};

        // AliasMode (priority 0, empty params).
        let alias = Svcb::new(0, Name::root(), SvcParams::empty());
        assert!(alias.is_alias_mode());
        let alias_rdata = RData::SVCB(alias.clone());
        let mut buf = [0u8; 128];
        let mut w = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let alen = alias_rdata.encode_uncompressed(&mut w).unwrap();
        assert_eq!(alen, 3);
        let mut ac = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let aref = RDataRef::decode(RecordType::SVCB, &mut ac, alen).unwrap();
        assert_eq!(aref, alias_rdata);
        assert_eq!(hash_of(&aref), hash_of(&alias_rdata));

        // HTTPS ServiceMode with ascending keys: ALPN(1), NO_DEFAULT_ALPN(2), PORT(3), IPV4_HINT(4), key65000.
        let mut params_wire = Vec::new();
        params_wire.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']); // alpn=h2
        params_wire.extend_from_slice(&[0, 2, 0, 0]); // no-default-alpn
        params_wire.extend_from_slice(&[0, 3, 0, 2, 0x01, 0xBB]); // port=443
        params_wire.extend_from_slice(&[0, 4, 0, 4, 192, 0, 2, 1]); // ipv4hint
        params_wire.extend_from_slice(&[0xFD, 0xE8, 0, 1, 0xAA]); // key65000
        let https = Svcb::new(
            1,
            Name::from_presentation("Svc.Example.COM.").unwrap(),
            SvcParams::from_wire(&params_wire).unwrap(),
        );
        assert!(!https.is_alias_mode());
        let https_rdata = RData::HTTPS(https.clone());
        w.truncate(0);
        let mut table = CompressionTable::new();
        let ex = Name::from_presentation("example.com.").unwrap();
        w.write_name_compressed(ex.as_name_ref(), &mut table)
            .unwrap();
        let off = w.position();
        let hlen = https_rdata.encode_compressed(&mut w, &mut table).unwrap();
        assert_eq!(hlen, 2 + https.target_name.wire_len() + params_wire.len());
        let mut hc = WireCursor::with_offset(w.written(), off, ResourceLimits::DEFAULT).unwrap();
        let href = RDataRef::decode(RecordType::HTTPS, &mut hc, hlen).unwrap();
        assert_eq!(href, https_rdata);
        assert_eq!(hash_of(&href), hash_of(&https_rdata));
        if let RDataRef::HTTPS(s) = href {
            let keys: Vec<SvcParamKey> = s.params().iter().map(|p| p.key).collect();
            assert_eq!(
                keys,
                vec![
                    SvcParamKey::ALPN,
                    SvcParamKey::NO_DEFAULT_ALPN,
                    SvcParamKey::PORT,
                    SvcParamKey::IPV4_HINT,
                    SvcParamKey::from_u16(65_000),
                ]
            );
        } else {
            panic!("expected HTTPS variant");
        }
        // Canonical preserves case for SVCB/HTTPS target_name.
        let mut canon = [0u8; 128];
        let mut cw = WireWriter::new(&mut canon, ResourceLimits::DEFAULT);
        href.encode_canonical(&mut cw).unwrap();
        assert_eq!(
            &cw.written()[2..2 + https.target_name.wire_len()],
            https.target_name.as_wire()
        );

        // Duplicate key rejected.
        assert!(matches!(
            SvcParams::from_wire(&[0, 1, 0, 0, 0, 1, 0, 0]),
            Err(DecodeError::InvalidSvcParam { .. })
        ));
        // Out-of-order key rejected.
        assert!(matches!(
            SvcParams::from_wire(&[0, 3, 0, 0, 0, 1, 0, 0]),
            Err(DecodeError::InvalidSvcParam { .. })
        ));
        // Truncated param header / value overrun.
        assert_eq!(
            SvcParams::from_wire(&[0, 1, 0]),
            Err(DecodeError::UnexpectedEof)
        );
        assert_eq!(
            SvcParams::from_wire(&[0, 1, 0, 4, 0xAA]),
            Err(DecodeError::UnexpectedEof)
        );
        // Compressed target_name rejected.
        let comp = [0, 1, 0xC0, 0x0C];
        let mut cc = WireCursor::new(&comp, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::HTTPS, &mut cc, comp.len()),
            Err(DecodeError::CompressionNotAllowed { tag: 0xC0 })
        );
        // Atomic encode rollback.
        let mut tiny = [0u8; 10];
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(https.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);
    }

    #[test]
    fn nsec3param_cds_cdnskey_and_tsig_round_trip_and_errors() {
        use alloc::boxed::Box;

        use crate::rdata::dnskey::{DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY};
        use crate::rdata::tsig::MAX_TSIG_TIME_SIGNED;

        // NSEC3PARAM empty and non-empty salt.
        let np = Nsec3Param::new(1, 0, 0, Box::from(&[0xAA, 0xBB][..]));
        let np_rdata = RData::NSEC3PARAM(np.clone());
        let mut buf = [0u8; 128];
        let mut w = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let nplen = np_rdata.encode_uncompressed(&mut w).unwrap();
        assert_eq!(nplen, 7);
        let mut npc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let npref = RDataRef::decode(RecordType::NSEC3PARAM, &mut npc, nplen).unwrap();
        assert_eq!(npref, np_rdata);
        assert_eq!(hash_of(&npref), hash_of(&np_rdata));
        let mut bad_np = WireCursor::new(&[1, 0, 0, 0, 0, 0xFF], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::NSEC3PARAM, &mut bad_np, 6),
            Err(DecodeError::TrailingBytes { remaining: 1 })
        );
        let mut trunc_salt =
            WireCursor::new(&[1, 0, 0, 0, 4, 0xAA], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::NSEC3PARAM, &mut trunc_salt, 6),
            Err(DecodeError::UnexpectedEof)
        );
        let mut tiny = [0u8; 4];
        let mut tw = WireWriter::new(&mut tiny, ResourceLimits::DEFAULT);
        assert!(np.encode(&mut tw).is_err());
        assert_eq!(tw.position(), 0);

        // CDS and CDNSKEY reuse Ds and Dnskey.
        let cds = RData::CDS(Ds::new(1234, 13, 2, Box::from(&[0x55; 32][..])));
        w.truncate(0);
        let cdslen = cds.encode_uncompressed(&mut w).unwrap();
        let mut cdsc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let cdsref = RDataRef::decode(RecordType::CDS, &mut cdsc, cdslen).unwrap();
        assert_eq!(cdsref, cds);
        assert_eq!(hash_of(&cdsref), hash_of(&cds));
        let mut short_cds = WireCursor::new(&[0u8; 3], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::CDS, &mut short_cds, 3),
            Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::CDS,
                expected: 4,
                actual: 3,
            })
        );

        let cdnskey = RData::CDNSKEY(Dnskey::new(
            DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP,
            3,
            13,
            Box::from(&[0x77; 16][..]),
        ));
        w.truncate(0);
        let cklen = cdnskey.encode_uncompressed(&mut w).unwrap();
        let mut ckc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let ckref = RDataRef::decode(RecordType::CDNSKEY, &mut ckc, cklen).unwrap();
        assert_eq!(ckref, cdnskey);
        assert_eq!(hash_of(&ckref), hash_of(&cdnskey));
        let mut short_ck = WireCursor::new(&[0u8; 3], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::CDNSKEY, &mut short_ck, 3),
            Err(DecodeError::InvalidRDataLength {
                rtype: RecordType::CDNSKEY,
                expected: 4,
                actual: 3,
            })
        );

        // TSIG with 32-byte MAC and 6-byte BADTIME other data.
        let tsig = Tsig {
            algorithm_name: Name::from_presentation("HMAC-SHA256.").unwrap(),
            time_signed: MAX_TSIG_TIME_SIGNED,
            fudge: 300,
            mac: Box::from(&[0x99; 32][..]),
            original_id: 0x1234,
            error: 18, // BADTIME
            other: Box::from(&[0x00, 0x00, 0x67, 0x00, 0x00, 0x01][..]),
        };
        let tsig_rdata = RData::TSIG(tsig.clone());
        w.truncate(0);
        let tlen = tsig_rdata.encode_uncompressed(&mut w).unwrap();
        let mut tc = WireCursor::new(w.written(), ResourceLimits::DEFAULT).unwrap();
        let tref = RDataRef::decode(RecordType::TSIG, &mut tc, tlen).unwrap();
        assert_eq!(tref, tsig_rdata);
        assert_eq!(hash_of(&tref), hash_of(&tsig_rdata));

        // Canonical preserves case for TSIG algorithm_name.
        let mut canon = [0u8; 128];
        let mut cw = WireWriter::new(&mut canon, ResourceLimits::DEFAULT);
        tref.encode_canonical(&mut cw).unwrap();
        assert_eq!(
            &cw.written()[..tsig.algorithm_name.wire_len()],
            tsig.algorithm_name.as_wire()
        );

        // time_signed > 2^48 - 1 rejected on encode.
        let mut bad_time = tsig.clone();
        bad_time.time_signed = MAX_TSIG_TIME_SIGNED + 1;
        w.truncate(0);
        assert_eq!(
            bad_time.encode(&mut w),
            Err(EncodeError::ResourceLimitExceeded {
                limit: "tsig_time_signed",
            })
        );
        assert_eq!(w.position(), 0);

        // Compressed algorithm_name rejected on decode.
        let mut comp_tsig = vec![0xC0, 0x0C];
        comp_tsig.extend_from_slice(&[0u8; 14]);
        let mut ct = WireCursor::new(&comp_tsig, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            RDataRef::decode(RecordType::TSIG, &mut ct, comp_tsig.len()),
            Err(DecodeError::CompressionNotAllowed { tag: 0xC0 })
        );

        // Atomic rollback on tight buffer.
        let mut ttiny = [0u8; 16];
        let mut ttw = WireWriter::new(&mut ttiny, ResourceLimits::DEFAULT);
        assert!(tsig.encode(&mut ttw).is_err());
        assert_eq!(ttw.position(), 0);
    }
}
