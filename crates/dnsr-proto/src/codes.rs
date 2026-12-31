//! DNS protocol code points: record types, classes, operation codes, and response codes.

use core::fmt;

/// DNS Resource Record Type (`TYPE` / `QTYPE`, 16-bit unsigned integer).
///
/// Unknown numeric code points are preserved losslessly per RFC 3597.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordType(u16);

impl RecordType {
    /// IPv4 host address (RFC 1035).
    pub const A: Self = Self(1);
    /// Authoritative name server (RFC 1035).
    pub const NS: Self = Self(2);
    /// Canonical name alias (RFC 1035).
    pub const CNAME: Self = Self(5);
    /// Start of a zone of authority (RFC 1035).
    pub const SOA: Self = Self(6);
    /// Domain name pointer (RFC 1035).
    pub const PTR: Self = Self(12);
    /// Mail exchange (RFC 1035).
    pub const MX: Self = Self(15);
    /// Text strings (RFC 1035).
    pub const TXT: Self = Self(16);
    /// IPv6 host address (RFC 3596).
    pub const AAAA: Self = Self(28);
    /// Service locator (RFC 2782).
    pub const SRV: Self = Self(33);
    /// Naming Authority Pointer (RFC 2915).
    pub const NAPTR: Self = Self(35);
    /// Delegation name (RFC 6672).
    pub const DNAME: Self = Self(39);
    /// EDNS(0) pseudo-record (RFC 6891).
    pub const OPT: Self = Self(41);
    /// Delegation signer (RFC 4034).
    pub const DS: Self = Self(43);
    /// SSH public key fingerprint (RFC 4255).
    pub const SSHFP: Self = Self(44);
    /// DNSSEC signature (RFC 4034).
    pub const RRSIG: Self = Self(46);
    /// Next secure record (RFC 4034).
    pub const NSEC: Self = Self(47);
    /// DNSSEC public key (RFC 4034).
    pub const DNSKEY: Self = Self(48);
    /// Next secure record v3 (RFC 5155).
    pub const NSEC3: Self = Self(50);
    /// NSEC3 parameters (RFC 5155).
    pub const NSEC3PARAM: Self = Self(51);
    /// TLSA certificate association (RFC 6698).
    pub const TLSA: Self = Self(52);
    /// Child DS (RFC 7344).
    pub const CDS: Self = Self(59);
    /// Child DNSKEY (RFC 7344).
    pub const CDNSKEY: Self = Self(60);
    /// Message digest for DNS zones (RFC 8976).
    pub const ZONEMD: Self = Self(63);
    /// Service binding (RFC 9460).
    pub const SVCB: Self = Self(64);
    /// HTTPS service binding (RFC 9460).
    pub const HTTPS: Self = Self(65);
    /// Transaction signature (RFC 8945).
    pub const TSIG: Self = Self(250);
    /// Incremental zone transfer QTYPE (RFC 1995).
    pub const IXFR: Self = Self(251);
    /// Full zone transfer QTYPE (RFC 5936).
    pub const AXFR: Self = Self(252);
    /// All cached records QTYPE (RFC 1035 / RFC 8482).
    pub const ANY: Self = Self(255);
    /// Certification authority authorization (RFC 8659).
    pub const CAA: Self = Self(257);

    /// Wraps a raw 16-bit wire record type code.
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        Self(code)
    }

    /// Returns the raw 16-bit wire record type code.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }

    /// Returns the standard mnemonic when known.
    #[must_use]
    pub const fn mnemonic(self) -> Option<&'static str> {
        match self {
            Self::A => Some("A"),
            Self::NS => Some("NS"),
            Self::CNAME => Some("CNAME"),
            Self::SOA => Some("SOA"),
            Self::PTR => Some("PTR"),
            Self::MX => Some("MX"),
            Self::TXT => Some("TXT"),
            Self::AAAA => Some("AAAA"),
            Self::SRV => Some("SRV"),
            Self::NAPTR => Some("NAPTR"),
            Self::DNAME => Some("DNAME"),
            Self::OPT => Some("OPT"),
            Self::DS => Some("DS"),
            Self::SSHFP => Some("SSHFP"),
            Self::RRSIG => Some("RRSIG"),
            Self::NSEC => Some("NSEC"),
            Self::DNSKEY => Some("DNSKEY"),
            Self::NSEC3 => Some("NSEC3"),
            Self::NSEC3PARAM => Some("NSEC3PARAM"),
            Self::TLSA => Some("TLSA"),
            Self::CDS => Some("CDS"),
            Self::CDNSKEY => Some("CDNSKEY"),
            Self::ZONEMD => Some("ZONEMD"),
            Self::SVCB => Some("SVCB"),
            Self::HTTPS => Some("HTTPS"),
            Self::TSIG => Some("TSIG"),
            Self::IXFR => Some("IXFR"),
            Self::AXFR => Some("AXFR"),
            Self::ANY => Some("ANY"),
            Self::CAA => Some("CAA"),
            _ => None,
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.mnemonic() {
            Some(name) => f.write_str(name),
            None => write!(f, "TYPE{}", self.0),
        }
    }
}

/// DNS Resource Record Class (`CLASS` / `QCLASS`, 16-bit unsigned integer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordClass(u16);

impl RecordClass {
    /// Internet class (`IN`, RFC 1035).
    pub const IN: Self = Self(1);
    /// Chaos class (`CH`, RFC 1035).
    pub const CH: Self = Self(3);
    /// Hesiod class (`HS`, RFC 1035).
    pub const HS: Self = Self(4);
    /// NONE class used in DNS UPDATE (RFC 2136).
    pub const NONE: Self = Self(254);
    /// ANY class (`*`, RFC 1035).
    pub const ANY: Self = Self(255);

    /// Wraps a raw 16-bit wire class code.
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        Self(code)
    }

    /// Returns the raw 16-bit wire class code.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }
}

impl fmt::Display for RecordClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::IN => f.write_str("IN"),
            Self::CH => f.write_str("CH"),
            Self::HS => f.write_str("HS"),
            Self::NONE => f.write_str("NONE"),
            Self::ANY => f.write_str("ANY"),
            Self(code) => write!(f, "CLASS{code}"),
        }
    }
}

/// DNS Header Operation Code (`OPCODE`, 4-bit value stored in `u8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationCode(u8);

impl OperationCode {
    /// Standard query (`QUERY`, RFC 1035).
    pub const QUERY: Self = Self(0);
    /// Inverse query (`IQUERY`, obsolete, RFC 3425).
    pub const IQUERY: Self = Self(1);
    /// Server status request (`STATUS`, RFC 1035).
    pub const STATUS: Self = Self(2);
    /// Zone change notification (`NOTIFY`, RFC 1996).
    pub const NOTIFY: Self = Self(4);
    /// Dynamic update (`UPDATE`, RFC 2136).
    pub const UPDATE: Self = Self(5);

    /// Creates an `OperationCode` from the low 4 bits of `code`.
    #[must_use]
    pub const fn from_u8(code: u8) -> Self {
        Self(code & 0x0F)
    }

    /// Returns the numeric 4-bit operation code.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

impl fmt::Display for OperationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::QUERY => f.write_str("QUERY"),
            Self::IQUERY => f.write_str("IQUERY"),
            Self::STATUS => f.write_str("STATUS"),
            Self::NOTIFY => f.write_str("NOTIFY"),
            Self::UPDATE => f.write_str("UPDATE"),
            Self(code) => write!(f, "OPCODE{code}"),
        }
    }
}

/// DNS Response Code (`RCODE`, 12-bit extended value per RFC 1035 and RFC 6891).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResponseCode(u16);

impl ResponseCode {
    /// No error condition (RFC 1035).
    pub const NOERROR: Self = Self(0);
    /// Format error (RFC 1035).
    pub const FORMERR: Self = Self(1);
    /// Server failure (RFC 1035).
    pub const SERVFAIL: Self = Self(2);
    /// Non-existent domain (RFC 1035).
    pub const NXDOMAIN: Self = Self(3);
    /// Not implemented (RFC 1035).
    pub const NOTIMP: Self = Self(4);
    /// Query refused (RFC 1035).
    pub const REFUSED: Self = Self(5);
    /// Name exists when it should not (RFC 2136).
    pub const YXDOMAIN: Self = Self(6);
    /// RRset exists when it should not (RFC 2136).
    pub const YXRRSET: Self = Self(7);
    /// RRset that should exist does not (RFC 2136).
    pub const NXRRSET: Self = Self(8);
    /// Server not authoritative or not authorized (RFC 2136 / RFC 8945).
    pub const NOTAUTH: Self = Self(9);
    /// Name not contained in zone (RFC 2136).
    pub const NOTZONE: Self = Self(10);
    /// Bad OPT version or TSIG signature failure (RFC 6891 / RFC 8945).
    pub const BADVERS: Self = Self(16);

    /// Wraps a 12-bit extended response code.
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        Self(code & 0x0FFF)
    }

    /// Combines a 4-bit DNS header RCODE with an 8-bit EDNS extended RCODE.
    #[must_use]
    pub const fn from_header_and_edns(header_rcode: u8, extended_high: u8) -> Self {
        let low = (header_rcode & 0x0F) as u16;
        let high = (extended_high as u16) << 4;
        Self(high | low)
    }

    /// Returns the numeric 12-bit response code.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        self.0
    }

    /// Returns the low 4-bit RCODE for the fixed DNS header.
    #[must_use]
    pub const fn header_part(self) -> u8 {
        (self.0 & 0x000F) as u8
    }

    /// Returns the high 8-bit extended RCODE for an EDNS OPT record.
    #[must_use]
    pub const fn extended_part(self) -> u8 {
        (self.0 >> 4) as u8
    }
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NOERROR => f.write_str("NOERROR"),
            Self::FORMERR => f.write_str("FORMERR"),
            Self::SERVFAIL => f.write_str("SERVFAIL"),
            Self::NXDOMAIN => f.write_str("NXDOMAIN"),
            Self::NOTIMP => f.write_str("NOTIMP"),
            Self::REFUSED => f.write_str("REFUSED"),
            Self::YXDOMAIN => f.write_str("YXDOMAIN"),
            Self::YXRRSET => f.write_str("YXRRSET"),
            Self::NXRRSET => f.write_str("NXRRSET"),
            Self::NOTAUTH => f.write_str("NOTAUTH"),
            Self::NOTZONE => f.write_str("NOTZONE"),
            Self::BADVERS => f.write_str("BADVERS"),
            Self(code) => write!(f, "RCODE{code}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn unknown_types_and_classes_preserve_rfc3597_display() {
        assert_eq!(format!("{}", RecordType::HTTPS), "HTTPS");
        assert_eq!(format!("{}", RecordType::from_u16(65_000)), "TYPE65000");
        assert_eq!(format!("{}", RecordClass::IN), "IN");
        assert_eq!(format!("{}", RecordClass::from_u16(99)), "CLASS99");
    }

    #[test]
    fn extended_rcode_round_trips() {
        let code = ResponseCode::from_header_and_edns(0, 1);
        assert_eq!(code, ResponseCode::BADVERS);
        assert_eq!(code.header_part(), 0);
        assert_eq!(code.extended_part(), 1);
        assert_eq!(format!("{code}"), "BADVERS");
    }
}
