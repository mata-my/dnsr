//! Canonical DNS request validation shared by L7 pipelines and service adapters.

use dnsr_proto::{
    HEADER_LEN, HeaderFlags, MessageView, Name, OperationCode, RecordClass, RecordType,
    ResourceLimits,
};

/// Canonical rejection reasons returned by [`ValidatedQuery::parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryValidationError {
    /// Incoming packet carried `QR = 1` (response packet); drop silently per RFC 1035.
    DropResponsePacket,
    /// Malformed packet or `QDCOUNT != 1`; respond with `FORMERR`.
    FormErr {
        /// Parsed transaction identifier (`0` when unavailable).
        id: u16,
        /// Parsed query header flags (`0` when unavailable).
        flags: HeaderFlags,
    },
    /// Non-`QUERY` opcode; respond with `NOTIMP`.
    NotImp {
        /// Parsed transaction identifier.
        id: u16,
        /// Parsed query header flags.
        flags: HeaderFlags,
    },
    /// EDNS(0) version greater than `0`; respond with `BADVERS` and server EDNS version `0`.
    BadVers {
        /// Parsed transaction identifier.
        id: u16,
        /// Parsed query header flags.
        flags: HeaderFlags,
    },
}

/// Eagerly validated single-question DNS `QUERY` message extracted before policy or routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedQuery {
    /// Transaction identifier.
    pub id: u16,
    /// Raw incoming header flags.
    pub qflags: HeaderFlags,
    /// Queried domain name (`QNAME`).
    pub qname: Name,
    /// Queried record type (`QTYPE`).
    pub qtype: RecordType,
    /// Queried record class (`QCLASS`).
    pub qclass: RecordClass,
    /// Recursion Desired (`RD`) flag.
    pub rd: bool,
    /// Checking Disabled (`CD`) flag.
    pub cd: bool,
    /// EDNS(0) DNSSEC OK (`DO`) flag (`false` when client sent no `OPT` record).
    pub do_bit: bool,
    /// Client-advertised EDNS(0) UDP payload size, when an `OPT` record was present.
    pub client_edns_udp_size: Option<u16>,
}

impl ValidatedQuery {
    /// Validates `query_wire` against RFC 1035 and RFC 6891 request invariants.
    ///
    /// Returns `Ok(None)` for runt packets shorter than 12 bytes (silent drop).
    pub fn parse(query_wire: &[u8]) -> Result<Option<Self>, QueryValidationError> {
        if query_wire.len() < HEADER_LEN {
            return Ok(None);
        }

        let view = match MessageView::parse(query_wire, ResourceLimits::DEFAULT) {
            Ok(v) => v,
            Err(_) => {
                let id = read_u16_be(query_wire, 0).unwrap_or(0);
                let flags = HeaderFlags::from_u16(read_u16_be(query_wire, 2).unwrap_or(0));
                return Err(QueryValidationError::FormErr { id, flags });
            }
        };

        let header = view.header();
        let id = header.id;
        let qflags = header.flags;

        if qflags.is_response() {
            return Err(QueryValidationError::DropResponsePacket);
        }
        if qflags.opcode() != OperationCode::QUERY {
            return Err(QueryValidationError::NotImp { id, flags: qflags });
        }
        if header.qdcount != 1 {
            return Err(QueryValidationError::FormErr { id, flags: qflags });
        }

        let client_edns = view.edns();
        if let Some(opt) = client_edns
            && opt.version() > 0
        {
            return Err(QueryValidationError::BadVers { id, flags: qflags });
        }

        let Some(qref) = view.questions().next() else {
            return Err(QueryValidationError::FormErr { id, flags: qflags });
        };

        Ok(Some(Self {
            id,
            qflags,
            qname: qref.qname().to_owned_name(),
            qtype: qref.qtype(),
            qclass: qref.qclass(),
            rd: qflags.recursion_desired(),
            cd: qflags.checking_disabled(),
            do_bit: client_edns.is_some_and(|opt| opt.dnssec_ok()),
            client_edns_udp_size: client_edns.map(|opt| opt.udp_payload_size()),
        }))
    }
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let hi = *buf.get(offset)?;
    let lo = *buf.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([hi, lo]))
}
