//! Runtime-independent DNS exchange request, response, and transport trait.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use dnsr_proto::{DecodeError, MAX_NAME_LEN, MessageView, ResourceLimits, ResponseCode};

use crate::config::TransportProtocol;
use crate::error::TransportError;

/// Outgoing DNS wire query and transport parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeRequest {
    /// Raw DNS wire-format query message (without TCP length prefix).
    pub query_wire: Vec<u8>,
    /// Target server socket address.
    pub server: SocketAddr,
    /// Per-exchange deadline.
    pub timeout: Duration,
    /// Requested transport protocol.
    pub protocol: TransportProtocol,
    /// Optional exact uncompressed wire QNAME bytes enforced case-sensitively (`0x20` defense).
    pub expected_qname_case: Option<Vec<u8>>,
}

impl ExchangeRequest {
    /// Creates a new outgoing DNS exchange request.
    #[must_use]
    pub const fn new(
        query_wire: Vec<u8>,
        server: SocketAddr,
        timeout: Duration,
        protocol: TransportProtocol,
    ) -> Self {
        Self {
            query_wire,
            server,
            timeout,
            protocol,
            expected_qname_case: None,
        }
    }

    /// Requires responses to echo `qname_wire` with exact ASCII casing (`0x20` defense).
    #[must_use]
    pub fn with_expected_qname_case(mut self, qname_wire: Vec<u8>) -> Self {
        self.expected_qname_case = Some(qname_wire);
        self
    }

    /// Reads the 16-bit transaction identifier from the leading two bytes of `query_wire`.
    pub fn query_id(&self) -> Result<u16, TransportError> {
        let head = self
            .query_wire
            .get(0..2)
            .ok_or(TransportError::Protocol(DecodeError::UnexpectedEof))?;
        let bytes: [u8; 2] = head
            .try_into()
            .map_err(|_| TransportError::Protocol(DecodeError::UnexpectedEof))?;
        Ok(u16::from_be_bytes(bytes))
    }
}

/// Incoming DNS wire response and exchange metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeResponse {
    /// Raw DNS wire-format response message (without TCP length prefix).
    pub wire: Vec<u8>,
    /// Transport protocol used to receive this response.
    pub protocol: TransportProtocol,
    /// Observed exchange elapsed duration.
    pub elapsed: Duration,
}

impl ExchangeResponse {
    /// Validates that this response parses under `limits`, matches `req`'s transaction ID, has
    /// `QR = 1`, and matches the query's first question when both messages contain a question.
    pub fn validate_for_request(
        &self,
        req: &ExchangeRequest,
        limits: &ResourceLimits,
    ) -> Result<(), TransportError> {
        let query_view = MessageView::parse(&req.query_wire, *limits)?;
        let resp_view = MessageView::parse(&self.wire, *limits)?;

        let expected = query_view.header().id;
        let got = resp_view.header().id;
        if expected != got {
            return Err(TransportError::MismatchedId { expected, got });
        }
        if !resp_view.header().flags.is_response() {
            return Err(TransportError::InvalidResponse("response missing QR flag"));
        }
        if let Some(qq) = query_view.questions().next() {
            let allow_questionless = matches!(
                resp_view.header().flags.rcode(),
                ResponseCode::FORMERR
                    | ResponseCode::NOTIMP
                    | ResponseCode::REFUSED
                    | ResponseCode::SERVFAIL
            );
            if let Some(rq) = resp_view.questions().next() {
                if qq.qname() != rq.qname()
                    || qq.qtype() != rq.qtype()
                    || qq.qclass() != rq.qclass()
                {
                    return Err(TransportError::InvalidResponse(
                        "response question mismatch",
                    ));
                }
                if let Some(ref expected) = req.expected_qname_case {
                    let mut actual = [0u8; MAX_NAME_LEN];
                    let actual_len = rq.qname().write_uncompressed(&mut actual)?;
                    if actual.get(..actual_len) != Some(expected.as_slice()) {
                        return Err(TransportError::InvalidResponse(
                            "response qname case mismatch",
                        ));
                    }
                }
            } else if !allow_questionless {
                return Err(TransportError::InvalidResponse(
                    "response missing question section",
                ));
            }
        }
        Ok(())
    }
}

/// Runtime-independent asynchronous DNS message exchange contract.
pub trait DnsTransport: Send + Sync {
    /// Sends `req` and returns the received DNS wire response.
    fn exchange<'a>(
        &'a self,
        req: &'a ExchangeRequest,
    ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a;
}
