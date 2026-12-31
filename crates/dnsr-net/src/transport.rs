//! Runtime-independent DNS exchange request, response, and transport trait.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use dnsr_proto::{DecodeError, MessageView, ResourceLimits};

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
        }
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
        if let (Some(qq), Some(rq)) = (query_view.questions().next(), resp_view.questions().next())
            && (qq.qname() != rq.qname() || qq.qtype() != rq.qtype() || qq.qclass() != rq.qclass())
        {
            return Err(TransportError::InvalidResponse(
                "response question mismatch",
            ));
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
