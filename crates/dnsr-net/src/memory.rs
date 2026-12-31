//! Deterministic zero-socket [`DnsTransport`] implementation for testing.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::{TransportLimits, TransportProtocol};
use crate::error::TransportError;
use crate::transport::{DnsTransport, ExchangeRequest, ExchangeResponse};

type HandlerFn = dyn Fn(&[u8]) -> Result<Vec<u8>, TransportError> + Send + Sync;

/// In-memory DNS transport invoking a caller-supplied responder closure without sockets.
#[derive(Clone)]
pub struct InMemoryTransport {
    handler: Arc<HandlerFn>,
    recorded: Arc<Mutex<Vec<Vec<u8>>>>,
    limits: TransportLimits,
}

impl InMemoryTransport {
    /// Creates an in-memory transport using `handler` and [`TransportLimits::DEFAULT`].
    pub fn from_handler<F>(handler: F) -> Self
    where
        F: Fn(&[u8]) -> Result<Vec<u8>, TransportError> + Send + Sync + 'static,
    {
        Self::with_limits(handler, TransportLimits::DEFAULT)
    }

    /// Creates an in-memory transport enforcing explicit `limits`.
    pub fn with_limits<F>(handler: F, limits: TransportLimits) -> Self
    where
        F: Fn(&[u8]) -> Result<Vec<u8>, TransportError> + Send + Sync + 'static,
    {
        Self {
            handler: Arc::new(handler),
            recorded: Arc::new(Mutex::new(Vec::new())),
            limits,
        }
    }

    /// Returns clones of all query payloads sent through this transport.
    #[must_use]
    pub fn recorded_queries(&self) -> Vec<Vec<u8>> {
        self.recorded
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns the active [`TransportLimits`].
    #[must_use]
    pub const fn limits(&self) -> TransportLimits {
        self.limits
    }

    fn run_exchange(&self, req: &ExchangeRequest) -> Result<ExchangeResponse, TransportError> {
        match req.protocol {
            TransportProtocol::Udp => self.limits.check_udp_payload_len(req.query_wire.len())?,
            TransportProtocol::Tcp => self.limits.check_tcp_frame_len(req.query_wire.len())?,
            TransportProtocol::InMemory => self.limits.check_tcp_frame_len(req.query_wire.len())?,
        }
        let mut guard = self
            .recorded
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(req.query_wire.clone());
        drop(guard);

        let response_wire = (self.handler)(&req.query_wire)?;
        let response = ExchangeResponse {
            wire: response_wire,
            protocol: req.protocol,
            elapsed: Duration::ZERO,
        };
        response.validate_for_request(req, &self.limits.decode_limits)?;
        Ok(response)
    }
}

impl DnsTransport for InMemoryTransport {
    fn exchange<'a>(
        &'a self,
        req: &'a ExchangeRequest,
    ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
        let result = self.run_exchange(req);
        std::future::ready(result)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::task::{Context, Poll, Waker};

    use dnsr_proto::{
        HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RecordClass, RecordType,
        ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
    };

    use super::*;

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = std::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => unreachable!("InMemoryTransport future is always immediately ready"),
        }
    }

    fn server_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 53)
    }

    fn build_query(id: u16, name: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            id,
            HeaderFlags::query(true),
            true,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation(name).unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn build_response(id: u16, name: &str, is_response: bool) -> Vec<u8> {
        let mut flags = HeaderFlags::query(true);
        flags.set_response(is_response);
        flags.set_rcode(ResponseCode::NOERROR);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            id,
            flags,
            true,
        )
        .unwrap();
        let qname = Name::from_presentation(name).unwrap();
        b.push_question(&Question::new(
            qname.clone(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        assert!(
            b.try_push_answer(&ResourceRecord::new(
                qname,
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            ))
            .unwrap()
        );
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[test]
    fn echoes_valid_response_and_records_query() {
        let transport = InMemoryTransport::from_handler(|query| {
            let view = MessageView::parse(query, ResourceLimits::DEFAULT)?;
            Ok(build_response(view.header().id, "example.com.", true))
        });

        let req = ExchangeRequest::new(
            build_query(0x4242, "example.com."),
            server_addr(),
            Duration::from_secs(1),
            TransportProtocol::InMemory,
        );
        assert_eq!(req.query_id().unwrap(), 0x4242);

        let resp = block_on_ready(transport.exchange(&req)).unwrap();
        let parsed = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(parsed.header().id, 0x4242);
        assert_eq!(parsed.answers().count(), 1);
        assert_eq!(transport.recorded_queries(), vec![req.query_wire]);
    }

    #[test]
    fn rejects_mismatched_id_missing_qr_and_question_mismatch() {
        let req = ExchangeRequest::new(
            build_query(0x1111, "example.com."),
            server_addr(),
            Duration::from_secs(1),
            TransportProtocol::InMemory,
        );

        let bad_id =
            InMemoryTransport::from_handler(|_| Ok(build_response(0x2222, "example.com.", true)));
        assert!(matches!(
            block_on_ready(bad_id.exchange(&req)),
            Err(TransportError::MismatchedId {
                expected: 0x1111,
                got: 0x2222,
            })
        ));

        let no_qr =
            InMemoryTransport::from_handler(|_| Ok(build_response(0x1111, "example.com.", false)));
        assert!(matches!(
            block_on_ready(no_qr.exchange(&req)),
            Err(TransportError::InvalidResponse("response missing QR flag"))
        ));

        let bad_q =
            InMemoryTransport::from_handler(|_| Ok(build_response(0x1111, "other.com.", true)));
        assert!(matches!(
            block_on_ready(bad_q.exchange(&req)),
            Err(TransportError::InvalidResponse(
                "response question mismatch"
            ))
        ));
    }

    #[test]
    fn propagates_simulated_transport_errors() {
        let req = ExchangeRequest::new(
            build_query(0x1234, "example.com."),
            server_addr(),
            Duration::from_secs(1),
            TransportProtocol::Udp,
        );

        let timeout = InMemoryTransport::from_handler(|_| Err(TransportError::Timeout));
        assert!(matches!(
            block_on_ready(timeout.exchange(&req)),
            Err(TransportError::Timeout)
        ));

        let cancelled = InMemoryTransport::from_handler(|_| Err(TransportError::Cancelled));
        assert!(matches!(
            block_on_ready(cancelled.exchange(&req)),
            Err(TransportError::Cancelled)
        ));

        let full = InMemoryTransport::from_handler(|_| Err(TransportError::PoolExhausted));
        assert!(matches!(
            block_on_ready(full.exchange(&req)),
            Err(TransportError::PoolExhausted)
        ));
    }
}
