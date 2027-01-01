//! Security regression tests for DNS proxy backend pool isolation and health-check limits.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use dnsr_net::{
    DnsTransport, ExchangeRequest, ExchangeResponse, TransportError, TransportProtocol,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, Question, RecordClass, RecordType,
    ResourceLimits, ResponseCode, WireWriter,
};
use dnsr_proxy::{BackendConfig, BackendPool, BackendState, DnsProxy, ProxyConfig, ProxyError};

fn build_query(id: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(
        Name::from_presentation("example.my.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
}

fn build_response(req_wire: &[u8], txid_override: Option<u16>) -> Vec<u8> {
    let qv = MessageView::parse(req_wire, ResourceLimits::DEFAULT).unwrap();
    let q = qv.questions().next().unwrap().to_owned_question();
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        txid_override.unwrap_or_else(|| qv.header().id),
        HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR),
        false,
    )
    .unwrap();
    b.push_question(&q).unwrap();
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
}

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = std::pin::pin!(fut);
    let ready = match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => Some(out),
        Poll::Pending => None,
    };
    ready.expect("mock future must resolve immediately")
}

#[test]
fn prx_01_rejects_malformed_query_without_penalizing_backend_and_validates_response() {
    let addr_a: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let addr_b: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));

    struct MismatchedThenValid {
        bad_addr: SocketAddr,
        calls: Arc<AtomicUsize>,
    }
    impl DnsTransport for MismatchedThenValid {
        fn exchange<'a>(
            &'a self,
            req: &'a ExchangeRequest,
        ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let wire = if req.server == self.bad_addr {
                // Wrong TXID must fail validate_for_request and trigger failover.
                build_response(&req.query_wire, Some(0xDEAD))
            } else {
                build_response(&req.query_wire, None)
            };
            std::future::ready(Ok(ExchangeResponse {
                wire,
                protocol: req.protocol,
                elapsed: Duration::from_micros(50),
            }))
        }
    }

    let pool = Arc::new(
        BackendPool::new(vec![
            BackendConfig::new("bad-txid", addr_a, 1, TransportProtocol::Udp),
            BackendConfig::new("good", addr_b, 1, TransportProtocol::Udp),
        ])
        .unwrap(),
    );
    let proxy = DnsProxy::new(
        ProxyConfig::default(),
        Arc::clone(&pool),
        MismatchedThenValid {
            bad_addr: addr_a,
            calls: Arc::clone(&calls),
        },
    );

    // Malformed client packet rejected before touching any backend.
    assert!(matches!(
        block_on_ready(proxy.forward(&[0x01, 0x02])),
        Err(ProxyError::Transport(TransportError::Protocol(_)))
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(pool.snapshots()[0].total_errors, 0);
    assert_eq!(pool.snapshots()[0].state, BackendState::Healthy);

    // Backend returning mismatched TXID fails validation and fails over to healthy backend.
    let resp = block_on_ready(proxy.forward(&build_query(0x1234))).unwrap();
    assert_eq!(resp.backend_id, "good");
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert_eq!(pool.snapshots()[0].total_errors, 1);
}

#[test]
fn prx_02_zero_overall_timeout_aborts_failover_immediately() {
    let addr_a: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));

    struct CountingTransport(Arc<AtomicUsize>);
    impl DnsTransport for CountingTransport {
        fn exchange<'a>(
            &'a self,
            _req: &'a ExchangeRequest,
        ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
            self.0.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Err(TransportError::Timeout))
        }
    }

    let pool = Arc::new(
        BackendPool::new(vec![BackendConfig::new(
            "a",
            addr_a,
            1,
            TransportProtocol::Udp,
        )])
        .unwrap(),
    );
    let proxy = DnsProxy::new(
        ProxyConfig {
            overall_timeout: Duration::ZERO,
            ..ProxyConfig::default()
        },
        pool,
        CountingTransport(Arc::clone(&calls)),
    );
    assert!(matches!(
        block_on_ready(proxy.forward(&build_query(0x2222))),
        Err(ProxyError::Transport(TransportError::Timeout))
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}
