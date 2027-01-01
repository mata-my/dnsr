//! Security regression tests for DNS proxy admission quotas and drain bounds.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use dnsr_net::{
    DnsTransport, ExchangeRequest, ExchangeResponse, TransportError, TransportProtocol,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, Name, Question, RecordClass, RecordType, ResourceLimits,
    WireWriter,
};
use dnsr_proxy::{
    BackendConfig, BackendPool, DnsProxy, MAX_EWMA_SAMPLE_US, ProxyConfig, ProxyError,
};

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

#[test]
fn prx_03_address_policy_rejects_private_and_reserved_backends() {
    for addr_str in [
        "127.0.0.1:53",
        "10.0.0.5:53",
        "169.254.169.254:53",
        "[64:ff9b::192.0.2.1]:53",
    ] {
        let addr: SocketAddr = addr_str.parse().unwrap();
        let err = BackendPool::new_with_address_policy(
            vec![BackendConfig::new("priv", addr, 1, TransportProtocol::Udp)],
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, ProxyError::InvalidConfig(_)),
            "{addr_str} must be rejected"
        );
    }

    let pub_pool = BackendPool::new_with_address_policy(
        vec![BackendConfig::new(
            "pub",
            "192.0.2.53:53".parse().unwrap(),
            1,
            TransportProtocol::Udp,
        )],
        false,
    );
    assert!(pub_pool.is_ok());
}

#[test]
fn prx_04_per_client_cap_and_ewma_outlier_clamping() {
    struct PendingTransport;
    impl DnsTransport for PendingTransport {
        fn exchange<'a>(
            &'a self,
            _req: &'a ExchangeRequest,
        ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
            std::future::pending()
        }
    }

    let pool = Arc::new(
        BackendPool::new(vec![BackendConfig::new(
            "primary",
            "192.0.2.10:53".parse().unwrap(),
            1,
            TransportProtocol::Udp,
        )])
        .unwrap(),
    );
    pool.record_latency_us("primary", u64::MAX);
    assert_eq!(pool.snapshots()[0].ewma_latency_us, MAX_EWMA_SAMPLE_US);

    let proxy = DnsProxy::new(
        ProxyConfig {
            max_in_flight: 16,
            max_inflight_per_client: 1,
            ..ProxyConfig::default()
        },
        pool,
        PendingTransport,
    );

    let c1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let c2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let q1 = build_query(1);
    let q2 = build_query(2);
    let q3 = build_query(3);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    let mut f1 = std::pin::pin!(proxy.forward_for_client(c1, &q1));
    assert!(f1.as_mut().poll(&mut cx).is_pending());

    // Second concurrent query from c1 hits per-client cap.
    let mut f2 = std::pin::pin!(proxy.forward_for_client(c1, &q2));
    assert!(matches!(
        f2.as_mut().poll(&mut cx),
        Poll::Ready(Err(ProxyError::QueueFull))
    ));

    // Different client c2 still proceeds within global quota.
    let mut f3 = std::pin::pin!(proxy.forward_for_client(c2, &q3));
    assert!(f3.as_mut().poll(&mut cx).is_pending());
}
