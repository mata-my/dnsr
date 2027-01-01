//! Security regression tests for strict RFC 9156 QNAME minimisation in `dnsr-recursor`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dnsr_cache::ManualClock;
use dnsr_net::{DnsTransport, ExchangeRequest, ExchangeResponse, TransportError};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, RecordType, ResourceLimits, ResponseCode,
    WireWriter,
};
use dnsr_recursor::{IterativeRecursor, RecursorConfig, RecursorError, RootHint, RootHints};

#[derive(Clone)]
struct RefuseAllMock {
    calls: Arc<AtomicUsize>,
}

impl DnsTransport for RefuseAllMock {
    fn exchange<'a>(
        &'a self,
        req: &'a ExchangeRequest,
    ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap().to_owned_question();
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            HeaderFlags::response_from(qv.header().flags, ResponseCode::REFUSED),
            false,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        std::future::ready(Ok(ExchangeResponse {
            wire: buf,
            protocol: req.protocol,
            elapsed: Duration::from_micros(100),
        }))
    }
}

#[tokio::test]
async fn rec_08_strict_qname_minimisation_does_not_leak_full_qname_on_refused() {
    let root_ip: IpAddr = "198.51.100.1".parse().unwrap();
    let hints = RootHints::new(vec![RootHint::new(
        Name::from_presentation("a.root-servers.net.").unwrap(),
        vec![root_ip],
    )]);
    let mut cfg = RecursorConfig::new(hints);
    cfg.qname_minimisation = true;
    cfg.strict_qname_minimisation = true;

    let calls = Arc::new(AtomicUsize::new(0));
    let mock = RefuseAllMock {
        calls: Arc::clone(&calls),
    };
    let clock = Arc::new(ManualClock::new(0));
    let rec = IterativeRecursor::new(cfg, mock, clock).unwrap();

    let qname = Name::from_presentation("secret.sub.example.").unwrap();
    let err = rec
        .resolve(&qname, RecordType::A, 1_700_000_000)
        .await
        .unwrap_err();
    assert!(matches!(err, RecursorError::NoNameservers));
    // Must stop on the single minimised REFUSED reply instead of falling back to full QNAME.
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}
