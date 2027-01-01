//! Regression tests for Wave S-9 resolver search domain caps (`RES-06`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dnsr_cache::ManualClock;
use dnsr_net::{DnsTransport, ExchangeRequest, ExchangeResponse, TransportError};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, RecordType, ResourceLimits, ResponseCode,
    WireWriter,
};
use dnsr_resolver::{EmbeddedResolver, MAX_SEARCH_DOMAINS, ResolverConfig};

#[derive(Clone)]
struct NxDomainCounter(Arc<AtomicUsize>);

impl DnsTransport for NxDomainCounter {
    fn exchange<'a>(
        &'a self,
        req: &'a ExchangeRequest,
    ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
        self.0.fetch_add(1, Ordering::Relaxed);
        let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap().to_owned_question();
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            HeaderFlags::response_from(qv.header().flags, ResponseCode::NXDOMAIN),
            false,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        std::future::ready(Ok(ExchangeResponse {
            wire: buf,
            protocol: req.protocol,
            elapsed: Duration::from_micros(50),
        }))
    }
}

#[tokio::test]
async fn res_06_caps_search_domains_and_skips_oversized_candidates() {
    let up: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let mut cfg = ResolverConfig::new(vec![up]);
    cfg.search_domains = (0..40)
        .map(|i| Name::from_presentation(&format!("s{i}.example.")).unwrap())
        .collect();
    let calls = Arc::new(AtomicUsize::new(0));
    let mock = NxDomainCounter(Arc::clone(&calls));
    let resolver =
        EmbeddedResolver::with_transports(cfg, mock.clone(), mock, Arc::new(ManualClock::new(0)))
            .unwrap();

    let _ = resolver
        .resolve_with_search("default", "host", RecordType::A)
        .await
        .unwrap();
    // MAX_SEARCH_DOMAINS (16) + 1 absolute candidate ("host.").
    assert_eq!(calls.load(Ordering::Relaxed), MAX_SEARCH_DOMAINS + 1);
}
