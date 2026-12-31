//! Authoritative [`QueryService`] adapter backed by a reloadable [`ViewRouter`] and [`Observer`].

use std::sync::{Arc, RwLock};

use dnsr_authoritative::ViewRouter;
use dnsr_observe::{NoopObserver, Observer, QueryObservation, TransportKind};
use dnsr_proto::{EncodeError, Header, MessageView, RecordType, ResourceLimits, ResponseCode};

use crate::service::{QueryContext, QueryService, ServiceResponse};

/// Composed authoritative query service supporting atomic router reloads and pluggable telemetry.
///
/// Queries execute even when [`NoopObserver`] is installed (observability is never mandatory).
#[derive(Clone)]
pub struct AuthoritativeService {
    router: Arc<RwLock<Arc<ViewRouter>>>,
    observer: Arc<dyn Observer>,
}

impl std::fmt::Debug for AuthoritativeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthoritativeService")
            .field("router", &self.router())
            .finish_non_exhaustive()
    }
}

impl AuthoritativeService {
    /// Creates an `AuthoritativeService` routing queries through `router` and reporting
    /// observations to `observer`.
    #[must_use]
    pub fn new(router: ViewRouter, observer: Arc<dyn Observer>) -> Self {
        Self {
            router: Arc::new(RwLock::new(Arc::new(router))),
            observer,
        }
    }

    /// Creates an `AuthoritativeService` with a zero-cost [`NoopObserver`].
    #[must_use]
    pub fn with_noop_observer(router: ViewRouter) -> Self {
        Self::new(router, Arc::new(NoopObserver))
    }

    /// Returns a cloned handle to the currently active [`ViewRouter`].
    #[must_use]
    pub fn router(&self) -> Arc<ViewRouter> {
        self.router
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Atomically swaps in `next` while active readers complete on prior router snapshots.
    pub fn reload_router(&self, next: ViewRouter) {
        let mut guard = self.router.write().unwrap_or_else(|err| err.into_inner());
        *guard = Arc::new(next);
    }

    /// Returns a reference to the attached [`Observer`].
    #[must_use]
    pub fn observer(&self) -> &Arc<dyn Observer> {
        &self.observer
    }
}

impl QueryService for AuthoritativeService {
    fn handle(
        &self,
        ctx: &QueryContext,
        query_wire: &[u8],
        out_buf: &mut [u8],
        elapsed_us: u64,
    ) -> Result<Option<ServiceResponse>, EncodeError> {
        let active_router = self.router();
        let is_tcp = ctx.transport == TransportKind::Tcp;
        let Some(bytes_written) =
            active_router.handle_query_for(ctx.client_ip, query_wire, out_buf, is_tcp)?
        else {
            return Ok(None);
        };

        let (rcode, truncated, qtype) =
            inspect_response(out_buf.get(..bytes_written).unwrap_or(&[]));
        self.observer.on_query(&QueryObservation {
            transport: ctx.transport,
            qtype,
            rcode,
            truncated,
            latency_us: elapsed_us,
            response_bytes: bytes_written,
        });

        Ok(Some(ServiceResponse {
            bytes_written,
            rcode,
            truncated,
            qtype,
        }))
    }
}

fn inspect_response(wire: &[u8]) -> (ResponseCode, bool, Option<RecordType>) {
    if let Ok(view) = MessageView::parse(wire, ResourceLimits::DEFAULT) {
        let header = view.header();
        let ext_high = view.edns().map_or(0, |opt| opt.extended_rcode());
        let rcode = header.extended_rcode(ext_high);
        let truncated = header.flags.is_truncated();
        let qtype = view.questions().next().map(|q| q.qtype());
        return (rcode, truncated, qtype);
    }
    if let Ok(header) = Header::decode_bytes(wire, ResourceLimits::DEFAULT) {
        return (header.flags.rcode(), header.flags.is_truncated(), None);
    }
    (ResponseCode::NOERROR, false, None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr_authoritative::{AuthoritativeConfig, AuthoritativeEngine};
    use dnsr_observe::{MetricsObserver, MetricsRegistry};
    use dnsr_proto::{
        HeaderFlags, MessageBuilder, Name, OptRecord, Question, RDataRef, RecordClass, Serial,
        WireWriter,
    };
    use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};

    use super::*;

    fn make_router(ip: &str, many_a: bool) -> ViewRouter {
        let origin = Name::from_presentation("example.my.").unwrap();
        let mut src = format!(
            "$TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             www IN A {ip}\n"
        );
        if many_a {
            for i in 0..45u8 {
                src.push_str(&format!("big IN A 10.0.0.{}\n", i + 1));
            }
        }
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let cat = ZoneCatalog::new();
        cat.insert_or_publish(snap).unwrap();
        ViewRouter::single(AuthoritativeEngine::new(
            cat,
            AuthoritativeConfig::default(),
        ))
    }

    fn build_query(qname: &str, opt: Option<OptRecord>) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x3333,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation(qname).unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        if let Some(o) = opt {
            b.set_edns(&o).unwrap();
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[test]
    fn service_records_metrics_badvers_truncation_and_reloads_atomically() {
        let registry = Arc::new(MetricsRegistry::new());
        let service = AuthoritativeService::new(
            make_router("192.0.2.1", true),
            Arc::new(MetricsObserver::new(Arc::clone(&registry))),
        );
        let ctx_udp = QueryContext::new("127.0.0.1".parse().unwrap(), TransportKind::Udp, 1_000);
        let mut out = [0u8; 4096];

        // 1. Exact NOERROR A query.
        let q_www = build_query("www.example.my.", None);
        let resp = service
            .handle(&ctx_udp, &q_www, &mut out, 42)
            .unwrap()
            .unwrap();
        assert_eq!(resp.rcode, ResponseCode::NOERROR);
        assert!(!resp.truncated);
        assert_eq!(resp.qtype, Some(RecordType::A));
        let v1 = MessageView::parse(&out[..resp.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v1.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 1))
        );

        // 2. EDNS version 1 -> BADVERS (extended RCODE 16).
        let q_bv = build_query(
            "www.example.my.",
            Some(OptRecord::default().with_version(1)),
        );
        let resp_bv = service
            .handle(&ctx_udp, &q_bv, &mut out, 80)
            .unwrap()
            .unwrap();
        assert_eq!(resp_bv.rcode, ResponseCode::BADVERS);

        // 3. Oversized UDP answer sets truncated = true.
        let q_big = build_query(
            "big.example.my.",
            Some(OptRecord::default().with_udp_payload_size(512)),
        );
        let resp_big = service
            .handle(&ctx_udp, &q_big, &mut out, 120)
            .unwrap()
            .unwrap();
        assert!(resp_big.truncated);

        // 4. Runt packet returns Ok(None) without recording an observation.
        assert_eq!(service.handle(&ctx_udp, &[1, 2, 3], &mut out, 5), Ok(None));

        let snap = registry.snapshot();
        assert_eq!(snap.queries_total, 3);
        assert_eq!(snap.rcodes.noerror, 2); // www + truncated big
        assert_eq!(snap.rcodes.badvers, 1);
        assert_eq!(snap.truncated_responses, 1);
        assert_eq!(snap.qtypes.a, 3);

        // 5. Atomic reload while NoopObserver parity works identically.
        let old_router = service.router();
        service.reload_router(make_router("192.0.2.99", false));
        let resp_new = service
            .handle(&ctx_udp, &q_www, &mut out, 35)
            .unwrap()
            .unwrap();
        let v_new =
            MessageView::parse(&out[..resp_new.bytes_written], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v_new.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 99))
        );
        // Prior router snapshot remains coherent.
        let old_len = old_router
            .handle_query_for(ctx_udp.client_ip, &q_www, &mut out, false)
            .unwrap()
            .unwrap();
        let v_old = MessageView::parse(&out[..old_len], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v_old.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 1))
        );

        let noop_svc = AuthoritativeService::with_noop_observer(make_router("192.0.2.55", false));
        let noop_resp = noop_svc
            .handle(&ctx_udp, &q_www, &mut out, 10)
            .unwrap()
            .unwrap();
        assert_eq!(noop_resp.rcode, ResponseCode::NOERROR);
    }
}
