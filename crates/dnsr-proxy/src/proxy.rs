//! Async DNS traffic proxy with bounded global admission, failover, and RAII in-flight guards.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dnsr_net::{DnsTransport, ExchangeRequest, ExchangeResponse, TransportError};
use dnsr_proto::{MessageView, ResourceLimits};

use crate::error::ProxyError;
use crate::pool::{BackendPool, RoutingPolicy};

/// Default global concurrent in-flight limit enforced by [`DnsProxy`].
pub const DEFAULT_PROXY_MAX_IN_FLIGHT: usize = 1024;

/// Default maximum concurrent in-flight requests allowed per client source IP.
pub const DEFAULT_PROXY_MAX_INFLIGHT_PER_CLIENT: usize = 64;

/// Default maximum failover attempts after an initial backend failure.
pub const DEFAULT_MAX_FAILOVER_ATTEMPTS: usize = 2;

/// Default per-backend exchange timeout.
pub const DEFAULT_PROXY_TIMEOUT: Duration = Duration::from_secs(5);

/// Default overall wall-clock deadline across backend failover retries.
pub const DEFAULT_PROXY_OVERALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration governing routing, global admission quotas, failover, and timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Backend selection policy.
    pub policy: RoutingPolicy,
    /// Maximum concurrent in-flight requests accepted before returning [`ProxyError::QueueFull`].
    pub max_in_flight: usize,
    /// Maximum concurrent in-flight requests accepted from a single client source IP.
    pub max_inflight_per_client: usize,
    /// Additional backend attempts executed after a transport failure.
    pub max_failover_attempts: usize,
    /// Per-attempt exchange deadline.
    pub timeout: Duration,
    /// Overall deadline spanning all failover attempts for one forwarded query.
    pub overall_timeout: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            policy: RoutingPolicy::RoundRobin,
            max_in_flight: DEFAULT_PROXY_MAX_IN_FLIGHT,
            max_inflight_per_client: DEFAULT_PROXY_MAX_INFLIGHT_PER_CLIENT,
            max_failover_attempts: DEFAULT_MAX_FAILOVER_ATTEMPTS,
            timeout: DEFAULT_PROXY_TIMEOUT,
            overall_timeout: DEFAULT_PROXY_OVERALL_TIMEOUT,
        }
    }
}

/// Successful proxied exchange response tagged with the serving backend identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyResponse {
    /// Identifier of the backend that answered the query.
    pub backend_id: String,
    /// Received DNS wire response.
    pub response: ExchangeResponse,
}

struct GlobalInFlightGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for GlobalInFlightGuard<'_> {
    fn drop(&mut self) {
        let _ = self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ClientInFlightGuard<'a> {
    map: &'a Mutex<BTreeMap<IpAddr, usize>>,
    client_ip: IpAddr,
}

impl Drop for ClientInFlightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.map.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(count) = guard.get_mut(&self.client_ip) {
            if *count <= 1 {
                let _ = guard.remove(&self.client_ip);
            } else {
                *count -= 1;
            }
        }
    }
}

/// DNS traffic proxy forwarding queries across a [`BackendPool`] over `T`.
pub struct DnsProxy<T> {
    config: ProxyConfig,
    pool: Arc<BackendPool>,
    transport: T,
    in_flight: AtomicUsize,
    client_in_flight: Mutex<BTreeMap<IpAddr, usize>>,
}

impl<T: DnsTransport> DnsProxy<T> {
    /// Creates a new `DnsProxy` backed by `pool` and `transport`.
    #[must_use]
    pub const fn new(config: ProxyConfig, pool: Arc<BackendPool>, transport: T) -> Self {
        Self {
            config,
            pool,
            transport,
            in_flight: AtomicUsize::new(0),
            client_in_flight: Mutex::new(BTreeMap::new()),
        }
    }

    /// Returns a reference to the backing [`BackendPool`].
    #[must_use]
    pub const fn pool(&self) -> &Arc<BackendPool> {
        &self.pool
    }

    /// Returns the active [`ProxyConfig`].
    #[must_use]
    pub const fn config(&self) -> ProxyConfig {
        self.config
    }

    /// Returns the current global in-flight request count.
    #[must_use]
    pub fn active_in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Forwards `query_wire` to an eligible backend enforcing both global and per-client
    /// (`config.max_inflight_per_client`) admission limits.
    pub async fn forward_for_client(
        &self,
        client_ip: IpAddr,
        query_wire: &[u8],
    ) -> Result<ProxyResponse, ProxyError> {
        let _client_guard = self.acquire_client_slot(client_ip)?;
        self.forward(query_wire).await
    }

    fn acquire_client_slot(
        &self,
        client_ip: IpAddr,
    ) -> Result<ClientInFlightGuard<'_>, ProxyError> {
        let limit = self.config.max_inflight_per_client;
        let mut guard = self
            .client_in_flight
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let current = guard.get(&client_ip).copied().unwrap_or(0);
        if current >= limit {
            return Err(ProxyError::QueueFull);
        }
        guard.insert(client_ip, current.saturating_add(1));
        Ok(ClientInFlightGuard {
            map: &self.client_in_flight,
            client_ip,
        })
    }

    /// Forwards `query_wire` to an eligible backend with bounded admission and failover.
    ///
    /// Parses and validates `query_wire` before selecting a backend so malformed client queries
    /// never penalize backend health, and validates every backend response against the outbound
    /// request within `config.overall_timeout`.
    pub async fn forward(&self, query_wire: &[u8]) -> Result<ProxyResponse, ProxyError> {
        let _global_guard = self.acquire_global_slot()?;
        let limits = ResourceLimits::DEFAULT;
        if let Err(err) = MessageView::parse(query_wire, limits) {
            return Err(ProxyError::Transport(TransportError::Protocol(err)));
        }
        let deadline = Instant::now().checked_add(self.config.overall_timeout);
        let max_attempts = self
            .config
            .max_failover_attempts
            .saturating_add(1)
            .min(self.pool.len());
        let mut excluded: Vec<usize> = Vec::with_capacity(max_attempts);
        let mut last_err: Option<TransportError> = None;

        for _ in 0..max_attempts {
            let attempt_timeout = if let Some(dl) = deadline {
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    last_err.get_or_insert(TransportError::Timeout);
                    break;
                }
                self.config.timeout.min(remaining)
            } else {
                self.config.timeout
            };
            let Some(idx) = self.pool.select(self.config.policy, &excluded) else {
                break;
            };
            let Some((backend_id_ref, addr, protocol)) = self.pool.backend_meta(idx) else {
                excluded.push(idx);
                continue;
            };
            let backend_id = backend_id_ref.to_owned();
            let Some(mut backend_guard) = self.pool.begin_request(idx) else {
                excluded.push(idx);
                continue;
            };

            let req = ExchangeRequest::new(query_wire.to_vec(), addr, attempt_timeout, protocol);
            let started = Instant::now();
            match self.transport.exchange(&req).await {
                Ok(response) => {
                    if let Err(err) = response.validate_for_request(&req, &limits) {
                        self.pool.record_error(idx);
                        self.pool.record_health_result(&backend_id, false);
                        backend_guard.mark_recorded();
                        last_err = Some(err);
                        excluded.push(idx);
                        continue;
                    }
                    let measured_us = if response.elapsed.is_zero() {
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
                    } else {
                        u64::try_from(response.elapsed.as_micros()).unwrap_or(u64::MAX)
                    };
                    self.pool.record_latency_us(&backend_id, measured_us);
                    self.pool.record_health_result(&backend_id, true);
                    backend_guard.mark_recorded();
                    return Ok(ProxyResponse {
                        backend_id,
                        response,
                    });
                }
                Err(err) => {
                    self.pool.record_error(idx);
                    self.pool.record_health_result(&backend_id, false);
                    backend_guard.mark_recorded();
                    last_err = Some(err);
                    excluded.push(idx);
                }
            }
        }

        match last_err {
            Some(err) => Err(ProxyError::Transport(err)),
            None => Err(ProxyError::NoHealthyBackends),
        }
    }

    fn acquire_global_slot(&self) -> Result<GlobalInFlightGuard<'_>, ProxyError> {
        let limit = self.config.max_in_flight;
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return Err(ProxyError::QueueFull);
            }
            let Some(next) = current.checked_add(1) else {
                return Err(ProxyError::QueueFull);
            };
            match self.in_flight.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(GlobalInFlightGuard {
                        counter: &self.in_flight,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::future::Future;
    use std::net::SocketAddr;
    use std::task::{Context, Poll, Waker};

    use dnsr_net::{TransportError, TransportProtocol};

    use super::*;
    use crate::pool::BackendConfig;

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = std::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("simulated transport future must resolve immediately"),
        }
    }

    fn sample_query(id: u16) -> Vec<u8> {
        use dnsr_proto::{
            HeaderFlags, MessageBuilder, Name, Question, RecordClass, RecordType, WireWriter,
        };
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

    fn sample_response_for(query_wire: &[u8]) -> Vec<u8> {
        use dnsr_proto::{HeaderFlags, MessageBuilder, ResponseCode, WireWriter};
        let qv = MessageView::parse(query_wire, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap().to_owned_question();
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR),
            false,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[test]
    fn failover_admission_quota_and_raii_release() {
        let addr_bad: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let addr_good: SocketAddr = "192.0.2.2:53".parse().unwrap();

        struct MockTransport {
            fail_addr: SocketAddr,
        }
        impl DnsTransport for MockTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                let res = if req.server == self.fail_addr {
                    Err(TransportError::Timeout)
                } else {
                    Ok(ExchangeResponse {
                        wire: sample_response_for(&req.query_wire),
                        protocol: req.protocol,
                        elapsed: Duration::from_micros(120),
                    })
                };
                std::future::ready(res)
            }
        }

        let pool = Arc::new(
            BackendPool::new(vec![
                BackendConfig::new("bad", addr_bad, 1, TransportProtocol::Udp),
                BackendConfig::new("good", addr_good, 1, TransportProtocol::Udp),
            ])
            .unwrap(),
        );
        let proxy = DnsProxy::new(
            ProxyConfig::default(),
            Arc::clone(&pool),
            MockTransport {
                fail_addr: addr_bad,
            },
        );

        let query = sample_query(0x1111);
        let expected_resp = sample_response_for(&query);
        let reply = block_on_ready(proxy.forward(&query)).unwrap();
        assert_eq!(reply.backend_id, "good");
        assert_eq!(reply.response.wire, expected_resp);
        assert_eq!(proxy.active_in_flight(), 0);
        let snaps = pool.snapshots();
        assert_eq!(snaps[0].total_errors, 1);
        assert_eq!(snaps[1].active_in_flight, 0);
        assert_eq!(snaps[1].ewma_latency_us, 120);

        // Admission quota shedding when max_in_flight == 0.
        let full_proxy = DnsProxy::new(
            ProxyConfig {
                max_in_flight: 0,
                ..ProxyConfig::default()
            },
            pool,
            MockTransport {
                fail_addr: addr_bad,
            },
        );
        assert!(matches!(
            block_on_ready(full_proxy.forward(&[0x01, 0x02])),
            Err(ProxyError::QueueFull)
        ));
    }

    #[test]
    fn concurrent_admission_shedding_and_pending_drop_releases_guards() {
        struct PendingTransport;
        impl DnsTransport for PendingTransport {
            fn exchange<'a>(
                &'a self,
                _req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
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
        let proxy = DnsProxy::new(
            ProxyConfig {
                max_in_flight: 1,
                max_failover_attempts: usize::MAX,
                ..ProxyConfig::default()
            },
            Arc::clone(&pool),
            PendingTransport,
        );

        let q1 = sample_query(0x2222);
        let q2 = sample_query(0x3333);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        {
            let mut fut1 = std::pin::pin!(proxy.forward(&q1));
            assert!(fut1.as_mut().poll(&mut cx).is_pending());
            assert_eq!(proxy.active_in_flight(), 1);
            assert_eq!(pool.snapshots()[0].active_in_flight, 1);

            let mut fut2 = std::pin::pin!(proxy.forward(&q2));
            assert!(matches!(
                fut2.as_mut().poll(&mut cx),
                Poll::Ready(Err(ProxyError::QueueFull))
            ));
        }

        assert_eq!(proxy.active_in_flight(), 0);
        assert_eq!(pool.snapshots()[0].active_in_flight, 0);
    }

    #[test]
    fn half_open_probe_drop_reverts_to_unhealthy_without_wedging() {
        use crate::pool::BackendState;

        struct PendingTransport;
        impl DnsTransport for PendingTransport {
            fn exchange<'a>(
                &'a self,
                _req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                std::future::pending()
            }
        }

        let mut bcfg = BackendConfig::new(
            "primary",
            "192.0.2.10:53".parse().unwrap(),
            1,
            TransportProtocol::Udp,
        );
        bcfg.failure_threshold = 1;
        bcfg.unhealthy_cooldown = Duration::ZERO;
        let pool = Arc::new(BackendPool::new(vec![bcfg]).unwrap());
        pool.record_health_result("primary", false);
        assert_eq!(pool.snapshots()[0].state, BackendState::Unhealthy);

        let proxy = DnsProxy::new(ProxyConfig::default(), Arc::clone(&pool), PendingTransport);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Poll enters HalfOpen probe flight, then drop before completion.
        let probe_query = sample_query(0xAABB);
        {
            let mut probe_fut = std::pin::pin!(proxy.forward(&probe_query));
            assert!(probe_fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(pool.snapshots()[0].state, BackendState::HalfOpen);
        }

        // Cancellation reverts HalfOpen -> Unhealthy so subsequent probes are not wedged.
        assert_eq!(pool.snapshots()[0].state, BackendState::Unhealthy);
        assert_eq!(pool.snapshots()[0].active_in_flight, 0);
        assert_eq!(pool.select(RoutingPolicy::RoundRobin, &[]), Some(0));
        assert_eq!(pool.snapshots()[0].state, BackendState::HalfOpen);
    }
}
