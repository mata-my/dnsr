//! Async DNS traffic proxy with bounded global admission, failover, and RAII in-flight guards.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dnsr_net::{DnsTransport, ExchangeRequest, ExchangeResponse, TransportError};

use crate::error::ProxyError;
use crate::pool::{BackendPool, RoutingPolicy};

/// Default global concurrent in-flight limit enforced by [`DnsProxy`].
pub const DEFAULT_PROXY_MAX_IN_FLIGHT: usize = 1024;

/// Default maximum failover attempts after an initial backend failure.
pub const DEFAULT_MAX_FAILOVER_ATTEMPTS: usize = 2;

/// Default per-backend exchange timeout.
pub const DEFAULT_PROXY_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration governing routing, global admission quotas, failover, and timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Backend selection policy.
    pub policy: RoutingPolicy,
    /// Maximum concurrent in-flight requests accepted before returning [`ProxyError::QueueFull`].
    pub max_in_flight: usize,
    /// Additional backend attempts executed after a transport failure.
    pub max_failover_attempts: usize,
    /// Per-attempt exchange deadline.
    pub timeout: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            policy: RoutingPolicy::RoundRobin,
            max_in_flight: DEFAULT_PROXY_MAX_IN_FLIGHT,
            max_failover_attempts: DEFAULT_MAX_FAILOVER_ATTEMPTS,
            timeout: DEFAULT_PROXY_TIMEOUT,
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

/// DNS traffic proxy forwarding queries across a [`BackendPool`] over `T`.
pub struct DnsProxy<T> {
    config: ProxyConfig,
    pool: Arc<BackendPool>,
    transport: T,
    in_flight: AtomicUsize,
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

    /// Forwards `query_wire` to an eligible backend with bounded admission and failover.
    pub async fn forward(&self, query_wire: &[u8]) -> Result<ProxyResponse, ProxyError> {
        let _global_guard = self.acquire_global_slot()?;
        let max_attempts = self
            .config
            .max_failover_attempts
            .saturating_add(1)
            .min(self.pool.len());
        let mut excluded: Vec<usize> = Vec::with_capacity(max_attempts);
        let mut last_err: Option<TransportError> = None;

        for _ in 0..max_attempts {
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

            let req =
                ExchangeRequest::new(query_wire.to_vec(), addr, self.config.timeout, protocol);
            let started = Instant::now();
            match self.transport.exchange(&req).await {
                Ok(response) => {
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
                        wire: vec![0xAB, 0xCD],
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

        let reply = block_on_ready(proxy.forward(&[0x01, 0x02])).unwrap();
        assert_eq!(reply.backend_id, "good");
        assert_eq!(reply.response.wire, vec![0xAB, 0xCD]);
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

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        {
            let mut fut1 = std::pin::pin!(proxy.forward(&[0x01, 0x02]));
            assert!(fut1.as_mut().poll(&mut cx).is_pending());
            assert_eq!(proxy.active_in_flight(), 1);
            assert_eq!(pool.snapshots()[0].active_in_flight, 1);

            let mut fut2 = std::pin::pin!(proxy.forward(&[0x03, 0x04]));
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
        {
            let mut probe_fut = std::pin::pin!(proxy.forward(&[0xAA, 0xBB]));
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
