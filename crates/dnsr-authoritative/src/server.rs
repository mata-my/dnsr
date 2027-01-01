//! Async dual-stack UDP and RFC 7766 TCP authoritative DNS server with atomic router reload.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use dnsr_dnssec::{TsigKey, verify_message};
use dnsr_net::{
    BoundDnsServer, DEFAULT_UDP_BUF_BYTES, DnsServerHandler, RunningDnsServer,
    ServerListenerConfig, TcpQueryOutcome, TransportLimits,
};
use dnsr_proto::{MessageView, Name, RecordType, ResourceLimits};

use crate::transfer::axfr::{
    AxfrServePolicy, current_epoch_secs, handle_tcp_axfr_query_with_context,
};
use crate::views::{ViewRouter, ViewSelectContext};

/// Default maximum concurrent in-flight queries across UDP and TCP listeners.
pub const DEFAULT_MAX_IN_FLIGHT: usize = dnsr_net::DEFAULT_MAX_IN_FLIGHT;

/// Default maximum concurrent active TCP connections.
pub const DEFAULT_MAX_TCP_CONNECTIONS: usize = dnsr_net::DEFAULT_MAX_TCP_CONNECTIONS;

/// Default TCP idle timeout between persistent queries (RFC 7766 section 6.2.3).
pub const DEFAULT_TCP_IDLE_TIMEOUT: Duration = dnsr_net::DEFAULT_SERVER_TCP_IDLE_TIMEOUT;

/// Default TCP frame read/write timeout.
pub const DEFAULT_TCP_READ_TIMEOUT: Duration = dnsr_net::DEFAULT_TCP_READ_TIMEOUT;

/// Listener addresses, concurrency caps, and timeout bounds for [`AuthoritativeServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// UDP bind socket addresses (supports `:0` ephemeral ports).
    pub udp_addrs: Vec<SocketAddr>,
    /// TCP bind socket addresses (supports `:0` ephemeral ports).
    pub tcp_addrs: Vec<SocketAddr>,
    /// Maximum concurrent in-flight queries before shedding excess traffic.
    pub max_in_flight: usize,
    /// Maximum concurrent live TCP connections.
    pub max_tcp_connections: usize,
    /// Maximum idle duration waiting for the next TCP frame prefix.
    pub tcp_idle_timeout: Duration,
    /// Maximum duration reading a TCP payload or writing a framed response.
    pub tcp_read_timeout: Duration,
    /// Framing and protocol limits reused from `dnsr-net`.
    pub transport_limits: TransportLimits,
    /// Optional explicit opt-in policy authorizing TCP AXFR zone transfers (`None` denies all).
    pub axfr_policy: Option<AxfrServePolicy>,
    /// Optional TSIG keys verified for extended view selection on UDP and TCP queries.
    pub tsig_keys: Vec<TsigKey>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            udp_addrs: Vec::new(),
            tcp_addrs: Vec::new(),
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_tcp_connections: DEFAULT_MAX_TCP_CONNECTIONS,
            tcp_idle_timeout: DEFAULT_TCP_IDLE_TIMEOUT,
            tcp_read_timeout: DEFAULT_TCP_READ_TIMEOUT,
            transport_limits: TransportLimits::DEFAULT,
            axfr_policy: None,
            tsig_keys: Vec::new(),
        }
    }
}

struct AuthoritativeHandler {
    router: Arc<RwLock<Arc<ViewRouter>>>,
    axfr_policy: Option<Arc<AxfrServePolicy>>,
    tsig_keys: Arc<Vec<TsigKey>>,
}

impl AuthoritativeHandler {
    fn extract_verified_tsig_key_name(&self, query: &[u8]) -> Option<Name> {
        if self.tsig_keys.is_empty() {
            return None;
        }
        let arcount = u16::from_be_bytes([*query.get(10)?, *query.get(11)?]);
        if arcount == 0 {
            return None;
        }
        let view = MessageView::parse(query, ResourceLimits::DEFAULT).ok()?;
        let claimed = view
            .additionals()
            .find(|rr| rr.rtype() == RecordType::TSIG)?
            .name()
            .to_owned_name();
        let key = self.tsig_keys.iter().find(|k| k.name() == &claimed)?;
        verify_message(query, key, current_epoch_secs(), None).ok()?;
        Some(claimed)
    }

    fn dispatch_query(
        &self,
        active_router: &ViewRouter,
        peer: SocketAddr,
        destination_ip: Option<IpAddr>,
        query: &[u8],
        resp_buf: &mut [u8],
        is_tcp: bool,
    ) -> Option<usize> {
        if active_router.uses_extended_selectors() {
            let tsig_key = active_router
                .uses_tsig_selectors()
                .then(|| self.extract_verified_tsig_key_name(query))
                .flatten();
            let rd = query.get(2).is_some_and(|b| (b & 0x01) != 0);
            let ctx = ViewSelectContext {
                client_ip: peer.ip(),
                destination_ip,
                tsig_key: tsig_key.as_ref(),
                rd,
            };
            active_router
                .handle_query_for_context_with_meta(&ctx, query, resp_buf, is_tcp)
                .ok()
                .flatten()
                .map(|meta| meta.len)
        } else {
            active_router
                .handle_query_for(peer.ip(), query, resp_buf, is_tcp)
                .ok()
                .flatten()
        }
    }

    fn handle_udp_inner(
        &self,
        peer: SocketAddr,
        destination_ip: Option<IpAddr>,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> Option<usize> {
        let active_router = read_router(&self.router);
        self.dispatch_query(&active_router, peer, destination_ip, query, resp_buf, false)
    }

    fn handle_tcp_inner(
        &self,
        peer: SocketAddr,
        destination_ip: Option<IpAddr>,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> TcpQueryOutcome {
        let active_router = read_router(&self.router);
        if let Some(axfr) = handle_tcp_axfr_query_with_context(
            &active_router,
            self.axfr_policy.as_deref(),
            peer.ip(),
            destination_ip,
            &self.tsig_keys,
            query,
        ) {
            return TcpQueryOutcome::Stream(axfr.into_frames());
        }
        match self.dispatch_query(&active_router, peer, destination_ip, query, resp_buf, true) {
            Some(resp_len) => TcpQueryOutcome::Single(resp_len),
            None => TcpQueryOutcome::Drop,
        }
    }
}

impl DnsServerHandler for AuthoritativeHandler {
    fn handle_udp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> Option<usize> {
        self.handle_udp_inner(peer, None, query, resp_buf)
    }

    fn handle_udp_with_dest(
        &self,
        peer: SocketAddr,
        destination_ip: IpAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> Option<usize> {
        self.handle_udp_inner(peer, Some(destination_ip), query, resp_buf)
    }

    fn handle_tcp(&self, peer: SocketAddr, query: &[u8], resp_buf: &mut [u8]) -> TcpQueryOutcome {
        self.handle_tcp_inner(peer, None, query, resp_buf)
    }

    fn handle_tcp_with_dest(
        &self,
        peer: SocketAddr,
        destination_ip: IpAddr,
        query: &[u8],
        resp_buf: &mut [u8],
    ) -> TcpQueryOutcome {
        self.handle_tcp_inner(peer, Some(destination_ip), query, resp_buf)
    }
}

/// Bound authoritative UDP/TCP DNS server ready to be spawned onto a Tokio runtime.
#[derive(Debug)]
pub struct AuthoritativeServer {
    inner: BoundDnsServer,
    router: Arc<RwLock<Arc<ViewRouter>>>,
}

impl AuthoritativeServer {
    /// Binds all configured UDP and TCP sockets and initializes the active [`ViewRouter`].
    pub async fn bind(config: ServerConfig, router: ViewRouter) -> Result<Self, io::Error> {
        let router = Arc::new(RwLock::new(Arc::new(router)));
        let mut tsig_keys = config.tsig_keys;
        if let Some(ref policy) = config.axfr_policy {
            if let Some(ref key) = policy.tsig_key
                && !tsig_keys
                    .iter()
                    .any(|existing| existing.name() == key.name())
            {
                tsig_keys.push(key.clone());
            }
            for acl in policy.per_zone_acls.values() {
                if let Some(ref key) = acl.tsig_key
                    && !tsig_keys
                        .iter()
                        .any(|existing| existing.name() == key.name())
                {
                    tsig_keys.push(key.clone());
                }
            }
        }
        let handler = Arc::new(AuthoritativeHandler {
            router: Arc::clone(&router),
            axfr_policy: config.axfr_policy.map(Arc::new),
            tsig_keys: Arc::new(tsig_keys),
        });
        let listener_cfg = ServerListenerConfig {
            udp_addrs: config.udp_addrs,
            tcp_addrs: config.tcp_addrs,
            max_in_flight: config.max_in_flight,
            max_tcp_connections: config.max_tcp_connections,
            tcp_idle_timeout: config.tcp_idle_timeout,
            tcp_read_timeout: config.tcp_read_timeout,
            transport_limits: config.transport_limits,
            udp_buf_bytes: DEFAULT_UDP_BUF_BYTES,
            udp_workers: dnsr_net::DEFAULT_UDP_WORKERS,
            rrl: dnsr_net::RrlConfig::default(),
            ..ServerListenerConfig::default()
        };
        let inner = BoundDnsServer::bind(listener_cfg, handler).await?;
        Ok(Self { inner, router })
    }

    /// Returns the bound local UDP socket addresses.
    #[must_use]
    pub fn local_udp_addrs(&self) -> &[SocketAddr] {
        self.inner.local_udp_addrs()
    }

    /// Returns the bound local TCP listener addresses.
    #[must_use]
    pub fn local_tcp_addrs(&self) -> &[SocketAddr] {
        self.inner.local_tcp_addrs()
    }

    /// Returns a cloned handle to the currently active [`ViewRouter`].
    #[must_use]
    pub fn router(&self) -> Arc<ViewRouter> {
        read_router(&self.router)
    }

    /// Atomically swaps in a new [`ViewRouter`] while in-flight queries finish on prior snapshots.
    pub fn reload_router(&self, next: ViewRouter) {
        write_router(&self.router, next);
    }

    /// Spawns all bound UDP and TCP listener loops, failing fast if any worker thread fails to
    /// spawn, and returns a [`ServerHandle`].
    pub fn try_spawn(self) -> io::Result<ServerHandle> {
        Ok(ServerHandle {
            inner: self.inner.try_spawn()?,
            router: self.router,
        })
    }
}

/// Control handle for a running [`AuthoritativeServer`].
#[derive(Debug)]
pub struct ServerHandle {
    inner: RunningDnsServer,
    router: Arc<RwLock<Arc<ViewRouter>>>,
}

impl ServerHandle {
    /// Returns the bound local UDP socket addresses.
    #[must_use]
    pub fn local_udp_addrs(&self) -> &[SocketAddr] {
        self.inner.local_udp_addrs()
    }

    /// Returns the bound local TCP listener addresses.
    #[must_use]
    pub fn local_tcp_addrs(&self) -> &[SocketAddr] {
        self.inner.local_tcp_addrs()
    }

    /// Returns a cloned handle to the currently active [`ViewRouter`].
    #[must_use]
    pub fn router(&self) -> Arc<ViewRouter> {
        read_router(&self.router)
    }

    /// Atomically swaps in a new [`ViewRouter`] without restarting listeners.
    pub fn reload_router(&self, next: ViewRouter) {
        write_router(&self.router, next);
    }

    /// Signals graceful shutdown and waits for all listener and connection tasks to exit.
    pub async fn shutdown(self) {
        self.inner.shutdown().await;
    }
}

fn read_router(router: &Arc<RwLock<Arc<ViewRouter>>>) -> Arc<ViewRouter> {
    router.read().unwrap_or_else(|err| err.into_inner()).clone()
}

fn write_router(router: &Arc<RwLock<Arc<ViewRouter>>>, next: ViewRouter) {
    let mut guard = router.write().unwrap_or_else(|err| err.into_inner());
    *guard = Arc::new(next);
}

#[cfg(all(test, feature = "server"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr_net::{Client, ClientConfig, QueryMode};
    use dnsr_proto::{
        MessageView, Name, RDataRef, RecordClass, RecordType, ResourceLimits, ResponseCode, Serial,
    };
    use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};
    use tokio::net::TcpListener;

    use super::*;
    use crate::config::AuthoritativeConfig;
    use crate::engine::AuthoritativeEngine;
    use crate::transfer::axfr::current_epoch_secs;
    use crate::views::DnsView;

    fn router_with_ip(ip: &str, extra_many_a: bool) -> ViewRouter {
        let origin = Name::from_presentation("example.my.").unwrap();
        let mut src = format!(
            "$TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             www IN A {ip}\n"
        );
        if extra_many_a {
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

    async fn bind_shared_port_v4(router: ViewRouter) -> ServerHandle {
        for _ in 0..8 {
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = probe.local_addr().unwrap();
            drop(probe);
            let cfg = ServerConfig {
                udp_addrs: vec![addr],
                tcp_addrs: vec![addr],
                ..ServerConfig::default()
            };
            if let Ok(srv) = AuthoritativeServer::bind(cfg, router.clone()).await {
                return srv.try_spawn().unwrap();
            }
        }
        panic!("failed to bind shared IPv4 UDP/TCP port");
    }

    #[tokio::test]
    async fn ipv4_udp_tcp_fallback_and_live_reload() {
        let handle = bind_shared_port_v4(router_with_ip("192.0.2.1", true)).await;
        let addr = handle.local_udp_addrs()[0];

        let mut cfg = ClientConfig::new(addr);
        cfg.mode = QueryMode::UdpWithTcpFallback;
        cfg.edns_udp_payload_size = Some(512);
        let client = Client::new(cfg);

        // Normal UDP query returns 192.0.2.1.
        let resp = client
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            view.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 1))
        );

        // Large answer triggers TC=1 on 512-byte UDP -> automatic TCP fallback returns all 45 A records.
        let big_resp = client
            .query(
                &Name::from_presentation("big.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let big_view = MessageView::parse(&big_resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(big_view.answers().count(), 45);
        assert!(client.stats().tcp_fallbacks >= 1);

        // Live atomic router reload swaps answer IP without restarting server.
        handle.reload_router(router_with_ip("192.0.2.99", false));
        let reloaded = client
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let r_view = MessageView::parse(&reloaded.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            r_view.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 99))
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn ipv6_loopback_udp_tcp_and_view_isolation() {
        let internal_cat = ZoneCatalog::new();
        let origin = Name::from_presentation("example.my.").unwrap();
        let doc = parse_zone(
            "$TTL 300\n@ IN SOA ns1. hm. 1 3600 900 1209600 300\n@ IN NS ns1.\nwww IN A 10.6.0.1\n",
            &origin,
            RecordClass::IN,
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        let snap = compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(1), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        internal_cat.insert_or_publish(snap).unwrap();
        let router = ViewRouter::new(
            vec![DnsView::new(
                "loopback-v6",
                vec!["::1/128".parse().unwrap()],
                AuthoritativeEngine::new(internal_cat, AuthoritativeConfig::default()),
            )],
            None,
        );

        let cfg = ServerConfig {
            udp_addrs: vec!["[::1]:0".parse().unwrap()],
            tcp_addrs: vec!["[::1]:0".parse().unwrap()],
            ..ServerConfig::default()
        };
        let Ok(srv) = AuthoritativeServer::bind(cfg, router).await else {
            return;
        };
        let handle = srv.try_spawn().unwrap();
        let udp_addr = handle.local_udp_addrs()[0];
        let tcp_addr = handle.local_tcp_addrs()[0];

        let mut ucfg = ClientConfig::new(udp_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);
        let uresp = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let uview = MessageView::parse(&uresp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            uview.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(10, 6, 0, 1))
        );

        let mut tcfg = ClientConfig::new(tcp_addr);
        tcfg.mode = QueryMode::TcpOnly;
        let tclient = Client::new(tcfg);
        let tresp = tclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let tview = MessageView::parse(&tresp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            tview.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(10, 6, 0, 1))
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn axfr_udp_notimp_unauthorized_refused_and_tsig_loopback_fetch() {
        use dnsr_dnssec::{TsigAlgorithm, TsigKey};

        use crate::transfer::axfr::{AxfrLimits, axfr_fetch};

        let origin = Name::from_presentation("example.my.").unwrap();
        let router = router_with_ip("192.0.2.7", true);

        // 1. Unauthorized server (axfr_policy = None) refuses TCP AXFR and returns NOTIMP on UDP AXFR.
        let closed_handle = bind_shared_port_v4(router.clone()).await;
        let closed_addr = closed_handle.local_udp_addrs()[0];

        let mut ucfg = ClientConfig::new(closed_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);
        let udp_resp = uclient
            .query(&origin, RecordType::AXFR, RecordClass::IN)
            .await
            .unwrap();
        let udp_view = MessageView::parse(&udp_resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(udp_view.header().flags.rcode(), ResponseCode::NOTIMP);

        let tcp_err = axfr_fetch(
            closed_addr,
            &origin,
            RecordClass::IN,
            Duration::from_secs(2),
            AxfrLimits::default(),
            1,
            current_epoch_secs(),
            None,
        )
        .await;
        assert!(matches!(
            tcp_err,
            Err(crate::transfer::TransferError::UnexpectedRcode(
                ResponseCode::REFUSED
            ))
        ));
        closed_handle.shutdown().await;

        // 2. Authorized server with TSIG serves multi-message AXFR end-to-end.
        let key = TsigKey::new(
            Name::from_presentation("xfer.example.my.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"loopback-axfr-secret".to_vec(),
        )
        .unwrap();
        let mut policy =
            AxfrServePolicy::new(vec!["127.0.0.0/8".parse().unwrap()], Some(key.clone()));
        policy.limits.max_message_bytes = 512;

        let cfg = ServerConfig {
            tcp_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            axfr_policy: Some(policy),
            ..ServerConfig::default()
        };
        let srv = AuthoritativeServer::bind(cfg, router).await.unwrap();
        let handle = srv.try_spawn().unwrap();
        let tcp_addr = handle.local_tcp_addrs()[0];

        let fetched = axfr_fetch(
            tcp_addr,
            &origin,
            RecordClass::IN,
            Duration::from_secs(2),
            AxfrLimits {
                max_message_bytes: 512,
                ..AxfrLimits::default()
            },
            1,
            current_epoch_secs(),
            Some((&key, 300)),
        )
        .await
        .unwrap();
        assert_eq!(fetched.origin(), &origin);
        assert_eq!(fetched.generation().serial, Serial::new(1));

        // Wrong TSIG key is rejected (server returns unsigned NOTAUTH; client fails closed on missing TSIG).
        let wrong_key = TsigKey::new(
            Name::from_presentation("xfer.example.my.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"wrong-secret-bytes!!".to_vec(),
        )
        .unwrap();
        let bad_fetch = axfr_fetch(
            tcp_addr,
            &origin,
            RecordClass::IN,
            Duration::from_secs(2),
            AxfrLimits::default(),
            2,
            current_epoch_secs(),
            Some((&wrong_key, 300)),
        )
        .await;
        assert!(matches!(
            bad_fetch,
            Err(crate::transfer::TransferError::Tsig(_))
        ));

        handle.shutdown().await;
    }
}
