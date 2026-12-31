//! Async dual-stack UDP and RFC 7766 TCP authoritative DNS server with atomic router reload.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use dnsr_net::{TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::views::ViewRouter;

/// Maximum UDP receive and response scratch buffer size in bytes.
const MAX_UDP_BUF_BYTES: usize = 4096;

/// Default maximum concurrent in-flight queries across UDP and TCP listeners.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 1024;

/// Default maximum concurrent active TCP connections.
pub const DEFAULT_MAX_TCP_CONNECTIONS: usize = 256;

/// Default TCP idle timeout between persistent queries (RFC 7766 section 6.2.3).
pub const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default TCP frame read/write timeout.
pub const DEFAULT_TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);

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
        }
    }
}

/// Bound authoritative UDP/TCP DNS server ready to be spawned onto a Tokio runtime.
#[derive(Debug)]
pub struct AuthoritativeServer {
    config: ServerConfig,
    udp_sockets: Vec<Arc<UdpSocket>>,
    tcp_listeners: Vec<TcpListener>,
    local_udp_addrs: Vec<SocketAddr>,
    local_tcp_addrs: Vec<SocketAddr>,
    router: Arc<RwLock<Arc<ViewRouter>>>,
}

impl AuthoritativeServer {
    /// Binds all configured UDP and TCP sockets and initializes the active [`ViewRouter`].
    pub async fn bind(config: ServerConfig, router: ViewRouter) -> Result<Self, io::Error> {
        let mut udp_sockets = Vec::with_capacity(config.udp_addrs.len());
        let mut local_udp_addrs = Vec::with_capacity(config.udp_addrs.len());
        for &addr in &config.udp_addrs {
            let socket = UdpSocket::bind(addr).await?;
            local_udp_addrs.push(socket.local_addr()?);
            udp_sockets.push(Arc::new(socket));
        }

        let mut tcp_listeners = Vec::with_capacity(config.tcp_addrs.len());
        let mut local_tcp_addrs = Vec::with_capacity(config.tcp_addrs.len());
        for &addr in &config.tcp_addrs {
            let listener = TcpListener::bind(addr).await?;
            local_tcp_addrs.push(listener.local_addr()?);
            tcp_listeners.push(listener);
        }

        Ok(Self {
            config,
            udp_sockets,
            tcp_listeners,
            local_udp_addrs,
            local_tcp_addrs,
            router: Arc::new(RwLock::new(Arc::new(router))),
        })
    }

    /// Returns the bound local UDP socket addresses.
    #[must_use]
    pub fn local_udp_addrs(&self) -> &[SocketAddr] {
        &self.local_udp_addrs
    }

    /// Returns the bound local TCP listener addresses.
    #[must_use]
    pub fn local_tcp_addrs(&self) -> &[SocketAddr] {
        &self.local_tcp_addrs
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

    /// Spawns all bound UDP and TCP listener loops and returns a [`ServerHandle`].
    #[must_use]
    pub fn spawn(self) -> ServerHandle {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let in_flight = Arc::new(Semaphore::new(self.config.max_in_flight.max(1)));
        let tcp_conns = Arc::new(Semaphore::new(self.config.max_tcp_connections.max(1)));
        let mut tasks = Vec::with_capacity(
            self.udp_sockets
                .len()
                .saturating_add(self.tcp_listeners.len()),
        );

        for socket in self.udp_sockets {
            let rx = shutdown_rx.clone();
            let router = Arc::clone(&self.router);
            let sem = Arc::clone(&in_flight);
            tasks.push(tokio::spawn(run_udp_listener(socket, router, sem, rx)));
        }

        for listener in self.tcp_listeners {
            let rx = shutdown_rx.clone();
            let router = Arc::clone(&self.router);
            let sem = Arc::clone(&in_flight);
            let conns = Arc::clone(&tcp_conns);
            let idle_timeout = self.config.tcp_idle_timeout;
            let read_timeout = self.config.tcp_read_timeout;
            let limits = self.config.transport_limits;
            tasks.push(tokio::spawn(run_tcp_listener(
                listener,
                router,
                sem,
                conns,
                idle_timeout,
                read_timeout,
                limits,
                rx,
            )));
        }

        ServerHandle {
            local_udp_addrs: self.local_udp_addrs,
            local_tcp_addrs: self.local_tcp_addrs,
            router: self.router,
            shutdown_tx,
            tasks,
        }
    }
}

/// Control handle for a running [`AuthoritativeServer`].
#[derive(Debug)]
pub struct ServerHandle {
    local_udp_addrs: Vec<SocketAddr>,
    local_tcp_addrs: Vec<SocketAddr>,
    router: Arc<RwLock<Arc<ViewRouter>>>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl ServerHandle {
    /// Returns the bound local UDP socket addresses.
    #[must_use]
    pub fn local_udp_addrs(&self) -> &[SocketAddr] {
        &self.local_udp_addrs
    }

    /// Returns the bound local TCP listener addresses.
    #[must_use]
    pub fn local_tcp_addrs(&self) -> &[SocketAddr] {
        &self.local_tcp_addrs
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
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

fn read_router(router: &Arc<RwLock<Arc<ViewRouter>>>) -> Arc<ViewRouter> {
    router.read().unwrap_or_else(|err| err.into_inner()).clone()
}

fn write_router(router: &Arc<RwLock<Arc<ViewRouter>>>, next: ViewRouter) {
    let mut guard = router.write().unwrap_or_else(|err| err.into_inner());
    *guard = Arc::new(next);
}

async fn run_udp_listener(
    socket: Arc<UdpSocket>,
    router: Arc<RwLock<Arc<ViewRouter>>>,
    in_flight: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut recv_buf = vec![0u8; MAX_UDP_BUF_BYTES];
    let mut resp_buf = vec![0u8; MAX_UDP_BUF_BYTES];

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let recv_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = socket.recv_from(&mut recv_buf) => res,
        };
        let Ok((n, peer)) = recv_res else {
            if *shutdown_rx.borrow() {
                break;
            }
            continue;
        };
        let Ok(_permit) = in_flight.try_acquire() else {
            continue;
        };
        let Some(query_pkt) = recv_buf.get(..n) else {
            continue;
        };
        let active_router = read_router(&router);
        if let Ok(Some(resp_len)) =
            active_router.handle_query_for(peer.ip(), query_pkt, &mut resp_buf, false)
            && let Some(resp_pkt) = resp_buf.get(..resp_len)
        {
            let _ = socket.send_to(resp_pkt, peer).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_listener(
    listener: TcpListener,
    router: Arc<RwLock<Arc<ViewRouter>>>,
    in_flight: Arc<Semaphore>,
    tcp_conns: Arc<Semaphore>,
    idle_timeout: Duration,
    read_timeout: Duration,
    limits: TransportLimits,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    loop {
        while conn_tasks.try_join_next().is_some() {}
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let Ok((stream, peer)) = accepted else {
            if *shutdown_rx.borrow() {
                break;
            }
            continue;
        };
        let Ok(conn_permit) = Arc::clone(&tcp_conns).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        conn_tasks.spawn(handle_tcp_connection(
            stream,
            peer,
            Arc::clone(&router),
            Arc::clone(&in_flight),
            idle_timeout,
            read_timeout,
            limits,
            shutdown_rx.clone(),
            conn_permit,
        ));
    }

    while conn_tasks.join_next().await.is_some() {}
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    router: Arc<RwLock<Arc<ViewRouter>>>,
    in_flight: Arc<Semaphore>,
    idle_timeout: Duration,
    read_timeout: Duration,
    limits: TransportLimits,
    mut shutdown_rx: watch::Receiver<bool>,
    _conn_permit: tokio::sync::OwnedSemaphorePermit,
) {
    let mut prefix = [0u8; TCP_LEN_PREFIX_BYTES];
    let mut query_buf: Vec<u8> = Vec::new();
    let mut resp_buf = vec![0u8; usize::from(u16::MAX)];
    let mut frame_buf = vec![0u8; usize::from(u16::MAX).saturating_add(TCP_LEN_PREFIX_BYTES)];

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let prefix_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = tokio::time::timeout(idle_timeout, stream.read_exact(&mut prefix)) => res,
        };
        let Ok(Ok(_)) = prefix_res else {
            break;
        };
        let Ok(frame_len) = read_tcp_frame_len(prefix, &limits) else {
            break;
        };
        query_buf.resize(frame_len, 0);
        let body_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                break;
            }
            res = tokio::time::timeout(read_timeout, stream.read_exact(&mut query_buf)) => res,
        };
        let Ok(Ok(_)) = body_res else {
            break;
        };
        let Ok(_permit) = in_flight.try_acquire() else {
            break;
        };
        let active_router = read_router(&router);
        let Ok(Some(resp_len)) =
            active_router.handle_query_for(peer.ip(), &query_buf, &mut resp_buf, true)
        else {
            continue;
        };
        let Some(resp_slice) = resp_buf.get(..resp_len) else {
            break;
        };
        let Ok(frame_len_out) = encode_tcp_frame(resp_slice, &mut frame_buf, &limits) else {
            break;
        };
        let Some(frame_slice) = frame_buf.get(..frame_len_out) else {
            break;
        };
        let write_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                break;
            }
            res = tokio::time::timeout(read_timeout, async {
                stream.write_all(frame_slice).await?;
                stream.flush().await
            }) => res,
        };
        if !matches!(write_res, Ok(Ok(()))) {
            break;
        }
    }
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
        MessageView, Name, RDataRef, RecordClass, RecordType, ResourceLimits, Serial,
    };
    use dnsr_zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};

    use super::*;
    use crate::config::AuthoritativeConfig;
    use crate::engine::AuthoritativeEngine;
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
                return srv.spawn();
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
        let handle = srv.spawn();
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
}
