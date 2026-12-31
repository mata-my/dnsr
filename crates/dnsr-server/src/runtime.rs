//! Async dual-stack UDP/TCP server runtime backed by [`AuthoritativeService`] and metrics.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use dnsr_net::{TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len};
use dnsr_observe::{
    BoundedEventQueue, EventLevel, MetricsRegistry, MetricsSnapshot, OperationalEvent,
    QueryObservation, TransportKind, render_prometheus,
};
use dnsr_service::{AuthoritativeService, QueryContext, QueryService};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::config::{ResolvedConfig, diff_configs, dry_run_validate};
use crate::error::ServerError;

const MAX_UDP_BUF_BYTES: usize = 4096;

/// Lifecycle readiness state reported by [`DnsRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReadinessState {
    /// Runtime is starting up and validating initial state.
    Starting = 0,
    /// Runtime is serving queries normally.
    Ready = 1,
    /// Runtime is draining active connections for graceful shutdown.
    Draining = 2,
    /// Runtime encountered a non-fatal degradation condition.
    Degraded = 3,
}

impl ReadinessState {
    const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Ready,
            2 => Self::Draining,
            3 => Self::Degraded,
            _ => Self::Starting,
        }
    }
}

/// Running DNS server runtime owning listeners, service composition, metrics, and events.
pub struct DnsRuntime {
    service: Arc<AuthoritativeService>,
    active_config: RwLock<Arc<ResolvedConfig>>,
    metrics: Arc<MetricsRegistry>,
    events: Arc<BoundedEventQueue>,
    readiness: Arc<AtomicU8>,
    local_udp_addrs: Vec<SocketAddr>,
    local_tcp_addrs: Vec<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl DnsRuntime {
    /// Validates `cfg` and every configured zone, binds listeners, and spawns listener tasks.
    pub async fn start(cfg: ResolvedConfig) -> Result<Self, ServerError> {
        let readiness = Arc::new(AtomicU8::new(ReadinessState::Starting as u8));
        let metrics = Arc::new(MetricsRegistry::new());
        let events = Arc::new(BoundedEventQueue::with_metrics(
            cfg.observability.event_queue_capacity,
            Arc::clone(&metrics),
        ));

        let (router, zone_count) = dry_run_validate(&cfg)?;
        let observability_enabled = cfg.observability.enabled;
        // Metrics are recorded after `service.handle` returns so real elapsed latency is captured
        // without double-counting inside `AuthoritativeService`.
        let service = Arc::new(AuthoritativeService::with_noop_observer(router));
        metrics.set_active_zones(zone_count as u64);

        let mut udp_sockets = Vec::with_capacity(cfg.listeners.udp.len());
        let mut local_udp_addrs = Vec::with_capacity(cfg.listeners.udp.len());
        for &addr in &cfg.listeners.udp {
            let socket = UdpSocket::bind(addr).await?;
            local_udp_addrs.push(socket.local_addr()?);
            udp_sockets.push(Arc::new(socket));
        }

        let mut tcp_listeners = Vec::with_capacity(cfg.listeners.tcp.len());
        let mut local_tcp_addrs = Vec::with_capacity(cfg.listeners.tcp.len());
        for &addr in &cfg.listeners.tcp {
            let listener = TcpListener::bind(addr).await?;
            local_tcp_addrs.push(listener.local_addr()?);
            tcp_listeners.push(listener);
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let in_flight = Arc::new(Semaphore::new(cfg.listeners.max_in_flight.max(1)));
        let tcp_conns = Arc::new(Semaphore::new(cfg.listeners.max_tcp_connections.max(1)));
        let idle_timeout = cfg.tcp_idle_timeout();
        let read_timeout = cfg.tcp_read_timeout();
        let limits = TransportLimits::DEFAULT;

        let mut tasks = Vec::with_capacity(udp_sockets.len().saturating_add(tcp_listeners.len()));
        for socket in udp_sockets {
            tasks.push(tokio::spawn(run_udp_listener(
                socket,
                Arc::clone(&service),
                Arc::clone(&metrics),
                observability_enabled,
                Arc::clone(&in_flight),
                shutdown_rx.clone(),
            )));
        }
        for listener in tcp_listeners {
            tasks.push(tokio::spawn(run_tcp_listener(
                listener,
                Arc::clone(&service),
                Arc::clone(&metrics),
                observability_enabled,
                Arc::clone(&in_flight),
                Arc::clone(&tcp_conns),
                idle_timeout,
                read_timeout,
                limits,
                shutdown_rx.clone(),
            )));
        }

        readiness.store(ReadinessState::Ready as u8, Ordering::Release);
        let _ = events.push(OperationalEvent {
            timestamp_epoch_secs: 0,
            level: EventLevel::Info,
            category: "runtime",
            message: format!("started with {zone_count} zone(s)"),
        });

        Ok(Self {
            service,
            active_config: RwLock::new(Arc::new(cfg)),
            metrics,
            events,
            readiness,
            local_udp_addrs,
            local_tcp_addrs,
            shutdown_tx,
            tasks,
        })
    }

    /// Returns the currently active [`ResolvedConfig`].
    #[must_use]
    pub fn active_config(&self) -> Arc<ResolvedConfig> {
        let guard = self
            .active_config
            .read()
            .unwrap_or_else(|err| err.into_inner());
        Arc::clone(&guard)
    }

    /// Re-validates all zones from `cfg` before atomically swapping the active [`dnsr_authoritative::ViewRouter`].
    ///
    /// Rejects any change to startup-only fields (listeners, limits, timeouts, observability, or
    /// schema version) with [`ServerError::RestartRequired`]. On any error, records the reload
    /// failure, enqueues an error event, and preserves the prior active snapshot and config
    /// completely untouched.
    pub fn reload_from_config(&self, cfg: &ResolvedConfig) -> Result<(), ServerError> {
        let current = self.active_config();
        let diff = diff_configs(&current, cfg);
        if diff.requires_restart() {
            let err = ServerError::RestartRequired {
                fields: diff.restart_required_fields().to_vec(),
            };
            self.metrics.record_zone_reload(false);
            let _ = self.events.push(OperationalEvent {
                timestamp_epoch_secs: 0,
                level: EventLevel::Error,
                category: "reload",
                message: format!("reload rejected: {err}"),
            });
            return Err(err);
        }

        let (candidate, zone_count) = match dry_run_validate(cfg) {
            Ok(res) => res,
            Err(err) => {
                self.metrics.record_zone_reload(false);
                let _ = self.events.push(OperationalEvent {
                    timestamp_epoch_secs: 0,
                    level: EventLevel::Error,
                    category: "reload",
                    message: format!("reload rejected: {err}"),
                });
                return Err(err);
            }
        };

        self.service.reload_router(candidate);
        *self
            .active_config
            .write()
            .unwrap_or_else(|err| err.into_inner()) = Arc::new(cfg.clone());
        self.metrics.set_active_zones(zone_count as u64);
        self.metrics.record_zone_reload(true);
        let _ = self.events.push(OperationalEvent {
            timestamp_epoch_secs: 0,
            level: EventLevel::Info,
            category: "reload",
            message: format!("reloaded {zone_count} zone(s)"),
        });
        Ok(())
    }

    /// Returns the current [`ReadinessState`].
    #[must_use]
    pub fn readiness(&self) -> ReadinessState {
        ReadinessState::from_u8(self.readiness.load(Ordering::Acquire))
    }

    /// Returns an immutable snapshot of the runtime's [`MetricsRegistry`].
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Renders the runtime's current metrics in Prometheus text exposition format.
    #[must_use]
    pub fn prometheus_metrics(&self) -> String {
        render_prometheus(&self.metrics.snapshot())
    }

    /// Returns a reference to the runtime's bounded operational event queue.
    #[must_use]
    pub const fn events(&self) -> &Arc<BoundedEventQueue> {
        &self.events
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

    /// Transitions readiness to [`ReadinessState::Draining`], signals shutdown, and waits for all
    /// listener and connection tasks to exit cleanly.
    pub async fn shutdown(self) {
        self.readiness
            .store(ReadinessState::Draining as u8, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

async fn run_udp_listener(
    socket: Arc<UdpSocket>,
    service: Arc<AuthoritativeService>,
    metrics: Arc<MetricsRegistry>,
    observability_enabled: bool,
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
            metrics.record_dropped_query();
            continue;
        };
        let Some(query_pkt) = recv_buf.get(..n) else {
            continue;
        };
        let ctx = QueryContext::new(peer.ip(), TransportKind::Udp, 0);
        let started = Instant::now();
        match service.handle(&ctx, query_pkt, &mut resp_buf, 0) {
            Ok(Some(resp)) => {
                if observability_enabled {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    metrics.record_query(&QueryObservation {
                        transport: TransportKind::Udp,
                        qtype: resp.qtype,
                        rcode: resp.rcode,
                        truncated: resp.truncated,
                        latency_us,
                        response_bytes: resp.bytes_written,
                    });
                }
                if let Some(pkt) = resp_buf.get(..resp.bytes_written) {
                    let _ = socket.send_to(pkt, peer).await;
                }
            }
            Ok(None) => {}
            Err(_) => metrics.record_error(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_listener(
    listener: TcpListener,
    service: Arc<AuthoritativeService>,
    metrics: Arc<MetricsRegistry>,
    observability_enabled: bool,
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
            metrics.record_dropped_query();
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        conn_tasks.spawn(handle_tcp_connection(
            stream,
            peer,
            Arc::clone(&service),
            Arc::clone(&metrics),
            observability_enabled,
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
    service: Arc<AuthoritativeService>,
    metrics: Arc<MetricsRegistry>,
    observability_enabled: bool,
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
            metrics.record_dropped_query();
            break;
        };
        let ctx = QueryContext::new(peer.ip(), TransportKind::Tcp, 0);
        let started = Instant::now();
        let resp = match service.handle(&ctx, &query_buf, &mut resp_buf, 0) {
            Ok(Some(r)) => {
                if observability_enabled {
                    let latency_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    metrics.record_query(&QueryObservation {
                        transport: TransportKind::Tcp,
                        qtype: r.qtype,
                        rcode: r.rcode,
                        truncated: r.truncated,
                        latency_us,
                        response_bytes: r.bytes_written,
                    });
                }
                r
            }
            Ok(None) => continue,
            Err(_) => {
                metrics.record_error();
                continue;
            }
        };
        let Some(resp_slice) = resp_buf.get(..resp.bytes_written) else {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use dnsr_net::{Client, ClientConfig, QueryMode};
    use dnsr_proto::{MessageView, Name, RDataRef, RecordClass, RecordType, ResourceLimits};

    use super::*;
    use crate::config::{
        CONFIG_SCHEMA_VERSION, ReloadClass, diff_configs, load_config, parse_config_str,
    };

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn create() -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("dnsr-server-test-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let full = self.path.join(name);
            std::fs::write(&full, contents).unwrap();
            full
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn zone_text(serial: u32, ip: &str) -> String {
        format!(
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hostmaster.example.my. {serial} 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             www IN A {ip}\n"
        )
    }

    #[test]
    fn config_parsing_validation_diff_and_dry_run() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.1"));
        dir.write("broken.zone", "$TTL 300\nwww IN A 192.0.2.1\n");

        let cfg_text = format!(
            "schema_version = {CONFIG_SCHEMA_VERSION}\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             tcp = [\"127.0.0.1:0\"]\n\
             [observability]\n\
             enabled = true\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"example.zone\"\n"
        );
        let cfg_path = dir.write("dnsrd.toml", &cfg_text);
        let resolved = load_config(&cfg_path).unwrap();
        assert_eq!(resolved.views.len(), 1);
        assert!(resolved.views[0].zones[0].file.is_absolute());
        assert_eq!(resolved.views[0].zones[0].class, RecordClass::IN);

        let (_router, count) = dry_run_validate(&resolved).unwrap();
        assert_eq!(count, 1);

        // Diff detects identical vs modified view.
        assert!(diff_configs(&resolved, &resolved).is_empty());
        let mut modified = resolved.clone();
        modified.listeners.max_in_flight = 512;
        modified.views[0].zones[0].file = dir.path().join("other.zone");
        let diff = diff_configs(&resolved, &modified);
        assert!(diff.limits_changed);
        assert!(diff.requires_restart());
        assert_eq!(diff.classification(), ReloadClass::RestartRequired);
        assert_eq!(diff.views_modified, vec!["default"]);

        // Rejects unknown field and wrong schema_version.
        assert!(matches!(
            parse_config_str(
                "schema_version = 1\nbogus = true\n[listeners]\n",
                dir.path()
            ),
            Err(ServerError::ConfigParse(_))
        ));
        assert!(matches!(
            parse_config_str("schema_version = 99\n[listeners]\n", dir.path()),
            Err(ServerError::ConfigValidation(_))
        ));

        // Dry-run rejects broken zone without panic.
        let bad_cfg = parse_config_str(
            "schema_version = 1\n\
             [listeners]\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"broken.zone\"\n",
            dir.path(),
        )
        .unwrap();
        assert!(matches!(
            dry_run_validate(&bad_cfg),
            Err(ServerError::ZoneLoad { .. })
        ));
    }

    #[tokio::test]
    async fn runtime_serves_udp_tcp_records_metrics_and_reloads_atomically() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.10"));
        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[observability]
enabled = true
event_queue_capacity = 16
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg_path = dir.write("dnsrd.toml", cfg_text);
        let cfg = load_config(&cfg_path).unwrap();
        let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
        assert_eq!(runtime.readiness(), ReadinessState::Ready);

        let udp_addr = runtime.local_udp_addrs()[0];
        let tcp_addr = runtime.local_tcp_addrs()[0];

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
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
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
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        // Metrics wired through AuthoritativeService.
        let snap = runtime.metrics();
        assert_eq!(snap.queries_total, 2);
        assert_eq!(snap.udp_queries, 1);
        assert_eq!(snap.tcp_queries, 1);
        assert_eq!(snap.latency_count, 2);
        assert!(
            runtime
                .prometheus_metrics()
                .contains("dnsr_queries_total 2\n")
        );

        // Failed reload preserves old IP and increments zone_reload_errors_total.
        dir.write("example.zone", "$TTL 300\nwww IN A 192.0.2.20\n");
        assert!(runtime.reload_from_config(&cfg).is_err());
        assert_eq!(runtime.metrics().zone_reload_errors_total, 1);
        let after_fail = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let af_view = MessageView::parse(&after_fail.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            af_view.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        // Successful reload swaps IP atomically.
        dir.write("example.zone", &zone_text(2, "192.0.2.99"));
        runtime.reload_from_config(&cfg).unwrap();
        assert_eq!(runtime.metrics().zone_reloads_total, 2);
        let after_ok = tclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let ao_view = MessageView::parse(&after_ok.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            ao_view.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 99))
        );

        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn reload_rejects_restart_required_changes_and_preserves_active_runtime() {
        let dir = TempDirGuard::create();
        dir.write("example.zone", &zone_text(1, "192.0.2.10"));
        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
tcp = [\"127.0.0.1:0\"]
[observability]
enabled = true
event_queue_capacity = 16
[[views]]
name = \"default\"
default = true
[[views.zones]]
origin = \"example.my.\"
file = \"example.zone\"
";
        let cfg_path = dir.write("dnsrd.toml", cfg_text);
        let base_cfg = load_config(&cfg_path).unwrap();
        let runtime = DnsRuntime::start(base_cfg.clone()).await.unwrap();
        let udp_addr = runtime.local_udp_addrs()[0];

        let mut ucfg = ClientConfig::new(udp_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);

        // 1. Removing a UDP listener must fail with RestartRequired and keep serving.
        let mut no_udp = base_cfg.clone();
        no_udp.listeners.udp.clear();
        let err = runtime.reload_from_config(&no_udp).unwrap_err();
        assert!(
            matches!(
                err,
                ServerError::RestartRequired { ref fields } if fields.contains(&"listeners.udp")
            ),
            "expected RestartRequired containing listeners.udp, got {err:?}"
        );
        assert_eq!(
            runtime.active_config().listeners.udp,
            base_cfg.listeners.udp
        );
        assert_eq!(runtime.metrics().zone_reload_errors_total, 1);

        let resp = uclient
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
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
        );

        // 2. Modifying connection limits fails with RestartRequired.
        let mut changed_limits = base_cfg.clone();
        changed_limits.listeners.max_in_flight = 256;
        assert!(matches!(
            runtime.reload_from_config(&changed_limits),
            Err(ServerError::RestartRequired { ref fields })
                if fields.contains(&"listeners.max_in_flight")
        ));
        assert_eq!(
            runtime.active_config().listeners.max_in_flight,
            base_cfg.listeners.max_in_flight
        );

        // 3. Modifying timeouts fails with RestartRequired.
        let mut changed_timeout = base_cfg.clone();
        changed_timeout.listeners.tcp_idle_timeout_ms = 2_000;
        assert!(matches!(
            runtime.reload_from_config(&changed_timeout),
            Err(ServerError::RestartRequired { ref fields })
                if fields.contains(&"listeners.tcp_idle_timeout_ms")
        ));
        assert_eq!(
            runtime.active_config().listeners.tcp_idle_timeout_ms,
            base_cfg.listeners.tcp_idle_timeout_ms
        );

        // 4. Modifying observability fails with RestartRequired.
        let mut changed_obs = base_cfg.clone();
        changed_obs.observability.enabled = false;
        assert!(matches!(
            runtime.reload_from_config(&changed_obs),
            Err(ServerError::RestartRequired { ref fields })
                if fields.contains(&"observability.enabled")
        ));
        assert!(runtime.active_config().observability.enabled);
        assert_eq!(runtime.metrics().zone_reload_errors_total, 4);

        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn reload_reorders_views_and_updates_zones_and_active_config() {
        let dir = TempDirGuard::create();
        dir.write("v1.zone", &zone_text(1, "192.0.2.1"));
        dir.write("v2.zone", &zone_text(1, "192.0.2.2"));
        dir.write(
            "extra.zone",
            "$ORIGIN extra.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.extra.my. hm.extra.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.extra.my.\n\
             app IN A 192.0.2.55\n",
        );

        let cfg_text = "\
schema_version = 1
[listeners]
udp = [\"127.0.0.1:0\"]
[[views]]
name = \"first\"
match_clients = [\"127.0.0.0/8\"]
[[views.zones]]
origin = \"example.my.\"
file = \"v1.zone\"
[[views]]
name = \"second\"
match_clients = [\"127.0.0.0/8\"]
[[views.zones]]
origin = \"example.my.\"
file = \"v2.zone\"
";
        let cfg = parse_config_str(cfg_text, dir.path()).unwrap();
        let runtime = DnsRuntime::start(cfg.clone()).await.unwrap();
        let udp_addr = runtime.local_udp_addrs()[0];

        let mut ucfg = ClientConfig::new(udp_addr);
        ucfg.mode = QueryMode::UdpOnly;
        let uclient = Client::new(ucfg);

        let r1 = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v1 = MessageView::parse(&r1.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v1.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 1))
        );

        // Reorder views: second now precedes first.
        let mut reordered = cfg.clone();
        reordered.views.swap(0, 1);
        let diff = diff_configs(&cfg, &reordered);
        assert!(diff.views_reordered);
        assert!(!diff.requires_restart());
        assert_eq!(diff.classification(), ReloadClass::HotReload);

        runtime.reload_from_config(&reordered).unwrap();
        assert_eq!(runtime.active_config().views[0].name, "second");

        let r2 = uclient
            .query(
                &Name::from_presentation("www.example.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v2 = MessageView::parse(&r2.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v2.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 2))
        );

        // Adding a zone to the active view hot-reloads and updates active_config.
        let mut with_extra = reordered.clone();
        with_extra.views[0]
            .zones
            .push(crate::config::ResolvedZoneEntry {
                origin: Name::from_presentation("extra.my.").unwrap(),
                file: dir.path().join("extra.zone"),
                class: RecordClass::IN,
            });
        runtime.reload_from_config(&with_extra).unwrap();
        assert_eq!(runtime.active_config().views[0].zones.len(), 2);

        let r3 = uclient
            .query(
                &Name::from_presentation("app.extra.my.").unwrap(),
                RecordType::A,
                RecordClass::IN,
            )
            .await
            .unwrap();
        let v3 = MessageView::parse(&r3.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            v3.answers().next().unwrap().rdata(),
            RDataRef::A(Ipv4Addr::new(192, 0, 2, 55))
        );

        runtime.shutdown().await;
    }
}
