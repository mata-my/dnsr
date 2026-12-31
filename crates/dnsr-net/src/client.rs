//! Resilient DNS client with EDNS(0) defaults, bounded retries, and RFC 9715 UDP→TCP fallback.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dnsr_proto::{
    EdnsOption, HeaderFlags, MAX_NAME_LEN, MessageBuilder, MessageView, Name, NameRef, OptRecord,
    Question, RecordClass, RecordType, WireWriter,
};

use crate::config::{
    DEFAULT_TIMEOUT, DEFAULT_UDP_PAYLOAD_SIZE, TransportLimits, TransportProtocol,
};
use crate::ecs::ClientSubnet;
use crate::error::TransportError;
use crate::transport::{DnsTransport, ExchangeRequest, ExchangeResponse};
#[cfg(feature = "tokio")]
use crate::{TcpTransport, UdpTransport};

/// Transport strategy used by [`Client`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum QueryMode {
    /// Send over UDP first and automatically retry over TCP when `TC = 1` (RFC 9715).
    #[default]
    UdpWithTcpFallback,
    /// Send over UDP only (return `TC = 1` responses directly to the caller).
    UdpOnly,
    /// Send over TCP only.
    TcpOnly,
}

/// Configuration for [`Client`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfig {
    /// Target DNS server socket address.
    pub server: SocketAddr,
    /// Query transport strategy (default: [`QueryMode::UdpWithTcpFallback`]).
    pub mode: QueryMode,
    /// Per-attempt exchange deadline (default: `5` seconds).
    pub timeout: Duration,
    /// Maximum retries after a transient UDP timeout (default: `2`).
    pub max_udp_retries: usize,
    /// Optional EDNS(0) UDP payload size (default: `Some(1232)` per RFC 9715).
    pub edns_udp_payload_size: Option<u16>,
    /// Sets the EDNS(0) DNSSEC OK (`DO`) flag when EDNS is enabled.
    pub dnssec_ok: bool,
    /// Sets the DNS header Recursion Desired (`RD`) flag (default: `true`).
    pub recursion_desired: bool,
    /// Sets the DNS header Checking Disabled (`CD`) flag (default: `false`).
    pub checking_disabled: bool,
    /// Randomizes outbound query name ASCII case (bit `0x20`) and rejects responses whose echoed
    /// question case differs.
    pub verify_0x20: bool,
    /// Optional masked RFC 7871 EDNS Client Subnet attached when EDNS is enabled.
    pub ecs: Option<ClientSubnet>,
    /// Transport and protocol decode limits.
    pub limits: TransportLimits,
}

impl ClientConfig {
    /// Creates a `ClientConfig` targeting `server` with RFC 9715 defaults.
    #[must_use]
    pub const fn new(server: SocketAddr) -> Self {
        Self {
            server,
            mode: QueryMode::UdpWithTcpFallback,
            timeout: DEFAULT_TIMEOUT,
            max_udp_retries: 2,
            edns_udp_payload_size: Some(DEFAULT_UDP_PAYLOAD_SIZE),
            dnssec_ok: false,
            recursion_desired: true,
            checking_disabled: false,
            verify_0x20: false,
            ecs: None,
            limits: TransportLimits::DEFAULT,
        }
    }
}

/// Atomic counters tracking [`Client`] exchange behavior.
#[derive(Debug, Default)]
pub struct ClientStats {
    queries_total: AtomicU64,
    udp_attempts: AtomicU64,
    tcp_attempts: AtomicU64,
    udp_retries: AtomicU64,
    tcp_fallbacks: AtomicU64,
    timeouts: AtomicU64,
    errors: AtomicU64,
}

impl ClientStats {
    /// Returns a point-in-time snapshot of all client counters.
    #[must_use]
    pub fn snapshot(&self) -> ClientStatsSnapshot {
        ClientStatsSnapshot {
            queries_total: self.queries_total.load(Ordering::Relaxed),
            udp_attempts: self.udp_attempts.load(Ordering::Relaxed),
            tcp_attempts: self.tcp_attempts.load(Ordering::Relaxed),
            udp_retries: self.udp_retries.load(Ordering::Relaxed),
            tcp_fallbacks: self.tcp_fallbacks.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

/// Copyable snapshot of [`ClientStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientStatsSnapshot {
    /// Total queries started.
    pub queries_total: u64,
    /// Total UDP exchange attempts sent.
    pub udp_attempts: u64,
    /// Total TCP exchange attempts sent.
    pub tcp_attempts: u64,
    /// Total UDP retry attempts after timeouts.
    pub udp_retries: u64,
    /// Total UDP→TCP fallbacks triggered by `TC = 1`.
    pub tcp_fallbacks: u64,
    /// Total exchange attempts that returned [`TransportError::Timeout`].
    pub timeouts: u64,
    /// Total queries that completed with an error.
    pub errors: u64,
}

/// Resilient DNS client generic over UDP and TCP [`DnsTransport`] implementations.
#[derive(Debug)]
pub struct Client<U, T> {
    config: ClientConfig,
    udp: U,
    tcp: T,
    stats: ClientStats,
}

#[cfg(feature = "tokio")]
impl Client<UdpTransport, TcpTransport> {
    /// Creates a `Client` backed by [`UdpTransport`] and [`TcpTransport`].
    #[must_use]
    pub fn new(config: ClientConfig) -> Self {
        let udp = UdpTransport::new(config.limits);
        let tcp = TcpTransport::new(config.limits);
        Self::with_transports(config, udp, tcp)
    }
}

impl<U, T> Client<U, T>
where
    U: DnsTransport,
    T: DnsTransport,
{
    /// Creates a `Client` using caller-supplied transports (useful for deterministic testing).
    #[must_use]
    pub fn with_transports(config: ClientConfig, udp: U, tcp: T) -> Self {
        Self {
            config,
            udp,
            tcp,
            stats: ClientStats::default(),
        }
    }

    /// Returns the active [`ClientConfig`].
    #[must_use]
    pub const fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Returns a snapshot of the client's operational counters.
    #[must_use]
    pub fn stats(&self) -> ClientStatsSnapshot {
        self.stats.snapshot()
    }

    /// Executes a DNS query with a cryptographically random 16-bit transaction identifier.
    pub async fn query(
        &self,
        name: &Name,
        qtype: RecordType,
        qclass: RecordClass,
    ) -> Result<ExchangeResponse, TransportError> {
        let mut id_bytes = [0u8; 2];
        getrandom::fill(&mut id_bytes)
            .map_err(|err| TransportError::Io(io::Error::other(err.to_string())))?;
        let id = u16::from_be_bytes(id_bytes);
        self.query_with_id(id, name, qtype, qclass).await
    }

    /// Executes a DNS query using an explicit transaction identifier (for deterministic tests).
    pub async fn query_with_id(
        &self,
        id: u16,
        name: &Name,
        qtype: RecordType,
        qclass: RecordClass,
    ) -> Result<ExchangeResponse, TransportError> {
        self.stats.queries_total.fetch_add(1, Ordering::Relaxed);
        let result = self.execute_query(id, name, qtype, qclass).await;
        if result.is_err() {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    async fn execute_query(
        &self,
        id: u16,
        name: &Name,
        qtype: RecordType,
        qclass: RecordClass,
    ) -> Result<ExchangeResponse, TransportError> {
        let (query_wire, expected_qname_wire) = build_query(&self.config, id, name, qtype, qclass)?;

        let resp = match self.config.mode {
            QueryMode::TcpOnly => self.send_tcp(query_wire).await?,
            QueryMode::UdpOnly => self.send_udp_with_retries(query_wire).await?,
            QueryMode::UdpWithTcpFallback => {
                let udp_resp = self.send_udp_with_retries(query_wire.clone()).await?;
                let view = MessageView::parse(&udp_resp.wire, self.config.limits.decode_limits)?;
                if view.header().flags.is_truncated() {
                    self.stats.tcp_fallbacks.fetch_add(1, Ordering::Relaxed);
                    self.send_tcp(query_wire).await?
                } else {
                    udp_resp
                }
            }
        };

        if let Some(expected_wire) = expected_qname_wire {
            verify_response_0x20(&resp.wire, &expected_wire, &self.config.limits)?;
        }
        Ok(resp)
    }

    async fn send_udp_with_retries(
        &self,
        query_wire: Vec<u8>,
    ) -> Result<ExchangeResponse, TransportError> {
        let req = ExchangeRequest::new(
            query_wire,
            self.config.server,
            self.config.timeout,
            TransportProtocol::Udp,
        );
        let max_attempts = self.config.max_udp_retries.saturating_add(1);
        let mut attempt = 0usize;
        loop {
            if attempt > 0 {
                self.stats.udp_retries.fetch_add(1, Ordering::Relaxed);
            }
            self.stats.udp_attempts.fetch_add(1, Ordering::Relaxed);
            match self.udp.exchange(&req).await {
                Ok(resp) => return Ok(resp),
                Err(TransportError::Timeout) => {
                    self.stats.timeouts.fetch_add(1, Ordering::Relaxed);
                    attempt = attempt.saturating_add(1);
                    if attempt >= max_attempts {
                        return Err(TransportError::Timeout);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn send_tcp(&self, query_wire: Vec<u8>) -> Result<ExchangeResponse, TransportError> {
        let req = ExchangeRequest::new(
            query_wire,
            self.config.server,
            self.config.timeout,
            TransportProtocol::Tcp,
        );
        self.stats.tcp_attempts.fetch_add(1, Ordering::Relaxed);
        match self.tcp.exchange(&req).await {
            Ok(resp) => Ok(resp),
            Err(TransportError::Timeout) => {
                self.stats.timeouts.fetch_add(1, Ordering::Relaxed);
                Err(TransportError::Timeout)
            }
            Err(err) => Err(err),
        }
    }
}

fn build_query(
    config: &ClientConfig,
    id: u16,
    name: &Name,
    qtype: RecordType,
    qclass: RecordClass,
) -> Result<(Vec<u8>, Option<Vec<u8>>), TransportError> {
    let mut buf = vec![0u8; usize::from(config.limits.max_udp_payload).max(512)];
    let mut flags = HeaderFlags::query(config.recursion_desired);
    flags.set_checking_disabled(config.checking_disabled);
    let mut builder = MessageBuilder::new(
        WireWriter::new(&mut buf, config.limits.decode_limits),
        id,
        flags,
        false,
    )?;

    let expected_qname_wire = if config.verify_0x20 {
        let mut wire = name.as_wire().to_vec();
        randomize_0x20_wire(&mut wire)?;
        let qname_ref = NameRef::from_wire_uncompressed(&wire)?;
        builder.push_question_ref(qname_ref, qtype, qclass)?;
        Some(wire)
    } else {
        builder.push_question(&Question::new(name.clone(), qtype, qclass))?;
        None
    };

    if let Some(udp_payload_size) = config.edns_udp_payload_size {
        let mut opt = OptRecord::new(udp_payload_size).with_dnssec_ok(config.dnssec_ok);
        if let Some(ecs) = config.ecs {
            opt.push_option(EdnsOption::ClientSubnet(
                ecs.to_wire_option().into_boxed_slice(),
            ));
        }
        builder.set_edns(&opt)?;
    }
    let len = builder.finish()?;
    buf.truncate(len);
    Ok((buf, expected_qname_wire))
}

fn randomize_0x20_wire(wire: &mut [u8]) -> Result<(), TransportError> {
    let mut rnd = [0u8; MAX_NAME_LEN];
    let n = wire.len().min(rnd.len());
    if let Some(slice) = rnd.get_mut(..n) {
        getrandom::fill(slice)
            .map_err(|err| TransportError::Io(io::Error::other(err.to_string())))?;
    }
    let mut pos = 0usize;
    let mut r_idx = 0usize;
    while pos < wire.len() {
        let Some(&label_len) = wire.get(pos) else {
            break;
        };
        pos = pos.saturating_add(1);
        if label_len == 0 {
            break;
        }
        let end = pos.saturating_add(usize::from(label_len)).min(wire.len());
        if let Some(label) = wire.get_mut(pos..end) {
            for b in label.iter_mut() {
                if b.is_ascii_alphabetic() {
                    let flip = rnd.get(r_idx).copied().unwrap_or(0) & 0x01;
                    r_idx = r_idx.saturating_add(1);
                    if flip == 1 {
                        *b ^= 0x20;
                    }
                }
            }
        }
        pos = end;
    }
    Ok(())
}

fn verify_response_0x20(
    resp_wire: &[u8],
    expected_qname_wire: &[u8],
    limits: &TransportLimits,
) -> Result<(), TransportError> {
    let view = MessageView::parse(resp_wire, limits.decode_limits)?;
    let Some(q) = view.questions().next() else {
        return Err(TransportError::InvalidResponse(
            "0x20 verification failed: response missing question",
        ));
    };
    let mut echoed = [0u8; MAX_NAME_LEN];
    let len = q.qname().write_uncompressed(&mut echoed)?;
    if echoed.get(..len) != Some(expected_qname_wire) {
        return Err(TransportError::InvalidResponse(
            "0x20 query name case mismatch",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Poll, Waker};

    use dnsr_proto::{RData, ResourceLimits, ResourceRecord, ResponseCode, Ttl};

    use super::*;
    use crate::memory::InMemoryTransport;

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = std::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => unreachable!("InMemoryTransport future is always immediately ready"),
        }
    }

    fn server_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 53)
    }

    fn build_reply(query: &[u8], truncated: bool) -> Vec<u8> {
        let qview = MessageView::parse(query, ResourceLimits::DEFAULT).unwrap();
        let q = qview.questions().next().unwrap().to_owned_question();
        let mut flags = HeaderFlags::response_from(qview.header().flags, ResponseCode::NOERROR);
        flags.set_truncated(truncated);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qview.header().id,
            flags,
            true,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        if !truncated {
            assert!(
                b.try_push_answer(&ResourceRecord::new(
                    q.qname,
                    RecordClass::IN,
                    Ttl::from_wire(60),
                    RData::A(Ipv4Addr::new(192, 0, 2, 1)),
                ))
                .unwrap()
            );
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[test]
    fn fallback_normal_and_truncated_responses() {
        let name = Name::from_presentation("example.com.").unwrap();

        // Normal answer: 1 UDP, 0 TCP.
        let udp_ok = InMemoryTransport::from_handler(|q| Ok(build_reply(q, false)));
        let tcp_never = InMemoryTransport::from_handler(|_| Err(TransportError::Closed));
        let client_ok =
            Client::with_transports(ClientConfig::new(server_addr()), udp_ok, tcp_never);
        let resp =
            block_on_ready(client_ok.query_with_id(0x1001, &name, RecordType::A, RecordClass::IN))
                .unwrap();
        assert_eq!(resp.protocol, TransportProtocol::Udp);
        assert_eq!(
            client_ok.stats(),
            ClientStatsSnapshot {
                queries_total: 1,
                udp_attempts: 1,
                tcp_attempts: 0,
                udp_retries: 0,
                tcp_fallbacks: 0,
                timeouts: 0,
                errors: 0,
            }
        );

        // TC=1 triggers TCP fallback: 1 UDP, 1 TCP, returns full TCP answer.
        let udp_tc = InMemoryTransport::from_handler(|q| Ok(build_reply(q, true)));
        let tcp_ok = InMemoryTransport::from_handler(|q| Ok(build_reply(q, false)));
        let client_fb = Client::with_transports(ClientConfig::new(server_addr()), udp_tc, tcp_ok);
        let resp_fb =
            block_on_ready(client_fb.query_with_id(0x1002, &name, RecordType::A, RecordClass::IN))
                .unwrap();
        assert_eq!(resp_fb.protocol, TransportProtocol::Tcp);
        let view = MessageView::parse(&resp_fb.wire, ResourceLimits::DEFAULT).unwrap();
        assert!(!view.header().flags.is_truncated());
        assert_eq!(view.answers().count(), 1);
        assert_eq!(
            client_fb.stats(),
            ClientStatsSnapshot {
                queries_total: 1,
                udp_attempts: 1,
                tcp_attempts: 1,
                udp_retries: 0,
                tcp_fallbacks: 1,
                timeouts: 0,
                errors: 0,
            }
        );
    }

    #[test]
    fn udp_only_and_tcp_only_modes() {
        let name = Name::from_presentation("example.com.").unwrap();

        let mut udp_cfg = ClientConfig::new(server_addr());
        udp_cfg.mode = QueryMode::UdpOnly;
        let client_udp = Client::with_transports(
            udp_cfg,
            InMemoryTransport::from_handler(|q| Ok(build_reply(q, true))),
            InMemoryTransport::from_handler(|_| Err(TransportError::Closed)),
        );
        let resp =
            block_on_ready(client_udp.query_with_id(0x2001, &name, RecordType::A, RecordClass::IN))
                .unwrap();
        let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert!(view.header().flags.is_truncated());
        assert_eq!(client_udp.stats().tcp_attempts, 0);

        let mut tcp_cfg = ClientConfig::new(server_addr());
        tcp_cfg.mode = QueryMode::TcpOnly;
        let client_tcp = Client::with_transports(
            tcp_cfg,
            InMemoryTransport::from_handler(|_| Err(TransportError::Closed)),
            InMemoryTransport::from_handler(|q| Ok(build_reply(q, false))),
        );
        let resp_tcp =
            block_on_ready(client_tcp.query_with_id(0x2002, &name, RecordType::A, RecordClass::IN))
                .unwrap();
        assert_eq!(resp_tcp.protocol, TransportProtocol::Tcp);
        assert_eq!(client_tcp.stats().udp_attempts, 0);
        assert_eq!(client_tcp.stats().tcp_attempts, 1);
    }

    #[test]
    fn retries_only_on_timeout_and_emits_edns_config() {
        let name = Name::from_presentation("example.com.").unwrap();

        // Fail first 2 UDP attempts with Timeout, succeed on 3rd.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_h = Arc::clone(&calls);
        let udp_retry = InMemoryTransport::from_handler(move |q| {
            let n = calls_h.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                Err(TransportError::Timeout)
            } else {
                Ok(build_reply(q, false))
            }
        });
        let mut cfg = ClientConfig::new(server_addr());
        cfg.dnssec_ok = true;
        let client = Client::with_transports(
            cfg,
            udp_retry.clone(),
            InMemoryTransport::from_handler(|_| Err(TransportError::Closed)),
        );
        let _ = block_on_ready(client.query_with_id(0x3001, &name, RecordType::A, RecordClass::IN))
            .unwrap();
        assert_eq!(
            client.stats(),
            ClientStatsSnapshot {
                queries_total: 1,
                udp_attempts: 3,
                tcp_attempts: 0,
                udp_retries: 2,
                tcp_fallbacks: 0,
                timeouts: 2,
                errors: 0,
            }
        );
        // Verify EDNS(0) OPT attached with payload=1232 and DO=1.
        let sent = udp_retry.recorded_queries();
        let qview = MessageView::parse(&sent[0], ResourceLimits::DEFAULT).unwrap();
        let opt = qview.edns().unwrap();
        assert_eq!(opt.udp_payload_size(), DEFAULT_UDP_PAYLOAD_SIZE);
        assert!(opt.dnssec_ok());

        // Exhaustion returns Timeout and increments errors.
        let always_timeout = Client::with_transports(
            ClientConfig::new(server_addr()),
            InMemoryTransport::from_handler(|_| Err(TransportError::Timeout)),
            InMemoryTransport::from_handler(|_| Err(TransportError::Closed)),
        );
        assert!(matches!(
            block_on_ready(always_timeout.query_with_id(
                0x3002,
                &name,
                RecordType::A,
                RecordClass::IN,
            )),
            Err(TransportError::Timeout)
        ));
        assert_eq!(always_timeout.stats().udp_attempts, 3);
        assert_eq!(always_timeout.stats().timeouts, 3);
        assert_eq!(always_timeout.stats().errors, 1);

        // Non-transient QueueFull must not retry.
        let queue_full = Client::with_transports(
            ClientConfig::new(server_addr()),
            InMemoryTransport::from_handler(|_| Err(TransportError::QueueFull)),
            InMemoryTransport::from_handler(|_| Err(TransportError::Closed)),
        );
        assert!(matches!(
            block_on_ready(
                queue_full.query_with_id(0x3003, &name, RecordType::A, RecordClass::IN,)
            ),
            Err(TransportError::QueueFull)
        ));
        assert_eq!(queue_full.stats().udp_attempts, 1);
        assert_eq!(queue_full.stats().udp_retries, 0);
        assert_eq!(queue_full.stats().errors, 1);

        // EDNS disabled omits OPT record.
        let mut no_edns_cfg = ClientConfig::new(server_addr());
        no_edns_cfg.edns_udp_payload_size = None;
        let udp_no_edns = InMemoryTransport::from_handler(|q| Ok(build_reply(q, false)));
        let c_no_edns = Client::with_transports(
            no_edns_cfg,
            udp_no_edns.clone(),
            InMemoryTransport::from_handler(|_| Err(TransportError::Closed)),
        );
        let _ =
            block_on_ready(c_no_edns.query_with_id(0x3004, &name, RecordType::A, RecordClass::IN))
                .unwrap();
        let no_edns_queries = udp_no_edns.recorded_queries();
        let qv = MessageView::parse(&no_edns_queries[0], ResourceLimits::DEFAULT).unwrap();
        assert!(qv.edns().is_none());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn loopback_udp_tc_falls_back_to_tcp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let udp_socket = UdpSocket::bind(addr).await.unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = udp_socket.recv_from(&mut buf).await {
                let tc_reply = build_reply(&buf[..n], true);
                let _ = udp_socket.send_to(&tc_reply, peer).await;
            }
        });
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = tcp_listener.accept().await {
                let mut prefix = [0u8; 2];
                if sock.read_exact(&mut prefix).await.is_ok() {
                    let len = usize::from(u16::from_be_bytes(prefix));
                    let mut body = vec![0u8; len];
                    if sock.read_exact(&mut body).await.is_ok() {
                        let reply = build_reply(&body, false);
                        let rlen = u16::try_from(reply.len()).unwrap();
                        let _ = sock.write_all(&rlen.to_be_bytes()).await;
                        let _ = sock.write_all(&reply).await;
                        let _ = sock.flush().await;
                    }
                }
            }
        });

        let client = Client::new(ClientConfig::new(addr));
        let name = Name::from_presentation("example.com.").unwrap();
        let resp = client
            .query(&name, RecordType::A, RecordClass::IN)
            .await
            .unwrap();
        assert_eq!(resp.protocol, TransportProtocol::Tcp);
        let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert!(!view.header().flags.is_truncated());
        assert_eq!(view.answers().count(), 1);
        assert_eq!(client.stats().udp_attempts, 1);
        assert_eq!(client.stats().tcp_fallbacks, 1);
        assert_eq!(client.stats().tcp_attempts, 1);
    }

    #[test]
    fn verify_0x20_accepts_exact_case_echo_and_rejects_mismatch() {
        let name = Name::from_presentation("MixedCase.Example.Org.").unwrap();
        let mut cfg = ClientConfig::new(server_addr());
        cfg.verify_0x20 = true;

        // Echoing exact query wire question passes 0x20 verification.
        let udp_ok = InMemoryTransport::from_handler(|q| Ok(build_reply(q, false)));
        let tcp_never = InMemoryTransport::from_handler(|_| Err(TransportError::Closed));
        let client_ok = Client::with_transports(cfg, udp_ok, tcp_never);
        let resp =
            block_on_ready(client_ok.query_with_id(0x2020, &name, RecordType::A, RecordClass::IN))
                .unwrap();
        assert_eq!(resp.protocol, TransportProtocol::Udp);

        // Altering a single ASCII case bit in the echoed question fails verification.
        let udp_bad = InMemoryTransport::from_handler(|q| {
            let mut reply = build_reply(q, false);
            // Flip bit 0x20 of the first ASCII alpha byte in the echoed question name (offset 13).
            if let Some(b) = reply.get_mut(13) {
                *b ^= 0x20;
            }
            Ok(reply)
        });
        let tcp_never2 = InMemoryTransport::from_handler(|_| Err(TransportError::Closed));
        let client_bad = Client::with_transports(cfg, udp_bad, tcp_never2);
        let err =
            block_on_ready(client_bad.query_with_id(0x2021, &name, RecordType::A, RecordClass::IN))
                .unwrap_err();
        assert!(matches!(err, TransportError::InvalidResponse(_)));
    }
}
