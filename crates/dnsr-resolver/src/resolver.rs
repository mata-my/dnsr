//! Embedded stub/forwarding DNS resolver generic over UDP and TCP [`DnsTransport`]s.

#[cfg(feature = "tokio")]
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
#[cfg(feature = "tokio")]
use std::sync::Mutex;
use std::time::Instant;

#[cfg(feature = "tokio")]
use dnsr_cache::MonotonicSystemClock;
use dnsr_cache::{
    CacheClock, CacheKey, CacheLookup, CacheValidationMeta, CachedValidation, DnsCache,
    FailureKind, NegativeKind, SharedPositiveHit,
};
use dnsr_net::{
    Client, ClientConfig, ClientSubnet, DnsTransport, ExchangeRequest, ExchangeResponse, QueryMode,
    TransportError,
};
#[cfg(feature = "tokio")]
use dnsr_net::{TcpTransport, UdpTransport};
use dnsr_proto::{
    MessageView, Name, NameRef, RData, RecordClass, RecordType, ResourceLimits, ResourceRecord,
    ResponseCode,
};
#[cfg(feature = "tokio")]
use tokio::sync::watch;

use crate::config::ResolverConfig;
use crate::error::ResolverError;
use crate::outcome::{ResolveOutcome, ResolveStatus};
use crate::trace::{CacheTraceStatus, ResolutionTrace};

/// Zero-cost adapter letting [`Client::with_transports`] borrow `&X` without requiring `X: Clone`.
struct RefTransport<'a, X>(&'a X);

impl<X: DnsTransport> DnsTransport for RefTransport<'_, X> {
    fn exchange<'a>(
        &'a self,
        req: &'a ExchangeRequest,
    ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a {
        self.0.exchange(req)
    }
}

#[cfg(feature = "tokio")]
type SharedInFlightMap =
    Arc<Mutex<HashMap<CacheKey, watch::Receiver<Option<Result<ResolveOutcome, String>>>>>>;

#[cfg(feature = "tokio")]
struct CoalesceGuard {
    key: CacheKey,
    map: SharedInFlightMap,
    sender: Option<watch::Sender<Option<Result<ResolveOutcome, String>>>>,
}

#[cfg(feature = "tokio")]
impl CoalesceGuard {
    fn finish(mut self, result: Result<ResolveOutcome, String>) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(Some(result));
        }
    }
}

#[cfg(feature = "tokio")]
impl Drop for CoalesceGuard {
    fn drop(&mut self) {
        let mut guard = self.map.lock().unwrap_or_else(|err| err.into_inner());
        let _ = guard.remove(&self.key);
    }
}

/// Forwarding resolution request parameters preserving wire header and EDNS(0) flags.
#[derive(Debug, Clone, Copy)]
pub struct ResolveRequest<'a> {
    /// Cache isolation profile namespace.
    pub profile: &'a str,
    /// Queried domain name (`QNAME`).
    pub qname: &'a Name,
    /// Queried record type (`QTYPE`).
    pub qtype: RecordType,
    /// Queried record class (`QCLASS`).
    pub qclass: RecordClass,
    /// Recursion Desired (`RD`) flag from the client query.
    pub recursion_desired: bool,
    /// Checking Disabled (`CD`) flag from the client query.
    pub checking_disabled: bool,
    /// EDNS(0) DNSSEC OK (`DO`) flag from the client query.
    pub dnssec_ok: bool,
    /// Optional EDNS(0) UDP payload size advertised by the client.
    pub udp_payload_size: Option<u16>,
    /// When `true`, bypasses both cache lookup and cache insertion.
    pub no_cache: bool,
    /// When `true`, omits the outbound EDNS(0) `OPT` pseudo-record on upstream queries.
    pub no_edns: bool,
    /// Optional masked RFC 7871 EDNS Client Subnet attached when EDNS is enabled.
    pub ecs: Option<ClientSubnet>,
}

#[derive(Debug, Clone, Copy)]
struct ResolveWireOptions {
    recursion_desired: bool,
    checking_disabled: bool,
    dnssec_ok: bool,
    udp_payload_size: Option<u16>,
    no_cache: bool,
    no_edns: bool,
    ecs: Option<ClientSubnet>,
}

fn cache_partition(
    profile: &str,
    checking_disabled: bool,
    isolate_dnssec_ok: bool,
    ecs: Option<ClientSubnet>,
) -> String {
    if !checking_disabled && !isolate_dnssec_ok && ecs.is_none() {
        profile.to_owned()
    } else if let Some(subnet) = ecs {
        format!(
            "{}:{profile}\0cd={}\0do={}\0ecs={subnet}",
            profile.len(),
            u8::from(checking_disabled),
            u8::from(isolate_dnssec_ok)
        )
    } else {
        format!(
            "{}:{profile}\0cd={}\0do={}",
            profile.len(),
            u8::from(checking_disabled),
            u8::from(isolate_dnssec_ok)
        )
    }
}

/// Embedded DNS resolver composing profile-isolated [`DnsCache`], upstream failover, POSIX
/// `ndots` search-domain expansion, and optional Tokio in-flight request coalescing.
pub struct EmbeddedResolver<U, T> {
    config: ResolverConfig,
    udp: U,
    tcp: T,
    cache: Arc<DnsCache>,
    #[cfg(feature = "tokio")]
    in_flight: SharedInFlightMap,
}

#[cfg(feature = "tokio")]
impl EmbeddedResolver<UdpTransport, TcpTransport> {
    /// Creates a production `EmbeddedResolver` backed by [`UdpTransport`], [`TcpTransport`], and
    /// [`MonotonicSystemClock`].
    pub fn new(config: ResolverConfig) -> Result<Self, ResolverError> {
        let clock = Arc::new(MonotonicSystemClock::new());
        let cache = Arc::new(DnsCache::new(config.cache_config, clock));
        Self::new_with_shared_cache(config, cache)
    }

    /// Creates a production `EmbeddedResolver` reusing an existing warm [`Arc<DnsCache>`].
    pub fn new_with_shared_cache(
        config: ResolverConfig,
        cache: Arc<DnsCache>,
    ) -> Result<Self, ResolverError> {
        let limits = dnsr_net::TransportLimits::DEFAULT;
        let udp = UdpTransport::new(limits);
        let tcp = TcpTransport::new(limits);
        Self::with_shared_cache(config, cache, udp, tcp)
    }
}

impl<U, T> EmbeddedResolver<U, T>
where
    U: DnsTransport,
    T: DnsTransport,
{
    /// Creates an `EmbeddedResolver` with caller-supplied transports and clock for deterministic
    /// testing.
    ///
    /// Returns [`ResolverError::NoUpstreams`] when `config.upstreams` is empty.
    pub fn with_transports(
        config: ResolverConfig,
        udp: U,
        tcp: T,
        clock: Arc<dyn CacheClock>,
    ) -> Result<Self, ResolverError> {
        let cache = Arc::new(DnsCache::new(config.cache_config, clock));
        Self::with_shared_cache(config, cache, udp, tcp)
    }

    /// Creates an `EmbeddedResolver` reusing a caller-owned warm [`Arc<DnsCache>`].
    ///
    /// Returns [`ResolverError::NoUpstreams`] when `config.upstreams` is empty.
    pub fn with_shared_cache(
        config: ResolverConfig,
        cache: Arc<DnsCache>,
        udp: U,
        tcp: T,
    ) -> Result<Self, ResolverError> {
        if config.upstreams.is_empty() {
            return Err(ResolverError::NoUpstreams);
        }
        Ok(Self {
            config,
            udp,
            tcp,
            cache,
            #[cfg(feature = "tokio")]
            in_flight: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Returns a cloned handle to the shared backing [`DnsCache`].
    #[must_use]
    pub fn shared_cache(&self) -> Arc<DnsCache> {
        Arc::clone(&self.cache)
    }

    /// Returns a reference to the backing [`DnsCache`].
    #[must_use]
    pub fn cache(&self) -> &DnsCache {
        &self.cache
    }

    /// Attempts a synchronous, zero-allocation fresh positive cache lookup for borrowed query
    /// parameters, matching [`Self::resolve_request`] partition isolation for `CD` and `DO`.
    #[must_use]
    pub fn try_resolve_cached_shared(
        &self,
        profile: &str,
        qname: NameRef<'_>,
        qtype: RecordType,
        qclass: RecordClass,
        checking_disabled: bool,
        dnssec_ok: bool,
    ) -> Option<SharedPositiveHit> {
        let isolate_do = dnssec_ok && !self.config.dnssec_ok;
        if !checking_disabled && !isolate_do {
            self.cache
                .lookup_positive_shared_isolated(profile, qname, qtype, qclass, false, false, None)
        } else {
            let partition = cache_partition(profile, checking_disabled, isolate_do, None);
            self.cache.lookup_positive_shared_isolated(
                &partition,
                qname,
                qtype,
                qclass,
                checking_disabled,
                isolate_do,
                None,
            )
        }
    }

    /// Returns a reference to the active [`ResolverConfig`].
    #[must_use]
    pub const fn config(&self) -> &ResolverConfig {
        &self.config
    }

    /// Resolves `(name, qtype)` within the isolated `profile` namespace.
    pub async fn resolve(
        &self,
        profile: &str,
        name: &Name,
        qtype: RecordType,
    ) -> Result<ResolveOutcome, ResolverError> {
        let req = ResolveRequest {
            profile,
            qname: name,
            qtype,
            qclass: RecordClass::IN,
            recursion_desired: true,
            checking_disabled: false,
            dnssec_ok: self.config.dnssec_ok,
            udp_payload_size: self.config.edns_udp_payload_size,
            no_cache: false,
            no_edns: false,
            ecs: None,
        };
        self.resolve_request(&req).await
    }

    /// Resolves a full [`ResolveRequest`] while honoring `QCLASS`, `RD`, `CD`, `DO`, and EDNS
    /// payload size.
    ///
    /// Isolates cache partitions when `checking_disabled` is set or when `dnssec_ok` differs from
    /// the resolver default. When `recursion_desired` is `false`, serves fresh cache hits only and
    /// returns [`ResolveStatus::Refused`] without contacting upstreams on a miss.
    ///
    /// **AD provenance contract:** Cache hits (fresh or stale, positive or negative) set
    /// `authentic_data = true` only when `validation.status == CachedValidation::Secure`; unvalidated
    /// upstream `AD=1` bits are never replayed from cache.
    pub async fn resolve_request(
        &self,
        req: &ResolveRequest<'_>,
    ) -> Result<ResolveOutcome, ResolverError> {
        let started = Instant::now();
        let isolate_do = req.dnssec_ok && !self.config.dnssec_ok;
        let effective_ecs = (!req.no_edns).then_some(req.ecs).flatten();
        let partition = cache_partition(
            req.profile,
            req.checking_disabled,
            isolate_do,
            effective_ecs,
        );
        let ecs_scope = effective_ecs.map(|s| s.to_string());
        let key = CacheKey::new(partition, req.qname.clone(), req.qtype, req.qclass)
            .with_isolation(req.checking_disabled, isolate_do, ecs_scope);

        if !req.no_cache
            && let Some(hit) = self.check_fresh_cache(&key, started)
        {
            return Ok(hit);
        }

        if !req.recursion_desired {
            return Ok(ResolveOutcome {
                status: ResolveStatus::Refused,
                records: Vec::new(),
                authority: Vec::new(),
                additionals: Vec::new(),
                authentic_data: false,
                from_cache: false,
                is_stale: false,
                coalesced: false,
                trace: ResolutionTrace {
                    profile: key.partition,
                    qname: key.qname,
                    qtype: key.qtype,
                    cache_status: CacheTraceStatus::Miss,
                    upstreams_tried: Vec::new(),
                    coalesced: false,
                    elapsed_us: elapsed_us(started),
                },
            });
        }

        let wire_opts = ResolveWireOptions {
            recursion_desired: req.recursion_desired,
            checking_disabled: req.checking_disabled,
            dnssec_ok: req.dnssec_ok || self.config.dnssec_ok,
            udp_payload_size: req.udp_payload_size,
            no_cache: req.no_cache,
            no_edns: req.no_edns,
            ecs: effective_ecs,
        };

        #[cfg(feature = "tokio")]
        if self.config.coalesce_in_flight && !req.no_cache {
            return self.resolve_coalesced(key, wire_opts, started).await;
        }

        self.resolve_uncached(&key, wire_opts, started).await
    }

    /// Resolves both `A` and `AAAA` records for `name` within `profile`, returning collected IP
    /// addresses.
    ///
    /// Returns `Ok` whenever at least one family yields addresses or neither fails with a
    /// transport/resolver error.
    pub async fn lookup_ips(
        &self,
        profile: &str,
        name: &Name,
    ) -> Result<Vec<IpAddr>, ResolverError> {
        let v4_res = self.resolve(profile, name, RecordType::A).await;
        let v6_res = self.resolve(profile, name, RecordType::AAAA).await;
        let mut ips = Vec::new();
        let mut first_err: Option<ResolverError> = None;

        for res in [v4_res, v6_res] {
            match res {
                Ok(outcome) => {
                    for rr in outcome.records {
                        match rr.rdata {
                            RData::A(ip) => ips.push(IpAddr::V4(ip)),
                            RData::AAAA(ip) => ips.push(IpAddr::V6(ip)),
                            _ => {}
                        }
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        if ips.is_empty()
            && let Some(err) = first_err
        {
            return Err(err);
        }
        Ok(ips)
    }

    /// Resolves `input` applying POSIX `ndots` search-domain expansion when `input` lacks a
    /// trailing dot.
    pub async fn resolve_with_search(
        &self,
        profile: &str,
        input: &str,
        qtype: RecordType,
    ) -> Result<ResolveOutcome, ResolverError> {
        let candidates = self.expand_search_candidates(input);
        if candidates.is_empty() {
            let err = Name::from_presentation(input)
                .err()
                .unwrap_or(dnsr_proto::DecodeError::EmptyLabel);
            return Err(ResolverError::InvalidName(err));
        }

        let started = Instant::now();
        let deadline = started.checked_add(self.config.overall_timeout);
        let mut last_outcome: Option<ResolveOutcome> = None;
        for candidate in candidates {
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Err(ResolverError::Transport(TransportError::Timeout));
            }
            let outcome = self.resolve(profile, &candidate, qtype).await?;
            if outcome.status != ResolveStatus::NxDomain {
                return Ok(outcome);
            }
            last_outcome = Some(outcome);
        }

        last_outcome.ok_or(ResolverError::ExhaustedUpstreams)
    }

    fn expand_search_candidates(&self, input: &str) -> Vec<Name> {
        let mut out = Vec::new();
        if input.ends_with('.') {
            if let Ok(name) = Name::from_presentation(input) {
                out.push(name);
            }
            return out;
        }

        let dots = input.bytes().filter(|&b| b == b'.').count();
        let abs_name = (input.len().saturating_add(1) <= dnsr_proto::MAX_NAME_LEN)
            .then(|| Name::from_presentation(&format!("{input}.")).ok())
            .flatten();
        let search_cap = self
            .config
            .search_domains
            .len()
            .min(crate::config::MAX_SEARCH_DOMAINS);
        let mut searched = Vec::with_capacity(search_cap);
        for domain in self.config.search_domains.iter().take(search_cap) {
            let domain_str = domain.to_string();
            let projected_len = input
                .len()
                .saturating_add(domain_str.len())
                .saturating_add(2);
            if projected_len > dnsr_proto::MAX_NAME_LEN {
                continue;
            }
            let candidate_str = format!("{input}.{domain_str}");
            if let Ok(name) = Name::from_presentation(&candidate_str) {
                searched.push(name);
            }
        }

        if dots >= self.config.ndots {
            if let Some(name) = abs_name {
                out.push(name);
            }
            out.extend(searched);
        } else {
            out.extend(searched);
            if let Some(name) = abs_name {
                out.push(name);
            }
        }
        out
    }

    fn check_fresh_cache(&self, key: &CacheKey, started: Instant) -> Option<ResolveOutcome> {
        match self.cache.lookup(key, false) {
            CacheLookup::Positive(hit) => Some(ResolveOutcome {
                status: ResolveStatus::Answer,
                records: hit.records,
                authority: hit.authority,
                additionals: hit.additionals,
                authentic_data: hit.validation.status == CachedValidation::Secure,
                from_cache: true,
                is_stale: false,
                coalesced: false,
                trace: ResolutionTrace {
                    profile: key.partition.clone(),
                    qname: key.qname.clone(),
                    qtype: key.qtype,
                    cache_status: CacheTraceStatus::PositiveHit,
                    upstreams_tried: Vec::new(),
                    coalesced: false,
                    elapsed_us: elapsed_us(started),
                },
            }),
            CacheLookup::Negative(hit) => {
                let status = match hit.kind {
                    NegativeKind::NxDomain => ResolveStatus::NxDomain,
                    NegativeKind::NoData => ResolveStatus::NoData,
                };
                let authority = hit.soa.into_iter().collect();
                Some(ResolveOutcome {
                    status,
                    records: Vec::new(),
                    authority,
                    additionals: Vec::new(),
                    authentic_data: hit.validation.status == CachedValidation::Secure,
                    from_cache: true,
                    is_stale: false,
                    coalesced: false,
                    trace: ResolutionTrace {
                        profile: key.partition.clone(),
                        qname: key.qname.clone(),
                        qtype: key.qtype,
                        cache_status: CacheTraceStatus::NegativeHit,
                        upstreams_tried: Vec::new(),
                        coalesced: false,
                        elapsed_us: elapsed_us(started),
                    },
                })
            }
            CacheLookup::Failure(_) => Some(ResolveOutcome {
                status: ResolveStatus::ServFail,
                records: Vec::new(),
                authority: Vec::new(),
                additionals: Vec::new(),
                authentic_data: false,
                from_cache: true,
                is_stale: false,
                coalesced: false,
                trace: ResolutionTrace {
                    profile: key.partition.clone(),
                    qname: key.qname.clone(),
                    qtype: key.qtype,
                    cache_status: CacheTraceStatus::FailureHit,
                    upstreams_tried: Vec::new(),
                    coalesced: false,
                    elapsed_us: elapsed_us(started),
                },
            }),
            CacheLookup::Miss => None,
        }
    }

    fn check_stale_cache(
        &self,
        key: &CacheKey,
        upstreams_tried: Vec<std::net::SocketAddr>,
        started: Instant,
    ) -> Option<ResolveOutcome> {
        if !self.config.allow_stale_on_error {
            return None;
        }
        match self.cache.lookup(key, true) {
            CacheLookup::Positive(hit) if hit.is_stale => Some(ResolveOutcome {
                status: ResolveStatus::Answer,
                records: hit.records,
                authority: hit.authority,
                additionals: hit.additionals,
                authentic_data: hit.validation.status == CachedValidation::Secure,
                from_cache: true,
                is_stale: true,
                coalesced: false,
                trace: ResolutionTrace {
                    profile: key.partition.clone(),
                    qname: key.qname.clone(),
                    qtype: key.qtype,
                    cache_status: CacheTraceStatus::StaleHit,
                    upstreams_tried,
                    coalesced: false,
                    elapsed_us: elapsed_us(started),
                },
            }),
            CacheLookup::Negative(hit) if hit.is_stale => {
                let status = match hit.kind {
                    NegativeKind::NxDomain => ResolveStatus::NxDomain,
                    NegativeKind::NoData => ResolveStatus::NoData,
                };
                Some(ResolveOutcome {
                    status,
                    records: Vec::new(),
                    authority: hit.soa.into_iter().collect(),
                    additionals: Vec::new(),
                    authentic_data: hit.validation.status == CachedValidation::Secure,
                    from_cache: true,
                    is_stale: true,
                    coalesced: false,
                    trace: ResolutionTrace {
                        profile: key.partition.clone(),
                        qname: key.qname.clone(),
                        qtype: key.qtype,
                        cache_status: CacheTraceStatus::StaleHit,
                        upstreams_tried,
                        coalesced: false,
                        elapsed_us: elapsed_us(started),
                    },
                })
            }
            _ => None,
        }
    }

    #[cfg(feature = "tokio")]
    async fn resolve_coalesced(
        &self,
        key: CacheKey,
        wire_opts: ResolveWireOptions,
        started: Instant,
    ) -> Result<ResolveOutcome, ResolverError> {
        enum Role {
            Leader(CoalesceGuard),
            Waiter(watch::Receiver<Option<Result<ResolveOutcome, String>>>),
            Bypass,
        }

        let role = {
            let mut guard = self.in_flight.lock().unwrap_or_else(|err| err.into_inner());
            if let Some(rx) = guard.get(&key) {
                Role::Waiter(rx.clone())
            } else if guard.len() >= self.config.max_in_flight {
                Role::Bypass
            } else {
                let (tx, rx) = watch::channel(None);
                let _ = guard.insert(key.clone(), rx);
                Role::Leader(CoalesceGuard {
                    key: key.clone(),
                    map: Arc::clone(&self.in_flight),
                    sender: Some(tx),
                })
            }
        };

        match role {
            Role::Bypass => self.resolve_uncached(&key, wire_opts, started).await,
            Role::Leader(coalesce_guard) => {
                let result = self.resolve_uncached(&key, wire_opts, started).await;
                let broadcast = match &result {
                    Ok(outcome) => Ok(outcome.clone()),
                    Err(err) => Err(err.to_string()),
                };
                coalesce_guard.finish(broadcast);
                result
            }
            Role::Waiter(mut rx) => {
                // why: the leader may spend up to `overall_timeout` failing over across
                // upstreams; waiting only one per-attempt `timeout` SERVFAILs every duplicate
                // query whenever the first upstream is dead.
                let wait_deadline = Instant::now()
                    .checked_add(self.config.overall_timeout.max(self.config.timeout));
                loop {
                    if let Some(res) = rx.borrow_and_update().clone() {
                        return match res {
                            Ok(mut outcome) => {
                                outcome.coalesced = true;
                                outcome.trace.coalesced = true;
                                outcome.trace.elapsed_us = elapsed_us(started);
                                Ok(outcome)
                            }
                            Err(msg) => Err(ResolverError::Coalesced(msg)),
                        };
                    }
                    let wait_res = if let Some(dl) = wait_deadline {
                        let remaining = dl.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(ResolverError::Transport(TransportError::Timeout));
                        }
                        match tokio::time::timeout(remaining, rx.changed()).await {
                            Ok(changed) => changed,
                            Err(_) => {
                                return Err(ResolverError::Transport(TransportError::Timeout));
                            }
                        }
                    } else {
                        rx.changed().await
                    };
                    if wait_res.is_err() {
                        // Leader dropped before completing; execute independently to avoid stalling.
                        return self.resolve_uncached(&key, wire_opts, started).await;
                    }
                }
            }
        }
    }

    async fn resolve_uncached(
        &self,
        key: &CacheKey,
        wire_opts: ResolveWireOptions,
        started: Instant,
    ) -> Result<ResolveOutcome, ResolverError> {
        let mut upstreams_tried = Vec::with_capacity(self.config.upstreams.len());
        let mut saw_timeout = false;
        let mut saw_upstream_error = false;
        let mut last_retryable_status: Option<ResolveStatus> = None;
        let deadline = started.checked_add(self.config.overall_timeout);

        for &upstream in &self.config.upstreams {
            let attempt_timeout = if let Some(dl) = deadline {
                let remaining = dl.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    saw_timeout = true;
                    break;
                }
                self.config.timeout.min(remaining)
            } else {
                self.config.timeout
            };
            upstreams_tried.push(upstream);
            let mut client_cfg = ClientConfig::new(upstream);
            client_cfg.mode = QueryMode::UdpWithTcpFallback;
            client_cfg.timeout = attempt_timeout;
            client_cfg.max_udp_retries = self.config.max_udp_retries;
            client_cfg.verify_0x20 = self.config.verify_0x20;
            if wire_opts.no_edns {
                client_cfg.edns_udp_payload_size = None;
                client_cfg.dnssec_ok = false;
                client_cfg.ecs = None;
            } else {
                client_cfg.edns_udp_payload_size = wire_opts
                    .udp_payload_size
                    .or(self.config.edns_udp_payload_size)
                    .or_else(|| {
                        wire_opts
                            .dnssec_ok
                            .then_some(dnsr_net::DEFAULT_UDP_PAYLOAD_SIZE)
                    });
                client_cfg.dnssec_ok = wire_opts.dnssec_ok;
                client_cfg.ecs = wire_opts.ecs;
            }
            client_cfg.recursion_desired = wire_opts.recursion_desired;
            client_cfg.checking_disabled = wire_opts.checking_disabled;

            let client = Client::with_transports(
                client_cfg,
                RefTransport(&self.udp),
                RefTransport(&self.tcp),
            );
            let resp = match client.query(&key.qname, key.qtype, key.qclass).await {
                Ok(r) => r,
                Err(TransportError::Timeout) => {
                    saw_timeout = true;
                    continue;
                }
                // why: QueueFull is local back-pressure; no upstream was contacted, so it says
                // nothing about the name and must not be cached as an upstream failure.
                Err(TransportError::QueueFull) => continue,
                Err(_) => {
                    saw_upstream_error = true;
                    continue;
                }
            };

            let view = MessageView::parse(&resp.wire, ResourceLimits::DEFAULT)?;
            let rcode = view.header().flags.rcode();
            let authentic_data = view.header().flags.authentic_data();
            let answers: Vec<ResourceRecord> =
                view.answers().map(|rr| rr.to_owned_record()).collect();
            let authority: Vec<ResourceRecord> =
                view.authorities().map(|rr| rr.to_owned_record()).collect();
            let additionals: Vec<ResourceRecord> = view
                .additionals()
                .map(|rr| rr.to_owned_record())
                .filter(|rr| rr.rtype() != RecordType::OPT)
                .collect();

            let status = match rcode {
                ResponseCode::NOERROR if !answers.is_empty() => {
                    if !wire_opts.no_cache {
                        let cacheable = filter_relevant_answers(&key.qname, key.qtype, &answers);
                        if !cacheable.is_empty() {
                            let _ = self.cache.insert_positive_with_sections(
                                key.clone(),
                                cacheable,
                                authority.clone(),
                                additionals.clone(),
                                None,
                                CacheValidationMeta::default(),
                            );
                        }
                    }
                    ResolveStatus::Answer
                }
                ResponseCode::NOERROR => {
                    if !wire_opts.no_cache
                        && let Some(soa) = find_soa(&authority)
                    {
                        let _ = self.cache.insert_negative(
                            key.clone(),
                            NegativeKind::NoData,
                            Some(soa.clone()),
                            soa.ttl.as_seconds(),
                        );
                    }
                    ResolveStatus::NoData
                }
                ResponseCode::NXDOMAIN => {
                    if !wire_opts.no_cache
                        && let Some(soa) = find_soa(&authority)
                    {
                        let _ = self.cache.insert_negative(
                            key.clone(),
                            NegativeKind::NxDomain,
                            Some(soa.clone()),
                            soa.ttl.as_seconds(),
                        );
                    }
                    ResolveStatus::NxDomain
                }
                ResponseCode::SERVFAIL => {
                    if self.config.failover_on_servfail {
                        last_retryable_status = Some(ResolveStatus::ServFail);
                        continue;
                    }
                    if !wire_opts.no_cache {
                        if let Some(stale) =
                            self.check_stale_cache(key, upstreams_tried.clone(), started)
                        {
                            return Ok(stale);
                        }
                        let _ = self.cache.insert_failure(
                            key.clone(),
                            FailureKind::ServFail,
                            self.config.cache_config.max_failure_ttl_secs,
                        );
                    }
                    ResolveStatus::ServFail
                }
                ResponseCode::REFUSED => {
                    if self.config.failover_on_refused {
                        last_retryable_status = Some(ResolveStatus::Refused);
                        continue;
                    }
                    ResolveStatus::Refused
                }
                // why: FORMERR/NOTIMP mean "this server can't handle the query" (commonly EDNS),
                // not an answer about the name; another upstream may well answer it.
                ResponseCode::FORMERR | ResponseCode::NOTIMP
                    if self.config.failover_on_servfail =>
                {
                    last_retryable_status = Some(ResolveStatus::ServFail);
                    continue;
                }
                _ => ResolveStatus::ServFail,
            };

            return Ok(ResolveOutcome {
                status,
                records: answers,
                authority,
                additionals,
                authentic_data,
                from_cache: false,
                is_stale: false,
                coalesced: false,
                trace: ResolutionTrace {
                    profile: key.partition.clone(),
                    qname: key.qname.clone(),
                    qtype: key.qtype,
                    cache_status: CacheTraceStatus::Miss,
                    upstreams_tried,
                    coalesced: false,
                    elapsed_us: elapsed_us(started),
                },
            });
        }

        if !wire_opts.no_cache
            && let Some(stale) = self.check_stale_cache(key, upstreams_tried.clone(), started)
        {
            return Ok(stale);
        }

        if let Some(final_status) = last_retryable_status {
            if !wire_opts.no_cache && final_status == ResolveStatus::ServFail {
                let _ = self.cache.insert_failure(
                    key.clone(),
                    FailureKind::ServFail,
                    self.config.cache_config.max_failure_ttl_secs,
                );
            }
            return Ok(ResolveOutcome {
                status: final_status,
                records: Vec::new(),
                authority: Vec::new(),
                additionals: Vec::new(),
                authentic_data: false,
                from_cache: false,
                is_stale: false,
                coalesced: false,
                trace: ResolutionTrace {
                    profile: key.partition.clone(),
                    qname: key.qname.clone(),
                    qtype: key.qtype,
                    cache_status: CacheTraceStatus::Miss,
                    upstreams_tried,
                    coalesced: false,
                    elapsed_us: elapsed_us(started),
                },
            });
        }

        let failure_kind = if saw_timeout {
            FailureKind::Timeout
        } else {
            FailureKind::UpstreamUnavailable
        };
        if !wire_opts.no_cache && (saw_timeout || saw_upstream_error) {
            let _ = self.cache.insert_failure(
                key.clone(),
                failure_kind,
                self.config.cache_config.max_failure_ttl_secs,
            );
        }
        Err(ResolverError::ExhaustedUpstreams)
    }
}

fn filter_relevant_answers(
    qname: &Name,
    qtype: RecordType,
    answers: &[ResourceRecord],
) -> Vec<ResourceRecord> {
    let mut relevant = Vec::with_capacity(answers.len());
    let mut remaining = answers.to_vec();
    let mut current_owner = qname.clone();

    for _ in 0..=answers.len() {
        let mut next_cname = None;
        let mut kept_any = false;
        remaining.retain(|rr| {
            if rr.name == current_owner {
                if rr.rtype() == qtype || qtype == RecordType::ANY {
                    relevant.push(rr.clone());
                    kept_any = true;
                    return false;
                }
                if rr.rtype() == RecordType::CNAME
                    && let RData::CNAME(ref target) = rr.rdata
                {
                    relevant.push(rr.clone());
                    next_cname = Some(target.clone());
                    kept_any = true;
                    return false;
                }
            }
            true
        });
        if let Some(target) = next_cname {
            current_owner = target;
        } else if !kept_any {
            break;
        }
    }
    relevant
}

fn find_soa(authority: &[ResourceRecord]) -> Option<&ResourceRecord> {
    authority.iter().find(|rr| rr.rtype() == RecordType::SOA)
}

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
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
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use dnsr_cache::{CacheConfig, ManualClock};
    use dnsr_net::InMemoryTransport;
    use dnsr_proto::{HeaderFlags, MessageBuilder, Serial, Soa, Ttl, WireWriter};

    use super::*;

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = std::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("InMemoryTransport future must complete immediately"),
        }
    }

    fn build_response(
        query: &[u8],
        rcode: ResponseCode,
        answers: &[ResourceRecord],
        authority: &[ResourceRecord],
    ) -> Vec<u8> {
        let qv = MessageView::parse(query, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap().to_owned_question();
        let flags = HeaderFlags::response_from(qv.header().flags, rcode);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            flags,
            true,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        for rr in answers {
            assert!(b.try_push_answer(rr).unwrap());
        }
        for rr in authority {
            assert!(b.try_push_authority(rr).unwrap());
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn a_rr(name: &str, ip: Ipv4Addr, ttl: u32) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_presentation(name).unwrap(),
            RecordClass::IN,
            Ttl::from_wire(ttl),
            RData::A(ip),
        )
    }

    fn aaaa_rr(name: &str, ip: Ipv6Addr, ttl: u32) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_presentation(name).unwrap(),
            RecordClass::IN,
            Ttl::from_wire(ttl),
            RData::AAAA(ip),
        )
    }

    fn soa_rr(origin: &str, ttl: u32, minimum: u32) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_presentation(origin).unwrap(),
            RecordClass::IN,
            Ttl::from_wire(ttl),
            RData::SOA(Soa {
                mname: Name::from_presentation("ns1.example.my.").unwrap(),
                rname: Name::from_presentation("hm.example.my.").unwrap(),
                serial: Serial::new(1),
                refresh: 3_600,
                retry: 600,
                expire: 7_200,
                minimum,
            }),
        )
    }

    #[test]
    fn rejects_empty_upstreams() {
        let clock = Arc::new(ManualClock::new(0));
        let t = InMemoryTransport::from_handler(|_| Err(TransportError::Timeout));
        let res =
            EmbeddedResolver::with_transports(ResolverConfig::new(Vec::new()), t.clone(), t, clock);
        assert!(matches!(res, Err(ResolverError::NoUpstreams)));
    }

    #[test]
    fn positive_negative_failure_caching_and_profile_isolation() {
        let upstream: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let transport = InMemoryTransport::from_handler(move |q| {
            calls_ref.fetch_add(1, Ordering::Relaxed);
            let qv = MessageView::parse(q, ResourceLimits::DEFAULT).unwrap();
            let qref = qv.questions().next().unwrap();
            let qname = qref.qname().to_owned_name();
            let qtype = qref.qtype();
            if qname == Name::from_presentation("ok.example.my.").unwrap() && qtype == RecordType::A
            {
                Ok(build_response(
                    q,
                    ResponseCode::NOERROR,
                    &[a_rr("ok.example.my.", Ipv4Addr::new(192, 0, 2, 10), 60)],
                    &[],
                ))
            } else if qname == Name::from_presentation("nx.example.my.").unwrap() {
                Ok(build_response(
                    q,
                    ResponseCode::NXDOMAIN,
                    &[],
                    &[soa_rr("example.my.", 120, 40)],
                ))
            } else {
                Ok(build_response(q, ResponseCode::SERVFAIL, &[], &[]))
            }
        });

        let clock = Arc::new(ManualClock::new(0));
        let mut cfg = ResolverConfig::new(vec![upstream]);
        cfg.coalesce_in_flight = false;
        let resolver =
            EmbeddedResolver::with_transports(cfg, transport.clone(), transport, clock.clone())
                .unwrap();

        let ok_name = Name::from_presentation("ok.example.my.").unwrap();
        // Profile A miss -> upstream call 1.
        let r1 = block_on_ready(resolver.resolve("profile-a", &ok_name, RecordType::A)).unwrap();
        assert_eq!(r1.status, ResolveStatus::Answer);
        assert!(!r1.from_cache);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Profile A hit after 15s -> decremented TTL = 45s, zero new upstream calls.
        clock.advance_secs(15);
        let r2 = block_on_ready(resolver.resolve("profile-a", &ok_name, RecordType::A)).unwrap();
        assert!(r2.from_cache);
        assert_eq!(r2.trace.cache_status, CacheTraceStatus::PositiveHit);
        assert_eq!(r2.records[0].ttl.as_seconds(), 45);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Profile B misses (strict isolation!) -> upstream call 2.
        let rb = block_on_ready(resolver.resolve("profile-b", &ok_name, RecordType::A)).unwrap();
        assert!(!rb.from_cache);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // NXDOMAIN negative cached per RFC 2308.
        let nx_name = Name::from_presentation("nx.example.my.").unwrap();
        let n1 = block_on_ready(resolver.resolve("profile-a", &nx_name, RecordType::A)).unwrap();
        assert_eq!(n1.status, ResolveStatus::NxDomain);
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        let n2 = block_on_ready(resolver.resolve("profile-a", &nx_name, RecordType::A)).unwrap();
        assert_eq!(n2.status, ResolveStatus::NxDomain);
        assert!(n2.from_cache);
        assert_eq!(n2.trace.cache_status, CacheTraceStatus::NegativeHit);
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        // SERVFAIL failure cached per RFC 9520.
        let sf_name = Name::from_presentation("sf.example.my.").unwrap();
        let f1 = block_on_ready(resolver.resolve("profile-a", &sf_name, RecordType::A)).unwrap();
        assert_eq!(f1.status, ResolveStatus::ServFail);
        assert_eq!(calls.load(Ordering::Relaxed), 4);
        let f2 = block_on_ready(resolver.resolve("profile-a", &sf_name, RecordType::A)).unwrap();
        assert_eq!(f2.status, ResolveStatus::ServFail);
        assert!(f2.from_cache);
        assert_eq!(f2.trace.cache_status, CacheTraceStatus::FailureHit);
        assert_eq!(calls.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn upstream_failover_and_allow_stale_on_error() {
        let u1: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let u2: SocketAddr = "192.0.2.2:53".parse().unwrap();
        let up1_down = Arc::new(AtomicUsize::new(1));
        let up2_down = Arc::new(AtomicUsize::new(0));
        let u1d = Arc::clone(&up1_down);
        let u2d = Arc::clone(&up2_down);

        #[derive(Clone)]
        struct RoutingTransport {
            u1: SocketAddr,
            u1_down: Arc<AtomicUsize>,
            u2_down: Arc<AtomicUsize>,
        }
        impl DnsTransport for RoutingTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                let is_down = (req.server == self.u1 && self.u1_down.load(Ordering::Relaxed) == 1)
                    || (req.server != self.u1 && self.u2_down.load(Ordering::Relaxed) == 1);
                let res = if is_down {
                    Err(TransportError::Timeout)
                } else {
                    Ok(ExchangeResponse {
                        wire: build_response(
                            &req.query_wire,
                            ResponseCode::NOERROR,
                            &[a_rr("app.example.my.", Ipv4Addr::new(198, 51, 100, 7), 30)],
                            &[],
                        ),
                        protocol: req.protocol,
                        elapsed: std::time::Duration::ZERO,
                    })
                };
                std::future::ready(res)
            }
        }

        let transport = RoutingTransport {
            u1,
            u1_down: u1d,
            u2_down: u2d,
        };
        let clock = Arc::new(ManualClock::new(0));
        let mut cfg = ResolverConfig::new(vec![u1, u2]);
        cfg.max_udp_retries = 0;
        cfg.coalesce_in_flight = false;
        cfg.allow_stale_on_error = true;
        cfg.cache_config = CacheConfig {
            max_stale_secs: 120,
            stale_ttl_secs: 10,
            ..CacheConfig::default()
        };
        let resolver =
            EmbeddedResolver::with_transports(cfg, transport.clone(), transport, clock.clone())
                .unwrap();

        let name = Name::from_presentation("app.example.my.").unwrap();
        // u1 times out, u2 succeeds.
        let r1 = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
        assert_eq!(r1.status, ResolveStatus::Answer);
        assert_eq!(r1.trace.upstreams_tried, vec![u1, u2]);

        // Expire entry (45s > 30s) and take BOTH upstreams down -> serve stale!
        clock.advance_secs(45);
        up2_down.store(1, Ordering::Relaxed);
        let r2 = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
        assert_eq!(r2.status, ResolveStatus::Answer);
        assert!(r2.from_cache);
        assert!(r2.is_stale);
        assert_eq!(r2.trace.cache_status, CacheTraceStatus::StaleHit);
        assert_eq!(r2.records[0].ttl.as_seconds(), 10);
    }

    /// Regression: an upstream answering FORMERR/NOTIMP (e.g. one that rejects EDNS) must not end
    /// resolution with SERVFAIL while a later upstream can still answer.
    #[test]
    fn formerr_and_notimp_fail_over_to_next_upstream() {
        let u1: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let u2: SocketAddr = "192.0.2.2:53".parse().unwrap();
        #[derive(Clone)]
        struct RcodeTransport {
            bad: SocketAddr,
            rcode: ResponseCode,
        }
        impl DnsTransport for RcodeTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                let (rcode, answers) = if req.server == self.bad {
                    (self.rcode, Vec::new())
                } else {
                    (
                        ResponseCode::NOERROR,
                        vec![a_rr("fe.example.my.", Ipv4Addr::new(198, 51, 100, 8), 30)],
                    )
                };
                std::future::ready(Ok(ExchangeResponse {
                    wire: build_response(&req.query_wire, rcode, &answers, &[]),
                    protocol: req.protocol,
                    elapsed: std::time::Duration::ZERO,
                }))
            }
        }
        let name = Name::from_presentation("fe.example.my.").unwrap();
        for rcode in [ResponseCode::FORMERR, ResponseCode::NOTIMP] {
            let transport = RcodeTransport { bad: u1, rcode };
            let mut cfg = ResolverConfig::new(vec![u1, u2]);
            cfg.coalesce_in_flight = false;
            let resolver = EmbeddedResolver::with_transports(
                cfg,
                transport.clone(),
                transport,
                Arc::new(ManualClock::new(0)),
            )
            .unwrap();
            let out = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
            assert_eq!(
                out.status,
                ResolveStatus::Answer,
                "{rcode:?} did not fail over"
            );
            assert_eq!(out.trace.upstreams_tried, vec![u1, u2]);
        }
    }

    /// Regression: local back-pressure (`QueueFull`, no upstream was contacted) must not be
    /// cached as an upstream failure; otherwise a burst of misses makes every name caught in it
    /// SERVFAIL for the whole failure TTL after the burst is gone.
    #[test]
    fn local_queue_full_is_not_cached_as_upstream_failure() {
        use std::sync::atomic::AtomicBool;
        let overloaded = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&overloaded);
        let transport = InMemoryTransport::from_handler(move |q| {
            if flag.load(Ordering::SeqCst) {
                return Err(TransportError::QueueFull);
            }
            Ok(build_response(
                q,
                ResponseCode::NOERROR,
                &[a_rr(
                    "burst.example.my.",
                    Ipv4Addr::new(198, 51, 100, 3),
                    30,
                )],
                &[],
            ))
        });
        let mut cfg = ResolverConfig::new(vec!["192.0.2.53:53".parse().unwrap()]);
        cfg.coalesce_in_flight = false;
        let resolver = EmbeddedResolver::with_transports(
            cfg,
            transport.clone(),
            transport,
            Arc::new(ManualClock::new(0)),
        )
        .unwrap();
        let name = Name::from_presentation("burst.example.my.").unwrap();
        assert!(block_on_ready(resolver.resolve("default", &name, RecordType::A)).is_err());

        overloaded.store(false, Ordering::SeqCst);
        let out = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
        assert_eq!(
            out.status,
            ResolveStatus::Answer,
            "a transient local QueueFull was served back as a cached failure"
        );
    }

    #[test]
    fn failover_on_servfail_skips_nxdomain_and_falls_back_to_stale() {
        let u1: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let u2: SocketAddr = "192.0.2.2:53".parse().unwrap();
        let all_servfail = Arc::new(AtomicUsize::new(0));
        let u1_nx = Arc::new(AtomicUsize::new(0));

        #[derive(Clone)]
        struct RcodeTransport {
            u1: SocketAddr,
            all_servfail: Arc<AtomicUsize>,
            u1_nx: Arc<AtomicUsize>,
        }

        impl DnsTransport for RcodeTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                let wire = if req.server == self.u1 {
                    if self.u1_nx.load(Ordering::Relaxed) == 1 {
                        build_response(
                            &req.query_wire,
                            ResponseCode::NXDOMAIN,
                            &[],
                            &[soa_rr("example.my.", 60, 30)],
                        )
                    } else {
                        build_response(&req.query_wire, ResponseCode::SERVFAIL, &[], &[])
                    }
                } else if self.all_servfail.load(Ordering::Relaxed) == 1 {
                    build_response(&req.query_wire, ResponseCode::SERVFAIL, &[], &[])
                } else {
                    build_response(
                        &req.query_wire,
                        ResponseCode::NOERROR,
                        &[a_rr("svc.example.my.", Ipv4Addr::new(192, 0, 2, 77), 30)],
                        &[],
                    )
                };
                std::future::ready(Ok(ExchangeResponse {
                    wire,
                    protocol: req.protocol,
                    elapsed: std::time::Duration::ZERO,
                }))
            }
        }

        let transport = RcodeTransport {
            u1,
            all_servfail: Arc::clone(&all_servfail),
            u1_nx: Arc::clone(&u1_nx),
        };
        let clock = Arc::new(ManualClock::new(0));
        let mut cfg = ResolverConfig::new(vec![u1, u2]);
        cfg.coalesce_in_flight = false;
        cfg.allow_stale_on_error = true;
        cfg.cache_config = CacheConfig {
            max_stale_secs: 120,
            stale_ttl_secs: 10,
            ..CacheConfig::default()
        };
        let resolver =
            EmbeddedResolver::with_transports(cfg, transport.clone(), transport, clock.clone())
                .unwrap();

        let svc = Name::from_presentation("svc.example.my.").unwrap();
        // (a) u1 SERVFAIL + u2 NOERROR -> succeeds from u2 without caching failure.
        let r1 = block_on_ready(resolver.resolve("p1", &svc, RecordType::A)).unwrap();
        assert_eq!(r1.status, ResolveStatus::Answer);
        assert_eq!(r1.trace.upstreams_tried, vec![u1, u2]);
        assert_eq!(resolver.cache().stats().failure.entries, 0);

        // (b) u1 NXDOMAIN -> MUST NOT query u2.
        u1_nx.store(1, Ordering::Relaxed);
        let missing = Name::from_presentation("missing.example.my.").unwrap();
        let rnx = block_on_ready(resolver.resolve("p2", &missing, RecordType::A)).unwrap();
        assert_eq!(rnx.status, ResolveStatus::NxDomain);
        assert_eq!(rnx.trace.upstreams_tried, vec![u1]);

        // (c) All upstreams SERVFAIL -> serves stale for expired cached entry; caches failure on miss.
        u1_nx.store(0, Ordering::Relaxed);
        all_servfail.store(1, Ordering::Relaxed);
        clock.advance_secs(45);
        let rstale = block_on_ready(resolver.resolve("p1", &svc, RecordType::A)).unwrap();
        assert_eq!(rstale.status, ResolveStatus::Answer);
        assert!(rstale.is_stale);

        let cold = Name::from_presentation("cold.example.my.").unwrap();
        let rcold = block_on_ready(resolver.resolve("p3", &cold, RecordType::A)).unwrap();
        assert_eq!(rcold.status, ResolveStatus::ServFail);
        assert_eq!(resolver.cache().stats().failure.entries, 1);
    }

    #[test]
    fn lookup_ips_and_search_domain_expansion() {
        let upstream: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let transport = InMemoryTransport::from_handler(|q| {
            let qv = MessageView::parse(q, ResourceLimits::DEFAULT).unwrap();
            let qref = qv.questions().next().unwrap();
            let qname = qref.qname().to_owned_name();
            let qtype = qref.qtype();
            let target = Name::from_presentation("api.svc.example.my.").unwrap();
            if qname == target && qtype == RecordType::A {
                Ok(build_response(
                    q,
                    ResponseCode::NOERROR,
                    &[a_rr("api.svc.example.my.", Ipv4Addr::new(10, 0, 0, 5), 60)],
                    &[],
                ))
            } else if qname == target && qtype == RecordType::AAAA {
                Ok(build_response(
                    q,
                    ResponseCode::NOERROR,
                    &[aaaa_rr(
                        "api.svc.example.my.",
                        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5),
                        60,
                    )],
                    &[],
                ))
            } else {
                Ok(build_response(
                    q,
                    ResponseCode::NXDOMAIN,
                    &[],
                    &[soa_rr("example.my.", 60, 30)],
                ))
            }
        });

        let clock = Arc::new(ManualClock::new(0));
        let mut cfg = ResolverConfig::new(vec![upstream]);
        cfg.search_domains = vec![Name::from_presentation("svc.example.my.").unwrap()];
        cfg.ndots = 1;
        cfg.coalesce_in_flight = false;
        let resolver =
            EmbeddedResolver::with_transports(cfg, transport.clone(), transport, clock).unwrap();

        let searched =
            block_on_ready(resolver.resolve_with_search("p", "api", RecordType::A)).unwrap();
        assert_eq!(searched.status, ResolveStatus::Answer);
        assert_eq!(
            searched.trace.qname,
            Name::from_presentation("api.svc.example.my.").unwrap()
        );

        let ips = block_on_ready(resolver.lookup_ips(
            "p",
            &Name::from_presentation("api.svc.example.my.").unwrap(),
        ))
        .unwrap();
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5)),
            ]
        );
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn coalesces_concurrent_misses_and_survives_waiter_cancellation() {
        use tokio::sync::Notify;

        #[derive(Clone)]
        struct GatedTransport {
            calls: Arc<AtomicUsize>,
            entered: Arc<Notify>,
            release: Arc<Notify>,
        }
        impl DnsTransport for GatedTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                let calls = Arc::clone(&self.calls);
                let entered = Arc::clone(&self.entered);
                let release = Arc::clone(&self.release);
                let query = req.query_wire.clone();
                let proto = req.protocol;
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    entered.notify_waiters();
                    release.notified().await;
                    Ok(ExchangeResponse {
                        wire: build_response(
                            &query,
                            ResponseCode::NOERROR,
                            &[a_rr("coal.example.my.", Ipv4Addr::new(192, 0, 2, 42), 60)],
                            &[],
                        ),
                        protocol: proto,
                        elapsed: std::time::Duration::ZERO,
                    })
                }
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let transport = GatedTransport {
            calls: Arc::clone(&calls),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        };
        let clock = Arc::new(ManualClock::new(0));
        let cfg = ResolverConfig::new(vec!["192.0.2.53:53".parse().unwrap()]);
        let resolver = Arc::new(
            EmbeddedResolver::with_transports(cfg, transport.clone(), transport, clock).unwrap(),
        );
        let qname = Name::from_presentation("coal.example.my.").unwrap();

        let r_leader = Arc::clone(&resolver);
        let q_leader = qname.clone();
        let leader =
            tokio::spawn(async move { r_leader.resolve("p", &q_leader, RecordType::A).await });
        entered.notified().await;

        let r_waiter = Arc::clone(&resolver);
        let q_waiter = qname.clone();
        let waiter =
            tokio::spawn(async move { r_waiter.resolve("p", &q_waiter, RecordType::A).await });

        let r_cancelled = Arc::clone(&resolver);
        let q_cancelled = qname.clone();
        let cancelled =
            tokio::spawn(
                async move { r_cancelled.resolve("p", &q_cancelled, RecordType::A).await },
            );

        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        cancelled.abort();
        let _ = cancelled.await;

        release.notify_waiters();
        let out_leader = leader.await.unwrap().unwrap();
        let out_waiter = waiter.await.unwrap().unwrap();
        assert_eq!(out_leader.status, ResolveStatus::Answer);
        assert_eq!(out_waiter.status, ResolveStatus::Answer);
        assert!(!out_leader.coalesced);
        assert!(out_waiter.coalesced);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn waiter_falls_back_cleanly_when_leader_is_aborted() {
        use tokio::sync::Notify;

        #[derive(Clone)]
        struct FirstHangsTransport {
            calls: Arc<AtomicUsize>,
            entered: Arc<Notify>,
            gate: Arc<Notify>,
        }
        impl DnsTransport for FirstHangsTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                let calls = Arc::clone(&self.calls);
                let entered = Arc::clone(&self.entered);
                let gate = Arc::clone(&self.gate);
                let query = req.query_wire.clone();
                let proto = req.protocol;
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        entered.notify_waiters();
                        gate.notified().await;
                    }
                    Ok(ExchangeResponse {
                        wire: build_response(
                            &query,
                            ResponseCode::NOERROR,
                            &[a_rr("lead.example.my.", Ipv4Addr::new(192, 0, 2, 77), 60)],
                            &[],
                        ),
                        protocol: proto,
                        elapsed: std::time::Duration::ZERO,
                    })
                }
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let gate = Arc::new(Notify::new());
        let transport = FirstHangsTransport {
            calls: Arc::clone(&calls),
            entered: Arc::clone(&entered),
            gate,
        };
        let clock = Arc::new(ManualClock::new(0));
        let cfg = ResolverConfig::new(vec!["192.0.2.53:53".parse().unwrap()]);
        let resolver = Arc::new(
            EmbeddedResolver::with_transports(cfg, transport.clone(), transport, clock).unwrap(),
        );
        let qname = Name::from_presentation("lead.example.my.").unwrap();

        let r_leader = Arc::clone(&resolver);
        let q_leader = qname.clone();
        let leader =
            tokio::spawn(async move { r_leader.resolve("p", &q_leader, RecordType::A).await });
        entered.notified().await;

        let r_waiter = Arc::clone(&resolver);
        let q_waiter = qname.clone();
        let waiter =
            tokio::spawn(async move { r_waiter.resolve("p", &q_waiter, RecordType::A).await });

        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        leader.abort();
        let _ = leader.await;

        let out = waiter.await.unwrap().unwrap();
        assert_eq!(out.status, ResolveStatus::Answer);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// Regression: a coalesced waiter must wait for the leader's whole failover budget
    /// (`overall_timeout`), not a single per-attempt `timeout`. Otherwise every concurrent
    /// duplicate query gets SERVFAIL whenever the first upstream is dead, although the leader
    /// then succeeds on the next upstream.
    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn coalesced_waiter_outlives_leader_failover_past_per_attempt_timeout() {
        use tokio::sync::Notify;

        let dead: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let live: SocketAddr = "192.0.2.2:53".parse().unwrap();

        #[derive(Clone)]
        struct DeadFirstTransport {
            dead: SocketAddr,
            entered: Arc<Notify>,
        }
        impl DnsTransport for DeadFirstTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                let is_dead = req.server == self.dead;
                let entered = Arc::clone(&self.entered);
                let query = req.query_wire.clone();
                let proto = req.protocol;
                async move {
                    if is_dead {
                        entered.notify_waiters();
                        // Simulates the real transport burning its timeout on a dead peer.
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                        return Err(TransportError::Timeout);
                    }
                    Ok(ExchangeResponse {
                        wire: build_response(
                            &query,
                            ResponseCode::NOERROR,
                            &[a_rr("fo.example.my.", Ipv4Addr::new(192, 0, 2, 9), 60)],
                            &[],
                        ),
                        protocol: proto,
                        elapsed: std::time::Duration::ZERO,
                    })
                }
            }
        }

        let entered = Arc::new(Notify::new());
        let transport = DeadFirstTransport {
            dead,
            entered: Arc::clone(&entered),
        };
        let mut cfg = ResolverConfig::new(vec![dead, live]);
        cfg.timeout = std::time::Duration::from_millis(100);
        cfg.overall_timeout = std::time::Duration::from_secs(5);
        cfg.max_udp_retries = 0;
        let clock = Arc::new(ManualClock::new(0));
        let resolver = Arc::new(
            EmbeddedResolver::with_transports(cfg, transport.clone(), transport, clock).unwrap(),
        );
        let qname = Name::from_presentation("fo.example.my.").unwrap();

        let r_leader = Arc::clone(&resolver);
        let q_leader = qname.clone();
        let leader =
            tokio::spawn(async move { r_leader.resolve("p", &q_leader, RecordType::A).await });
        entered.notified().await;

        let r_waiter = Arc::clone(&resolver);
        let q_waiter = qname.clone();
        let waiter =
            tokio::spawn(async move { r_waiter.resolve("p", &q_waiter, RecordType::A).await });

        let out_leader = leader.await.unwrap().unwrap();
        assert_eq!(out_leader.status, ResolveStatus::Answer);
        let out_waiter = waiter
            .await
            .unwrap()
            .expect("waiter must receive the leader's answer, not a per-attempt timeout");
        assert_eq!(out_waiter.status, ResolveStatus::Answer);
        assert!(out_waiter.coalesced);
    }

    #[test]
    fn resolve_request_preserves_qclass_cd_do_ad_sections_and_rd0_cache_only() {
        let upstream: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let transport = InMemoryTransport::from_handler(move |q| {
            calls_ref.fetch_add(1, Ordering::Relaxed);
            let qv = MessageView::parse(q, ResourceLimits::DEFAULT).unwrap();
            let qref = qv.questions().next().unwrap();
            let qowned = qref.to_owned_question();
            assert_eq!(qowned.qclass, RecordClass::CH);
            assert!(qv.header().flags.checking_disabled());
            assert!(qv.edns().unwrap().dnssec_ok());

            let mut flags = HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR);
            flags.set_authentic_data(true);
            let mut buf = vec![0u8; 512];
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                qv.header().id,
                flags,
                true,
            )
            .unwrap();
            b.push_question(&qowned).unwrap();
            let _ = b
                .try_push_answer(&ResourceRecord::new(
                    qowned.qname.clone(),
                    RecordClass::CH,
                    Ttl::from_wire(60),
                    RData::TXT(dnsr_proto::Txt::from_wire(&[2, b'v', b'1']).unwrap()),
                ))
                .unwrap();
            let _ = b
                .try_push_authority(&soa_rr("example.my.", 60, 60))
                .unwrap();
            let _ = b
                .try_push_additional(&a_rr("glue.example.my.", Ipv4Addr::new(192, 0, 2, 99), 60))
                .unwrap();
            let len = b.finish().unwrap();
            buf.truncate(len);
            Ok(buf)
        });

        let clock = Arc::new(ManualClock::new(10));
        let resolver = EmbeddedResolver::with_transports(
            ResolverConfig::new(vec![upstream]),
            transport.clone(),
            transport,
            clock,
        )
        .unwrap();

        let qname = Name::from_presentation("version.bind.").unwrap();

        // RD=0 cache miss must NOT contact upstream.
        let miss = block_on_ready(resolver.resolve_request(&ResolveRequest {
            profile: "default",
            qname: &qname,
            qtype: RecordType::TXT,
            qclass: RecordClass::CH,
            recursion_desired: false,
            checking_disabled: true,
            dnssec_ok: true,
            udp_payload_size: Some(1232),
            no_cache: false,
            no_edns: false,
            ecs: None,
        }))
        .unwrap();
        assert_eq!(miss.status, ResolveStatus::Refused);
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        // RD=1 query propagates CH/CD/DO and preserves AD, authority, and non-OPT additionals.
        let hit = block_on_ready(resolver.resolve_request(&ResolveRequest {
            profile: "default",
            qname: &qname,
            qtype: RecordType::TXT,
            qclass: RecordClass::CH,
            recursion_desired: true,
            checking_disabled: true,
            dnssec_ok: true,
            udp_payload_size: Some(1232),
            no_cache: false,
            no_edns: false,
            ecs: None,
        }))
        .unwrap();
        assert_eq!(hit.status, ResolveStatus::Answer);
        assert!(hit.authentic_data);
        assert_eq!(hit.authority.len(), 1);
        assert_eq!(hit.additionals.len(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // RD=0 subsequent query hits isolated CD=1/DO=1 cache without contacting upstream.
        let cached = block_on_ready(resolver.resolve_request(&ResolveRequest {
            profile: "default",
            qname: &qname,
            qtype: RecordType::TXT,
            qclass: RecordClass::CH,
            recursion_desired: false,
            checking_disabled: true,
            dnssec_ok: true,
            udp_payload_size: Some(1232),
            no_cache: false,
            no_edns: false,
            ecs: None,
        }))
        .unwrap();
        assert_eq!(cached.status, ResolveStatus::Answer);
        assert!(cached.from_cache);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(cached.authority.len(), 1);
        assert_eq!(cached.additionals.len(), 1);
        // Unvalidated upstream AD=1 MUST NOT be replayed from cache without Secure provenance.
        assert!(!cached.authentic_data);
    }

    #[test]
    fn cold_vs_warm_cache_consistency_matrix_all_nine_scenarios() {
        use dnsr_net::TransportProtocol;

        let upstream: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let outage = Arc::new(AtomicUsize::new(0));

        #[derive(Clone)]
        struct MatrixTransport {
            calls: Arc<AtomicUsize>,
            outage: Arc<AtomicUsize>,
            is_tcp: bool,
        }

        impl DnsTransport for MatrixTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, TransportError>> + Send + 'a
            {
                self.calls.fetch_add(1, Ordering::Relaxed);
                let res = if self.outage.load(Ordering::Relaxed) == 1 {
                    Err(TransportError::Timeout)
                } else {
                    let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
                    let q = qv.questions().next().unwrap().to_owned_question();
                    let qname_str = q.qname.to_string();
                    let mut flags =
                        HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR);
                    let mut buf = vec![0u8; 1024];

                    if qname_str == "tc.example." && !self.is_tcp {
                        flags.set_truncated(true);
                        let mut b = MessageBuilder::new(
                            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                            qv.header().id,
                            flags,
                            true,
                        )
                        .unwrap();
                        b.push_question(&q).unwrap();
                        let len = b.finish().unwrap();
                        buf.truncate(len);
                    } else if qname_str == "nx.example." {
                        flags =
                            HeaderFlags::response_from(qv.header().flags, ResponseCode::NXDOMAIN);
                        let mut b = MessageBuilder::new(
                            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                            qv.header().id,
                            flags,
                            true,
                        )
                        .unwrap();
                        b.push_question(&q).unwrap();
                        let _ = b.try_push_authority(&soa_rr("example.", 60, 60)).unwrap();
                        let len = b.finish().unwrap();
                        buf.truncate(len);
                    } else if qname_str == "nodata.example." {
                        let mut b = MessageBuilder::new(
                            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                            qv.header().id,
                            flags,
                            true,
                        )
                        .unwrap();
                        b.push_question(&q).unwrap();
                        let _ = b.try_push_authority(&soa_rr("example.", 60, 60)).unwrap();
                        let len = b.finish().unwrap();
                        buf.truncate(len);
                    } else if qname_str == "cname.example." {
                        let mut b = MessageBuilder::new(
                            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                            qv.header().id,
                            flags,
                            true,
                        )
                        .unwrap();
                        b.push_question(&q).unwrap();
                        let _ = b
                            .try_push_answer(&ResourceRecord::new(
                                q.qname.clone(),
                                RecordClass::IN,
                                Ttl::from_wire(60),
                                RData::CNAME(Name::from_presentation("target.example.").unwrap()),
                            ))
                            .unwrap();
                        let _ = b
                            .try_push_answer(&a_rr(
                                "target.example.",
                                Ipv4Addr::new(192, 0, 2, 11),
                                60,
                            ))
                            .unwrap();
                        let len = b.finish().unwrap();
                        buf.truncate(len);
                    } else {
                        flags.set_authentic_data(true);
                        let mut b = MessageBuilder::new(
                            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                            qv.header().id,
                            flags,
                            true,
                        )
                        .unwrap();
                        b.push_question(&q).unwrap();
                        let _ = b
                            .try_push_answer(&a_rr(&qname_str, Ipv4Addr::new(198, 51, 100, 5), 60))
                            .unwrap();
                        let _ = b
                            .try_push_authority(&ResourceRecord::new(
                                Name::from_presentation("example.").unwrap(),
                                RecordClass::IN,
                                Ttl::from_wire(60),
                                RData::NS(Name::from_presentation("ns1.example.").unwrap()),
                            ))
                            .unwrap();
                        let _ = b
                            .try_push_additional(&a_rr(
                                "ns1.example.",
                                Ipv4Addr::new(192, 0, 2, 53),
                                60,
                            ))
                            .unwrap();
                        let len = b.finish().unwrap();
                        buf.truncate(len);
                    }
                    Ok(ExchangeResponse {
                        wire: buf,
                        protocol: if self.is_tcp {
                            TransportProtocol::Tcp
                        } else {
                            TransportProtocol::Udp
                        },
                        elapsed: std::time::Duration::ZERO,
                    })
                };
                std::future::ready(res)
            }
        }

        let udp = MatrixTransport {
            calls: Arc::clone(&calls),
            outage: Arc::clone(&outage),
            is_tcp: false,
        };
        let tcp = MatrixTransport {
            calls: Arc::clone(&calls),
            outage: Arc::clone(&outage),
            is_tcp: true,
        };
        let clock = Arc::new(ManualClock::new(0));
        let mut cfg = ResolverConfig::new(vec![upstream]);
        cfg.coalesce_in_flight = false;
        cfg.max_udp_retries = 0;
        cfg.allow_stale_on_error = true;
        cfg.cache_config = CacheConfig {
            max_stale_secs: 120,
            stale_ttl_secs: 12,
            ..CacheConfig::default()
        };
        let resolver = EmbeddedResolver::with_transports(cfg, udp, tcp, clock.clone()).unwrap();

        // 1, 4, 6: Cold vs warm positive with authority + glue additionals, and AD cleared on
        // unvalidated warm hit.
        let n_pos = Name::from_presentation("pos.example.").unwrap();
        let req_pos = ResolveRequest {
            profile: "default",
            qname: &n_pos,
            qtype: RecordType::A,
            qclass: RecordClass::IN,
            recursion_desired: true,
            checking_disabled: false,
            dnssec_ok: false,
            udp_payload_size: Some(1232),
            no_cache: false,
            no_edns: false,
            ecs: None,
        };
        let c1 = block_on_ready(resolver.resolve_request(&req_pos)).unwrap();
        assert!(!c1.from_cache);
        assert!(c1.authentic_data);
        assert_eq!(c1.authority.len(), 1);
        assert_eq!(c1.additionals.len(), 1);

        clock.advance_secs(10);
        let w1 = block_on_ready(resolver.resolve_request(&req_pos)).unwrap();
        assert!(w1.from_cache);
        assert!(!w1.authentic_data);
        assert_eq!(w1.records[0].ttl.as_seconds(), 50);
        assert_eq!(w1.authority.len(), 1);
        assert_eq!(w1.authority[0].ttl.as_seconds(), 50);
        assert_eq!(w1.additionals.len(), 1);
        assert_eq!(w1.additionals[0].ttl.as_seconds(), 50);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // 2: DO=1 partition isolation.
        let req_do = ResolveRequest {
            dnssec_ok: true,
            ..req_pos
        };
        let c_do = block_on_ready(resolver.resolve_request(&req_do)).unwrap();
        assert!(!c_do.from_cache);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // 3: CD=1 partition isolation.
        let req_cd = ResolveRequest {
            checking_disabled: true,
            ..req_pos
        };
        let c_cd = block_on_ready(resolver.resolve_request(&req_cd)).unwrap();
        assert!(!c_cd.from_cache);
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        // 4 (second half): Cached entry explicitly marked Secure preserves AD=1.
        let sec_name = Name::from_presentation("sec.example.").unwrap();
        let sec_key = CacheKey::new("default", sec_name.clone(), RecordType::A, RecordClass::IN);
        assert!(resolver.cache().insert_positive_with_sections(
            sec_key,
            vec![a_rr("sec.example.", Ipv4Addr::new(192, 0, 2, 88), 60)],
            Vec::new(),
            Vec::new(),
            None,
            CacheValidationMeta {
                status: CachedValidation::Secure,
                trust_anchor_gen: 1,
                sig_expires_at: None,
                credibility: dnsr_cache::RecordCredibility::ValidatedAnswer,
                source_kind: dnsr_cache::RecordSourceKind::Forwarded,
            },
        ));
        let sec_hit =
            block_on_ready(resolver.resolve("default", &sec_name, RecordType::A)).unwrap();
        assert!(sec_hit.from_cache);
        assert!(sec_hit.authentic_data);

        // 5: CNAME chain preservation.
        let n_cname = Name::from_presentation("cname.example.").unwrap();
        let c_cn = block_on_ready(resolver.resolve("default", &n_cname, RecordType::A)).unwrap();
        assert_eq!(c_cn.records.len(), 2);
        let w_cn = block_on_ready(resolver.resolve("default", &n_cname, RecordType::A)).unwrap();
        assert!(w_cn.from_cache);
        assert_eq!(w_cn.records.len(), 2);
        assert_eq!(w_cn.records[0].rtype(), RecordType::CNAME);
        assert_eq!(w_cn.records[1].rtype(), RecordType::A);

        // 7: Negative NXDOMAIN and NODATA with SOA.
        let n_nx = Name::from_presentation("nx.example.").unwrap();
        let _ = block_on_ready(resolver.resolve("default", &n_nx, RecordType::A)).unwrap();
        let w_nx = block_on_ready(resolver.resolve("default", &n_nx, RecordType::A)).unwrap();
        assert!(w_nx.from_cache);
        assert_eq!(w_nx.status, ResolveStatus::NxDomain);
        assert_eq!(w_nx.authority.len(), 1);
        assert_eq!(w_nx.authority[0].rtype(), RecordType::SOA);

        let n_nd = Name::from_presentation("nodata.example.").unwrap();
        let _ = block_on_ready(resolver.resolve("default", &n_nd, RecordType::A)).unwrap();
        let w_nd = block_on_ready(resolver.resolve("default", &n_nd, RecordType::A)).unwrap();
        assert!(w_nd.from_cache);
        assert_eq!(w_nd.status, ResolveStatus::NoData);
        assert_eq!(w_nd.authority.len(), 1);
        assert_eq!(w_nd.authority[0].rtype(), RecordType::SOA);

        // 9: UDP TC=1 -> TCP fallback cached & served warm.
        let calls_before_tc = calls.load(Ordering::Relaxed);
        let tc_name = Name::from_presentation("tc.example.").unwrap();
        let req_tc = ResolveRequest {
            qname: &tc_name,
            ..req_pos
        };
        let c_tc = block_on_ready(resolver.resolve_request(&req_tc)).unwrap();
        assert!(!c_tc.from_cache);
        assert_eq!(c_tc.authority.len(), 1);
        assert_eq!(c_tc.additionals.len(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), calls_before_tc + 2); // UDP TC + TCP retry
        let w_tc = block_on_ready(resolver.resolve_request(&req_tc)).unwrap();
        assert!(w_tc.from_cache);
        assert_eq!(w_tc.authority.len(), 1);
        assert_eq!(w_tc.additionals.len(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), calls_before_tc + 2);

        // 8: Serve-stale during upstream outage restores authority and additionals.
        clock.advance_secs(70);
        outage.store(1, Ordering::Relaxed);
        let stale = block_on_ready(resolver.resolve_request(&req_pos)).unwrap();
        assert!(stale.from_cache);
        assert!(stale.is_stale);
        assert!(!stale.authentic_data);
        assert_eq!(stale.records[0].ttl.as_seconds(), 12);
        assert!(stale.authority.is_empty());
        assert!(stale.additionals.is_empty());
    }

    #[test]
    fn resolver_preserves_mixed_ttls_and_omits_expired_supporting_records() {
        let upstream: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let transport = InMemoryTransport::from_handler(move |q| {
            calls_ref.fetch_add(1, Ordering::Relaxed);
            let qv = MessageView::parse(q, ResourceLimits::DEFAULT).unwrap();
            let qowned = qv.questions().next().unwrap().to_owned_question();
            let mut buf = vec![0u8; 1024];
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                qv.header().id,
                HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR),
                true,
            )
            .unwrap();
            b.push_question(&qowned).unwrap();
            let _ = b
                .try_push_answer(&a_rr("mixed.example.", Ipv4Addr::new(192, 0, 2, 20), 300))
                .unwrap();
            let _ = b
                .try_push_authority(&ResourceRecord::new(
                    Name::from_presentation("example.").unwrap(),
                    RecordClass::IN,
                    Ttl::from_wire(60),
                    RData::NS(Name::from_presentation("ns1.example.").unwrap()),
                ))
                .unwrap();
            let _ = b
                .try_push_additional(&a_rr("ns1.example.", Ipv4Addr::new(192, 0, 2, 53), 30))
                .unwrap();
            let _ = b
                .try_push_additional(&ResourceRecord::new(
                    Name::from_presentation("zero.example.").unwrap(),
                    RecordClass::IN,
                    Ttl::from_wire(0),
                    RData::TXT(dnsr_proto::Txt::from_wire(&[1, b'x']).unwrap()),
                ))
                .unwrap();
            let len = b.finish().unwrap();
            buf.truncate(len);
            Ok(buf)
        });

        let clock = Arc::new(ManualClock::new(0));
        let mut cfg = ResolverConfig::new(vec![upstream]);
        cfg.coalesce_in_flight = false;
        let resolver =
            EmbeddedResolver::with_transports(cfg, transport.clone(), transport, clock.clone())
                .unwrap();
        let name = Name::from_presentation("mixed.example.").unwrap();

        let cold = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
        assert!(!cold.from_cache);
        assert_eq!(cold.records[0].ttl.as_seconds(), 300);
        assert_eq!(cold.authority[0].ttl.as_seconds(), 60);
        assert_eq!(cold.additionals.len(), 2);

        clock.advance_secs(20);
        let w20 = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
        assert!(w20.from_cache);
        assert_eq!(w20.records[0].ttl.as_seconds(), 280);
        assert_eq!(w20.authority.len(), 1);
        assert_eq!(w20.authority[0].ttl.as_seconds(), 40);
        assert_eq!(w20.additionals.len(), 1);
        assert_eq!(w20.additionals[0].ttl.as_seconds(), 10);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        clock.advance_secs(25);
        let w45 = block_on_ready(resolver.resolve("default", &name, RecordType::A)).unwrap();
        assert!(w45.from_cache);
        assert_eq!(w45.records[0].ttl.as_seconds(), 255);
        assert_eq!(w45.authority.len(), 1);
        assert_eq!(w45.authority[0].ttl.as_seconds(), 15);
        assert!(w45.additionals.is_empty());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
