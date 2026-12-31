//! Deterministic iterative DNS resolution engine with RFC 9156 QNAME minimisation and
//! RFC 4035 DNSSEC validation.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use dnsr_cache::{CacheClock, CacheKey, CacheLookup, DnsCache, FailureKind, NegativeKind};
use dnsr_dnssec::{ValidationStatus, validate_rrset};
use dnsr_net::{DnsTransport, ExchangeRequest, TransportProtocol};
use dnsr_proto::{
    Dnskey, HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RData,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Rrsig, WireWriter,
};

use crate::config::RecursorConfig;
use crate::error::RecursorError;
use crate::trace::{RecursorHop, RecursorTrace};

const RECURSOR_CACHE_PARTITION: &str = "recursor";
const DEFAULT_DNS_PORT: u16 = 53;

/// Terminal DNS response status returned by [`IterativeRecursor::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecursorStatus {
    /// Positive answer containing one or more resource records.
    Answer,
    /// Domain name does not exist (`NXDOMAIN`).
    NxDomain,
    /// Domain name exists without records for the queried type (`NODATA`).
    NoData,
    /// Upstream error or unrecoverable failure (`SERVFAIL`).
    ServFail,
}

/// Complete iterative resolution result including records, validation status, and hop trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecursorOutcome {
    /// Terminal normalized status.
    pub status: RecursorStatus,
    /// Returned answer records (with decremented TTLs on cache hits).
    pub records: Vec<ResourceRecord>,
    /// Authority section records (such as RFC 2308 negative `SOA` records).
    pub authority: Vec<ResourceRecord>,
    /// Final RFC 4035 DNSSEC validation outcome.
    pub validation: ValidationStatus,
    /// Hop-by-hop diagnostic trace.
    pub trace: RecursorTrace,
}

struct QueryCtx {
    remaining_queries: usize,
    cname_chain: Vec<Name>,
    delegation_depth: usize,
    now_epoch_secs: u32,
    trace: RecursorTrace,
    next_id: u16,
}

impl QueryCtx {
    fn new(max_queries: usize, now_epoch_secs: u32) -> Self {
        Self {
            remaining_queries: max_queries,
            cname_chain: Vec::new(),
            delegation_depth: 0,
            now_epoch_secs,
            trace: RecursorTrace::default(),
            next_id: 0x1000,
        }
    }

    fn alloc_id(&mut self) -> u16 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }
}

/// Pure, deterministic iterative DNS resolver generic over [`DnsTransport`].
pub struct IterativeRecursor<T> {
    config: RecursorConfig,
    transport: T,
    cache: DnsCache,
}

impl<T: DnsTransport> IterativeRecursor<T> {
    /// Creates an `IterativeRecursor` backed by `transport` and `clock`.
    ///
    /// Returns [`RecursorError::NoRootHints`] when `config.root_hints` contains zero addresses.
    pub fn new(
        config: RecursorConfig,
        transport: T,
        clock: Arc<dyn CacheClock>,
    ) -> Result<Self, RecursorError> {
        if config.root_hints.is_empty() {
            return Err(RecursorError::NoRootHints);
        }
        let cache = DnsCache::new(config.cache_config, clock);
        Ok(Self {
            config,
            transport,
            cache,
        })
    }

    /// Returns a reference to the backing [`DnsCache`].
    #[must_use]
    pub const fn cache(&self) -> &DnsCache {
        &self.cache
    }

    /// Returns a reference to the active [`RecursorConfig`].
    #[must_use]
    pub const fn config(&self) -> &RecursorConfig {
        &self.config
    }

    /// Resolves `(qname, qtype)` iteratively starting from `root_hints` at `now_epoch_secs`.
    pub async fn resolve(
        &self,
        qname: &Name,
        qtype: RecordType,
        now_epoch_secs: u32,
    ) -> Result<RecursorOutcome, RecursorError> {
        let mut ctx = QueryCtx::new(self.config.max_queries, now_epoch_secs);
        self.resolve_inner(qname.clone(), qtype, &mut ctx).await
    }

    fn resolve_inner<'a>(
        &'a self,
        qname: Name,
        qtype: RecordType,
        ctx: &'a mut QueryCtx,
    ) -> Pin<Box<dyn Future<Output = Result<RecursorOutcome, RecursorError>> + Send + 'a>> {
        Box::pin(async move {
            let key = CacheKey::new(
                RECURSOR_CACHE_PARTITION,
                qname.clone(),
                qtype,
                RecordClass::IN,
            );
            if let Some(cached) = self.check_cache(&key, ctx) {
                return cached;
            }

            let root = Name::root();
            let mut zone_cut = root.clone();
            let mut minimised_cut = root;
            let mut ns_addrs = self.config.root_hints.addresses();
            let mut minimising = self.config.qname_minimisation;

            loop {
                if ns_addrs.is_empty() {
                    return Err(RecursorError::NoNameservers);
                }

                let (send_name, send_type, is_minimised) = if minimising {
                    match next_minimised_qname(&qname, &minimised_cut) {
                        Some(next_name) => (next_name, RecordType::NS, true),
                        None => (qname.clone(), qtype, false),
                    }
                } else {
                    (qname.clone(), qtype, false)
                };

                let (server, wire) = self
                    .query_servers(&ns_addrs, &send_name, send_type, ctx)
                    .await?;
                let view = MessageView::parse(&wire, ResourceLimits::DEFAULT)?;
                let rcode = view.header().flags.rcode();
                let is_aa = view.header().flags.is_authoritative();
                let answers: Vec<ResourceRecord> =
                    view.answers().map(|r| r.to_owned_record()).collect();
                let authorities: Vec<ResourceRecord> =
                    view.authorities().map(|r| r.to_owned_record()).collect();
                let additionals: Vec<ResourceRecord> =
                    view.additionals().map(|r| r.to_owned_record()).collect();

                // Check for a delegation referral (`NS` in authority without authoritative answer).
                if let Some((new_cut, ns_names)) =
                    extract_referral(&zone_cut, &qname, is_aa, &answers, &authorities)
                {
                    ctx.trace.hops.push(RecursorHop {
                        server,
                        zone_cut: zone_cut.clone(),
                        queried_name: send_name,
                        queried_type: send_type,
                        rcode,
                        minimised: is_minimised,
                        outcome: "referral",
                    });
                    if ctx.delegation_depth >= self.config.max_delegation_depth {
                        return Err(RecursorError::DelegationDepthExceeded);
                    }
                    ctx.delegation_depth = ctx.delegation_depth.saturating_add(1);

                    let mut next_addrs = extract_glue(&new_cut, &ns_names, &additionals);
                    if next_addrs.is_empty() {
                        next_addrs = self.resolve_glueless_ns(&ns_names, ctx).await?;
                    }
                    zone_cut = new_cut.clone();
                    minimised_cut = new_cut;
                    ns_addrs = next_addrs;
                    continue;
                }

                // If minimised query received NOERROR (e.g. ENT), step down one more label.
                if is_minimised && rcode == ResponseCode::NOERROR {
                    ctx.trace.hops.push(RecursorHop {
                        server,
                        zone_cut: zone_cut.clone(),
                        queried_name: send_name.clone(),
                        queried_type: send_type,
                        rcode,
                        minimised: true,
                        outcome: "ent",
                    });
                    minimised_cut = send_name;
                    continue;
                }

                // RFC 9156 section 3 fallback: if minimised query hit NXDOMAIN or unexpected error,
                // stop minimising and ask the current zone cut for the full (qname, qtype).
                if is_minimised {
                    ctx.trace.hops.push(RecursorHop {
                        server,
                        zone_cut: zone_cut.clone(),
                        queried_name: send_name,
                        queried_type: send_type,
                        rcode,
                        minimised: true,
                        outcome: "error",
                    });
                    minimising = false;
                    continue;
                }

                // Final authoritative answer processing.
                return self
                    .process_final_answer(
                        key,
                        &qname,
                        qtype,
                        &zone_cut,
                        &ns_addrs,
                        server,
                        rcode,
                        answers,
                        authorities,
                        ctx,
                    )
                    .await;
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_final_answer(
        &self,
        key: CacheKey,
        qname: &Name,
        qtype: RecordType,
        zone_cut: &Name,
        ns_addrs: &[IpAddr],
        server: SocketAddr,
        rcode: ResponseCode,
        answers: Vec<ResourceRecord>,
        authorities: Vec<ResourceRecord>,
        ctx: &mut QueryCtx,
    ) -> Result<RecursorOutcome, RecursorError> {
        // Chase CNAME when the answer section holds a CNAME instead of the requested type.
        if rcode == ResponseCode::NOERROR
            && qtype != RecordType::CNAME
            && let Some(target) = find_cname_target(&answers, qname)
        {
            ctx.trace.hops.push(RecursorHop {
                server,
                zone_cut: zone_cut.clone(),
                queried_name: qname.clone(),
                queried_type: qtype,
                rcode,
                minimised: false,
                outcome: "cname",
            });
            if ctx.cname_chain.iter().any(|n| n == qname)
                || ctx.cname_chain.iter().any(|n| n == &target)
            {
                return Err(RecursorError::CnameLoop);
            }
            if ctx.cname_chain.len() >= self.config.max_cname_depth {
                return Err(RecursorError::CnameDepthExceeded);
            }
            ctx.cname_chain.push(qname.clone());
            return self.resolve_inner(target, qtype, ctx).await;
        }

        let (status, outcome_label) = match rcode {
            ResponseCode::NOERROR if !answers.is_empty() => (RecursorStatus::Answer, "answer"),
            ResponseCode::NOERROR => (RecursorStatus::NoData, "nodata"),
            ResponseCode::NXDOMAIN => (RecursorStatus::NxDomain, "nxdomain"),
            _ => (RecursorStatus::ServFail, "error"),
        };

        ctx.trace.hops.push(RecursorHop {
            server,
            zone_cut: zone_cut.clone(),
            queried_name: qname.clone(),
            queried_type: qtype,
            rcode,
            minimised: false,
            outcome: outcome_label,
        });

        let validation = if self.config.validate_dnssec && status == RecursorStatus::Answer {
            self.validate_answer_rrset(qname, qtype, zone_cut, ns_addrs, &answers, ctx)
                .await?
        } else {
            ValidationStatus::Insecure
        };

        if let ValidationStatus::Bogus(reason) = validation {
            let _ = self.cache.insert_failure(
                key,
                FailureKind::Bogus,
                self.config.cache_config.max_failure_ttl_secs,
            );
            ctx.trace.validation_status = validation;
            return Err(RecursorError::BogusDnssec(reason));
        }

        match status {
            RecursorStatus::Answer => {
                let _ = self.cache.insert_positive(key, answers.clone(), None);
            }
            RecursorStatus::NoData => {
                if let Some(soa) = find_soa(&authorities) {
                    let _ = self.cache.insert_negative(
                        key,
                        NegativeKind::NoData,
                        Some(soa.clone()),
                        soa.ttl.as_seconds(),
                    );
                }
            }
            RecursorStatus::NxDomain => {
                if let Some(soa) = find_soa(&authorities) {
                    let _ = self.cache.insert_negative(
                        key,
                        NegativeKind::NxDomain,
                        Some(soa.clone()),
                        soa.ttl.as_seconds(),
                    );
                }
            }
            RecursorStatus::ServFail => {
                let _ = self.cache.insert_failure(
                    key,
                    FailureKind::ServFail,
                    self.config.cache_config.max_failure_ttl_secs,
                );
            }
        }

        ctx.trace.validation_status = validation;
        Ok(RecursorOutcome {
            status,
            records: answers,
            authority: authorities,
            validation,
            trace: ctx.trace.clone(),
        })
    }

    async fn validate_answer_rrset(
        &self,
        qname: &Name,
        qtype: RecordType,
        zone_cut: &Name,
        ns_addrs: &[IpAddr],
        answers: &[ResourceRecord],
        ctx: &mut QueryCtx,
    ) -> Result<ValidationStatus, RecursorError> {
        let rdatas: Vec<RData> = answers
            .iter()
            .filter(|rr| rr.name == *qname && rr.rtype() == qtype)
            .map(|rr| rr.rdata.clone())
            .collect();
        let rrsigs: Vec<Rrsig> = answers
            .iter()
            .filter_map(|rr| {
                if rr.name == *qname
                    && let RData::RRSIG(ref sig) = rr.rdata
                    && sig.type_covered == qtype
                {
                    Some(sig.clone())
                } else {
                    None
                }
            })
            .collect();

        if rrsigs.is_empty() {
            return Ok(validate_rrset(
                qname,
                RecordClass::IN,
                qtype,
                &rdatas,
                &[],
                &[],
                &self.config.trust_anchors,
                ctx.now_epoch_secs,
            ));
        }

        let signer_zone = rrsigs
            .first()
            .map_or_else(|| zone_cut.clone(), |sig| sig.signer_name.clone());
        let dnskeys = self.fetch_dnskeys(ns_addrs, &signer_zone, ctx).await?;
        Ok(validate_rrset(
            qname,
            RecordClass::IN,
            qtype,
            &rdatas,
            &rrsigs,
            &dnskeys,
            &self.config.trust_anchors,
            ctx.now_epoch_secs,
        ))
    }

    async fn fetch_dnskeys(
        &self,
        ns_addrs: &[IpAddr],
        zone: &Name,
        ctx: &mut QueryCtx,
    ) -> Result<Vec<Dnskey>, RecursorError> {
        let (_, wire) = self
            .query_servers(ns_addrs, zone, RecordType::DNSKEY, ctx)
            .await?;
        let view = MessageView::parse(&wire, ResourceLimits::DEFAULT)?;
        let mut keys = Vec::new();
        for rr in view.answers() {
            let owned = rr.to_owned_record();
            if owned.name == *zone
                && let RData::DNSKEY(dk) = owned.rdata
            {
                keys.push(dk);
            }
        }
        Ok(keys)
    }

    async fn resolve_glueless_ns(
        &self,
        ns_names: &[Name],
        ctx: &mut QueryCtx,
    ) -> Result<Vec<IpAddr>, RecursorError> {
        for ns_name in ns_names {
            if let Ok(outcome) = self
                .resolve_inner(ns_name.clone(), RecordType::A, ctx)
                .await
            {
                let addrs: Vec<IpAddr> = outcome
                    .records
                    .iter()
                    .filter_map(|rr| match rr.rdata {
                        RData::A(ip) => Some(IpAddr::V4(ip)),
                        RData::AAAA(ip) => Some(IpAddr::V6(ip)),
                        _ => None,
                    })
                    .collect();
                if !addrs.is_empty() {
                    return Ok(addrs);
                }
            }
        }
        Err(RecursorError::NoNameservers)
    }

    async fn query_servers(
        &self,
        ns_addrs: &[IpAddr],
        qname: &Name,
        qtype: RecordType,
        ctx: &mut QueryCtx,
    ) -> Result<(SocketAddr, Vec<u8>), RecursorError> {
        let mut last_err: Option<dnsr_net::TransportError> = None;
        for &ip in ns_addrs {
            if ctx.remaining_queries == 0 {
                return Err(RecursorError::QueryBudgetExceeded);
            }
            ctx.remaining_queries = ctx.remaining_queries.saturating_sub(1);
            ctx.trace.queries_sent = ctx.trace.queries_sent.saturating_add(1);

            let server = SocketAddr::new(ip, DEFAULT_DNS_PORT);
            let wire = build_non_recursive_query(
                ctx.alloc_id(),
                qname,
                qtype,
                self.config.validate_dnssec,
            )?;
            let req =
                ExchangeRequest::new(wire, server, self.config.timeout, TransportProtocol::Udp);
            match self.transport.exchange(&req).await {
                Ok(resp) => return Ok((server, resp.wire)),
                Err(err) => last_err = Some(err),
            }
        }
        match last_err {
            Some(err) => Err(RecursorError::Transport(err)),
            None => Err(RecursorError::NoNameservers),
        }
    }

    fn check_cache(
        &self,
        key: &CacheKey,
        ctx: &mut QueryCtx,
    ) -> Option<Result<RecursorOutcome, RecursorError>> {
        match self.cache.lookup(key, false) {
            CacheLookup::Positive(hit) => {
                ctx.trace.cache_hits = ctx.trace.cache_hits.saturating_add(1);
                Some(Ok(RecursorOutcome {
                    status: RecursorStatus::Answer,
                    records: hit.records,
                    authority: Vec::new(),
                    validation: ValidationStatus::Insecure,
                    trace: ctx.trace.clone(),
                }))
            }
            CacheLookup::Negative(hit) => {
                ctx.trace.cache_hits = ctx.trace.cache_hits.saturating_add(1);
                let status = match hit.kind {
                    NegativeKind::NxDomain => RecursorStatus::NxDomain,
                    NegativeKind::NoData => RecursorStatus::NoData,
                };
                Some(Ok(RecursorOutcome {
                    status,
                    records: Vec::new(),
                    authority: hit.soa.into_iter().collect(),
                    validation: ValidationStatus::Insecure,
                    trace: ctx.trace.clone(),
                }))
            }
            CacheLookup::Failure(hit) => {
                ctx.trace.cache_hits = ctx.trace.cache_hits.saturating_add(1);
                if hit.kind == FailureKind::Bogus {
                    let reason = "cached Bogus validation failure";
                    ctx.trace.validation_status = ValidationStatus::Bogus(reason);
                    return Some(Err(RecursorError::BogusDnssec(reason)));
                }
                Some(Ok(RecursorOutcome {
                    status: RecursorStatus::ServFail,
                    records: Vec::new(),
                    authority: Vec::new(),
                    validation: ValidationStatus::Insecure,
                    trace: ctx.trace.clone(),
                }))
            }
            CacheLookup::Miss => None,
        }
    }
}

fn build_non_recursive_query(
    id: u16,
    qname: &Name,
    qtype: RecordType,
    dnssec_ok: bool,
) -> Result<Vec<u8>, RecursorError> {
    let mut buf = vec![0u8; 512];
    let mut builder = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(false), // RD = 0 for iterative resolution.
        true,
    )
    .map_err(|_| RecursorError::NoNameservers)?;
    builder
        .push_question(&Question::new(qname.clone(), qtype, RecordClass::IN))
        .map_err(|_| RecursorError::NoNameservers)?;
    if dnssec_ok {
        builder
            .set_edns(&OptRecord::default().with_dnssec_ok(true))
            .map_err(|_| RecursorError::NoNameservers)?;
    }
    let len = builder.finish().map_err(|_| RecursorError::NoNameservers)?;
    buf.truncate(len);
    Ok(buf)
}

/// Returns the next single-label-deeper suffix under `current_cut` toward `target`, or `None`
/// once only one label remains (time to send full `(target, qtype)`).
fn next_minimised_qname(target: &Name, current_cut: &Name) -> Option<Name> {
    let target_labels = target.label_count();
    let cut_labels = current_cut.label_count();
    if target_labels <= cut_labels.saturating_add(1) {
        return None;
    }
    let skip = target_labels.saturating_sub(cut_labels.saturating_add(1));
    let mut cursor = Some(target.as_name_ref());
    for _ in 0..skip {
        cursor = cursor?.parent();
    }
    cursor.map(|nr| nr.to_owned_name())
}

fn extract_referral(
    current_cut: &Name,
    target: &Name,
    is_aa: bool,
    answers: &[ResourceRecord],
    authorities: &[ResourceRecord],
) -> Option<(Name, Vec<Name>)> {
    if is_aa || !answers.is_empty() {
        return None;
    }
    let mut cut: Option<Name> = None;
    let mut ns_names: Vec<Name> = Vec::new();
    for rr in authorities {
        if let RData::NS(ref ns) = rr.rdata
            && rr.name != *current_cut
            && rr
                .name
                .as_name_ref()
                .is_subdomain_of(current_cut.as_name_ref())
            && target.as_name_ref().is_subdomain_of(rr.name.as_name_ref())
        {
            if cut.is_none() {
                cut = Some(rr.name.clone());
            }
            if cut.as_ref() == Some(&rr.name) {
                ns_names.push(ns.clone());
            }
        }
    }
    cut.map(|c| (c, ns_names))
}

fn extract_glue(zone_cut: &Name, ns_names: &[Name], additionals: &[ResourceRecord]) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    for rr in additionals {
        if !rr
            .name
            .as_name_ref()
            .is_subdomain_of(zone_cut.as_name_ref())
        {
            continue;
        }
        if !ns_names.contains(&rr.name) {
            continue;
        }
        match rr.rdata {
            RData::A(ip) => addrs.push(IpAddr::V4(ip)),
            RData::AAAA(ip) => addrs.push(IpAddr::V6(ip)),
            _ => {}
        }
    }
    addrs
}

fn find_cname_target(answers: &[ResourceRecord], owner: &Name) -> Option<Name> {
    answers.iter().find_map(|rr| {
        if rr.name == *owner
            && let RData::CNAME(ref target) = rr.rdata
        {
            Some(target.clone())
        } else {
            None
        }
    })
}

fn find_soa(authorities: &[ResourceRecord]) -> Option<&ResourceRecord> {
    authorities.iter().find(|rr| rr.rtype() == RecordType::SOA)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use dnsr_cache::ManualClock;
    use dnsr_dnssec::{
        DigestType, DnssecAlgorithm, TrustAnchor, TrustAnchorStore, compute_ds_digest,
        compute_key_tag,
    };
    use dnsr_net::ExchangeResponse;
    use dnsr_proto::{
        DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Ds, Serial, Soa, Ttl,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;
    use crate::config::{RootHint, RootHints};

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = std::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("simulated transport future must resolve immediately"),
        }
    }

    fn name(s: &str) -> Name {
        Name::from_presentation(s).unwrap()
    }

    fn build_msg(
        req_wire: &[u8],
        aa: bool,
        rcode: ResponseCode,
        answers: &[ResourceRecord],
        authorities: &[ResourceRecord],
        additionals: &[ResourceRecord],
    ) -> Vec<u8> {
        let qv = MessageView::parse(req_wire, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap().to_owned_question();
        let mut flags = HeaderFlags::response_from(qv.header().flags, rcode);
        flags.set_authoritative(aa);
        flags.set_recursion_available(false);
        let mut buf = vec![0u8; 2048];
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
        for rr in authorities {
            assert!(b.try_push_authority(rr).unwrap());
        }
        for rr in additionals {
            assert!(b.try_push_additional(rr).unwrap());
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn a_rr(owner: &str, ip: Ipv4Addr, ttl: u32) -> ResourceRecord {
        ResourceRecord::new(
            name(owner),
            RecordClass::IN,
            Ttl::from_wire(ttl),
            RData::A(ip),
        )
    }

    fn ns_rr(zone: &str, ns: &str) -> ResourceRecord {
        ResourceRecord::new(
            name(zone),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::NS(name(ns)),
        )
    }

    fn cname_rr(owner: &str, target: &str) -> ResourceRecord {
        ResourceRecord::new(
            name(owner),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::CNAME(name(target)),
        )
    }

    fn soa_rr(origin: &str) -> ResourceRecord {
        ResourceRecord::new(
            name(origin),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::SOA(Soa {
                mname: name("ns1.example.my."),
                rname: name("hm.example.my."),
                serial: Serial::new(1),
                refresh: 3_600,
                retry: 600,
                expire: 7_200,
                minimum: 60,
            }),
        )
    }

    #[derive(Clone)]
    struct SimTransport {
        root_ip: IpAddr,
        tld_ip: IpAddr,
        auth_ip: IpAddr,
        sub_ip: IpAddr,
        glue_ip: IpAddr,
        seen: Arc<Mutex<Vec<(IpAddr, Name, RecordType)>>>,
        glueless: bool,
        intermediate_nx: bool,
        cname_loop: bool,
        signed_dnskey: Option<(Dnskey, Vec<RData>, Rrsig)>,
        tamper_sig: bool,
    }

    impl DnsTransport for SimTransport {
        fn exchange<'a>(
            &'a self,
            req: &'a ExchangeRequest,
        ) -> impl Future<Output = Result<ExchangeResponse, dnsr_net::TransportError>> + Send + 'a
        {
            let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
            assert!(!qv.header().flags.recursion_desired());
            let q = qv.questions().next().unwrap();
            let qname = q.qname().to_owned_name();
            let qtype = q.qtype();
            self.seen
                .lock()
                .unwrap()
                .push((req.server.ip(), qname.clone(), qtype));

            let wire = if req.server.ip() == self.root_ip {
                let is_glue_ns =
                    (self.glueless && qname == name("ns1.glue.org.") && qtype == RecordType::A)
                        || qname == name("glue.org.")
                        || qname == name("org.");
                if is_glue_ns {
                    build_msg(
                        &req.query_wire,
                        true,
                        ResponseCode::NOERROR,
                        &[a_rr("ns1.glue.org.", as_v4(self.sub_ip), 300)],
                        &[],
                        &[],
                    )
                } else {
                    build_msg(
                        &req.query_wire,
                        false,
                        ResponseCode::NOERROR,
                        &[],
                        &[ns_rr("my.", "ns1.my.")],
                        &[a_rr("ns1.my.", as_v4(self.tld_ip), 300)],
                    )
                }
            } else if req.server.ip() == self.tld_ip {
                if self.intermediate_nx && qname == name("example.my.") && qtype == RecordType::NS {
                    build_msg(
                        &req.query_wire,
                        true,
                        ResponseCode::NXDOMAIN,
                        &[],
                        &[soa_rr("my.")],
                        &[],
                    )
                } else {
                    build_msg(
                        &req.query_wire,
                        false,
                        ResponseCode::NOERROR,
                        &[],
                        &[ns_rr("example.my.", "ns1.example.my.")],
                        &[a_rr("ns1.example.my.", as_v4(self.auth_ip), 300)],
                    )
                }
            } else if req.server.ip() == self.auth_ip {
                if self.glueless && qname == name("sub.example.my.") {
                    build_msg(
                        &req.query_wire,
                        false,
                        ResponseCode::NOERROR,
                        &[],
                        &[ns_rr("sub.example.my.", "ns1.glue.org.")],
                        &[],
                    )
                } else if qname == name("sub.example.my.") {
                    build_msg(
                        &req.query_wire,
                        false,
                        ResponseCode::NOERROR,
                        &[],
                        &[ns_rr("sub.example.my.", "ns1.sub.example.my.")],
                        &[a_rr("ns1.sub.example.my.", as_v4(self.sub_ip), 300)],
                    )
                } else if self.cname_loop && qname == name("loop1.example.my.") {
                    build_msg(
                        &req.query_wire,
                        true,
                        ResponseCode::NOERROR,
                        &[cname_rr("loop1.example.my.", "loop2.example.my.")],
                        &[],
                        &[],
                    )
                } else if self.cname_loop && qname == name("loop2.example.my.") {
                    build_msg(
                        &req.query_wire,
                        true,
                        ResponseCode::NOERROR,
                        &[cname_rr("loop2.example.my.", "loop1.example.my.")],
                        &[],
                        &[],
                    )
                } else if let Some((ref dk, ref ans_rdatas, ref rrsig)) = self.signed_dnskey {
                    if qtype == RecordType::DNSKEY {
                        build_msg(
                            &req.query_wire,
                            true,
                            ResponseCode::NOERROR,
                            &[ResourceRecord::new(
                                name("example.my."),
                                RecordClass::IN,
                                Ttl::from_wire(300),
                                RData::DNSKEY(dk.clone()),
                            )],
                            &[],
                            &[],
                        )
                    } else {
                        let mut sig = rrsig.clone();
                        if self.tamper_sig {
                            let mut b = sig.signature.to_vec();
                            b[0] ^= 0xFF;
                            sig.signature = Box::from(b.as_slice());
                        }
                        let mut answers: Vec<ResourceRecord> = ans_rdatas
                            .iter()
                            .map(|rd| {
                                ResourceRecord::new(
                                    qname.clone(),
                                    RecordClass::IN,
                                    Ttl::from_wire(300),
                                    rd.clone(),
                                )
                            })
                            .collect();
                        answers.push(ResourceRecord::new(
                            qname,
                            RecordClass::IN,
                            Ttl::from_wire(300),
                            RData::RRSIG(sig),
                        ));
                        build_msg(
                            &req.query_wire,
                            true,
                            ResponseCode::NOERROR,
                            &answers,
                            &[],
                            &[],
                        )
                    }
                } else if qname == name("alias.example.my.") {
                    build_msg(
                        &req.query_wire,
                        true,
                        ResponseCode::NOERROR,
                        &[cname_rr("alias.example.my.", "www.sub.example.my.")],
                        &[],
                        &[],
                    )
                } else {
                    build_msg(
                        &req.query_wire,
                        true,
                        ResponseCode::NOERROR,
                        &[a_rr(&qname.to_string(), as_v4(self.glue_ip), 300)],
                        &[],
                        &[],
                    )
                }
            } else {
                build_msg(
                    &req.query_wire,
                    true,
                    ResponseCode::NOERROR,
                    &[a_rr("www.sub.example.my.", as_v4(self.glue_ip), 120)],
                    &[],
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

    fn as_v4(ip: IpAddr) -> Ipv4Addr {
        match ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => panic!("expected ipv4"),
        }
    }

    fn base_sim() -> SimTransport {
        SimTransport {
            root_ip: "192.0.2.1".parse().unwrap(),
            tld_ip: "192.0.2.2".parse().unwrap(),
            auth_ip: "192.0.2.3".parse().unwrap(),
            sub_ip: "192.0.2.4".parse().unwrap(),
            glue_ip: "198.51.100.42".parse().unwrap(),
            seen: Arc::new(Mutex::new(Vec::new())),
            glueless: false,
            intermediate_nx: false,
            cname_loop: false,
            signed_dnskey: None,
            tamper_sig: false,
        }
    }

    fn hints(root_ip: IpAddr) -> RootHints {
        RootHints::new(vec![RootHint::new(
            name("a.root-servers.net."),
            vec![root_ip],
        )])
    }

    #[test]
    fn qname_minimisation_walks_hierarchy_without_leaking_labels() {
        let sim = base_sim();
        let seen = Arc::clone(&sim.seen);
        let clock = Arc::new(ManualClock::new(0));
        let recursor =
            IterativeRecursor::new(RecursorConfig::new(hints(sim.root_ip)), sim, clock).unwrap();

        let target = name("www.sub.example.my.");
        let out = block_on_ready(recursor.resolve(&target, RecordType::A, 1_700_000_000)).unwrap();
        assert_eq!(out.status, RecursorStatus::Answer);
        assert_eq!(
            out.records[0].rdata,
            RData::A(Ipv4Addr::new(198, 51, 100, 42))
        );

        let log = seen.lock().unwrap();
        // Root saw ONLY `my. NS`, TLD saw ONLY `example.my. NS`, never full target!
        assert_eq!(log[0].1, name("my."));
        assert_eq!(log[0].2, RecordType::NS);
        assert_eq!(log[1].1, name("example.my."));
        assert_eq!(log[1].2, RecordType::NS);
        assert!(log.iter().take(2).all(|(_, q, _)| *q != target));

        // Repeat lookup hits cache with zero new queries.
        let before = log.len();
        drop(log);
        let cached =
            block_on_ready(recursor.resolve(&target, RecordType::A, 1_700_000_000)).unwrap();
        assert_eq!(cached.trace.cache_hits, 1);
        assert_eq!(seen.lock().unwrap().len(), before);
    }

    #[test]
    fn rfc9156_fallback_on_intermediate_nxdomain() {
        let mut sim = base_sim();
        sim.intermediate_nx = true;
        let seen = Arc::clone(&sim.seen);
        let clock = Arc::new(ManualClock::new(0));
        let recursor =
            IterativeRecursor::new(RecursorConfig::new(hints(sim.root_ip)), sim, clock).unwrap();

        let out = block_on_ready(recursor.resolve(
            &name("www.sub.example.my."),
            RecordType::A,
            1_700_000_000,
        ))
        .unwrap();
        assert_eq!(out.status, RecursorStatus::Answer);
        let log = seen.lock().unwrap();
        assert!(log.iter().any(|(ip, q, t)| {
            *ip == "192.0.2.2".parse::<IpAddr>().unwrap()
                && *q == name("www.sub.example.my.")
                && *t == RecordType::A
        }));
    }

    #[test]
    fn glueless_ns_cname_loop_and_query_budget_enforcement() {
        // 1. Glueless referral sub-query resolves NS address cleanly.
        let mut sim = base_sim();
        sim.glueless = true;
        let clock = Arc::new(ManualClock::new(0));
        let recursor =
            IterativeRecursor::new(RecursorConfig::new(hints(sim.root_ip)), sim, clock.clone())
                .unwrap();
        let out = block_on_ready(recursor.resolve(
            &name("www.sub.example.my."),
            RecordType::A,
            1_700_000_000,
        ))
        .unwrap();
        assert_eq!(out.status, RecursorStatus::Answer);

        // 2. CNAME loop detected.
        let mut loop_sim = base_sim();
        loop_sim.cname_loop = true;
        let loop_rec = IterativeRecursor::new(
            RecursorConfig::new(hints(loop_sim.root_ip)),
            loop_sim,
            clock.clone(),
        )
        .unwrap();
        assert!(matches!(
            block_on_ready(loop_rec.resolve(
                &name("loop1.example.my."),
                RecordType::A,
                1_700_000_000
            )),
            Err(RecursorError::CnameLoop)
        ));

        // 3. Query budget exceeded.
        let tight_sim = base_sim();
        let mut cfg = RecursorConfig::new(hints(tight_sim.root_ip));
        cfg.max_queries = 2;
        let tight_rec = IterativeRecursor::new(cfg, tight_sim, clock).unwrap();
        assert!(matches!(
            block_on_ready(tight_rec.resolve(
                &name("www.sub.example.my."),
                RecordType::A,
                1_700_000_000
            )),
            Err(RecursorError::QueryBudgetExceeded)
        ));
    }

    #[test]
    fn dnssec_secure_insecure_and_bogus_outcomes() {
        let now = 1_700_000_500u32;
        let zone = name("example.my.");
        let owner = name("app.example.my.");
        let rdatas = vec![RData::A(Ipv4Addr::new(198, 51, 100, 42))];

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let dk = Dnskey::new(
            DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP,
            DNSKEY_PROTOCOL_DNSSEC,
            DnssecAlgorithm::ECDSAP256SHA256.to_u8(),
            Box::from(&kp.public_key().as_ref()[1..]),
        );
        let mut rrsig = Rrsig {
            type_covered: RecordType::A,
            algorithm: dk.algorithm,
            labels: 3,
            original_ttl: 300,
            signature_expiration: now + 300,
            signature_inception: now - 300,
            key_tag: compute_key_tag(&dk),
            signer_name: zone.clone(),
            signature: Box::from(&[][..]),
        };
        let input =
            dnsr_dnssec::build_rrsig_signed_data(&rrsig, &owner, RecordClass::IN, &rdatas).unwrap();
        rrsig.signature = Box::from(kp.sign(&rng, &input).unwrap().as_ref());

        let digest = compute_ds_digest(&zone, &dk, DigestType::SHA256).unwrap();
        let mut anchors = TrustAnchorStore::new();
        anchors.add(TrustAnchor::new(
            zone,
            Ds {
                key_tag: compute_key_tag(&dk),
                algorithm: dk.algorithm,
                digest_type: DigestType::SHA256.to_u8(),
                digest: Box::from(digest.as_slice()),
            },
        ));

        // 1. Secure when validly signed under trust anchor.
        let mut secure_sim = base_sim();
        secure_sim.signed_dnskey = Some((dk.clone(), rdatas.clone(), rrsig.clone()));
        let mut cfg = RecursorConfig::new(hints(secure_sim.root_ip));
        cfg.validate_dnssec = true;
        cfg.trust_anchors = anchors.clone();
        let clock = Arc::new(ManualClock::new(0));
        let secure_rec = IterativeRecursor::new(cfg, secure_sim, clock.clone()).unwrap();
        let ok = block_on_ready(secure_rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(ok.validation, ValidationStatus::Secure);

        // 2. Bogus when signature tampered (NEVER downgraded to Insecure, including from cache!).
        let mut bogus_sim = base_sim();
        let bogus_seen = Arc::clone(&bogus_sim.seen);
        bogus_sim.signed_dnskey = Some((dk, rdatas, rrsig));
        bogus_sim.tamper_sig = true;
        let mut bogus_cfg = RecursorConfig::new(hints(bogus_sim.root_ip));
        bogus_cfg.validate_dnssec = true;
        bogus_cfg.trust_anchors = anchors;
        let bogus_rec = IterativeRecursor::new(bogus_cfg, bogus_sim, clock.clone()).unwrap();
        assert!(matches!(
            block_on_ready(bogus_rec.resolve(&owner, RecordType::A, now)),
            Err(RecursorError::BogusDnssec(_))
        ));
        let queries_after_first_bogus = bogus_seen.lock().unwrap().len();
        assert!(matches!(
            block_on_ready(bogus_rec.resolve(&owner, RecordType::A, now)),
            Err(RecursorError::BogusDnssec(
                "cached Bogus validation failure"
            ))
        ));
        assert_eq!(bogus_seen.lock().unwrap().len(), queries_after_first_bogus);

        // 3. Insecure when unsigned and no covering trust anchor.
        let unsigned_sim = base_sim();
        let mut insec_cfg = RecursorConfig::new(hints(unsigned_sim.root_ip));
        insec_cfg.validate_dnssec = true;
        let insec_rec = IterativeRecursor::new(insec_cfg, unsigned_sim, clock).unwrap();
        let insec = block_on_ready(insec_rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(insec.validation, ValidationStatus::Insecure);
    }
}
