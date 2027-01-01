//! Deterministic iterative DNS resolution engine with RFC 9156 QNAME minimisation and
//! RFC 4035 DNSSEC validation.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use dnsr_cache::{
    CacheClock, CacheKey, CacheLookup, CacheValidationMeta, CachedValidation, DnsCache,
    FailureKind, NegativeKind,
};
use dnsr_dnssec::{
    AuthenticatedDnskeySet, DenialKind, MAX_SIG_VERIFICATIONS_PER_RRSET, NegativeTrustAnchorStore,
    RingCryptoProvider, SignedNsecRrset, TrustAnchor, TrustAnchorStore, ValidationStatus,
    authenticate_dnskey_set, validate_nsec_denial, validate_rrset_with_keys,
};
use dnsr_net::{DnsTransport, ExchangeRequest, TransportError, TransportProtocol};
use dnsr_proto::{
    Dnskey, Ds, HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RData,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Rrsig, Serial,
    WireWriter,
};

use crate::budget::ResolutionBudget;
use crate::config::RecursorConfig;
use crate::error::RecursorError;
use crate::trace::{RecursorHop, RecursorTrace};

const RECURSOR_CACHE_PARTITION: &str = "recursor";
const DEFAULT_DNS_PORT: u16 = 53;
const MAX_REFERRAL_NS_NAMES: usize = 16;
const MAX_REFERRAL_GLUE_IPS: usize = 16;
const MAX_DNSKEY_RECORDS: usize = 32;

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
    budget: ResolutionBudget,
    cname_chain: Vec<Name>,
    cname_validation: Option<ValidationStatus>,
    active_glueless_ns: Vec<Name>,
    now_epoch_secs: u32,
    trace: RecursorTrace,
}

impl QueryCtx {
    fn new(budget: ResolutionBudget, now_epoch_secs: u32) -> Self {
        Self {
            budget,
            cname_chain: Vec::new(),
            cname_validation: None,
            active_glueless_ns: Vec::new(),
            now_epoch_secs,
            trace: RecursorTrace::default(),
        }
    }

    fn remaining_time(
        &self,
        hop_timeout: std::time::Duration,
    ) -> Result<std::time::Duration, RecursorError> {
        self.budget.remaining_time(hop_timeout)
    }

    fn alloc_id(&mut self) -> Result<u16, RecursorError> {
        let mut bytes = [0u8; 2];
        getrandom::fill(&mut bytes).map_err(|_| RecursorError::NoNameservers)?;
        Ok(u16::from_ne_bytes(bytes))
    }

    fn combine_validation(&mut self, next: ValidationStatus) {
        self.cname_validation = Some(match (self.cname_validation, next) {
            (Some(ValidationStatus::Bogus(r)), _) | (_, ValidationStatus::Bogus(r)) => {
                ValidationStatus::Bogus(r)
            }
            (None, status) => status,
            (Some(ValidationStatus::Secure), ValidationStatus::Secure) => ValidationStatus::Secure,
            (Some(ValidationStatus::Insecure), _) | (_, ValidationStatus::Insecure) => {
                ValidationStatus::Insecure
            }
            (Some(ValidationStatus::Indeterminate(r)), _)
            | (_, ValidationStatus::Indeterminate(r)) => ValidationStatus::Indeterminate(r),
            (Some(ValidationStatus::Unvalidated), _) | (_, ValidationStatus::Unvalidated) => {
                ValidationStatus::Unvalidated
            }
        });
    }
}

/// Pure, deterministic iterative DNS resolver generic over [`DnsTransport`].
pub struct IterativeRecursor<T> {
    config: RecursorConfig,
    transport: T,
    cache: DnsCache,
    trust_anchors: RwLock<TrustAnchorStore>,
    nta_store: RwLock<NegativeTrustAnchorStore>,
    trust_anchor_gen: AtomicU64,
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
        let trust_anchor_gen = AtomicU64::new(config.trust_anchors.generation());
        let trust_anchors = RwLock::new(config.trust_anchors.clone());
        let nta_store = RwLock::new(NegativeTrustAnchorStore::new());
        Ok(Self {
            config,
            transport,
            cache,
            trust_anchors,
            nta_store,
            trust_anchor_gen,
        })
    }

    /// Returns the active trust-anchor store generation counter.
    #[must_use]
    pub fn trust_anchor_generation(&self) -> u64 {
        self.trust_anchor_gen.load(Ordering::Acquire)
    }

    /// Replaces the active [`TrustAnchorStore`] and bumps the generation counter so cached
    /// validation state from prior trust configurations is invalidated on lookup.
    pub fn replace_trust_anchors(&self, anchors: TrustAnchorStore) {
        let mut guard = self
            .trust_anchors
            .write()
            .unwrap_or_else(|err| err.into_inner());
        *guard = anchors;
        let _ = self.trust_anchor_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// Adds or replaces an RFC 7646 Negative Trust Anchor covering `zone` until `expires_at_secs`
    /// and bumps the effective trust generation so cached entries are invalidated.
    pub fn add_nta(&self, zone: Name, expires_at_secs: u64, reason: impl Into<String>) {
        let mut guard = self
            .nta_store
            .write()
            .unwrap_or_else(|err| err.into_inner());
        guard.add(zone, expires_at_secs, reason);
        let _ = self.trust_anchor_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// Removes the RFC 7646 Negative Trust Anchor for `zone` and bumps the effective trust
    /// generation when an entry was present.
    pub fn remove_nta(&self, zone: &Name) -> bool {
        let mut guard = self
            .nta_store
            .write()
            .unwrap_or_else(|err| err.into_inner());
        let removed = guard.remove(zone);
        if removed {
            let _ = self.trust_anchor_gen.fetch_add(1, Ordering::AcqRel);
        }
        removed
    }

    /// Prunes expired RFC 7646 Negative Trust Anchors at `now_secs` and bumps the effective trust
    /// generation whenever at least one NTA expires so cached `Insecure` entries are revalidated.
    pub fn prune_expired_ntas(&self, now_secs: u64) -> bool {
        let mut guard = self
            .nta_store
            .write()
            .unwrap_or_else(|err| err.into_inner());
        let pruned = guard.prune_expired(now_secs);
        if pruned {
            let _ = self.trust_anchor_gen.fetch_add(1, Ordering::AcqRel);
        }
        pruned
    }

    fn is_nta_active(&self, qname: &Name, now_secs: u64) -> bool {
        let guard = self.nta_store.read().unwrap_or_else(|err| err.into_inner());
        guard.is_active(qname, now_secs)
    }

    fn snapshot_trust_anchors(&self) -> (TrustAnchorStore, u64) {
        let guard = self
            .trust_anchors
            .read()
            .unwrap_or_else(|err| err.into_inner());
        (guard.clone(), self.trust_anchor_gen.load(Ordering::Acquire))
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
        let budget = ResolutionBudget::with_config(
            self.config.max_queries,
            self.config.max_cname_depth,
            self.config.max_delegation_depth,
            self.config.overall_timeout,
        );
        self.resolve_with_budget(qname, qtype, now_epoch_secs, budget)
            .await
            .map(|(outcome, _)| outcome)
    }

    /// Resolves `qname` / `qtype` under an explicit inherited [`ResolutionBudget`], returning the
    /// remaining budget alongside the outcome.
    pub async fn resolve_with_budget(
        &self,
        qname: &Name,
        qtype: RecordType,
        now_epoch_secs: u32,
        budget: ResolutionBudget,
    ) -> Result<(RecursorOutcome, ResolutionBudget), RecursorError> {
        let mut ctx = QueryCtx::new(budget, now_epoch_secs);
        let outcome = self.resolve_inner(qname.clone(), qtype, &mut ctx).await?;
        Ok((outcome, ctx.budget))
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
            let mut parent_ds: Option<(Name, Vec<Ds>)> = None;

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
                    ctx.budget
                        .consume_delegation_hop()
                        .map_err(|_| RecursorError::DelegationDepthExceeded)?;

                    let mut next_addrs = extract_glue(
                        &new_cut,
                        &ns_names,
                        &additionals,
                        self.config.allow_private_egress,
                    );
                    if next_addrs.is_empty() {
                        next_addrs = self.resolve_glueless_ns(&ns_names, ctx).await?;
                    }
                    // Track authenticated parent-side DS records for child DNSKEY validation.
                    let next_parent_ds = if self.config.validate_dnssec {
                        self.extract_authenticated_delegation_ds(
                            &zone_cut,
                            &new_cut,
                            &ns_addrs,
                            &authorities,
                            parent_ds.as_ref(),
                            ctx,
                        )
                        .await?
                    } else {
                        None
                    };
                    zone_cut = new_cut.clone();
                    minimised_cut = new_cut;
                    ns_addrs = next_addrs;
                    parent_ds = next_parent_ds;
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
                // In strict mode, only NXDOMAIN/FORMERR trigger full-QNAME fallback (never SERVFAIL/REFUSED).
                if is_minimised {
                    if self.config.strict_qname_minimisation
                        && !matches!(rcode, ResponseCode::NXDOMAIN | ResponseCode::FORMERR)
                    {
                        ctx.trace.hops.push(RecursorHop {
                            server,
                            zone_cut: zone_cut.clone(),
                            queried_name: send_name,
                            queried_type: send_type,
                            rcode,
                            minimised: true,
                            outcome: "strict_no_fallback",
                        });
                        return Err(RecursorError::NoNameservers);
                    }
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

                // Strict bailiwick and query-relevance filtering (REC-02).
                let (filtered_answers, filtered_authorities) = filter_bailiwick_and_relevant(
                    &zone_cut,
                    &qname,
                    qtype,
                    rcode,
                    answers,
                    authorities,
                );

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
                        filtered_answers,
                        filtered_authorities,
                        parent_ds.as_ref(),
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
        parent_ds: Option<&(Name, Vec<Ds>)>,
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
            // REC-05: validate every CNAME hop under DNSSEC before chasing its target.
            if self.config.validate_dnssec {
                let _ = self.prune_expired_ntas(u64::from(ctx.now_epoch_secs));
                let (anchors, active_gen) = self.snapshot_trust_anchors();
                let effective_anchors = merge_parent_ds(&anchors, parent_ds);
                let hop_status = if self.is_nta_active(qname, u64::from(ctx.now_epoch_secs)) {
                    ValidationStatus::Insecure
                } else {
                    let (st, _) = self
                        .validate_answer_rrset(
                            qname,
                            RecordType::CNAME,
                            zone_cut,
                            ns_addrs,
                            &answers,
                            &effective_anchors,
                            ctx,
                        )
                        .await?;
                    st
                };
                if let ValidationStatus::Bogus(reason) = hop_status {
                    let meta = CacheValidationMeta {
                        status: to_cached_validation(hop_status),
                        trust_anchor_gen: active_gen,
                        sig_expires_at: None,
                        credibility: dnsr_cache::RecordCredibility::AuthoritativeAnswer,
                        source_kind: dnsr_cache::RecordSourceKind::Recursive,
                    };
                    let _ = self.cache.insert_failure_validated(
                        key,
                        FailureKind::Bogus,
                        self.config.cache_config.max_failure_ttl_secs,
                        meta,
                    );
                    ctx.trace.validation_status = hop_status;
                    return Err(RecursorError::BogusDnssec(reason));
                }
                ctx.combine_validation(hop_status);
            }
            if ctx.cname_chain.iter().any(|n| n == qname)
                || ctx.cname_chain.iter().any(|n| n == &target)
            {
                return Err(RecursorError::CnameLoop);
            }
            ctx.budget
                .consume_cname_hop()
                .map_err(|_| RecursorError::CnameDepthExceeded)?;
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

        let (mut validation, sig_expires_at, ta_gen) = if !self.config.validate_dnssec {
            (ValidationStatus::Unvalidated, None, 0)
        } else {
            let _ = self.prune_expired_ntas(u64::from(ctx.now_epoch_secs));
            let (anchors, active_gen) = self.snapshot_trust_anchors();
            let effective_anchors = merge_parent_ds(&anchors, parent_ds);
            if self.is_nta_active(qname, u64::from(ctx.now_epoch_secs)) {
                (ValidationStatus::Insecure, None, active_gen)
            } else {
                let (status_val, exp) = match status {
                    RecursorStatus::Answer => {
                        self.validate_answer_rrset(
                            qname,
                            qtype,
                            zone_cut,
                            ns_addrs,
                            &answers,
                            &effective_anchors,
                            ctx,
                        )
                        .await?
                    }
                    RecursorStatus::NoData | RecursorStatus::NxDomain => {
                        self.validate_negative_response(
                            status,
                            qname,
                            qtype,
                            zone_cut,
                            ns_addrs,
                            &authorities,
                            &effective_anchors,
                            ctx,
                        )
                        .await?
                    }
                    RecursorStatus::ServFail => {
                        (ValidationStatus::Indeterminate("upstream SERVFAIL"), None)
                    }
                };
                (status_val, exp, active_gen)
            }
        };
        if ctx.cname_validation.is_some() {
            ctx.combine_validation(validation);
            if let Some(combined) = ctx.cname_validation {
                validation = combined;
            }
        }

        let meta = CacheValidationMeta {
            status: to_cached_validation(validation),
            trust_anchor_gen: ta_gen,
            sig_expires_at,
            credibility: if validation == ValidationStatus::Secure {
                dnsr_cache::RecordCredibility::ValidatedAnswer
            } else {
                dnsr_cache::RecordCredibility::AuthoritativeAnswer
            },
            source_kind: dnsr_cache::RecordSourceKind::Recursive,
        };

        if let ValidationStatus::Bogus(reason) = validation {
            let _ = self.cache.insert_failure_validated(
                key,
                FailureKind::Bogus,
                self.config.cache_config.max_failure_ttl_secs,
                meta,
            );
            ctx.trace.validation_status = validation;
            return Err(RecursorError::BogusDnssec(reason));
        }

        match status {
            RecursorStatus::Answer => {
                let ttl_override = sig_expires_at.map(|exp| exp.saturating_sub(ctx.now_epoch_secs));
                let _ =
                    self.cache
                        .insert_positive_validated(key, answers.clone(), ttl_override, meta);
            }
            RecursorStatus::NoData => {
                if let Some(soa) = find_soa(&authorities) {
                    let ttl_secs = sig_expires_at.map_or(soa.ttl.as_seconds(), |exp| {
                        soa.ttl
                            .as_seconds()
                            .min(exp.saturating_sub(ctx.now_epoch_secs))
                    });
                    let _ = self.cache.insert_negative_validated(
                        key,
                        NegativeKind::NoData,
                        Some(soa.clone()),
                        ttl_secs,
                        meta,
                    );
                }
            }
            RecursorStatus::NxDomain => {
                if let Some(soa) = find_soa(&authorities) {
                    let ttl_secs = sig_expires_at.map_or(soa.ttl.as_seconds(), |exp| {
                        soa.ttl
                            .as_seconds()
                            .min(exp.saturating_sub(ctx.now_epoch_secs))
                    });
                    let _ = self.cache.insert_negative_validated(
                        key,
                        NegativeKind::NxDomain,
                        Some(soa.clone()),
                        ttl_secs,
                        meta,
                    );
                }
            }
            RecursorStatus::ServFail => {
                let _ = self.cache.insert_failure_validated(
                    key,
                    FailureKind::ServFail,
                    self.config.cache_config.max_failure_ttl_secs,
                    meta,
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

    #[allow(clippy::too_many_arguments)]
    async fn extract_authenticated_delegation_ds(
        &self,
        parent_cut: &Name,
        child_cut: &Name,
        parent_ns_addrs: &[IpAddr],
        authorities: &[ResourceRecord],
        parent_ds: Option<&(Name, Vec<Ds>)>,
        ctx: &mut QueryCtx,
    ) -> Result<Option<(Name, Vec<Ds>)>, RecursorError> {
        let ds_rdatas: Vec<RData> = authorities
            .iter()
            .filter(|rr| rr.name == *child_cut && rr.rtype() == RecordType::DS)
            .map(|rr| rr.rdata.clone())
            .collect();
        if ds_rdatas.is_empty() {
            return Ok(None);
        }
        let ds_rrsigs: Vec<Rrsig> = authorities
            .iter()
            .filter_map(|rr| {
                if rr.name == *child_cut
                    && let RData::RRSIG(ref sig) = rr.rdata
                    && sig.type_covered == RecordType::DS
                {
                    Some(sig.clone())
                } else {
                    None
                }
            })
            .collect();
        let (anchors, _) = self.snapshot_trust_anchors();
        let effective_anchors = merge_parent_ds(&anchors, parent_ds);
        if !effective_anchors.has_anchor_covering(parent_cut) {
            // Cannot promote unauthenticated DS from an unsigned parent.
            return Ok(None);
        }
        if ds_rrsigs.is_empty() {
            return Ok(None);
        }
        let Some(first_sig) = ds_rrsigs.first() else {
            return Ok(None);
        };
        if first_sig.signer_name != *parent_cut
            || !child_cut
                .as_name_ref()
                .is_subdomain_of(first_sig.signer_name.as_name_ref())
        {
            return Err(RecursorError::BogusDnssec(
                "DS RRSIG signer does not match parent zone cut",
            ));
        }
        let Ok(auth_keys) = self
            .fetch_authenticated_dnskeys(parent_ns_addrs, parent_cut, &effective_anchors, ctx)
            .await?
        else {
            return Err(RecursorError::BogusDnssec(
                "parent DNSKEY authentication failed for DS verification",
            ));
        };
        let verify_cost = estimate_rrsig_cost(ds_rrsigs.len(), auth_keys.keys().len());
        ctx.budget.consume_crypto_verifications(verify_cost)?;
        let provider = RingCryptoProvider;
        match validate_rrset_with_keys(
            child_cut,
            RecordClass::IN,
            RecordType::DS,
            &ds_rdatas,
            &ds_rrsigs,
            &auth_keys,
            ctx.now_epoch_secs,
            &provider,
        ) {
            Ok(_) => {
                let ds_list: Vec<Ds> = ds_rdatas
                    .into_iter()
                    .filter_map(|rd| match rd {
                        RData::DS(ds) => Some(ds),
                        _ => None,
                    })
                    .collect();
                Ok(Some((child_cut.clone(), ds_list)))
            }
            Err(ValidationStatus::Bogus(reason)) => Err(RecursorError::BogusDnssec(reason)),
            Err(_) => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn validate_answer_rrset(
        &self,
        qname: &Name,
        qtype: RecordType,
        zone_cut: &Name,
        ns_addrs: &[IpAddr],
        answers: &[ResourceRecord],
        anchors: &TrustAnchorStore,
        ctx: &mut QueryCtx,
    ) -> Result<(ValidationStatus, Option<u32>), RecursorError> {
        let anchored = anchors.has_anchor_covering(qname);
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
            return if anchored {
                Ok((
                    ValidationStatus::Bogus("missing RRSIG under covering trust anchor"),
                    None,
                ))
            } else {
                Ok((ValidationStatus::Insecure, None))
            };
        }
        if !anchored {
            return Ok((ValidationStatus::Insecure, None));
        }

        // REC-04: verify signer_name matches active zone_cut and covers owner BEFORE fetching DNSKEY.
        let signer_zone = rrsigs
            .first()
            .map_or_else(|| zone_cut.clone(), |sig| sig.signer_name.clone());
        if signer_zone != *zone_cut
            || !qname
                .as_name_ref()
                .is_subdomain_of(signer_zone.as_name_ref())
        {
            return Ok((
                ValidationStatus::Bogus("RRSIG signer does not match active zone cut"),
                None,
            ));
        }
        let auth_keys = match self
            .fetch_authenticated_dnskeys(ns_addrs, &signer_zone, anchors, ctx)
            .await?
        {
            Ok(keys) => keys,
            Err(status_err) => return Ok((status_err, None)),
        };
        let verify_cost = estimate_rrsig_cost(rrsigs.len(), auth_keys.keys().len());
        ctx.budget.consume_crypto_verifications(verify_cost)?;
        let provider = RingCryptoProvider;
        match validate_rrset_with_keys(
            qname,
            RecordClass::IN,
            qtype,
            &rdatas,
            &rrsigs,
            &auth_keys,
            ctx.now_epoch_secs,
            &provider,
        ) {
            Ok(validated) => Ok((ValidationStatus::Secure, Some(validated.expiration()))),
            Err(status_err) => Ok((status_err, None)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn validate_negative_response(
        &self,
        status: RecursorStatus,
        qname: &Name,
        qtype: RecordType,
        zone_cut: &Name,
        ns_addrs: &[IpAddr],
        authorities: &[ResourceRecord],
        anchors: &TrustAnchorStore,
        ctx: &mut QueryCtx,
    ) -> Result<(ValidationStatus, Option<u32>), RecursorError> {
        if !anchors.has_anchor_covering(qname) {
            return Ok((ValidationStatus::Insecure, None));
        }
        let Some(soa_rr) = find_soa(authorities) else {
            return Ok((
                ValidationStatus::Bogus("missing SOA under covering trust anchor"),
                None,
            ));
        };
        let soa_owner = &soa_rr.name;
        let soa_rdatas: Vec<RData> = authorities
            .iter()
            .filter(|rr| rr.name == *soa_owner && rr.rtype() == RecordType::SOA)
            .map(|rr| rr.rdata.clone())
            .collect();
        let soa_rrsigs: Vec<Rrsig> = authorities
            .iter()
            .filter_map(|rr| {
                if rr.name == *soa_owner
                    && let RData::RRSIG(ref sig) = rr.rdata
                    && sig.type_covered == RecordType::SOA
                {
                    Some(sig.clone())
                } else {
                    None
                }
            })
            .collect();
        if soa_rrsigs.is_empty() {
            return Ok((
                ValidationStatus::Bogus("missing RRSIG(SOA) under covering trust anchor"),
                None,
            ));
        }

        let signer_zone = soa_rrsigs
            .first()
            .map_or_else(|| zone_cut.clone(), |sig| sig.signer_name.clone());
        if signer_zone != *zone_cut
            || !soa_owner
                .as_name_ref()
                .is_subdomain_of(signer_zone.as_name_ref())
        {
            return Ok((
                ValidationStatus::Bogus("RRSIG(SOA) signer does not match active zone cut"),
                None,
            ));
        }
        let auth_keys = match self
            .fetch_authenticated_dnskeys(ns_addrs, &signer_zone, anchors, ctx)
            .await?
        {
            Ok(keys) => keys,
            Err(status_err) => return Ok((status_err, None)),
        };
        let soa_verify_cost = estimate_rrsig_cost(soa_rrsigs.len(), auth_keys.keys().len());
        ctx.budget.consume_crypto_verifications(soa_verify_cost)?;
        let provider = RingCryptoProvider;
        let validated_soa = match validate_rrset_with_keys(
            soa_owner,
            RecordClass::IN,
            RecordType::SOA,
            &soa_rdatas,
            &soa_rrsigs,
            &auth_keys,
            ctx.now_epoch_secs,
            &provider,
        ) {
            Ok(v) => v,
            Err(status_err) => return Ok((status_err, None)),
        };
        let min_exp = validated_soa.expiration();

        let mut nsec_owners: Vec<Name> = Vec::new();
        for rr in authorities {
            if rr.rtype() == RecordType::NSEC && !nsec_owners.contains(&rr.name) {
                nsec_owners.push(rr.name.clone());
            }
        }
        if nsec_owners.is_empty() {
            return Ok((
                ValidationStatus::Bogus("missing NSEC proof under covering trust anchor"),
                None,
            ));
        }

        let mut raw_nsec_rrsets: Vec<(Name, Vec<RData>, Vec<Rrsig>)> =
            Vec::with_capacity(nsec_owners.len());
        let mut nsec_verify_cost: u32 = 0;
        for nsec_owner in &nsec_owners {
            let nsec_rdatas: Vec<RData> = authorities
                .iter()
                .filter(|rr| rr.name == *nsec_owner && rr.rtype() == RecordType::NSEC)
                .map(|rr| rr.rdata.clone())
                .collect();
            let nsec_rrsigs: Vec<Rrsig> = authorities
                .iter()
                .filter_map(|rr| {
                    if rr.name == *nsec_owner
                        && let RData::RRSIG(ref sig) = rr.rdata
                        && sig.type_covered == RecordType::NSEC
                    {
                        Some(sig.clone())
                    } else {
                        None
                    }
                })
                .collect();
            nsec_verify_cost = nsec_verify_cost.saturating_add(estimate_rrsig_cost(
                nsec_rrsigs.len(),
                auth_keys.keys().len(),
            ));
            raw_nsec_rrsets.push((nsec_owner.clone(), nsec_rdatas, nsec_rrsigs));
        }
        ctx.budget.consume_crypto_verifications(nsec_verify_cost)?;

        let expected_kind = match status {
            RecursorStatus::NxDomain => DenialKind::NxDomain,
            _ => DenialKind::NoData,
        };
        let signed_items: Vec<SignedNsecRrset<'_>> = raw_nsec_rrsets
            .iter()
            .map(|(owner, rdatas, rrsigs)| SignedNsecRrset {
                owner,
                rdatas,
                rrsigs,
            })
            .collect();
        match validate_nsec_denial(
            qname,
            qtype,
            expected_kind,
            &signed_items,
            &auth_keys,
            ctx.now_epoch_secs,
            &provider,
        ) {
            Ok(proof) => {
                let exp = proof.min_expiration();
                Ok((ValidationStatus::Secure, Some(min_exp.min(exp))))
            }
            Err(status_err) => Ok((status_err, None)),
        }
    }

    async fn fetch_authenticated_dnskeys(
        &self,
        ns_addrs: &[IpAddr],
        zone: &Name,
        anchors: &TrustAnchorStore,
        ctx: &mut QueryCtx,
    ) -> Result<Result<AuthenticatedDnskeySet, ValidationStatus>, RecursorError> {
        let trust_ds: Vec<Ds> = anchors
            .for_zone(zone)
            .into_iter()
            .map(|a| a.ds.clone())
            .collect();
        if trust_ds.is_empty() {
            return Ok(Err(ValidationStatus::Bogus(
                "no trust anchor DS for anchored zone",
            )));
        }
        let (dnskeys, dnskey_rrsigs) = self.fetch_dnskeys(ns_addrs, zone, ctx).await?;
        if dnskey_rrsigs.is_empty() {
            return Ok(Err(ValidationStatus::Bogus(
                "missing RRSIG(DNSKEY) under covering trust anchor",
            )));
        }
        let verify_cost = estimate_rrsig_cost(dnskey_rrsigs.len(), dnskeys.len());
        ctx.budget.consume_crypto_verifications(verify_cost)?;
        let provider = RingCryptoProvider;
        Ok(authenticate_dnskey_set(
            zone,
            &dnskeys,
            &dnskey_rrsigs,
            &trust_ds,
            ctx.now_epoch_secs,
            &provider,
        ))
    }

    async fn fetch_dnskeys(
        &self,
        ns_addrs: &[IpAddr],
        zone: &Name,
        ctx: &mut QueryCtx,
    ) -> Result<(Vec<Dnskey>, Vec<Rrsig>), RecursorError> {
        let (_, wire) = self
            .query_servers(ns_addrs, zone, RecordType::DNSKEY, ctx)
            .await?;
        let view = MessageView::parse(&wire, ResourceLimits::DEFAULT)?;
        let mut keys = Vec::new();
        let mut rrsigs = Vec::new();
        for rr in view.answers() {
            let owned = rr.to_owned_record();
            if owned.name == *zone {
                match owned.rdata {
                    RData::DNSKEY(dk) if keys.len() < MAX_DNSKEY_RECORDS => keys.push(dk),
                    RData::RRSIG(sig)
                        if sig.type_covered == RecordType::DNSKEY
                            && rrsigs.len() < MAX_SIG_VERIFICATIONS_PER_RRSET =>
                    {
                        rrsigs.push(sig);
                    }
                    _ => {}
                }
            }
        }
        Ok((keys, rrsigs))
    }

    async fn resolve_glueless_ns(
        &self,
        ns_names: &[Name],
        ctx: &mut QueryCtx,
    ) -> Result<Vec<IpAddr>, RecursorError> {
        for ns_name in ns_names.iter().take(MAX_REFERRAL_NS_NAMES) {
            // TsuNAME defense: break cyclic glueless delegation chains immediately.
            if ctx.active_glueless_ns.iter().any(|n| n == ns_name) {
                continue;
            }
            ctx.budget.consume_ns_dependency()?;
            ctx.active_glueless_ns.push(ns_name.clone());
            let resolved = self
                .resolve_inner(ns_name.clone(), RecordType::A, ctx)
                .await;
            ctx.active_glueless_ns.pop();
            match resolved {
                Ok(outcome) => {
                    let addrs: Vec<IpAddr> = outcome
                        .records
                        .iter()
                        .filter_map(|rr| match rr.rdata {
                            RData::A(ip) => Some(IpAddr::V4(ip)),
                            RData::AAAA(ip) => Some(IpAddr::V6(ip)),
                            _ => None,
                        })
                        .filter(|ip| {
                            self.config.allow_private_egress || !is_disallowed_egress_ip(*ip)
                        })
                        .take(MAX_REFERRAL_GLUE_IPS)
                        .collect();
                    if !addrs.is_empty() {
                        return Ok(addrs);
                    }
                }
                Err(
                    err @ (RecursorError::BudgetExhausted(_)
                    | RecursorError::QueryBudgetExceeded
                    | RecursorError::Timeout),
                ) => return Err(err),
                Err(_) => {}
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
        let mut last_err: Option<TransportError> = None;
        let mut last_err_resp: Option<(SocketAddr, Vec<u8>)> = None;
        for &ip in ns_addrs {
            if !self.config.allow_private_egress && is_disallowed_egress_ip(ip) {
                continue;
            }
            let hop_timeout = ctx.remaining_time(self.config.timeout)?;
            ctx.budget
                .consume_query()
                .map_err(|_| RecursorError::QueryBudgetExceeded)?;
            ctx.trace.queries_sent = ctx.trace.queries_sent.saturating_add(1);

            let server = SocketAddr::new(ip, DEFAULT_DNS_PORT);
            let wire_qname = if self.config.enable_0x20 {
                randomize_qname_case(qname)?
            } else {
                qname.clone()
            };
            let wire = build_non_recursive_query(
                ctx.alloc_id()?,
                &wire_qname,
                qtype,
                self.config.validate_dnssec,
            )?;
            let req =
                ExchangeRequest::new(wire.clone(), server, hop_timeout, TransportProtocol::Udp);
            match self.transport.exchange(&req).await {
                Ok(resp) => {
                    if let Err(err) = resp.validate_for_request(&req, &ResourceLimits::DEFAULT) {
                        last_err = Some(err);
                        continue;
                    }
                    if self.config.enable_0x20
                        && !questions_match_case_sensitive(&req.query_wire, &resp.wire)
                    {
                        last_err = Some(TransportError::InvalidResponse("0x20 case mismatch"));
                        continue;
                    }
                    let (is_truncated, rcode) =
                        match MessageView::parse(&resp.wire, ResourceLimits::DEFAULT) {
                            Ok(view) => (
                                view.header().flags.is_truncated(),
                                view.header().flags.rcode(),
                            ),
                            Err(err) => {
                                last_err = Some(TransportError::Protocol(err));
                                continue;
                            }
                        };
                    let final_wire = if is_truncated {
                        let tcp_timeout = ctx.remaining_time(self.config.timeout)?;
                        ctx.budget
                            .consume_query()
                            .map_err(|_| RecursorError::QueryBudgetExceeded)?;
                        ctx.trace.queries_sent = ctx.trace.queries_sent.saturating_add(1);
                        let tcp_req =
                            ExchangeRequest::new(wire, server, tcp_timeout, TransportProtocol::Tcp);
                        match self.transport.exchange(&tcp_req).await {
                            Ok(tcp_resp) => {
                                if let Err(err) = tcp_resp
                                    .validate_for_request(&tcp_req, &ResourceLimits::DEFAULT)
                                {
                                    last_err = Some(err);
                                    continue;
                                }
                                if self.config.enable_0x20
                                    && !questions_match_case_sensitive(
                                        &tcp_req.query_wire,
                                        &tcp_resp.wire,
                                    )
                                {
                                    last_err =
                                        Some(TransportError::InvalidResponse("0x20 case mismatch"));
                                    continue;
                                }
                                tcp_resp.wire
                            }
                            Err(err) => {
                                last_err = Some(err);
                                continue;
                            }
                        }
                    } else {
                        resp.wire
                    };
                    let final_rcode = if is_truncated {
                        MessageView::parse(&final_wire, ResourceLimits::DEFAULT)
                            .map_or(rcode, |v| v.header().flags.rcode())
                    } else {
                        rcode
                    };
                    // REC-09: try remaining healthy sibling nameservers on SERVFAIL / REFUSED.
                    if matches!(final_rcode, ResponseCode::SERVFAIL | ResponseCode::REFUSED) {
                        last_err_resp = Some((server, final_wire));
                        continue;
                    }
                    return Ok((server, final_wire));
                }
                Err(err) => last_err = Some(err),
            }
        }
        if let Some(pair) = last_err_resp {
            return Ok(pair);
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
        let _ = self.prune_expired_ntas(u64::from(ctx.now_epoch_secs));
        let current_gen = self.trust_anchor_generation();
        match self.cache.lookup(key, false) {
            CacheLookup::Positive(hit) => {
                let validation = resolve_cached_validation(
                    self.config.validate_dnssec,
                    hit.validation,
                    current_gen,
                    ctx.now_epoch_secs,
                )?;
                ctx.trace.cache_hits = ctx.trace.cache_hits.saturating_add(1);
                ctx.trace.validation_status = validation;
                Some(Ok(RecursorOutcome {
                    status: RecursorStatus::Answer,
                    records: hit.records,
                    authority: Vec::new(),
                    validation,
                    trace: ctx.trace.clone(),
                }))
            }
            CacheLookup::Negative(hit) => {
                let validation = resolve_cached_validation(
                    self.config.validate_dnssec,
                    hit.validation,
                    current_gen,
                    ctx.now_epoch_secs,
                )?;
                ctx.trace.cache_hits = ctx.trace.cache_hits.saturating_add(1);
                ctx.trace.validation_status = validation;
                let status = match hit.kind {
                    NegativeKind::NxDomain => RecursorStatus::NxDomain,
                    NegativeKind::NoData => RecursorStatus::NoData,
                };
                Some(Ok(RecursorOutcome {
                    status,
                    records: Vec::new(),
                    authority: hit.soa.into_iter().collect(),
                    validation,
                    trace: ctx.trace.clone(),
                }))
            }
            CacheLookup::Failure(hit) => {
                if self.config.validate_dnssec && hit.validation.trust_anchor_gen != current_gen {
                    return None;
                }
                if hit.kind == FailureKind::Bogus {
                    if !self.config.validate_dnssec {
                        return None;
                    }
                    ctx.trace.cache_hits = ctx.trace.cache_hits.saturating_add(1);
                    let reason = "cached Bogus validation failure";
                    ctx.trace.validation_status = ValidationStatus::Bogus(reason);
                    return Some(Err(RecursorError::BogusDnssec(reason)));
                }
                let validation = if self.config.validate_dnssec {
                    ValidationStatus::Indeterminate("cached failure response")
                } else {
                    ValidationStatus::Unvalidated
                };
                ctx.trace.cache_hits = ctx.trace.cache_hits.saturating_add(1);
                ctx.trace.validation_status = validation;
                Some(Ok(RecursorOutcome {
                    status: RecursorStatus::ServFail,
                    records: Vec::new(),
                    authority: Vec::new(),
                    validation,
                    trace: ctx.trace.clone(),
                }))
            }
            CacheLookup::Miss => None,
        }
    }
}

const fn to_cached_validation(status: ValidationStatus) -> CachedValidation {
    match status {
        ValidationStatus::Secure => CachedValidation::Secure,
        ValidationStatus::Insecure => CachedValidation::Insecure,
        ValidationStatus::Indeterminate(_) => CachedValidation::Indeterminate,
        ValidationStatus::Unvalidated | ValidationStatus::Bogus(_) => CachedValidation::Unvalidated,
    }
}

fn resolve_cached_validation(
    validate_dnssec: bool,
    meta: CacheValidationMeta,
    current_gen: u64,
    now_epoch_secs: u32,
) -> Option<ValidationStatus> {
    if !validate_dnssec {
        return Some(ValidationStatus::Unvalidated);
    }
    if meta.trust_anchor_gen != current_gen {
        return None;
    }
    if let Some(exp) = meta.sig_expires_at
        && !matches!(
            Serial::new(now_epoch_secs).rfc1982_cmp(Serial::new(exp)),
            Some(std::cmp::Ordering::Less)
        )
    {
        return None;
    }
    match meta.status {
        CachedValidation::Secure => Some(ValidationStatus::Secure),
        CachedValidation::Insecure => Some(ValidationStatus::Insecure),
        CachedValidation::Unvalidated | CachedValidation::Indeterminate => None,
    }
}

fn estimate_rrsig_cost(rrsig_count: usize, dnskey_count: usize) -> u32 {
    let raw = rrsig_count
        .max(1)
        .saturating_mul(dnskey_count.max(1))
        .min(dnsr_dnssec::MAX_SIG_VERIFICATIONS_PER_RRSET);
    u32::try_from(raw).unwrap_or(u32::MAX)
}

fn merge_parent_ds(
    base: &TrustAnchorStore,
    parent_ds: Option<&(Name, Vec<Ds>)>,
) -> TrustAnchorStore {
    let Some((zone, ds_list)) = parent_ds else {
        return base.clone();
    };
    let mut merged = base.clone();
    for ds in ds_list {
        merged.add(TrustAnchor {
            zone: zone.clone(),
            ds: ds.clone(),
        });
    }
    merged
}

/// Returns `true` when `ip` falls inside a loopback, private, link-local, metadata, CGNAT,
/// unspecified, multicast, NAT64, 6to4, Teredo, or reserved egress block (SSRF defense).
#[must_use]
fn is_disallowed_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [o0, o1, o2, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o0 == 100 && (64..=127).contains(&o1)) // CGNAT 100.64.0.0/10
                || (o0 == 192 && o1 == 0 && o2 == 0) // 192.0.0.0/24
                || (o0 == 198 && (18..=19).contains(&o1)) // 198.18.0.0/15
                || o0 >= 240 // 240.0.0.0/4 & 255.255.255.255/32
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_egress_ip(IpAddr::V4(mapped));
            }
            let [s0, s1, s2, s3, s4, s5, _, _] = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || (s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0) // ::/96 compatible
                || (s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0) // NAT64 64:ff9b::/96
                || (s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001) // local NAT64 64:ff9b:1::/48
                || s0 == 0x2002 // 6to4 2002::/16
                || (s0 == 0x2001 && s1 == 0x0000) // Teredo 2001::/32
        }
    }
}

fn randomize_qname_case(name: &Name) -> Result<Name, RecursorError> {
    let mut wire = Vec::with_capacity(name.wire_len());
    let mut rand_buf = [0u8; 32];
    let mut rand_idx = rand_buf.len();
    let mut next_bit = || -> Result<bool, RecursorError> {
        if rand_idx >= rand_buf.len() {
            getrandom::fill(&mut rand_buf).map_err(|_| RecursorError::NoNameservers)?;
            rand_idx = 0;
        }
        let b = rand_buf.get(rand_idx).copied().unwrap_or(0);
        rand_idx = rand_idx.saturating_add(1);
        Ok((b & 1) != 0)
    };
    for label in name.as_name_ref().labels() {
        let raw = label.as_bytes();
        wire.push(u8::try_from(raw.len()).map_err(|_| RecursorError::NoNameservers)?);
        for &ch in raw {
            if ch.is_ascii_alphabetic() {
                if next_bit()? {
                    wire.push(ch.to_ascii_uppercase());
                } else {
                    wire.push(ch.to_ascii_lowercase());
                }
            } else {
                wire.push(ch);
            }
        }
    }
    wire.push(0);
    Name::from_wire_uncompressed(&wire).map_err(|_| RecursorError::NoNameservers)
}

fn questions_match_case_sensitive(req_wire: &[u8], resp_wire: &[u8]) -> bool {
    let (Ok(qv), Ok(rv)) = (
        MessageView::parse(req_wire, ResourceLimits::DEFAULT),
        MessageView::parse(resp_wire, ResourceLimits::DEFAULT),
    ) else {
        return false;
    };
    let (Some(qq), Some(rq)) = (qv.questions().next(), rv.questions().next()) else {
        return false;
    };
    let mut qb = [0u8; dnsr_proto::MAX_NAME_LEN];
    let mut rb = [0u8; dnsr_proto::MAX_NAME_LEN];
    let (Ok(ql), Ok(rl)) = (
        qq.qname().write_uncompressed(&mut qb),
        rq.qname().write_uncompressed(&mut rb),
    ) else {
        return false;
    };
    qb.get(..ql) == rb.get(..rl)
}

/// Filters `answers` and `authorities` to records strictly inside `zone_cut` and relevant to
/// `(qname, qtype)` so out-of-bailiwick poison records are never cached or returned.
fn filter_bailiwick_and_relevant(
    zone_cut: &Name,
    qname: &Name,
    qtype: RecordType,
    rcode: ResponseCode,
    answers: Vec<ResourceRecord>,
    authorities: Vec<ResourceRecord>,
) -> (Vec<ResourceRecord>, Vec<ResourceRecord>) {
    let in_bailiwick = |rr: &ResourceRecord| {
        rr.name
            .as_name_ref()
            .is_subdomain_of(zone_cut.as_name_ref())
    };
    let mut relevant_owners: Vec<Name> = vec![qname.clone()];
    if rcode == ResponseCode::NOERROR && qtype != RecordType::CNAME {
        // Walk any in-bailiwick CNAME chain present in the same answer section.
        while let Some(next_target) = answers.iter().find_map(|rr| {
            if in_bailiwick(rr)
                && relevant_owners.contains(&rr.name)
                && let RData::CNAME(ref target) = rr.rdata
                && !relevant_owners.contains(target)
            {
                Some(target.clone())
            } else {
                None
            }
        }) {
            relevant_owners.push(next_target);
        }
    }
    let filtered_answers = answers
        .into_iter()
        .filter(|rr| {
            if !in_bailiwick(rr) || !relevant_owners.contains(&rr.name) {
                return false;
            }
            match rr.rdata {
                RData::RRSIG(ref sig) => {
                    sig.type_covered == qtype || sig.type_covered == RecordType::CNAME
                }
                _ => rr.rtype() == qtype || rr.rtype() == RecordType::CNAME,
            }
        })
        .collect();
    let filtered_authorities = authorities
        .into_iter()
        .filter(|rr| {
            if !in_bailiwick(rr) {
                return false;
            }
            match rr.rdata {
                RData::RRSIG(ref sig) => matches!(
                    sig.type_covered,
                    RecordType::SOA | RecordType::NSEC | RecordType::NSEC3 | RecordType::NS
                ),
                _ => matches!(
                    rr.rtype(),
                    RecordType::SOA | RecordType::NSEC | RecordType::NSEC3 | RecordType::NS
                ),
            }
        })
        .collect();
    (filtered_answers, filtered_authorities)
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
            if cut.as_ref() == Some(&rr.name)
                && !ns_names.contains(ns)
                && ns_names.len() < MAX_REFERRAL_NS_NAMES
            {
                ns_names.push(ns.clone());
            }
        }
    }
    cut.map(|c| (c, ns_names))
}

fn extract_glue(
    zone_cut: &Name,
    ns_names: &[Name],
    additionals: &[ResourceRecord],
    allow_private_egress: bool,
) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    for rr in additionals {
        if addrs.len() >= MAX_REFERRAL_GLUE_IPS {
            break;
        }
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
        let ip = match rr.rdata {
            RData::A(ip) => IpAddr::V4(ip),
            RData::AAAA(ip) => IpAddr::V6(ip),
            _ => continue,
        };
        if !allow_private_egress && is_disallowed_egress_ip(ip) {
            continue;
        }
        if !addrs.contains(&ip) {
            addrs.push(ip);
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
    use dnsr_proto::{DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Ds, Soa, Ttl};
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
        signed_dnskey: Option<(Dnskey, Rrsig, Vec<RData>, Rrsig)>,
        negative_signed: Option<(Dnskey, Rrsig, ResponseCode, Vec<ResourceRecord>)>,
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
                } else if let Some((ref dk, ref dk_sig, neg_rcode, ref neg_auth)) =
                    self.negative_signed
                {
                    if qtype == RecordType::DNSKEY {
                        build_msg(
                            &req.query_wire,
                            true,
                            ResponseCode::NOERROR,
                            &[
                                ResourceRecord::new(
                                    name("example.my."),
                                    RecordClass::IN,
                                    Ttl::from_wire(300),
                                    RData::DNSKEY(dk.clone()),
                                ),
                                ResourceRecord::new(
                                    name("example.my."),
                                    RecordClass::IN,
                                    Ttl::from_wire(300),
                                    RData::RRSIG(dk_sig.clone()),
                                ),
                            ],
                            &[],
                            &[],
                        )
                    } else {
                        build_msg(&req.query_wire, true, neg_rcode, &[], neg_auth, &[])
                    }
                } else if let Some((ref dk, ref dk_sig, ref ans_rdatas, ref rrsig)) =
                    self.signed_dnskey
                {
                    if qtype == RecordType::DNSKEY {
                        build_msg(
                            &req.query_wire,
                            true,
                            ResponseCode::NOERROR,
                            &[
                                ResourceRecord::new(
                                    name("example.my."),
                                    RecordClass::IN,
                                    Ttl::from_wire(300),
                                    RData::DNSKEY(dk.clone()),
                                ),
                                ResourceRecord::new(
                                    name("example.my."),
                                    RecordClass::IN,
                                    Ttl::from_wire(300),
                                    RData::RRSIG(dk_sig.clone()),
                                ),
                            ],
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
            negative_signed: None,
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
            zone.clone(),
            Ds {
                key_tag: compute_key_tag(&dk),
                algorithm: dk.algorithm,
                digest_type: DigestType::SHA256.to_u8(),
                digest: Box::from(digest.as_slice()),
            },
        ));

        let dk_sig = sign_with_key(
            &rng,
            &kp,
            &dk,
            &zone,
            &zone,
            RecordType::DNSKEY,
            std::slice::from_ref(&RData::DNSKEY(dk.clone())),
            now - 300,
            now + 3600,
        );

        // 1. Secure when validly signed under trust anchor.
        let mut secure_sim = base_sim();
        secure_sim.signed_dnskey =
            Some((dk.clone(), dk_sig.clone(), rdatas.clone(), rrsig.clone()));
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
        bogus_sim.signed_dnskey = Some((dk, dk_sig, rdatas, rrsig));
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

    fn make_signed_fixture(
        now: u32,
        zone: &Name,
        owner: &Name,
        rtype: RecordType,
        rdatas: &[RData],
        sig_exp: u32,
    ) -> (Dnskey, EcdsaKeyPair, Rrsig, TrustAnchorStore) {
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
        let rrsig = sign_with_key(
            &rng,
            &kp,
            &dk,
            zone,
            owner,
            rtype,
            rdatas,
            now - 300,
            sig_exp,
        );
        let digest = compute_ds_digest(zone, &dk, DigestType::SHA256).unwrap();
        let mut anchors = TrustAnchorStore::new();
        anchors.add(TrustAnchor::new(
            zone.clone(),
            Ds {
                key_tag: compute_key_tag(&dk),
                algorithm: dk.algorithm,
                digest_type: DigestType::SHA256.to_u8(),
                digest: Box::from(digest.as_slice()),
            },
        ));
        (dk, kp, rrsig, anchors)
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_with_key(
        rng: &SystemRandom,
        kp: &EcdsaKeyPair,
        dk: &Dnskey,
        zone: &Name,
        owner: &Name,
        rtype: RecordType,
        rdatas: &[RData],
        inception: u32,
        expiration: u32,
    ) -> Rrsig {
        let mut rrsig = Rrsig {
            type_covered: rtype,
            algorithm: dk.algorithm,
            labels: u8::try_from(owner.label_count()).unwrap(),
            original_ttl: 300,
            signature_expiration: expiration,
            signature_inception: inception,
            key_tag: compute_key_tag(dk),
            signer_name: zone.clone(),
            signature: Box::from(&[][..]),
        };
        let input =
            dnsr_dnssec::build_rrsig_signed_data(&rrsig, owner, RecordClass::IN, rdatas).unwrap();
        rrsig.signature = Box::from(kp.sign(rng, &input).unwrap().as_ref());
        rrsig
    }

    #[test]
    fn secure_repeated_and_concurrent_lookups_preserve_secure_status() {
        let now = 1_700_000_500u32;
        let zone = name("example.my.");
        let owner = name("app.example.my.");
        let rdatas = vec![RData::A(Ipv4Addr::new(198, 51, 100, 42))];
        let (dk, kp, rrsig, anchors) =
            make_signed_fixture(now, &zone, &owner, RecordType::A, &rdatas, now + 300);
        let dk_sig = sign_with_key(
            &SystemRandom::new(),
            &kp,
            &dk,
            &zone,
            &zone,
            RecordType::DNSKEY,
            std::slice::from_ref(&RData::DNSKEY(dk.clone())),
            now - 300,
            now + 3600,
        );

        let mut sim = base_sim();
        let seen = Arc::clone(&sim.seen);
        sim.signed_dnskey = Some((dk, dk_sig, rdatas, rrsig));
        let mut cfg = RecursorConfig::new(hints(sim.root_ip));
        cfg.validate_dnssec = true;
        cfg.trust_anchors = anchors;
        let rec =
            Arc::new(IterativeRecursor::new(cfg, sim, Arc::new(ManualClock::new(0))).unwrap());

        // 1. Sequential repeated lookup preserves Secure and hits cache.
        let first = block_on_ready(rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(first.validation, ValidationStatus::Secure);
        assert_eq!(first.trace.cache_hits, 0);
        let queries_after_first = seen.lock().unwrap().len();

        let second = block_on_ready(rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(second.validation, ValidationStatus::Secure);
        assert_eq!(second.trace.validation_status, ValidationStatus::Secure);
        assert_eq!(second.trace.cache_hits, 1);
        assert_eq!(seen.lock().unwrap().len(), queries_after_first);

        // 2. Concurrent lookups across 8 threads all return Secure.
        let barrier = Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let r = Arc::clone(&rec);
                    let b = Arc::clone(&barrier);
                    let q = owner.clone();
                    scope.spawn(move || {
                        b.wait();
                        let out = block_on_ready(r.resolve(&q, RecordType::A, now)).unwrap();
                        assert_eq!(out.validation, ValidationStatus::Secure);
                        assert_eq!(out.trace.cache_hits, 1);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        });
    }

    #[test]
    fn expired_sig_and_trust_anchor_rotation_invalidate_cached_validation() {
        let now = 1_700_000_500u32;
        let zone = name("example.my.");
        let owner = name("app.example.my.");
        let rdatas = vec![RData::A(Ipv4Addr::new(198, 51, 100, 42))];
        let (dk, kp, rrsig, anchors) =
            make_signed_fixture(now, &zone, &owner, RecordType::A, &rdatas, now + 120);
        let dk_sig = sign_with_key(
            &SystemRandom::new(),
            &kp,
            &dk,
            &zone,
            &zone,
            RecordType::DNSKEY,
            std::slice::from_ref(&RData::DNSKEY(dk.clone())),
            now - 300,
            now + 3600,
        );

        // 1. Advancing now_epoch_secs past sig_expires_at forces revalidation (even before cache TTL expires).
        let mut sim = base_sim();
        let seen = Arc::clone(&sim.seen);
        sim.signed_dnskey = Some((dk.clone(), dk_sig.clone(), rdatas.clone(), rrsig.clone()));
        let mut cfg = RecursorConfig::new(hints(sim.root_ip));
        cfg.validate_dnssec = true;
        cfg.trust_anchors = anchors.clone();
        let rec = IterativeRecursor::new(cfg, sim, Arc::new(ManualClock::new(0))).unwrap();

        let ok = block_on_ready(rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(ok.validation, ValidationStatus::Secure);
        let queries_after_ok = seen.lock().unwrap().len();

        // Exact expiration boundary (now == sig_expires_at) triggers a cache miss and revalidation.
        let boundary_res = block_on_ready(rec.resolve(&owner, RecordType::A, now + 120)).unwrap();
        assert_eq!(boundary_res.validation, ValidationStatus::Secure);
        assert_eq!(boundary_res.trace.cache_hits, 0);
        let queries_after_boundary = seen.lock().unwrap().len();
        assert!(queries_after_boundary > queries_after_ok);

        // Past expiration boundary (now > sig_expires_at) revalidates and fails closed as Bogus.
        let expired_res = block_on_ready(rec.resolve(&owner, RecordType::A, now + 121));
        assert!(matches!(expired_res, Err(RecursorError::BogusDnssec(_))));
        assert!(seen.lock().unwrap().len() > queries_after_boundary);

        // 2. Trust anchor replacement invalidates cached Secure entry immediately.
        let mut rot_sim = base_sim();
        let rot_seen = Arc::clone(&rot_sim.seen);
        rot_sim.signed_dnskey = Some((dk, dk_sig, rdatas.clone(), rrsig));
        let mut rot_cfg = RecursorConfig::new(hints(rot_sim.root_ip));
        rot_cfg.validate_dnssec = true;
        rot_cfg.trust_anchors = anchors;
        let rot_rec =
            IterativeRecursor::new(rot_cfg, rot_sim, Arc::new(ManualClock::new(0))).unwrap();

        let initial_gen = rot_rec.trust_anchor_generation();
        let first = block_on_ready(rot_rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(first.validation, ValidationStatus::Secure);
        let queries_before_rotate = rot_seen.lock().unwrap().len();

        let (_other_dk, _other_kp, _other_sig, other_anchors) =
            make_signed_fixture(now, &zone, &owner, RecordType::A, &rdatas, now + 300);
        rot_rec.replace_trust_anchors(other_anchors);
        assert!(rot_rec.trust_anchor_generation() > initial_gen);

        let after_rotate = block_on_ready(rot_rec.resolve(&owner, RecordType::A, now));
        assert!(matches!(after_rotate, Err(RecursorError::BogusDnssec(_))));
        assert!(rot_seen.lock().unwrap().len() > queries_before_rotate);
    }

    #[test]
    fn insecure_unvalidated_and_signed_negative_cache_preserve_metadata() {
        let now = 1_700_000_500u32;
        let zone = name("example.my.");
        let owner = name("app.example.my.");

        // 1. Insecure answer stays Insecure on cache hit.
        let insec_sim = base_sim();
        let insec_seen = Arc::clone(&insec_sim.seen);
        let mut insec_cfg = RecursorConfig::new(hints(insec_sim.root_ip));
        insec_cfg.validate_dnssec = true;
        let insec_rec =
            IterativeRecursor::new(insec_cfg, insec_sim, Arc::new(ManualClock::new(0))).unwrap();
        let i1 = block_on_ready(insec_rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(i1.validation, ValidationStatus::Insecure);
        let i_q = insec_seen.lock().unwrap().len();
        let i2 = block_on_ready(insec_rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(i2.validation, ValidationStatus::Insecure);
        assert_eq!(i2.trace.cache_hits, 1);
        assert_eq!(insec_seen.lock().unwrap().len(), i_q);

        // 2. Validation disabled returns explicit Unvalidated on both miss and hit.
        let off_sim = base_sim();
        let off_seen = Arc::clone(&off_sim.seen);
        let mut off_cfg = RecursorConfig::new(hints(off_sim.root_ip));
        off_cfg.validate_dnssec = false;
        let off_rec =
            IterativeRecursor::new(off_cfg, off_sim, Arc::new(ManualClock::new(0))).unwrap();
        let u1 = block_on_ready(off_rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(u1.validation, ValidationStatus::Unvalidated);
        let u_q = off_seen.lock().unwrap().len();
        let u2 = block_on_ready(off_rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(u2.validation, ValidationStatus::Unvalidated);
        assert_eq!(u2.trace.cache_hits, 1);
        assert_eq!(off_seen.lock().unwrap().len(), u_q);

        // 3. Signed negative NXDOMAIN & NODATA responses preserve Secure across cache hits.
        let soa = soa_rr("example.my.");
        let nsec_rdata = RData::NSEC(dnsr_proto::Nsec {
            next_domain_name: name("zzz.example.my."),
            type_bitmaps: dnsr_proto::TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(),
        });
        let (dk, kp, soa_sig, anchors) = make_signed_fixture(
            now,
            &zone,
            &zone,
            RecordType::SOA,
            std::slice::from_ref(&soa.rdata),
            now + 200,
        );
        let rng = SystemRandom::new();
        let nsec_sig = sign_with_key(
            &rng,
            &kp,
            &dk,
            &zone,
            &zone,
            RecordType::NSEC,
            std::slice::from_ref(&nsec_rdata),
            now - 300,
            now + 200,
        );
        let neg_auth = vec![
            soa,
            ResourceRecord::new(
                zone.clone(),
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::RRSIG(soa_sig),
            ),
            ResourceRecord::new(
                zone.clone(),
                RecordClass::IN,
                Ttl::from_wire(60),
                nsec_rdata,
            ),
            ResourceRecord::new(
                zone.clone(),
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::RRSIG(nsec_sig),
            ),
        ];

        for rcode in [ResponseCode::NXDOMAIN, ResponseCode::NOERROR] {
            let auth_for_case = if rcode == ResponseCode::NXDOMAIN {
                neg_auth.clone()
            } else {
                // For NoData of app.example.my. (qtype A), supply an owner NSEC omitting A & CNAME
                // (bitmap contains only AAAA = type 28 -> window 0, len 4, byte 3 = 0x08).
                let nodata_nsec = RData::NSEC(dnsr_proto::Nsec {
                    next_domain_name: name("zzz.example.my."),
                    type_bitmaps: dnsr_proto::TypeBitmap::from_wire_nsec(&[0, 4, 0, 0, 0, 0x08])
                        .unwrap(),
                });
                let nodata_sig = sign_with_key(
                    &rng,
                    &kp,
                    &dk,
                    &name("example.my."),
                    &owner,
                    RecordType::NSEC,
                    std::slice::from_ref(&nodata_nsec),
                    now - 300,
                    now + 200,
                );
                vec![
                    neg_auth[0].clone(),
                    neg_auth[1].clone(),
                    ResourceRecord::new(
                        owner.clone(),
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        nodata_nsec,
                    ),
                    ResourceRecord::new(
                        owner.clone(),
                        RecordClass::IN,
                        Ttl::from_wire(60),
                        RData::RRSIG(nodata_sig),
                    ),
                ]
            };
            let dk_sig = sign_with_key(
                &SystemRandom::new(),
                &kp,
                &dk,
                &zone,
                &zone,
                RecordType::DNSKEY,
                std::slice::from_ref(&RData::DNSKEY(dk.clone())),
                now - 300,
                now + 3600,
            );
            let mut neg_sim = base_sim();
            let neg_seen = Arc::clone(&neg_sim.seen);
            neg_sim.negative_signed = Some((dk.clone(), dk_sig, rcode, auth_for_case));
            let mut neg_cfg = RecursorConfig::new(hints(neg_sim.root_ip));
            neg_cfg.validate_dnssec = true;
            neg_cfg.trust_anchors = anchors.clone();
            let neg_rec =
                IterativeRecursor::new(neg_cfg, neg_sim, Arc::new(ManualClock::new(0))).unwrap();

            let expected_status = if rcode == ResponseCode::NXDOMAIN {
                RecursorStatus::NxDomain
            } else {
                RecursorStatus::NoData
            };
            let n1 = block_on_ready(neg_rec.resolve(&owner, RecordType::A, now)).unwrap();
            assert_eq!(n1.status, expected_status);
            assert_eq!(n1.validation, ValidationStatus::Secure);
            let n_q = neg_seen.lock().unwrap().len();

            let n2 = block_on_ready(neg_rec.resolve(&owner, RecordType::A, now)).unwrap();
            assert_eq!(n2.status, expected_status);
            assert_eq!(n2.validation, ValidationStatus::Secure);
            assert_eq!(n2.trace.validation_status, ValidationStatus::Secure);
            assert_eq!(n2.trace.cache_hits, 1);
            assert_eq!(neg_seen.lock().unwrap().len(), n_q);
        }
    }

    #[test]
    fn udp_truncation_falls_back_to_tcp_and_overall_timeout_terminates() {
        // 1. TC=1 UDP response retries over TCP to the same server and returns the full answer.
        #[derive(Clone)]
        struct TruncatingTransport {
            seen_protos: Arc<Mutex<Vec<TransportProtocol>>>,
            delay: std::time::Duration,
        }

        impl DnsTransport for TruncatingTransport {
            fn exchange<'a>(
                &'a self,
                req: &'a ExchangeRequest,
            ) -> impl Future<Output = Result<ExchangeResponse, dnsr_net::TransportError>> + Send + 'a
            {
                if !self.delay.is_zero() {
                    std::thread::sleep(self.delay);
                }
                self.seen_protos.lock().unwrap().push(req.protocol);
                let qv = MessageView::parse(&req.query_wire, ResourceLimits::DEFAULT).unwrap();
                let q = qv.questions().next().unwrap().to_owned_question();
                let mut flags =
                    HeaderFlags::response_from(qv.header().flags, ResponseCode::NOERROR);
                flags.set_authoritative(true);
                flags.set_truncated(req.protocol == TransportProtocol::Udp);
                let mut buf = vec![0u8; 512];
                let mut b = MessageBuilder::new(
                    WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                    qv.header().id,
                    flags,
                    true,
                )
                .unwrap();
                b.push_question(&q).unwrap();
                if req.protocol == TransportProtocol::Tcp {
                    assert!(
                        b.try_push_answer(&a_rr(
                            &q.qname.to_string(),
                            Ipv4Addr::new(203, 0, 113, 7),
                            120
                        ))
                        .unwrap()
                    );
                }
                let len = b.finish().unwrap();
                buf.truncate(len);
                std::future::ready(Ok(ExchangeResponse {
                    wire: buf,
                    protocol: req.protocol,
                    elapsed: std::time::Duration::ZERO,
                }))
            }
        }

        let protos = Arc::new(Mutex::new(Vec::new()));
        let t = TruncatingTransport {
            seen_protos: Arc::clone(&protos),
            delay: std::time::Duration::ZERO,
        };
        let mut cfg = RecursorConfig::new(hints("192.0.2.1".parse().unwrap()));
        cfg.qname_minimisation = false;
        let rec = IterativeRecursor::new(cfg, t, Arc::new(ManualClock::new(0))).unwrap();
        let out =
            block_on_ready(rec.resolve(&name("app.example.my."), RecordType::A, 1_700_000_000))
                .unwrap();
        assert_eq!(out.status, RecursorStatus::Answer);
        assert_eq!(
            out.records[0].rdata,
            RData::A(Ipv4Addr::new(203, 0, 113, 7))
        );
        assert_eq!(
            *protos.lock().unwrap(),
            vec![TransportProtocol::Udp, TransportProtocol::Tcp]
        );

        // 2. Overall deadline terminates slow multi-hop resolution before max_queries exhausts.
        let slow_seen = Arc::new(Mutex::new(Vec::new()));
        let slow_t = TruncatingTransport {
            seen_protos: Arc::clone(&slow_seen),
            delay: std::time::Duration::from_millis(25),
        };
        let mut slow_cfg = RecursorConfig::new(hints("192.0.2.1".parse().unwrap()));
        slow_cfg.qname_minimisation = true;
        slow_cfg.max_queries = 100;
        slow_cfg.overall_timeout = std::time::Duration::from_millis(10);
        let slow_rec =
            IterativeRecursor::new(slow_cfg, slow_t, Arc::new(ManualClock::new(0))).unwrap();
        let err = block_on_ready(slow_rec.resolve(
            &name("www.sub.example.my."),
            RecordType::A,
            1_700_000_000,
        ));
        assert!(matches!(err, Err(RecursorError::Timeout)));
        assert!(slow_seen.lock().unwrap().len() < 100);
    }

    #[test]
    fn nta_expiry_invalidates_cached_insecure_and_revalidates() {
        let now = 1_700_000_500u32;
        let zone = name("example.my.");
        let owner = name("app.example.my.");
        let rdatas = vec![RData::A(Ipv4Addr::new(198, 51, 100, 42))];
        let (dk, kp, rrsig, anchors) =
            make_signed_fixture(now, &zone, &owner, RecordType::A, &rdatas, now + 600);
        let dk_sig = sign_with_key(
            &SystemRandom::new(),
            &kp,
            &dk,
            &zone,
            &zone,
            RecordType::DNSKEY,
            std::slice::from_ref(&RData::DNSKEY(dk.clone())),
            now - 300,
            now + 3600,
        );

        let mut sim = base_sim();
        let seen = Arc::clone(&sim.seen);
        sim.signed_dnskey = Some((dk, dk_sig, rdatas, rrsig));
        let mut cfg = RecursorConfig::new(hints(sim.root_ip));
        cfg.validate_dnssec = true;
        cfg.trust_anchors = anchors;
        let rec = IterativeRecursor::new(cfg, sim, Arc::new(ManualClock::new(0))).unwrap();

        // Install an NTA expiring at now + 100; resolution returns Insecure and caches it.
        rec.add_nta(zone, u64::from(now + 100), "operator override");
        let r1 = block_on_ready(rec.resolve(&owner, RecordType::A, now)).unwrap();
        assert_eq!(r1.validation, ValidationStatus::Insecure);
        let q1 = seen.lock().unwrap().len();

        // Before expiry, cache hit still returns Insecure.
        let r2 = block_on_ready(rec.resolve(&owner, RecordType::A, now + 50)).unwrap();
        assert_eq!(r2.validation, ValidationStatus::Insecure);
        assert_eq!(r2.trace.cache_hits, 1);
        assert_eq!(seen.lock().unwrap().len(), q1);

        // At/past expiry, NTA prune bumps trust generation -> immediate revalidation -> Secure.
        let r3 = block_on_ready(rec.resolve(&owner, RecordType::A, now + 100)).unwrap();
        assert_eq!(r3.validation, ValidationStatus::Secure);
        assert_eq!(r3.trace.cache_hits, 0);
        assert!(seen.lock().unwrap().len() > q1);
    }

    #[test]
    fn forged_non_covering_signed_nsec_on_nxdomain_is_bogus() {
        let now = 1_700_000_500u32;
        let zone = name("example.my.");
        let owner = name("app.example.my.");
        let soa = soa_rr("example.my.");
        // Validly signed NSEC covering c.example.my. -> zzz.example.my. (does NOT cover app. or *.example.my.).
        let forged_owner = name("c.example.my.");
        let forged_nsec = RData::NSEC(dnsr_proto::Nsec {
            next_domain_name: name("zzz.example.my."),
            type_bitmaps: dnsr_proto::TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(),
        });
        let (dk, kp, soa_sig, anchors) = make_signed_fixture(
            now,
            &zone,
            &zone,
            RecordType::SOA,
            std::slice::from_ref(&soa.rdata),
            now + 200,
        );
        let rng = SystemRandom::new();
        let nsec_sig = sign_with_key(
            &rng,
            &kp,
            &dk,
            &zone,
            &forged_owner,
            RecordType::NSEC,
            std::slice::from_ref(&forged_nsec),
            now - 300,
            now + 200,
        );
        let auth = vec![
            soa,
            ResourceRecord::new(
                zone.clone(),
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::RRSIG(soa_sig),
            ),
            ResourceRecord::new(
                forged_owner.clone(),
                RecordClass::IN,
                Ttl::from_wire(60),
                forged_nsec,
            ),
            ResourceRecord::new(
                forged_owner,
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::RRSIG(nsec_sig),
            ),
        ];

        let dk_sig = sign_with_key(
            &rng,
            &kp,
            &dk,
            &zone,
            &zone,
            RecordType::DNSKEY,
            std::slice::from_ref(&RData::DNSKEY(dk.clone())),
            now - 300,
            now + 3600,
        );
        let mut sim = base_sim();
        sim.negative_signed = Some((dk, dk_sig, ResponseCode::NXDOMAIN, auth));
        let mut cfg = RecursorConfig::new(hints(sim.root_ip));
        cfg.validate_dnssec = true;
        cfg.trust_anchors = anchors;
        let rec = IterativeRecursor::new(cfg, sim, Arc::new(ManualClock::new(0))).unwrap();

        let res = block_on_ready(rec.resolve(&owner, RecordType::A, now));
        assert!(matches!(res, Err(RecursorError::BogusDnssec(_))));
    }

    #[test]
    fn inherited_resolution_budget_stops_glueless_ns_amplification() {
        let mut sim = base_sim();
        sim.glueless = true;
        let cfg = RecursorConfig::new(hints(sim.root_ip));
        let rec = IterativeRecursor::new(cfg, sim, Arc::new(ManualClock::new(0))).unwrap();

        // Glueless referral forces recursive sub-resolution of ns1.glue.org.,
        // which MUST deduct from the parent's shared ResolutionBudget.
        let mut budget = ResolutionBudget::new(10, std::time::Duration::from_secs(5));
        budget.remaining_ns_dependencies = 0;
        let res = block_on_ready(rec.resolve_with_budget(
            &name("www.sub.example.my."),
            RecordType::A,
            1_700_000_000,
            budget,
        ));
        assert!(matches!(
            res,
            Err(RecursorError::BudgetExhausted("ns_dependencies"))
        ));

        // With ample budget, child NS resolution decrements remaining_queries & remaining_ns_dependencies.
        let ok_budget = ResolutionBudget::new(20, std::time::Duration::from_secs(5));
        let (outcome, left) = block_on_ready(rec.resolve_with_budget(
            &name("www.sub.example.my."),
            RecordType::A,
            1_700_000_000,
            ok_budget,
        ))
        .unwrap();
        assert_eq!(outcome.status, RecursorStatus::Answer);
        assert!(left.remaining_ns_dependencies < 16);
        assert!(left.remaining_queries < 20);
        assert_eq!(
            left.remaining_queries + u32::try_from(outcome.trace.queries_sent).unwrap_or(0),
            20
        );
    }
}
