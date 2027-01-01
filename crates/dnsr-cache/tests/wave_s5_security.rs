//! Regression tests for Wave S-5 cache security fixes (`CACHE-01`, `CACHE-02`, `CACHE-04`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;
use std::sync::Arc;

use dnsr_cache::{
    CacheClock, CacheConfig, CacheKey, CacheLookup, CacheValidationMeta, CachedValidation,
    DnsCache, ManualClock, NegativeKind, RecordCredibility, RecordSourceKind,
};
use dnsr_proto::{Name, RData, RecordClass, RecordType, ResourceRecord, Ttl};

fn sample_key(qname: &str) -> CacheKey {
    CacheKey::new(
        "default",
        Name::from_presentation(qname).unwrap(),
        RecordType::A,
        RecordClass::IN,
    )
}

fn sample_a(qname: &str, ip: Ipv4Addr, ttl: u32) -> ResourceRecord {
    ResourceRecord::new(
        Name::from_presentation(qname).unwrap(),
        RecordClass::IN,
        Ttl::from_wire(ttl),
        RData::A(ip),
    )
}

#[test]
fn cache_01_and_04_seeded_sharding_and_round_robin_global_eviction() {
    let clock = Arc::new(ManualClock::new(0));
    let cfg = CacheConfig {
        shard_count: 8,
        max_positive_entries: 16,
        max_negative_entries: 16,
        max_failure_entries: 16,
        max_memory_bytes: 0,
        ..CacheConfig::default()
    };
    let cache = DnsCache::new(cfg, clock);
    for i in 0..48 {
        let qname = format!("host-{i}.example.");
        assert!(cache.insert_positive(
            sample_key(&qname),
            vec![sample_a(&qname, Ipv4Addr::new(192, 0, 2, 1), 300)],
            None,
        ));
    }
    let stats = cache.stats();
    assert!(stats.positive.entries <= 16);
    assert!(stats.positive.evictions >= 32);
}

#[test]
fn cache_02_negative_insert_respects_rfc2181_credibility() {
    let clock = Arc::new(ManualClock::new(1_000));
    let dyn_clock = Arc::clone(&clock) as Arc<dyn CacheClock>;
    let cache = DnsCache::new(CacheConfig::default(), dyn_clock);
    let key = sample_key("secure.example.");

    let high = CacheValidationMeta {
        status: CachedValidation::Secure,
        trust_anchor_gen: 1,
        sig_expires_at: None,
        credibility: RecordCredibility::ValidatedAnswer,
        source_kind: RecordSourceKind::Recursive,
    };
    let low = CacheValidationMeta {
        status: CachedValidation::Unvalidated,
        trust_anchor_gen: 0,
        sig_expires_at: None,
        credibility: RecordCredibility::NonAuthoritativeAnswer,
        source_kind: RecordSourceKind::Forwarded,
    };

    // High-credibility positive entry cannot be overwritten by low-credibility negative entry.
    assert!(cache.insert_positive_validated(
        key.clone(),
        vec![sample_a(
            "secure.example.",
            Ipv4Addr::new(198, 51, 100, 1),
            300
        )],
        None,
        high,
    ));
    assert!(!cache.insert_negative_validated(key.clone(), NegativeKind::NxDomain, None, 60, low));
    assert!(matches!(
        cache.lookup(&key, false),
        CacheLookup::Positive(_)
    ));

    // Once expired, negative insert is allowed.
    clock.advance_ms(300_001);
    assert!(cache.insert_negative_validated(key.clone(), NegativeKind::NoData, None, 120, high));
    assert!(matches!(
        cache.lookup(&key, false),
        CacheLookup::Negative(hit) if hit.kind == NegativeKind::NoData
    ));

    // Higher-credibility unexpired negative entry cannot be overwritten by lower-credibility negative.
    assert!(!cache.insert_negative_validated(key.clone(), NegativeKind::NxDomain, None, 60, low));
    assert!(matches!(
        cache.lookup(&key, false),
        CacheLookup::Negative(hit) if hit.kind == NegativeKind::NoData
    ));

    // Equal-or-higher credibility negative entry can replace it.
    assert!(cache.insert_negative_validated(key.clone(), NegativeKind::NxDomain, None, 60, high));
    assert!(matches!(
        cache.lookup(&key, false),
        CacheLookup::Negative(hit) if hit.kind == NegativeKind::NxDomain
    ));
}
