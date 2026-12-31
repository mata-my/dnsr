use std::net::Ipv4Addr;
use std::sync::Arc;

use dnsr_proto::{Name, RData, RecordClass, RecordType, ResourceRecord, Serial, Soa, Ttl};

use super::cache::*;
use super::entry::*;
use crate::clock::ManualClock;
use crate::config::CacheConfig;

fn a_rr(name: &str, ip: Ipv4Addr, ttl_secs: u32) -> ResourceRecord {
    ResourceRecord::new(
        Name::from_presentation(name).unwrap(),
        RecordClass::IN,
        Ttl::from_wire(ttl_secs),
        RData::A(ip),
    )
}

fn soa_rr(origin: &str, rr_ttl: u32, minimum: u32) -> ResourceRecord {
    ResourceRecord::new(
        Name::from_presentation(origin).unwrap(),
        RecordClass::IN,
        Ttl::from_wire(rr_ttl),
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

fn key(partition: &str, qname: &str, qtype: RecordType) -> CacheKey {
    CacheKey::new(
        partition,
        Name::from_presentation(qname).unwrap(),
        qtype,
        RecordClass::IN,
    )
}

#[test]
fn positive_ttl_decrement_prefetch_and_expiration() {
    let clock = Arc::new(ManualClock::new(1_000));
    let cache = DnsCache::new(CacheConfig::default(), clock.clone());
    let k = key("default", "www.example.my.", RecordType::A);

    assert!(cache.insert_positive(
        k.clone(),
        vec![
            a_rr("www.example.my.", Ipv4Addr::new(192, 0, 2, 1), 100),
            a_rr("www.example.my.", Ipv4Addr::new(192, 0, 2, 2), 60),
        ],
        None,
    ));

    // Zero TTL and empty records are skipped.
    assert!(!cache.insert_positive(
        key("default", "zero.example.my.", RecordType::A),
        vec![a_rr("zero.example.my.", Ipv4Addr::new(192, 0, 2, 3), 0)],
        None,
    ));
    assert!(!cache.insert_positive(
        key("default", "empty.example.my.", RecordType::A),
        Vec::new(),
        None,
    ));

    // Advance 20s -> remaining TTL is min(100, 60) - 20 = 40s (not prefetch yet).
    clock.advance_secs(20);
    let CacheLookup::Positive(hit) = cache.lookup(&k, false) else {
        panic!("expected positive hit");
    };
    assert_eq!(hit.original_ttl.as_seconds(), 60);
    assert_eq!(hit.remaining_ttl.as_seconds(), 40);
    assert!(hit.records.iter().all(|r| r.ttl.as_seconds() == 40));
    assert!(!hit.is_stale);
    assert!(!hit.prefetch_recommended);

    // Advance 35s more (55s elapsed -> 5s left <= 6s threshold -> prefetch recommended).
    clock.advance_secs(35);
    let CacheLookup::Positive(hit2) = cache.lookup(&k, false) else {
        panic!("expected positive hit near expiry");
    };
    assert_eq!(hit2.remaining_ttl.as_seconds(), 5);
    assert!(hit2.prefetch_recommended);

    // Case-insensitive lookup hits the same entry.
    let k_upper = key("default", "WWW.EXAMPLE.MY.", RecordType::A);
    assert!(matches!(
        cache.lookup(&k_upper, false),
        CacheLookup::Positive(_)
    ));

    // Advance 5s -> exact expiration (60s elapsed -> miss + expiration counter incremented).
    clock.advance_secs(5);
    assert_eq!(cache.lookup(&k, false), CacheLookup::Miss);
    let stats = cache.stats();
    assert_eq!(stats.positive.hits, 3);
    assert_eq!(stats.positive.misses, 1);
    assert_eq!(stats.positive.expirations, 1);
    assert_eq!(stats.positive.entries, 0);
}

#[test]
fn serve_stale_rfc8767_window_and_expiry() {
    let clock = Arc::new(ManualClock::new(0));
    let cfg = CacheConfig {
        max_stale_secs: 120,
        stale_ttl_secs: 15,
        ..CacheConfig::default()
    };
    let cache = DnsCache::new(cfg, clock.clone());
    let k = key("default", "stale.example.my.", RecordType::A);
    assert!(cache.insert_positive(
        k.clone(),
        vec![a_rr(
            "stale.example.my.",
            Ipv4Addr::new(198, 51, 100, 9),
            30
        )],
        None,
    ));

    // 40s elapsed: expired by 10s. allow_stale=false misses without deleting entry.
    clock.advance_secs(40);
    assert_eq!(cache.lookup(&k, false), CacheLookup::Miss);

    // allow_stale=true serves stale with clamped 15s TTL.
    let CacheLookup::Positive(hit) = cache.lookup(&k, true) else {
        panic!("expected stale positive hit");
    };
    assert!(hit.is_stale);
    assert!(hit.prefetch_recommended);
    assert_eq!(hit.remaining_ttl.as_seconds(), 15);
    assert_eq!(hit.records[0].ttl.as_seconds(), 15);

    // Past max_stale_secs (30 + 120 = 150s): misses even with allow_stale=true and prunes.
    clock.advance_secs(111);
    assert_eq!(cache.lookup(&k, true), CacheLookup::Miss);
    let stats = cache.stats();
    assert_eq!(stats.positive.stale_hits, 1);
    assert_eq!(stats.positive.expirations, 1);
    assert_eq!(stats.positive.entries, 0);
}

#[test]
fn negative_cache_rfc2308_caps_ttl_and_isolates_from_positive() {
    let clock = Arc::new(ManualClock::new(0));
    let cache = DnsCache::new(CacheConfig::default(), clock.clone());
    let neg_k = key("default", "missing.example.my.", RecordType::A);
    let pos_k = key("default", "present.example.my.", RecordType::A);

    assert!(cache.insert_positive(
        pos_k.clone(),
        vec![a_rr(
            "present.example.my.",
            Ipv4Addr::new(192, 0, 2, 10),
            600
        )],
        None,
    ));
    // SOA RR TTL is 120s, SOA.minimum is 45s, caller passes 900s -> capped to 45s.
    assert!(cache.insert_negative(
        neg_k.clone(),
        NegativeKind::NxDomain,
        Some(soa_rr("example.my.", 120, 45)),
        900,
    ));

    clock.advance_secs(20);
    let CacheLookup::Negative(nhit) = cache.lookup(&neg_k, false) else {
        panic!("expected negative hit");
    };
    assert_eq!(nhit.kind, NegativeKind::NxDomain);
    assert_eq!(nhit.remaining_ttl.as_seconds(), 25);
    assert_eq!(nhit.soa.unwrap().ttl.as_seconds(), 25);

    // Positive entry stays unaffected.
    assert!(matches!(
        cache.lookup(&pos_k, false),
        CacheLookup::Positive(_)
    ));

    // Advance past 45s negative TTL -> negative expires, positive still fresh.
    clock.advance_secs(25);
    assert_eq!(cache.lookup(&neg_k, false), CacheLookup::Miss);
    assert!(matches!(
        cache.lookup(&pos_k, false),
        CacheLookup::Positive(_)
    ));

    let stats = cache.stats();
    assert_eq!(stats.negative.hits, 1);
    assert_eq!(stats.negative.expirations, 1);
    assert_eq!(stats.positive.entries, 1);
}

#[test]
fn failure_cache_rfc9520_caps_ttl_at_30s_and_expires() {
    let clock = Arc::new(ManualClock::new(0));
    let cfg = CacheConfig {
        max_failure_ttl_secs: 30,
        max_stale_secs: 600,
        ..CacheConfig::default()
    };
    let cache = DnsCache::new(cfg, clock.clone());
    let k = key("default", "flaky.example.my.", RecordType::A);

    // Caller asks for 10 minutes; config caps to 30s.
    assert!(cache.insert_failure(k.clone(), FailureKind::ServFail, 600));
    clock.advance_secs(12);
    let CacheLookup::Failure(fhit) = cache.lookup(&k, true) else {
        panic!("expected failure hit");
    };
    assert_eq!(fhit.kind, FailureKind::ServFail);
    assert_eq!(fhit.remaining_ttl.as_seconds(), 18);

    // Failure entries are never served stale.
    clock.advance_secs(18);
    assert_eq!(cache.lookup(&k, true), CacheLookup::Miss);

    // Even with huge max_failure_ttl_secs, RFC 9520 hard ceiling clamps to 300s.
    let high = CacheConfig {
        max_failure_ttl_secs: 9_999,
        ..CacheConfig::default()
    };
    assert_eq!(high.rfc9520_failure_cap_secs(), 300);
}

#[test]
fn partition_isolation_invalidation_and_lru_caps() {
    let clock = Arc::new(ManualClock::new(0));
    let cfg = CacheConfig {
        max_positive_entries: 2,
        shard_count: 1,
        ..CacheConfig::default()
    };
    let cache = DnsCache::new(cfg, clock);

    let a_k1 = key("profile-a", "h1.example.my.", RecordType::A);
    let b_k1 = key("profile-b", "h1.example.my.", RecordType::A);
    let a_k2 = key("profile-a", "h2.example.my.", RecordType::A);

    assert!(cache.insert_positive(
        a_k1.clone(),
        vec![a_rr("h1.example.my.", Ipv4Addr::new(10, 0, 0, 1), 60)],
        None,
    ));
    // profile-b does not observe profile-a's entry.
    assert_eq!(cache.lookup(&b_k1, false), CacheLookup::Miss);

    assert!(cache.insert_positive(
        b_k1.clone(),
        vec![a_rr("h1.example.my.", Ipv4Addr::new(10, 0, 0, 2), 60)],
        None,
    ));
    // Touch a_k1 so b_k1 becomes LRU.
    assert!(matches!(
        cache.lookup(&a_k1, false),
        CacheLookup::Positive(_)
    ));

    // Inserting a_k2 evicts b_k1 (LRU).
    assert!(cache.insert_positive(
        a_k2.clone(),
        vec![a_rr("h2.example.my.", Ipv4Addr::new(10, 0, 0, 3), 60)],
        None,
    ));
    assert_eq!(cache.lookup(&b_k1, false), CacheLookup::Miss);
    assert!(matches!(
        cache.lookup(&a_k1, false),
        CacheLookup::Positive(_)
    ));
    assert!(matches!(
        cache.lookup(&a_k2, false),
        CacheLookup::Positive(_)
    ));
    assert_eq!(cache.stats().positive.evictions, 1);

    // invalidate_name removes only matching (partition, name).
    cache.invalidate_name(
        "profile-a",
        &Name::from_presentation("H1.EXAMPLE.MY.").unwrap(),
    );
    assert_eq!(cache.lookup(&a_k1, false), CacheLookup::Miss);
    assert!(matches!(
        cache.lookup(&a_k2, false),
        CacheLookup::Positive(_)
    ));

    // invalidate_partition wipes remaining profile-a entries.
    cache.invalidate_partition("profile-a");
    assert_eq!(cache.lookup(&a_k2, false), CacheLookup::Miss);
    assert_eq!(cache.stats().positive.entries, 0);
}

#[test]
fn memory_budget_evicts_lru_across_stores() {
    let clock = Arc::new(ManualClock::new(0));
    let k1 = key("p", "m1.example.my.", RecordType::A);
    let k2 = key("p", "m2.example.my.", RecordType::A);
    let r1 = vec![a_rr("m1.example.my.", Ipv4Addr::new(192, 0, 2, 1), 60)];
    let one_entry_bytes = estimate_positive_bytes(&k1, &r1);

    // Budget holds exactly one entry.
    let cfg = CacheConfig {
        max_memory_bytes: one_entry_bytes,
        shard_count: 1,
        ..CacheConfig::default()
    };
    let cache = DnsCache::new(cfg, clock);
    assert!(cache.insert_positive(k1.clone(), r1, None));
    assert!(cache.insert_positive(
        k2.clone(),
        vec![a_rr("m2.example.my.", Ipv4Addr::new(192, 0, 2, 2), 60)],
        None,
    ));
    assert_eq!(cache.lookup(&k1, false), CacheLookup::Miss);
    assert!(matches!(cache.lookup(&k2, false), CacheLookup::Positive(_)));
    assert_eq!(cache.stats().positive.evictions, 1);
}

#[test]
fn sharded_cache_routes_purges_and_handles_concurrent_access() {
    let clock = Arc::new(ManualClock::new(0));
    let cfg = CacheConfig {
        shard_count: 16,
        ..CacheConfig::default()
    };
    let cache = Arc::new(DnsCache::new(cfg, clock));

    // Insert across both partitions so entries spread over multiple shards.
    for i in 0..64u8 {
        let k_a = key("alpha", &format!("h{i}.example.my."), RecordType::A);
        let k_b = key("beta", &format!("h{i}.example.my."), RecordType::A);
        assert!(cache.insert_positive(
            k_a,
            vec![a_rr(
                &format!("h{i}.example.my."),
                Ipv4Addr::new(10, 0, 0, i),
                300
            )],
            None,
        ));
        assert!(cache.insert_positive(
            k_b,
            vec![a_rr(
                &format!("h{i}.example.my."),
                Ipv4Addr::new(10, 1, 0, i),
                300
            )],
            None,
        ));
    }
    assert_eq!(cache.stats().positive.entries, 128);

    // Concurrent 8-thread reads and writes across shards.
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8u8)
            .map(|tid| {
                let c = Arc::clone(&cache);
                scope.spawn(move || {
                    for i in 0..64u8 {
                        let k_read = key("alpha", &format!("h{i}.example.my."), RecordType::A);
                        assert!(matches!(c.lookup(&k_read, false), CacheLookup::Positive(_)));
                        let k_write =
                            key("gamma", &format!("t{tid}-h{i}.example.my."), RecordType::A);
                        assert!(c.insert_positive(
                            k_write.clone(),
                            vec![a_rr("x.example.my.", Ipv4Addr::new(192, 0, 2, tid), 120)],
                            None,
                        ));
                        assert!(matches!(
                            c.lookup(&k_write, false),
                            CacheLookup::Positive(_)
                        ));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });

    // invalidate_partition removes alpha across every shard while keeping beta.
    cache.invalidate_partition("alpha");
    for i in 0..64u8 {
        assert_eq!(
            cache.lookup(
                &key("alpha", &format!("h{i}.example.my."), RecordType::A),
                false
            ),
            CacheLookup::Miss
        );
        assert!(matches!(
            cache.lookup(
                &key("beta", &format!("h{i}.example.my."), RecordType::A),
                false
            ),
            CacheLookup::Positive(_)
        ));
    }
    cache.clear();
    assert_eq!(cache.stats().positive.entries, 0);
}

#[test]
fn tiny_entry_and_memory_caps_never_disable_or_unlimit_shards() {
    let clock = Arc::new(ManualClock::new(0));

    // Trap 1: max_positive_entries (3) < shard_count (16) -> every shard accepts inserts and
    // aggregate live entries never exceed 3.
    let tiny_entries = DnsCache::new(
        CacheConfig {
            max_positive_entries: 3,
            shard_count: 16,
            ..CacheConfig::default()
        },
        clock.clone(),
    );
    for i in 0..32u8 {
        let k = key("p", &format!("k{i}.example.my."), RecordType::A);
        assert!(tiny_entries.insert_positive(
            k,
            vec![a_rr("x.example.my.", Ipv4Addr::new(10, 0, 0, i), 60)],
            None,
        ));
        assert!(tiny_entries.stats().positive.entries <= 3);
    }
    assert_eq!(tiny_entries.stats().positive.entries, 3);

    // Trap 2: max_memory_bytes (8) < shard_count (16) -> budget stays strictly enforced and
    // never becomes unlimited (`0`).
    let tiny_mem = DnsCache::new(
        CacheConfig {
            max_memory_bytes: 8,
            shard_count: 16,
            ..CacheConfig::default()
        },
        clock,
    );
    for i in 0..32u8 {
        let k = key("m", &format!("k{i}.example.my."), RecordType::A);
        assert!(!tiny_mem.insert_positive(
            k,
            vec![a_rr("x.example.my.", Ipv4Addr::new(10, 0, 0, i), 60)],
            None,
        ));
    }
    assert_eq!(tiny_mem.stats().positive.entries, 0);
}

#[test]
fn positive_sections_strip_opt_account_memory_and_decrement_ttls() {
    let clock = Arc::new(ManualClock::new(0));
    let cfg = CacheConfig {
        max_stale_secs: 60,
        stale_ttl_secs: 7,
        ..CacheConfig::default()
    };
    let cache = DnsCache::new(cfg, clock.clone());
    let k = key("default", "sec.example.", RecordType::A);
    let ans = vec![a_rr("sec.example.", Ipv4Addr::new(192, 0, 2, 10), 40)];
    let auth = vec![ResourceRecord::new(
        Name::from_presentation("example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(120),
        RData::NS(Name::from_presentation("ns1.example.").unwrap()),
    )];
    let add = vec![
        a_rr("ns1.example.", Ipv4Addr::new(192, 0, 2, 53), 120),
        ResourceRecord::new(
            Name::root(),
            RecordClass::IN,
            Ttl::from_wire(0),
            RData::Unknown(dnsr_proto::UnknownRData::from_slice(RecordType::OPT, &[])),
        ),
    ];

    assert!(cache.insert_positive_with_sections(
        k.clone(),
        ans.clone(),
        auth,
        add,
        None,
        CacheValidationMeta {
            status: CachedValidation::Secure,
            trust_anchor_gen: 2,
            sig_expires_at: None,
            credibility: RecordCredibility::ValidatedAnswer,
            source_kind: RecordSourceKind::Recursive,
        },
    ));
    let base_bytes = u64::try_from(estimate_positive_bytes(&k, &ans)).unwrap();
    assert!(cache.stats().positive.estimated_bytes > base_bytes);

    clock.advance_secs(10);
    let CacheLookup::Positive(hit) = cache.lookup(&k, false) else {
        panic!("expected fresh positive hit");
    };
    assert_eq!(hit.records[0].ttl.as_seconds(), 30);
    assert_eq!(hit.authority.len(), 1);
    assert_eq!(hit.authority[0].ttl.as_seconds(), 110);
    assert_eq!(hit.additionals.len(), 1);
    assert_eq!(hit.additionals[0].ttl.as_seconds(), 110);
    assert_eq!(hit.validation.status, CachedValidation::Secure);

    clock.advance_secs(40);
    let CacheLookup::Positive(stale) = cache.lookup(&k, true) else {
        panic!("expected stale positive hit");
    };
    assert!(stale.is_stale);
    assert_eq!(stale.records[0].ttl.as_seconds(), 7);
    assert_eq!(stale.authority.len(), 1);
    assert_eq!(stale.authority[0].ttl.as_seconds(), 70);
    assert_eq!(stale.additionals.len(), 1);
    assert_eq!(stale.additionals[0].ttl.as_seconds(), 70);
}

#[test]
fn mixed_ttl_sections_decrement_individually_and_omit_expired_or_zero_ttl() {
    let clock = Arc::new(ManualClock::new(0));
    let cfg = CacheConfig {
        max_stale_secs: 60,
        stale_ttl_secs: 0,
        ..CacheConfig::default()
    };
    let cache = DnsCache::new(cfg, clock.clone());
    let k = key("default", "mixed.example.", RecordType::A);

    let ans = vec![a_rr("mixed.example.", Ipv4Addr::new(192, 0, 2, 10), 300)];
    let auth = vec![ResourceRecord::new(
        Name::from_presentation("example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::NS(Name::from_presentation("ns1.example.").unwrap()),
    )];
    let add = vec![
        a_rr("ns1.example.", Ipv4Addr::new(192, 0, 2, 53), 30),
        ResourceRecord::new(
            Name::from_presentation("ns1.example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(10),
            RData::AAAA("2001:db8::53".parse().unwrap()),
        ),
        ResourceRecord::new(
            Name::from_presentation("zero.example.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(0),
            RData::TXT(dnsr_proto::Txt::from_wire(&[2, b'o', b'k']).unwrap()),
        ),
    ];

    assert!(cache.insert_positive_with_sections(
        k.clone(),
        ans,
        auth,
        add,
        None,
        CacheValidationMeta::default(),
    ));

    // t = 0s: zero-TTL TXT excluded; remaining records keep individual TTLs.
    let CacheLookup::Positive(h0) = cache.lookup(&k, false) else {
        panic!("expected hit at t=0s");
    };
    assert_eq!(h0.records[0].ttl.as_seconds(), 300);
    assert_eq!(h0.authority.len(), 1);
    assert_eq!(h0.authority[0].ttl.as_seconds(), 60);
    assert_eq!(h0.additionals.len(), 2);
    assert_eq!(h0.additionals[0].ttl.as_seconds(), 30);
    assert_eq!(h0.additionals[1].ttl.as_seconds(), 10);

    // t = 20s: AAAA (10s) omitted; others decremented individually.
    clock.advance_secs(20);
    let CacheLookup::Positive(h20) = cache.lookup(&k, false) else {
        panic!("expected hit at t=20s");
    };
    assert_eq!(h20.records[0].ttl.as_seconds(), 280);
    assert_eq!(h20.authority.len(), 1);
    assert_eq!(h20.authority[0].ttl.as_seconds(), 40);
    assert_eq!(h20.additionals.len(), 1);
    assert_eq!(h20.additionals[0].ttl.as_seconds(), 10);
    assert_eq!(h20.additionals[0].rtype(), RecordType::A);

    // t = 45s: ALL additionals omitted; NS has 15s left; answer has 255s left.
    clock.advance_secs(25);
    let CacheLookup::Positive(h45) = cache.lookup(&k, false) else {
        panic!("expected hit at t=45s");
    };
    assert_eq!(h45.records[0].ttl.as_seconds(), 255);
    assert_eq!(h45.authority.len(), 1);
    assert_eq!(h45.authority[0].ttl.as_seconds(), 15);
    assert!(h45.additionals.is_empty());

    // t = 310s (stale): answer returned stale with TTL=0; expired authority & additionals omitted.
    clock.advance_secs(265);
    let CacheLookup::Positive(stale) = cache.lookup(&k, true) else {
        panic!("expected stale hit at t=310s");
    };
    assert!(stale.is_stale);
    assert_eq!(stale.records[0].ttl.as_seconds(), 0);
    assert!(stale.authority.is_empty());
    assert!(stale.additionals.is_empty());
}

#[test]
fn lookup_positive_shared_matches_owned_lookup_and_respects_expiry_and_case() {
    let clock = Arc::new(ManualClock::new(10_000));
    let cache = DnsCache::new(CacheConfig::default(), clock.clone());
    let name_lower = Name::from_presentation("shared.example.").unwrap();
    let name_mixed = Name::from_presentation("ShArEd.ExAmPlE.").unwrap();
    let ns_rr = ResourceRecord::new(
        Name::from_presentation("example.").unwrap(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::NS(Name::from_presentation("ns1.example.").unwrap()),
    );
    let glue_rr = a_rr("ns1.example.", Ipv4Addr::new(192, 0, 2, 2), 30);
    let key = CacheKey::new("corp", name_lower.clone(), RecordType::A, RecordClass::IN);
    assert!(cache.insert_positive_with_sections(
        key.clone(),
        vec![a_rr("shared.example.", Ipv4Addr::new(192, 0, 2, 9), 300)],
        vec![ns_rr],
        vec![glue_rr],
        None,
        CacheValidationMeta {
            status: CachedValidation::Secure,
            trust_anchor_gen: 2,
            sig_expires_at: None,
            credibility: RecordCredibility::ValidatedAnswer,
            source_kind: RecordSourceKind::Recursive,
        },
    ));

    // Mixed-case lookup matches and preserves original records/sections/elapsed.
    clock.advance_secs(10);
    let shared = cache
        .lookup_positive_shared(
            "corp",
            name_mixed.as_name_ref(),
            RecordType::A,
            RecordClass::IN,
        )
        .unwrap();
    assert_eq!(shared.elapsed_secs, 10);
    assert_eq!(shared.remaining_ttl.as_seconds(), 290);
    assert_eq!(shared.records.len(), 1);
    assert_eq!(shared.authority.len(), 1);
    assert_eq!(shared.additionals.len(), 1);
    assert_eq!(shared.validation.status, CachedValidation::Secure);

    let owned_lookup = cache.lookup(&key, false);
    assert!(matches!(owned_lookup, CacheLookup::Positive(_)));
    let CacheLookup::Positive(owned) = owned_lookup else {
        return;
    };
    assert_eq!(
        owned.records[0].ttl.as_seconds(),
        shared.records[0]
            .ttl
            .as_seconds()
            .saturating_sub(shared.elapsed_secs)
    );
    assert_eq!(owned.remaining_ttl, shared.remaining_ttl);
    assert_eq!(owned.validation, shared.validation);

    // Long partition (> 57 bytes) triggers heap key path cleanly.
    let long_part = "p".repeat(80);
    let long_key = CacheKey::new(
        long_part.as_str(),
        name_lower,
        RecordType::A,
        RecordClass::IN,
    );
    assert!(cache.insert_positive(
        long_key,
        vec![a_rr("shared.example.", Ipv4Addr::new(192, 0, 2, 77), 120)],
        None,
    ));
    assert!(
        cache
            .lookup_positive_shared(
                &long_part,
                name_mixed.as_name_ref(),
                RecordType::A,
                RecordClass::IN
            )
            .is_some()
    );

    // Expired entry returns None from shared lookup.
    clock.advance_secs(400);
    assert!(
        cache
            .lookup_positive_shared(
                "corp",
                name_mixed.as_name_ref(),
                RecordType::A,
                RecordClass::IN
            )
            .is_none()
    );
}

#[test]
fn credibility_anti_downgrade_protects_fresh_higher_rank_entries() {
    let clock = Arc::new(ManualClock::new(1_000));
    let cache = DnsCache::new(CacheConfig::default(), clock.clone());
    let key = CacheKey::new(
        "default",
        Name::from_presentation("cred.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    );

    let auth_rr = vec![a_rr("cred.example.", Ipv4Addr::new(192, 0, 2, 10), 60)];
    let glue_rr = vec![a_rr("cred.example.", Ipv4Addr::new(198, 51, 100, 99), 60)];
    assert!(cache.insert_positive_validated(
        key.clone(),
        auth_rr.clone(),
        None,
        CacheValidationMeta {
            status: CachedValidation::Secure,
            trust_anchor_gen: 1,
            sig_expires_at: None,
            credibility: RecordCredibility::ValidatedAnswer,
            source_kind: RecordSourceKind::Recursive,
        },
    ));

    // Fresh lower-credibility AdditionalGlue write is rejected.
    assert!(!cache.insert_positive_validated(
        key.clone(),
        glue_rr.clone(),
        None,
        CacheValidationMeta {
            status: CachedValidation::Unvalidated,
            trust_anchor_gen: 1,
            sig_expires_at: None,
            credibility: RecordCredibility::AdditionalGlue,
            source_kind: RecordSourceKind::Recursive,
        },
    ));
    let preserved = cache.lookup(&key, false);
    assert!(matches!(
        &preserved,
        CacheLookup::Positive(hit) if hit.records[0].rdata == auth_rr[0].rdata
    ));

    // Once expired, newer data may replace the stale entry.
    clock.advance_secs(61);
    assert!(cache.insert_positive_validated(
        key.clone(),
        glue_rr.clone(),
        None,
        CacheValidationMeta {
            status: CachedValidation::Unvalidated,
            trust_anchor_gen: 1,
            sig_expires_at: None,
            credibility: RecordCredibility::AdditionalGlue,
            source_kind: RecordSourceKind::Recursive,
        },
    ));
    let replaced = cache.lookup(&key, false);
    assert!(matches!(
        &replaced,
        CacheLookup::Positive(hit) if hit.records[0].rdata == glue_rr[0].rdata
    ));
}
