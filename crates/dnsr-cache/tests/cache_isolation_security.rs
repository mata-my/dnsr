//! Security regression tests for DNS cache key isolation, sharding, and memory accounting.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;
use std::sync::Arc;

use dnsr_cache::{CacheClock, CacheConfig, CacheKey, CacheLookup, DnsCache, ManualClock};
use dnsr_proto::{Name, RData, RecordClass, RecordType, ResourceRecord, Ttl, Txt};

fn sample_a(qname: &str, ip: Ipv4Addr) -> ResourceRecord {
    ResourceRecord::new(
        Name::from_presentation(qname).unwrap(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(ip),
    )
}

#[test]
fn cache_03_typed_isolation_separates_cd_do_and_ecs_on_same_partition() {
    let clock = Arc::new(ManualClock::new(0)) as Arc<dyn CacheClock>;
    let cache = DnsCache::new(CacheConfig::default(), clock);
    let qname = Name::from_presentation("dual.example.").unwrap();

    let k_base = CacheKey::new("default", qname.clone(), RecordType::A, RecordClass::IN);
    let k_cd = CacheKey::new("default", qname.clone(), RecordType::A, RecordClass::IN)
        .with_isolation(true, false, None);
    let k_do = CacheKey::new("default", qname.clone(), RecordType::A, RecordClass::IN)
        .with_isolation(false, true, None);
    let k_ecs = CacheKey::new("default", qname.clone(), RecordType::A, RecordClass::IN)
        .with_isolation(false, false, Some(String::from("203.0.113.0/24")));

    assert!(cache.insert_positive(
        k_base.clone(),
        vec![sample_a("dual.example.", Ipv4Addr::new(192, 0, 2, 1))],
        None
    ));
    assert!(cache.insert_positive(
        k_cd.clone(),
        vec![sample_a("dual.example.", Ipv4Addr::new(192, 0, 2, 2))],
        None
    ));
    assert!(cache.insert_positive(
        k_do.clone(),
        vec![sample_a("dual.example.", Ipv4Addr::new(192, 0, 2, 3))],
        None
    ));
    assert!(cache.insert_positive(
        k_ecs.clone(),
        vec![sample_a("dual.example.", Ipv4Addr::new(192, 0, 2, 4))],
        None
    ));

    let ip_of = |key: &CacheKey| -> Ipv4Addr {
        match cache.lookup(key, false) {
            CacheLookup::Positive(hit) => match hit.records[0].rdata {
                RData::A(ip) => ip,
                _ => Ipv4Addr::UNSPECIFIED,
            },
            _ => Ipv4Addr::UNSPECIFIED,
        }
    };
    assert_eq!(ip_of(&k_base), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(ip_of(&k_cd), Ipv4Addr::new(192, 0, 2, 2));
    assert_eq!(ip_of(&k_do), Ipv4Addr::new(192, 0, 2, 3));
    assert_eq!(ip_of(&k_ecs), Ipv4Addr::new(192, 0, 2, 4));
}

#[test]
fn cache_05_large_rdata_memory_accounting_exceeds_2048_bytes() {
    let clock = Arc::new(ManualClock::new(0)) as Arc<dyn CacheClock>;
    let cfg = CacheConfig {
        max_memory_bytes: 4096,
        ..CacheConfig::default()
    };
    let cache = DnsCache::new(cfg, clock);
    let qname = Name::from_presentation("huge.example.").unwrap();
    let key = CacheKey::new("default", qname.clone(), RecordType::TXT, RecordClass::IN);

    // 30 chunks * 200 bytes = 6,000+ bytes (> max_memory_bytes = 4096).
    let mut wire = Vec::with_capacity(30 * 201);
    for _ in 0..30 {
        wire.push(200u8);
        wire.extend(std::iter::repeat_n(b'x', 200));
    }
    let rr = ResourceRecord::new(
        qname,
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::TXT(Txt::from_wire(&wire).unwrap()),
    );
    // Must be rejected because exact accounting exceeds 4096 bytes (previously capped at 2048).
    assert!(!cache.insert_positive(key, vec![rr], None));
}
