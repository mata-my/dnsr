//! Security regression tests for DNS rebinding protection and protective policy enforcement.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr};

use dnsr_policy::{
    DomainMatch, PolicyAction, PolicyError, PolicyQuery, PolicyResponseContext, PolicyRule,
    PolicySnapshot, RpzLimits, is_private_or_reserved_ip, parse_rpz,
};
use dnsr_proto::{Name, RData, RecordClass, RecordType, ResourceRecord, Ttl};

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

#[test]
fn pol_01_blocks_extended_special_use_and_transition_ranges() {
    for raw in [
        "192.0.0.1",
        "198.18.0.1",
        "198.19.255.254",
        "240.0.0.1",
        "255.255.255.255",
        "::1.2.3.4",
        "::192.0.2.1",
        "64:ff9b::192.0.2.1",
        "64:ff9b:1::1",
        "2001::1",
        "2002:c000:0201::1",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_private_or_reserved_ip(ip), "expected blocked: {raw}");
    }

    for raw in [
        "1.1.1.1",
        "8.8.8.8",
        "192.0.1.1",
        "198.20.0.1",
        "2001:db8::1",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(!is_private_or_reserved_ip(ip), "expected allowed: {raw}");
    }
}

#[test]
fn pol_02_cname_domain_matching_defaults_enabled_and_can_toggle() {
    let rules = vec![PolicyRule {
        id: String::from("block-tracker"),
        priority: 10,
        is_exception: false,
        domain: Some(DomainMatch::Suffix(name("tracker.example."))),
        client_cidr: None,
        qtype: None,
        response_trigger: None,
        action: PolicyAction::NxDomain,
        ede: None,
        tags: Vec::new(),
    }];
    let snap = PolicySnapshot::compile(1, rules);
    assert!(snap.has_cname_domain_matching());
    // Explicit response trigger list remains empty so plain A warm-cache hits stay on fast path.
    assert!(!snap.has_response_rules());

    let qname = name("www.good.example.");
    let answers = vec![
        ResourceRecord::new(
            qname.clone(),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::CNAME(name("alias.tracker.example.")),
        ),
        ResourceRecord::new(
            name("alias.tracker.example."),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(198, 51, 100, 1)),
        ),
    ];
    let ctx = PolicyResponseContext {
        client_ip: "192.0.2.5".parse().unwrap(),
        qname: &qname,
        qtype: RecordType::A,
        answers: &answers,
        authorities: &[],
        additionals: &[],
    };

    let blocked = snap
        .evaluate_response(&ctx)
        .expect("CNAME cloak must block by default");
    assert_eq!(blocked.action, PolicyAction::NxDomain);

    let disabled = snap.with_cname_domain_matching(false);
    assert!(!disabled.has_cname_domain_matching());
    assert!(disabled.evaluate_response(&ctx).is_none());
}

#[test]
fn pol_03_rpz_wildcard_does_not_match_apex() {
    let origin = name("rpz.local.");
    let zone = "\
$TTL 60
@ IN SOA ns1.local. hm.local. 1 60 15 3600 60
@ IN NS ns1.local.
example.com IN CNAME .
*.example.com IN CNAME rpz-passthru.
";
    let snap = parse_rpz(zone, &origin, 1, RpzLimits::DEFAULT).unwrap();
    let client: IpAddr = "192.0.2.5".parse().unwrap();

    // Apex example.com must remain blocked (wildcard exception applies only strictly below apex).
    let apex = snap.evaluate(&PolicyQuery {
        client_ip: client,
        qname: name("example.com."),
        qtype: RecordType::A,
    });
    assert_eq!(apex.action, PolicyAction::NxDomain);

    // Subdomain sub.example.com matches *.example.com passthru exception.
    let sub = snap.evaluate(&PolicyQuery {
        client_ip: client,
        qname: name("sub.example.com."),
        qtype: RecordType::A,
    });
    assert_eq!(sub.action, PolicyAction::Allow);
}

#[test]
fn pol_04_rpz_rejects_origin_change_and_unclosed_paren() {
    let origin = name("rpz.local.");

    let changed_origin = "\
$ORIGIN other.local.
@ IN SOA ns1.local. hm.local. 1 60 15 3600 60
";
    assert!(matches!(
        parse_rpz(changed_origin, &origin, 1, RpzLimits::DEFAULT),
        Err(PolicyError::RpzParse { .. })
    ));

    let same_origin = "\
$ORIGIN rpz.local.
@ IN SOA ns1.local. hm.local. 1 60 15 3600 60
@ IN NS ns1.local.
bad.example IN CNAME .
";
    assert!(parse_rpz(same_origin, &origin, 1, RpzLimits::DEFAULT).is_ok());

    let unclosed_paren = "\
$TTL 60
@ IN SOA ns1.local. hm.local. (
    1 60 15 3600 60
bad.example IN CNAME .
";
    assert!(matches!(
        parse_rpz(unclosed_paren, &origin, 1, RpzLimits::DEFAULT),
        Err(PolicyError::RpzParse { .. })
    ));
}
