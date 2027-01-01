//! Unit tests for RPZ-IP/NSIP/NSDNAME, `CNAME` target triggers, `Truncate`/`Mirror`,
//! lock-free hit counters, and dynamic rule suspend/resume.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dnsr_policy::{
    DomainMatch, PolicyAction, PolicyQuery, PolicyResponseContext, PolicyRule, PolicySnapshot,
    ResponseTrigger, RpzLimits, parse_rpz,
};
use dnsr_proto::{ExtendedDnsErrorCode, Name, RData, RecordClass, RecordType, ResourceRecord, Ttl};

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

#[test]
fn parses_and_evaluates_rpz_ip_v4_v6_nsip_nsdname_and_tcp_only() {
    let origin = name("rpz.local.");
    let zone = "\
$TTL 60
@ IN SOA ns1.local. hm.local. 1 60 15 3600 60
@ IN NS ns1.local.
24.0.2.0.192.rpz-ip IN CNAME .
64.zz.db8.2001.rpz-ip IN CNAME rpz-drop.
32.9.9.9.9.rpz-nsip IN CNAME .
badns.example.rpz-nsdname IN CNAME *.
tcp.example IN CNAME rpz-tcp-only.
";
    let snap = parse_rpz(zone, &origin, 1, RpzLimits::DEFAULT).unwrap();
    assert!(snap.has_response_rules());

    // Request-phase rpz-tcp-only -> Truncate.
    let q_tcp = PolicyQuery {
        client_ip: "127.0.0.1".parse().unwrap(),
        qname: name("tcp.example."),
        qtype: RecordType::A,
    };
    let d_tcp = snap.evaluate(&q_tcp);
    assert_eq!(d_tcp.action, PolicyAction::Truncate);
    assert_eq!(d_tcp.ede, Some(ExtendedDnsErrorCode::FILTERED));
    let tcp_id = d_tcp.matched_rule_id.unwrap();
    assert_eq!(snap.rule_hit_count(&tcp_id), Some(1));

    // Suspend & resume rule dynamically.
    assert!(snap.suspend_rule(&tcp_id));
    assert_eq!(snap.is_suspended(&tcp_id), Some(true));
    assert_eq!(snap.evaluate(&q_tcp).action, PolicyAction::Allow);
    assert!(snap.resume_rule(&tcp_id));
    assert_eq!(snap.evaluate(&q_tcp).action, PolicyAction::Truncate);
    assert_eq!(snap.rule_hit_count(&tcp_id), Some(2));

    let client: IpAddr = "192.0.2.5".parse().unwrap();
    let qname = name("www.target.example.");

    // IPv4 rpz-ip hit (192.0.2.42 in 192.0.2.0/24).
    let v4_ans = vec![ResourceRecord::new(
        qname.clone(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::A(Ipv4Addr::new(192, 0, 2, 42)),
    )];
    let d_v4 = snap
        .evaluate_response(&PolicyResponseContext {
            client_ip: client,
            qname: &qname,
            qtype: RecordType::A,
            answers: &v4_ans,
            authorities: &[],
            additionals: &[],
        })
        .unwrap();
    assert_eq!(d_v4.action, PolicyAction::NxDomain);

    // IPv6 rpz-ip hit (2001:db8::55 in 2001:db8::/64).
    let v6_ans = vec![ResourceRecord::new(
        qname.clone(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::AAAA("2001:db8::55".parse::<Ipv6Addr>().unwrap()),
    )];
    let d_v6 = snap
        .evaluate_response(&PolicyResponseContext {
            client_ip: client,
            qname: &qname,
            qtype: RecordType::AAAA,
            answers: &v6_ans,
            authorities: &[],
            additionals: &[],
        })
        .unwrap();
    assert_eq!(d_v6.action, PolicyAction::Refuse);

    // rpz-nsip hit in additionals.
    let nsip_add = vec![ResourceRecord::new(
        name("ns1.other.example."),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::A(Ipv4Addr::new(9, 9, 9, 9)),
    )];
    let d_nsip = snap
        .evaluate_response(&PolicyResponseContext {
            client_ip: client,
            qname: &qname,
            qtype: RecordType::A,
            answers: &[],
            authorities: &[],
            additionals: &nsip_add,
        })
        .unwrap();
    assert_eq!(d_nsip.action, PolicyAction::NxDomain);

    // rpz-nsdname hit in authority.
    let nsd_auth = vec![ResourceRecord::new(
        name("target.example."),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::NS(name("badns.example.")),
    )];
    let d_nsd = snap
        .evaluate_response(&PolicyResponseContext {
            client_ip: client,
            qname: &qname,
            qtype: RecordType::A,
            answers: &[],
            authorities: &nsd_auth,
            additionals: &[],
        })
        .unwrap();
    assert_eq!(d_nsd.action, PolicyAction::NoData);
}

#[test]
fn cname_target_trigger_and_mirror_action() {
    let snap = PolicySnapshot::compile(
        1,
        vec![PolicyRule {
            id: String::from("cname-mirror"),
            priority: 10,
            is_exception: false,
            domain: None,
            client_cidr: None,
            qtype: None,
            response_trigger: Some(ResponseTrigger::CnameTarget(DomainMatch::Suffix(name(
                "tracker.example.",
            )))),
            action: PolicyAction::Mirror(String::from("soc-tap")),
            ede: None,
            tags: vec![String::from("audit")],
        }],
    );

    let qname = name("alias.site.example.");
    let ans = vec![ResourceRecord::new(
        qname.clone(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::CNAME(name("pixel.tracker.example.")),
    )];
    let dec = snap
        .evaluate_response(&PolicyResponseContext {
            client_ip: "10.0.0.1".parse().unwrap(),
            qname: &qname,
            qtype: RecordType::A,
            answers: &ans,
            authorities: &[],
            additionals: &[],
        })
        .unwrap();
    assert_eq!(dec.action, PolicyAction::Mirror(String::from("soc-tap")));
    assert_eq!(snap.rule_hit_count("cname-mirror"), Some(1));
}
