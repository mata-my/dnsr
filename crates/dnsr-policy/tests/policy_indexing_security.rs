//! Security regression tests for RPZ policy trigger indexing and matching bounds.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use dnsr_policy::{
    DomainMatch, PolicyAction, PolicyQuery, PolicyResponseContext, PolicyRule, PolicySnapshot,
    ResponseTrigger,
};
use dnsr_proto::{Name, RData, RecordClass, RecordType, ResourceRecord, Ttl};

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

#[test]
fn pol_05_indexed_nsdname_and_cname_rules_match_case_insensitively_and_strictly() {
    let rules = vec![
        PolicyRule {
            id: String::from("bad-ns"),
            priority: 10,
            is_exception: false,
            domain: None,
            client_cidr: None,
            qtype: None,
            response_trigger: Some(ResponseTrigger::NsDname(DomainMatch::StrictSubdomain(
                name("badns.example."),
            ))),
            action: PolicyAction::NxDomain,
            ede: None,
            tags: Vec::new(),
        },
        PolicyRule {
            id: String::from("bad-cname"),
            priority: 20,
            is_exception: false,
            domain: None,
            client_cidr: None,
            qtype: None,
            response_trigger: Some(ResponseTrigger::CnameTarget(DomainMatch::Suffix(name(
                "cloak.example.",
            )))),
            action: PolicyAction::Refuse,
            ede: None,
            tags: Vec::new(),
        },
    ];
    let snap = PolicySnapshot::compile(1, rules);
    let client: IpAddr = "192.0.2.1".parse().unwrap();
    let qname = name("www.site.example.");

    // StrictSubdomain NS rule does NOT match apex badns.example., DOES match ns1.BADNS.example.
    let apex_ns = vec![ResourceRecord::new(
        name("site.example."),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::NS(name("badns.example.")),
    )];
    let sub_ns = vec![ResourceRecord::new(
        name("site.example."),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::NS(name("ns1.BADNS.example.")),
    )];
    assert!(
        snap.evaluate_response(&PolicyResponseContext {
            client_ip: client,
            qname: &qname,
            qtype: RecordType::A,
            answers: &[],
            authorities: &apex_ns,
            additionals: &[],
        })
        .is_none()
    );
    let ns_hit = snap
        .evaluate_response(&PolicyResponseContext {
            client_ip: client,
            qname: &qname,
            qtype: RecordType::A,
            answers: &[],
            authorities: &sub_ns,
            additionals: &[],
        })
        .unwrap();
    assert_eq!(ns_hit.action, PolicyAction::NxDomain);

    // Indexed CNAME rule matches case-insensitively.
    let cname_ans = vec![ResourceRecord::new(
        qname.clone(),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::CNAME(name("t.CLOAK.example.")),
    )];
    let cname_hit = snap
        .evaluate_response(&PolicyResponseContext {
            client_ip: client,
            qname: &qname,
            qtype: RecordType::A,
            answers: &cname_ans,
            authorities: &[],
            additionals: &[],
        })
        .unwrap();
    assert_eq!(cname_hit.action, PolicyAction::Refuse);

    // Request-phase borrowed evaluation remains Allow.
    assert_eq!(
        snap.evaluate(&PolicyQuery {
            client_ip: client,
            qname,
            qtype: RecordType::A,
        })
        .action,
        PolicyAction::Allow
    );
}
