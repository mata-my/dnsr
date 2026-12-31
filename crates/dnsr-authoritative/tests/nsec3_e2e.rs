//! End-to-end test signing a zone with `ZoneSigner` (RFC 9276 `NSEC3`), serving via
//! `AuthoritativeEngine` (`DO=1`), and validating emitted `NXDOMAIN`, `NODATA`, ENT, and wildcard
//! expansion proofs through `validate_nsec3_denial`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;

use dnsr_authoritative::{AuthoritativeConfig, AuthoritativeEngine};
use dnsr_dnssec::{
    DenialKind, Nsec3ValidationConfig, NsecMode, RingCryptoProvider, SignedNsec3Rrset,
    SigningKeyPair, ZoneSigner, ZoneSignerConfig, authenticate_dnskey_set, validate_nsec3_denial,
};
use dnsr_proto::{
    HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RData, RDataRef,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Rrsig, Serial, Soa, Ttl,
    WireWriter,
};
use dnsr_zone::{ZoneCatalog, ZoneDocument, ZoneGeneration, ZoneLimits, compile_snapshot};

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

fn build_query_do(id: u16, qname: &str, qtype: RecordType) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        id,
        HeaderFlags::query(false),
        false,
    )
    .unwrap();
    b.push_question(&Question::new(name(qname), qtype, RecordClass::IN))
        .unwrap();
    let mut opt = OptRecord::new(1232);
    opt.set_dnssec_ok(true);
    b.set_edns(&opt).unwrap();
    let len = b.finish().unwrap();
    buf[..len].to_vec()
}

fn extract_nsec3_rrsets(view: &MessageView<'_>) -> Vec<(Name, Vec<RData>, Vec<Rrsig>)> {
    let auths: Vec<ResourceRecord> = view.authorities().map(|r| r.to_owned_record()).collect();
    let mut owners: Vec<Name> = Vec::new();
    for rr in &auths {
        if rr.rtype() == RecordType::NSEC3 && !owners.contains(&rr.name) {
            owners.push(rr.name.clone());
        }
    }
    let mut out = Vec::new();
    for owner in owners {
        let rdatas: Vec<RData> = auths
            .iter()
            .filter(|rr| rr.name == owner && rr.rtype() == RecordType::NSEC3)
            .map(|rr| rr.rdata.clone())
            .collect();
        let sigs: Vec<Rrsig> = auths
            .iter()
            .filter_map(|rr| match &rr.rdata {
                RData::RRSIG(s) if rr.name == owner && s.type_covered == RecordType::NSEC3 => {
                    Some(s.clone())
                }
                _ => None,
            })
            .collect();
        out.push((owner, rdatas, sigs));
    }
    out
}

#[test]
fn authoritative_engine_serves_rfc9276_nsec3_proofs_verified_end_to_end() {
    let origin = name("nsec3.example.");
    let now = 1_700_000_500u32;
    let provider = RingCryptoProvider;
    let ksk = SigningKeyPair::generate_p256(true).unwrap();
    let zsk = SigningKeyPair::generate_ed25519(false).unwrap();

    let base = vec![
        ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SOA(Soa {
                mname: name("ns1.nsec3.example."),
                rname: name("hm.nsec3.example."),
                serial: Serial::new(10),
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            }),
        ),
        ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::NS(name("ns1.nsec3.example.")),
        ),
        ResourceRecord::new(
            name("ns1.nsec3.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ),
        ResourceRecord::new(
            name("www.nsec3.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        ),
        ResourceRecord::new(
            name("leaf.ent.nsec3.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 20)),
        ),
        ResourceRecord::new(
            name("*.wild.nsec3.example."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 30)),
        ),
    ];

    let signed = ZoneSigner::sign_zone_records(
        &origin,
        &base,
        &ksk,
        &zsk,
        ZoneSignerConfig {
            mode: NsecMode::Nsec3Rfc9276,
            inception: now - 60,
            expiration: now + 3600,
            dnssec_ttl: 300,
        },
    )
    .unwrap();

    let mut doc = ZoneDocument::new(origin.clone(), RecordClass::IN, ZoneLimits::DEFAULT);
    for rr in &signed.records {
        doc.push_record(rr.clone()).unwrap();
    }
    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(1, Serial::new(10), u64::from(now)),
        ZoneLimits::DEFAULT,
    )
    .unwrap();
    assert!(snap.nsec3_param().is_some());

    let catalog = ZoneCatalog::new();
    catalog.insert_or_publish(snap).unwrap();
    let engine = AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default());

    let dnskey_sigs: Vec<Rrsig> = signed
        .records
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::RRSIG(s) if rr.name == origin && s.type_covered == RecordType::DNSKEY => {
                Some(s.clone())
            }
            _ => None,
        })
        .collect();
    let auth_keys = authenticate_dnskey_set(
        &origin,
        &signed.dnskeys,
        &dnskey_sigs,
        &signed.ds_records,
        now,
        &provider,
    )
    .unwrap();

    let mut resp_buf = [0u8; 4096];

    // 1. NXDOMAIN
    let q_nxd = build_query_do(0x0001, "missing.nsec3.example.", RecordType::A);
    let n = engine
        .handle_query(&q_nxd, &mut resp_buf, false)
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&resp_buf[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NXDOMAIN);
    let n3 = extract_nsec3_rrsets(&view);
    assert!(!n3.is_empty());
    let items: Vec<SignedNsec3Rrset<'_>> = n3
        .iter()
        .map(|(o, rd, s)| SignedNsec3Rrset {
            owner: o,
            rdatas: rd,
            rrsigs: s,
        })
        .collect();
    let mut budget = 64u32;
    assert_eq!(
        validate_nsec3_denial(
            &name("missing.nsec3.example."),
            RecordType::A,
            DenialKind::NxDomain,
            &items,
            false,
            &auth_keys,
            Nsec3ValidationConfig::default(),
            &mut budget,
            now,
            &provider
        )
        .unwrap()
        .kind(),
        DenialKind::NxDomain
    );

    // 2. NODATA on www (AAAA absent)
    let q_nodata = build_query_do(0x0002, "www.nsec3.example.", RecordType::AAAA);
    let n = engine
        .handle_query(&q_nodata, &mut resp_buf, false)
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&resp_buf[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert!(view.answers().next().is_none());
    let n3 = extract_nsec3_rrsets(&view);
    let items: Vec<SignedNsec3Rrset<'_>> = n3
        .iter()
        .map(|(o, rd, s)| SignedNsec3Rrset {
            owner: o,
            rdatas: rd,
            rrsigs: s,
        })
        .collect();
    assert_eq!(
        validate_nsec3_denial(
            &name("www.nsec3.example."),
            RecordType::AAAA,
            DenialKind::NoData,
            &items,
            false,
            &auth_keys,
            Nsec3ValidationConfig::default(),
            &mut budget,
            now,
            &provider
        )
        .unwrap()
        .kind(),
        DenialKind::NoData
    );

    // 3. ENT NODATA on ent.nsec3.example.
    let q_ent = build_query_do(0x0003, "ent.nsec3.example.", RecordType::A);
    let n = engine
        .handle_query(&q_ent, &mut resp_buf, false)
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&resp_buf[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    assert!(view.answers().next().is_none());
    let n3 = extract_nsec3_rrsets(&view);
    let items: Vec<SignedNsec3Rrset<'_>> = n3
        .iter()
        .map(|(o, rd, s)| SignedNsec3Rrset {
            owner: o,
            rdatas: rd,
            rrsigs: s,
        })
        .collect();
    assert_eq!(
        validate_nsec3_denial(
            &name("ent.nsec3.example."),
            RecordType::A,
            DenialKind::NoData,
            &items,
            false,
            &auth_keys,
            Nsec3ValidationConfig::default(),
            &mut budget,
            now,
            &provider
        )
        .unwrap()
        .kind(),
        DenialKind::NoData
    );

    // 4. Wildcard expansion on match.wild.nsec3.example.
    let q_wild = build_query_do(0x0004, "match.wild.nsec3.example.", RecordType::A);
    let n = engine
        .handle_query(&q_wild, &mut resp_buf, false)
        .unwrap()
        .unwrap();
    let view = MessageView::parse(&resp_buf[..n], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().flags.rcode(), ResponseCode::NOERROR);
    let ans_ip = view.answers().find_map(|rr| match rr.rdata() {
        RDataRef::A(ip) => Some(ip),
        _ => None,
    });
    assert_eq!(ans_ip, Some(Ipv4Addr::new(192, 0, 2, 30)));
    let n3 = extract_nsec3_rrsets(&view);
    let items: Vec<SignedNsec3Rrset<'_>> = n3
        .iter()
        .map(|(o, rd, s)| SignedNsec3Rrset {
            owner: o,
            rdatas: rd,
            rrsigs: s,
        })
        .collect();
    assert_eq!(
        validate_nsec3_denial(
            &name("match.wild.nsec3.example."),
            RecordType::A,
            DenialKind::WildcardExpansion,
            &items,
            false,
            &auth_keys,
            Nsec3ValidationConfig::default(),
            &mut budget,
            now,
            &provider
        )
        .unwrap()
        .kind(),
        DenialKind::WildcardExpansion
    );
}
