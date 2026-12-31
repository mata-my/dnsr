//! End-to-end cryptographic verification of signed authoritative responses (`DO=1`).

#![cfg(all(feature = "authoritative", feature = "dnssec", feature = "zone"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::Ipv4Addr;

use dnsr::authoritative::{AuthoritativeConfig, AuthoritativeEngine};
use dnsr::dnssec::{
    DigestType, DnssecAlgorithm, TrustAnchor, TrustAnchorStore, ValidationStatus,
    build_rrsig_signed_data, compute_ds_digest, compute_key_tag, validate_rrset,
};
use dnsr::proto::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Dnskey, Ds, HeaderFlags,
    MessageBuilder, MessageView, Name, Nsec, OptRecord, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, ResponseCode, Rrsig, Serial, Soa, Ttl, TypeBitmap, WireWriter,
};
use dnsr::zone::{ZoneCatalog, ZoneGeneration, ZoneLimits, compile_snapshot, parse_zone};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

fn n(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn sign_rrset(
    rng: &SystemRandom,
    kp: &EcdsaKeyPair,
    dk: &Dnskey,
    zone: &Name,
    owner: &Name,
    rtype: RecordType,
    labels: u8,
    rdatas: &[RData],
    now: u32,
) -> ResourceRecord {
    let mut sig = Rrsig {
        type_covered: rtype,
        algorithm: dk.algorithm,
        labels,
        original_ttl: 300,
        signature_expiration: now + 600,
        signature_inception: now - 300,
        key_tag: compute_key_tag(dk),
        signer_name: zone.clone(),
        signature: Box::from(&[][..]),
    };
    let input = build_rrsig_signed_data(&sig, owner, RecordClass::IN, rdatas).unwrap();
    sig.signature = Box::from(kp.sign(rng, &input).unwrap().as_ref());
    ResourceRecord::new(
        owner.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::RRSIG(sig),
    )
}

fn build_do_query(qname: &str, qtype: RecordType) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x4321,
        HeaderFlags::query(false),
        true,
    )
    .unwrap();
    b.push_question(&Question::new(n(qname), qtype, RecordClass::IN))
        .unwrap();
    b.set_edns(&OptRecord::default().with_dnssec_ok(true))
        .unwrap();
    let len = b.finish().unwrap();
    buf.truncate(len);
    buf
}

fn verify_section_rrsets(
    records: &[ResourceRecord],
    dnskey: &Dnskey,
    anchors: &TrustAnchorStore,
    now: u32,
    required_type: RecordType,
) -> usize {
    let mut checked = 0usize;
    let mut owners_and_types: Vec<(Name, RecordType)> = Vec::new();
    for rr in records {
        if rr.rtype() == RecordType::RRSIG {
            continue;
        }
        let pair = (rr.name.clone(), rr.rtype());
        if !owners_and_types.contains(&pair) {
            owners_and_types.push(pair);
        }
    }
    for (owner, rtype) in owners_and_types {
        if rtype == RecordType::NS {
            continue;
        }
        let rdatas: Vec<RData> = records
            .iter()
            .filter(|r| r.name == owner && r.rtype() == rtype)
            .map(|r| r.rdata.clone())
            .collect();
        let rrsigs: Vec<Rrsig> = records
            .iter()
            .filter_map(|r| {
                if r.name == owner
                    && let RData::RRSIG(ref s) = r.rdata
                    && s.type_covered == rtype
                {
                    Some(s.clone())
                } else {
                    None
                }
            })
            .collect();
        let status = validate_rrset(
            &owner,
            RecordClass::IN,
            rtype,
            &rdatas,
            &rrsigs,
            std::slice::from_ref(dnskey),
            anchors,
            now,
        );
        assert_eq!(
            status,
            ValidationStatus::Secure,
            "RRset ({owner}, {rtype:?}) failed DNSSEC validation: {status:?}"
        );
        if rtype == required_type {
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "expected at least one verified {required_type:?} RRset"
    );
    checked
}

#[test]
fn signed_authoritative_responses_validate_end_to_end() {
    let now = 1_700_000_500u32;
    let zone = n("signed.my.");
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let dk = Dnskey::new(
        DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP,
        DNSKEY_PROTOCOL_DNSSEC,
        DnssecAlgorithm::ECDSAP256SHA256.to_u8(),
        Box::from(&kp.public_key().as_ref()[1..]),
    );
    let ds_digest = compute_ds_digest(&zone, &dk, DigestType::SHA256).unwrap();
    let mut anchors = TrustAnchorStore::new();
    anchors.add(TrustAnchor::new(
        zone.clone(),
        Ds {
            key_tag: compute_key_tag(&dk),
            algorithm: dk.algorithm,
            digest_type: DigestType::SHA256.to_u8(),
            digest: Box::from(ds_digest.as_slice()),
        },
    ));

    // Build base zone via text then append cryptographically signed NSEC/DS/RRSIG records.
    let base_src = "\
$TTL 300
@ IN SOA ns1.signed.my. hm.signed.my. 1 3600 900 1209600 120
@ IN NS ns1.signed.my.
*.wild IN A 192.0.2.50
a IN A 192.0.2.10
del IN NS ns1.del.signed.my.
ns1.del IN A 198.51.100.1
";
    let mut doc = parse_zone(base_src, &zone, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();

    let soa_rdata = RData::SOA(Soa {
        mname: n("ns1.signed.my."),
        rname: n("hm.signed.my."),
        serial: Serial::new(1),
        refresh: 3600,
        retry: 900,
        expire: 1_209_600,
        minimum: 120,
    });
    let apex_nsec = RData::NSEC(Nsec {
        next_domain_name: n("a.signed.my."),
        type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x22]).unwrap(), // NS, SOA
    });
    let wc_a = RData::A(Ipv4Addr::new(192, 0, 2, 50));
    let wc_nsec = RData::NSEC(Nsec {
        next_domain_name: n("signed.my."),
        type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(), // A
    });
    let a_rdata = RData::A(Ipv4Addr::new(192, 0, 2, 10));
    let a_nsec = RData::NSEC(Nsec {
        next_domain_name: n("del.signed.my."),
        type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(), // A
    });
    let del_ds = RData::DS(Ds {
        key_tag: 12345,
        algorithm: 13,
        digest_type: 2,
        digest: Box::from(&[0xABu8; 32][..]),
    });

    let signed_extras = vec![
        sign_rrset(
            &rng,
            &kp,
            &dk,
            &zone,
            &zone,
            RecordType::SOA,
            2,
            std::slice::from_ref(&soa_rdata),
            now,
        ),
        ResourceRecord::new(
            zone.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            apex_nsec.clone(),
        ),
        sign_rrset(
            &rng,
            &kp,
            &dk,
            &zone,
            &zone,
            RecordType::NSEC,
            2,
            std::slice::from_ref(&apex_nsec),
            now,
        ),
        sign_rrset(
            &rng,
            &kp,
            &dk,
            &zone,
            &n("*.wild.signed.my."),
            RecordType::A,
            3,
            std::slice::from_ref(&wc_a),
            now,
        ),
        ResourceRecord::new(
            n("*.wild.signed.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            wc_nsec.clone(),
        ),
        sign_rrset(
            &rng,
            &kp,
            &dk,
            &zone,
            &n("*.wild.signed.my."),
            RecordType::NSEC,
            3,
            std::slice::from_ref(&wc_nsec),
            now,
        ),
        sign_rrset(
            &rng,
            &kp,
            &dk,
            &zone,
            &n("a.signed.my."),
            RecordType::A,
            3,
            std::slice::from_ref(&a_rdata),
            now,
        ),
        ResourceRecord::new(
            n("a.signed.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            a_nsec.clone(),
        ),
        sign_rrset(
            &rng,
            &kp,
            &dk,
            &zone,
            &n("a.signed.my."),
            RecordType::NSEC,
            3,
            std::slice::from_ref(&a_nsec),
            now,
        ),
        ResourceRecord::new(
            n("del.signed.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            del_ds.clone(),
        ),
        sign_rrset(
            &rng,
            &kp,
            &dk,
            &zone,
            &n("del.signed.my."),
            RecordType::DS,
            3,
            std::slice::from_ref(&del_ds),
            now,
        ),
    ];
    for rr in signed_extras {
        doc.push_record(rr).unwrap();
    }

    let snap = compile_snapshot(
        &doc,
        ZoneGeneration::new(0, Serial::new(1), u64::from(now)),
        ZoneLimits::DEFAULT,
    )
    .unwrap();
    let cat = ZoneCatalog::new();
    cat.insert_or_publish(snap).unwrap();
    let engine = AuthoritativeEngine::new(cat, AuthoritativeConfig::default());

    let query = |qname: &str,
                 qtype: RecordType|
     -> (ResponseCode, Vec<ResourceRecord>, Vec<ResourceRecord>) {
        let q = build_do_query(qname, qtype);
        let mut out = [0u8; 2048];
        let len = engine.handle_query(&q, &mut out, false).unwrap().unwrap();
        let view = MessageView::parse(&out[..len], ResourceLimits::DEFAULT).unwrap();
        let answers = view.answers().map(|r| r.to_owned_record()).collect();
        let auths = view.authorities().map(|r| r.to_owned_record()).collect();
        (view.header().flags.rcode(), answers, auths)
    };

    // 1. Positive signed A.
    let (rcode, ans, _) = query("a.signed.my.", RecordType::A);
    assert_eq!(rcode, ResponseCode::NOERROR);
    verify_section_rrsets(&ans, &dk, &anchors, now, RecordType::A);

    // 2. Signed NODATA (SOA + NSEC + RRSIGs).
    let (rcode, ans, auth) = query("a.signed.my.", RecordType::TXT);
    assert_eq!(rcode, ResponseCode::NOERROR);
    assert!(ans.is_empty());
    verify_section_rrsets(&auth, &dk, &anchors, now, RecordType::SOA);
    verify_section_rrsets(&auth, &dk, &anchors, now, RecordType::NSEC);

    // 3. Signed NXDOMAIN (SOA + covering NSEC + RRSIGs).
    let (rcode, ans, auth) = query("b.signed.my.", RecordType::A);
    assert_eq!(rcode, ResponseCode::NXDOMAIN);
    assert!(ans.is_empty());
    verify_section_rrsets(&auth, &dk, &anchors, now, RecordType::SOA);
    verify_section_rrsets(&auth, &dk, &anchors, now, RecordType::NSEC);

    // 4. Signed wildcard synthesis (answer A + RRSIG, authority covering NSEC + RRSIG).
    let (rcode, ans, auth) = query("hit.wild.signed.my.", RecordType::A);
    assert_eq!(rcode, ResponseCode::NOERROR);
    verify_section_rrsets(&ans, &dk, &anchors, now, RecordType::A);
    verify_section_rrsets(&auth, &dk, &anchors, now, RecordType::NSEC);

    // 5. Signed delegation (DS + RRSIG(DS)).
    let (rcode, _, auth) = query("www.del.signed.my.", RecordType::A);
    assert_eq!(rcode, ResponseCode::NOERROR);
    verify_section_rrsets(&auth, &dk, &anchors, now, RecordType::DS);
}
