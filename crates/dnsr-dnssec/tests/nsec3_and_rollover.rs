//! Unit tests covering RFC 5155/9276 NSEC3 hashing & validation, automated `ZoneSigner`,
//! RFC 6781 KSK/ZSK rollover state machine, and BIND v1.3 key import.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;

use dnsr_dnssec::{
    DenialKind, DigestType, KeyRolloverStateMachine, NSEC3_HASH_SHA1, Nsec3ValidationConfig,
    NsecMode, RingCryptoProvider, RolloverKind, RolloverState, SignedNsec3Rrset, SigningKeyPair,
    ValidationStatus, ZoneSigner, ZoneSignerConfig, authenticate_dnskey_set,
    encode_base32hex_no_pad, encode_base64_strict, import_bind_key, nsec3_covers, nsec3_hash,
    nsec3_owner_name, validate_nsec3_denial, validate_rrset_with_keys,
};
use dnsr_proto::{
    DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Name, Nsec3, RData, RecordClass, RecordType,
    ResourceRecord, Rrsig, Serial, Soa, Ttl, TypeBitmap,
};

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

fn sample_zone(origin: &Name) -> Vec<ResourceRecord> {
    let soa = ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::SOA(Soa {
            mname: name("ns1.example.org."),
            rname: name("hm.example.org."),
            serial: Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    );
    let ns = ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::NS(name("ns1.example.org.")),
    );
    let ns1 = ResourceRecord::new(
        name("ns1.example.org."),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let www = ResourceRecord::new(
        name("www.example.org."),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(Ipv4Addr::new(192, 0, 2, 10)),
    );
    let ent_leaf = ResourceRecord::new(
        name("a.ent.example.org."),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(Ipv4Addr::new(192, 0, 2, 20)),
    );
    let deleg = ResourceRecord::new(
        name("deleg.example.org."),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::NS(name("ns1.deleg.example.org.")),
    );
    let glue = ResourceRecord::new(
        name("ns1.deleg.example.org."),
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(Ipv4Addr::new(198, 51, 100, 5)),
    );
    vec![soa, ns, ns1, www, ent_leaf, deleg, glue]
}

#[test]
fn rfc5155_appendix_a_hash_vector_and_wraparound() {
    // RFC 5155 Appendix A: example., alg=1, iterations=12, salt=aabbccdd.
    let salt = [0xaa, 0xbb, 0xcc, 0xdd];
    let digest = nsec3_hash(&name("example."), NSEC3_HASH_SHA1, 12, &salt).unwrap();
    assert_eq!(
        encode_base32hex_no_pad(&digest),
        "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"
    );

    assert!(nsec3_covers(&[0x10], &[0x30], &[0x20]));
    assert!(!nsec3_covers(&[0x10], &[0x30], &[0x40]));
    // Ring wrap-around.
    assert!(nsec3_covers(&[0xE0], &[0x10], &[0xF0]));
    assert!(nsec3_covers(&[0xE0], &[0x10], &[0x05]));
    assert!(!nsec3_covers(&[0xE0], &[0x10], &[0x50]));
}

#[test]
fn zonesigner_nsec_and_nsec3_rfc9276_validation_and_limits() {
    let origin = name("example.org.");
    let now = 1_700_000_500u32;
    let provider = RingCryptoProvider;
    let ksk = SigningKeyPair::generate_p256(true).unwrap();
    let zsk = SigningKeyPair::generate_ed25519(false).unwrap();
    let base = sample_zone(&origin);

    // 1. NSEC signing round-trip.
    let nsec_signed = ZoneSigner::sign_zone_records(
        &origin,
        &base,
        &ksk,
        &zsk,
        ZoneSignerConfig {
            mode: NsecMode::Nsec,
            inception: now - 60,
            expiration: now + 3600,
            dnssec_ttl: 300,
        },
    )
    .unwrap();
    assert!(nsec_signed.nsec3_param.is_none());
    let dnskey_rdatas: Vec<RData> = nsec_signed
        .dnskeys
        .iter()
        .cloned()
        .map(RData::DNSKEY)
        .collect();
    let dnskey_sigs: Vec<Rrsig> = nsec_signed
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
        &nsec_signed.dnskeys,
        &dnskey_sigs,
        &nsec_signed.ds_records,
        now,
        &provider,
    )
    .unwrap();
    let www = name("www.example.org.");
    let www_a: Vec<RData> = nsec_signed
        .records
        .iter()
        .filter(|rr| rr.name == www && rr.rtype() == RecordType::A)
        .map(|rr| rr.rdata.clone())
        .collect();
    let www_sig: Vec<Rrsig> = nsec_signed
        .records
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::RRSIG(s) if rr.name == www && s.type_covered == RecordType::A => Some(s.clone()),
            _ => None,
        })
        .collect();
    assert!(
        validate_rrset_with_keys(
            &www,
            RecordClass::IN,
            RecordType::A,
            &www_a,
            &www_sig,
            &auth_keys,
            now,
            &provider
        )
        .is_ok()
    );
    assert!(!ZoneSigner::needs_resign(&www_sig[0], now, 300));
    assert!(ZoneSigner::needs_resign(&www_sig[0], now + 3400, 300));
    assert_eq!(dnskey_rdatas.len(), 2);

    // 2. NSEC3 RFC 9276 signing + denial validation + security guards.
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
    let param = signed.nsec3_param.clone().unwrap();
    assert_eq!(param.iterations, 0);
    assert!(param.salt.is_empty());
    assert_eq!(param.flags, 0);

    // Collect all NSEC3 RRsets signed in the zone.
    let mut all_n3: Vec<(Name, Vec<RData>, Vec<Rrsig>)> = Vec::new();
    for rr in &signed.records {
        if rr.rtype() == RecordType::NSEC3 {
            let sigs: Vec<Rrsig> = signed
                .records
                .iter()
                .filter_map(|s| match &s.rdata {
                    RData::RRSIG(sig)
                        if s.name == rr.name && sig.type_covered == RecordType::NSEC3 =>
                    {
                        Some(sig.clone())
                    }
                    _ => None,
                })
                .collect();
            all_n3.push((rr.name.clone(), vec![rr.rdata.clone()], sigs));
        }
    }
    let items: Vec<SignedNsec3Rrset<'_>> = all_n3
        .iter()
        .map(|(o, rd, s)| SignedNsec3Rrset {
            owner: o,
            rdatas: rd,
            rrsigs: s,
        })
        .collect();

    // NoData on www (AAAA absent), ENT NoData on ent.example.org., NxDomain on missing.example.org.
    let mut budget = 64u32;
    assert_eq!(
        validate_nsec3_denial(
            &www,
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
    assert_eq!(
        validate_nsec3_denial(
            &name("ent.example.org."),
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
    assert_eq!(
        validate_nsec3_denial(
            &name("missing.example.org."),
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

    // Mixed NSEC + NSEC3 rejected.
    let mut b_mix = 64u32;
    assert!(matches!(
        validate_nsec3_denial(
            &www,
            RecordType::AAAA,
            DenialKind::NoData,
            &items,
            true,
            &auth_keys,
            Nsec3ValidationConfig::default(),
            &mut b_mix,
            now,
            &provider
        ),
        Err(ValidationStatus::Bogus(_))
    ));

    // Hash budget exhaustion rejected.
    let mut zero_budget = 0u32;
    assert!(matches!(
        validate_nsec3_denial(
            &www,
            RecordType::AAAA,
            DenialKind::NoData,
            &items,
            false,
            &auth_keys,
            Nsec3ValidationConfig::default(),
            &mut zero_budget,
            now,
            &provider
        ),
        Err(ValidationStatus::Bogus(_))
    ));

    // High iterations > max_iterations strictly rejected (never insecure).
    let high_iter_digest = [0xABu8; 20];
    let high_owner = nsec3_owner_name(&origin, &high_iter_digest).unwrap();
    let high_rd = vec![RData::NSEC3(Nsec3 {
        hash_algorithm: NSEC3_HASH_SHA1,
        flags: 0,
        iterations: 200,
        salt: Box::from(&[][..]),
        next_hashed_owner_name: Box::from(high_iter_digest.as_slice()),
        type_bitmaps: TypeBitmap::from_wire_nsec3(&[]).unwrap(),
    })];
    let high_sig = ZoneSigner::sign_rrset(
        &origin,
        &high_owner,
        RecordClass::IN,
        RecordType::NSEC3,
        300,
        &high_rd,
        &zsk,
        now - 60,
        now + 3600,
    )
    .unwrap();
    let mut b_hi = 1000u32;
    assert!(matches!(
        validate_nsec3_denial(
            &www,
            RecordType::AAAA,
            DenialKind::NoData,
            &[SignedNsec3Rrset {
                owner: &high_owner,
                rdatas: &high_rd,
                rrsigs: &[high_sig],
            }],
            false,
            &auth_keys,
            Nsec3ValidationConfig { max_iterations: 50 },
            &mut b_hi,
            now,
            &provider
        ),
        Err(ValidationStatus::Bogus(_))
    ));
}

#[test]
fn rfc6781_zsk_and_ksk_rollover_state_machines() {
    let mut zsk = KeyRolloverStateMachine::new(RolloverKind::ZskPrePublish, 600);
    assert_eq!(zsk.state(), RolloverState::Idle);
    assert_eq!(zsk.start(1000), RolloverState::PrePublish);
    assert_eq!(zsk.advance(1599, false), RolloverState::PrePublish);
    assert_eq!(zsk.advance(1600, false), RolloverState::Active);
    assert_eq!(zsk.advance(2200, false), RolloverState::Retire);
    assert_eq!(zsk.advance(2800, false), RolloverState::Idle);

    let mut ksk = KeyRolloverStateMachine::new(RolloverKind::KskDoubleSignature, 600);
    assert_eq!(ksk.start(1000), RolloverState::DoubleSign);
    assert_eq!(ksk.advance(1600, false), RolloverState::WaitDs);
    // Does not advance until DS is published in parent.
    assert_eq!(ksk.advance(2200, false), RolloverState::WaitDs);
    assert_eq!(ksk.advance(2200, true), RolloverState::Active);
    assert_eq!(ksk.advance(2800, true), RolloverState::Retire);
    assert_eq!(ksk.advance(3400, true), RolloverState::Idle);
}

#[test]
fn nsec3_opt_out_unsigned_delegation_proof_verified() {
    let origin = name("example.org.");
    let now = 1_700_000_500u32;
    let provider = RingCryptoProvider;
    let ksk = SigningKeyPair::generate_p256(true).unwrap();
    let zsk = SigningKeyPair::generate_ed25519(false).unwrap();
    let ds = ksk.ds(&origin, DigestType::SHA256).unwrap();
    let dnskeys = vec![ksk.dnskey().clone(), zsk.dnskey().clone()];
    let dnskey_rdatas: Vec<RData> = dnskeys.iter().cloned().map(RData::DNSKEY).collect();
    let dnskey_sig = ZoneSigner::sign_rrset(
        &origin,
        &origin,
        RecordClass::IN,
        RecordType::DNSKEY,
        300,
        &dnskey_rdatas,
        &ksk,
        now - 60,
        now + 3600,
    )
    .unwrap();
    let auth_keys =
        authenticate_dnskey_set(&origin, &dnskeys, &[dnskey_sig], &[ds], now, &provider).unwrap();

    // Closest encloser NSEC3 for example.org. with Opt-Out flag (0x01) covering everything else.
    let apex_hash = nsec3_hash(&origin, NSEC3_HASH_SHA1, 0, &[]).unwrap();
    let apex_owner = nsec3_owner_name(&origin, &apex_hash).unwrap();
    let opt_out_rd = vec![RData::NSEC3(Nsec3 {
        hash_algorithm: NSEC3_HASH_SHA1,
        flags: 0x01,
        iterations: 0,
        salt: Box::from(&[][..]),
        next_hashed_owner_name: Box::from(apex_hash.as_slice()),
        type_bitmaps: TypeBitmap::from_wire_nsec3(&[0, 1, 0x02]).unwrap(), // SOA
    })];
    let opt_out_sig = ZoneSigner::sign_rrset(
        &origin,
        &apex_owner,
        RecordClass::IN,
        RecordType::NSEC3,
        300,
        &opt_out_rd,
        &zsk,
        now - 60,
        now + 3600,
    )
    .unwrap();
    let mut budget = 32u32;
    let proof = validate_nsec3_denial(
        &name("unsigned.example.org."),
        RecordType::A,
        DenialKind::UnsignedDelegation,
        &[SignedNsec3Rrset {
            owner: &apex_owner,
            rdatas: &opt_out_rd,
            rrsigs: &[opt_out_sig],
        }],
        false,
        &auth_keys,
        Nsec3ValidationConfig::default(),
        &mut budget,
        now,
        &provider,
    )
    .unwrap();
    assert_eq!(proof.kind(), DenialKind::UnsignedDelegation);
}

#[test]
fn bind_v13_key_import_p256_and_ed25519_roundtrip() {
    // Standard NIST P-256 scalar d = 1 -> public key = generator point G.
    let p256_d: [u8; 32] = {
        let mut s = [0u8; 32];
        s[31] = 1;
        s
    };
    let p256_gx_gy: [u8; 64] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c,
        0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
        0x37, 0xbf, 0x51, 0xf5,
    ];
    let p256_key_text = format!(
        "; BIND P-256 key\nexample.org. IN DNSKEY {} {} 13 {}\n",
        DNSKEY_FLAG_ZONE_KEY,
        DNSKEY_PROTOCOL_DNSSEC,
        encode_base64_strict(&p256_gx_gy)
    );
    let p256_priv_text = format!(
        "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {}\n",
        encode_base64_strict(&p256_d)
    );
    let imported_p256 = import_bind_key(&p256_key_text, &p256_priv_text).unwrap();
    assert_eq!(imported_p256.dnskey().algorithm, 13);
    assert_eq!(imported_p256.sign_bytes(b"p256-test").unwrap().len(), 64);

    // Deterministic Ed25519 seed round-trip (RFC 8032 seed `[0x07; 32]`).
    let ed_seed = [0x07u8; 32];
    let mut ed_der = Vec::with_capacity(48);
    ed_der.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    ed_der.extend_from_slice(&ed_seed);
    let ed_mat =
        cyphr_keys::PrivateKeyMaterial::from_pkcs8_der(cyphr_keys::KeyAlgorithm::Ed25519, &ed_der)
            .unwrap();
    let (_, ed_pub) =
        cyphr_dnssec::algorithms::dnskey_public_key_bytes(&ed_mat.public_key().unwrap()).unwrap();
    let ed_key_text = format!(
        "; BIND test key\nexample.org. IN DNSKEY 256 3 15 {}\n",
        encode_base64_strict(&ed_pub)
    );
    let ed_priv_text = format!(
        "Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\nPrivateKey: {}\n",
        encode_base64_strict(&ed_seed)
    );
    let imported = import_bind_key(&ed_key_text, &ed_priv_text).unwrap();
    assert_eq!(imported.dnskey().algorithm, 15);
    let msg = b"bind-import-test";
    let sig = imported.sign_bytes(msg).unwrap();
    let ds = imported
        .ds(&name("example.org."), DigestType::SHA256)
        .unwrap();
    assert_eq!(ds.digest.len(), 32);
    assert_eq!(sig.len(), 64);

    // Also verify invalid/mismatched algorithm rejected cleanly.
    let bad_priv = format!(
        "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {}\n",
        encode_base64_strict(&p256_d)
    );
    assert!(import_bind_key(&ed_key_text, &bad_priv).is_err());
}
