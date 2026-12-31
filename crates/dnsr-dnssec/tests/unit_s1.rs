//! Unit tests covering typed DNSSEC trust-state wrappers, canonical `NSEC` denial semantics,
//! RFC 6840 section 5.2 unsupported DS handling, RFC 5011 lifecycle, and RFC 7646 NTA store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;

use dnsr_dnssec::{
    AnchorState, DEFAULT_ADD_HOLD_DOWN_SECS, DNSKEY_FLAG_REVOKE, DelegationSecurity, DenialKind,
    DigestType, DnssecAlgorithm, DnssecError, InsecureReason, NegativeTrustAnchorStore,
    Rfc5011Tracker, RingCryptoProvider, SignedNsecRrset, ValidationStatus, authenticate_dnskey_set,
    build_rrsig_signed_data, classify_delegation_ds, compute_ds_digest, compute_key_tag,
    nsec_covers, validate_nsec_denial, validate_rrset_with_keys,
};
use dnsr_proto::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Dnskey, Ds, Name, Nsec, RData,
    RecordClass, RecordType, Rrsig, TypeBitmap,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

fn gen_p256(sep: bool) -> (Dnskey, EcdsaKeyPair) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let raw_pub = kp.public_key().as_ref();
    let flags = if sep {
        DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP
    } else {
        DNSKEY_FLAG_ZONE_KEY
    };
    let dk = Dnskey::new(
        flags,
        DNSKEY_PROTOCOL_DNSSEC,
        DnssecAlgorithm::ECDSAP256SHA256.to_u8(),
        Box::from(&raw_pub[1..]),
    );
    (dk, kp)
}

fn make_ds(zone: &Name, dk: &Dnskey) -> Ds {
    let digest = compute_ds_digest(zone, dk, DigestType::SHA256).unwrap();
    Ds {
        key_tag: compute_key_tag(dk),
        algorithm: dk.algorithm,
        digest_type: DigestType::SHA256.to_u8(),
        digest: Box::from(digest.as_slice()),
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_rrset(
    kp: &EcdsaKeyPair,
    dk: &Dnskey,
    signer: &Name,
    owner: &Name,
    rtype: RecordType,
    labels: u8,
    rdatas: &[RData],
    inception: u32,
    expiration: u32,
) -> Rrsig {
    let rng = SystemRandom::new();
    let mut sig = Rrsig {
        type_covered: rtype,
        algorithm: dk.algorithm,
        labels,
        original_ttl: 300,
        signature_expiration: expiration,
        signature_inception: inception,
        key_tag: compute_key_tag(dk),
        signer_name: signer.clone(),
        signature: Box::from(&[][..]),
    };
    let input = build_rrsig_signed_data(&sig, owner, RecordClass::IN, rdatas).unwrap();
    sig.signature = Box::from(kp.sign(&rng, &input).unwrap().as_ref());
    sig
}

#[test]
fn full_chain_ds_ksk_zsk_rrset_and_canonical_nsec_denials() {
    let zone = name("example.org.");
    let now = 1_700_000_500u32;
    let provider = RingCryptoProvider;

    let (ksk, ksk_kp) = gen_p256(true);
    let (zsk, zsk_kp) = gen_p256(false);
    let ds = make_ds(&zone, &ksk);
    let dnskeys = vec![ksk.clone(), zsk.clone()];
    let dnskey_rdatas: Vec<RData> = dnskeys.iter().cloned().map(RData::DNSKEY).collect();
    let dnskey_sig = sign_rrset(
        &ksk_kp,
        &ksk,
        &zone,
        &zone,
        RecordType::DNSKEY,
        u8::try_from(zone.label_count()).unwrap(),
        &dnskey_rdatas,
        now - 60,
        now + 600,
    );

    let auth_keys =
        authenticate_dnskey_set(&zone, &dnskeys, &[dnskey_sig], &[ds], now, &provider).unwrap();
    assert_eq!(auth_keys.zone(), &zone);
    assert_eq!(auth_keys.keys().len(), 2);

    // ZSK signs an A RRset -> ValidatedRrset succeeds.
    let www = name("www.example.org.");
    let a_rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 10))];
    let a_sig = sign_rrset(
        &zsk_kp,
        &zsk,
        &zone,
        &www,
        RecordType::A,
        u8::try_from(www.label_count()).unwrap(),
        &a_rdatas,
        now - 60,
        now + 300,
    );
    let validated = validate_rrset_with_keys(
        &www,
        RecordClass::IN,
        RecordType::A,
        &a_rdatas,
        &[a_sig],
        &auth_keys,
        now,
        &provider,
    )
    .unwrap();
    assert_eq!(validated.owner(), &www);
    assert_eq!(validated.rdatas(), a_rdatas.as_slice());

    // 1. Valid NoData: owner NSEC at www.example.org. has AAAA (28) only, omitting A & CNAME.
    let nodata_nsec = vec![RData::NSEC(Nsec {
        next_domain_name: name("zzz.example.org."),
        type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 4, 0, 0, 0, 0x08]).unwrap(),
    })];
    let nodata_sig = sign_rrset(
        &zsk_kp,
        &zsk,
        &zone,
        &www,
        RecordType::NSEC,
        u8::try_from(www.label_count()).unwrap(),
        &nodata_nsec,
        now - 60,
        now + 300,
    );
    let proof = validate_nsec_denial(
        &www,
        RecordType::A,
        DenialKind::NoData,
        &[SignedNsecRrset {
            owner: &www,
            rdatas: &nodata_nsec,
            rrsigs: &[nodata_sig],
        }],
        &auth_keys,
        now,
        &provider,
    )
    .unwrap();
    assert_eq!(proof.kind(), DenialKind::NoData);

    // 2. Valid ENT NoData: sub.example.org. between example.org. and a.sub.example.org.
    let ent = name("sub.example.org.");
    let ent_nsec = vec![RData::NSEC(Nsec {
        next_domain_name: name("a.sub.example.org."),
        type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(),
    })];
    let ent_sig = sign_rrset(
        &zsk_kp,
        &zsk,
        &zone,
        &zone,
        RecordType::NSEC,
        u8::try_from(zone.label_count()).unwrap(),
        &ent_nsec,
        now - 60,
        now + 300,
    );
    let ent_proof = validate_nsec_denial(
        &ent,
        RecordType::A,
        DenialKind::NoData,
        &[SignedNsecRrset {
            owner: &zone,
            rdatas: &ent_nsec,
            rrsigs: &[ent_sig],
        }],
        &auth_keys,
        now,
        &provider,
    )
    .unwrap();
    assert_eq!(ent_proof.kind(), DenialKind::NoData);

    // 3. Valid NXDOMAIN: example.org. -> zzz.example.org. covers missing.example.org. and *.example.org.
    let missing = name("missing.example.org.");
    let nxd_nsec = vec![RData::NSEC(Nsec {
        next_domain_name: name("zzz.example.org."),
        type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(),
    })];
    let nxd_sig = sign_rrset(
        &zsk_kp,
        &zsk,
        &zone,
        &zone,
        RecordType::NSEC,
        u8::try_from(zone.label_count()).unwrap(),
        &nxd_nsec,
        now - 60,
        now + 300,
    );
    let nxd_proof = validate_nsec_denial(
        &missing,
        RecordType::A,
        DenialKind::NxDomain,
        &[SignedNsecRrset {
            owner: &zone,
            rdatas: &nxd_nsec,
            rrsigs: &[nxd_sig],
        }],
        &auth_keys,
        now,
        &provider,
    )
    .unwrap();
    assert_eq!(nxd_proof.kind(), DenialKind::NxDomain);

    // 4. Reject validly signed NSEC that covers missing.example.org. but NOT *.example.org.!
    let partial_owner = name("c.example.org.");
    let partial_nsec = vec![RData::NSEC(Nsec {
        next_domain_name: name("zzz.example.org."),
        type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(),
    })];
    let partial_sig = sign_rrset(
        &zsk_kp,
        &zsk,
        &zone,
        &partial_owner,
        RecordType::NSEC,
        u8::try_from(partial_owner.label_count()).unwrap(),
        &partial_nsec,
        now - 60,
        now + 300,
    );
    let bad_nxd = validate_nsec_denial(
        &missing,
        RecordType::A,
        DenialKind::NxDomain,
        &[SignedNsecRrset {
            owner: &partial_owner,
            rdatas: &partial_nsec,
            rrsigs: &[partial_sig],
        }],
        &auth_keys,
        now,
        &provider,
    );
    assert!(matches!(bad_nxd, Err(ValidationStatus::Bogus(_))));

    // 5. Valid UnsignedDelegation: NS (2) set, SOA (6) clear, DS (43) clear -> byte 0 = 0x20.
    let deleg = name("unsigned.example.org.");
    let deleg_nsec = vec![RData::NSEC(Nsec {
        next_domain_name: name("zzz.example.org."),
        type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x20]).unwrap(),
    })];
    let deleg_sig = sign_rrset(
        &zsk_kp,
        &zsk,
        &zone,
        &deleg,
        RecordType::NSEC,
        u8::try_from(deleg.label_count()).unwrap(),
        &deleg_nsec,
        now - 60,
        now + 300,
    );
    let deleg_proof = validate_nsec_denial(
        &deleg,
        RecordType::A,
        DenialKind::UnsignedDelegation,
        &[SignedNsecRrset {
            owner: &deleg,
            rdatas: &deleg_nsec,
            rrsigs: &[deleg_sig],
        }],
        &auth_keys,
        now,
        &provider,
    )
    .unwrap();
    assert_eq!(deleg_proof.kind(), DenialKind::UnsignedDelegation);

    // 6. Wraparound NSEC interval back to zone apex.
    assert!(nsec_covers(
        &name("zzz.example.org."),
        &zone,
        &name("zzzz.example.org."),
        &zone
    ));
    assert!(!nsec_covers(&name("zzz.example.org."), &zone, &zone, &zone));
}

#[test]
fn rfc6840_unsupported_ds_becomes_authenticated_insecure() {
    let provider = RingCryptoProvider;
    assert_eq!(
        classify_delegation_ds(&[], &provider),
        DelegationSecurity::AuthenticatedInsecure {
            reason: InsecureReason::NoDsProof
        }
    );

    let unsupported = Ds {
        key_tag: 1234,
        algorithm: 99,
        digest_type: 2,
        digest: Box::from(&[0xAAu8; 32][..]),
    };
    assert_eq!(
        classify_delegation_ds(std::slice::from_ref(&unsupported), &provider),
        DelegationSecurity::AuthenticatedInsecure {
            reason: InsecureReason::UnsupportedDsAlgorithms
        }
    );

    let supported = Ds {
        key_tag: 5678,
        algorithm: DnssecAlgorithm::ECDSAP256SHA256.to_u8(),
        digest_type: DigestType::SHA256.to_u8(),
        digest: Box::from(&[0xBBu8; 32][..]),
    };
    assert_eq!(
        classify_delegation_ds(&[unsupported, supported.clone()], &provider),
        DelegationSecurity::Secure(vec![supported])
    );
}

#[test]
fn rfc5011_hold_down_revoke_and_clock_rollback_guard() {
    let root = name(".");
    let (k1, _) = gen_p256(true);
    let (k2, _) = gen_p256(true);
    let mut tracker = Rfc5011Tracker::with_defaults();
    let t0 = 1_700_000_000u64;
    tracker.seed_valid(root.clone(), k1.clone(), t0);
    let gen0 = tracker.generation();

    // New SEP key k2 enters AddPend and does not become Valid before 30 days.
    tracker
        .observe_authenticated_dnskeys(&root, &[k1.clone(), k2.clone()], t0 + 10)
        .unwrap();
    assert_eq!(tracker.valid_anchors_for(&root).len(), 1);
    tracker
        .observe_authenticated_dnskeys(
            &root,
            &[k1.clone(), k2.clone()],
            t0 + DEFAULT_ADD_HOLD_DOWN_SECS,
        )
        .unwrap();
    assert_eq!(tracker.valid_anchors_for(&root).len(), 1);

    // Clock rollback is rejected without mutating timers or state.
    let err = tracker.observe_authenticated_dnskeys(&root, &[k1.clone(), k2.clone()], t0);
    assert!(matches!(err, Err(DnssecError::ClockRollback { .. })));

    // After full hold-down elapses, k2 transitions to Valid and bumps generation.
    tracker
        .observe_authenticated_dnskeys(
            &root,
            &[k1.clone(), k2.clone()],
            t0 + 10 + DEFAULT_ADD_HOLD_DOWN_SECS,
        )
        .unwrap();
    assert_eq!(tracker.valid_anchors_for(&root).len(), 2);
    assert!(tracker.generation() > gen0);

    // REVOKE bit transitions k1 immediately to Revoked.
    let gen_before_revoke = tracker.generation();
    let mut k1_revoked = k1;
    k1_revoked.flags |= DNSKEY_FLAG_REVOKE;
    tracker
        .observe_authenticated_dnskeys(
            &root,
            &[k1_revoked, k2],
            t0 + 20 + DEFAULT_ADD_HOLD_DOWN_SECS,
        )
        .unwrap();
    assert_eq!(tracker.valid_anchors_for(&root).len(), 1);
    assert!(
        tracker
            .entries()
            .iter()
            .any(|e| e.state == AnchorState::Revoked)
    );
    assert!(tracker.generation() > gen_before_revoke);
}

#[test]
fn rfc7646_nta_expiry_bumps_generation() {
    let zone = name("broken.example.");
    let sub = name("www.broken.example.");
    let mut store = NegativeTrustAnchorStore::new();
    let g0 = store.generation();

    store.add(zone, 1000, "emergency rollover");
    let g1 = store.generation();
    assert!(g1 > g0);
    assert!(store.is_active(&sub, 999));
    assert!(!store.is_active(&sub, 1000));

    assert!(!store.prune_expired(999));
    assert_eq!(store.generation(), g1);
    assert!(store.prune_expired(1000));
    assert!(store.generation() > g1);
    assert!(store.is_empty());
}
