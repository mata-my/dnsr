//! Security regression tests for DNSSEC validation, trust chains, and TSIG verification.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;

use dnsr_dnssec::{
    DEFAULT_MAX_TSIG_FUDGE, DNSKEY_FLAG_REVOKE, DenialKind, DigestType, NSEC3_HASH_SHA1,
    Nsec3ValidationConfig, RingCryptoProvider, SignedNsec3Rrset, SigningKeyPair, TrustAnchor,
    TrustAnchorStore, TsigAlgorithm, TsigError, TsigKey, ValidationStatus, ZoneSigner,
    authenticate_dnskey_set, build_zonemd_sha384_rdata, compute_ds_digest, compute_key_tag,
    compute_zonemd_sha384, decode_base64_strict, nsec3_hash, nsec3_owner_name, sign_message,
    validate_nsec3_denial, validate_rrset, validate_rrset_with_expiration, verify_message,
    verify_message_with_max_fudge, verify_rrsig, verify_zonemd_sha384,
};
use dnsr_proto::{
    Ds, HeaderFlags, MessageBuilder, Name, Nsec3, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, Serial, Soa, Ttl, TypeBitmap, WireWriter,
};

const NOW: u32 = 1_700_000_000;
const INCEPTION: u32 = NOW - 3600;
const EXPIRATION: u32 = NOW + 3600;

fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

fn make_ds(zone: &Name, ksk: &dnsr_proto::Dnskey) -> Ds {
    let digest = compute_ds_digest(zone, ksk, DigestType::SHA256).unwrap();
    Ds {
        key_tag: compute_key_tag(ksk),
        algorithm: ksk.algorithm,
        digest_type: DigestType::SHA256.to_u8(),
        digest: Box::from(digest.as_slice()),
    }
}

fn anchor_store(zone: &Name, ksk: &dnsr_proto::Dnskey) -> TrustAnchorStore {
    let mut store = TrustAnchorStore::new();
    store.add(TrustAnchor {
        zone: zone.clone(),
        ds: make_ds(zone, ksk),
    });
    store
}

/// DNSSEC-01: subdomain signer under an ancestor trust anchor must fail closed (`Bogus`)
/// when no exact-zone trust anchor authenticates the subdomain DNSKEY.
#[test]
fn dnssec01_rejects_unanchored_subdomain_signer_under_ancestor_anchor() {
    let root = name(".");
    let attacker_zone = name("victim.example.");
    let target = name("www.victim.example.");

    let root_ksk = SigningKeyPair::generate_ed25519(true).unwrap();
    let attacker_key = SigningKeyPair::generate_ed25519(false).unwrap();
    let anchors = anchor_store(&root, root_ksk.dnskey());

    let rdatas = vec![RData::A(Ipv4Addr::new(198, 51, 100, 66))];
    let forged_sig = ZoneSigner::sign_rrset(
        &attacker_zone,
        &target,
        RecordClass::IN,
        RecordType::A,
        300,
        &rdatas,
        &attacker_key,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();

    let status = validate_rrset(
        &target,
        RecordClass::IN,
        RecordType::A,
        &rdatas,
        &[forged_sig],
        &[attacker_key.dnskey().clone()],
        &anchors,
        NOW,
    );
    assert!(
        matches!(status, ValidationStatus::Bogus(_)),
        "expected Bogus for unanchored subdomain signer, got {status:?}"
    );
}

/// DNSSEC-02: validate_rrset_with_expiration returns the winning RRSIG expiration without
/// forcing callers to re-verify all signature/key combinations.
#[test]
fn dnssec02_returns_winning_sig_expiration_and_filters_mismatched_keys() {
    let zone = name("example.");
    let owner = name("www.example.");
    let ksk = SigningKeyPair::generate_ed25519(true).unwrap();
    let decoy = SigningKeyPair::generate_ed25519(false).unwrap();
    let anchors = anchor_store(&zone, ksk.dnskey());
    let rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 10))];
    let sig = ZoneSigner::sign_rrset(
        &zone,
        &owner,
        RecordClass::IN,
        RecordType::A,
        300,
        &rdatas,
        &ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();

    let (status, exp) = validate_rrset_with_expiration(
        &owner,
        RecordClass::IN,
        RecordType::A,
        &rdatas,
        &[sig],
        &[decoy.dnskey().clone(), ksk.dnskey().clone()],
        &anchors,
        NOW,
    );
    assert_eq!(status, ValidationStatus::Secure);
    assert_eq!(exp, Some(EXPIRATION));
}

/// DNSSEC-03: NSEC3 opt-out NoData proof must be accepted for `DS` (RFC 5155 §8.6)
/// and rejected as `Bogus` for non-`DS` query types (`A`, `TXT`).
#[test]
fn dnssec03_nsec3_opt_out_nodata_only_allowed_for_ds() {
    let zone = name("example.");
    let unsigned_child = name("deleg.example.");
    let ksk = SigningKeyPair::generate_ed25519(true).unwrap();
    let zsk = SigningKeyPair::generate_ed25519(false).unwrap();
    let provider = RingCryptoProvider;

    let dnskeys = vec![ksk.dnskey().clone(), zsk.dnskey().clone()];
    let ds = make_ds(&zone, ksk.dnskey());
    let dnskey_rdatas: Vec<RData> = dnskeys.iter().cloned().map(RData::DNSKEY).collect();
    let dnskey_sig = ZoneSigner::sign_rrset(
        &zone,
        &zone,
        RecordClass::IN,
        RecordType::DNSKEY,
        300,
        &dnskey_rdatas,
        &ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let auth_keys =
        authenticate_dnskey_set(&zone, &dnskeys, &[dnskey_sig], &[ds], NOW, &provider).unwrap();

    let zone_hash = nsec3_hash(&zone, NSEC3_HASH_SHA1, 0, &[]).unwrap();
    // Single wrapping opt-out NSEC3 owner at the zone apex covers every other hash (including
    // `deleg.example.`), forming a minimal RFC 5155 §8.6 opt-out proof.
    let apex_owner = nsec3_owner_name(&zone, &zone_hash).unwrap();
    let nsec3_rdata = Nsec3 {
        hash_algorithm: NSEC3_HASH_SHA1,
        flags: 0x01, // opt-out
        iterations: 0,
        salt: Box::from(&[][..]),
        next_hashed_owner_name: Box::from(zone_hash.as_slice()),
        // Window 0, len 1, bits 2 (NS = 0x20) | 6 (SOA = 0x02) = 0x22.
        type_bitmaps: TypeBitmap::from_wire_nsec3(&[0x00, 0x01, 0x22]).unwrap(),
    };
    let nsec3_rdatas = vec![RData::NSEC3(nsec3_rdata)];
    let nsec3_sig = ZoneSigner::sign_rrset(
        &zone,
        &apex_owner,
        RecordClass::IN,
        RecordType::NSEC3,
        300,
        &nsec3_rdatas,
        &zsk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    let sigs = [nsec3_sig];
    let rrsets = [SignedNsec3Rrset {
        owner: &apex_owner,
        rdatas: &nsec3_rdatas,
        rrsigs: &sigs,
    }];

    // DS -> accepted
    let mut budget_ds = 64u32;
    let ds_res = validate_nsec3_denial(
        &unsigned_child,
        RecordType::DS,
        DenialKind::NoData,
        &rrsets,
        false,
        &auth_keys,
        Nsec3ValidationConfig::default(),
        &mut budget_ds,
        NOW,
        &provider,
    );
    assert!(ds_res.is_ok(), "DS opt-out NODATA must succeed: {ds_res:?}");

    // A -> rejected
    let mut budget_a = 64u32;
    let a_res = validate_nsec3_denial(
        &unsigned_child,
        RecordType::A,
        DenialKind::NoData,
        &rrsets,
        false,
        &auth_keys,
        Nsec3ValidationConfig::default(),
        &mut budget_a,
        NOW,
        &provider,
    );
    assert!(
        matches!(a_res, Err(ValidationStatus::Bogus(_))),
        "A opt-out NODATA must be Bogus, got {a_res:?}"
    );

    // TXT -> rejected
    let mut budget_txt = 64u32;
    let txt_res = validate_nsec3_denial(
        &unsigned_child,
        RecordType::TXT,
        DenialKind::NoData,
        &rrsets,
        false,
        &auth_keys,
        Nsec3ValidationConfig::default(),
        &mut budget_txt,
        NOW,
        &provider,
    );
    assert!(
        matches!(txt_res, Err(ValidationStatus::Bogus(_))),
        "TXT opt-out NODATA must be Bogus, got {txt_res:?}"
    );
}

/// DNSSEC-04: revoked DNSKEY (`DNSKEY_FLAG_REVOKE`) must be rejected by both `verify_rrsig`
/// and `validate_rrset`.
#[test]
fn dnssec04_revoked_dnskey_rejected_in_verify_and_validate() {
    let zone = name("example.");
    let owner = name("www.example.");
    let ksk = SigningKeyPair::generate_ed25519(true).unwrap();
    let rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 20))];
    let sig = ZoneSigner::sign_rrset(
        &zone,
        &owner,
        RecordClass::IN,
        RecordType::A,
        300,
        &rdatas,
        &ksk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();

    let mut revoked = ksk.dnskey().clone();
    revoked.flags |= DNSKEY_FLAG_REVOKE;
    let anchors = anchor_store(&zone, &revoked);

    assert!(matches!(
        verify_rrsig(&sig, &revoked, &owner, RecordClass::IN, &rdatas, NOW),
        ValidationStatus::Bogus(_)
    ));
    assert!(matches!(
        validate_rrset(
            &owner,
            RecordClass::IN,
            RecordType::A,
            &rdatas,
            &[sig],
            &[revoked],
            &anchors,
            NOW,
        ),
        ValidationStatus::Bogus(_)
    ));
}

/// DNSSEC-06: ZONEMD verification must reject records whose serial differs from the apex SOA.
#[test]
fn dnssec06_zonemd_rejects_soa_serial_mismatch() {
    let origin = name("zonemd.example.");
    let mut records = vec![
        ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SOA(Soa {
                mname: name("ns1.zonemd.example."),
                rname: name("hm.zonemd.example."),
                serial: Serial::new(42),
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 300,
            }),
        ),
        ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 42)),
        ),
    ];
    let digest = compute_zonemd_sha384(&records, &origin).unwrap();

    let mut wrong_serial = records.clone();
    wrong_serial.push(ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        build_zonemd_sha384_rdata(41, &digest),
    ));
    assert!(!verify_zonemd_sha384(&wrong_serial, &origin).unwrap());

    records.push(ResourceRecord::new(
        origin.clone(),
        RecordClass::IN,
        Ttl::from_wire(300),
        build_zonemd_sha384_rdata(42, &digest),
    ));
    assert!(verify_zonemd_sha384(&records, &origin).unwrap());
}

/// DNSSEC-07: wildcard RRsets signed by `ZoneSigner::sign_rrset` must omit the `*` label from
/// `RRSIG.labels` (RFC 4034 §3.1.3) and verify cleanly.
#[test]
fn dnssec07_wildcard_rrsig_labels_exclude_asterisk() {
    let zone = name("example.");
    let wc_owner = name("*.wild.example.");
    let zsk = SigningKeyPair::generate_ed25519(false).unwrap();
    let rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 77))];
    let sig = ZoneSigner::sign_rrset(
        &zone,
        &wc_owner,
        RecordClass::IN,
        RecordType::A,
        300,
        &rdatas,
        &zsk,
        INCEPTION,
        EXPIRATION,
    )
    .unwrap();
    assert_eq!(
        sig.labels, 2,
        "wildcard `*.wild.example.` must have labels=2"
    );
    assert_eq!(
        verify_rrsig(&sig, zsk.dnskey(), &wc_owner, RecordClass::IN, &rdatas, NOW),
        ValidationStatus::Secure
    );
}

/// DNSSEC-08: strict base64 decoding must reject non-zero trailing padding bits.
#[test]
fn dnssec08_decode_base64_strict_rejects_nonzero_padding_bits() {
    // Valid 1-byte encoding of 0x61 ('a') is "YQ==" (v1=16, low 4 bits = 0).
    assert_eq!(decode_base64_strict("YQ==").unwrap(), b"a");
    // "YR==" has non-zero low bit in second char (v1=17).
    assert!(decode_base64_strict("YR==").is_err());

    // Valid 2-byte encoding of "ab" is "YWI=" (v2=8, low 2 bits = 0).
    assert_eq!(decode_base64_strict("YWI=").unwrap(), b"ab");
    // "YWJ=" has non-zero low bit in third char (v2=9).
    assert!(decode_base64_strict("YWJ=").is_err());
}

/// DNSSEC-09: oversized TSIG fudge values must be capped at `DEFAULT_MAX_TSIG_FUDGE` (300s).
#[test]
fn dnssec09_tsig_verify_caps_oversized_fudge() {
    let key = TsigKey::new(
        name("test-key."),
        TsigAlgorithm::HmacSha256,
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let mut query = [0u8; 256];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut query, ResourceLimits::DEFAULT),
        0x1122,
        HeaderFlags::query(false),
        false,
    )
    .unwrap();
    mb.push_question(&Question::new(
        name("example."),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let qlen = mb.finish().unwrap();

    let signed_at = 1_700_000_000u64;
    let mut signed = [0u8; 512];
    let (slen, _) =
        sign_message(&query[..qlen], &key, signed_at, u16::MAX, None, &mut signed).unwrap();

    // 400s skew exceeds DEFAULT_MAX_TSIG_FUDGE (300s) even though message requests fudge=65535.
    let err = verify_message(&signed[..slen], &key, signed_at + 400, None).unwrap_err();
    assert!(
        matches!(err, TsigError::BadTime),
        "expected BadTime, got {err:?}"
    );
    assert_eq!(DEFAULT_MAX_TSIG_FUDGE, 300);

    // Within 300s still succeeds.
    assert!(verify_message(&signed[..slen], &key, signed_at + 300, None).is_ok());

    // Explicit wider policy works when caller opts in.
    assert!(
        verify_message_with_max_fudge(&signed[..slen], &key, signed_at + 400, None, 600).is_ok()
    );
}
