//! RFC 4034 canonical `RRSIG` verification and RFC 4035 section 5 validation outcomes.

use std::cmp::Ordering;

use cyphr_dnssec::algorithms::{
    DnssecAlgorithm as CyphrDnssecAlgorithm, DnssecPolicy, dnssec_verify,
};
use dnsr_proto::{
    Dnskey, Name, RData, RecordClass, RecordType, ResourceLimits, Rrsig, Serial, WireWriter,
};

use crate::error::DnssecError;
use crate::lifecycle::DNSKEY_FLAG_REVOKE;
use crate::trust::{
    DnssecAlgorithm, TrustAnchorStore, canonical_lowercase_wire, compute_key_tag,
    verify_ds_matches_dnskey,
};

/// Maximum single RDATA canonical buffer size (RFC 1035 section 4.1.3).
const MAX_RDATA_WIRE_LEN: usize = u16::MAX as usize;

/// Maximum number of cryptographic signature verifications attempted per RRset (bounds
/// quadratic `RRSIG x DNSKEY` work against KeyTrap-style CPU exhaustion, CVE-2023-50387).
pub const MAX_SIG_VERIFICATIONS_PER_RRSET: usize = 32;

/// DNSSEC validation outcome per RFC 4035 section 5.
///
/// Implementations must never silently downgrade [`Self::Bogus`] to [`Self::Insecure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValidationStatus {
    /// Cryptographic chain of trust verified cleanly.
    Secure,
    /// Provably unsigned outside any covering trust anchor.
    Insecure,
    /// Validation failed (tampered data, bad signature, expired window, or missing expected proof).
    Bogus(&'static str),
    /// Cannot determine validity due to unsupported algorithm or missing cryptographic capability.
    Indeterminate(&'static str),
    /// DNSSEC validation was disabled or not performed for this lookup.
    Unvalidated,
}

/// Constructs the RFC 4034 section 6.2 / 6.3 canonical signing input for `rrsig` covering an RRset.
pub fn build_rrsig_signed_data(
    rrsig: &Rrsig,
    rrset_owner: &Name,
    rrset_class: RecordClass,
    rdatas: &[RData],
) -> Result<Vec<u8>, DnssecError> {
    if rdatas.is_empty() {
        return Err(DnssecError::InvalidRrsig(
            "cannot build signing input for empty RRset",
        ));
    }

    let owner_wire = canonical_rrsig_owner(rrset_owner, &rrsig.signer_name, rrsig.labels)?;
    let mut canonical_rdatas: Vec<Vec<u8>> = Vec::with_capacity(rdatas.len());
    let mut scratch = vec![0u8; MAX_RDATA_WIRE_LEN];
    for rdata in rdatas {
        let mut writer = WireWriter::new(&mut scratch, ResourceLimits::DEFAULT);
        let written = rdata.encode_canonical(&mut writer)?;
        let Some(bytes) = scratch.get(..written) else {
            return Err(DnssecError::InvalidRrsig(
                "canonical RDATA exceeded scratch buffer",
            ));
        };
        canonical_rdatas.push(bytes.to_vec());
    }
    canonical_rdatas.sort();
    canonical_rdatas.dedup();

    let mut out = Vec::new();
    out.extend_from_slice(&rrsig.type_covered.to_u16().to_be_bytes());
    out.push(rrsig.algorithm);
    out.push(rrsig.labels);
    out.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
    out.extend_from_slice(&rrsig.signature_expiration.to_be_bytes());
    out.extend_from_slice(&rrsig.signature_inception.to_be_bytes());
    out.extend_from_slice(&rrsig.key_tag.to_be_bytes());
    out.extend_from_slice(&canonical_lowercase_wire(&rrsig.signer_name));

    let type_bytes = rrsig.type_covered.to_u16().to_be_bytes();
    let class_bytes = rrset_class.to_u16().to_be_bytes();
    let ttl_bytes = rrsig.original_ttl.to_be_bytes();

    for rdata_wire in canonical_rdatas {
        let rdlen = u16::try_from(rdata_wire.len())
            .map_err(|_| DnssecError::InvalidRrsig("canonical RDATA exceeds u16 length"))?;
        out.extend_from_slice(&owner_wire);
        out.extend_from_slice(&type_bytes);
        out.extend_from_slice(&class_bytes);
        out.extend_from_slice(&ttl_bytes);
        out.extend_from_slice(&rdlen.to_be_bytes());
        out.extend_from_slice(&rdata_wire);
    }

    Ok(out)
}

fn canonical_rrsig_owner(
    rrset_owner: &Name,
    signer_name: &Name,
    sig_labels: u8,
) -> Result<Vec<u8>, DnssecError> {
    if !rrset_owner
        .as_name_ref()
        .is_subdomain_of(signer_name.as_name_ref())
    {
        return Err(DnssecError::InvalidRrsig(
            "RRSIG signer name does not cover owner",
        ));
    }
    let owner_label_count = rrset_owner.label_count();
    let signer_label_count = signer_name.label_count();
    let expected = usize::from(sig_labels);
    if expected > owner_label_count {
        return Err(DnssecError::InvalidRrsig(
            "RRSIG labels exceed owner label count",
        ));
    }
    if expected < signer_label_count {
        return Err(DnssecError::InvalidRrsig(
            "RRSIG labels below signer zone label count",
        ));
    }
    if expected == owner_label_count {
        return Ok(canonical_lowercase_wire(rrset_owner));
    }

    // Wildcard synthesis (RFC 4034 section 3.1.3): `*.` followed by rightmost `sig_labels` labels.
    let mut out = Vec::with_capacity(rrset_owner.wire_len().saturating_add(2));
    out.push(1);
    out.push(b'*');
    let skip = owner_label_count.saturating_sub(expected);
    for label in rrset_owner.as_name_ref().labels().skip(skip) {
        let raw = label.as_bytes();
        out.push(u8::try_from(raw.len()).unwrap_or(0));
        for &b in raw {
            out.push(b.to_ascii_lowercase());
        }
    }
    out.push(0);
    // Defense-in-depth: synthesized wildcard owner must remain inside signer's zone.
    if !dnsr_proto::NameRef::from_wire_uncompressed(&out)
        .is_ok_and(|syn| syn.is_subdomain_of(signer_name.as_name_ref()))
    {
        return Err(DnssecError::InvalidRrsig(
            "synthesized wildcard owner escapes signer zone",
        ));
    }
    Ok(out)
}

fn sig_window_valid(rrsig: &Rrsig, now_epoch_secs: u32) -> bool {
    let now = Serial::new(now_epoch_secs);
    let inception = Serial::new(rrsig.signature_inception);
    let expiration = Serial::new(rrsig.signature_expiration);
    let after_inception = matches!(
        inception.rfc1982_cmp(now),
        Some(Ordering::Less | Ordering::Equal)
    );
    let before_expiration = matches!(
        now.rfc1982_cmp(expiration),
        Some(Ordering::Less | Ordering::Equal)
    );
    after_inception && before_expiration
}

/// Verifies a single `RRSIG` against `dnskey` at caller-supplied `now_epoch_secs` (deterministic).
#[must_use]
pub fn verify_rrsig(
    rrsig: &Rrsig,
    dnskey: &Dnskey,
    rrset_owner: &Name,
    rrset_class: RecordClass,
    rdatas: &[RData],
    now_epoch_secs: u32,
) -> ValidationStatus {
    if !rrset_owner
        .as_name_ref()
        .is_subdomain_of(rrsig.signer_name.as_name_ref())
    {
        return ValidationStatus::Bogus("RRSIG signer name does not cover owner");
    }
    if usize::from(rrsig.labels) < rrsig.signer_name.label_count() {
        return ValidationStatus::Bogus("RRSIG labels below signer zone label count");
    }
    if !dnskey.is_dnssec_protocol() {
        return ValidationStatus::Bogus("DNSKEY protocol is not 3");
    }
    if !dnskey.is_zone_key() {
        return ValidationStatus::Bogus("DNSKEY zone key bit is not set");
    }
    if (dnskey.flags & DNSKEY_FLAG_REVOKE) != 0 {
        return ValidationStatus::Bogus("DNSKEY is revoked");
    }
    if dnskey.algorithm != rrsig.algorithm {
        return ValidationStatus::Bogus("DNSKEY algorithm does not match RRSIG");
    }
    if compute_key_tag(dnskey) != rrsig.key_tag {
        return ValidationStatus::Bogus("DNSKEY key tag does not match RRSIG");
    }

    let algo = DnssecAlgorithm::from_u8(rrsig.algorithm);
    if !matches!(
        algo,
        DnssecAlgorithm::RSASHA256
            | DnssecAlgorithm::RSASHA512
            | DnssecAlgorithm::ECDSAP256SHA256
            | DnssecAlgorithm::ECDSAP384SHA384
            | DnssecAlgorithm::ED25519
    ) {
        return ValidationStatus::Indeterminate("unsupported DNSSEC algorithm");
    }

    if !sig_window_valid(rrsig, now_epoch_secs) {
        return ValidationStatus::Bogus("signature outside validity window");
    }

    let Ok(signed_data) = build_rrsig_signed_data(rrsig, rrset_owner, rrset_class, rdatas) else {
        return ValidationStatus::Bogus("failed to construct canonical signing input");
    };

    verify_raw_signature(algo, &dnskey.public_key, &signed_data, &rrsig.signature)
}

pub(crate) fn verify_raw_signature(
    algo: DnssecAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> ValidationStatus {
    let policy = DnssecPolicy::modern();
    let (cyphr_alg, err_msg) = match algo {
        DnssecAlgorithm::ECDSAP256SHA256 => (
            CyphrDnssecAlgorithm::EcdsaP256Sha256,
            "ECDSA P-256 signature verification failed",
        ),
        DnssecAlgorithm::ECDSAP384SHA384 => (
            CyphrDnssecAlgorithm::EcdsaP384Sha384,
            "ECDSA P-384 signature verification failed",
        ),
        DnssecAlgorithm::ED25519 => (
            CyphrDnssecAlgorithm::Ed25519,
            "Ed25519 signature verification failed",
        ),
        DnssecAlgorithm::RSASHA256 => (
            CyphrDnssecAlgorithm::RsaSha256,
            "RSA-SHA256 signature verification failed",
        ),
        DnssecAlgorithm::RSASHA512 => (
            CyphrDnssecAlgorithm::RsaSha512,
            "RSA-SHA512 signature verification failed",
        ),
        _ => return ValidationStatus::Indeterminate("unsupported DNSSEC algorithm"),
    };
    if dnssec_verify(cyphr_alg, public_key, &policy, message, signature).is_ok() {
        ValidationStatus::Secure
    } else {
        ValidationStatus::Bogus(err_msg)
    }
}

/// Validates an RRset against `rrsigs`, `dnskeys`, and `trust_anchors` at `now_epoch_secs`.
///
/// Distinguishes `Secure`, `Insecure`, `Bogus`, and `Indeterminate` without silently
/// downgrading `Bogus` responses. Fail-closed: an anchored owner whose signer lacks an exact-zone
/// trust anchor cannot validate as `Secure`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn validate_rrset(
    owner: &Name,
    class: RecordClass,
    rtype: RecordType,
    rdatas: &[RData],
    rrsigs: &[Rrsig],
    dnskeys: &[Dnskey],
    trust_anchors: &TrustAnchorStore,
    now_epoch_secs: u32,
) -> ValidationStatus {
    validate_rrset_with_expiration(
        owner,
        class,
        rtype,
        rdatas,
        rrsigs,
        dnskeys,
        trust_anchors,
        now_epoch_secs,
    )
    .0
}

/// Same as [`validate_rrset`], also returning the winning signature's expiration epoch seconds on
/// [`ValidationStatus::Secure`] so callers never re-verify signatures to derive cache TTL bounds.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn validate_rrset_with_expiration(
    owner: &Name,
    class: RecordClass,
    rtype: RecordType,
    rdatas: &[RData],
    rrsigs: &[Rrsig],
    dnskeys: &[Dnskey],
    trust_anchors: &TrustAnchorStore,
    now_epoch_secs: u32,
) -> (ValidationStatus, Option<u32>) {
    let anchored = trust_anchors.has_anchor_covering(owner);
    if rrsigs.is_empty() {
        return if anchored {
            (
                ValidationStatus::Bogus("missing RRSIG under covering trust anchor"),
                None,
            )
        } else {
            (ValidationStatus::Insecure, None)
        };
    }
    if rdatas.is_empty() {
        return (
            ValidationStatus::Bogus("empty RRset cannot be validated"),
            None,
        );
    }

    // Precompute key tags and usable (non-revoked, proto 3, zone-key) DNSKEYs once before loops.
    let usable_keys: Vec<(u16, &Dnskey)> = dnskeys
        .iter()
        .filter(|dk| {
            dk.is_dnssec_protocol() && dk.is_zone_key() && (dk.flags & DNSKEY_FLAG_REVOKE) == 0
        })
        .map(|dk| (compute_key_tag(dk), dk))
        .collect();

    let mut saw_matching_type = false;
    let mut saw_bogus: Option<&'static str> = None;
    let mut saw_indeterminate: Option<&'static str> = None;
    let mut verifications: usize = 0;

    for rrsig in rrsigs.iter().filter(|s| s.type_covered == rtype) {
        saw_matching_type = true;
        if verifications >= MAX_SIG_VERIFICATIONS_PER_RRSET {
            return (
                ValidationStatus::Bogus("RRSIG verification budget exceeded"),
                None,
            );
        }
        if !owner
            .as_name_ref()
            .is_subdomain_of(rrsig.signer_name.as_name_ref())
        {
            saw_bogus = Some("RRSIG signer name does not cover owner");
            continue;
        }
        if usize::from(rrsig.labels) < rrsig.signer_name.label_count() {
            saw_bogus = Some("RRSIG labels below signer zone label count");
            continue;
        }

        let zone_anchors = trust_anchors.for_zone(&rrsig.signer_name);
        // Fail closed: an owner covered by an ancestor anchor cannot be authenticated using
        // unanchored DNSKEYs directly; callers must validate the DS chain via `proof` first.
        if anchored && zone_anchors.is_empty() {
            saw_bogus = Some("no exact-zone trust anchor for anchored signer");
            continue;
        }

        let algo = DnssecAlgorithm::from_u8(rrsig.algorithm);
        if !matches!(
            algo,
            DnssecAlgorithm::RSASHA256
                | DnssecAlgorithm::RSASHA512
                | DnssecAlgorithm::ECDSAP256SHA256
                | DnssecAlgorithm::ECDSAP384SHA384
                | DnssecAlgorithm::ED25519
        ) {
            saw_indeterminate = Some("unsupported DNSSEC algorithm");
            continue;
        }

        if !sig_window_valid(rrsig, now_epoch_secs) {
            saw_bogus = Some("signature outside validity window");
            continue;
        }

        if !zone_anchors.is_empty() {
            let anchor_matches_any_key = zone_anchors.iter().any(|anchor| {
                usable_keys
                    .iter()
                    .any(|(_, dk)| verify_ds_matches_dnskey(&rrsig.signer_name, &anchor.ds, dk))
            });
            if !anchor_matches_any_key {
                saw_bogus = Some("DNSKEY set does not match trust anchor DS");
                continue;
            }
        }

        // Filter candidate keys BEFORE allocating or constructing canonical signed data.
        let candidate_keys: Vec<&Dnskey> = usable_keys
            .iter()
            .filter_map(|(tag, dk)| {
                if dk.algorithm != rrsig.algorithm || *tag != rrsig.key_tag {
                    return None;
                }
                if !zone_anchors.is_empty() && rtype == RecordType::DNSKEY {
                    let is_anchored_signer = zone_anchors
                        .iter()
                        .any(|anchor| verify_ds_matches_dnskey(&rrsig.signer_name, &anchor.ds, dk));
                    if !is_anchored_signer {
                        saw_bogus =
                            Some("DNSKEY RRset signature key does not match trust anchor DS");
                        return None;
                    }
                }
                Some(*dk)
            })
            .collect();
        if candidate_keys.is_empty() {
            if saw_bogus.is_none() {
                saw_bogus = Some("no matching DNSKEY for RRSIG key tag");
            }
            continue;
        }

        // Build canonical signed input ONCE per RRSIG across all matching candidate keys.
        let Ok(signed_data) = build_rrsig_signed_data(rrsig, owner, class, rdatas) else {
            saw_bogus = Some("failed to construct canonical signing input");
            continue;
        };

        for dnskey in candidate_keys {
            if verifications >= MAX_SIG_VERIFICATIONS_PER_RRSET {
                return (
                    ValidationStatus::Bogus("RRSIG verification budget exceeded"),
                    None,
                );
            }
            verifications = verifications.saturating_add(1);
            match verify_raw_signature(algo, &dnskey.public_key, &signed_data, &rrsig.signature) {
                ValidationStatus::Secure => {
                    return (ValidationStatus::Secure, Some(rrsig.signature_expiration));
                }
                ValidationStatus::Bogus(reason) => saw_bogus = Some(reason),
                ValidationStatus::Indeterminate(reason) => saw_indeterminate = Some(reason),
                ValidationStatus::Insecure | ValidationStatus::Unvalidated => {}
            }
        }
    }

    if !saw_matching_type {
        return if anchored {
            (
                ValidationStatus::Bogus("no RRSIG covers requested RRset type"),
                None,
            )
        } else {
            (ValidationStatus::Insecure, None)
        };
    }

    if let Some(reason) = saw_bogus {
        (ValidationStatus::Bogus(reason), None)
    } else if let Some(reason) = saw_indeterminate {
        (ValidationStatus::Indeterminate(reason), None)
    } else {
        (
            ValidationStatus::Bogus("no DNSKEY validated the RRSIG"),
            None,
        )
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::net::Ipv4Addr;

    use cyphr_core::OsCsprng;
    use cyphr_dnssec::algorithms::dnskey_public_key_bytes;
    use cyphr_keys::{KeyAlgorithm, PrivateKeyMaterial};
    use dnsr_proto::{DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Ds};

    use super::*;
    use crate::trust::{DigestType, TrustAnchor, compute_ds_digest};

    fn name(s: &str) -> Name {
        Name::from_presentation(s).unwrap()
    }

    fn gen_key(
        alg: KeyAlgorithm,
        flags: u16,
        dnssec_alg: DnssecAlgorithm,
    ) -> (Dnskey, PrivateKeyMaterial) {
        let mat = PrivateKeyMaterial::generate(alg, &OsCsprng).unwrap();
        let (_, wire_pk) = dnskey_public_key_bytes(&mat.public_key().unwrap()).unwrap();
        let dnskey = Dnskey::new(
            flags,
            DNSKEY_PROTOCOL_DNSSEC,
            dnssec_alg.to_u8(),
            Box::from(wire_pk.as_slice()),
        );
        (dnskey, mat)
    }

    fn gen_p256() -> (Dnskey, PrivateKeyMaterial) {
        gen_key(
            KeyAlgorithm::EcdsaP256,
            DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP,
            DnssecAlgorithm::ECDSAP256SHA256,
        )
    }

    fn gen_p384() -> (Dnskey, PrivateKeyMaterial) {
        gen_key(
            KeyAlgorithm::EcdsaP384,
            DNSKEY_FLAG_ZONE_KEY,
            DnssecAlgorithm::ECDSAP384SHA384,
        )
    }

    fn gen_ed25519() -> (Dnskey, PrivateKeyMaterial) {
        gen_key(
            KeyAlgorithm::Ed25519,
            DNSKEY_FLAG_ZONE_KEY,
            DnssecAlgorithm::ED25519,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_ecdsa(
        kp: &PrivateKeyMaterial,
        dnskey: &Dnskey,
        signer: &Name,
        owner: &Name,
        rtype: RecordType,
        labels: u8,
        rdatas: &[RData],
        inception: u32,
        expiration: u32,
    ) -> Rrsig {
        let mut rrsig = Rrsig {
            type_covered: rtype,
            algorithm: dnskey.algorithm,
            labels,
            original_ttl: 300,
            signature_expiration: expiration,
            signature_inception: inception,
            key_tag: compute_key_tag(dnskey),
            signer_name: signer.clone(),
            signature: Box::from(&[][..]),
        };
        let input = build_rrsig_signed_data(&rrsig, owner, RecordClass::IN, rdatas).unwrap();
        let sig = kp.sign(&input).unwrap();
        rrsig.signature = Box::from(sig.as_slice());
        rrsig
    }

    #[test]
    fn key_tag_and_ds_sha256_sha384_matching() {
        // RFC 4034 Appendix B style deterministic key-tag test vector.
        let sample_key = Dnskey::new(
            257,
            3,
            8,
            Box::from(&[0x01, 0x03, 0x01, 0x00, 0x01, 0xAA, 0xBB, 0xCC][..]),
        );
        let tag = compute_key_tag(&sample_key);
        assert_eq!(tag, 0xC382);

        let zone = name("example.my.");
        let (dnskey, _) = gen_p256();
        let d256 = compute_ds_digest(&zone, &dnskey, DigestType::SHA256).unwrap();
        let d384 = compute_ds_digest(&zone, &dnskey, DigestType::SHA384).unwrap();
        assert_eq!(d256.len(), 32);
        assert_eq!(d384.len(), 48);

        let ds256 = Ds {
            key_tag: compute_key_tag(&dnskey),
            algorithm: dnskey.algorithm,
            digest_type: DigestType::SHA256.to_u8(),
            digest: Box::from(d256.as_slice()),
        };
        let ds384 = Ds {
            key_tag: compute_key_tag(&dnskey),
            algorithm: dnskey.algorithm,
            digest_type: DigestType::SHA384.to_u8(),
            digest: Box::from(d384.as_slice()),
        };
        assert!(verify_ds_matches_dnskey(&zone, &ds256, &dnskey));
        assert!(verify_ds_matches_dnskey(&zone, &ds384, &dnskey));
        // Wrong zone name fails DS match.
        assert!(!verify_ds_matches_dnskey(
            &name("other.my."),
            &ds256,
            &dnskey
        ));
        // Flipped digest byte fails DS match.
        let mut bad_digest = d256;
        bad_digest[0] ^= 0xFF;
        let bad_ds = Ds {
            digest: Box::from(bad_digest.as_slice()),
            ..ds256
        };
        assert!(!verify_ds_matches_dnskey(&zone, &bad_ds, &dnskey));
    }

    #[test]
    fn validates_p256_p384_ed25519_canonical_sorting_and_wildcard() {
        let zone = name("example.my.");
        let owner = name("www.example.my.");
        let now = 1_700_000_500u32;

        // Unsorted multi-record A RRset proves canonical RFC 4034 section 6.3 sorting.
        let rdatas_unsorted = vec![
            RData::A(Ipv4Addr::new(192, 0, 2, 20)),
            RData::A(Ipv4Addr::new(192, 0, 2, 5)),
        ];
        let rdatas_sorted = vec![
            RData::A(Ipv4Addr::new(192, 0, 2, 5)),
            RData::A(Ipv4Addr::new(192, 0, 2, 20)),
        ];

        // 1. ECDSA P-256 (alg 13) signed on unsorted, verified on sorted.
        let (dk256, kp256) = gen_p256();
        let sig256 = sign_ecdsa(
            &kp256,
            &dk256,
            &zone,
            &owner,
            RecordType::A,
            3,
            &rdatas_unsorted,
            now - 100,
            now + 100,
        );
        assert_eq!(
            verify_rrsig(
                &sig256,
                &dk256,
                &owner,
                RecordClass::IN,
                &rdatas_sorted,
                now
            ),
            ValidationStatus::Secure
        );

        // 2. Wildcard synthesis (labels = 2 < owner.label_count() = 4).
        let wild_owner = name("sub.wild.example.my.");
        let wild_sig = sign_ecdsa(
            &kp256,
            &dk256,
            &zone,
            &wild_owner,
            RecordType::A,
            2,
            &rdatas_sorted,
            now - 100,
            now + 100,
        );
        assert_eq!(
            verify_rrsig(
                &wild_sig,
                &dk256,
                &name("other.wild.example.my."),
                RecordClass::IN,
                &rdatas_sorted,
                now
            ),
            ValidationStatus::Secure
        );

        // 3. ECDSA P-384 (alg 14).
        let (dk384, kp384) = gen_p384();
        let sig384 = sign_ecdsa(
            &kp384,
            &dk384,
            &zone,
            &owner,
            RecordType::A,
            3,
            &rdatas_sorted,
            now - 100,
            now + 100,
        );
        assert_eq!(
            verify_rrsig(
                &sig384,
                &dk384,
                &owner,
                RecordClass::IN,
                &rdatas_sorted,
                now
            ),
            ValidationStatus::Secure
        );

        // 4. Ed25519 (alg 15).
        let (dk_ed, kp_ed) = gen_ed25519();
        let mut sig_ed = Rrsig {
            type_covered: RecordType::A,
            algorithm: dk_ed.algorithm,
            labels: 3,
            original_ttl: 300,
            signature_expiration: now + 100,
            signature_inception: now - 100,
            key_tag: compute_key_tag(&dk_ed),
            signer_name: zone,
            signature: Box::from(&[][..]),
        };
        let input =
            build_rrsig_signed_data(&sig_ed, &owner, RecordClass::IN, &rdatas_sorted).unwrap();
        sig_ed.signature = Box::from(kp_ed.sign(&input).unwrap().as_slice());
        assert_eq!(
            verify_rrsig(
                &sig_ed,
                &dk_ed,
                &owner,
                RecordClass::IN,
                &rdatas_sorted,
                now
            ),
            ValidationStatus::Secure
        );
    }

    #[test]
    fn distinguishes_bogus_insecure_and_indeterminate_outcomes() {
        let zone = name("example.my.");
        let owner = name("app.example.my.");
        let now = 1_700_000_500u32;
        let rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 1))];
        let (dk, kp) = gen_p256();
        let sig = sign_ecdsa(
            &kp,
            &dk,
            &zone,
            &owner,
            RecordType::A,
            3,
            &rdatas,
            now - 60,
            now + 60,
        );

        // Tampered RDATA -> Bogus.
        let tampered_rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 2))];
        assert!(matches!(
            verify_rrsig(&sig, &dk, &owner, RecordClass::IN, &tampered_rdatas, now),
            ValidationStatus::Bogus(_)
        ));

        // Tampered signature byte -> Bogus.
        let mut tampered_sig = sig.clone();
        let mut sig_bytes = tampered_sig.signature.to_vec();
        sig_bytes[0] ^= 0xFF;
        tampered_sig.signature = Box::from(sig_bytes.as_slice());
        assert!(matches!(
            verify_rrsig(&tampered_sig, &dk, &owner, RecordClass::IN, &rdatas, now),
            ValidationStatus::Bogus(_)
        ));

        // Expired and not-yet-valid clocks -> Bogus.
        assert!(matches!(
            verify_rrsig(&sig, &dk, &owner, RecordClass::IN, &rdatas, now + 61),
            ValidationStatus::Bogus(_)
        ));
        assert!(matches!(
            verify_rrsig(&sig, &dk, &owner, RecordClass::IN, &rdatas, now - 61),
            ValidationStatus::Bogus(_)
        ));

        // Unsigned RRset with no anchor -> Insecure.
        let empty_anchors = TrustAnchorStore::new();
        assert_eq!(
            validate_rrset(
                &owner,
                RecordClass::IN,
                RecordType::A,
                &rdatas,
                &[],
                &[],
                &empty_anchors,
                now
            ),
            ValidationStatus::Insecure
        );

        // Unsigned RRset under covering trust anchor -> Bogus (never downgraded!).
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
        assert!(matches!(
            validate_rrset(
                &owner,
                RecordClass::IN,
                RecordType::A,
                &rdatas,
                &[],
                std::slice::from_ref(&dk),
                &anchors,
                now
            ),
            ValidationStatus::Bogus(_)
        ));

        // Valid signed RRset under covering anchor -> Secure.
        assert_eq!(
            validate_rrset(
                &owner,
                RecordClass::IN,
                RecordType::A,
                &rdatas,
                &[sig],
                std::slice::from_ref(&dk),
                &anchors,
                now
            ),
            ValidationStatus::Secure
        );

        // Unsupported algorithm (250) -> Indeterminate.
        let mut unknown_alg_sig = Rrsig {
            type_covered: RecordType::A,
            algorithm: 250,
            labels: 3,
            original_ttl: 300,
            signature_expiration: now + 60,
            signature_inception: now - 60,
            key_tag: 1234,
            signer_name: zone,
            signature: Box::from(&[0u8; 32][..]),
        };
        assert!(matches!(
            validate_rrset(
                &owner,
                RecordClass::IN,
                RecordType::A,
                &rdatas,
                std::slice::from_ref(&unknown_alg_sig),
                std::slice::from_ref(&dk),
                &anchors,
                now
            ),
            ValidationStatus::Indeterminate(_)
        ));
        let unknown_dk = Dnskey::new(
            DNSKEY_FLAG_ZONE_KEY,
            DNSKEY_PROTOCOL_DNSSEC,
            251,
            Box::from(&[1u8; 4][..]),
        );
        unknown_alg_sig.algorithm = 251;
        unknown_alg_sig.key_tag = compute_key_tag(&unknown_dk);
        assert!(matches!(
            verify_rrsig(
                &unknown_alg_sig,
                &unknown_dk,
                &owner,
                RecordClass::IN,
                &rdatas,
                now
            ),
            ValidationStatus::Indeterminate(_)
        ));
    }

    #[test]
    fn rejects_cross_zone_wildcard_rrsig_labels_below_signer_zone() {
        let (dk, kp) = gen_p256();
        let signer = name("attacker.test.");
        let owner = name("www.attacker.test.");
        let rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 66))];
        let now = 1_700_000_500u32;

        // Build a forged RFC 4034 signing input claiming parent wildcard `*.test.` (labels = 1)
        // and sign it with the genuine `attacker.test.` private key.
        let mut forged = Rrsig {
            type_covered: RecordType::A,
            algorithm: dk.algorithm,
            labels: 1,
            original_ttl: 300,
            signature_expiration: now + 300,
            signature_inception: now - 60,
            key_tag: compute_key_tag(&dk),
            signer_name: signer.clone(),
            signature: Box::from(&[][..]),
        };
        assert!(build_rrsig_signed_data(&forged, &owner, RecordClass::IN, &rdatas).is_err());

        let mut forged_msg = Vec::new();
        forged_msg.extend_from_slice(&RecordType::A.to_u16().to_be_bytes());
        forged_msg.push(forged.algorithm);
        forged_msg.push(forged.labels);
        forged_msg.extend_from_slice(&forged.original_ttl.to_be_bytes());
        forged_msg.extend_from_slice(&forged.signature_expiration.to_be_bytes());
        forged_msg.extend_from_slice(&forged.signature_inception.to_be_bytes());
        forged_msg.extend_from_slice(&forged.key_tag.to_be_bytes());
        forged_msg.extend_from_slice(&canonical_lowercase_wire(&signer));
        let forged_owner = canonical_lowercase_wire(&name("*.test."));
        forged_msg.extend_from_slice(&forged_owner);
        forged_msg.extend_from_slice(&RecordType::A.to_u16().to_be_bytes());
        forged_msg.extend_from_slice(&RecordClass::IN.to_u16().to_be_bytes());
        forged_msg.extend_from_slice(&forged.original_ttl.to_be_bytes());
        forged_msg.extend_from_slice(&4u16.to_be_bytes());
        forged_msg.extend_from_slice(&[192, 0, 2, 66]);
        forged.signature = Box::from(kp.sign(&forged_msg).unwrap().as_slice());

        assert!(matches!(
            verify_rrsig(&forged, &dk, &owner, RecordClass::IN, &rdatas, now),
            ValidationStatus::Bogus(_)
        ));
        let mut anchors = TrustAnchorStore::new();
        let digest = compute_ds_digest(&signer, &dk, DigestType::SHA256).unwrap();
        let ds = Ds::new(
            compute_key_tag(&dk),
            dk.algorithm,
            DigestType::SHA256.to_u8(),
            digest.into(),
        );
        anchors.add(TrustAnchor::new(signer, ds));
        assert!(matches!(
            validate_rrset(
                &owner,
                RecordClass::IN,
                RecordType::A,
                &rdatas,
                &[forged],
                std::slice::from_ref(&dk),
                &anchors,
                now,
            ),
            ValidationStatus::Bogus(_)
        ));
    }

    #[test]
    fn accepts_legitimate_in_zone_and_root_wildcard_rrsigs() {
        let (dk, kp) = gen_p256();
        let signer = name("attacker.test.");
        let owner = name("www.attacker.test.");
        let rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 10))];
        let now = 1_700_000_500u32;

        let sig = sign_ecdsa(
            &kp,
            &dk,
            &signer,
            &owner,
            RecordType::A,
            2,
            &rdatas,
            now - 60,
            now + 300,
        );
        let mut anchors = TrustAnchorStore::new();
        let digest = compute_ds_digest(&signer, &dk, DigestType::SHA256).unwrap();
        let ds = Ds::new(
            compute_key_tag(&dk),
            dk.algorithm,
            DigestType::SHA256.to_u8(),
            digest.into(),
        );
        anchors.add(TrustAnchor::new(signer, ds));
        assert_eq!(
            validate_rrset(
                &owner,
                RecordClass::IN,
                RecordType::A,
                &rdatas,
                &[sig],
                std::slice::from_ref(&dk),
                &anchors,
                now,
            ),
            ValidationStatus::Secure
        );

        // Root wildcard `*.` signed by root (`.`, label_count = 0, labels = 0) stays valid.
        let root = Name::root();
        let root_sig = sign_ecdsa(
            &kp,
            &dk,
            &root,
            &owner,
            RecordType::A,
            0,
            &rdatas,
            now - 60,
            now + 300,
        );
        assert_eq!(
            verify_rrsig(&root_sig, &dk, &owner, RecordClass::IN, &rdatas, now),
            ValidationStatus::Secure
        );
    }

    #[test]
    fn rejects_cross_zone_owner_directly_in_verify_rrsig() {
        let (dk, kp) = gen_p256();
        let signer = name("attacker.test.");
        let own_owner = name("www.attacker.test.");
        let victim = name("victim.other.");
        let rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 77))];
        let now = 1_700_000_500u32;

        let sig = sign_ecdsa(
            &kp,
            &dk,
            &signer,
            &own_owner,
            RecordType::A,
            2,
            &rdatas,
            now - 60,
            now + 300,
        );
        assert!(matches!(
            verify_rrsig(&sig, &dk, &victim, RecordClass::IN, &rdatas, now),
            ValidationStatus::Bogus(_)
        ));
    }

    #[test]
    fn keytrap_caps_cryptographic_verification_attempts() {
        // Construct 10 distinct DNSKEYs sharing the exact same key tag and algorithm, and 10
        // invalid RRSIGs targeting that key tag (100 potential pairs > MAX_SIG_VERIFICATIONS_PER_RRSET).
        let signer = name("trap.test.");
        let owner = name("www.trap.test.");
        let rdatas = vec![RData::A(Ipv4Addr::new(192, 0, 2, 99))];
        let now = 1_700_000_500u32;

        let (base_dk, _) = gen_p256();
        let target_tag = compute_key_tag(&base_dk);
        let mut keys = Vec::new();
        for _ in 0..10u8 {
            let dk = base_dk.clone();
            assert_eq!(compute_key_tag(&dk), target_tag);
            keys.push(dk);
        }
        let mut sigs = Vec::new();
        for i in 0..10u8 {
            let mut raw = [0u8; 64];
            raw[0] = i;
            sigs.push(Rrsig {
                type_covered: RecordType::A,
                algorithm: base_dk.algorithm,
                labels: 3,
                original_ttl: 300,
                signature_expiration: now + 300,
                signature_inception: now - 60,
                key_tag: target_tag,
                signer_name: signer.clone(),
                signature: Box::from(&raw[..]),
            });
        }
        let anchors = TrustAnchorStore::new();
        assert_eq!(
            validate_rrset(
                &owner,
                RecordClass::IN,
                RecordType::A,
                &rdatas,
                &sigs,
                &keys,
                &anchors,
                now,
            ),
            ValidationStatus::Bogus("RRSIG verification budget exceeded")
        );
    }
}
