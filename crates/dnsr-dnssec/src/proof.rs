//! Typed DNSSEC trust-state wrappers, canonical `NSEC` denial verification, and RFC 6840 §5.2
//! delegation signer classification.

use std::cmp::Ordering;

use dnsr_proto::{Dnskey, Ds, Name, Nsec, RData, RecordClass, RecordType, Rrsig, Serial};

use crate::lifecycle::DNSKEY_FLAG_REVOKE;
use crate::provider::{DnssecCryptoProvider, verify_ds_matches_dnskey_with_provider};
use crate::trust::{DigestType, DnssecAlgorithm, compute_key_tag};
use crate::validate::{MAX_SIG_VERIFICATIONS_PER_RRSET, ValidationStatus, build_rrsig_signed_data};

/// Typed reason why a zone or delegation is provably insecure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InsecureReason {
    /// Authenticated parent proof confirmed no `DS` record exists for the delegation.
    NoDsProof,
    /// Authenticated `DS` records exist, but zero use an algorithm and digest supported by the
    /// active cryptographic provider (RFC 6840 section 5.2).
    UnsupportedDsAlgorithms,
    /// Operator configured an active RFC 7646 Negative Trust Anchor covering the zone.
    NegativeTrustAnchor,
}

/// Classification of a child delegation's `DS` RRset per RFC 6840 section 5.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationSecurity {
    /// At least one supported `DS` record requires cryptographic validation of the child zone.
    Secure(Vec<Ds>),
    /// Child zone is provably unsigned or uses only unsupported `DS` algorithms/digests.
    AuthenticatedInsecure {
        /// Reason the delegation transitions to insecure state.
        reason: InsecureReason,
    },
    /// Delegation state could not be accepted as valid.
    Bogus(&'static str),
}

/// Classifies an authenticated delegation `DS` RRset per RFC 6840 section 5.2.
///
/// Disregards `DS` records whose signing algorithm or digest type is unsupported by `provider`.
/// Returns [`DelegationSecurity::AuthenticatedInsecure`] with
/// [`InsecureReason::UnsupportedDsAlgorithms`] when `ds_records` is non-empty and zero supported
/// records remain.
#[must_use]
pub fn classify_delegation_ds(
    ds_records: &[Ds],
    provider: &dyn DnssecCryptoProvider,
) -> DelegationSecurity {
    if ds_records.is_empty() {
        return DelegationSecurity::AuthenticatedInsecure {
            reason: InsecureReason::NoDsProof,
        };
    }
    let supported_algs = provider.supported_algorithms();
    let supported_digests = provider.supported_digests();
    let usable: Vec<Ds> = ds_records
        .iter()
        .filter(|ds| {
            supported_algs.contains(&DnssecAlgorithm::from_u8(ds.algorithm))
                && supported_digests.contains(&DigestType::from_u8(ds.digest_type))
        })
        .cloned()
        .collect();
    if usable.is_empty() {
        return DelegationSecurity::AuthenticatedInsecure {
            reason: InsecureReason::UnsupportedDsAlgorithms,
        };
    }
    DelegationSecurity::Secure(usable)
}

/// Cryptographically authenticated `DNSKEY` set for a single zone.
///
/// Fields are private so values can only be constructed by [`authenticate_dnskey_set`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedDnskeySet {
    zone: Name,
    keys: Vec<Dnskey>,
    min_expiration: u32,
}

impl AuthenticatedDnskeySet {
    /// Returns the authenticated zone apex name.
    #[must_use]
    pub const fn zone(&self) -> &Name {
        &self.zone
    }

    /// Returns the non-revoked, zone-usable `DNSKEY` records verified for this zone.
    #[must_use]
    pub fn keys(&self) -> &[Dnskey] {
        &self.keys
    }

    /// Returns the earliest verified `RRSIG(DNSKEY)` expiration timestamp (Unix epoch seconds).
    #[must_use]
    pub const fn min_expiration(&self) -> u32 {
        self.min_expiration
    }
}

/// Authenticates a zone's `DNSKEY` RRset via `DS -> KSK -> RRSIG(DNSKEY)`.
///
/// Enforces DNSSEC protocol 3, ZONE key bit set, non-revoked signer keys, apex signer match
/// (no wildcard `DNSKEY` signing), RFC 1982 signature validity windows, and bounded signature
/// verification work ([`MAX_SIG_VERIFICATIONS_PER_RRSET`]).
pub fn authenticate_dnskey_set(
    zone: &Name,
    dnskeys: &[Dnskey],
    rrsigs: &[Rrsig],
    trust_ds: &[Ds],
    now_epoch_secs: u32,
    provider: &dyn DnssecCryptoProvider,
) -> Result<AuthenticatedDnskeySet, ValidationStatus> {
    if dnskeys.is_empty() {
        return Err(ValidationStatus::Bogus("empty DNSKEY RRset"));
    }
    if rrsigs.is_empty() {
        return Err(ValidationStatus::Bogus("missing RRSIG for DNSKEY RRset"));
    }
    if trust_ds.is_empty() {
        return Err(ValidationStatus::Bogus("missing trust DS for DNSKEY set"));
    }

    let usable_keys: Vec<Dnskey> = dnskeys
        .iter()
        .filter(|dk| {
            dk.is_dnssec_protocol() && dk.is_zone_key() && (dk.flags & DNSKEY_FLAG_REVOKE) == 0
        })
        .cloned()
        .collect();
    if usable_keys.is_empty() {
        return Err(ValidationStatus::Bogus("no usable non-revoked ZONE DNSKEY"));
    }

    let anchored_keys: Vec<&Dnskey> = usable_keys
        .iter()
        .filter(|dk| {
            trust_ds
                .iter()
                .any(|ds| verify_ds_matches_dnskey_with_provider(zone, ds, dk, provider))
        })
        .collect();
    if anchored_keys.is_empty() {
        return Err(ValidationStatus::Bogus(
            "DNSKEY set does not match any trust anchor DS",
        ));
    }

    let anchored_tagged: Vec<(u16, &Dnskey)> = anchored_keys
        .iter()
        .map(|dk| (compute_key_tag(dk), *dk))
        .collect();
    let full_rdatas: Vec<RData> = dnskeys.iter().cloned().map(RData::DNSKEY).collect();
    let supported_algs = provider.supported_algorithms();
    let mut saw_bogus: Option<&'static str> = None;
    let mut saw_indeterminate: Option<&'static str> = None;
    let mut verifications: usize = 0;

    for sig in rrsigs {
        if sig.type_covered != RecordType::DNSKEY {
            continue;
        }
        if sig.signer_name != *zone {
            saw_bogus = Some("RRSIG(DNSKEY) signer does not match zone apex");
            continue;
        }
        if usize::from(sig.labels) != zone.label_count() {
            saw_bogus = Some("RRSIG(DNSKEY) labels do not match zone apex");
            continue;
        }
        if !supported_algs.contains(&DnssecAlgorithm::from_u8(sig.algorithm)) {
            saw_indeterminate = Some("unsupported DNSSEC algorithm");
            continue;
        }
        if !sig_window_valid(sig, now_epoch_secs) {
            saw_bogus = Some("signature outside validity window");
            continue;
        }
        let matching_keys: Vec<&Dnskey> = anchored_tagged
            .iter()
            .filter_map(|(tag, dk)| {
                (dk.algorithm == sig.algorithm && *tag == sig.key_tag).then_some(*dk)
            })
            .collect();
        if matching_keys.is_empty() {
            saw_bogus = Some("no anchored DNSKEY matches RRSIG key tag");
            continue;
        }
        let Ok(signed_data) = build_rrsig_signed_data(sig, zone, RecordClass::IN, &full_rdatas)
        else {
            saw_bogus = Some("failed to construct canonical DNSKEY signing input");
            continue;
        };

        for dk in matching_keys {
            if verifications >= MAX_SIG_VERIFICATIONS_PER_RRSET {
                return Err(ValidationStatus::Bogus(
                    "RRSIG verification budget exceeded",
                ));
            }
            verifications = verifications.saturating_add(1);
            match provider.verify_signature(
                DnssecAlgorithm::from_u8(sig.algorithm),
                &dk.public_key,
                &signed_data,
                &sig.signature,
            ) {
                ValidationStatus::Secure => {
                    return Ok(AuthenticatedDnskeySet {
                        zone: zone.clone(),
                        keys: usable_keys,
                        min_expiration: sig.signature_expiration,
                    });
                }
                ValidationStatus::Bogus(reason) => saw_bogus = Some(reason),
                ValidationStatus::Indeterminate(reason) => saw_indeterminate = Some(reason),
                ValidationStatus::Insecure | ValidationStatus::Unvalidated => {}
            }
        }
    }

    if let Some(reason) = saw_bogus {
        Err(ValidationStatus::Bogus(reason))
    } else if let Some(reason) = saw_indeterminate {
        Err(ValidationStatus::Indeterminate(reason))
    } else {
        Err(ValidationStatus::Bogus(
            "no anchored DNSKEY validated RRSIG(DNSKEY)",
        ))
    }
}

/// Cryptographically validated RRset bound to an [`AuthenticatedDnskeySet`].
///
/// Fields are private so values can only be constructed by [`validate_rrset_with_keys`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRrset {
    owner: Name,
    class: RecordClass,
    rtype: RecordType,
    rdatas: Vec<RData>,
    signer: Name,
    expiration: u32,
}

impl ValidatedRrset {
    /// Returns the validated owner name.
    #[must_use]
    pub const fn owner(&self) -> &Name {
        &self.owner
    }

    /// Returns the validated RRset class.
    #[must_use]
    pub const fn class(&self) -> RecordClass {
        self.class
    }

    /// Returns the validated RRset record type.
    #[must_use]
    pub const fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// Returns the validated RDATA payload slice.
    #[must_use]
    pub fn rdatas(&self) -> &[RData] {
        &self.rdatas
    }

    /// Returns the zone signer name verified for this RRset.
    #[must_use]
    pub const fn signer(&self) -> &Name {
        &self.signer
    }

    /// Returns the expiration timestamp of the verifying `RRSIG` (Unix epoch seconds).
    #[must_use]
    pub const fn expiration(&self) -> u32 {
        self.expiration
    }
}

/// Validates an RRset exclusively against an [`AuthenticatedDnskeySet`].
///
/// Enforces signer containment and `rrsig.labels >= signer_name.label_count()` to prevent
/// wildcard-label escapes across zone boundaries.
#[allow(clippy::too_many_arguments)]
pub fn validate_rrset_with_keys(
    owner: &Name,
    class: RecordClass,
    rtype: RecordType,
    rdatas: &[RData],
    rrsigs: &[Rrsig],
    keys: &AuthenticatedDnskeySet,
    now_epoch_secs: u32,
    provider: &dyn DnssecCryptoProvider,
) -> Result<ValidatedRrset, ValidationStatus> {
    if rdatas.is_empty() {
        return Err(ValidationStatus::Bogus("empty RRset cannot be validated"));
    }
    if rrsigs.is_empty() {
        return Err(ValidationStatus::Bogus(
            "missing RRSIG under authenticated zone",
        ));
    }
    if !owner
        .as_name_ref()
        .is_subdomain_of(keys.zone().as_name_ref())
    {
        return Err(ValidationStatus::Bogus(
            "RRset owner outside authenticated zone",
        ));
    }

    let tagged_keys: Vec<(u16, &Dnskey)> = keys
        .keys()
        .iter()
        .map(|dk| (compute_key_tag(dk), dk))
        .collect();
    let supported_algs = provider.supported_algorithms();
    let mut saw_bogus: Option<&'static str> = None;
    let mut saw_indeterminate: Option<&'static str> = None;
    let mut verifications: usize = 0;

    for sig in rrsigs {
        if sig.type_covered != rtype {
            continue;
        }
        if sig.signer_name != *keys.zone() {
            saw_bogus = Some("RRSIG signer does not match authenticated zone");
            continue;
        }
        if !owner
            .as_name_ref()
            .is_subdomain_of(sig.signer_name.as_name_ref())
        {
            saw_bogus = Some("RRSIG signer name does not cover owner");
            continue;
        }
        if usize::from(sig.labels) < sig.signer_name.label_count() {
            saw_bogus = Some("RRSIG labels below signer zone label count");
            continue;
        }
        if !supported_algs.contains(&DnssecAlgorithm::from_u8(sig.algorithm)) {
            saw_indeterminate = Some("unsupported DNSSEC algorithm");
            continue;
        }
        if !sig_window_valid(sig, now_epoch_secs) {
            saw_bogus = Some("signature outside validity window");
            continue;
        }
        let matching_keys: Vec<&Dnskey> = tagged_keys
            .iter()
            .filter_map(|(tag, dk)| {
                (dk.algorithm == sig.algorithm && *tag == sig.key_tag).then_some(*dk)
            })
            .collect();
        if matching_keys.is_empty() {
            saw_bogus = Some("no matching DNSKEY for RRSIG key tag");
            continue;
        }
        let Ok(signed_data) = build_rrsig_signed_data(sig, owner, class, rdatas) else {
            saw_bogus = Some("failed to construct canonical signing input");
            continue;
        };

        for dk in matching_keys {
            if verifications >= MAX_SIG_VERIFICATIONS_PER_RRSET {
                return Err(ValidationStatus::Bogus(
                    "RRSIG verification budget exceeded",
                ));
            }
            verifications = verifications.saturating_add(1);
            match provider.verify_signature(
                DnssecAlgorithm::from_u8(sig.algorithm),
                &dk.public_key,
                &signed_data,
                &sig.signature,
            ) {
                ValidationStatus::Secure => {
                    return Ok(ValidatedRrset {
                        owner: owner.clone(),
                        class,
                        rtype,
                        rdatas: rdatas.to_vec(),
                        signer: sig.signer_name.clone(),
                        expiration: sig.signature_expiration.min(keys.min_expiration()),
                    });
                }
                ValidationStatus::Bogus(reason) => saw_bogus = Some(reason),
                ValidationStatus::Indeterminate(reason) => saw_indeterminate = Some(reason),
                ValidationStatus::Insecure | ValidationStatus::Unvalidated => {}
            }
        }
    }

    if let Some(reason) = saw_bogus {
        Err(ValidationStatus::Bogus(reason))
    } else if let Some(reason) = saw_indeterminate {
        Err(ValidationStatus::Indeterminate(reason))
    } else {
        Err(ValidationStatus::Bogus(
            "no authenticated DNSKEY validated the RRSIG",
        ))
    }
}

/// Kind of DNSSEC denial-of-existence proof verified by [`validate_nsec_denial`] or
/// `validate_nsec3_denial`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenialKind {
    /// Target owner name does not exist and no wildcard synthesizes it.
    NxDomain,
    /// Target owner name exists (or is an empty non-terminal), but lacks the queried type.
    NoData,
    /// A covering `NSEC` excludes `qname` while the matching wildcard lacks the queried type.
    WildcardNoCloser,
    /// A covering `NSEC`/`NSEC3` proves no closer match exists for a synthesized wildcard answer.
    WildcardExpansion,
    /// Delegation cut carries `NS` without `SOA` or `DS`, proving an unsigned child zone.
    UnsignedDelegation,
}

/// Verified DNSSEC denial-of-existence proof.
///
/// Fields are private so values can only be constructed by [`validate_nsec_denial`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDenialProof {
    kind: DenialKind,
    qname: Name,
    qtype: RecordType,
    zone: Name,
    min_expiration: u32,
}

impl ValidatedDenialProof {
    pub(crate) const fn new_verified(
        kind: DenialKind,
        qname: Name,
        qtype: RecordType,
        zone: Name,
        min_expiration: u32,
    ) -> Self {
        Self {
            kind,
            qname,
            qtype,
            zone,
            min_expiration,
        }
    }

    /// Returns the verified denial kind.
    #[must_use]
    pub const fn kind(&self) -> DenialKind {
        self.kind
    }

    /// Returns the queried domain name covered by this proof.
    #[must_use]
    pub const fn qname(&self) -> &Name {
        &self.qname
    }

    /// Returns the queried record type covered by this proof.
    #[must_use]
    pub const fn qtype(&self) -> RecordType {
        self.qtype
    }

    /// Returns the authenticated zone apex that issued this proof.
    #[must_use]
    pub const fn zone(&self) -> &Name {
        &self.zone
    }

    /// Returns the earliest verifying `RRSIG(NSEC)` expiration timestamp (Unix epoch seconds).
    #[must_use]
    pub const fn min_expiration(&self) -> u32 {
        self.min_expiration
    }
}

/// Signed `NSEC` RRset candidate supplied to [`validate_nsec_denial`].
#[derive(Debug, Clone)]
pub struct SignedNsecRrset<'a> {
    /// Owner domain name of the `NSEC` RRset.
    pub owner: &'a Name,
    /// One or more `NSEC` RDATA values sharing `owner`.
    pub rdatas: &'a [RData],
    /// Signatures purporting to cover `(owner, IN, NSEC)`.
    pub rrsigs: &'a [Rrsig],
}

/// Validates canonical RFC 4034 §6.1 / RFC 4035 §5.4 `NSEC` denial semantics AND cryptographic
/// signatures against `keys`.
#[allow(clippy::too_many_arguments)]
pub fn validate_nsec_denial(
    qname: &Name,
    qtype: RecordType,
    expected_kind: DenialKind,
    nsec_rrsets: &[SignedNsecRrset<'_>],
    keys: &AuthenticatedDnskeySet,
    now_epoch_secs: u32,
    provider: &dyn DnssecCryptoProvider,
) -> Result<ValidatedDenialProof, ValidationStatus> {
    if nsec_rrsets.is_empty() {
        return Err(ValidationStatus::Bogus("missing NSEC denial records"));
    }

    let mut validated: Vec<(Name, Nsec)> = Vec::new();
    let mut min_exp = keys.min_expiration();
    for item in nsec_rrsets {
        let verified = validate_rrset_with_keys(
            item.owner,
            RecordClass::IN,
            RecordType::NSEC,
            item.rdatas,
            item.rrsigs,
            keys,
            now_epoch_secs,
            provider,
        )?;
        min_exp = min_exp.min(verified.expiration());
        for rd in verified.rdatas() {
            if let RData::NSEC(nsec) = rd {
                validated.push((verified.owner().clone(), nsec.clone()));
            }
        }
    }

    let kind = verify_nsec_denial_semantics(keys.zone(), qname, qtype, expected_kind, &validated)?;
    Ok(ValidatedDenialProof {
        kind,
        qname: qname.clone(),
        qtype,
        zone: keys.zone().clone(),
        min_expiration: min_exp,
    })
}

/// Checks canonical RFC 4034 §6.1 / RFC 4035 §5.4 `NSEC` proof coverage over already
/// signature-verified `(owner, Nsec)` pairs.
pub fn verify_nsec_denial_semantics(
    zone: &Name,
    qname: &Name,
    qtype: RecordType,
    expected_kind: DenialKind,
    nsecs: &[(Name, Nsec)],
) -> Result<DenialKind, ValidationStatus> {
    if nsecs.is_empty() {
        return Err(ValidationStatus::Bogus("missing verified NSEC records"));
    }
    if !qname.as_name_ref().is_subdomain_of(zone.as_name_ref()) {
        return Err(ValidationStatus::Bogus("queried name outside NSEC zone"));
    }

    match expected_kind {
        DenialKind::NoData => {
            for (owner, nsec) in nsecs {
                if owner == qname {
                    if !nsec.type_bitmaps.contains(qtype)
                        && !nsec.type_bitmaps.contains(RecordType::CNAME)
                    {
                        return Ok(DenialKind::NoData);
                    }
                    return Err(ValidationStatus::Bogus(
                        "owner NSEC bitmap asserts queried type or CNAME exists",
                    ));
                }
            }
            // Empty non-terminal (RFC 4035 section 5.4 / RFC 6840 section 4.1):
            // covering NSEC whose next_domain_name is a strict descendant of qname.
            for (owner, nsec) in nsecs {
                if nsec_covers(owner, &nsec.next_domain_name, qname, zone)
                    && nsec.next_domain_name != *qname
                    && nsec
                        .next_domain_name
                        .as_name_ref()
                        .is_subdomain_of(qname.as_name_ref())
                {
                    return Ok(DenialKind::NoData);
                }
            }
            Err(ValidationStatus::Bogus(
                "NSEC proof does not establish NODATA or empty non-terminal",
            ))
        }
        DenialKind::NxDomain => {
            if nsecs.iter().any(|(owner, _)| owner == qname) {
                return Err(ValidationStatus::Bogus("NSEC owner matches NXDOMAIN qname"));
            }
            let covers_qname = nsecs
                .iter()
                .any(|(owner, nsec)| nsec_covers(owner, &nsec.next_domain_name, qname, zone));
            if !covers_qname {
                return Err(ValidationStatus::Bogus(
                    "no NSEC interval covers NXDOMAIN qname",
                ));
            }
            let Some(ce) = find_closest_encloser(zone, qname, nsecs) else {
                return Err(ValidationStatus::Bogus(
                    "cannot determine closest encloser for NXDOMAIN proof",
                ));
            };
            let wildcard = prepend_wildcard(&ce)?;
            let covers_wildcard = nsecs
                .iter()
                .any(|(owner, nsec)| nsec_covers(owner, &nsec.next_domain_name, &wildcard, zone));
            if !covers_wildcard {
                return Err(ValidationStatus::Bogus(
                    "no NSEC interval covers wildcard under closest encloser",
                ));
            }
            Ok(DenialKind::NxDomain)
        }
        DenialKind::WildcardNoCloser => {
            if nsecs.iter().any(|(owner, _)| owner == qname) {
                return Err(ValidationStatus::Bogus(
                    "NSEC owner matches qname for WildcardNoCloser proof",
                ));
            }
            let covers_qname = nsecs
                .iter()
                .any(|(owner, nsec)| nsec_covers(owner, &nsec.next_domain_name, qname, zone));
            if !covers_qname {
                return Err(ValidationStatus::Bogus(
                    "no NSEC interval covers qname for WildcardNoCloser",
                ));
            }
            let Some(ce) = find_closest_encloser(zone, qname, nsecs) else {
                return Err(ValidationStatus::Bogus(
                    "cannot determine closest encloser for WildcardNoCloser",
                ));
            };
            let wildcard = prepend_wildcard(&ce)?;
            let wc_match = nsecs.iter().any(|(owner, nsec)| {
                *owner == wildcard
                    && !nsec.type_bitmaps.contains(qtype)
                    && !nsec.type_bitmaps.contains(RecordType::CNAME)
            });
            if wc_match {
                Ok(DenialKind::WildcardNoCloser)
            } else {
                Err(ValidationStatus::Bogus(
                    "missing wildcard NSEC proving absent type",
                ))
            }
        }
        DenialKind::WildcardExpansion => {
            let covers_qname = nsecs
                .iter()
                .any(|(owner, nsec)| nsec_covers(owner, &nsec.next_domain_name, qname, zone));
            if covers_qname {
                Ok(DenialKind::WildcardExpansion)
            } else {
                Err(ValidationStatus::Bogus(
                    "no NSEC interval covers wildcard expansion qname",
                ))
            }
        }
        DenialKind::UnsignedDelegation => {
            let valid = nsecs.iter().any(|(owner, nsec)| {
                qname.as_name_ref().is_subdomain_of(owner.as_name_ref())
                    && nsec.type_bitmaps.contains(RecordType::NS)
                    && !nsec.type_bitmaps.contains(RecordType::SOA)
                    && !nsec.type_bitmaps.contains(RecordType::DS)
            });
            if valid {
                Ok(DenialKind::UnsignedDelegation)
            } else {
                Err(ValidationStatus::Bogus(
                    "NSEC does not prove unsigned delegation cut",
                ))
            }
        }
    }
}

/// Returns `true` when the canonical `NSEC` interval `(owner, next)` strictly covers `target`
/// within `zone`, including end-of-zone wraparound back to `zone`.
#[must_use]
pub fn nsec_covers(owner: &Name, next: &Name, target: &Name, zone: &Name) -> bool {
    if !owner.as_name_ref().is_subdomain_of(zone.as_name_ref())
        || !next.as_name_ref().is_subdomain_of(zone.as_name_ref())
        || !target.as_name_ref().is_subdomain_of(zone.as_name_ref())
    {
        return false;
    }
    match owner.cmp(next) {
        Ordering::Equal => owner == zone && target != zone,
        Ordering::Less => owner < target && target < next,
        Ordering::Greater => target > owner || (target < next && target != zone),
    }
}

fn find_closest_encloser(zone: &Name, qname: &Name, nsecs: &[(Name, Nsec)]) -> Option<Name> {
    let mut candidate = parent_name(qname)?;
    while candidate.as_name_ref().is_subdomain_of(zone.as_name_ref()) {
        let covered = nsecs
            .iter()
            .any(|(owner, nsec)| nsec_covers(owner, &nsec.next_domain_name, &candidate, zone));
        if !covered {
            return Some(candidate);
        }
        if candidate == *zone {
            return None;
        }
        candidate = parent_name(&candidate)?;
    }
    None
}

fn parent_name(name: &Name) -> Option<Name> {
    if name.label_count() == 0 {
        return None;
    }
    let mut wire = Vec::with_capacity(name.wire_len());
    for label in name.as_name_ref().labels().skip(1) {
        let raw = label.as_bytes();
        wire.push(u8::try_from(raw.len()).ok()?);
        wire.extend_from_slice(raw);
    }
    wire.push(0);
    Name::from_wire_uncompressed(&wire).ok()
}

fn prepend_wildcard(base: &Name) -> Result<Name, ValidationStatus> {
    let mut wire = Vec::with_capacity(base.wire_len().saturating_add(2));
    wire.push(1);
    wire.push(b'*');
    for label in base.as_name_ref().labels() {
        let raw = label.as_bytes();
        wire.push(
            u8::try_from(raw.len())
                .map_err(|_| ValidationStatus::Bogus("wildcard label length overflow"))?,
        );
        wire.extend_from_slice(raw);
    }
    wire.push(0);
    Name::from_wire_uncompressed(&wire)
        .map_err(|_| ValidationStatus::Bogus("synthesized wildcard exceeds DNS name limits"))
}

fn sig_window_valid(sig: &Rrsig, now_epoch_secs: u32) -> bool {
    let now = Serial::new(now_epoch_secs);
    let inception = Serial::new(sig.signature_inception);
    let expiration = Serial::new(sig.signature_expiration);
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
