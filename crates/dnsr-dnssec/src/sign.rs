//! Automated DNSSEC inline zone signing (`NSEC` and RFC 9276 `NSEC3`), RFC 6781 KSK/ZSK key
//! rollover state machine, and BIND v1.3 `.key`/`.private` key importer backed by `cyphr`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use cyphr_core::OsCsprng;
use cyphr_dnssec::algorithms::dnskey_public_key_bytes;
use cyphr_keys::{KeyAlgorithm, PrivateKeyMaterial};
use dnsr_proto::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Dnskey, Ds, Name, Nsec, Nsec3,
    Nsec3Param, RData, RecordClass, RecordType, ResourceRecord, Rrsig, Serial, Ttl, TypeBitmap,
};

use crate::error::DnssecError;
use crate::nsec3::{NSEC3_HASH_SHA1, Nsec3Params, nsec3_hash, nsec3_owner_name};
use crate::trust::{DigestType, DnssecAlgorithm, compute_ds_digest, compute_key_tag};
use crate::validate::build_rrsig_signed_data;

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Strict RFC 4648 base64 encoder (with `=` padding).
#[must_use]
pub fn encode_base64_strict(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let (chunks, rem) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        for shift in [18u32, 12, 6, 0] {
            if let Some(&ch) = BASE64_TABLE.get(((n >> shift) & 0x3f) as usize) {
                out.push(char::from(ch));
            }
        }
    }
    match rem {
        [b0] => {
            let n = u32::from(*b0) << 16;
            if let Some(&c0) = BASE64_TABLE.get(((n >> 18) & 0x3f) as usize) {
                out.push(char::from(c0));
            }
            if let Some(&c1) = BASE64_TABLE.get(((n >> 12) & 0x3f) as usize) {
                out.push(char::from(c1));
            }
            out.push_str("==");
        }
        [b0, b1] => {
            let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
            for shift in [18u32, 12, 6] {
                if let Some(&ch) = BASE64_TABLE.get(((n >> shift) & 0x3f) as usize) {
                    out.push(char::from(ch));
                }
            }
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Strict RFC 4648 base64 decoder ignoring ASCII whitespace.
pub fn decode_base64_strict(input: &str) -> Result<Vec<u8>, DnssecError> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return Err(DnssecError::InvalidDnskey("invalid base64 length"));
    }
    let decode_val = |b: u8| -> Result<u8, DnssecError> {
        match b {
            b'A'..=b'Z' => Ok(b.saturating_sub(b'A')),
            b'a'..=b'z' => Ok(b.saturating_sub(b'a').saturating_add(26)),
            b'0'..=b'9' => Ok(b.saturating_sub(b'0').saturating_add(52)),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(DnssecError::InvalidDnskey("invalid base64 character")),
        }
    };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    for (idx, &[c0, c1, c2, c3]) in chunks.iter().enumerate() {
        let is_last = idx.saturating_add(1) == chunks.len();
        let v0 = decode_val(c0)?;
        let v1 = decode_val(c1)?;
        if c2 == b'=' && c3 == b'=' && is_last {
            if (v1 & 0x0F) != 0 {
                return Err(DnssecError::InvalidDnskey("non-zero base64 padding bits"));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if c3 == b'=' && is_last {
            let v2 = decode_val(c2)?;
            if (v2 & 0x03) != 0 {
                return Err(DnssecError::InvalidDnskey("non-zero base64 padding bits"));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else if c2 != b'=' && c3 != b'=' {
            let v2 = decode_val(c2)?;
            let v3 = decode_val(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        } else {
            return Err(DnssecError::InvalidDnskey("invalid base64 padding"));
        }
    }
    Ok(out)
}

/// DNSSEC signing key pair backed by `cyphr` (ECDSA P-256 alg `13` or Ed25519 alg `15`).
pub struct SigningKeyPair {
    dnskey: Dnskey,
    key_tag: u16,
    pkcs8_der: Option<zeroize::Zeroizing<Vec<u8>>>,
    inner: PrivateKeyMaterial,
}

impl std::fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("algorithm", &self.dnskey.algorithm)
            .field("flags", &self.dnskey.flags)
            .field("key_tag", &self.key_tag)
            .field("private_key", &"[redacted]")
            .finish()
    }
}

impl SigningKeyPair {
    /// Generates a new ECDSA P-256 (`alg 13`) signing key pair.
    pub fn generate_p256(is_ksk: bool) -> Result<Self, DnssecError> {
        let material = PrivateKeyMaterial::generate(KeyAlgorithm::EcdsaP256, &OsCsprng)
            .map_err(|_| DnssecError::InvalidDnskey("failed to generate P-256 key pair"))?;
        let pub_key = material
            .public_key()
            .map_err(|_| DnssecError::InvalidDnskey("failed to derive P-256 public key"))?;
        let (_, wire_pk) = dnskey_public_key_bytes(&pub_key)
            .map_err(|_| DnssecError::InvalidDnskey("invalid P-256 public key bytes"))?;
        let pkcs8 = material
            .to_pkcs8_der()
            .map_err(|_| DnssecError::InvalidDnskey("failed to encode P-256 PKCS#8"))?;
        let mut exported = Vec::new();
        pkcs8.expose(|bytes| exported.extend_from_slice(bytes));
        let flags = if is_ksk {
            DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP
        } else {
            DNSKEY_FLAG_ZONE_KEY
        };
        let dnskey = Dnskey::new(
            flags,
            DNSKEY_PROTOCOL_DNSSEC,
            DnssecAlgorithm::ECDSAP256SHA256.to_u8(),
            Box::from(wire_pk.as_slice()),
        );
        let key_tag = compute_key_tag(&dnskey);
        Ok(Self {
            dnskey,
            key_tag,
            pkcs8_der: Some(zeroize::Zeroizing::new(exported)),
            inner: material,
        })
    }

    /// Generates a new Ed25519 (`alg 15`) signing key pair.
    pub fn generate_ed25519(is_ksk: bool) -> Result<Self, DnssecError> {
        let material = PrivateKeyMaterial::generate(KeyAlgorithm::Ed25519, &OsCsprng)
            .map_err(|_| DnssecError::InvalidDnskey("failed to generate Ed25519 key pair"))?;
        let pub_key = material
            .public_key()
            .map_err(|_| DnssecError::InvalidDnskey("failed to derive Ed25519 public key"))?;
        let (_, wire_pk) = dnskey_public_key_bytes(&pub_key)
            .map_err(|_| DnssecError::InvalidDnskey("invalid Ed25519 public key bytes"))?;
        let pkcs8 = material
            .to_pkcs8_der()
            .map_err(|_| DnssecError::InvalidDnskey("failed to encode Ed25519 PKCS#8"))?;
        let mut exported = Vec::new();
        pkcs8.expose(|bytes| exported.extend_from_slice(bytes));
        let flags = if is_ksk {
            DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP
        } else {
            DNSKEY_FLAG_ZONE_KEY
        };
        let dnskey = Dnskey::new(
            flags,
            DNSKEY_PROTOCOL_DNSSEC,
            DnssecAlgorithm::ED25519.to_u8(),
            Box::from(wire_pk.as_slice()),
        );
        let key_tag = compute_key_tag(&dnskey);
        Ok(Self {
            dnskey,
            key_tag,
            pkcs8_der: Some(zeroize::Zeroizing::new(exported)),
            inner: material,
        })
    }

    /// Returns the public [`Dnskey`] record.
    #[must_use]
    pub const fn dnskey(&self) -> &Dnskey {
        &self.dnskey
    }

    /// Returns the computed RFC 4034 key tag.
    #[must_use]
    pub const fn key_tag(&self) -> u16 {
        self.key_tag
    }

    /// Returns the DNSSEC algorithm identifier.
    #[must_use]
    pub const fn algorithm(&self) -> DnssecAlgorithm {
        DnssecAlgorithm::from_u8(self.dnskey.algorithm)
    }

    /// Returns the exported PKCS#8 DER bytes when generated with `cyphr-keys`.
    #[must_use]
    pub fn pkcs8_der(&self) -> Option<&[u8]> {
        self.pkcs8_der.as_deref().map(Vec::as_slice)
    }

    /// Computes a [`Ds`] record authenticating this key at `zone`.
    pub fn ds(&self, zone: &Name, digest_type: DigestType) -> Result<Ds, DnssecError> {
        let digest = compute_ds_digest(zone, &self.dnskey, digest_type)?;
        Ok(Ds {
            key_tag: self.key_tag,
            algorithm: self.dnskey.algorithm,
            digest_type: digest_type.to_u8(),
            digest: Box::from(digest.as_slice()),
        })
    }

    /// Signs raw canonical `message` bytes.
    pub fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>, DnssecError> {
        self.inner
            .sign(message)
            .map_err(|_| DnssecError::InvalidRrsig("DNSSEC signing failed"))
    }
}

/// Denial-of-existence chain mode produced by [`ZoneSigner::sign_zone_records`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsecMode {
    /// Classic RFC 4034 `NSEC` chain.
    Nsec,
    /// RFC 9276 `NSEC3` + `NSEC3PARAM` (`alg=1`, `flags=0`, `iterations=0`, empty salt).
    Nsec3Rfc9276,
}

/// Parameters controlling automated zone signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneSignerConfig {
    /// Denial-of-existence chain format.
    pub mode: NsecMode,
    /// Signature inception timestamp (Unix epoch seconds).
    pub inception: u32,
    /// Signature expiration timestamp (Unix epoch seconds).
    pub expiration: u32,
    /// TTL applied to generated `DNSKEY`, `NSEC`/`NSEC3`, and `NSEC3PARAM` records.
    pub dnssec_ttl: u32,
}

/// Output produced by [`ZoneSigner::sign_zone_records`].
#[derive(Debug, Clone)]
pub struct SignedZoneOutput {
    /// Published apex `DNSKEY` records (KSK + ZSK).
    pub dnskeys: Vec<Dnskey>,
    /// Parent `DS` records computed from the KSK (`SHA-256`).
    pub ds_records: Vec<Ds>,
    /// Apex `NSEC3PARAM` record when signed in [`NsecMode::Nsec3Rfc9276`].
    pub nsec3_param: Option<Nsec3Param>,
    /// Complete signed authoritative zone records (glue excluded from signing).
    pub records: Vec<ResourceRecord>,
}

/// Automated DNSSEC RRset and full-zone signer.
pub struct ZoneSigner;

impl ZoneSigner {
    /// Signs a single RRset using `key`, reusing canonical RFC 4034 section 6.2 signing input.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_rrset(
        signer_zone: &Name,
        owner: &Name,
        class: RecordClass,
        rtype: RecordType,
        original_ttl: u32,
        rdatas: &[RData],
        key: &SigningKeyPair,
        inception: u32,
        expiration: u32,
    ) -> Result<Rrsig, DnssecError> {
        let is_wildcard = owner
            .as_name_ref()
            .labels()
            .next()
            .is_some_and(|l| l.as_bytes() == b"*");
        let label_count = if is_wildcard {
            owner.label_count().saturating_sub(1)
        } else {
            owner.label_count()
        };
        let mut rrsig = Rrsig {
            type_covered: rtype,
            algorithm: key.dnskey().algorithm,
            labels: u8::try_from(label_count)
                .map_err(|_| DnssecError::InvalidRrsig("owner label count exceeds u8"))?,
            original_ttl,
            signature_expiration: expiration,
            signature_inception: inception,
            key_tag: key.key_tag(),
            signer_name: signer_zone.clone(),
            signature: Box::from(&[][..]),
        };
        let input = build_rrsig_signed_data(&rrsig, owner, class, rdatas)?;
        let sig_bytes = key.sign_bytes(&input)?;
        rrsig.signature = Box::from(sig_bytes.as_slice());
        Ok(rrsig)
    }

    /// Returns `true` when `rrsig` should be re-signed at `now_epoch_secs` given `renew_before_secs`
    /// using RFC 1982 serial comparison.
    #[must_use]
    pub fn needs_resign(rrsig: &Rrsig, now_epoch_secs: u32, renew_before_secs: u32) -> bool {
        let threshold = Serial::new(now_epoch_secs.wrapping_add(renew_before_secs));
        let exp = Serial::new(rrsig.signature_expiration);
        !matches!(threshold.rfc1982_cmp(exp), Some(Ordering::Less))
    }

    /// Signs an authoritative zone's records with `ksk` (apex `DNSKEY`) and `zsk` (all other
    /// authoritative RRsets + denial chain), excluding glue strictly below delegation cuts.
    pub fn sign_zone_records(
        origin: &Name,
        base_records: &[ResourceRecord],
        ksk: &SigningKeyPair,
        zsk: &SigningKeyPair,
        cfg: ZoneSignerConfig,
    ) -> Result<SignedZoneOutput, DnssecError> {
        let class = RecordClass::IN;
        let dnssec_ttl = Ttl::from_wire(cfg.dnssec_ttl);

        // Identify delegation cuts (non-apex NS owners) to exclude glue below them.
        let mut cuts: Vec<Name> = Vec::new();
        for rr in base_records {
            if rr.name != *origin && rr.rtype() == RecordType::NS && !cuts.contains(&rr.name) {
                cuts.push(rr.name.clone());
            }
        }
        let is_glue = |name: &Name| -> bool {
            cuts.iter()
                .any(|cut| name != cut && name.as_name_ref().is_subdomain_of(cut.as_name_ref()))
        };

        let mut rrsets: BTreeMap<(Name, RecordType), (u32, Vec<RData>)> = BTreeMap::new();
        let mut auth_owners: BTreeSet<Name> = BTreeSet::new();
        let mut glue_records: Vec<ResourceRecord> = Vec::new();

        for rr in base_records {
            if matches!(
                rr.rtype(),
                RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM
            ) {
                continue;
            }
            if is_glue(&rr.name) {
                glue_records.push(rr.clone());
                continue;
            }
            auth_owners.insert(rr.name.clone());
            let entry = rrsets
                .entry((rr.name.clone(), rr.rtype()))
                .or_insert_with(|| (rr.ttl.as_seconds(), Vec::new()));
            entry.1.push(rr.rdata.clone());
        }

        // Insert apex DNSKEY RRset (KSK + ZSK).
        let dnskeys = vec![ksk.dnskey().clone(), zsk.dnskey().clone()];
        let dnskey_rdatas: Vec<RData> = dnskeys.iter().cloned().map(RData::DNSKEY).collect();
        rrsets.insert(
            (origin.clone(), RecordType::DNSKEY),
            (cfg.dnssec_ttl, dnskey_rdatas),
        );
        auth_owners.insert(origin.clone());

        let ds_records = vec![ksk.ds(origin, DigestType::SHA256)?];

        // Collect all Empty Non-Terminals strictly between authoritative owners and origin.
        let mut all_owners_with_ent: BTreeSet<Name> = auth_owners.clone();
        for owner in &auth_owners {
            let mut cur = owner.clone();
            while let Some(parent) = parent_name(&cur) {
                if !parent.as_name_ref().is_subdomain_of(origin.as_name_ref()) {
                    break;
                }
                all_owners_with_ent.insert(parent.clone());
                if parent == *origin {
                    break;
                }
                cur = parent;
            }
        }

        // Build per-owner type sets for NSEC / NSEC3 bitmaps.
        let mut owner_types: BTreeMap<Name, Vec<RecordType>> = BTreeMap::new();
        for owner in &all_owners_with_ent {
            owner_types.entry(owner.clone()).or_default();
        }
        for (owner, rtype) in rrsets.keys() {
            let types = owner_types.entry(owner.clone()).or_default();
            if !types.contains(rtype) {
                types.push(*rtype);
            }
            if !(*owner != *origin && *rtype == RecordType::NS)
                && !types.contains(&RecordType::RRSIG)
            {
                types.push(RecordType::RRSIG);
            }
        }

        let mut nsec3_param: Option<Nsec3Param> = None;
        match cfg.mode {
            NsecMode::Nsec => {
                let ordered: Vec<Name> = auth_owners.iter().cloned().collect();
                for (idx, owner) in ordered.iter().enumerate() {
                    let next_idx = (idx.saturating_add(1)) % ordered.len();
                    let next_name = ordered
                        .get(next_idx)
                        .cloned()
                        .unwrap_or_else(|| origin.clone());
                    let mut types = owner_types.get(owner).cloned().unwrap_or_default();
                    if !types.contains(&RecordType::NSEC) {
                        types.push(RecordType::NSEC);
                    }
                    if !types.contains(&RecordType::RRSIG) {
                        types.push(RecordType::RRSIG);
                    }
                    let bitmap = encode_type_bitmap(&types, false)?;
                    rrsets.insert(
                        (owner.clone(), RecordType::NSEC),
                        (
                            cfg.dnssec_ttl,
                            vec![RData::NSEC(Nsec {
                                next_domain_name: next_name,
                                type_bitmaps: bitmap,
                            })],
                        ),
                    );
                }
            }
            NsecMode::Nsec3Rfc9276 => {
                let params = Nsec3Params::rfc9276();
                let param_rdata = Nsec3Param::new(
                    params.algorithm,
                    params.flags,
                    params.iterations,
                    Box::from(params.salt.as_slice()),
                );
                nsec3_param = Some(param_rdata.clone());
                rrsets.insert(
                    (origin.clone(), RecordType::NSEC3PARAM),
                    (cfg.dnssec_ttl, vec![RData::NSEC3PARAM(param_rdata)]),
                );
                if let Some(apex_types) = owner_types.get_mut(origin)
                    && !apex_types.contains(&RecordType::NSEC3PARAM)
                {
                    apex_types.push(RecordType::NSEC3PARAM);
                }

                // Hash every authoritative owner and every Empty Non-Terminal.
                let mut hashed: Vec<([u8; 20], Name)> =
                    Vec::with_capacity(all_owners_with_ent.len());
                for owner in &all_owners_with_ent {
                    let digest =
                        nsec3_hash(owner, params.algorithm, params.iterations, &params.salt)?;
                    hashed.push((digest, owner.clone()));
                }
                hashed.sort_by_key(|a| a.0);

                for (idx, (digest, owner)) in hashed.iter().enumerate() {
                    let next_idx = (idx.saturating_add(1)) % hashed.len();
                    let next_digest = hashed.get(next_idx).map_or(&[0u8; 20], |e| &e.0);
                    let types = owner_types.get(owner).cloned().unwrap_or_default();
                    let bitmap = encode_type_bitmap(&types, true)?;
                    let n3_owner = nsec3_owner_name(origin, digest)?;
                    rrsets.insert(
                        (n3_owner, RecordType::NSEC3),
                        (
                            cfg.dnssec_ttl,
                            vec![RData::NSEC3(Nsec3 {
                                hash_algorithm: NSEC3_HASH_SHA1,
                                flags: params.flags,
                                iterations: params.iterations,
                                salt: Box::from(params.salt.as_slice()),
                                next_hashed_owner_name: Box::from(next_digest.as_slice()),
                                type_bitmaps: bitmap,
                            })],
                        ),
                    );
                }
            }
        }

        // Emit all RRsets + RRSIGs (skipping RRSIG for non-apex delegation NS cuts).
        let mut records: Vec<ResourceRecord> = Vec::new();
        for ((owner, rtype), (ttl_secs, rdatas)) in &rrsets {
            let ttl = if *rtype == RecordType::DNSKEY
                || *rtype == RecordType::NSEC
                || *rtype == RecordType::NSEC3
                || *rtype == RecordType::NSEC3PARAM
            {
                dnssec_ttl
            } else {
                Ttl::from_wire(*ttl_secs)
            };
            for rd in rdatas {
                records.push(ResourceRecord::new(owner.clone(), class, ttl, rd.clone()));
            }
            let is_delegation_ns = *owner != *origin && *rtype == RecordType::NS;
            let is_below_cut = is_glue(owner);
            if is_delegation_ns || is_below_cut {
                continue;
            }
            let signing_key = if *owner == *origin && *rtype == RecordType::DNSKEY {
                ksk
            } else {
                zsk
            };
            let sig = Self::sign_rrset(
                origin,
                owner,
                class,
                *rtype,
                ttl.as_seconds(),
                rdatas,
                signing_key,
                cfg.inception,
                cfg.expiration,
            )?;
            records.push(ResourceRecord::new(
                owner.clone(),
                class,
                ttl,
                RData::RRSIG(sig),
            ));
        }
        records.extend(glue_records);

        Ok(SignedZoneOutput {
            dnskeys,
            ds_records,
            nsec3_param,
            records,
        })
    }
}

/// Kind of RFC 6781 DNSSEC key rollover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RolloverKind {
    /// RFC 6781 section 4.1.1.1 Pre-Publish ZSK rollover.
    ZskPrePublish,
    /// RFC 6781 section 4.1.2.2 Double-Signature KSK rollover.
    KskDoubleSignature,
}

/// Current phase of an RFC 6781 key rollover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RolloverState {
    /// No rollover in progress.
    Idle,
    /// ZSK published in `DNSKEY` RRset before signing starts.
    PrePublish,
    /// Both old and new KSK sign the apex `DNSKEY` RRset.
    DoubleSign,
    /// Waiting for parent zone to publish the new `DS` record.
    WaitDs,
    /// New key is actively signing.
    Active,
    /// Old key remains published through propagation hold-down before removal.
    Retire,
}

/// Deterministic RFC 6781 ZSK/KSK key rollover state machine.
#[derive(Debug, Clone)]
pub struct KeyRolloverStateMachine {
    kind: RolloverKind,
    state: RolloverState,
    state_since_secs: u64,
    hold_down_secs: u64,
}

impl KeyRolloverStateMachine {
    /// Creates a rollover state machine in [`RolloverState::Idle`] with `hold_down_secs`.
    #[must_use]
    pub const fn new(kind: RolloverKind, hold_down_secs: u64) -> Self {
        Self {
            kind,
            state: RolloverState::Idle,
            state_since_secs: 0,
            hold_down_secs,
        }
    }

    /// Returns the rollover strategy.
    #[must_use]
    pub const fn kind(&self) -> RolloverKind {
        self.kind
    }

    /// Returns the current rollover state.
    #[must_use]
    pub const fn state(&self) -> RolloverState {
        self.state
    }

    /// Returns the timestamp when the current state was entered.
    #[must_use]
    pub const fn state_since_secs(&self) -> u64 {
        self.state_since_secs
    }

    /// Starts a rollover from [`RolloverState::Idle`] at `now_secs`.
    pub fn start(&mut self, now_secs: u64) -> RolloverState {
        if self.state != RolloverState::Idle {
            return self.state;
        }
        self.state = match self.kind {
            RolloverKind::ZskPrePublish => RolloverState::PrePublish,
            RolloverKind::KskDoubleSignature => RolloverState::DoubleSign,
        };
        self.state_since_secs = now_secs;
        self.state
    }

    /// Advances the rollover state machine deterministically at `now_secs`.
    pub fn advance(&mut self, now_secs: u64, ds_published_in_parent: bool) -> RolloverState {
        if now_secs < self.state_since_secs {
            return self.state;
        }
        let elapsed = now_secs.saturating_sub(self.state_since_secs);
        let ready = elapsed >= self.hold_down_secs;
        let next = match (self.kind, self.state) {
            (RolloverKind::ZskPrePublish, RolloverState::PrePublish) if ready => {
                RolloverState::Active
            }
            (RolloverKind::ZskPrePublish, RolloverState::Active) if ready => RolloverState::Retire,
            (RolloverKind::ZskPrePublish, RolloverState::Retire) if ready => RolloverState::Idle,
            (RolloverKind::KskDoubleSignature, RolloverState::DoubleSign) if ready => {
                RolloverState::WaitDs
            }
            (RolloverKind::KskDoubleSignature, RolloverState::WaitDs)
                if ds_published_in_parent && ready =>
            {
                RolloverState::Active
            }
            (RolloverKind::KskDoubleSignature, RolloverState::Active) if ready => {
                RolloverState::Retire
            }
            (RolloverKind::KskDoubleSignature, RolloverState::Retire) if ready => {
                RolloverState::Idle
            }
            _ => return self.state,
        };
        self.state = next;
        self.state_since_secs = now_secs;
        self.state
    }
}

/// Imports a BIND v1.3 `.key` + `.private` pair for ECDSA P-256 (`alg 13`) or Ed25519 (`alg 15`).
pub fn import_bind_key(key_text: &str, private_text: &str) -> Result<SigningKeyPair, DnssecError> {
    let (flags, protocol, key_alg, pub_bytes) = parse_bind_key_file(key_text)?;
    if protocol != DNSKEY_PROTOCOL_DNSSEC {
        return Err(DnssecError::InvalidDnskey("BIND DNSKEY protocol is not 3"));
    }
    let (priv_alg, priv_bytes) = parse_bind_private_file(private_text)?;
    if key_alg != priv_alg {
        return Err(DnssecError::InvalidDnskey(
            "BIND .key and .private algorithm mismatch",
        ));
    }
    let dnskey = Dnskey::new(flags, protocol, key_alg, Box::from(pub_bytes.as_slice()));
    let key_tag = compute_key_tag(&dnskey);

    let inner = match DnssecAlgorithm::from_u8(key_alg) {
        DnssecAlgorithm::ECDSAP256SHA256 => {
            if pub_bytes.len() != 64 || priv_bytes.len() != 32 {
                return Err(DnssecError::InvalidDnskey(
                    "ECDSA P-256 BIND key requires 32-byte scalar and 64-byte public key",
                ));
            }
            // RFC 5208 + RFC 5915 PKCS#8 DER wrapper for SEC1 P-256 private key.
            let mut der = zeroize::Zeroizing::new(Vec::with_capacity(138));
            der.extend_from_slice(&[
                0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
                0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04,
                0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
            ]);
            der.extend_from_slice(&priv_bytes);
            der.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00, 0x04]);
            der.extend_from_slice(&pub_bytes);
            PrivateKeyMaterial::from_pkcs8_der(KeyAlgorithm::EcdsaP256, &der)
                .map_err(|_| DnssecError::InvalidDnskey("invalid ECDSA P-256 BIND private key"))?
        }
        DnssecAlgorithm::ED25519 => {
            if pub_bytes.len() != 32 || priv_bytes.len() != 32 {
                return Err(DnssecError::InvalidDnskey(
                    "Ed25519 BIND key requires 32-byte seed and 32-byte public key",
                ));
            }
            // RFC 8410 PKCS#8 DER wrapper for Ed25519 private key seed.
            let mut der = zeroize::Zeroizing::new(Vec::with_capacity(48));
            der.extend_from_slice(&[
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ]);
            der.extend_from_slice(&priv_bytes);
            let mat = PrivateKeyMaterial::from_pkcs8_der(KeyAlgorithm::Ed25519, &der)
                .map_err(|_| DnssecError::InvalidDnskey("invalid Ed25519 BIND private key"))?;
            let derived = mat
                .public_key()
                .ok()
                .and_then(|pk| dnskey_public_key_bytes(&pk).ok());
            if derived
                .as_ref()
                .is_none_or(|(_, pk)| pk.as_slice() != pub_bytes.as_slice())
            {
                return Err(DnssecError::InvalidDnskey(
                    "Ed25519 BIND public key does not match private seed",
                ));
            }
            mat
        }
        other => return Err(DnssecError::UnsupportedAlgorithm(other.to_u8())),
    };

    Ok(SigningKeyPair {
        dnskey,
        key_tag,
        pkcs8_der: None,
        inner,
    })
}

fn parse_bind_key_file(text: &str) -> Result<(u16, u8, u8, Vec<u8>), DnssecError> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(idx) = tokens.iter().position(|t| t.eq_ignore_ascii_case("DNSKEY")) else {
            continue;
        };
        let flags_s = tokens
            .get(idx.saturating_add(1))
            .ok_or(DnssecError::InvalidDnskey("missing DNSKEY flags"))?;
        let proto_s = tokens
            .get(idx.saturating_add(2))
            .ok_or(DnssecError::InvalidDnskey("missing DNSKEY protocol"))?;
        let alg_s = tokens
            .get(idx.saturating_add(3))
            .ok_or(DnssecError::InvalidDnskey("missing DNSKEY algorithm"))?;
        let rest = tokens
            .get(idx.saturating_add(4)..)
            .ok_or(DnssecError::InvalidDnskey("missing DNSKEY public key"))?;
        if rest.is_empty() {
            return Err(DnssecError::InvalidDnskey("empty DNSKEY public key"));
        }
        let flags = flags_s
            .parse::<u16>()
            .map_err(|_| DnssecError::InvalidDnskey("invalid DNSKEY flags"))?;
        let proto = proto_s
            .parse::<u8>()
            .map_err(|_| DnssecError::InvalidDnskey("invalid DNSKEY protocol"))?;
        let alg = alg_s
            .parse::<u8>()
            .map_err(|_| DnssecError::InvalidDnskey("invalid DNSKEY algorithm"))?;
        let pub_b64 = rest.join("");
        let pub_bytes = decode_base64_strict(&pub_b64)?;
        return Ok((flags, proto, alg, pub_bytes));
    }
    Err(DnssecError::InvalidDnskey(
        "no DNSKEY line found in BIND .key file",
    ))
}

fn parse_bind_private_file(text: &str) -> Result<(u8, Vec<u8>), DnssecError> {
    let mut format_ok = false;
    let mut alg: Option<u8> = None;
    let mut priv_key: Option<Vec<u8>> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("Private-key-format") && val.starts_with("v1.3") {
            format_ok = true;
        } else if key.eq_ignore_ascii_case("Algorithm") {
            let num_token = val.split_whitespace().next().unwrap_or("");
            alg = Some(
                num_token
                    .parse::<u8>()
                    .map_err(|_| DnssecError::InvalidDnskey("invalid BIND private Algorithm"))?,
            );
        } else if key.eq_ignore_ascii_case("PrivateKey") {
            priv_key = Some(decode_base64_strict(val)?);
        }
    }

    if !format_ok {
        return Err(DnssecError::InvalidDnskey(
            "BIND .private file must use Private-key-format: v1.3",
        ));
    }
    let alg = alg.ok_or(DnssecError::InvalidDnskey(
        "missing Algorithm in BIND .private file",
    ))?;
    let priv_key = priv_key.ok_or(DnssecError::InvalidDnskey(
        "missing PrivateKey in BIND .private file",
    ))?;
    Ok((alg, priv_key))
}

fn encode_type_bitmap(types: &[RecordType], allow_empty: bool) -> Result<TypeBitmap, DnssecError> {
    if types.is_empty() {
        return if allow_empty {
            TypeBitmap::from_wire_nsec3(&[]).map_err(|_| DnssecError::InvalidRrsig("empty bitmap"))
        } else {
            Err(DnssecError::InvalidRrsig("NSEC bitmap cannot be empty"))
        };
    }
    let mut windows: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    for rt in types {
        let code = rt.to_u16();
        let window = u8::try_from(code >> 8).unwrap_or(0);
        let offset = usize::from(code & 0xFF);
        let byte_idx = offset / 8;
        let bit_mask = 0x80u8 >> (offset % 8);
        let bytes = windows.entry(window).or_default();
        if bytes.len() <= byte_idx {
            bytes.resize(byte_idx.saturating_add(1), 0);
        }
        if let Some(slot) = bytes.get_mut(byte_idx) {
            *slot |= bit_mask;
        }
    }
    let mut wire = Vec::new();
    for (win, bytes) in windows {
        wire.push(win);
        wire.push(u8::try_from(bytes.len()).unwrap_or(0));
        wire.extend_from_slice(&bytes);
    }
    if allow_empty {
        TypeBitmap::from_wire_nsec3(&wire)
            .map_err(|_| DnssecError::InvalidRrsig("invalid NSEC3 bitmap"))
    } else {
        TypeBitmap::from_wire_nsec(&wire)
            .map_err(|_| DnssecError::InvalidRrsig("invalid NSEC bitmap"))
    }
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
