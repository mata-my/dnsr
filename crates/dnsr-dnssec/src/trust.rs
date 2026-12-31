//! DNSSEC algorithm identifiers, key tags (RFC 4034 Appendix B), DS digests (RFC 4034 §5.1.4),
//! and trust anchor storage.

use dnsr_proto::{Dnskey, Ds, Name};
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;

use crate::error::DnssecError;

/// IANA DNSSEC security algorithm number (RFC 4034 / RFC 6605 / RFC 8080).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DnssecAlgorithm(u8);

impl DnssecAlgorithm {
    /// RSA/SHA-256 (RFC 5702).
    pub const RSASHA256: Self = Self(8);
    /// RSA/SHA-512 (RFC 5702).
    pub const RSASHA512: Self = Self(10);
    /// ECDSA Curve P-256 with SHA-256 (RFC 6605).
    pub const ECDSAP256SHA256: Self = Self(13);
    /// ECDSA Curve P-384 with SHA-384 (RFC 6605).
    pub const ECDSAP384SHA384: Self = Self(14);
    /// Ed25519 (RFC 8080).
    pub const ED25519: Self = Self(15);

    /// Wraps a raw 8-bit algorithm identifier.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        Self(value)
    }

    /// Returns the raw 8-bit algorithm identifier.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

/// IANA DNSSEC delegation signer (`DS`) digest type number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DigestType(u8);

impl DigestType {
    /// SHA-256 digest (RFC 4509).
    pub const SHA256: Self = Self(2);
    /// SHA-384 digest (RFC 6605).
    pub const SHA384: Self = Self(4);

    /// Wraps a raw 8-bit digest type identifier.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        Self(value)
    }

    /// Returns the raw 8-bit digest type identifier.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self.0
    }
}

/// Computes the 16-bit RFC 4034 Appendix B key tag for `dnskey`.
#[must_use]
pub fn compute_key_tag(dnskey: &Dnskey) -> u16 {
    let mut ac: u32 = 0;
    let [f0, f1] = dnskey.flags.to_be_bytes();
    let header = [f0, f1, dnskey.protocol, dnskey.algorithm];
    for (idx, &byte) in header.iter().chain(dnskey.public_key.iter()).enumerate() {
        if idx & 1 != 0 {
            ac = ac.wrapping_add(u32::from(byte));
        } else {
            ac = ac.wrapping_add(u32::from(byte) << 8);
        }
    }
    ac = ac.wrapping_add((ac >> 16) & 0xFFFF);
    (ac & 0xFFFF) as u16
}

/// Encodes a domain name into canonical lowercase wire format (RFC 4034 section 6.2).
pub(crate) fn canonical_lowercase_wire(name: &Name) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.wire_len());
    for label in name.as_name_ref().labels() {
        let raw = label.as_bytes();
        out.push(u8::try_from(raw.len()).unwrap_or(0));
        for &b in raw {
            out.push(b.to_ascii_lowercase());
        }
    }
    out.push(0);
    out
}

/// Computes the RFC 4034 section 5.1.4 `DS` digest over `canonical(owner) || dnskey_rdata`.
pub fn compute_ds_digest(
    owner: &Name,
    dnskey: &Dnskey,
    digest_type: DigestType,
) -> Result<Vec<u8>, DnssecError> {
    let owner_wire = canonical_lowercase_wire(owner);
    let flags = dnskey.flags.to_be_bytes();
    match digest_type {
        DigestType::SHA256 => {
            let mut hasher = Sha256::new();
            hasher.update(&owner_wire);
            hasher.update(flags);
            hasher.update([dnskey.protocol, dnskey.algorithm]);
            hasher.update(&dnskey.public_key);
            Ok(hasher.finalize().to_vec())
        }
        DigestType::SHA384 => {
            let mut hasher = Sha384::new();
            hasher.update(&owner_wire);
            hasher.update(flags);
            hasher.update([dnskey.protocol, dnskey.algorithm]);
            hasher.update(&dnskey.public_key);
            Ok(hasher.finalize().to_vec())
        }
        other => Err(DnssecError::UnsupportedDigestType(other.to_u8())),
    }
}

/// Returns `true` when `ds` matches `dnskey` at `owner` using constant-time digest comparison.
#[must_use]
pub fn verify_ds_matches_dnskey(owner: &Name, ds: &Ds, dnskey: &Dnskey) -> bool {
    if !dnskey.is_dnssec_protocol() || !dnskey.is_zone_key() {
        return false;
    }
    if ds.algorithm != dnskey.algorithm {
        return false;
    }
    if ds.key_tag != compute_key_tag(dnskey) {
        return false;
    }
    let Ok(computed) = compute_ds_digest(owner, dnskey, DigestType::from_u8(ds.digest_type)) else {
        return false;
    };
    if computed.len() != ds.digest.len() {
        return false;
    }
    computed.as_slice().ct_eq(&ds.digest).into()
}

/// Configured DNSSEC trust anchor binding a zone apex name to a `DS` record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustAnchor {
    /// Zone apex domain name anchored by `ds`.
    pub zone: Name,
    /// Delegation signer record authenticating the zone's KSK.
    pub ds: Ds,
}

impl TrustAnchor {
    /// Creates a new `TrustAnchor` for `zone` backed by `ds`.
    #[must_use]
    pub const fn new(zone: Name, ds: Ds) -> Self {
        Self { zone, ds }
    }
}

/// Collection of configured DNSSEC trust anchors.
#[derive(Debug, Clone, Default)]
pub struct TrustAnchorStore {
    anchors: Vec<TrustAnchor>,
    generation: u64,
}

impl TrustAnchorStore {
    /// Creates an empty `TrustAnchorStore`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            anchors: Vec::new(),
            generation: 0,
        }
    }

    /// Returns the monotonic generation counter incremented on every store mutation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Adds a [`TrustAnchor`] to this store and increments its generation counter.
    pub fn add(&mut self, anchor: TrustAnchor) {
        self.anchors.push(anchor);
        self.generation = self.generation.wrapping_add(1);
    }

    /// Removes all configured trust anchors and increments the generation counter.
    pub fn clear(&mut self) {
        self.anchors.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    /// Replaces all configured trust anchors and increments the generation counter.
    pub fn replace(&mut self, anchors: Vec<TrustAnchor>) {
        self.anchors = anchors;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Returns `true` when zero trust anchors are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Returns the number of configured trust anchors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Returns all trust anchors matching `zone` exactly (ASCII case-insensitive).
    #[must_use]
    pub fn for_zone(&self, zone: &Name) -> Vec<&TrustAnchor> {
        self.anchors.iter().filter(|a| a.zone == *zone).collect()
    }

    /// Returns `true` when any configured trust anchor equals `name` or is an ancestor of `name`.
    #[must_use]
    pub fn has_anchor_covering(&self, name: &Name) -> bool {
        self.anchors
            .iter()
            .any(|a| name.as_name_ref().is_subdomain_of(a.zone.as_name_ref()))
    }
}
