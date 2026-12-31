//! Algorithm-independent DNSSEC cryptographic provider trait and `ring` implementation.

use dnsr_proto::{Dnskey, Ds, Name};
use subtle::ConstantTimeEq;

use crate::error::DnssecError;
use crate::trust::{DigestType, DnssecAlgorithm, compute_ds_digest};
use crate::validate::{ValidationStatus, verify_raw_signature};

const RING_ALGORITHMS: &[DnssecAlgorithm] = &[
    DnssecAlgorithm::RSASHA256,
    DnssecAlgorithm::RSASHA512,
    DnssecAlgorithm::ECDSAP256SHA256,
    DnssecAlgorithm::ECDSAP384SHA384,
    DnssecAlgorithm::ED25519,
];

const RING_DIGESTS: &[DigestType] = &[DigestType::SHA256, DigestType::SHA384];

/// Pluggable cryptographic backend for DNSSEC signature verification and `DS` digest computation.
///
/// Decoupling chain-of-trust validation from concrete algorithms enables drop-in post-quantum
/// providers without changing proof-verification logic.
pub trait DnssecCryptoProvider: Send + Sync {
    /// Returns the DNSSEC signing algorithms supported by this provider.
    fn supported_algorithms(&self) -> &[DnssecAlgorithm];

    /// Returns the `DS` digest types supported by this provider.
    fn supported_digests(&self) -> &[DigestType];

    /// Verifies `signature` over canonical `message` using `public_key` and `algo`.
    fn verify_signature(
        &self,
        algo: DnssecAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> ValidationStatus;

    /// Computes the RFC 4034 section 5.1.4 `DS` digest over `canonical(owner) || dnskey_rdata`.
    fn digest_ds(
        &self,
        owner: &Name,
        dnskey: &Dnskey,
        digest_type: DigestType,
    ) -> Result<Vec<u8>, DnssecError>;
}

/// Default [`DnssecCryptoProvider`] backed by `ring` (RSA-SHA256/512, ECDSA P-256/P-384, Ed25519)
/// and `sha2` (SHA-256, SHA-384).
#[derive(Debug, Default, Clone, Copy)]
pub struct RingCryptoProvider;

impl DnssecCryptoProvider for RingCryptoProvider {
    fn supported_algorithms(&self) -> &[DnssecAlgorithm] {
        RING_ALGORITHMS
    }

    fn supported_digests(&self) -> &[DigestType] {
        RING_DIGESTS
    }

    fn verify_signature(
        &self,
        algo: DnssecAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> ValidationStatus {
        verify_raw_signature(algo, public_key, message, signature)
    }

    fn digest_ds(
        &self,
        owner: &Name,
        dnskey: &Dnskey,
        digest_type: DigestType,
    ) -> Result<Vec<u8>, DnssecError> {
        compute_ds_digest(owner, dnskey, digest_type)
    }
}

/// Returns `true` when `ds` matches `dnskey` at `owner` using `provider` and constant-time
/// digest comparison.
#[must_use]
pub fn verify_ds_matches_dnskey_with_provider(
    owner: &Name,
    ds: &Ds,
    dnskey: &Dnskey,
    provider: &dyn DnssecCryptoProvider,
) -> bool {
    if !dnskey.is_dnssec_protocol() || !dnskey.is_zone_key() {
        return false;
    }
    if ds.algorithm != dnskey.algorithm {
        return false;
    }
    if ds.key_tag != crate::trust::compute_key_tag(dnskey) {
        return false;
    }
    let Ok(computed) = provider.digest_ds(owner, dnskey, DigestType::from_u8(ds.digest_type))
    else {
        return false;
    };
    if computed.len() != ds.digest.len() {
        return false;
    }
    computed.as_slice().ct_eq(&ds.digest).into()
}
