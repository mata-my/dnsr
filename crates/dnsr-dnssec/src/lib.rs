//! DNSSEC validation (RFC 4034, RFC 4035) and RFC 8945 TSIG authentication primitives (`L4`).
//!
//! Uses established cryptographic crates (`ring`, `hmac`, `sha2`, `subtle`) with constant-time
//! verification, redacted key `Debug` output, and caller-supplied deterministic timestamps.

pub mod error;
pub mod lifecycle;
pub mod proof;
pub mod provider;
pub mod trust;
pub mod tsig;
pub mod validate;

pub use error::{DnssecError, TsigError};
pub use lifecycle::{
    AnchorState, DEFAULT_ADD_HOLD_DOWN_SECS, DEFAULT_REMOVE_HOLD_DOWN_SECS, DNSKEY_FLAG_REVOKE,
    NegativeTrustAnchor, NegativeTrustAnchorStore, Rfc5011Tracker, TrackedAnchor,
};
pub use proof::{
    AuthenticatedDnskeySet, DelegationSecurity, DenialKind, InsecureReason, SignedNsecRrset,
    ValidatedDenialProof, ValidatedRrset, authenticate_dnskey_set, classify_delegation_ds,
    nsec_covers, validate_nsec_denial, validate_rrset_with_keys, verify_nsec_denial_semantics,
};
pub use provider::{
    DnssecCryptoProvider, RingCryptoProvider, verify_ds_matches_dnskey_with_provider,
};
pub use trust::{
    DigestType, DnssecAlgorithm, TrustAnchor, TrustAnchorStore, compute_ds_digest, compute_key_tag,
    verify_ds_matches_dnskey,
};
pub use tsig::{TsigAlgorithm, TsigKey, VerifiedTsig, sign_message, verify_message};
pub use validate::{
    MAX_SIG_VERIFICATIONS_PER_RRSET, ValidationStatus, build_rrsig_signed_data, validate_rrset,
    verify_rrsig,
};
