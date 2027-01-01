//! DNSSEC validation (RFC 4034, RFC 4035) and RFC 8945 TSIG authentication primitives (`L4`).
//!
//! Uses established cryptographic crates (`ring`, `hmac`, `sha2`, `subtle`) with constant-time
//! verification, redacted key `Debug` output, and caller-supplied deterministic timestamps.

pub mod error;
pub mod lifecycle;
pub mod nsec3;
pub mod proof;
pub mod provider;
pub mod sign;
pub mod trust;
pub mod tsig;
pub mod validate;
pub mod zonemd;

pub use error::{DnssecError, TsigError};
pub use lifecycle::{
    AnchorState, DEFAULT_ADD_HOLD_DOWN_SECS, DEFAULT_REMOVE_HOLD_DOWN_SECS, DNSKEY_FLAG_REVOKE,
    NegativeTrustAnchor, NegativeTrustAnchorStore, Rfc5011Tracker, TrackedAnchor,
};
pub use nsec3::{
    DEFAULT_MAX_NSEC3_ITERATIONS, NSEC3_HASH_SHA1, NSEC3_SHA1_LEN, Nsec3Params,
    Nsec3ValidationConfig, RFC9276_DEFAULT_ITERATIONS, SignedNsec3Rrset, decode_base32hex_no_pad,
    encode_base32hex_no_pad, extract_nsec3_owner_hash, nsec3_covers, nsec3_hash, nsec3_owner_name,
    validate_nsec3_denial,
};
pub use proof::{
    AuthenticatedDnskeySet, DelegationSecurity, DenialKind, InsecureReason, SignedNsecRrset,
    ValidatedDenialProof, ValidatedRrset, authenticate_dnskey_set, classify_delegation_ds,
    nsec_covers, validate_nsec_denial, validate_rrset_with_keys, verify_nsec_denial_semantics,
};
pub use provider::{
    DnssecCryptoProvider, RingCryptoProvider, verify_ds_matches_dnskey_with_provider,
};
pub use sign::{
    KeyRolloverStateMachine, NsecMode, RolloverKind, RolloverState, SignedZoneOutput,
    SigningKeyPair, ZoneSigner, ZoneSignerConfig, decode_base64_strict, encode_base64_strict,
    import_bind_key,
};
pub use trust::{
    DigestType, DnssecAlgorithm, TrustAnchor, TrustAnchorStore, compute_ds_digest, compute_key_tag,
    verify_ds_matches_dnskey,
};
pub use tsig::{
    DEFAULT_MAX_TSIG_FUDGE, TsigAlgorithm, TsigKey, VerifiedTsig, sign_message, verify_message,
    verify_message_with_max_fudge,
};
pub use validate::{
    MAX_SIG_VERIFICATIONS_PER_RRSET, ValidationStatus, build_rrsig_signed_data, validate_rrset,
    validate_rrset_with_expiration, verify_rrsig,
};
pub use zonemd::{
    ZONEMD_HASH_SHA384, ZONEMD_SCHEME_SIMPLE, ZONEMD_SHA384_LEN, build_zonemd_sha384_rdata,
    compute_zonemd_sha384, parse_zonemd_rdata, verify_zonemd_sha384,
};
