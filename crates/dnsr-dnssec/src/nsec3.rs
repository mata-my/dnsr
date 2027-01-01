//! RFC 5155 `NSEC3` hashing, RFC 4648 base32hex encoding, RFC 9276 iteration policy, and
//! bounded denial-of-existence proof verification.

use dnsr_proto::{Name, Nsec3, RData, RecordClass, RecordType, Rrsig};
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};

use crate::error::DnssecError;
use crate::proof::{
    AuthenticatedDnskeySet, DenialKind, ValidatedDenialProof, validate_rrset_with_keys,
};
use crate::provider::DnssecCryptoProvider;
use crate::trust::canonical_lowercase_wire;
use crate::validate::ValidationStatus;

/// IANA `NSEC3` hash algorithm identifier for SHA-1 (RFC 5155 section 11).
pub const NSEC3_HASH_SHA1: u8 = 1;

/// Length of a SHA-1 `NSEC3` digest in bytes.
pub const NSEC3_SHA1_LEN: usize = 20;

/// Default RFC 9276 `NSEC3` iteration count (`0` additional iterations).
pub const RFC9276_DEFAULT_ITERATIONS: u16 = 0;

/// Default conservative validation ceiling for `NSEC3` additional iterations.
pub const DEFAULT_MAX_NSEC3_ITERATIONS: u16 = 100;

const BASE32HEX_ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Parameters defining an `NSEC3` hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsec3Params {
    /// Hash algorithm (`1` = SHA-1).
    pub algorithm: u8,
    /// `NSEC3` flags octet (`0x01` = Opt-Out).
    pub flags: u8,
    /// Additional hash iteration count (`0` per RFC 9276).
    pub iterations: u16,
    /// Salt bytes (empty per RFC 9276).
    pub salt: Vec<u8>,
}

impl Nsec3Params {
    /// Returns RFC 9276 recommended signing parameters (`alg = 1`, `flags = 0`,
    /// `iterations = 0`, empty salt).
    #[must_use]
    pub const fn rfc9276() -> Self {
        Self {
            algorithm: NSEC3_HASH_SHA1,
            flags: 0,
            iterations: RFC9276_DEFAULT_ITERATIONS,
            salt: Vec::new(),
        }
    }
}

impl Default for Nsec3Params {
    fn default() -> Self {
        Self::rfc9276()
    }
}

/// Validation bounds enforced during `NSEC3` denial verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nsec3ValidationConfig {
    /// Strict ceiling on `NSEC3` additional iterations; proofs exceeding it return `Bogus`.
    pub max_iterations: u16,
}

impl Default for Nsec3ValidationConfig {
    fn default() -> Self {
        Self {
            max_iterations: DEFAULT_MAX_NSEC3_ITERATIONS,
        }
    }
}

/// Signed `NSEC3` RRset candidate supplied to [`validate_nsec3_denial`].
#[derive(Debug, Clone)]
pub struct SignedNsec3Rrset<'a> {
    /// Single-label hashed owner name beneath the zone apex.
    pub owner: &'a Name,
    /// One or more `NSEC3` RDATA values sharing `owner`.
    pub rdatas: &'a [RData],
    /// Signatures purporting to cover `(owner, IN, NSEC3)`.
    pub rrsigs: &'a [Rrsig],
}

/// Encodes `bytes` into lowercase RFC 4648 section 7 base32hex without padding.
#[must_use]
pub fn encode_base32hex_no_pad(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(8).div_ceil(5));
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u16::from(b);
        bits = bits.saturating_add(8);
        while bits >= 5 {
            bits = bits.saturating_sub(5);
            let idx = usize::from((buffer >> bits) & 0x1F);
            if let Some(&ch) = BASE32HEX_ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    if bits > 0 {
        let idx = usize::from((buffer << (5u8.saturating_sub(bits))) & 0x1F);
        if let Some(&ch) = BASE32HEX_ALPHABET.get(idx) {
            out.push(char::from(ch));
        }
    }
    out
}

/// Decodes an unpadded RFC 4648 section 7 base32hex string (ASCII case-insensitive).
pub fn decode_base32hex_no_pad(input: &str) -> Result<Vec<u8>, DnssecError> {
    let mut out = Vec::with_capacity(input.len().saturating_mul(5) / 8);
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for byte in input.bytes() {
        let val = match byte {
            b'0'..=b'9' => byte.saturating_sub(b'0'),
            b'a'..=b'v' => byte.saturating_sub(b'a').saturating_add(10),
            b'A'..=b'V' => byte.saturating_sub(b'A').saturating_add(10),
            _ => {
                return Err(DnssecError::InvalidRrsig(
                    "invalid character in base32hex NSEC3 label",
                ));
            }
        };
        buffer = (buffer << 5) | u16::from(val);
        bits = bits.saturating_add(5);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(u8::try_from((buffer >> bits) & 0xFF).unwrap_or(0));
        }
    }
    if bits > 0 && (buffer & ((1u16 << bits).saturating_sub(1))) != 0 {
        return Err(DnssecError::InvalidRrsig(
            "non-zero trailing bits in base32hex NSEC3 label",
        ));
    }
    Ok(out)
}

/// Computes the RFC 5155 section 5 `NSEC3` SHA-1 digest over canonical lowercase `name`.
///
/// Runs `1 + iterations` rounds: `IH(salt, x, 0) = H(x || salt)`,
/// `IH(salt, x, k) = H(IH(salt, x, k - 1) || salt)`.
pub fn nsec3_hash(
    name: &Name,
    algorithm: u8,
    iterations: u16,
    salt: &[u8],
) -> Result<[u8; NSEC3_SHA1_LEN], DnssecError> {
    if algorithm != NSEC3_HASH_SHA1 {
        return Err(DnssecError::UnsupportedDigestType(algorithm));
    }
    let wire = canonical_lowercase_wire(name);
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(&wire);
    ctx.update(salt);
    let mut digest = [0u8; NSEC3_SHA1_LEN];
    digest.copy_from_slice(ctx.finish().as_ref());

    for _ in 0..iterations {
        let mut round = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        round.update(&digest);
        round.update(salt);
        digest.copy_from_slice(round.finish().as_ref());
    }
    Ok(digest)
}

/// Constructs the hashed `NSEC3` owner name `<base32hex(digest)>.<zone>`.
pub fn nsec3_owner_name(zone: &Name, digest: &[u8]) -> Result<Name, DnssecError> {
    let label = encode_base32hex_no_pad(digest);
    if label.is_empty() || label.len() > 63 {
        return Err(DnssecError::InvalidRrsig(
            "invalid NSEC3 owner label length",
        ));
    }
    let mut wire = Vec::with_capacity(
        label
            .len()
            .saturating_add(zone.wire_len())
            .saturating_add(1),
    );
    wire.push(u8::try_from(label.len()).unwrap_or(0));
    wire.extend_from_slice(label.as_bytes());
    wire.extend_from_slice(zone.as_wire());
    Name::from_wire_uncompressed(&wire)
        .map_err(|_| DnssecError::InvalidRrsig("NSEC3 owner name exceeds DNS limits"))
}

/// Extracts and decodes the leading 20-byte base32hex digest if `owner` is a single-label child
/// of `zone`.
#[must_use]
pub fn extract_nsec3_owner_hash(zone: &Name, owner: &Name) -> Option<[u8; NSEC3_SHA1_LEN]> {
    if owner.label_count() != zone.label_count().saturating_add(1) {
        return None;
    }
    if !owner.as_name_ref().is_subdomain_of(zone.as_name_ref()) {
        return None;
    }
    let first = owner.as_name_ref().labels().next()?;
    let text = core::str::from_utf8(first.as_bytes()).ok()?;
    let decoded = decode_base32hex_no_pad(text).ok()?;
    <[u8; NSEC3_SHA1_LEN]>::try_from(decoded.as_slice()).ok()
}

/// Returns `true` when the circular `NSEC3` interval `(owner_hash, next_hash)` strictly covers
/// `target_hash` per RFC 5155 section 7.1 (including wrap-around when `next_hash <= owner_hash`).
#[must_use]
pub fn nsec3_covers(owner_hash: &[u8], next_hash: &[u8], target_hash: &[u8]) -> bool {
    if owner_hash.is_empty() || next_hash.is_empty() || target_hash.is_empty() {
        return false;
    }
    if owner_hash == next_hash {
        return target_hash != owner_hash;
    }
    if owner_hash < next_hash {
        target_hash > owner_hash && target_hash < next_hash
    } else {
        target_hash > owner_hash || target_hash < next_hash
    }
}

fn budgeted_hash(
    name: &Name,
    params: &Nsec3Params,
    remaining_hashes: &mut u32,
) -> Result<[u8; NSEC3_SHA1_LEN], ValidationStatus> {
    let cost = u32::from(params.iterations).saturating_add(1);
    let Some(next) = remaining_hashes.checked_sub(cost) else {
        return Err(ValidationStatus::Bogus("NSEC3 hash budget exceeded"));
    };
    *remaining_hashes = next;
    nsec3_hash(name, params.algorithm, params.iterations, &params.salt)
        .map_err(|_| ValidationStatus::Bogus("unsupported NSEC3 hash algorithm"))
}

struct VerifiedNsec3 {
    owner_hash: [u8; NSEC3_SHA1_LEN],
    nsec3: Nsec3,
}

/// Validates RFC 5155 / RFC 9276 `NSEC3` denial-of-existence proofs against `keys` and `provider`.
///
/// Enforces strict `max_iterations` ceilings (never falling back to an insecure wide interval),
/// deducts `1 + iterations` per hash from `remaining_hashes`, rejects mixed `NSEC` + `NSEC3`
/// proofs, enforces single-label zone containment, and verifies consistent `(alg, iterations, salt)`.
#[allow(clippy::too_many_arguments)]
pub fn validate_nsec3_denial(
    qname: &Name,
    qtype: RecordType,
    expected_kind: DenialKind,
    nsec3_rrsets: &[SignedNsec3Rrset<'_>],
    has_plain_nsec: bool,
    keys: &AuthenticatedDnskeySet,
    cfg: Nsec3ValidationConfig,
    remaining_hashes: &mut u32,
    now_epoch_secs: u32,
    provider: &dyn DnssecCryptoProvider,
) -> Result<ValidatedDenialProof, ValidationStatus> {
    if has_plain_nsec {
        return Err(ValidationStatus::Bogus(
            "mixed NSEC and NSEC3 records in denial proof",
        ));
    }
    if nsec3_rrsets.is_empty() {
        return Err(ValidationStatus::Bogus("missing NSEC3 denial records"));
    }
    if !qname
        .as_name_ref()
        .is_subdomain_of(keys.zone().as_name_ref())
    {
        return Err(ValidationStatus::Bogus("queried name outside NSEC3 zone"));
    }

    let mut verified: Vec<VerifiedNsec3> = Vec::new();
    let mut min_exp = keys.min_expiration();
    let mut common_params: Option<Nsec3Params> = None;

    for item in nsec3_rrsets {
        let Some(owner_hash) = extract_nsec3_owner_hash(keys.zone(), item.owner) else {
            return Err(ValidationStatus::Bogus(
                "NSEC3 owner is not a valid single-label base32hex child of signer zone",
            ));
        };
        let rrset = validate_rrset_with_keys(
            item.owner,
            RecordClass::IN,
            RecordType::NSEC3,
            item.rdatas,
            item.rrsigs,
            keys,
            now_epoch_secs,
            provider,
        )?;
        min_exp = min_exp.min(rrset.expiration());

        for rd in rrset.rdatas() {
            let RData::NSEC3(n3) = rd else {
                continue;
            };
            if n3.hash_algorithm != NSEC3_HASH_SHA1 {
                return Err(ValidationStatus::Bogus("unsupported NSEC3 hash algorithm"));
            }
            if n3.iterations > cfg.max_iterations {
                return Err(ValidationStatus::Bogus(
                    "NSEC3 iteration count exceeds configured ceiling",
                ));
            }
            if n3.next_hashed_owner_name.len() != NSEC3_SHA1_LEN {
                return Err(ValidationStatus::Bogus(
                    "NSEC3 next hashed owner length is not 20 bytes",
                ));
            }
            let current = Nsec3Params {
                algorithm: n3.hash_algorithm,
                flags: 0,
                iterations: n3.iterations,
                salt: n3.salt.to_vec(),
            };
            match &common_params {
                None => common_params = Some(current),
                Some(expected)
                    if expected.algorithm != current.algorithm
                        || expected.iterations != current.iterations
                        || expected.salt != current.salt =>
                {
                    return Err(ValidationStatus::Bogus(
                        "inconsistent NSEC3 parameters in denial proof",
                    ));
                }
                Some(_) => {}
            }
            verified.push(VerifiedNsec3 {
                owner_hash,
                nsec3: n3.clone(),
            });
        }
    }

    let Some(params) = common_params else {
        return Err(ValidationStatus::Bogus("no valid NSEC3 RDATA in proof"));
    };

    let zone = keys.zone();
    match expected_kind {
        DenialKind::NoData => {
            let qhash = budgeted_hash(qname, &params, remaining_hashes)?;
            let matched = verified.iter().find(|v| v.owner_hash == qhash);
            if let Some(entry) = matched {
                if !entry.nsec3.type_bitmaps.contains(qtype)
                    && !entry.nsec3.type_bitmaps.contains(RecordType::CNAME)
                {
                    return Ok(ValidatedDenialProof::new_verified(
                        DenialKind::NoData,
                        qname.clone(),
                        qtype,
                        zone.clone(),
                        min_exp,
                    ));
                }
                return Err(ValidationStatus::Bogus(
                    "NSEC3 owner bitmap asserts queried type or CNAME exists",
                ));
            }
            // Opt-out unsigned delegation NoData (RFC 5155 section 8.6) applies ONLY to DS queries.
            if qtype != RecordType::DS {
                return Err(ValidationStatus::Bogus(
                    "NSEC3 opt-out NODATA proof is only valid for DS queries",
                ));
            }
            let Some((_ce, next_closer)) =
                find_nsec3_closest_encloser(zone, qname, &params, &verified, remaining_hashes)?
            else {
                return Err(ValidationStatus::Bogus(
                    "NSEC3 proof does not establish NODATA",
                ));
            };
            let nc_hash = budgeted_hash(&next_closer, &params, remaining_hashes)?;
            let opt_out_cover = verified.iter().any(|v| {
                v.nsec3.is_opt_out()
                    && nsec3_covers(&v.owner_hash, &v.nsec3.next_hashed_owner_name, &nc_hash)
            });
            if opt_out_cover {
                Ok(ValidatedDenialProof::new_verified(
                    DenialKind::NoData,
                    qname.clone(),
                    qtype,
                    zone.clone(),
                    min_exp,
                ))
            } else {
                Err(ValidationStatus::Bogus(
                    "NSEC3 proof does not establish NODATA",
                ))
            }
        }
        DenialKind::NxDomain => {
            let qhash = budgeted_hash(qname, &params, remaining_hashes)?;
            if verified.iter().any(|v| v.owner_hash == qhash) {
                return Err(ValidationStatus::Bogus(
                    "exact NSEC3 exists for NXDOMAIN qname",
                ));
            }
            let Some((ce, next_closer)) =
                find_nsec3_closest_encloser(zone, qname, &params, &verified, remaining_hashes)?
            else {
                return Err(ValidationStatus::Bogus(
                    "missing NSEC3 closest encloser proof for NXDOMAIN",
                ));
            };
            let nc_hash = budgeted_hash(&next_closer, &params, remaining_hashes)?;
            let covers_nc = verified
                .iter()
                .any(|v| nsec3_covers(&v.owner_hash, &v.nsec3.next_hashed_owner_name, &nc_hash));
            if !covers_nc {
                return Err(ValidationStatus::Bogus(
                    "missing NSEC3 covering next closer name",
                ));
            }
            let wc = prepend_wildcard(&ce)?;
            let wc_hash = budgeted_hash(&wc, &params, remaining_hashes)?;
            let covers_wc = verified
                .iter()
                .any(|v| nsec3_covers(&v.owner_hash, &v.nsec3.next_hashed_owner_name, &wc_hash));
            if !covers_wc {
                return Err(ValidationStatus::Bogus(
                    "missing NSEC3 covering wildcard at closest encloser",
                ));
            }
            Ok(ValidatedDenialProof::new_verified(
                DenialKind::NxDomain,
                qname.clone(),
                qtype,
                zone.clone(),
                min_exp,
            ))
        }
        DenialKind::WildcardExpansion => {
            let Some((_ce, next_closer)) =
                find_nsec3_closest_encloser(zone, qname, &params, &verified, remaining_hashes)?
            else {
                return Err(ValidationStatus::Bogus(
                    "missing NSEC3 closest encloser for wildcard expansion",
                ));
            };
            let nc_hash = budgeted_hash(&next_closer, &params, remaining_hashes)?;
            let covers_nc = verified
                .iter()
                .any(|v| nsec3_covers(&v.owner_hash, &v.nsec3.next_hashed_owner_name, &nc_hash));
            if covers_nc {
                Ok(ValidatedDenialProof::new_verified(
                    DenialKind::WildcardExpansion,
                    qname.clone(),
                    qtype,
                    zone.clone(),
                    min_exp,
                ))
            } else {
                Err(ValidationStatus::Bogus(
                    "missing NSEC3 covering next closer name for wildcard expansion",
                ))
            }
        }
        DenialKind::WildcardNoCloser => {
            let Some((ce, next_closer)) =
                find_nsec3_closest_encloser(zone, qname, &params, &verified, remaining_hashes)?
            else {
                return Err(ValidationStatus::Bogus(
                    "missing NSEC3 closest encloser for WildcardNoCloser",
                ));
            };
            let nc_hash = budgeted_hash(&next_closer, &params, remaining_hashes)?;
            let covers_nc = verified
                .iter()
                .any(|v| nsec3_covers(&v.owner_hash, &v.nsec3.next_hashed_owner_name, &nc_hash));
            let wc = prepend_wildcard(&ce)?;
            let wc_hash = budgeted_hash(&wc, &params, remaining_hashes)?;
            let wc_match = verified.iter().any(|v| {
                v.owner_hash == wc_hash
                    && !v.nsec3.type_bitmaps.contains(qtype)
                    && !v.nsec3.type_bitmaps.contains(RecordType::CNAME)
            });
            if covers_nc && wc_match {
                Ok(ValidatedDenialProof::new_verified(
                    DenialKind::WildcardNoCloser,
                    qname.clone(),
                    qtype,
                    zone.clone(),
                    min_exp,
                ))
            } else {
                Err(ValidationStatus::Bogus(
                    "NSEC3 does not prove WildcardNoCloser",
                ))
            }
        }
        DenialKind::UnsignedDelegation => {
            let qhash = budgeted_hash(qname, &params, remaining_hashes)?;
            if let Some(exact) = verified.iter().find(|v| v.owner_hash == qhash)
                && exact.nsec3.type_bitmaps.contains(RecordType::NS)
                && !exact.nsec3.type_bitmaps.contains(RecordType::SOA)
                && !exact.nsec3.type_bitmaps.contains(RecordType::DS)
            {
                return Ok(ValidatedDenialProof::new_verified(
                    DenialKind::UnsignedDelegation,
                    qname.clone(),
                    qtype,
                    zone.clone(),
                    min_exp,
                ));
            }
            let Some((_ce, next_closer)) =
                find_nsec3_closest_encloser(zone, qname, &params, &verified, remaining_hashes)?
            else {
                return Err(ValidationStatus::Bogus(
                    "NSEC3 does not prove unsigned delegation",
                ));
            };
            let nc_hash = budgeted_hash(&next_closer, &params, remaining_hashes)?;
            let opt_out = verified.iter().any(|v| {
                v.nsec3.is_opt_out()
                    && nsec3_covers(&v.owner_hash, &v.nsec3.next_hashed_owner_name, &nc_hash)
            });
            if opt_out {
                Ok(ValidatedDenialProof::new_verified(
                    DenialKind::UnsignedDelegation,
                    qname.clone(),
                    qtype,
                    zone.clone(),
                    min_exp,
                ))
            } else {
                Err(ValidationStatus::Bogus(
                    "NSEC3 unsigned delegation lacks opt-out bit or exact delegation proof",
                ))
            }
        }
    }
}

fn find_nsec3_closest_encloser(
    zone: &Name,
    qname: &Name,
    params: &Nsec3Params,
    verified: &[VerifiedNsec3],
    remaining_hashes: &mut u32,
) -> Result<Option<(Name, Name)>, ValidationStatus> {
    if qname == zone {
        return Ok(None);
    }
    let mut next_closer = qname.clone();
    while let Some(parent) = parent_name(&next_closer) {
        if !parent.as_name_ref().is_subdomain_of(zone.as_name_ref()) {
            break;
        }
        let phash = budgeted_hash(&parent, params, remaining_hashes)?;
        if verified.iter().any(|v| v.owner_hash == phash) {
            return Ok(Some((parent, next_closer)));
        }
        if parent == *zone {
            break;
        }
        next_closer = parent;
    }
    Ok(None)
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
