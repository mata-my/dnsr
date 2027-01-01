//! Partitioned cache keys, lookup hits, validation metadata, and canonical wire keys.

use std::hash::Hash;
use std::sync::Arc;

use dnsr_proto::{Name, NameRef, RecordClass, RecordType, ResourceRecord, Ttl};

/// Partitioned cache lookup key enforcing strict profile/view and EDNS/DNSSEC isolation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Logical profile or view namespace isolating unrelated callers.
    pub partition: String,
    /// Queried domain name (matched ASCII case-insensitively via [`Name`]).
    pub qname: Name,
    /// Queried DNS record type.
    pub qtype: RecordType,
    /// Queried DNS record class.
    pub qclass: RecordClass,
    /// Checking Disabled (`CD`) flag isolating unvalidated responses from validated cache entries.
    pub checking_disabled: bool,
    /// DNSSEC OK (`DO`) flag isolating DNSSEC-record-bearing responses when requested.
    pub dnssec_ok: bool,
    /// Optional EDNS Client Subnet scope isolating geo-targeted responses.
    pub ecs_scope: Option<Box<str>>,
}

impl CacheKey {
    /// Constructs a new partitioned `CacheKey` with default isolation flags (`CD=0`, `DO=0`, no ECS).
    #[must_use]
    pub fn new(
        partition: impl Into<String>,
        qname: Name,
        qtype: RecordType,
        qclass: RecordClass,
    ) -> Self {
        Self {
            partition: partition.into(),
            qname,
            qtype,
            qclass,
            checking_disabled: false,
            dnssec_ok: false,
            ecs_scope: None,
        }
    }

    /// Attaches explicit typed isolation parameters (`CD`, `DO`, and optional ECS scope).
    #[must_use]
    pub fn with_isolation(
        mut self,
        checking_disabled: bool,
        dnssec_ok: bool,
        ecs_scope: Option<String>,
    ) -> Self {
        self.checking_disabled = checking_disabled;
        self.dnssec_ok = dnssec_ok;
        self.ecs_scope = ecs_scope.map(String::into_boxed_str);
        self
    }
}

/// Classification of an RFC 2308 negative cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegativeKind {
    /// Domain name does not exist (`NXDOMAIN`).
    NxDomain,
    /// Domain name exists without records for the requested type (`NODATA`).
    NoData,
}

/// Classification of an RFC 9520 resolution failure cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureKind {
    /// Upstream returned `SERVFAIL`.
    ServFail,
    /// Upstream query timed out.
    Timeout,
    /// No upstream could be reached.
    UpstreamUnavailable,
    /// DNSSEC validation rejected the response (`Bogus`).
    Bogus,
}

/// Cached DNSSEC validation outcome stored alongside cache entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CachedValidation {
    /// Entry was cached without running DNSSEC validation.
    #[default]
    Unvalidated,
    /// Entry passed cryptographic DNSSEC validation.
    Secure,
    /// Entry was proven unsigned outside any covering trust anchor.
    Insecure,
    /// Validation could not be completed (for example, unsupported algorithm).
    Indeterminate,
}

/// RFC 2181 section 5.4.1 trustworthiness rank for cached DNS records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum RecordCredibility {
    /// Additional-section glue record (lowest credibility).
    AdditionalGlue = 1,
    /// Authority-section referral `NS`/`DS` record.
    ReferralAuthority = 2,
    /// Non-authoritative or unspecified answer record.
    #[default]
    NonAuthoritativeAnswer = 3,
    /// Authoritative (`AA=1`) answer record.
    AuthoritativeAnswer = 4,
    /// Cryptographically DNSSEC-validated (`Secure`) answer record.
    ValidatedAnswer = 5,
}

/// Origin pipeline role that produced a cached DNS entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RecordSourceKind {
    /// Source was not specified by the caller.
    #[default]
    Unknown,
    /// Answer fetched from an upstream forwarder.
    Forwarded,
    /// Answer resolved iteratively from authoritative servers.
    Recursive,
    /// Answer sourced directly from a local authoritative zone.
    Authoritative,
    /// Answer synthesized locally (for example, policy override or negative proof).
    Synthesized,
}

/// DNSSEC validation and provenance metadata attached to cached DNS entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CacheValidationMeta {
    /// DNSSEC validation classification at insertion time.
    pub status: CachedValidation,
    /// Trust-anchor store generation active when this entry was validated.
    pub trust_anchor_gen: u64,
    /// Earliest covering `RRSIG` expiration timestamp (Unix epoch seconds), if validated.
    pub sig_expires_at: Option<u32>,
    /// RFC 2181 section 5.4.1 credibility rank used to prevent cache downgrades.
    pub credibility: RecordCredibility,
    /// Origin pipeline role that produced this entry.
    pub source_kind: RecordSourceKind,
}

/// Positive RRset returned by [`DnsCache::lookup`](super::DnsCache::lookup) with decremented remaining TTLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositiveHit {
    /// Cached resource records with TTLs clamped to `remaining_ttl`.
    pub records: Vec<ResourceRecord>,
    /// Cached authority section records with TTLs clamped to `remaining_ttl`.
    pub authority: Vec<ResourceRecord>,
    /// Cached non-`OPT` additional section records with TTLs clamped to `remaining_ttl`.
    pub additionals: Vec<ResourceRecord>,
    /// Remaining lifetime (never exceeds original TTL; clamped on stale hits).
    pub remaining_ttl: Ttl,
    /// Effective TTL recorded at insertion time.
    pub original_ttl: Ttl,
    /// `true` when returned past expiration under RFC 8767 serve-stale.
    pub is_stale: bool,
    /// `true` when remaining lifetime is at or below 10% of `original_ttl` (or stale).
    pub prefetch_recommended: bool,
    /// DNSSEC validation metadata recorded when this entry was inserted.
    pub validation: CacheValidationMeta,
}

/// Pre-encoded warm-cache wire response with exact 4-byte TTL patch offsets.
///
/// Safe to serve when `elapsed_secs < min_ttl` (no answer, authority, or additional record has
/// expired). Header defaults to `QR=1, AA=0, RD=0, RA=1, AD=0, RCODE=0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedWireTemplate {
    /// Complete wire response (`[header(12)][lowercased question][answer+authority+additional]`).
    pub bytes: Box<[u8]>,
    /// `(byte_offset, original_ttl_secs)` for every encoded RR, ordered answer -> authority -> additional.
    pub ttl_patches: Box<[(u16, u32)]>,
    /// Minimum original TTL across all encoded answer, authority, and additional records.
    pub min_ttl: u32,
    /// Uncompressed wire byte length of the lowercased question owner name.
    pub qname_len: u16,
    /// Number of answer records at the start of `ttl_patches` (capped by `remaining_ttl`).
    pub answer_count: u16,
}

/// Shared zero-allocation positive RRset hit returned by [`DnsCache::lookup_positive_shared`](super::DnsCache::lookup_positive_shared).
///
/// Callers decrement answer and supporting record TTLs using `elapsed_secs` and clamp answers
/// to `remaining_ttl` while omitting supporting records whose original TTL is `<= elapsed_secs`.
#[derive(Debug, Clone)]
pub struct SharedPositiveHit {
    /// Cached answer records (original insertion TTLs).
    pub records: Arc<[ResourceRecord]>,
    /// Cached authority section records (original insertion TTLs; zero-TTL already stripped).
    pub authority: Arc<[ResourceRecord]>,
    /// Cached non-`OPT` additional section records (original insertion TTLs; zero-TTL stripped).
    pub additionals: Arc<[ResourceRecord]>,
    /// Optional pre-encoded wire response template usable while `elapsed_secs < tmpl.min_ttl`.
    pub wire_template: Option<Arc<CachedWireTemplate>>,
    /// Whole seconds elapsed since insertion.
    pub elapsed_secs: u32,
    /// Remaining entry lifetime cap.
    pub remaining_ttl: Ttl,
    /// DNSSEC validation metadata recorded when this entry was inserted.
    pub validation: CacheValidationMeta,
}

/// Negative response returned by [`DnsCache::lookup`](super::DnsCache::lookup) (RFC 2308).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegativeHit {
    /// `NXDOMAIN` or `NODATA`.
    pub kind: NegativeKind,
    /// Optional authority `SOA` record with TTL decremented to `remaining_ttl`.
    pub soa: Option<ResourceRecord>,
    /// Remaining lifetime (never exceeds original TTL; clamped on stale hits).
    pub remaining_ttl: Ttl,
    /// `true` when returned past expiration under RFC 8767 serve-stale.
    pub is_stale: bool,
    /// DNSSEC validation metadata recorded when this entry was inserted.
    pub validation: CacheValidationMeta,
}

/// Negative resolution failure entry returned by [`DnsCache::lookup`](super::DnsCache::lookup) (RFC 9520).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureHit {
    /// Transient or validation failure classification.
    pub kind: FailureKind,
    /// Remaining failure-cache backoff duration.
    pub remaining_ttl: Ttl,
    /// DNSSEC validation metadata recorded when this entry was inserted.
    pub validation: CacheValidationMeta,
}

/// Result of querying [`DnsCache::lookup`](super::DnsCache::lookup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookup {
    /// Fresh or stale positive RRset match.
    Positive(PositiveHit),
    /// Fresh or stale RFC 2308 negative match.
    Negative(NegativeHit),
    /// Fresh RFC 9520 failure backoff entry.
    Failure(FailureHit),
    /// No usable cached entry.
    Miss,
}

#[derive(Debug, Clone)]
pub(super) struct PositiveValue {
    pub(super) records: Arc<[ResourceRecord]>,
    pub(super) authority: Arc<[ResourceRecord]>,
    pub(super) additionals: Arc<[ResourceRecord]>,
    pub(super) wire_template: Option<Arc<CachedWireTemplate>>,
    pub(super) inserted_at_ms: u64,
    pub(super) original_ttl: Ttl,
    pub(super) original_ttl_ms: u64,
    pub(super) expires_at_ms: u64,
    pub(super) validation: CacheValidationMeta,
}

#[derive(Debug, Clone)]
pub(super) struct NegativeValue {
    pub(super) kind: NegativeKind,
    pub(super) soa: Option<ResourceRecord>,
    pub(super) expires_at_ms: u64,
    pub(super) validation: CacheValidationMeta,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FailureValue {
    pub(super) kind: FailureKind,
    pub(super) expires_at_ms: u64,
    pub(super) validation: CacheValidationMeta,
}

pub(super) const CANONICAL_KEY_STACK_BYTES: usize = 320;
pub(super) const CANONICAL_KEY_HEADER_BYTES: usize = 8; // [qtype:2B][qclass:2B][partition_len:4B]

#[allow(clippy::large_enum_variant)] // Keep common short-key lookup strictly stack-allocated (zero heap alloc).
pub(super) enum CanonicalKeyBuf {
    Stack([u8; CANONICAL_KEY_STACK_BYTES], usize),
    Heap(Vec<u8>),
}

impl CanonicalKeyBuf {
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack(buf, len) => buf.get(..*len).unwrap_or(&[]),
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    pub(super) fn into_boxed(self) -> Box<[u8]> {
        match self {
            Self::Stack(buf, len) => Box::from(buf.get(..len).unwrap_or(&[])),
            Self::Heap(vec) => vec.into_boxed_slice(),
        }
    }
}

pub(super) fn lowercase_wire_into_slice(name: NameRef<'_>, dst: &mut [u8]) -> usize {
    let raw = name.as_wire();
    let len = raw.len().min(dst.len());
    let mut pos = 0usize;
    while pos < len {
        let Some(&label_len) = raw.get(pos) else {
            break;
        };
        if let Some(slot) = dst.get_mut(pos) {
            *slot = label_len;
        }
        pos = pos.saturating_add(1);
        if label_len == 0 {
            break;
        }
        let end = pos.saturating_add(usize::from(label_len)).min(len);
        if let (Some(src_slice), Some(dst_slice)) = (raw.get(pos..end), dst.get_mut(pos..end)) {
            for (d, &s) in dst_slice.iter_mut().zip(src_slice.iter()) {
                *d = s.to_ascii_lowercase();
            }
        }
        pos = end;
    }
    pos
}

pub(super) fn encode_canonical_key(
    partition: &str,
    qname: NameRef<'_>,
    qtype: RecordType,
    qclass: RecordClass,
    checking_disabled: bool,
    dnssec_ok: bool,
    ecs_scope: Option<&str>,
) -> CanonicalKeyBuf {
    let p_bytes = partition.as_bytes();
    let ecs_bytes = ecs_scope.map_or(&[][..], str::as_bytes);
    let name_len = qname.wire_len();
    let total = CANONICAL_KEY_HEADER_BYTES
        .saturating_add(p_bytes.len())
        .saturating_add(3) // [flags:1B][ecs_len:2B]
        .saturating_add(ecs_bytes.len())
        .saturating_add(name_len);
    let qtype_be = qtype.to_u16().to_be_bytes();
    let qclass_be = qclass.to_u16().to_be_bytes();
    let plen_be = u32::try_from(p_bytes.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    let flags_byte = u8::from(checking_disabled) | (u8::from(dnssec_ok) << 1);
    let ecs_len_be = u16::try_from(ecs_bytes.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let p_end = CANONICAL_KEY_HEADER_BYTES.saturating_add(p_bytes.len());
    let ecs_start = p_end.saturating_add(3);
    let ecs_end = ecs_start.saturating_add(ecs_bytes.len());

    let write_into = |dst: &mut [u8]| -> usize {
        if let Some(hdr) = dst.get_mut(..2) {
            hdr.copy_from_slice(&qtype_be);
        }
        if let Some(hdr) = dst.get_mut(2..4) {
            hdr.copy_from_slice(&qclass_be);
        }
        if let Some(hdr) = dst.get_mut(4..8) {
            hdr.copy_from_slice(&plen_be);
        }
        if let Some(slot) = dst.get_mut(CANONICAL_KEY_HEADER_BYTES..p_end) {
            slot.copy_from_slice(p_bytes);
        }
        if let Some(slot) = dst.get_mut(p_end) {
            *slot = flags_byte;
        }
        if let Some(slot) = dst.get_mut(p_end.saturating_add(1)..ecs_start) {
            slot.copy_from_slice(&ecs_len_be);
        }
        if let Some(slot) = dst.get_mut(ecs_start..ecs_end) {
            slot.copy_from_slice(ecs_bytes);
        }
        let written_name = dst
            .get_mut(ecs_end..total)
            .map_or(0, |slot| lowercase_wire_into_slice(qname, slot));
        ecs_end.saturating_add(written_name)
    };

    if total <= CANONICAL_KEY_STACK_BYTES {
        let mut buf = [0u8; CANONICAL_KEY_STACK_BYTES];
        let written = write_into(&mut buf);
        return CanonicalKeyBuf::Stack(buf, written);
    }

    let mut vec = vec![0u8; total];
    let written = write_into(&mut vec);
    vec.truncate(written);
    CanonicalKeyBuf::Heap(vec)
}

pub(super) fn canonical_key_partition(key: &[u8]) -> Option<&[u8]> {
    let plen_slice = key.get(4..8)?;
    let plen = usize::try_from(u32::from_be_bytes(<[u8; 4]>::try_from(plen_slice).ok()?)).ok()?;
    let end = CANONICAL_KEY_HEADER_BYTES.checked_add(plen)?;
    key.get(CANONICAL_KEY_HEADER_BYTES..end)
}

pub(super) fn canonical_key_qname(key: &[u8]) -> Option<&[u8]> {
    let plen_slice = key.get(4..8)?;
    let plen = usize::try_from(u32::from_be_bytes(<[u8; 4]>::try_from(plen_slice).ok()?)).ok()?;
    let flags_off = CANONICAL_KEY_HEADER_BYTES.checked_add(plen)?;
    let ecs_len_hi = *key.get(flags_off.checked_add(1)?)?;
    let ecs_len_lo = *key.get(flags_off.checked_add(2)?)?;
    let ecs_len = usize::from(u16::from_be_bytes([ecs_len_hi, ecs_len_lo]));
    let start = flags_off.checked_add(3)?.checked_add(ecs_len)?;
    key.get(start..)
}
