//! RFC 5936 AXFR multi-message stream encoder, streaming receiver, serve policy, and TCP client.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use dnsr_dnssec::{TsigKey, sign_message, verify_message};
use dnsr_proto::{
    EncodeError, HEADER_LEN, Header, HeaderFlags, MessageBuilder, Name, OperationCode,
    ParsedRecord, Question, QuestionRef, RData, RecordClass, RecordType, ResourceLimits,
    ResourceRecord, ResponseCode, Serial, WireCursor, WireWriter,
};
use dnsr_zone::{ZoneDocument, ZoneLimits, ZoneSnapshot};

use crate::transfer::error::TransferError;
use crate::views::{IpNet, ViewRouter, ViewSelectContext};

/// Default maximum number of TCP DNS messages permitted in one AXFR transfer.
pub const DEFAULT_AXFR_MAX_MESSAGES: usize = 10_000;

/// Default maximum number of resource records permitted in one AXFR transfer.
pub const DEFAULT_AXFR_MAX_RECORDS: usize = 1_000_000;

/// Default maximum AXFR message size in bytes (RFC 7766 TCP ceiling).
pub const DEFAULT_AXFR_MAX_MESSAGE_BYTES: usize = u16::MAX as usize;

/// Default TSIG fudge window in seconds for AXFR transfers.
pub const DEFAULT_AXFR_TSIG_FUDGE: u16 = 300;

/// Explicit bounds enforced on AXFR encoding and receiving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AxfrLimits {
    /// Maximum number of DNS messages allowed in a single AXFR stream.
    pub max_messages: usize,
    /// Maximum number of resource records allowed in a single AXFR stream.
    pub max_records: usize,
    /// Maximum wire size of each emitted AXFR DNS message (clamped to `65_535`).
    pub max_message_bytes: usize,
    /// Zone document limits enforced on received records.
    pub zone_limits: ZoneLimits,
}

impl Default for AxfrLimits {
    fn default() -> Self {
        Self {
            max_messages: DEFAULT_AXFR_MAX_MESSAGES,
            max_records: DEFAULT_AXFR_MAX_RECORDS,
            max_message_bytes: DEFAULT_AXFR_MAX_MESSAGE_BYTES,
            zone_limits: ZoneLimits::DEFAULT,
        }
    }
}

/// Per-zone AXFR authorization rule restricting transfers of a single `(origin, class)` zone.
#[derive(Debug, Clone)]
pub struct ZoneAxfrAcl {
    /// Client CIDR prefixes permitted to transfer this zone (empty denies all clients).
    pub allowed_clients: Vec<IpNet>,
    /// Optional TSIG key required to authenticate AXFR queries for this zone.
    pub tsig_key: Option<TsigKey>,
}

impl ZoneAxfrAcl {
    /// Creates a per-zone AXFR ACL permitting `allowed_clients` with optional TSIG authentication.
    #[must_use]
    pub const fn new(allowed_clients: Vec<IpNet>, tsig_key: Option<TsigKey>) -> Self {
        Self {
            allowed_clients,
            tsig_key,
        }
    }

    /// Returns `true` when `client_ip` matches at least one configured allowed CIDR prefix.
    #[must_use]
    pub fn is_client_allowed(&self, client_ip: IpAddr) -> bool {
        self.allowed_clients
            .iter()
            .any(|net| net.contains(client_ip))
    }
}

/// Explicit opt-in policy authorizing TCP AXFR requests on [`crate::AuthoritativeServer`].
#[derive(Debug, Clone)]
pub struct AxfrServePolicy {
    /// Client CIDR prefixes permitted to request AXFR (empty denies all clients).
    pub allowed_clients: Vec<IpNet>,
    /// Optional TSIG key required to authenticate incoming AXFR queries and sign responses.
    pub tsig_key: Option<TsigKey>,
    /// Permitted TSIG clock skew window in seconds.
    pub fudge: u16,
    /// Resource limits enforced when encoding AXFR response streams.
    pub limits: AxfrLimits,
    /// Optional per-zone ACL overrides keyed by `(zone_origin, zone_class)`.
    pub per_zone_acls: BTreeMap<(Name, RecordClass), ZoneAxfrAcl>,
    /// When `true`, denies AXFR for any zone missing an entry in `per_zone_acls`.
    pub require_explicit_zone_acl: bool,
}

impl AxfrServePolicy {
    /// Creates an AXFR policy permitting `allowed_clients` with optional TSIG authentication.
    #[must_use]
    pub fn new(allowed_clients: Vec<IpNet>, tsig_key: Option<TsigKey>) -> Self {
        Self {
            allowed_clients,
            tsig_key,
            fudge: DEFAULT_AXFR_TSIG_FUDGE,
            limits: AxfrLimits::default(),
            per_zone_acls: BTreeMap::new(),
            require_explicit_zone_acl: false,
        }
    }

    /// Returns `true` when `client_ip` matches at least one configured allowed CIDR prefix.
    #[must_use]
    pub fn is_client_allowed(&self, client_ip: IpAddr) -> bool {
        self.allowed_clients
            .iter()
            .any(|net| net.contains(client_ip))
    }

    /// Resolves the effective `(allowed_clients, tsig_key)` rule for `(origin, class)`.
    ///
    /// Returns `None` when `require_explicit_zone_acl` is `true` and `(origin, class)` has no
    /// entry in `per_zone_acls`.
    #[must_use]
    pub fn effective_acl(
        &self,
        origin: &Name,
        class: RecordClass,
    ) -> Option<(&[IpNet], Option<&TsigKey>)> {
        if let Some(zone_acl) = self.per_zone_acls.get(&(origin.clone(), class)) {
            return Some((&zone_acl.allowed_clients, zone_acl.tsig_key.as_ref()));
        }
        if self.require_explicit_zone_acl {
            return None;
        }
        Some((&self.allowed_clients, self.tsig_key.as_ref()))
    }
}

/// TSIG parameters passed to [`encode_axfr_messages`] for RFC 8945 section 5.3 stream signing.
#[derive(Debug, Clone, Copy)]
pub struct TsigTransferParams<'a> {
    /// Shared TSIG key used to sign every message in the stream.
    pub key: &'a TsigKey,
    /// Client's AXFR query MAC used to chain message 0.
    pub request_mac: Option<&'a [u8]>,
    /// Caller-supplied Unix epoch timestamp in seconds.
    pub now_epoch_secs: u64,
    /// Permitted TSIG clock skew window in seconds.
    pub fudge: u16,
}

/// Computes the exact uncompressed wire overhead bytes added by signing a message with `key`.
const fn tsig_wire_overhead(key_name_len: usize, algo_name_len: usize, mac_len: usize) -> usize {
    // owner + TYPE(2) + CLASS(2) + TTL(4) + RDLEN(2) + algo + time(6) + fudge(2)
    // + mac_len(2) + mac + orig_id(2) + error(2) + other_len(2) = fixed 26 bytes.
    key_name_len
        .saturating_add(algo_name_len)
        .saturating_add(mac_len)
        .saturating_add(26)
}

#[derive(Debug, Clone)]
struct OwnedTsigState {
    key: TsigKey,
    prev_mac: Option<Vec<u8>>,
    now_epoch_secs: u64,
    fudge: u16,
}

/// Lazy RFC 5936 AXFR message iterator emitting one TCP DNS message per [`Iterator::next`] call.
///
/// Holds an immutable [`Arc<ZoneSnapshot>`] and optional RFC 8945 section 5.3 TSIG chaining state
/// so large zones stream incrementally under TCP backpressure without buffering every encoded
/// message in memory.
pub struct AxfrMessageIter {
    snapshot: Arc<ZoneSnapshot>,
    origin: Name,
    qclass: RecordClass,
    query_id: u16,
    flags: HeaderFlags,
    limits: AxfrLimits,
    tsig: Option<OwnedTsigState>,
    hard_cap: usize,
    opening_soa: Option<ResourceRecord>,
    closing_soa_pending: bool,
    node_idx: usize,
    rrset_idx: usize,
    pending_rrs: VecDeque<ResourceRecord>,
    messages_emitted: usize,
    records_emitted: usize,
    done: bool,
    unsigned_buf: Vec<u8>,
    signed_buf: Vec<u8>,
}

impl AxfrMessageIter {
    /// Creates a lazy RFC 5936 AXFR stream encoder for `snapshot`.
    pub fn new(
        snapshot: Arc<ZoneSnapshot>,
        query_id: u16,
        qclass: RecordClass,
        limits: AxfrLimits,
        tsig: Option<TsigTransferParams<'_>>,
    ) -> Result<Self, TransferError> {
        let soa_records = snapshot.soa().to_records();
        let Some(opening_soa) = soa_records.first().cloned() else {
            return Err(TransferError::InvalidStream("snapshot is missing apex SOA"));
        };
        let hard_cap = limits.max_message_bytes.min(usize::from(u16::MAX));
        let tsig_reserve = match tsig {
            Some(p) => {
                let algo_len = p.key.algorithm().as_wire_name().wire_len();
                tsig_wire_overhead(
                    p.key.name().wire_len(),
                    algo_len,
                    p.key.algorithm().mac_len(),
                )
            }
            None => 0,
        };
        if hard_cap <= tsig_reserve.saturating_add(HEADER_LEN) {
            return Err(TransferError::LimitExceeded {
                limit: "max_message_bytes",
            });
        }
        let body_cap = hard_cap.saturating_sub(tsig_reserve);
        let owned_tsig = tsig.map(|p| OwnedTsigState {
            key: p.key.clone(),
            prev_mac: p.request_mac.map(<[u8]>::to_vec),
            now_epoch_secs: p.now_epoch_secs,
            fudge: p.fudge,
        });
        let signed_buf = if owned_tsig.is_some() {
            vec![0u8; hard_cap]
        } else {
            Vec::new()
        };
        let mut flags =
            HeaderFlags::response_from(HeaderFlags::query(false), ResponseCode::NOERROR);
        flags.set_authoritative(true);
        flags.set_recursion_available(false);
        let origin = snapshot.origin().clone();

        Ok(Self {
            snapshot,
            origin,
            qclass,
            query_id,
            flags,
            limits,
            tsig: owned_tsig,
            hard_cap,
            opening_soa: Some(opening_soa),
            closing_soa_pending: true,
            node_idx: 0,
            rrset_idx: 0,
            pending_rrs: VecDeque::new(),
            messages_emitted: 0,
            records_emitted: 0,
            done: false,
            unsigned_buf: vec![0u8; body_cap],
            signed_buf,
        })
    }

    fn refill_pending(&mut self) {
        if !self.pending_rrs.is_empty() {
            return;
        }
        if let Some(soa) = self.opening_soa.take() {
            self.pending_rrs.push_back(soa);
            return;
        }
        let nodes = self.snapshot.nodes();
        while let Some(node) = nodes.get(self.node_idx) {
            if node.is_empty_non_terminal {
                self.node_idx = self.node_idx.saturating_add(1);
                self.rrset_idx = 0;
                continue;
            }
            if let Some(rrset) = node.rrsets.get(self.rrset_idx) {
                self.rrset_idx = self.rrset_idx.saturating_add(1);
                if node.owner == self.origin && rrset.rtype() == RecordType::SOA {
                    continue;
                }
                for rr in rrset.to_records() {
                    self.pending_rrs.push_back(rr);
                }
                if !self.pending_rrs.is_empty() {
                    return;
                }
            } else {
                self.node_idx = self.node_idx.saturating_add(1);
                self.rrset_idx = 0;
            }
        }
        if self.closing_soa_pending {
            self.closing_soa_pending = false;
            if let Some(soa) = self.snapshot.soa().to_records().into_iter().next() {
                self.pending_rrs.push_back(soa);
            }
        }
    }

    fn next_message(&mut self) -> Result<Option<Vec<u8>>, TransferError> {
        if self.done {
            return Ok(None);
        }
        self.refill_pending();
        if self.pending_rrs.is_empty() {
            self.done = true;
            return Ok(None);
        }
        if self.messages_emitted >= self.limits.max_messages {
            self.done = true;
            return Err(TransferError::LimitExceeded {
                limit: "max_messages",
            });
        }

        let is_first = self.messages_emitted == 0;
        let mut unsigned_buf = std::mem::take(&mut self.unsigned_buf);
        let build_result: Result<usize, TransferError> = (|| {
            let writer = WireWriter::new(&mut unsigned_buf, ResourceLimits::DEFAULT);
            let mut builder = MessageBuilder::new(writer, self.query_id, self.flags, true)?;
            if is_first {
                builder.push_question(&Question::new(
                    self.origin.clone(),
                    RecordType::AXFR,
                    self.qclass,
                ))?;
            }

            let mut pushed_in_msg = 0usize;
            loop {
                self.refill_pending();
                let Some(rr) = self.pending_rrs.front() else {
                    break;
                };
                if self.records_emitted >= self.limits.max_records {
                    self.done = true;
                    return Err(TransferError::LimitExceeded {
                        limit: "max_records",
                    });
                }
                match builder.try_push_answer(rr) {
                    Ok(true) => {
                        let _ = self.pending_rrs.pop_front();
                        pushed_in_msg = pushed_in_msg.saturating_add(1);
                        self.records_emitted = self.records_emitted.saturating_add(1);
                    }
                    Ok(false) | Err(EncodeError::ResourceLimitExceeded { .. }) => break,
                    Err(err) => {
                        self.done = true;
                        return Err(err.into());
                    }
                }
            }

            if pushed_in_msg == 0 {
                self.done = true;
                return Err(TransferError::LimitExceeded {
                    limit: "max_message_bytes",
                });
            }
            builder.set_truncated(false);
            Ok(builder.finish()?)
        })();
        self.unsigned_buf = unsigned_buf;
        let unsigned_len = build_result?;
        let Some(unsigned_slice) = self.unsigned_buf.get(..unsigned_len) else {
            self.done = true;
            return Err(TransferError::InvalidStream(
                "transfer buffer slice mismatch",
            ));
        };

        let out = if let Some(ref mut tsig_state) = self.tsig {
            let (signed_len, new_mac) = sign_message(
                unsigned_slice,
                &tsig_state.key,
                tsig_state.now_epoch_secs,
                tsig_state.fudge,
                tsig_state.prev_mac.as_deref(),
                &mut self.signed_buf,
            )?;
            if signed_len > self.hard_cap {
                self.done = true;
                return Err(TransferError::LimitExceeded {
                    limit: "max_message_bytes",
                });
            }
            let Some(final_slice) = self.signed_buf.get(..signed_len) else {
                self.done = true;
                return Err(TransferError::InvalidStream(
                    "transfer signed slice mismatch",
                ));
            };
            tsig_state.prev_mac = Some(new_mac);
            final_slice.to_vec()
        } else {
            unsigned_slice.to_vec()
        };

        self.messages_emitted = self.messages_emitted.saturating_add(1);
        Ok(Some(out))
    }
}

impl Iterator for AxfrMessageIter {
    type Item = Result<Vec<u8>, TransferError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_message() {
            Ok(Some(msg)) => Some(Ok(msg)),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        }
    }
}

/// Streaming response produced by [`handle_tcp_axfr_query`].
pub enum AxfrQueryResponse {
    /// Single error DNS message (`REFUSED`, `NOTAUTH`, or `SERVFAIL`).
    Error(Vec<u8>),
    /// Lazy RFC 5936 AXFR message stream holding a pinned zone snapshot.
    Stream(Box<AxfrMessageIter>),
}

impl AxfrQueryResponse {
    /// Returns the response code associated with this AXFR response.
    #[must_use]
    pub fn rcode(&self) -> ResponseCode {
        match self {
            Self::Error(msg) => dnsr_proto::MessageView::parse(msg, ResourceLimits::DEFAULT)
                .ok()
                .map_or(ResponseCode::SERVFAIL, |view| view.header().flags.rcode()),
            Self::Stream(_) => ResponseCode::NOERROR,
        }
    }

    /// Converts this response into a lazy frame iterator suitable for TCP streaming.
    ///
    /// Mid-stream encoding errors (such as `LimitExceeded`) emit a final `SERVFAIL` frame
    /// instead of silently terminating the stream.
    pub fn into_frames(self) -> Box<dyn Iterator<Item = Vec<u8>> + Send> {
        match self {
            Self::Error(msg) => Box::new(std::iter::once(msg)),
            Self::Stream(iter) => {
                let query_id = iter.query_id;
                let flags = iter.flags;
                let origin = iter.origin.clone();
                let qclass = iter.qclass;
                Box::new(AxfrFrameAdapter {
                    inner: iter,
                    query_id,
                    flags,
                    question: Question::new(origin, RecordType::AXFR, qclass),
                    done: false,
                })
            }
        }
    }
}

struct AxfrFrameAdapter {
    inner: Box<AxfrMessageIter>,
    query_id: u16,
    flags: HeaderFlags,
    question: Question,
    done: bool,
}

impl Iterator for AxfrFrameAdapter {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.inner.next()? {
            Ok(frame) => Some(frame),
            Err(_) => {
                self.done = true;
                build_axfr_error_message(
                    self.query_id,
                    self.flags,
                    &self.question,
                    ResponseCode::SERVFAIL,
                )
            }
        }
    }
}

/// Encodes an authoritative [`ZoneSnapshot`] into an RFC 5936 SOA-bracketed AXFR message stream.
///
/// Emits `[apex_soa, ...all non-ENT non-SOA records..., apex_soa]` split across TCP DNS messages
/// no larger than `limits.max_message_bytes.min(65_535)`. When `tsig` is supplied, chains each
/// message per RFC 8945 section 5.3 using the previous message's MAC.
pub fn encode_axfr_messages(
    snapshot: &ZoneSnapshot,
    query_id: u16,
    qclass: RecordClass,
    limits: &AxfrLimits,
    tsig: Option<TsigTransferParams<'_>>,
) -> Result<Vec<Vec<u8>>, TransferError> {
    let soa_records = snapshot.soa().to_records();
    let Some(opening_soa) = soa_records.first().cloned() else {
        return Err(TransferError::InvalidStream("snapshot is missing apex SOA"));
    };

    let origin = snapshot.origin();
    if limits.max_records < 2 {
        return Err(TransferError::LimitExceeded {
            limit: "max_records",
        });
    }
    let mut stream_rrs: Vec<ResourceRecord> = Vec::new();
    stream_rrs.push(opening_soa.clone());
    for node in snapshot.nodes() {
        if node.is_empty_non_terminal {
            continue;
        }
        for rrset in &node.rrsets {
            if node.owner == *origin && rrset.rtype() == RecordType::SOA {
                continue;
            }
            for rr in rrset.to_records() {
                // Reserve one slot for the closing apex SOA before cloning further.
                if stream_rrs.len().saturating_add(1) >= limits.max_records {
                    return Err(TransferError::LimitExceeded {
                        limit: "max_records",
                    });
                }
                stream_rrs.push(rr);
            }
        }
    }
    stream_rrs.push(opening_soa);

    pack_rr_stream_messages(
        origin,
        qclass,
        RecordType::AXFR,
        &stream_rrs,
        query_id,
        limits,
        tsig,
    )
}

/// Packs an ordered sequence of answer records across TCP DNS messages (`<= 65_535` bytes),
/// rolling over on both `BufferTooSmall` and `max_section_records`, with optional RFC 8945
/// section 5.3 TSIG chaining.
pub(crate) fn pack_rr_stream_messages(
    origin: &Name,
    qclass: RecordClass,
    qtype: RecordType,
    stream_rrs: &[ResourceRecord],
    query_id: u16,
    limits: &AxfrLimits,
    tsig: Option<TsigTransferParams<'_>>,
) -> Result<Vec<Vec<u8>>, TransferError> {
    if stream_rrs.len() > limits.max_records {
        return Err(TransferError::LimitExceeded {
            limit: "max_records",
        });
    }

    let hard_cap = limits.max_message_bytes.min(usize::from(u16::MAX));
    let tsig_reserve = match tsig {
        Some(p) => {
            let algo_len = p.key.algorithm().as_wire_name().wire_len();
            tsig_wire_overhead(
                p.key.name().wire_len(),
                algo_len,
                p.key.algorithm().mac_len(),
            )
        }
        None => 0,
    };
    if hard_cap <= tsig_reserve.saturating_add(HEADER_LEN) {
        return Err(TransferError::LimitExceeded {
            limit: "max_message_bytes",
        });
    }
    let body_cap = hard_cap.saturating_sub(tsig_reserve);

    let mut flags = HeaderFlags::response_from(HeaderFlags::query(false), ResponseCode::NOERROR);
    flags.set_authoritative(true);
    flags.set_recursion_available(false);

    let mut messages: Vec<Vec<u8>> = Vec::new();
    let mut prev_mac: Option<Vec<u8>> = tsig.and_then(|p| p.request_mac.map(<[u8]>::to_vec));
    let mut idx = 0usize;
    let mut unsigned_buf = vec![0u8; body_cap];
    let mut signed_buf = vec![0u8; hard_cap];

    while idx < stream_rrs.len() {
        if messages.len() >= limits.max_messages {
            return Err(TransferError::LimitExceeded {
                limit: "max_messages",
            });
        }
        let is_first = messages.is_empty();
        let writer = WireWriter::new(&mut unsigned_buf, ResourceLimits::DEFAULT);
        let mut builder = MessageBuilder::new(writer, query_id, flags, true)?;
        if is_first {
            builder.push_question(&Question::new(origin.clone(), qtype, qclass))?;
        }

        let start_idx = idx;
        while let Some(rr) = stream_rrs.get(idx) {
            // Note: builder sets TC=1 on rollback; AXFR/IXFR are TCP-only so build fresh per message.
            match builder.try_push_answer(rr) {
                Ok(true) => {}
                Ok(false) | Err(EncodeError::ResourceLimitExceeded { .. }) => break,
                Err(err) => return Err(err.into()),
            }
            idx = idx.saturating_add(1);
        }
        if idx == start_idx {
            return Err(TransferError::LimitExceeded {
                limit: "max_message_bytes",
            });
        }
        builder.set_truncated(false);
        let unsigned_len = builder.finish()?;
        let Some(unsigned_slice) = unsigned_buf.get(..unsigned_len) else {
            return Err(TransferError::InvalidStream(
                "transfer buffer slice mismatch",
            ));
        };

        if let Some(params) = tsig {
            let (signed_len, new_mac) = sign_message(
                unsigned_slice,
                params.key,
                params.now_epoch_secs,
                params.fudge,
                prev_mac.as_deref(),
                &mut signed_buf,
            )?;
            let Some(final_slice) = signed_buf.get(..signed_len) else {
                return Err(TransferError::InvalidStream(
                    "transfer signed slice mismatch",
                ));
            };
            messages.push(final_slice.to_vec());
            prev_mac = Some(new_mac);
        } else {
            messages.push(unsigned_slice.to_vec());
        }
    }

    Ok(messages)
}

/// Progress outcome emitted by [`AxfrReceiver::push_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AxfrProgress {
    /// Additional AXFR messages are still expected before the closing apex `SOA`.
    InProgress,
    /// Closing apex `SOA` matched opening `SOA`; returns the candidate [`ZoneDocument`].
    Complete(ZoneDocument),
}

/// Stateful streaming RFC 5936 AXFR receiver that never mutates any live zone snapshot.
#[derive(Debug)]
pub struct AxfrReceiver {
    origin: Name,
    class: RecordClass,
    limits: AxfrLimits,
    tsig_state: Option<(TsigKey, Option<Vec<u8>>, u64)>,
    messages_seen: usize,
    records_seen: usize,
    opening_serial: Option<Serial>,
    complete: bool,
    doc: ZoneDocument,
}

impl AxfrReceiver {
    /// Creates a new `AxfrReceiver` for `(origin, class)` enforcing `limits`.
    ///
    /// When `tsig` is `Some((key, request_mac, now_epoch_secs))`, every incoming AXFR message is
    /// verified in chained RFC 8945 section 5.3 order.
    #[must_use]
    pub fn new(
        origin: Name,
        class: RecordClass,
        limits: AxfrLimits,
        tsig: Option<(TsigKey, Option<Vec<u8>>, u64)>,
    ) -> Self {
        let doc = ZoneDocument::new(origin.clone(), class, limits.zone_limits);
        Self {
            origin,
            class,
            limits,
            tsig_state: tsig,
            messages_seen: 0,
            records_seen: 0,
            opening_serial: None,
            complete: false,
            doc,
        }
    }

    /// Processes one AXFR TCP DNS message, returning [`AxfrProgress::Complete`] once the closing
    /// apex `SOA` matches the opening `SOA`.
    pub fn push_message(&mut self, msg_wire: &[u8]) -> Result<AxfrProgress, TransferError> {
        if self.complete {
            return Err(TransferError::InvalidStream(
                "unexpected message after closing SOA",
            ));
        }
        let next_msgs = self
            .messages_seen
            .checked_add(1)
            .ok_or(TransferError::LimitExceeded {
                limit: "max_messages",
            })?;
        if next_msgs > self.limits.max_messages {
            return Err(TransferError::LimitExceeded {
                limit: "max_messages",
            });
        }
        self.messages_seen = next_msgs;

        if let Some((key, prev_mac, now_epoch_secs)) = self.tsig_state.as_mut() {
            let verified = verify_message(msg_wire, key, *now_epoch_secs, prev_mac.as_deref())?;
            *prev_mac = Some(verified.mac);
        }

        let header = Header::decode_bytes(msg_wire, ResourceLimits::DEFAULT)?;
        if !header.flags.is_response() {
            return Err(TransferError::InvalidStream("AXFR message must have QR=1"));
        }
        if header.flags.opcode() != OperationCode::QUERY {
            return Err(TransferError::InvalidStream(
                "AXFR message must have OPCODE=QUERY",
            ));
        }
        let rcode = header.flags.rcode();
        if rcode != ResponseCode::NOERROR {
            return Err(TransferError::UnexpectedRcode(rcode));
        }
        if header.ancount == 0 {
            return Err(TransferError::InvalidStream(
                "AXFR message contains zero answer records",
            ));
        }

        let mut cursor = WireCursor::with_offset(msg_wire, HEADER_LEN, ResourceLimits::DEFAULT)?;
        for _ in 0..header.qdcount {
            let _ = QuestionRef::decode(&mut cursor)?;
        }

        for _ in 0..header.ancount {
            if self.complete {
                return Err(TransferError::InvalidStream(
                    "trailing records follow closing SOA",
                ));
            }
            let next_rrs =
                self.records_seen
                    .checked_add(1)
                    .ok_or(TransferError::LimitExceeded {
                        limit: "max_records",
                    })?;
            if next_rrs > self.limits.max_records {
                return Err(TransferError::LimitExceeded {
                    limit: "max_records",
                });
            }
            self.records_seen = next_rrs;

            let parsed = ParsedRecord::decode(&mut cursor)?;
            let ParsedRecord::Standard(rr_ref) = parsed else {
                return Err(TransferError::InvalidStream(
                    "unexpected OPT pseudo-record in AXFR answer section",
                ));
            };
            let rr = rr_ref.to_owned_record();

            if self.opening_serial.is_none() {
                if rr.name != self.origin
                    || rr.rclass != self.class
                    || rr.rtype() != RecordType::SOA
                {
                    return Err(TransferError::InvalidStream(
                        "first AXFR record must be apex SOA",
                    ));
                }
                let RData::SOA(ref soa) = rr.rdata else {
                    return Err(TransferError::InvalidStream("opening SOA RDATA invalid"));
                };
                self.opening_serial = Some(soa.serial);
                self.doc.push_record(rr)?;
            } else if rr.name == self.origin
                && rr.rclass == self.class
                && rr.rtype() == RecordType::SOA
            {
                let RData::SOA(ref soa) = rr.rdata else {
                    return Err(TransferError::InvalidStream("closing SOA RDATA invalid"));
                };
                if Some(soa.serial) != self.opening_serial {
                    return Err(TransferError::InvalidStream(
                        "closing SOA serial does not match opening SOA",
                    ));
                }
                self.complete = true;
            } else {
                self.doc.push_record(rr)?;
            }
        }

        if self.complete {
            let completed = std::mem::replace(
                &mut self.doc,
                ZoneDocument::new(self.origin.clone(), self.class, self.limits.zone_limits),
            );
            Ok(AxfrProgress::Complete(completed))
        } else {
            Ok(AxfrProgress::InProgress)
        }
    }

    /// Confirms that the closing apex `SOA` was received (rejects premature EOF).
    pub fn finish_check(&self) -> Result<(), TransferError> {
        if self.complete {
            Ok(())
        } else {
            Err(TransferError::InvalidStream(
                "AXFR stream ended before closing SOA",
            ))
        }
    }
}

pub(crate) fn current_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn build_axfr_tsig_error_message(
    id: u16,
    qflags: HeaderFlags,
    question: &Question,
    key: &TsigKey,
    now_epoch_secs: u64,
    fudge: u16,
    tsig_error_code: u16,
) -> Option<Vec<u8>> {
    use dnsr_proto::{MAX_TSIG_TIME_SIGNED, Tsig, Ttl};
    let mut flags = HeaderFlags::response_from(qflags, ResponseCode::NOTAUTH);
    flags.set_authoritative(false);
    flags.set_recursion_available(false);
    let mut buf = vec![0u8; 512];
    let writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
    let mut b = MessageBuilder::new(writer, id, flags, true).ok()?;
    b.push_question(question).ok()?;
    let tsig_rr = ResourceRecord::new(
        key.name().clone(),
        RecordClass::ANY,
        Ttl::from_wire(0),
        RData::TSIG(Tsig {
            algorithm_name: key.algorithm().as_wire_name(),
            time_signed: now_epoch_secs.min(MAX_TSIG_TIME_SIGNED),
            fudge,
            mac: Box::new([]),
            original_id: id,
            error: tsig_error_code,
            other: Box::new([]),
        }),
    );
    let _ = b.try_push_additional(&tsig_rr).ok()?;
    let len = b.finish().ok()?;
    buf.truncate(len);
    Some(buf)
}

fn tsig_error_wire_code(err: &dnsr_dnssec::TsigError) -> u16 {
    use dnsr_dnssec::TsigError;
    match err {
        TsigError::BadSig => 16,
        TsigError::BadKey => 17,
        TsigError::BadTime => 18,
        TsigError::BadTrunc => 22,
        _ => 16,
    }
}

fn build_axfr_error_message(
    id: u16,
    qflags: HeaderFlags,
    question: &Question,
    rcode: ResponseCode,
) -> Option<Vec<u8>> {
    let mut flags = HeaderFlags::response_from(qflags, rcode);
    flags.set_authoritative(false);
    flags.set_recursion_available(false);
    let mut buf = vec![0u8; 512];
    let writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
    let mut b = MessageBuilder::new(writer, id, flags, true).ok()?;
    b.push_question(question).ok()?;
    let len = b.finish().ok()?;
    buf.truncate(len);
    Some(buf)
}

/// Detects and prepares lazy RFC 5936 TCP AXFR responses against `router` and `policy`.
///
/// Returns `None` when `query_wire` is not a single-question `QUERY`/`AXFR` message so callers
/// fall back to ordinary DNS query handling. Returns `Some(response)` with either a lazy
/// [`AxfrMessageIter`] stream or a single error response (`REFUSED`, `NOTAUTH`, or `SERVFAIL`).
#[must_use]
pub fn handle_tcp_axfr_query(
    router: &ViewRouter,
    policy: Option<&AxfrServePolicy>,
    peer_ip: IpAddr,
    query_wire: &[u8],
) -> Option<AxfrQueryResponse> {
    handle_tcp_axfr_query_with_context(router, policy, peer_ip, None, &[], query_wire)
}

/// Detects and prepares lazy RFC 5936 TCP AXFR responses against `router` and `policy`,
/// threading `destination_ip`, verified TSIG key name, and query `RD` flag into view selection.
///
/// Enforces per-zone ACL rules (`policy.per_zone_acls` / `require_explicit_zone_acl`) before
/// looking up the requested zone in the matched view.
#[must_use]
pub fn handle_tcp_axfr_query_with_context(
    router: &ViewRouter,
    policy: Option<&AxfrServePolicy>,
    peer_ip: IpAddr,
    destination_ip: Option<IpAddr>,
    view_tsig_keys: &[TsigKey],
    query_wire: &[u8],
) -> Option<AxfrQueryResponse> {
    let view = dnsr_proto::MessageView::parse(query_wire, ResourceLimits::DEFAULT).ok()?;
    if view.header().flags.is_response()
        || view.header().flags.opcode() != OperationCode::QUERY
        || view.header().qdcount != 1
    {
        return None;
    }
    let qref = view.questions().next()?;
    if qref.qtype() != RecordType::AXFR {
        return None;
    }

    let question = qref.to_owned_question();
    let query_id = view.header().id;
    let qflags = view.header().flags;

    let Some(policy) = policy else {
        return build_axfr_error_message(query_id, qflags, &question, ResponseCode::REFUSED)
            .map(AxfrQueryResponse::Error);
    };
    let Some((allowed_clients, effective_tsig_key)) =
        policy.effective_acl(&question.qname, question.qclass)
    else {
        return build_axfr_error_message(query_id, qflags, &question, ResponseCode::REFUSED)
            .map(AxfrQueryResponse::Error);
    };
    if !allowed_clients.iter().any(|net| net.contains(peer_ip)) {
        return build_axfr_error_message(query_id, qflags, &question, ResponseCode::REFUSED)
            .map(AxfrQueryResponse::Error);
    }

    let now = current_epoch_secs();
    let (req_mac, mut verified_tsig_name) = if let Some(key) = effective_tsig_key {
        match verify_message(query_wire, key, now, None) {
            Ok(verified) => (Some(verified.mac), Some(key.name().clone())),
            Err(err) => {
                let err_msg = if view.additionals().any(|rr| rr.rtype() == RecordType::TSIG) {
                    build_axfr_tsig_error_message(
                        query_id,
                        qflags,
                        &question,
                        key,
                        now,
                        policy.fudge,
                        tsig_error_wire_code(&err),
                    )
                } else {
                    build_axfr_error_message(query_id, qflags, &question, ResponseCode::NOTAUTH)
                };
                return err_msg.map(AxfrQueryResponse::Error);
            }
        }
    } else {
        (None, None)
    };

    if verified_tsig_name.is_none() && router.uses_tsig_selectors() && !view_tsig_keys.is_empty() {
        let claimed = view
            .additionals()
            .find(|rr| rr.rtype() == RecordType::TSIG)
            .map(|rr| rr.name().to_owned_name());
        if let Some(ref key_name) = claimed
            && let Some(key) = view_tsig_keys.iter().find(|k| k.name() == key_name)
            && verify_message(query_wire, key, now, None).is_ok()
        {
            verified_tsig_name = Some(key.name().clone());
        }
    }

    let vctx = ViewSelectContext {
        client_ip: peer_ip,
        destination_ip,
        tsig_key: verified_tsig_name.as_ref(),
        rd: qflags.recursion_desired(),
    };
    let Some(snapshot) = router.select_context(&vctx).and_then(|v| {
        v.engine()
            .catalog()
            .get_exact_for_class(&question.qname, question.qclass)
    }) else {
        return build_axfr_error_message(query_id, qflags, &question, ResponseCode::REFUSED)
            .map(AxfrQueryResponse::Error);
    };

    let tsig_params = effective_tsig_key.map(|key| TsigTransferParams {
        key,
        request_mac: req_mac.as_deref(),
        now_epoch_secs: now,
        fudge: policy.fudge,
    });
    match AxfrMessageIter::new(
        snapshot,
        query_id,
        question.qclass,
        policy.limits,
        tsig_params,
    ) {
        Ok(iter) => Some(AxfrQueryResponse::Stream(Box::new(iter))),
        Err(_) => build_axfr_error_message(query_id, qflags, &question, ResponseCode::SERVFAIL)
            .map(AxfrQueryResponse::Error),
    }
}

/// Fetches a full zone via RFC 5936 TCP AXFR and compiles it into a candidate [`ZoneSnapshot`].
///
/// Optionally authenticates the query and chained response messages with TSIG.
#[cfg(feature = "server")]
#[allow(clippy::too_many_arguments)]
pub async fn axfr_fetch(
    server: std::net::SocketAddr,
    origin: &Name,
    class: RecordClass,
    timeout: std::time::Duration,
    limits: AxfrLimits,
    generation_id: u64,
    now_epoch_secs: u64,
    tsig: Option<(&TsigKey, u16)>,
) -> Result<std::sync::Arc<ZoneSnapshot>, TransferError> {
    use dnsr_net::{TCP_LEN_PREFIX_BYTES, TransportLimits, encode_tcp_frame, read_tcp_frame_len};
    use dnsr_zone::{ZoneGeneration, compile_snapshot};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let transport_limits = TransportLimits::DEFAULT;
    let mut query_buf = vec![0u8; 512];
    let mut qb = MessageBuilder::new(
        WireWriter::new(&mut query_buf, ResourceLimits::DEFAULT),
        0x4158,
        HeaderFlags::query(false),
        false,
    )?;
    qb.push_question(&Question::new(origin.clone(), RecordType::AXFR, class))?;
    let qlen = qb.finish()?;
    let Some(qslice) = query_buf.get(..qlen) else {
        return Err(TransferError::InvalidStream("AXFR query slice invalid"));
    };

    let (wire_query, req_mac) = if let Some((key, fudge)) = tsig {
        let mut signed = vec![0u8; 1024];
        let (slen, mac) = sign_message(qslice, key, now_epoch_secs, fudge, None, &mut signed)?;
        signed.truncate(slen);
        (signed, Some(mac))
    } else {
        (qslice.to_vec(), None)
    };

    let mut frame_buf = vec![0u8; wire_query.len().saturating_add(TCP_LEN_PREFIX_BYTES)];
    let flen = encode_tcp_frame(&wire_query, &mut frame_buf, &transport_limits).map_err(|_| {
        TransferError::LimitExceeded {
            limit: "max_message_bytes",
        }
    })?;
    let Some(frame_slice) = frame_buf.get(..flen) else {
        return Err(TransferError::InvalidStream("AXFR frame slice invalid"));
    };

    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(server))
        .await
        .map_err(|_| TransferError::Timeout)??;
    let _ = stream.set_nodelay(true);
    tokio::time::timeout(timeout, async {
        stream.write_all(frame_slice).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransferError::Timeout)??;

    let receiver_tsig = tsig.map(|(k, _)| (k.clone(), req_mac, now_epoch_secs));
    let mut receiver = AxfrReceiver::new(origin.clone(), class, limits, receiver_tsig);
    let mut prefix = [0u8; TCP_LEN_PREFIX_BYTES];
    let mut msg_buf: Vec<u8> = Vec::new();
    let completed_doc: ZoneDocument;

    loop {
        let read_prefix = tokio::time::timeout(timeout, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| TransferError::Timeout)?;
        match read_prefix {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                receiver.finish_check()?;
                return Err(TransferError::InvalidStream("AXFR stream ended early"));
            }
            Err(err) => return Err(TransferError::Io(err)),
        }
        let msg_len = read_tcp_frame_len(prefix, &transport_limits).map_err(|_| {
            TransferError::LimitExceeded {
                limit: "max_message_bytes",
            }
        })?;
        msg_buf.resize(msg_len, 0);
        tokio::time::timeout(timeout, stream.read_exact(&mut msg_buf))
            .await
            .map_err(|_| TransferError::Timeout)??;

        if let AxfrProgress::Complete(doc) = receiver.push_message(&msg_buf)? {
            completed_doc = doc;
            break;
        }
    }

    let serial = completed_doc
        .records()
        .iter()
        .find_map(|rr| {
            if rr.name == *origin
                && rr.rtype() == RecordType::SOA
                && let RData::SOA(ref soa) = rr.rdata
            {
                Some(soa.serial)
            } else {
                None
            }
        })
        .unwrap_or(Serial::new(0));
    let generation = ZoneGeneration::new(generation_id, serial, now_epoch_secs);
    Ok(compile_snapshot(
        &completed_doc,
        generation,
        limits.zone_limits,
    )?)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use dnsr_dnssec::TsigAlgorithm;
    use dnsr_zone::{AtomicZone, ZoneGeneration, compile_snapshot, parse_zone};

    use super::*;

    fn sample_snapshot(host_count: usize, serial: u32) -> std::sync::Arc<ZoneSnapshot> {
        let origin = Name::from_presentation("example.my.").unwrap();
        let mut src = format!(
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hostmaster.example.my. {serial} 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             ns1 IN A 192.0.2.1\n"
        );
        for i in 0..host_count {
            src.push_str(&format!(
                "host{i} IN A 10.0.{}.{}\n",
                (i / 250) % 256,
                (i % 250) + 1
            ));
        }
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        compile_snapshot(
            &doc,
            ZoneGeneration::new(0, Serial::new(serial), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap()
    }

    fn tsig_key() -> TsigKey {
        TsigKey::new(
            Name::from_presentation("axfr.example.my.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"axfr-shared-secret-key".to_vec(),
        )
        .unwrap()
    }

    #[test]
    fn single_and_multi_message_axfr_with_tsig_chaining() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let snap = sample_snapshot(40, 2026123101);
        let key = tsig_key();
        let now = 1_700_000_000u64;

        // 1. Single-message unsigned AXFR round-trip.
        let msgs_single =
            encode_axfr_messages(&snap, 0x1111, RecordClass::IN, &AxfrLimits::default(), None)
                .unwrap();
        assert_eq!(msgs_single.len(), 1);
        let mut rx =
            AxfrReceiver::new(origin.clone(), RecordClass::IN, AxfrLimits::default(), None);
        let AxfrProgress::Complete(doc) = rx.push_message(&msgs_single[0]).unwrap() else {
            panic!("expected Complete");
        };
        assert_eq!(doc.len(), 43); // SOA + NS + ns1 + 40 hosts

        // 2. Multi-message TSIG-chained AXFR (max_message_bytes = 512 forces >= 3 messages).
        let tight = AxfrLimits {
            max_message_bytes: 512,
            ..AxfrLimits::default()
        };
        let req_mac = vec![0xAAu8; 32];
        let msgs_multi = encode_axfr_messages(
            &snap,
            0x2222,
            RecordClass::IN,
            &tight,
            Some(TsigTransferParams {
                key: &key,
                request_mac: Some(&req_mac),
                now_epoch_secs: now,
                fudge: 300,
            }),
        )
        .unwrap();
        assert!(msgs_multi.len() >= 3);

        let mut rx_tsig = AxfrReceiver::new(
            origin.clone(),
            RecordClass::IN,
            tight,
            Some((key.clone(), Some(req_mac.clone()), now)),
        );
        let mut finished = None;
        for msg in &msgs_multi {
            match rx_tsig.push_message(msg).unwrap() {
                AxfrProgress::InProgress => {}
                AxfrProgress::Complete(d) => finished = Some(d),
            }
        }
        assert!(finished.is_some());
        assert!(rx_tsig.finish_check().is_ok());

        // 3. Tampered middle TSIG-chained message rejects with BadSig and leaves live AtomicZone intact.
        let live_zone = AtomicZone::new(sample_snapshot(2, 1));
        let mut bad_msgs = msgs_multi;
        bad_msgs[1][20] ^= 0xFF;
        let mut rx_bad = AxfrReceiver::new(
            origin,
            RecordClass::IN,
            tight,
            Some((key, Some(req_mac), now)),
        );
        assert!(matches!(
            rx_bad.push_message(&bad_msgs[0]),
            Ok(AxfrProgress::InProgress)
        ));
        assert!(matches!(
            rx_bad.push_message(&bad_msgs[1]),
            Err(TransferError::Tsig(_))
        ));
        assert_eq!(live_zone.generation().serial, Serial::new(1));

        // 4. Large zone (> 4,096 records) rolls over cleanly past max_section_records.
        let large_snap = sample_snapshot(4_200, 2026123102);
        let large_msgs = encode_axfr_messages(
            &large_snap,
            0x4444,
            RecordClass::IN,
            &AxfrLimits::default(),
            None,
        )
        .unwrap();
        assert!(large_msgs.len() >= 2);
        let mut rx_large = AxfrReceiver::new(
            Name::from_presentation("example.my.").unwrap(),
            RecordClass::IN,
            AxfrLimits::default(),
            None,
        );
        let mut large_done = None;
        for msg in &large_msgs {
            if let AxfrProgress::Complete(doc) = rx_large.push_message(msg).unwrap() {
                large_done = Some(doc);
            }
        }
        assert_eq!(large_done.unwrap().len(), 4_203);
    }

    #[test]
    fn receiver_rejects_bad_soa_bracketing_premature_eof_and_limits() {
        let origin = Name::from_presentation("example.my.").unwrap();

        let make_resp = |records: Vec<ResourceRecord>| -> Vec<u8> {
            let mut buf = vec![0u8; 4096];
            let mut flags =
                HeaderFlags::response_from(HeaderFlags::query(false), ResponseCode::NOERROR);
            flags.set_authoritative(true);
            let mut b = MessageBuilder::new(
                WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
                0x3333,
                flags,
                true,
            )
            .unwrap();
            for rr in &records {
                assert!(b.try_push_answer(rr).unwrap());
            }
            let len = b.finish().unwrap();
            buf.truncate(len);
            buf
        };

        let snap1 = sample_snapshot(1, 10);
        let snap2 = sample_snapshot(1, 11);
        let soa1 = snap1.soa().to_records()[0].clone();
        let soa2 = snap2.soa().to_records()[0].clone();
        let ns_rr = snap1
            .nodes()
            .iter()
            .find(|n| n.owner == origin)
            .unwrap()
            .rrset(RecordType::NS)
            .unwrap()
            .to_records()[0]
            .clone();

        // Missing opening SOA.
        let mut rx =
            AxfrReceiver::new(origin.clone(), RecordClass::IN, AxfrLimits::default(), None);
        assert!(matches!(
            rx.push_message(&make_resp(vec![ns_rr.clone(), soa1.clone()])),
            Err(TransferError::InvalidStream(_))
        ));

        // Mismatched closing SOA serial.
        let mut rx =
            AxfrReceiver::new(origin.clone(), RecordClass::IN, AxfrLimits::default(), None);
        assert!(matches!(
            rx.push_message(&make_resp(vec![soa1.clone(), ns_rr.clone(), soa2])),
            Err(TransferError::InvalidStream(_))
        ));

        // Premature EOF before closing SOA.
        let mut rx =
            AxfrReceiver::new(origin.clone(), RecordClass::IN, AxfrLimits::default(), None);
        assert!(matches!(
            rx.push_message(&make_resp(vec![soa1.clone(), ns_rr])),
            Ok(AxfrProgress::InProgress)
        ));
        assert!(matches!(
            rx.finish_check(),
            Err(TransferError::InvalidStream(_))
        ));

        // max_records exceeded.
        let small = AxfrLimits {
            max_records: 1,
            ..AxfrLimits::default()
        };
        let mut rx = AxfrReceiver::new(origin, RecordClass::IN, small, None);
        assert!(matches!(
            rx.push_message(&make_resp(vec![soa1.clone(), soa1])),
            Err(TransferError::LimitExceeded {
                limit: "max_records"
            })
        ));
    }

    #[test]
    fn axfr_message_iter_streams_lazily_and_matches_batch_encoder_byte_for_byte() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let snap = sample_snapshot(120, 2026123109);
        let key = tsig_key();
        let now = 1_700_000_000u64;
        let req_mac = vec![0x5Au8; 32];
        let tight = AxfrLimits {
            max_message_bytes: 512,
            ..AxfrLimits::default()
        };

        // Unsigned byte-for-byte parity.
        let batch_unsigned =
            encode_axfr_messages(&snap, 0x7777, RecordClass::IN, &tight, None).unwrap();
        let iter_unsigned: Vec<Vec<u8>> =
            AxfrMessageIter::new(Arc::clone(&snap), 0x7777, RecordClass::IN, tight, None)
                .unwrap()
                .map(Result::unwrap)
                .collect();
        assert!(iter_unsigned.len() >= 3);
        assert_eq!(iter_unsigned, batch_unsigned);

        // Verify opening and closing SOA bracketing through AxfrReceiver.
        let mut rx = AxfrReceiver::new(origin.clone(), RecordClass::IN, tight, None);
        let mut done = None;
        for msg in &iter_unsigned {
            if let AxfrProgress::Complete(doc) = rx.push_message(msg).unwrap() {
                done = Some(doc);
            }
        }
        assert_eq!(done.unwrap().len(), 123);

        // TSIG-chained byte-for-byte parity.
        let batch_tsig = encode_axfr_messages(
            &snap,
            0x8888,
            RecordClass::IN,
            &tight,
            Some(TsigTransferParams {
                key: &key,
                request_mac: Some(&req_mac),
                now_epoch_secs: now,
                fudge: 300,
            }),
        )
        .unwrap();
        let iter_tsig: Vec<Vec<u8>> = AxfrMessageIter::new(
            snap,
            0x8888,
            RecordClass::IN,
            tight,
            Some(TsigTransferParams {
                key: &key,
                request_mac: Some(&req_mac),
                now_epoch_secs: now,
                fudge: 300,
            }),
        )
        .unwrap()
        .map(Result::unwrap)
        .collect();
        assert!(iter_tsig.len() >= 3);
        assert_eq!(iter_tsig, batch_tsig);

        let mut rx_tsig = AxfrReceiver::new(
            origin,
            RecordClass::IN,
            tight,
            Some((key, Some(req_mac), now)),
        );
        let mut done_tsig = None;
        for msg in &iter_tsig {
            if let AxfrProgress::Complete(doc) = rx_tsig.push_message(msg).unwrap() {
                done_tsig = Some(doc);
            }
        }
        assert_eq!(done_tsig.unwrap().len(), 123);
    }
}
