//! RFC 8945 TSIG message signing and constant-time verification.

use std::fmt;

use dnsr_proto::{
    DecodeError, EncodeError, HEADER_LEN, Header, MAX_TSIG_TIME_SIGNED, Name, ParsedRecord,
    QuestionRef, RData, RDataRef, RecordClass, RecordType, ResourceLimits, ResourceRecord, Tsig,
    Ttl, WireCursor, WireWriter,
};
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

use crate::error::TsigError;

/// Supported RFC 8945 HMAC TSIG algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TsigAlgorithm {
    /// `hmac-sha256.` (32-byte MAC, minimum truncation 16 bytes).
    HmacSha256,
    /// `hmac-sha384.` (48-byte MAC, minimum truncation 24 bytes).
    HmacSha384,
    /// `hmac-sha512.` (64-byte MAC, minimum truncation 32 bytes).
    HmacSha512,
}

impl TsigAlgorithm {
    /// Returns the full untruncated MAC length in bytes.
    #[must_use]
    pub const fn mac_len(self) -> usize {
        match self {
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    /// Returns the minimum accepted truncated MAC length per RFC 8945 section 5.2.2.1
    /// (`max(10, full_len / 2)`).
    #[must_use]
    pub const fn min_trunc_len(self) -> usize {
        let half = self.mac_len() / 2;
        if half < 10 { 10 } else { half }
    }

    /// Returns the canonical lowercase algorithm domain name string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HmacSha256 => "hmac-sha256.",
            Self::HmacSha384 => "hmac-sha384.",
            Self::HmacSha512 => "hmac-sha512.",
        }
    }

    /// Returns the canonical lowercase algorithm [`Name`].
    #[must_use]
    pub fn as_wire_name(self) -> Name {
        let raw: &[u8] = match self {
            Self::HmacSha256 => b"\x0bhmac-sha256\x00",
            Self::HmacSha384 => b"\x0bhmac-sha384\x00",
            Self::HmacSha512 => b"\x0bhmac-sha512\x00",
        };
        Name::from_wire_uncompressed(raw).unwrap_or_else(|_| Name::root())
    }

    /// Parses a TSIG algorithm domain name (ASCII case-insensitive).
    pub fn from_name(name: &Name) -> Result<Self, TsigError> {
        let text = name.to_string().to_ascii_lowercase();
        match text.as_str() {
            "hmac-sha256." => Ok(Self::HmacSha256),
            "hmac-sha384." => Ok(Self::HmacSha384),
            "hmac-sha512." => Ok(Self::HmacSha512),
            _ => Err(TsigError::UnsupportedAlgorithm(name.clone())),
        }
    }
}

/// Shared TSIG key material with redacted [`fmt::Debug`] output.
#[derive(Clone)]
pub struct TsigKey {
    name: Name,
    algorithm: TsigAlgorithm,
    secret: zeroize::Zeroizing<Vec<u8>>,
}

impl fmt::Debug for TsigKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsigKey")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl TsigKey {
    /// Creates a new `TsigKey`, rejecting empty secrets.
    pub fn new(name: Name, algorithm: TsigAlgorithm, secret: Vec<u8>) -> Result<Self, TsigError> {
        if secret.is_empty() {
            return Err(TsigError::EmptySecret);
        }
        Ok(Self {
            name,
            algorithm,
            secret: zeroize::Zeroizing::new(secret),
        })
    }

    /// Returns the key owner domain name.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }

    /// Returns the HMAC algorithm bound to this key.
    #[must_use]
    pub const fn algorithm(&self) -> TsigAlgorithm {
        self.algorithm
    }

    /// Computes a full-length HMAC digest over `data` using this key.
    pub(crate) fn compute_raw_mac(&self, chunks: &[&[u8]]) -> Result<Vec<u8>, TsigError> {
        match self.algorithm {
            TsigAlgorithm::HmacSha256 => {
                let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret)
                    .map_err(|_| TsigError::EmptySecret)?;
                for chunk in chunks {
                    mac.update(chunk);
                }
                Ok(mac.finalize().into_bytes().as_slice().to_vec())
            }
            TsigAlgorithm::HmacSha384 => {
                let mut mac = Hmac::<Sha384>::new_from_slice(&self.secret)
                    .map_err(|_| TsigError::EmptySecret)?;
                for chunk in chunks {
                    mac.update(chunk);
                }
                Ok(mac.finalize().into_bytes().as_slice().to_vec())
            }
            TsigAlgorithm::HmacSha512 => {
                let mut mac = Hmac::<Sha512>::new_from_slice(&self.secret)
                    .map_err(|_| TsigError::EmptySecret)?;
                for chunk in chunks {
                    mac.update(chunk);
                }
                Ok(mac.finalize().into_bytes().as_slice().to_vec())
            }
        }
    }
}

/// Verified TSIG authentication metadata extracted from an incoming DNS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTsig {
    /// Byte offset where the `TSIG` record begins (length of the unsigned message prefix).
    pub unsigned_message_len: usize,
    /// Authenticated MAC bytes carried in the `TSIG` record.
    pub mac: Vec<u8>,
    /// 48-bit Unix epoch signing timestamp.
    pub time_signed: u64,
    /// Permitted clock skew window in seconds.
    pub fudge: u16,
    /// Original DNS header message ID recorded inside the `TSIG` RDATA.
    pub original_id: u16,
}

/// Signs `msg_without_tsig` per RFC 8945 section 3.4.3 and writes the signed wire message into
/// `out_buf`.
///
/// Returns `(total_signed_len, mac_bytes)`. `now_epoch_secs` is caller-supplied (never reads
/// wall-clock time internally). For responses or multi-message AXFR/IXFR streams, pass the prior
/// message's MAC in `request_mac`.
pub fn sign_message(
    msg_without_tsig: &[u8],
    key: &TsigKey,
    now_epoch_secs: u64,
    fudge: u16,
    request_mac: Option<&[u8]>,
    out_buf: &mut [u8],
) -> Result<(usize, Vec<u8>), TsigError> {
    if msg_without_tsig.len() < HEADER_LEN {
        return Err(TsigError::Protocol(DecodeError::UnexpectedEof));
    }
    if msg_without_tsig.len() > usize::from(u16::MAX) {
        return Err(TsigError::Encode(EncodeError::RDataTooLong {
            len: msg_without_tsig.len(),
        }));
    }
    if now_epoch_secs > MAX_TSIG_TIME_SIGNED {
        return Err(TsigError::InvalidTsigRecord(
            "time_signed exceeds 48-bit maximum",
        ));
    }

    let original_id = read_u16_be(msg_without_tsig, 0)?;
    let arcount = read_u16_be(msg_without_tsig, 10)?;
    let new_arcount =
        arcount
            .checked_add(1)
            .ok_or(TsigError::Encode(EncodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            }))?;

    let algo_name = key.algorithm.as_wire_name();
    let mac = compute_tsig_mac(
        key,
        request_mac,
        original_id,
        msg_without_tsig
            .get(2..10)
            .ok_or(TsigError::Protocol(DecodeError::UnexpectedEof))?,
        arcount,
        msg_without_tsig
            .get(HEADER_LEN..)
            .ok_or(TsigError::Protocol(DecodeError::UnexpectedEof))?,
        &algo_name,
        now_epoch_secs,
        fudge,
        0,
        &[],
    )?;

    let available = out_buf.len();
    let prefix_dst = out_buf
        .get_mut(..msg_without_tsig.len())
        .ok_or(TsigError::Encode(EncodeError::BufferTooSmall {
            required: msg_without_tsig.len(),
            available,
        }))?;
    prefix_dst.copy_from_slice(msg_without_tsig);

    let tsig_rr = ResourceRecord::new(
        key.name.clone(),
        RecordClass::ANY,
        Ttl::ZERO,
        RData::TSIG(Tsig {
            algorithm_name: algo_name,
            time_signed: now_epoch_secs,
            fudge,
            mac: mac.clone().into_boxed_slice(),
            original_id,
            error: 0,
            other: Box::from(&[][..]),
        }),
    );

    let tail = out_buf
        .get_mut(msg_without_tsig.len()..)
        .ok_or(TsigError::Encode(EncodeError::BufferTooSmall {
            required: msg_without_tsig.len().saturating_add(1),
            available,
        }))?;
    let mut writer = WireWriter::new(tail, ResourceLimits::DEFAULT);
    tsig_rr.encode_uncompressed(&mut writer)?;
    let total_len = msg_without_tsig
        .len()
        .checked_add(writer.position())
        .ok_or(TsigError::Encode(EncodeError::RDataTooLong {
            len: usize::MAX,
        }))?;
    if total_len > usize::from(u16::MAX) {
        return Err(TsigError::Encode(EncodeError::BufferTooSmall {
            required: total_len,
            available: usize::from(u16::MAX),
        }));
    }

    let [ar_hi, ar_lo] = new_arcount.to_be_bytes();
    if let Some(slot) = out_buf.get_mut(10) {
        *slot = ar_hi;
    }
    if let Some(slot) = out_buf.get_mut(11) {
        *slot = ar_lo;
    }

    Ok((total_len, mac))
}

/// Default maximum accepted RFC 8945 TSIG clock-skew fudge window in seconds.
pub const DEFAULT_MAX_TSIG_FUDGE: u16 = 300;

/// Verifies a TSIG-signed DNS wire message per RFC 8945 sections 3.4.3 and 5.2, capping the
/// accepted clock-skew fudge window at [`DEFAULT_MAX_TSIG_FUDGE`].
///
/// Checks `BADKEY` and `BADTRUNC`, performs constant-time MAC verification (`BADSIG`) **before**
/// checking the caller-supplied clock window (`BADTIME`), and never reads system time internally.
pub fn verify_message(
    msg_with_tsig: &[u8],
    key: &TsigKey,
    now_epoch_secs: u64,
    request_mac: Option<&[u8]>,
) -> Result<VerifiedTsig, TsigError> {
    verify_message_with_max_fudge(
        msg_with_tsig,
        key,
        now_epoch_secs,
        request_mac,
        DEFAULT_MAX_TSIG_FUDGE,
    )
}

/// Verifies a TSIG-signed DNS wire message while capping the effective fudge window at
/// `tsig.fudge().min(max_fudge)` so callers cannot widen the replay window via oversized fudge.
pub fn verify_message_with_max_fudge(
    msg_with_tsig: &[u8],
    key: &TsigKey,
    now_epoch_secs: u64,
    request_mac: Option<&[u8]>,
    max_fudge: u16,
) -> Result<VerifiedTsig, TsigError> {
    if msg_with_tsig.len() < HEADER_LEN {
        return Err(TsigError::Protocol(DecodeError::UnexpectedEof));
    }
    let header = Header::decode_bytes(msg_with_tsig, ResourceLimits::DEFAULT)?;
    if header.arcount == 0 {
        return Err(TsigError::InvalidTsigRecord(
            "message has no additional records for TSIG",
        ));
    }
    let unsigned_arcount = header
        .arcount
        .checked_sub(1)
        .ok_or(TsigError::InvalidTsigRecord("ARCOUNT underflow"))?;

    let mut cursor = WireCursor::with_offset(msg_with_tsig, HEADER_LEN, ResourceLimits::DEFAULT)?;
    for _ in 0..header.qdcount {
        let _ = QuestionRef::decode(&mut cursor)?;
    }
    let skip_rrs = usize::from(header.ancount)
        .checked_add(usize::from(header.nscount))
        .and_then(|v| v.checked_add(usize::from(unsigned_arcount)))
        .ok_or(TsigError::InvalidTsigRecord("record count overflow"))?;
    for _ in 0..skip_rrs {
        // RFC 2136 UPDATE packets may carry zero-length RDATA for CLASS=ANY/NONE prerequisites
        // and deletions; skip the bounded wire record without rejecting empty RDATA payloads.
        let _ = cursor.read_name()?;
        let _ = cursor.read_u16_be()?;
        let _ = cursor.read_u16_be()?;
        let _ = cursor.read_u32_be()?;
        let rdlen = usize::from(cursor.read_u16_be()?);
        cursor.skip(rdlen)?;
    }

    let tsig_start = cursor.position();
    let last_record = ParsedRecord::decode(&mut cursor)?;
    if cursor.remaining() != 0 {
        return Err(TsigError::InvalidTsigRecord(
            "trailing bytes follow final TSIG record",
        ));
    }

    let ParsedRecord::Standard(rr) = last_record else {
        return Err(TsigError::InvalidTsigRecord(
            "final additional record is OPT, not TSIG",
        ));
    };
    if rr.rtype() != RecordType::TSIG {
        return Err(TsigError::InvalidTsigRecord(
            "final additional record is not TSIG",
        ));
    }
    if rr.rclass() != RecordClass::ANY {
        return Err(TsigError::InvalidTsigRecord("TSIG class must be ANY"));
    }
    if rr.ttl_raw() != 0 {
        return Err(TsigError::InvalidTsigRecord("TSIG TTL must be zero"));
    }
    let RDataRef::TSIG(tsig) = rr.rdata() else {
        return Err(TsigError::InvalidTsigRecord("TSIG RDATA mismatch"));
    };

    if rr.name() != key.name {
        return Err(TsigError::BadKey);
    }
    let parsed_algo = TsigAlgorithm::from_name(&tsig.algorithm_name().to_owned_name())
        .map_err(|_| TsigError::BadKey)?;
    if parsed_algo != key.algorithm {
        return Err(TsigError::BadKey);
    }

    let received_mac = tsig.mac();
    let min_len = key.algorithm.min_trunc_len();
    let max_len = key.algorithm.mac_len();
    if received_mac.len() < min_len || received_mac.len() > max_len {
        return Err(TsigError::BadTrunc);
    }

    let expected_full = compute_tsig_mac(
        key,
        request_mac,
        tsig.original_id(),
        msg_with_tsig
            .get(2..10)
            .ok_or(TsigError::Protocol(DecodeError::UnexpectedEof))?,
        unsigned_arcount,
        msg_with_tsig
            .get(HEADER_LEN..tsig_start)
            .ok_or(TsigError::Protocol(DecodeError::UnexpectedEof))?,
        &tsig.algorithm_name().to_owned_name(),
        tsig.time_signed(),
        tsig.fudge(),
        tsig.error(),
        tsig.other(),
    )?;
    let expected_slice = expected_full
        .get(..received_mac.len())
        .ok_or(TsigError::BadTrunc)?;

    // RFC 8945 §5.2: verify MAC in constant time BEFORE checking timestamp window.
    if !bool::from(expected_slice.ct_eq(received_mac)) {
        return Err(TsigError::BadSig);
    }

    let effective_fudge = tsig.fudge().min(max_fudge);
    if now_epoch_secs.abs_diff(tsig.time_signed()) > u64::from(effective_fudge) {
        return Err(TsigError::BadTime);
    }

    Ok(VerifiedTsig {
        unsigned_message_len: tsig_start,
        mac: received_mac.to_vec(),
        time_signed: tsig.time_signed(),
        fudge: tsig.fudge(),
        original_id: tsig.original_id(),
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_tsig_mac(
    key: &TsigKey,
    request_mac: Option<&[u8]>,
    original_id: u16,
    header_mid: &[u8],
    unsigned_arcount: u16,
    body: &[u8],
    algorithm_name: &Name,
    time_signed: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
) -> Result<Vec<u8>, TsigError> {
    let req_mac_len_bytes: [u8; 2];
    let (req_len_slice, req_mac_slice): (&[u8], &[u8]) = match request_mac {
        Some(mac) => {
            let len_u16 = u16::try_from(mac.len())
                .map_err(|_| TsigError::InvalidTsigRecord("request MAC exceeds u16 length"))?;
            req_mac_len_bytes = len_u16.to_be_bytes();
            (&req_mac_len_bytes, mac)
        }
        None => (&[], &[]),
    };

    let id_bytes = original_id.to_be_bytes();
    let ar_bytes = unsigned_arcount.to_be_bytes();
    let key_canon = canonical_lowercase_wire(&key.name);
    let class_bytes = RecordClass::ANY.to_u16().to_be_bytes();
    let ttl_bytes = 0u32.to_be_bytes();
    let algo_canon = canonical_lowercase_wire(algorithm_name);
    let [_, _, t0, t1, t2, t3, t4, t5] = time_signed.to_be_bytes();
    let time_bytes = [t0, t1, t2, t3, t4, t5];
    let fudge_bytes = fudge.to_be_bytes();
    let error_bytes = error.to_be_bytes();
    let other_len = u16::try_from(other.len())
        .map_err(|_| TsigError::InvalidTsigRecord("other data exceeds u16 length"))?;
    let other_len_bytes = other_len.to_be_bytes();

    key.compute_raw_mac(&[
        req_len_slice,
        req_mac_slice,
        &id_bytes,
        header_mid,
        &ar_bytes,
        body,
        &key_canon,
        &class_bytes,
        &ttl_bytes,
        &algo_canon,
        &time_bytes,
        &fudge_bytes,
        &error_bytes,
        &other_len_bytes,
        other,
    ])
}

fn canonical_lowercase_wire(name: &Name) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.wire_len());
    for label in name.as_name_ref().labels() {
        let raw = label.as_bytes();
        out.push(raw.len() as u8);
        for &b in raw {
            out.push(b.to_ascii_lowercase());
        }
    }
    out.push(0);
    out
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Result<u16, TsigError> {
    let b0 = bytes
        .get(offset)
        .copied()
        .ok_or(TsigError::Protocol(DecodeError::UnexpectedEof))?;
    let b1 = bytes
        .get(
            offset
                .checked_add(1)
                .ok_or(TsigError::Protocol(DecodeError::UnexpectedEof))?,
        )
        .copied()
        .ok_or(TsigError::Protocol(DecodeError::UnexpectedEof))?;
    Ok(u16::from_be_bytes([b0, b1]))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use dnsr_proto::{HeaderFlags, MessageBuilder, Question};

    use super::*;

    fn build_query(id: u16, qname: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            id,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation(qname).unwrap(),
            RecordType::AXFR,
            RecordClass::IN,
        ))
        .unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn make_key(algo: TsigAlgorithm) -> TsigKey {
        TsigKey::new(
            Name::from_presentation("Transfer.Example.MY.").unwrap(),
            algo,
            b"super-secret-shared-key".to_vec(),
        )
        .unwrap()
    }

    #[test]
    fn debug_redacts_secret_and_empty_secret_rejected() {
        let key = make_key(TsigAlgorithm::HmacSha256);
        let dbg = format!("{key:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-shared-key"));
        assert!(matches!(
            TsigKey::new(
                Name::from_presentation("k.example.").unwrap(),
                TsigAlgorithm::HmacSha256,
                Vec::new()
            ),
            Err(TsigError::EmptySecret)
        ));
    }

    #[test]
    fn sign_and_verify_round_trip_all_algorithms_and_chaining() {
        let q = build_query(0xABCD, "example.my.");
        let mut signed = [0u8; 1024];
        let now = 1_700_000_000u64;

        for algo in [
            TsigAlgorithm::HmacSha256,
            TsigAlgorithm::HmacSha384,
            TsigAlgorithm::HmacSha512,
        ] {
            let key = make_key(algo);
            let (len, req_mac) = sign_message(&q, &key, now, 300, None, &mut signed).unwrap();
            assert_eq!(req_mac.len(), algo.mac_len());

            // Case-insensitive lookup key verifies cleanly.
            let lower_key = TsigKey::new(
                Name::from_presentation("transfer.example.my.").unwrap(),
                algo,
                b"super-secret-shared-key".to_vec(),
            )
            .unwrap();
            let verified = verify_message(&signed[..len], &lower_key, now + 100, None).unwrap();
            assert_eq!(verified.unsigned_message_len, q.len());
            assert_eq!(verified.mac, req_mac);
            assert_eq!(verified.original_id, 0xABCD);

            // Rewritten wire header ID still verifies against original_id.
            let mut forwarded = signed[..len].to_vec();
            forwarded[0] = 0x12;
            forwarded[1] = 0x34;
            let vf = verify_message(&forwarded, &lower_key, now, None).unwrap();
            assert_eq!(vf.original_id, 0xABCD);

            // Chained response verification.
            let mut resp_buf = [0u8; 1024];
            let (resp_len, _resp_mac) =
                sign_message(&q, &key, now + 1, 300, Some(&req_mac), &mut resp_buf).unwrap();
            assert!(verify_message(&resp_buf[..resp_len], &key, now + 1, Some(&req_mac)).is_ok());
            assert!(matches!(
                verify_message(&resp_buf[..resp_len], &key, now + 1, Some(&[0u8; 4])),
                Err(TsigError::BadSig)
            ));
        }
    }

    #[test]
    fn badkey_badsig_badtime_and_truncation_checks() {
        let q = build_query(0x5555, "example.my.");
        let key = make_key(TsigAlgorithm::HmacSha256);
        let now = 1_700_000_000u64;
        let mut signed = [0u8; 1024];
        let (len, full_mac) = sign_message(&q, &key, now, 300, None, &mut signed).unwrap();

        // Wrong key name -> BadKey (17).
        let wrong_name = TsigKey::new(
            Name::from_presentation("other.example.my.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"super-secret-shared-key".to_vec(),
        )
        .unwrap();
        let err = verify_message(&signed[..len], &wrong_name, now, None).unwrap_err();
        assert!(matches!(err, TsigError::BadKey));
        assert_eq!(err.rfc_error_code(), Some(17));

        // Wrong algorithm -> BadKey (17).
        let wrong_algo = make_key(TsigAlgorithm::HmacSha512);
        assert!(matches!(
            verify_message(&signed[..len], &wrong_algo, now, None),
            Err(TsigError::BadKey)
        ));

        // Valid MAC outside fudge window -> BadTime (18).
        let err_time = verify_message(&signed[..len], &key, now + 301, None).unwrap_err();
        assert!(matches!(err_time, TsigError::BadTime));
        assert_eq!(err_time.rfc_error_code(), Some(18));
        assert!(matches!(
            verify_message(&signed[..len], &key, now - 301, None),
            Err(TsigError::BadTime)
        ));

        // Tampered payload with expired timestamp MUST return BadSig (16), never BadTime.
        let mut tampered = signed[..len].to_vec();
        tampered[13] ^= 0xFF;
        let err_sig = verify_message(&tampered, &key, now + 9999, None).unwrap_err();
        assert!(matches!(err_sig, TsigError::BadSig));
        assert_eq!(err_sig.rfc_error_code(), Some(16));

        // Helper to re-encode message with an arbitrary MAC length.
        let build_with_mac = |mac_bytes: &[u8]| -> Vec<u8> {
            let mut out = vec![0u8; 1024];
            out[..q.len()].copy_from_slice(&q);
            let rr = ResourceRecord::new(
                key.name().clone(),
                RecordClass::ANY,
                Ttl::ZERO,
                RData::TSIG(Tsig {
                    algorithm_name: TsigAlgorithm::HmacSha256.as_wire_name(),
                    time_signed: now,
                    fudge: 300,
                    mac: Box::from(mac_bytes),
                    original_id: 0x5555,
                    error: 0,
                    other: Box::from(&[][..]),
                }),
            );
            let mut w = WireWriter::new(&mut out[q.len()..], ResourceLimits::DEFAULT);
            rr.encode_uncompressed(&mut w).unwrap();
            let total = q.len() + w.position();
            let new_ar = (u16::from_be_bytes([q[10], q[11]]) + 1).to_be_bytes();
            out[10] = new_ar[0];
            out[11] = new_ar[1];
            out.truncate(total);
            out
        };

        // Valid 16-byte SHA-256 truncation succeeds.
        let trunc_ok = build_with_mac(&full_mac[..16]);
        assert!(verify_message(&trunc_ok, &key, now, None).is_ok());

        // Over-truncated 15-byte SHA-256 MAC -> BadTrunc (22).
        let trunc_bad = build_with_mac(&full_mac[..15]);
        let err_trunc = verify_message(&trunc_bad, &key, now, None).unwrap_err();
        assert!(matches!(err_trunc, TsigError::BadTrunc));
        assert_eq!(err_trunc.rfc_error_code(), Some(22));
    }
}
