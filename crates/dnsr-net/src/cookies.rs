//! RFC 7873 / RFC 9018 interoperable DNS Cookies using SipHash-2-4 with secret rotation,
//! timestamp window validation, and constant-time verification.

use std::hash::Hasher;
use std::io;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use dnsr_proto::{EdnsOptionCode, EdnsOptionRef, MessageView, ResourceLimits};
use siphasher::sip::SipHasher24;
use zeroize::Zeroizing;

/// RFC 9018 section 4 cookie format version (`1`).
pub const COOKIE_VERSION: u8 = 1;

/// Length of an RFC 7873 client cookie in bytes.
pub const CLIENT_COOKIE_LEN: usize = 8;

/// Length of an RFC 9018 interoperable server cookie (`ver:1 + reserved:3 + ts:4 + hash:8`).
pub const SERVER_COOKIE_LEN: usize = 16;

/// Combined length of `[client_cookie(8) || server_cookie(16)]`.
pub const COOKIE_OPTION_LEN: usize = CLIENT_COOKIE_LEN + SERVER_COOKIE_LEN;

/// Maximum permitted age for a verified RFC 9018 server cookie (seconds).
pub const MAX_COOKIE_AGE_SECS: i32 = 3600;

/// Maximum permitted future clock skew for a verified RFC 9018 server cookie (seconds).
pub const MAX_COOKIE_FUTURE_SECS: i32 = 300;

/// Wire size of an appended EDNS Cookie option (`code:2 + len:2 + data:24`).
#[cfg(test)]
const COOKIE_WIRE_TLV_LEN: usize = 4 + COOKIE_OPTION_LEN;

/// Policy options governing RFC 7873 / RFC 9018 DNS Cookie enforcement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CookieConfig {
    /// When `true`, callers can reject queries carrying an invalid/stale server cookie with
    /// RFC 7873 `BADCOOKIE` (`RCODE 23`).
    pub require_valid_cookie: bool,
}

/// Classification of an incoming DNS query's EDNS Cookie option (RFC 7873 / RFC 9018).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieVerifyOutcome {
    /// Query carried no EDNS Cookie option.
    Missing,
    /// Query carried a valid client + server cookie matching current or previous secret.
    Valid,
    /// Query carried a client cookie only (initial handshake) without a server cookie.
    ClientOnly([u8; 8]),
    /// Query carried an invalid, expired, or mismatched server cookie (`BADCOOKIE`, RCODE 23).
    BadCookie,
}

#[derive(Clone)]
struct CookieSecrets {
    current: Zeroizing<[u8; 16]>,
    previous: Option<Zeroizing<[u8; 16]>>,
}

impl std::fmt::Debug for CookieSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CookieSecrets")
            .field("current", &"[REDACTED]")
            .field("previous", &self.previous.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn current_epoch_secs_u32() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    u32::try_from(secs & u64::from(u32::MAX)).unwrap_or(0)
}

/// Thread-safe RFC 7873 / RFC 9018 cookie generator and verifier supporting zero-downtime secret
/// rotation and bounded timestamp verification.
#[derive(Debug)]
pub struct CookieEngine {
    secrets: Mutex<CookieSecrets>,
}

impl CookieEngine {
    /// Creates a `CookieEngine` initialized with a 16-byte SipHash-2-4 server secret.
    #[must_use]
    pub fn new(secret: [u8; 16]) -> Self {
        Self {
            secrets: Mutex::new(CookieSecrets {
                current: Zeroizing::new(secret),
                previous: None,
            }),
        }
    }

    /// Creates a `CookieEngine` with a cryptographically random 16-byte server secret.
    pub fn generate() -> io::Result<Self> {
        let mut secret = Zeroizing::new([0u8; 16]);
        getrandom::fill(&mut *secret).map_err(|err| io::Error::other(err.to_string()))?;
        Ok(Self {
            secrets: Mutex::new(CookieSecrets {
                current: secret,
                previous: None,
            }),
        })
    }

    /// Rotates the active secret, keeping the prior secret valid during the rollover window.
    pub fn rotate_secret(&self, new_secret: [u8; 16]) {
        let mut guard = self.secrets.lock().unwrap_or_else(|err| err.into_inner());
        let old = std::mem::replace(&mut guard.current, Zeroizing::new(new_secret));
        guard.previous = Some(old);
    }

    /// Computes the 16-byte RFC 9018 server cookie for `(client_ip, client_cookie)` at
    /// `now_epoch_secs` (Unix epoch seconds mod `2^32`).
    #[must_use]
    pub fn compute_server_cookie_at(
        &self,
        client_ip: IpAddr,
        client_cookie: [u8; 8],
        now_epoch_secs: u32,
    ) -> [u8; 16] {
        let guard = self.secrets.lock().unwrap_or_else(|err| err.into_inner());
        siphash_server_cookie(&guard.current, client_ip, client_cookie, now_epoch_secs)
    }

    /// Computes the 16-byte RFC 9018 server cookie using the current wall-clock timestamp.
    #[must_use]
    pub fn compute_server_cookie(&self, client_ip: IpAddr, client_cookie: [u8; 8]) -> [u8; 16] {
        self.compute_server_cookie_at(client_ip, client_cookie, current_epoch_secs_u32())
    }

    /// Verifies an RFC 9018 `server_cookie` in constant time against current and previous secrets
    /// and enforces the `[-3600s, +300s]` timestamp window relative to `now_epoch_secs`.
    #[must_use]
    pub fn verify_cookie_at(
        &self,
        client_ip: IpAddr,
        client_cookie: [u8; 8],
        server_cookie: &[u8],
        now_epoch_secs: u32,
    ) -> bool {
        if server_cookie.len() != SERVER_COOKIE_LEN {
            return false;
        }
        if server_cookie.first().copied() != Some(COOKIE_VERSION) {
            return false;
        }
        if server_cookie.get(1..4) != Some(&[0u8, 0, 0][..]) {
            return false;
        }
        let Some(ts_bytes) = server_cookie
            .get(4..8)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
        else {
            return false;
        };
        let ts = u32::from_be_bytes(ts_bytes);
        // RFC 1982 signed delta in seconds (`now - ts`).
        #[allow(clippy::cast_possible_wrap)]
        let age_secs = now_epoch_secs.wrapping_sub(ts) as i32;
        if !(-MAX_COOKIE_FUTURE_SECS..=MAX_COOKIE_AGE_SECS).contains(&age_secs) {
            return false;
        }
        let Some(candidate_mac) = server_cookie.get(8..16) else {
            return false;
        };
        let secrets = self
            .secrets
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let expected_curr = siphash_server_cookie(&secrets.current, client_ip, client_cookie, ts);
        let match_curr = ct_eq_8(expected_curr.get(8..16).unwrap_or(&[]), candidate_mac);
        let match_prev = match secrets.previous {
            Some(ref prev) => {
                let expected_prev = siphash_server_cookie(prev, client_ip, client_cookie, ts);
                ct_eq_8(expected_prev.get(8..16).unwrap_or(&[]), candidate_mac)
            }
            None => false,
        };
        match_curr || match_prev
    }

    /// Inspects and verifies any EDNS Cookie option in `query_wire` under `cfg`.
    #[must_use]
    pub fn verify_query_cookie(
        &self,
        client_ip: IpAddr,
        query_wire: &[u8],
        cfg: CookieConfig,
    ) -> CookieVerifyOutcome {
        let Ok(view) = MessageView::parse(query_wire, ResourceLimits::DEFAULT) else {
            return CookieVerifyOutcome::Missing;
        };
        let Some(opt) = view.edns() else {
            return CookieVerifyOutcome::Missing;
        };
        for o in opt.options() {
            if let EdnsOptionRef::Cookie(raw) = o {
                let Some(cc_bytes) = raw.get(..CLIENT_COOKIE_LEN) else {
                    return CookieVerifyOutcome::BadCookie;
                };
                let Ok(cc) = <[u8; 8]>::try_from(cc_bytes) else {
                    return CookieVerifyOutcome::BadCookie;
                };
                let sc = raw.get(CLIENT_COOKIE_LEN..).unwrap_or(&[]);
                if sc.is_empty() {
                    return if cfg.require_valid_cookie {
                        CookieVerifyOutcome::BadCookie
                    } else {
                        CookieVerifyOutcome::ClientOnly(cc)
                    };
                }
                return if self.verify_cookie(client_ip, cc, sc) {
                    CookieVerifyOutcome::Valid
                } else {
                    CookieVerifyOutcome::BadCookie
                };
            }
        }
        CookieVerifyOutcome::Missing
    }

    /// Verifies an RFC 9018 `server_cookie` using the current wall-clock timestamp.
    #[must_use]
    pub fn verify_cookie(
        &self,
        client_ip: IpAddr,
        client_cookie: [u8; 8],
        server_cookie: &[u8],
    ) -> bool {
        self.verify_cookie_at(
            client_ip,
            client_cookie,
            server_cookie,
            current_epoch_secs_u32(),
        )
    }

    /// Produces the 24-byte EDNS option code `10` payload `[client_cookie || server_cookie]`
    /// at `now_epoch_secs`.
    #[must_use]
    pub fn make_cookie_option_at(
        &self,
        client_ip: IpAddr,
        client_cookie: [u8; 8],
        now_epoch_secs: u32,
    ) -> [u8; 24] {
        let server_cookie = self.compute_server_cookie_at(client_ip, client_cookie, now_epoch_secs);
        let mut out = [0u8; COOKIE_OPTION_LEN];
        if let Some(dst_c) = out.get_mut(..CLIENT_COOKIE_LEN) {
            dst_c.copy_from_slice(&client_cookie);
        }
        if let Some(dst_s) = out.get_mut(CLIENT_COOKIE_LEN..) {
            dst_s.copy_from_slice(&server_cookie);
        }
        out
    }

    /// Produces the 24-byte EDNS option code `10` payload using the current wall-clock timestamp.
    #[must_use]
    pub fn make_cookie_option(&self, client_ip: IpAddr, client_cookie: [u8; 8]) -> [u8; 24] {
        self.make_cookie_option_at(client_ip, client_cookie, current_epoch_secs_u32())
    }
}

/// Echoes an RFC 7873 server cookie into an encoded DNS response's trailing `OPT` record when
/// the client query carried a valid EDNS Cookie option (code `10`).
///
/// Returns the updated response length (unchanged if the client sent no cookie, the response has
/// no trailing `OPT` record, already carries a cookie option, or lacks capacity).
#[must_use]
pub fn apply_cookie_echo(
    engine: &CookieEngine,
    client_ip: IpAddr,
    query_wire: &[u8],
    resp_buf: &mut [u8],
    resp_len: usize,
    max_cap: usize,
) -> usize {
    let Some((client_cookie, client_udp_size)) = extract_client_cookie_and_budget(query_wire)
    else {
        return resp_len;
    };
    let effective_cap = usize::from(client_udp_size.max(512))
        .min(max_cap)
        .min(resp_buf.len());
    let cookie_payload = engine.make_cookie_option(client_ip, client_cookie);
    append_edns_option_to_response(
        EdnsOptionCode::COOKIE,
        &cookie_payload,
        resp_buf,
        resp_len,
        effective_cap,
    )
}

pub(crate) fn append_edns_option_to_response(
    code: EdnsOptionCode,
    payload: &[u8],
    resp_buf: &mut [u8],
    resp_len: usize,
    effective_cap: usize,
) -> usize {
    let Some(tlv_len) = 4usize.checked_add(payload.len()) else {
        return resp_len;
    };
    let Some(new_len) = resp_len.checked_add(tlv_len) else {
        return resp_len;
    };
    if new_len > effective_cap.min(resp_buf.len()) {
        return resp_len;
    }

    // Only patch when the trailing additional record is an OPT pseudo-record (owner 0x00,
    // type 41) and does not already contain the same option code.
    let Some(opt_info) = find_trailing_opt(resp_buf.get(..resp_len).unwrap_or(&[]), code) else {
        return resp_len;
    };
    if opt_info.has_option {
        return resp_len;
    }
    let Ok(tlv_u16) = u16::try_from(tlv_len) else {
        return resp_len;
    };
    let Ok(payload_u16) = u16::try_from(payload.len()) else {
        return resp_len;
    };
    let Some(new_rdlen) = opt_info.rdlen.checked_add(tlv_u16) else {
        return resp_len;
    };
    let rdlen_pos = opt_info.rdlen_offset;
    if let Some(rdlen_slot) = resp_buf.get_mut(rdlen_pos..rdlen_pos.saturating_add(2)) {
        rdlen_slot.copy_from_slice(&new_rdlen.to_be_bytes());
    } else {
        return resp_len;
    }
    let Some(dst) = resp_buf.get_mut(resp_len..new_len) else {
        return resp_len;
    };
    if let Some(code_slot) = dst.get_mut(..2) {
        code_slot.copy_from_slice(&code.to_u16().to_be_bytes());
    }
    if let Some(len_slot) = dst.get_mut(2..4) {
        len_slot.copy_from_slice(&payload_u16.to_be_bytes());
    }
    if let Some(data_slot) = dst.get_mut(4..) {
        data_slot.copy_from_slice(payload);
    }
    new_len
}

fn extract_client_cookie_and_budget(query_wire: &[u8]) -> Option<([u8; 8], u16)> {
    let view = MessageView::parse(query_wire, ResourceLimits::DEFAULT).ok()?;
    let opt = view.edns()?;
    let udp_size = opt.udp_payload_size();
    for entry in opt.options() {
        if let EdnsOptionRef::Cookie(raw) = entry
            && (raw.len() == CLIENT_COOKIE_LEN || (16..=40).contains(&raw.len()))
            && let Some(slice) = raw.get(..CLIENT_COOKIE_LEN)
            && let Ok(cc) = <[u8; 8]>::try_from(slice)
        {
            return Some((cc, udp_size));
        }
    }
    None
}

struct TrailingOptInfo {
    rdlen_offset: usize,
    rdlen: u16,
    has_option: bool,
}

fn find_trailing_opt(resp_wire: &[u8], target: EdnsOptionCode) -> Option<TrailingOptInfo> {
    let view = MessageView::parse(resp_wire, ResourceLimits::DEFAULT).ok()?;
    let opt = view.edns()?;
    let has_option = opt.options().any(|o| o.code() == target);
    let rdata_len = opt.raw_rdata().len();
    let rdlen = u16::try_from(rdata_len).ok()?;
    // Trailing OPT ends at `resp_wire.len()`: `[0x00][type:2][class:2][ttl:4][rdlen:2][rdata:rdlen]`.
    let rdlen_offset = resp_wire.len().checked_sub(rdata_len)?.checked_sub(2)?;
    let opt_start = rdlen_offset.checked_sub(9)?;
    if resp_wire.get(opt_start).copied() != Some(0x00) {
        return None;
    }
    let rr_type_hi = resp_wire.get(opt_start.saturating_add(1)).copied()?;
    let rr_type_lo = resp_wire.get(opt_start.saturating_add(2)).copied()?;
    if u16::from_be_bytes([rr_type_hi, rr_type_lo]) != 41 {
        return None;
    }
    Some(TrailingOptInfo {
        rdlen_offset,
        rdlen,
        has_option,
    })
}

fn siphash_server_cookie(
    key: &[u8; 16],
    client_ip: IpAddr,
    client_cookie: [u8; 8],
    timestamp: u32,
) -> [u8; 16] {
    let ts_bytes = timestamp.to_be_bytes();
    // Input per RFC 9018 §4: client_cookie(8) || version(1) || reserved(3) || timestamp(4) || client_ip.
    let mut msg = [0u8; CLIENT_COOKIE_LEN + 8 + 16];
    if let Some(c) = msg.get_mut(..8) {
        c.copy_from_slice(&client_cookie);
    }
    if let Some(v) = msg.get_mut(8) {
        *v = COOKIE_VERSION;
    }
    if let Some(ts_slot) = msg.get_mut(12..16) {
        ts_slot.copy_from_slice(&ts_bytes);
    }
    let msg_len = match client_ip {
        IpAddr::V4(v4) => {
            if let Some(ip) = msg.get_mut(16..20) {
                ip.copy_from_slice(&v4.octets());
            }
            20
        }
        IpAddr::V6(v6) => {
            if let Some(ip) = msg.get_mut(16..32) {
                ip.copy_from_slice(&v6.octets());
            }
            32
        }
    };
    let slice = msg.get(..msg_len).unwrap_or(&[]);
    let hash = siphash_2_4(key, slice).to_le_bytes();

    let mut out = [0u8; SERVER_COOKIE_LEN];
    if let Some(v) = out.get_mut(0) {
        *v = COOKIE_VERSION;
    }
    if let Some(ts_slot) = out.get_mut(4..8) {
        ts_slot.copy_from_slice(&ts_bytes);
    }
    if let Some(mac_slot) = out.get_mut(8..16) {
        mac_slot.copy_from_slice(&hash);
    }
    out
}

fn ct_eq_8(expected: &[u8], candidate: &[u8]) -> bool {
    if expected.len() != 8 || candidate.len() != 8 {
        return false;
    }
    let mut diff: u8 = 0;
    for (a, b) in expected.iter().zip(candidate.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Audited SipHash-2-4 PRF via `siphasher` (RFC 7873 Appendix A.1 / RFC 9018 §4).
fn siphash_2_4(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = read_u64_le(key, 0);
    let k1 = read_u64_le(key, 8);
    let mut hasher = SipHasher24::new_with_keys(k0, k1);
    hasher.write(data);
    hasher.finish()
}

fn read_u64_le(src: &[u8], offset: usize) -> u64 {
    let mut b = [0u8; 8];
    if let Some(slice) = src.get(offset..offset.saturating_add(8)) {
        b.copy_from_slice(slice);
    }
    u64::from_le_bytes(b)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use dnsr_proto::{
        EdnsOption, HeaderFlags, MessageBuilder, Name, OptRecord, Question, RecordClass,
        RecordType, ResponseCode, WireWriter,
    };

    use super::*;

    #[test]
    fn siphash_2_4_matches_reference_test_vector() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let msg: [u8; 15] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e,
        ];
        assert_eq!(siphash_2_4(&key, &msg), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn cookie_generation_rotation_ip_binding_and_rejection() {
        let secret1 = [0x11u8; 16];
        let secret2 = [0x22u8; 16];
        let secret3 = [0x33u8; 16];
        let engine = CookieEngine::new(secret1);

        let ip_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let ip_other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let cc = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];

        let now = 1_700_000_000u32;
        let sc1 = engine.compute_server_cookie_at(ip_v4, cc, now);
        assert_eq!(sc1.len(), 16);
        assert_eq!(sc1[0], COOKIE_VERSION);
        assert_eq!(&sc1[1..4], &[0, 0, 0]);
        assert_eq!(&sc1[4..8], &now.to_be_bytes());
        assert!(engine.verify_cookie_at(ip_v4, cc, &sc1, now));
        assert!(engine.verify_cookie_at(ip_v4, cc, &sc1, now + 3600));
        assert!(!engine.verify_cookie_at(ip_v4, cc, &sc1, now + 3601));
        assert!(engine.verify_cookie_at(ip_v4, cc, &sc1, now - 300));
        assert!(!engine.verify_cookie_at(ip_v4, cc, &sc1, now - 301));
        assert!(!engine.verify_cookie_at(ip_other, cc, &sc1, now));
        assert!(!engine.verify_cookie_at(ip_v6, cc, &sc1, now));
        assert!(!engine.verify_cookie_at(ip_v4, cc, &[0u8; 8], now));
        let mut tampered = sc1;
        tampered[15] ^= 0x01;
        assert!(!engine.verify_cookie_at(ip_v4, cc, &tampered, now));

        let opt24 = engine.make_cookie_option_at(ip_v4, cc, now);
        assert_eq!(opt24.get(..8), Some(cc.as_slice()));
        assert_eq!(opt24.get(8..), Some(sc1.as_slice()));

        // Rotation keeps previous secret valid, drops older secret after second rotation.
        engine.rotate_secret(secret2);
        let sc2 = engine.compute_server_cookie_at(ip_v4, cc, now);
        assert_ne!(sc1, sc2);
        assert!(engine.verify_cookie_at(ip_v4, cc, &sc1, now));
        assert!(engine.verify_cookie_at(ip_v4, cc, &sc2, now));

        engine.rotate_secret(secret3);
        assert!(!engine.verify_cookie_at(ip_v4, cc, &sc1, now));
        assert!(engine.verify_cookie_at(ip_v4, cc, &sc2, now));
    }

    #[test]
    fn apply_cookie_echo_patches_response_opt_only_when_client_sent_cookie() {
        let engine = CookieEngine::new([0x42u8; 16]);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5));
        let cc = [1, 2, 3, 4, 5, 6, 7, 8];
        let qname = Name::from_presentation("example.org.").unwrap();

        let mut qbuf = [0u8; 512];
        let mut qb = MessageBuilder::new(
            WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
            0x1111,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        qb.push_question(&Question::new(
            qname.clone(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let mut qopt = OptRecord::new(1232);
        qopt.push_option(EdnsOption::Cookie(Box::from(&cc[..])));
        qb.set_edns(&qopt).unwrap();
        let qlen = qb.finish().unwrap();

        let mut rbuf = [0u8; 512];
        let mut rb = MessageBuilder::new(
            WireWriter::new(&mut rbuf, ResourceLimits::DEFAULT),
            0x1111,
            HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
            false,
        )
        .unwrap();
        rb.push_question(&Question::new(qname, RecordType::A, RecordClass::IN))
            .unwrap();
        rb.set_edns(&OptRecord::new(1232)).unwrap();
        let rlen = rb.finish().unwrap();

        let new_len = apply_cookie_echo(
            &engine,
            ip,
            qbuf.get(..qlen).unwrap_or(&[]),
            &mut rbuf,
            rlen,
            512,
        );
        assert_eq!(new_len, rlen + COOKIE_WIRE_TLV_LEN);

        let parsed =
            MessageView::parse(rbuf.get(..new_len).unwrap_or(&[]), ResourceLimits::DEFAULT)
                .unwrap();
        let edns = parsed.edns().unwrap();
        let mut found = false;
        for entry in edns.options() {
            if let EdnsOptionRef::Cookie(raw) = entry {
                assert_eq!(raw.len(), 24);
                assert!(engine.verify_cookie(ip, cc, raw.get(8..).unwrap_or(&[])));
                found = true;
            }
        }
        assert!(found);
    }

    #[test]
    fn apply_cookie_echo_respects_client_edns_budget_and_valid_cookie_lengths() {
        let engine = CookieEngine::new([0x55u8; 16]);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let cc = [9, 8, 7, 6, 5, 4, 3, 2];
        let qname = Name::from_presentation("budget.example.").unwrap();

        // Build query advertising minimum 512-byte UDP payload with valid 8-byte client cookie.
        let mut qbuf = [0u8; 512];
        let mut qb = MessageBuilder::new(
            WireWriter::new(&mut qbuf, ResourceLimits::DEFAULT),
            0x2222,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        qb.push_question(&Question::new(
            qname.clone(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let mut qopt = OptRecord::new(512);
        qopt.push_option(EdnsOption::Cookie(Box::from(&cc[..])));
        qb.set_edns(&qopt).unwrap();
        let qlen = qb.finish().unwrap();

        // Craft a 500-byte response ending in a valid empty OPT record (500 + 20 = 520 > 512).
        let mut rbuf = [0u8; 1024];
        let mut rb = MessageBuilder::new(
            WireWriter::new(&mut rbuf, ResourceLimits::DEFAULT),
            0x2222,
            HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
            false,
        )
        .unwrap();
        rb.push_question(&Question::new(
            qname.clone(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        rb.set_edns(&OptRecord::new(512)).unwrap();
        let rlen_base = rb.finish().unwrap();
        // Rebuild with an Unknown EDNS option padding the response to exactly 500 bytes.
        let pad_len = 500 - rlen_base;
        let pad_data = vec![0u8; pad_len - 4];
        let mut rb2 = MessageBuilder::new(
            WireWriter::new(&mut rbuf, ResourceLimits::DEFAULT),
            0x2222,
            HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
            false,
        )
        .unwrap();
        rb2.push_question(&Question::new(
            qname.clone(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let mut ropt = OptRecord::new(512);
        ropt.push_option(EdnsOption::Unknown {
            code: EdnsOptionCode::from_u16(65001),
            data: pad_data.into_boxed_slice(),
        });
        rb2.set_edns(&ropt).unwrap();
        let rlen_500 = rb2.finish().unwrap();
        assert_eq!(rlen_500, 500);
        assert!(rlen_base < 500);

        // Even though resp_buf is 1024 bytes, client advertised 512 -> skip appending cookie.
        let got = apply_cookie_echo(
            &engine,
            ip,
            qbuf.get(..qlen).unwrap_or(&[]),
            &mut rbuf,
            rlen_500,
            1024,
        );
        assert_eq!(got, 500);

        // Malformed cookie lengths (7, 12, 41) are rejected by extract_client_cookie_and_budget.
        for bad_len in [7usize, 12, 41] {
            let mut bad_q = [0u8; 512];
            let mut bb = MessageBuilder::new(
                WireWriter::new(&mut bad_q, ResourceLimits::DEFAULT),
                0x3333,
                HeaderFlags::query(true),
                false,
            )
            .unwrap();
            bb.push_question(&Question::new(
                qname.clone(),
                RecordType::A,
                RecordClass::IN,
            ))
            .unwrap();
            let mut bopt = OptRecord::new(1232);
            bopt.push_option(EdnsOption::Unknown {
                code: EdnsOptionCode::COOKIE,
                data: vec![0xaa; bad_len].into_boxed_slice(),
            });
            bb.set_edns(&bopt).unwrap();
            let blen = bb.finish().unwrap();
            assert!(extract_client_cookie_and_budget(bad_q.get(..blen).unwrap_or(&[])).is_none());
        }
    }
}
