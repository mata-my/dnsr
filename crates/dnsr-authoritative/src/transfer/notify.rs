//! RFC 1996 `NOTIFY` wire helpers and deterministic SOA refresh/retry/expire state machine.

use dnsr_proto::{
    DecodeError, EncodeError, HeaderFlags, MessageBuilder, MessageView, Name, OperationCode,
    Question, RecordClass, RecordType, ResourceLimits, ResponseCode, Serial, Soa, WireWriter,
};

/// Encodes an RFC 1996 `NOTIFY` query (`OPCODE = NOTIFY`, `AA = 1`, `QR = 0`, `QTYPE = SOA`).
pub fn build_notify(
    id: u16,
    zone_origin: &Name,
    class: RecordClass,
    out_buf: &mut [u8],
) -> Result<usize, EncodeError> {
    let mut flags = HeaderFlags::query(false);
    flags.set_opcode(OperationCode::NOTIFY);
    flags.set_authoritative(true);
    let writer = WireWriter::new(out_buf, ResourceLimits::DEFAULT);
    let mut builder = MessageBuilder::new(writer, id, flags, false)?;
    builder.push_question(&Question::new(zone_origin.clone(), RecordType::SOA, class))?;
    builder.finish()
}

/// Parses and validates an incoming RFC 1996 `NOTIFY` query, returning `(id, zone_origin, class)`.
pub fn parse_notify(
    wire: &[u8],
    limits: ResourceLimits,
) -> Result<(u16, Name, RecordClass), DecodeError> {
    let view = MessageView::parse(wire, limits)?;
    let header = view.header();
    if header.flags.is_response() {
        return Err(DecodeError::InvalidLabelTag { tag: 0 });
    }
    if header.flags.opcode() != OperationCode::NOTIFY {
        return Err(DecodeError::InvalidLabelTag {
            tag: header.flags.opcode().to_u8(),
        });
    }
    if header.qdcount != 1 {
        return Err(DecodeError::TrailingBytes {
            remaining: usize::from(header.qdcount),
        });
    }
    let Some(qref) = view.questions().next() else {
        return Err(DecodeError::UnexpectedEof);
    };
    if qref.qtype() != RecordType::SOA {
        return Err(DecodeError::InvalidRDataLength {
            rtype: qref.qtype(),
            expected: usize::from(RecordType::SOA.to_u16()),
            actual: usize::from(qref.qtype().to_u16()),
        });
    }
    Ok((header.id, qref.qname().to_owned_name(), qref.qclass()))
}

/// Encodes an RFC 1996 `NOTIFY` acknowledgement (`OPCODE = NOTIFY`, `AA = 1`, `QR = 1`, `NOERROR`).
pub fn build_notify_ack(
    query_view: &MessageView<'_>,
    out_buf: &mut [u8],
) -> Result<usize, EncodeError> {
    let header = query_view.header();
    let mut flags = HeaderFlags::response_from(header.flags, ResponseCode::NOERROR);
    flags.set_opcode(OperationCode::NOTIFY);
    flags.set_authoritative(true);
    flags.set_recursion_available(false);
    let writer = WireWriter::new(out_buf, ResourceLimits::DEFAULT);
    let mut builder = MessageBuilder::new(writer, header.id, flags, false)?;
    if header.qdcount == 1
        && let Some(qref) = query_view.questions().next()
    {
        builder.push_question(&qref.to_owned_question())?;
    }
    builder.finish()
}

/// Next action emitted by [`SecondaryState::next_action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecondaryAction {
    /// Zone is fresh; wait for next refresh timer or `NOTIFY`.
    Idle,
    /// Query primary `SOA` serial (and run IXFR/AXFR if newer).
    CheckSoa,
    /// Zone expired without a successful refresh within `SOA.expire`.
    Expired,
}

/// Pure, deterministic secondary SOA refresh/retry/expire state machine.
///
/// All timestamps are caller-supplied Unix epoch seconds (never reads wall-clock time internally).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecondaryState {
    current_serial: Option<Serial>,
    soa_refresh: u32,
    soa_retry: u32,
    soa_expire: u32,
    last_success_secs: Option<u64>,
    last_attempt_secs: Option<u64>,
    in_retry: bool,
    pending_notify: bool,
}

impl SecondaryState {
    /// Creates an uninitialized secondary state requesting an immediate initial SOA check.
    #[must_use]
    pub const fn new_uninitialized() -> Self {
        Self {
            current_serial: None,
            soa_refresh: 0,
            soa_retry: 0,
            soa_expire: 0,
            last_success_secs: None,
            last_attempt_secs: None,
            in_retry: false,
            pending_notify: false,
        }
    }

    /// Initializes secondary state from a loaded apex [`Soa`] at `now_epoch_secs`.
    #[must_use]
    pub const fn from_soa(soa: &Soa, now_epoch_secs: u64) -> Self {
        Self {
            current_serial: Some(soa.serial),
            soa_refresh: soa.refresh,
            soa_retry: soa.retry,
            soa_expire: soa.expire,
            last_success_secs: Some(now_epoch_secs),
            last_attempt_secs: Some(now_epoch_secs),
            in_retry: false,
            pending_notify: false,
        }
    }

    /// Records receipt of an RFC 1996 `NOTIFY`, scheduling an immediate [`SecondaryAction::CheckSoa`].
    pub const fn on_notify(&mut self) {
        self.pending_notify = true;
    }

    /// Records a successful refresh or transfer delivering `soa` at `now_epoch_secs`.
    pub const fn record_success(&mut self, soa: &Soa, now_epoch_secs: u64) {
        self.current_serial = Some(soa.serial);
        self.soa_refresh = soa.refresh;
        self.soa_retry = soa.retry;
        self.soa_expire = soa.expire;
        self.last_success_secs = Some(now_epoch_secs);
        self.last_attempt_secs = Some(now_epoch_secs);
        self.in_retry = false;
        self.pending_notify = false;
    }

    /// Records a failed SOA check or transfer attempt at `now_epoch_secs`, switching to `retry`.
    pub const fn record_failure(&mut self, now_epoch_secs: u64) {
        self.last_attempt_secs = Some(now_epoch_secs);
        self.in_retry = true;
        self.pending_notify = false;
    }

    /// Returns the currently loaded zone serial, if initialized.
    #[must_use]
    pub const fn current_serial(&self) -> Option<Serial> {
        self.current_serial
    }

    /// Determines the next lifecycle action at `now_epoch_secs`.
    #[must_use]
    pub const fn next_action(&self, now_epoch_secs: u64) -> SecondaryAction {
        if let Some(last_ok) = self.last_success_secs
            && self.soa_expire > 0
            && now_epoch_secs.saturating_sub(last_ok) >= (self.soa_expire as u64)
        {
            return SecondaryAction::Expired;
        }
        if self.pending_notify || self.last_success_secs.is_none() {
            return SecondaryAction::CheckSoa;
        }
        if self.in_retry {
            let last_try = match self.last_attempt_secs {
                Some(t) => t,
                None => 0,
            };
            if now_epoch_secs.saturating_sub(last_try) >= (self.soa_retry as u64) {
                return SecondaryAction::CheckSoa;
            }
        } else if let Some(last_ok) = self.last_success_secs
            && now_epoch_secs.saturating_sub(last_ok) >= (self.soa_refresh as u64)
        {
            return SecondaryAction::CheckSoa;
        }
        SecondaryAction::Idle
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn sample_soa(serial: u32) -> Soa {
        Soa {
            mname: Name::from_presentation("ns1.example.my.").unwrap(),
            rname: Name::from_presentation("hm.example.my.").unwrap(),
            serial: Serial::new(serial),
            refresh: 3_600,
            retry: 600,
            expire: 7_200,
            minimum: 300,
        }
    }

    #[test]
    fn notify_query_and_ack_round_trip() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let mut qbuf = [0u8; 256];
        let qlen = build_notify(0x9876, &origin, RecordClass::IN, &mut qbuf).unwrap();
        let (id, parsed_origin, class) =
            parse_notify(&qbuf[..qlen], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(id, 0x9876);
        assert_eq!(parsed_origin, origin);
        assert_eq!(class, RecordClass::IN);

        let view = MessageView::parse(&qbuf[..qlen], ResourceLimits::DEFAULT).unwrap();
        let mut abuf = [0u8; 256];
        let alen = build_notify_ack(&view, &mut abuf).unwrap();
        let ack = MessageView::parse(&abuf[..alen], ResourceLimits::DEFAULT).unwrap();
        assert!(ack.header().flags.is_response());
        assert!(ack.header().flags.is_authoritative());
        assert!(!ack.header().flags.recursion_available());
        assert_eq!(ack.header().flags.opcode(), OperationCode::NOTIFY);
        assert_eq!(ack.header().flags.rcode(), ResponseCode::NOERROR);
    }

    #[test]
    fn secondary_state_refresh_retry_expire_and_notify_transitions() {
        let mut state = SecondaryState::new_uninitialized();
        assert_eq!(state.current_serial(), None);
        assert_eq!(state.next_action(100), SecondaryAction::CheckSoa);

        let soa = sample_soa(10);
        state.record_success(&soa, 1_000);
        assert_eq!(state.current_serial(), Some(Serial::new(10)));
        assert_eq!(state.next_action(1_500), SecondaryAction::Idle);

        // NOTIFY schedules immediate CheckSoa.
        state.on_notify();
        assert_eq!(state.next_action(1_500), SecondaryAction::CheckSoa);

        // Failure switches to retry interval (600s).
        state.record_failure(1_500);
        assert_eq!(state.next_action(2_099), SecondaryAction::Idle);
        assert_eq!(state.next_action(2_100), SecondaryAction::CheckSoa);

        // Past expire window (1000 + 7200 = 8200) reports Expired.
        assert_eq!(state.next_action(8_200), SecondaryAction::Expired);

        // Refresh timer on fresh state (1000 + 3600 = 4600).
        let fresh = SecondaryState::from_soa(&soa, 1_000);
        assert_eq!(fresh.next_action(4_599), SecondaryAction::Idle);
        assert_eq!(fresh.next_action(4_600), SecondaryAction::CheckSoa);
    }
}
