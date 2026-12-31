//! RFC 1995 condensed IXFR encoder and stateful receiver with seamless AXFR fallback.

use std::cmp::Ordering;
use std::sync::Arc;

use dnsr_dnssec::{TsigKey, verify_message};
use dnsr_proto::{
    HEADER_LEN, Header, Name, OperationCode, ParsedRecord, QuestionRef, RData, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Serial, WireCursor,
};
use dnsr_zone::{RrsetChange, ZoneDocument, ZoneSnapshot};

use crate::transfer::axfr::{
    AxfrLimits, TsigTransferParams, encode_axfr_messages, pack_rr_stream_messages,
};
use crate::transfer::error::TransferError;
use crate::transfer::journal::ZoneJournal;

/// Transfer encoding strategy chosen by [`encode_ixfr_messages`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IxfrResponseKind {
    /// Client serial is already up to date (single-SOA response).
    UpToDate,
    /// Condensed RFC 1995 incremental delta sequence from [`ZoneJournal`].
    Incremental,
    /// Journal lacked contiguous history; fell back to full RFC 5936 AXFR.
    AxfrFallback,
}

/// Final outcome emitted once [`IxfrReceiver`] completes a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IxfrOutcome {
    /// Server confirmed the secondary is already current.
    UpToDate,
    /// Incremental deltas or fallback AXFR produced a candidate [`ZoneDocument`].
    Updated(ZoneDocument),
}

/// Progress outcome emitted by [`IxfrReceiver::push_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IxfrProgress {
    /// Additional TCP DNS messages are expected.
    InProgress,
    /// Transfer finished cleanly with [`IxfrOutcome`].
    Complete(IxfrOutcome),
}

/// Encodes an RFC 1995 IXFR response stream from `snapshot`, `journal`, and `client_serial`.
///
/// - If `client_serial >= current_serial` (RFC 1982), returns a single-SOA `UpToDate` message.
/// - If `journal` holds contiguous deltas from `client_serial`, returns a condensed IXFR stream.
/// - Otherwise falls back cleanly to full AXFR via [`encode_axfr_messages`].
pub fn encode_ixfr_messages(
    snapshot: &ZoneSnapshot,
    journal: &ZoneJournal,
    client_serial: Serial,
    query_id: u16,
    qclass: RecordClass,
    limits: &AxfrLimits,
    tsig: Option<TsigTransferParams<'_>>,
) -> Result<(IxfrResponseKind, Vec<Vec<u8>>), TransferError> {
    let soa_records = snapshot.soa().to_records();
    let Some(current_soa) = soa_records.first().cloned() else {
        return Err(TransferError::InvalidStream("snapshot is missing apex SOA"));
    };
    let Some(current_serial) = soa_serial(&current_soa) else {
        return Err(TransferError::InvalidStream("apex SOA RDATA invalid"));
    };
    let origin = snapshot.origin();

    if matches!(
        client_serial.rfc1982_cmp(current_serial),
        Some(Ordering::Equal | Ordering::Greater)
    ) {
        let msgs = pack_rr_stream_messages(
            origin,
            qclass,
            RecordType::IXFR,
            &[current_soa],
            query_id,
            limits,
            tsig,
        )?;
        return Ok((IxfrResponseKind::UpToDate, msgs));
    }

    let Some(deltas) = journal.deltas_since(client_serial) else {
        let msgs = encode_axfr_messages(snapshot, query_id, qclass, limits, tsig)?;
        return Ok((IxfrResponseKind::AxfrFallback, msgs));
    };

    let mut stream_rrs: Vec<ResourceRecord> = Vec::new();
    stream_rrs.push(current_soa.clone());

    for diff in deltas {
        let mut old_soa: Option<ResourceRecord> = None;
        let mut new_soa: Option<ResourceRecord> = None;
        let mut removed: Vec<ResourceRecord> = Vec::new();
        let mut added: Vec<ResourceRecord> = Vec::new();

        for change in diff.changes() {
            match change {
                RrsetChange::Removed(r) => {
                    removed.extend(r.to_records());
                }
                RrsetChange::Added(r) => {
                    added.extend(r.to_records());
                }
                RrsetChange::Modified { before, after } => {
                    if before.owner() == origin && before.rtype() == RecordType::SOA {
                        old_soa = before.to_records().into_iter().next();
                        new_soa = after.to_records().into_iter().next();
                    } else {
                        removed.extend(before.to_records());
                        added.extend(after.to_records());
                    }
                }
            }
        }

        let Some(old_s) = old_soa else {
            return Err(TransferError::InvalidStream(
                "journal diff missing prior apex SOA",
            ));
        };
        let Some(new_s) = new_soa else {
            return Err(TransferError::InvalidStream(
                "journal diff missing updated apex SOA",
            ));
        };

        stream_rrs.push(old_s);
        stream_rrs.extend(removed);
        stream_rrs.push(new_s);
        stream_rrs.extend(added);
    }

    stream_rrs.push(current_soa);

    let msgs = pack_rr_stream_messages(
        origin,
        qclass,
        RecordType::IXFR,
        &stream_rrs,
        query_id,
        limits,
        tsig,
    )?;
    Ok((IxfrResponseKind::Incremental, msgs))
}

#[derive(Debug)]
struct DeltaStep {
    old_soa: ResourceRecord,
    deletions: Vec<ResourceRecord>,
    new_soa: Option<ResourceRecord>,
    additions: Vec<ResourceRecord>,
}

#[derive(Debug)]
enum RxState {
    ExpectOpeningSoa,
    AfterOpeningSoa,
    InDelete,
    InAdd,
    InAxfrBody,
    Done,
}

/// Stateful streaming RFC 1995 IXFR receiver supporting up-to-date, incremental delta, and
/// fallback AXFR responses without mutating any live zone snapshot.
#[derive(Debug)]
pub struct IxfrReceiver {
    base_snapshot: Arc<ZoneSnapshot>,
    origin: Name,
    class: RecordClass,
    base_serial: Serial,
    limits: AxfrLimits,
    tsig_state: Option<(TsigKey, Option<Vec<u8>>, u64)>,
    messages_seen: usize,
    records_seen: usize,
    opening_serial: Option<Serial>,
    state: RxState,
    deltas: Vec<DeltaStep>,
    axfr_doc: ZoneDocument,
}

impl IxfrReceiver {
    /// Creates an `IxfrReceiver` applying incremental deltas onto `base_snapshot`.
    #[must_use]
    pub fn new(
        base_snapshot: Arc<ZoneSnapshot>,
        limits: AxfrLimits,
        tsig: Option<(TsigKey, Option<Vec<u8>>, u64)>,
    ) -> Self {
        let origin = base_snapshot.origin().clone();
        let class = base_snapshot.class();
        let base_serial = base_snapshot
            .soa()
            .to_records()
            .first()
            .and_then(soa_serial)
            .unwrap_or_else(|| base_snapshot.generation().serial);
        let axfr_doc = ZoneDocument::new(origin.clone(), class, limits.zone_limits);
        Self {
            base_snapshot,
            origin,
            class,
            base_serial,
            limits,
            tsig_state: tsig,
            messages_seen: 0,
            records_seen: 0,
            opening_serial: None,
            state: RxState::ExpectOpeningSoa,
            deltas: Vec::new(),
            axfr_doc,
        }
    }

    /// Processes one IXFR TCP DNS message, returning [`IxfrProgress::Complete`] when finished.
    pub fn push_message(&mut self, msg_wire: &[u8]) -> Result<IxfrProgress, TransferError> {
        if matches!(self.state, RxState::Done) {
            return Err(TransferError::InvalidStream(
                "unexpected message after IXFR completion",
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
            return Err(TransferError::InvalidStream("IXFR message must have QR=1"));
        }
        if header.flags.opcode() != OperationCode::QUERY {
            return Err(TransferError::InvalidStream(
                "IXFR message must have OPCODE=QUERY",
            ));
        }
        let rcode = header.flags.rcode();
        if rcode != ResponseCode::NOERROR {
            return Err(TransferError::UnexpectedRcode(rcode));
        }
        if header.ancount == 0 {
            return Err(TransferError::InvalidStream(
                "IXFR message contains zero answer records",
            ));
        }

        let mut cursor = WireCursor::with_offset(msg_wire, HEADER_LEN, ResourceLimits::DEFAULT)?;
        for _ in 0..header.qdcount {
            let _ = QuestionRef::decode(&mut cursor)?;
        }

        let mut completed_outcome: Option<IxfrOutcome> = None;

        for _ in 0..header.ancount {
            if matches!(self.state, RxState::Done) {
                return Err(TransferError::InvalidStream(
                    "trailing records follow closing IXFR SOA",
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
                    "unexpected OPT pseudo-record in IXFR answer section",
                ));
            };
            let rr = rr_ref.to_owned_record();
            let is_soa = is_apex_soa(&rr, &self.origin, self.class);
            let serial_opt = if is_soa { soa_serial(&rr) } else { None };

            match self.state {
                RxState::ExpectOpeningSoa => {
                    if !is_soa {
                        return Err(TransferError::InvalidStream(
                            "first IXFR record must be apex SOA",
                        ));
                    }
                    self.opening_serial = serial_opt;
                    self.axfr_doc.push_record(rr)?;
                    self.state = RxState::AfterOpeningSoa;
                }
                RxState::AfterOpeningSoa => {
                    if is_soa {
                        if serial_opt == self.opening_serial {
                            self.state = RxState::Done;
                            let doc = self.take_axfr_doc();
                            completed_outcome = Some(IxfrOutcome::Updated(doc));
                            continue;
                        }
                        self.deltas.push(DeltaStep {
                            old_soa: rr,
                            deletions: Vec::new(),
                            new_soa: None,
                            additions: Vec::new(),
                        });
                        self.state = RxState::InDelete;
                    } else {
                        self.axfr_doc.push_record(rr)?;
                        self.state = RxState::InAxfrBody;
                    }
                }
                RxState::InDelete => {
                    if is_soa {
                        let Some(current) = self.deltas.last_mut() else {
                            return Err(TransferError::InvalidStream("missing IXFR delta step"));
                        };
                        current.new_soa = Some(rr);
                        self.state = RxState::InAdd;
                    } else {
                        let Some(current) = self.deltas.last_mut() else {
                            return Err(TransferError::InvalidStream("missing IXFR delta step"));
                        };
                        current.deletions.push(rr);
                    }
                }
                RxState::InAdd => {
                    if is_soa {
                        if serial_opt == self.opening_serial {
                            self.state = RxState::Done;
                            let doc = self.apply_deltas()?;
                            completed_outcome = Some(IxfrOutcome::Updated(doc));
                            continue;
                        }
                        self.deltas.push(DeltaStep {
                            old_soa: rr,
                            deletions: Vec::new(),
                            new_soa: None,
                            additions: Vec::new(),
                        });
                        self.state = RxState::InDelete;
                    } else {
                        let Some(current) = self.deltas.last_mut() else {
                            return Err(TransferError::InvalidStream("missing IXFR delta step"));
                        };
                        current.additions.push(rr);
                    }
                }
                RxState::InAxfrBody => {
                    if is_soa {
                        if serial_opt != self.opening_serial {
                            return Err(TransferError::InvalidStream(
                                "AXFR fallback closing SOA serial mismatch",
                            ));
                        }
                        self.state = RxState::Done;
                        let doc = self.take_axfr_doc();
                        completed_outcome = Some(IxfrOutcome::Updated(doc));
                        continue;
                    }
                    self.axfr_doc.push_record(rr)?;
                }
                RxState::Done => {
                    return Err(TransferError::InvalidStream(
                        "unexpected record after IXFR completion",
                    ));
                }
            }
        }

        if let Some(outcome) = completed_outcome {
            return Ok(IxfrProgress::Complete(outcome));
        }

        // Single-SOA response whose serial is not RFC-1982 newer than base_serial means UpToDate.
        if matches!(self.state, RxState::AfterOpeningSoa)
            && self.messages_seen == 1
            && let Some(opening) = self.opening_serial
            && matches!(
                self.base_serial.rfc1982_cmp(opening),
                Some(Ordering::Equal | Ordering::Greater)
            )
        {
            self.state = RxState::Done;
            return Ok(IxfrProgress::Complete(IxfrOutcome::UpToDate));
        }

        Ok(IxfrProgress::InProgress)
    }

    /// Confirms that the IXFR transfer completed cleanly (rejects premature EOF).
    pub fn finish_check(&self) -> Result<(), TransferError> {
        if matches!(self.state, RxState::Done) {
            Ok(())
        } else {
            Err(TransferError::InvalidStream(
                "IXFR stream ended before completion",
            ))
        }
    }

    fn take_axfr_doc(&mut self) -> ZoneDocument {
        std::mem::replace(
            &mut self.axfr_doc,
            ZoneDocument::new(self.origin.clone(), self.class, self.limits.zone_limits),
        )
    }

    fn apply_deltas(&self) -> Result<ZoneDocument, TransferError> {
        let mut records: Vec<ResourceRecord> = Vec::new();
        for node in self.base_snapshot.nodes() {
            if node.is_empty_non_terminal {
                continue;
            }
            for rrset in &node.rrsets {
                records.extend(rrset.to_records());
            }
        }

        for step in &self.deltas {
            let Some(new_soa) = step.new_soa.as_ref() else {
                return Err(TransferError::InvalidStream(
                    "IXFR delta step missing new SOA",
                ));
            };
            remove_exact_rr(&mut records, &step.old_soa)?;
            for del in &step.deletions {
                remove_exact_rr(&mut records, del)?;
            }
            records.push(new_soa.clone());
            records.extend(step.additions.iter().cloned());
        }

        let mut doc = ZoneDocument::new(self.origin.clone(), self.class, self.limits.zone_limits);
        for rr in records {
            doc.push_record(rr)?;
        }
        Ok(doc)
    }
}

fn is_apex_soa(rr: &ResourceRecord, origin: &Name, class: RecordClass) -> bool {
    rr.name == *origin && rr.rclass == class && rr.rtype() == RecordType::SOA
}

fn soa_serial(rr: &ResourceRecord) -> Option<Serial> {
    if let RData::SOA(ref soa) = rr.rdata {
        Some(soa.serial)
    } else {
        None
    }
}

fn remove_exact_rr(
    records: &mut Vec<ResourceRecord>,
    target: &ResourceRecord,
) -> Result<(), TransferError> {
    let Some(pos) = records.iter().position(|rr| rr == target) else {
        return Err(TransferError::InvalidStream(
            "IXFR delete record not present in base zone",
        ));
    };
    let _ = records.remove(pos);
    Ok(())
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
    use dnsr_zone::{ZoneGeneration, ZoneLimits, compile_snapshot, diff_snapshots, parse_zone};

    use super::*;

    fn build_snap(serial: u32, body: &str) -> Arc<ZoneSnapshot> {
        let origin = Name::from_presentation("example.my.").unwrap();
        let src = format!(
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. {serial} 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             {body}"
        );
        let doc = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        compile_snapshot(
            &doc,
            ZoneGeneration::new(u64::from(serial), Serial::new(serial), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap()
    }

    #[test]
    fn ixfr_up_to_date_condensed_deltas_tsig_and_axfr_fallback() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let s1 = build_snap(1, "a IN A 192.0.2.1\nb IN A 192.0.2.2\n");
        let s2 = build_snap(2, "a IN A 192.0.2.10\nb IN A 192.0.2.2\nc IN A 192.0.2.3\n");
        let s3 = build_snap(3, "a IN A 192.0.2.10\nc IN A 192.0.2.3\nd IN A 192.0.2.4\n");

        let mut journal = ZoneJournal::new(origin.clone(), RecordClass::IN, 4);
        journal
            .record_diff(diff_snapshots(&s1, &s2).unwrap())
            .unwrap();
        journal
            .record_diff(diff_snapshots(&s2, &s3).unwrap())
            .unwrap();

        // 1. Up-to-date single-SOA response.
        let (kind, up_msgs) = encode_ixfr_messages(
            &s3,
            &journal,
            Serial::new(3),
            0x1001,
            RecordClass::IN,
            &AxfrLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(kind, IxfrResponseKind::UpToDate);
        let mut rx_up = IxfrReceiver::new(Arc::clone(&s3), AxfrLimits::default(), None);
        assert_eq!(
            rx_up.push_message(&up_msgs[0]).unwrap(),
            IxfrProgress::Complete(IxfrOutcome::UpToDate)
        );
        assert!(rx_up.finish_check().is_ok());

        // 2. 2-step condensed delta round-trip with TSIG chaining and tight split.
        let key = TsigKey::new(
            Name::from_presentation("ixfr.example.my.").unwrap(),
            TsigAlgorithm::HmacSha256,
            b"ixfr-test-secret-bytes".to_vec(),
        )
        .unwrap();
        let req_mac = vec![0x55u8; 32];
        let now = 1_700_000_000u64;
        let tight = AxfrLimits {
            max_message_bytes: 512,
            ..AxfrLimits::default()
        };
        let (kind, inc_msgs) = encode_ixfr_messages(
            &s3,
            &journal,
            Serial::new(1),
            0x1002,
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
        assert_eq!(kind, IxfrResponseKind::Incremental);

        let mut rx_inc = IxfrReceiver::new(Arc::clone(&s1), tight, Some((key, Some(req_mac), now)));
        let mut outcome = None;
        for msg in &inc_msgs {
            if let IxfrProgress::Complete(o) = rx_inc.push_message(msg).unwrap() {
                outcome = Some(o);
            }
        }
        let Some(IxfrOutcome::Updated(updated_doc)) = outcome else {
            panic!("expected Updated from IXFR");
        };
        let rebuilt = compile_snapshot(
            &updated_doc,
            ZoneGeneration::new(3, Serial::new(3), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(diff_snapshots(&s3, &rebuilt).unwrap().is_empty());

        // 3. Journal miss falls back to AXFR and IxfrReceiver applies it cleanly.
        let empty_journal = ZoneJournal::new(origin, RecordClass::IN, 2);
        let (fb_kind, fb_msgs) = encode_ixfr_messages(
            &s3,
            &empty_journal,
            Serial::new(1),
            0x1003,
            RecordClass::IN,
            &AxfrLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(fb_kind, IxfrResponseKind::AxfrFallback);
        let mut rx_fb = IxfrReceiver::new(s1, AxfrLimits::default(), None);
        let IxfrProgress::Complete(IxfrOutcome::Updated(fb_doc)) =
            rx_fb.push_message(&fb_msgs[0]).unwrap()
        else {
            panic!("expected Updated from AXFR fallback");
        };
        let fb_snap = compile_snapshot(
            &fb_doc,
            ZoneGeneration::new(3, Serial::new(3), 1_700_000_000),
            ZoneLimits::DEFAULT,
        )
        .unwrap();
        assert!(diff_snapshots(&s3, &fb_snap).unwrap().is_empty());
    }

    #[test]
    fn ixfr_rejects_trailing_record_after_closing_soa() {
        use core::net::Ipv4Addr;
        use dnsr_proto::{HeaderFlags, MessageBuilder, Question, ResponseCode, Ttl, WireWriter};

        let origin = Name::from_presentation("example.my.").unwrap();
        let s1 = build_snap(1, "a IN A 192.0.2.1\n");
        let s2 = build_snap(2, "a IN A 192.0.2.2\n");
        let soa2 = s2
            .nodes()
            .iter()
            .flat_map(|n| n.rrsets.iter())
            .find(|r| r.owner() == &origin && r.rtype() == RecordType::SOA)
            .unwrap()
            .to_records()
            .pop()
            .unwrap();
        let trailing_a = ResourceRecord::new(
            Name::from_presentation("extra.example.my.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 99)),
        );

        let mut buf = [0u8; 512];
        let mut flags =
            HeaderFlags::response_from(HeaderFlags::query(false), ResponseCode::NOERROR);
        flags.set_authoritative(true);
        let mut builder = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x2001,
            flags,
            false,
        )
        .unwrap();
        builder
            .push_question(&Question::new(origin, RecordType::IXFR, RecordClass::IN))
            .unwrap();
        // Opening SOA, identical closing SOA, then illegal trailing A record.
        assert!(builder.try_push_answer(&soa2).unwrap());
        assert!(builder.try_push_answer(&soa2).unwrap());
        assert!(builder.try_push_answer(&trailing_a).unwrap());
        let len = builder.finish().unwrap();

        let mut rx = IxfrReceiver::new(s1, AxfrLimits::default(), None);
        let err = rx.push_message(&buf[..len]).unwrap_err();
        assert!(matches!(
            err,
            TransferError::InvalidStream("trailing records follow closing IXFR SOA")
        ));
    }
}
