//! Zero-allocation borrowed DNS wire message view (`MessageView<'a>`).
//!
//! All types in this module except [`MessageView::to_owned_message`] are pure `core` (`no_std`,
//! zero heap allocations).

use crate::codes::ResponseCode;
use crate::edns::opt::OptRecordRef;
use crate::error::DecodeError;
use crate::header::Header;
use crate::limits::ResourceLimits;
use crate::message::owned::Message;
use crate::question::QuestionRef;
use crate::record::{ParsedRecord, ResourceRecordRef};
use crate::wire::cursor::WireCursor;

/// Borrowed, eagerly validated view over a DNS wire message (pure `core`, zero heap allocations).
///
/// Validation performed during [`MessageView::parse`] / [`MessageView::parse_prefix`]:
/// - Enforces [`ResourceLimits`] across header counts, message size, names, and compression hops.
/// - Validates every question, resource record, compression pointer, and `RDLENGTH` boundary.
/// - Rejects `OPT` pseudo-records in Answer or Authority sections
///   ([`DecodeError::OptInWrongSection`]).
/// - Rejects duplicate `OPT` pseudo-records in the Additional section
///   ([`DecodeError::DuplicateOptRecord`]).
#[derive(Debug, Clone, Copy)]
pub struct MessageView<'a> {
    bytes: &'a [u8],
    header: Header,
    limits: ResourceLimits,
    question_start: usize,
    question_end: usize,
    answer_end: usize,
    authority_end: usize,
    additional_end: usize,
    edns_offset: Option<usize>,
}

impl<'a> MessageView<'a> {
    /// Parses and validates a complete DNS message occupying all of `bytes` under `limits`.
    ///
    /// At L1, generic framing permits `qdcount != 1` and non-final `TSIG` records so specialized
    /// protocols and diagnostic parsers can inspect raw wire messages. Upper layers (`dnsr-service`,
    /// RFC 2136 `UPDATE` handling) must enforce strict single-question and final-`TSIG` rules.
    pub fn parse(bytes: &'a [u8], limits: ResourceLimits) -> Result<Self, DecodeError> {
        let (view, consumed) = Self::parse_prefix(bytes, limits)?;
        if consumed != bytes.len() {
            return Err(DecodeError::TrailingBytes {
                remaining: bytes.len().saturating_sub(consumed),
            });
        }
        Ok(view)
    }

    /// Parses and validates a single DNS message from the start of `bytes`, returning the view
    /// and number of consumed bytes (suitable for length-prefixed TCP framing).
    pub fn parse_prefix(
        bytes: &'a [u8],
        limits: ResourceLimits,
    ) -> Result<(Self, usize), DecodeError> {
        let mut cursor = WireCursor::new(bytes, limits)?;
        let header = Header::decode(&mut cursor)?;
        cursor = cursor.with_min_pointer_offset(crate::header::HEADER_LEN);
        let question_start = cursor.position();

        for _ in 0..header.qdcount {
            let _ = QuestionRef::decode(&mut cursor)?;
        }
        let question_end = cursor.position();

        for _ in 0..header.ancount {
            if matches!(ParsedRecord::decode(&mut cursor)?, ParsedRecord::Opt(_)) {
                return Err(DecodeError::OptInWrongSection { section: "answer" });
            }
        }
        let answer_end = cursor.position();

        for _ in 0..header.nscount {
            if matches!(ParsedRecord::decode(&mut cursor)?, ParsedRecord::Opt(_)) {
                return Err(DecodeError::OptInWrongSection {
                    section: "authority",
                });
            }
        }
        let authority_end = cursor.position();

        let mut edns_offset: Option<usize> = None;
        for _ in 0..header.arcount {
            let rec_offset = cursor.position();
            if matches!(ParsedRecord::decode(&mut cursor)?, ParsedRecord::Opt(_)) {
                if edns_offset.is_some() {
                    return Err(DecodeError::DuplicateOptRecord);
                }
                edns_offset = Some(rec_offset);
            }
        }
        let additional_end = cursor.position();

        Ok((
            Self {
                bytes,
                header,
                limits,
                question_start,
                question_end,
                answer_end,
                authority_end,
                additional_end,
                edns_offset,
            },
            additional_end,
        ))
    }

    /// Returns the decoded 12-byte [`Header`].
    #[must_use]
    pub const fn header(&self) -> Header {
        self.header
    }

    /// Returns the full 12-bit extended [`ResponseCode`] combining the header and optional EDNS
    /// `OPT` record.
    #[must_use]
    pub fn extended_rcode(&self) -> ResponseCode {
        let high = self.edns().map_or(0, |opt| opt.extended_rcode());
        self.header.extended_rcode(high)
    }

    /// Returns the raw message wire slice covered by this view.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes.get(..self.additional_end).unwrap_or(self.bytes)
    }

    /// Returns a zero-allocation iterator over the Question section.
    #[must_use]
    pub fn questions(&self) -> QuestionIter<'a> {
        let cursor = section_cursor(
            self.bytes,
            self.question_start,
            self.question_end,
            self.limits,
        );
        QuestionIter {
            cursor,
            remaining: self.header.qdcount,
        }
    }

    /// Returns a zero-allocation iterator over Answer section resource records.
    #[must_use]
    pub fn answers(&self) -> RecordIter<'a> {
        let cursor = section_cursor(self.bytes, self.question_end, self.answer_end, self.limits);
        RecordIter {
            cursor,
            remaining: self.header.ancount,
            skip_opt: false,
        }
    }

    /// Returns a zero-allocation iterator over Authority section resource records.
    #[must_use]
    pub fn authorities(&self) -> RecordIter<'a> {
        let cursor = section_cursor(self.bytes, self.answer_end, self.authority_end, self.limits);
        RecordIter {
            cursor,
            remaining: self.header.nscount,
            skip_opt: false,
        }
    }

    /// Returns a zero-allocation iterator over standard Additional section resource records,
    /// omitting any EDNS(0) `OPT` pseudo-record (which is exposed via [`Self::edns`]).
    #[must_use]
    pub fn additionals(&self) -> RecordIter<'a> {
        let cursor = section_cursor(
            self.bytes,
            self.authority_end,
            self.additional_end,
            self.limits,
        );
        RecordIter {
            cursor,
            remaining: self.header.arcount,
            skip_opt: true,
        }
    }

    /// Returns the EDNS(0) `OPT` pseudo-record if present in the Additional section.
    #[must_use]
    pub fn edns(&self) -> Option<OptRecordRef<'a>> {
        let offset = self.edns_offset?;
        let mut cursor = section_cursor(self.bytes, offset, self.additional_end, self.limits)?;
        match ParsedRecord::decode(&mut cursor).ok()? {
            ParsedRecord::Opt(opt) => Some(opt),
            ParsedRecord::Standard(_) => None,
        }
    }

    /// Expands this borrowed message view into an owned [`Message`].
    #[must_use]
    pub fn to_owned_message(&self) -> Message {
        Message {
            header: self.header,
            questions: self.questions().map(|q| q.to_owned_question()).collect(),
            answers: self.answers().map(|r| r.to_owned_record()).collect(),
            authorities: self.authorities().map(|r| r.to_owned_record()).collect(),
            additionals: self.additionals().map(|r| r.to_owned_record()).collect(),
            edns: self.edns().map(|o| o.to_owned_opt()),
        }
    }
}

fn section_cursor<'a>(
    bytes: &'a [u8],
    start: usize,
    end: usize,
    limits: ResourceLimits,
) -> Option<WireCursor<'a>> {
    let mut base = WireCursor::with_offset(bytes, start, limits).ok()?;
    let len = end.checked_sub(start)?;
    base.sub_cursor(len).ok()
}

/// Bounded zero-allocation iterator over validated Question section entries.
#[derive(Debug, Clone)]
pub struct QuestionIter<'a> {
    cursor: Option<WireCursor<'a>>,
    remaining: u16,
}

impl<'a> Iterator for QuestionIter<'a> {
    type Item = QuestionRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let cursor = self.cursor.as_mut()?;
        let question = QuestionRef::decode(cursor).ok()?;
        self.remaining = self.remaining.saturating_sub(1);
        Some(question)
    }
}

/// Bounded zero-allocation iterator over validated standard resource records in a section.
#[derive(Debug, Clone)]
pub struct RecordIter<'a> {
    cursor: Option<WireCursor<'a>>,
    remaining: u16,
    skip_opt: bool,
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = ResourceRecordRef<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining > 0 {
            let cursor = self.cursor.as_mut()?;
            let record = ParsedRecord::decode(cursor).ok()?;
            self.remaining = self.remaining.saturating_sub(1);
            match record {
                ParsedRecord::Standard(rr) => return Some(rr),
                ParsedRecord::Opt(_) if self.skip_opt => continue,
                ParsedRecord::Opt(_) => return None,
            }
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::hash::{Hash, Hasher};
    use core::net::Ipv4Addr;

    use super::*;
    use crate::codes::{RecordClass, RecordType};
    use crate::edns::opt::OptRecord;
    use crate::error::EncodeError;
    use crate::header::HeaderFlags;
    use crate::message::builder::MessageBuilder;
    use crate::name::Name;
    use crate::question::Question;
    use crate::rdata::types::RData;
    use crate::record::ResourceRecord;
    use crate::ttl::Ttl;
    use crate::wire::encode::WireWriter;

    struct FnvHasher(u64);

    impl FnvHasher {
        const fn new() -> Self {
            Self(0xcbf2_9ce4_8422_2325)
        }
    }

    impl Hasher for FnvHasher {
        fn finish(&self) -> u64 {
            self.0
        }

        fn write(&mut self, bytes: &[u8]) {
            for &b in bytes {
                self.0 ^= u64::from(b);
                self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }

    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = FnvHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    fn sample_a_record(name: &str, ip: [u8; 4], ttl: u32) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_presentation(name).unwrap(),
            RecordClass::IN,
            Ttl::from_wire(ttl),
            RData::A(Ipv4Addr::from(ip)),
        )
    }

    #[test]
    fn full_response_round_trip_with_compression_and_edns() {
        let q = Question::new(
            Name::from_presentation("www.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        let ans = sample_a_record("www.example.com.", [192, 0, 2, 1], 300);
        let auth = ResourceRecord::new(
            Name::from_presentation("example.com.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(3600),
            RData::NS(Name::from_presentation("ns1.example.com.").unwrap()),
        );
        let add = sample_a_record("ns1.example.com.", [198, 51, 100, 1], 3600);
        let opt = OptRecord::default()
            .with_extended_rcode(1)
            .with_dnssec_ok(true);

        let mut flags = HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR);
        flags.set_authoritative(true);

        let mut buf = [0u8; 512];
        let writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let mut builder = MessageBuilder::new(writer, 0x4242, flags, true).unwrap();
        builder.push_question(&q).unwrap();
        assert!(builder.try_push_answer(&ans).unwrap());
        assert!(builder.try_push_authority(&auth).unwrap());
        assert!(builder.try_push_additional(&add).unwrap());
        builder.set_edns(&opt).unwrap();
        let len = builder.finish().unwrap();

        let view = MessageView::parse(&buf[..len], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view.header().id, 0x4242);
        assert_eq!(view.header().qdcount, 1);
        assert_eq!(view.header().ancount, 1);
        assert_eq!(view.header().nscount, 1);
        assert_eq!(view.header().arcount, 2); // 1 standard + 1 OPT
        assert_eq!(view.extended_rcode(), ResponseCode::BADVERS);
        assert_eq!(view.questions().collect::<Vec<_>>(), vec![q.clone()]);
        assert_eq!(view.answers().collect::<Vec<_>>(), vec![ans.clone()]);
        assert_eq!(view.authorities().collect::<Vec<_>>(), vec![auth.clone()]);
        // additionals() skips OPT; edns() exposes it separately.
        assert_eq!(view.additionals().collect::<Vec<_>>(), vec![add.clone()]);
        assert_eq!(view.edns().unwrap(), opt);

        // MessageView -> Message -> Message::encode -> MessageView semantic equivalence.
        let owned = view.to_owned_message();
        let mut out = [0u8; 512];
        let mut out_writer = WireWriter::new(&mut out, ResourceLimits::DEFAULT);
        let out_len = owned.encode(&mut out_writer, true).unwrap();
        assert_eq!(out_len, len);
        let view2 = MessageView::parse(out_writer.written(), ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view2.to_owned_message(), owned);
    }

    #[test]
    fn rrset_truncation_rolls_back_atomically_and_sets_tc() {
        let q = Question::new(
            Name::from_presentation("www.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        let r1 = sample_a_record("www.example.com.", [192, 0, 2, 1], 300);
        let r2 = sample_a_record("www.example.com.", [192, 0, 2, 2], 300);

        // Measure exact size of header + question + r1 (compressed).
        let mut probe = [0u8; 128];
        let pw = WireWriter::new(&mut probe, ResourceLimits::DEFAULT);
        let mut pb = MessageBuilder::new(pw, 1, HeaderFlags::query(true), true).unwrap();
        pb.push_question(&q).unwrap();
        assert!(pb.try_push_answer(&r1).unwrap());
        let fit_one = pb.finish().unwrap();

        // Buffer fits header + question + r1, NOT r1 + r2.
        let mut buf = vec![0u8; fit_one + 4];
        let writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        let mut builder = MessageBuilder::new(writer, 1, HeaderFlags::query(true), true).unwrap();
        builder.push_question(&q).unwrap();
        assert!(!builder.try_push_answer_rrset(&[r1, r2]).unwrap());
        assert!(builder.flags().is_truncated());
        let final_len = builder.finish().unwrap();

        // Must be valid DNS packet with 0 answers (entire RRset rolled back) and TC=1.
        let view = MessageView::parse(&buf[..final_len], ResourceLimits::DEFAULT).unwrap();
        assert!(view.header().flags.is_truncated());
        assert_eq!(view.header().ancount, 0);
        assert_eq!(view.answers().count(), 0);
        assert_eq!(view.questions().count(), 1);
    }

    #[test]
    fn parse_prefix_allows_trailing_while_parse_rejects() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&[
            0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        wire.extend_from_slice(&[0xDE, 0xAD]);

        assert_eq!(
            MessageView::parse(&wire, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::TrailingBytes { remaining: 2 })
        );
        let (view, consumed) = MessageView::parse_prefix(&wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(consumed, 12);
        assert_eq!(view.as_bytes().len(), 12);
    }

    #[test]
    fn rejects_opt_in_wrong_section_duplicate_opt_and_non_root_opt() {
        let opt_wire = [
            0x00, // root
            0x00, 0x29, // OPT
            0x04, 0xD0, // 1232
            0x00, 0x00, 0x00, 0x00, // ttl
            0x00, 0x00, // rdlen
        ];

        // OPT in Answer section.
        let mut in_ans = Vec::new();
        in_ans.extend_from_slice(&[
            0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ]);
        in_ans.extend_from_slice(&opt_wire);
        assert_eq!(
            MessageView::parse(&in_ans, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::OptInWrongSection { section: "answer" })
        );

        // OPT in Authority section.
        let mut in_auth = Vec::new();
        in_auth.extend_from_slice(&[
            0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        ]);
        in_auth.extend_from_slice(&opt_wire);
        assert_eq!(
            MessageView::parse(&in_auth, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::OptInWrongSection {
                section: "authority",
            })
        );

        // Duplicate OPT in Additional section.
        let mut dup = Vec::new();
        dup.extend_from_slice(&[
            0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        ]);
        dup.extend_from_slice(&opt_wire);
        dup.extend_from_slice(&opt_wire);
        assert_eq!(
            MessageView::parse(&dup, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::DuplicateOptRecord)
        );

        // Non-root OPT owner in Additional section.
        let mut non_root = Vec::new();
        non_root.extend_from_slice(&[
            0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ]);
        non_root.extend_from_slice(b"\x01a\x00");
        non_root.extend_from_slice(&opt_wire[1..]);
        assert_eq!(
            MessageView::parse(&non_root, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::InvalidOptOwner)
        );
    }

    #[test]
    fn builder_enforces_section_order_duplicate_edns_and_base_offset() {
        let q = Question::new(
            Name::from_presentation("a.example.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        let rr = sample_a_record("a.example.", [192, 0, 2, 1], 60);
        let opt = OptRecord::default();

        let mut buf = [0u8; 128];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        writer.write_u16_be(0xCAFE).unwrap(); // non-zero base_offset = 2
        let mut builder =
            MessageBuilder::new(writer, 0x0007, HeaderFlags::query(true), false).unwrap();
        assert!(builder.try_push_answer(&rr).unwrap());
        assert_eq!(
            builder.push_question(&q),
            Err(EncodeError::InvalidSectionOrder)
        );
        assert!(builder.try_push_authority(&rr).unwrap());
        assert_eq!(
            builder.try_push_answer(&rr),
            Err(EncodeError::InvalidSectionOrder)
        );
        builder.set_edns(&opt).unwrap();
        assert_eq!(builder.set_edns(&opt), Err(EncodeError::DuplicateOptRecord));
        let msg_len = builder.finish().unwrap();
        let view = MessageView::parse(&buf[2..2 + msg_len], ResourceLimits::DEFAULT).unwrap();
        assert_eq!(view.header().id, 0x0007);
        assert_eq!(view.header().ancount, 1);
        assert_eq!(view.header().nscount, 1);
        assert_eq!(view.header().arcount, 1);
    }

    #[test]
    fn record_ref_and_owned_hash_parity_with_msb_ttl_clamping() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&[
            0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ]);
        wire.extend_from_slice(b"\x01a\x07example\x00");
        wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        wire.extend_from_slice(&0x8000_0005u32.to_be_bytes()); // MSB-set TTL -> clamped to 0
        wire.extend_from_slice(&[0x00, 0x04, 192, 0, 2, 1]);

        let view = MessageView::parse(&wire, ResourceLimits::DEFAULT).unwrap();
        let rr_ref = view.answers().next().unwrap();
        let rr_owned = sample_a_record("a.example.", [192, 0, 2, 1], 0);
        assert_eq!(rr_ref.ttl_raw(), 0x8000_0005);
        assert_eq!(rr_ref.ttl(), Ttl::ZERO);
        assert_eq!(rr_ref, rr_owned);
        assert_eq!(rr_owned, rr_ref);
        assert_eq!(hash_of(&rr_ref), hash_of(&rr_owned));
    }

    #[test]
    fn rejects_truncated_section_record_and_builder_limit_overflow() {
        // Header claims 1 answer, body stops mid-record.
        let truncated = [
            0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, b'a',
            0x00, 0x00, 0x01,
        ];
        assert_eq!(
            MessageView::parse(&truncated, ResourceLimits::DEFAULT).err(),
            Some(DecodeError::UnexpectedEof)
        );

        // MessageBuilder enforces max_section_records and max_total_records.
        let tight = ResourceLimits {
            max_section_records: 1,
            max_total_records: 1,
            ..ResourceLimits::DEFAULT
        };
        let rr = sample_a_record("a.example.", [192, 0, 2, 1], 60);
        let mut buf = [0u8; 128];
        let writer = WireWriter::new(&mut buf, tight);
        let mut builder = MessageBuilder::new(writer, 1, HeaderFlags::query(true), false).unwrap();
        assert!(builder.try_push_answer(&rr).unwrap());
        assert_eq!(
            builder.try_push_answer(&rr),
            Err(EncodeError::ResourceLimitExceeded {
                limit: "max_section_records",
            })
        );
        assert_eq!(
            builder.try_push_authority(&rr),
            Err(EncodeError::ResourceLimitExceeded {
                limit: "max_total_records",
            })
        );
    }
}
