//! Borrowed (`QuestionRef<'a>`) and owned (`Question`) DNS Question section entries
//! (RFC 1035 section 4.1.2).
//!
//! `QuestionRef<'a>` is pure `core` (`no_std`, zero heap allocations).

use core::fmt;

use crate::codes::{RecordClass, RecordType};
use crate::error::{DecodeError, EncodeError};
use crate::name::{MAX_NAME_LEN, Name};
use crate::wire::compression::{CompressedNameRef, CompressionTable};
use crate::wire::cursor::WireCursor;
use crate::wire::encode::WireWriter;

/// Borrowed, zero-allocation DNS Question section entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuestionRef<'a> {
    qname: CompressedNameRef<'a>,
    qtype: RecordType,
    qclass: RecordClass,
}

impl<'a> QuestionRef<'a> {
    /// Decodes one DNS question (`QNAME`, `QTYPE`, `QCLASS`) from `cursor`.
    pub fn decode(cursor: &mut WireCursor<'a>) -> Result<Self, DecodeError> {
        let qname = cursor.read_name()?;
        let qtype = RecordType::from_u16(cursor.read_u16_be()?);
        let qclass = RecordClass::from_u16(cursor.read_u16_be()?);
        Ok(Self {
            qname,
            qtype,
            qclass,
        })
    }

    /// Returns the borrowed domain name (`QNAME`).
    #[must_use]
    pub const fn qname(&self) -> CompressedNameRef<'a> {
        self.qname
    }

    /// Returns the query record type (`QTYPE`).
    #[must_use]
    pub const fn qtype(&self) -> RecordType {
        self.qtype
    }

    /// Returns the query record class (`QCLASS`).
    #[must_use]
    pub const fn qclass(&self) -> RecordClass {
        self.qclass
    }

    /// Encodes this question with an uncompressed `QNAME` into `writer`.
    ///
    /// On error, the writer position is restored to its value prior to this call.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let limits = writer.limits();
        if let Err(DecodeError::ResourceLimitExceeded { limit }) =
            limits.check_name_len(self.qname.uncompressed_wire_len())
        {
            return Err(EncodeError::ResourceLimitExceeded { limit });
        }
        for label in self.qname.labels() {
            if let Err(DecodeError::ResourceLimitExceeded { limit }) =
                limits.check_label_len(label.len())
            {
                return Err(EncodeError::ResourceLimitExceeded { limit });
            }
        }

        let mut name_buf = [0u8; MAX_NAME_LEN];
        let name_len = self.qname.write_uncompressed(&mut name_buf)?;
        let Some(name_wire) = name_buf.get(..name_len) else {
            return Err(EncodeError::ResourceLimitExceeded {
                limit: "max_name_bytes",
            });
        };

        let start_pos = writer.position();
        let result = (|| {
            writer.write_bytes(name_wire)?;
            writer.write_u16_be(self.qtype.to_u16())?;
            writer.write_u16_be(self.qclass.to_u16())
        })();
        if result.is_err() {
            writer.truncate(start_pos);
        }
        result
    }

    /// Copies this question into an owned [`Question`].
    #[must_use]
    pub fn to_owned_question(&self) -> Question {
        Question {
            qname: self.qname.to_owned_name(),
            qtype: self.qtype,
            qclass: self.qclass,
        }
    }
}

impl PartialEq<Question> for QuestionRef<'_> {
    fn eq(&self, other: &Question) -> bool {
        self.qname == other.qname && self.qtype == other.qtype && self.qclass == other.qclass
    }
}

impl PartialEq<QuestionRef<'_>> for Question {
    fn eq(&self, other: &QuestionRef<'_>) -> bool {
        other.eq(self)
    }
}

impl fmt::Display for QuestionRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.qname, self.qclass, self.qtype)
    }
}

/// Owned DNS Question section entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Question {
    /// Queried domain name (`QNAME`).
    pub qname: Name,
    /// Query record type (`QTYPE`).
    pub qtype: RecordType,
    /// Query record class (`QCLASS`).
    pub qclass: RecordClass,
}

impl Question {
    /// Creates an owned DNS question.
    #[must_use]
    pub const fn new(qname: Name, qtype: RecordType, qclass: RecordClass) -> Self {
        Self {
            qname,
            qtype,
            qclass,
        }
    }

    /// Returns a reference to the queried domain name (`QNAME`).
    #[must_use]
    pub const fn qname(&self) -> &Name {
        &self.qname
    }

    /// Returns the query record type (`QTYPE`).
    #[must_use]
    pub const fn qtype(&self) -> RecordType {
        self.qtype
    }

    /// Returns the query record class (`QCLASS`).
    #[must_use]
    pub const fn qclass(&self) -> RecordClass {
        self.qclass
    }

    /// Encodes this question with an uncompressed `QNAME` into `writer`.
    ///
    /// On error, the writer position is restored to its value prior to this call.
    pub fn encode_uncompressed(&self, writer: &mut WireWriter<'_>) -> Result<(), EncodeError> {
        let start_pos = writer.position();
        let result = (|| {
            writer.write_name_uncompressed(self.qname.as_name_ref())?;
            writer.write_u16_be(self.qtype.to_u16())?;
            writer.write_u16_be(self.qclass.to_u16())
        })();
        if result.is_err() {
            writer.truncate(start_pos);
        }
        result
    }

    /// Encodes this question using RFC 1035 section 4.1.4 name compression backed by `table`.
    ///
    /// On error, the writer position and `table` are both restored to their prior states.
    pub fn encode_compressed(
        &self,
        writer: &mut WireWriter<'_>,
        table: &mut CompressionTable,
    ) -> Result<(), EncodeError> {
        let start_pos = writer.position();
        let worst_case_len = self.qname.wire_len().saturating_add(4);
        let backup = if writer.remaining() < worst_case_len {
            Some(table.clone())
        } else {
            None
        };

        let result = (|| {
            writer.write_name_compressed(self.qname.as_name_ref(), table)?;
            writer.write_u16_be(self.qtype.to_u16())?;
            writer.write_u16_be(self.qclass.to_u16())
        })();
        if result.is_err() {
            writer.truncate(start_pos);
            if let Some(prev) = backup {
                *table = prev;
            }
        }
        result
    }
}

impl fmt::Display for Question {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.qname, self.qclass, self.qtype)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use alloc::format;
    use alloc::vec::Vec;
    use core::hash::{Hash, Hasher};

    use super::*;
    use crate::limits::ResourceLimits;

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

    #[test]
    fn uncompressed_question_round_trip_and_hash_consistency() {
        let q = Question::new(
            Name::from_presentation("WWW.Example.MY.").unwrap(),
            RecordType::AAAA,
            RecordClass::IN,
        );
        let q_lower = Question::new(
            Name::from_presentation("www.example.my.").unwrap(),
            RecordType::AAAA,
            RecordClass::IN,
        );

        let mut buf = [0u8; 64];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        q.encode_uncompressed(&mut writer).unwrap();

        let mut cursor = WireCursor::new(writer.written(), ResourceLimits::DEFAULT).unwrap();
        let qref = QuestionRef::decode(&mut cursor).unwrap();
        assert_eq!(cursor.remaining(), 0);
        assert_eq!(qref.qtype(), RecordType::AAAA);
        assert_eq!(qref.qclass(), RecordClass::IN);
        assert_eq!(qref, q);
        assert_eq!(q, qref);
        assert_eq!(qref, q_lower);
        assert_eq!(hash_of(&qref), hash_of(&q));
        assert_eq!(hash_of(&qref), hash_of(&q_lower));
        assert_eq!(qref.to_owned_question(), q);
        assert_eq!(format!("{qref}"), "WWW.Example.MY. IN AAAA");
        assert_eq!(format!("{q}"), "WWW.Example.MY. IN AAAA");

        // Encode QuestionRef back uncompressed and verify exact wire match.
        let mut out = [0u8; 64];
        let mut out_writer = WireWriter::new(&mut out, ResourceLimits::DEFAULT);
        qref.encode_uncompressed(&mut out_writer).unwrap();
        assert_eq!(out_writer.written(), writer.written());
    }

    #[test]
    fn compressed_question_encode_decode_and_unknown_codes() {
        let q1 = Question::new(
            Name::from_presentation("api.example.com.").unwrap(),
            RecordType::from_u16(65_000),
            RecordClass::from_u16(99),
        );
        let q2 = Question::new(
            Name::from_presentation("www.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        let mut buf = [0u8; 64];
        let mut table = CompressionTable::new();
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        q1.encode_compressed(&mut writer, &mut table).unwrap();
        let q2_off = writer.position();
        q2.encode_compressed(&mut writer, &mut table).unwrap();
        // q2 compresses `example.com.` to a 2-byte pointer: \3www (4) + ptr (2) + qtype/qclass (4) = 10.
        assert_eq!(writer.position() - q2_off, 10);

        let mut cursor = WireCursor::new(writer.written(), ResourceLimits::DEFAULT).unwrap();
        let d1 = QuestionRef::decode(&mut cursor).unwrap();
        let d2 = QuestionRef::decode(&mut cursor).unwrap();
        assert_eq!(cursor.remaining(), 0);
        assert_eq!(d1, q1);
        assert_eq!(d1.qtype(), RecordType::from_u16(65_000));
        assert_eq!(d1.qclass(), RecordClass::from_u16(99));
        assert_eq!(format!("{d1}"), "api.example.com. CLASS99 TYPE65000");
        assert_eq!(d2, q2);
    }

    #[test]
    fn rejects_truncated_tail_and_compression_loop() {
        let base = b"\x03www\x00\x00\x01\x00\x01"; // 5 bytes qname + 4 bytes tail
        for len in 5..base.len() {
            let mut cursor = WireCursor::new(&base[..len], ResourceLimits::DEFAULT).unwrap();
            assert_eq!(
                QuestionRef::decode(&mut cursor),
                Err(DecodeError::UnexpectedEof)
            );
        }

        let loop_pkt = [0xC0, 0x00, 0x00, 0x01, 0x00, 0x01];
        let mut cursor = WireCursor::new(&loop_pkt, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(
            QuestionRef::decode(&mut cursor),
            Err(DecodeError::CompressionLoop)
        );
    }

    #[test]
    fn atomic_encode_failure_leaves_writer_and_table_unchanged() {
        let q = Question::new(
            Name::from_presentation("www.example.com.").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        // Uncompressed: room for qname (17) + 3 tail bytes = 20, needs 21.
        let mut buf = [0u8; 20];
        let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        assert_eq!(
            q.encode_uncompressed(&mut writer),
            Err(EncodeError::BufferTooSmall {
                required: 2,
                available: 1,
            })
        );
        assert_eq!(writer.position(), 0);

        // Compressed: rollback must also restore CompressionTable.
        let mut table = CompressionTable::new();
        let mut cwriter = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
        assert_eq!(
            q.encode_compressed(&mut cwriter, &mut table),
            Err(EncodeError::BufferTooSmall {
                required: 2,
                available: 1,
            })
        );
        assert_eq!(cwriter.position(), 0);
        let dummy = [0u8; 32];
        assert_eq!(
            table.lookup(&dummy, dummy.len(), q.qname.as_name_ref(), 4),
            None
        );

        // QuestionRef::encode_uncompressed respects stricter writer limits.
        let mut wire = Vec::new();
        wire.extend_from_slice(q.qname.as_wire());
        wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let mut cursor = WireCursor::new(&wire, ResourceLimits::DEFAULT).unwrap();
        let qref = QuestionRef::decode(&mut cursor).unwrap();
        let strict_name = ResourceLimits {
            max_name_bytes: 10,
            ..ResourceLimits::DEFAULT
        };
        let mut big = [0u8; 64];
        let mut swriter = WireWriter::new(&mut big, strict_name);
        assert_eq!(
            qref.encode_uncompressed(&mut swriter),
            Err(EncodeError::ResourceLimitExceeded {
                limit: "max_name_bytes",
            })
        );
        assert_eq!(swriter.position(), 0);
    }
}
