//! Regression tests for Wave S-4 zone parser/source/writer security fixes (`ZONE-01`..`ZONE-04`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dnsr_proto::{Caa, Name, RData, RecordClass, ResourceRecord, Ttl};
use dnsr_zone::{
    FileZoneSource, ZoneError, ZoneLimits, ZoneSourceLoader, format_record, parse_zone,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "dnsr-zone-wave-s4-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn header_zone() -> String {
    String::from(
        "$ORIGIN example.my.\n\
         $TTL 300\n\
         @ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300\n\
         @ IN NS ns1.example.my.\n",
    )
}

fn wrap_lines(s: &str, chunk: usize) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / chunk + 1);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && i % chunk == 0 {
            out.push('\n');
        }
        out.push(ch);
    }
    out
}

#[test]
fn zone_01_tokenizer_aborts_when_logical_lines_exceed_limit() {
    let origin = Name::from_presentation("example.my.").unwrap();
    let limits = ZoneLimits {
        max_records: 5,
        ..ZoneLimits::DEFAULT
    };
    // Threshold is max_records * 2 + 64 = 74 logical lines; emit 100 comment-free lines.
    let mut text = header_zone();
    for i in 0..100 {
        text.push_str(&format!("h{i} IN A 192.0.2.1\n"));
    }

    let err = parse_zone(&text, &origin, RecordClass::IN, limits).unwrap_err();
    assert!(matches!(
        err,
        ZoneError::ResourceLimitExceeded {
            limit: "max_records"
        }
    ));
}

#[test]
fn zone_02_file_zone_source_rejects_oversized_file_and_non_file() {
    let dir = TempDirGuard::create();
    let origin = Name::from_presentation("example.my.").unwrap();

    // Oversized regular file rejected via bounded take().
    let big_path = dir.0.join("example.my.zone");
    let mut big = header_zone();
    for i in 0..20 {
        big.push_str(&format!("host{i} IN A 192.0.2.1\n"));
    }
    fs::write(&big_path, &big).unwrap();

    let mut source = FileZoneSource::new(ZoneLimits {
        max_file_bytes: 128,
        ..ZoneLimits::DEFAULT
    });
    source.register(origin.clone(), RecordClass::IN, &big_path);
    let err = source.load_zone(&origin, RecordClass::IN).unwrap_err();
    assert!(matches!(
        err,
        ZoneError::ResourceLimitExceeded {
            limit: "max_file_bytes"
        }
    ));

    // Non-regular file (directory) rejected before open().
    let subdir = dir.0.join("not-a-file.zone");
    fs::create_dir(&subdir).unwrap();
    let mut non_file_source = FileZoneSource::new(ZoneLimits::DEFAULT);
    non_file_source.register(origin.clone(), RecordClass::IN, &subdir);
    let io_err = non_file_source
        .load_zone(&origin, RecordClass::IN)
        .unwrap_err();
    assert!(matches!(
        io_err,
        ZoneError::Io(ref e) if e.kind() == ErrorKind::InvalidInput
    ));
}

#[test]
fn zone_03_writer_rejects_malicious_caa_tag() {
    let owner = Name::from_presentation("example.my.").unwrap();

    for bad_tag in [&b""[..], &b"issue\n;inject"[..], &b"issue tag"[..]] {
        let rr = ResourceRecord::new(
            owner.clone(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::CAA(Caa::new(
                0,
                bad_tag.to_vec().into_boxed_slice(),
                b"ca.example".to_vec().into_boxed_slice(),
            )),
        );
        assert!(
            format_record(&rr).is_err(),
            "CAA tag {bad_tag:?} must be rejected"
        );
    }

    let good_rr = ResourceRecord::new(
        owner,
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::CAA(Caa::new(
            0,
            b"issuewild".to_vec().into_boxed_slice(),
            b"ca.example".to_vec().into_boxed_slice(),
        )),
    );
    let formatted = format_record(&good_rr).unwrap();
    assert!(formatted.contains("CAA 0 issuewild \"ca.example\""));
}

#[test]
fn zone_04_variable_length_rdata_rejects_oversized_wire_len() {
    let origin = Name::from_presentation("example.my.").unwrap();
    // 65_535 zero bytes -> base64 length 87_380 ('A' * 87_380); every 4-char group decodes to 3 zeros.
    let big_b64 = wrap_lines(&"A".repeat(87_380), 4000);
    // 65_534 zero bytes -> hex length 131_068.
    let big_hex = wrap_lines(&"00".repeat(65_534), 4000);
    // 65_535 ASCII bytes with embedded newlines so every line stays below max_line_bytes.
    let big_caa_val = wrap_lines(&"a".repeat(65_535), 4000);

    let cases = [
        ("DNSKEY", format!("@ IN DNSKEY 256 3 13 (\n{big_b64}\n)\n")),
        ("DS", format!("@ IN DS 12345 13 2 (\n{big_hex}\n)\n")),
        (
            "RRSIG",
            format!(
                "@ IN RRSIG A 13 2 300 20270101000000 20260101000000 12345 example.my. (\n{big_b64}\n)\n"
            ),
        ),
        ("CAA", format!("@ IN CAA 0 issue \"{big_caa_val}\"\n")),
        ("TLSA", format!("@ IN TLSA 3 1 1 (\n{big_hex}\n)\n")),
        ("SSHFP", format!("@ IN SSHFP 1 1 (\n{big_hex}\n)\n")),
    ];

    for (label, rr_line) in cases {
        let mut src = header_zone();
        src.push_str(&rr_line);
        let err = parse_zone(&src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap_err();
        assert!(
            matches!(err, ZoneError::Parse { ref message, .. } if message.contains("exceeds 65535 octets")),
            "{label}: expected wire-length error, got {err:?}"
        );
    }
}
