//! Canonical master file formatter ensuring lossless `parse -> format -> parse` round-trips.

use dnsr_proto::{MAX_NAME_LEN, RData, ResourceLimits, ResourceRecord, WireWriter};

use crate::document::ZoneDocument;
use crate::error::ZoneError;
use crate::text_codec::{
    encode_base32hex, encode_base64, encode_hex, format_rrsig_timestamp, write_quoted_bytes,
};

/// Formats an entire [`ZoneDocument`] into canonical RFC 1035 presentation syntax.
pub fn format_zone(doc: &ZoneDocument) -> Result<String, ZoneError> {
    let mut out = String::new();
    let mut scratch: Option<Vec<u8>> = None;
    out.push_str(&format!("$ORIGIN {}\n", doc.origin()));
    if let Some(ttl) = doc.default_ttl() {
        out.push_str(&format!("$TTL {ttl}\n"));
    }
    for record in doc.records() {
        out.push_str(&format_record_with_scratch(record, &mut scratch)?);
        out.push('\n');
    }
    Ok(out)
}

/// Formats a single [`ResourceRecord`] into canonical RFC 1035 presentation syntax.
///
/// Domain names are emitted as absolute FQDNs. `SVCB`, `HTTPS`, `TSIG`, and `Unknown` records
/// use RFC 3597 generic `\# <len> <HEX>` syntax for lossless round-tripping.
pub fn format_record(record: &ResourceRecord) -> Result<String, ZoneError> {
    let mut scratch: Option<Vec<u8>> = None;
    format_record_with_scratch(record, &mut scratch)
}

fn format_record_with_scratch(
    record: &ResourceRecord,
    scratch: &mut Option<Vec<u8>>,
) -> Result<String, ZoneError> {
    let rtype = record.rtype();
    let rdata_str = format_rdata(&record.rdata, scratch)?;
    Ok(format!(
        "{} {} {} {} {}",
        record.name, record.ttl, record.rclass, rtype, rdata_str
    ))
}

fn format_rdata(rdata: &RData, scratch: &mut Option<Vec<u8>>) -> Result<String, ZoneError> {
    Ok(match rdata {
        RData::A(ip) => ip.to_string(),
        RData::AAAA(ip) => ip.to_string(),
        RData::NS(n) | RData::CNAME(n) | RData::PTR(n) | RData::DNAME(n) => n.to_string(),
        RData::SOA(soa) => format!(
            "{} {} {} {} {} {} {}",
            soa.mname, soa.rname, soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum
        ),
        RData::MX(mx) => format!("{} {}", mx.preference, mx.exchange),
        RData::TXT(txt) => {
            let mut out = String::new();
            for (idx, chunk) in txt.iter().enumerate() {
                if idx > 0 {
                    out.push(' ');
                }
                write_quoted_bytes(chunk, &mut out);
            }
            out
        }
        RData::DNSKEY(k) | RData::CDNSKEY(k) => {
            format!(
                "{} {} {} {}",
                k.flags,
                k.protocol,
                k.algorithm,
                encode_base64(&k.public_key)
            )
        }
        RData::DS(d) | RData::CDS(d) => {
            format!(
                "{} {} {} {}",
                d.key_tag,
                d.algorithm,
                d.digest_type,
                encode_hex(&d.digest)
            )
        }
        RData::RRSIG(r) => {
            format!(
                "{} {} {} {} {} {} {} {} {}",
                r.type_covered,
                r.algorithm,
                r.labels,
                r.original_ttl,
                format_rrsig_timestamp(r.signature_expiration),
                format_rrsig_timestamp(r.signature_inception),
                r.key_tag,
                r.signer_name,
                encode_base64(&r.signature)
            )
        }
        RData::NSEC(n) => {
            let mut out = n.next_domain_name.to_string();
            for rt in n.type_bitmaps.iter() {
                out.push(' ');
                out.push_str(&rt.to_string());
            }
            out
        }
        RData::NSEC3(n) => {
            let salt = if n.salt.is_empty() {
                String::from("-")
            } else {
                encode_hex(&n.salt)
            };
            let mut out = format!(
                "{} {} {} {} {}",
                n.hash_algorithm,
                n.flags,
                n.iterations,
                salt,
                encode_base32hex(&n.next_hashed_owner_name)
            );
            for rt in n.type_bitmaps.iter() {
                out.push(' ');
                out.push_str(&rt.to_string());
            }
            out
        }
        RData::SRV(s) => format!("{} {} {} {}", s.priority, s.weight, s.port, s.target),
        RData::CAA(c) => {
            if c.tag.is_empty() || c.tag.len() > 255 || !c.tag.iter().all(u8::is_ascii_alphanumeric)
            {
                return Err(ZoneError::Parse {
                    line: 0,
                    column: 0,
                    message: String::from("CAA tag must be 1..=255 ASCII alphanumeric bytes"),
                });
            }
            let mut out = format!("{} ", c.flags);
            for &b in &c.tag {
                out.push(char::from(b));
            }
            out.push(' ');
            write_quoted_bytes(&c.value, &mut out);
            out
        }
        RData::NAPTR(n) => {
            let mut out = format!("{} {} ", n.order, n.preference);
            write_quoted_bytes(&n.flags, &mut out);
            out.push(' ');
            write_quoted_bytes(&n.services, &mut out);
            out.push(' ');
            write_quoted_bytes(&n.regexp, &mut out);
            out.push(' ');
            out.push_str(&n.replacement.to_string());
            out
        }
        RData::TLSA(t) => format!(
            "{} {} {} {}",
            t.usage,
            t.selector,
            t.matching_type,
            encode_hex(&t.cert_data)
        ),
        RData::SSHFP(s) => {
            format!(
                "{} {} {}",
                s.algorithm,
                s.fp_type,
                encode_hex(&s.fingerprint)
            )
        }
        RData::NSEC3PARAM(n) => {
            let salt = if n.salt.is_empty() {
                String::from("-")
            } else {
                encode_hex(&n.salt)
            };
            format!("{} {} {} {}", n.hash_algorithm, n.flags, n.iterations, salt)
        }
        RData::Unknown(u) => format_generic_bytes(u.as_bytes()),
        RData::SVCB(_) | RData::HTTPS(_) | RData::TSIG(_) => {
            let buf = scratch.get_or_insert_with(|| {
                vec![0u8; usize::from(u16::MAX).saturating_add(MAX_NAME_LEN)]
            });
            let mut writer = WireWriter::new(buf, ResourceLimits::DEFAULT);
            rdata.encode_uncompressed(&mut writer)?;
            format_generic_bytes(writer.written())
        }
    })
}

fn format_generic_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        String::from("\\# 0")
    } else {
        format!("\\# {} {}", bytes.len(), encode_hex(bytes))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use dnsr_proto::{
        MAX_TSIG_TIME_SIGNED, Name, RecordClass, RecordType, Rrsig, SvcParams, Svcb, Tsig, Ttl,
    };

    use super::*;
    use crate::limits::ZoneLimits;
    use crate::parser::parse_zone;

    const FULL_ZONE: &str = "\
$ORIGIN example.my.
$TTL 1h ; default TTL

@ IN SOA (
    ns1.example.my. ; mname
    hostmaster.example.my. ; rname
    2026123101 ; serial
    1h ; refresh
    15m ; retry
    2w ; expire
    5m ; minimum
)
 IN NS ns1
 NS ns2.example.my.
rev IN 300 A 192.0.2.10 ; reversed CLASS TTL order
www 60 AAAA 2001:db8::10
alias CNAME www
ptr PTR host.example.my.
mail MX 10 mail.example.my.
txt TXT \"hello; (world)\" \"line2\" \"\\000\\001\\\"\\\\\"
key DNSKEY 256 3 13 AQIDBA==
cdnskey CDNSKEY 257 3 13 BQYHCA==
ds DS 12345 13 2 DE AD BE EF
cds CDS 12345 13 2 CAFEBABE
sig RRSIG A 13 2 1h 20261231235959 20260101000000 12345 example.my. (
    AQID
    BA==
)
nsec NSEC www.example.my. A AAAA RRSIG NSEC TYPE65000
n3a NSEC3 1 0 10 - 0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM A RRSIG
n3b NSEC3 1 1 5 AABB 0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM
_sip._tcp SRV 10 20 5060 sip.example.my.
@ CAA 128 issue \"letsencrypt.org;account=1\"
sub DNAME target.example.my.
naptr NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.my!\" .
_443._tcp TLSA 3 1 1 AABB CCDD
ssh SSHFP 1 2 01020304
@ NSEC3PARAM 1 0 12 DEADBEEF
unk TYPE65000 \\# 4 C00C0102
empty TYPE65001 \\# 0
";

    #[test]
    fn full_zone_parses_and_round_trips_losslessly() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let doc = parse_zone(FULL_ZONE, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        assert_eq!(doc.default_ttl(), Some(Ttl::from_wire(3_600)));
        assert_eq!(doc.records().len(), 26);

        // Verify binary TXT escape round-trip.
        let txt_rr = doc
            .records()
            .iter()
            .find(|r| r.rtype() == RecordType::TXT)
            .unwrap();
        let RData::TXT(txt) = &txt_rr.rdata else {
            panic!("expected TXT");
        };
        let chunks: Vec<&[u8]> = txt.iter().collect();
        assert_eq!(
            chunks,
            vec![
                b"hello; (world)".as_slice(),
                b"line2".as_slice(),
                b"\x00\x01\"\\".as_slice(),
            ]
        );

        // Verify RRSIG timestamp decoding and formatting.
        let sig_rr = doc
            .records()
            .iter()
            .find(|r| r.rtype() == RecordType::RRSIG)
            .unwrap();
        let RData::RRSIG(Rrsig {
            signature_expiration,
            signature_inception,
            ..
        }) = &sig_rr.rdata
        else {
            panic!("expected RRSIG");
        };
        assert_eq!(
            format_rrsig_timestamp(*signature_expiration),
            "20261231235959"
        );
        assert_eq!(
            format_rrsig_timestamp(*signature_inception),
            "20260101000000"
        );

        // Verify NSEC3 empty salt '-' and non-empty salt.
        let nsec3_records: Vec<_> = doc
            .records()
            .iter()
            .filter(|r| r.rtype() == RecordType::NSEC3)
            .collect();
        assert_eq!(nsec3_records.len(), 2);
        let RData::NSEC3(n3a) = &nsec3_records[0].rdata else {
            panic!("expected NSEC3");
        };
        assert!(n3a.salt.is_empty());
        let RData::NSEC3(n3b) = &nsec3_records[1].rdata else {
            panic!("expected NSEC3");
        };
        assert_eq!(&*n3b.salt, &[0xAA, 0xBB]);
        assert!(n3b.type_bitmaps.is_empty());

        // Verify RFC 3597 generic RDATA preserved verbatim.
        let unk = doc
            .records()
            .iter()
            .find(|r| r.rtype() == RecordType::from_u16(65_000))
            .unwrap();
        let RData::Unknown(u) = &unk.rdata else {
            panic!("expected Unknown");
        };
        assert_eq!(u.as_bytes(), &[0xC0, 0x0C, 0x01, 0x02]);

        // Verify parse -> format -> parse semantic equality.
        let formatted = format_zone(&doc).unwrap();
        let reparsed =
            parse_zone(&formatted, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        assert_eq!(reparsed, doc);
    }

    #[test]
    fn format_record_propagates_encode_error_and_emits_valid_svcb_generic() {
        let origin = Name::from_presentation("example.my.").unwrap();

        let bad_tsig = ResourceRecord::new(
            origin.clone(),
            RecordClass::IN,
            Ttl::ZERO,
            RData::TSIG(Tsig {
                algorithm_name: Name::from_presentation("hmac-sha256.").unwrap(),
                time_signed: MAX_TSIG_TIME_SIGNED + 1,
                fudge: 300,
                mac: Box::from(&[1u8, 2, 3, 4][..]),
                original_id: 1,
                error: 0,
                other: Box::from(&[][..]),
            }),
        );
        assert!(matches!(
            format_record(&bad_tsig),
            Err(ZoneError::Encode(_))
        ));

        let svcb_rr = ResourceRecord::new(
            Name::from_presentation("_https.example.my.").unwrap(),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SVCB(Svcb::new(0, origin.clone(), SvcParams::empty())),
        );
        let formatted = format_record(&svcb_rr).unwrap();
        assert!(formatted.contains("SVCB \\# "));
        let reparsed =
            parse_zone(&formatted, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        assert_eq!(reparsed.records().len(), 1);
        assert_eq!(reparsed.records()[0].rtype(), RecordType::SVCB);
        assert!(matches!(reparsed.records()[0].rdata, RData::Unknown(_)));
    }

    #[test]
    fn parser_rejects_syntax_policy_and_limit_errors() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let limits = ZoneLimits::DEFAULT;

        // Nested parenthesis.
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ A ( ( 192.0.2.1 ) )\n",
                &origin,
                RecordClass::IN,
                limits
            ),
            Err(ZoneError::Parse { .. })
        ));
        // Unclosed parenthesis.
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ A ( 192.0.2.1\n",
                &origin,
                RecordClass::IN,
                limits
            ),
            Err(ZoneError::Parse { .. })
        ));
        // Unmatched closing parenthesis.
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ A 192.0.2.1 )\n",
                &origin,
                RecordClass::IN,
                limits
            ),
            Err(ZoneError::Parse { .. })
        ));
        // Unclosed quote.
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ TXT \"unterminated\n",
                &origin,
                RecordClass::IN,
                limits
            ),
            Err(ZoneError::Parse { .. })
        ));
        // $INCLUDE disabled under default max_include_depth == 0.
        assert!(matches!(
            parse_zone("$INCLUDE other.zone\n", &origin, RecordClass::IN, limits),
            Err(ZoneError::Parse { .. })
        ));
        // Missing TTL with no $TTL and no prior RR.
        assert!(matches!(
            parse_zone("@ IN A 192.0.2.1\n", &origin, RecordClass::IN, limits),
            Err(ZoneError::Parse { .. })
        ));
        // Out-of-zone owner.
        assert!(matches!(
            parse_zone(
                "$TTL 60\nevil.other.my. A 192.0.2.1\n",
                &origin,
                RecordClass::IN,
                limits
            ),
            Err(ZoneError::OutOfZoneOwner { .. })
        ));
        // Class mismatch.
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ CH A 192.0.2.1\n",
                &origin,
                RecordClass::IN,
                limits
            ),
            Err(ZoneError::ClassMismatch { .. })
        ));
        // RFC 3597 length mismatch.
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ TYPE65000 \\# 4 AABB\n",
                &origin,
                RecordClass::IN,
                limits
            ),
            Err(ZoneError::Parse { .. })
        ));
        // Unsupported mnemonic without \# generic syntax.
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ HTTPS 1 . alpn=h2\n",
                &origin,
                RecordClass::IN,
                limits
            ),
            Err(ZoneError::Parse { .. })
        ));
        // TXT chunk exceeding 255 octets.
        let long_txt = format!("$TTL 60\n@ TXT \"{}\"\n", "a".repeat(256));
        assert!(matches!(
            parse_zone(&long_txt, &origin, RecordClass::IN, limits),
            Err(ZoneError::Parse { .. })
        ));
        // max_file_bytes exceeded.
        let small_file = ZoneLimits {
            max_file_bytes: 10,
            ..ZoneLimits::DEFAULT
        };
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ A 192.0.2.1\n",
                &origin,
                RecordClass::IN,
                small_file
            ),
            Err(ZoneError::ResourceLimitExceeded {
                limit: "max_file_bytes"
            })
        ));
        // max_line_bytes exceeded.
        let small_line = ZoneLimits {
            max_line_bytes: 8,
            ..ZoneLimits::DEFAULT
        };
        assert!(matches!(
            parse_zone(
                "$TTL 60\n@ A 192.0.2.1\n",
                &origin,
                RecordClass::IN,
                small_line
            ),
            Err(ZoneError::ResourceLimitExceeded {
                limit: "max_line_bytes"
            })
        ));
        // max_records exceeded.
        let one_record = ZoneLimits {
            max_records: 1,
            ..ZoneLimits::DEFAULT
        };
        assert!(matches!(
            parse_zone(
                "$TTL 60\na A 192.0.2.1\nb A 192.0.2.2\n",
                &origin,
                RecordClass::IN,
                one_record
            ),
            Err(ZoneError::ResourceLimitExceeded {
                limit: "max_records"
            })
        ));
    }

    #[test]
    fn origin_directive_and_ttl_inheritance_from_previous_record() {
        let origin = Name::from_presentation("example.my.").unwrap();
        let src = "\
$ORIGIN example.my.
first 120 A 192.0.2.1
 A 192.0.2.2
$ORIGIN sub.example.my.
host A 192.0.2.3
";
        let doc = parse_zone(src, &origin, RecordClass::IN, ZoneLimits::DEFAULT).unwrap();
        assert_eq!(doc.default_ttl(), None);
        assert_eq!(doc.records().len(), 3);
        assert_eq!(doc.records()[1].name, doc.records()[0].name);
        assert_eq!(doc.records()[1].ttl, Ttl::from_wire(120));
        assert_eq!(
            doc.records()[2].name,
            Name::from_presentation("host.sub.example.my.").unwrap()
        );
        assert_eq!(doc.records()[2].ttl, Ttl::from_wire(120));
    }
}
