//! Deterministic robustness and round-trip tests for `dnsr-proto`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, Ipv6Addr};

use dnsr_proto::{
    CAA_FLAG_CRITICAL, Caa, CompressedNameRef, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, Dnskey, Ds,
    EdnsOption, EdnsOptionCode, ExtendedDnsError, ExtendedDnsErrorCode, Header, HeaderFlags,
    MAX_TSIG_TIME_SIGNED, MessageBuilder, MessageView, Mx, NSEC3_FLAG_OPT_OUT, Name, NameRef,
    Naptr, Nsec, Nsec3, Nsec3Param, OptRecord, Question, RData, RecordClass, RecordType,
    ResourceLimits, ResourceRecord, Rrsig, Serial, Soa, Srv, Sshfp, SvcParams, Svcb, Tlsa, Tsig,
    Ttl, Txt, TypeBitmap, UnknownRData, WireWriter,
};

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for byte in buf {
            *byte = (self.next_u64() & 0xFF) as u8;
        }
    }
}

fn rr(name: &str, rdata: RData) -> ResourceRecord {
    ResourceRecord::new(
        Name::from_presentation(name).unwrap(),
        RecordClass::IN,
        Ttl::from_wire(300),
        rdata,
    )
}

fn build_corpus() -> Vec<Vec<u8>> {
    let mut corpus = Vec::new();
    let example = Name::from_presentation("www.example.com.").unwrap();

    // 1. Minimal query.
    let mut buf = vec![0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x1001,
        HeaderFlags::query(true),
        true,
    )
    .unwrap();
    b.push_question(&Question::new(
        example.clone(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let len = b.finish().unwrap();
    corpus.push(buf[..len].to_vec());

    // 2. Compressed P0 RDATA response + EDNS(0) + EDE + COOKIE.
    let mut buf = vec![0u8; 2048];
    let mut opt = OptRecord::default()
        .with_dnssec_ok(true)
        .with_extended_rcode(1);
    opt.push_option(EdnsOption::Cookie(Box::from(&[0x11; 16][..])));
    opt.push_option(EdnsOption::ExtendedDnsError(ExtendedDnsError::new(
        ExtendedDnsErrorCode::FILTERED,
        Box::from(&b"filtered"[..]),
    )));
    opt.push_option(EdnsOption::Unknown {
        code: EdnsOptionCode::from_u16(65_001),
        data: Box::from(&[0xC0, 0x0C, 0xAA][..]),
    });

    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x2002,
        HeaderFlags::response_from(HeaderFlags::query(true), dnsr_proto::ResponseCode::NOERROR),
        true,
    )
    .unwrap();
    b.push_question(&Question::new(
        example.clone(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    for rec in [
        rr("www.example.com.", RData::A(Ipv4Addr::new(192, 0, 2, 1))),
        rr(
            "www.example.com.",
            RData::AAAA("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        ),
        rr(
            "example.com.",
            RData::NS(Name::from_presentation("ns1.example.com.").unwrap()),
        ),
        rr(
            "alias.example.com.",
            RData::CNAME(Name::from_presentation("www.example.com.").unwrap()),
        ),
        rr(
            "1.2.0.192.in-addr.arpa.",
            RData::PTR(Name::from_presentation("www.example.com.").unwrap()),
        ),
        rr(
            "example.com.",
            RData::MX(Mx::new(
                10,
                Name::from_presentation("mail.example.com.").unwrap(),
            )),
        ),
        rr(
            "example.com.",
            RData::TXT(Txt::from_wire(b"\x05hello\x00\x02\xFF\xC0").unwrap()),
        ),
        rr(
            "example.com.",
            RData::Unknown(UnknownRData::from_slice(
                RecordType::from_u16(65_000),
                &[0xC0, 0x0C, 0x01, 0x02],
            )),
        ),
    ] {
        assert!(b.try_push_answer(&rec).unwrap());
    }
    assert!(
        b.try_push_authority(&rr(
            "example.com.",
            RData::SOA(Soa {
                mname: Name::from_presentation("ns1.example.com.").unwrap(),
                rname: Name::from_presentation("hostmaster.example.com.").unwrap(),
                serial: Serial::new(2026123101),
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 300,
            }),
        ))
        .unwrap()
    );
    b.set_edns(&opt).unwrap();
    let len = b.finish().unwrap();
    corpus.push(buf[..len].to_vec());

    // 3. P0 DNSSEC RDATA response.
    let mut buf = vec![0u8; 2048];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x3003,
        HeaderFlags::response_from(HeaderFlags::query(true), dnsr_proto::ResponseCode::NOERROR),
        true,
    )
    .unwrap();
    for rec in [
        rr(
            "example.com.",
            RData::DNSKEY(Dnskey::new(
                DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP,
                3,
                13,
                Box::from(&[0x11; 16][..]),
            )),
        ),
        rr(
            "example.com.",
            RData::DS(Ds::new(1234, 13, 2, Box::from(&[0x22; 32][..]))),
        ),
        rr(
            "example.com.",
            RData::RRSIG(Rrsig {
                type_covered: RecordType::A,
                algorithm: 13,
                labels: 2,
                original_ttl: 300,
                signature_expiration: 1_800_000_000,
                signature_inception: 1_799_000_000,
                key_tag: 1234,
                signer_name: Name::from_presentation("Example.COM.").unwrap(),
                signature: Box::from(&[0x33; 16][..]),
            }),
        ),
        rr(
            "example.com.",
            RData::NSEC(Nsec {
                next_domain_name: Name::from_presentation("Next.Example.COM.").unwrap(),
                type_bitmaps: TypeBitmap::from_wire_nsec(&[0, 1, 0x40]).unwrap(),
            }),
        ),
        rr(
            "abc.example.com.",
            RData::NSEC3(Nsec3 {
                hash_algorithm: 1,
                flags: NSEC3_FLAG_OPT_OUT,
                iterations: 0,
                salt: Box::from(&[0xAA, 0xBB][..]),
                next_hashed_owner_name: Box::from(&[0x44; 20][..]),
                type_bitmaps: TypeBitmap::from_wire_nsec3(&[]).unwrap(),
            }),
        ),
    ] {
        assert!(b.try_push_answer(&rec).unwrap());
    }
    let len = b.finish().unwrap();
    corpus.push(buf[..len].to_vec());

    // 4. P1 RDATA response (SRV, CAA, DNAME, NAPTR, TLSA, SSHFP, SVCB, HTTPS, NSEC3PARAM, CDS, CDNSKEY, TSIG).
    let mut buf = vec![0u8; 2048];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x4004,
        HeaderFlags::response_from(HeaderFlags::query(true), dnsr_proto::ResponseCode::NOERROR),
        true,
    )
    .unwrap();
    let params =
        SvcParams::from_wire(&[0, 1, 0, 3, 2, b'h', b'2', 0, 3, 0, 2, 0x01, 0xBB]).unwrap();
    for rec in [
        rr(
            "_https._tcp.example.com.",
            RData::SRV(Srv::new(
                10,
                20,
                443,
                Name::from_presentation("app.example.com.").unwrap(),
            )),
        ),
        rr(
            "example.com.",
            RData::CAA(Caa::new(
                CAA_FLAG_CRITICAL,
                Box::from(&b"issue"[..]),
                Box::from(&b"ca.example"[..]),
            )),
        ),
        rr(
            "old.example.com.",
            RData::DNAME(Name::from_presentation("new.example.com.").unwrap()),
        ),
        rr(
            "example.com.",
            RData::NAPTR(Naptr {
                order: 10,
                preference: 20,
                flags: Box::from(&b"u"[..]),
                services: Box::from(&b"E2U+sip"[..]),
                regexp: Box::from(&[][..]),
                replacement: Name::from_presentation("sip.example.com.").unwrap(),
            }),
        ),
        rr(
            "_443._tcp.example.com.",
            RData::TLSA(Tlsa::new(3, 1, 1, Box::from(&[0x55; 32][..]))),
        ),
        rr(
            "example.com.",
            RData::SSHFP(Sshfp::new(4, 2, Box::from(&[0x66; 32][..]))),
        ),
        rr(
            "example.com.",
            RData::SVCB(Svcb::new(0, Name::root(), SvcParams::empty())),
        ),
        rr(
            "example.com.",
            RData::HTTPS(Svcb::new(
                1,
                Name::from_presentation("svc.example.com.").unwrap(),
                params,
            )),
        ),
        rr(
            "example.com.",
            RData::NSEC3PARAM(Nsec3Param::new(1, 0, 0, Box::from(&[0xAA][..]))),
        ),
        rr(
            "example.com.",
            RData::CDS(Ds::new(4321, 13, 2, Box::from(&[0x77; 32][..]))),
        ),
        rr(
            "example.com.",
            RData::CDNSKEY(Dnskey::new(
                DNSKEY_FLAG_ZONE_KEY | DNSKEY_FLAG_SEP,
                3,
                13,
                Box::from(&[0x88; 16][..]),
            )),
        ),
    ] {
        assert!(b.try_push_answer(&rec).unwrap());
    }
    assert!(
        b.try_push_additional(&rr(
            "example.com.",
            RData::TSIG(Tsig {
                algorithm_name: Name::from_presentation("HMAC-SHA256.").unwrap(),
                time_signed: MAX_TSIG_TIME_SIGNED,
                fudge: 300,
                mac: Box::from(&[0x99; 32][..]),
                original_id: 0x4004,
                error: 0,
                other: Box::from(&[][..]),
            }),
        ))
        .unwrap()
    );
    let len = b.finish().unwrap();
    corpus.push(buf[..len].to_vec());

    corpus
}

fn exercise_all_decoders(bytes: &[u8], require_round_trip: bool) {
    let _ = Header::decode_bytes(bytes, ResourceLimits::DEFAULT);
    let _ = NameRef::from_wire_uncompressed(bytes);
    let _ = CompressedNameRef::parse_in_message(bytes, 0, ResourceLimits::DEFAULT);
    let _ = MessageView::parse_prefix(bytes, ResourceLimits::DEFAULT);

    if let Ok(view) = MessageView::parse(bytes, ResourceLimits::DEFAULT) {
        let owned = view.to_owned_message();
        let mut out = vec![0u8; 65_535];
        let mut writer = WireWriter::new(&mut out, ResourceLimits::DEFAULT);
        match owned.encode(&mut writer, true) {
            Ok(written_len) => {
                let reparsed =
                    MessageView::parse(&out[..written_len], ResourceLimits::DEFAULT).unwrap();
                assert_eq!(reparsed.to_owned_message(), owned);
            }
            Err(err) => {
                assert!(!require_round_trip, "corpus packet failed re-encode: {err}");
            }
        }
    } else {
        assert!(
            !require_round_trip,
            "valid corpus packet failed MessageView::parse"
        );
    }
}

#[test]
fn corpus_round_trips_and_survives_truncation_and_mutations() {
    let corpus = build_corpus();
    let mut rng = XorShift64::new(0xD15A_57E2_C0DE_2026);

    for pkt in &corpus {
        // Exact valid packet must round-trip losslessly.
        exercise_all_decoders(pkt, true);

        // Every prefix truncation 0..=len must never panic.
        for prefix_len in 0..=pkt.len() {
            exercise_all_decoders(&pkt[..prefix_len], false);
        }

        // Single-byte flips, length-prefix corruptions, and injected 0xC0 pointer loops.
        for _ in 0..256 {
            let mut mutated = pkt.clone();
            let idx = rng.next_usize(mutated.len());
            match rng.next_usize(3) {
                0 => {
                    mutated[idx] ^= (rng.next_u64() as u8) | 1;
                }
                1 => {
                    // Inject length-prefix extremes (0, 63, 64, 255).
                    let extreme = [0u8, 63, 64, 255][rng.next_usize(4)];
                    mutated[idx] = extreme;
                }
                _ => {
                    // Inject compression pointer / loop at idx.
                    mutated[idx] = 0xC0;
                    if idx + 1 < mutated.len() {
                        mutated[idx + 1] = idx as u8;
                    }
                }
            }
            exercise_all_decoders(&mutated, false);
        }
    }
}

#[test]
fn random_buffers_never_panic() {
    let mut rng = XorShift64::new(0x5EED_FACE_B00C_CAFE);
    let mut buf = [0u8; 256];
    for _ in 0..5_000 {
        let len = rng.next_usize(buf.len() + 1);
        rng.fill(&mut buf[..len]);
        exercise_all_decoders(&buf[..len], false);
    }
}
