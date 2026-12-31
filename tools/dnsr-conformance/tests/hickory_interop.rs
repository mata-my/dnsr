//! Differential wire interoperability tests comparing `dnsr-proto` bidirectionally against
//! `hickory-proto 0.24.4` across names, canonical ordering, compression, headers, EDNS(0),
//! P0/DNSSEC/P1 RDATA, unknown RFC 3597 payloads, and malformed wire rejection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use dnsr_proto::{
    Caa, Dnskey, Ds, EdnsOption, EdnsOptionCode, HeaderFlags, MessageBuilder, MessageView, Mx,
    Name, Naptr, Nsec, Nsec3, OperationCode, OptRecord, Question, RData, RDataRef, RecordClass,
    RecordType, ResourceLimits, ResourceRecord, ResponseCode, Rrsig, Serial, Soa, Srv, Sshfp,
    SvcParams, Svcb, Tlsa, Ttl, Txt, TypeBitmap, UnknownRData, WireWriter,
};
use hickory_proto::op::{
    Edns, Message as HMessage, MessageType, OpCode, Query, ResponseCode as HResponseCode,
};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT};
use hickory_proto::rr::{
    DNSClass, Name as HName, RData as HRData, Record, RecordType as HRecordType,
};
use hickory_proto::serialize::binary::BinDecodable;

fn dname(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

fn hname(s: &str) -> HName {
    HName::from_str(s).unwrap()
}

fn round_trip_via_hickory(wire: &[u8]) -> Vec<u8> {
    let hmsg = HMessage::from_vec(wire).unwrap();
    hmsg.to_vec().unwrap()
}

#[test]
fn name_limits_case_folding_and_rfc4034_ordering() {
    // Max 63-octet label and max 255-octet wire name: 3 * 63 + 61 = 250 label bytes + 5 length/root = 255.
    let l63 = "a".repeat(63);
    let l61 = "b".repeat(61);
    let max_str = format!("{l63}.{l63}.{l63}.{l61}.");
    let d_max = dname(&max_str);
    let h_max = hname(&max_str);
    assert_eq!(d_max.wire_len(), 255);

    let mut q = Query::query(h_max.clone(), HRecordType::A);
    q.set_query_class(DNSClass::IN);
    let mut hmsg = HMessage::new();
    hmsg.set_id(0x1010);
    hmsg.add_query(q);
    let h_wire = hmsg.to_vec().unwrap();
    let view = MessageView::parse(&h_wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.questions().next().unwrap().qname(), d_max);

    // Case-insensitive equality agrees across implementations.
    assert_eq!(dname("Example.COM."), dname("example.com."));
    assert_eq!(hname("Example.COM."), hname("example.com."));

    // RFC 4034 section 6.1 canonical ordering example names (built from raw wire for binary labels).
    let raw_names: &[&[u8]] = &[
        b"\x07example\x00",
        b"\x01a\x07example\x00",
        b"\x08yljkjljk\x01a\x07example\x00",
        b"\x01Z\x01a\x07example\x00",
        b"\x04zABC\x01a\x07EXAMPLE\x00",
        b"\x01z\x07example\x00",
        b"\x01\x01\x01z\x07example\x00",
        b"\x01*\x01z\x07example\x00",
        b"\x01\x80\x01z\x07example\x00",
    ];
    let mut dnsr_names: Vec<Name> = raw_names
        .iter()
        .map(|w| Name::from_wire_uncompressed(w).unwrap())
        .collect();
    let mut hickory_names: Vec<HName> = raw_names
        .iter()
        .map(|w| HName::from_bytes(w).unwrap())
        .collect();
    let expected_dnsr = dnsr_names.clone();
    let expected_hickory = hickory_names.clone();
    dnsr_names.sort();
    hickory_names.sort();
    assert_eq!(dnsr_names, expected_dnsr);
    assert_eq!(hickory_names, expected_hickory);
}

#[test]
fn compressed_message_bidirectional_round_trip() {
    // 1. hickory-proto encodes compressed multi-record response -> dnsr-proto decodes.
    let mut hmsg = HMessage::new();
    hmsg.set_id(0x2020);
    hmsg.set_message_type(MessageType::Response);
    hmsg.set_authoritative(true);
    hmsg.add_query(Query::query(hname("api.sub.example.my."), HRecordType::A));
    hmsg.add_answer(Record::from_rdata(
        hname("api.sub.example.my."),
        300,
        HRData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
    ));
    hmsg.add_answer(Record::from_rdata(
        hname("www.sub.example.my."),
        300,
        HRData::CNAME(CNAME(hname("api.sub.example.my."))),
    ));
    hmsg.add_answer(Record::from_rdata(
        hname("mail.sub.example.my."),
        300,
        HRData::MX(MX::new(10, hname("api.sub.example.my."))),
    ));
    let h_wire = hmsg.to_vec().unwrap();
    let view = MessageView::parse(&h_wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().id, 0x2020);
    assert_eq!(view.answers().count(), 3);
    let mut ans = view.answers();
    assert_eq!(
        ans.next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(192, 0, 2, 1))
    );
    let cname_rr = ans.next().unwrap();
    assert_eq!(cname_rr.name(), dname("www.sub.example.my."));
    match cname_rr.rdata() {
        RDataRef::CNAME(target) => assert_eq!(target, dname("api.sub.example.my.")),
        other => panic!("expected CNAME, got {other:?}"),
    }
    let mx_rr = ans.next().unwrap();
    assert_eq!(mx_rr.name(), dname("mail.sub.example.my."));
    match mx_rr.rdata() {
        RDataRef::MX(mx) => {
            assert_eq!(mx.preference(), 10);
            assert_eq!(mx.exchange(), dname("api.sub.example.my."));
        }
        other => panic!("expected MX, got {other:?}"),
    }

    // 2. dnsr-proto compresses with CompressionTable -> hickory-proto decodes identically.
    let mut buf = [0u8; 512];
    let mut flags = HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR);
    flags.set_authoritative(true);
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x2021,
        flags,
        true,
    )
    .unwrap();
    b.push_question(&Question::new(
        dname("api.sub.example.my."),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    assert!(
        b.try_push_answer(&ResourceRecord::new(
            dname("api.sub.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        ))
        .unwrap()
    );
    assert!(
        b.try_push_answer(&ResourceRecord::new(
            dname("www.sub.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::CNAME(dname("api.sub.example.my.")),
        ))
        .unwrap()
    );
    let len = b.finish().unwrap();
    let decoded = HMessage::from_vec(&buf[..len]).unwrap();
    assert_eq!(decoded.id(), 0x2021);
    assert_eq!(decoded.answers().len(), 2);
    assert_eq!(
        decoded.answers()[0].data(),
        Some(&HRData::A(A(Ipv4Addr::new(192, 0, 2, 2))))
    );
    assert_eq!(
        decoded.answers()[1].data(),
        Some(&HRData::CNAME(CNAME(hname("api.sub.example.my."))))
    );
}

#[test]
fn header_flags_and_question_bidirectional_round_trip() {
    let mut hmsg = HMessage::new();
    hmsg.set_id(0xBEEF);
    hmsg.set_message_type(MessageType::Response);
    hmsg.set_op_code(OpCode::Notify);
    hmsg.set_authoritative(true);
    hmsg.set_truncated(true);
    hmsg.set_recursion_desired(true);
    hmsg.set_recursion_available(true);
    hmsg.set_authentic_data(true);
    hmsg.set_checking_disabled(true);
    hmsg.set_response_code(HResponseCode::NXDomain);
    hmsg.add_query(Query::query(hname("flags.example.my."), HRecordType::SOA));

    let wire = hmsg.to_vec().unwrap();
    let view = MessageView::parse(&wire, ResourceLimits::DEFAULT).unwrap();
    let f = view.header().flags;
    assert_eq!(view.header().id, 0xBEEF);
    assert!(f.is_response());
    assert_eq!(f.opcode(), OperationCode::NOTIFY);
    assert!(f.is_authoritative());
    assert!(f.is_truncated());
    assert!(f.recursion_desired());
    assert!(f.recursion_available());
    assert!(f.authentic_data());
    assert!(f.checking_disabled());
    assert_eq!(f.rcode(), ResponseCode::NXDOMAIN);
    let q = view.questions().next().unwrap();
    assert_eq!(q.qname(), dname("flags.example.my."));
    assert_eq!(q.qtype(), RecordType::SOA);
}

#[test]
fn p0_rdata_and_unknown_rfc3597_round_trip() {
    let mut hmsg = HMessage::new();
    hmsg.set_id(0x3030);
    hmsg.set_message_type(MessageType::Response);
    hmsg.add_answer(Record::from_rdata(
        hname("a.example.my."),
        60,
        HRData::A(A(Ipv4Addr::new(192, 0, 2, 10))),
    ));
    hmsg.add_answer(Record::from_rdata(
        hname("aaaa.example.my."),
        120,
        HRData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10))),
    ));
    hmsg.add_answer(Record::from_rdata(
        hname("example.my."),
        300,
        HRData::NS(NS(hname("ns1.example.my."))),
    ));
    hmsg.add_answer(Record::from_rdata(
        hname("example.my."),
        300,
        HRData::SOA(SOA::new(
            hname("ns1.example.my."),
            hname("hm.example.my."),
            2026123101,
            3600,
            600,
            86400,
            300,
        )),
    ));
    hmsg.add_answer(Record::from_rdata(
        hname("ptr.example.my."),
        300,
        HRData::PTR(PTR(hname("a.example.my."))),
    ));
    hmsg.add_answer(Record::from_rdata(
        hname("txt.example.my."),
        300,
        HRData::TXT(TXT::new(vec![String::from("hello"), String::from("dnsr")])),
    ));
    hmsg.add_answer(Record::from_rdata(
        hname("srv.example.my."),
        300,
        HRData::SRV(SRV::new(10, 5, 443, hname("a.example.my."))),
    ));

    let wire = hmsg.to_vec().unwrap();
    let view = MessageView::parse(&wire, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.answers().count(), 7);
    let mut it = view.answers();
    assert_eq!(
        it.next().unwrap().rdata(),
        RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(
        it.next().unwrap().rdata(),
        RDataRef::AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10))
    );
    match it.next().unwrap().rdata() {
        RDataRef::NS(ns) => assert_eq!(ns, dname("ns1.example.my.")),
        other => panic!("expected NS, got {other:?}"),
    }
    match it.next().unwrap().rdata() {
        RDataRef::SOA(soa) => {
            assert_eq!(soa.mname(), dname("ns1.example.my."));
            assert_eq!(soa.rname(), dname("hm.example.my."));
            assert_eq!(soa.serial(), Serial::new(2026123101));
            assert_eq!(soa.refresh(), 3600);
            assert_eq!(soa.retry(), 600);
            assert_eq!(soa.expire(), 86400);
            assert_eq!(soa.minimum(), 300);
        }
        other => panic!("expected SOA, got {other:?}"),
    }
    match it.next().unwrap().rdata() {
        RDataRef::PTR(ptr) => assert_eq!(ptr, dname("a.example.my.")),
        other => panic!("expected PTR, got {other:?}"),
    }
    match it.next().unwrap().rdata() {
        RDataRef::TXT(txt) => {
            let chunks: Vec<&[u8]> = txt.iter().collect();
            assert_eq!(chunks, vec![&b"hello"[..], &b"dnsr"[..]]);
        }
        other => panic!("expected TXT, got {other:?}"),
    }
    match it.next().unwrap().rdata() {
        RDataRef::SRV(srv) => {
            assert_eq!(srv.priority(), 10);
            assert_eq!(srv.weight(), 5);
            assert_eq!(srv.port(), 443);
            assert_eq!(srv.target(), dname("a.example.my.").as_name_ref());
        }
        other => panic!("expected SRV, got {other:?}"),
    }

    // RFC 3597 Unknown type TYPE65000 preserves arbitrary pointer-like bytes verbatim through hickory.
    let unknown_rr = ResourceRecord::new(
        dname("unk.example.my."),
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::Unknown(UnknownRData::from_slice(
            RecordType::from_u16(65_000),
            &[0xC0, 0x0C, 0xDE, 0xAD, 0xBE, 0xEF],
        )),
    );
    let mut buf = [0u8; 256];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x3031,
        HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
        false,
    )
    .unwrap();
    assert!(b.try_push_answer(&unknown_rr).unwrap());
    let len = b.finish().unwrap();
    let re_encoded = round_trip_via_hickory(&buf[..len]);
    let view2 = MessageView::parse(&re_encoded, ResourceLimits::DEFAULT).unwrap();
    assert_eq!(
        view2.answers().next().unwrap().rdata(),
        RDataRef::Unknown(dnsr_proto::UnknownRDataRef::new(
            RecordType::from_u16(65_000),
            &[0xC0, 0x0C, 0xDE, 0xAD, 0xBE, 0xEF],
        ))
    );
}

#[test]
fn edns_opt_and_badvers_bidirectional_round_trip() {
    // 1. hickory-proto -> dnsr-proto EDNS(0) with DO=1, payload=1232, BADVERS, and NSID option.
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.set_dnssec_ok(true);
    edns.options_mut()
        .insert(hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
            EdnsCode::NSID.into(),
            b"mata-ns1".to_vec(),
        ));
    let mut hmsg = HMessage::new();
    hmsg.set_id(0x4040);
    hmsg.set_message_type(MessageType::Response);
    hmsg.set_response_code(HResponseCode::BADVERS);
    hmsg.set_edns(edns);
    let h_wire = hmsg.to_vec().unwrap();
    let view = MessageView::parse(&h_wire, ResourceLimits::DEFAULT).unwrap();
    let opt = view.edns().unwrap();
    assert_eq!(opt.udp_payload_size(), 1232);
    assert!(opt.dnssec_ok());
    assert_eq!(view.extended_rcode(), ResponseCode::BADVERS);
    let opts: Vec<_> = opt.options().collect();
    assert_eq!(opts.len(), 1);
    assert_eq!(opts[0], dnsr_proto::EdnsOptionRef::Nsid(b"mata-ns1"));

    // 2. dnsr-proto -> hickory-proto EDNS(0) with DO=1, payload=1232, BADVERS, NSID, and unknown option.
    let mut buf = [0u8; 256];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x4041,
        HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
        false,
    )
    .unwrap();
    let mut d_opt = OptRecord::default()
        .with_udp_payload_size(1232)
        .with_extended_rcode(1)
        .with_dnssec_ok(true);
    d_opt.push_option(EdnsOption::Nsid(Box::from(&b"dnsr-ns1"[..])));
    d_opt.push_option(EdnsOption::Unknown {
        code: EdnsOptionCode::from_u16(65_001),
        data: Box::from(&[1u8, 2, 3][..]),
    });
    b.set_edns(&d_opt).unwrap();
    let len = b.finish().unwrap();
    let decoded = HMessage::from_vec(&buf[..len]).unwrap();
    let h_opt = decoded.extensions().as_ref().unwrap();
    assert_eq!(h_opt.max_payload(), 1232);
    assert!(h_opt.dnssec_ok());
    // hickory-proto 0.24.4 formats numeric extended RCODE 16 as BADSIG (same code as BADVERS).
    assert_eq!(u16::from(decoded.response_code()), 16);
    let h_opts = h_opt.options().as_ref();
    assert_eq!(h_opts.len(), 2);
    assert_eq!(
        h_opts.get(&EdnsCode::NSID),
        Some(&hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
            EdnsCode::NSID.into(),
            b"dnsr-ns1".to_vec()
        ))
    );
    assert_eq!(
        h_opts.get(&EdnsCode::from(65_001)),
        Some(&hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
            65_001,
            vec![1u8, 2, 3]
        ))
    );
}

#[test]
fn dnssec_and_p1_rdata_bidirectional_round_trip() {
    // Window 0, len 6: A (1 -> byte 0, 0x40), AAAA (28 -> byte 3, 0x08), RRSIG (46 -> byte 5, 0x02).
    let bitmap = TypeBitmap::from_wire_nsec(&[0, 6, 0x40, 0x00, 0x00, 0x08, 0x00, 0x02]).unwrap();
    assert!(bitmap.contains(RecordType::A));
    assert!(bitmap.contains(RecordType::AAAA));
    assert!(bitmap.contains(RecordType::RRSIG));
    let records = vec![
        ResourceRecord::new(
            dname("example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::DNSKEY(Dnskey::new(257, 3, 13, Box::from(&[0x11u8; 64][..]))),
        ),
        ResourceRecord::new(
            dname("example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::DS(Ds {
                key_tag: 12345,
                algorithm: 13,
                digest_type: 2,
                digest: Box::from(&[0x22u8; 32][..]),
            }),
        ),
        ResourceRecord::new(
            dname("example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::RRSIG(Rrsig {
                type_covered: RecordType::A,
                algorithm: 13,
                labels: 2,
                original_ttl: 300,
                signature_expiration: 1_800_000_000,
                signature_inception: 1_700_000_000,
                key_tag: 12345,
                signer_name: dname("example.my."),
                signature: Box::from(&[0x33u8; 64][..]),
            }),
        ),
        ResourceRecord::new(
            dname("example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::NSEC(Nsec {
                next_domain_name: dname("www.next-zone.test."),
                type_bitmaps: bitmap.clone(),
            }),
        ),
        ResourceRecord::new(
            dname("abc123.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::NSEC3(Nsec3 {
                hash_algorithm: 1,
                flags: 0,
                iterations: 0,
                salt: Box::from(&[0xAA, 0xBB][..]),
                next_hashed_owner_name: Box::from(&[0x44u8; 20][..]),
                type_bitmaps: bitmap,
            }),
        ),
        ResourceRecord::new(
            dname("example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::CAA(Caa::new(
                0,
                Box::from(&b"issue"[..]),
                Box::from(&b"letsencrypt.org"[..]),
            )),
        ),
        ResourceRecord::new(
            dname("alias.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::DNAME(dname("target.dname-dest.test.")),
        ),
        ResourceRecord::new(
            dname("naptr.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::NAPTR(Naptr {
                order: 100,
                preference: 10,
                flags: Box::from(&b"s"[..]),
                services: Box::from(&b"SIP+D2U"[..]),
                regexp: Box::from(&b""[..]),
                replacement: dname("_sip._udp.naptr-dest.test."),
            }),
        ),
        ResourceRecord::new(
            dname("_443._tcp.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::TLSA(Tlsa::new(3, 1, 1, Box::from(&[0x55u8; 32][..]))),
        ),
        ResourceRecord::new(
            dname("ssh.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SSHFP(Sshfp::new(1, 2, Box::from(&[0x66u8; 32][..]))),
        ),
        ResourceRecord::new(
            dname("_dns.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SVCB(Svcb::new(
                1,
                dname("svc.svcb-dest.test."),
                SvcParams::empty(),
            )),
        ),
        ResourceRecord::new(
            dname("https.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::HTTPS(Svcb::new(
                0,
                dname("cdn.https-dest.test."),
                SvcParams::empty(),
            )),
        ),
        ResourceRecord::new(
            dname("srv.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SRV(Srv {
                priority: 10,
                weight: 20,
                port: 853,
                target: dname("dns.srv-dest.test."),
            }),
        ),
        ResourceRecord::new(
            dname("mx.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::MX(Mx {
                preference: 10,
                exchange: dname("mail.example.my."),
            }),
        ),
        ResourceRecord::new(
            dname("txt.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::TXT(Txt::from_wire(&[5, b'h', b'e', b'l', b'l', b'o']).unwrap()),
        ),
        ResourceRecord::new(
            dname("soa.example.my."),
            RecordClass::IN,
            Ttl::from_wire(300),
            RData::SOA(Soa {
                mname: dname("ns1.example.my."),
                rname: dname("hm.example.my."),
                serial: Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            }),
        ),
    ];

    let mut buf = vec![0u8; 4096];
    // 1. Verify hickory-proto decodes ALL 16 DNSSEC + P1 records in one combined message.
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x5050,
        HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
        false,
    )
    .unwrap();
    for rr in &records {
        assert!(b.try_push_answer(rr).unwrap());
    }
    let len = b.finish().unwrap();
    let h_combined = HMessage::from_vec(&buf[..len]).unwrap();
    assert_eq!(h_combined.answers().len(), records.len());

    // 2. Round-trip each record individually through hickory-proto (avoids hickory-proto 0.24.4
    // compressing RFC-3597-uncompressed target names against prior records in the same message).
    for (i, rr) in records.iter().enumerate() {
        let mut sbuf = vec![0u8; 1024];
        let mut sb = MessageBuilder::new(
            WireWriter::new(&mut sbuf, ResourceLimits::DEFAULT),
            0x5100u16.wrapping_add(u16::try_from(i).unwrap()),
            HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
            false,
        )
        .unwrap();
        assert!(sb.try_push_answer(rr).unwrap());
        let slen = sb.finish().unwrap();
        let h_round_trip = round_trip_via_hickory(&sbuf[..slen]);
        let view = MessageView::parse(&h_round_trip, ResourceLimits::DEFAULT).unwrap();
        let decoded = view.answers().next().unwrap().to_owned_record();
        assert_eq!(&decoded, rr);
    }
}

#[test]
fn malformed_inputs_rejected_by_both_implementations() {
    // 1. Truncated header (5 bytes).
    let short = [0x01u8, 0x02, 0x00, 0x00, 0x00];
    assert!(MessageView::parse(&short, ResourceLimits::DEFAULT).is_err());
    assert!(HMessage::from_vec(&short).is_err());

    // 2. Self-loop compression pointer at offset 12.
    let loop_msg = [
        0x12u8, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00,
        0x01, 0x00, 0x01,
    ];
    assert!(MessageView::parse(&loop_msg, ResourceLimits::DEFAULT).is_err());
    assert!(HMessage::from_vec(&loop_msg).is_err());

    // 3. Truncated question tail.
    let trunc_q = [
        0x12u8, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w', b'w',
        b'w', 0x00, 0x00,
    ];
    assert!(MessageView::parse(&trunc_q, ResourceLimits::DEFAULT).is_err());
    assert!(HMessage::from_vec(&trunc_q).is_err());
}
