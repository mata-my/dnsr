//! Security regression tests for `dnsr-proto` wire parser bounds, EDNS, and compression pointers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::Ipv4Addr;

use dnsr_proto::{
    DecodeError, EncodeError, HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question,
    RData, RecordClass, RecordType, ResourceLimits, ResourceRecord, Ttl, WireCursor, WireWriter,
};

fn build_query_with_opt_rdata(opt_rdata: &[u8]) -> Vec<u8> {
    let mut msg = vec![
        // Header: ID=0x1234, QR=0, QDCOUNT=1, AN=0, NS=0, AR=1
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        // QNAME: example. (root + 7 + "example" + 0)
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, // QTYPE=A, QCLASS=IN
        0x00, 0x01, 0x00, 0x01, // OPT record: owner=., TYPE=41, CLASS=1232, TTL=0
        0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00,
    ];
    msg.extend_from_slice(&(u16::try_from(opt_rdata.len()).unwrap()).to_be_bytes());
    msg.extend_from_slice(opt_rdata);
    msg
}

fn push_tlv(buf: &mut Vec<u8>, code: u16, data: &[u8]) {
    buf.extend_from_slice(&code.to_be_bytes());
    buf.extend_from_slice(&(u16::try_from(data.len()).unwrap()).to_be_bytes());
    buf.extend_from_slice(data);
}

#[test]
fn proto01_rejects_excessive_edns_options() {
    let mut rdata = Vec::new();
    for _ in 0..64 {
        push_tlv(&mut rdata, 3, b"x"); // NSID
    }
    let ok_msg = build_query_with_opt_rdata(&rdata);
    assert!(MessageView::parse(&ok_msg, ResourceLimits::DEFAULT).is_ok());

    push_tlv(&mut rdata, 3, b"y"); // 65th option
    let bad_msg = build_query_with_opt_rdata(&rdata);
    assert_eq!(
        MessageView::parse(&bad_msg, ResourceLimits::DEFAULT).unwrap_err(),
        DecodeError::ResourceLimitExceeded {
            limit: "max_edns_options"
        }
    );
}

#[test]
fn proto02_rejects_malformed_ecs_and_tcp_keepalive() {
    // ECS too short (3 bytes).
    let mut rdata = Vec::new();
    push_tlv(&mut rdata, 8, &[0, 1, 24]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_err()
    );

    // ECS wrong address length for /24 (only 2 bytes instead of 3).
    rdata.clear();
    push_tlv(&mut rdata, 8, &[0, 1, 24, 0, 192, 0]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_err()
    );

    // ECS unknown family 99.
    rdata.clear();
    push_tlv(&mut rdata, 8, &[0, 99, 0, 0]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_err()
    );

    // Valid IPv4 /24 ECS.
    rdata.clear();
    push_tlv(&mut rdata, 8, &[0, 1, 24, 0, 192, 0, 2]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_ok()
    );

    // TCP_KEEPALIVE invalid length (1 byte and 3 bytes).
    rdata.clear();
    push_tlv(&mut rdata, 11, &[1]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_err()
    );
    rdata.clear();
    push_tlv(&mut rdata, 11, &[0, 1, 2]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_err()
    );

    // Valid TCP_KEEPALIVE (0 bytes and 2 bytes).
    rdata.clear();
    push_tlv(&mut rdata, 11, &[]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_ok()
    );
    rdata.clear();
    push_tlv(&mut rdata, 11, &[0, 100]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_ok()
    );
}

#[test]
fn proto04_rejects_duplicate_cookie_and_ecs_and_clamps_payload_size() {
    let mut rdata = Vec::new();
    push_tlv(&mut rdata, 10, &[1, 2, 3, 4, 5, 6, 7, 8]);
    push_tlv(&mut rdata, 10, &[9, 10, 11, 12, 13, 14, 15, 16]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_err()
    );

    rdata.clear();
    push_tlv(&mut rdata, 8, &[0, 1, 24, 0, 192, 0, 2]);
    push_tlv(&mut rdata, 8, &[0, 1, 24, 0, 198, 51, 100]);
    assert!(
        MessageView::parse(&build_query_with_opt_rdata(&rdata), ResourceLimits::DEFAULT).is_err()
    );

    assert_eq!(OptRecord::new(100).effective_udp_payload_size(1232), 512);
    assert_eq!(
        OptRecord::new(65_000).effective_udp_payload_size(1232),
        1232
    );
    assert_eq!(OptRecord::new(1024).effective_udp_payload_size(1232), 1024);
}

#[test]
fn proto06_rejects_compression_pointer_into_dns_header() {
    // Question QNAME starts at offset 12 and points backward to offset 2 (inside the 12-byte header).
    let msg = [
        0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x02, 0x00,
        0x01, 0x00, 0x01,
    ];
    let err = MessageView::parse(&msg, ResourceLimits::DEFAULT).unwrap_err();
    assert_eq!(err, DecodeError::InvalidCompressionPointer { offset: 2 });

    // Direct cursor with min_pointer_offset = 12 also rejects pointer to 0.
    let mut cur = WireCursor::with_offset(&msg, 12, ResourceLimits::DEFAULT)
        .unwrap()
        .with_min_pointer_offset(12);
    assert!(cur.read_name().is_err());
}

#[test]
fn proto07_message_builder_restores_section_on_non_truncation_error() {
    let mut buf = [0u8; 512];
    let mut mb = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x1111,
        HeaderFlags::query(false),
        true,
    )
    .unwrap();
    mb.push_question(&Question::new(
        Name::from_presentation("a.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();

    // Push an OPT record into Authorities section via try_push_authority (fails non-truncation!).
    let opt_rr = ResourceRecord::new(
        Name::root(),
        RecordClass::IN,
        Ttl::from_wire(0),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    // Construct a record that triggers a non-truncation encode error: pushing an Answer first works,
    // while pushing an OPT record in Authorities returns InvalidSectionOrder/OptInWrongSection.
    // Verify pushing valid Authority AFTER a failed Additional error is still permitted when the
    // error happens on section advance (using ResourceLimits with max_total_records = 1).
    let mut small_limits = ResourceLimits::DEFAULT;
    small_limits.max_total_records = 1;
    let mut buf2 = [0u8; 512];
    let mut mb2 = MessageBuilder::new(
        WireWriter::new(&mut buf2, small_limits),
        0x2222,
        HeaderFlags::query(false),
        true,
    )
    .unwrap();
    mb2.push_question(&Question::new(
        Name::from_presentation("a.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    assert!(mb2.try_push_answer(&opt_rr).unwrap());
    // This fails with ResourceLimitExceeded before finishing Additionals.
    assert!(matches!(
        mb2.try_push_additional(&opt_rr),
        Err(EncodeError::ResourceLimitExceeded { .. })
    ));
    // Section must NOT have permanently advanced to Additionals (so an empty Authority check works).
    assert!(mb2.try_push_authority_rrset(&[]).unwrap());
}

/// Regression: a compressing `MessageBuilder` started at a non-zero writer offset (e.g. after a
/// TCP length prefix) must not emit pointers relative to the buffer instead of the message.
#[test]
fn compressed_builder_at_nonzero_offset_keeps_names_intact() {
    let owner = Name::from_presentation("a.example.").unwrap();
    let mut buf = [0u8; 512];
    let mut writer = WireWriter::new(&mut buf, ResourceLimits::DEFAULT);
    writer.write_u16_be(0).unwrap(); // placeholder TCP length prefix
    let mut b = MessageBuilder::new(writer, 7, HeaderFlags::query(true), true).unwrap();
    b.push_question(&Question::new(
        Name::from_presentation("example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    assert!(
        b.try_push_answer(&ResourceRecord::new(
            owner.clone(),
            RecordClass::IN,
            Ttl::from_wire(60),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ))
        .unwrap()
    );
    let len = b.finish().unwrap();
    let view = MessageView::parse(&buf[2..2 + len], ResourceLimits::DEFAULT).unwrap();
    let got = view.answers().next().unwrap().to_owned_record().name;
    assert_eq!(
        got, owner,
        "answer owner corrupted by mis-based compression pointer"
    );
}
