//! Security regression tests for `dnsr-proto` header count and SVCB/HTTPS parameter validation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use dnsr_proto::{
    DecodeError, Header, HeaderFlags, MessageBuilder, MessageView, Name, Question, RData,
    RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, SvcParamKey,
    SvcParamsRef, Ttl, WireWriter,
};

#[test]
fn proto_03_qdcount_included_in_max_total_records() {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x1111,
        HeaderFlags::query(true),
        false,
    )
    .unwrap();
    let qname = Name::from_presentation("example.my.").unwrap();
    b.push_question(&Question::new(
        qname.clone(),
        RecordType::A,
        RecordClass::IN,
    ))
    .unwrap();
    let rr = ResourceRecord::new(
        qname,
        RecordClass::IN,
        Ttl::from_wire(60),
        RData::A(core::net::Ipv4Addr::new(192, 0, 2, 1)),
    );
    assert!(b.try_push_answer(&rr).unwrap());
    let len = b.finish().unwrap();

    // qdcount(1) + ancount(1) = 2 exceeds max_total_records = 1.
    let tight = ResourceLimits {
        max_total_records: 1,
        ..ResourceLimits::DEFAULT
    };
    assert!(matches!(
        Header::decode_bytes(&buf[..len], tight),
        Err(DecodeError::ResourceLimitExceeded {
            limit: "max_total_records"
        })
    ));

    let exact = ResourceLimits {
        max_total_records: 2,
        ..ResourceLimits::DEFAULT
    };
    assert!(Header::decode_bytes(&buf[..len], exact).is_ok());
}

#[test]
fn proto_05_svcb_validates_known_param_value_formats() {
    let encode_tlv = |key: SvcParamKey, val: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + val.len());
        out.extend_from_slice(&key.to_u16().to_be_bytes());
        out.extend_from_slice(&u16::try_from(val.len()).unwrap().to_be_bytes());
        out.extend_from_slice(val);
        out
    };

    // Valid mandatory (key 1, key 3), alpn ("h2"), no-default-alpn (empty), port (443), hints.
    let mut valid = Vec::new();
    valid.extend(encode_tlv(SvcParamKey::MANDATORY, &[0, 1, 0, 3]));
    valid.extend(encode_tlv(SvcParamKey::ALPN, &[2, b'h', b'2']));
    valid.extend(encode_tlv(SvcParamKey::NO_DEFAULT_ALPN, &[]));
    valid.extend(encode_tlv(SvcParamKey::PORT, &443u16.to_be_bytes()));
    valid.extend(encode_tlv(SvcParamKey::IPV4_HINT, &[192, 0, 2, 1]));
    valid.extend(encode_tlv(SvcParamKey::IPV6_HINT, &[0u8; 16]));
    assert!(SvcParamsRef::parse(&valid).is_ok());

    // Invalid formats must all fail with InvalidSvcParam.
    let bad_cases = [
        encode_tlv(SvcParamKey::MANDATORY, &[]),
        encode_tlv(SvcParamKey::MANDATORY, &[0, 0]), // key 0 forbidden
        encode_tlv(SvcParamKey::MANDATORY, &[0, 3, 0, 1]), // descending
        encode_tlv(SvcParamKey::MANDATORY, &[0, 1, 0, 1]), // duplicate
        encode_tlv(SvcParamKey::ALPN, &[]),
        encode_tlv(SvcParamKey::ALPN, &[0]), // empty protocol string
        encode_tlv(SvcParamKey::ALPN, &[5, b'h', b'2']), // truncated string
        encode_tlv(SvcParamKey::NO_DEFAULT_ALPN, &[1]),
        encode_tlv(SvcParamKey::PORT, &[1]),
        encode_tlv(SvcParamKey::IPV4_HINT, &[1, 2, 3]),
        encode_tlv(SvcParamKey::IPV6_HINT, &[0u8; 12]),
    ];
    for case in bad_cases {
        assert!(
            matches!(
                SvcParamsRef::parse(&case),
                Err(DecodeError::InvalidSvcParam { .. })
            ),
            "expected InvalidSvcParam for {case:?}"
        );
    }
}

#[test]
fn proto_08_l1_message_view_allows_multi_question_for_upper_layer_policy() {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::new(
        WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
        0x2222,
        HeaderFlags::response_from(HeaderFlags::query(false), ResponseCode::NOERROR),
        false,
    )
    .unwrap();
    let q1 = Question::new(
        Name::from_presentation("a.example.").unwrap(),
        RecordType::A,
        RecordClass::IN,
    );
    let q2 = Question::new(
        Name::from_presentation("b.example.").unwrap(),
        RecordType::AAAA,
        RecordClass::IN,
    );
    b.push_question(&q1).unwrap();
    b.push_question(&q2).unwrap();
    let len = b.finish().unwrap();

    let view = MessageView::parse(&buf[..len], ResourceLimits::DEFAULT).unwrap();
    assert_eq!(view.header().qdcount, 2);
}
