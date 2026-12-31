//! Public facade integration test exercising `dnsr::proto`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use core::net::Ipv4Addr;

use dnsr::proto::{
    CompressionTable, HeaderFlags, MessageBuilder, MessageView, Name, OptRecord, Question, RData,
    RDataRef, RecordClass, RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl,
    WireWriter,
};

#[test]
fn facade_builds_and_parses_compressed_response_with_edns() {
    let qname = Name::from_presentation("api.example.my.").unwrap();
    let question = Question::new(qname.clone(), RecordType::A, RecordClass::IN);
    let answer = ResourceRecord::new(
        qname,
        RecordClass::IN,
        Ttl::from_wire(300),
        RData::A(Ipv4Addr::new(192, 0, 2, 10)),
    );
    let opt = OptRecord::default().with_dnssec_ok(true);

    // Ensure CompressionTable is also publicly reachable through the facade.
    let mut table = CompressionTable::new();
    table.clear();

    let mut buf = [0u8; 512];
    let writer = WireWriter::new(&mut buf, ResourceLimits::STRICT_UDP);
    let flags = HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR);
    let mut builder = MessageBuilder::new(writer, 0xABCD, flags, true).unwrap();
    builder.push_question(&question).unwrap();
    assert!(builder.try_push_answer(&answer).unwrap());
    builder.set_edns(&opt).unwrap();
    let len = builder.finish().unwrap();

    let view = MessageView::parse(&buf[..len], ResourceLimits::STRICT_UDP).unwrap();
    assert_eq!(view.header().id, 0xABCD);
    assert_eq!(view.questions().count(), 1);
    let decoded_ans = view.answers().next().unwrap();
    assert_eq!(
        decoded_ans.rdata(),
        RDataRef::A(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(view.edns().unwrap(), opt);
}
