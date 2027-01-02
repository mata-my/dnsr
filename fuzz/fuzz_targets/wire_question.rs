//! Name decompression focus: fuzz bytes become the question/answer region after a fixed header,
//! so compression pointers land on header bytes, the name itself, and forward offsets.
#![no_main]
use dnsr_proto::{MessageView, ResourceLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    msg.extend_from_slice(data);
    let Ok(view) = MessageView::parse(&msg, ResourceLimits::DEFAULT) else {
        return;
    };
    for q in view.questions() {
        let owned = q.to_owned_question();
        assert!(owned.qname.as_name_ref().wire_len() <= 255);
        let _ = owned.qname.to_string();
    }
    for rr in view.answers() {
        let o = rr.to_owned_record();
        assert!(o.name.as_name_ref().wire_len() <= 255);
        let _ = format!("{o:?}");
    }
});
