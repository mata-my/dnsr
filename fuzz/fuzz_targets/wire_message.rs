//! Full message decode: every section, ref/owned equality, OPT, and encode -> re-parse round trip.
#![no_main]
use dnsr_proto::{MessageView, ResourceLimits, WireWriter};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let lim = ResourceLimits::DEFAULT;
    let Ok(view) = MessageView::parse(data, lim) else {
        return;
    };
    let h = view.header();
    assert_eq!(view.questions().count(), usize::from(h.qdcount));
    assert_eq!(view.answers().count(), usize::from(h.ancount));
    assert_eq!(view.authorities().count(), usize::from(h.nscount));
    let ar = view.additionals().count() + usize::from(view.edns().is_some());
    assert_eq!(ar, usize::from(h.arcount));
    for rr in view.answers().chain(view.authorities()).chain(view.additionals()) {
        let _ = format!("{}", rr.name());
        let o = rr.to_owned_record();
        assert!(rr == o);
    }
    if let Some(e) = view.edns() {
        for _ in e.options() {}
        let _ = e.to_owned_opt();
    }
    let owned = view.to_owned_message();
    for compress in [false, true] {
        let mut buf = vec![0u8; 70_000];
        let mut w = WireWriter::new(&mut buf, lim);
        if let Ok(n) = owned.encode(&mut w, compress) {
            let out = &buf[..n];
            let v2 = MessageView::parse(out, lim).expect("re-encoded message must parse");
            assert!(v2.to_owned_message() == owned, "round trip mismatch");
        }
    }
});
