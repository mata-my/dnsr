//! RPZ parser plus one evaluation of the compiled snapshot.
#![no_main]
use dnsr_policy::{PolicyQuery, RpzLimits, parse_rpz};
use dnsr_proto::{Name, RecordType};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let origin = Name::from_presentation("rpz.local.").expect("static origin");
    if let Ok(snap) = parse_rpz(text, &origin, 1, RpzLimits::DEFAULT) {
        for q in ["a.example.", "www.ads.example.", "example."] {
            let _ = snap.evaluate(&PolicyQuery {
                client_ip: "192.0.2.5".parse().expect("static ip"),
                qname: Name::from_presentation(q).expect("static name"),
                qtype: RecordType::A,
            });
        }
    }
});
