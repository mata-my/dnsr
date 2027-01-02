//! RFC 1035 master-file parser.
#![no_main]
use dnsr_proto::{Name, RecordClass};
use dnsr_zone::{ZoneLimits, parse_zone};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let origin = Name::from_presentation("example.test.").expect("static origin");
    let _ = parse_zone(text, &origin, RecordClass::IN, ZoneLimits::DEFAULT);
});
