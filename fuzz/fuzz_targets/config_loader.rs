//! TOML config parse + validation (file references resolve under a non-existent base dir).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = dnsr_server::config::parse_config_str(text, std::path::Path::new("/nonexistent-fuzz"));
});
