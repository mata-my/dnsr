//! Regression tests for Wave S-8 DNSSEC secret zeroization (`DNSSEC-05`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use dnsr_dnssec::{SigningKeyPair, TsigAlgorithm, TsigKey};
use dnsr_proto::Name;

#[test]
fn dnssec_05_key_materials_redact_debug_and_drop_cleanly() {
    let kp = SigningKeyPair::generate_ed25519(false).unwrap();
    assert!(kp.pkcs8_der().is_some_and(|der| !der.is_empty()));
    let kp_dbg = format!("{kp:?}");
    assert!(kp_dbg.contains("[redacted]"));
    drop(kp);

    let tsig = TsigKey::new(
        Name::from_presentation("xfer.example.").unwrap(),
        TsigAlgorithm::HmacSha256,
        b"zeroized-secret-bytes-123".to_vec(),
    )
    .unwrap();
    let tsig_dbg = format!("{tsig:?}");
    assert!(!tsig_dbg.contains("zeroized-secret-bytes-123"));
    assert!(tsig_dbg.contains("[REDACTED]"));
    drop(tsig);
}
