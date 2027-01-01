//! Regression tests for Wave S-9 fail-closed service defaults (`SVC-01`).

use dnsr_service::{AccessControl, ClientRedaction, DecisionLog, UnmatchedClientPolicy};

#[test]
fn svc_01_access_control_and_decision_log_default_fail_closed() {
    assert_eq!(
        AccessControl::default().unmatched_client_policy,
        UnmatchedClientPolicy::AuthoritativeOnly
    );
    assert_eq!(
        DecisionLog::new(8).config().client_redaction,
        ClientRedaction::SubnetPrefix
    );
}
