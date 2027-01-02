//! Integration tests for `dnsr_server::bind_migration`: exact view-membership zone-set
//! partitioning, 5-category nested directive classification, multi-file include safety, and
//! secret redaction.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dnsr_server::{
    BindAuditOptions, DirectiveCategory, DirectiveScope, MigrationAssuranceLevel, SourceLocation,
    audit_bind_bundle, audit_named_conf_text, audit_named_conf_text_with_options,
    format_bind_audit_human, parse_config_str,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "dnsr-bind-mig-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn exact_view_membership_zone_set_partitioning_prevents_visibility_leaks() {
    let dir = TempDirGuard::new("partition");
    let conf = r#"
view "staff" {
    match-clients { 10.1.0.0/16; };
    zone "org.example." IN { type primary; file "org.zone"; };
    zone "hr.example." IN { type primary; file "hr.zone"; };
};
view "students" {
    match-clients { 10.2.0.0/16; };
    zone "org.example." IN { type primary; file "org.zone"; };
    zone "student.example." IN { type primary; file "student.zone"; };
};
view "research" {
    match-clients { 10.3.0.0/16; };
    zone "org.example." IN { type primary; file "org.zone"; };
    zone "hr.example." IN { type primary; file "hr.zone"; };
    zone "student.example." IN { type primary; file "student.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert_eq!(report.completeness.zone_set_count, 3);
    assert!(report.completeness.namespace_matrix_verified);
    assert!(!report.completeness.requires_manual_review);
    assert!((report.completeness.completeness_pct - 100.0).abs() < f64::EPSILON);

    // Parse emitted starter TOML through the production config loader and check exact visibility.
    let parsed = parse_config_str(&report.starter_toml, &dir.0).unwrap();
    let zones_for = |view_name: &str| -> BTreeSet<String> {
        let view = parsed.views.iter().find(|v| v.name == view_name).unwrap();
        let mut out: BTreeSet<String> = view.zones.iter().map(|z| z.origin.to_string()).collect();
        for set_name in &view.zone_sets {
            let entries = parsed.zone_sets.get(set_name).unwrap();
            for z in entries {
                out.insert(z.origin.to_string());
            }
        }
        out
    };

    let staff = zones_for("staff");
    let students = zones_for("students");
    let research = zones_for("research");

    assert_eq!(
        staff,
        BTreeSet::from([String::from("org.example."), String::from("hr.example.")])
    );
    assert_eq!(
        students,
        BTreeSet::from([
            String::from("org.example."),
            String::from("student.example."),
        ])
    );
    assert_eq!(
        research,
        BTreeSet::from([
            String::from("org.example."),
            String::from("hr.example."),
            String::from("student.example."),
        ])
    );
    assert!(!students.contains("hr.example."));
    assert!(!staff.contains("student.example."));
}

#[test]
fn nested_zone_directives_are_classified_and_trigger_manual_review() {
    let conf = r#"
view "corp" {
    match-clients { 10.10.0.0/16; };
    zone "corp.example." IN {
        type primary;
        file "corp.zone";
        allow-update { 10.10.0.5; };
        auto-dnssec maintain;
        unknown-vendor-knob yes;
    };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.completeness_pct < 100.0);
    assert!(report.completeness.requires_manual_review);

    let find_kw = |kw: &str| {
        report
            .completeness
            .classified_directives
            .iter()
            .find(|d| d.keyword == kw)
            .unwrap()
    };
    assert_eq!(
        find_kw("allow-update").category,
        DirectiveCategory::ManualInterventionRequired
    );
    assert_eq!(
        find_kw("auto-dnssec").category,
        DirectiveCategory::ManualInterventionRequired
    );
    assert_eq!(
        find_kw("unknown-vendor-knob").category,
        DirectiveCategory::Unrecognized
    );
    assert_eq!(
        report.completeness.breakdown.manual_intervention_required,
        2
    );
    assert_eq!(report.completeness.breakdown.unrecognized, 1);
}

#[test]
fn multi_file_bundle_resolves_cross_file_acls_redacts_secrets_and_tracks_provenance() {
    let dir = TempDirGuard::new("bundle");
    fs::create_dir_all(dir.0.join("views")).unwrap();
    fs::create_dir_all(dir.0.join("zones")).unwrap();

    fs::write(
        dir.0.join("named.conf"),
        "include \"acls.conf\";\n\
         include \"keys.conf\";\n\
         include \"views/internal.conf\";\n\
         view \"public\" {\n\
           match-clients { any; };\n\
           include \"zones/shared.conf\";\n\
         };\n",
    )
    .unwrap();
    fs::write(
        dir.0.join("acls.conf"),
        "acl \"corp\" { 10.10.0.0/16; 192.0.2.0/24; };\n",
    )
    .unwrap();
    fs::write(
        dir.0.join("keys.conf"),
        "key \"ops-key.\" {\n\
           algorithm hmac-sha256;\n\
           secret \"BUNDLE_SECRET_MUST_STAY_REDACTED==\";\n\
         };\n",
    )
    .unwrap();
    fs::write(
        dir.0.join("views/internal.conf"),
        "view \"internal\" {\n\
           match-clients { key \"ops-key.\"; corp; };\n\
           recursion yes;\n\
           include \"../zones/shared.conf\";\n\
         };\n",
    )
    .unwrap();
    fs::write(
        dir.0.join("zones/shared.conf"),
        "zone \"shared.example.\" IN { type primary; file \"shared.zone\"; };\n",
    )
    .unwrap();

    let report = audit_bind_bundle(
        &dir.0.join("named.conf"),
        BindAuditOptions {
            root: Some(&dir.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.completeness.included_files.len(), 5);
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .all(|d| d.kind == "selector_or_and_mismatch" && d.target == "internal")
    );
    assert_eq!(report.completeness.unresolved_dependencies.len(), 1);
    assert!(report.completeness.namespace_matrix_verified);
    assert!(!report.completeness.selector_equivalence_verified);
    assert!(report.completeness.requires_manual_review);
    assert!(report.completeness.completeness_pct < 100.0);

    let internal = report.views.iter().find(|v| v.name == "internal").unwrap();
    assert_eq!(
        internal.location,
        Some(SourceLocation {
            file: String::from("views/internal.conf"),
            line: 1,
        })
    );
    assert!(internal.clients.contains(&String::from("10.10.0.0/16")));
    assert_eq!(internal.tsig_keys, vec!["ops-key."]);
    assert!(
        !report
            .starter_toml
            .contains("BUNDLE_SECRET_MUST_STAY_REDACTED")
    );
}

#[test]
fn include_cycles_path_traversal_and_symlink_escape_are_rejected() {
    let root = TempDirGuard::new("escape-root");
    let outside = TempDirGuard::new("escape-outside");
    let secret_file = outside.0.join("outside.conf");
    fs::write(
        &secret_file,
        "key \"leak.\" { algorithm hmac-sha256; secret \"OUTSIDE_LEAK_SECRET\"; };\n",
    )
    .unwrap();

    fs::write(
        root.0.join("a.conf"),
        "include \"b.conf\";\n\
         include \"../outside-missing.conf\";\n",
    )
    .unwrap();
    fs::write(root.0.join("b.conf"), "include \"a.conf\";\n").unwrap();

    #[cfg(unix)]
    let symlink_line = {
        std::os::unix::fs::symlink(&secret_file, root.0.join("escape.conf")).unwrap();
        "include \"escape.conf\";\n"
    };
    #[cfg(not(unix))]
    let symlink_line = "";

    fs::write(
        root.0.join("named.conf"),
        format!("include \"a.conf\";\n{symlink_line}"),
    )
    .unwrap();

    let report = audit_bind_bundle(
        &root.0.join("named.conf"),
        BindAuditOptions {
            root: Some(&root.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.completeness.requires_manual_review);
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "include_cycle" && d.detail.contains("a.conf -> b.conf -> a.conf"))
    );
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "path_escape" && d.target.contains("outside-missing.conf"))
    );
    #[cfg(unix)]
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "path_escape" && d.target == "escape.conf")
    );
    assert!(report.keys.is_empty());
    assert!(!report.starter_toml.contains("OUTSIDE_LEAK_SECRET"));
}

#[test]
fn negated_acl_and_special_keywords_forbid_default_true_and_require_review() {
    let conf = r#"
view "restricted" {
    match-clients { !10.0.0.0/8; any; };
    zone "a.example." IN { type primary; file "a.zone"; };
};
view "local-only" {
    match-clients { localhost; none; };
    zone "b.example." IN { type primary; file "b.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.requires_manual_review);
    assert!(report.completeness.completeness_pct < 100.0);
    assert!(
        !report.starter_toml.contains("default = true"),
        "negated ACL must NEVER collapse into `default = true`:\n{}",
        report.starter_toml
    );
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "negated_acl" && d.target == "!10.0.0.0/8")
    );
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "special_acl_keyword" && d.target == "localhost")
    );
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "special_acl_keyword" && d.target == "none")
    );
}

#[test]
fn utf8_quoted_strings_and_windows_backslash_paths_round_trip_cleanly() {
    let dir = TempDirGuard::new("utf8-win");
    let conf = "view \"café\" {\n\
                  match-clients { 10.0.0.0/8; };\n\
                  zone \"utf8.example.\" IN { type primary; file \"C:\\\\zones\\\\café.zone\"; };\n\
                };\n";
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    let view = report.views.first().unwrap();
    assert_eq!(view.name, "café");
    assert_eq!(
        view.zones.first().unwrap().file.as_deref(),
        Some("C:\\zones\\café.zone")
    );
    assert!(report.completeness.namespace_matrix_verified);
    let parsed = parse_config_str(&report.starter_toml, &dir.0).unwrap();
    assert_eq!(parsed.views.len(), 1);
    assert!(
        parsed
            .views
            .first()
            .unwrap()
            .zones
            .first()
            .unwrap()
            .file
            .to_string_lossy()
            .contains("café.zone")
    );
}

#[test]
fn non_regular_and_oversized_includes_are_rejected_without_hanging() {
    let root = TempDirGuard::new("bounds");
    fs::create_dir_all(root.0.join("subdir")).unwrap();
    // Write a file just over MAX_INCLUDE_FILE_BYTES (8 MiB + 1 byte).
    let oversized = vec![b' '; 8 * 1024 * 1024 + 1];
    fs::write(root.0.join("huge.conf"), oversized).unwrap();
    fs::write(
        root.0.join("named.conf"),
        "include \"subdir\";\ninclude \"huge.conf\";\n",
    )
    .unwrap();

    let report = audit_bind_bundle(
        &root.0.join("named.conf"),
        BindAuditOptions {
            root: Some(&root.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.completeness.requires_manual_review);
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "non_regular_include" && d.target == "subdir")
    );
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "include_limit" && d.target == "huge.conf")
    );
}

#[test]
fn views_empty_verifies_namespace_matrix_and_unemitted_directives_lower_completeness() {
    let conf = r#"
options {
    listen-on { 127.0.0.1; };
    forwarders { 192.0.2.53; };
    response-policy { zone "rpz.example"; };
};
zone "." IN { type hint; file "root.hints"; };
zone "solo.example." IN { type primary; file "solo.zone"; };
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(!report.starter_toml.contains("file = \"root.hints\""));
    assert!(report.starter_toml.contains("solo.example."));
    assert!(report.completeness.requires_manual_review);
    assert!(report.completeness.completeness_pct < 100.0);
    assert!(report.completeness.breakdown.manual_intervention_required >= 3);
}

#[test]
fn colliding_sanitized_view_names_and_unnormalized_tsig_keys_are_handled() {
    let conf = r#"
key "ops" {
    algorithm hmac-sha256;
    secret "COLLISION_TEST_SECRET_REDACTED";
};
view "a.b" {
    match-clients { key "ops."; 10.1.0.0/16; };
    zone "one.example." IN { type primary; file "one.zone"; };
};
view "a_b" {
    match-clients { 10.2.0.0/16; };
    zone "two.example." IN { type primary; file "two.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(
        !report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "unknown_tsig_key")
    );
    assert!(
        !report
            .starter_toml
            .contains("COLLISION_TEST_SECRET_REDACTED")
    );
}

#[test]
fn mixed_match_clients_or_and_mismatch_fails_selector_equivalence() {
    let conf = r#"
key "ops." {
    algorithm hmac-sha256;
    secret "MIXED_SELECTOR_SECRET_REDACTED";
};
view "ops" {
    match-clients { key "ops."; 10.1.0.0/16; };
    zone "ops.example." IN { type primary; file "ops.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(!report.completeness.selector_equivalence_verified);
    assert!(report.completeness.requires_manual_review);
    assert!(report.starter_toml.contains("# WARNING:"));
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "selector_or_and_mismatch")
    );
    // 1. Matching network, unsigned -> BIND matches `ops`, dnsr does not.
    assert!(
        report.completeness.selector_diffs.iter().any(|d| {
            d.client_ip == "10.1.0.1"
                && d.tsig_key.is_none()
                && d.bind_view.as_deref() == Some("ops")
                && d.dnsr_view.is_none()
        }),
        "missing in-CIDR unsigned mismatch: {:?}",
        report.completeness.selector_diffs
    );
    // 2. Outside network, valid TSIG key `ops.` -> BIND matches `ops`, dnsr does not.
    assert!(
        report.completeness.selector_diffs.iter().any(|d| {
            d.client_ip == "198.51.100.250"
                && d.tsig_key.as_deref() == Some("ops.")
                && d.bind_view.as_deref() == Some("ops")
                && d.dnsr_view.is_none()
        }),
        "missing outside-CIDR signed mismatch: {:?}",
        report.completeness.selector_diffs
    );
    assert!(
        !report
            .starter_toml
            .contains("MIXED_SELECTOR_SECRET_REDACTED")
    );
}

#[test]
fn pure_ip_pure_tsig_and_default_views_pass_selector_equivalence() {
    let conf = r#"
key "ops." {
    algorithm hmac-sha256;
    secret "PURE_SELECTOR_SECRET_REDACTED";
};
view "internal" {
    match-clients { 10.0.0.0/8; };
    zone "int.example." IN { type primary; file "int.zone"; };
};
view "signed" {
    match-clients { key "ops."; };
    zone "signed.example." IN { type primary; file "signed.zone"; };
};
view "public" {
    match-clients { any; };
    zone "pub.example." IN { type primary; file "pub.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(
        report.completeness.selector_equivalence_verified,
        "unexpected selector diffs: {:?}",
        report.completeness.selector_diffs
    );
    assert!(report.completeness.selector_diffs.is_empty());
    assert!(report.completeness.selector_probes_evaluated > 0);
}

#[test]
fn options_recursion_is_scope_aware_and_inherited_by_views() {
    let dir = TempDirGuard::new("scope-recursion");
    let conf = r#"
options {
    recursion no;
};
view "auth_only" {
    match-clients { 10.1.0.0/16; };
    zone "a.example." IN { type primary; file "a.zone"; };
};
view "rec_override" {
    match-clients { 10.2.0.0/16; };
    recursion yes;
    zone "b.example." IN { type primary; file "b.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(report.completeness.selector_equivalence_verified);

    let opt_rec = report
        .completeness
        .classified_directives
        .iter()
        .find(|d| d.scope == DirectiveScope::Options && d.keyword == "recursion")
        .unwrap();
    assert_eq!(
        opt_rec.category,
        DirectiveCategory::AutomaticallyTransferable
    );
    assert!(opt_rec.emitted);
    assert!(opt_rec.verified);

    let view_rec = report
        .completeness
        .classified_directives
        .iter()
        .find(|d| d.scope == DirectiveScope::View && d.keyword == "recursion")
        .unwrap();
    assert_eq!(
        view_rec.category,
        DirectiveCategory::AutomaticallyTransferable
    );
    assert!(view_rec.emitted);
    assert!(view_rec.verified);

    let parsed = parse_config_str(&report.starter_toml, &dir.0).unwrap();
    let auth_only = parsed.views.iter().find(|v| v.name == "auth_only").unwrap();
    assert_eq!(
        auth_only.resolution.as_ref().and_then(|r| r.recursion),
        Some(false)
    );
    let rec_override = parsed
        .views
        .iter()
        .find(|v| v.name == "rec_override")
        .unwrap();
    assert_eq!(
        rec_override.resolution.as_ref().and_then(|r| r.recursion),
        Some(true)
    );
}

#[test]
fn selector_probe_budget_truncation_fails_closed() {
    use std::fmt::Write as _;

    let mut conf = String::new();
    // 1,350 pure-CIDR views with destination selector => >= 3 probes/view => 4,050+ > MAX_PROBES (4,000).
    for i in 0..1_350usize {
        let a = (i / 256) % 256;
        let b = i % 256;
        let _ = writeln!(
            conf,
            "view \"net{i}\" {{ match-clients {{ 10.{a}.{b}.0/24; }}; match-destinations {{ 127.0.0.1/32; }}; zone \"z{i}.example.\" IN {{ type primary; file \"z{i}.zone\"; }}; }};"
        );
    }

    let report = audit_named_conf_text("named.conf", &conf).unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert_eq!(report.completeness.selector_probes_evaluated, 4_000);
    assert!(
        !report.completeness.selector_equivalence_verified,
        "truncated selector verification must fail closed"
    );
    assert_eq!(report.assurance_level, MigrationAssuranceLevel::Translated);
    assert!(report.completeness.requires_manual_review);
    assert!(
        report
            .completeness
            .selector_diffs
            .iter()
            .any(|d| d.reason.contains("probe budget exceeded"))
    );
}

#[test]
fn tsig_only_match_destinations_fails_selector_equivalence_and_requires_review() {
    let conf = r#"
key "ops." {
    algorithm hmac-sha256;
    secret "DEST_TSIG_ONLY_SECRET_REDACTED";
};
view "dest_tsig" {
    match-destinations { key "ops."; };
    zone "d.example." IN { type primary; file "d.zone"; };
};
view "public" {
    match-clients { any; };
    zone "p.example." IN { type primary; file "p.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(!report.completeness.structural_equivalence_verified);
    assert!(!report.completeness.selector_equivalence_verified);
    assert!(report.completeness.requires_manual_review);
    assert_eq!(report.assurance_level, MigrationAssuranceLevel::Translated);
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "destination_tsig_unsupported" && d.target == "dest_tsig")
    );
    let view = report.views.iter().find(|v| v.name == "dest_tsig").unwrap();
    assert_eq!(view.match_destination_keys, vec!["ops."]);
    assert!(report.starter_toml.contains("# WARNING:"));
    assert!(
        !report
            .starter_toml
            .contains("DEST_TSIG_ONLY_SECRET_REDACTED")
    );
}

#[test]
fn mixed_match_destinations_flags_both_destination_tsig_and_or_and_mismatch() {
    let conf = r#"
key "ops." {
    algorithm hmac-sha256;
    secret "DEST_MIXED_SECRET_REDACTED";
};
view "dest_mix" {
    match-destinations { 127.0.0.1/32; key "ops."; };
    zone "dm.example." IN { type primary; file "dm.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(!report.completeness.selector_equivalence_verified);
    assert!(report.completeness.requires_manual_review);
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "destination_tsig_unsupported" && d.target == "dest_mix")
    );
    assert!(
        report
            .completeness
            .unresolved_dependencies
            .iter()
            .any(|d| d.kind == "selector_or_and_mismatch" && d.target == "dest_mix")
    );
}

#[test]
fn hundred_view_enterprise_bind_config_reaches_probe_verified_without_truncation() {
    use std::fmt::Write as _;

    let mut conf = String::new();
    for i in 0..99usize {
        let _ = writeln!(
            conf,
            "view \"v{i}\" {{ match-clients {{ 10.{i}.0.0/16; }}; zone \"shared.example.\" IN {{ type primary; file \"shared.zone\"; }}; zone \"v{i}.example.\" IN {{ type primary; file \"v{i}.zone\"; }}; }};"
        );
    }
    conf.push_str(
        "view \"default\" { match-clients { any; }; zone \"shared.example.\" IN { type primary; file \"shared.zone\"; }; };\n",
    );

    let report = audit_named_conf_text("named.conf", &conf).unwrap();
    assert_eq!(report.views.len(), 100);
    assert!(report.completeness.namespace_matrix_verified);
    assert!(report.completeness.structural_equivalence_verified);
    assert!(
        report.completeness.selector_equivalence_verified,
        "unexpected selector diffs: {:?}",
        report.completeness.selector_diffs
    );
    assert!(report.completeness.selector_diffs.is_empty());
    assert!(report.completeness.selector_probes_evaluated < 4_000);
    assert!(!report.completeness.requires_manual_review);
    assert_eq!(
        report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );
}

#[test]
fn assurance_level_distinguishes_translated_and_probe_verified() {
    let clean = r#"
view "corp" {
    match-clients { 10.1.0.0/16; };
    zone "corp.example." IN { type primary; file "corp.zone"; };
};
"#;
    let clean_report = audit_named_conf_text("named.conf", clean).unwrap();
    assert_eq!(
        clean_report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );

    let needs_review = r#"
options {
    listen-on { 127.0.0.1; };
};
view "corp" {
    match-clients { 10.1.0.0/16; };
    zone "corp.example." IN { type primary; file "corp.zone"; };
};
"#;
    let rev_report = audit_named_conf_text("named.conf", needs_review).unwrap();
    assert!(rev_report.completeness.namespace_matrix_verified);
    assert!(rev_report.completeness.selector_equivalence_verified);
    assert!(rev_report.completeness.requires_manual_review);
    assert_eq!(
        rev_report.assurance_level,
        MigrationAssuranceLevel::Translated
    );
}

#[test]
fn destination_only_view_is_positively_and_negatively_exercised() {
    let conf = r#"
view "dest_vip" {
    match-destinations { 192.0.2.53; };
    zone "vip.example." IN { type primary; file "vip.zone"; };
};
view "default" {
    match-clients { any; };
    zone "public.example." IN { type primary; file "public.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    let sc = &report.selector_coverage;
    assert_eq!(sc.total_views, 2);
    assert_eq!(sc.reachable_views, 2);
    assert_eq!(sc.positively_exercised_views, 2);
    assert_eq!(sc.negatively_exercised_views, 2);
    assert!(sc.shadowed_views.is_empty());
    assert!(sc.unexercised_views.is_empty());
    assert_eq!(sc.mismatched_decisions, 0);
    assert!(report.completeness.selector_equivalence_verified);
    assert_eq!(
        report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );
    let human = format_bind_audit_human(&report);
    assert!(human.contains("Selector coverage: views=2 reachable=2 pos=2 neg=2"));
}

#[test]
fn shadowed_view_is_reported_in_selector_coverage() {
    let conf = r#"
view "catch_all" {
    match-clients { any; };
    zone "all.example." IN { type primary; file "all.zone"; };
};
view "later" {
    match-clients { 10.1.0.0/16; };
    zone "later.example." IN { type primary; file "later.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    let sc = &report.selector_coverage;
    assert_eq!(sc.total_views, 2);
    assert_eq!(sc.reachable_views, 1);
    assert_eq!(sc.positively_exercised_views, 1);
    assert_eq!(sc.shadowed_views, vec![String::from("later")]);
    assert!(sc.unexercised_views.is_empty());
    assert!(!report.completeness.selector_equivalence_verified);
}

#[test]
fn any_clients_with_destination_passes_structural_equivalence() {
    let conf = r#"
view "vip_any" {
    match-clients { any; };
    match-destinations { 192.0.2.53; };
    zone "vip.example." IN { type primary; file "vip.zone"; };
};
view "default" {
    match-clients { any; };
    zone "public.example." IN { type primary; file "public.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    assert!(
        report.completeness.structural_equivalence_verified,
        "unexpected diffs: {:?}",
        report.completeness.selector_diffs
    );
    assert!(report.completeness.selector_equivalence_verified);
    assert_eq!(
        report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );
    assert_eq!(report.selector_coverage.positively_exercised_views, 2);
    assert_eq!(report.selector_coverage.negatively_exercised_views, 2);
    assert!(report.selector_coverage.shadowed_views.is_empty());
    assert!(report.selector_coverage.unexercised_views.is_empty());
}

#[test]
fn partial_overlap_view_is_reachable_and_marked_partially_shadowed() {
    let conf_list = r#"
view "Faculty" {
    match-clients { 10.1.0.0/16; };
    zone "faculty.example." IN { type primary; file "faculty.zone"; };
};
view "Research" {
    match-clients { 10.1.0.0/16; 10.2.0.0/16; };
    zone "research.example." IN { type primary; file "research.zone"; };
};
"#;
    let r1 = audit_named_conf_text("named.conf", conf_list).unwrap();
    let sc1 = &r1.selector_coverage;
    assert_eq!(sc1.total_views, 2);
    assert_eq!(sc1.reachable_views, 2);
    assert_eq!(sc1.positively_exercised_views, 2);
    assert!(sc1.fully_shadowed_views.is_empty());
    assert_eq!(sc1.partially_shadowed_views, vec![String::from("Research")]);
    assert!(sc1.unexercised_views.is_empty());

    let conf_super = r#"
view "Sub" {
    match-clients { 10.1.1.0/24; };
    zone "sub.example." IN { type primary; file "sub.zone"; };
};
view "Super" {
    match-clients { 10.1.0.0/16; };
    zone "super.example." IN { type primary; file "super.zone"; };
};
"#;
    let r2 = audit_named_conf_text("named.conf", conf_super).unwrap();
    let sc2 = &r2.selector_coverage;
    assert_eq!(sc2.total_views, 2);
    assert_eq!(sc2.reachable_views, 2);
    assert_eq!(sc2.positively_exercised_views, 2);
    assert!(sc2.fully_shadowed_views.is_empty());
    assert_eq!(sc2.partially_shadowed_views, vec![String::from("Super")]);
    assert!(sc2.unexercised_views.is_empty());
}

#[test]
fn multi_predicate_view_tracks_each_predicate_negative_probe_independently() {
    let conf = r#"
key "ops-key." {
    algorithm hmac-sha256;
    secret "c2VjcmV0";
};
view "strict_ops" {
    match-clients { 10.5.0.0/16; };
    match-destinations { 192.0.2.53; };
    match-clients { key "ops-key."; };
    zone "ops.example." IN { type primary; file "ops.zone"; };
};
view "default" {
    match-clients { any; };
    zone "public.example." IN { type primary; file "public.zone"; };
};
"#;
    // Also test a pure 3-predicate AND configuration (client CIDR + destination + recursion flag).
    let conf_and = r#"
view "strict_rec" {
    match-clients { 10.5.0.0/16; };
    match-destinations { 192.0.2.53; };
    match-recursive-only yes;
    zone "ops.example." IN { type primary; file "ops.zone"; };
};
view "default" {
    match-clients { any; };
    zone "public.example." IN { type primary; file "public.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf_and).unwrap();
    let sc = &report.selector_coverage;
    assert_eq!(sc.total_views, 2);
    assert_eq!(sc.positively_exercised_views, 2);
    assert_eq!(sc.negatively_exercised_views, 2);
    assert!(sc.predicate_negative_coverage_complete);
    assert!(sc.views_missing_predicate_negative_coverage.is_empty());
    assert!(sc.unexercised_views.is_empty());
    assert!(sc.fully_shadowed_views.is_empty());
    assert_eq!(sc.mismatched_decisions, 0);
    let _ = conf;
}

#[test]
fn outside_probe_avoids_configured_198_51_100_cidr() {
    let conf = r#"
view "testnet" {
    match-clients { 198.51.100.0/24; };
    match-destinations { 198.51.100.0/24; };
    zone "testnet.example." IN { type primary; file "testnet.zone"; };
};
view "default" {
    match-clients { any; };
    zone "public.example." IN { type primary; file "public.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    let sc = &report.selector_coverage;
    assert_eq!(sc.total_views, 2);
    assert_eq!(sc.positively_exercised_views, 2);
    assert_eq!(sc.negatively_exercised_views, 2);
    assert!(sc.predicate_negative_coverage_complete);
    assert!(sc.views_missing_predicate_negative_coverage.is_empty());
    assert!(report.completeness.selector_equivalence_verified);
    assert_eq!(
        report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );
}

#[test]
fn incomplete_negative_coverage_blocks_probe_verified() {
    let conf = r#"
key "ops-key." {
    algorithm hmac-sha256;
    secret "c2VjcmV0";
};
view "mixed" {
    match-clients { 10.5.0.0/16; key "ops-key."; };
    zone "ops.example." IN { type primary; file "ops.zone"; };
};
view "default" {
    match-clients { any; };
    zone "public.example." IN { type primary; file "public.zone"; };
};
"#;
    let report = audit_named_conf_text("named.conf", conf).unwrap();
    let sc = &report.selector_coverage;
    assert!(!sc.predicate_negative_coverage_complete);
    assert_eq!(
        sc.views_missing_predicate_negative_coverage,
        vec![String::from("mixed")]
    );
    assert!(!report.completeness.selector_equivalence_verified);
    assert_ne!(
        report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );
}

fn generate_multi_view_conf(views: usize, total_cidrs: usize) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let named = views.saturating_sub(1);
    let mut cursor = 0x0a00_0000u32;
    let mut rem = total_cidrs;
    for v in 0..named {
        let left = named.saturating_sub(v);
        let quota = rem.div_ceil(left);
        rem = rem.saturating_sub(quota);
        let _ = writeln!(out, "view \"v{v}\" {{");
        let _ = write!(out, "  match-clients {{");
        for _ in 0..quota {
            let _ = write!(
                out,
                " {}.{}.{}.{}/30;",
                (cursor >> 24) & 0xFF,
                (cursor >> 16) & 0xFF,
                (cursor >> 8) & 0xFF,
                cursor & 0xFF
            );
            cursor = cursor.wrapping_add(4);
        }
        let _ = writeln!(out, " }};");
        let _ = writeln!(
            out,
            "  zone \"z{v}.corp.example.\" IN {{ type primary; file \"z{v}.zone\"; }};"
        );
        let _ = writeln!(out, "}};");
    }
    out.push_str(
        "view \"default\" {\n  match-clients { any; };\n  zone \"pub.example.\" IN { type primary; file \"pub.zone\"; };\n};\n",
    );
    out
}

#[test]
fn full_qualification_mode_probe_verifies_100_view_10000_cidr_config() {
    let conf = generate_multi_view_conf(100, 10_000);
    let report = audit_named_conf_text_with_options(
        "named.conf",
        &conf,
        BindAuditOptions {
            max_probes: None,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.completeness.namespace_matrix_verified);
    assert!(report.completeness.selector_equivalence_verified);
    assert!(report.completeness.selector_probes_evaluated > 4_000);
    assert!(!report.selector_coverage.cancelled);
    assert_eq!(
        report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );
}

#[test]
fn cooperative_cancellation_stops_qualification_cleanly() {
    let conf = generate_multi_view_conf(10, 100);
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let report = audit_named_conf_text_with_options(
        "named.conf",
        &conf,
        BindAuditOptions {
            max_probes: None,
            cancel: Some(cancel),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.selector_coverage.cancelled);
    assert_eq!(report.completeness.selector_probes_evaluated, 0);
    assert!(!report.completeness.selector_equivalence_verified);
    assert_ne!(
        report.assurance_level,
        MigrationAssuranceLevel::ProbeVerified
    );
}
