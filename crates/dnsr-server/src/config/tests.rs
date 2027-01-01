use std::path::Path;

use super::diff::*;
use super::load::*;

#[test]
fn security_config_parses_validates_roundtrips_and_diffs() {
    let base_toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:5353"]
tcp = ["127.0.0.1:5353"]

[security.rrl]
enabled = true
responses_per_second = 50
burst = 100
ipv4_prefix = 24
ipv6_prefix = 56
slip = 2
max_buckets = 4096

[security.cookies]
enabled = true

[security.rebinding]
enabled = true
allow_domains = ["internal.example."]
allow_cidrs = ["192.0.2.0/24"]
"#;
    let base = parse_config_str(base_toml, Path::new(".")).unwrap();
    assert!(base.security.rrl.enabled);
    assert!(base.security.cookies.enabled);
    assert!(base.security.rebinding.enabled);
    assert_eq!(base.security.rebinding.allow_domains.len(), 1);
    assert_eq!(base.security.rebinding.allow_cidrs.len(), 1);

    // Round-trip through to_toml_string preserves exact semantics.
    let serialized = base.to_toml_string().unwrap();
    let reparsed = parse_config_str(&serialized, Path::new(".")).unwrap();
    assert_eq!(base, reparsed);

    // Validation rejections.
    let bad_v4 = base_toml.replace("ipv4_prefix = 24", "ipv4_prefix = 33");
    assert!(parse_config_str(&bad_v4, Path::new(".")).is_err());
    let bad_v6 = base_toml.replace("ipv6_prefix = 56", "ipv6_prefix = 129");
    assert!(parse_config_str(&bad_v6, Path::new(".")).is_err());
    let bad_buckets = base_toml.replace("max_buckets = 4096", "max_buckets = 0");
    assert!(parse_config_str(&bad_buckets, Path::new(".")).is_err());

    // Diff classification: rebinding -> HotReload; rrl/cookies -> RestartRequired.
    let mut rebind_only = base.clone();
    rebind_only.security.rebinding.enabled = false;
    let diff_rebind = diff_configs(&base, &rebind_only);
    assert!(diff_rebind.rebinding_changed);
    assert_eq!(diff_rebind.classification(), ReloadClass::HotReload);

    let mut rrl_changed = base.clone();
    rrl_changed.security.rrl.burst = 200;
    let diff_rrl = diff_configs(&base, &rrl_changed);
    assert_eq!(diff_rrl.classification(), ReloadClass::RestartRequired);
    assert!(diff_rrl.restart_required_fields().contains(&"security.rrl"));

    let mut cookies_changed = base.clone();
    cookies_changed.security.cookies.enabled = false;
    let diff_cookies = diff_configs(&base, &cookies_changed);
    assert_eq!(diff_cookies.classification(), ReloadClass::RestartRequired);
    assert!(
        diff_cookies
            .restart_required_fields()
            .contains(&"security.cookies")
    );
}

#[test]
fn secondary_zones_validation_rejects_invalid_entries() {
    let base_header = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:5353"]
tcp = ["127.0.0.1:5353"]

[[views]]
name = "default"
default = true
"#;

    let valid = format!(
        r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
storage_dir = "store"
"#
    );
    assert!(parse_config_str(&valid, Path::new(".")).is_ok());

    let empty_primaries = format!(
        r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = []
storage_dir = "store"
"#
    );
    assert!(parse_config_str(&empty_primaries, Path::new(".")).is_err());

    let unknown_view = format!(
        r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
view = "nonexistent"
storage_dir = "store"
"#
    );
    assert!(parse_config_str(&unknown_view, Path::new(".")).is_err());

    let tsig_no_alg = format!(
        r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
tsig_key_name = "xfr.example."
tsig_secret_b64 = "aGVsbG8="
storage_dir = "store"
"#
    );
    assert!(parse_config_str(&tsig_no_alg, Path::new(".")).is_err());

    let dup_entry = format!(
        r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
storage_dir = "store"

[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5301"]
storage_dir = "store"
"#
    );
    assert!(parse_config_str(&dup_entry, Path::new(".")).is_err());

    let omitted_view_no_default = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:5353"]
tcp = ["127.0.0.1:5353"]

[[views]]
name = "internal"
match_clients = ["10.0.0.0/8"]

[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
storage_dir = "store"
"#;
    assert!(parse_config_str(omitted_view_no_default, Path::new(".")).is_err());
}

#[test]
fn shared_zone_sets_reuse_arc_and_allow_view_overrides() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "dnsr-v1-zonesets-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();

    std::fs::write(
        dir.join("shared.example.zone"),
        "$TTL 300\n\
         @ IN SOA ns1.shared.example. hm.shared.example. 1 3600 600 86400 300\n\
         @ IN NS ns1.shared.example.\n\
         ns1 IN A 192.0.2.1\n\
         www IN A 192.0.2.10\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("override.example.zone"),
        "$TTL 300\n\
         @ IN SOA ns1.shared.example. hm.shared.example. 2 3600 600 86400 300\n\
         @ IN NS ns1.shared.example.\n\
         ns1 IN A 10.0.0.1\n\
         www IN A 10.0.0.99\n",
    )
    .unwrap();

    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:5353"]
tcp = ["127.0.0.1:5353"]

[[zone_sets.baseline]]
origin = "shared.example."
file = "shared.example.zone"

[[views]]
name = "campus-a"
match_clients = ["10.1.0.0/16"]
zone_sets = ["baseline"]

[[views]]
name = "campus-b"
match_clients = ["10.2.0.0/16"]
zone_sets = ["baseline"]

[[views]]
name = "override-view"
match_clients = ["10.3.0.0/16"]
zone_sets = ["baseline"]

[[views.zones]]
origin = "shared.example."
file = "override.example.zone"
"#;

    let cfg = parse_config_str(toml, &dir).unwrap();
    let compiled = super::compile::compile_candidate(&cfg, None, 100).unwrap();
    let origin = dnsr_proto::Name::from_presentation("shared.example.").unwrap();

    let snap_a = compiled
        .router
        .find_view("campus-a")
        .unwrap()
        .engine()
        .catalog()
        .get_exact(&origin)
        .unwrap();
    let snap_b = compiled
        .router
        .find_view("campus-b")
        .unwrap()
        .engine()
        .catalog()
        .get_exact(&origin)
        .unwrap();
    let snap_override = compiled
        .router
        .find_view("override-view")
        .unwrap()
        .engine()
        .catalog()
        .get_exact(&origin)
        .unwrap();

    assert!(
        Arc::ptr_eq(&snap_a, &snap_b),
        "shared zone_set must compile once and share the exact Arc<ZoneSnapshot>"
    );
    assert!(
        !Arc::ptr_eq(&snap_a, &snap_override),
        "view-local zone override must produce a distinct snapshot"
    );
    assert_eq!(snap_a.generation().serial, dnsr_proto::Serial::new(1));
    assert_eq!(
        snap_override.generation().serial,
        dnsr_proto::Serial::new(2)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn composable_policy_sets_and_unknown_refs() {
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "dnsr-v1-policysets-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();

    std::fs::write(dir.join("base.rpz"), "$TTL 60\nads.example IN CNAME .\n").unwrap();

    let toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:5353"]
tcp = ["127.0.0.1:5353"]

[policy_sets.baseline]
rpz_files = ["base.rpz"]
blocked_domains = ["social.example."]

[policy_sets.research]
allowed_domains = ["social.example."]

[[views]]
name = "students"
match_clients = ["10.10.0.0/16"]
policy_sets = ["baseline"]

[[views]]
name = "faculty"
match_clients = ["10.20.0.0/16"]
policy_sets = ["baseline", "research"]
"#;

    let cfg = parse_config_str(toml, &dir).unwrap();
    let students = cfg.views.iter().find(|v| v.name == "students").unwrap();
    let faculty = cfg.views.iter().find(|v| v.name == "faculty").unwrap();
    let student_pol = super::compile::compile_view_policy_sets(&cfg, students, 1)
        .unwrap()
        .unwrap();
    let faculty_pol = super::compile::compile_view_policy_sets(&cfg, faculty, 1)
        .unwrap()
        .unwrap();

    let social = dnsr_proto::Name::from_presentation("social.example.").unwrap();
    let ads = dnsr_proto::Name::from_presentation("ads.example.").unwrap();
    let ip: std::net::IpAddr = "10.10.0.5".parse().unwrap();
    let q_social = dnsr_policy::PolicyQuery {
        client_ip: ip,
        qname: social,
        qtype: dnsr_proto::RecordType::A,
    };
    let q_ads = dnsr_policy::PolicyQuery {
        client_ip: ip,
        qname: ads,
        qtype: dnsr_proto::RecordType::A,
    };

    assert_eq!(
        student_pol.evaluate(&q_social).action,
        dnsr_policy::PolicyAction::NxDomain
    );
    assert_eq!(
        student_pol.evaluate(&q_ads).action,
        dnsr_policy::PolicyAction::NxDomain
    );
    // Later `research` set overrides `social.example.` to Allow while keeping `ads.example.` blocked.
    assert_eq!(
        faculty_pol.evaluate(&q_social).action,
        dnsr_policy::PolicyAction::Allow
    );
    assert_eq!(
        faculty_pol.evaluate(&q_ads).action,
        dnsr_policy::PolicyAction::NxDomain
    );

    // Unknown zone_set and policy_set references must be rejected at load time.
    let bad_zone_set = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:5353"]
[[views]]
name = "v1"
match_clients = ["10.0.0.0/8"]
zone_sets = ["missing-set"]
"#;
    assert!(parse_config_str(bad_zone_set, &dir).is_err());

    let bad_policy_set = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:5353"]
[[views]]
name = "v1"
match_clients = ["10.0.0.0/8"]
policy_sets = ["missing-policy"]
"#;
    assert!(parse_config_str(bad_policy_set, &dir).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diagnose_view_conflicts_detects_shadowing_and_allows_disjoint_selectors() {
    use super::diagnostics::{ViewDiagnosticKind, diagnose_view_conflicts};

    let shadowed_toml = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:5353"]
[[views]]
name = "broad"
match_clients = ["10.0.0.0/8"]
[[views]]
name = "narrow"
match_clients = ["10.1.0.0/16"]
[[views]]
name = "empty-named"
"#;
    let shadowed_cfg = parse_config_str(shadowed_toml, Path::new(".")).unwrap();
    let diags = diagnose_view_conflicts(&shadowed_cfg);
    assert!(diags.iter().any(|d| {
        d.kind == ViewDiagnosticKind::ShadowedView
            && d.view == "narrow"
            && d.shadowed_by.as_deref() == Some("broad")
    }));
    assert!(
        diags.iter().any(|d| {
            d.kind == ViewDiagnosticKind::EmptyNonDefaultView && d.view == "empty-named"
        })
    );

    let overlap_toml = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:5353"]
[[views]]
name = "a"
match_clients = ["10.0.0.0/8"]
match_destinations = ["192.0.2.53/32"]
[[views]]
name = "b"
match_clients = ["10.1.0.0/16"]
match_destinations = ["192.0.2.0/24"]
"#;
    let overlap_cfg = parse_config_str(overlap_toml, Path::new(".")).unwrap();
    let overlap_diags = diagnose_view_conflicts(&overlap_cfg);
    assert!(overlap_diags.iter().any(|d| {
        d.kind == ViewDiagnosticKind::OverlappingClients
            && d.view == "b"
            && d.shadowed_by.as_deref() == Some("a")
    }));

    // Disjoint by destination, TSIG key, and recursive-only split -> ZERO diagnostics.
    let disjoint_toml = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:5353"]
[[views]]
name = "dst-a"
match_clients = ["10.0.0.0/8"]
match_destinations = ["192.0.2.1/32"]
[[views]]
name = "dst-b"
match_clients = ["10.0.0.0/8"]
match_destinations = ["192.0.2.2/32"]
[[views]]
name = "tsig-a"
match_clients = ["172.16.0.0/12"]
match_tsig_keys = ["key-a."]
[[views]]
name = "tsig-b"
match_clients = ["172.16.0.0/12"]
match_tsig_keys = ["key-b."]
[[views]]
name = "rd-only"
match_clients = ["192.168.0.0/16"]
match_recursive_only = true
[[views]]
name = "auth-any"
match_clients = ["192.168.0.0/16"]
match_recursive_only = false
"#;
    let disjoint_cfg = parse_config_str(disjoint_toml, Path::new(".")).unwrap();
    let disjoint_diags = diagnose_view_conflicts(&disjoint_cfg);
    assert!(
        disjoint_diags.is_empty(),
        "expected no diagnostics on disjoint views, got: {disjoint_diags:?}"
    );
}

#[test]
fn diagnose_view_conflicts_warns_on_wildcard_destination_listener() {
    use super::diagnostics::{ViewDiagnosticKind, diagnose_view_conflicts};

    let wildcard_toml = r#"
schema_version = 1
[listeners]
udp = ["0.0.0.0:5353"]
[[views]]
name = "dst-a"
match_destinations = ["127.0.0.1/32"]
"#;
    let wildcard_cfg = parse_config_str(wildcard_toml, Path::new(".")).unwrap();
    let wildcard_diags = diagnose_view_conflicts(&wildcard_cfg);
    assert!(wildcard_diags.iter().any(|d| {
        d.kind == ViewDiagnosticKind::WildcardDestinationListener && d.view == "dst-a"
    }));

    let explicit_toml = r#"
schema_version = 1
[listeners]
udp = ["127.0.0.1:5353"]
[[views]]
name = "dst-a"
match_destinations = ["127.0.0.1/32"]
"#;
    let explicit_cfg = parse_config_str(explicit_toml, Path::new(".")).unwrap();
    let explicit_diags = diagnose_view_conflicts(&explicit_cfg);
    assert!(
        explicit_diags
            .iter()
            .all(|d| d.kind != ViewDiagnosticKind::WildcardDestinationListener)
    );
}
