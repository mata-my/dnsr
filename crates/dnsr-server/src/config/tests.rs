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
