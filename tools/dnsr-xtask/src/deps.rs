//! Dependency boundary checker enforcing `docs/architecture/dependency-rules.md`.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<MetadataPackage>,
    workspace_members: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct MetadataPackage {
    id: String,
    name: String,
    dependencies: Vec<MetadataDep>,
}

#[derive(Debug, Deserialize)]
struct MetadataDep {
    name: String,
    kind: Option<String>,
}

struct CratePolicy {
    allowed_internal: &'static [&'static str],
    forbidden_external_prefixes: &'static [&'static str],
}

/// Global forbidden proprietary/commercial external crates across the open-source distribution.
const GLOBAL_FORBIDDEN_PREFIXES: &[&str] = &["nodedb"];

fn policy_for(crate_name: &str) -> Option<CratePolicy> {
    match crate_name {
        "dnsr-proto" => Some(CratePolicy {
            allowed_internal: &[],
            forbidden_external_prefixes: &[
                "tokio",
                "async-std",
                "smol",
                "futures",
                "reqwest",
                "hyper",
                "axum",
                "quinn",
                "rustls",
                "serde_json",
                "axp-",
                "sqlx",
            ],
        }),
        "dnsr-net" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto"],
            forbidden_external_prefixes: &["axp-", "sqlx"],
        }),
        "dnsr-zone" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto"],
            forbidden_external_prefixes: &["tokio", "async-std", "reqwest", "axp-", "sqlx"],
        }),
        "dnsr-dnssec" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto"],
            forbidden_external_prefixes: &["axp-", "sqlx"],
        }),
        "dnsr-cache" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto"],
            forbidden_external_prefixes: &["reqwest", "axp-", "sqlx"],
        }),
        "dnsr-policy" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto"],
            forbidden_external_prefixes: &["reqwest", "axp-", "sqlx"],
        }),
        "dnsr-resolver" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto", "dnsr-net", "dnsr-cache", "dnsr-dnssec"],
            forbidden_external_prefixes: &["axp-"],
        }),
        "dnsr-authoritative" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto", "dnsr-zone", "dnsr-dnssec", "dnsr-net"],
            forbidden_external_prefixes: &["axp-"],
        }),
        "dnsr-recursor" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto", "dnsr-net", "dnsr-cache", "dnsr-dnssec"],
            forbidden_external_prefixes: &["axp-", "sqlx"],
        }),
        "dnsr-proxy" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto", "dnsr-net"],
            forbidden_external_prefixes: &["axp-"],
        }),
        "dnsr-service" => Some(CratePolicy {
            allowed_internal: &[
                "dnsr-proto",
                "dnsr-policy",
                "dnsr-observe",
                "dnsr-resolver",
                "dnsr-authoritative",
                "dnsr-recursor",
                "dnsr-proxy",
            ],
            forbidden_external_prefixes: &[],
        }),
        "dnsr-observe" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto"],
            forbidden_external_prefixes: &[],
        }),
        "dnsr-server" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto", "dnsr-net", "dnsr-service", "dnsr-observe"],
            forbidden_external_prefixes: &[],
        }),
        "dnsr-axp" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto", "dnsr-service", "dnsr-observe"],
            forbidden_external_prefixes: &[],
        }),
        "dnsr" => Some(CratePolicy {
            allowed_internal: &[
                "dnsr-proto",
                "dnsr-net",
                "dnsr-zone",
                "dnsr-dnssec",
                "dnsr-cache",
                "dnsr-policy",
                "dnsr-resolver",
                "dnsr-authoritative",
                "dnsr-recursor",
                "dnsr-proxy",
                "dnsr-service",
                "dnsr-server",
                "dnsr-observe",
                "dnsr-axp",
            ],
            forbidden_external_prefixes: &[],
        }),
        "dnsr-cli" | "dnsrd" => Some(CratePolicy {
            allowed_internal: &[
                "dnsr",
                "dnsr-proto",
                "dnsr-net",
                "dnsr-zone",
                "dnsr-dnssec",
                "dnsr-cache",
                "dnsr-policy",
                "dnsr-resolver",
                "dnsr-authoritative",
                "dnsr-recursor",
                "dnsr-proxy",
                "dnsr-service",
                "dnsr-server",
                "dnsr-observe",
                "dnsr-axp",
            ],
            forbidden_external_prefixes: &[],
        }),
        "dnsr-testkit" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto"],
            forbidden_external_prefixes: &["reqwest"],
        }),
        "dnsr-conformance" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto", "dnsr-testkit"],
            forbidden_external_prefixes: &[],
        }),
        "dnsr-bench" => Some(CratePolicy {
            allowed_internal: &["dnsr-proto", "dnsr-testkit"],
            forbidden_external_prefixes: &[],
        }),
        "dnsr-xtask" => Some(CratePolicy {
            allowed_internal: &["dnsr-conformance"],
            forbidden_external_prefixes: &[],
        }),
        _ => None,
    }
}

/// Checks every workspace crate's dependencies against the binding dependency matrix.
pub fn check_workspace_dependencies(repo_root: &Path) -> Result<usize, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(repo_root)
        .output()
        .map_err(|err| format!("failed to run `cargo metadata`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo metadata` exited with failure:\n{stderr}"));
    }

    let metadata: CargoMetadata = serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("failed to parse `cargo metadata` JSON: {err}"))?;

    let member_ids: HashSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();
    let workspace_names: HashSet<&str> = metadata
        .packages
        .iter()
        .filter(|pkg| member_ids.contains(pkg.id.as_str()))
        .map(|pkg| pkg.name.as_str())
        .collect();

    let mut violations = Vec::new();
    let mut checked = 0usize;
    let mut seen_packages: HashMap<&str, usize> = HashMap::new();

    for pkg in &metadata.packages {
        if !member_ids.contains(pkg.id.as_str()) {
            continue;
        }
        *seen_packages.entry(pkg.name.as_str()).or_insert(0) += 1;
        checked += 1;

        let Some(policy) = policy_for(&pkg.name) else {
            violations.push(format!(
                "crate '{}' is missing from tools/dnsr-xtask/src/deps.rs dependency policy",
                pkg.name
            ));
            continue;
        };

        for dep in &pkg.dependencies {
            // Normal and build dependencies are strictly governed by the layer matrix.
            if dep.kind.as_deref() == Some("dev") {
                continue;
            }
            if workspace_names.contains(dep.name.as_str()) {
                if !policy.allowed_internal.contains(&dep.name.as_str()) {
                    violations.push(format!(
                        "forbidden internal dependency: '{}' -> '{}' (allowed: {:?})",
                        pkg.name, dep.name, policy.allowed_internal
                    ));
                }
                continue;
            }

            for prefix in GLOBAL_FORBIDDEN_PREFIXES
                .iter()
                .chain(policy.forbidden_external_prefixes.iter())
            {
                if dep.name.starts_with(prefix) {
                    violations.push(format!(
                        "forbidden external dependency: '{}' -> '{}' (matched forbidden prefix '{}')",
                        pkg.name, dep.name, prefix
                    ));
                }
            }
        }
    }

    if violations.is_empty() {
        Ok(checked)
    } else {
        Err(format!(
            "dependency boundary check failed with {} violation(s):\n- {}",
            violations.len(),
            violations.join("\n- ")
        ))
    }
}
