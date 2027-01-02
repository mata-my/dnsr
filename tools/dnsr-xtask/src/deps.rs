//! Dependency boundary checker enforcing `docs/architecture/dependency-rules.md`.
//!
//! Traverses the full transitive normal and build dependency graph from `cargo metadata`
//! so indirect forbidden dependencies cannot slip past workspace layer rules.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<MetadataPackage>,
    workspace_members: Vec<String>,
    resolve: MetadataResolve,
}

#[derive(Debug, Deserialize)]
struct MetadataPackage {
    id: String,
    name: String,
    #[serde(default)]
    dependencies: Vec<PackageDependency>,
}

#[derive(Debug, Deserialize)]
struct PackageDependency {
    name: String,
    kind: Option<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default = "default_true")]
    uses_default_features: bool,
    #[serde(default)]
    features: Vec<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct MetadataResolve {
    nodes: Vec<ResolveNode>,
}

#[derive(Debug, Deserialize)]
struct ResolveNode {
    id: String,
    deps: Vec<NodeDep>,
}

#[derive(Debug, Deserialize)]
struct NodeDep {
    pkg: String,
    dep_kinds: Vec<DepKindInfo>,
}

#[derive(Debug, Deserialize)]
struct DepKindInfo {
    kind: Option<String>,
}

const GLOBAL_FORBIDDEN_EXTERNAL_DEPS: &[&str] = &["serde_json", "rmp-serde", "rmpv"];

/// C/native crypto crates forbidden from all non-dev (normal and build) workspace dependencies.
const NON_DEV_FORBIDDEN_EXTERNAL_DEPS: &[&str] =
    &["ring", "openssl", "openssl-sys", "aws-lc-rs", "aws-lc-sys"];

struct CratePolicy {
    allowed_internal: &'static [&'static str],
    forbidden_external_prefixes: &'static [&'static str],
}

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
                "dnsr-net",
                "dnsr-zone",
                "dnsr-dnssec",
                "dnsr-cache",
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
            allowed_internal: &[
                "dnsr-proto",
                "dnsr-net",
                "dnsr-zone",
                "dnsr-dnssec",
                "dnsr-authoritative",
                "dnsr-policy",
                "dnsr-resolver",
                "dnsr-cache",
                "dnsr-service",
                "dnsr-observe",
            ],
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
            allowed_internal: &[
                "dnsr-proto",
                "dnsr-net",
                "dnsr-zone",
                "dnsr-dnssec",
                "dnsr-cache",
                "dnsr-policy",
                "dnsr-authoritative",
                "dnsr-resolver",
                "dnsr-service",
                "dnsr-observe",
                "dnsr-server",
                "dnsr-testkit",
            ],
            forbidden_external_prefixes: &[],
        }),
        "dnsr-xtask" => Some(CratePolicy {
            allowed_internal: &["dnsr-conformance"],
            forbidden_external_prefixes: &[],
        }),
        _ => None,
    }
}

fn is_normal_or_build(dep: &NodeDep) -> bool {
    dep.dep_kinds.is_empty()
        || dep
            .dep_kinds
            .iter()
            .any(|k| k.kind.as_deref() != Some("dev"))
}

fn collect_transitive_deps<'a>(
    root_id: &'a str,
    nodes: &HashMap<&'a str, &'a ResolveNode>,
) -> HashSet<&'a str> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root_id);

    while let Some(current) = queue.pop_front() {
        let Some(node) = nodes.get(current) else {
            continue;
        };
        for dep in &node.deps {
            if !is_normal_or_build(dep) {
                continue;
            }
            if visited.insert(dep.pkg.as_str()) {
                queue.push_back(dep.pkg.as_str());
            }
        }
    }
    visited
}

fn validate_metadata(metadata: &CargoMetadata) -> Result<usize, String> {
    let member_ids: HashSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();
    let id_to_name: HashMap<&str, &str> = metadata
        .packages
        .iter()
        .map(|pkg| (pkg.id.as_str(), pkg.name.as_str()))
        .collect();
    let workspace_names: HashSet<&str> = metadata
        .packages
        .iter()
        .filter(|pkg| member_ids.contains(pkg.id.as_str()))
        .map(|pkg| pkg.name.as_str())
        .collect();
    let node_map: HashMap<&str, &ResolveNode> = metadata
        .resolve
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();

    let mut violations = Vec::new();
    let mut checked = 0usize;

    for pkg in &metadata.packages {
        if !member_ids.contains(pkg.id.as_str()) {
            continue;
        }
        checked += 1;

        let Some(policy) = policy_for(&pkg.name) else {
            violations.push(format!(
                "crate '{}' is missing from tools/dnsr-xtask/src/deps.rs dependency policy",
                pkg.name
            ));
            continue;
        };

        // 0b. Ensure standalone `dnsrd` never enables `dnsr-server/bind-migration`.
        if pkg.name == "dnsrd" {
            for dep in &pkg.dependencies {
                if dep.kind.as_deref() != Some("dev")
                    && dep.name == "dnsr-server"
                    && (dep.uses_default_features
                        || dep.features.iter().any(|f| f == "bind-migration"))
                {
                    violations.push(format!(
                        "daemon 'dnsrd' must not enable 'dnsr-server/bind-migration' (uses_default_features={}, features={:?})",
                        dep.uses_default_features, dep.features
                    ));
                }
            }
        }

        // 0. Enforce workspace-wide banned external crates across all dependency kinds (including dev).
        for dep in &pkg.dependencies {
            if GLOBAL_FORBIDDEN_EXTERNAL_DEPS.contains(&dep.name.as_str()) {
                let kind_label = dep.kind.as_deref().unwrap_or("normal");
                violations.push(format!(
                    "banned external dependency ({kind_label}): '{}' -> '{}'",
                    pkg.name, dep.name
                ));
            }
        }

        let mut seen_checked: HashSet<(&str, bool)> = HashSet::new();
        // 1. Check all declared normal/build dependencies (including inactive optional/feature-gated deps).
        for dep in &pkg.dependencies {
            if dep.kind.as_deref() == Some("dev") {
                continue;
            }
            let dep_name = dep.name.as_str();
            if dep_name == pkg.name || !seen_checked.insert((dep_name, dep.optional)) {
                continue;
            }
            let label = if dep.optional { " (optional)" } else { "" };
            if workspace_names.contains(dep_name) {
                if !policy.allowed_internal.contains(&dep_name) {
                    violations.push(format!(
                        "forbidden declared internal dependency{label}: '{}' -> '{}' (allowed: {:?})",
                        pkg.name, dep_name, policy.allowed_internal
                    ));
                }
                continue;
            }
            if GLOBAL_FORBIDDEN_EXTERNAL_DEPS.contains(&dep_name) {
                violations.push(format!(
                    "banned transitive external dependency: '{}' -> '{}'",
                    pkg.name, dep_name
                ));
            }
            if NON_DEV_FORBIDDEN_EXTERNAL_DEPS.contains(&dep_name) {
                violations.push(format!(
                    "forbidden non-dev native crypto dependency: '{}' -> '{}'",
                    pkg.name, dep_name
                ));
            }

            for prefix in policy.forbidden_external_prefixes {
                if dep_name.starts_with(prefix) {
                    violations.push(format!(
                        "forbidden declared external dependency{label}: '{}' -> '{}' (matched prefix '{}')",
                        pkg.name, dep_name, prefix
                    ));
                }
            }
        }

        // 2. Check all transitive resolved normal/build dependencies.
        for dep_id in collect_transitive_deps(&pkg.id, &node_map) {
            let Some(&dep_name) = id_to_name.get(dep_id) else {
                continue;
            };
            if dep_name == pkg.name {
                continue;
            }
            if workspace_names.contains(dep_name) {
                if !policy.allowed_internal.contains(&dep_name) {
                    violations.push(format!(
                        "forbidden internal dependency: '{}' -> '{}' (allowed: {:?})",
                        pkg.name, dep_name, policy.allowed_internal
                    ));
                }
                continue;
            }

            if GLOBAL_FORBIDDEN_EXTERNAL_DEPS.contains(&dep_name) {
                violations.push(format!(
                    "banned transitive external dependency: '{}' -> '{}'",
                    pkg.name, dep_name
                ));
            }

            for prefix in policy.forbidden_external_prefixes {
                if dep_name.starts_with(prefix) {
                    violations.push(format!(
                        "forbidden transitive external dependency: '{}' -> '{}' (matched prefix '{}')",
                        pkg.name, dep_name, prefix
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

fn find_forbidden_native_crypto_crates(tree_output: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for line in tree_output.lines() {
        let Some(name) = line.split_whitespace().next() else {
            continue;
        };
        if NON_DEV_FORBIDDEN_EXTERNAL_DEPS.contains(&name) && seen.insert(name) {
            found.push(name.to_owned());
        }
    }
    found.sort();
    found
}

/// Checks activated transitive normal and build dependencies across the workspace for forbidden
/// native crypto crates (skipping unactivated optional feature edges from `cargo metadata` and
/// excluding test-only `dnsr-conformance`).
fn check_activated_native_crypto_deps(repo_root: &Path) -> Result<(), String> {
    let output = Command::new("cargo")
        .args([
            "tree",
            "--locked",
            "--workspace",
            "--exclude",
            "dnsr-conformance",
            "--all-features",
            "-e",
            "normal,build",
            "--target",
            "all",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .current_dir(repo_root)
        .output()
        .map_err(|err| format!("failed to run `cargo tree`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo tree` exited with failure:\n{stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let found = find_forbidden_native_crypto_crates(&stdout);
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "activated non-dev native crypto dependency check failed: found {}",
            found.join(", ")
        ))
    }
}

/// Checks every workspace crate's direct and transitive dependencies against the binding matrix.
pub fn check_workspace_dependencies(repo_root: &Path) -> Result<usize, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1"])
        .current_dir(repo_root)
        .output()
        .map_err(|err| format!("failed to run `cargo metadata`: {err}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo metadata` exited with failure:\n{stderr}"));
    }

    let metadata: CargoMetadata = sonic_rs::from_slice(&output.stdout)
        .map_err(|err| format!("failed to parse `cargo metadata` JSON: {err}"))?;

    let checked = validate_metadata(&metadata)?;
    check_activated_native_crypto_deps(repo_root)?;
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_transitive_forbidden_external_dependency() {
        let metadata = CargoMetadata {
            packages: vec![
                MetadataPackage {
                    id: "proto".into(),
                    name: "dnsr-proto".into(),
                    dependencies: vec![],
                },
                MetadataPackage {
                    id: "helper".into(),
                    name: "innocent-helper".into(),
                    dependencies: vec![],
                },
                MetadataPackage {
                    id: "tokio".into(),
                    name: "tokio".into(),
                    dependencies: vec![],
                },
            ],
            workspace_members: vec!["proto".into()],
            resolve: MetadataResolve {
                nodes: vec![
                    ResolveNode {
                        id: "proto".into(),
                        deps: vec![NodeDep {
                            pkg: "helper".into(),
                            dep_kinds: vec![DepKindInfo { kind: None }],
                        }],
                    },
                    ResolveNode {
                        id: "helper".into(),
                        deps: vec![NodeDep {
                            pkg: "tokio".into(),
                            dep_kinds: vec![DepKindInfo { kind: None }],
                        }],
                    },
                ],
            },
        };

        let result = validate_metadata(&metadata);
        assert!(result.is_err());
        if let Err(msg) = result {
            assert!(msg.contains("tokio"), "unexpected error: {msg}");
        }
    }

    #[test]
    fn catches_inactive_optional_forbidden_dependency() {
        let metadata = CargoMetadata {
            packages: vec![MetadataPackage {
                id: "proto".into(),
                name: "dnsr-proto".into(),
                dependencies: vec![PackageDependency {
                    name: "tokio".into(),
                    kind: None,
                    optional: true,
                    uses_default_features: true,
                    features: vec![],
                }],
            }],
            workspace_members: vec!["proto".into()],
            resolve: MetadataResolve {
                nodes: vec![ResolveNode {
                    id: "proto".into(),
                    deps: vec![],
                }],
            },
        };

        let result = validate_metadata(&metadata);
        assert!(result.is_err());
        if let Err(msg) = result {
            assert!(
                msg.contains("optional") && msg.contains("tokio"),
                "unexpected error: {msg}"
            );
        }
    }

    #[test]
    fn rejects_dnsrd_enabling_bind_migration_feature() {
        for (uses_default_features, features) in
            [(true, vec![]), (false, vec!["bind-migration".into()])]
        {
            let metadata = CargoMetadata {
                packages: vec![MetadataPackage {
                    id: "dnsrd".into(),
                    name: "dnsrd".into(),
                    dependencies: vec![PackageDependency {
                        name: "dnsr-server".into(),
                        kind: None,
                        optional: false,
                        uses_default_features,
                        features,
                    }],
                }],
                workspace_members: vec!["dnsrd".into()],
                resolve: MetadataResolve {
                    nodes: vec![ResolveNode {
                        id: "dnsrd".into(),
                        deps: vec![],
                    }],
                },
            };

            let result = validate_metadata(&metadata);
            assert!(result.is_err());
            if let Err(msg) = result {
                assert!(
                    msg.contains("dnsrd") && msg.contains("bind-migration"),
                    "unexpected error: {msg}"
                );
            }
        }
    }

    #[test]
    fn rejects_non_dev_native_crypto_dependency() {
        let metadata = CargoMetadata {
            packages: vec![MetadataPackage {
                id: "dnssec".into(),
                name: "dnsr-dnssec".into(),
                dependencies: vec![PackageDependency {
                    name: "ring".into(),
                    kind: None,
                    optional: false,
                    uses_default_features: true,
                    features: vec![],
                }],
            }],
            workspace_members: vec!["dnssec".into()],
            resolve: MetadataResolve {
                nodes: vec![ResolveNode {
                    id: "dnssec".into(),
                    deps: vec![],
                }],
            },
        };
        let result = validate_metadata(&metadata);
        assert!(result.is_err());
        if let Err(msg) = result {
            assert!(msg.contains("ring"), "unexpected error: {msg}");
        }
    }

    #[test]
    fn finds_activated_native_crypto_crates_in_tree_output() {
        let clean = "dnsr-net v0.1.0 (/repo/crates/dnsr-net)\nrustls-webpki v0.103.17\n";
        assert!(find_forbidden_native_crypto_crates(clean).is_empty());

        let dirty = "dnsr-net v0.1.0 (/repo/crates/dnsr-net)\n\
                     ring v0.17.14\n\
                     openssl-sys v0.9.100 (*)\n\
                     ring v0.17.14 (*)\n";
        assert_eq!(
            find_forbidden_native_crypto_crates(dirty),
            vec!["openssl-sys".to_owned(), "ring".to_owned()]
        );
    }

    #[test]
    fn allows_inactive_transitive_native_crypto_edge_in_metadata() {
        let metadata = CargoMetadata {
            packages: vec![
                MetadataPackage {
                    id: "net".into(),
                    name: "dnsr-net".into(),
                    dependencies: vec![],
                },
                MetadataPackage {
                    id: "webpki".into(),
                    name: "rustls-webpki".into(),
                    dependencies: vec![],
                },
                MetadataPackage {
                    id: "ring".into(),
                    name: "ring".into(),
                    dependencies: vec![],
                },
            ],
            workspace_members: vec!["net".into()],
            resolve: MetadataResolve {
                nodes: vec![
                    ResolveNode {
                        id: "net".into(),
                        deps: vec![NodeDep {
                            pkg: "webpki".into(),
                            dep_kinds: vec![DepKindInfo { kind: None }],
                        }],
                    },
                    ResolveNode {
                        id: "webpki".into(),
                        deps: vec![NodeDep {
                            pkg: "ring".into(),
                            dep_kinds: vec![DepKindInfo { kind: None }],
                        }],
                    },
                    ResolveNode {
                        id: "ring".into(),
                        deps: vec![],
                    },
                ],
            },
        };
        assert_eq!(validate_metadata(&metadata), Ok(1));
    }
}
