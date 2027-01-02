//! Regression tests for `scripts/ci/stamp_version.sh` inside a temporary workspace copy.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Deserialize;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let path = base.join(format!(
            "dnsr-stamp-test-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Deserialize)]
struct Meta {
    packages: Vec<MetaPackage>,
}

#[derive(Deserialize)]
struct MetaPackage {
    name: String,
    version: String,
    dependencies: Vec<MetaDep>,
}

#[derive(Deserialize)]
struct MetaDep {
    name: String,
    kind: Option<String>,
    req: String,
}

fn write_stub(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    if !path.exists() {
        fs::write(path, body).unwrap();
    }
}

fn copy_workspace_manifests(src_root: &Path, dst_root: &Path) {
    let root_toml = fs::read_to_string(src_root.join("Cargo.toml")).unwrap();
    fs::write(dst_root.join("Cargo.toml"), &root_toml).unwrap();
    let lock_path = src_root.join("Cargo.lock");
    if lock_path.exists() {
        fs::copy(lock_path, dst_root.join("Cargo.lock")).unwrap();
    }

    for group in ["apps", "crates", "tools"] {
        let dir = src_root.join(group);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let member_src = entry.path();
            let manifest = member_src.join("Cargo.toml");
            if !manifest.is_file() {
                continue;
            }
            let rel = member_src.strip_prefix(src_root).unwrap();
            let member_dst = dst_root.join(rel);
            fs::create_dir_all(&member_dst).unwrap();
            fs::copy(&manifest, member_dst.join("Cargo.toml")).unwrap();

            let text = fs::read_to_string(&manifest).unwrap();
            if text.contains("[[bin]]") || member_src.join("src/main.rs").is_file() {
                write_stub(&member_dst.join("src/main.rs"), "fn main() {}\n");
            }
            if member_src.join("src/lib.rs").is_file() {
                write_stub(&member_dst.join("src/lib.rs"), "");
            }
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("path = \"")
                    && let Some(rel_file) = rest.strip_suffix('"')
                {
                    let body = if rel_file.contains("bin/") {
                        "fn main() {}\n"
                    } else {
                        ""
                    };
                    write_stub(&member_dst.join(rel_file), body);
                }
            }
            for test_name in ["bind_migration.rs", "bind_migration_interop.rs"] {
                if member_src.join("tests").join(test_name).is_file() {
                    write_stub(&member_dst.join("tests").join(test_name), "");
                }
            }
        }
    }
}

#[test]
fn stamp_version_updates_all_workspace_versions_and_internal_pins() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let script = repo_root.join("scripts/ci/stamp_version.sh");
    let temp = TempDirGuard::new("semver");
    copy_workspace_manifests(&repo_root, &temp.0);

    for version in ["0.1.1", "0.2.0", "1.0.0-beta.1"] {
        let output = Command::new("bash")
            .arg(&script)
            .arg(version)
            .current_dir(&temp.0)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stamp_version.sh {version} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let cargo_toml = fs::read_to_string(temp.0.join("Cargo.toml")).unwrap();
        assert!(
            cargo_toml.contains(&format!("version = \"{version}\"")),
            "workspace version missing {version}"
        );
        assert!(
            !cargo_toml.contains("version = \".1.1\""),
            "Perl $10 capture-group corruption detected in Cargo.toml"
        );

        let meta_out = Command::new("cargo")
            .args([
                "metadata",
                "--no-deps",
                "--format-version=1",
                "--manifest-path",
            ])
            .arg(temp.0.join("Cargo.toml"))
            .output()
            .unwrap();
        assert!(
            meta_out.status.success(),
            "cargo metadata failed after stamping {version}:\n{}",
            String::from_utf8_lossy(&meta_out.stderr)
        );

        let meta: Meta = sonic_rs::from_slice(&meta_out.stdout).unwrap();
        let expected_caret = format!("^{version}");
        let expected_exact = format!("={version}");
        for pkg in &meta.packages {
            assert_eq!(pkg.version, version, "crate {} version mismatch", pkg.name);
            for dep in &pkg.dependencies {
                if (dep.name == "dnsr" || dep.name.starts_with("dnsr-"))
                    && dep.kind.as_deref() != Some("dev")
                {
                    assert!(
                        dep.req == expected_caret || dep.req == expected_exact,
                        "pin mismatch {} -> {} req={}",
                        pkg.name,
                        dep.name,
                        dep.req
                    );
                }
            }
        }
    }
}
