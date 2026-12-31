//! Self-contained, secret-free last-known-good ([`LkgBundle`]) persistence and recovery.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::config::{
    CompilationSource, CompiledCandidate, ResolvedConfig, ValidatedDeployment, compile_candidate,
    compile_candidate_from_source, load_config_with_token_override,
    parse_config_str_with_token_override, read_bounded_utf8,
};
use crate::error::ServerError;

/// Current supported [`LkgBundle`] schema version.
pub const LKG_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted serialized [`LkgBundle`] file size in bytes (128 MiB).
pub const MAX_LKG_BUNDLE_BYTES: usize = 128 * 1024 * 1024;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Self-contained last-known-good serving bundle embedding config, zone files, and RPZ files
/// with secrets (`observability.admin_auth_token`) stripped before serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LkgBundle {
    /// Bundle schema version (must equal [`LKG_BUNDLE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Monotonic publication revision active when this bundle was captured.
    pub publication_revision: u64,
    /// Content revision active when this bundle was captured.
    pub content_revision: u64,
    /// Capture timestamp in Unix epoch seconds.
    pub saved_at_epoch_secs: u64,
    /// Reloadable TOML configuration string with `admin_auth_token` stripped.
    pub config_toml: String,
    /// Inlined zone master file contents keyed by normalized resolved path string.
    #[serde(default)]
    pub inlined_zones: BTreeMap<String, String>,
    /// Inlined RPZ file contents keyed by normalized resolved path string.
    #[serde(default)]
    pub inlined_rpz: BTreeMap<String, String>,
}

impl LkgBundle {
    /// Builds a secret-free [`LkgBundle`] from a validated [`ResolvedConfig`] and its
    /// [`CompiledCandidate`].
    pub fn from_compiled(
        cfg: &ResolvedConfig,
        candidate: &CompiledCandidate,
        publication_revision: u64,
        content_revision: u64,
        saved_at_epoch_secs: u64,
    ) -> Result<Self, ServerError> {
        Self::from_parts(
            cfg,
            &candidate.inlined_zones,
            &candidate.inlined_rpz,
            publication_revision,
            content_revision,
            saved_at_epoch_secs,
        )
    }

    pub(crate) fn from_parts(
        cfg: &ResolvedConfig,
        inlined_zones: &BTreeMap<String, String>,
        inlined_rpz: &BTreeMap<String, String>,
        publication_revision: u64,
        content_revision: u64,
        saved_at_epoch_secs: u64,
    ) -> Result<Self, ServerError> {
        let mut sanitized = cfg.clone();
        sanitized.observability.admin_auth_token = None;
        for sz in &mut sanitized.secondary_zones {
            sz.tsig_secret_b64 = None;
        }
        for acl in &mut sanitized.update_acls {
            acl.tsig_secret_b64 = None;
        }
        let config_toml = sanitized.to_toml_string()?;
        Ok(Self {
            schema_version: LKG_BUNDLE_SCHEMA_VERSION,
            publication_revision,
            content_revision,
            saved_at_epoch_secs,
            config_toml,
            inlined_zones: inlined_zones.clone(),
            inlined_rpz: inlined_rpz.clone(),
        })
    }
}

/// Parses and version-validates a serialized [`LkgBundle`] string.
pub fn parse_lkg_bundle_str(text: &str) -> Result<LkgBundle, ServerError> {
    let bundle: LkgBundle = toml::from_str(text)
        .map_err(|err| ServerError::ConfigParse(format!("invalid LKG bundle: {err}")))?;
    if bundle.schema_version != LKG_BUNDLE_SCHEMA_VERSION {
        return Err(ServerError::ConfigValidation(format!(
            "unsupported LKG bundle schema_version {} (expected {LKG_BUNDLE_SCHEMA_VERSION})",
            bundle.schema_version
        )));
    }
    Ok(bundle)
}

/// Atomically persists `bundle` to `path` using [`MAX_LKG_BUNDLE_BYTES`].
pub fn write_lkg_bundle_atomic(path: &Path, bundle: &LkgBundle) -> Result<(), ServerError> {
    write_lkg_bundle_atomic_with_limit(path, bundle, MAX_LKG_BUNDLE_BYTES)
}

/// Writes `body` to `path` atomically using a sibling temp file, `sync_all`, rename, and Unix
/// parent-directory `sync_all`. Removes the temporary file on error.
pub(crate) fn write_text_atomic_durable(path: &Path, body: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dnsrd-state.tmp");
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            let dir_path = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            File::open(dir_path)?.sync_all()?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Atomically persists `bundle` to `path` while enforcing symmetric `max_bytes` size limits and
/// pre-rename readability verification.
///
/// Rejects oversized or unreadable bundles before modifying `path`, preserving any previous valid
/// recovery bundle intact. On Unix, fsyncs the parent directory after rename for crash durability.
pub fn write_lkg_bundle_atomic_with_limit(
    path: &Path,
    bundle: &LkgBundle,
    max_bytes: usize,
) -> Result<(), ServerError> {
    let body = toml::to_string_pretty(bundle).map_err(|err| {
        ServerError::ConfigValidation(format!("failed to serialize LKG bundle: {err}"))
    })?;
    if body.len() > max_bytes {
        return Err(ServerError::ConfigValidation(format!(
            "serialized LKG bundle ({} bytes) exceeds limit ({max_bytes} bytes)",
            body.len()
        )));
    }
    let _ = parse_lkg_bundle_str(&body)?;
    write_text_atomic_durable(path, &body).map_err(ServerError::Io)
}

/// Reads, bounds-checks, parses, and version-validates an [`LkgBundle`] from disk.
pub fn read_lkg_bundle(path: &Path) -> Result<LkgBundle, ServerError> {
    let text = read_bounded_utf8(path, MAX_LKG_BUNDLE_BYTES).map_err(|msg| {
        ServerError::ConfigParse(format!(
            "failed to read LKG bundle `{}`: {msg}",
            path.display()
        ))
    })?;
    parse_lkg_bundle_str(&text)
}

/// Parses and compiles `bundle` strictly from its embedded config, zone, and RPZ contents.
///
/// Uses [`CompilationSource::Embedded`] so missing embedded entries fail closed and never read
/// live files from disk. Injects `admin_auth_token_override` before validation so secret-free
/// bundles can recover non-loopback `admin_http` bindings cleanly.
pub fn compile_lkg_bundle(
    bundle: &LkgBundle,
    admin_auth_token_override: Option<&str>,
    now_epoch_secs: u64,
) -> Result<(ResolvedConfig, CompiledCandidate), ServerError> {
    if bundle.schema_version != LKG_BUNDLE_SCHEMA_VERSION {
        return Err(ServerError::ConfigValidation(format!(
            "unsupported LKG bundle schema_version {} (expected {LKG_BUNDLE_SCHEMA_VERSION})",
            bundle.schema_version
        )));
    }
    let cfg = parse_config_str_with_token_override(
        &bundle.config_toml,
        Path::new("."),
        admin_auth_token_override,
    )?;
    let candidate = compile_candidate_from_source(
        &cfg,
        None,
        now_epoch_secs,
        CompilationSource::Embedded {
            zones: &bundle.inlined_zones,
            rpz: &bundle.inlined_rpz,
        },
    )?;
    Ok((cfg, candidate))
}

/// Loads and compiles `primary_path`, falling back automatically to `lkg_path` if primary
/// loading, config validation, zone compilation, or RPZ compilation fails.
///
/// Preserves the recovered bundle's `publication_revision` and `content_revision` inside the
/// returned [`ValidatedDeployment`].
pub fn load_and_compile_with_lkg_fallback(
    primary_path: &Path,
    lkg_path: &Path,
    admin_auth_token_override: Option<&str>,
    now_epoch_secs: u64,
) -> Result<ValidatedDeployment, ServerError> {
    let primary_attempt = load_config_with_token_override(primary_path, admin_auth_token_override)
        .and_then(|cfg| {
            let candidate = compile_candidate(&cfg, None, now_epoch_secs)?;
            Ok((cfg, candidate))
        });
    match primary_attempt {
        Ok((config, candidate)) => Ok(ValidatedDeployment {
            config,
            candidate,
            initial_publication_revision: 1,
            initial_content_revision: 1,
            recovered_from_lkg: false,
            fallback_reason: None,
        }),
        Err(primary_err) => {
            let lkg_attempt = read_lkg_bundle(lkg_path).and_then(|bundle| {
                let (config, candidate) =
                    compile_lkg_bundle(&bundle, admin_auth_token_override, now_epoch_secs)?;
                Ok((bundle, config, candidate))
            });
            match lkg_attempt {
                Ok((bundle, config, candidate)) => Ok(ValidatedDeployment {
                    config,
                    candidate,
                    initial_publication_revision: bundle.publication_revision.max(1),
                    initial_content_revision: bundle.content_revision.max(1),
                    recovered_from_lkg: true,
                    fallback_reason: Some(primary_err.to_string()),
                }),
                Err(_) => Err(primary_err),
            }
        }
    }
}
