//! Self-contained, secret-free last-known-good ([`LkgBundle`]) persistence and recovery.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::{
    CompilationSource, CompiledCandidate, ResolvedConfig, ServerFileConfig, ValidatedDeployment,
    compile_candidate, compile_candidate_from_source, load_config_with_token_override,
    parse_config_str_with_token_override, read_bounded_utf8,
};
use crate::error::ServerError;

/// Current supported [`LkgBundle`] schema version.
pub const LKG_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted serialized [`LkgBundle`] file size in bytes (128 MiB).
pub const MAX_LKG_BUNDLE_BYTES: usize = 128 * 1024 * 1024;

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
    /// Last validated resolved encrypted upstream endpoints keyed by canonical upstream key.
    #[serde(default)]
    pub resolved_upstream_endpoints: BTreeMap<String, Vec<SocketAddr>>,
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
            &BTreeMap::new(),
            publication_revision,
            content_revision,
            saved_at_epoch_secs,
        )
    }

    pub(crate) fn from_parts(
        cfg: &ResolvedConfig,
        inlined_zones: &BTreeMap<String, String>,
        inlined_rpz: &BTreeMap<String, String>,
        resolved_upstream_endpoints: &BTreeMap<String, Vec<SocketAddr>>,
        publication_revision: u64,
        content_revision: u64,
        saved_at_epoch_secs: u64,
    ) -> Result<Self, ServerError> {
        let mut sanitized = cfg.clone();
        sanitized.observability.admin_auth_token = None;
        sanitized.observability.admin_operator_token = None;
        sanitized.observability.admin_readonly_token = None;
        sanitized.tsig_keys.clear();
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
            resolved_upstream_endpoints: resolved_upstream_endpoints.clone(),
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

/// Writes `body` to `path` atomically using a CSPRNG-suffixed `create_new` sibling temp file
/// (`0o600` on Unix), `sync_all`, rename, and Unix parent-directory `sync_all`. Removes the
/// temporary file on error.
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
    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes).map_err(|err| {
        std::io::Error::other(format!("failed to generate random temp suffix: {err}"))
    })?;
    let mut hex_suffix = String::with_capacity(32);
    for b in rand_bytes {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            hex_suffix.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
            hex_suffix.push(char::from(lo));
        }
    }
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{hex_suffix}"));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp_path)?;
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

/// Strips all bearer tokens and TSIG secrets from an embedded TOML configuration string before
/// persisting an [`LkgBundle`] to disk.
fn sanitize_bundle_config_toml(config_toml: &str) -> Result<String, ServerError> {
    let mut file_cfg: ServerFileConfig = toml::from_str(config_toml)
        .map_err(|err| ServerError::ConfigParse(format!("invalid LKG config TOML: {err}")))?;
    file_cfg.observability.admin_auth_token = None;
    file_cfg.observability.admin_operator_token = None;
    file_cfg.observability.admin_readonly_token = None;
    file_cfg.tsig_keys.clear();
    for sz in &mut file_cfg.secondary_zones {
        sz.tsig_secret_b64 = None;
    }
    for acl in &mut file_cfg.update_acls {
        acl.tsig_secret_b64 = None;
    }
    toml::to_string_pretty(&file_cfg).map_err(|err| {
        ServerError::ConfigValidation(format!("failed to serialize sanitized LKG config: {err}"))
    })
}

/// Atomically persists `bundle` to `path` while stripping any secrets, enforcing symmetric
/// `max_bytes` size limits, and performing pre-rename readability verification.
///
/// Rejects oversized or unreadable bundles before modifying `path`, preserving any previous valid
/// recovery bundle intact. On Unix, creates the temp file with mode `0o600` and fsyncs the parent
/// directory after rename for crash durability.
pub fn write_lkg_bundle_atomic_with_limit(
    path: &Path,
    bundle: &LkgBundle,
    max_bytes: usize,
) -> Result<(), ServerError> {
    let mut sanitized = bundle.clone();
    sanitized.config_toml = sanitize_bundle_config_toml(&sanitized.config_toml)?;
    let body = toml::to_string_pretty(&sanitized).map_err(|err| {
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
        Ok((config, candidate)) => Ok(ValidatedDeployment::from_compiled(
            config, candidate, 1, 1, false, None,
        )),
        Err(primary_err) => {
            let lkg_attempt = read_lkg_bundle(lkg_path).and_then(|bundle| {
                let (config, candidate) =
                    compile_lkg_bundle(&bundle, admin_auth_token_override, now_epoch_secs)?;
                Ok((bundle, config, candidate))
            });
            match lkg_attempt {
                Ok((bundle, config, candidate)) => Ok(ValidatedDeployment::from_compiled(
                    config,
                    candidate,
                    bundle.publication_revision.max(1),
                    bundle.content_revision.max(1),
                    true,
                    Some(primary_err.to_string()),
                )
                .with_lkg_resolved_endpoints(bundle.resolved_upstream_endpoints)),
                Err(_) => Err(primary_err),
            }
        }
    }
}
