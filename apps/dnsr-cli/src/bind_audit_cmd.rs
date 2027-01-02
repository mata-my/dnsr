//! Thin CLI adapter delegating `dnsr bind-audit` to [`dnsr_server::bind_migration`].

use std::fs;

use dnsr_server::bind_migration::{
    BindAuditOptions, DEFAULT_MAX_SELECTOR_PROBES, audit_bind_bundle, format_bind_audit_human,
};

use crate::args::BindAuditArgs;
use crate::run::{EXIT_OK, QueryOutcome};

/// Executes `dnsr bind-audit` read-only (writing only `--emit-toml` when supplied).
pub fn execute_bind_audit(args: &BindAuditArgs) -> Result<QueryOutcome, String> {
    let max_probes = if args.full {
        None
    } else {
        args.max_probes.or(Some(DEFAULT_MAX_SELECTOR_PROBES))
    };
    let report = audit_bind_bundle(
        &args.named_conf,
        BindAuditOptions {
            root: args.root.as_deref(),
            max_probes,
            cancel: None,
        },
    )?;
    if let Some(ref emit_path) = args.emit_toml {
        fs::write(emit_path, &report.starter_toml).map_err(|err| {
            format!(
                "failed to write starter TOML `{}`: {err}",
                emit_path.display()
            )
        })?;
    }
    let output = if args.json {
        sonic_rs::to_string_pretty(&report).map_err(|err| err.to_string())?
    } else {
        format_bind_audit_human(&report)
    };
    Ok(QueryOutcome {
        output,
        exit_code: EXIT_OK,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let dir = std::env::temp_dir().join(format!(
                "dnsr-cli-bind-audit-{}-{}",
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
    fn cli_bind_audit_emits_sonic_rs_json_and_redacts_secrets() {
        let dir = TempDirGuard::new();
        let conf = dir.0.join("named.conf");
        let out_toml = dir.0.join("starter.toml");
        fs::write(
            &conf,
            "key \"ops.\" { algorithm hmac-sha256; secret \"CLI_SECRET_MUST_NOT_LEAK\"; };\n\
             view \"corp\" { match-clients { 10.0.0.0/8; }; zone \"a.example.\" IN { type primary; file \"a.zone\"; }; };\n",
        )
        .unwrap();
        let args = BindAuditArgs {
            named_conf: conf,
            root: Some(dir.0.clone()),
            json: true,
            emit_toml: Some(out_toml.clone()),
            full: false,
            max_probes: None,
        };
        let outcome = execute_bind_audit(&args).unwrap();
        assert_eq!(outcome.exit_code, EXIT_OK);
        assert!(!outcome.output.contains("CLI_SECRET_MUST_NOT_LEAK"));
        let toml_text = fs::read_to_string(&out_toml).unwrap();
        assert!(!toml_text.contains("CLI_SECRET_MUST_NOT_LEAK"));
        assert!(toml_text.contains("REPLACE_WITH_SECRET_B64"));
    }
}
