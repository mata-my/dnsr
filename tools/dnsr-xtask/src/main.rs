//! Workspace governance CLI (`cargo xtask <command>`).

mod deps;
#[cfg(all(test, unix))]
mod stamp_version_test;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn repo_root() -> Result<PathBuf, String> {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|err| format!("failed to resolve workspace root: {err}"))
}

fn usage() -> &'static str {
    "Usage: cargo xtask <command>\n\n\
     Commands:\n  \
       check-deps      Enforce layered crate dependency rules\n  \
       check-ledger    Validate RFC registry and obligation ledger\n  \
       check-evidence  Validate JSON evidence schemas and obligation cross-references\n  \
       check-security  Validate coverage/security/invariants.toml registry\n  \
       scoreboard      Render live Markdown RFC conformance scoreboard\n  \
       verify          Run all workspace governance checks"
}

fn run_check_deps(root: &Path) -> Result<(), String> {
    let checked = deps::check_workspace_dependencies(root)?;
    println!("OK: dependency boundaries verified across {checked} workspace crate(s).");
    Ok(())
}

fn run_check_ledger(root: &Path) -> Result<(), String> {
    let (registry, ledger) =
        dnsr_conformance::load_from_repo(root).map_err(|err| err.to_string())?;
    dnsr_conformance::validate(root, &registry, &ledger).map_err(|err| err.to_string())?;
    println!(
        "OK: RFC ledger verified ({} registered RFCs, {} tracked obligations).",
        registry.rfc.len(),
        ledger.obligation.len()
    );
    Ok(())
}

fn run_check_evidence(root: &Path) -> Result<(), String> {
    let (_registry, ledger) =
        dnsr_conformance::load_from_repo(root).map_err(|err| err.to_string())?;
    let count = dnsr_conformance::validate_evidence(root, &ledger)
        .map_err(|errs| format!("evidence validation failed:\n- {}", errs.join("\n- ")))?;
    println!("OK: evidence verified across {count} JSON evidence file(s).");
    Ok(())
}

fn run_check_security(root: &Path) -> Result<(), String> {
    let count = dnsr_conformance::validate_security_invariants(root).map_err(|errs| {
        format!(
            "security invariants validation failed:\n- {}",
            errs.join("\n- ")
        )
    })?;
    println!("OK: security invariants verified ({count} tracked invariants).");
    Ok(())
}

fn run_scoreboard(root: &Path) -> Result<(), String> {
    let (registry, ledger) =
        dnsr_conformance::load_from_repo(root).map_err(|err| err.to_string())?;
    dnsr_conformance::validate(root, &registry, &ledger).map_err(|err| err.to_string())?;
    print!("{}", dnsr_conformance::render_markdown_scoreboard(&ledger));
    Ok(())
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("{}", usage());
        return ExitCode::FAILURE;
    };

    let root = match repo_root() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = match cmd.as_str() {
        "check-deps" => run_check_deps(&root),
        "check-ledger" => run_check_ledger(&root),
        "check-evidence" => run_check_evidence(&root),
        "check-security" => run_check_security(&root),
        "scoreboard" => run_scoreboard(&root),
        "verify" => run_check_deps(&root)
            .and_then(|()| run_check_ledger(&root))
            .and_then(|()| run_check_evidence(&root))
            .and_then(|()| run_check_security(&root)),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown xtask command '{other}'\n\n{}", usage())),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
