//! Zone master file CLI subcommands (`check`, `inspect`, `format`, `diff`).

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use dnsr::proto::{Name, RData, RecordClass, RecordType, Serial};
use dnsr::zone::{
    RrsetChange, ZoneDocument, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot,
    diff_snapshots, format_zone, parse_zone, validate_zone,
};
use serde::Serialize;

use crate::args::{ZoneCommand, ZoneDiffArgs, ZoneFileArgs};
use crate::run::{EXIT_DNS_OR_TRANSPORT_ERROR, EXIT_OK};

const SCHEMA_VERSION: u32 = 1;

/// Formatted zone command output together with the documented process exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneOutcome {
    /// Formatted human or JSON output.
    pub output: String,
    /// Documented exit code (`0` on success, `1` on validation/parse/I/O error).
    pub exit_code: u8,
}

#[derive(Debug, Serialize)]
struct CheckReport {
    schema_version: u32,
    valid: bool,
    truncated: bool,
    origin: String,
    class: String,
    record_count: usize,
    error_count: usize,
    warning_count: usize,
    diagnostics: Vec<DiagnosticEntry>,
}

#[derive(Debug, Serialize)]
struct DiagnosticEntry {
    severity: String,
    code: String,
    owner: Option<String>,
    message: String,
}

#[derive(Debug, Serialize)]
struct InspectReport {
    schema_version: u32,
    origin: String,
    class: String,
    serial: u32,
    node_count: usize,
    rrset_count: usize,
    delegation_count: usize,
    ent_count: usize,
    wildcard_count: usize,
    errors: usize,
    warnings: usize,
}

#[derive(Debug, Serialize)]
struct DiffReport {
    schema_version: u32,
    origin: String,
    class: String,
    old_serial: u32,
    new_serial: u32,
    serial_advance: bool,
    added_count: usize,
    removed_count: usize,
    modified_count: usize,
    changes: Vec<DiffChangeEntry>,
}

#[derive(Debug, Serialize)]
struct DiffChangeEntry {
    kind: &'static str,
    owner: String,
    rtype: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    before_ttl: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_ttl: Option<u32>,
}

/// Executes a parsed `dnsr zone` subcommand under [`ZoneLimits::DEFAULT`].
pub fn execute_zone(command: &ZoneCommand) -> Result<ZoneOutcome, String> {
    let limits = ZoneLimits::DEFAULT;
    match command {
        ZoneCommand::Check(args) => run_check(args, limits),
        ZoneCommand::Inspect(args) => run_inspect(args, limits),
        ZoneCommand::Format {
            file,
            origin,
            class,
        } => run_format(file, origin, *class, limits),
        ZoneCommand::Diff(args) => run_diff(args, limits),
    }
}

fn read_zone_file(path: &Path, max_bytes: usize) -> Result<String, String> {
    let file = File::open(path)
        .map_err(|err| format!("failed to open zone file `{}`: {err}", path.display()))?;
    let max_u64 = max_bytes as u64;
    if let Ok(meta) = file.metadata()
        && meta.len() > max_u64
    {
        return Err(format!(
            "zone file `{}` size ({} bytes) exceeds limit ({max_bytes} bytes)",
            path.display(),
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    let limit = max_u64.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read zone file `{}`: {err}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "zone file `{}` exceeds limit ({max_bytes} bytes)",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map_err(|err| format!("zone file `{}` is not valid UTF-8: {err}", path.display()))
}

fn load_document(
    path: &Path,
    origin: &Name,
    class: RecordClass,
    limits: ZoneLimits,
) -> Result<ZoneDocument, String> {
    let content = read_zone_file(path, limits.max_file_bytes)?;
    parse_zone(&content, origin, class, limits).map_err(|err| err.to_string())
}

fn load_snapshot(
    path: &Path,
    origin: &Name,
    class: RecordClass,
    gen_id: u64,
    limits: ZoneLimits,
) -> Result<Arc<ZoneSnapshot>, String> {
    let doc = load_document(path, origin, class, limits)?;
    let serial = extract_soa_serial(&doc).unwrap_or(Serial::new(0));
    let generation = ZoneGeneration::new(gen_id, serial, 0);
    compile_snapshot(&doc, generation, limits).map_err(|err| err.to_string())
}

fn extract_soa_serial(doc: &ZoneDocument) -> Option<Serial> {
    doc.records().iter().find_map(|rr| {
        if rr.name == *doc.origin()
            && rr.rclass == doc.class()
            && rr.rtype() == RecordType::SOA
            && let RData::SOA(soa) = &rr.rdata
        {
            Some(soa.serial)
        } else {
            None
        }
    })
}

fn run_check(args: &ZoneFileArgs, limits: ZoneLimits) -> Result<ZoneOutcome, String> {
    let doc = load_document(&args.file, &args.origin, args.class, limits)?;
    let report = validate_zone(&doc, limits);
    let error_count = report.errors().count();
    let warning_count = report.warnings().count();
    let exit_code = if report.is_valid() {
        EXIT_OK
    } else {
        EXIT_DNS_OR_TRANSPORT_ERROR
    };

    let output = if args.json {
        let payload = CheckReport {
            schema_version: SCHEMA_VERSION,
            valid: report.is_valid(),
            truncated: report.is_truncated(),
            origin: doc.origin().to_string(),
            class: doc.class().to_string(),
            record_count: doc.len(),
            error_count,
            warning_count,
            diagnostics: report
                .diagnostics()
                .iter()
                .map(|d| DiagnosticEntry {
                    severity: d.severity.to_string(),
                    code: d.code.to_string(),
                    owner: d.owner.as_ref().map(ToString::to_string),
                    message: d.message.clone(),
                })
                .collect(),
        };
        sonic_rs::to_string_pretty(&payload)
            .map_err(|err| format!("failed to serialize check report: {err}"))?
    } else {
        let mut lines = Vec::new();
        let status = if report.is_valid() {
            "valid"
        } else {
            "invalid"
        };
        lines.push(format!(
            "{} ({}): {} records, {} error(s), {} warning(s){}",
            doc.origin(),
            status,
            doc.len(),
            error_count,
            warning_count,
            if report.is_truncated() {
                " [truncated]"
            } else {
                ""
            }
        ));
        for diag in report.diagnostics() {
            lines.push(format!(
                "  {}: [{}] {}",
                diag.severity, diag.code, diag.message
            ));
        }
        lines.join("\n")
    };

    Ok(ZoneOutcome { output, exit_code })
}

fn run_inspect(args: &ZoneFileArgs, limits: ZoneLimits) -> Result<ZoneOutcome, String> {
    let doc = load_document(&args.file, &args.origin, args.class, limits)?;
    let validation = validate_zone(&doc, limits);
    let serial = extract_soa_serial(&doc).unwrap_or(Serial::new(0));
    let snap = compile_snapshot(&doc, ZoneGeneration::new(0, serial, 0), limits)
        .map_err(|err| err.to_string())?;

    let delegation_count = snap.nodes().iter().filter(|n| n.is_delegation).count();
    let ent_count = snap
        .nodes()
        .iter()
        .filter(|n| n.is_empty_non_terminal)
        .count();
    let wildcard_count = snap
        .nodes()
        .iter()
        .filter(|n| {
            n.owner
                .as_name_ref()
                .labels()
                .next()
                .is_some_and(|l| l.as_bytes() == b"*")
        })
        .count();
    let errors = validation.errors().count();
    let warnings = validation.warnings().count();

    let output = if args.json {
        let payload = InspectReport {
            schema_version: SCHEMA_VERSION,
            origin: snap.origin().to_string(),
            class: snap.class().to_string(),
            serial: snap.generation().serial.to_u32(),
            node_count: snap.node_count(),
            rrset_count: snap.rrset_count(),
            delegation_count,
            ent_count,
            wildcard_count,
            errors,
            warnings,
        };
        sonic_rs::to_string_pretty(&payload)
            .map_err(|err| format!("failed to serialize inspect report: {err}"))?
    } else {
        format!(
            "origin: {}\nclass: {}\nserial: {}\nnodes: {}\nrrsets: {}\ndelegations: {}\nempty_non_terminals: {}\nwildcards: {}\nerrors: {}\nwarnings: {}",
            snap.origin(),
            snap.class(),
            snap.generation().serial,
            snap.node_count(),
            snap.rrset_count(),
            delegation_count,
            ent_count,
            wildcard_count,
            errors,
            warnings
        )
    };

    Ok(ZoneOutcome {
        output,
        exit_code: EXIT_OK,
    })
}

fn run_format(
    path: &Path,
    origin: &Name,
    class: RecordClass,
    limits: ZoneLimits,
) -> Result<ZoneOutcome, String> {
    let doc = load_document(path, origin, class, limits)?;
    let formatted = format_zone(&doc).map_err(|err| err.to_string())?;
    let trimmed = formatted
        .strip_suffix('\n')
        .unwrap_or(&formatted)
        .to_owned();
    Ok(ZoneOutcome {
        output: trimmed,
        exit_code: EXIT_OK,
    })
}

fn run_diff(args: &ZoneDiffArgs, limits: ZoneLimits) -> Result<ZoneOutcome, String> {
    let old_snap = load_snapshot(&args.old_file, &args.origin, args.class, 0, limits)?;
    let new_snap = load_snapshot(&args.new_file, &args.origin, args.class, 1, limits)?;
    let diff = diff_snapshots(&old_snap, &new_snap).map_err(|err| err.to_string())?;

    let output = if args.json {
        let changes = diff
            .changes()
            .iter()
            .map(|change| match change {
                RrsetChange::Added(r) => DiffChangeEntry {
                    kind: "added",
                    owner: r.owner().to_string(),
                    rtype: r.rtype().to_string(),
                    ttl: Some(r.ttl().as_seconds()),
                    before_ttl: None,
                    after_ttl: None,
                },
                RrsetChange::Removed(r) => DiffChangeEntry {
                    kind: "removed",
                    owner: r.owner().to_string(),
                    rtype: r.rtype().to_string(),
                    ttl: Some(r.ttl().as_seconds()),
                    before_ttl: None,
                    after_ttl: None,
                },
                RrsetChange::Modified { before, after } => DiffChangeEntry {
                    kind: "modified",
                    owner: after.owner().to_string(),
                    rtype: after.rtype().to_string(),
                    ttl: None,
                    before_ttl: Some(before.ttl().as_seconds()),
                    after_ttl: Some(after.ttl().as_seconds()),
                },
            })
            .collect();
        let payload = DiffReport {
            schema_version: SCHEMA_VERSION,
            origin: diff.origin().to_string(),
            class: diff.class().to_string(),
            old_serial: diff.old_serial().to_u32(),
            new_serial: diff.new_serial().to_u32(),
            serial_advance: diff.is_serial_advance(),
            added_count: diff.added_count(),
            removed_count: diff.removed_count(),
            modified_count: diff.modified_count(),
            changes,
        };
        sonic_rs::to_string_pretty(&payload)
            .map_err(|err| format!("failed to serialize diff report: {err}"))?
    } else {
        let mut lines = Vec::new();
        lines.push(format!(
            "{} ({}): serial {} -> {} (advance={}), +{} -{} ~{}",
            diff.origin(),
            diff.class(),
            diff.old_serial(),
            diff.new_serial(),
            diff.is_serial_advance(),
            diff.added_count(),
            diff.removed_count(),
            diff.modified_count()
        ));
        for change in diff.changes() {
            match change {
                RrsetChange::Added(r) => {
                    lines.push(format!("  + {} {} {}", r.owner(), r.ttl(), r.rtype()))
                }
                RrsetChange::Removed(r) => {
                    lines.push(format!("  - {} {} {}", r.owner(), r.ttl(), r.rtype()))
                }
                RrsetChange::Modified { before, after } => lines.push(format!(
                    "  ~ {} {} (ttl {} -> {})",
                    after.owner(),
                    after.rtype(),
                    before.ttl(),
                    after.ttl()
                )),
            }
        }
        lines.join("\n")
    };

    Ok(ZoneOutcome {
        output,
        exit_code: EXIT_OK,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempFileGuard {
        path: PathBuf,
    }

    impl TempFileGuard {
        fn create(contents: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "dnsr-zone-cli-test-{}-{id}.zone",
                std::process::id()
            ));
            std::fs::write(&path, contents).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn origin() -> Name {
        Name::from_presentation("example.my.").unwrap()
    }

    #[test]
    fn zone_check_inspect_format_and_diff_commands() {
        let valid_v1 = "\
$ORIGIN example.my.
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 1 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
sub IN NS ns1.sub.example.my.
ns1.sub IN A 198.51.100.1
a.ent IN A 192.0.2.2
*.wild IN TXT \"hello\"
";
        let valid_v2 = "\
$ORIGIN example.my.
$TTL 300
@ IN SOA ns1.example.my. hostmaster.example.my. 2 3600 900 1209600 300
@ IN NS ns1.example.my.
ns1 IN A 192.0.2.1
added IN A 192.0.2.3
";
        let invalid = "$TTL 300\nwww IN A 192.0.2.1\n";

        let f1 = TempFileGuard::create(valid_v1);
        let f2 = TempFileGuard::create(valid_v2);
        let f_bad = TempFileGuard::create(invalid);

        let check_ok = execute_zone(&ZoneCommand::Check(ZoneFileArgs {
            file: f1.path().to_path_buf(),
            origin: origin(),
            class: RecordClass::IN,
            json: true,
        }))
        .unwrap();
        assert_eq!(check_ok.exit_code, EXIT_OK);
        use sonic_rs::JsonValueTrait;
        let check_json: sonic_rs::Value = sonic_rs::from_str(&check_ok.output).unwrap();
        assert_eq!(
            check_json.get("schema_version").and_then(|v| v.as_u64()),
            Some(u64::from(SCHEMA_VERSION))
        );
        assert_eq!(
            check_json.get("valid").and_then(|v| v.as_bool()),
            Some(true)
        );

        let check_bad = execute_zone(&ZoneCommand::Check(ZoneFileArgs {
            file: f_bad.path().to_path_buf(),
            origin: origin(),
            class: RecordClass::IN,
            json: false,
        }))
        .unwrap();
        assert_eq!(check_bad.exit_code, EXIT_DNS_OR_TRANSPORT_ERROR);

        let inspect = execute_zone(&ZoneCommand::Inspect(ZoneFileArgs {
            file: f1.path().to_path_buf(),
            origin: origin(),
            class: RecordClass::IN,
            json: true,
        }))
        .unwrap();
        assert_eq!(inspect.exit_code, EXIT_OK);
        let inspect_json: sonic_rs::Value = sonic_rs::from_str(&inspect.output).unwrap();
        assert_eq!(
            inspect_json.get("schema_version").and_then(|v| v.as_u64()),
            Some(u64::from(SCHEMA_VERSION))
        );
        assert_eq!(inspect_json.get("serial").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(
            inspect_json
                .get("delegation_count")
                .and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            inspect_json.get("ent_count").and_then(|v| v.as_u64()),
            Some(2)
        );
        assert_eq!(
            inspect_json.get("wildcard_count").and_then(|v| v.as_u64()),
            Some(1)
        );

        let formatted = execute_zone(&ZoneCommand::Format {
            file: f1.path().to_path_buf(),
            origin: origin(),
            class: RecordClass::IN,
        })
        .unwrap();
        assert_eq!(formatted.exit_code, EXIT_OK);
        assert!(formatted.output.contains("$ORIGIN example.my."));

        let diff = execute_zone(&ZoneCommand::Diff(ZoneDiffArgs {
            old_file: f1.path().to_path_buf(),
            new_file: f2.path().to_path_buf(),
            origin: origin(),
            class: RecordClass::IN,
            json: true,
        }))
        .unwrap();
        assert_eq!(diff.exit_code, EXIT_OK);
        let diff_json: sonic_rs::Value = sonic_rs::from_str(&diff.output).unwrap();
        assert_eq!(
            diff_json.get("schema_version").and_then(|v| v.as_u64()),
            Some(u64::from(SCHEMA_VERSION))
        );
        assert_eq!(
            diff_json.get("old_serial").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            diff_json.get("new_serial").and_then(|v| v.as_u64()),
            Some(2)
        );
        assert_eq!(
            diff_json.get("serial_advance").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            diff_json.get("added_count").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            diff_json.get("removed_count").and_then(|v| v.as_u64()),
            Some(4)
        );
        assert_eq!(
            diff_json.get("modified_count").and_then(|v| v.as_u64()),
            Some(1)
        );
    }

    #[test]
    fn read_zone_file_rejects_oversized_input() {
        let oversized = TempFileGuard::create("0123456789abcdefghijklmnopqrstuvwxyz");
        assert!(read_zone_file(oversized.path(), 16).is_err());
    }
}
