//! Protective DNS policy CLI subcommands (`check`, `explain`) backed by `dnsr::policy`.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use dnsr::policy::{PolicyAction, PolicyQuery, RpzLimits, parse_rpz};
use serde::Serialize;

use crate::args::{PolicyCheckArgs, PolicyCommand, PolicyExplainArgs};
use crate::format::JSON_SCHEMA_VERSION;
use crate::run::{EXIT_OK, QueryOutcome};

#[derive(Debug, Serialize)]
struct PolicyCheckReport {
    schema_version: u32,
    valid: bool,
    origin: String,
    rule_count: usize,
}

#[derive(Debug, Serialize)]
struct PolicyExplainReport {
    schema_version: u32,
    origin: String,
    qname: String,
    qtype: String,
    client_ip: String,
    action: String,
    matched_rule_id: Option<String>,
    ede: Option<u16>,
    tags: Vec<String>,
    reason: String,
}

/// Executes a parsed `dnsr policy` subcommand under [`RpzLimits::DEFAULT`].
pub fn execute_policy(command: &PolicyCommand) -> Result<QueryOutcome, String> {
    let limits = RpzLimits::DEFAULT;
    match command {
        PolicyCommand::Check(args) => run_check(args, limits),
        PolicyCommand::Explain(args) => run_explain(args, limits),
    }
}

fn read_rpz_file(path: &Path, max_bytes: usize) -> Result<String, String> {
    let file = File::open(path)
        .map_err(|err| format!("failed to open RPZ file `{}`: {err}", path.display()))?;
    let mut bytes = Vec::new();
    let take_limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(take_limit)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("failed to read RPZ file `{}`: {err}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "RPZ file `{}` exceeds limit ({max_bytes} bytes)",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map_err(|err| format!("RPZ file `{}` is not valid UTF-8: {err}", path.display()))
}

fn run_check(args: &PolicyCheckArgs, limits: RpzLimits) -> Result<QueryOutcome, String> {
    let text = read_rpz_file(&args.file, limits.max_file_bytes)?;
    let snapshot = parse_rpz(&text, &args.origin, 1, limits).map_err(|err| format!("{err}"))?;

    let output = if args.json {
        sonic_rs::to_string_pretty(&PolicyCheckReport {
            schema_version: JSON_SCHEMA_VERSION,
            valid: true,
            origin: args.origin.to_string(),
            rule_count: snapshot.rule_count(),
        })
        .map_err(|err| format!("failed to serialize policy check JSON: {err}"))?
    } else {
        format!(
            "status: valid\norigin: {}\nrules: {}",
            args.origin,
            snapshot.rule_count()
        )
    };
    Ok(QueryOutcome {
        output,
        exit_code: EXIT_OK,
    })
}

fn run_explain(args: &PolicyExplainArgs, limits: RpzLimits) -> Result<QueryOutcome, String> {
    let text = read_rpz_file(&args.file, limits.max_file_bytes)?;
    let snapshot = parse_rpz(&text, &args.origin, 1, limits).map_err(|err| format!("{err}"))?;
    let decision = snapshot.evaluate(&PolicyQuery {
        client_ip: args.client_ip,
        qname: args.qname.clone(),
        qtype: args.qtype,
    });
    let action = format_action(&decision.action);

    let output = if args.json {
        sonic_rs::to_string_pretty(&PolicyExplainReport {
            schema_version: JSON_SCHEMA_VERSION,
            origin: args.origin.to_string(),
            qname: args.qname.to_string(),
            qtype: args.qtype.to_string(),
            client_ip: args.client_ip.to_string(),
            action,
            matched_rule_id: decision.matched_rule_id,
            ede: decision.ede.map(|c| c.to_u16()),
            tags: decision.tags,
            reason: decision.reason,
        })
        .map_err(|err| format!("failed to serialize policy explain JSON: {err}"))?
    } else {
        let rule_str = decision.matched_rule_id.as_deref().unwrap_or("none");
        let ede_str = decision
            .ede
            .map_or_else(|| String::from("none"), |c| c.to_string());
        format!(
            "action: {action}\nmatched_rule_id: {rule_str}\nede: {ede_str}\ntags: {}\nreason: {}",
            decision.tags.join(", "),
            decision.reason
        )
    };
    Ok(QueryOutcome {
        output,
        exit_code: EXIT_OK,
    })
}

fn format_action(action: &PolicyAction) -> String {
    match action {
        PolicyAction::Allow => String::from("allow"),
        PolicyAction::Refuse => String::from("refuse"),
        PolicyAction::NxDomain => String::from("nxdomain"),
        PolicyAction::NoData => String::from("nodata"),
        PolicyAction::Redirect(items) => format!("redirect({} records)", items.len()),
        PolicyAction::Forward(profile) => format!("forward({profile})"),
        PolicyAction::Tag(tag) => format!("tag({tag})"),
        PolicyAction::Truncate => String::from("truncate"),
        PolicyAction::Mirror(target) => format!("mirror({target})"),
        PolicyAction::Observe => String::from("observe"),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use dnsr::proto::{Name, RecordType};

    use super::*;

    struct TempFileGuard {
        path: PathBuf,
    }

    impl TempFileGuard {
        fn new(name: &str, contents: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "dnsr-policy-cli-{}-{id}-{name}",
                std::process::id()
            ));
            std::fs::write(&path, contents).unwrap();
            Self { path }
        }
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn policy_check_and_explain_human_and_json() {
        let rpz = "\
$TTL 60
@ IN SOA ns1.example.my. hm.example.my. 1 3600 600 86400 60
@ IN NS ns1.example.my.
*.bad.example CNAME .
safe.bad.example CNAME rpz-passthru.
";
        let guard = TempFileGuard::new("rules.rpz", rpz);
        let origin = Name::from_presentation("rpz.example.my.").unwrap();

        let check = execute_policy(&PolicyCommand::Check(PolicyCheckArgs {
            file: guard.path.clone(),
            origin: origin.clone(),
            json: true,
        }))
        .unwrap();
        assert_eq!(check.exit_code, EXIT_OK);
        use sonic_rs::JsonValueTrait;
        let check_json: sonic_rs::Value = sonic_rs::from_str(&check.output).unwrap();
        assert_eq!(
            check_json.get("schema_version").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            check_json.get("valid").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            check_json.get("rule_count").and_then(|v| v.as_u64()),
            Some(2)
        );

        let explain = execute_policy(&PolicyCommand::Explain(PolicyExplainArgs {
            file: guard.path.clone(),
            origin: origin.clone(),
            qname: Name::from_presentation("ads.bad.example.").unwrap(),
            qtype: RecordType::A,
            client_ip: "127.0.0.1".parse().unwrap(),
            json: true,
        }))
        .unwrap();
        let ex_json: sonic_rs::Value = sonic_rs::from_str(&explain.output).unwrap();
        assert_eq!(
            ex_json.get("schema_version").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            ex_json.get("action").and_then(|v| v.as_str()),
            Some("nxdomain")
        );
        assert_eq!(ex_json.get("ede").and_then(|v| v.as_u64()), Some(17));

        let allow = execute_policy(&PolicyCommand::Explain(PolicyExplainArgs {
            file: guard.path.clone(),
            origin,
            qname: Name::from_presentation("safe.bad.example.").unwrap(),
            qtype: RecordType::A,
            client_ip: "127.0.0.1".parse().unwrap(),
            json: false,
        }))
        .unwrap();
        assert!(allow.output.contains("action: allow"));
        assert!(allow.output.contains("exception"));
    }

    #[test]
    fn policy_check_reports_parse_error() {
        let guard = TempFileGuard::new("bad.rpz", "x.example CNAME nope.invalid.\n");
        let origin = Name::from_presentation("rpz.example.my.").unwrap();
        let err = execute_policy(&PolicyCommand::Check(PolicyCheckArgs {
            file: guard.path.clone(),
            origin,
            json: false,
        }))
        .unwrap_err();
        assert!(err.contains("line 1"));
    }
}
