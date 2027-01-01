//! `dnsr` command-line query and version utility.

mod args;
mod bind_audit_cmd;
mod format;
mod policy_cmd;
mod resolve_cmd;
mod run;
mod simulate_cmd;
mod zone_cmd;

use std::process::ExitCode;

use args::{
    BIND_AUDIT_USAGE_TEXT, CliCommand, POLICY_USAGE_TEXT, RESOLVE_USAGE_TEXT, SIMULATE_USAGE_TEXT,
    USAGE_TEXT, ZONE_USAGE_TEXT, parse_args,
};
use bind_audit_cmd::execute_bind_audit;
use format::{format_version_human, format_version_json};
use policy_cmd::execute_policy;
use resolve_cmd::execute_resolve;
use run::{EXIT_DNS_OR_TRANSPORT_ERROR, EXIT_OK, EXIT_USAGE_ERROR, execute_query};
use simulate_cmd::execute_simulate;
use zone_cmd::execute_zone;

#[tokio::main]
async fn main() -> ExitCode {
    let command = match parse_args(std::env::args().skip(1)) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {err}\n\n{USAGE_TEXT}");
            return ExitCode::from(EXIT_USAGE_ERROR);
        }
    };

    match command {
        CliCommand::Help => {
            println!("{USAGE_TEXT}");
            ExitCode::from(EXIT_OK)
        }
        CliCommand::BindAuditHelp => {
            println!("{BIND_AUDIT_USAGE_TEXT}");
            ExitCode::from(EXIT_OK)
        }
        CliCommand::PolicyHelp => {
            println!("{POLICY_USAGE_TEXT}");
            ExitCode::from(EXIT_OK)
        }
        CliCommand::ResolveHelp => {
            println!("{RESOLVE_USAGE_TEXT}");
            ExitCode::from(EXIT_OK)
        }
        CliCommand::SimulateHelp => {
            println!("{SIMULATE_USAGE_TEXT}");
            ExitCode::from(EXIT_OK)
        }
        CliCommand::ZoneHelp => {
            println!("{ZONE_USAGE_TEXT}");
            ExitCode::from(EXIT_OK)
        }
        CliCommand::Version { json } => {
            if json {
                match format_version_json() {
                    Ok(out) => {
                        println!("{out}");
                        ExitCode::from(EXIT_OK)
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        ExitCode::from(EXIT_DNS_OR_TRANSPORT_ERROR)
                    }
                }
            } else {
                println!("{}", format_version_human());
                ExitCode::from(EXIT_OK)
            }
        }
        CliCommand::Query(query_args) => match execute_query(&query_args).await {
            Ok(outcome) => {
                println!("{}", outcome.output);
                ExitCode::from(outcome.exit_code)
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(EXIT_DNS_OR_TRANSPORT_ERROR)
            }
        },
        CliCommand::Policy(policy_cmd) => match execute_policy(&policy_cmd) {
            Ok(outcome) => {
                println!("{}", outcome.output);
                ExitCode::from(outcome.exit_code)
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(EXIT_DNS_OR_TRANSPORT_ERROR)
            }
        },
        CliCommand::Resolve(resolve_args) => match execute_resolve(&resolve_args).await {
            Ok(outcome) => {
                println!("{}", outcome.output);
                ExitCode::from(outcome.exit_code)
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(EXIT_DNS_OR_TRANSPORT_ERROR)
            }
        },
        CliCommand::BindAudit(audit_args) => match execute_bind_audit(&audit_args) {
            Ok(outcome) => {
                println!("{}", outcome.output);
                ExitCode::from(outcome.exit_code)
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(EXIT_DNS_OR_TRANSPORT_ERROR)
            }
        },
        CliCommand::Simulate(sim_args) => match execute_simulate(&sim_args) {
            Ok(outcome) => {
                println!("{}", outcome.output);
                ExitCode::from(outcome.exit_code)
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(EXIT_DNS_OR_TRANSPORT_ERROR)
            }
        },
        CliCommand::Zone(zone_command) => match execute_zone(&zone_command) {
            Ok(outcome) => {
                println!("{}", outcome.output);
                ExitCode::from(outcome.exit_code)
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(EXIT_DNS_OR_TRANSPORT_ERROR)
            }
        },
    }
}
