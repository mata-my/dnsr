//! `dnsr` command-line query and version utility.

mod args;
mod format;
mod run;
mod zone_cmd;

use std::process::ExitCode;

use args::{CliCommand, USAGE_TEXT, ZONE_USAGE_TEXT, parse_args};
use format::{format_version_human, format_version_json};
use run::{EXIT_DNS_OR_TRANSPORT_ERROR, EXIT_OK, EXIT_USAGE_ERROR, execute_query};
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
