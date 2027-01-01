//! Zero-dependency command-line argument parser for `dnsrd`.

use std::path::PathBuf;

use dnsr_server::MAX_WORKER_THREADS;

/// Usage text printed for `--help` and CLI usage errors.
pub const USAGE_TEXT: &str = "\
Usage:
  dnsrd --config <PATH> [--lkg-path <PATH>] [--workers <N>] [--check | --dry-run]
  dnsrd --version
  dnsrd --help

Options:
  -c, --config <PATH>  Path to versioned dnsrd TOML configuration file (required)
  --lkg-path <PATH>    Path to self-contained last-known-good bundle (fallback: DNSR_LKG_PATH)
  --workers <N>        Explicit Tokio worker thread count (1..=256; fallback: DNSR_WORKERS, config)
  --check, --dry-run   Validate config and all configured zone files without binding sockets
  -V, --version        Print daemon version and exit
  -h, --help           Show this help text

Environment:
  DNSR_LKG_PATH          Default last-known-good bundle path when --lkg-path is omitted
  DNSR_WORKERS           Default Tokio worker thread count when --workers is omitted
  DNSR_ADMIN_AUTH_TOKEN      Bearer token bound to role `admin` (never saved in LKG)
  DNSR_ADMIN_OPERATOR_TOKEN  Bearer token bound to role `operator` (never saved in LKG)
  DNSR_ADMIN_READONLY_TOKEN  Bearer token bound to role `read_only` (never saved in LKG)

Exit codes:
  0  Success (or valid config under --check/--dry-run)
  1  Configuration, zone, or runtime error
  2  CLI usage error";

/// Parsed `dnsrd` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonCommand {
    /// Print help text and exit `0`.
    Help,
    /// Print version string and exit `0`.
    Version,
    /// Validate configuration and zones without starting listeners.
    Check {
        /// Path to the TOML configuration file.
        config_path: PathBuf,
    },
    /// Load configuration, start listeners, and serve until shutdown signal.
    Run {
        /// Path to the TOML configuration file.
        config_path: PathBuf,
        /// Optional path to the self-contained last-known-good recovery bundle.
        lkg_path: Option<PathBuf>,
        /// Optional explicit Tokio runtime worker thread count (`1..=256`).
        workers: Option<usize>,
    },
}

/// Parses and validates a worker thread count string (`1..=MAX_WORKER_THREADS`).
pub fn parse_worker_threads(raw: &str, source: &str) -> Result<usize, String> {
    let parsed: usize = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid integer for {source}: `{raw}`"))?;
    if parsed == 0 || parsed > MAX_WORKER_THREADS {
        return Err(format!(
            "{source} must be between 1 and {MAX_WORKER_THREADS}, got {parsed}"
        ));
    }
    Ok(parsed)
}

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args<I>(args: I) -> Result<DaemonCommand, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut config_path: Option<PathBuf> = None;
    let mut lkg_path: Option<PathBuf> = None;
    let mut workers: Option<usize> = None;
    let mut check_only = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(DaemonCommand::Help),
            "-V" | "--version" => return Ok(DaemonCommand::Version),
            "-c" | "--config" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("missing value for `{arg}`"))?;
                if value.is_empty() {
                    return Err(format!("empty path passed to `{arg}`"));
                }
                config_path = Some(PathBuf::from(value));
            }
            "--lkg-path" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("missing value for `{arg}`"))?;
                if value.is_empty() {
                    return Err(format!("empty path passed to `{arg}`"));
                }
                lkg_path = Some(PathBuf::from(value));
            }
            "--workers" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("missing value for `{arg}`"))?;
                workers = Some(parse_worker_threads(&value, "`--workers`")?);
            }
            "--check" | "--dry-run" => {
                check_only = true;
            }
            other => {
                return Err(format!("unknown argument `{other}`"));
            }
        }
    }

    let Some(config_path) = config_path else {
        return Err(String::from("missing required `--config <PATH>`"));
    };

    if check_only {
        Ok(DaemonCommand::Check { config_path })
    } else {
        Ok(DaemonCommand::Run {
            config_path,
            lkg_path,
            workers,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| String::from(*s)).collect()
    }

    #[test]
    fn parses_run_check_dry_run_version_and_help() {
        assert_eq!(parse_args(vec_args(&["--help"])), Ok(DaemonCommand::Help));
        assert_eq!(parse_args(vec_args(&["-h"])), Ok(DaemonCommand::Help));
        assert_eq!(
            parse_args(vec_args(&["--version"])),
            Ok(DaemonCommand::Version)
        );
        assert_eq!(parse_args(vec_args(&["-V"])), Ok(DaemonCommand::Version));

        assert_eq!(
            parse_args(vec_args(&["--config", "/etc/dnsrd.toml"])),
            Ok(DaemonCommand::Run {
                config_path: PathBuf::from("/etc/dnsrd.toml"),
                lkg_path: None,
                workers: None,
            })
        );
        assert_eq!(
            parse_args(vec_args(&[
                "--config",
                "/etc/dnsrd.toml",
                "--lkg-path",
                "/var/lib/dnsr/lkg.toml",
                "--workers",
                "4"
            ])),
            Ok(DaemonCommand::Run {
                config_path: PathBuf::from("/etc/dnsrd.toml"),
                lkg_path: Some(PathBuf::from("/var/lib/dnsr/lkg.toml")),
                workers: Some(4),
            })
        );
        assert_eq!(
            parse_args(vec_args(&["-c", "dnsrd.toml", "--check"])),
            Ok(DaemonCommand::Check {
                config_path: PathBuf::from("dnsrd.toml"),
            })
        );
        assert_eq!(
            parse_args(vec_args(&["--dry-run", "--config", "dnsrd.toml"])),
            Ok(DaemonCommand::Check {
                config_path: PathBuf::from("dnsrd.toml"),
            })
        );
    }

    #[test]
    fn rejects_missing_config_missing_value_invalid_workers_and_unknown_flags() {
        assert!(parse_args(vec_args(&[])).is_err());
        assert!(parse_args(vec_args(&["--check"])).is_err());
        assert!(parse_args(vec_args(&["--config"])).is_err());
        assert!(parse_args(vec_args(&["--config", ""])).is_err());
        assert!(parse_args(vec_args(&["--lkg-path"])).is_err());
        assert!(parse_args(vec_args(&["--lkg-path", ""])).is_err());
        assert!(parse_args(vec_args(&["--config", "a.toml", "--workers"])).is_err());
        assert!(parse_args(vec_args(&["--config", "a.toml", "--workers", "0"])).is_err());
        assert!(parse_args(vec_args(&["--config", "a.toml", "--workers", "257"])).is_err());
        assert!(parse_args(vec_args(&["--config", "a.toml", "--workers", "abc"])).is_err());
        assert!(parse_args(vec_args(&["--bogus"])).is_err());
        assert!(parse_args(vec_args(&["extra"])).is_err());
    }
}
