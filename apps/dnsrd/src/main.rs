//! Standalone `dnsrd` DNS server daemon composition root.

mod admin;
mod args;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use admin::build_admin_http_callback;
use args::{DaemonCommand, USAGE_TEXT, parse_args, parse_worker_threads};
use dnsr_server::{
    DnsRuntime, compile_deployment, dry_run_validate, load_and_compile_with_lkg_fallback,
    load_config_with_token_override,
};

/// Exit code on success (or valid config under `--check`/`--dry-run`).
const EXIT_OK: u8 = 0;
/// Exit code on configuration, zone, or runtime error.
const EXIT_RUNTIME_ERROR: u8 = 1;
/// Exit code on CLI usage error.
const EXIT_USAGE_ERROR: u8 = 2;

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Validates a configuration file and all referenced zone files without binding sockets.
fn run_check(config_path: &Path) -> Result<String, String> {
    let env_token = env_non_empty("DNSR_ADMIN_AUTH_TOKEN");
    let cfg = load_config_with_token_override(config_path, env_token.as_deref())
        .map_err(|err| err.to_string())?;
    let (_router, zone_count) = dry_run_validate(&cfg).map_err(|err| err.to_string())?;
    Ok(format!(
        "config valid: {} view(s), {zone_count} zone(s), {} udp listener(s), {} tcp listener(s)",
        cfg.views.len(),
        cfg.listeners.udp.len(),
        cfg.listeners.tcp.len()
    ))
}

/// Resolves the effective Tokio worker count with strict precedence:
/// CLI `--workers` > `DNSR_WORKERS` env > `config.listeners.worker_threads` > Tokio default.
fn resolve_worker_threads(
    cli_workers: Option<usize>,
    env_workers: Option<usize>,
    config_workers: Option<usize>,
) -> Option<usize> {
    cli_workers.or(env_workers).or(config_workers)
}

fn parse_env_worker_threads(raw: Option<&str>) -> Result<Option<usize>, String> {
    match raw {
        Some(value) => parse_worker_threads(value, "`DNSR_WORKERS`").map(Some),
        None => Ok(None),
    }
}

fn main() -> ExitCode {
    let command = match parse_args(std::env::args().skip(1)) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {err}\n\n{USAGE_TEXT}");
            return ExitCode::from(EXIT_USAGE_ERROR);
        }
    };

    match command {
        DaemonCommand::Help => {
            println!("{USAGE_TEXT}");
            ExitCode::from(EXIT_OK)
        }
        DaemonCommand::Version => {
            println!("dnsrd {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(EXIT_OK)
        }
        DaemonCommand::Check { config_path } => match run_check(&config_path) {
            Ok(summary) => {
                println!("{summary}");
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(EXIT_RUNTIME_ERROR)
            }
        },
        DaemonCommand::Run {
            config_path,
            lkg_path,
            workers,
        } => {
            let env_auth_token = env_non_empty("DNSR_ADMIN_AUTH_TOKEN");
            let env_workers =
                match parse_env_worker_threads(env_non_empty("DNSR_WORKERS").as_deref()) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(EXIT_RUNTIME_ERROR);
                    }
                };
            // Best-effort primary config read so a broken primary still boots via --lkg-path.
            let cfg_workers =
                load_config_with_token_override(&config_path, env_auth_token.as_deref())
                    .ok()
                    .and_then(|cfg| cfg.listeners.worker_threads);
            let effective_workers = resolve_worker_threads(workers, env_workers, cfg_workers);

            let mut builder = tokio::runtime::Builder::new_multi_thread();
            builder.enable_all();
            if let Some(count) = effective_workers {
                builder.worker_threads(count);
            }
            let rt = match builder.build() {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error: failed to build Tokio runtime: {err}");
                    return ExitCode::from(EXIT_RUNTIME_ERROR);
                }
            };
            rt.block_on(run_daemon(config_path, lkg_path, env_auth_token))
        }
    }
}

async fn run_daemon(
    config_path: PathBuf,
    lkg_path: Option<PathBuf>,
    env_auth_token: Option<String>,
) -> ExitCode {
    let explicit_lkg_path: Option<PathBuf> =
        lkg_path.or_else(|| env_non_empty("DNSR_LKG_PATH").map(PathBuf::from));
    let now = current_epoch_secs();
    let deployment = if let Some(ref lkg) = explicit_lkg_path {
        let mut dep = match load_and_compile_with_lkg_fallback(
            &config_path,
            lkg,
            env_auth_token.as_deref(),
            now,
        ) {
            Ok(res) => res,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(EXIT_RUNTIME_ERROR);
            }
        };
        // Strict precedence: CLI --lkg-path > DNSR_LKG_PATH > config.lkg_state_path.
        dep.set_lkg_state_path(Some(lkg.clone()));
        dep
    } else {
        let mut cfg = match load_config_with_token_override(&config_path, env_auth_token.as_deref())
        {
            Ok(c) => c,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(EXIT_RUNTIME_ERROR);
            }
        };
        if let Some(op_tok) = env_non_empty("DNSR_ADMIN_OPERATOR_TOKEN") {
            cfg.observability.admin_operator_token = Some(op_tok);
        }
        if let Some(ro_tok) = env_non_empty("DNSR_ADMIN_READONLY_TOKEN") {
            cfg.observability.admin_readonly_token = Some(ro_tok);
        }
        if let Some(ref cfg_lkg) = cfg.lkg_state_path {
            match load_and_compile_with_lkg_fallback(
                &config_path,
                cfg_lkg,
                env_auth_token.as_deref(),
                now,
            ) {
                Ok(res) => res,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(EXIT_RUNTIME_ERROR);
                }
            }
        } else {
            match compile_deployment(cfg, now) {
                Ok(res) => res,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(EXIT_RUNTIME_ERROR);
                }
            }
        }
    };
    if deployment.recovered_from_lkg() {
        let active_lkg = deployment
            .config()
            .lkg_state_path
            .as_deref()
            .map_or_else(|| String::from("<unknown>"), |p| p.display().to_string());
        eprintln!(
            "dnsrd: recovered from last-known-good bundle `{active_lkg}` ({})",
            deployment.fallback_reason().unwrap_or("primary error")
        );
    }
    let runtime = match DnsRuntime::start_from_deployment(deployment, None).await {
        Ok(rt) => Arc::new(rt),
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_RUNTIME_ERROR);
        }
    };
    runtime.set_admin_command_handler(Some(build_admin_http_callback(
        Arc::clone(&runtime),
        config_path.clone(),
        env_auth_token.clone(),
    )));
    // Install signal handlers BEFORE printing the readiness banner so an immediate SIGTERM/SIGHUP
    // sent right after banner receipt is never lost to the default process disposition.
    #[cfg(unix)]
    let (sigterm, sighup) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::terminate()).ok(),
            signal(SignalKind::hangup()).ok(),
        )
    };
    if let Some(http_addr) = runtime.admin_http_addr() {
        println!(
            "dnsrd listening: udp={:?} tcp={:?} admin_http={http_addr}",
            runtime.local_udp_addrs(),
            runtime.local_tcp_addrs()
        );
    } else {
        println!(
            "dnsrd listening: udp={:?} tcp={:?}",
            runtime.local_udp_addrs(),
            runtime.local_tcp_addrs()
        );
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());

    #[cfg(unix)]
    run_until_shutdown(
        &config_path,
        explicit_lkg_path.as_deref(),
        env_auth_token.as_deref(),
        &runtime,
        sigterm,
        sighup,
    )
    .await;
    #[cfg(not(unix))]
    run_until_shutdown(
        &config_path,
        explicit_lkg_path.as_deref(),
        env_auth_token.as_deref(),
        &runtime,
    )
    .await;
    runtime.set_admin_command_handler(None);
    if let Ok(rt) = Arc::try_unwrap(runtime) {
        rt.shutdown().await;
    }
    ExitCode::from(EXIT_OK)
}

#[cfg(unix)]
async fn run_until_shutdown(
    config_path: &Path,
    explicit_lkg_path: Option<&Path>,
    env_auth_token: Option<&str>,
    runtime: &DnsRuntime,
    mut sigterm: Option<tokio::signal::unix::Signal>,
    mut sighup: Option<tokio::signal::unix::Signal>,
) {
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("received SIGINT; shutting down");
                break;
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                eprintln!("received SIGTERM; shutting down");
                break;
            }
            _ = async {
                if let Some(ref mut s) = sighup {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let res = load_config_with_token_override(config_path, env_auth_token).and_then(
                    |mut next| {
                        if let Some(override_lkg) = explicit_lkg_path {
                            next.lkg_state_path = Some(override_lkg.to_path_buf());
                        }
                        runtime.reload_from_config(&next)
                    },
                );
                match res {
                    Ok(()) => eprintln!("reloaded configuration from `{}`", config_path.display()),
                    Err(err) => eprintln!("reload failed (keeping previous generation): {err}"),
                }
            }
        }
    }
}

#[cfg(not(unix))]
async fn run_until_shutdown(
    _config_path: &Path,
    _effective_lkg_path: Option<&Path>,
    _env_auth_token: Option<&str>,
    _runtime: &DnsRuntime,
) {
    let _ = tokio::signal::ctrl_c().await;
    eprintln!("received shutdown signal; shutting down");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn create() -> Self {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("dnsrd-main-test-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let full = self.path.join(name);
            std::fs::write(&full, contents).unwrap();
            full
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn run_check_valid_broken_zone_and_invalid_toml() {
        let dir = TempDirGuard::create();
        dir.write(
            "example.zone",
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             www IN A 192.0.2.1\n",
        );
        let ok_cfg = dir.write(
            "ok.toml",
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             tcp = [\"127.0.0.1:0\"]\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"example.zone\"\n",
        );
        let summary = run_check(&ok_cfg).unwrap();
        assert!(summary.contains("1 view(s), 1 zone(s)"));

        dir.write("broken.zone", "$TTL 300\nwww IN A 192.0.2.1\n");
        let bad_zone_cfg = dir.write(
            "bad_zone.toml",
            "schema_version = 1\n\
             [listeners]\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"broken.zone\"\n",
        );
        assert!(run_check(&bad_zone_cfg).is_err());

        let bad_toml = dir.write("bad.toml", "schema_version = 1\nunknown = 123\n");
        assert!(run_check(&bad_toml).is_err());
    }

    #[test]
    fn worker_threads_precedence_and_env_validation() {
        assert_eq!(resolve_worker_threads(Some(8), Some(4), Some(2)), Some(8));
        assert_eq!(resolve_worker_threads(None, Some(4), Some(2)), Some(4));
        assert_eq!(resolve_worker_threads(None, None, Some(2)), Some(2));
        assert_eq!(resolve_worker_threads(None, None, None), None);

        assert_eq!(parse_env_worker_threads(None), Ok(None));
        assert_eq!(parse_env_worker_threads(Some("6")), Ok(Some(6)));
        assert!(parse_env_worker_threads(Some("0")).is_err());
        assert!(parse_env_worker_threads(Some("257")).is_err());
        assert!(parse_env_worker_threads(Some("invalid")).is_err());
    }

    #[test]
    fn worker_threads_config_roundtrips_and_diffs_as_restart_required() {
        let dir = TempDirGuard::create();
        dir.write(
            "example.zone",
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             www IN A 192.0.2.1\n",
        );
        let cfg_a = dir.write(
            "a.toml",
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             worker_threads = 4\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"example.zone\"\n",
        );
        let cfg_b = dir.write(
            "b.toml",
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             worker_threads = 8\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"example.zone\"\n",
        );
        let a = dnsr_server::load_config(&cfg_a).unwrap();
        let b = dnsr_server::load_config(&cfg_b).unwrap();
        assert_eq!(a.listeners.worker_threads, Some(4));
        assert!(a.to_toml_string().unwrap().contains("worker_threads = 4"));
        let diff = dnsr_server::diff_configs(&a, &b);
        assert_eq!(
            diff.classification(),
            dnsr_server::ReloadClass::RestartRequired
        );
        assert!(
            diff.restart_required_fields()
                .contains(&"listeners.worker_threads")
        );
    }
}
