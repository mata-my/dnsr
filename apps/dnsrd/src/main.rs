//! Standalone `dnsrd` DNS server daemon composition root.

mod args;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use args::{DaemonCommand, USAGE_TEXT, parse_args};
use dnsr_server::{
    DnsRuntime, dry_run_validate, load_and_compile_with_lkg_fallback,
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
        } => {
            let effective_lkg_path: Option<PathBuf> =
                lkg_path.or_else(|| env_non_empty("DNSR_LKG_PATH").map(PathBuf::from));
            let env_auth_token = env_non_empty("DNSR_ADMIN_AUTH_TOKEN");
            let runtime = if let Some(ref lkg) = effective_lkg_path {
                let mut loaded = match load_and_compile_with_lkg_fallback(
                    &config_path,
                    lkg,
                    env_auth_token.as_deref(),
                    current_epoch_secs(),
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(EXIT_RUNTIME_ERROR);
                    }
                };
                if loaded.used_lkg_fallback {
                    eprintln!(
                        "dnsrd: recovered from last-known-good bundle `{}` ({})",
                        lkg.display(),
                        loaded.fallback_reason.as_deref().unwrap_or("primary error")
                    );
                }
                if loaded.config.lkg_state_path.is_none() {
                    loaded.config.lkg_state_path = Some(lkg.clone());
                }
                match DnsRuntime::start_from_compiled(loaded.config, loaded.candidate, None).await {
                    Ok(rt) => rt,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(EXIT_RUNTIME_ERROR);
                    }
                }
            } else {
                let cfg = match load_config_with_token_override(
                    &config_path,
                    env_auth_token.as_deref(),
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(EXIT_RUNTIME_ERROR);
                    }
                };
                match DnsRuntime::start(cfg).await {
                    Ok(rt) => rt,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(EXIT_RUNTIME_ERROR);
                    }
                }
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

            run_until_shutdown(
                &config_path,
                effective_lkg_path.as_deref(),
                env_auth_token.as_deref(),
                &runtime,
            )
            .await;
            runtime.shutdown().await;
            ExitCode::from(EXIT_OK)
        }
    }
}

#[cfg(unix)]
async fn run_until_shutdown(
    config_path: &Path,
    effective_lkg_path: Option<&Path>,
    env_auth_token: Option<&str>,
    runtime: &DnsRuntime,
) {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sighup = signal(SignalKind::hangup()).ok();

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
                        if next.lkg_state_path.is_none() {
                            next.lkg_state_path = effective_lkg_path.map(Path::to_path_buf);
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
}
