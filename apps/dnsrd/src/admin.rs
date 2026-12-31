//! Live `dnsr-axp` administrative handler backed by [`DnsRuntime`].

use std::path::PathBuf;

use dnsr_axp::{
    AdminCommand, AdminError, AdminHandler, AdminPayload, AdminRequest, AdminResponse,
    CapabilityInventory, RedactedDiagnostics,
};
use dnsr_server::{DnsRuntime, ReadinessState, dry_run_validate, load_config_with_token_override};

/// Composition-root [`AdminHandler`] dispatching control-plane commands against a live
/// [`DnsRuntime`].
///
/// Always wrap in [`dnsr_axp::AuthorizedDispatcher`] so `ReadOnly` callers are fail-closed on
/// mutating commands (`Reload` and `Rollback`).
#[allow(dead_code)]
pub struct RuntimeAdminBackend<'a> {
    runtime: &'a DnsRuntime,
    config_path: PathBuf,
    env_auth_token: Option<String>,
    expected_revision: Option<u64>,
}

#[allow(dead_code)]
impl<'a> RuntimeAdminBackend<'a> {
    /// Creates a new [`RuntimeAdminBackend`] targeting `runtime` and `config_path`.
    #[must_use]
    pub const fn new(
        runtime: &'a DnsRuntime,
        config_path: PathBuf,
        env_auth_token: Option<String>,
    ) -> Self {
        Self {
            runtime,
            config_path,
            env_auth_token,
            expected_revision: None,
        }
    }

    /// Sets an optimistic compare-and-swap revision guard applied to live `Reload` commands.
    #[must_use]
    pub const fn with_expected_revision(mut self, expected_revision: Option<u64>) -> Self {
        self.expected_revision = expected_revision;
        self
    }
}

#[allow(dead_code)]
const fn readiness_label(state: ReadinessState) -> &'static str {
    match state {
        ReadinessState::Starting => "starting",
        ReadinessState::Ready => "ready",
        ReadinessState::Draining => "draining",
        ReadinessState::Degraded => "degraded",
    }
}

impl AdminHandler for RuntimeAdminBackend<'_> {
    fn execute(&self, request: &AdminRequest) -> Result<AdminResponse, AdminError> {
        let payload = match request.command {
            AdminCommand::Status => AdminPayload::Status(readiness_label(self.runtime.readiness())),
            AdminCommand::Capabilities => {
                AdminPayload::Capabilities(CapabilityInventory::default_dns_inventory())
            }
            AdminCommand::Readiness => {
                AdminPayload::Readiness(readiness_label(self.runtime.readiness()))
            }
            AdminCommand::Metrics => AdminPayload::Metrics(self.runtime.metrics()),
            AdminCommand::Diagnostics => {
                let events = self.runtime.events().snapshot();
                let dropped = self.runtime.events().dropped_total();
                let metrics = self.runtime.metrics();
                AdminPayload::Diagnostics(RedactedDiagnostics::from_snapshots(
                    readiness_label(self.runtime.readiness()),
                    metrics,
                    &events,
                    dropped,
                ))
            }
            AdminCommand::Reload => {
                let cfg = load_config_with_token_override(
                    &self.config_path,
                    self.env_auth_token.as_deref(),
                )
                .map_err(|err| AdminError::ExecutionFailed(err.to_string()))?;
                if request.dry_run {
                    let (_router, zone_count) = dry_run_validate(&cfg)
                        .map_err(|err| AdminError::ExecutionFailed(err.to_string()))?;
                    AdminPayload::Reload {
                        applied: false,
                        message: format!(
                            "validated {} view(s), {zone_count} zone(s) (dry-run)",
                            cfg.views.len()
                        ),
                    }
                } else {
                    let snap = self
                        .runtime
                        .reload_from_config_cas(&cfg, self.expected_revision)
                        .map_err(|err| AdminError::ExecutionFailed(err.to_string()))?;
                    AdminPayload::Reload {
                        applied: true,
                        message: format!(
                            "reloaded to revision {} (content {})",
                            snap.publication_revision, snap.content_revision
                        ),
                    }
                }
            }
            AdminCommand::Rollback => {
                if request.dry_run {
                    if !self.runtime.has_previous_snapshot() {
                        return Err(AdminError::ExecutionFailed(String::from(
                            "no previous revision available for rollback",
                        )));
                    }
                    AdminPayload::Rollback {
                        revision: self.runtime.publication_revision(),
                        content_revision: self.runtime.content_revision(),
                    }
                } else {
                    let snap = self
                        .runtime
                        .rollback()
                        .map_err(|err| AdminError::ExecutionFailed(err.to_string()))?;
                    AdminPayload::Rollback {
                        revision: snap.publication_revision,
                        content_revision: snap.content_revision,
                    }
                }
            }
        };
        Ok(AdminResponse::ok(request.command, request.dry_run, payload))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use dnsr_axp::{AdminRole, AuthorizedDispatcher};
    use dnsr_server::load_config_with_token_override;

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn create() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let base = std::env::var_os("TMPDIR")
                .map(PathBuf::from)
                .filter(|p| p.is_dir())
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!(
                "dnsrd-admin-test-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, text: &str) -> PathBuf {
            let full = self.0.join(name);
            std::fs::write(&full, text).unwrap();
            full
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn runtime_admin_backend_enforces_rbac_reloads_cas_rolls_back_and_redacts_diagnostics() {
        let dir = TempDirGuard::create();
        dir.write(
            "example.zone",
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. 1 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             ns1 IN A 192.0.2.1\n\
             www IN A 192.0.2.10\n",
        );
        let cfg_path = dir.write(
            "dnsr.toml",
            "schema_version = 1\n\
             [listeners]\n\
             udp = [\"127.0.0.1:0\"]\n\
             tcp = [\"127.0.0.1:0\"]\n\
             [observability]\n\
             enabled = true\n\
             diagnostics_enabled = true\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"example.zone\"\n",
        );

        let cfg = load_config_with_token_override(&cfg_path, None).unwrap();
        let runtime = DnsRuntime::start(cfg).await.unwrap();
        let initial_rev = runtime.publication_revision();
        let initial_content = runtime.content_revision();

        let dispatcher = AuthorizedDispatcher::new(
            RuntimeAdminBackend::new(&runtime, cfg_path.clone(), None)
                .with_expected_revision(Some(initial_rev)),
        );

        // ReadOnly cannot Reload or Rollback.
        assert_eq!(
            dispatcher.dispatch(&AdminRequest::new(
                AdminCommand::Reload,
                AdminRole::ReadOnly,
                false
            )),
            Err(AdminError::ReadOnlyViolation("reload"))
        );
        assert_eq!(
            dispatcher.dispatch(&AdminRequest::new(
                AdminCommand::Rollback,
                AdminRole::ReadOnly,
                false
            )),
            Err(AdminError::ReadOnlyViolation("rollback"))
        );

        // ReadOnly can inspect Status, Readiness, Metrics, Capabilities, and Diagnostics.
        let status = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Status,
                AdminRole::ReadOnly,
                false,
            ))
            .unwrap();
        assert_eq!(status.payload, AdminPayload::Status("ready"));
        assert!(
            dispatcher
                .dispatch(&AdminRequest::new(
                    AdminCommand::Readiness,
                    AdminRole::ReadOnly,
                    false
                ))
                .is_ok()
        );
        assert!(
            dispatcher
                .dispatch(&AdminRequest::new(
                    AdminCommand::Metrics,
                    AdminRole::ReadOnly,
                    false
                ))
                .is_ok()
        );

        // Operator dry-run reload leaves revision unchanged.
        dir.write(
            "example.zone",
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. 2 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             ns1 IN A 192.0.2.1\n\
             www IN A 192.0.2.20\n",
        );
        let dry = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Reload,
                AdminRole::Operator,
                true,
            ))
            .unwrap();
        assert!(matches!(
            dry.payload,
            AdminPayload::Reload { applied: false, .. }
        ));
        assert_eq!(runtime.publication_revision(), initial_rev);

        // Operator live reload advances publication and content revisions via CAS.
        let reloaded = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Reload,
                AdminRole::Operator,
                false,
            ))
            .unwrap();
        assert!(matches!(
            reloaded.payload,
            AdminPayload::Reload { applied: true, .. }
        ));
        assert_eq!(runtime.publication_revision(), initial_rev + 1);
        assert_eq!(runtime.content_revision(), initial_content + 1);

        // Stale CAS expected revision is rejected cleanly.
        let stale = dispatcher.dispatch(&AdminRequest::new(
            AdminCommand::Reload,
            AdminRole::Operator,
            false,
        ));
        assert!(stale.is_err());

        // Operator dry-run and live rollback restore content revision under a new publication rev.
        let rb_dry = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Rollback,
                AdminRole::Operator,
                true,
            ))
            .unwrap();
        assert!(matches!(rb_dry.payload, AdminPayload::Rollback { .. }));
        let rb = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Rollback,
                AdminRole::Operator,
                false,
            ))
            .unwrap();
        assert_eq!(
            rb.payload,
            AdminPayload::Rollback {
                revision: initial_rev + 2,
                content_revision: initial_content,
            }
        );

        // Diagnostics are non-destructive, redact secrets, and tag events as untrusted DNS content.
        let diag = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Diagnostics,
                AdminRole::ReadOnly,
                false,
            ))
            .unwrap();
        let AdminPayload::Diagnostics(d) = diag.payload else {
            assert!(matches!(diag.payload, AdminPayload::Diagnostics(_)));
            return;
        };
        assert!(!d.recent_events.is_empty());
        assert!(d.recent_events.iter().all(|e| e.untrusted_dns_content));
        assert!(!runtime.events().is_empty());

        runtime.shutdown().await;
    }
}
