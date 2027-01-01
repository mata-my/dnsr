//! Live `dnsr-axp` administrative handler backed by [`DnsRuntime`].

use std::path::PathBuf;
use std::sync::Arc;

use dnsr_axp::{
    AdminCommand, AdminCompareMode, AdminError, AdminHandler, AdminPayload, AdminRequest,
    AdminResponse, AdminRole, AdminSimulationSummary, AdminViewComparisonRow, AuthorizedDispatcher,
    CapabilityInventory, RedactedDiagnostics,
};
use dnsr_server::{
    AdminCommandCallback, CompareMode, DnsRuntime, ReadinessState, SimulationRequest,
    dry_run_validate, load_config_with_token_override,
};
use serde::Deserialize;

/// Optional simulation parameters supplied with `command: "simulate"` or `"compare_views"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminSimulateParams {
    #[serde(default = "default_sim_client")]
    client_ip: std::net::IpAddr,
    #[serde(default)]
    destination_ip: Option<std::net::IpAddr>,
    qname: String,
    #[serde(default = "default_sim_qtype")]
    qtype: String,
    #[serde(default = "default_sim_transport")]
    transport: String,
    #[serde(default)]
    rd: bool,
    #[serde(default)]
    tsig_key: Option<String>,
    #[serde(default)]
    compare_mode: AdminCompareMode,
}

const fn default_sim_client() -> std::net::IpAddr {
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}

fn default_sim_qtype() -> String {
    String::from("A")
}

fn default_sim_transport() -> String {
    String::from("udp")
}

/// JSON request payload accepted by `POST /admin/v1/command`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminHttpRequestBody {
    command: AdminCommand,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    simulate: Option<AdminSimulateParams>,
}

/// Parses optional `X-DNSR-Role` header; defaults fail-closed to [`AdminRole::ReadOnly`].
fn parse_role_header(raw: Option<&str>) -> Result<AdminRole, String> {
    let Some(value) = raw else {
        return Ok(AdminRole::ReadOnly);
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "read_only" => Ok(AdminRole::ReadOnly),
        "operator" => Ok(AdminRole::Operator),
        "admin" => Ok(AdminRole::Admin),
        other => Err(format!(
            "invalid X-DNSR-Role `{other}` (expected read_only, operator, or admin)"
        )),
    }
}

fn json_error(message: &str) -> String {
    sonic_rs::json!({ "ok": false, "error": message }).to_string()
}

/// Builds the authenticated callback wired into `POST /admin/v1/command`.
///
/// Captures a `Weak<DnsRuntime>` to avoid an ownership cycle with the runtime.
#[must_use]
pub fn build_admin_http_callback(
    runtime: Arc<DnsRuntime>,
    config_path: PathBuf,
    env_auth_token: Option<String>,
) -> AdminCommandCallback {
    let weak_runtime = Arc::downgrade(&runtime);
    Arc::new(move |role_header: Option<&str>, body: &[u8]| {
        let role = match parse_role_header(role_header) {
            Ok(r) => r,
            Err(msg) => return (400, json_error(&msg)),
        };
        let req_body: AdminHttpRequestBody = match sonic_rs::from_slice(body) {
            Ok(parsed) => parsed,
            Err(err) => return (400, json_error(&format!("invalid JSON body: {err}"))),
        };
        let Some(rt) = weak_runtime.upgrade() else {
            return (500, json_error("runtime shutting down"));
        };
        let backend = RuntimeAdminBackend::new(&rt, config_path.clone(), env_auth_token.clone())
            .with_expected_revision(req_body.expected_revision)
            .with_simulate_params(req_body.simulate);
        let dispatcher = AuthorizedDispatcher::new(backend);
        match dispatcher.dispatch(&AdminRequest::new(req_body.command, role, req_body.dry_run)) {
            Ok(resp) => match sonic_rs::to_string(&resp) {
                Ok(json) => (200, json),
                Err(err) => (
                    500,
                    json_error(&format!("failed to encode response: {err}")),
                ),
            },
            Err(AdminError::ReadOnlyViolation(op)) => (
                403,
                json_error(&format!("read-only role cannot execute `{op}`")),
            ),
            Err(AdminError::Unauthorized(op)) => (403, json_error(&format!("unauthorized: {op}"))),
            Err(AdminError::InvalidRequest(msg)) => (400, json_error(msg)),
            Err(AdminError::ExecutionFailed(msg)) => {
                let code = if msg.contains("revision")
                    || msg.contains("conflict")
                    || msg.contains("no previous")
                {
                    400
                } else {
                    500
                };
                (code, json_error(&msg))
            }
        }
    })
}

/// Composition-root [`AdminHandler`] dispatching control-plane commands against a live
/// [`DnsRuntime`].
///
/// Always wrap in [`dnsr_axp::AuthorizedDispatcher`] so `ReadOnly` callers are fail-closed on
/// mutating commands (`Reload` and `Rollback`).
pub struct RuntimeAdminBackend<'a> {
    runtime: &'a DnsRuntime,
    config_path: PathBuf,
    env_auth_token: Option<String>,
    expected_revision: Option<u64>,
    simulate_params: Option<AdminSimulateParams>,
}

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
            simulate_params: None,
        }
    }

    /// Sets an optimistic compare-and-swap revision guard applied to live `Reload` commands.
    #[must_use]
    pub const fn with_expected_revision(mut self, expected_revision: Option<u64>) -> Self {
        self.expected_revision = expected_revision;
        self
    }

    fn with_simulate_params(mut self, params: Option<AdminSimulateParams>) -> Self {
        self.simulate_params = params;
        self
    }
}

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
            AdminCommand::Simulate => {
                let params = self
                    .simulate_params
                    .as_ref()
                    .ok_or(AdminError::InvalidRequest(
                        "command `simulate` requires `simulate` parameters object",
                    ))?;
                let req = SimulationRequest::from_strings(
                    params.client_ip,
                    params.destination_ip,
                    &params.qname,
                    &params.qtype,
                    params.transport.clone(),
                    params.rd,
                    params.tsig_key.as_deref(),
                )
                .map_err(AdminError::ExecutionFailed)?;
                let res = self.runtime.simulate_query(&req);
                AdminPayload::Simulate(AdminSimulationSummary {
                    matched_view: res.matched_view,
                    matched_profile: res.matched_profile,
                    applied_policy_sets: res.applied_policy_sets,
                    selected_zone: res.selected_zone,
                    resolution_mode: res.resolution_mode,
                    rcode: res.rcode,
                    answers: res.answers,
                    min_ttl: res.min_ttl,
                    cache_partition: res.cache_partition,
                    resolver_group: res.resolver_group,
                    config_revision: res.config_revision,
                    publication_revision: res.publication_revision,
                    trace: res.trace,
                })
            }
            AdminCommand::CompareViews => {
                let params = self
                    .simulate_params
                    .as_ref()
                    .ok_or(AdminError::InvalidRequest(
                        "command `compare_views` requires `simulate` parameters object",
                    ))?;
                let req = SimulationRequest::from_strings(
                    params.client_ip,
                    params.destination_ip,
                    &params.qname,
                    &params.qtype,
                    params.transport.clone(),
                    params.rd,
                    params.tsig_key.as_deref(),
                )
                .map_err(AdminError::ExecutionFailed)?;
                let mode = match params.compare_mode {
                    AdminCompareMode::Namespaces => CompareMode::Namespaces,
                    AdminCompareMode::Effective => CompareMode::Effective,
                };
                let rows = self
                    .runtime
                    .compare_all_views_with_mode(&req, mode)
                    .into_iter()
                    .map(|r| AdminViewComparisonRow {
                        view_name: r.view_name,
                        eligible: r.eligible,
                        selected: r.selected,
                        shadowed: r.shadowed,
                        match_reason: r.match_reason,
                        matched_zone: r.matched_zone,
                        resolution_mode: r.resolution_mode,
                        rcode: r.rcode,
                        answers: r.answers,
                        applied_policy_sets: r.applied_policy_sets,
                        resolver_group: r.resolver_group,
                        cache_partition: r.cache_partition,
                    })
                    .collect();
                AdminPayload::CompareViews(rows)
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

        // Operator is denied Admin-only Rollback; Admin dry-run and live rollback succeed.
        assert_eq!(
            dispatcher.dispatch(&AdminRequest::new(
                AdminCommand::Rollback,
                AdminRole::Operator,
                false,
            )),
            Err(AdminError::Unauthorized("rollback"))
        );
        let rb_dry = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Rollback,
                AdminRole::Admin,
                true,
            ))
            .unwrap();
        assert!(matches!(rb_dry.payload, AdminPayload::Rollback { .. }));
        let rb = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Rollback,
                AdminRole::Admin,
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

    async fn send_http_post(
        addr: std::net::SocketAddr,
        auth: Option<&str>,
        role: Option<&str>,
        body: &str,
    ) -> (u16, String) {
        use std::io::{Read, Write};
        let auth = auth.map(String::from);
        let role = role.map(String::from);
        let body = String::from(body);
        tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            let mut req = format!(
                "POST /admin/v1/command HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            if let Some(a) = auth {
                req.push_str(&format!("Authorization: {a}\r\n"));
            }
            if let Some(r) = role {
                req.push_str(&format!("X-DNSR-Role: {r}\r\n"));
            }
            req.push_str("\r\n");
            req.push_str(&body);
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut raw = String::new();
            stream.read_to_string(&mut raw).unwrap();
            let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
            let status_line = head.lines().next().unwrap();
            let code: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
            (code, String::from(resp_body))
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn admin_http_command_enforces_auth_rbac_cas_reload_rollback_and_redaction() {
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
             admin_http = \"127.0.0.1:0\"\n\
             [observability]\n\
             enabled = true\n\
             diagnostics_enabled = true\n\
             admin_operator_token = \"test-operator-token\"\n\
             admin_readonly_token = \"test-readonly-token\"\n\
             [[views]]\n\
             name = \"default\"\n\
             default = true\n\
             [[views.zones]]\n\
             origin = \"example.my.\"\n\
             file = \"example.zone\"\n",
        );

        let token = String::from("test-secret-token");
        let cfg = load_config_with_token_override(&cfg_path, Some(&token)).unwrap();
        let runtime = Arc::new(DnsRuntime::start(cfg).await.unwrap());
        runtime.set_admin_command_handler(Some(build_admin_http_callback(
            Arc::clone(&runtime),
            cfg_path.clone(),
            Some(token.clone()),
        )));
        let http_addr = runtime.admin_http_addr().unwrap();
        let initial_rev = runtime.publication_revision();
        let initial_content = runtime.content_revision();

        // Missing and wrong Bearer tokens are rejected with 401.
        let (code, _) =
            send_http_post(http_addr, None, Some("admin"), r#"{"command":"status"}"#).await;
        assert_eq!(code, 401);
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer wrong"),
            Some("admin"),
            r#"{"command":"status"}"#,
        )
        .await;
        assert_eq!(code, 401);

        // Invalid role header and malformed JSON return 400.
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer test-secret-token"),
            Some("superuser"),
            r#"{"command":"status"}"#,
        )
        .await;
        assert_eq!(code, 400);
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer test-secret-token"),
            Some("read_only"),
            "{not-json",
        )
        .await;
        assert_eq!(code, 400);

        // ReadOnly token cannot escalate via X-DNSR-Role: admin/operator, and is denied mutations.
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer test-readonly-token"),
            Some("admin"),
            r#"{"command":"status"}"#,
        )
        .await;
        assert_eq!(code, 403);
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer test-operator-token"),
            Some("admin"),
            r#"{"command":"status"}"#,
        )
        .await;
        assert_eq!(code, 403);
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer test-readonly-token"),
            None,
            r#"{"command":"reload"}"#,
        )
        .await;
        assert_eq!(code, 403);
        // Admin token attenuated downward to read_only is also denied mutating commands.
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer test-secret-token"),
            Some("read_only"),
            r#"{"command":"reload"}"#,
        )
        .await;
        assert_eq!(code, 403);
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer test-readonly-token"),
            Some("read_only"),
            r#"{"command":"rollback"}"#,
        )
        .await;
        assert_eq!(code, 403);

        // ReadOnly status and redacted diagnostics succeed with 200.
        let (code, body) = send_http_post(
            http_addr,
            Some("Bearer test-readonly-token"),
            None,
            r#"{"command":"status"}"#,
        )
        .await;
        assert_eq!(code, 200);
        use sonic_rs::{JsonContainerTrait, JsonValueTrait};
        let status_json: sonic_rs::Value = sonic_rs::from_str(&body).unwrap();
        assert_eq!(status_json.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            status_json.get("command").and_then(|v| v.as_str()),
            Some("status")
        );

        let (code, body) = send_http_post(
            http_addr,
            Some("Bearer test-secret-token"),
            Some("read_only"),
            r#"{"command":"diagnostics"}"#,
        )
        .await;
        assert_eq!(code, 200);
        let diag_json: sonic_rs::Value = sonic_rs::from_str(&body).unwrap();
        let events = diag_json
            .get("payload")
            .and_then(|v| v.get("data"))
            .and_then(|v| v.get("recent_events"))
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(!events.is_empty());
        assert!(
            events.iter().all(|e| {
                e.get("untrusted_dns_content").and_then(|v| v.as_bool()) == Some(true)
            })
        );

        // Operator live reload with matching CAS expected_revision advances revision.
        dir.write(
            "example.zone",
            "$ORIGIN example.my.\n\
             $TTL 300\n\
             @ IN SOA ns1.example.my. hm.example.my. 2 3600 900 1209600 300\n\
             @ IN NS ns1.example.my.\n\
             ns1 IN A 192.0.2.1\n\
             www IN A 192.0.2.20\n",
        );
        let reload_body = format!(r#"{{"command":"reload","expected_revision":{initial_rev}}}"#);
        let (code, body) = send_http_post(
            http_addr,
            Some("Bearer test-operator-token"),
            None,
            &reload_body,
        )
        .await;
        assert_eq!(code, 200, "body={body}");
        assert_eq!(runtime.publication_revision(), initial_rev + 1);
        assert_eq!(runtime.content_revision(), initial_content + 1);

        // Admin token (role `admin`) is required for Rollback; operator token gets 403.
        let (code, _) = send_http_post(
            http_addr,
            Some("Bearer test-operator-token"),
            None,
            r#"{"command":"rollback"}"#,
        )
        .await;
        assert_eq!(code, 403);
        let (code, body) = send_http_post(
            http_addr,
            Some("Bearer test-secret-token"),
            None,
            r#"{"command":"rollback"}"#,
        )
        .await;
        assert_eq!(code, 200, "body={body}");
        assert_eq!(runtime.publication_revision(), initial_rev + 2);
        assert_eq!(runtime.content_revision(), initial_content);

        // ReadOnly caller succeeds on both `simulate` and `compare_views` commands.
        let (code, body) = send_http_post(
            http_addr,
            Some("Bearer test-secret-token"),
            Some("read_only"),
            r#"{"command":"simulate","simulate":{"client_ip":"127.0.0.1","qname":"www.example.my.","qtype":"A"}}"#,
        )
        .await;
        assert_eq!(code, 200, "body={body}");
        let sim_json: sonic_rs::Value = sonic_rs::from_str(&body).unwrap();
        assert_eq!(
            sim_json
                .get("payload")
                .and_then(|v| v.get("data"))
                .and_then(|v| v.get("rcode"))
                .and_then(|v| v.as_str()),
            Some("NOERROR")
        );

        let (code, body) = send_http_post(
            http_addr,
            Some("Bearer test-secret-token"),
            Some("read_only"),
            r#"{"command":"compare_views","simulate":{"qname":"www.example.my.","qtype":"A"}}"#,
        )
        .await;
        assert_eq!(code, 200, "body={body}");
        let cmp_json: sonic_rs::Value = sonic_rs::from_str(&body).unwrap();
        let cmp_rows = cmp_json
            .get("payload")
            .and_then(|v| v.get("data"))
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(cmp_rows.len(), 1);

        runtime.set_admin_command_handler(None);
        Arc::try_unwrap(runtime).ok().unwrap().shutdown().await;
    }
}
