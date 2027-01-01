//! Shared administrative command contract, roles, responses, and fail-closed authorization.

use dnsr_observe::MetricsSnapshot;
use serde::{Deserialize, Serialize};

use crate::diagnostics::RedactedDiagnostics;
use crate::error::AdminError;
use crate::inventory::CapabilityInventory;

/// Schema version embedded in every [`AdminResponse`].
pub const ADMIN_SCHEMA_VERSION: u32 = 1;

/// Caller authorization role enforced before executing any [`AdminCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    /// Read-only access (inspection, metrics, capabilities, redacted diagnostics).
    ReadOnly,
    /// Operational control including configuration/zone reloads.
    Operator,
    /// Full administrative authority.
    Admin,
}

impl AdminRole {
    /// Returns the numeric privilege rank (`ReadOnly = 1`, `Operator = 2`, `Admin = 3`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ReadOnly => 1,
            Self::Operator => 2,
            Self::Admin => 3,
        }
    }
}

/// Administrative operations shared identically between CLI and AXP surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminCommand {
    /// Return concise runtime status summary.
    Status,
    /// Return the static [`CapabilityInventory`].
    Capabilities,
    /// Return current readiness label.
    Readiness,
    /// Return fixed-cardinality [`MetricsSnapshot`].
    Metrics,
    /// Return [`RedactedDiagnostics`] including bounded operational events.
    Diagnostics,
    /// Trigger atomic configuration or zone reload (mutating operation).
    Reload,
    /// Restore the previously active configuration and zone generation (mutating operation).
    Rollback,
    /// Deterministically simulate a DNS query purely in memory (non-mutating).
    Simulate,
    /// Compare how every configured view resolves a query side-by-side (non-mutating).
    CompareViews,
}

impl AdminCommand {
    /// Returns `true` when this command can mutate runtime state.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        matches!(self, Self::Reload | Self::Rollback)
    }

    /// Returns the minimum [`AdminRole`] required to execute this command.
    #[must_use]
    pub const fn minimum_role(self) -> AdminRole {
        match self {
            Self::Status
            | Self::Capabilities
            | Self::Readiness
            | Self::Metrics
            | Self::Diagnostics
            | Self::Simulate
            | Self::CompareViews => AdminRole::ReadOnly,
            Self::Reload => AdminRole::Operator,
            Self::Rollback => AdminRole::Admin,
        }
    }

    /// Returns the canonical lowercase command name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Capabilities => "capabilities",
            Self::Readiness => "readiness",
            Self::Metrics => "metrics",
            Self::Diagnostics => "diagnostics",
            Self::Reload => "reload",
            Self::Rollback => "rollback",
            Self::Simulate => "simulate",
            Self::CompareViews => "compare_views",
        }
    }
}

/// Serializable summary of one deterministic query simulation returned over AXP.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AdminSimulationSummary {
    /// Matched DNS view name, if any.
    pub matched_view: Option<String>,
    /// Matched client profile name, if any.
    pub matched_profile: Option<String>,
    /// Ordered policy sets applied to the matched view.
    pub applied_policy_sets: Vec<String>,
    /// Most specific authoritative zone covering the query name, if any.
    pub selected_zone: Option<String>,
    /// Resolution mode (`authoritative`, `forward`, `policy_block`, `refused`, etc.).
    pub resolution_mode: String,
    /// Resulting DNS response code (or `FORWARD`).
    pub rcode: String,
    /// Formatted answer summaries.
    pub answers: Vec<String>,
    /// Minimum answer TTL in seconds, if any.
    pub min_ttl: Option<u32>,
    /// Effective cache partition key, if forwarding.
    pub cache_partition: Option<String>,
    /// Effective upstream resolver group, if forwarding.
    pub resolver_group: Option<String>,
    /// Evaluated config deployment revision.
    pub config_revision: u64,
    /// Evaluated publication revision.
    pub publication_revision: u64,
    /// Ordered deterministic decision trace steps.
    pub trace: Vec<String>,
}

/// Comparison mode for [`AdminCommand::CompareViews`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminCompareMode {
    /// Evaluates every view independently as a namespace comparison.
    #[default]
    Namespaces,
    /// Evaluates every view against the supplied request context, flagging selected/shadowed.
    Effective,
}

/// Serializable row returned by [`AdminCommand::CompareViews`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AdminViewComparisonRow {
    /// View name evaluated.
    pub view_name: String,
    /// Whether this view's selector matches the request context.
    pub eligible: bool,
    /// Whether this view is the selected winner.
    pub selected: bool,
    /// Whether this view was eligible but shadowed by an earlier view.
    pub shadowed: bool,
    /// Human-readable reason explaining selection, shadowing, or mismatch.
    pub match_reason: String,
    /// Most specific authoritative zone covering the query name, if any.
    pub matched_zone: Option<String>,
    /// Resolution mode taken by this view.
    pub resolution_mode: String,
    /// Resulting DNS response code (or `FORWARD`).
    pub rcode: String,
    /// Formatted answer summaries.
    pub answers: Vec<String>,
    /// Ordered policy sets configured on this view.
    pub applied_policy_sets: Vec<String>,
    /// Effective upstream resolver group when forwarding, if any.
    pub resolver_group: Option<String>,
    /// Effective cache partition key when forwarding, if any.
    pub cache_partition: Option<String>,
}

/// Caller request submitted to [`AdminHandler`] / [`AuthorizedDispatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminRequest {
    /// Requested administrative operation.
    pub command: AdminCommand,
    /// Authorization role associated with the caller.
    pub caller_role: AdminRole,
    /// When `true`, validates and previews mutating actions without applying state changes.
    pub dry_run: bool,
}

impl AdminRequest {
    /// Creates a new `AdminRequest`.
    #[must_use]
    pub const fn new(command: AdminCommand, caller_role: AdminRole, dry_run: bool) -> Self {
        Self {
            command,
            caller_role,
            dry_run,
        }
    }
}

/// Structured payload returned inside an [`AdminResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum AdminPayload {
    /// Concise runtime status description.
    Status(&'static str),
    /// Static capability catalog.
    Capabilities(CapabilityInventory),
    /// Readiness state label.
    Readiness(&'static str),
    /// Metrics snapshot.
    Metrics(MetricsSnapshot),
    /// Redacted diagnostics snapshot.
    Diagnostics(RedactedDiagnostics),
    /// Reload outcome metadata.
    Reload {
        /// `true` when changes were applied (`false` on `dry_run`).
        applied: bool,
        /// Human-readable outcome summary.
        message: String,
    },
    /// Rollback outcome metadata.
    Rollback {
        /// Active monotonic publication revision after rollback (or current on `dry_run`).
        revision: u64,
        /// Restored content revision after rollback (or current on `dry_run`).
        content_revision: u64,
    },
    /// Deterministic single-query simulation summary.
    Simulate(AdminSimulationSummary),
    /// Side-by-side multi-view comparison rows.
    CompareViews(Vec<AdminViewComparisonRow>),
}

/// Versioned envelope returned for every completed administrative request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminResponse {
    /// JSON contract schema version (`1`).
    pub schema_version: u32,
    /// Canonical executed command name.
    pub command: &'static str,
    /// Echoes whether the request executed in dry-run mode.
    pub dry_run: bool,
    /// `true` when execution succeeded.
    pub ok: bool,
    /// Structured operation payload.
    pub payload: AdminPayload,
}

impl AdminResponse {
    /// Wraps `payload` in a successful versioned `AdminResponse`.
    #[must_use]
    pub const fn ok(command: AdminCommand, dry_run: bool, payload: AdminPayload) -> Self {
        Self {
            schema_version: ADMIN_SCHEMA_VERSION,
            command: command.as_str(),
            dry_run,
            ok: true,
            payload,
        }
    }
}

/// Shared execution trait implemented behind both CLI and AXP administrative surfaces.
pub trait AdminHandler: Send + Sync {
    /// Executes an already-authorized administrative request.
    fn execute(&self, request: &AdminRequest) -> Result<AdminResponse, AdminError>;
}

/// Fail-closed authorization wrapper enforcing [`AdminRole`] before calling `H`.
#[derive(Debug, Clone)]
pub struct AuthorizedDispatcher<H> {
    handler: H,
}

impl<H: AdminHandler> AuthorizedDispatcher<H> {
    /// Wraps `handler` with mandatory role checks.
    #[must_use]
    pub const fn new(handler: H) -> Self {
        Self { handler }
    }

    /// Returns a reference to the wrapped handler.
    #[must_use]
    pub const fn inner(&self) -> &H {
        &self.handler
    }

    /// Checks `request.caller_role` against [`AdminCommand::minimum_role`] before delegating to
    /// the inner [`AdminHandler`].
    ///
    /// Returns [`AdminError::ReadOnlyViolation`] when a [`AdminRole::ReadOnly`] caller attempts a
    /// mutating command, and [`AdminError::Unauthorized`] when an [`AdminRole::Operator`] attempts
    /// an [`AdminRole::Admin`]-only command such as `Rollback`.
    pub fn dispatch(&self, request: &AdminRequest) -> Result<AdminResponse, AdminError> {
        let required = request.command.minimum_role();
        if request.caller_role.rank() < required.rank() {
            if request.caller_role == AdminRole::ReadOnly && request.command.is_mutating() {
                return Err(AdminError::ReadOnlyViolation(request.command.as_str()));
            }
            return Err(AdminError::Unauthorized(request.command.as_str()));
        }
        self.handler.execute(request)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use dnsr_observe::{BoundedEventQueue, MetricsRegistry};

    use super::*;

    struct TestHandler {
        calls: Arc<AtomicUsize>,
    }

    impl AdminHandler for TestHandler {
        fn execute(&self, request: &AdminRequest) -> Result<AdminResponse, AdminError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let payload = match request.command {
                AdminCommand::Status => AdminPayload::Status("running"),
                AdminCommand::Capabilities => {
                    AdminPayload::Capabilities(CapabilityInventory::default_dns_inventory())
                }
                AdminCommand::Readiness => AdminPayload::Readiness("ready"),
                AdminCommand::Metrics => AdminPayload::Metrics(MetricsRegistry::new().snapshot()),
                AdminCommand::Diagnostics => {
                    let reg = MetricsRegistry::new();
                    let q = BoundedEventQueue::new(4);
                    AdminPayload::Diagnostics(RedactedDiagnostics::from_sources("ready", &reg, &q))
                }
                AdminCommand::Reload => AdminPayload::Reload {
                    applied: !request.dry_run,
                    message: if request.dry_run {
                        String::from("reload validated (dry-run)")
                    } else {
                        String::from("reload applied")
                    },
                },
                AdminCommand::Rollback => AdminPayload::Rollback {
                    revision: if request.dry_run { 1 } else { 2 },
                    content_revision: 1,
                },
                AdminCommand::Simulate => AdminPayload::Simulate(AdminSimulationSummary {
                    matched_view: Some(String::from("default")),
                    matched_profile: None,
                    applied_policy_sets: Vec::new(),
                    selected_zone: None,
                    resolution_mode: String::from("authoritative"),
                    rcode: String::from("NOERROR"),
                    answers: Vec::new(),
                    min_ttl: None,
                    cache_partition: None,
                    resolver_group: None,
                    config_revision: 1,
                    publication_revision: 1,
                    trace: Vec::new(),
                }),
                AdminCommand::CompareViews => AdminPayload::CompareViews(Vec::new()),
            };
            Ok(AdminResponse::ok(request.command, request.dry_run, payload))
        }
    }

    #[test]
    fn enforces_read_only_deny_before_handler_and_allows_authorized_roles() {
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = AuthorizedDispatcher::new(TestHandler {
            calls: Arc::clone(&calls),
        });

        // Counterfactual: ReadOnly cannot execute Reload or Rollback, and inner handler is NEVER invoked.
        let denied = dispatcher.dispatch(&AdminRequest::new(
            AdminCommand::Reload,
            AdminRole::ReadOnly,
            false,
        ));
        assert_eq!(denied, Err(AdminError::ReadOnlyViolation("reload")));
        let denied_rb = dispatcher.dispatch(&AdminRequest::new(
            AdminCommand::Rollback,
            AdminRole::ReadOnly,
            false,
        ));
        assert_eq!(denied_rb, Err(AdminError::ReadOnlyViolation("rollback")));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // ReadOnly CAN execute every non-mutating command.
        for cmd in [
            AdminCommand::Status,
            AdminCommand::Capabilities,
            AdminCommand::Readiness,
            AdminCommand::Metrics,
            AdminCommand::Diagnostics,
            AdminCommand::Simulate,
            AdminCommand::CompareViews,
        ] {
            let resp = dispatcher
                .dispatch(&AdminRequest::new(cmd, AdminRole::ReadOnly, false))
                .unwrap();
            assert_eq!(resp.schema_version, 1);
            assert!(resp.ok);
            use sonic_rs::JsonValueTrait;
            let json = sonic_rs::to_value(&resp).unwrap();
            assert_eq!(json.get("schema_version").and_then(|v| v.as_u64()), Some(1));
            assert_eq!(
                json.get("command").and_then(|v| v.as_str()),
                Some(cmd.as_str())
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 7);

        // Operator dry-run and Admin apply both succeed.
        let dry = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Reload,
                AdminRole::Operator,
                true,
            ))
            .unwrap();
        assert_eq!(
            dry.payload,
            AdminPayload::Reload {
                applied: false,
                message: String::from("reload validated (dry-run)")
            }
        );

        let applied = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Reload,
                AdminRole::Admin,
                false,
            ))
            .unwrap();
        assert_eq!(
            applied.payload,
            AdminPayload::Reload {
                applied: true,
                message: String::from("reload applied")
            }
        );
        // Operator is denied Admin-only Rollback; Admin succeeds.
        assert_eq!(
            dispatcher.dispatch(&AdminRequest::new(
                AdminCommand::Rollback,
                AdminRole::Operator,
                false,
            )),
            Err(AdminError::Unauthorized("rollback"))
        );
        let rolled = dispatcher
            .dispatch(&AdminRequest::new(
                AdminCommand::Rollback,
                AdminRole::Admin,
                false,
            ))
            .unwrap();
        assert_eq!(
            rolled.payload,
            AdminPayload::Rollback {
                revision: 2,
                content_revision: 1
            }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 10);
    }
}
