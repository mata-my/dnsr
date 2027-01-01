//! Shared administrative control contracts (`L9`) for **dnsr** CLI and AXP integrations.
//!
//! Enforces role-based authorization before invoking any mutating handler, publishes a static
//! capability inventory, and builds redacted diagnostics snapshots without requiring any
//! management-plane runtime for DNS query serving.

pub mod contract;
pub mod diagnostics;
pub mod error;
pub mod inventory;

pub use contract::{
    ADMIN_SCHEMA_VERSION, AdminCommand, AdminCompareMode, AdminHandler, AdminPayload, AdminRequest,
    AdminResponse, AdminRole, AdminSimulationSummary, AdminViewComparisonRow, AuthorizedDispatcher,
};
pub use diagnostics::{RedactedDiagnostics, RedactedEvent, redact_sensitive_text};
pub use error::AdminError;
pub use inventory::{CapabilityEntry, CapabilityInventory};
