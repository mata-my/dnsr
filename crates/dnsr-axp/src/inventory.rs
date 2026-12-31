//! Static capability inventory published identically by CLI and AXP control interfaces.

use serde::Serialize;

/// Schema version shared by administrative JSON payloads.
pub const INVENTORY_SCHEMA_VERSION: u32 = 1;

/// Metadata describing one administrative capability domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityEntry {
    /// Stable dotted capability identifier (for example `dns.server`).
    pub id: &'static str,
    /// Logical subsystem domain.
    pub domain: &'static str,
    /// `true` when this capability can alter runtime state.
    pub mutating: bool,
    /// `true` when read-only inspection is supported safely.
    pub read_only_safe: bool,
    /// Concise human-readable description.
    pub description: &'static str,
}

/// Versioned list of administrative capabilities exposed by **dnsr**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityInventory {
    /// JSON contract schema version.
    pub schema_version: u32,
    /// Ordered capability catalog.
    pub capabilities: Vec<CapabilityEntry>,
}

impl CapabilityInventory {
    /// Builds the standard **dnsr** administrative capability inventory.
    #[must_use]
    pub fn default_dns_inventory() -> Self {
        Self {
            schema_version: INVENTORY_SCHEMA_VERSION,
            capabilities: vec![
                CapabilityEntry {
                    id: "dns.server",
                    domain: "server",
                    mutating: false,
                    read_only_safe: true,
                    description: "Inspect server status and listener readiness",
                },
                CapabilityEntry {
                    id: "dns.config",
                    domain: "config",
                    mutating: true,
                    read_only_safe: true,
                    description: "Validate and atomically reload runtime configuration",
                },
                CapabilityEntry {
                    id: "dns.zone",
                    domain: "zone",
                    mutating: true,
                    read_only_safe: true,
                    description: "Check, inspect, format, diff, and reload authoritative zones",
                },
                CapabilityEntry {
                    id: "dns.transfer",
                    domain: "transfer",
                    mutating: true,
                    read_only_safe: true,
                    description: "Monitor and manage AXFR, IXFR, NOTIFY, and TSIG zone transfers",
                },
                CapabilityEntry {
                    id: "dns.resolver",
                    domain: "resolver",
                    mutating: false,
                    read_only_safe: true,
                    description: "Execute embedded stub/forwarding resolution with traces",
                },
                CapabilityEntry {
                    id: "dns.cache",
                    domain: "cache",
                    mutating: true,
                    read_only_safe: true,
                    description: "Inspect positive, negative, and failure cache statistics or clear",
                },
                CapabilityEntry {
                    id: "dns.policy",
                    domain: "policy",
                    mutating: true,
                    read_only_safe: true,
                    description: "Check RPZ rules, explain decisions, and swap policy snapshots",
                },
                CapabilityEntry {
                    id: "dns.dnssec",
                    domain: "dnssec",
                    mutating: false,
                    read_only_safe: true,
                    description: "Verify DNSSEC trust anchors and signature validation outcomes",
                },
                CapabilityEntry {
                    id: "dns.proxy",
                    domain: "proxy",
                    mutating: true,
                    read_only_safe: true,
                    description: "Inspect proxy pool health, latencies, and drain backends",
                },
                CapabilityEntry {
                    id: "dns.metrics",
                    domain: "observe",
                    mutating: false,
                    read_only_safe: true,
                    description: "Export fixed-cardinality lock-free query metrics",
                },
                CapabilityEntry {
                    id: "dns.diagnostics",
                    domain: "observe",
                    mutating: false,
                    read_only_safe: true,
                    description: "Export redacted operational events and readiness diagnostics",
                },
            ],
        }
    }
}
