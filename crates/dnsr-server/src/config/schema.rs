//! TOML and resolved configuration schema definitions and serialization.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use dnsr_authoritative::IpNet;
use dnsr_net::{
    DEFAULT_RRL_BURST, DEFAULT_RRL_IPV4_PREFIX, DEFAULT_RRL_IPV6_PREFIX, DEFAULT_RRL_MAX_BUCKETS,
    DEFAULT_RRL_RPS, DEFAULT_RRL_SLIP, RrlConfig,
};
use dnsr_policy::{ClientCidr, RebindingConfig};
use dnsr_proto::{Name, RecordClass, RecordType};
use dnsr_service::{
    ClientRedaction, DEFAULT_DNS64_PREFIX, DecisionLogConfig, DecisionLogMode, Dns64Config,
    EcsConfig, UnmatchedClientPolicy,
};
use serde::{Deserialize, Serialize};

use crate::error::ServerError;

/// Current supported server configuration schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted server configuration file size in bytes (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;

pub(super) const fn default_max_in_flight() -> usize {
    1024
}

pub(super) const fn default_max_tcp_connections() -> usize {
    256
}

pub(super) const fn default_udp_workers() -> usize {
    1
}

/// Maximum allowed UDP receive workers per configured listener address.
pub const MAX_UDP_WORKERS: usize = 64;

/// Maximum allowed Tokio runtime worker threads configured via `listeners.worker_threads`.
pub const MAX_WORKER_THREADS: usize = 256;

pub(super) const fn default_tcp_idle_timeout_ms() -> u64 {
    10_000
}

pub(super) const fn default_tcp_read_timeout_ms() -> u64 {
    5_000
}

pub(super) const fn default_event_queue_capacity() -> usize {
    1024
}

pub(super) const fn default_decision_sample_rate() -> u32 {
    100
}

/// Serde representation of [`DecisionLogMode`] in TOML configuration.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TomlDecisionLogMode {
    /// Disable decision recording and counters.
    Disabled,
    /// Increment lock-free counters without buffering entries.
    CountersOnly,
    /// Buffer blocked/policy-enforced decisions only.
    BlockedOnly,
    /// Buffer one in every `decision_sample_rate` decisions.
    Sampled,
    /// Buffer every decision up to capacity.
    Full,
}

/// Serde representation of [`ClientRedaction`] in TOML configuration.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TomlClientRedaction {
    /// Retain raw client IP addresses.
    None,
    /// Truncate IPv4 to `/24` and IPv6 to `/48` (default).
    #[default]
    SubnetPrefix,
    /// Replace client IP addresses with `"[redacted]"`.
    Omitted,
}

pub(super) const fn default_forwarding_timeout_ms() -> u64 {
    2_000
}

pub(super) const fn default_true() -> bool {
    true
}

pub(super) const fn default_serve_stale_max_secs() -> u32 {
    3_600
}

pub(super) const fn default_cache_max_entries() -> usize {
    10_000
}

/// Explicit authoritative ownership class determining reload and persistence semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZoneOwnership {
    /// Static master-file zone re-read from disk on config reload.
    StaticPrimary,
    /// Dynamic primary zone governed by `update_acls`; live RFC 2136 mutations are durable and
    /// preserved across unrelated reloads unless the seed file advances its SOA serial.
    DynamicPrimary,
    /// Replicated secondary zone fetched from upstream primaries via `AXFR` + `NOTIFY`.
    Secondary,
}

/// Policy governing SOA serial validation during config/zone reloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadSerialPolicy {
    /// Accept any valid zone document regardless of SOA serial ordering.
    #[default]
    AcceptDocument,
    /// Reject modified zones whose SOA serial is not strictly greater per RFC 1982.
    MonotonicEnforce,
}

/// Policy governing SOA serial numbers when rolling back to a previous snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackSerialPolicy {
    /// Preserve the restored snapshot's original SOA serial number.
    #[default]
    Preserve,
    /// Auto-bump any zone whose restored SOA serial is not strictly greater than the currently
    /// active serial (per RFC 1982).
    AutoBump,
}

/// Legacy combined SOA serial policy kept for backward-compatible TOML configs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SerialPolicy {
    /// Accept any valid zone document regardless of SOA serial ordering.
    #[default]
    AcceptDocument,
    /// Reject modified zones whose SOA serial is not strictly greater per RFC 1982.
    MonotonicEnforce,
    /// On rollback, auto-bump any zone whose restored SOA serial is not strictly greater
    /// than the currently active serial (per RFC 1982).
    AutoBumpOnRollback,
}

/// Raw versioned TOML configuration schema for `dnsrd`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerFileConfig {
    /// Configuration schema version (must equal [`CONFIG_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Network listener bindings and concurrency limits.
    pub listeners: ListenersConfig,
    /// Ordered list of isolated DNS views.
    #[serde(default)]
    pub views: Vec<ViewConfig>,
    /// Reusable shared zone sets compiled once and shared across referencing views via `Arc`.
    #[serde(default)]
    pub zone_sets: BTreeMap<String, Vec<ZoneEntry>>,
    /// Reusable composable policy sets referenced in order by views.
    #[serde(default)]
    pub policy_sets: BTreeMap<String, PolicySetConfig>,
    /// Optional observability configuration (disabled by default).
    #[serde(default)]
    pub observability: ObservabilityConfig,
    /// Optional upstream forwarding resolver configuration for non-authoritative queries.
    #[serde(default)]
    pub forwarding: Option<ForwardingConfig>,
    /// Ordered CIDR-scoped protective policy profiles.
    #[serde(default)]
    pub profiles: Vec<ProfileConfig>,
    /// Explicit client admission rules (`[access_control]`).
    #[serde(default)]
    pub access_control: AccessControlConfig,
    /// Optional path where the runtime atomically persists the last-known-good config snapshot.
    #[serde(default)]
    pub lkg_state_path: Option<PathBuf>,
    /// Optional directory where accepted RFC 2136 dynamic primary zone state is persisted durably.
    #[serde(default)]
    pub dynamic_state_dir: Option<PathBuf>,
    /// Legacy combined SOA serial policy (derives defaults when explicit policies are omitted).
    #[serde(default)]
    pub serial_policy: SerialPolicy,
    /// Optional explicit SOA serial policy applied during reloads (overrides `serial_policy`).
    #[serde(default)]
    pub reload_serial_policy: Option<ReloadSerialPolicy>,
    /// Optional explicit SOA serial policy applied during rollbacks (overrides `serial_policy`).
    #[serde(default)]
    pub rollback_serial_policy: Option<RollbackSerialPolicy>,
    /// Optional transport and response security controls (`[security]`).
    #[serde(default)]
    pub security: SecurityConfig,
    /// Optional server identity controls (`[identity]`, hardened/refused by default).
    #[serde(default)]
    pub identity: IdentityConfig,
    /// Optional secondary zones replicated automatically via `AXFR` + `NOTIFY` + SOA timers.
    #[serde(default)]
    pub secondary_zones: Vec<SecondaryZoneConfig>,
    /// Optional RFC 2136 dynamic update ACL rules authenticated via TSIG.
    #[serde(default)]
    pub update_acls: Vec<UpdateAclConfig>,
    /// Shared TSIG keys used to cryptographically verify `match_tsig_keys` view selectors.
    #[serde(default)]
    pub tsig_keys: Vec<TsigKeyConfig>,
    /// Optional RFC 6147 DNS64 synthesis configuration (`[dns64]`).
    #[serde(default)]
    pub dns64: Option<TomlDns64Config>,
}

fn default_tsig_algorithm() -> String {
    String::from("hmac-sha256")
}

/// Shared TSIG key entry (`[[tsig_keys]]`) used to verify `match_tsig_keys` view selectors.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TsigKeyConfig {
    /// TSIG key owner name.
    pub name: String,
    /// TSIG HMAC algorithm (`hmac-sha256`, `hmac-sha384`, or `hmac-sha512`).
    #[serde(default = "default_tsig_algorithm")]
    pub algorithm: String,
    /// Base64-encoded shared secret (redacted in `Debug`).
    pub secret_b64: String,
}

impl std::fmt::Debug for TsigKeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsigKeyConfig")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("secret_b64", &"[redacted]")
            .finish()
    }
}

/// Validated shared TSIG key entry with parsed DNS key name and normalized algorithm.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedTsigKeyConfig {
    /// Parsed TSIG key owner name.
    pub name: Name,
    /// Normalized HMAC algorithm (`hmac-sha256`, `hmac-sha384`, or `hmac-sha512`).
    pub algorithm: String,
    /// Base64-encoded shared secret (redacted in `Debug`).
    pub secret_b64: String,
}

impl std::fmt::Debug for ResolvedTsigKeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedTsigKeyConfig")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("secret_b64", &"[redacted]")
            .finish()
    }
}

/// Optional TOML configuration for RFC 6147 DNS64 `AAAA` synthesis (`[dns64]`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TomlDns64Config {
    /// Enables DNS64 synthesis when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// `/96` IPv6 synthesis prefix (defaults to `64:ff9b::`).
    #[serde(default = "default_dns64_prefix")]
    pub prefix: String,
    /// Optional client CIDR allowlist; empty enables DNS64 for all clients.
    #[serde(default)]
    pub clients: Vec<String>,
    /// Domain suffixes excluded from DNS64 synthesis.
    #[serde(default)]
    pub exclude_suffixes: Vec<String>,
    /// IPv4 CIDRs excluded from being synthesized into `AAAA` records.
    #[serde(default)]
    pub exclude_mapped: Vec<String>,
}

pub(super) fn default_dns64_prefix() -> String {
    DEFAULT_DNS64_PREFIX.to_string()
}

/// Declarative RFC 2136 dynamic update ACL rule (`[[update_acls]]`).
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpdateAclConfig {
    /// Authoritative zone origin apex governed by this rule.
    pub zone: String,
    /// Optional target view name (defaults to the default view).
    #[serde(default)]
    pub view: Option<String>,
    /// RFC 8945 TSIG key name required for matching updates.
    pub key_name: String,
    /// TSIG algorithm (`"hmac-sha256"`, `"hmac-sha384"`, or `"hmac-sha512"`).
    pub tsig_algorithm: String,
    /// Optional base64-encoded TSIG shared secret (redacted in `Debug`, stripped from LKG bundles).
    #[serde(default)]
    pub tsig_secret_b64: Option<String>,
    /// Owner scope (`"zonesub"`, `"exact"`, or `"subdomain"`).
    pub scope: String,
    /// Target owner name required when `scope` is `"exact"` or `"subdomain"`.
    #[serde(default)]
    pub owner: Option<String>,
    /// Permitted record type mnemonics; empty allows `ANY`.
    #[serde(default)]
    pub allowed_types: Vec<String>,
}

impl std::fmt::Debug for UpdateAclConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateAclConfig")
            .field("zone", &self.zone)
            .field("view", &self.view)
            .field("key_name", &self.key_name)
            .field("tsig_algorithm", &self.tsig_algorithm)
            .field(
                "tsig_secret_b64",
                &self.tsig_secret_b64.as_ref().map(|_| "[redacted]"),
            )
            .field("scope", &self.scope)
            .field("owner", &self.owner)
            .field("allowed_types", &self.allowed_types)
            .finish()
    }
}

/// Validated RFC 2136 dynamic update ACL entry.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedUpdateAclConfig {
    /// Parsed authoritative zone apex.
    pub zone: Name,
    /// Optional target view name.
    pub view: Option<String>,
    /// Parsed TSIG key name.
    pub key_name: Name,
    /// Normalized TSIG algorithm identifier.
    pub tsig_algorithm: String,
    /// Optional base64-encoded TSIG shared secret (redacted in `Debug`).
    pub tsig_secret_b64: Option<String>,
    /// Parsed owner scope constraint.
    pub scope: dnsr_authoritative::UpdateOwnerScope,
    /// Parsed allowed record types (empty = `ANY`).
    pub allowed_types: Vec<RecordType>,
}

impl std::fmt::Debug for ResolvedUpdateAclConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedUpdateAclConfig")
            .field("zone", &self.zone)
            .field("view", &self.view)
            .field("key_name", &self.key_name)
            .field("tsig_algorithm", &self.tsig_algorithm)
            .field(
                "tsig_secret_b64",
                &self.tsig_secret_b64.as_ref().map(|_| "[redacted]"),
            )
            .field("scope", &self.scope)
            .field("allowed_types", &self.allowed_types)
            .finish()
    }
}

/// Declarative secondary zone replication entry (`[[secondary_zones]]`).
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecondaryZoneConfig {
    /// Authoritative zone origin apex (for example, `"sync.example."`).
    pub origin: String,
    /// Ordered list of authorized primary server addresses for `NOTIFY` and `AXFR`.
    pub primaries: Vec<SocketAddr>,
    /// Optional target view name (defaults to the default view or first view).
    #[serde(default)]
    pub view: Option<String>,
    /// Optional RFC 8945 TSIG key name shared with the primary.
    #[serde(default)]
    pub tsig_key_name: Option<String>,
    /// Optional TSIG algorithm (`"hmac-sha256"`, `"hmac-sha384"`, or `"hmac-sha512"`).
    #[serde(default)]
    pub tsig_algorithm: Option<String>,
    /// Optional base64-encoded TSIG shared secret (redacted in `Debug`, stripped from LKG bundles).
    #[serde(default)]
    pub tsig_secret_b64: Option<String>,
    /// Directory storing atomically persisted secondary zone files for restart resume.
    pub storage_dir: PathBuf,
    /// Optional refresh interval override in seconds (overrides SOA `refresh` timer).
    #[serde(default)]
    pub refresh_override_secs: Option<u32>,
}

impl std::fmt::Debug for SecondaryZoneConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecondaryZoneConfig")
            .field("origin", &self.origin)
            .field("primaries", &self.primaries)
            .field("view", &self.view)
            .field("tsig_key_name", &self.tsig_key_name)
            .field("tsig_algorithm", &self.tsig_algorithm)
            .field(
                "tsig_secret_b64",
                &self.tsig_secret_b64.as_ref().map(|_| "[redacted]"),
            )
            .field("storage_dir", &self.storage_dir)
            .field("refresh_override_secs", &self.refresh_override_secs)
            .finish()
    }
}

/// Validated secondary zone replication entry with resolved paths and parsed origin [`Name`].
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedSecondaryZoneConfig {
    /// Parsed authoritative zone origin apex.
    pub origin: Name,
    /// Ordered authorized primary server addresses.
    pub primaries: Vec<SocketAddr>,
    /// Optional target view name.
    pub view: Option<String>,
    /// Optional parsed TSIG key name.
    pub tsig_key_name: Option<Name>,
    /// Optional normalized TSIG algorithm identifier.
    pub tsig_algorithm: Option<String>,
    /// Optional base64-encoded TSIG shared secret (redacted in `Debug`).
    pub tsig_secret_b64: Option<String>,
    /// Resolved absolute/anchored directory storing persisted secondary zone files.
    pub storage_dir: PathBuf,
    /// Optional refresh interval override in seconds.
    pub refresh_override_secs: Option<u32>,
}

impl std::fmt::Debug for ResolvedSecondaryZoneConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSecondaryZoneConfig")
            .field("origin", &self.origin)
            .field("primaries", &self.primaries)
            .field("view", &self.view)
            .field("tsig_key_name", &self.tsig_key_name)
            .field("tsig_algorithm", &self.tsig_algorithm)
            .field(
                "tsig_secret_b64",
                &self.tsig_secret_b64.as_ref().map(|_| "[redacted]"),
            )
            .field("storage_dir", &self.storage_dir)
            .field("refresh_override_secs", &self.refresh_override_secs)
            .finish()
    }
}

/// Optional TOML server identity settings (`[identity]`).
///
/// Leaving fields unset refuses CHAOS identity queries and omits `NSID` responses.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// Optional RFC 5001 Name Server Identifier echoed only when clients request option code `3`.
    #[serde(default)]
    pub nsid: Option<String>,
    /// Optional `CH TXT` response for `version.bind.` and `version.server.` (`None` -> `REFUSED`).
    #[serde(default)]
    pub chaos_version: Option<String>,
    /// Optional `CH TXT` response for `hostname.bind.` and `id.server.` (`None` -> `REFUSED`).
    #[serde(default)]
    pub chaos_hostname: Option<String>,
}

/// Optional TOML security controls (`[security]`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Per-subnet UDP Response Rate Limiting configuration (`[security.rrl]`).
    #[serde(default)]
    pub rrl: TomlRrlConfig,
    /// RFC 7873 EDNS Cookie configuration (`[security.cookies]`).
    #[serde(default)]
    pub cookies: TomlCookieConfig,
    /// Response-phase DNS rebinding protection (`[security.rebinding]`).
    #[serde(default)]
    pub rebinding: TomlRebindingConfig,
    /// Privacy-first selective RFC 7871 EDNS Client Subnet (`[security.ecs]`).
    #[serde(default)]
    pub ecs: TomlEcsConfig,
}

/// Serde representation of selective RFC 7871 EDNS Client Subnet under `[security.ecs]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TomlEcsConfig {
    /// Enables selective ECS emission when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// IPv4 prefix length emitted to upstreams (`0..=32`, default `24`).
    #[serde(default = "default_ecs_v4_prefix")]
    pub ipv4_prefix: u8,
    /// IPv6 prefix length emitted to upstreams (`0..=128`, default `56`).
    #[serde(default = "default_ecs_v6_prefix")]
    pub ipv6_prefix: u8,
    /// Domain suffixes permitted to carry masked ECS.
    #[serde(default)]
    pub allow_domains: Vec<String>,
    /// Client CIDRs permitted to emit masked ECS.
    #[serde(default)]
    pub allow_clients: Vec<String>,
}

pub(super) const fn default_ecs_v4_prefix() -> u8 {
    24
}

pub(super) const fn default_ecs_v6_prefix() -> u8 {
    56
}

impl Default for TomlEcsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv4_prefix: 24,
            ipv6_prefix: 56,
            allow_domains: Vec::new(),
            allow_clients: Vec::new(),
        }
    }
}

/// Serde representation of [`RrlConfig`] under `[security.rrl]`.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TomlRrlConfig {
    /// Enables response rate limiting when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Sustained responses per second per subnet.
    #[serde(default = "default_rrl_rps")]
    pub responses_per_second: u32,
    /// Maximum burst tokens per subnet.
    #[serde(default = "default_rrl_burst")]
    pub burst: u32,
    /// IPv4 aggregation prefix length (`0..=32`).
    #[serde(default = "default_rrl_v4_prefix")]
    pub ipv4_prefix: u8,
    /// IPv6 aggregation prefix length (`0..=128`).
    #[serde(default = "default_rrl_v6_prefix")]
    pub ipv6_prefix: u8,
    /// Every Nth limited response emits `TC=1` (`0` drops all limited responses).
    #[serde(default = "default_rrl_slip")]
    pub slip: u32,
    /// Maximum simultaneously tracked subnet buckets.
    #[serde(default = "default_rrl_max_buckets")]
    pub max_buckets: usize,
}

pub(super) const fn default_rrl_rps() -> u32 {
    DEFAULT_RRL_RPS
}

pub(super) const fn default_rrl_burst() -> u32 {
    DEFAULT_RRL_BURST
}

pub(super) const fn default_rrl_v4_prefix() -> u8 {
    DEFAULT_RRL_IPV4_PREFIX
}

pub(super) const fn default_rrl_v6_prefix() -> u8 {
    DEFAULT_RRL_IPV6_PREFIX
}

pub(super) const fn default_rrl_slip() -> u32 {
    DEFAULT_RRL_SLIP
}

pub(super) const fn default_rrl_max_buckets() -> usize {
    DEFAULT_RRL_MAX_BUCKETS
}

impl Default for TomlRrlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            responses_per_second: DEFAULT_RRL_RPS,
            burst: DEFAULT_RRL_BURST,
            ipv4_prefix: DEFAULT_RRL_IPV4_PREFIX,
            ipv6_prefix: DEFAULT_RRL_IPV6_PREFIX,
            slip: DEFAULT_RRL_SLIP,
            max_buckets: DEFAULT_RRL_MAX_BUCKETS,
        }
    }
}

impl TomlRrlConfig {
    /// Converts this TOML representation into a runtime [`RrlConfig`].
    #[must_use]
    pub const fn to_net_config(self) -> RrlConfig {
        RrlConfig {
            enabled: self.enabled,
            responses_per_second: self.responses_per_second,
            burst: self.burst,
            ipv4_prefix: self.ipv4_prefix,
            ipv6_prefix: self.ipv6_prefix,
            slip: self.slip,
            max_buckets: self.max_buckets,
        }
    }
}

/// Serde representation of RFC 7873 EDNS Cookie support under `[security.cookies]`.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct TomlCookieConfig {
    /// Enables RFC 7873 EDNS Cookie echoing when `true`.
    #[serde(default)]
    pub enabled: bool,
}

/// Serde representation of response-phase DNS rebinding protection under `[security.rebinding]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct TomlRebindingConfig {
    /// Enables DNS rebinding protection on external forwarded answers when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Domain suffixes exempt from rebinding blocking.
    #[serde(default)]
    pub allow_domains: Vec<String>,
    /// Specific destination IP CIDRs exempt from rebinding blocking.
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
}

/// Validated security controls attached to [`ResolvedConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedSecurityConfig {
    /// Per-subnet UDP RRL configuration (`RestartRequired`).
    pub rrl: TomlRrlConfig,
    /// RFC 7873 EDNS Cookie configuration (`RestartRequired`).
    pub cookies: TomlCookieConfig,
    /// Response-phase DNS rebinding protection (`HotReload`).
    pub rebinding: RebindingConfig,
    /// Privacy-first selective RFC 7871 EDNS Client Subnet (`HotReload`).
    pub ecs: EcsConfig,
}

/// Serde representation of the unmatched client disposition in TOML configuration.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TomlUnmatchedClientPolicy {
    /// Refuse all queries from unmatched clients (`REFUSED`).
    Refuse,
    /// Answer local authoritative zones while refusing forwarding.
    #[default]
    AuthoritativeOnly,
    /// Permit both local authoritative queries and forwarding.
    AllowForwarding,
}

/// Explicit client admission control configuration (`[access_control]`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct AccessControlConfig {
    /// Optional CIDRs permitted to query local authoritative zones (`empty` = allow all).
    #[serde(default)]
    pub permitted_authoritative_clients: Vec<String>,
    /// Optional CIDRs permitted to use forwarding resolution (`empty` = allow all).
    #[serde(default)]
    pub permitted_recursive_clients: Vec<String>,
    /// Disposition for clients matching no configured `[[profiles]]` entry.
    #[serde(default)]
    pub unmatched_client_policy: Option<TomlUnmatchedClientPolicy>,
    /// Optional fallback profile name selected when no profile CIDR matches.
    #[serde(default)]
    pub default_profile: Option<String>,
}

/// Validated client admission rules with parsed CIDRs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAccessControl {
    /// Validated CIDRs permitted for local authoritative queries (`empty` = allow all).
    pub permitted_authoritative_clients: Vec<ClientCidr>,
    /// Validated CIDRs permitted for forwarding resolution (`empty` = allow all).
    pub permitted_recursive_clients: Vec<ClientCidr>,
    /// Disposition for clients matching no configured profile.
    pub unmatched_client_policy: UnmatchedClientPolicy,
    /// Optional fallback profile name when no profile CIDR matches.
    pub default_profile: Option<String>,
}

pub(super) fn default_doh_path() -> String {
    String::from("/dns-query")
}

/// Optional RFC 8484 DNS-over-HTTPS (`DoH`) listener configuration (`[listeners.doh]`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TomlDohConfig {
    /// Socket address bound for HTTP/HTTPS DoH requests.
    pub listen: SocketAddr,
    /// HTTP request path serving DNS queries (defaults to `"/dns-query"`).
    #[serde(default = "default_doh_path")]
    pub path: String,
    /// Optional PEM certificate chain path (must be paired with `key_pem`).
    #[serde(default)]
    pub cert_pem: Option<PathBuf>,
    /// Optional PEM private key path (must be paired with `cert_pem`).
    #[serde(default)]
    pub key_pem: Option<PathBuf>,
}

/// Listener bind addresses and bounded concurrency parameters.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListenersConfig {
    /// UDP bind socket addresses.
    #[serde(default)]
    pub udp: Vec<SocketAddr>,
    /// TCP bind socket addresses.
    #[serde(default)]
    pub tcp: Vec<SocketAddr>,
    /// DNS-over-TLS (RFC 7858) bind socket addresses (typically `:853`).
    #[serde(default)]
    pub dot: Vec<SocketAddr>,
    /// PEM certificate chain file path required when `dot` is non-empty.
    #[serde(default)]
    pub dot_cert_file: Option<PathBuf>,
    /// PEM private key file path required when `dot` is non-empty.
    #[serde(default)]
    pub dot_key_file: Option<PathBuf>,
    /// Optional RFC 8484 DNS-over-HTTPS listener (`[listeners.doh]`).
    #[serde(default)]
    pub doh: Option<TomlDohConfig>,
    /// Optional HTTP operational endpoint address (`/metrics`, `/readyz`, `/healthz`,
    /// `/diagnostics/decisions`).
    #[serde(default)]
    pub admin_http: Option<SocketAddr>,
    /// Maximum concurrent in-flight queries.
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: usize,
    /// Maximum concurrent active TCP connections.
    #[serde(default = "default_max_tcp_connections")]
    pub max_tcp_connections: usize,
    /// TCP idle timeout between persistent queries in milliseconds.
    #[serde(default = "default_tcp_idle_timeout_ms")]
    pub tcp_idle_timeout_ms: u64,
    /// TCP read/write deadline in milliseconds.
    #[serde(default = "default_tcp_read_timeout_ms")]
    pub tcp_read_timeout_ms: u64,
    /// Number of UDP receive worker tasks per configured UDP listener address (`1..=64`).
    #[serde(default = "default_udp_workers")]
    pub udp_workers: usize,
    /// Optional explicit Tokio runtime worker thread count (`1..=256`).
    #[serde(default)]
    pub worker_threads: Option<usize>,
}

/// Named upstream forwarding group inheriting unset defaults from `[forwarding]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamGroupConfig {
    /// Ordered list of upstreams tried during failover (`ip:port`, `tls://...` or `https://...`).
    pub upstreams: Vec<super::UpstreamSpec>,
    /// Optional per-attempt upstream timeout override in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional override for retrying remaining upstreams on `SERVFAIL`.
    #[serde(default)]
    pub failover_on_servfail: Option<bool>,
    /// Optional override for RFC 8767 serve-stale answers.
    #[serde(default)]
    pub serve_stale: Option<bool>,
    /// Optional override for serve-stale grace window in seconds.
    #[serde(default)]
    pub serve_stale_max_secs: Option<u32>,
    /// Optional override for positive RRset cache capacity.
    #[serde(default)]
    pub cache_max_entries: Option<usize>,
}

/// Conditional suffix-based forwarding rule routing matching domains to a named upstream group.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConditionalForwardConfig {
    /// Domain suffix (matched inclusively via subdomain check).
    pub suffix: String,
    /// Target upstream group name defined in `[forwarding.groups]`.
    pub group: String,
    /// Bypasses both cache lookup and cache insertion for matching queries.
    #[serde(default)]
    pub no_cache: bool,
    /// Omits the outbound EDNS(0) `OPT` record on upstream queries.
    #[serde(default)]
    pub no_edns: bool,
}

/// Upstream forwarding resolver configuration for non-authoritative DNS queries.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ForwardingConfig {
    /// Ordered list of default upstreams tried during failover (`ip:port`, `tls://...` or
    /// `https://...`).
    #[serde(default)]
    pub upstreams: Vec<super::UpstreamSpec>,
    /// Per-attempt upstream timeout in milliseconds.
    #[serde(default = "default_forwarding_timeout_ms")]
    pub timeout_ms: u64,
    /// Retries remaining upstreams when an upstream returns `SERVFAIL`.
    #[serde(default = "default_true")]
    pub failover_on_servfail: bool,
    /// Enables RFC 8767 serve-stale answers when all upstreams fail.
    #[serde(default)]
    pub serve_stale: bool,
    /// Maximum elapsed seconds past expiration during which stale entries may be served.
    #[serde(default = "default_serve_stale_max_secs")]
    pub serve_stale_max_secs: u32,
    /// Maximum cached positive RRset entries.
    #[serde(default = "default_cache_max_entries")]
    pub cache_max_entries: usize,
    /// Named upstream resolver groups inheriting unset defaults from `[forwarding]`.
    #[serde(default)]
    pub groups: BTreeMap<String, UpstreamGroupConfig>,
    /// Conditional suffix-based forwarding rules selecting named groups.
    #[serde(default)]
    pub rules: Vec<ConditionalForwardConfig>,
}

/// Declarative CIDR-scoped protective policy profile in TOML configuration.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    /// Unique profile identifier.
    pub name: String,
    /// Client CIDR prefixes selecting this profile (empty matches all clients).
    #[serde(default)]
    pub networks: Vec<String>,
    /// Optional Response Policy Zone (RPZ) master file path (relative to config parent dir).
    #[serde(default)]
    pub rpz_file: Option<PathBuf>,
    /// Domains blocked with `NXDOMAIN` and RFC 8914 EDE `BLOCKED` (suffix match).
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    /// Allowlist exception domains overriding `blocked_domains` at equal priority (suffix match).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Optional named upstream resolver group selecting which `[forwarding.groups]` pool handles
    /// queries for this profile.
    #[serde(default)]
    pub resolver_group: Option<String>,
    /// Optional cache partition key isolating cached entries independently from upstream group.
    #[serde(default)]
    pub cache_partition: Option<String>,
    /// Backwards-compatible fallback alias for `resolver_group` and `cache_partition`.
    #[serde(default)]
    pub resolver_profile: Option<String>,
}

/// Validated protective client profile with parsed CIDRs, domain names, and resolved RPZ path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfileConfig {
    /// Unique profile identifier.
    pub name: String,
    /// Validated client CIDR prefixes.
    pub networks: Vec<ClientCidr>,
    /// Resolved RPZ file path, if configured.
    pub rpz_file: Option<PathBuf>,
    /// Validated blocked domain names (suffix match).
    pub blocked_domains: Vec<Name>,
    /// Validated allowlisted exception domain names (suffix match).
    pub allowed_domains: Vec<Name>,
    /// Optional named upstream resolver group.
    pub resolver_group: Option<String>,
    /// Optional cache partition key isolating cached entries independently from upstream group.
    pub cache_partition: Option<String>,
    /// Backwards-compatible fallback alias for `resolver_group` and `cache_partition`.
    pub resolver_profile: Option<String>,
}

/// Reusable composable policy set declared under `[policy_sets.<name>]`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicySetConfig {
    /// RPZ master file paths included in this policy set.
    #[serde(default)]
    pub rpz_files: Vec<PathBuf>,
    /// Blocked domain suffixes (`NXDOMAIN` + `EDE Blocked`).
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    /// Allowlisted exception domain suffixes overriding blocks at equal priority.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

/// Validated reusable policy set with resolved RPZ paths and parsed domain names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedPolicySetConfig {
    /// Resolved RPZ master file paths.
    pub rpz_files: Vec<PathBuf>,
    /// Validated blocked domain names (suffix match).
    pub blocked_domains: Vec<Name>,
    /// Validated allowlisted exception domain names (suffix match).
    pub allowed_domains: Vec<Name>,
}

/// Per-view resolution policy controlling recursion, upstream pool, cache isolation, and
/// conditional forwarding (`[views.resolution]`).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ViewResolutionConfig {
    /// Optional recursion permission override (`Some(false)` refuses non-authoritative queries).
    #[serde(default)]
    pub recursion: Option<bool>,
    /// Optional named upstream resolver group selecting which `[forwarding.groups]` pool handles
    /// queries matching this view.
    #[serde(default)]
    pub resolver_group: Option<String>,
    /// Optional cache partition key isolating cached responses for this view.
    #[serde(default)]
    pub cache_partition: Option<String>,
    /// Per-view suffix-based conditional forwarding rules.
    #[serde(default)]
    pub conditional_forward: Vec<ConditionalForwardConfig>,
}

/// One DNS view declaration in the TOML configuration.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ViewConfig {
    /// Unique view identifier.
    pub name: String,
    /// Client CIDR prefixes selecting this view.
    #[serde(default)]
    pub match_clients: Vec<String>,
    /// Local listener destination CIDR prefixes selecting this view.
    #[serde(default)]
    pub match_destinations: Vec<String>,
    /// Authenticated TSIG key names selecting this view.
    #[serde(default)]
    pub match_tsig_keys: Vec<String>,
    /// When `true`, only queries with `RD = 1` match this view.
    #[serde(default)]
    pub match_recursive_only: bool,
    /// Marks this view as the fallback default view (at most one allowed).
    #[serde(default)]
    pub default: bool,
    /// Referenced shared `[zone_sets.<name>]` collections (view-local `zones` override same origin).
    #[serde(default)]
    pub zone_sets: Vec<String>,
    /// Ordered composable `[policy_sets.<name>]` collections applied to this view.
    #[serde(default)]
    pub policy_sets: Vec<String>,
    /// Optional per-view resolution context (`[views.resolution]`).
    #[serde(default)]
    pub resolution: Option<ViewResolutionConfig>,
    /// Authoritative zones served by this view.
    #[serde(default)]
    pub zones: Vec<ZoneEntry>,
}

/// One authoritative zone file declaration inside a [`ViewConfig`].
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ZoneEntry {
    /// Zone apex origin name.
    pub origin: String,
    /// Zone master file path (relative paths resolve from the config file's parent directory).
    pub file: PathBuf,
    /// Optional record class mnemonic (`IN` by default).
    #[serde(default)]
    pub class: Option<String>,
}

/// Optional observability configuration (disabled by default per invariant #29).
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    /// Enables lock-free metrics collection when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Enables global latency histogram timing and bucket updates when `enabled = true`
    /// (default `true`).
    #[serde(default = "default_true")]
    pub global_histograms: bool,
    /// Enables per-view counters when `enabled = true` (default `true`).
    #[serde(default = "default_true")]
    pub view_metrics: bool,
    /// Enables per-view latency histograms and timing calls when `enabled = true` and
    /// `view_metrics = true` (default `true`).
    #[serde(default = "default_true")]
    pub view_histograms: bool,
    /// Maximum buffered operational events before dropping excess entries.
    #[serde(default = "default_event_queue_capacity")]
    pub event_queue_capacity: usize,
    /// Enables the `/diagnostics/decisions` HTTP endpoint when `true` (`403` when `false`).
    #[serde(default)]
    pub diagnostics_enabled: bool,
    /// Decision log recording mode (defaults to `blocked_only` when diagnostics enabled, else `disabled`).
    #[serde(default)]
    pub decision_log_mode: Option<TomlDecisionLogMode>,
    /// Sampling interval when `decision_log_mode = "sampled"` (must be `>= 1`).
    #[serde(default = "default_decision_sample_rate")]
    pub decision_sample_rate: u32,
    /// Client IP redaction policy applied before buffering decisions (defaults to `subnet_prefix`).
    #[serde(default)]
    pub client_redaction: TomlClientRedaction,
    /// Replaces queried domain names with `"[redacted]"` when `true`.
    #[serde(default)]
    pub redact_qname: bool,
    /// Optional Bearer authentication token bound to role `admin` protecting `/metrics`,
    /// `/diagnostics/decisions`, and `POST /admin/v1/command`.
    /// Required whenever `listeners.admin_http` binds a non-loopback address.
    #[serde(default)]
    pub admin_auth_token: Option<String>,
    /// Optional Bearer authentication token bound to role `operator` (reload/rollback, never admin).
    #[serde(default)]
    pub admin_operator_token: Option<String>,
    /// Optional Bearer authentication token bound to role `read_only` (read-only commands only).
    #[serde(default)]
    pub admin_readonly_token: Option<String>,
    /// Optional PEM certificate chain enabling native TLS on `listeners.admin_http`.
    #[serde(default)]
    pub admin_tls_cert_pem: Option<PathBuf>,
    /// Optional PEM private key enabling native TLS on `listeners.admin_http`.
    #[serde(default)]
    pub admin_tls_key_pem: Option<PathBuf>,
}

impl std::fmt::Debug for ObservabilityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservabilityConfig")
            .field("enabled", &self.enabled)
            .field("global_histograms", &self.global_histograms)
            .field("view_metrics", &self.view_metrics)
            .field("view_histograms", &self.view_histograms)
            .field("event_queue_capacity", &self.event_queue_capacity)
            .field("diagnostics_enabled", &self.diagnostics_enabled)
            .field("decision_log_mode", &self.decision_log_mode)
            .field("decision_sample_rate", &self.decision_sample_rate)
            .field("client_redaction", &self.client_redaction)
            .field("redact_qname", &self.redact_qname)
            .field(
                "admin_auth_token",
                &self.admin_auth_token.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "admin_operator_token",
                &self.admin_operator_token.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "admin_readonly_token",
                &self.admin_readonly_token.as_ref().map(|_| "[redacted]"),
            )
            .field("admin_tls_cert_pem", &self.admin_tls_cert_pem)
            .field("admin_tls_key_pem", &self.admin_tls_key_pem)
            .finish()
    }
}

impl ObservabilityConfig {
    /// Builds the runtime [`DecisionLogConfig`] from these observability controls.
    #[must_use]
    pub fn decision_log_config(&self, capacity: usize) -> DecisionLogConfig {
        let mode = match self.decision_log_mode {
            Some(TomlDecisionLogMode::Disabled) => DecisionLogMode::Disabled,
            Some(TomlDecisionLogMode::CountersOnly) => DecisionLogMode::CountersOnly,
            Some(TomlDecisionLogMode::BlockedOnly) => DecisionLogMode::BlockedOnly,
            Some(TomlDecisionLogMode::Sampled) => DecisionLogMode::Sampled {
                one_in: self.decision_sample_rate.max(1),
            },
            Some(TomlDecisionLogMode::Full) => DecisionLogMode::Full,
            None if self.diagnostics_enabled => DecisionLogMode::BlockedOnly,
            None => DecisionLogMode::Disabled,
        };
        let client_redaction = match self.client_redaction {
            TomlClientRedaction::None => ClientRedaction::None,
            TomlClientRedaction::SubnetPrefix => ClientRedaction::SubnetPrefix,
            TomlClientRedaction::Omitted => ClientRedaction::Omitted,
        };
        DecisionLogConfig {
            capacity,
            mode,
            client_redaction,
            redact_qname: self.redact_qname,
        }
    }
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            global_histograms: true,
            view_metrics: true,
            view_histograms: true,
            event_queue_capacity: default_event_queue_capacity(),
            diagnostics_enabled: false,
            decision_log_mode: None,
            decision_sample_rate: default_decision_sample_rate(),
            client_redaction: TomlClientRedaction::SubnetPrefix,
            redact_qname: false,
            admin_auth_token: None,
            admin_operator_token: None,
            admin_readonly_token: None,
            admin_tls_cert_pem: None,
            admin_tls_key_pem: None,
        }
    }
}

/// Validated, normalized zone entry with resolved filesystem path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedZoneEntry {
    /// Validated zone apex origin name.
    pub origin: Name,
    /// Resolved zone master file path.
    pub file: PathBuf,
    /// Validated record class.
    pub class: RecordClass,
}

/// Validated, normalized DNS view configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedViewConfig {
    /// Unique view identifier.
    pub name: String,
    /// Validated client CIDR prefixes.
    pub match_clients: Vec<IpNet>,
    /// Validated listener destination CIDR prefixes.
    pub match_destinations: Vec<IpNet>,
    /// Validated TSIG key names.
    pub match_tsig_keys: Vec<Name>,
    /// When `true`, only queries with `RD = 1` match this view.
    pub match_recursive_only: bool,
    /// `true` when this view serves unmatched clients.
    pub is_default: bool,
    /// Referenced shared `[zone_sets.<name>]` names.
    pub zone_sets: Vec<String>,
    /// Ordered composable `[policy_sets.<name>]` names.
    pub policy_sets: Vec<String>,
    /// Optional validated per-view resolution context.
    pub resolution: Option<ViewResolutionConfig>,
    /// Validated authoritative zone entries (override same-origin entries from `zone_sets`).
    pub zones: Vec<ResolvedZoneEntry>,
}

/// Fully validated server configuration with resolved paths and parsed CIDRs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConfig {
    /// Schema version (guaranteed equal to [`CONFIG_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Validated listener configuration.
    pub listeners: ListenersConfig,
    /// Validated ordered views.
    pub views: Vec<ResolvedViewConfig>,
    /// Validated shared zone sets keyed by set name.
    pub zone_sets: BTreeMap<String, Vec<ResolvedZoneEntry>>,
    /// Validated composable policy sets keyed by set name.
    pub policy_sets: BTreeMap<String, ResolvedPolicySetConfig>,
    /// Validated observability configuration.
    pub observability: ObservabilityConfig,
    /// Optional upstream forwarding resolver configuration.
    pub forwarding: Option<ForwardingConfig>,
    /// Validated ordered protective policy profiles.
    pub profiles: Vec<ResolvedProfileConfig>,
    /// Validated client admission rules.
    pub access_control: ResolvedAccessControl,
    /// Optional resolved path for atomic last-known-good configuration persistence.
    pub lkg_state_path: Option<PathBuf>,
    /// Optional resolved directory for durable dynamic primary zone persistence.
    pub dynamic_state_dir: Option<PathBuf>,
    /// Legacy combined SOA serial policy preserved for round-trip compatibility.
    pub serial_policy: SerialPolicy,
    /// Effective SOA serial policy applied during config/zone reloads.
    pub reload_serial_policy: ReloadSerialPolicy,
    /// Effective SOA serial policy applied during rollbacks.
    pub rollback_serial_policy: RollbackSerialPolicy,
    /// Validated transport and response security controls.
    pub security: ResolvedSecurityConfig,
    /// Validated server identity settings (`NSID` and `CH TXT` answers).
    pub identity: IdentityConfig,
    /// Validated secondary zone replication entries.
    pub secondary_zones: Vec<ResolvedSecondaryZoneConfig>,
    /// Validated RFC 2136 dynamic update ACL rules.
    pub update_acls: Vec<ResolvedUpdateAclConfig>,
    /// Validated shared TSIG keys used for `match_tsig_keys` verification.
    pub tsig_keys: Vec<ResolvedTsigKeyConfig>,
    /// Optional validated RFC 6147 DNS64 synthesis configuration.
    pub dns64: Option<Dns64Config>,
}

impl ResolvedConfig {
    /// Returns the effective durable directory for dynamic primary zone persistence.
    ///
    /// Uses explicit `dynamic_state_dir` when set, otherwise derives
    /// `<lkg_state_path_parent>/dynamic-zones` when `lkg_state_path` is configured.
    #[must_use]
    pub fn effective_dynamic_state_dir(&self) -> Option<PathBuf> {
        if let Some(ref dir) = self.dynamic_state_dir {
            return Some(dir.clone());
        }
        let lkg = self.lkg_state_path.as_ref()?;
        let parent = lkg.parent().filter(|p| !p.as_os_str().is_empty());
        Some(match parent {
            Some(p) => p.join("dynamic-zones"),
            None => PathBuf::from("dynamic-zones"),
        })
    }

    /// Classifies the [`ZoneOwnership`] for `(view_name, origin)` in this configuration.
    #[must_use]
    pub fn zone_ownership(&self, view_name: &str, origin: &Name) -> ZoneOwnership {
        let default_view = self
            .views
            .iter()
            .find(|v| v.is_default)
            .or_else(|| self.views.first())
            .map(|v| v.name.as_str());
        let matches_view = |opt: Option<&str>| match opt {
            Some(v) => v == view_name,
            None => default_view == Some(view_name),
        };
        if self
            .secondary_zones
            .iter()
            .any(|sz| sz.origin == *origin && matches_view(sz.view.as_deref()))
        {
            return ZoneOwnership::Secondary;
        }
        if self
            .update_acls
            .iter()
            .any(|acl| acl.zone == *origin && matches_view(acl.view.as_deref()))
        {
            return ZoneOwnership::DynamicPrimary;
        }
        ZoneOwnership::StaticPrimary
    }

    /// Serializes this validated configuration back into reloadable versioned TOML.
    pub fn to_toml_string(&self) -> Result<String, ServerError> {
        let views = self
            .views
            .iter()
            .map(|v| ViewConfig {
                name: v.name.clone(),
                match_clients: v.match_clients.iter().map(ToString::to_string).collect(),
                match_destinations: v
                    .match_destinations
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                match_tsig_keys: v.match_tsig_keys.iter().map(ToString::to_string).collect(),
                match_recursive_only: v.match_recursive_only,
                default: v.is_default,
                zone_sets: v.zone_sets.clone(),
                policy_sets: v.policy_sets.clone(),
                resolution: v.resolution.clone(),
                zones: v
                    .zones
                    .iter()
                    .map(|z| ZoneEntry {
                        origin: z.origin.to_string(),
                        file: z.file.clone(),
                        class: Some(z.class.to_string()),
                    })
                    .collect(),
            })
            .collect();
        let zone_sets = self
            .zone_sets
            .iter()
            .map(|(k, entries)| {
                let raw_entries = entries
                    .iter()
                    .map(|z| ZoneEntry {
                        origin: z.origin.to_string(),
                        file: z.file.clone(),
                        class: Some(z.class.to_string()),
                    })
                    .collect();
                (k.clone(), raw_entries)
            })
            .collect();
        let policy_sets = self
            .policy_sets
            .iter()
            .map(|(k, ps)| {
                (
                    k.clone(),
                    PolicySetConfig {
                        rpz_files: ps.rpz_files.clone(),
                        blocked_domains: ps
                            .blocked_domains
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                        allowed_domains: ps
                            .allowed_domains
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                    },
                )
            })
            .collect();
        let profiles = self
            .profiles
            .iter()
            .map(|p| ProfileConfig {
                name: p.name.clone(),
                networks: p.networks.iter().map(ToString::to_string).collect(),
                rpz_file: p.rpz_file.clone(),
                blocked_domains: p.blocked_domains.iter().map(ToString::to_string).collect(),
                allowed_domains: p.allowed_domains.iter().map(ToString::to_string).collect(),
                resolver_group: p.resolver_group.clone(),
                cache_partition: p.cache_partition.clone(),
                resolver_profile: p.resolver_profile.clone(),
            })
            .collect();
        let unmatched_client_policy = Some(match self.access_control.unmatched_client_policy {
            UnmatchedClientPolicy::Refuse => TomlUnmatchedClientPolicy::Refuse,
            UnmatchedClientPolicy::AuthoritativeOnly => {
                TomlUnmatchedClientPolicy::AuthoritativeOnly
            }
            UnmatchedClientPolicy::AllowForwarding => TomlUnmatchedClientPolicy::AllowForwarding,
        });
        let raw = ServerFileConfig {
            schema_version: self.schema_version,
            listeners: self.listeners.clone(),
            views,
            zone_sets,
            policy_sets,
            observability: self.observability.clone(),
            forwarding: self.forwarding.clone(),
            profiles,
            access_control: AccessControlConfig {
                permitted_authoritative_clients: self
                    .access_control
                    .permitted_authoritative_clients
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                permitted_recursive_clients: self
                    .access_control
                    .permitted_recursive_clients
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                unmatched_client_policy,
                default_profile: self.access_control.default_profile.clone(),
            },
            lkg_state_path: self.lkg_state_path.clone(),
            dynamic_state_dir: self.dynamic_state_dir.clone(),
            serial_policy: self.serial_policy,
            reload_serial_policy: Some(self.reload_serial_policy),
            rollback_serial_policy: Some(self.rollback_serial_policy),
            security: SecurityConfig {
                rrl: self.security.rrl,
                cookies: self.security.cookies,
                rebinding: TomlRebindingConfig {
                    enabled: self.security.rebinding.enabled,
                    allow_domains: self
                        .security
                        .rebinding
                        .allow_domains
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    allow_cidrs: self
                        .security
                        .rebinding
                        .allow_cidrs
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                },
                ecs: TomlEcsConfig {
                    enabled: self.security.ecs.enabled,
                    ipv4_prefix: self.security.ecs.ipv4_prefix,
                    ipv6_prefix: self.security.ecs.ipv6_prefix,
                    allow_domains: self
                        .security
                        .ecs
                        .allow_domains
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    allow_clients: self
                        .security
                        .ecs
                        .allow_clients
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                },
            },
            identity: self.identity.clone(),
            secondary_zones: self
                .secondary_zones
                .iter()
                .map(|z| SecondaryZoneConfig {
                    origin: z.origin.to_string(),
                    primaries: z.primaries.clone(),
                    view: z.view.clone(),
                    tsig_key_name: z.tsig_key_name.as_ref().map(ToString::to_string),
                    tsig_algorithm: z.tsig_algorithm.clone(),
                    tsig_secret_b64: z.tsig_secret_b64.clone(),
                    storage_dir: z.storage_dir.clone(),
                    refresh_override_secs: z.refresh_override_secs,
                })
                .collect(),
            update_acls: self
                .update_acls
                .iter()
                .map(|a| {
                    let (scope, owner) = match &a.scope {
                        dnsr_authoritative::UpdateOwnerScope::ZoneSub => {
                            (String::from("zonesub"), None)
                        }
                        dnsr_authoritative::UpdateOwnerScope::ExactOwner(n) => {
                            (String::from("exact"), Some(n.to_string()))
                        }
                        dnsr_authoritative::UpdateOwnerScope::Subdomain(n) => {
                            (String::from("subdomain"), Some(n.to_string()))
                        }
                    };
                    UpdateAclConfig {
                        zone: a.zone.to_string(),
                        view: a.view.clone(),
                        key_name: a.key_name.to_string(),
                        tsig_algorithm: a.tsig_algorithm.clone(),
                        tsig_secret_b64: a.tsig_secret_b64.clone(),
                        scope,
                        owner,
                        allowed_types: a.allowed_types.iter().map(ToString::to_string).collect(),
                    }
                })
                .collect(),
            tsig_keys: self
                .tsig_keys
                .iter()
                .map(|k| TsigKeyConfig {
                    name: k.name.to_string(),
                    algorithm: k.algorithm.clone(),
                    secret_b64: k.secret_b64.clone(),
                })
                .collect(),
            dns64: self.dns64.as_ref().map(|d| TomlDns64Config {
                enabled: d.enabled,
                prefix: d.prefix.to_string(),
                clients: d.clients.iter().map(ToString::to_string).collect(),
                exclude_suffixes: d.exclude_suffixes.iter().map(ToString::to_string).collect(),
                exclude_mapped: d.exclude_mapped.iter().map(ToString::to_string).collect(),
            }),
        };
        toml::to_string_pretty(&raw)
            .map_err(|err| ServerError::ConfigValidation(format!("failed to serialize LKG: {err}")))
    }
    /// Returns the configured TCP idle timeout as a [`Duration`].
    #[must_use]
    pub const fn tcp_idle_timeout(&self) -> Duration {
        Duration::from_millis(self.listeners.tcp_idle_timeout_ms)
    }

    /// Returns the configured TCP read/write timeout as a [`Duration`].
    #[must_use]
    pub const fn tcp_read_timeout(&self) -> Duration {
        Duration::from_millis(self.listeners.tcp_read_timeout_ms)
    }

    /// Returns `true` when forwarding, protective profiles, or access control rules require the
    /// async pipeline runtime.
    #[must_use]
    pub fn uses_async_pipeline(&self) -> bool {
        self.forwarding.is_some()
            || !self.profiles.is_empty()
            || self
                .views
                .iter()
                .any(|v| v.resolution.is_some() || !v.policy_sets.is_empty())
            || !self
                .access_control
                .permitted_authoritative_clients
                .is_empty()
            || !self.access_control.permitted_recursive_clients.is_empty()
            || self.access_control.unmatched_client_policy == UnmatchedClientPolicy::Refuse
    }
}
