//! Versioned TOML server configuration, semantic diffing, and dry-run zone validation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dnsr_authoritative::{
    AuthoritativeConfig, AuthoritativeEngine, ChaosIdentity, DnsView, IpNet, ViewRouter,
};
use dnsr_cache::{DnsCache, MonotonicSystemClock};
use dnsr_net::{
    DEFAULT_RRL_BURST, DEFAULT_RRL_IPV4_PREFIX, DEFAULT_RRL_IPV6_PREFIX, DEFAULT_RRL_MAX_BUCKETS,
    DEFAULT_RRL_RPS, DEFAULT_RRL_SLIP, RrlConfig, TcpTransport, UdpTransport,
};
use dnsr_policy::{
    ClientCidr, DEFAULT_RPZ_MAX_FILE_BYTES, DomainMatch, PolicyAction, PolicyRule, PolicySnapshot,
    RebindingConfig, RpzLimits, parse_rpz,
};
use dnsr_proto::{ExtendedDnsErrorCode, Name, RData, RecordClass, RecordType, Serial};
use dnsr_resolver::{EmbeddedResolver, ResolverConfig};
use dnsr_service::{
    ClientProfile, ClientRedaction, ConditionalForwardRule, DEFAULT_DNS64_PREFIX,
    DecisionLogConfig, DecisionLogMode, Dns64Config, EcsConfig, UnmatchedClientPolicy,
};
use dnsr_zone::{
    ZoneCatalog, ZoneDocument, ZoneGeneration, ZoneLimits, ZoneSnapshot, compile_snapshot,
    parse_record_class, parse_zone, validate_zone,
};
use serde::{Deserialize, Serialize};

use crate::error::ServerError;

/// Current supported server configuration schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted server configuration file size in bytes (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;

const fn default_max_in_flight() -> usize {
    1024
}

const fn default_max_tcp_connections() -> usize {
    256
}

const fn default_udp_workers() -> usize {
    1
}

/// Maximum allowed UDP receive workers per configured listener address.
pub const MAX_UDP_WORKERS: usize = 64;

const fn default_tcp_idle_timeout_ms() -> u64 {
    10_000
}

const fn default_tcp_read_timeout_ms() -> u64 {
    5_000
}

const fn default_event_queue_capacity() -> usize {
    1024
}

const fn default_decision_sample_rate() -> u32 {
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

const fn default_forwarding_timeout_ms() -> u64 {
    2_000
}

const fn default_true() -> bool {
    true
}

const fn default_serve_stale_max_secs() -> u32 {
    3_600
}

const fn default_cache_max_entries() -> usize {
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
    /// Optional RFC 6147 DNS64 synthesis configuration (`[dns64]`).
    #[serde(default)]
    pub dns64: Option<TomlDns64Config>,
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

fn default_dns64_prefix() -> String {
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

const fn default_ecs_v4_prefix() -> u8 {
    24
}

const fn default_ecs_v6_prefix() -> u8 {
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

const fn default_rrl_rps() -> u32 {
    DEFAULT_RRL_RPS
}

const fn default_rrl_burst() -> u32 {
    DEFAULT_RRL_BURST
}

const fn default_rrl_v4_prefix() -> u8 {
    DEFAULT_RRL_IPV4_PREFIX
}

const fn default_rrl_v6_prefix() -> u8 {
    DEFAULT_RRL_IPV6_PREFIX
}

const fn default_rrl_slip() -> u32 {
    DEFAULT_RRL_SLIP
}

const fn default_rrl_max_buckets() -> usize {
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

fn default_doh_path() -> String {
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
}

/// Named upstream forwarding group inheriting unset defaults from `[forwarding]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamGroupConfig {
    /// Ordered list of upstream DNS server addresses tried during failover.
    pub upstreams: Vec<SocketAddr>,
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
    /// Ordered list of default upstream DNS server addresses tried during failover.
    #[serde(default)]
    pub upstreams: Vec<SocketAddr>,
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

/// One DNS view declaration in the TOML configuration.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ViewConfig {
    /// Unique view identifier.
    pub name: String,
    /// Client CIDR prefixes selecting this view.
    #[serde(default)]
    pub match_clients: Vec<String>,
    /// Marks this view as the fallback default view (at most one allowed).
    #[serde(default)]
    pub default: bool,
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
    /// Optional Bearer authentication token protecting `/metrics` and `/diagnostics/decisions`.
    /// Required whenever `listeners.admin_http` binds a non-loopback address.
    #[serde(default)]
    pub admin_auth_token: Option<String>,
}

impl std::fmt::Debug for ObservabilityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservabilityConfig")
            .field("enabled", &self.enabled)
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
            event_queue_capacity: default_event_queue_capacity(),
            diagnostics_enabled: false,
            decision_log_mode: None,
            decision_sample_rate: default_decision_sample_rate(),
            client_redaction: TomlClientRedaction::SubnetPrefix,
            redact_qname: false,
            admin_auth_token: None,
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
    /// `true` when this view serves unmatched clients.
    pub is_default: bool,
    /// Validated authoritative zone entries.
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
                default: v.is_default,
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
            || !self
                .access_control
                .permitted_authoritative_clients
                .is_empty()
            || !self.access_control.permitted_recursive_clients.is_empty()
            || self.access_control.unmatched_client_policy == UnmatchedClientPolicy::Refuse
    }
}

/// Reloadability classification for a [`ConfigDiff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReloadClass {
    /// Both configurations are semantically identical.
    NoChange,
    /// Every difference can be applied atomically without restarting listeners.
    HotReload,
    /// At least one startup-only field changed and requires a full daemon restart.
    RestartRequired,
}

/// Semantic difference between two [`ResolvedConfig`] instances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDiff {
    /// `true` when `schema_version` changed.
    pub schema_version_changed: bool,
    /// `true` when UDP or TCP listener bind addresses changed.
    pub listeners_changed: bool,
    /// `true` when connection or in-flight concurrency limits changed.
    pub limits_changed: bool,
    /// `true` when TCP timeout settings changed.
    pub timeouts_changed: bool,
    /// `true` when observability enablement or queue capacity changed.
    pub observability_changed: bool,
    /// `true` when upstream forwarding configuration changed (hot-reloadable).
    pub forwarding_changed: bool,
    /// `true` when protective policy profiles changed (hot-reloadable).
    pub profiles_changed: bool,
    /// `true` when client admission rules changed (hot-reloadable).
    pub access_control_changed: bool,
    /// `true` when `lkg_state_path` changed (hot-reloadable).
    pub lkg_state_path_changed: bool,
    /// `true` when `serial_policy` changed (hot-reloadable).
    pub serial_policy_changed: bool,
    /// `true` when `security.rebinding` changed (hot-reloadable).
    pub rebinding_changed: bool,
    /// `true` when `security.ecs` changed (hot-reloadable).
    pub ecs_changed: bool,
    /// `true` when `identity` changed (hot-reloadable).
    pub identity_changed: bool,
    /// `true` when `secondary_zones` topology changed (restart-required).
    pub secondary_zones_changed: bool,
    /// `true` when `update_acls` changed (hot-reloadable).
    pub update_acls_changed: bool,
    /// `true` when `dns64` changed (hot-reloadable).
    pub dns64_changed: bool,
    /// Exact field names requiring a full restart before taking effect.
    pub restart_required_fields: Vec<&'static str>,
    /// View names added in the new configuration.
    pub views_added: Vec<String>,
    /// View names removed from the old configuration.
    pub views_removed: Vec<String>,
    /// View names present in both configurations with changed selectors or zones.
    pub views_modified: Vec<String>,
    /// `true` when the relative order of views present in both configurations changed.
    pub views_reordered: bool,
}

impl ConfigDiff {
    /// Returns `true` when both configurations are semantically identical.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.schema_version_changed
            && !self.listeners_changed
            && !self.limits_changed
            && !self.timeouts_changed
            && !self.observability_changed
            && !self.forwarding_changed
            && !self.profiles_changed
            && !self.access_control_changed
            && !self.lkg_state_path_changed
            && !self.serial_policy_changed
            && !self.rebinding_changed
            && !self.ecs_changed
            && !self.identity_changed
            && !self.secondary_zones_changed
            && !self.update_acls_changed
            && !self.dns64_changed
            && self.restart_required_fields.is_empty()
            && self.views_added.is_empty()
            && self.views_removed.is_empty()
            && self.views_modified.is_empty()
            && !self.views_reordered
    }

    /// Returns `true` when any startup-only field changed and requires a restart.
    #[must_use]
    pub fn requires_restart(&self) -> bool {
        !self.restart_required_fields.is_empty()
    }

    /// Returns the names of fields that require a restart before taking effect.
    #[must_use]
    pub fn restart_required_fields(&self) -> &[&'static str] {
        &self.restart_required_fields
    }

    /// Classifies this diff as [`ReloadClass::NoChange`], [`ReloadClass::HotReload`], or
    /// [`ReloadClass::RestartRequired`].
    #[must_use]
    pub fn classification(&self) -> ReloadClass {
        if self.requires_restart() {
            ReloadClass::RestartRequired
        } else if self.is_empty() {
            ReloadClass::NoChange
        } else {
            ReloadClass::HotReload
        }
    }
}

/// Loads `primary_path`, falling back to `lkg_path` if loading or validating `primary_path`
/// fails. Supports both self-contained [`crate::LkgBundle`] files and raw TOML LKG snapshots.
/// Returns `(config, used_lkg)`.
pub fn load_config_with_lkg_fallback(
    primary_path: &Path,
    lkg_path: &Path,
) -> Result<(ResolvedConfig, bool), ServerError> {
    match load_config(primary_path) {
        Ok(cfg) => Ok((cfg, false)),
        Err(primary_err) => {
            if let Ok(bundle) = crate::recovery::read_lkg_bundle(lkg_path)
                && let Ok(cfg) = parse_config_str(&bundle.config_toml, Path::new("."))
            {
                return Ok((cfg, true));
            }
            match load_config(lkg_path) {
                Ok(lkg_cfg) => Ok((lkg_cfg, true)),
                Err(_) => Err(primary_err),
            }
        }
    }
}

/// Atomically persists `cfg` to `path` via sibling temp file, `sync_all`, and rename.
pub fn write_lkg_atomic(path: &Path, cfg: &ResolvedConfig) -> Result<(), ServerError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let body = cfg.to_toml_string()?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dnsrd-lkg.toml");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ServerError::Io(err));
    }
    Ok(())
}

/// Loads, bounds-checks, parses, and validates a TOML configuration file from disk.
pub fn load_config(path: &Path) -> Result<ResolvedConfig, ServerError> {
    load_config_with_token_override(path, None)
}

/// Loads and validates a TOML configuration file, injecting `admin_auth_token_override` when
/// provided so bearer secrets can be supplied via environment variable instead of on disk.
pub fn load_config_with_token_override(
    path: &Path,
    admin_auth_token_override: Option<&str>,
) -> Result<ResolvedConfig, ServerError> {
    let text = read_bounded_utf8(path, MAX_CONFIG_FILE_BYTES).map_err(|msg| {
        ServerError::ConfigParse(format!("failed to read `{}`: {msg}", path.display()))
    })?;
    let base_dir = path.parent().unwrap_or(Path::new("."));
    parse_config_str_with_token_override(&text, base_dir, admin_auth_token_override)
}

/// Parses and validates a TOML configuration string, anchoring relative zone paths to `base_dir`.
pub fn parse_config_str(text: &str, base_dir: &Path) -> Result<ResolvedConfig, ServerError> {
    parse_config_str_with_token_override(text, base_dir, None)
}

pub(crate) fn parse_config_str_with_token_override(
    text: &str,
    base_dir: &Path,
    admin_auth_token_override: Option<&str>,
) -> Result<ResolvedConfig, ServerError> {
    let mut raw: ServerFileConfig =
        toml::from_str(text).map_err(|err| ServerError::ConfigParse(err.to_string()))?;
    if let Some(tok) = admin_auth_token_override
        && !tok.trim().is_empty()
    {
        raw.observability.admin_auth_token = Some(tok.to_owned());
    }
    resolve_config(raw, base_dir)
}

fn resolve_config(
    mut raw: ServerFileConfig,
    base_dir: &Path,
) -> Result<ResolvedConfig, ServerError> {
    if raw.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ServerError::ConfigValidation(format!(
            "unsupported schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
            raw.schema_version
        )));
    }
    if raw.listeners.max_in_flight == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.max_in_flight must be greater than zero",
        )));
    }
    if raw.listeners.max_tcp_connections == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.max_tcp_connections must be greater than zero",
        )));
    }
    if raw.listeners.tcp_idle_timeout_ms == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.tcp_idle_timeout_ms must be greater than zero",
        )));
    }
    if raw.listeners.tcp_read_timeout_ms == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.tcp_read_timeout_ms must be greater than zero",
        )));
    }
    if raw.listeners.udp_workers == 0 || raw.listeners.udp_workers > MAX_UDP_WORKERS {
        return Err(ServerError::ConfigValidation(format!(
            "listeners.udp_workers must be between 1 and {MAX_UDP_WORKERS}"
        )));
    }
    if !raw.listeners.dot.is_empty()
        && (raw.listeners.dot_cert_file.is_none() || raw.listeners.dot_key_file.is_none())
    {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.dot requires both listeners.dot_cert_file and listeners.dot_key_file",
        )));
    }
    if let Some(p) = raw.listeners.dot_cert_file.take() {
        raw.listeners.dot_cert_file = Some(if p.is_absolute() { p } else { base_dir.join(p) });
    }
    if let Some(p) = raw.listeners.dot_key_file.take() {
        raw.listeners.dot_key_file = Some(if p.is_absolute() { p } else { base_dir.join(p) });
    }
    if let Some(ref mut doh) = raw.listeners.doh {
        if doh.path.is_empty()
            || !doh.path.starts_with('/')
            || doh
                .path
                .chars()
                .any(|c| c == '?' || c == '#' || c.is_whitespace())
        {
            return Err(ServerError::ConfigValidation(format!(
                "listeners.doh.path `{}` must be non-empty, start with '/', and contain no query/fragment/whitespace",
                doh.path
            )));
        }
        if doh.cert_pem.is_some() != doh.key_pem.is_some() {
            return Err(ServerError::ConfigValidation(String::from(
                "listeners.doh.cert_pem and listeners.doh.key_pem must both be set or both omitted",
            )));
        }
        if let Some(p) = doh.cert_pem.take() {
            doh.cert_pem = Some(if p.is_absolute() { p } else { base_dir.join(p) });
        }
        if let Some(p) = doh.key_pem.take() {
            doh.key_pem = Some(if p.is_absolute() { p } else { base_dir.join(p) });
        }
    }

    let mut seen_views: BTreeSet<String> = BTreeSet::new();
    let mut default_count: usize = 0;
    let mut resolved_views: Vec<ResolvedViewConfig> = Vec::with_capacity(raw.views.len());

    for view in raw.views {
        if view.name.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "view name must not be empty",
            )));
        }
        if !seen_views.insert(view.name.clone()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate view name `{}`",
                view.name
            )));
        }
        if view.default {
            default_count = default_count.saturating_add(1);
            if default_count > 1 {
                return Err(ServerError::ConfigValidation(String::from(
                    "at most one view may set default = true",
                )));
            }
        }

        let mut match_clients = Vec::with_capacity(view.match_clients.len());
        for raw_cidr in view.match_clients {
            let parsed: IpNet = raw_cidr.parse().map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "view `{}` has invalid match_clients CIDR `{raw_cidr}`: {err}",
                    view.name
                ))
            })?;
            match_clients.push(parsed);
        }

        let mut zones = Vec::with_capacity(view.zones.len());
        for z in view.zones {
            let origin = Name::from_presentation(&z.origin).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "view `{}` has invalid zone origin `{}`: {err}",
                    view.name, z.origin
                ))
            })?;
            let class = match z.class {
                Some(ref raw_class) => parse_record_class(raw_class).map_err(|msg| {
                    ServerError::ConfigValidation(format!(
                        "view `{}` zone `{}` has invalid class: {msg}",
                        view.name, z.origin
                    ))
                })?,
                None => RecordClass::IN,
            };
            let file = if z.file.is_absolute() {
                z.file
            } else {
                base_dir.join(z.file)
            };
            zones.push(ResolvedZoneEntry {
                origin,
                file,
                class,
            });
        }

        resolved_views.push(ResolvedViewConfig {
            name: view.name,
            match_clients,
            is_default: view.default,
            zones,
        });
    }

    if let Some(ref fwd) = raw.forwarding {
        if fwd.upstreams.is_empty() && fwd.groups.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding requires non-empty `upstreams` or at least one entry in `groups`",
            )));
        }
        if fwd.timeout_ms == 0 {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding.timeout_ms must be greater than zero",
            )));
        }
        if fwd.cache_max_entries == 0 {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding.cache_max_entries must be greater than zero",
            )));
        }
        for (gname, gcfg) in &fwd.groups {
            if gname.trim().is_empty() {
                return Err(ServerError::ConfigValidation(String::from(
                    "forwarding.groups key must not be empty",
                )));
            }
            if gcfg.upstreams.is_empty() {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.upstreams must not be empty"
                )));
            }
            if gcfg.timeout_ms == Some(0) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.timeout_ms must be greater than zero"
                )));
            }
            if gcfg.cache_max_entries == Some(0) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.cache_max_entries must be greater than zero"
                )));
            }
        }
        for rule in &fwd.rules {
            let _ = Name::from_presentation(&rule.suffix).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "forwarding.rules suffix `{}` is invalid: {err}",
                    rule.suffix
                ))
            })?;
            if !fwd.groups.contains_key(&rule.group) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.rules references unknown upstream group `{}`",
                    rule.group
                )));
            }
        }
    }

    let mut seen_profiles: BTreeSet<String> = BTreeSet::new();
    let mut resolved_profiles: Vec<ResolvedProfileConfig> = Vec::with_capacity(raw.profiles.len());
    for profile in raw.profiles {
        if profile.name.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "profile name must not be empty",
            )));
        }
        if !seen_profiles.insert(profile.name.clone()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate profile name `{}`",
                profile.name
            )));
        }
        let mut networks = Vec::with_capacity(profile.networks.len());
        for raw_cidr in profile.networks {
            let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "profile `{}` has invalid network CIDR `{raw_cidr}`: {err}",
                    profile.name
                ))
            })?;
            networks.push(parsed);
        }
        let rpz_file = profile
            .rpz_file
            .map(|p| if p.is_absolute() { p } else { base_dir.join(p) });
        let mut blocked_domains = Vec::with_capacity(profile.blocked_domains.len());
        for raw_domain in profile.blocked_domains {
            let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "profile `{}` has invalid blocked_domains entry `{raw_domain}`: {err}",
                    profile.name
                ))
            })?;
            blocked_domains.push(parsed);
        }
        let mut allowed_domains = Vec::with_capacity(profile.allowed_domains.len());
        for raw_domain in profile.allowed_domains {
            let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "profile `{}` has invalid allowed_domains entry `{raw_domain}`: {err}",
                    profile.name
                ))
            })?;
            allowed_domains.push(parsed);
        }
        let effective_group = profile
            .resolver_group
            .as_deref()
            .or(profile.resolver_profile.as_deref());
        if let Some(group_name) = effective_group {
            if group_name.trim().is_empty() {
                return Err(ServerError::ConfigValidation(format!(
                    "profile `{}` resolver_group must not be empty",
                    profile.name
                )));
            }
            let known = raw
                .forwarding
                .as_ref()
                .is_some_and(|fwd| fwd.groups.contains_key(group_name));
            if !known {
                return Err(ServerError::ConfigValidation(format!(
                    "profile `{}` references unknown resolver_group `{group_name}`",
                    profile.name
                )));
            }
        }
        if let Some(ref partition) = profile.cache_partition
            && partition.trim().is_empty()
        {
            return Err(ServerError::ConfigValidation(format!(
                "profile `{}` cache_partition must not be empty",
                profile.name
            )));
        }
        resolved_profiles.push(ResolvedProfileConfig {
            name: profile.name,
            networks,
            rpz_file,
            blocked_domains,
            allowed_domains,
            resolver_group: profile.resolver_group,
            cache_partition: profile.cache_partition,
            resolver_profile: profile.resolver_profile,
        });
    }

    // Validate shadowed/unreachable profiles (every network covered by earlier profiles).
    let mut prior_networks: Vec<ClientCidr> = Vec::new();
    for profile in &resolved_profiles {
        let effective = effective_profile_networks(&profile.networks)?;
        if !prior_networks.is_empty()
            && effective.iter().all(|inner| {
                prior_networks
                    .iter()
                    .any(|outer| cidr_covers(*outer, *inner))
            })
        {
            return Err(ServerError::ConfigValidation(format!(
                "profile `{}` is shadowed by earlier profiles and unreachable",
                profile.name
            )));
        }
        prior_networks.extend(effective);
    }

    let mut permitted_authoritative_clients =
        Vec::with_capacity(raw.access_control.permitted_authoritative_clients.len());
    for raw_cidr in raw.access_control.permitted_authoritative_clients {
        let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
            ServerError::ConfigValidation(format!(
                "access_control.permitted_authoritative_clients has invalid CIDR `{raw_cidr}`: {err}"
            ))
        })?;
        permitted_authoritative_clients.push(parsed);
    }
    let mut permitted_recursive_clients =
        Vec::with_capacity(raw.access_control.permitted_recursive_clients.len());
    for raw_cidr in raw.access_control.permitted_recursive_clients {
        let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
            ServerError::ConfigValidation(format!(
                "access_control.permitted_recursive_clients has invalid CIDR `{raw_cidr}`: {err}"
            ))
        })?;
        permitted_recursive_clients.push(parsed);
    }
    if let Some(ref default_name) = raw.access_control.default_profile
        && !seen_profiles.contains(default_name)
    {
        return Err(ServerError::ConfigValidation(format!(
            "access_control.default_profile `{default_name}` does not match any configured profile"
        )));
    }
    let unmatched_client_policy = match raw.access_control.unmatched_client_policy {
        Some(TomlUnmatchedClientPolicy::Refuse) => UnmatchedClientPolicy::Refuse,
        Some(TomlUnmatchedClientPolicy::AuthoritativeOnly) => {
            UnmatchedClientPolicy::AuthoritativeOnly
        }
        Some(TomlUnmatchedClientPolicy::AllowForwarding) => UnmatchedClientPolicy::AllowForwarding,
        None if resolved_profiles.is_empty() && raw.forwarding.is_some() => {
            UnmatchedClientPolicy::AllowForwarding
        }
        None => UnmatchedClientPolicy::AuthoritativeOnly,
    };
    let access_control = ResolvedAccessControl {
        permitted_authoritative_clients,
        permitted_recursive_clients,
        unmatched_client_policy,
        default_profile: raw.access_control.default_profile,
    };

    if raw.observability.decision_log_mode == Some(TomlDecisionLogMode::Sampled)
        && raw.observability.decision_sample_rate == 0
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.decision_sample_rate must be greater than zero when decision_log_mode = \"sampled\"",
        )));
    }
    if let Some(admin_addr) = raw.listeners.admin_http
        && !admin_addr.ip().is_loopback()
        && raw
            .observability
            .admin_auth_token
            .as_deref()
            .is_none_or(|t| t.trim().is_empty())
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.admin_auth_token is required when listeners.admin_http binds a non-loopback address",
        )));
    }

    if raw.security.rrl.ipv4_prefix > 32 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.rrl.ipv4_prefix must be between 0 and 32",
        )));
    }
    if raw.security.rrl.ipv6_prefix > 128 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.rrl.ipv6_prefix must be between 0 and 128",
        )));
    }
    if raw.security.rrl.max_buckets == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.rrl.max_buckets must be greater than zero",
        )));
    }
    let mut rebinding_allow_domains =
        Vec::with_capacity(raw.security.rebinding.allow_domains.len());
    for raw_domain in raw.security.rebinding.allow_domains {
        let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "security.rebinding.allow_domains has invalid domain `{raw_domain}`: {err}"
            ))
        })?;
        rebinding_allow_domains.push(parsed);
    }
    let mut rebinding_allow_cidrs = Vec::with_capacity(raw.security.rebinding.allow_cidrs.len());
    for raw_cidr in raw.security.rebinding.allow_cidrs {
        let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
            ServerError::ConfigValidation(format!(
                "security.rebinding.allow_cidrs has invalid CIDR `{raw_cidr}`: {err}"
            ))
        })?;
        rebinding_allow_cidrs.push(parsed);
    }
    if raw.security.ecs.ipv4_prefix > 32 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.ecs.ipv4_prefix must be between 0 and 32",
        )));
    }
    if raw.security.ecs.ipv6_prefix > 128 {
        return Err(ServerError::ConfigValidation(String::from(
            "security.ecs.ipv6_prefix must be between 0 and 128",
        )));
    }
    let mut ecs_allow_domains = Vec::with_capacity(raw.security.ecs.allow_domains.len());
    for raw_domain in raw.security.ecs.allow_domains {
        let parsed = Name::from_presentation(&raw_domain).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "security.ecs.allow_domains has invalid domain `{raw_domain}`: {err}"
            ))
        })?;
        ecs_allow_domains.push(parsed);
    }
    let mut ecs_allow_clients = Vec::with_capacity(raw.security.ecs.allow_clients.len());
    for raw_cidr in raw.security.ecs.allow_clients {
        let parsed: ClientCidr = raw_cidr.parse().map_err(|err| {
            ServerError::ConfigValidation(format!(
                "security.ecs.allow_clients has invalid CIDR `{raw_cidr}`: {err}"
            ))
        })?;
        ecs_allow_clients.push(parsed);
    }
    let security = ResolvedSecurityConfig {
        rrl: raw.security.rrl,
        cookies: raw.security.cookies,
        rebinding: RebindingConfig {
            enabled: raw.security.rebinding.enabled,
            allow_domains: rebinding_allow_domains,
            allow_cidrs: rebinding_allow_cidrs,
        },
        ecs: EcsConfig {
            enabled: raw.security.ecs.enabled,
            ipv4_prefix: raw.security.ecs.ipv4_prefix,
            ipv6_prefix: raw.security.ecs.ipv6_prefix,
            allow_domains: ecs_allow_domains,
            allow_clients: ecs_allow_clients,
        },
    };

    let mut secondary_zones = Vec::with_capacity(raw.secondary_zones.len());
    let mut seen_secondary: BTreeSet<(Option<String>, Name)> = BTreeSet::new();
    for sz in raw.secondary_zones {
        let origin = Name::from_presentation(&sz.origin).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "secondary_zones has invalid origin `{}`: {err}",
                sz.origin
            ))
        })?;
        if sz.primaries.is_empty() {
            return Err(ServerError::ConfigValidation(format!(
                "secondary_zones entry `{origin}` must list at least one primary address"
            )));
        }
        match sz.view {
            Some(ref vname) if !seen_views.contains(vname) => {
                return Err(ServerError::ConfigValidation(format!(
                    "secondary_zones `{origin}` references unknown view `{vname}`"
                )));
            }
            None if !resolved_views.is_empty() && default_count == 0 => {
                return Err(ServerError::ConfigValidation(format!(
                    "secondary_zones `{origin}` omits view, but no view sets default = true"
                )));
            }
            _ => {}
        }
        if !seen_secondary.insert((sz.view.clone(), origin.clone())) {
            let view_desc = sz.view.as_deref().unwrap_or("<default>");
            return Err(ServerError::ConfigValidation(format!(
                "duplicate secondary_zones entry for view `{view_desc}` and origin `{origin}`"
            )));
        }
        let tsig_key_name = match sz.tsig_key_name {
            Some(ref raw_name) => {
                let parsed = Name::from_presentation(raw_name).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "secondary_zones `{origin}` has invalid tsig_key_name `{raw_name}`: {err}"
                    ))
                })?;
                if sz.tsig_algorithm.is_none() {
                    return Err(ServerError::ConfigValidation(format!(
                        "secondary_zones `{origin}` requires tsig_algorithm when tsig_key_name is set"
                    )));
                }
                if let Some(ref alg) = sz.tsig_algorithm {
                    let norm = alg.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !matches!(norm.as_str(), "hmac-sha256" | "hmac-sha384" | "hmac-sha512") {
                        return Err(ServerError::ConfigValidation(format!(
                            "secondary_zones `{origin}` has unsupported tsig_algorithm `{alg}`"
                        )));
                    }
                }
                if let Some(ref b64) = sz.tsig_secret_b64 {
                    let decoded = dnsr_zone::decode_base64(b64).map_err(|err| {
                        ServerError::ConfigValidation(format!(
                            "secondary_zones `{origin}` has invalid tsig_secret_b64: {err}"
                        ))
                    })?;
                    if decoded.is_empty() {
                        return Err(ServerError::ConfigValidation(format!(
                            "secondary_zones `{origin}` tsig_secret_b64 must not be empty"
                        )));
                    }
                }
                Some(parsed)
            }
            None => {
                if sz.tsig_algorithm.is_some() || sz.tsig_secret_b64.is_some() {
                    return Err(ServerError::ConfigValidation(format!(
                        "secondary_zones `{origin}` sets tsig_algorithm or tsig_secret_b64 without tsig_key_name"
                    )));
                }
                None
            }
        };
        let storage_dir = if sz.storage_dir.is_absolute() {
            sz.storage_dir
        } else {
            base_dir.join(sz.storage_dir)
        };
        secondary_zones.push(ResolvedSecondaryZoneConfig {
            origin,
            primaries: sz.primaries,
            view: sz.view,
            tsig_key_name,
            tsig_algorithm: sz.tsig_algorithm,
            tsig_secret_b64: sz.tsig_secret_b64,
            storage_dir,
            refresh_override_secs: sz.refresh_override_secs,
        });
    }

    let mut update_acls = Vec::with_capacity(raw.update_acls.len());
    for acl in raw.update_acls {
        let zone = Name::from_presentation(&acl.zone).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "update_acls has invalid zone `{}`: {err}",
                acl.zone
            ))
        })?;
        if let Some(ref vname) = acl.view
            && !seen_views.contains(vname)
        {
            return Err(ServerError::ConfigValidation(format!(
                "update_acls `{zone}` references unknown view `{vname}`"
            )));
        }
        let key_name = Name::from_presentation(&acl.key_name).map_err(|err| {
            ServerError::ConfigValidation(format!(
                "update_acls `{zone}` has invalid key_name `{}`: {err}",
                acl.key_name
            ))
        })?;
        let alg_norm = acl
            .tsig_algorithm
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !matches!(
            alg_norm.as_str(),
            "hmac-sha256" | "hmac-sha384" | "hmac-sha512"
        ) {
            return Err(ServerError::ConfigValidation(format!(
                "update_acls `{zone}` has unsupported tsig_algorithm `{}`",
                acl.tsig_algorithm
            )));
        }
        if let Some(ref b64) = acl.tsig_secret_b64 {
            let decoded = dnsr_zone::decode_base64(b64).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "update_acls `{zone}` has invalid tsig_secret_b64: {err}"
                ))
            })?;
            if decoded.is_empty() {
                return Err(ServerError::ConfigValidation(format!(
                    "update_acls `{zone}` tsig_secret_b64 must not be empty"
                )));
            }
        }
        let scope = match acl.scope.trim().to_ascii_lowercase().as_str() {
            "zonesub" => {
                if acl.owner.is_some() {
                    return Err(ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` scope `zonesub` must not specify `owner`"
                    )));
                }
                dnsr_authoritative::UpdateOwnerScope::ZoneSub
            }
            "exact" => {
                let raw_owner = acl.owner.as_deref().ok_or_else(|| {
                    ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` scope `exact` requires `owner`"
                    ))
                })?;
                let parsed = Name::from_presentation(raw_owner).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` has invalid owner `{raw_owner}`: {err}"
                    ))
                })?;
                if !parsed.as_name_ref().is_subdomain_of(zone.as_name_ref()) {
                    return Err(ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` owner `{parsed}` is outside zone"
                    )));
                }
                dnsr_authoritative::UpdateOwnerScope::ExactOwner(parsed)
            }
            "subdomain" => {
                let raw_owner = acl.owner.as_deref().ok_or_else(|| {
                    ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` scope `subdomain` requires `owner`"
                    ))
                })?;
                let parsed = Name::from_presentation(raw_owner).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` has invalid owner `{raw_owner}`: {err}"
                    ))
                })?;
                if !parsed.as_name_ref().is_subdomain_of(zone.as_name_ref()) {
                    return Err(ServerError::ConfigValidation(format!(
                        "update_acls `{zone}` owner `{parsed}` is outside zone"
                    )));
                }
                dnsr_authoritative::UpdateOwnerScope::Subdomain(parsed)
            }
            other => {
                return Err(ServerError::ConfigValidation(format!(
                    "update_acls `{zone}` has unsupported scope `{other}` (expected zonesub|exact|subdomain)"
                )));
            }
        };
        let mut allowed_types = Vec::with_capacity(acl.allowed_types.len());
        for raw_t in &acl.allowed_types {
            let rt = dnsr_zone::parse_record_type(raw_t).map_err(|msg| {
                ServerError::ConfigValidation(format!(
                    "update_acls `{zone}` has invalid allowed_types entry `{raw_t}`: {msg}"
                ))
            })?;
            allowed_types.push(rt);
        }
        update_acls.push(ResolvedUpdateAclConfig {
            zone,
            view: acl.view,
            key_name,
            tsig_algorithm: alg_norm,
            tsig_secret_b64: acl.tsig_secret_b64,
            scope,
            allowed_types,
        });
    }

    let dns64 = match raw.dns64 {
        Some(d) => {
            let prefix_raw = d.prefix.trim();
            let prefix_no_len = prefix_raw.strip_suffix("/96").unwrap_or(prefix_raw);
            let prefix: std::net::Ipv6Addr = prefix_no_len.parse().map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "dns64.prefix `{}` is not a valid IPv6 /96 prefix: {err}",
                    d.prefix
                ))
            })?;
            let mut clients = Vec::with_capacity(d.clients.len());
            for c in &d.clients {
                let parsed: ClientCidr = c.parse().map_err(|err| {
                    ServerError::ConfigValidation(format!("dns64.clients invalid `{c}`: {err}"))
                })?;
                clients.push(parsed);
            }
            let mut exclude_suffixes = Vec::with_capacity(d.exclude_suffixes.len());
            for s in &d.exclude_suffixes {
                let parsed = Name::from_presentation(s).map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "dns64.exclude_suffixes invalid `{s}`: {err}"
                    ))
                })?;
                exclude_suffixes.push(parsed);
            }
            let mut exclude_mapped = Vec::with_capacity(d.exclude_mapped.len());
            for m in &d.exclude_mapped {
                let parsed: ClientCidr = m.parse().map_err(|err| {
                    ServerError::ConfigValidation(format!(
                        "dns64.exclude_mapped invalid `{m}`: {err}"
                    ))
                })?;
                exclude_mapped.push(parsed);
            }
            let cfg = Dns64Config {
                enabled: d.enabled,
                prefix,
                clients,
                exclude_suffixes,
                exclude_mapped,
            };
            if !cfg.is_valid_prefix() {
                return Err(ServerError::ConfigValidation(format!(
                    "dns64.prefix `{}` must have bottom 32 bits zero (/96)",
                    d.prefix
                )));
            }
            Some(cfg)
        }
        None => None,
    };

    let lkg_state_path = raw
        .lkg_state_path
        .map(|p| if p.is_absolute() { p } else { base_dir.join(p) });
    let dynamic_state_dir = raw
        .dynamic_state_dir
        .map(|p| if p.is_absolute() { p } else { base_dir.join(p) });

    let reload_serial_policy = raw.reload_serial_policy.unwrap_or(match raw.serial_policy {
        SerialPolicy::MonotonicEnforce => ReloadSerialPolicy::MonotonicEnforce,
        SerialPolicy::AcceptDocument | SerialPolicy::AutoBumpOnRollback => {
            ReloadSerialPolicy::AcceptDocument
        }
    });
    let rollback_serial_policy = raw
        .rollback_serial_policy
        .unwrap_or(match raw.serial_policy {
            SerialPolicy::AutoBumpOnRollback => RollbackSerialPolicy::AutoBump,
            SerialPolicy::AcceptDocument | SerialPolicy::MonotonicEnforce => {
                RollbackSerialPolicy::Preserve
            }
        });

    Ok(ResolvedConfig {
        schema_version: raw.schema_version,
        listeners: raw.listeners,
        views: resolved_views,
        observability: raw.observability,
        forwarding: raw.forwarding,
        profiles: resolved_profiles,
        access_control,
        lkg_state_path,
        dynamic_state_dir,
        serial_policy: raw.serial_policy,
        reload_serial_policy,
        rollback_serial_policy,
        security,
        identity: raw.identity,
        secondary_zones,
        update_acls,
        dns64,
    })
}

fn effective_profile_networks(networks: &[ClientCidr]) -> Result<Vec<ClientCidr>, ServerError> {
    if networks.is_empty() {
        Ok(vec![
            "0.0.0.0/0".parse().map_err(|err| {
                ServerError::ConfigValidation(format!("internal IPv4 wildcard CIDR: {err}"))
            })?,
            "::/0".parse().map_err(|err| {
                ServerError::ConfigValidation(format!("internal IPv6 wildcard CIDR: {err}"))
            })?,
        ])
    } else {
        Ok(networks.to_vec())
    }
}

fn cidr_covers(outer: ClientCidr, inner: ClientCidr) -> bool {
    match (outer, inner) {
        (
            ClientCidr::V4 { prefix: out_p, .. },
            ClientCidr::V4 {
                addr: in_addr,
                prefix: in_p,
            },
        ) => out_p <= in_p && outer.contains(std::net::IpAddr::V4(in_addr)),
        (
            ClientCidr::V6 { prefix: out_p, .. },
            ClientCidr::V6 {
                addr: in_addr,
                prefix: in_p,
            },
        ) => out_p <= in_p && outer.contains(std::net::IpAddr::V6(in_addr)),
        _ => false,
    }
}

/// Computes a semantic diff between two validated configurations.
#[must_use]
pub fn diff_configs(old: &ResolvedConfig, new: &ResolvedConfig) -> ConfigDiff {
    let ResolvedConfig {
        schema_version: old_schema_version,
        listeners: old_listeners,
        views: old_views,
        observability: old_observability,
        forwarding: old_forwarding,
        profiles: old_profiles,
        access_control: old_access_control,
        lkg_state_path: old_lkg_state_path,
        dynamic_state_dir: old_dynamic_state_dir,
        serial_policy: old_serial_policy,
        reload_serial_policy: old_reload_serial_policy,
        rollback_serial_policy: old_rollback_serial_policy,
        security: old_security,
        identity: old_identity,
        secondary_zones: old_secondary_zones,
        update_acls: old_update_acls,
        dns64: old_dns64,
    } = old;
    let ResolvedConfig {
        schema_version: new_schema_version,
        listeners: new_listeners,
        views: new_views,
        observability: new_observability,
        forwarding: new_forwarding,
        profiles: new_profiles,
        access_control: new_access_control,
        lkg_state_path: new_lkg_state_path,
        dynamic_state_dir: new_dynamic_state_dir,
        serial_policy: new_serial_policy,
        reload_serial_policy: new_reload_serial_policy,
        rollback_serial_policy: new_rollback_serial_policy,
        security: new_security,
        identity: new_identity,
        secondary_zones: new_secondary_zones,
        update_acls: new_update_acls,
        dns64: new_dns64,
    } = new;

    let ListenersConfig {
        udp: old_udp,
        tcp: old_tcp,
        dot: old_dot,
        dot_cert_file: _,
        dot_key_file: _,
        doh: old_doh,
        admin_http: old_admin_http,
        max_in_flight: old_max_in_flight,
        max_tcp_connections: old_max_tcp_connections,
        tcp_idle_timeout_ms: old_tcp_idle_timeout_ms,
        tcp_read_timeout_ms: old_tcp_read_timeout_ms,
        udp_workers: old_udp_workers,
    } = old_listeners;
    let ListenersConfig {
        udp: new_udp,
        tcp: new_tcp,
        dot: new_dot,
        dot_cert_file: _,
        dot_key_file: _,
        doh: new_doh,
        admin_http: new_admin_http,
        max_in_flight: new_max_in_flight,
        max_tcp_connections: new_max_tcp_connections,
        tcp_idle_timeout_ms: new_tcp_idle_timeout_ms,
        tcp_read_timeout_ms: new_tcp_read_timeout_ms,
        udp_workers: new_udp_workers,
    } = new_listeners;

    let ObservabilityConfig {
        enabled: old_obs_enabled,
        event_queue_capacity: old_obs_cap,
        diagnostics_enabled: old_diag_enabled,
        decision_log_mode: old_dec_mode,
        decision_sample_rate: old_dec_sample,
        client_redaction: old_client_redaction,
        redact_qname: old_redact_qname,
        admin_auth_token: old_auth_token,
    } = old_observability;
    let ObservabilityConfig {
        enabled: new_obs_enabled,
        event_queue_capacity: new_obs_cap,
        diagnostics_enabled: new_diag_enabled,
        decision_log_mode: new_dec_mode,
        decision_sample_rate: new_dec_sample,
        client_redaction: new_client_redaction,
        redact_qname: new_redact_qname,
        admin_auth_token: new_auth_token,
    } = new_observability;

    let mut restart_required_fields = Vec::new();
    let schema_version_changed = old_schema_version != new_schema_version;
    if schema_version_changed {
        restart_required_fields.push("schema_version");
    }

    let udp_changed = old_udp != new_udp;
    if udp_changed {
        restart_required_fields.push("listeners.udp");
    }
    let tcp_changed = old_tcp != new_tcp;
    if tcp_changed {
        restart_required_fields.push("listeners.tcp");
    }
    let dot_changed = old_dot != new_dot;
    if dot_changed {
        restart_required_fields.push("listeners.dot");
    }
    let doh_changed = old_doh
        .as_ref()
        .map(|d| (d.listen, d.path.as_str(), d.cert_pem.is_some()))
        != new_doh
            .as_ref()
            .map(|d| (d.listen, d.path.as_str(), d.cert_pem.is_some()));
    if doh_changed {
        restart_required_fields.push("listeners.doh");
    }
    let admin_http_changed = old_admin_http != new_admin_http;
    if admin_http_changed {
        restart_required_fields.push("listeners.admin_http");
    }
    let listeners_changed = udp_changed || tcp_changed || admin_http_changed;

    if old.uses_async_pipeline() != new.uses_async_pipeline() {
        restart_required_fields.push("pipeline_mode");
    }
    let forwarding_changed = old_forwarding != new_forwarding;
    let profiles_changed = old_profiles != new_profiles;
    let access_control_changed = old_access_control != new_access_control;
    let lkg_state_path_changed = old_lkg_state_path != new_lkg_state_path;
    if old_dynamic_state_dir != new_dynamic_state_dir {
        restart_required_fields.push("dynamic_state_dir");
    }
    let serial_policy_changed = old_serial_policy != new_serial_policy
        || old_reload_serial_policy != new_reload_serial_policy
        || old_rollback_serial_policy != new_rollback_serial_policy;
    if old_security.rrl != new_security.rrl {
        restart_required_fields.push("security.rrl");
    }
    if old_security.cookies != new_security.cookies {
        restart_required_fields.push("security.cookies");
    }
    let rebinding_changed = old_security.rebinding != new_security.rebinding;
    let ecs_changed = old_security.ecs != new_security.ecs;
    let identity_changed = old_identity != new_identity;
    let secondary_zones_changed = old_secondary_zones != new_secondary_zones;
    if secondary_zones_changed {
        restart_required_fields.push("secondary_zones");
    }
    let update_acls_changed = old_update_acls != new_update_acls;
    let dns64_changed = old_dns64 != new_dns64;

    let max_in_flight_changed = old_max_in_flight != new_max_in_flight;
    if max_in_flight_changed {
        restart_required_fields.push("listeners.max_in_flight");
    }
    let max_tcp_conns_changed = old_max_tcp_connections != new_max_tcp_connections;
    if max_tcp_conns_changed {
        restart_required_fields.push("listeners.max_tcp_connections");
    }
    let udp_workers_changed = old_udp_workers != new_udp_workers;
    if udp_workers_changed {
        restart_required_fields.push("listeners.udp_workers");
    }
    let limits_changed = max_in_flight_changed || max_tcp_conns_changed || udp_workers_changed;

    let idle_timeout_changed = old_tcp_idle_timeout_ms != new_tcp_idle_timeout_ms;
    if idle_timeout_changed {
        restart_required_fields.push("listeners.tcp_idle_timeout_ms");
    }
    let read_timeout_changed = old_tcp_read_timeout_ms != new_tcp_read_timeout_ms;
    if read_timeout_changed {
        restart_required_fields.push("listeners.tcp_read_timeout_ms");
    }
    let timeouts_changed = idle_timeout_changed || read_timeout_changed;

    let obs_enabled_changed = old_obs_enabled != new_obs_enabled;
    if obs_enabled_changed {
        restart_required_fields.push("observability.enabled");
    }
    let obs_cap_changed = old_obs_cap != new_obs_cap;
    if obs_cap_changed {
        restart_required_fields.push("observability.event_queue_capacity");
    }
    let diag_changed = old_diag_enabled != new_diag_enabled;
    if diag_changed {
        restart_required_fields.push("observability.diagnostics_enabled");
    }
    let dec_mode_changed = old_dec_mode != new_dec_mode;
    if dec_mode_changed {
        restart_required_fields.push("observability.decision_log_mode");
    }
    let dec_sample_changed = old_dec_sample != new_dec_sample;
    if dec_sample_changed {
        restart_required_fields.push("observability.decision_sample_rate");
    }
    let redaction_changed = old_client_redaction != new_client_redaction;
    if redaction_changed {
        restart_required_fields.push("observability.client_redaction");
    }
    let redact_qname_changed = old_redact_qname != new_redact_qname;
    if redact_qname_changed {
        restart_required_fields.push("observability.redact_qname");
    }
    let auth_token_changed = old_auth_token != new_auth_token;
    if auth_token_changed {
        restart_required_fields.push("observability.admin_auth_token");
    }
    let observability_changed = obs_enabled_changed
        || obs_cap_changed
        || diag_changed
        || dec_mode_changed
        || dec_sample_changed
        || redaction_changed
        || redact_qname_changed
        || auth_token_changed;

    let mut views_added = Vec::new();
    let mut views_removed = Vec::new();
    let mut views_modified = Vec::new();

    for old_view in old_views {
        match new_views.iter().find(|v| v.name == old_view.name) {
            None => views_removed.push(old_view.name.clone()),
            Some(new_view) if new_view != old_view => views_modified.push(old_view.name.clone()),
            Some(_) => {}
        }
    }
    for new_view in new_views {
        if !old_views.iter().any(|v| v.name == new_view.name) {
            views_added.push(new_view.name.clone());
        }
    }

    let old_shared: Vec<&str> = old_views
        .iter()
        .map(|v| v.name.as_str())
        .filter(|name| new_views.iter().any(|nv| nv.name == *name))
        .collect();
    let new_shared: Vec<&str> = new_views
        .iter()
        .map(|v| v.name.as_str())
        .filter(|name| old_views.iter().any(|ov| ov.name == *name))
        .collect();
    let views_reordered = old_shared != new_shared;

    ConfigDiff {
        schema_version_changed,
        listeners_changed,
        limits_changed,
        timeouts_changed,
        observability_changed,
        forwarding_changed,
        profiles_changed,
        access_control_changed,
        lkg_state_path_changed,
        serial_policy_changed,
        rebinding_changed,
        ecs_changed,
        identity_changed,
        secondary_zones_changed,
        update_acls_changed,
        dns64_changed,
        restart_required_fields,
        views_added,
        views_removed,
        views_modified,
        views_reordered,
    }
}

/// Per-zone generation tracking map keyed by `(view_name, origin, class)`.
pub type ZoneGenMap = HashMap<(String, Name, RecordClass), ZoneGeneration>;

/// Cached compiled zone state enabling unchanged zone reuse across hot reloads.
#[derive(Debug, Clone)]
pub struct CompiledZoneState {
    /// Exact zone file source used to detect unchanged zones without recompiling.
    pub content: Arc<str>,
    /// Active publication generation metadata for this zone.
    pub generation: ZoneGeneration,
    /// Immutable compiled zone snapshot (reused by `Arc` when source is unchanged).
    pub snapshot: Arc<ZoneSnapshot>,
}

/// Map of compiled zone states keyed by `(view_name, origin, class)`.
pub type ZoneStateMap = HashMap<(String, Name, RecordClass), CompiledZoneState>;

/// Compatibility key governing whether a warm [`DnsCache`] survives a hot reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ForwardingCacheKey {
    pub upstreams: Vec<SocketAddr>,
    pub cache_max_entries: usize,
    pub serve_stale: bool,
    pub serve_stale_max_secs: u32,
}

impl ForwardingCacheKey {
    pub(crate) fn from_config(fwd: &ForwardingConfig) -> Self {
        Self {
            upstreams: fwd.upstreams.clone(),
            cache_max_entries: fwd.cache_max_entries,
            serve_stale: fwd.serve_stale,
            serve_stale_max_secs: if fwd.serve_stale {
                fwd.serve_stale_max_secs
            } else {
                0
            },
        }
    }
}

pub(crate) fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Fully validated, compiled serving candidate produced by [`compile_candidate`].
#[derive(Debug)]
pub struct CompiledCandidate {
    /// Compiled authoritative view router ready for atomic publication.
    pub router: Arc<ViewRouter>,
    /// Per-zone compiled snapshot cache enabling unchanged zone reuse across reloads.
    pub zone_states: ZoneStateMap,
    /// Per-zone publication generation metadata.
    pub zone_generations: ZoneGenMap,
    /// Compiled CIDR-scoped protective client profiles (including parsed RPZ policies).
    pub profiles: Vec<ClientProfile>,
    /// Inlined zone file contents keyed by normalized resolved path string.
    pub inlined_zones: BTreeMap<String, String>,
    /// Inlined RPZ file contents keyed by normalized resolved path string.
    pub inlined_rpz: BTreeMap<String, String>,
}

/// Source backing zone and RPZ file reads during candidate compilation.
#[derive(Debug, Clone, Copy)]
pub enum CompilationSource<'a> {
    /// Read zone and RPZ master files from the live filesystem.
    Filesystem,
    /// Read exclusively from inlined bundle maps (never falls back to live disk files).
    Embedded {
        /// Inlined zone master file contents keyed by [`normalize_bundle_key`].
        zones: &'a BTreeMap<String, String>,
        /// Inlined RPZ master file contents keyed by [`normalize_bundle_key`].
        rpz: &'a BTreeMap<String, String>,
    },
}

/// Validated deployment combining resolved configuration, compiled candidate, and startup
/// revision/recovery provenance.
#[derive(Debug)]
pub struct ValidatedDeployment {
    /// Validated server configuration (with any CLI/env overrides applied).
    pub config: ResolvedConfig,
    /// Pre-compiled authoritative views, profiles, RPZ rules, and inlined bundle sources.
    pub candidate: CompiledCandidate,
    /// Initial publication revision (`1` on fresh start, preserved bundle revision on recovery).
    pub initial_publication_revision: u64,
    /// Initial content revision (`1` on fresh start, preserved bundle revision on recovery).
    pub initial_content_revision: u64,
    /// `true` when loaded from a last-known-good recovery bundle.
    pub recovered_from_lkg: bool,
    /// Diagnostic error summary explaining why primary startup failed, if recovered.
    pub fallback_reason: Option<String>,
}

struct CandidateParts {
    router: ViewRouter,
    zone_states: ZoneStateMap,
    zone_generations: ZoneGenMap,
    profiles: Vec<ClientProfile>,
    inlined_zones: BTreeMap<String, String>,
    inlined_rpz: BTreeMap<String, String>,
}

/// Normalizes a filesystem path into a canonical `/`-separated bundle key with `.` and `..`
/// components resolved lexically.
#[must_use]
pub fn normalize_bundle_key(path: &Path) -> String {
    use std::path::Component;

    let mut parts: Vec<String> = Vec::new();
    let mut prefix = String::new();
    let mut is_abs = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix = p.as_os_str().to_string_lossy().replace('\\', "/");
            }
            Component::RootDir => {
                is_abs = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = parts.last()
                    && last != ".."
                {
                    let _ = parts.pop();
                } else if !is_abs {
                    parts.push(String::from(".."));
                }
            }
            Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
        }
    }
    let joined = parts.join("/");
    if is_abs {
        format!("{prefix}/{joined}")
    } else if !prefix.is_empty() {
        format!("{prefix}{joined}")
    } else {
        joined
    }
}

fn validate_resolved_invariants(cfg: &ResolvedConfig) -> Result<(), ServerError> {
    if cfg.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ServerError::ConfigValidation(format!(
            "unsupported schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
            cfg.schema_version
        )));
    }
    if cfg.listeners.max_in_flight == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.max_in_flight must be greater than zero",
        )));
    }
    if cfg.listeners.max_tcp_connections == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.max_tcp_connections must be greater than zero",
        )));
    }
    if cfg.listeners.tcp_idle_timeout_ms == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.tcp_idle_timeout_ms must be greater than zero",
        )));
    }
    if cfg.listeners.tcp_read_timeout_ms == 0 {
        return Err(ServerError::ConfigValidation(String::from(
            "listeners.tcp_read_timeout_ms must be greater than zero",
        )));
    }
    if cfg.listeners.udp_workers == 0 || cfg.listeners.udp_workers > MAX_UDP_WORKERS {
        return Err(ServerError::ConfigValidation(format!(
            "listeners.udp_workers must be between 1 and {MAX_UDP_WORKERS}"
        )));
    }

    let mut seen_views: BTreeSet<&str> = BTreeSet::new();
    let mut default_count: usize = 0;
    for view in &cfg.views {
        if view.name.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "view name must not be empty",
            )));
        }
        if !seen_views.insert(view.name.as_str()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate view name `{}`",
                view.name
            )));
        }
        if view.is_default {
            default_count = default_count.saturating_add(1);
            if default_count > 1 {
                return Err(ServerError::ConfigValidation(String::from(
                    "at most one view may set default = true",
                )));
            }
        }
    }

    if let Some(ref fwd) = cfg.forwarding {
        if fwd.upstreams.is_empty() && fwd.groups.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding requires non-empty `upstreams` or at least one entry in `groups`",
            )));
        }
        if fwd.timeout_ms == 0 {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding.timeout_ms must be greater than zero",
            )));
        }
        if fwd.cache_max_entries == 0 {
            return Err(ServerError::ConfigValidation(String::from(
                "forwarding.cache_max_entries must be greater than zero",
            )));
        }
        for (gname, gcfg) in &fwd.groups {
            if gname.trim().is_empty() {
                return Err(ServerError::ConfigValidation(String::from(
                    "forwarding.groups key must not be empty",
                )));
            }
            if gcfg.upstreams.is_empty() {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.upstreams must not be empty"
                )));
            }
            if gcfg.timeout_ms == Some(0) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.timeout_ms must be greater than zero"
                )));
            }
            if gcfg.cache_max_entries == Some(0) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.groups.{gname}.cache_max_entries must be greater than zero"
                )));
            }
        }
        for rule in &fwd.rules {
            let _ = Name::from_presentation(&rule.suffix).map_err(|err| {
                ServerError::ConfigValidation(format!(
                    "forwarding.rules suffix `{}` is invalid: {err}",
                    rule.suffix
                ))
            })?;
            if !fwd.groups.contains_key(&rule.group) {
                return Err(ServerError::ConfigValidation(format!(
                    "forwarding.rules references unknown upstream group `{}`",
                    rule.group
                )));
            }
        }
    }

    let mut seen_profiles: BTreeSet<&str> = BTreeSet::new();
    let mut prior_networks: Vec<ClientCidr> = Vec::new();
    for profile in &cfg.profiles {
        if profile.name.is_empty() {
            return Err(ServerError::ConfigValidation(String::from(
                "profile name must not be empty",
            )));
        }
        if !seen_profiles.insert(profile.name.as_str()) {
            return Err(ServerError::ConfigValidation(format!(
                "duplicate profile name `{}`",
                profile.name
            )));
        }
        let effective_group = profile
            .resolver_group
            .as_deref()
            .or(profile.resolver_profile.as_deref());
        if let Some(group_name) = effective_group {
            if group_name.trim().is_empty() {
                return Err(ServerError::ConfigValidation(format!(
                    "profile `{}` resolver_group must not be empty",
                    profile.name
                )));
            }
            let known = cfg
                .forwarding
                .as_ref()
                .is_some_and(|fwd| fwd.groups.contains_key(group_name));
            if !known {
                return Err(ServerError::ConfigValidation(format!(
                    "profile `{}` references unknown resolver_group `{group_name}`",
                    profile.name
                )));
            }
        }
        if let Some(ref partition) = profile.cache_partition
            && partition.trim().is_empty()
        {
            return Err(ServerError::ConfigValidation(format!(
                "profile `{}` cache_partition must not be empty",
                profile.name
            )));
        }
        let effective = effective_profile_networks(&profile.networks)?;
        if !prior_networks.is_empty()
            && effective.iter().all(|inner| {
                prior_networks
                    .iter()
                    .any(|outer| cidr_covers(*outer, *inner))
            })
        {
            return Err(ServerError::ConfigValidation(format!(
                "profile `{}` is shadowed by earlier profiles and unreachable",
                profile.name
            )));
        }
        prior_networks.extend(effective);
    }

    if let Some(ref default_name) = cfg.access_control.default_profile
        && !seen_profiles.contains(default_name.as_str())
    {
        return Err(ServerError::ConfigValidation(format!(
            "access_control.default_profile `{default_name}` does not match any configured profile"
        )));
    }

    if cfg.observability.decision_log_mode == Some(TomlDecisionLogMode::Sampled)
        && cfg.observability.decision_sample_rate == 0
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.decision_sample_rate must be greater than zero when decision_log_mode = \"sampled\"",
        )));
    }
    if let Some(admin_addr) = cfg.listeners.admin_http
        && !admin_addr.ip().is_loopback()
        && cfg
            .observability
            .admin_auth_token
            .as_deref()
            .is_none_or(|t| t.trim().is_empty())
    {
        return Err(ServerError::ConfigValidation(String::from(
            "observability.admin_auth_token is required when listeners.admin_http binds a non-loopback address",
        )));
    }

    Ok(())
}

fn compile_candidate_inner(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    prev_gens: Option<&ZoneGenMap>,
    now_epoch_secs: u64,
    source: CompilationSource<'_>,
) -> Result<CandidateParts, ServerError> {
    validate_resolved_invariants(cfg)?;

    let limits = ZoneLimits::DEFAULT;
    let mut named_views: Vec<DnsView> = Vec::new();
    let mut default_view: Option<DnsView> = None;
    let mut next_states: ZoneStateMap = HashMap::new();
    let mut next_gens: ZoneGenMap = HashMap::new();
    let mut inlined_zones: BTreeMap<String, String> = BTreeMap::new();

    for view_cfg in &cfg.views {
        let catalog = ZoneCatalog::new();
        for zone_entry in &view_cfg.zones {
            let override_key = normalize_bundle_key(&zone_entry.file);
            let content = match source {
                CompilationSource::Filesystem => {
                    read_bounded_utf8(&zone_entry.file, limits.max_file_bytes).map_err(
                        |message| ServerError::ZoneLoad {
                            path: zone_entry.file.clone(),
                            message,
                        },
                    )?
                }
                CompilationSource::Embedded { zones, .. } => zones
                    .get(&override_key)
                    .cloned()
                    .ok_or_else(|| ServerError::ZoneLoad {
                        path: zone_entry.file.clone(),
                        message: format!("missing embedded zone content for key `{override_key}`"),
                    })?,
            };
            let key = (
                view_cfg.name.clone(),
                zone_entry.origin.clone(),
                zone_entry.class,
            );
            let (snapshot, generation, stored_content) = if let Some(prev_entry) =
                prev_zones.and_then(|map| map.get(&key))
                && prev_entry.content.as_ref() == content.as_str()
            {
                (
                    Arc::clone(&prev_entry.snapshot),
                    prev_entry.generation,
                    Arc::clone(&prev_entry.content),
                )
            } else {
                let doc = parse_zone(&content, &zone_entry.origin, zone_entry.class, limits)
                    .map_err(|err| ServerError::ZoneLoad {
                        path: zone_entry.file.clone(),
                        message: err.to_string(),
                    })?;
                let validation = validate_zone(&doc, limits);
                if !validation.is_valid() {
                    let first_msg = validation
                        .errors()
                        .next()
                        .map_or("validation failed", |d| d.message.as_str());
                    return Err(ServerError::ZoneLoad {
                        path: zone_entry.file.clone(),
                        message: format!("invalid zone: {first_msg}"),
                    });
                }
                let serial = extract_soa_serial(&doc).unwrap_or(Serial::new(0));
                if cfg.reload_serial_policy == ReloadSerialPolicy::MonotonicEnforce
                    && let Some(prev_entry) = prev_zones.and_then(|map| map.get(&key))
                    && serial.rfc1982_cmp(prev_entry.generation.serial)
                        != Some(std::cmp::Ordering::Greater)
                {
                    return Err(ServerError::ConfigValidation(format!(
                        "view `{}` zone `{}` SOA serial {} is not strictly greater than previous serial {} (RFC 1982)",
                        view_cfg.name,
                        zone_entry.origin,
                        serial.to_u32(),
                        prev_entry.generation.serial.to_u32(),
                    )));
                }
                let next_id = prev_zones
                    .and_then(|map| map.get(&key))
                    .map(|entry| entry.generation.id.saturating_add(1))
                    .or_else(|| {
                        prev_gens
                            .and_then(|map| map.get(&key))
                            .map(|g| g.id.saturating_add(1))
                    })
                    .unwrap_or(1);
                let generation = ZoneGeneration::new(next_id, serial, now_epoch_secs);
                let snapshot = compile_snapshot(&doc, generation, limits).map_err(|err| {
                    ServerError::ZoneLoad {
                        path: zone_entry.file.clone(),
                        message: err.to_string(),
                    }
                })?;
                (snapshot, generation, Arc::<str>::from(content))
            };
            catalog
                .insert_or_publish(Arc::clone(&snapshot))
                .map_err(|err| ServerError::ZoneLoad {
                    path: zone_entry.file.clone(),
                    message: err.to_string(),
                })?;
            inlined_zones.insert(override_key, stored_content.as_ref().to_owned());
            next_gens.insert(key.clone(), generation);
            next_states.insert(
                key,
                CompiledZoneState {
                    content: stored_content,
                    generation,
                    snapshot,
                },
            );
        }

        let engine = AuthoritativeEngine::new_frozen(catalog, AuthoritativeConfig::default())
            .with_identity(ChaosIdentity {
                version: cfg.identity.chaos_version.clone(),
                hostname: cfg.identity.chaos_hostname.clone(),
            });
        let dns_view = DnsView::new(
            view_cfg.name.clone(),
            view_cfg.match_clients.clone(),
            engine,
        );
        if view_cfg.is_default {
            default_view = Some(dns_view);
        } else {
            named_views.push(dns_view);
        }
    }

    let (profiles, inlined_rpz) = compile_profiles_with_source(cfg, 1, source)?;
    Ok(CandidateParts {
        router: ViewRouter::new(named_views, default_view),
        zone_states: next_states,
        zone_generations: next_gens,
        profiles,
        inlined_zones,
        inlined_rpz,
    })
}

/// Validates and compiles all views, zones, profiles, RPZ files, forwarding, access control, and
/// observability invariants from the filesystem into one canonical [`CompiledCandidate`], reusing
/// unchanged [`Arc<ZoneSnapshot>`] instances from `prev_zones`.
pub fn compile_candidate(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    now_epoch_secs: u64,
) -> Result<CompiledCandidate, ServerError> {
    compile_candidate_from_source(
        cfg,
        prev_zones,
        now_epoch_secs,
        CompilationSource::Filesystem,
    )
}

/// Compiles `cfg` from the filesystem into a fresh [`ValidatedDeployment`] at revision `1`.
pub fn compile_deployment(
    cfg: ResolvedConfig,
    now_epoch_secs: u64,
) -> Result<ValidatedDeployment, ServerError> {
    let candidate = compile_candidate(&cfg, None, now_epoch_secs)?;
    Ok(ValidatedDeployment {
        config: cfg,
        candidate,
        initial_publication_revision: 1,
        initial_content_revision: 1,
        recovered_from_lkg: false,
        fallback_reason: None,
    })
}

/// Validates and compiles a [`CompiledCandidate`] from an explicit [`CompilationSource`].
pub fn compile_candidate_from_source(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    now_epoch_secs: u64,
    source: CompilationSource<'_>,
) -> Result<CompiledCandidate, ServerError> {
    let parts = compile_candidate_inner(cfg, prev_zones, None, now_epoch_secs, source)?;
    Ok(CompiledCandidate {
        router: Arc::new(parts.router),
        zone_states: parts.zone_states,
        zone_generations: parts.zone_generations,
        profiles: parts.profiles,
        inlined_zones: parts.inlined_zones,
        inlined_rpz: parts.inlined_rpz,
    })
}

/// Validates and compiles a [`CompiledCandidate`] using optional inlined zone and RPZ file
/// content overrides keyed by normalized path string.
///
/// When both maps are `Some`, compiles strictly under [`CompilationSource::Embedded`] without
/// touching the filesystem.
pub fn compile_candidate_with_inlined(
    cfg: &ResolvedConfig,
    prev_zones: Option<&ZoneStateMap>,
    now_epoch_secs: u64,
    zone_overrides: Option<&BTreeMap<String, String>>,
    rpz_overrides: Option<&BTreeMap<String, String>>,
) -> Result<CompiledCandidate, ServerError> {
    let source = match (zone_overrides, rpz_overrides) {
        (Some(zones), Some(rpz)) => CompilationSource::Embedded { zones, rpz },
        (None, None) => CompilationSource::Filesystem,
        _ => {
            return Err(ServerError::ConfigValidation(String::from(
                "inlined zone and RPZ overrides must both be provided together",
            )));
        }
    };
    compile_candidate_from_source(cfg, prev_zones, now_epoch_secs, source)
}

/// Loads, validates, and compiles every configured zone while reusing unchanged [`Arc<ZoneSnapshot>`]
/// instances and preserving their existing [`ZoneGeneration`] metadata.
pub fn dry_run_validate_with_state(
    cfg: &ResolvedConfig,
    prev: Option<&ZoneStateMap>,
    now_epoch_secs: u64,
) -> Result<(ViewRouter, ZoneStateMap, ZoneGenMap), ServerError> {
    let parts = compile_candidate_inner(
        cfg,
        prev,
        None,
        now_epoch_secs,
        CompilationSource::Filesystem,
    )?;
    Ok((parts.router, parts.zone_states, parts.zone_generations))
}

/// Loads, parses, validates, and compiles every configured zone into a candidate [`ViewRouter`]
/// while maintaining monotonic per-zone [`ZoneGeneration`] identifiers.
///
/// New zones start at generation `1` with `timestamp_epoch_secs = now_epoch_secs`. Zones present
/// in `prev` advance to `prev.id.saturating_add(1)` with `timestamp_epoch_secs = now_epoch_secs`.
/// Performs no live state mutation so failed validation leaves active snapshots untouched.
pub fn dry_run_validate_with_history(
    cfg: &ResolvedConfig,
    prev: Option<&ZoneGenMap>,
    now_epoch_secs: u64,
) -> Result<(ViewRouter, ZoneGenMap), ServerError> {
    let parts = compile_candidate_inner(
        cfg,
        None,
        prev,
        now_epoch_secs,
        CompilationSource::Filesystem,
    )?;
    Ok((parts.router, parts.zone_generations))
}

/// Compiles every configured [`ResolvedProfileConfig`] (including any RPZ master file) into
/// runtime [`ClientProfile`] instances at `generation`.
#[cfg(test)]
pub(crate) fn compile_profiles(
    cfg: &ResolvedConfig,
    generation: u64,
) -> Result<Vec<ClientProfile>, ServerError> {
    compile_profiles_with_source(cfg, generation, CompilationSource::Filesystem)
        .map(|(profiles, _)| profiles)
}

fn compile_profiles_with_source(
    cfg: &ResolvedConfig,
    generation: u64,
    source: CompilationSource<'_>,
) -> Result<(Vec<ClientProfile>, BTreeMap<String, String>), ServerError> {
    let mut compiled = Vec::with_capacity(cfg.profiles.len());
    let mut inlined_rpz: BTreeMap<String, String> = BTreeMap::new();
    let rpz_origin = Name::from_presentation("rpz.local.")
        .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;

    for profile in &cfg.profiles {
        let mut rules: Vec<PolicyRule> = Vec::new();
        if let Some(ref rpz_path) = profile.rpz_file {
            let override_key = normalize_bundle_key(rpz_path);
            let text = match source {
                CompilationSource::Filesystem => {
                    read_bounded_utf8(rpz_path, DEFAULT_RPZ_MAX_FILE_BYTES).map_err(|message| {
                        ServerError::ZoneLoad {
                            path: rpz_path.clone(),
                            message,
                        }
                    })?
                }
                CompilationSource::Embedded { rpz, .. } => rpz
                    .get(&override_key)
                    .cloned()
                    .ok_or_else(|| ServerError::ZoneLoad {
                        path: rpz_path.clone(),
                        message: format!("missing embedded RPZ content for key `{override_key}`"),
                    })?,
            };
            let rpz_snap =
                parse_rpz(&text, &rpz_origin, generation, RpzLimits::DEFAULT).map_err(|err| {
                    ServerError::ZoneLoad {
                        path: rpz_path.clone(),
                        message: format!("invalid RPZ file: {err}"),
                    }
                })?;
            inlined_rpz.insert(override_key, text);
            rules.extend(rpz_snap.rules().iter().cloned());
        }
        for (idx, domain) in profile.blocked_domains.iter().enumerate() {
            rules.push(PolicyRule {
                id: format!("{}-block-{:04}", profile.name, idx.saturating_add(1)),
                priority: 100,
                is_exception: false,
                domain: Some(DomainMatch::Suffix(domain.clone())),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::NxDomain,
                ede: Some(ExtendedDnsErrorCode::BLOCKED),
                tags: vec![String::from("config-block")],
            });
        }
        for (idx, domain) in profile.allowed_domains.iter().enumerate() {
            rules.push(PolicyRule {
                id: format!("{}-allow-{:04}", profile.name, idx.saturating_add(1)),
                priority: 100,
                is_exception: true,
                domain: Some(DomainMatch::Suffix(domain.clone())),
                client_cidr: None,
                qtype: None,
                response_trigger: None,
                action: PolicyAction::Allow,
                ede: None,
                tags: vec![String::from("config-allow")],
            });
        }
        let networks = effective_profile_networks(&profile.networks)?;
        let policy = if rules.is_empty() {
            None
        } else {
            Some(PolicySnapshot::compile(generation, rules))
        };
        compiled.push(ClientProfile {
            name: profile.name.clone(),
            networks,
            policy,
            resolver_group: profile.resolver_group.clone(),
            cache_partition: profile.cache_partition.clone(),
            resolver_profile: profile.resolver_profile.clone(),
        });
    }

    Ok((compiled, inlined_rpz))
}

/// Per-group warm cache map keyed by group name (`""` denotes the default resolver).
pub(crate) type ResolverCacheMap = BTreeMap<String, (ForwardingCacheKey, Arc<DnsCache>)>;

const DEFAULT_RESOLVER_CACHE_KEY: &str = "";

type BuiltResolvers = (
    Option<Arc<EmbeddedResolver<UdpTransport, TcpTransport>>>,
    HashMap<String, Arc<EmbeddedResolver<UdpTransport, TcpTransport>>>,
    Vec<ConditionalForwardRule>,
    ResolverCacheMap,
);

/// Builds the default resolver, all named upstream resolver groups, and conditional suffix rules
/// while preserving warm [`DnsCache`] instances for every group whose [`ForwardingCacheKey`]
/// still matches.
pub(crate) fn build_resolvers_with_cache(
    cfg: &ResolvedConfig,
    prev_caches: &ResolverCacheMap,
) -> Result<BuiltResolvers, ServerError> {
    let Some(ref fwd) = cfg.forwarding else {
        return Ok((None, HashMap::new(), Vec::new(), BTreeMap::new()));
    };

    let mut next_caches = ResolverCacheMap::new();
    let default_resolver = if !fwd.upstreams.is_empty() {
        let key = ForwardingCacheKey::from_config(fwd);
        let mut rcfg = ResolverConfig::new(fwd.upstreams.clone());
        rcfg.timeout = Duration::from_millis(fwd.timeout_ms);
        rcfg.failover_on_servfail = fwd.failover_on_servfail;
        rcfg.allow_stale_on_error = fwd.serve_stale;
        rcfg.cache_config.max_positive_entries = fwd.cache_max_entries;
        rcfg.cache_config.max_stale_secs = if fwd.serve_stale {
            fwd.serve_stale_max_secs
        } else {
            0
        };
        let cache = match prev_caches.get(DEFAULT_RESOLVER_CACHE_KEY) {
            Some((existing_key, existing_cache)) if *existing_key == key => {
                Arc::clone(existing_cache)
            }
            _ => Arc::new(DnsCache::new(
                rcfg.cache_config,
                Arc::new(MonotonicSystemClock::new()),
            )),
        };
        let resolver = EmbeddedResolver::new_with_shared_cache(rcfg, Arc::clone(&cache))
            .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;
        next_caches.insert(String::from(DEFAULT_RESOLVER_CACHE_KEY), (key, cache));
        Some(Arc::new(resolver))
    } else {
        None
    };

    let mut named_resolvers = HashMap::with_capacity(fwd.groups.len());
    for (gname, gcfg) in &fwd.groups {
        let timeout_ms = gcfg.timeout_ms.unwrap_or(fwd.timeout_ms);
        let failover_on_servfail = gcfg
            .failover_on_servfail
            .unwrap_or(fwd.failover_on_servfail);
        let serve_stale = gcfg.serve_stale.unwrap_or(fwd.serve_stale);
        let serve_stale_max_secs = gcfg
            .serve_stale_max_secs
            .unwrap_or(fwd.serve_stale_max_secs);
        let cache_max_entries = gcfg.cache_max_entries.unwrap_or(fwd.cache_max_entries);
        let key = ForwardingCacheKey {
            upstreams: gcfg.upstreams.clone(),
            cache_max_entries,
            serve_stale,
            serve_stale_max_secs: if serve_stale { serve_stale_max_secs } else { 0 },
        };
        let mut rcfg = ResolverConfig::new(gcfg.upstreams.clone());
        rcfg.timeout = Duration::from_millis(timeout_ms);
        rcfg.failover_on_servfail = failover_on_servfail;
        rcfg.allow_stale_on_error = serve_stale;
        rcfg.cache_config.max_positive_entries = cache_max_entries;
        rcfg.cache_config.max_stale_secs = key.serve_stale_max_secs;
        let cache = match prev_caches.get(gname) {
            Some((existing_key, existing_cache)) if *existing_key == key => {
                Arc::clone(existing_cache)
            }
            _ => Arc::new(DnsCache::new(
                rcfg.cache_config,
                Arc::new(MonotonicSystemClock::new()),
            )),
        };
        let resolver = EmbeddedResolver::new_with_shared_cache(rcfg, Arc::clone(&cache))
            .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;
        named_resolvers.insert(gname.clone(), Arc::new(resolver));
        next_caches.insert(gname.clone(), (key, cache));
    }

    let mut conditional_rules = Vec::with_capacity(fwd.rules.len());
    for rule in &fwd.rules {
        let suffix = Name::from_presentation(&rule.suffix)
            .map_err(|err| ServerError::ConfigValidation(err.to_string()))?;
        conditional_rules.push(ConditionalForwardRule {
            suffix,
            group: rule.group.clone(),
            no_cache: rule.no_cache,
            no_edns: rule.no_edns,
        });
    }

    Ok((
        default_resolver,
        named_resolvers,
        conditional_rules,
        next_caches,
    ))
}

/// Loads, parses, validates, and compiles every configured zone into a candidate [`ViewRouter`].
///
/// Performs no live state mutation so failed dry-run validation leaves active snapshots untouched.
/// Returns `(router, total_zone_count)`.
pub fn dry_run_validate(cfg: &ResolvedConfig) -> Result<(ViewRouter, usize), ServerError> {
    dry_run_validate_with_history(cfg, None, current_epoch_secs())
        .map(|(router, gens)| (router, gens.len()))
}

pub(crate) fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
    let file = File::open(path).map_err(|err| err.to_string())?;
    let max_u64 = max_bytes as u64;
    if let Ok(meta) = file.metadata()
        && meta.len() > max_u64
    {
        return Err(format!(
            "file size ({} bytes) exceeds limit ({max_bytes} bytes)",
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    if bytes.len() > max_bytes {
        return Err(format!("file exceeds limit ({max_bytes} bytes)"));
    }
    String::from_utf8(bytes).map_err(|err| format!("file is not valid UTF-8: {err}"))
}

fn extract_soa_serial(doc: &ZoneDocument) -> Option<Serial> {
    doc.records().iter().find_map(|rr| {
        if rr.name == *doc.origin()
            && rr.rclass == doc.class()
            && rr.rtype() == RecordType::SOA
            && let RData::SOA(soa) = &rr.rdata
        {
            Some(soa.serial)
        } else {
            None
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod security_config_tests {
    use super::*;

    #[test]
    fn security_config_parses_validates_roundtrips_and_diffs() {
        let base_toml = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:5353"]
tcp = ["127.0.0.1:5353"]

[security.rrl]
enabled = true
responses_per_second = 50
burst = 100
ipv4_prefix = 24
ipv6_prefix = 56
slip = 2
max_buckets = 4096

[security.cookies]
enabled = true

[security.rebinding]
enabled = true
allow_domains = ["internal.example."]
allow_cidrs = ["192.0.2.0/24"]
"#;
        let base = parse_config_str(base_toml, Path::new(".")).unwrap();
        assert!(base.security.rrl.enabled);
        assert!(base.security.cookies.enabled);
        assert!(base.security.rebinding.enabled);
        assert_eq!(base.security.rebinding.allow_domains.len(), 1);
        assert_eq!(base.security.rebinding.allow_cidrs.len(), 1);

        // Round-trip through to_toml_string preserves exact semantics.
        let serialized = base.to_toml_string().unwrap();
        let reparsed = parse_config_str(&serialized, Path::new(".")).unwrap();
        assert_eq!(base, reparsed);

        // Validation rejections.
        let bad_v4 = base_toml.replace("ipv4_prefix = 24", "ipv4_prefix = 33");
        assert!(parse_config_str(&bad_v4, Path::new(".")).is_err());
        let bad_v6 = base_toml.replace("ipv6_prefix = 56", "ipv6_prefix = 129");
        assert!(parse_config_str(&bad_v6, Path::new(".")).is_err());
        let bad_buckets = base_toml.replace("max_buckets = 4096", "max_buckets = 0");
        assert!(parse_config_str(&bad_buckets, Path::new(".")).is_err());

        // Diff classification: rebinding -> HotReload; rrl/cookies -> RestartRequired.
        let mut rebind_only = base.clone();
        rebind_only.security.rebinding.enabled = false;
        let diff_rebind = diff_configs(&base, &rebind_only);
        assert!(diff_rebind.rebinding_changed);
        assert_eq!(diff_rebind.classification(), ReloadClass::HotReload);

        let mut rrl_changed = base.clone();
        rrl_changed.security.rrl.burst = 200;
        let diff_rrl = diff_configs(&base, &rrl_changed);
        assert_eq!(diff_rrl.classification(), ReloadClass::RestartRequired);
        assert!(diff_rrl.restart_required_fields().contains(&"security.rrl"));

        let mut cookies_changed = base.clone();
        cookies_changed.security.cookies.enabled = false;
        let diff_cookies = diff_configs(&base, &cookies_changed);
        assert_eq!(diff_cookies.classification(), ReloadClass::RestartRequired);
        assert!(
            diff_cookies
                .restart_required_fields()
                .contains(&"security.cookies")
        );
    }

    #[test]
    fn secondary_zones_validation_rejects_invalid_entries() {
        let base_header = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:5353"]
tcp = ["127.0.0.1:5353"]

[[views]]
name = "default"
default = true
"#;

        let valid = format!(
            r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
storage_dir = "store"
"#
        );
        assert!(parse_config_str(&valid, Path::new(".")).is_ok());

        let empty_primaries = format!(
            r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = []
storage_dir = "store"
"#
        );
        assert!(parse_config_str(&empty_primaries, Path::new(".")).is_err());

        let unknown_view = format!(
            r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
view = "nonexistent"
storage_dir = "store"
"#
        );
        assert!(parse_config_str(&unknown_view, Path::new(".")).is_err());

        let tsig_no_alg = format!(
            r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
tsig_key_name = "xfr.example."
tsig_secret_b64 = "aGVsbG8="
storage_dir = "store"
"#
        );
        assert!(parse_config_str(&tsig_no_alg, Path::new(".")).is_err());

        let dup_entry = format!(
            r#"{base_header}
[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
storage_dir = "store"

[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5301"]
storage_dir = "store"
"#
        );
        assert!(parse_config_str(&dup_entry, Path::new(".")).is_err());

        let omitted_view_no_default = r#"
schema_version = 1

[listeners]
udp = ["127.0.0.1:5353"]
tcp = ["127.0.0.1:5353"]

[[views]]
name = "internal"
match_clients = ["10.0.0.0/8"]

[[secondary_zones]]
origin = "sec.example."
primaries = ["127.0.0.1:5300"]
storage_dir = "store"
"#;
        assert!(parse_config_str(omitted_view_no_default, Path::new(".")).is_err());
    }
}
