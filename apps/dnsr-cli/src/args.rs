//! Zero-dependency command-line argument parser for `dnsr`.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use dnsr::net::{DEFAULT_TIMEOUT, DEFAULT_UDP_PAYLOAD_SIZE, QueryMode};
use dnsr::proto::{Name, RecordClass, RecordType};

/// Default DNS server port.
pub const DEFAULT_PORT: u16 = 53;

/// Usage text printed for `--help` and usage errors.
pub const USAGE_TEXT: &str = "\
Usage:
  dnsr version [--json]
  dnsr query <NAME> --server <ADDR> [OPTIONS]
  dnsr query <NAME> @<ADDR> [OPTIONS]
  dnsr resolve <NAME> --server <ADDR> [OPTIONS]
  dnsr policy <check|explain> ...
  dnsr simulate --config <FILE> --client <IP> --qname <NAME> [OPTIONS]
  dnsr bind-audit --named-conf <FILE> [--json] [--emit-toml <FILE>]
  dnsr zone <check|inspect|format|diff> ...

Options:
  --server <ADDR>, @<ADDR>  Target DNS server IP address (required)
  --port <PORT>             Target port (default: 53)
  --type <QTYPE>            Record type mnemonic or TYPE<N> (default: A)
  --class <QCLASS>          Record class mnemonic or CLASS<N> (default: IN)
  --tcp                     Send query over TCP only
  --udp-only                Send query over UDP only (disable TCP fallback)
  --no-edns                 Disable EDNS(0) OPT pseudo-record
  --dnssec                  Set the EDNS(0) DO (DNSSEC OK) flag
  --timeout <DUR>           Per-attempt timeout, e.g. 500ms or 5s (default: 5s)
  --json                    Emit versioned JSON output (schema_version: 1)
  -h, --help                Show this help text";

/// Usage text printed for `dnsr bind-audit --help`.
pub const BIND_AUDIT_USAGE_TEXT: &str = "\
Usage:
  dnsr bind-audit --named-conf <FILE> [--root <DIR>] [--json] [--emit-toml <FILE>] [--full | --max-probes <N>]

Options:
  --named-conf <FILE>  Path to BIND named.conf file to audit read-only (required)
  --root <DIR>         Root directory bounding recursive include resolution (default: parent of --named-conf)
  --emit-toml <FILE>   Write comment-annotated starter dnsrd.toml skeleton to <FILE>
  --json               Emit versioned JSON output (sonic-rs, secrets redacted)
  -h, --help           Show this help text";

/// Usage text printed for `dnsr simulate --help`.
pub const SIMULATE_USAGE_TEXT: &str = "\
Usage:
  dnsr simulate --config <FILE> --client <IP> [--dest <IP>] --qname <NAME> [OPTIONS]

Options:
  --config <FILE>      Path to dnsrd TOML configuration file (required)
  --client <IP>        Client source IP address (required unless --compare-views)
  --dest <IP>          Optional local listener destination IP address
  --qname <NAME>       Query domain name (required)
  --qtype <QTYPE>      Record type mnemonic or TYPE<N> (default: A)
  --transport <NAME>   udp, tcp, dot, or doh (default: udp)
  --rd                 Set Recursion Desired (RD=1)
  --tsig-key <NAME>    Authenticated TSIG key name for view matching
  --compare-views      Compare resolution across every configured view side-by-side
  --compare-mode <M>   namespaces (default) or effective (marks selected/shadowed)
  --json               Emit JSON output (sonic-rs)
  -h, --help           Show this help text";

/// Usage text printed for `dnsr zone --help`.
pub const ZONE_USAGE_TEXT: &str = "\
Usage:
  dnsr zone check <FILE> --origin <NAME> [--class <CLASS>] [--json]
  dnsr zone inspect <FILE> --origin <NAME> [--class <CLASS>] [--json]
  dnsr zone format <FILE> --origin <NAME> [--class <CLASS>]
  dnsr zone diff <OLD> <NEW> --origin <NAME> [--class <CLASS>] [--json]

Options:
  --origin <NAME>   Zone apex origin domain name (required)
  --class <CLASS>   Record class mnemonic or CLASS<N> (default: IN)
  --json            Emit versioned JSON output (schema_version: 1)
  -h, --help        Show this help text";

/// Usage text printed for `dnsr resolve --help`.
pub const RESOLVE_USAGE_TEXT: &str = "\
Usage:
  dnsr resolve <NAME> --server <ADDR> [--server <ADDR2>...] [OPTIONS]
  dnsr resolve <NAME> @<ADDR> [OPTIONS]

Options:
  --server <ADDR>, @<ADDR>  Upstream DNS server IP or IP:PORT (repeatable, required)
  --port <PORT>             Default port for IP-only upstreams (default: 53)
  --type <QTYPE>            Record type mnemonic or TYPE<N> (default: A)
  --search <DOMAIN>         Search domain for relative names (repeatable)
  --timeout <DUR>           Per-attempt timeout, e.g. 500ms or 5s (default: 5s)
  --json                    Emit versioned JSON output (schema_version: 1)
  -h, --help                Show this help text";

/// Usage text printed for `dnsr policy --help`.
pub const POLICY_USAGE_TEXT: &str = "\
Usage:
  dnsr policy check <RPZ_FILE> --origin <NAME> [--json]
  dnsr policy explain <RPZ_FILE> --origin <NAME> --qname <NAME> [--type <QTYPE>] [--client <IP>] [--json]

Options:
  --origin <NAME>   RPZ zone apex origin domain name (required)
  --qname <NAME>    Query domain name for `explain` (required)
  --type <QTYPE>    Record type mnemonic or TYPE<N> (default: A)
  --client <IP>     Client IP address for CIDR scoping (default: 127.0.0.1)
  --json            Emit versioned JSON output (schema_version: 1)
  -h, --help        Show this help text";

/// Parsed CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Print help text.
    Help,
    /// Print `bind-audit` subcommand help text.
    BindAuditHelp,
    /// Print `policy` subcommand help text.
    PolicyHelp,
    /// Print `resolve` subcommand help text.
    ResolveHelp,
    /// Print `simulate` subcommand help text.
    SimulateHelp,
    /// Print `zone` subcommand help text.
    ZoneHelp,
    /// Print version information.
    Version {
        /// Emit JSON output when `true`.
        json: bool,
    },
    /// Execute a DNS query.
    Query(QueryArgs),
    /// Execute an RPZ policy subcommand.
    Policy(PolicyCommand),
    /// Execute a cached/failover DNS resolution via `EmbeddedResolver`.
    Resolve(ResolveArgs),
    /// Execute a read-only BIND `named.conf` views audit and starter TOML export.
    BindAudit(BindAuditArgs),
    /// Execute a deterministic offline query simulation or cross-view comparison.
    Simulate(SimulateArgs),
    /// Execute a zone master file subcommand.
    Zone(ZoneCommand),
}

/// Validated arguments for `dnsr bind-audit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindAuditArgs {
    /// Path to the BIND `named.conf` file to read.
    pub named_conf: PathBuf,
    /// Optional root directory bounding recursive `include` resolution.
    pub root: Option<PathBuf>,
    /// Emit JSON output when `true`.
    pub json: bool,
    /// Optional output path for the generated starter `dnsrd.toml`.
    pub emit_toml: Option<PathBuf>,
    /// Run full unbounded selector qualification (`max_probes = None`).
    pub full: bool,
    /// Optional explicit selector probe budget (`0` means unbounded).
    pub max_probes: Option<usize>,
}

/// Validated arguments for `dnsr simulate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulateArgs {
    /// Path to the `dnsrd` TOML configuration file.
    pub config: PathBuf,
    /// Client source IP address.
    pub client_ip: IpAddr,
    /// Optional local listener destination IP address.
    pub destination_ip: Option<IpAddr>,
    /// Query domain name.
    pub qname: Name,
    /// Query record type.
    pub qtype: RecordType,
    /// Transport label (`udp`, `tcp`, `dot`, or `doh`).
    pub transport: String,
    /// Recursion Desired (`RD`) flag.
    pub rd: bool,
    /// Optional TSIG key name.
    pub tsig_key: Option<Name>,
    /// Compare resolution across all configured views side-by-side.
    pub compare_views: bool,
    /// Comparison mode (`namespaces` or `effective`).
    pub compare_mode: String,
    /// Emit JSON output when `true`.
    pub json: bool,
}

/// Subcommands under `dnsr policy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyCommand {
    /// Parse and compile an RPZ file, reporting rule count and errors.
    Check(PolicyCheckArgs),
    /// Evaluate a single query against an RPZ file and explain the decision.
    Explain(PolicyExplainArgs),
}

/// Validated arguments for `dnsr policy check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCheckArgs {
    /// Input RPZ file path.
    pub file: PathBuf,
    /// RPZ zone apex origin name.
    pub origin: Name,
    /// Emit JSON output when `true`.
    pub json: bool,
}

/// Validated arguments for `dnsr policy explain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyExplainArgs {
    /// Input RPZ file path.
    pub file: PathBuf,
    /// RPZ zone apex origin name.
    pub origin: Name,
    /// Query domain name to evaluate.
    pub qname: Name,
    /// Query record type.
    pub qtype: RecordType,
    /// Client IP address evaluated against CIDR scopes.
    pub client_ip: IpAddr,
    /// Emit JSON output when `true`.
    pub json: bool,
}

/// Validated arguments for `dnsr resolve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveArgs {
    /// Input domain name (may be relative when `--search` is supplied).
    pub input: String,
    /// Ordered upstream server socket addresses.
    pub servers: Vec<SocketAddr>,
    /// Query record type.
    pub qtype: RecordType,
    /// Ordered search domains for POSIX `ndots` expansion.
    pub search_domains: Vec<Name>,
    /// Per-attempt upstream timeout.
    pub timeout: Duration,
    /// Emit JSON output when `true`.
    pub json: bool,
}

/// Subcommands under `dnsr zone`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneCommand {
    /// Parse and semantically validate a master file.
    Check(ZoneFileArgs),
    /// Parse, validate, and summarize a compiled snapshot.
    Inspect(ZoneFileArgs),
    /// Parse and canonically reformat a master file to stdout.
    Format {
        /// Input master file path.
        file: PathBuf,
        /// Zone apex origin domain name.
        origin: Name,
        /// Zone record class.
        class: RecordClass,
    },
    /// Diff two master files by compiling both into snapshots.
    Diff(ZoneDiffArgs),
}

/// Arguments for single-file `dnsr zone check|inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneFileArgs {
    /// Input master file path.
    pub file: PathBuf,
    /// Zone apex origin domain name.
    pub origin: Name,
    /// Zone record class.
    pub class: RecordClass,
    /// Emit JSON output when `true`.
    pub json: bool,
}

/// Arguments for `dnsr zone diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneDiffArgs {
    /// Baseline master file path.
    pub old_file: PathBuf,
    /// Updated master file path.
    pub new_file: PathBuf,
    /// Zone apex origin domain name.
    pub origin: Name,
    /// Zone record class.
    pub class: RecordClass,
    /// Emit JSON output when `true`.
    pub json: bool,
}

/// Validated arguments for `dnsr query`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryArgs {
    /// Queried domain name.
    pub name: Name,
    /// Target server socket address.
    pub server: SocketAddr,
    /// Query record type.
    pub qtype: RecordType,
    /// Query record class.
    pub qclass: RecordClass,
    /// Transport strategy (`UdpWithTcpFallback`, `UdpOnly`, or `TcpOnly`).
    pub mode: QueryMode,
    /// Optional EDNS(0) UDP payload size (`None` when `--no-edns`).
    pub edns_udp_payload_size: Option<u16>,
    /// Set the EDNS(0) DO flag.
    pub dnssec_ok: bool,
    /// Per-attempt exchange timeout.
    pub timeout: Duration,
    /// Emit JSON output when `true`.
    pub json: bool,
}

/// Parses CLI arguments (excluding `argv[0]`).
pub fn parse_args<I>(args: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Err(String::from(
            "missing command (expected `query`, `resolve`, `policy`, `simulate`, `bind-audit`, `zone`, or `version`)",
        ));
    };

    match first.as_str() {
        "-h" | "--help" => Ok(CliCommand::Help),
        "version" => parse_version_args(iter),
        "query" => parse_query_args(iter),
        "policy" => parse_policy_args(iter),
        "resolve" => parse_resolve_args(iter),
        "bind-audit" => parse_bind_audit_args(iter),
        "simulate" => parse_simulate_args(iter),
        "zone" => parse_zone_args(iter),
        other => Err(format!(
            "unknown command `{other}` (expected `query`, `resolve`, `policy`, `simulate`, `bind-audit`, `zone`, or `version`)"
        )),
    }
}

fn parse_bind_audit_args<I>(mut iter: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = String>,
{
    let mut named_conf: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    let mut emit_toml: Option<PathBuf> = None;
    let mut json = false;
    let mut full = false;
    let mut max_probes: Option<usize> = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::BindAuditHelp),
            "--named-conf" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--named-conf requires a file path"))?;
                named_conf = Some(PathBuf::from(val));
            }
            "--root" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--root requires a directory path"))?;
                root = Some(PathBuf::from(val));
            }
            "--emit-toml" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--emit-toml requires an output path"))?;
                emit_toml = Some(PathBuf::from(val));
            }
            "--full" => full = true,
            "--max-probes" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| String::from("--max-probes requires an integer"))?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --max-probes value `{raw}`"))?;
                max_probes = Some(parsed);
            }
            "--json" => json = true,
            other => return Err(format!("unknown option `{other}` for `bind-audit`")),
        }
    }
    if full && max_probes.is_some() {
        return Err(String::from(
            "`bind-audit` accepts either --full or --max-probes, not both",
        ));
    }
    let named_conf =
        named_conf.ok_or_else(|| String::from("`bind-audit` requires --named-conf <FILE>"))?;
    Ok(CliCommand::BindAudit(BindAuditArgs {
        named_conf,
        root,
        json,
        emit_toml,
        full,
        max_probes,
    }))
}

fn parse_simulate_args<I>(mut iter: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = String>,
{
    let mut config: Option<PathBuf> = None;
    let mut client_ip: Option<IpAddr> = None;
    let mut destination_ip: Option<IpAddr> = None;
    let mut qname: Option<Name> = None;
    let mut qtype = RecordType::A;
    let mut transport = String::from("udp");
    let mut rd = false;
    let mut tsig_key: Option<Name> = None;
    let mut compare_views = false;
    let mut compare_mode = String::from("namespaces");
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::SimulateHelp),
            "--config" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--config requires a file path"))?;
                config = Some(PathBuf::from(val));
            }
            "--client" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--client requires an IP address"))?;
                client_ip = Some(
                    val.parse()
                        .map_err(|err| format!("invalid --client IP `{val}`: {err}"))?,
                );
            }
            "--dest" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--dest requires an IP address"))?;
                destination_ip = Some(
                    val.parse()
                        .map_err(|err| format!("invalid --dest IP `{val}`: {err}"))?,
                );
            }
            "--qname" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--qname requires a domain name"))?;
                qname = Some(
                    Name::from_presentation(&val)
                        .map_err(|err| format!("invalid --qname `{val}`: {err}"))?,
                );
            }
            "--qtype" | "--type" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--qtype requires a record type"))?;
                qtype = dnsr::zone::parse_record_type(&val)
                    .map_err(|err| format!("invalid --qtype `{val}`: {err}"))?;
            }
            "--transport" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--transport requires a value"))?;
                transport = val.to_ascii_lowercase();
            }
            "--rd" => rd = true,
            "--tsig-key" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--tsig-key requires a domain name"))?;
                tsig_key = Some(
                    Name::from_presentation(&val)
                        .map_err(|err| format!("invalid --tsig-key `{val}`: {err}"))?,
                );
            }
            "--compare-views" => compare_views = true,
            "--compare-mode" => {
                let val = iter
                    .next()
                    .ok_or_else(|| String::from("--compare-mode requires namespaces or effective"))?
                    .to_ascii_lowercase();
                if val != "namespaces" && val != "effective" {
                    return Err(format!(
                        "invalid --compare-mode `{val}` (expected namespaces or effective)"
                    ));
                }
                compare_mode = val;
            }
            "--json" => json = true,
            other => return Err(format!("unknown simulate option `{other}`")),
        }
    }

    let config = config.ok_or_else(|| String::from("simulate requires --config <FILE>"))?;
    let qname = qname.ok_or_else(|| String::from("simulate requires --qname <NAME>"))?;
    let client_ip = match client_ip {
        Some(ip) => ip,
        None if compare_views => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        None => return Err(String::from("simulate requires --client <IP>")),
    };

    Ok(CliCommand::Simulate(SimulateArgs {
        config,
        client_ip,
        destination_ip,
        qname,
        qtype,
        transport,
        rd,
        tsig_key,
        compare_views,
        compare_mode,
        json,
    }))
}

fn parse_policy_args<I>(mut iter: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = String>,
{
    let Some(sub) = iter.next() else {
        return Err(String::from(
            "missing `policy` subcommand (expected `check` or `explain`)",
        ));
    };
    match sub.as_str() {
        "-h" | "--help" => Ok(CliCommand::PolicyHelp),
        "check" => {
            parse_policy_check_args(iter).map(|a| CliCommand::Policy(PolicyCommand::Check(a)))
        }
        "explain" => {
            parse_policy_explain_args(iter).map(|a| CliCommand::Policy(PolicyCommand::Explain(a)))
        }
        other => Err(format!(
            "unknown `policy` subcommand `{other}` (expected `check` or `explain`)"
        )),
    }
}

fn parse_policy_check_args<I>(mut iter: I) -> Result<PolicyCheckArgs, String>
where
    I: Iterator<Item = String>,
{
    let mut file: Option<PathBuf> = None;
    let mut origin: Option<Name> = None;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--origin" => {
                let raw = next_value(&mut iter, "--origin")?;
                origin = Some(
                    Name::from_presentation(&raw)
                        .map_err(|err| format!("invalid `--origin` name `{raw}`: {err}"))?,
                );
            }
            "--json" => json = true,
            s if s.starts_with('-') => {
                return Err(format!("unknown flag `{s}` for `policy check`"));
            }
            positional => {
                if file.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
                file = Some(PathBuf::from(positional));
            }
        }
    }

    let file = file.ok_or_else(|| String::from("missing RPZ file path"))?;
    let origin = origin.ok_or_else(|| String::from("missing required `--origin <NAME>`"))?;
    Ok(PolicyCheckArgs { file, origin, json })
}

fn parse_policy_explain_args<I>(mut iter: I) -> Result<PolicyExplainArgs, String>
where
    I: Iterator<Item = String>,
{
    let mut file: Option<PathBuf> = None;
    let mut origin: Option<Name> = None;
    let mut qname: Option<Name> = None;
    let mut qtype = RecordType::A;
    let mut client_ip = IpAddr::from(std::net::Ipv4Addr::LOCALHOST);
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--origin" => {
                let raw = next_value(&mut iter, "--origin")?;
                origin = Some(
                    Name::from_presentation(&raw)
                        .map_err(|err| format!("invalid `--origin` name `{raw}`: {err}"))?,
                );
            }
            "--qname" => {
                let raw = next_value(&mut iter, "--qname")?;
                qname = Some(
                    Name::from_presentation(&raw)
                        .map_err(|err| format!("invalid `--qname` name `{raw}`: {err}"))?,
                );
            }
            "--type" | "-t" => {
                let raw = next_value(&mut iter, "--type")?;
                qtype = parse_qtype(&raw)?;
            }
            "--client" => {
                let raw = next_value(&mut iter, "--client")?;
                client_ip = raw
                    .parse::<IpAddr>()
                    .map_err(|_| format!("invalid `--client` IP address `{raw}`"))?;
            }
            "--json" => json = true,
            s if s.starts_with('-') => {
                return Err(format!("unknown flag `{s}` for `policy explain`"));
            }
            positional => {
                if file.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
                file = Some(PathBuf::from(positional));
            }
        }
    }

    let file = file.ok_or_else(|| String::from("missing RPZ file path"))?;
    let origin = origin.ok_or_else(|| String::from("missing required `--origin <NAME>`"))?;
    let qname = qname.ok_or_else(|| String::from("missing required `--qname <NAME>`"))?;
    Ok(PolicyExplainArgs {
        file,
        origin,
        qname,
        qtype,
        client_ip,
        json,
    })
}

fn parse_resolve_args<I>(mut iter: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = String>,
{
    enum ServerSpec {
        Socket(SocketAddr),
        Ip(IpAddr),
    }

    let mut input: Option<String> = None;
    let mut specs: Vec<ServerSpec> = Vec::new();
    let mut port: u16 = DEFAULT_PORT;
    let mut qtype = RecordType::A;
    let mut search_domains: Vec<Name> = Vec::new();
    let mut timeout = DEFAULT_TIMEOUT;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::ResolveHelp),
            "--server" => {
                let raw = next_value(&mut iter, "--server")?;
                if let Ok(sock) = raw.parse::<SocketAddr>() {
                    specs.push(ServerSpec::Socket(sock));
                } else {
                    specs.push(ServerSpec::Ip(parse_ip_addr(&raw)?));
                }
            }
            "--port" => {
                let raw = next_value(&mut iter, "--port")?;
                let parsed: u16 = raw
                    .parse()
                    .map_err(|_| format!("invalid port `{raw}` (expected 1..=65535)"))?;
                if parsed == 0 {
                    return Err(String::from("invalid port `0` (expected 1..=65535)"));
                }
                port = parsed;
            }
            "--type" | "-t" => {
                let raw = next_value(&mut iter, "--type")?;
                qtype = parse_qtype(&raw)?;
            }
            "--search" => {
                let raw = next_value(&mut iter, "--search")?;
                let domain = Name::from_presentation(&raw)
                    .map_err(|err| format!("invalid `--search` domain `{raw}`: {err}"))?;
                search_domains.push(domain);
            }
            "--timeout" => {
                let raw = next_value(&mut iter, "--timeout")?;
                timeout = parse_timeout(&raw)?;
            }
            "--json" => json = true,
            s if s.starts_with('@') => {
                let raw = s.trim_start_matches('@');
                if let Ok(sock) = raw.parse::<SocketAddr>() {
                    specs.push(ServerSpec::Socket(sock));
                } else {
                    specs.push(ServerSpec::Ip(parse_ip_addr(raw)?));
                }
            }
            s if s.starts_with('-') => {
                return Err(format!("unknown flag `{s}` for `resolve`"));
            }
            positional => {
                if input.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
                input = Some(String::from(positional));
            }
        }
    }

    let input = input.ok_or_else(|| String::from("missing domain name for `resolve`"))?;
    if specs.is_empty() {
        return Err(String::from(
            "missing required `--server <ADDR>` (or `@<ADDR>`) for `resolve`",
        ));
    }
    let servers = specs
        .into_iter()
        .map(|spec| match spec {
            ServerSpec::Socket(sock) => sock,
            ServerSpec::Ip(ip) => SocketAddr::new(ip, port),
        })
        .collect();

    Ok(CliCommand::Resolve(ResolveArgs {
        input,
        servers,
        qtype,
        search_domains,
        timeout,
        json,
    }))
}

fn parse_zone_args<I>(mut iter: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = String>,
{
    let Some(sub) = iter.next() else {
        return Err(String::from(
            "missing `zone` subcommand (expected `check`, `inspect`, `format`, or `diff`)",
        ));
    };
    match sub.as_str() {
        "-h" | "--help" => Ok(CliCommand::ZoneHelp),
        "check" => {
            parse_zone_file_args(iter, false).map(|a| CliCommand::Zone(ZoneCommand::Check(a)))
        }
        "inspect" => {
            parse_zone_file_args(iter, false).map(|a| CliCommand::Zone(ZoneCommand::Inspect(a)))
        }
        "format" => {
            let parsed = parse_zone_file_args(iter, true)?;
            Ok(CliCommand::Zone(ZoneCommand::Format {
                file: parsed.file,
                origin: parsed.origin,
                class: parsed.class,
            }))
        }
        "diff" => parse_zone_diff_args(iter).map(|a| CliCommand::Zone(ZoneCommand::Diff(a))),
        other => Err(format!(
            "unknown `zone` subcommand `{other}` (expected `check`, `inspect`, `format`, or `diff`)"
        )),
    }
}

fn parse_zone_file_args<I>(mut iter: I, forbid_json: bool) -> Result<ZoneFileArgs, String>
where
    I: Iterator<Item = String>,
{
    let mut file: Option<PathBuf> = None;
    let mut origin: Option<Name> = None;
    let mut class = RecordClass::IN;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--origin" => {
                let raw = next_value(&mut iter, "--origin")?;
                origin = Some(
                    Name::from_presentation(&raw)
                        .map_err(|err| format!("invalid `--origin` name `{raw}`: {err}"))?,
                );
            }
            "--class" | "-c" => {
                let raw = next_value(&mut iter, "--class")?;
                class = parse_qclass(&raw)?;
            }
            "--json" if !forbid_json => json = true,
            s if s.starts_with('-') => {
                return Err(format!("unknown flag `{s}` for `zone` subcommand"));
            }
            positional => {
                if file.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
                file = Some(PathBuf::from(positional));
            }
        }
    }

    let file = file.ok_or_else(|| String::from("missing zone file path"))?;
    let origin = origin.ok_or_else(|| String::from("missing required `--origin <NAME>`"))?;
    Ok(ZoneFileArgs {
        file,
        origin,
        class,
        json,
    })
}

fn parse_zone_diff_args<I>(mut iter: I) -> Result<ZoneDiffArgs, String>
where
    I: Iterator<Item = String>,
{
    let mut old_file: Option<PathBuf> = None;
    let mut new_file: Option<PathBuf> = None;
    let mut origin: Option<Name> = None;
    let mut class = RecordClass::IN;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--origin" => {
                let raw = next_value(&mut iter, "--origin")?;
                origin = Some(
                    Name::from_presentation(&raw)
                        .map_err(|err| format!("invalid `--origin` name `{raw}`: {err}"))?,
                );
            }
            "--class" | "-c" => {
                let raw = next_value(&mut iter, "--class")?;
                class = parse_qclass(&raw)?;
            }
            "--json" => json = true,
            s if s.starts_with('-') => {
                return Err(format!("unknown flag `{s}` for `zone diff`"));
            }
            positional => {
                if old_file.is_none() {
                    old_file = Some(PathBuf::from(positional));
                } else if new_file.is_none() {
                    new_file = Some(PathBuf::from(positional));
                } else {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
            }
        }
    }

    let old_file = old_file.ok_or_else(|| String::from("missing <OLD> zone file path"))?;
    let new_file = new_file.ok_or_else(|| String::from("missing <NEW> zone file path"))?;
    let origin = origin.ok_or_else(|| String::from("missing required `--origin <NAME>`"))?;
    Ok(ZoneDiffArgs {
        old_file,
        new_file,
        origin,
        class,
        json,
    })
}

fn parse_version_args<I>(iter: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = String>,
{
    let mut json = false;
    for arg in iter {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => return Ok(CliCommand::Help),
            other => return Err(format!("unexpected argument `{other}` for `version`")),
        }
    }
    Ok(CliCommand::Version { json })
}

fn parse_query_args<I>(mut iter: I) -> Result<CliCommand, String>
where
    I: Iterator<Item = String>,
{
    let mut name: Option<Name> = None;
    let mut server_ip: Option<IpAddr> = None;
    let mut port: u16 = DEFAULT_PORT;
    let mut qtype = RecordType::A;
    let mut qclass = RecordClass::IN;
    let mut use_tcp = false;
    let mut udp_only = false;
    let mut no_edns = false;
    let mut dnssec_ok = false;
    let mut timeout = DEFAULT_TIMEOUT;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--server" => {
                let raw = next_value(&mut iter, "--server")?;
                server_ip = Some(parse_ip_addr(&raw)?);
            }
            "--port" => {
                let raw = next_value(&mut iter, "--port")?;
                let parsed: u16 = raw
                    .parse()
                    .map_err(|_| format!("invalid port `{raw}` (expected 1..=65535)"))?;
                if parsed == 0 {
                    return Err(String::from("invalid port `0` (expected 1..=65535)"));
                }
                port = parsed;
            }
            "--type" | "-t" => {
                let raw = next_value(&mut iter, "--type")?;
                qtype = parse_qtype(&raw)?;
            }
            "--class" | "-c" => {
                let raw = next_value(&mut iter, "--class")?;
                qclass = parse_qclass(&raw)?;
            }
            "--tcp" => use_tcp = true,
            "--udp-only" => udp_only = true,
            "--no-edns" => no_edns = true,
            "--dnssec" => dnssec_ok = true,
            "--timeout" => {
                let raw = next_value(&mut iter, "--timeout")?;
                timeout = parse_timeout(&raw)?;
            }
            "--json" => json = true,
            s if s.starts_with('@') => {
                let raw = s.trim_start_matches('@');
                server_ip = Some(parse_ip_addr(raw)?);
            }
            s if s.starts_with('-') => {
                return Err(format!("unknown flag `{s}`"));
            }
            positional => {
                if name.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
                let parsed = Name::from_presentation(positional)
                    .map_err(|err| format!("invalid DNS name `{positional}`: {err}"))?;
                name = Some(parsed);
            }
        }
    }

    if use_tcp && udp_only {
        return Err(String::from("`--tcp` and `--udp-only` cannot be combined"));
    }

    let name = name.ok_or_else(|| String::from("missing domain name for `query`"))?;
    let server_ip = server_ip
        .ok_or_else(|| String::from("missing required `--server <ADDR>` (or `@<ADDR>`)"))?;

    let mode = if use_tcp {
        QueryMode::TcpOnly
    } else if udp_only {
        QueryMode::UdpOnly
    } else {
        QueryMode::UdpWithTcpFallback
    };

    let edns_udp_payload_size = if no_edns {
        None
    } else {
        Some(DEFAULT_UDP_PAYLOAD_SIZE)
    };

    Ok(CliCommand::Query(QueryArgs {
        name,
        server: SocketAddr::new(server_ip, port),
        qtype,
        qclass,
        mode,
        edns_udp_payload_size,
        dnssec_ok,
        timeout,
        json,
    }))
}

fn next_value<I>(iter: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    iter.next()
        .ok_or_else(|| format!("missing value for `{flag}`"))
}

fn parse_ip_addr(raw: &str) -> Result<IpAddr, String> {
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    trimmed
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid server IP address `{raw}`"))
}

fn parse_timeout(raw: &str) -> Result<Duration, String> {
    let dur = if let Some(ms) = raw.strip_suffix("ms") {
        let parsed: u64 = ms
            .parse()
            .map_err(|_| format!("invalid timeout `{raw}` (expected e.g. 500ms or 5s)"))?;
        Duration::from_millis(parsed)
    } else if let Some(secs) = raw.strip_suffix('s') {
        let parsed: u64 = secs
            .parse()
            .map_err(|_| format!("invalid timeout `{raw}` (expected e.g. 500ms or 5s)"))?;
        Duration::from_secs(parsed)
    } else {
        let parsed: u64 = raw
            .parse()
            .map_err(|_| format!("invalid timeout `{raw}` (expected e.g. 500ms or 5s)"))?;
        Duration::from_secs(parsed)
    };
    if dur.is_zero() {
        return Err(String::from("timeout must be greater than zero"));
    }
    Ok(dur)
}

/// Parses a DNS record type mnemonic or `TYPE<N>` string.
pub fn parse_qtype(raw: &str) -> Result<RecordType, String> {
    let upper = raw.to_ascii_uppercase();
    let code = match upper.as_str() {
        "A" => RecordType::A,
        "NS" => RecordType::NS,
        "CNAME" => RecordType::CNAME,
        "SOA" => RecordType::SOA,
        "PTR" => RecordType::PTR,
        "MX" => RecordType::MX,
        "TXT" => RecordType::TXT,
        "AAAA" => RecordType::AAAA,
        "SRV" => RecordType::SRV,
        "NAPTR" => RecordType::NAPTR,
        "DNAME" => RecordType::DNAME,
        "DS" => RecordType::DS,
        "SSHFP" => RecordType::SSHFP,
        "RRSIG" => RecordType::RRSIG,
        "NSEC" => RecordType::NSEC,
        "DNSKEY" => RecordType::DNSKEY,
        "NSEC3" => RecordType::NSEC3,
        "NSEC3PARAM" => RecordType::NSEC3PARAM,
        "TLSA" => RecordType::TLSA,
        "CDS" => RecordType::CDS,
        "CDNSKEY" => RecordType::CDNSKEY,
        "SVCB" => RecordType::SVCB,
        "HTTPS" => RecordType::HTTPS,
        "TSIG" => RecordType::TSIG,
        "IXFR" => RecordType::IXFR,
        "AXFR" => RecordType::AXFR,
        "ANY" => RecordType::ANY,
        "CAA" => RecordType::CAA,
        other => {
            let Some(num) = other.strip_prefix("TYPE") else {
                return Err(format!("unknown record type `{raw}`"));
            };
            let val: u16 = num
                .parse()
                .map_err(|_| format!("invalid record type `{raw}`"))?;
            RecordType::from_u16(val)
        }
    };
    Ok(code)
}

/// Parses a DNS record class mnemonic or `CLASS<N>` string.
pub fn parse_qclass(raw: &str) -> Result<RecordClass, String> {
    let upper = raw.to_ascii_uppercase();
    let code = match upper.as_str() {
        "IN" => RecordClass::IN,
        "CH" => RecordClass::CH,
        "HS" => RecordClass::HS,
        "NONE" => RecordClass::NONE,
        "ANY" => RecordClass::ANY,
        other => {
            let Some(num) = other.strip_prefix("CLASS") else {
                return Err(format!("unknown record class `{raw}`"));
            };
            let val: u16 = num
                .parse()
                .map_err(|_| format!("invalid record class `{raw}`"))?;
            RecordClass::from_u16(val)
        }
    };
    Ok(code)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| String::from(*s)).collect()
    }

    #[test]
    fn parses_query_defaults_and_all_flags() {
        let cmd = parse_args(vec_args(&["query", "example.com", "--server", "1.1.1.1"])).unwrap();
        let CliCommand::Query(args) = cmd else {
            panic!("expected query command");
        };
        assert_eq!(args.name, Name::from_presentation("example.com.").unwrap());
        assert_eq!(args.server, "1.1.1.1:53".parse().unwrap());
        assert_eq!(args.qtype, RecordType::A);
        assert_eq!(args.qclass, RecordClass::IN);
        assert_eq!(args.mode, QueryMode::UdpWithTcpFallback);
        assert_eq!(args.edns_udp_payload_size, Some(DEFAULT_UDP_PAYLOAD_SIZE));
        assert!(!args.dnssec_ok);
        assert_eq!(args.timeout, DEFAULT_TIMEOUT);
        assert!(!args.json);

        let full = parse_args(vec_args(&[
            "query",
            "api.example.my.",
            "@[::1]",
            "--port",
            "5353",
            "--type",
            "https",
            "--class",
            "class99",
            "--tcp",
            "--no-edns",
            "--dnssec",
            "--timeout",
            "750ms",
            "--json",
        ]))
        .unwrap();
        let CliCommand::Query(fa) = full else {
            panic!("expected query command");
        };
        assert_eq!(fa.server, "[::1]:5353".parse().unwrap());
        assert_eq!(fa.qtype, RecordType::HTTPS);
        assert_eq!(fa.qclass, RecordClass::from_u16(99));
        assert_eq!(fa.mode, QueryMode::TcpOnly);
        assert_eq!(fa.edns_udp_payload_size, None);
        assert!(fa.dnssec_ok);
        assert_eq!(fa.timeout, Duration::from_millis(750));
        assert!(fa.json);
    }

    #[test]
    fn parses_version_help_and_rejects_invalid_flags() {
        assert_eq!(
            parse_args(vec_args(&["version", "--json"])),
            Ok(CliCommand::Version { json: true })
        );
        assert_eq!(parse_args(vec_args(&["--help"])), Ok(CliCommand::Help));
        assert_eq!(
            parse_args(vec_args(&["query", "--help"])),
            Ok(CliCommand::Help)
        );
        assert!(parse_args(vec_args(&["query", "example.com"])).is_err());
        assert!(
            parse_args(vec_args(&[
                "query",
                "example.com",
                "--server",
                "1.1.1.1",
                "--tcp",
                "--udp-only",
            ]))
            .is_err()
        );
        assert!(
            parse_args(vec_args(&[
                "query",
                "example.com",
                "--server",
                "1.1.1.1",
                "--port",
                "0",
            ]))
            .is_err()
        );
        assert!(
            parse_args(vec_args(&[
                "query",
                "example.com",
                "--server",
                "1.1.1.1",
                "--timeout",
                "0s",
            ]))
            .is_err()
        );
        assert!(
            parse_args(vec_args(
                &["query", "example.com", "--server", "not-an-ip",]
            ))
            .is_err()
        );
        assert!(
            parse_args(vec_args(&[
                "query",
                "example.com",
                "--server",
                "1.1.1.1",
                "--type",
                "BOGUS",
            ]))
            .is_err()
        );
    }

    #[test]
    fn parses_zone_subcommands_and_rejects_missing_origin() {
        assert_eq!(
            parse_args(vec_args(&["zone", "--help"])),
            Ok(CliCommand::ZoneHelp)
        );
        assert!(matches!(
            parse_args(vec_args(&[
                "zone",
                "check",
                "example.zone",
                "--origin",
                "example.my.",
                "--json",
            ])),
            Ok(CliCommand::Zone(ZoneCommand::Check(ZoneFileArgs {
                json: true,
                ..
            })))
        ));
        assert!(matches!(
            parse_args(vec_args(&[
                "zone",
                "inspect",
                "example.zone",
                "--origin",
                "example.my.",
                "--class",
                "CH",
            ])),
            Ok(CliCommand::Zone(ZoneCommand::Inspect(ZoneFileArgs {
                class: RecordClass::CH,
                ..
            })))
        ));
        assert!(matches!(
            parse_args(vec_args(&[
                "zone",
                "format",
                "example.zone",
                "--origin",
                "example.my.",
            ])),
            Ok(CliCommand::Zone(ZoneCommand::Format { .. }))
        ));
        assert!(matches!(
            parse_args(vec_args(&[
                "zone",
                "diff",
                "old.zone",
                "new.zone",
                "--origin",
                "example.my.",
                "--json",
            ])),
            Ok(CliCommand::Zone(ZoneCommand::Diff(ZoneDiffArgs {
                json: true,
                ..
            })))
        ));
        assert!(parse_args(vec_args(&["zone", "check", "example.zone"])).is_err());
        assert!(
            parse_args(vec_args(&[
                "zone",
                "format",
                "example.zone",
                "--origin",
                "example.my.",
                "--json",
            ]))
            .is_err()
        );
        assert!(
            parse_args(vec_args(&[
                "zone",
                "diff",
                "only-one.zone",
                "--origin",
                "example.my.",
            ]))
            .is_err()
        );
    }

    #[test]
    fn parses_resolve_flags_multiple_servers_and_search_domains() {
        assert_eq!(
            parse_args(vec_args(&["resolve", "--help"])),
            Ok(CliCommand::ResolveHelp)
        );
        let cmd = parse_args(vec_args(&[
            "resolve",
            "api",
            "--server",
            "127.0.0.1",
            "--server",
            "192.0.2.2:5354",
            "--port",
            "5353",
            "--type",
            "AAAA",
            "--search",
            "svc.example.my.",
            "--timeout",
            "250ms",
            "--json",
        ]))
        .unwrap();
        let CliCommand::Resolve(args) = cmd else {
            panic!("expected resolve command");
        };
        assert_eq!(args.input, "api");
        assert_eq!(
            args.servers,
            vec![
                "127.0.0.1:5353".parse().unwrap(),
                "192.0.2.2:5354".parse().unwrap(),
            ]
        );
        assert_eq!(args.qtype, RecordType::AAAA);
        assert_eq!(
            args.search_domains,
            vec![Name::from_presentation("svc.example.my.").unwrap()]
        );
        assert_eq!(args.timeout, Duration::from_millis(250));
        assert!(args.json);

        assert!(parse_args(vec_args(&["resolve", "example.my."])).is_err());
        assert!(parse_args(vec_args(&["resolve", "--server", "127.0.0.1"])).is_err());
    }

    #[test]
    fn parses_policy_subcommands_and_rejects_missing_flags() {
        assert_eq!(
            parse_args(vec_args(&["policy", "--help"])),
            Ok(CliCommand::PolicyHelp)
        );
        assert!(matches!(
            parse_args(vec_args(&[
                "policy",
                "check",
                "rules.rpz",
                "--origin",
                "rpz.example.my.",
                "--json",
            ])),
            Ok(CliCommand::Policy(PolicyCommand::Check(PolicyCheckArgs {
                json: true,
                ..
            })))
        ));
        assert!(matches!(
            parse_args(vec_args(&[
                "policy",
                "explain",
                "rules.rpz",
                "--origin",
                "rpz.example.my.",
                "--qname",
                "bad.example.",
                "--type",
                "AAAA",
                "--client",
                "10.0.0.1",
                "--json",
            ])),
            Ok(CliCommand::Policy(PolicyCommand::Explain(
                PolicyExplainArgs {
                    qtype: RecordType::AAAA,
                    json: true,
                    ..
                }
            )))
        ));
        assert!(parse_args(vec_args(&["policy", "check", "rules.rpz"])).is_err());
        assert!(
            parse_args(vec_args(&[
                "policy",
                "explain",
                "rules.rpz",
                "--origin",
                "rpz.example.my.",
            ]))
            .is_err()
        );
    }
}
