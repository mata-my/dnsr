//! Zero-dependency command-line argument parser for `dnsr`.

use std::net::{IpAddr, SocketAddr};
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

/// Parsed CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Print help text.
    Help,
    /// Print version information.
    Version {
        /// Emit JSON output when `true`.
        json: bool,
    },
    /// Execute a DNS query.
    Query(QueryArgs),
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
            "missing command (expected `query` or `version`)",
        ));
    };

    match first.as_str() {
        "-h" | "--help" => Ok(CliCommand::Help),
        "version" => parse_version_args(iter),
        "query" => parse_query_args(iter),
        other => Err(format!(
            "unknown command `{other}` (expected `query` or `version`)"
        )),
    }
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
}
