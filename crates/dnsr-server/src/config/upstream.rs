//! `[forwarding] upstreams` entries: plain `ip:port`, DNS-over-TLS, or DNS-over-HTTPS.
//!
//! Accepted forms:
//! - `"192.0.2.1:53"`: plain UDP with TCP fallback (the original syntax);
//! - `"tls://dns.example"`, `"tls://dns.example:853"`, `"tls://192.0.2.1:853#dns.example"`: DoT;
//!   `#name` sets the TLS server name when the host is an address;
//! - `"https://dns.example/dns-query"`, `"https://192.0.2.1/dns-query#dns.example"`: DoH (POST);
//! - a table `{ url = "...", tls_name = "...", addresses = ["192.0.2.1"], ca_file = "ca.pem" }`
//!   for pinned addresses and an extra trusted CA.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const DOT_DEFAULT_PORT: u16 = 853;
const DOH_DEFAULT_PORT: u16 = 443;
const DOH_DEFAULT_PATH: &str = "/dns-query";

/// Encrypted upstream protocol selected by the URL scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptedScheme {
    /// `tls://`: RFC 7858 DNS-over-TLS.
    Tls,
    /// `https://`: RFC 8484 DNS-over-HTTPS, with the request path.
    Https {
        /// HTTP request path, e.g. `/dns-query`.
        path: String,
    },
}

/// Explicit upstream address-resolution policy for encrypted forwarding upstreams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamBootstrapMode {
    /// Use explicit pinned `addresses` only; never invoke OS or bootstrap resolvers.
    Pinned,
    /// Resolve `host` via designated `bootstrap_resolvers` (UDP/TCP DNS, zero OS resolver).
    Bootstrap,
    /// Resolve `host` via the operating system resolver.
    System,
    /// Resolve via bootstrap/system resolver, falling back to persisted LKG endpoints on error.
    Lkg,
}

/// Runtime status snapshot recorded for each configured encrypted upstream endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamBootstrapStatus {
    /// Canonical upstream identifier (`host:port:tls_name`).
    pub upstream: String,
    /// Effective bootstrap resolution mode applied.
    pub mode: UpstreamBootstrapMode,
    /// Resolved socket addresses currently active for this upstream.
    pub resolved_addresses: Vec<SocketAddr>,
    /// Unix epoch timestamp when these addresses were last resolved.
    pub last_resolved_epoch_secs: u64,
}

/// A parsed encrypted upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedTarget {
    /// DoT or DoH.
    pub scheme: EncryptedScheme,
    /// Host from the URL: a hostname or an IP literal.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Name verified against the server certificate (and sent as SNI and the HTTP `Host`).
    pub tls_name: String,
    /// Pinned addresses. Empty means `host` is resolved per [`Self::effective_bootstrap_mode`].
    pub addresses: Vec<IpAddr>,
    /// Optional explicit bootstrap policy overriding backward-compatible defaults.
    pub bootstrap_mode: Option<UpstreamBootstrapMode>,
    /// Optional explicit `ip:port` bootstrap DNS resolvers (used in `bootstrap` / `lkg` modes).
    pub bootstrap_resolvers: Vec<String>,
    /// Optional PEM file with extra trusted CA certificates (absolute after config load).
    pub ca_file: Option<PathBuf>,
}

impl EncryptedTarget {
    /// Returns the effective [`UpstreamBootstrapMode`], applying backward-compatible defaults
    /// when `bootstrap_mode` is omitted.
    #[must_use]
    pub const fn effective_bootstrap_mode(&self) -> UpstreamBootstrapMode {
        if let Some(mode) = self.bootstrap_mode {
            mode
        } else if !self.addresses.is_empty() {
            UpstreamBootstrapMode::Pinned
        } else if !self.bootstrap_resolvers.is_empty() {
            UpstreamBootstrapMode::Bootstrap
        } else {
            UpstreamBootstrapMode::System
        }
    }

    /// Returns the canonical key used to correlate resolved endpoints across reloads and LKG.
    #[must_use]
    pub fn bootstrap_key(&self) -> String {
        format!("{}:{}:{}", self.host, self.port, self.tls_name)
    }
}

/// Where one configured upstream sends queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    /// Plain DNS over UDP with TCP fallback.
    Plain(SocketAddr),
    /// DNS-over-TLS or DNS-over-HTTPS.
    Encrypted(EncryptedTarget),
}

/// One `upstreams` entry, as written in the config and as parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamSpec {
    url: String,
    tls_name: Option<String>,
    addresses: Vec<IpAddr>,
    bootstrap_mode: Option<UpstreamBootstrapMode>,
    bootstrap_resolvers: Vec<String>,
    ca_file: Option<PathBuf>,
    target: UpstreamTarget,
}

impl UpstreamSpec {
    /// Parses one upstream entry from its URL and optional table fields.
    pub fn parse(
        url: &str,
        tls_name: Option<String>,
        addresses: Vec<IpAddr>,
        ca_file: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::parse_with_bootstrap(url, tls_name, addresses, None, Vec::new(), ca_file)
    }

    /// Parses one upstream entry including explicit bootstrap policy fields.
    pub fn parse_with_bootstrap(
        url: &str,
        tls_name: Option<String>,
        addresses: Vec<IpAddr>,
        bootstrap_mode: Option<UpstreamBootstrapMode>,
        bootstrap_resolvers: Vec<String>,
        ca_file: Option<PathBuf>,
    ) -> Result<Self, String> {
        let target = parse_target(
            url,
            tls_name.as_deref(),
            &addresses,
            bootstrap_mode,
            &bootstrap_resolvers,
            ca_file.as_deref(),
        )?;
        Ok(Self {
            url: url.to_owned(),
            tls_name,
            addresses,
            bootstrap_mode,
            bootstrap_resolvers,
            ca_file,
            target,
        })
    }

    /// Returns where this upstream sends queries.
    #[must_use]
    pub const fn target(&self) -> &UpstreamTarget {
        &self.target
    }

    /// Makes a relative `ca_file` absolute against the config file's directory.
    pub(crate) fn resolve_relative_paths(&mut self, base_dir: &Path) {
        let absolutize = |p: &mut Option<PathBuf>| {
            if let Some(path) = p.take() {
                *p = Some(if path.is_absolute() {
                    path
                } else {
                    base_dir.join(path)
                });
            }
        };
        absolutize(&mut self.ca_file);
        if let UpstreamTarget::Encrypted(ref mut t) = self.target {
            absolutize(&mut t.ca_file);
        }
    }
}

impl From<SocketAddr> for UpstreamSpec {
    fn from(addr: SocketAddr) -> Self {
        Self {
            url: addr.to_string(),
            tls_name: None,
            addresses: Vec::new(),
            bootstrap_mode: None,
            bootstrap_resolvers: Vec::new(),
            ca_file: None,
            target: UpstreamTarget::Plain(addr),
        }
    }
}

impl fmt::Display for UpstreamSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.url)
    }
}

fn parse_target(
    url: &str,
    tls_name: Option<&str>,
    addresses: &[IpAddr],
    bootstrap_mode: Option<UpstreamBootstrapMode>,
    bootstrap_resolvers: &[String],
    ca_file: Option<&Path>,
) -> Result<UpstreamTarget, String> {
    if let Ok(addr) = url.parse::<SocketAddr>() {
        if tls_name.is_some()
            || !addresses.is_empty()
            || bootstrap_mode.is_some()
            || !bootstrap_resolvers.is_empty()
            || ca_file.is_some()
        {
            return Err(format!(
                "upstream `{url}`: tls_name, addresses, bootstrap_mode, bootstrap_resolvers and ca_file only apply to tls:// and https:// upstreams"
            ));
        }
        return Ok(UpstreamTarget::Plain(addr));
    }
    let bad = || {
        format!(
            "upstream `{url}` must be ip:port, tls://host[:port][#name] or https://host[:port][/path][#name]"
        )
    };
    let (base, fragment) = match url.split_once('#') {
        Some((base, frag)) => (base, Some(frag)),
        None => (url, None),
    };
    let (scheme, rest, default_port) = if let Some(rest) = base.strip_prefix("tls://") {
        (EncryptedScheme::Tls, rest, DOT_DEFAULT_PORT)
    } else if let Some(rest) = base.strip_prefix("https://") {
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, DOH_DEFAULT_PATH),
        };
        if path.chars().any(|c| c == '?' || c.is_whitespace()) {
            return Err(format!(
                "upstream `{url}`: DoH path must not contain a query string or whitespace"
            ));
        }
        (
            EncryptedScheme::Https {
                path: path.to_owned(),
            },
            authority,
            DOH_DEFAULT_PORT,
        )
    } else {
        return Err(bad());
    };
    if matches!(scheme, EncryptedScheme::Tls) && rest.contains('/') {
        return Err(bad());
    }
    let (host, port) = split_authority(rest, default_port).ok_or_else(bad)?;
    let host_ip = host.parse::<IpAddr>().ok();
    if host_ip.is_none() && !is_hostname(&host) {
        return Err(bad());
    }

    let name = match (tls_name, fragment) {
        (Some(_), Some(_)) => {
            return Err(format!(
                "upstream `{url}`: give the TLS name either as `#name` or as tls_name, not both"
            ));
        }
        (Some(n), None) | (None, Some(n)) => n.to_owned(),
        (None, None) => host.clone(),
    };
    if name.is_empty() {
        return Err(format!("upstream `{url}`: TLS name must not be empty"));
    }
    if name.parse::<IpAddr>().is_err() && !is_hostname(&name) {
        return Err(format!(
            "upstream `{url}`: TLS name `{name}` must be a valid hostname or IP address"
        ));
    }

    let pinned = match host_ip {
        Some(ip) if addresses.is_empty() => vec![ip],
        Some(_) => {
            return Err(format!(
                "upstream `{url}`: addresses cannot be combined with an IP-literal host"
            ));
        }
        None => addresses.to_vec(),
    };

    for resolver in bootstrap_resolvers {
        if resolver.parse::<SocketAddr>().is_err() {
            return Err(format!(
                "upstream `{url}`: invalid bootstrap resolver `{resolver}` (expected ip:port)"
            ));
        }
    }
    if bootstrap_mode == Some(UpstreamBootstrapMode::Pinned) && pinned.is_empty() {
        return Err(format!(
            "upstream `{url}`: bootstrap_mode = \"pinned\" requires non-empty `addresses`"
        ));
    }
    if bootstrap_mode == Some(UpstreamBootstrapMode::Bootstrap) && bootstrap_resolvers.is_empty() {
        return Err(format!(
            "upstream `{url}`: bootstrap_mode = \"bootstrap\" requires non-empty `bootstrap_resolvers`"
        ));
    }

    Ok(UpstreamTarget::Encrypted(EncryptedTarget {
        scheme,
        host,
        port,
        tls_name: name,
        addresses: pinned,
        bootstrap_mode,
        bootstrap_resolvers: bootstrap_resolvers.to_vec(),
        ca_file: ca_file.map(Path::to_path_buf),
    }))
}

/// Splits `host[:port]` / `[v6][:port]`, returning `None` when malformed.
fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let parse_port = |p: &str| p.parse::<u16>().ok().filter(|port| *port != 0);
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match after {
            "" => default_port,
            _ => parse_port(after.strip_prefix(':')?)?,
        };
        return Some((ip.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host.to_owned(), parse_port(port)?)),
        Some(_) => None, // unbracketed IPv6 literal
        None => Some((authority.to_owned(), default_port)),
    }
}

fn is_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamTable {
    url: String,
    #[serde(default)]
    tls_name: Option<String>,
    #[serde(default)]
    addresses: Vec<IpAddr>,
    #[serde(default)]
    bootstrap_mode: Option<UpstreamBootstrapMode>,
    #[serde(default)]
    bootstrap_resolvers: Vec<String>,
    #[serde(default)]
    ca_file: Option<PathBuf>,
}

impl<'de> Deserialize<'de> for UpstreamSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SpecVisitor;

        impl<'de> Visitor<'de> for SpecVisitor {
            type Value = UpstreamSpec;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an upstream string (ip:port, tls://..., https://...) or table")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                UpstreamSpec::parse(v, None, Vec::new(), None).map_err(E::custom)
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let t = UpstreamTable::deserialize(de::value::MapAccessDeserializer::new(map))?;
                UpstreamSpec::parse_with_bootstrap(
                    &t.url,
                    t.tls_name,
                    t.addresses,
                    t.bootstrap_mode,
                    t.bootstrap_resolvers,
                    t.ca_file,
                )
                .map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(SpecVisitor)
    }
}

impl Serialize for UpstreamSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Table<'a> {
            url: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            tls_name: Option<&'a str>,
            #[serde(skip_serializing_if = "<[IpAddr]>::is_empty")]
            addresses: &'a [IpAddr],
            #[serde(skip_serializing_if = "Option::is_none")]
            bootstrap_mode: Option<UpstreamBootstrapMode>,
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            bootstrap_resolvers: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            ca_file: Option<&'a Path>,
        }
        if self.tls_name.is_none()
            && self.addresses.is_empty()
            && self.bootstrap_mode.is_none()
            && self.bootstrap_resolvers.is_empty()
            && self.ca_file.is_none()
        {
            return serializer.serialize_str(&self.url);
        }
        Table {
            url: &self.url,
            tls_name: self.tls_name.as_deref(),
            addresses: &self.addresses,
            bootstrap_mode: self.bootstrap_mode,
            bootstrap_resolvers: &self.bootstrap_resolvers,
            ca_file: self.ca_file.as_deref(),
        }
        .serialize(serializer)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    fn enc(s: &str) -> EncryptedTarget {
        match UpstreamSpec::parse(s, None, Vec::new(), None)
            .unwrap()
            .target
        {
            UpstreamTarget::Encrypted(t) => t,
            UpstreamTarget::Plain(a) => panic!("expected encrypted, got plain {a}"),
        }
    }

    #[test]
    fn plain_socket_addresses_still_parse() {
        for s in ["192.0.2.1:53", "[2001:db8::1]:53"] {
            let spec = UpstreamSpec::parse(s, None, Vec::new(), None).unwrap();
            assert_eq!(spec.target, UpstreamTarget::Plain(s.parse().unwrap()));
        }
    }

    #[test]
    fn dot_forms() {
        let t = enc("tls://dns.example");
        assert_eq!((t.host.as_str(), t.port), ("dns.example", 853));
        assert_eq!(t.tls_name, "dns.example");
        assert!(t.addresses.is_empty());

        let t = enc("tls://192.0.2.1:8853#dns.example");
        assert_eq!(t.port, 8853);
        assert_eq!(t.tls_name, "dns.example");
        assert_eq!(t.addresses, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);

        let t = enc("tls://[2001:db8::53]#dns.example");
        assert_eq!((t.port, t.tls_name.as_str()), (853, "dns.example"));
        assert_eq!(t.addresses, vec!["2001:db8::53".parse::<IpAddr>().unwrap()]);
        assert_eq!(t.scheme, EncryptedScheme::Tls);
    }

    #[test]
    fn doh_forms() {
        let t = enc("https://dns.example/dns-query");
        assert_eq!(
            t.scheme,
            EncryptedScheme::Https {
                path: "/dns-query".into()
            }
        );
        assert_eq!((t.port, t.tls_name.as_str()), (443, "dns.example"));
        let t = enc("https://dns.example:8443");
        assert_eq!(
            (t.port, t.scheme),
            (
                8443,
                EncryptedScheme::Https {
                    path: "/dns-query".into()
                }
            )
        );
    }

    #[test]
    fn invalid_forms_are_rejected() {
        for s in [
            "dns.example:53",
            "udp://192.0.2.1:53",
            "tls://",
            "tls://dns.example:0",
            "tls://dns.example/path",
            "tls://2001:db8::1:853",
            "https://dns.example/q?dns=x",
            "tls://bad_host.example",
            "tls://-bad.example",
            "tls://bad-.example",
            "tls://a.-b.example",
            "tls://dns.example#",
            "tls://192.0.2.1#has space",
            "tls://192.0.2.1#bad\r\nHost: evil",
            "tls://192.0.2.1#-bad.example",
        ] {
            assert!(
                UpstreamSpec::parse(s, None, Vec::new(), None).is_err(),
                "`{s}` should be rejected"
            );
        }
        assert!(UpstreamSpec::parse("192.0.2.1:53", Some("x".into()), Vec::new(), None).is_err());
        assert!(
            UpstreamSpec::parse("tls://192.0.2.1#a.example", Some("b".into()), vec![], None)
                .is_err()
        );
    }

    #[test]
    fn toml_string_and_table_forms_round_trip() {
        #[derive(Deserialize, Serialize)]
        struct Wrap {
            upstreams: Vec<UpstreamSpec>,
        }
        let text = r#"
upstreams = [
  "192.0.2.1:53",
  "tls://dns.example:853",
  { url = "tls://dns.example", addresses = ["192.0.2.2", "2001:db8::2"], ca_file = "/etc/ca.pem" },
]
"#;
        let w: Wrap = toml::from_str(text).unwrap();
        assert_eq!(w.upstreams.len(), 3);
        let UpstreamTarget::Encrypted(ref t) = *w.upstreams[2].target() else {
            panic!("table entry should be encrypted");
        };
        assert_eq!(t.addresses.len(), 2);
        assert_eq!(t.ca_file.as_deref(), Some(Path::new("/etc/ca.pem")));

        let again: Wrap = toml::from_str(&toml::to_string(&w).unwrap()).unwrap();
        assert_eq!(again.upstreams, w.upstreams);

        let err = toml::from_str::<Wrap>(r#"upstreams = [{ url = "tls://a.example", bogus = 1 }]"#);
        assert!(err.is_err());
    }
}
