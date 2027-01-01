//! Zero-extra-dependency Response Policy Zone (RPZ) master-file trigger parser producing an
//! immutable [`PolicySnapshot`] with RFC 8914 Extended DNS Error codes.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use dnsr_proto::{ExtendedDnsErrorCode, Name, RData};

use crate::error::PolicyError;
use crate::snapshot::PolicySnapshot;
use crate::types::{ClientCidr, DomainMatch, PolicyAction, PolicyRule, ResponseTrigger};

/// Default maximum RPZ input file size in bytes (64 MiB).
pub const DEFAULT_RPZ_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum number of compiled RPZ rules.
pub const DEFAULT_RPZ_MAX_RULES: usize = 1_000_000;

/// Resource limits enforced by [`parse_rpz`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpzLimits {
    /// Maximum input text length in bytes.
    pub max_file_bytes: usize,
    /// Maximum number of policy rules emitted.
    pub max_rules: usize,
}

impl RpzLimits {
    /// Default RPZ parser limits.
    pub const DEFAULT: Self = Self {
        max_file_bytes: DEFAULT_RPZ_MAX_FILE_BYTES,
        max_rules: DEFAULT_RPZ_MAX_RULES,
    };

    /// Constructs `RpzLimits` with default bounds.
    #[must_use]
    pub const fn new() -> Self {
        Self::DEFAULT
    }
}

impl Default for RpzLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Parses an RPZ master-file subset into a compiled [`PolicySnapshot`] at `generation`.
///
/// Supported triggers and actions (RFC 8914 EDE attached automatically):
/// - `CNAME .` -> [`PolicyAction::NxDomain`] (`FILTERED`)
/// - `CNAME *.` -> [`PolicyAction::NoData`] (`FILTERED`)
/// - `CNAME rpz-passthru.` -> [`PolicyAction::Allow`] (`is_exception = true`)
/// - `CNAME rpz-drop.` -> [`PolicyAction::Refuse`] (`BLOCKED`)
/// - `CNAME rpz-tcp-only.` -> [`PolicyAction::Truncate`] (`FILTERED`)
/// - `A <ipv4>` / `AAAA <ipv6>` -> [`PolicyAction::Redirect`] (`FORGED_ANSWER`)
pub fn parse_rpz(
    text: &str,
    rpz_origin: &Name,
    generation: u64,
    limits: RpzLimits,
) -> Result<Arc<PolicySnapshot>, PolicyError> {
    if text.len() > limits.max_file_bytes {
        return Err(PolicyError::LimitExceeded {
            limit: "max_file_bytes",
        });
    }

    let origin_fqdn = rpz_origin.to_string().to_ascii_lowercase();
    let origin_with_dot = format!(".{origin_fqdn}");
    let mut rules = Vec::new();
    let mut paren_depth = 0usize;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let stripped = strip_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }

        if paren_depth > 0 {
            paren_depth = update_paren_depth(paren_depth, stripped);
            continue;
        }

        let upper = stripped.to_ascii_uppercase();
        if upper.starts_with("$TTL ") {
            continue;
        }
        if upper.starts_with("$ORIGIN ") {
            let mut parts = stripped.split_ascii_whitespace();
            let _ = parts.next();
            let Some(origin_arg) = parts.next() else {
                return Err(PolicyError::RpzParse {
                    line: line_no,
                    message: String::from("missing domain argument for `$ORIGIN`"),
                });
            };
            if parts.next().is_some() {
                return Err(PolicyError::RpzParse {
                    line: line_no,
                    message: String::from("unexpected trailing tokens in `$ORIGIN` directive"),
                });
            }
            let parsed =
                Name::from_presentation(origin_arg).map_err(|err| PolicyError::RpzParse {
                    line: line_no,
                    message: format!("invalid `$ORIGIN` domain `{origin_arg}`: {err}"),
                })?;
            if parsed.to_string().to_ascii_lowercase() != origin_fqdn {
                return Err(PolicyError::RpzParse {
                    line: line_no,
                    message: format!(
                        "`$ORIGIN` `{origin_arg}` does not match RPZ origin `{origin_fqdn}`"
                    ),
                });
            }
            continue;
        }

        let tokens: Vec<&str> = stripped.split_ascii_whitespace().collect();
        let Some(&raw_owner) = tokens.first() else {
            continue;
        };

        let mut cursor = 1usize;
        if let Some(&tok) = tokens.get(cursor)
            && tok.bytes().all(|b| b.is_ascii_digit())
        {
            cursor = cursor.saturating_add(1);
        }
        if let Some(&tok) = tokens.get(cursor)
            && is_class_token(tok)
        {
            cursor = cursor.saturating_add(1);
        }
        let Some(&raw_rtype) = tokens.get(cursor) else {
            return Err(PolicyError::RpzParse {
                line: line_no,
                message: String::from("missing record type"),
            });
        };
        cursor = cursor.saturating_add(1);

        let rtype_upper = raw_rtype.to_ascii_uppercase();
        if (rtype_upper == "SOA" || rtype_upper == "NS") && is_apex_owner(raw_owner, &origin_fqdn) {
            paren_depth = update_paren_depth(paren_depth, stripped);
            continue;
        }

        if rules.len() >= limits.max_rules {
            return Err(PolicyError::LimitExceeded { limit: "max_rules" });
        }

        let Some(&raw_target) = tokens.get(cursor) else {
            return Err(PolicyError::RpzParse {
                line: line_no,
                message: format!("missing RDATA value for `{rtype_upper}`"),
            });
        };
        if tokens.get(cursor.saturating_add(1)).is_some() {
            return Err(PolicyError::RpzParse {
                line: line_no,
                message: String::from("unexpected trailing tokens in RPZ rule"),
            });
        }

        let trigger = strip_origin(raw_owner, &origin_with_dot, line_no)?;
        let (domain, response_trigger) = parse_rpz_trigger(&trigger, line_no)?;
        let (action, is_exception, ede) = parse_rpz_action(&rtype_upper, raw_target, line_no)?;

        rules.push(PolicyRule {
            id: format!("rpz-{line_no:04}"),
            priority: 10,
            is_exception,
            domain,
            client_cidr: None,
            qtype: None,
            response_trigger,
            action,
            ede,
            tags: vec![String::from("rpz")],
        });
    }

    if paren_depth != 0 {
        return Err(PolicyError::RpzParse {
            line: text.lines().count().max(1),
            message: String::from("unclosed `(` in RPZ file"),
        });
    }

    Ok(PolicySnapshot::compile(generation, rules))
}

fn strip_comment(line: &str) -> &str {
    match line.find(';') {
        Some(pos) => line.get(..pos).unwrap_or(line),
        None => line,
    }
}

fn update_paren_depth(mut depth: usize, line: &str) -> usize {
    for b in line.bytes() {
        if b == b'(' {
            depth = depth.saturating_add(1);
        } else if b == b')' {
            depth = depth.saturating_sub(1);
        }
    }
    depth
}

fn is_class_token(tok: &str) -> bool {
    let upper = tok.to_ascii_uppercase();
    matches!(upper.as_str(), "IN" | "CH" | "HS")
        || upper
            .strip_prefix("CLASS")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_apex_owner(raw_owner: &str, origin_fqdn: &str) -> bool {
    raw_owner == "@" || raw_owner.to_ascii_lowercase() == origin_fqdn
}

fn strip_origin(
    raw_owner: &str,
    origin_with_dot: &str,
    line: usize,
) -> Result<String, PolicyError> {
    if raw_owner == "@" {
        return Err(PolicyError::RpzParse {
            line,
            message: String::from("apex `@` cannot be used as an RPZ trigger"),
        });
    }
    if raw_owner.ends_with('.') {
        let lower = raw_owner.to_ascii_lowercase();
        let Some(prefix_len) = lower.len().checked_sub(origin_with_dot.len()) else {
            return Err(PolicyError::RpzParse {
                line,
                message: format!(
                    "FQDN trigger `{raw_owner}` does not end with `{origin_with_dot}`"
                ),
            });
        };
        if !lower.ends_with(origin_with_dot) {
            return Err(PolicyError::RpzParse {
                line,
                message: format!(
                    "FQDN trigger `{raw_owner}` does not end with `{origin_with_dot}`"
                ),
            });
        }
        let Some(stripped) = raw_owner.get(..prefix_len) else {
            return Err(PolicyError::RpzParse {
                line,
                message: format!("invalid trigger boundary in `{raw_owner}`"),
            });
        };
        if stripped.is_empty() {
            return Err(PolicyError::RpzParse {
                line,
                message: format!("empty trigger after stripping `{origin_with_dot}`"),
            });
        }
        Ok(stripped.to_owned())
    } else {
        Ok(raw_owner.to_owned())
    }
}

fn parse_rpz_trigger(
    trigger: &str,
    line: usize,
) -> Result<(Option<DomainMatch>, Option<ResponseTrigger>), PolicyError> {
    let lower = trigger.to_ascii_lowercase();
    if let Some(prefix) = lower.strip_suffix(".rpz-ip") {
        let cidr = parse_reversed_ip_cidr(prefix, line)?;
        return Ok((None, Some(ResponseTrigger::Ip(cidr))));
    }
    if let Some(prefix) = lower.strip_suffix(".rpz-nsip") {
        let cidr = parse_reversed_ip_cidr(prefix, line)?;
        return Ok((None, Some(ResponseTrigger::NsIp(cidr))));
    }
    if let Some(prefix) = lower.strip_suffix(".rpz-nsdname") {
        let dm = parse_trigger_domain(prefix, line)?;
        return Ok((None, Some(ResponseTrigger::NsDname(dm))));
    }
    let dm = parse_trigger_domain(trigger, line)?;
    Ok((Some(dm), None))
}

fn parse_reversed_ip_cidr(raw: &str, line: usize) -> Result<ClientCidr, PolicyError> {
    let labels: Vec<&str> = raw.split('.').collect();
    let Some((prefix_s, rest)) = labels.split_first() else {
        return Err(PolicyError::RpzParse {
            line,
            message: format!("empty RPZ IP trigger `{raw}`"),
        });
    };
    let prefix = prefix_s.parse::<u8>().map_err(|_| PolicyError::RpzParse {
        line,
        message: format!("invalid RPZ IP prefix length `{prefix_s}`"),
    })?;

    // IPv4 reversed notation: `<prefix>.<o4>.<o3>.<o2>.<o1>`.
    if rest.len() == 4
        && !rest.iter().any(|l| l.eq_ignore_ascii_case("zz"))
        && let (Ok(o4), Ok(o3), Ok(o2), Ok(o1)) = (
            rest.first().copied().unwrap_or("").parse::<u8>(),
            rest.get(1).copied().unwrap_or("").parse::<u8>(),
            rest.get(2).copied().unwrap_or("").parse::<u8>(),
            rest.get(3).copied().unwrap_or("").parse::<u8>(),
        )
    {
        return ClientCidr::new_v4(Ipv4Addr::new(o1, o2, o3, o4), prefix).map_err(|_| {
            PolicyError::RpzParse {
                line,
                message: format!("invalid IPv4 prefix length `{prefix}` in `{raw}`"),
            }
        });
    }

    // IPv6 reversed notation with optional single `zz` zero-group compression.
    let mut zz_idx: Option<usize> = None;
    for (idx, &lbl) in rest.iter().enumerate() {
        if lbl.eq_ignore_ascii_case("zz") {
            if zz_idx.is_some() {
                return Err(PolicyError::RpzParse {
                    line,
                    message: format!("multiple `zz` labels in IPv6 RPZ trigger `{raw}`"),
                });
            }
            zz_idx = Some(idx);
        }
    }
    let mut groups: Vec<u16> = Vec::with_capacity(8);
    if let Some(pos) = zz_idx {
        let non_zz = rest.len().saturating_sub(1);
        if non_zz > 8 {
            return Err(PolicyError::RpzParse {
                line,
                message: format!("too many IPv6 groups in RPZ trigger `{raw}`"),
            });
        }
        let zeros = 8usize.saturating_sub(non_zz);
        for &lbl in rest.get(..pos).unwrap_or(&[]) {
            groups.push(parse_hex_u16(lbl, line)?);
        }
        groups.resize(groups.len().saturating_add(zeros), 0);
        for &lbl in rest.get(pos.saturating_add(1)..).unwrap_or(&[]) {
            groups.push(parse_hex_u16(lbl, line)?);
        }
    } else {
        if rest.len() != 8 {
            return Err(PolicyError::RpzParse {
                line,
                message: format!("invalid IP RPZ trigger `{raw}`"),
            });
        }
        for &lbl in rest {
            groups.push(parse_hex_u16(lbl, line)?);
        }
    }
    groups.reverse();
    let segs: [u16; 8] = groups
        .as_slice()
        .try_into()
        .map_err(|_| PolicyError::RpzParse {
            line,
            message: format!("invalid IPv6 RPZ trigger `{raw}`"),
        })?;
    ClientCidr::new_v6(Ipv6Addr::from(segs), prefix).map_err(|_| PolicyError::RpzParse {
        line,
        message: format!("invalid IPv6 prefix length `{prefix}` in `{raw}`"),
    })
}

fn parse_hex_u16(lbl: &str, line: usize) -> Result<u16, PolicyError> {
    if lbl.is_empty() || lbl.len() > 4 {
        return Err(PolicyError::RpzParse {
            line,
            message: format!("invalid hex group `{lbl}` in IPv6 RPZ trigger"),
        });
    }
    u16::from_str_radix(lbl, 16).map_err(|_| PolicyError::RpzParse {
        line,
        message: format!("invalid hex group `{lbl}` in IPv6 RPZ trigger"),
    })
}

fn parse_trigger_domain(trigger: &str, line: usize) -> Result<DomainMatch, PolicyError> {
    if let Some(rest) = trigger.strip_prefix("*.") {
        let name = Name::from_presentation(rest).map_err(|err| PolicyError::RpzParse {
            line,
            message: format!("invalid wildcard suffix `{trigger}`: {err}"),
        })?;
        Ok(DomainMatch::StrictSubdomain(name))
    } else {
        let name = Name::from_presentation(trigger).map_err(|err| PolicyError::RpzParse {
            line,
            message: format!("invalid trigger domain `{trigger}`: {err}"),
        })?;
        Ok(DomainMatch::Exact(name))
    }
}

fn parse_rpz_action(
    rtype_upper: &str,
    raw_target: &str,
    line: usize,
) -> Result<(PolicyAction, bool, Option<ExtendedDnsErrorCode>), PolicyError> {
    match rtype_upper {
        "CNAME" => {
            let lower = raw_target.to_ascii_lowercase();
            match lower.as_str() {
                "." => Ok((
                    PolicyAction::NxDomain,
                    false,
                    Some(ExtendedDnsErrorCode::FILTERED),
                )),
                "*." => Ok((
                    PolicyAction::NoData,
                    false,
                    Some(ExtendedDnsErrorCode::FILTERED),
                )),
                "rpz-passthru." | "rpz-passthru" => Ok((PolicyAction::Allow, true, None)),
                "rpz-drop." | "rpz-drop" => Ok((
                    PolicyAction::Refuse,
                    false,
                    Some(ExtendedDnsErrorCode::BLOCKED),
                )),
                "rpz-tcp-only." | "rpz-tcp-only" => Ok((
                    PolicyAction::Truncate,
                    false,
                    Some(ExtendedDnsErrorCode::FILTERED),
                )),
                other => Err(PolicyError::RpzParse {
                    line,
                    message: format!("unsupported RPZ CNAME target `{other}`"),
                }),
            }
        }
        "A" => {
            let ip = raw_target
                .parse::<Ipv4Addr>()
                .map_err(|_| PolicyError::RpzParse {
                    line,
                    message: format!("invalid IPv4 redirect address `{raw_target}`"),
                })?;
            Ok((
                PolicyAction::Redirect(vec![RData::A(ip)]),
                false,
                Some(ExtendedDnsErrorCode::FORGED_ANSWER),
            ))
        }
        "AAAA" => {
            let ip = raw_target
                .parse::<Ipv6Addr>()
                .map_err(|_| PolicyError::RpzParse {
                    line,
                    message: format!("invalid IPv6 redirect address `{raw_target}`"),
                })?;
            Ok((
                PolicyAction::Redirect(vec![RData::AAAA(ip)]),
                false,
                Some(ExtendedDnsErrorCode::FORGED_ANSWER),
            ))
        }
        other => Err(PolicyError::RpzParse {
            line,
            message: format!("unsupported RPZ action record type `{other}`"),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::Ipv6Addr;

    use dnsr_proto::RecordType;

    use super::*;
    use crate::types::PolicyQuery;

    fn q(domain: &str) -> PolicyQuery {
        PolicyQuery {
            client_ip: "192.0.2.5".parse().unwrap(),
            qname: Name::from_presentation(domain).unwrap(),
            qtype: RecordType::A,
        }
    }

    #[test]
    fn parses_all_rpz_actions_wildcard_exception_and_multiline_soa() {
        let origin = Name::from_presentation("rpz.example.my.").unwrap();
        let src = "\
$TTL 60
$ORIGIN rpz.example.my.
; header comments and multi-line SOA must be skipped cleanly
@ IN SOA ns1.example.my. hm.example.my. (
    2026123101 ; serial
    3600       ; refresh
    600        ; retry
    86400      ; expire
    60 )       ; minimum
@ IN NS ns1.example.my.
nx.bad.example CNAME .
nodata.bad.example 300 IN CNAME *.
*.wild.example.rpz.example.my. CNAME .
safe.wild.example CNAME rpz-passthru.
drop.example IN CNAME rpz-drop.
redir4.example IN A 192.0.2.99
redir6.example IN AAAA 2001:db8::99
";
        let snap = parse_rpz(src, &origin, 1, RpzLimits::DEFAULT).unwrap();
        assert_eq!(snap.rule_count(), 7);

        let d_nx = snap.evaluate(&q("nx.bad.example."));
        assert_eq!(d_nx.action, PolicyAction::NxDomain);
        assert_eq!(d_nx.ede, Some(ExtendedDnsErrorCode::FILTERED));

        let d_nd = snap.evaluate(&q("nodata.bad.example."));
        assert_eq!(d_nd.action, PolicyAction::NoData);
        assert_eq!(d_nd.ede, Some(ExtendedDnsErrorCode::FILTERED));

        // Wildcard *.wild.example stripped of FQDN origin matches strict subdomain.
        let d_wild = snap.evaluate(&q("sub.wild.example."));
        assert_eq!(d_wild.action, PolicyAction::NxDomain);

        // rpz-passthru. exception overrides wildcard block at equal priority.
        let d_exc = snap.evaluate(&q("safe.wild.example."));
        assert_eq!(d_exc.action, PolicyAction::Allow);
        assert_eq!(d_exc.ede, None);
        assert!(d_exc.reason.contains("exception"));

        let d_drop = snap.evaluate(&q("drop.example."));
        assert_eq!(d_drop.action, PolicyAction::Refuse);
        assert_eq!(d_drop.ede, Some(ExtendedDnsErrorCode::BLOCKED));

        let d_v4 = snap.evaluate(&q("redir4.example."));
        assert_eq!(
            d_v4.action,
            PolicyAction::Redirect(vec![RData::A(Ipv4Addr::new(192, 0, 2, 99))])
        );
        assert_eq!(d_v4.ede, Some(ExtendedDnsErrorCode::FORGED_ANSWER));

        let d_v6 = snap.evaluate(&q("redir6.example."));
        assert_eq!(
            d_v6.action,
            PolicyAction::Redirect(vec![RData::AAAA(Ipv6Addr::new(
                0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x99
            ))])
        );
        assert_eq!(d_v6.ede, Some(ExtendedDnsErrorCode::FORGED_ANSWER));
    }

    #[test]
    fn rejects_malformed_lines_with_line_numbers_and_enforces_limits() {
        let origin = Name::from_presentation("rpz.example.my.").unwrap();
        let bad = "ok.example CNAME .\nbad.example CNAME unknown.target.\n";
        let err = parse_rpz(bad, &origin, 1, RpzLimits::DEFAULT).unwrap_err();
        assert!(matches!(err, PolicyError::RpzParse { line: 2, .. }));

        let capped = parse_rpz(
            "a.example CNAME .\nb.example CNAME .\n",
            &origin,
            1,
            RpzLimits {
                max_file_bytes: 1024,
                max_rules: 1,
            },
        )
        .unwrap_err();
        assert!(matches!(
            capped,
            PolicyError::LimitExceeded { limit: "max_rules" }
        ));

        let too_big = parse_rpz(
            "a.example CNAME .\n",
            &origin,
            1,
            RpzLimits {
                max_file_bytes: 4,
                max_rules: 10,
            },
        )
        .unwrap_err();
        assert!(matches!(
            too_big,
            PolicyError::LimitExceeded {
                limit: "max_file_bytes"
            }
        ));
    }
}
