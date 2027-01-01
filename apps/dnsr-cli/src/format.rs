//! Human (`dig`-style) and versioned JSON output formatters for `dnsr`.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use dnsr::net::TransportProtocol;
use dnsr::proto::{EdnsOptionRef, MessageView, RDataRef, ResourceLimits, ResourceRecordRef};
use serde::Serialize;

/// JSON output schema version emitted by `dnsr`.
pub const JSON_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize)]
struct VersionJson {
    schema_version: u32,
    name: &'static str,
    version: &'static str,
}

#[derive(Debug, Serialize)]
struct QueryJson {
    schema_version: u32,
    header: HeaderJson,
    extended_rcode: String,
    protocol: &'static str,
    server: String,
    elapsed_ms: f64,
    size_bytes: usize,
    questions: Vec<QuestionJson>,
    answers: Vec<RecordJson>,
    authorities: Vec<RecordJson>,
    additionals: Vec<RecordJson>,
    edns: Option<EdnsJson>,
}

#[derive(Debug, Serialize)]
struct HeaderJson {
    id: u16,
    opcode: String,
    rcode: String,
    qr: bool,
    aa: bool,
    tc: bool,
    rd: bool,
    ra: bool,
    ad: bool,
    cd: bool,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
}

#[derive(Debug, Serialize)]
struct QuestionJson {
    name: String,
    qtype: String,
    qclass: String,
}

#[derive(Debug, Serialize)]
struct RecordJson {
    name: String,
    ttl: u32,
    rclass: String,
    rtype: String,
    rdata: String,
}

#[derive(Debug, Serialize)]
struct EdnsJson {
    version: u8,
    udp_payload_size: u16,
    dnssec_ok: bool,
    extended_rcode: u8,
    options: Vec<String>,
}

/// Formats `dnsr version` output in plain text.
#[must_use]
pub fn format_version_human() -> String {
    format!("dnsr {}", env!("CARGO_PKG_VERSION"))
}

/// Formats `dnsr version --json` output.
pub fn format_version_json() -> Result<String, String> {
    sonic_rs::to_string_pretty(&VersionJson {
        schema_version: JSON_SCHEMA_VERSION,
        name: "dnsr",
        version: env!("CARGO_PKG_VERSION"),
    })
    .map_err(|err| format!("failed to serialize version JSON: {err}"))
}

/// Formats a DNS response message in `dig`-style human-readable text.
pub fn format_query_human(
    server: SocketAddr,
    protocol: TransportProtocol,
    elapsed: Duration,
    wire: &[u8],
    limits: ResourceLimits,
) -> Result<String, String> {
    let view = MessageView::parse(wire, limits)
        .map_err(|err| format!("failed to parse DNS response: {err}"))?;
    let header = view.header();
    let flags = header.flags;
    let ext_rcode = view.extended_rcode();

    let mut out = String::new();
    let _ = writeln!(
        out,
        ";; ->>HEADER<<- opcode: {}, status: {}, id: {}",
        flags.opcode(),
        ext_rcode,
        header.id
    );
    let mut flag_names = Vec::new();
    if flags.is_response() {
        flag_names.push("qr");
    }
    if flags.is_authoritative() {
        flag_names.push("aa");
    }
    if flags.is_truncated() {
        flag_names.push("tc");
    }
    if flags.recursion_desired() {
        flag_names.push("rd");
    }
    if flags.recursion_available() {
        flag_names.push("ra");
    }
    if flags.authentic_data() {
        flag_names.push("ad");
    }
    if flags.checking_disabled() {
        flag_names.push("cd");
    }
    let _ = writeln!(
        out,
        ";; flags: {}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}",
        flag_names.join(" "),
        header.qdcount,
        header.ancount,
        header.nscount,
        header.arcount
    );

    if let Some(opt) = view.edns() {
        let do_flag = if opt.dnssec_ok() { "do" } else { "" };
        let _ = writeln!(out, ";; OPT PSEUDOSECTION:");
        let _ = writeln!(
            out,
            "; EDNS: version: {}, flags: {}; udp: {}",
            opt.version(),
            do_flag,
            opt.udp_payload_size()
        );
        for option in opt.options() {
            let _ = writeln!(out, "; {}", format_edns_option(option));
        }
    }

    if header.qdcount > 0 {
        let _ = writeln!(out, ";; QUESTION SECTION:");
        for q in view.questions() {
            let _ = writeln!(out, ";{}\t\t{}\t{}", q.qname(), q.qclass(), q.qtype());
        }
    }
    write_rr_section(&mut out, "ANSWER SECTION", view.answers());
    write_rr_section(&mut out, "AUTHORITY SECTION", view.authorities());
    write_rr_section(&mut out, "ADDITIONAL SECTION", view.additionals());

    let _ = writeln!(
        out,
        ";; Query time: {:.2} msec",
        elapsed.as_secs_f64() * 1000.0
    );
    let _ = writeln!(out, ";; SERVER: {server} ({})", protocol_label(protocol));
    let _ = write!(out, ";; MSG SIZE  rcvd: {}", wire.len());
    Ok(out)
}

/// Formats a DNS response message as versioned JSON (`schema_version: 1`).
pub fn format_query_json(
    server: SocketAddr,
    protocol: TransportProtocol,
    elapsed: Duration,
    wire: &[u8],
    limits: ResourceLimits,
) -> Result<String, String> {
    let view = MessageView::parse(wire, limits)
        .map_err(|err| format!("failed to parse DNS response: {err}"))?;
    let header = view.header();
    let flags = header.flags;

    let report = QueryJson {
        schema_version: JSON_SCHEMA_VERSION,
        header: HeaderJson {
            id: header.id,
            opcode: flags.opcode().to_string(),
            rcode: flags.rcode().to_string(),
            qr: flags.is_response(),
            aa: flags.is_authoritative(),
            tc: flags.is_truncated(),
            rd: flags.recursion_desired(),
            ra: flags.recursion_available(),
            ad: flags.authentic_data(),
            cd: flags.checking_disabled(),
            qdcount: header.qdcount,
            ancount: header.ancount,
            nscount: header.nscount,
            arcount: header.arcount,
        },
        extended_rcode: view.extended_rcode().to_string(),
        protocol: protocol_label(protocol),
        server: server.to_string(),
        elapsed_ms: elapsed.as_secs_f64() * 1000.0,
        size_bytes: wire.len(),
        questions: view
            .questions()
            .map(|q| QuestionJson {
                name: q.qname().to_string(),
                qtype: q.qtype().to_string(),
                qclass: q.qclass().to_string(),
            })
            .collect(),
        answers: view.answers().map(record_to_json).collect(),
        authorities: view.authorities().map(record_to_json).collect(),
        additionals: view.additionals().map(record_to_json).collect(),
        edns: view.edns().map(|opt| EdnsJson {
            version: opt.version(),
            udp_payload_size: opt.udp_payload_size(),
            dnssec_ok: opt.dnssec_ok(),
            extended_rcode: opt.extended_rcode(),
            options: opt.options().map(format_edns_option).collect(),
        }),
    };

    sonic_rs::to_string_pretty(&report)
        .map_err(|err| format!("failed to serialize query JSON: {err}"))
}

fn write_rr_section<'a>(
    out: &mut String,
    title: &str,
    records: impl Iterator<Item = ResourceRecordRef<'a>>,
) {
    let mut header_written = false;
    for rr in records {
        if !header_written {
            let _ = writeln!(out, ";; {title}:");
            header_written = true;
        }
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            rr.name(),
            rr.ttl().as_seconds(),
            rr.rclass(),
            rr.rtype(),
            format_rdata(rr.rdata())
        );
    }
}

fn record_to_json(rr: ResourceRecordRef<'_>) -> RecordJson {
    RecordJson {
        name: rr.name().to_string(),
        ttl: rr.ttl().as_seconds(),
        rclass: rr.rclass().to_string(),
        rtype: rr.rtype().to_string(),
        rdata: format_rdata(rr.rdata()),
    }
}

fn protocol_label(protocol: TransportProtocol) -> &'static str {
    match protocol {
        TransportProtocol::Udp => "UDP",
        TransportProtocol::Tcp => "TCP",
        TransportProtocol::InMemory => "INMEMORY",
    }
}

fn format_edns_option(option: EdnsOptionRef<'_>) -> String {
    match option {
        EdnsOptionRef::Nsid(bytes) => format!("NSID: {}", hex_encode(bytes)),
        EdnsOptionRef::ClientSubnet(bytes) => format!("CLIENT-SUBNET: {}", hex_encode(bytes)),
        EdnsOptionRef::Cookie(bytes) => format!("COOKIE: {}", hex_encode(bytes)),
        EdnsOptionRef::ExtendedDnsError(ede) => match ede.extra_text_str() {
            Some(text) if !text.is_empty() => format!("EDE: {} ({text})", ede.info_code()),
            _ => format!("EDE: {}", ede.info_code()),
        },
        EdnsOptionRef::Unknown { code, data } => format!("{code}: {}", hex_encode(data)),
    }
}

pub(crate) fn format_rdata(rdata: RDataRef<'_>) -> String {
    match rdata {
        RDataRef::A(ip) => ip.to_string(),
        RDataRef::AAAA(ip) => ip.to_string(),
        RDataRef::NS(name) | RDataRef::CNAME(name) | RDataRef::PTR(name) => name.to_string(),
        RDataRef::DNAME(name) => name.to_string(),
        RDataRef::MX(mx) => format!("{} {}", mx.preference(), mx.exchange()),
        RDataRef::SOA(soa) => format!(
            "{} {} {} {} {} {} {}",
            soa.mname(),
            soa.rname(),
            soa.serial(),
            soa.refresh(),
            soa.retry(),
            soa.expire(),
            soa.minimum()
        ),
        RDataRef::TXT(txt) => {
            let mut out = String::new();
            for (idx, chunk) in txt.iter().enumerate() {
                if idx > 0 {
                    out.push(' ');
                }
                out.push('"');
                for &b in chunk {
                    if (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\' {
                        out.push(char::from(b));
                    } else {
                        let _ = write!(out, "\\{b:03}");
                    }
                }
                out.push('"');
            }
            out
        }
        RDataRef::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority(),
            srv.weight(),
            srv.port(),
            srv.target()
        ),
        RDataRef::CAA(caa) => format!(
            "{} {} \"{}\"",
            caa.flags(),
            String::from_utf8_lossy(caa.tag()),
            String::from_utf8_lossy(caa.value())
        ),
        RDataRef::DNSKEY(k) | RDataRef::CDNSKEY(k) => format!(
            "{} {} {} {}",
            k.flags(),
            k.protocol(),
            k.algorithm(),
            hex_encode(k.public_key())
        ),
        RDataRef::DS(d) | RDataRef::CDS(d) => format!(
            "{} {} {} {}",
            d.key_tag(),
            d.algorithm(),
            d.digest_type(),
            hex_encode(d.digest())
        ),
        RDataRef::RRSIG(r) => format!(
            "{} {} {} {} {} {} {} {} {}",
            r.type_covered(),
            r.algorithm(),
            r.labels(),
            r.original_ttl(),
            r.signature_expiration(),
            r.signature_inception(),
            r.key_tag(),
            r.signer_name(),
            hex_encode(r.signature())
        ),
        RDataRef::NSEC(n) => {
            let types: Vec<String> = n.type_bitmaps().iter().map(|t| t.to_string()).collect();
            format!("{} {}", n.next_domain_name(), types.join(" "))
        }
        RDataRef::NSEC3(n) => {
            let types: Vec<String> = n.type_bitmaps().iter().map(|t| t.to_string()).collect();
            format!(
                "{} {} {} {} {} {}",
                n.hash_algorithm(),
                n.flags(),
                n.iterations(),
                if n.salt().is_empty() {
                    String::from("-")
                } else {
                    hex_encode(n.salt())
                },
                hex_encode(n.next_hashed_owner_name()),
                types.join(" ")
            )
        }
        RDataRef::NSEC3PARAM(n) => format!(
            "{} {} {} {}",
            n.hash_algorithm(),
            n.flags(),
            n.iterations(),
            if n.salt().is_empty() {
                String::from("-")
            } else {
                hex_encode(n.salt())
            }
        ),
        RDataRef::TLSA(t) => format!(
            "{} {} {} {}",
            t.usage(),
            t.selector(),
            t.matching_type(),
            hex_encode(t.cert_data())
        ),
        RDataRef::SSHFP(s) => format!(
            "{} {} {}",
            s.algorithm(),
            s.fp_type(),
            hex_encode(s.fingerprint())
        ),
        RDataRef::NAPTR(n) => format!(
            "{} {} \"{}\" \"{}\" \"{}\" {}",
            n.order(),
            n.preference(),
            String::from_utf8_lossy(n.flags()),
            String::from_utf8_lossy(n.services()),
            String::from_utf8_lossy(n.regexp()),
            n.replacement()
        ),
        RDataRef::SVCB(s) | RDataRef::HTTPS(s) => {
            let params: Vec<String> = s
                .params()
                .iter()
                .map(|p| {
                    if p.value.is_empty() {
                        p.key.to_string()
                    } else {
                        format!("{}={}", p.key, hex_encode(p.value))
                    }
                })
                .collect();
            format!(
                "{} {} {}",
                s.svc_priority(),
                s.target_name(),
                params.join(" ")
            )
        }
        RDataRef::TSIG(t) => format!(
            "{} {} {} {} {} {}",
            t.algorithm_name(),
            t.time_signed(),
            t.fudge(),
            hex_encode(t.mac()),
            t.original_id(),
            t.error()
        ),
        RDataRef::Unknown(u) => format!("\\# {} {}", u.len(), hex_encode(u.as_bytes())),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let _ = write!(out, "{b:02X}");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr::proto::{
        EdnsOption, ExtendedDnsError, ExtendedDnsErrorCode, HeaderFlags, MessageBuilder, Name,
        OptRecord, Question, RData, RecordClass, RecordType, ResourceRecord, ResponseCode, Ttl,
        UnknownRData, WireWriter,
    };

    use super::*;

    fn sample_response() -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            0x4242,
            HeaderFlags::response_from(HeaderFlags::query(true), ResponseCode::NOERROR),
            true,
        )
        .unwrap();
        let name = Name::from_presentation("example.com.").unwrap();
        b.push_question(&Question::new(name.clone(), RecordType::A, RecordClass::IN))
            .unwrap();
        assert!(
            b.try_push_answer(&ResourceRecord::new(
                name.clone(),
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            ))
            .unwrap()
        );
        assert!(
            b.try_push_answer(&ResourceRecord::new(
                name,
                RecordClass::IN,
                Ttl::from_wire(300),
                RData::Unknown(UnknownRData::from_slice(
                    RecordType::from_u16(65_000),
                    &[0xDE, 0xAD],
                )),
            ))
            .unwrap()
        );
        let mut opt = OptRecord::default().with_dnssec_ok(true);
        opt.push_option(EdnsOption::ExtendedDnsError(ExtendedDnsError::new(
            ExtendedDnsErrorCode::FILTERED,
            Box::from(&b"blocked"[..]),
        )));
        b.set_edns(&opt).unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[test]
    fn formats_human_and_versioned_json_outputs() {
        let wire = sample_response();
        let server: SocketAddr = "127.0.0.1:53".parse().unwrap();

        let human = format_query_human(
            server,
            TransportProtocol::Udp,
            Duration::from_millis(12),
            &wire,
            ResourceLimits::DEFAULT,
        )
        .unwrap();
        assert!(human.contains("status: NOERROR"));
        assert!(human.contains("OPT PSEUDOSECTION"));
        assert!(human.contains("EDE: EDE17 (blocked)"));
        assert!(human.contains("QUESTION SECTION"));
        assert!(human.contains("ANSWER SECTION"));
        assert!(human.contains("192.0.2.1"));
        assert!(human.contains("\\# 2 DEAD"));

        let json_str = format_query_json(
            server,
            TransportProtocol::Tcp,
            Duration::from_millis(5),
            &wire,
            ResourceLimits::DEFAULT,
        )
        .unwrap();
        use sonic_rs::{JsonContainerTrait, JsonValueTrait};
        let parsed: sonic_rs::Value = sonic_rs::from_str(&json_str).unwrap();
        assert_eq!(
            parsed.get("schema_version").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            parsed.get("extended_rcode").and_then(|v| v.as_str()),
            Some("NOERROR")
        );
        assert_eq!(parsed.get("protocol").and_then(|v| v.as_str()), Some("TCP"));
        assert_eq!(
            parsed
                .get("answers")
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            2
        );

        let ver: sonic_rs::Value = sonic_rs::from_str(&format_version_json().unwrap()).unwrap();
        assert_eq!(ver.get("schema_version").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(ver.get("name").and_then(|v| v.as_str()), Some("dnsr"));
    }
}
