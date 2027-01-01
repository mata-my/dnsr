//! Async query execution connecting parsed CLI arguments to `dnsr::net::Client`.

use dnsr::net::{Client, ClientConfig, TransportLimits};
use dnsr::proto::{MessageView, ResponseCode};

use crate::args::QueryArgs;
use crate::format::{format_query_human, format_query_json};

/// Exit code for successful query (`NOERROR`), `version`, or `--help`.
pub const EXIT_OK: u8 = 0;
/// Exit code for non-`NOERROR` DNS response or transport error.
pub const EXIT_DNS_OR_TRANSPORT_ERROR: u8 = 1;
/// Exit code for CLI usage or argument validation error.
pub const EXIT_USAGE_ERROR: u8 = 2;

/// Formatted query output together with the documented process exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryOutcome {
    /// Formatted response text (human or JSON).
    pub output: String,
    /// Documented exit code (`0` for `NOERROR`, `1` for other DNS response codes).
    pub exit_code: u8,
}

/// Executes a DNS query using [`dnsr::net::Client`] and formats the response.
pub async fn execute_query(args: &QueryArgs) -> Result<QueryOutcome, String> {
    let config = ClientConfig {
        server: args.server,
        mode: args.mode,
        timeout: args.timeout,
        max_udp_retries: 2,
        edns_udp_payload_size: args.edns_udp_payload_size,
        dnssec_ok: args.dnssec_ok,
        recursion_desired: true,
        checking_disabled: false,
        verify_0x20: false,
        ecs: None,
        limits: TransportLimits::DEFAULT,
    };
    let client = Client::new(config);
    let resp = client
        .query(&args.name, args.qtype, args.qclass)
        .await
        .map_err(|err| format!("DNS query failed: {err}"))?;

    let decode_limits = config.limits.decode_limits;
    let view = MessageView::parse(&resp.wire, decode_limits)
        .map_err(|err| format!("failed to parse DNS response: {err}"))?;
    let exit_code = if view.extended_rcode() == ResponseCode::NOERROR {
        EXIT_OK
    } else {
        EXIT_DNS_OR_TRANSPORT_ERROR
    };

    let output = if args.json {
        format_query_json(
            args.server,
            resp.protocol,
            resp.elapsed,
            &resp.wire,
            decode_limits,
        )?
    } else {
        format_query_human(
            args.server,
            resp.protocol,
            resp.elapsed,
            &resp.wire,
            decode_limits,
        )?
    };
    Ok(QueryOutcome { output, exit_code })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::net::Ipv4Addr;

    use dnsr::net::QueryMode;
    use dnsr::proto::{
        HeaderFlags, MessageBuilder, Name, RData, RecordClass, RecordType, ResourceLimits,
        ResourceRecord, Ttl, WireWriter,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;
    use crate::args::{CliCommand, parse_args};

    fn build_mock_reply(query: &[u8], rcode: ResponseCode) -> Vec<u8> {
        let qv = MessageView::parse(query, ResourceLimits::DEFAULT).unwrap();
        let q = qv.questions().next().unwrap().to_owned_question();
        let flags = HeaderFlags::response_from(qv.header().flags, rcode);
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            qv.header().id,
            flags,
            true,
        )
        .unwrap();
        b.push_question(&q).unwrap();
        if rcode == ResponseCode::NOERROR {
            assert!(
                b.try_push_answer(&ResourceRecord::new(
                    q.qname,
                    RecordClass::IN,
                    Ttl::from_wire(60),
                    RData::A(Ipv4Addr::new(192, 0, 2, 42)),
                ))
                .unwrap()
            );
        }
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[tokio::test]
    async fn execute_query_udp_noerror_and_nxdomain_exit_codes() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..2 {
                let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                    break;
                };
                let qv = MessageView::parse(&buf[..n], ResourceLimits::DEFAULT).unwrap();
                let q = qv.questions().next().unwrap();
                let rcode = if q.qname() == Name::from_presentation("missing.example.").unwrap() {
                    ResponseCode::NXDOMAIN
                } else {
                    ResponseCode::NOERROR
                };
                let reply = build_mock_reply(&buf[..n], rcode);
                let _ = server.send_to(&reply, peer).await;
            }
        });

        let CliCommand::Query(ok_args) = parse_args(
            [
                "query",
                "ok.example.",
                "--server",
                &addr.ip().to_string(),
                "--port",
                &addr.port().to_string(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap() else {
            panic!("expected query");
        };
        let ok = execute_query(&ok_args).await.unwrap();
        assert_eq!(ok.exit_code, EXIT_OK);
        assert!(ok.output.contains("192.0.2.42"));

        let CliCommand::Query(nx_args) = parse_args(
            [
                "query",
                "missing.example.",
                "--server",
                &addr.ip().to_string(),
                "--port",
                &addr.port().to_string(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap() else {
            panic!("expected query");
        };
        let nx = execute_query(&nx_args).await.unwrap();
        assert_eq!(nx.exit_code, EXIT_DNS_OR_TRANSPORT_ERROR);
        assert!(nx.output.contains("status: NXDOMAIN"));
    }

    #[tokio::test]
    async fn execute_query_tcp_json_mode() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut prefix = [0u8; 2];
            if sock.read_exact(&mut prefix).await.is_ok() {
                let len = usize::from(u16::from_be_bytes(prefix));
                let mut body = vec![0u8; len];
                if sock.read_exact(&mut body).await.is_ok() {
                    let reply = build_mock_reply(&body, ResponseCode::NOERROR);
                    let rlen = u16::try_from(reply.len()).unwrap();
                    let _ = sock.write_all(&rlen.to_be_bytes()).await;
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.flush().await;
                }
            }
        });

        let args = QueryArgs {
            name: Name::from_presentation("tcp.example.").unwrap(),
            server: addr,
            qtype: RecordType::A,
            qclass: RecordClass::IN,
            mode: QueryMode::TcpOnly,
            edns_udp_payload_size: Some(1232),
            dnssec_ok: false,
            timeout: std::time::Duration::from_secs(2),
            json: true,
        };
        let outcome = execute_query(&args).await.unwrap();
        assert_eq!(outcome.exit_code, EXIT_OK);
        use sonic_rs::{JsonContainerTrait, JsonValueTrait};
        let parsed: sonic_rs::Value = sonic_rs::from_str(&outcome.output).unwrap();
        assert_eq!(
            parsed.get("schema_version").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(parsed.get("protocol").and_then(|v| v.as_str()), Some("TCP"));
        assert_eq!(
            parsed
                .get("answers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.get("rdata"))
                .and_then(|v| v.as_str()),
            Some("192.0.2.42")
        );
    }
}
