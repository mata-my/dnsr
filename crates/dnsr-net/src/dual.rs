//! Combined async UDP/TCP [`DnsTransport`] routing exchanges by [`TransportProtocol`].

use crate::config::{TransportLimits, TransportProtocol};
use crate::error::TransportError;
use crate::tcp::TcpTransport;
use crate::transport::{DnsTransport, ExchangeRequest, ExchangeResponse};
use crate::udp::UdpTransport;

/// Async [`DnsTransport`] dispatching [`TransportProtocol::Udp`] to [`UdpTransport`] and
/// [`TransportProtocol::Tcp`] to [`TcpTransport`].
#[derive(Clone)]
pub struct DualTransport {
    udp: UdpTransport,
    tcp: TcpTransport,
}

impl std::fmt::Debug for DualTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DualTransport")
            .field("udp", &self.udp)
            .field("tcp", &"TcpTransport")
            .finish()
    }
}

impl DualTransport {
    /// Creates a `DualTransport` from caller-supplied `udp` and `tcp` transports.
    #[must_use]
    pub const fn new(udp: UdpTransport, tcp: TcpTransport) -> Self {
        Self { udp, tcp }
    }

    /// Creates a `DualTransport` sharing `limits` across both UDP and TCP transports.
    #[must_use]
    pub fn with_limits(limits: TransportLimits) -> Self {
        Self {
            udp: UdpTransport::new(limits),
            tcp: TcpTransport::new(limits),
        }
    }

    /// Returns a reference to the backing [`UdpTransport`].
    #[must_use]
    pub const fn udp(&self) -> &UdpTransport {
        &self.udp
    }

    /// Returns a reference to the backing [`TcpTransport`].
    #[must_use]
    pub const fn tcp(&self) -> &TcpTransport {
        &self.tcp
    }
}

impl DnsTransport for DualTransport {
    async fn exchange(&self, req: &ExchangeRequest) -> Result<ExchangeResponse, TransportError> {
        match req.protocol {
            TransportProtocol::Udp => self.udp.exchange(req).await,
            TransportProtocol::Tcp => self.tcp.exchange(req).await,
            TransportProtocol::InMemory => Err(TransportError::InvalidResponse(
                "DualTransport supports only UDP and TCP protocols",
            )),
        }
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
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use dnsr_proto::{
        HeaderFlags, MessageBuilder, MessageView, Name, Question, RData, RDataRef, RecordClass,
        RecordType, ResourceLimits, ResourceRecord, ResponseCode, Ttl, WireWriter,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;
    use crate::framing::{TCP_LEN_PREFIX_BYTES, encode_tcp_frame, read_tcp_frame_len};

    async fn bind_dual_loopback() -> (UdpSocket, TcpListener, SocketAddr) {
        for _ in 0..16 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(addr).await {
                return (udp, tcp, addr);
            }
        }
        panic!("failed to bind UDP and TCP on the same loopback port");
    }

    fn build_query(qname: &str, id: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            id,
            HeaderFlags::query(true),
            false,
        )
        .unwrap();
        b.push_question(&Question::new(
            Name::from_presentation(qname).unwrap(),
            RecordType::A,
            RecordClass::IN,
        ))
        .unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    fn build_answer(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let view = MessageView::parse(query, ResourceLimits::DEFAULT).unwrap();
        let q = view.questions().next().unwrap();
        let qowned = Question::new(q.qname().to_owned_name(), q.qtype(), q.qclass());
        let mut buf = vec![0u8; 512];
        let mut b = MessageBuilder::new(
            WireWriter::new(&mut buf, ResourceLimits::DEFAULT),
            view.header().id,
            HeaderFlags::response_from(view.header().flags, ResponseCode::NOERROR),
            true,
        )
        .unwrap();
        b.push_question(&qowned).unwrap();
        let _ = b
            .try_push_answer(&ResourceRecord::new(
                qowned.qname,
                RecordClass::IN,
                Ttl::from_wire(60),
                RData::A(ip),
            ))
            .unwrap();
        let len = b.finish().unwrap();
        buf.truncate(len);
        buf
    }

    #[tokio::test]
    async fn dual_transport_routes_udp_and_tcp_on_same_socket_addr() {
        let (udp_sock, tcp_listener, addr) = bind_dual_loopback().await;
        let udp_ip = Ipv4Addr::new(192, 0, 2, 11);
        let tcp_ip = Ipv4Addr::new(192, 0, 2, 22);

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
            let resp = build_answer(&buf[..n], udp_ip);
            udp_sock.send_to(&resp, peer).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut prefix = [0u8; TCP_LEN_PREFIX_BYTES];
            stream.read_exact(&mut prefix).await.unwrap();
            let qlen = read_tcp_frame_len(prefix, &TransportLimits::DEFAULT).unwrap();
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await.unwrap();
            let resp = build_answer(&qbuf, tcp_ip);
            let mut frame = vec![0u8; resp.len() + TCP_LEN_PREFIX_BYTES];
            let flen = encode_tcp_frame(&resp, &mut frame, &TransportLimits::DEFAULT).unwrap();
            stream.write_all(&frame[..flen]).await.unwrap();
            stream.flush().await.unwrap();
        });

        let dual = DualTransport::with_limits(TransportLimits::DEFAULT);
        let udp_req = ExchangeRequest::new(
            build_query("udp.test.", 0x1001),
            addr,
            Duration::from_secs(2),
            TransportProtocol::Udp,
        );
        let udp_resp = dual.exchange(&udp_req).await.unwrap();
        assert_eq!(udp_resp.protocol, TransportProtocol::Udp);
        let uv = MessageView::parse(&udp_resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(uv.answers().next().unwrap().rdata(), RDataRef::A(udp_ip));

        let tcp_req = ExchangeRequest::new(
            build_query("tcp.test.", 0x1002),
            addr,
            Duration::from_secs(2),
            TransportProtocol::Tcp,
        );
        let tcp_resp = dual.exchange(&tcp_req).await.unwrap();
        assert_eq!(tcp_resp.protocol, TransportProtocol::Tcp);
        let tv = MessageView::parse(&tcp_resp.wire, ResourceLimits::DEFAULT).unwrap();
        assert_eq!(tv.answers().next().unwrap().rdata(), RDataRef::A(tcp_ip));

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }
}
