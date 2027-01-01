//! Core runtime-independent DNS query service traits and metadata types.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use dnsr_observe::TransportKind;
use dnsr_proto::{EncodeError, RecordType, ResponseCode};

/// Per-query metadata passed into a [`QueryService`] invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryContext {
    /// Client source IP address (used for DNS view selection).
    pub client_ip: IpAddr,
    /// Local listener destination IP address, when known (`match_destinations`).
    pub destination_ip: Option<IpAddr>,
    /// Transport carrying the incoming query.
    pub transport: TransportKind,
    /// Caller-supplied receive timestamp in microseconds.
    pub received_at_us: u64,
}

impl QueryContext {
    /// Creates a new `QueryContext` without an explicit listener destination IP.
    #[must_use]
    pub const fn new(client_ip: IpAddr, transport: TransportKind, received_at_us: u64) -> Self {
        Self {
            client_ip,
            destination_ip: None,
            transport,
            received_at_us,
        }
    }

    /// Creates a new `QueryContext` carrying the listener's local destination IP.
    #[must_use]
    pub const fn with_destination(
        client_ip: IpAddr,
        destination_ip: IpAddr,
        transport: TransportKind,
        received_at_us: u64,
    ) -> Self {
        Self {
            client_ip,
            destination_ip: Some(destination_ip),
            transport,
            received_at_us,
        }
    }
}

/// Summary of a completed [`QueryService::handle`] response written to the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceResponse {
    /// Number of wire bytes written into the response buffer.
    pub bytes_written: usize,
    /// Final response code (extended when EDNS(0) applies).
    pub rcode: ResponseCode,
    /// Whether the response header set `TC = 1`.
    pub truncated: bool,
    /// Parsed query type from the response question section, when available.
    pub qtype: Option<RecordType>,
}

/// Runtime-independent DNS query handler implemented by composed engines.
pub trait QueryService: Send + Sync {
    /// Processes `query_wire` under `ctx`, writing the wire response into `out_buf`.
    ///
    /// Returns `Ok(None)` when a runt query is silently dropped. `elapsed_us` is caller-supplied
    /// so execution remains deterministic and free of internal clock assumptions.
    fn handle(
        &self,
        ctx: &QueryContext,
        query_wire: &[u8],
        out_buf: &mut [u8],
        elapsed_us: u64,
    ) -> Result<Option<ServiceResponse>, EncodeError>;
}

/// Boxed future type returned by [`AsyncQueryService::handle_async`].
pub type ServiceFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Async runtime-independent DNS query handler supporting forwarding and policy pipelines.
pub trait AsyncQueryService: Send + Sync {
    /// Processes `query_wire` under `ctx`, writing the wire response into `out_buf`.
    ///
    /// Returns `Ok(None)` when a runt query is silently dropped. `elapsed_us` is caller-supplied
    /// so execution remains deterministic and free of internal clock assumptions.
    fn handle_async<'a>(
        &'a self,
        ctx: &'a QueryContext,
        query_wire: &'a [u8],
        out_buf: &'a mut [u8],
        elapsed_us: u64,
    ) -> ServiceFuture<'a, Result<Option<ServiceResponse>, EncodeError>>;
}
