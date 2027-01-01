//! Pure, runtime-independent authoritative DNS query engine (`L6`).
//!
//! Executes RFC 1034 section 4.3.2 resolution against an immutable [`dnsr_zone::ZoneCatalog`]
//! with RFC 4592 wildcards, RFC 6672 `DNAME` synthesis, RFC 9471 glue referrals, EDNS(0)
//! negotiation, and RRset-atomic truncation. Never performs recursion (`RA = 0`).

pub mod cidr_index;
pub mod config;
pub mod engine;
#[cfg(feature = "server")]
pub mod server;
pub mod transfer;
pub mod update;
pub mod views;

pub use cidr_index::{CidrIndex, CidrIndexBuilder};

pub use config::{
    AuthoritativeConfig, DEFAULT_MAX_CNAME_DEPTH, DEFAULT_UDP_PAYLOAD_SIZE, MAX_UDP_PAYLOAD_SIZE,
    MIN_UDP_PAYLOAD_SIZE,
};
pub use engine::{AuthoritativeEngine, ChaosIdentity, QueryResponseMeta};
#[cfg(feature = "server")]
pub use server::{
    AuthoritativeServer, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_TCP_CONNECTIONS,
    DEFAULT_TCP_IDLE_TIMEOUT, DEFAULT_TCP_READ_TIMEOUT, ServerConfig, ServerHandle,
};
#[cfg(feature = "server")]
pub use transfer::axfr_fetch;
pub use transfer::{
    AxfrLimits, AxfrMessageIter, AxfrProgress, AxfrQueryResponse, AxfrReceiver, AxfrServePolicy,
    IxfrOutcome, IxfrProgress, IxfrReceiver, IxfrResponseKind, JournalEntry, SecondaryAction,
    SecondaryState, TransferError, TsigTransferParams, ZoneAxfrAcl, ZoneJournal, build_notify,
    build_notify_ack, encode_axfr_messages, encode_ixfr_messages, handle_tcp_axfr_query,
    handle_tcp_axfr_query_with_context, parse_notify,
};
pub use update::{
    UpdateAcl, UpdateOutcome, UpdateOwnerScope, apply_rfc2136_update, build_update_message,
};
pub use views::{DnsView, IpNet, IpNetError, ViewMatch, ViewRouter, ViewSelectContext};
