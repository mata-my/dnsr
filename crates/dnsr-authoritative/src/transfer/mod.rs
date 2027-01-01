//! Zone transfer protocols (`AXFR` RFC 5936, `IXFR` RFC 1995, `NOTIFY` RFC 1996), bounded zone
//! journal, deterministic secondary refresh state machine, and transfer error types.

pub mod axfr;
pub mod error;
pub mod ixfr;
pub mod journal;
pub mod notify;

#[cfg(feature = "server")]
pub use axfr::axfr_fetch;
pub use axfr::{
    AxfrLimits, AxfrMessageIter, AxfrProgress, AxfrQueryResponse, AxfrReceiver, AxfrServePolicy,
    TsigTransferParams, ZoneAxfrAcl, encode_axfr_messages, handle_tcp_axfr_query,
    handle_tcp_axfr_query_with_context,
};
pub use error::TransferError;
pub use ixfr::{IxfrOutcome, IxfrProgress, IxfrReceiver, IxfrResponseKind, encode_ixfr_messages};
pub use journal::{JournalEntry, ZoneJournal};
pub use notify::{SecondaryAction, SecondaryState, build_notify, build_notify_ack, parse_notify};
