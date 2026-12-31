//! Zone transfer protocols (`AXFR`, RFC 5936) and transfer error types.

pub mod axfr;
pub mod error;

#[cfg(feature = "server")]
pub use axfr::axfr_fetch;
pub use axfr::{
    AxfrLimits, AxfrProgress, AxfrReceiver, AxfrServePolicy, TsigTransferParams,
    encode_axfr_messages,
};
pub use error::TransferError;
