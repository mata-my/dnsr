//! EDNS(0) `OPT` pseudo-record and option codecs (RFC 6891, RFC 7873, RFC 8914).

pub mod opt;
pub mod option;

pub use opt::{DEFAULT_EDNS_UDP_PAYLOAD_SIZE, OptFlags, OptRecord, OptRecordRef};
pub use option::{
    EdnsOption, EdnsOptionCode, EdnsOptionIter, EdnsOptionRef, ExtendedDnsError,
    ExtendedDnsErrorCode, ExtendedDnsErrorRef,
};
