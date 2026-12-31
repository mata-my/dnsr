//! Runtime-independent DNS fundamental types, resource limits, and wire contracts (`L0`/`L1`).
//!
//! This crate supports `no_std` with `alloc` when default features are disabled.
//! It has zero dependencies on async runtimes, networking, filesystems, or management protocols.
//!
//! # Example
//!
//! ```
//! use dnsr_proto::{Name, RecordClass, RecordType, Serial, Ttl};
//!
//! let a: Name = "Example.COM.".parse().expect("valid DNS name");
//! let b: Name = "example.com".parse().expect("valid DNS name");
//! assert_eq!(a, b);
//! assert_eq!(a.label_count(), 2);
//!
//! let ttl = Ttl::from_wire(300);
//! assert_eq!(ttl.as_seconds(), 300);
//!
//! let s1 = Serial::new(2026_1231_01);
//! let s2 = s1.checked_add(1).expect("valid increment");
//! assert!(s1 < s2);
//!
//! assert_eq!(RecordType::A.to_u16(), 1);
//! assert_eq!(RecordClass::IN.to_u16(), 1);
//! ```

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod codes;
pub mod edns;
pub mod error;
pub mod header;
pub mod label;
pub mod limits;
pub mod message;
pub mod name;
pub mod question;
pub mod rdata;
pub mod record;
pub mod serial;
pub mod ttl;
pub mod wire;

pub use codes::{OperationCode, RecordClass, RecordType, ResponseCode};
pub use edns::{
    DEFAULT_EDNS_UDP_PAYLOAD_SIZE, EdnsOption, EdnsOptionCode, EdnsOptionIter, EdnsOptionRef,
    ExtendedDnsError, ExtendedDnsErrorCode, ExtendedDnsErrorRef, OptFlags, OptRecord, OptRecordRef,
};
pub use error::{DecodeError, EncodeError};
pub use header::{HEADER_LEN, Header, HeaderFlags};
pub use label::{Label, LabelRef, MAX_LABEL_LEN};
pub use limits::ResourceLimits;
pub use message::{Message, MessageBuilder, MessageView, QuestionIter, RecordIter};
pub use name::{LabelIter, MAX_NAME_LEN, Name, NameRef};
pub use question::{Question, QuestionRef};
pub use rdata::{
    CAA_FLAG_CRITICAL, Caa, CaaRef, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC,
    Dnskey, DnskeyRef, Ds, DsRef, MAX_TSIG_TIME_SIGNED, Mx, MxRef, NSEC3_FLAG_OPT_OUT, Naptr,
    NaptrRef, Nsec, Nsec3, Nsec3Param, Nsec3ParamRef, Nsec3Ref, NsecRef, RData, RDataRef, Rrsig,
    RrsigRef, Soa, SoaRef, Srv, SrvRef, Sshfp, SshfpRef, SvcParamIter, SvcParamKey, SvcParamRef,
    SvcParams, SvcParamsRef, Svcb, SvcbRef, Tlsa, TlsaRef, Tsig, TsigRef, Txt, TxtIter, TxtRef,
    TypeBitmap, TypeBitmapIter, TypeBitmapRef, UnknownRData, UnknownRDataRef,
};
pub use record::{ParsedRecord, ResourceRecord, ResourceRecordRef};
pub use serial::{MAX_SERIAL_INCREMENT, Serial};
pub use ttl::{MAX_TTL_SECONDS, Ttl};
pub use wire::{CompressedNameRef, CompressionLabelIter, CompressionTable, WireCursor, WireWriter};
