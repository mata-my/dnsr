//! P0 and P1 DNS resource record data (`RDATA`) codecs.

pub mod caa;
pub mod dnskey;
pub mod ds;
pub mod mx;
pub mod naptr;
pub mod nsec;
pub mod nsec3;
pub mod nsec3param;
pub mod rrsig;
pub mod soa;
pub mod srv;
pub mod sshfp;
pub mod svcb;
pub mod tlsa;
pub mod tsig;
pub mod txt;
pub mod type_bitmap;
pub mod types;
pub mod unknown;

pub use caa::{CAA_FLAG_CRITICAL, Caa, CaaRef};
pub use dnskey::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Dnskey, DnskeyRef,
};
pub use ds::{Ds, DsRef};
pub use mx::{Mx, MxRef};
pub use naptr::{Naptr, NaptrRef};
pub use nsec::{Nsec, NsecRef};
pub use nsec3::{NSEC3_FLAG_OPT_OUT, Nsec3, Nsec3Ref};
pub use nsec3param::{Nsec3Param, Nsec3ParamRef};
pub use rrsig::{Rrsig, RrsigRef};
pub use soa::{Soa, SoaRef};
pub use srv::{Srv, SrvRef};
pub use sshfp::{Sshfp, SshfpRef};
pub use svcb::{SvcParamIter, SvcParamKey, SvcParamRef, SvcParams, SvcParamsRef, Svcb, SvcbRef};
pub use tlsa::{Tlsa, TlsaRef};
pub use tsig::{MAX_TSIG_TIME_SIGNED, Tsig, TsigRef};
pub use txt::{Txt, TxtIter, TxtRef};
pub use type_bitmap::{TypeBitmap, TypeBitmapIter, TypeBitmapRef};
pub use types::{RData, RDataRef};
pub use unknown::{UnknownRData, UnknownRDataRef};
