//! P0 DNS resource record data (`RDATA`) codecs (RFC 1035, RFC 3596, RFC 3597, RFC 4034, RFC 5155).

pub mod dnskey;
pub mod ds;
pub mod mx;
pub mod nsec;
pub mod nsec3;
pub mod rrsig;
pub mod soa;
pub mod txt;
pub mod type_bitmap;
pub mod types;
pub mod unknown;

pub use dnskey::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DNSKEY_PROTOCOL_DNSSEC, Dnskey, DnskeyRef,
};
pub use ds::{Ds, DsRef};
pub use mx::{Mx, MxRef};
pub use nsec::{Nsec, NsecRef};
pub use nsec3::{NSEC3_FLAG_OPT_OUT, Nsec3, Nsec3Ref};
pub use rrsig::{Rrsig, RrsigRef};
pub use soa::{Soa, SoaRef};
pub use txt::{Txt, TxtIter, TxtRef};
pub use type_bitmap::{TypeBitmap, TypeBitmapIter, TypeBitmapRef};
pub use types::{RData, RDataRef};
pub use unknown::{UnknownRData, UnknownRDataRef};
