//! P0 DNS resource record data (`RDATA`) codecs (RFC 1035, RFC 3596, RFC 3597, RFC 4034).

pub mod mx;
pub mod soa;
pub mod txt;
pub mod types;
pub mod unknown;

pub use mx::{Mx, MxRef};
pub use soa::{Soa, SoaRef};
pub use txt::{Txt, TxtIter, TxtRef};
pub use types::{RData, RDataRef};
pub use unknown::{UnknownRData, UnknownRDataRef};
