//! Zone infrastructure core types, RRsets, limits, generations, and documents (`L3`).

pub mod document;
pub mod error;
pub mod generation;
pub mod limits;
pub mod rrset;
pub mod source;

pub use document::ZoneDocument;
pub use error::ZoneError;
pub use generation::ZoneGeneration;
pub use limits::ZoneLimits;
pub use rrset::{Rrset, RrsetInsertOutcome, RrsetKey, TtlPolicy};
pub use source::ZoneSource;
