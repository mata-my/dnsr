//! Zone infrastructure core types, RRsets, limits, generations, and documents (`L3`).

pub mod builder;
pub mod catalog;
pub mod catalog_zone;
pub mod diff;
pub mod document;
pub mod error;
pub mod generation;
pub mod limits;
pub mod parser;
pub mod rrset;
pub mod snapshot;
pub mod source;
pub mod store;
pub mod text_codec;
pub mod validate;
pub mod writer;

pub use builder::compile_snapshot;
pub use catalog::{FrozenZoneCatalog, WireTemplateRef, ZoneCatalog};
pub use catalog_zone::{
    CATALOG_ZONE_VERSION, CatalogDiff, CatalogMember, diff_catalog_members, generate_catalog_zone,
    parse_catalog_members,
};
pub use diff::{RrsetChange, ZoneDiff, diff_snapshots};
pub use document::ZoneDocument;
pub use error::ZoneError;
pub use generation::ZoneGeneration;
pub use limits::ZoneLimits;
pub use parser::parse_zone;
pub use rrset::{Rrset, RrsetInsertOutcome, RrsetKey, TtlPolicy};
pub use snapshot::{DelegationReferral, LookupOutcome, ZoneNode, ZoneSnapshot};
pub use source::{FileZoneSource, ZoneSource, ZoneSourceLoader};
pub use store::AtomicZone;
pub use text_codec::{
    decode_base32hex, decode_base64, decode_hex, encode_base32hex, encode_base64, encode_hex,
    encode_type_bitmap, format_rrsig_timestamp, parse_presentation_name_with_origin,
    parse_record_class, parse_record_type, parse_rrsig_timestamp, parse_ttl_duration,
    parse_u32_duration,
};
pub use validate::{
    DiagnosticCode, DiagnosticSeverity, ZoneDiagnostic, ZoneValidation, validate_zone,
};
pub use writer::{format_record, format_zone};
