//! Low-level DNS wire-format cursor, encoder, and RFC 1035 name compression primitives.

pub mod compression;
pub mod cursor;
pub mod encode;

pub use compression::{
    CompressedNameRef, CompressionLabelIter, CompressionTable, MAX_COMPRESSION_OFFSET,
};
pub use cursor::WireCursor;
pub use encode::WireWriter;
