//! DNS message view, owned message, and truncating wire builder (RFC 1035, RFC 2181, RFC 6891).

pub mod builder;
pub mod owned;
pub mod view;

pub use builder::MessageBuilder;
pub use owned::Message;
pub use view::{MessageView, QuestionIter, RecordIter};
