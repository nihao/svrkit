//! Re-exports of RFC 9110 byte range primitives hosted in [`svrkit_http::range`].

pub use svrkit_http::range::{ByteRange, ContentRange, RangeError, parse_content_range};
