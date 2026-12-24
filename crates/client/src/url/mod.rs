//! Strict pure HTTP/HTTPS base URL parsing and path composition.

mod pure;

pub use pure::{CleanUrl, CleanUrlError, parse_clean_url};
