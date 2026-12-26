//! S3-compatible HTTP/HTTPS [`crate::ObjectStorage`] backend using explicit local `rustls`
//! (`ring` + `webpki-roots`), SigV4 header signing, redirect-disabled bounded HTTP, and
//! read/write concurrency bulkheads.

mod storage;

#[cfg(test)]
mod tests;

pub use storage::{
    DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3Storage, S3StorageConfig,
};
