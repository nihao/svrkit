//! S3-compatible HTTP/HTTPS [`crate::ObjectStorage`] backend routed exclusively through hardened
//! [`svrkit_http_client::HttpClient`], with SigV4 header signing, redirect-disabled bounded HTTP,
//! `quick-xml` response parsing, and read/write concurrency bulkheads.

mod storage;

#[cfg(test)]
mod tests;

pub use storage::{
    DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3Storage, S3StorageConfig,
};
