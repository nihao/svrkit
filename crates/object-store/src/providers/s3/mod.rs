//! S3-compatible HTTP/HTTPS [`crate::ObjectStorage`] backend routed exclusively through hardened
//! [`svrkit_http_client::HttpClient`], with SigV4 header signing, redirect-disabled bounded HTTP,
//! `quick-xml` response parsing, and read/write concurrency bulkheads.

pub(crate) mod config;
pub(crate) mod storage;
pub(crate) mod xml;

#[cfg(test)]
mod tests;

pub use config::{DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3StorageConfig};
pub(crate) use config::{OBJECT_STORE_S3_KEYS, validate_s3_common_fields};
pub use storage::S3Storage;
pub use xml::{S3ListXmlError, extract_s3_xml_error_code, parse_s3_list_objects_v2_xml};
