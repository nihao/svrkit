//! Pluggable async [`crate::ObjectStorage`] backend providers (`local_fs`, `s3`).
//!
//! Additional storage backends (GCS, Azure Blob, in-memory fakes, etc.) implement
//! [`crate::AsyncObjectStorage`] inside their own provider module without modifying shared storage
//! contracts.

pub mod local_fs;
pub mod s3;

pub use local_fs::{CleanupReport, LocalFsConfig, LocalFsStorage};
pub use s3::{DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3Storage, S3StorageConfig};
