//! Pluggable async [`crate::ObjectStorage`] backend providers (`local_fs`, `s3`).
//!
//! Additional storage backends (GCS, Azure Blob, in-memory fakes, etc.) implement
//! [`crate::ObjectStorage`] inside their own provider module without modifying shared storage
//! contracts.

#[cfg(feature = "local-fs")]
pub mod local_fs;
#[cfg(feature = "s3")]
pub mod s3;

#[cfg(feature = "local-fs")]
pub use local_fs::{CleanupReport, LocalFsConfig, LocalFsStorage};
#[cfg(feature = "s3")]
pub use s3::{DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3Storage, S3StorageConfig};
