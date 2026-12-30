//! Pluggable async [`crate::ObjectStorage`] backend providers (`local_fs`, `s3`).
//!
//! Additional storage backends (GCS, Azure Blob, in-memory fakes, etc.) implement
//! [`crate::ObjectStorage`] inside their own provider module without modifying shared storage
//! contracts.

#[cfg(feature = "local-fs")]
pub(crate) mod local_fs;
#[cfg(feature = "s3")]
pub(crate) mod s3;
