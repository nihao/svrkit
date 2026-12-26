//! Asynchronous [`ObjectStorage`] boundary, shared metadata/error types, content-addressed
//! SHA-256 helpers, and [`svrkit_runtime::ReadinessRegistry`] probe integration.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use svrkit_core::BoxFuture;
use svrkit_runtime::readiness::{ProbeSpec, ReadinessRegistrationError, ReadinessRegistry};
use tokio::sync::Semaphore;

use crate::key::{ObjectKey, Sha256Digest, content_addressed_key_for_digest};
use crate::list::{ListObjectsOptions, ListObjectsPage};
use crate::range::{ByteRange, RangeError};
use crate::sigv4::PresignError;

/// Default maximum full-object payload size (`64 MiB`).
pub const DEFAULT_MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum single `get_range` span (`16 MiB`).
pub const DEFAULT_MAX_RANGE_BYTES: usize = 16 * 1024 * 1024;

/// Default read/write concurrency limits for storage bulkheads.
pub const DEFAULT_MAX_CONCURRENT_READS: usize = 32;
pub const DEFAULT_MAX_CONCURRENT_WRITES: usize = 16;

/// Concurrency bulkhead limits for [`crate::LocalFsStorage`] and [`crate::S3Storage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageConcurrency {
    /// Maximum concurrent read operations (`get`, `get_range`, `head`).
    pub max_concurrent_reads: usize,
    /// Maximum concurrent write operations (`put`, `delete`, temp cleanup).
    pub max_concurrent_writes: usize,
}

impl Default for StorageConcurrency {
    fn default() -> Self {
        Self {
            max_concurrent_reads: DEFAULT_MAX_CONCURRENT_READS,
            max_concurrent_writes: DEFAULT_MAX_CONCURRENT_WRITES,
        }
    }
}

impl StorageConcurrency {
    /// Creates clamped concurrency limits (`1..=Semaphore::MAX_PERMITS`).
    #[must_use]
    pub fn new(max_concurrent_reads: usize, max_concurrent_writes: usize) -> Self {
        Self {
            max_concurrent_reads: max_concurrent_reads.clamp(1, Semaphore::MAX_PERMITS),
            max_concurrent_writes: max_concurrent_writes.clamp(1, Semaphore::MAX_PERMITS),
        }
    }

    pub(crate) fn clamped(self) -> Self {
        Self::new(self.max_concurrent_reads, self.max_concurrent_writes)
    }
}

/// Options supplied to [`ObjectStorage::put`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PutOptions {
    /// Optional MIME `Content-Type` header stored on remote backends.
    pub content_type: Option<String>,
    /// Optional expected SHA-256 digest verified before committing the write.
    pub expected_sha256: Option<Sha256Digest>,
}

impl PutOptions {
    /// Creates empty default put options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `Content-Type` metadata for the object.
    #[must_use]
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Requires the payload's SHA-256 digest to equal `digest` before committing.
    #[must_use]
    pub const fn with_expected_sha256(mut self, digest: Sha256Digest) -> Self {
        self.expected_sha256 = Some(digest);
        self
    }
}

/// Metadata describing a stored object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
    pub sha256: Option<Sha256Digest>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
}

/// Full object payload together with its verified metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectData {
    pub bytes: Bytes,
    pub meta: ObjectMeta,
}

/// Result of a bounded, validated [`ObjectStorage::get_range`] read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeRead {
    pub bytes: Bytes,
    pub range: ByteRange,
    pub total_len: u64,
}

/// Errors returned by [`ObjectStorage`] backends.
///
/// Messages are sanitized so secret credentials, session tokens, SigV4 signatures, and sensitive
/// URLs are never leaked through [`std::fmt::Display`] or [`std::fmt::Debug`].
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("invalid storage configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid object key or signing parameter: {0}")]
    InvalidInput(#[from] PresignError),
    #[error("unsupported storage operation: {0}")]
    UnsupportedOperation(&'static str),
    #[error("invalid byte range: {0}")]
    InvalidRange(#[from] RangeError),
    #[error("object not found")]
    NotFound,
    #[error("byte range {start}..={end_inclusive} out of bounds for object length {object_len:?}")]
    RangeOutOfBounds {
        start: u64,
        end_inclusive: u64,
        object_len: Option<u64>,
    },
    #[error("object size exceeds configured limit of {max_bytes} bytes")]
    ObjectTooLarge { max_bytes: usize },
    #[error("SHA-256 digest mismatch (expected {expected}, got {actual})")]
    DigestMismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("invalid continuation cursor: {0}")]
    InvalidCursor(&'static str),
    #[error("path security violation: {0}")]
    PathSecurity(&'static str),
    #[error("operation cancelled")]
    Cancelled,
    #[error("storage request timed out after {timeout:?}")]
    Timeout { timeout: Duration },
    #[error("storage backend returned forbidden HTTP redirect ({status})")]
    UnexpectedRedirect { status: u16 },
    #[error("storage backend returned invalid response: {0}")]
    InvalidServerResponse(&'static str),
    #[error("storage backend returned HTTP {status}{}", code.as_deref().map_or_else(String::new, |c| format!(" ({c})")))]
    HttpStatus { status: u16, code: Option<String> },
    #[error("storage transport error: {0}")]
    Transport(String),
    #[error("storage I/O error: {0}")]
    Io(String),
}

impl From<StorageError> for svrkit_core::ApplicationError {
    fn from(err: StorageError) -> Self {
        use svrkit_core::ErrorKind;
        match &err {
            StorageError::NotFound => Self::not_found("OBJECT_NOT_FOUND", "Object not found"),
            StorageError::UnsupportedOperation(detail) => Self::new(
                ErrorKind::UnsupportedOperation,
                "STORAGE_OPERATION_UNSUPPORTED",
                "Storage operation is not supported by this backend",
            )
            .with_detail(*detail),
            StorageError::InvalidInput(_)
            | StorageError::InvalidRange(_)
            | StorageError::RangeOutOfBounds { .. }
            | StorageError::InvalidCursor(_)
            | StorageError::PathSecurity(_) => {
                Self::bad_request("INVALID_STORAGE_REQUEST", "Invalid object storage request")
                    .with_source(err)
            }
            StorageError::ObjectTooLarge { .. } => Self::new(
                ErrorKind::PayloadTooLarge,
                "OBJECT_TOO_LARGE",
                "Object size exceeds limit",
            )
            .with_source(err),
            StorageError::DigestMismatch { .. } => Self::new(
                ErrorKind::PreconditionFailed,
                "OBJECT_DIGEST_MISMATCH",
                "Object digest verification failed",
            )
            .with_source(err),
            StorageError::Timeout { .. } => Self::new(
                ErrorKind::GatewayTimeout,
                "STORAGE_TIMEOUT",
                "Object storage request timed out",
            )
            .with_source(err),
            StorageError::Cancelled => {
                Self::unavailable("STORAGE_CANCELLED", "Object storage request cancelled")
                    .with_source(err)
            }
            StorageError::HttpStatus { status, .. } if *status == 429 || *status == 503 => {
                Self::unavailable(
                    "STORAGE_UNAVAILABLE",
                    "Object storage temporarily unavailable",
                )
                .with_source(err)
            }
            StorageError::UnexpectedRedirect { .. }
            | StorageError::InvalidServerResponse(_)
            | StorageError::HttpStatus { .. }
            | StorageError::Transport(_) => Self::new(
                ErrorKind::BadGateway,
                "STORAGE_BACKEND_ERROR",
                "Object storage backend failed",
            )
            .with_source(err),
            StorageError::InvalidConfig(_) | StorageError::Io(_) => Self::internal_with_source(err),
        }
    }
}

/// Primary zero-allocation RPITIT async object storage contract implemented by
/// [`crate::LocalFsStorage`] and [`crate::S3Storage`].
pub trait ObjectStorage: Send + Sync {
    /// Stores `data` at `key`. If `options.expected_sha256` is set, verifies the digest before
    /// committing the object.
    fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> impl Future<Output = Result<ObjectMeta, StorageError>> + Send + 'a;

    /// Reads the entire object at `key` up to the backend's configured `max_object_bytes`.
    /// If `expected_sha256` is set, verifies the read bytes match before returning.
    fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> impl Future<Output = Result<ObjectData, StorageError>> + Send + 'a;

    /// Reads an exact inclusive byte range from `key`.
    ///
    /// Rejects ranges exceeding `max_range_bytes`, out-of-bounds spans, and non-conforming server
    /// responses.
    fn get_range<'a>(
        &'a self,
        key: &'a ObjectKey,
        range: ByteRange,
    ) -> impl Future<Output = Result<RangeRead, StorageError>> + Send + 'a;

    /// Retrieves object metadata (`size`, optional `etag`/`content_type`) without reading body.
    fn head<'a>(
        &'a self,
        key: &'a ObjectKey,
    ) -> impl Future<Output = Result<ObjectMeta, StorageError>> + Send + 'a;

    /// Deletes the object at `key` idempotently (deleting a non-existent key returns `Ok(())`).
    fn delete<'a>(
        &'a self,
        key: &'a ObjectKey,
    ) -> impl Future<Output = Result<(), StorageError>> + Send + 'a;

    /// Lists objects matching `options.prefix` in lexicographic key order with cursor pagination.
    fn list_prefix<'a>(
        &'a self,
        options: &'a ListObjectsOptions,
    ) -> impl Future<Output = Result<ListObjectsPage, StorageError>> + Send + 'a;

    /// Performs a bounded readiness check suitable for [`ReadinessRegistry`].
    fn check_readiness<'a>(&'a self) -> impl Future<Output = Result<(), StorageError>> + Send + 'a;
}

/// Object-safe dynamic-dispatch wrapper for [`ObjectStorage`] (`Arc<dyn DynObjectStorage>`).
pub trait DynObjectStorage: Send + Sync {
    fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> BoxFuture<'a, Result<ObjectMeta, StorageError>>;

    fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> BoxFuture<'a, Result<ObjectData, StorageError>>;

    fn get_range<'a>(
        &'a self,
        key: &'a ObjectKey,
        range: ByteRange,
    ) -> BoxFuture<'a, Result<RangeRead, StorageError>>;

    fn head<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<ObjectMeta, StorageError>>;

    fn delete<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), StorageError>>;

    fn list_prefix<'a>(
        &'a self,
        options: &'a ListObjectsOptions,
    ) -> BoxFuture<'a, Result<ListObjectsPage, StorageError>>;

    fn check_readiness<'a>(&'a self) -> BoxFuture<'a, Result<(), StorageError>>;
}

impl<T: ObjectStorage> DynObjectStorage for T {
    fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> BoxFuture<'a, Result<ObjectMeta, StorageError>> {
        Box::pin(ObjectStorage::put(self, key, data, options))
    }

    fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> BoxFuture<'a, Result<ObjectData, StorageError>> {
        Box::pin(ObjectStorage::get(self, key, expected_sha256))
    }

    fn get_range<'a>(
        &'a self,
        key: &'a ObjectKey,
        range: ByteRange,
    ) -> BoxFuture<'a, Result<RangeRead, StorageError>> {
        Box::pin(ObjectStorage::get_range(self, key, range))
    }

    fn head<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<ObjectMeta, StorageError>> {
        Box::pin(ObjectStorage::head(self, key))
    }

    fn delete<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(ObjectStorage::delete(self, key))
    }

    fn list_prefix<'a>(
        &'a self,
        options: &'a ListObjectsOptions,
    ) -> BoxFuture<'a, Result<ListObjectsPage, StorageError>> {
        Box::pin(ObjectStorage::list_prefix(self, options))
    }

    fn check_readiness<'a>(&'a self) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(ObjectStorage::check_readiness(self))
    }
}

impl ObjectStorage for dyn DynObjectStorage {
    async fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
        DynObjectStorage::put(self, key, data, options).await
    }

    async fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<ObjectData, StorageError> {
        DynObjectStorage::get(self, key, expected_sha256).await
    }

    async fn get_range<'a>(
        &'a self,
        key: &'a ObjectKey,
        range: ByteRange,
    ) -> Result<RangeRead, StorageError> {
        DynObjectStorage::get_range(self, key, range).await
    }

    async fn head<'a>(&'a self, key: &'a ObjectKey) -> Result<ObjectMeta, StorageError> {
        DynObjectStorage::head(self, key).await
    }

    async fn delete<'a>(&'a self, key: &'a ObjectKey) -> Result<(), StorageError> {
        DynObjectStorage::delete(self, key).await
    }

    async fn list_prefix<'a>(
        &'a self,
        options: &'a ListObjectsOptions,
    ) -> Result<ListObjectsPage, StorageError> {
        DynObjectStorage::list_prefix(self, options).await
    }

    async fn check_readiness(&self) -> Result<(), StorageError> {
        DynObjectStorage::check_readiness(self).await
    }
}

/// Payload byte threshold above which SHA-256 hashing is offloaded off Tokio async worker threads.
pub(crate) const ASYNC_HASH_OFFLOAD_THRESHOLD: usize = 64 * 1024;

/// Computes SHA-256 of `data`, offloading large payloads (`> 64 KiB`) to Tokio's blocking pool
/// so async executor threads never stall on multi-megabyte digest computation.
pub(crate) async fn compute_sha256_offloaded(data: Bytes) -> Result<Sha256Digest, StorageError> {
    if data.len() <= ASYNC_HASH_OFFLOAD_THRESHOLD {
        return Ok(Sha256Digest::of_bytes(&data));
    }
    tokio::task::spawn_blocking(move || Sha256Digest::of_bytes(&data))
        .await
        .map_err(|_| StorageError::Cancelled)
}

/// Computes `data`'s SHA-256 digest, builds a sharded content-addressed [`ObjectKey`] under
/// `prefix`, and stores `data` with verified SHA-256 enforcement.
pub async fn put_content_addressed<S: ObjectStorage + ?Sized>(
    storage: &S,
    prefix: &str,
    data: Bytes,
    content_type: Option<String>,
) -> Result<(ObjectKey, ObjectMeta), StorageError> {
    let digest = compute_sha256_offloaded(data.clone()).await?;
    let key = content_addressed_key_for_digest(prefix, &digest)?;
    let mut options = PutOptions::new().with_expected_sha256(digest);
    if let Some(ct) = content_type {
        options = options.with_content_type(ct);
    }
    let meta = storage.put(&key, data, options).await?;
    Ok((key, meta))
}

/// Extracts the expected [`Sha256Digest`] embedded in a sharded content-addressed `key` and reads
/// the object while strictly verifying the returned bytes match that digest.
pub async fn get_content_addressed<S: ObjectStorage + ?Sized>(
    storage: &S,
    key: &ObjectKey,
) -> Result<ObjectData, StorageError> {
    let expected = key.content_addressed_digest()?;
    storage.get(key, Some(expected)).await
}

/// Registers an [`ObjectStorage`] backend's [`ObjectStorage::check_readiness`] probe with a
/// [`svrkit_runtime::ReadinessRegistry`].
///
/// Works for both concrete backends (`Arc<LocalFsStorage>`, `Arc<S3Storage>`) and trait objects
/// (`Arc<dyn DynObjectStorage>`).
pub fn register_storage_readiness<S: ObjectStorage + ?Sized + 'static>(
    registry: &ReadinessRegistry,
    spec: ProbeSpec,
    storage: Arc<S>,
) -> Result<(), ReadinessRegistrationError> {
    registry.register_probe(spec, move || {
        let storage = Arc::clone(&storage);
        async move { storage.check_readiness().await }
    })
}
