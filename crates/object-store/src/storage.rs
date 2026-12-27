//! Asynchronous [`ObjectStorage`] boundary, bounded streaming primitives (`ObjectByteStream`,
//! `BoxByteStream`), shared metadata/error types, single-pass content-addressed SHA-256 helpers,
//! and [`svrkit_core::runtime::ReadinessRegistry`] probe integration.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use sha2::{Digest as _, Sha256};
use svrkit_core::BoxFuture;
use svrkit_core::runtime::readiness::{ProbeSpec, ReadinessRegistrationError, ReadinessRegistry};
#[cfg(feature = "s3")]
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::Semaphore;
#[cfg(feature = "local-fs")]
use tokio::sync::mpsc;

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

/// Default streaming chunk size (`64 KiB`).
pub(crate) const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Concurrency bulkhead limits for storage providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageConcurrency {
    max_concurrent_reads: usize,
    max_concurrent_writes: usize,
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

    /// Maximum concurrent read operations (`get`, `get_stream`, `get_range`, `head`, `list_prefix`).
    #[must_use]
    pub const fn max_concurrent_reads(&self) -> usize {
        self.max_concurrent_reads
    }

    /// Maximum concurrent write operations (`put`, `put_stream`, `delete`, temp cleanup).
    #[must_use]
    pub const fn max_concurrent_writes(&self) -> usize {
        self.max_concurrent_writes
    }

    pub(crate) fn clamped(self) -> Self {
        Self::new(self.max_concurrent_reads, self.max_concurrent_writes)
    }
}

/// Options supplied to [`ObjectStorage::put`] and [`ObjectStorage::put_stream`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PutOptions {
    content_type: Option<String>,
    expected_sha256: Option<Sha256Digest>,
    /// Internal-only precomputed digest set exclusively by [`put_content_addressed`] so backends
    /// do not hash the same immutable [`Bytes`] payload twice.
    precomputed_sha256: Option<Sha256Digest>,
}

impl PutOptions {
    /// Creates empty default put options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `Content-Type` metadata stored alongside the object.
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

    /// Returns the configured MIME `Content-Type`, if any.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Returns the expected SHA-256 digest, if configured.
    #[must_use]
    pub const fn expected_sha256(&self) -> Option<Sha256Digest> {
        self.expected_sha256
    }

    pub(crate) const fn with_precomputed_sha256(mut self, digest: Sha256Digest) -> Self {
        self.precomputed_sha256 = Some(digest);
        self
    }

    pub(crate) fn into_parts(self) -> (Option<String>, Option<Sha256Digest>, Option<Sha256Digest>) {
        (
            self.content_type,
            self.expected_sha256,
            self.precomputed_sha256,
        )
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

/// Boxed asynchronous input byte stream accepted by [`ObjectStorage::put_stream`].
pub type BoxByteStream<'a> = Pin<Box<dyn Stream<Item = Result<Bytes, StorageError>> + Send + 'a>>;

/// Wraps an iterator of byte chunks into a [`BoxByteStream`] for [`ObjectStorage::put_stream`].
pub fn byte_stream_from_chunks<I>(chunks: I) -> BoxByteStream<'static>
where
    I: IntoIterator<Item = Result<Bytes, StorageError>>,
    I::IntoIter: Send + Unpin + 'static,
{
    struct IterStream<T>(T);

    impl<T> Stream for IterStream<T>
    where
        T: Iterator<Item = Result<Bytes, StorageError>> + Unpin + Send,
    {
        type Item = Result<Bytes, StorageError>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(self.0.next())
        }
    }

    Box::pin(IterStream(chunks.into_iter()))
}

#[cfg(feature = "local-fs")]
pub(crate) struct AbortHandleOnDrop(Option<tokio::task::JoinHandle<()>>);

#[cfg(feature = "local-fs")]
impl AbortHandleOnDrop {
    pub(crate) const fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(Some(handle))
    }
}

#[cfg(feature = "local-fs")]
impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

enum ObjectByteStreamInner {
    #[cfg(feature = "local-fs")]
    Channel {
        rx: mpsc::Receiver<Result<Bytes, StorageError>>,
        _driver: AbortHandleOnDrop,
    },
    #[cfg(feature = "s3")]
    Chunked {
        data: Bytes,
        offset: usize,
        _permit: Option<OwnedSemaphorePermit>,
    },
}

/// Bounded, cancel-safe asynchronous object byte stream returned by [`ObjectStorage::get_stream`].
///
/// Holds the underlying backend concurrency permit (RAII) until EOF or drop.
pub struct ObjectByteStream {
    meta: ObjectMeta,
    inner: ObjectByteStreamInner,
    finished: bool,
}

impl fmt::Debug for ObjectByteStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectByteStream")
            .field("meta", &self.meta)
            .field("finished", &self.finished)
            .finish()
    }
}

impl ObjectByteStream {
    #[cfg(feature = "local-fs")]
    pub(crate) fn from_channel(
        meta: ObjectMeta,
        rx: mpsc::Receiver<Result<Bytes, StorageError>>,
        driver: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            meta,
            inner: ObjectByteStreamInner::Channel {
                rx,
                _driver: AbortHandleOnDrop::new(driver),
            },
            finished: false,
        }
    }

    #[cfg(feature = "s3")]
    pub(crate) fn from_chunked_bytes(
        meta: ObjectMeta,
        data: Bytes,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            meta,
            inner: ObjectByteStreamInner::Chunked {
                data,
                offset: 0,
                _permit: Some(permit),
            },
            finished: false,
        }
    }

    /// Returns object metadata discovered when opening the stream.
    #[must_use]
    pub const fn meta(&self) -> &ObjectMeta {
        &self.meta
    }

    /// Reads the next chunk from the stream, returning `Ok(None)` at EOF.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, StorageError> {
        if self.finished {
            return Ok(None);
        }
        match &mut self.inner {
            #[cfg(feature = "local-fs")]
            ObjectByteStreamInner::Channel { rx, .. } => match rx.recv().await {
                Some(Ok(chunk)) => Ok(Some(chunk)),
                Some(Err(err)) => {
                    self.finished = true;
                    Err(err)
                }
                None => {
                    self.finished = true;
                    Ok(None)
                }
            },
            #[cfg(feature = "s3")]
            ObjectByteStreamInner::Chunked {
                data,
                offset,
                _permit,
            } => {
                if *offset >= data.len() {
                    self.finished = true;
                    *_permit = None;
                    return Ok(None);
                }
                let end = (*offset).saturating_add(STREAM_CHUNK_BYTES).min(data.len());
                let slice = data.slice(*offset..end);
                *offset = end;
                if *offset >= data.len() {
                    self.finished = true;
                    *_permit = None;
                }
                Ok(Some(slice))
            }
        }
    }

    /// Drains the stream into [`ObjectData`], computing SHA-256 in a single incremental pass and
    /// verifying `expected_sha256` if provided.
    pub async fn collect_bytes(
        mut self,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<ObjectData, StorageError> {
        let mut hasher = Sha256::new();
        let cap = usize::try_from(self.meta.size).unwrap_or(0).min(64 * 1024);
        let mut buf = Vec::with_capacity(cap);

        while let Some(chunk) = self.next_chunk().await? {
            hasher.update(&chunk);
            buf.extend_from_slice(&chunk);
        }

        let digest_bytes: [u8; 32] = hasher.finalize().into();
        let actual_sha256 = Sha256Digest::from_bytes(digest_bytes);
        if let Some(expected) = expected_sha256
            && actual_sha256 != expected
        {
            return Err(StorageError::DigestMismatch {
                expected,
                actual: actual_sha256,
            });
        }

        let size = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        let etag = self.meta.etag.or_else(|| Some(actual_sha256.to_hex()));
        Ok(ObjectData {
            bytes: Bytes::from(buf),
            meta: ObjectMeta {
                size,
                sha256: Some(actual_sha256),
                content_type: self.meta.content_type,
                etag,
            },
        })
    }
}

impl Stream for ObjectByteStream {
    type Item = Result<Bytes, StorageError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        let _ = cx;
        match &mut this.inner {
            #[cfg(feature = "local-fs")]
            ObjectByteStreamInner::Channel { rx, .. } => match rx.poll_recv(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(chunk))),
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    Poll::Ready(Some(Err(err)))
                }
                Poll::Ready(None) => {
                    this.finished = true;
                    Poll::Ready(None)
                }
            },
            #[cfg(feature = "s3")]
            ObjectByteStreamInner::Chunked {
                data,
                offset,
                _permit,
            } => {
                if *offset >= data.len() {
                    this.finished = true;
                    *_permit = None;
                    return Poll::Ready(None);
                }
                let end = (*offset).saturating_add(STREAM_CHUNK_BYTES).min(data.len());
                let slice = data.slice(*offset..end);
                *offset = end;
                if *offset >= data.len() {
                    this.finished = true;
                    *_permit = None;
                }
                Poll::Ready(Some(Ok(slice)))
            }
        }
    }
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

/// Validates optional `Content-Type` metadata against header-injection control characters.
pub(crate) fn validate_content_type(content_type: Option<&str>) -> Result<(), StorageError> {
    if let Some(ct) = content_type
        && (ct.trim().is_empty() || ct.len() > 256 || ct.bytes().any(|b| b < 0x20 || b == 0x7f))
    {
        return Err(PresignError::BadRequest(
            "content_type must be 1..=256 printable ASCII bytes without control characters".into(),
        )
        .into());
    }
    Ok(())
}

/// Primary zero-allocation RPITIT async object storage contract implemented by
/// storage providers (`LocalFsStorage`, `S3Storage`, and [`crate::ObjectStore`]).
pub trait ObjectStorage: Send + Sync {
    /// Stores `data` at `key`. If `options.expected_sha256` is set, verifies the digest before
    /// committing the object.
    fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> impl Future<Output = Result<ObjectMeta, StorageError>> + Send + 'a;

    /// Streams bounded chunks into `key`, computing SHA-256 in a single incremental pass under an
    /// upfront write concurrency permit and enforcing `max_object_bytes`.
    fn put_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
        stream: BoxByteStream<'a>,
        options: PutOptions,
    ) -> impl Future<Output = Result<ObjectMeta, StorageError>> + Send + 'a;

    /// Reads the entire object at `key` up to the backend's configured `max_object_bytes`.
    /// If `expected_sha256` is set, verifies the read bytes match before returning.
    fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> impl Future<Output = Result<ObjectData, StorageError>> + Send + 'a;

    /// Opens a bounded asynchronous byte stream for `key`, holding an upfront read permit until
    /// EOF or stream drop.
    fn get_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
    ) -> impl Future<Output = Result<ObjectByteStream, StorageError>> + Send + 'a;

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

    /// Lists objects matching `options.prefix()` in lexicographic key order with cursor pagination.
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

    fn put_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
        stream: BoxByteStream<'a>,
        options: PutOptions,
    ) -> BoxFuture<'a, Result<ObjectMeta, StorageError>>;

    fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> BoxFuture<'a, Result<ObjectData, StorageError>>;

    fn get_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
    ) -> BoxFuture<'a, Result<ObjectByteStream, StorageError>>;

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

    fn put_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
        stream: BoxByteStream<'a>,
        options: PutOptions,
    ) -> BoxFuture<'a, Result<ObjectMeta, StorageError>> {
        Box::pin(ObjectStorage::put_stream(self, key, stream, options))
    }

    fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> BoxFuture<'a, Result<ObjectData, StorageError>> {
        Box::pin(ObjectStorage::get(self, key, expected_sha256))
    }

    fn get_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
    ) -> BoxFuture<'a, Result<ObjectByteStream, StorageError>> {
        Box::pin(ObjectStorage::get_stream(self, key))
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

    async fn put_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
        stream: BoxByteStream<'a>,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
        DynObjectStorage::put_stream(self, key, stream, options).await
    }

    async fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<ObjectData, StorageError> {
        DynObjectStorage::get(self, key, expected_sha256).await
    }

    async fn get_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
    ) -> Result<ObjectByteStream, StorageError> {
        DynObjectStorage::get_stream(self, key).await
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

/// Computes `data`'s SHA-256 digest once, builds a sharded content-addressed [`ObjectKey`] under
/// `prefix`, and stores `data` without computing a redundant second SHA-256 pass.
pub async fn put_content_addressed<S: ObjectStorage + ?Sized>(
    storage: &S,
    prefix: &str,
    data: Bytes,
    content_type: Option<String>,
) -> Result<(ObjectKey, ObjectMeta), StorageError> {
    let digest = compute_sha256_offloaded(data.clone()).await?;
    let key = content_addressed_key_for_digest(prefix, &digest)?;
    let mut options = PutOptions::new()
        .with_expected_sha256(digest)
        .with_precomputed_sha256(digest);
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
/// [`svrkit_core::runtime::ReadinessRegistry`].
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
