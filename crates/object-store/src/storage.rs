//! Asynchronous [`ObjectStorage`] boundary, bounded streaming primitives (`ObjectByteStream`,
//! `BoxByteStream`), shared metadata/error types, and single-pass content-addressed SHA-256 helpers.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
#[cfg(feature = "local-fs")]
use svrkit_core::classify_io_error_in_phase;
use svrkit_core::crypto::Sha256Hasher;
use svrkit_core::{CommitPhase, RetryClass};
use tokio::sync::Semaphore;

use crate::key::{ObjectKey, ObjectKeyError, Sha256Digest, content_addressed_key_for_digest};
use crate::list::{ListCursorError, ListObjectsOptions, ListObjectsPage};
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
#[cfg(feature = "local-fs")]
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

/// Bounded, cancel-safe asynchronous object byte stream returned by [`ObjectStorage::get_stream`].
///
/// Holds the underlying backend concurrency permit / driver guard (RAII) until EOF or drop.
pub struct ObjectByteStream {
    meta: ObjectMeta,
    inner: Option<BoxByteStream<'static>>,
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
    pub(crate) fn from_stream<S>(meta: ObjectMeta, stream: S) -> Self
    where
        S: Stream<Item = Result<Bytes, StorageError>> + Send + 'static,
    {
        Self {
            meta,
            inner: Some(Box::pin(stream)),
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
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx))
            .await
            .transpose()
    }

    /// Drains the stream into [`ObjectData`], computing SHA-256 in a single incremental pass and
    /// verifying `expected_sha256` if provided.
    pub async fn collect_bytes(
        mut self,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<ObjectData, StorageError> {
        let mut hasher = Sha256Hasher::new();
        let cap = usize::try_from(self.meta.size).unwrap_or(0).min(64 * 1024);
        let mut buf = Vec::with_capacity(cap);

        while let Some(chunk) = self.next_chunk().await? {
            hasher.update(&chunk);
            buf.extend_from_slice(&chunk);
        }

        let digest_bytes = hasher.finalize();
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
        let Some(stream) = this.inner.as_mut() else {
            this.finished = true;
            return Poll::Ready(None);
        };
        match stream.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(chunk))),
            Poll::Ready(Some(Err(err))) => {
                this.finished = true;
                this.inner = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                this.finished = true;
                this.inner = None;
                Poll::Ready(None)
            }
        }
    }
}

/// Sanitized transport/I/O error payload carrying exact two-phase [`RetryClass`] classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageFailure {
    message: String,
    retry: [RetryClass; 2],
}

impl StorageFailure {
    pub(crate) fn new(
        message: impl Into<String>,
        before_commit: RetryClass,
        during_commit: RetryClass,
    ) -> Self {
        Self {
            message: message.into(),
            retry: [before_commit, during_commit],
        }
    }

    #[cfg(feature = "local-fs")]
    pub(crate) fn transient(message: impl Into<String>) -> Self {
        Self::new(message, RetryClass::Transient, RetryClass::UnknownOutcome)
    }

    #[cfg(feature = "local-fs")]
    pub(crate) fn permanent(message: impl Into<String>) -> Self {
        Self::new(message, RetryClass::Permanent, RetryClass::Permanent)
    }

    #[cfg(feature = "local-fs")]
    pub(crate) fn from_io(context: &str, err: &std::io::Error) -> Self {
        Self::new(
            format!("{context}: {}", err.kind()),
            classify_io_error_in_phase(err, CommitPhase::BeforeCommit),
            classify_io_error_in_phase(err, CommitPhase::DuringCommit),
        )
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub const fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match phase {
            CommitPhase::BeforeCommit => self.retry[0],
            CommitPhase::DuringCommit => self.retry[1],
        }
    }
}

impl fmt::Display for StorageFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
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
    #[error("invalid object key: {0}")]
    InvalidKey(#[from] ObjectKeyError),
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
    InvalidCursor(#[from] ListCursorError),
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
    Transport(StorageFailure),
    #[error("storage I/O error: {0}")]
    Io(StorageFailure),
}

impl StorageError {
    #[cfg(feature = "local-fs")]
    pub(crate) fn io(context: &str, err: &std::io::Error) -> Self {
        Self::Io(StorageFailure::from_io(context, err))
    }

    #[cfg(feature = "local-fs")]
    pub(crate) fn io_permanent(message: impl Into<String>) -> Self {
        Self::Io(StorageFailure::permanent(message))
    }

    #[cfg(feature = "local-fs")]
    pub(crate) fn io_transient(message: impl Into<String>) -> Self {
        Self::Io(StorageFailure::transient(message))
    }

    #[cfg(feature = "s3")]
    pub(crate) fn transport_with_retry(
        message: impl Into<String>,
        before_commit: RetryClass,
        during_commit: RetryClass,
    ) -> Self {
        Self::Transport(StorageFailure::new(message, before_commit, during_commit))
    }

    #[cfg(all(test, feature = "local-fs"))]
    pub(crate) fn transport_transient(message: impl Into<String>) -> Self {
        Self::Transport(StorageFailure::transient(message))
    }
}

impl svrkit_core::SafeDiagnosticError for StorageError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            Self::Timeout { .. } => match phase {
                CommitPhase::BeforeCommit => RetryClass::Transient,
                CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
            },
            Self::HttpStatus { status, .. } => match (phase, *status) {
                (CommitPhase::DuringCommit, 408 | 502 | 504) => RetryClass::UnknownOutcome,
                (_, 408 | 429 | 500 | 502 | 503 | 504) => RetryClass::Transient,
                _ => RetryClass::Permanent,
            },
            Self::Transport(failure) | Self::Io(failure) => failure.retry_class(phase),
            Self::InvalidConfig(_)
            | Self::InvalidKey(_)
            | Self::InvalidInput(_)
            | Self::UnsupportedOperation(_)
            | Self::InvalidRange(_)
            | Self::NotFound
            | Self::RangeOutOfBounds { .. }
            | Self::ObjectTooLarge { .. }
            | Self::DigestMismatch { .. }
            | Self::InvalidCursor(_)
            | Self::PathSecurity(_)
            | Self::Cancelled
            | Self::UnexpectedRedirect { .. }
            | Self::InvalidServerResponse(_) => RetryClass::Permanent,
        }
    }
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
            StorageError::InvalidKey(_) => {
                Self::bad_request("INVALID_OBJECT_KEY", "Invalid object key")
                    .with_diagnostic_source(err)
            }
            StorageError::InvalidInput(_)
            | StorageError::InvalidRange(_)
            | StorageError::RangeOutOfBounds { .. }
            | StorageError::InvalidCursor(_)
            | StorageError::PathSecurity(_) => {
                Self::bad_request("INVALID_STORAGE_REQUEST", "Invalid object storage request")
                    .with_diagnostic_source(err)
            }
            StorageError::ObjectTooLarge { .. } => Self::new(
                ErrorKind::PayloadTooLarge,
                "OBJECT_TOO_LARGE",
                "Object size exceeds limit",
            )
            .with_diagnostic_source(err),
            StorageError::DigestMismatch { .. } => Self::new(
                ErrorKind::PreconditionFailed,
                "OBJECT_DIGEST_MISMATCH",
                "Object digest verification failed",
            )
            .with_diagnostic_source(err),
            StorageError::Timeout { .. } => Self::new(
                ErrorKind::GatewayTimeout,
                "STORAGE_TIMEOUT",
                "Object storage request timed out",
            )
            .with_diagnostic_source(err),
            StorageError::Cancelled => {
                Self::unavailable("STORAGE_CANCELLED", "Object storage request cancelled")
                    .with_diagnostic_source(err)
            }
            StorageError::HttpStatus { status, .. } if *status == 429 || *status == 503 => {
                Self::unavailable(
                    "STORAGE_UNAVAILABLE",
                    "Object storage temporarily unavailable",
                )
                .with_diagnostic_source(err)
            }
            StorageError::UnexpectedRedirect { .. }
            | StorageError::InvalidServerResponse(_)
            | StorageError::HttpStatus { .. }
            | StorageError::Transport(_) => Self::new(
                ErrorKind::BadGateway,
                "STORAGE_BACKEND_ERROR",
                "Object storage backend failed",
            )
            .with_diagnostic_source(err),
            StorageError::InvalidConfig(_) | StorageError::Io(_) => {
                Self::internal_with_diagnostic(err)
            }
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

    /// Performs a bounded readiness check suitable for [`svrkit_core::runtime::ReadinessRegistry`].
    fn check_readiness<'a>(&'a self) -> impl Future<Output = Result<(), StorageError>> + Send + 'a;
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
