//! Local filesystem [`crate::ObjectStorage`] backend with atomic same-directory temporary writes,
//! single-pass incremental SHA-256 verification, persisted `content_type` sidecars, Unix
//! `O_NOFOLLOW` symlink defenses, bounded streaming (`put_stream` / `get_stream`), lexicographic
//! directory-pruning pagination, automatic empty shard pruning, read-only readiness probes, and
//! cancel-safe read/write concurrency bulkheads.

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use svrkit_core::Clock as _;
use svrkit_core::config::{ConfigIssues, ValidateConfig as _};
use svrkit_core::runtime::blocking::{BlockingContext, BlockingError, BlockingExecutor};
use svrkit_core::runtime::clock::EpochClock;
use tokio::sync::{mpsc, oneshot};

use crate::storage::{
    BoxByteStream, DEFAULT_MAX_OBJECT_BYTES, DEFAULT_MAX_RANGE_BYTES, ObjectByteStream, ObjectData,
    ObjectMeta, ObjectStorage, PutOptions, RangeRead, StorageConcurrency, StorageError,
    validate_content_type,
};
use crate::{ByteRange, ListObjectsOptions, ListObjectsPage, ObjectKey, Sha256Digest};

#[cfg(test)]
use super::ops::BlockingHook;
use super::ops::{
    PutBlockingInput, PutStreamBlockingInput, PutStreamCmd, check_readiness_blocking,
    cleanup_stale_temp_files_blocking, delete_blocking, get_blocking, get_range_blocking,
    get_stream_blocking, head_blocking, list_prefix_blocking, put_blocking, put_stream_blocking,
};

const STREAM_CHANNEL_CAPACITY: usize = 4;

/// Flat dual-class configuration for [`LocalFsStorage`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct LocalFsConfig {
    /// Storage root directory path.
    pub root_dir: PathBuf,
    /// Whether missing `root_dir` is created automatically on startup (`true` by default).
    pub create_root_if_missing: bool,
    /// Maximum object size for `put`, `put_stream`, `get`, and `get_stream`.
    pub max_object_bytes: usize,
    /// Maximum byte span for `get_range`.
    pub max_range_bytes: usize,
    /// Read/write semaphore concurrency limits (clamped on initialization).
    pub concurrency: StorageConcurrency,
    /// Wall-clock source used for stale temporary file cleanup.
    pub clock: EpochClock,
}

impl Default for LocalFsConfig {
    fn default() -> Self {
        Self::new(PathBuf::new())
    }
}

impl LocalFsConfig {
    /// Creates a configuration targeting `root_dir` with safe defaults.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            create_root_if_missing: true,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_range_bytes: DEFAULT_MAX_RANGE_BYTES,
            concurrency: StorageConcurrency::default(),
            clock: EpochClock::system(),
        }
    }
}

impl svrkit_core::config::ValidateConfig for LocalFsConfig {
    fn validate(&self, issues: &mut svrkit_core::config::ConfigIssues) {
        if self.root_dir.as_os_str().is_empty() {
            issues.push("local_fs.root_dir", "root_dir must not be empty");
        }
        if self.max_object_bytes == 0 {
            issues.push(
                "local_fs.max_object_bytes",
                "max_object_bytes must be greater than zero",
            );
        }
        if self.max_range_bytes == 0 {
            issues.push(
                "local_fs.max_range_bytes",
                "max_range_bytes must be greater than zero",
            );
        }
    }
}

/// Summary returned by [`LocalFsStorage::cleanup_stale_temp_files`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanupReport {
    /// Number of expired temporary staging files removed.
    pub removed_files: usize,
    /// Number of still-fresh temporary staging files preserved.
    pub skipped_fresh_files: usize,
}

/// Local filesystem [`crate::ObjectStorage`] implementation.
#[derive(Clone)]
pub struct LocalFsStorage {
    root_dir: Arc<PathBuf>,
    max_object_bytes: usize,
    max_range_bytes: usize,
    read_executor: BlockingExecutor,
    write_executor: BlockingExecutor,
    readiness_executor: BlockingExecutor,
    clock: EpochClock,
    #[cfg(test)]
    pub(super) test_write_hook: Option<BlockingHook>,
}

impl fmt::Debug for LocalFsStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalFsStorage")
            .field("max_object_bytes", &self.max_object_bytes)
            .field("max_range_bytes", &self.max_range_bytes)
            .field("available_read_permits", &self.available_read_permits())
            .field("available_write_permits", &self.available_write_permits())
            .finish()
    }
}

struct AbortHandleOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortHandleOnDrop {
    const fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(Some(handle))
    }
}

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct LocalFsByteStream {
    rx: mpsc::Receiver<Result<Bytes, StorageError>>,
    _driver: AbortHandleOnDrop,
}

impl Stream for LocalFsByteStream {
    type Item = Result<Bytes, StorageError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

impl LocalFsStorage {
    /// Initializes a [`LocalFsStorage`] rooted at `config.root_dir`.
    pub fn new(config: LocalFsConfig) -> Result<Self, StorageError> {
        let mut issues = ConfigIssues::new();
        config.validate(&mut issues);
        issues
            .into_result()
            .map_err(|err| StorageError::InvalidConfig(err.to_string()))?;

        match fs::symlink_metadata(&config.root_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StorageError::PathSecurity(
                        "storage root directory must not be a symlink",
                    ));
                }
                if !meta.is_dir() {
                    return Err(StorageError::InvalidConfig(
                        "storage root path exists but is not a directory".into(),
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if config.create_root_if_missing {
                    fs::create_dir_all(&config.root_dir)
                        .map_err(|e| StorageError::io("create root dir", &e))?;
                } else {
                    return Err(StorageError::InvalidConfig(
                        "storage root directory does not exist".into(),
                    ));
                }
            }
            Err(err) => {
                return Err(StorageError::io("stat root dir", &err));
            }
        }

        let canonical_root = fs::canonicalize(&config.root_dir)
            .map_err(|e| StorageError::io("canonicalize root dir", &e))?;
        let concurrency = config.concurrency.clamped();

        Ok(Self {
            root_dir: Arc::new(canonical_root),
            max_object_bytes: config.max_object_bytes,
            max_range_bytes: config.max_range_bytes,
            read_executor: BlockingExecutor::new(concurrency.max_concurrent_reads()),
            write_executor: BlockingExecutor::new(concurrency.max_concurrent_writes()),
            readiness_executor: BlockingExecutor::new(1),
            clock: config.clock,
            #[cfg(test)]
            test_write_hook: None,
        })
    }

    /// Returns the canonicalized root directory path.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        self.root_dir.as_path()
    }

    /// Returns the configured [`EpochClock`].
    #[must_use]
    pub fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Returns currently available read semaphore permits.
    #[must_use]
    pub fn available_read_permits(&self) -> usize {
        self.read_executor.available_permits()
    }

    /// Returns currently available write semaphore permits.
    #[must_use]
    pub fn available_write_permits(&self) -> usize {
        self.write_executor.available_permits()
    }

    /// Walks `root_dir` without following symlinks and deletes `.svrkit-tmp-*.tmp` staging files
    /// older than `max_age` relative to the configured [`EpochClock`].
    pub async fn cleanup_stale_temp_files(
        &self,
        max_age: Duration,
    ) -> Result<CleanupReport, StorageError> {
        let root = Arc::clone(&self.root_dir);
        let now_secs = self.clock.now_secs().as_secs();
        run_blocking_op(&self.write_executor, move |ctx| {
            cleanup_stale_temp_files_blocking(&root, now_secs, max_age, ctx.cancel_token())
        })
        .await
    }
}

fn map_blocking_error(err: BlockingError) -> StorageError {
    match err {
        BlockingError::AcquireTimeout { timeout } => StorageError::Timeout { timeout },
        BlockingError::DeadlineExceeded { deadline } => StorageError::Timeout { timeout: deadline },
        BlockingError::Cancelled | BlockingError::Closed => StorageError::Cancelled,
        BlockingError::PoolBusy => StorageError::io_transient("blocking executor saturated"),
        BlockingError::Panicked => StorageError::io_permanent("blocking task panicked"),
    }
}

async fn run_blocking_op<F, T>(executor: &BlockingExecutor, work: F) -> Result<T, StorageError>
where
    F: FnOnce(&BlockingContext) -> Result<T, StorageError> + Send + 'static,
    T: Send + 'static,
{
    executor.run(work).await.map_err(map_blocking_error)?
}

impl ObjectStorage for LocalFsStorage {
    async fn put(
        &self,
        key: &ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
        if data.len() > self.max_object_bytes {
            return Err(StorageError::ObjectTooLarge {
                max_bytes: self.max_object_bytes,
            });
        }
        validate_content_type(options.content_type())?;

        let (content_type, expected_sha256, precomputed_sha256) = options.into_parts();
        let root = Arc::clone(&self.root_dir);
        let key_owned = key.clone();
        let now_secs = self.clock.now_secs().as_secs();
        #[cfg(test)]
        let write_hook = self.test_write_hook.clone();

        run_blocking_op(&self.write_executor, move |ctx| {
            put_blocking(PutBlockingInput {
                root: &root,
                key: &key_owned,
                data: &data,
                expected_sha256,
                precomputed_sha256,
                content_type,
                now_secs,
                cancel: ctx.cancel_token(),
                #[cfg(test)]
                write_hook: write_hook.as_ref(),
            })
        })
        .await
    }

    async fn put_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
        mut stream: BoxByteStream<'a>,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
        validate_content_type(options.content_type())?;

        let (content_type, expected_sha256, _) = options.into_parts();
        let root = Arc::clone(&self.root_dir);
        let key_owned = key.clone();
        let max_bytes = self.max_object_bytes;
        let now_secs = self.clock.now_secs().as_secs();
        let (tx, rx) = mpsc::channel::<PutStreamCmd>(STREAM_CHANNEL_CAPACITY);

        let mut writer_fut = Box::pin(run_blocking_op(&self.write_executor, move |ctx| {
            put_stream_blocking(PutStreamBlockingInput {
                root: &root,
                key: &key_owned,
                rx,
                max_bytes,
                expected_sha256,
                content_type,
                now_secs,
                cancel: ctx.cancel_token(),
            })
        }));

        let producer = async move {
            let mut total_bytes: usize = 0;
            while let Some(chunk_res) =
                std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await
            {
                let chunk = chunk_res?;
                if chunk.is_empty() {
                    continue;
                }
                let next_total = total_bytes.checked_add(chunk.len());
                if next_total.is_none_or(|t| t > max_bytes) {
                    return Err(StorageError::ObjectTooLarge { max_bytes });
                }
                total_bytes = next_total.unwrap_or(max_bytes);
                if tx.send(PutStreamCmd::Chunk(chunk)).await.is_err() {
                    return Ok(());
                }
            }
            let _ = tx.send(PutStreamCmd::Finish).await;
            Ok(())
        };

        let prod_res = tokio::select! {
            biased;
            res = &mut writer_fut => return res,
            res = producer => res,
        };

        match prod_res {
            Ok(()) => writer_fut.await,
            Err(err) => {
                let _ = writer_fut.await;
                Err(err)
            }
        }
    }

    async fn get(
        &self,
        key: &ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<ObjectData, StorageError> {
        let root = Arc::clone(&self.root_dir);
        let key_owned = key.clone();
        let max_bytes = self.max_object_bytes;

        run_blocking_op(&self.read_executor, move |ctx| {
            get_blocking(
                &root,
                &key_owned,
                expected_sha256,
                max_bytes,
                ctx.cancel_token(),
            )
        })
        .await
    }

    async fn get_stream(&self, key: &ObjectKey) -> Result<ObjectByteStream, StorageError> {
        let root = Arc::clone(&self.root_dir);
        let key_owned = key.clone();
        let max_bytes = self.max_object_bytes;
        let executor = self.read_executor.clone();
        let (meta_tx, meta_rx) = oneshot::channel();
        let (chunk_tx, chunk_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);

        let driver = tokio::spawn(async move {
            let _ = executor
                .run(move |ctx| {
                    get_stream_blocking(
                        &root,
                        &key_owned,
                        max_bytes,
                        meta_tx,
                        chunk_tx,
                        ctx.cancel_token(),
                    );
                })
                .await;
        });

        match meta_rx.await {
            Ok(Ok(meta)) => Ok(ObjectByteStream::from_stream(
                meta,
                LocalFsByteStream {
                    rx: chunk_rx,
                    _driver: AbortHandleOnDrop::new(driver),
                },
            )),
            Ok(Err(err)) => {
                driver.abort();
                Err(err)
            }
            Err(_) => {
                driver.abort();
                Err(StorageError::Cancelled)
            }
        }
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        range: ByteRange,
    ) -> Result<RangeRead, StorageError> {
        let _ =
            range.validate_max_bytes(u64::try_from(self.max_range_bytes).unwrap_or(u64::MAX))?;

        let root = Arc::clone(&self.root_dir);
        let key_owned = key.clone();

        run_blocking_op(&self.read_executor, move |ctx| {
            get_range_blocking(&root, &key_owned, range, ctx.cancel_token())
        })
        .await
    }

    async fn head(&self, key: &ObjectKey) -> Result<ObjectMeta, StorageError> {
        let root = Arc::clone(&self.root_dir);
        let key_owned = key.clone();

        run_blocking_op(&self.read_executor, move |ctx| {
            head_blocking(&root, &key_owned, ctx.cancel_token())
        })
        .await
    }

    async fn delete(&self, key: &ObjectKey) -> Result<(), StorageError> {
        let root = Arc::clone(&self.root_dir);
        let key_owned = key.clone();

        run_blocking_op(&self.write_executor, move |ctx| {
            delete_blocking(&root, &key_owned, ctx.cancel_token())
        })
        .await
    }

    async fn list_prefix(
        &self,
        options: &ListObjectsOptions,
    ) -> Result<ListObjectsPage, StorageError> {
        options
            .validate_cursor()
            .map_err(StorageError::InvalidCursor)?;
        let root = Arc::clone(&self.root_dir);
        let opts_owned = options.clone();

        run_blocking_op(&self.read_executor, move |ctx| {
            list_prefix_blocking(&root, &opts_owned, ctx.cancel_token())
        })
        .await
    }

    async fn check_readiness(&self) -> Result<(), StorageError> {
        let root = Arc::clone(&self.root_dir);

        // Isolated from `write_executor` and read-only (zero disk writes).
        run_blocking_op(&self.readiness_executor, move |ctx| {
            check_readiness_blocking(&root, ctx.cancel_token())
        })
        .await
    }
}
