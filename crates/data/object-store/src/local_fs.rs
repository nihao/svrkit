//! Local filesystem [`ObjectStorage`] backend with atomic same-directory temporary writes,
//! stale temporary file cleanup, symlink/path-escape defenses, SHA-256 verification, bounded
//! byte-range reads, and cancel-safe read/write concurrency bulkheads.
//!
//! # Security & Trust Boundary
//!
//! - **Administrator-controlled root**: `root_dir` MUST be owned and writable exclusively by the
//!   service user. At construction, `root_dir` is checked with `symlink_metadata` (rejecting a
//!   symlink root), canonicalized, and verified to be a directory.
//! - **Untrusted object keys**: All operations accept [`ObjectKey`], which forbids absolute paths,
//!   `.`, `..`, empty segments, backslashes, control characters, and dot-prefixed filenames (so
//!   caller keys can never collide with `.svrkit-tmp-*` staging files).
//! - **Symlink & path escape defense**: Every path prefix segment and leaf under `root_dir` is
//!   checked via `fs::symlink_metadata` (`lstat`) to reject user-controllable symlinks, parent and
//!   target paths are verified via `fs::canonicalize` to remain inside `root_dir`, and temporary
//!   staging files are created exclusively with `O_CREAT | O_EXCL` (`OpenOptions::create_new`).
//! - **TOCTOU boundary**: Portable `#![forbid(unsafe_code)]` Rust `std` does not expose OS-specific
//!   `openat2(RESOLVE_NO_SYMLINKS)`. A local attacker who already possesses concurrent write
//!   permissions inside `root_dir` could race directory renames between checks; therefore
//!   `root_dir` permissions must exclude untrusted local writers.
//! - **Cancellation & resource ownership**: `OwnedSemaphorePermit` is moved *into* each
//!   `tokio::task::spawn_blocking` closure. Dropping an in-flight async future triggers cooperative
//!   cancellation via `CancelOnDrop`, cleans up any uncommitted temp file, and holds the semaphore
//!   permit until the OS blocking task actually finishes.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use svrkit_runtime::cancel::CancellationToken;
use svrkit_runtime::clock::EpochClock;
use tokio::sync::Semaphore;

use crate::pure::{ByteRange, ObjectKey, Sha256Digest};
use crate::storage::{
    BoxStorageFuture, DEFAULT_MAX_OBJECT_BYTES, DEFAULT_MAX_RANGE_BYTES, ObjectData, ObjectMeta,
    ObjectStorage, PutOptions, RangeRead, StorageConcurrency, StorageError,
};

const TEMP_FILE_PREFIX: &str = ".svrkit-tmp-";
const TEMP_FILE_SUFFIX: &str = ".tmp";
const IO_CHUNK_BYTES: usize = 64 * 1024;
const MAX_TEMP_CREATE_ATTEMPTS: usize = 8;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Configuration for [`LocalFsStorage`].
#[derive(Debug, Clone)]
pub struct LocalFsConfig {
    /// Root directory under which all objects are stored.
    pub root_dir: PathBuf,
    /// When `true`, creates `root_dir` if it does not already exist (refusing symlinks).
    pub create_root_if_missing: bool,
    /// Maximum full-object size accepted on `put` and `get`.
    pub max_object_bytes: usize,
    /// Maximum byte length allowed for a single `get_range` call.
    pub max_range_bytes: usize,
    /// Read/write concurrency semaphore limits.
    pub concurrency: StorageConcurrency,
    /// Explicit epoch clock used for temporary file timestamps and stale cleanup.
    pub clock: EpochClock,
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

    /// Controls whether `root_dir` is created automatically on startup.
    #[must_use]
    pub const fn with_create_root_if_missing(mut self, create: bool) -> Self {
        self.create_root_if_missing = create;
        self
    }

    /// Sets maximum object size for `put` and `get`.
    #[must_use]
    pub const fn with_max_object_bytes(mut self, max_bytes: usize) -> Self {
        self.max_object_bytes = max_bytes;
        self
    }

    /// Sets maximum byte span for `get_range`.
    #[must_use]
    pub const fn with_max_range_bytes(mut self, max_bytes: usize) -> Self {
        self.max_range_bytes = max_bytes;
        self
    }

    /// Overrides read/write semaphore concurrency limits.
    #[must_use]
    pub fn with_concurrency(mut self, concurrency: StorageConcurrency) -> Self {
        self.concurrency = concurrency.clamped();
        self
    }

    /// Overrides the [`EpochClock`] (useful for deterministic stale-temp-file cleanup tests).
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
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

#[cfg(test)]
type BlockingHook = Arc<dyn Fn() + Send + Sync>;

/// Local filesystem [`ObjectStorage`] implementation.
#[derive(Clone)]
pub struct LocalFsStorage {
    root_dir: Arc<PathBuf>,
    max_object_bytes: usize,
    max_range_bytes: usize,
    read_semaphore: Arc<Semaphore>,
    write_semaphore: Arc<Semaphore>,
    clock: EpochClock,
    #[cfg(test)]
    test_write_hook: Option<BlockingHook>,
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

impl LocalFsStorage {
    /// Initializes a [`LocalFsStorage`] rooted at `config.root_dir`.
    pub fn new(config: LocalFsConfig) -> Result<Self, StorageError> {
        if config.max_object_bytes == 0 || config.max_range_bytes == 0 {
            return Err(StorageError::InvalidConfig(
                "max_object_bytes and max_range_bytes must be greater than zero".into(),
            ));
        }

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
                        .map_err(|e| StorageError::Io(format!("create root dir: {}", e.kind())))?;
                } else {
                    return Err(StorageError::InvalidConfig(
                        "storage root directory does not exist".into(),
                    ));
                }
            }
            Err(err) => {
                return Err(StorageError::Io(format!("stat root dir: {}", err.kind())));
            }
        }

        let canonical_root = fs::canonicalize(&config.root_dir)
            .map_err(|e| StorageError::Io(format!("canonicalize root dir: {}", e.kind())))?;
        let concurrency = config.concurrency.clamped();

        Ok(Self {
            root_dir: Arc::new(canonical_root),
            max_object_bytes: config.max_object_bytes,
            max_range_bytes: config.max_range_bytes,
            read_semaphore: Arc::new(Semaphore::new(concurrency.max_concurrent_reads)),
            write_semaphore: Arc::new(Semaphore::new(concurrency.max_concurrent_writes)),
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

    /// Returns currently available read semaphore permits.
    #[must_use]
    pub fn available_read_permits(&self) -> usize {
        self.read_semaphore.available_permits()
    }

    /// Returns currently available write semaphore permits.
    #[must_use]
    pub fn available_write_permits(&self) -> usize {
        self.write_semaphore.available_permits()
    }

    /// Walks `root_dir` without following symlinks and deletes `.svrkit-tmp-*.tmp` staging files
    /// older than `max_age` relative to the configured [`EpochClock`].
    pub async fn cleanup_stale_temp_files(
        &self,
        max_age: Duration,
    ) -> Result<CleanupReport, StorageError> {
        let permit = Arc::clone(&self.write_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Cancelled)?;

        let cancel = CancellationToken::new();
        let guard = cancel.drop_guard();
        let root = Arc::clone(&self.root_dir);
        let now_secs = self.clock.now_secs();

        let result = tokio::task::spawn_blocking(move || {
            let _held_permit = permit;
            cleanup_stale_temp_files_blocking(&root, now_secs, max_age, &cancel)
        })
        .await
        .map_err(|_| StorageError::Cancelled)?;

        let _ = guard.disarm();
        result
    }
}

impl ObjectStorage for LocalFsStorage {
    fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> BoxStorageFuture<'a, ObjectMeta> {
        Box::pin(async move {
            if data.len() > self.max_object_bytes {
                return Err(StorageError::ObjectTooLarge {
                    max_bytes: self.max_object_bytes,
                });
            }

            let actual_sha256 = Sha256Digest::of_bytes(&data);
            if let Some(expected) = options.expected_sha256
                && actual_sha256 != expected
            {
                return Err(StorageError::DigestMismatch {
                    expected,
                    actual: actual_sha256,
                });
            }

            let permit = Arc::clone(&self.write_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let cancel = CancellationToken::new();
            let guard = cancel.drop_guard();
            let root = Arc::clone(&self.root_dir);
            let key_owned = key.clone();
            let now_secs = self.clock.now_secs();
            let expected_sha256 = options.expected_sha256;
            let content_type = options.content_type;
            #[cfg(test)]
            let write_hook = self.test_write_hook.clone();

            let result = tokio::task::spawn_blocking(move || {
                let _held_permit = permit;
                put_blocking(PutBlockingInput {
                    root: &root,
                    key: &key_owned,
                    data: &data,
                    expected_sha256,
                    content_type,
                    now_secs,
                    cancel: &cancel,
                    #[cfg(test)]
                    write_hook: write_hook.as_ref(),
                })
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;

            let _ = guard.disarm();
            result
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> BoxStorageFuture<'a, ObjectData> {
        Box::pin(async move {
            let permit = Arc::clone(&self.read_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let cancel = CancellationToken::new();
            let guard = cancel.drop_guard();
            let root = Arc::clone(&self.root_dir);
            let key_owned = key.clone();
            let max_bytes = self.max_object_bytes;

            let result = tokio::task::spawn_blocking(move || {
                let _held_permit = permit;
                get_blocking(&root, &key_owned, expected_sha256, max_bytes, &cancel)
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;

            let _ = guard.disarm();
            result
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a ObjectKey,
        range: ByteRange,
    ) -> BoxStorageFuture<'a, RangeRead> {
        Box::pin(async move {
            let _ = range
                .validate_max_bytes(u64::try_from(self.max_range_bytes).unwrap_or(u64::MAX))?;

            let permit = Arc::clone(&self.read_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let cancel = CancellationToken::new();
            let guard = cancel.drop_guard();
            let root = Arc::clone(&self.root_dir);
            let key_owned = key.clone();

            let result = tokio::task::spawn_blocking(move || {
                let _held_permit = permit;
                get_range_blocking(&root, &key_owned, range, &cancel)
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;

            let _ = guard.disarm();
            result
        })
    }

    fn head<'a>(&'a self, key: &'a ObjectKey) -> BoxStorageFuture<'a, ObjectMeta> {
        Box::pin(async move {
            let permit = Arc::clone(&self.read_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let cancel = CancellationToken::new();
            let guard = cancel.drop_guard();
            let root = Arc::clone(&self.root_dir);
            let key_owned = key.clone();

            let result = tokio::task::spawn_blocking(move || {
                let _held_permit = permit;
                head_blocking(&root, &key_owned, &cancel)
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;

            let _ = guard.disarm();
            result
        })
    }

    fn delete<'a>(&'a self, key: &'a ObjectKey) -> BoxStorageFuture<'a, ()> {
        Box::pin(async move {
            let permit = Arc::clone(&self.write_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let cancel = CancellationToken::new();
            let guard = cancel.drop_guard();
            let root = Arc::clone(&self.root_dir);
            let key_owned = key.clone();

            let result = tokio::task::spawn_blocking(move || {
                let _held_permit = permit;
                delete_blocking(&root, &key_owned, &cancel)
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;

            let _ = guard.disarm();
            result
        })
    }

    fn check_readiness<'a>(&'a self) -> BoxStorageFuture<'a, ()> {
        Box::pin(async move {
            let permit = Arc::clone(&self.write_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let cancel = CancellationToken::new();
            let guard = cancel.drop_guard();
            let root = Arc::clone(&self.root_dir);
            let now_secs = self.clock.now_secs();

            let result = tokio::task::spawn_blocking(move || {
                let _held_permit = permit;
                check_readiness_blocking(&root, now_secs, &cancel)
            })
            .await
            .map_err(|_| StorageError::Cancelled)?;

            let _ = guard.disarm();
            result
        })
    }
}

/// RAII guard removing a staging temporary file unless explicitly disarmed after commit.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn check_cancel(cancel: &CancellationToken) -> Result<(), StorageError> {
    cancel.checkpoint().map_err(|_| StorageError::Cancelled)
}

fn verify_root_intact(root: &Path) -> Result<(), StorageError> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| StorageError::Io(format!("stat root dir: {}", e.kind())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StorageError::PathSecurity(
            "storage root is missing, not a directory, or replaced by a symlink",
        ));
    }
    let canon = fs::canonicalize(root)
        .map_err(|e| StorageError::Io(format!("canonicalize root dir: {}", e.kind())))?;
    if canon != root {
        return Err(StorageError::PathSecurity(
            "storage root canonical path changed unexpectedly",
        ));
    }
    Ok(())
}

/// Walks every directory component leading up to the leaf of `key`, rejecting any symlink.
/// When `create_missing` is `true`, creates missing subdirectories one component at a time.
fn resolve_parent_dir(
    root: &Path,
    segments: &[&str],
    create_missing: bool,
) -> Result<PathBuf, StorageError> {
    verify_root_intact(root)?;
    let mut cur = root.to_path_buf();
    for &seg in segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StorageError::PathSecurity(
                        "symlink detected in object directory path",
                    ));
                }
                if !meta.is_dir() {
                    return if create_missing {
                        Err(StorageError::PathSecurity(
                            "non-directory component encountered in object directory path",
                        ))
                    } else {
                        Err(StorageError::NotFound)
                    };
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !create_missing {
                    return Err(StorageError::NotFound);
                }
                match fs::create_dir(&cur) {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur)
                            .map_err(|se| StorageError::Io(format!("stat dir: {}", se.kind())))?;
                        if meta.file_type().is_symlink() {
                            return Err(StorageError::PathSecurity(
                                "symlink raced into object directory path",
                            ));
                        }
                        if !meta.is_dir() {
                            return Err(StorageError::PathSecurity(
                                "non-directory raced into object directory path",
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(StorageError::Io(format!("create dir: {}", e.kind())));
                    }
                }
            }
            Err(err) => {
                return Err(StorageError::Io(format!("stat dir: {}", err.kind())));
            }
        }
    }

    let canon_parent = fs::canonicalize(&cur)
        .map_err(|e| StorageError::Io(format!("canonicalize parent: {}", e.kind())))?;
    if !canon_parent.starts_with(root) {
        return Err(StorageError::PathSecurity(
            "resolved parent directory escapes storage root",
        ));
    }
    Ok(canon_parent)
}

fn resolve_existing_file(
    root: &Path,
    key: &ObjectKey,
) -> Result<(PathBuf, fs::Metadata), StorageError> {
    let segs: Vec<&str> = key.segments().collect();
    let Some((&leaf, parents)) = segs.split_last() else {
        return Err(StorageError::PathSecurity("empty object key"));
    };
    let parent_dir = resolve_parent_dir(root, parents, false)?;
    let target = parent_dir.join(leaf);
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(StorageError::NotFound),
        Err(e) => return Err(StorageError::Io(format!("stat object: {}", e.kind()))),
    };
    if meta.file_type().is_symlink() {
        return Err(StorageError::PathSecurity(
            "object target path is a symlink",
        ));
    }
    if !meta.is_file() {
        return Err(StorageError::PathSecurity(
            "object target path is not a regular file",
        ));
    }
    let canon_target = fs::canonicalize(&target)
        .map_err(|e| StorageError::Io(format!("canonicalize target: {}", e.kind())))?;
    if !canon_target.starts_with(root) {
        return Err(StorageError::PathSecurity(
            "resolved object target escapes storage root",
        ));
    }
    Ok((canon_target, meta))
}

fn create_unique_temp_file(
    dir: &Path,
    now_secs: i64,
) -> Result<(File, TempFileGuard), StorageError> {
    let pid = std::process::id();
    let safe_secs = u64::try_from(now_secs.max(0)).unwrap_or(0);
    for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("{TEMP_FILE_PREFIX}{safe_secs}-{pid}-{seq:016x}{TEMP_FILE_SUFFIX}");
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, TempFileGuard::new(path))),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(StorageError::Io(format!("create temp file: {}", e.kind()))),
        }
    }
    Err(StorageError::Io(
        "failed to allocate unique temporary file".into(),
    ))
}

struct PutBlockingInput<'a> {
    root: &'a Path,
    key: &'a ObjectKey,
    data: &'a [u8],
    expected_sha256: Option<Sha256Digest>,
    content_type: Option<String>,
    now_secs: i64,
    cancel: &'a CancellationToken,
    #[cfg(test)]
    write_hook: Option<&'a BlockingHook>,
}

fn put_blocking(input: PutBlockingInput<'_>) -> Result<ObjectMeta, StorageError> {
    let PutBlockingInput {
        root,
        key,
        data,
        expected_sha256,
        content_type,
        now_secs,
        cancel,
        #[cfg(test)]
        write_hook,
    } = input;
    check_cancel(cancel)?;
    let segs: Vec<&str> = key.segments().collect();
    let Some((&leaf, parents)) = segs.split_last() else {
        return Err(StorageError::PathSecurity("empty object key"));
    };

    let parent_dir = resolve_parent_dir(root, parents, true)?;
    let target = parent_dir.join(leaf);

    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(StorageError::PathSecurity(
                "refusing to overwrite symlink target",
            ));
        }
        if !meta.is_file() {
            return Err(StorageError::PathSecurity(
                "refusing to overwrite non-regular file target",
            ));
        }
    }

    let (mut file, mut temp_guard) = create_unique_temp_file(&parent_dir, now_secs)?;

    #[cfg(test)]
    if let Some(hook) = write_hook {
        hook();
    }

    for chunk in data.chunks(IO_CHUNK_BYTES) {
        check_cancel(cancel)?;
        file.write_all(chunk)
            .map_err(|e| StorageError::Io(format!("write temp file: {}", e.kind())))?;
    }

    check_cancel(cancel)?;
    let actual_sha256 = Sha256Digest::of_bytes(data);
    if let Some(expected) = expected_sha256
        && actual_sha256 != expected
    {
        return Err(StorageError::DigestMismatch {
            expected,
            actual: actual_sha256,
        });
    }

    file.sync_all()
        .map_err(|e| StorageError::Io(format!("sync temp file: {}", e.kind())))?;
    drop(file);

    check_cancel(cancel)?;
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(StorageError::PathSecurity(
            "target path changed to symlink or non-file before atomic rename",
        ));
    }

    let temp_path = temp_guard
        .path()
        .ok_or_else(|| StorageError::Io("missing temp path before rename".into()))?
        .to_path_buf();
    fs::rename(&temp_path, &target)
        .map_err(|e| StorageError::Io(format!("atomic rename: {}", e.kind())))?;
    temp_guard.disarm();

    if let Ok(dir_file) = File::open(&parent_dir) {
        let _ = dir_file.sync_all();
    }

    Ok(ObjectMeta {
        size: u64::try_from(data.len()).unwrap_or(u64::MAX),
        sha256: Some(actual_sha256),
        content_type,
        etag: Some(actual_sha256.to_hex()),
    })
}

fn get_blocking(
    root: &Path,
    key: &ObjectKey,
    expected_sha256: Option<Sha256Digest>,
    max_bytes: usize,
    cancel: &CancellationToken,
) -> Result<ObjectData, StorageError> {
    check_cancel(cancel)?;
    let (target, meta) = resolve_existing_file(root, key)?;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(StorageError::ObjectTooLarge { max_bytes });
    }

    let mut file = File::open(&target).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            StorageError::NotFound
        } else {
            StorageError::Io(format!("open object: {}", e.kind()))
        }
    })?;
    let opened_meta = file
        .metadata()
        .map_err(|e| StorageError::Io(format!("fstat object: {}", e.kind())))?;
    if !opened_meta.is_file() {
        return Err(StorageError::PathSecurity(
            "opened object is not a regular file",
        ));
    }

    let initial_cap = usize::try_from(opened_meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut buf = Vec::with_capacity(initial_cap);
    let mut chunk = [0_u8; IO_CHUNK_BYTES];

    loop {
        check_cancel(cancel)?;
        let n = file
            .read(&mut chunk)
            .map_err(|e| StorageError::Io(format!("read object: {}", e.kind())))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_bytes {
            return Err(StorageError::ObjectTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let actual_sha256 = Sha256Digest::of_bytes(&buf);
    if let Some(expected) = expected_sha256
        && actual_sha256 != expected
    {
        return Err(StorageError::DigestMismatch {
            expected,
            actual: actual_sha256,
        });
    }

    let size = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    Ok(ObjectData {
        bytes: Bytes::from(buf),
        meta: ObjectMeta {
            size,
            sha256: Some(actual_sha256),
            content_type: None,
            etag: Some(actual_sha256.to_hex()),
        },
    })
}

fn get_range_blocking(
    root: &Path,
    key: &ObjectKey,
    range: ByteRange,
    cancel: &CancellationToken,
) -> Result<RangeRead, StorageError> {
    check_cancel(cancel)?;
    let (target, _) = resolve_existing_file(root, key)?;

    let mut file = File::open(&target).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            StorageError::NotFound
        } else {
            StorageError::Io(format!("open object: {}", e.kind()))
        }
    })?;
    let opened_meta = file
        .metadata()
        .map_err(|e| StorageError::Io(format!("fstat object: {}", e.kind())))?;
    if !opened_meta.is_file() {
        return Err(StorageError::PathSecurity(
            "opened object is not a regular file",
        ));
    }

    let total_len = opened_meta.len();
    if total_len == 0 || range.start() >= total_len || range.end_inclusive() >= total_len {
        return Err(StorageError::RangeOutOfBounds {
            start: range.start(),
            end_inclusive: range.end_inclusive(),
            object_len: Some(total_len),
        });
    }

    let expected_len = usize::try_from(range.len())
        .map_err(|_| StorageError::Io("range length exceeds platform usize".into()))?;
    file.seek(SeekFrom::Start(range.start()))
        .map_err(|e| StorageError::Io(format!("seek object: {}", e.kind())))?;

    let mut buf = Vec::with_capacity(expected_len);
    let mut remaining = expected_len;
    let mut chunk = [0_u8; IO_CHUNK_BYTES];

    while remaining > 0 {
        check_cancel(cancel)?;
        let to_read = remaining.min(chunk.len());
        let n = file
            .read(&mut chunk[..to_read])
            .map_err(|e| StorageError::Io(format!("read range: {}", e.kind())))?;
        if n == 0 {
            return Err(StorageError::RangeOutOfBounds {
                start: range.start(),
                end_inclusive: range.end_inclusive(),
                object_len: Some(
                    range
                        .start()
                        .saturating_add(u64::try_from(buf.len()).unwrap_or(0)),
                ),
            });
        }
        buf.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }

    Ok(RangeRead {
        bytes: Bytes::from(buf),
        range,
        total_len,
    })
}

fn head_blocking(
    root: &Path,
    key: &ObjectKey,
    cancel: &CancellationToken,
) -> Result<ObjectMeta, StorageError> {
    check_cancel(cancel)?;
    let (_, meta) = resolve_existing_file(root, key)?;
    Ok(ObjectMeta {
        size: meta.len(),
        sha256: None,
        content_type: None,
        etag: None,
    })
}

fn delete_blocking(
    root: &Path,
    key: &ObjectKey,
    cancel: &CancellationToken,
) -> Result<(), StorageError> {
    check_cancel(cancel)?;
    match resolve_existing_file(root, key) {
        Ok((target, _)) => match fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StorageError::Io(format!("delete object: {}", e.kind()))),
        },
        Err(StorageError::NotFound) => Ok(()),
        Err(err) => Err(err),
    }
}

fn check_readiness_blocking(
    root: &Path,
    now_secs: i64,
    cancel: &CancellationToken,
) -> Result<(), StorageError> {
    check_cancel(cancel)?;
    verify_root_intact(root)?;
    let (mut file, temp_guard) = create_unique_temp_file(root, now_secs)?;
    file.write_all(b"ok")
        .map_err(|e| StorageError::Io(format!("write readiness probe: {}", e.kind())))?;
    drop(file);
    drop(temp_guard);
    Ok(())
}

fn parse_temp_file_timestamp(file_name: &str) -> Option<i64> {
    let rest = file_name
        .strip_prefix(TEMP_FILE_PREFIX)?
        .strip_suffix(TEMP_FILE_SUFFIX)?;
    let ts_str = rest.split('-').next()?;
    ts_str.parse::<i64>().ok()
}

fn cleanup_stale_temp_files_blocking(
    root: &Path,
    now_secs: i64,
    max_age: Duration,
    cancel: &CancellationToken,
) -> Result<CleanupReport, StorageError> {
    verify_root_intact(root)?;
    let max_age_secs = i64::try_from(max_age.as_secs()).unwrap_or(i64::MAX);
    let mut stack = vec![root.to_path_buf()];
    let mut report = CleanupReport::default();

    while let Some(dir) = stack.pop() {
        check_cancel(cancel)?;
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(StorageError::Io(format!("read dir: {}", e.kind()))),
        };
        for entry_res in entries {
            check_cancel(cancel)?;
            let entry =
                entry_res.map_err(|e| StorageError::Io(format!("dir entry: {}", e.kind())))?;
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(StorageError::Io(format!("stat entry: {}", e.kind()))),
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !(name.starts_with(TEMP_FILE_PREFIX) && name.ends_with(TEMP_FILE_SUFFIX)) {
                continue;
            }

            let created_secs = parse_temp_file_timestamp(name).or_else(|| {
                meta.modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .and_then(|d| i64::try_from(d.as_secs()).ok())
            });

            let is_stale =
                created_secs.is_some_and(|ts| now_secs.saturating_sub(ts) >= max_age_secs);
            if is_stale {
                match fs::remove_file(&path) {
                    Ok(()) => report.removed_files += 1,
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(StorageError::Io(format!("remove stale temp: {}", e.kind())));
                    }
                }
            } else {
                report.skipped_fresh_files += 1;
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier as StdBarrier;
    use std::sync::atomic::AtomicUsize;

    use svrkit_runtime::lifecycle::Lifecycle;
    use svrkit_runtime::readiness::{ProbeSpec, ReadinessRegistry};

    use crate::pure::RangeError;
    use crate::storage::{
        get_content_addressed, put_content_addressed, register_storage_readiness,
    };

    use super::*;

    static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "svrkit-object-store-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn local_fs_roundtrip_content_addressed_and_digest_mismatch_rejects_commit() {
        let tmp = TestTempDir::new("roundtrip");
        let storage = LocalFsStorage::new(LocalFsConfig::new(tmp.path())).expect("init local fs");

        let payload = Bytes::from_static(b"hello content-addressed storage");
        let (key, meta) = put_content_addressed(&storage, "blobs", payload.clone(), None)
            .await
            .expect("put content-addressed");
        assert_eq!(meta.size, payload.len() as u64);
        assert_eq!(meta.sha256, Some(Sha256Digest::of_bytes(&payload)));

        let got = get_content_addressed(&storage, &key)
            .await
            .expect("get content-addressed");
        assert_eq!(got.bytes, payload);

        let head = storage.head(&key).await.expect("head");
        assert_eq!(head.size, payload.len() as u64);

        // Digest mismatch on put MUST refuse to create the target file on disk.
        let bad_key = ObjectKey::parse("uploads/should-not-exist.bin").unwrap();
        let wrong_digest = Sha256Digest::of_bytes(b"different data");
        let err = storage
            .put(
                &bad_key,
                Bytes::from_static(b"actual data"),
                PutOptions::new().with_expected_sha256(wrong_digest),
            )
            .await
            .expect_err("digest mismatch must fail");
        assert!(matches!(err, StorageError::DigestMismatch { .. }));
        assert!(matches!(
            storage.head(&bad_key).await,
            Err(StorageError::NotFound)
        ));

        // Corrupt on-disk file MUST be caught by content-addressed SHA-256 read verification!
        let disk_path = storage.root_dir().join(key.as_str());
        fs::write(&disk_path, b"corrupted bytes on disk!").expect("corrupt file");
        let read_err = get_content_addressed(&storage, &key)
            .await
            .expect_err("corrupted content must fail digest check");
        assert!(matches!(read_err, StorageError::DigestMismatch { .. }));

        // Idempotent delete
        storage.delete(&key).await.expect("delete existing");
        storage
            .delete(&key)
            .await
            .expect("delete missing idempotent");
        assert!(matches!(
            storage.head(&key).await,
            Err(StorageError::NotFound)
        ));
    }

    #[tokio::test]
    async fn local_fs_range_reads_enforce_exact_bounds_and_limits() {
        let tmp = TestTempDir::new("range");
        let storage = LocalFsStorage::new(
            LocalFsConfig::new(tmp.path())
                .with_max_object_bytes(1024)
                .with_max_range_bytes(5),
        )
        .expect("init");

        let key = ObjectKey::parse("data/sample.txt").unwrap();
        storage
            .put(&key, Bytes::from_static(b"0123456789"), PutOptions::new())
            .await
            .expect("put");

        let r = storage
            .get_range(&key, ByteRange::new(2, 6).unwrap())
            .await
            .expect("valid range");
        assert_eq!(r.bytes, Bytes::from_static(b"23456"));
        assert_eq!(r.total_len, 10);

        // Exceeds max_range_bytes (6 > 5)
        let too_big = storage
            .get_range(&key, ByteRange::new(0, 5).unwrap())
            .await
            .expect_err("range exceeds max_range_bytes");
        assert!(matches!(
            too_big,
            StorageError::InvalidRange(RangeError::ExceedsMaxBytes { .. })
        ));

        // Out of bounds: end >= len
        let oob_end = storage
            .get_range(&key, ByteRange::new(8, 10).unwrap())
            .await
            .expect_err("end out of bounds");
        assert!(matches!(
            oob_end,
            StorageError::RangeOutOfBounds {
                start: 8,
                end_inclusive: 10,
                object_len: Some(10)
            }
        ));

        // Out of bounds: start >= len
        let oob_start = storage
            .get_range(&key, ByteRange::new(10, 12).unwrap())
            .await
            .expect_err("start out of bounds");
        assert!(matches!(
            oob_start,
            StorageError::RangeOutOfBounds {
                start: 10,
                end_inclusive: 12,
                object_len: Some(10)
            }
        ));

        // Empty object range is out of bounds
        let empty_key = ObjectKey::parse("data/empty.bin").unwrap();
        storage
            .put(&empty_key, Bytes::new(), PutOptions::new())
            .await
            .expect("put empty");
        let oob_empty = storage
            .get_range(&empty_key, ByteRange::new(0, 0).unwrap())
            .await
            .expect_err("empty file range oob");
        assert!(matches!(
            oob_empty,
            StorageError::RangeOutOfBounds {
                object_len: Some(0),
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_fs_rejects_user_controllable_symlinks_in_dir_and_leaf() {
        use std::os::unix::fs::symlink;

        let tmp = TestTempDir::new("symlink");
        let outside = TestTempDir::new("outside");
        let secret_file = outside.path().join("secret.txt");
        fs::write(&secret_file, b"TOP_SECRET").expect("write outside secret");

        let storage = LocalFsStorage::new(LocalFsConfig::new(tmp.path())).expect("init");

        // 1. Symlink as target file
        let leaf_link = storage.root_dir().join("escaped.txt");
        symlink(&secret_file, &leaf_link).expect("symlink leaf");
        let leaf_key = ObjectKey::parse("escaped.txt").unwrap();
        assert!(matches!(
            storage.get(&leaf_key, None).await,
            Err(StorageError::PathSecurity(_))
        ));
        assert!(matches!(
            storage
                .put(
                    &leaf_key,
                    Bytes::from_static(b"overwrite"),
                    PutOptions::new()
                )
                .await,
            Err(StorageError::PathSecurity(_))
        ));
        assert!(matches!(
            storage.delete(&leaf_key).await,
            Err(StorageError::PathSecurity(_))
        ));
        assert_eq!(fs::read(&secret_file).unwrap(), b"TOP_SECRET");

        // 2. Symlink as intermediate directory
        let dir_link = storage.root_dir().join("escape_dir");
        symlink(outside.path(), &dir_link).expect("symlink dir");
        let nested_key = ObjectKey::parse("escape_dir/secret.txt").unwrap();
        assert!(matches!(
            storage.get(&nested_key, None).await,
            Err(StorageError::PathSecurity(_))
        ));
        assert!(matches!(
            storage
                .put(&nested_key, Bytes::from_static(b"pwn"), PutOptions::new())
                .await,
            Err(StorageError::PathSecurity(_))
        ));

        // 3. Symlink as root directory rejected at construction
        let root_link_parent = TestTempDir::new("root-link");
        let root_link = root_link_parent.path().join("link-root");
        symlink(outside.path(), &root_link).expect("symlink root");
        assert!(matches!(
            LocalFsStorage::new(LocalFsConfig::new(&root_link)),
            Err(StorageError::PathSecurity(_))
        ));
    }

    #[tokio::test]
    async fn local_fs_cleans_up_stale_temp_files_while_preserving_fresh_ones() {
        let tmp = TestTempDir::new("cleanup");
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let storage = LocalFsStorage::new(LocalFsConfig::new(tmp.path()).with_clock(clock.clone()))
            .expect("init");

        let sub = storage.root_dir().join("nested");
        fs::create_dir_all(&sub).expect("mkdir");
        let stale_temp = sub.join(".svrkit-tmp-1699999000-1-0000000000000001.tmp");
        let fresh_temp = sub.join(".svrkit-tmp-1699999950-1-0000000000000002.tmp");
        let real_obj = sub.join("real.bin");
        fs::write(&stale_temp, b"old").unwrap();
        fs::write(&fresh_temp, b"new").unwrap();
        fs::write(&real_obj, b"keep").unwrap();

        let report = storage
            .cleanup_stale_temp_files(Duration::from_secs(300))
            .await
            .expect("cleanup");
        assert_eq!(
            report,
            CleanupReport {
                removed_files: 1,
                skipped_fresh_files: 1,
            }
        );
        assert!(!stale_temp.exists());
        assert!(fresh_temp.exists());
        assert!(real_obj.exists());

        // Advance clock so previously fresh temp file expires too.
        clock.advance_duration(Duration::from_secs(300));
        let report2 = storage
            .cleanup_stale_temp_files(Duration::from_secs(300))
            .await
            .expect("cleanup 2");
        assert_eq!(report2.removed_files, 1);
        assert!(!fresh_temp.exists());
        assert!(real_obj.exists());
    }

    #[tokio::test]
    async fn local_fs_cancellation_retains_write_permit_until_blocking_task_exits_and_cleans_temp()
    {
        let tmp = TestTempDir::new("cancel-permit");
        let enter_barrier = Arc::new(StdBarrier::new(2));
        let release_barrier = Arc::new(StdBarrier::new(2));

        let b_enter = Arc::clone(&enter_barrier);
        let b_release = Arc::clone(&release_barrier);
        let mut storage = LocalFsStorage::new(
            LocalFsConfig::new(tmp.path()).with_concurrency(StorageConcurrency::new(2, 1)),
        )
        .expect("init");
        storage.test_write_hook = Some(Arc::new(move || {
            b_enter.wait();
            b_release.wait();
        }));

        let key = ObjectKey::parse("in-flight/cancelled.bin").unwrap();
        let storage_for_task = storage.clone();
        let task = tokio::spawn(async move {
            storage_for_task
                .put(&key, Bytes::from_static(b"payload"), PutOptions::new())
                .await
        });

        // Wait until the blocking thread is actively inside put_blocking (after creating temp file).
        tokio::task::spawn_blocking(move || enter_barrier.wait())
            .await
            .expect("join enter barrier");

        // Abort (drop) the awaiting future while the OS blocking thread is still running!
        task.abort();
        let _ = task.await;

        // Permit MUST NOT be returned prematurely while blocking thread is still active!
        assert_eq!(storage.available_write_permits(), 0);

        // Release the blocking thread; it should observe cancellation, delete its temp file,
        // and only then release the semaphore permit.
        tokio::task::spawn_blocking(move || release_barrier.wait())
            .await
            .expect("join release barrier");

        // Wait until the blocking thread drops the permit.
        while storage.available_write_permits() == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(storage.available_write_permits(), 1);

        // Neither the final target nor any leftover temp file should exist!
        let dir = storage.root_dir().join("in-flight");
        let remaining: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .collect::<Result<Vec<_>, _>>()
            .expect("entries");
        assert!(
            remaining.is_empty(),
            "cancelled write must leave no target or temp files, found: {remaining:?}"
        );
    }

    #[tokio::test]
    async fn local_fs_readiness_probe_integrates_with_runtime_readiness_registry() {
        let tmp = TestTempDir::new("readiness");
        let storage: Arc<dyn ObjectStorage> =
            Arc::new(LocalFsStorage::new(LocalFsConfig::new(tmp.path())).expect("init"));

        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock,
            Duration::from_secs(5),
            Duration::from_secs(15),
        );
        register_storage_readiness(
            &registry,
            ProbeSpec::critical("local-storage", Duration::from_secs(2)),
            Arc::clone(&storage),
        )
        .expect("register probe");

        let report = registry.refresh_all().await;
        assert!(report.public.ready);
    }

    #[tokio::test]
    async fn local_fs_concurrent_atomic_puts_and_oversize_get_limits() {
        let tmp = TestTempDir::new("concurrent");
        let storage = Arc::new(
            LocalFsStorage::new(
                LocalFsConfig::new(tmp.path())
                    .with_max_object_bytes(32)
                    .with_concurrency(StorageConcurrency::new(4, 4)),
            )
            .expect("init"),
        );

        let key = ObjectKey::parse("shared/atomic.bin").unwrap();
        let payloads: Vec<Bytes> = (0..8_u8).map(|i| Bytes::from(vec![b'a' + i; 16])).collect();

        let mut handles = Vec::new();
        for payload in payloads.clone() {
            let s = Arc::clone(&storage);
            let k = key.clone();
            handles.push(tokio::spawn(async move {
                s.put(&k, payload, PutOptions::new()).await
            }));
        }
        for h in handles {
            h.await.expect("join").expect("concurrent put ok");
        }

        // Final file must equal one complete payload (never torn) and zero temp files remain.
        let final_obj = storage.get(&key, None).await.expect("get final");
        assert!(payloads.contains(&final_obj.bytes));
        let dir = storage.root_dir().join("shared");
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["atomic.bin"]);

        // Oversize put & oversize on-disk get rejected cleanly
        assert!(matches!(
            storage
                .put(&key, Bytes::from(vec![0_u8; 33]), PutOptions::new())
                .await,
            Err(StorageError::ObjectTooLarge { max_bytes: 32 })
        ));
        fs::write(storage.root_dir().join(key.as_str()), vec![1_u8; 64]).unwrap();
        assert!(matches!(
            storage.get(&key, None).await,
            Err(StorageError::ObjectTooLarge { max_bytes: 32 })
        ));
    }
}
