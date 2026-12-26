//! Blocking filesystem operations underlying [`super::LocalFsStorage`], including symlink/escape
//! defenses, atomic temp-file writes, range reads, lexicographic prefix listing, and stale temp
//! cleanup.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use svrkit_core::EpochMs;
use svrkit_runtime::cancel::CancellationToken;

use crate::pure::{
    ByteRange, ListObjectsOptions, ListObjectsPage, ListedObject, ObjectKey, Sha256Digest,
};
use crate::storage::{ObjectData, ObjectMeta, RangeRead, StorageError};

use super::CleanupReport;

pub(super) const TEMP_FILE_PREFIX: &str = ".svrkit-tmp-";
pub(super) const TEMP_FILE_SUFFIX: &str = ".tmp";
const IO_CHUNK_BYTES: usize = 64 * 1024;
const MAX_TEMP_CREATE_ATTEMPTS: usize = 8;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
pub(super) type BlockingHook = std::sync::Arc<dyn Fn() + Send + Sync>;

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

fn modified_epoch_ms(meta: &fs::Metadata) -> Option<EpochMs> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .map(EpochMs::from_millis)
}

pub(super) fn verify_root_intact(root: &Path) -> Result<(), StorageError> {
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

pub(super) struct PutBlockingInput<'a> {
    pub root: &'a Path,
    pub key: &'a ObjectKey,
    pub data: &'a [u8],
    pub expected_sha256: Option<Sha256Digest>,
    pub content_type: Option<String>,
    pub now_secs: i64,
    pub cancel: &'a CancellationToken,
    #[cfg(test)]
    pub write_hook: Option<&'a BlockingHook>,
}

pub(super) fn put_blocking(input: PutBlockingInput<'_>) -> Result<ObjectMeta, StorageError> {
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
    let actual_sha256 = Sha256Digest::of_bytes(data);
    if let Some(expected) = expected_sha256
        && actual_sha256 != expected
    {
        return Err(StorageError::DigestMismatch {
            expected,
            actual: actual_sha256,
        });
    }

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

pub(super) fn get_blocking(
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
        if let Some(read_bytes) = chunk.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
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

pub(super) fn get_range_blocking(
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
        let Some(read_buf) = chunk.get_mut(..to_read) else {
            break;
        };
        let n = file
            .read(read_buf)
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
        if let Some(read_bytes) = chunk.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
        remaining -= n;
    }

    Ok(RangeRead {
        bytes: Bytes::from(buf),
        range,
        total_len,
    })
}

pub(super) fn head_blocking(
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

pub(super) fn delete_blocking(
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

/// Walks `root` without following symlinks, collecting validated [`ListedObject`]s matching
/// `options.prefix` in lexicographic key order and paginating via `options.continuation_token`.
pub(super) fn list_prefix_blocking(
    root: &Path,
    options: &ListObjectsOptions,
    cancel: &CancellationToken,
) -> Result<ListObjectsPage, StorageError> {
    check_cancel(cancel)?;
    verify_root_intact(root)?;
    options
        .validate_cursor()
        .map_err(StorageError::InvalidCursor)?;

    let prefix_str = options.prefix.as_str();
    let max_keys = usize::try_from(options.clamped_max_keys()).unwrap_or(usize::MAX);

    // Narrow the walk start directory to the longest complete directory prefix so large trees
    // don't scan unrelated top-level namespaces.
    let (start_dir, rel_base): (PathBuf, String) = if prefix_str.is_empty() {
        (root.to_path_buf(), String::new())
    } else if let Some(dir_prefix) = prefix_str.strip_suffix('/') {
        let segs: Vec<&str> = dir_prefix.split('/').collect();
        match resolve_parent_dir(root, &segs, false) {
            Ok(dir) => (dir, dir_prefix.to_owned()),
            Err(StorageError::NotFound) => return Ok(ListObjectsPage::default()),
            Err(err) => return Err(err),
        }
    } else if let Some((parent, _leaf_prefix)) = prefix_str.rsplit_once('/') {
        let segs: Vec<&str> = parent.split('/').collect();
        match resolve_parent_dir(root, &segs, false) {
            Ok(dir) => (dir, parent.to_owned()),
            Err(StorageError::NotFound) => return Ok(ListObjectsPage::default()),
            Err(err) => return Err(err),
        }
    } else {
        (root.to_path_buf(), String::new())
    };

    let mut stack = vec![(start_dir, rel_base)];
    let mut items = Vec::new();

    while let Some((dir, rel_dir)) = stack.pop() {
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
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Skip staging temporary files and dot-prefixed hidden entries.
            if name.starts_with('.') {
                continue;
            }
            let rel_path = if rel_dir.is_empty() {
                name.to_owned()
            } else {
                format!("{rel_dir}/{name}")
            };

            if meta.is_dir() {
                // Prune directories that cannot possibly contain any key matching `prefix_str`.
                let dir_with_slash = format!("{rel_path}/");
                if prefix_str.is_empty()
                    || dir_with_slash.starts_with(prefix_str)
                    || prefix_str.starts_with(&dir_with_slash)
                {
                    stack.push((path, rel_path));
                }
                continue;
            }

            if !meta.is_file() || !rel_path.starts_with(prefix_str) {
                continue;
            }
            if let Some(cursor) = options.continuation_token.as_deref()
                && rel_path.as_str() <= cursor
            {
                continue;
            }
            let Ok(key) = ObjectKey::parse(&rel_path) else {
                continue;
            };
            items.push(ListedObject {
                key,
                size: meta.len(),
                last_modified: modified_epoch_ms(&meta),
                etag: None,
            });
        }
    }

    items.sort_by(|a, b| a.key.as_str().cmp(b.key.as_str()));

    let is_truncated = items.len() > max_keys;
    if is_truncated {
        items.truncate(max_keys);
    }
    let next_continuation_token = if is_truncated {
        items.last().map(|obj| obj.key.as_str().to_owned())
    } else {
        None
    };

    Ok(ListObjectsPage {
        objects: items,
        next_continuation_token,
        is_truncated,
    })
}

pub(super) fn check_readiness_blocking(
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

pub(super) fn cleanup_stale_temp_files_blocking(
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
