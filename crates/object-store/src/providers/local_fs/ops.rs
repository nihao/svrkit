//! Blocking filesystem operations underlying [`super::LocalFsStorage`], including single-pass
//! incremental SHA-256 atomic writes, bounded streaming reads/writes, lexicographic
//! directory-pruning cursor pagination, read-only readiness checks, and stale temp cleanup.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use sha2::{Digest as _, Sha256};
use svrkit_core::crypto::sha256;
use svrkit_core::runtime::cancel::CancellationToken;
use tokio::sync::{mpsc, oneshot};

use crate::storage::{ObjectData, ObjectMeta, RangeRead, STREAM_CHUNK_BYTES, StorageError};
use crate::{
    ByteRange, ListObjectsOptions, ListObjectsPage, ListedObject, ObjectKey, Sha256Digest,
};

use super::CleanupReport;
use super::fs_util::{
    TEMP_FILE_PREFIX, TEMP_FILE_SUFFIX, check_cancel, commit_temp_file, create_unique_temp_file,
    meta_sidecar_path, modified_epoch_ms, open_readonly_nofollow, prepare_target_for_put,
    prune_empty_parent_dirs, read_sidecar_content_type, resolve_existing_file, resolve_parent_dir,
    verify_root_intact,
};

const IO_CHUNK_BYTES: usize = STREAM_CHUNK_BYTES;

#[cfg(test)]
pub(super) type BlockingHook = std::sync::Arc<dyn Fn() + Send + Sync>;

/// Commands sent from async `put_stream` producer to the blocking writer task.
pub(super) enum PutStreamCmd {
    Chunk(Bytes),
    Finish,
}

pub(super) struct PutBlockingInput<'a> {
    pub root: &'a Path,
    pub key: &'a ObjectKey,
    pub data: &'a [u8],
    pub expected_sha256: Option<Sha256Digest>,
    pub precomputed_sha256: Option<Sha256Digest>,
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
        precomputed_sha256,
        content_type,
        now_secs,
        cancel,
        #[cfg(test)]
        write_hook,
    } = input;
    check_cancel(cancel)?;

    let (parent_dir, target, leaf) = prepare_target_for_put(root, key)?;
    let (mut file, mut temp_guard) = create_unique_temp_file(&parent_dir, now_secs)?;

    #[cfg(test)]
    if let Some(hook) = write_hook {
        hook();
    }

    // Reuse trusted internal precomputed digest (from `put_content_addressed`) when present so
    // the payload is never hashed twice; otherwise hash incrementally in a single pass while writing.
    let use_precomputed =
        precomputed_sha256.filter(|pre| expected_sha256.is_none_or(|exp| exp == *pre));
    let mut hasher = use_precomputed.is_none().then(Sha256::new);

    for chunk in data.chunks(IO_CHUNK_BYTES) {
        check_cancel(cancel)?;
        if let Some(h) = hasher.as_mut() {
            h.update(chunk);
        }
        file.write_all(chunk)
            .map_err(|e| StorageError::Io(format!("write temp file: {}", e.kind())))?;
    }

    let actual_sha256 = match use_precomputed {
        Some(pre) => pre,
        None => {
            let digest_bytes: [u8; 32] =
                hasher.map_or_else(|| sha256(data), |h| h.finalize().into());
            Sha256Digest::from_bytes(digest_bytes)
        }
    };

    if let Some(expected) = expected_sha256
        && actual_sha256 != expected
    {
        drop(file);
        return Err(StorageError::DigestMismatch {
            expected,
            actual: actual_sha256,
        });
    }

    check_cancel(cancel)?;
    file.sync_all()
        .map_err(|e| StorageError::Io(format!("sync temp file: {}", e.kind())))?;
    drop(file);

    commit_temp_file(
        &parent_dir,
        &target,
        &leaf,
        &mut temp_guard,
        content_type.as_deref(),
        now_secs,
        cancel,
    )?;

    Ok(ObjectMeta {
        size: u64::try_from(data.len()).unwrap_or(u64::MAX),
        sha256: Some(actual_sha256),
        content_type,
        etag: Some(actual_sha256.to_hex()),
    })
}

pub(super) struct PutStreamBlockingInput<'a> {
    pub root: &'a Path,
    pub key: &'a ObjectKey,
    pub rx: mpsc::Receiver<PutStreamCmd>,
    pub max_bytes: usize,
    pub expected_sha256: Option<Sha256Digest>,
    pub content_type: Option<String>,
    pub now_secs: i64,
    pub cancel: &'a CancellationToken,
}

pub(super) fn put_stream_blocking(
    input: PutStreamBlockingInput<'_>,
) -> Result<ObjectMeta, StorageError> {
    let PutStreamBlockingInput {
        root,
        key,
        mut rx,
        max_bytes,
        expected_sha256,
        content_type,
        now_secs,
        cancel,
    } = input;
    check_cancel(cancel)?;

    let (parent_dir, target, leaf) = prepare_target_for_put(root, key)?;
    let (mut file, mut temp_guard) = create_unique_temp_file(&parent_dir, now_secs)?;

    let mut hasher = Sha256::new();
    let mut total_bytes: usize = 0;
    let mut saw_finish = false;

    while let Some(cmd) = rx.blocking_recv() {
        check_cancel(cancel)?;
        match cmd {
            PutStreamCmd::Chunk(chunk) => {
                if chunk.is_empty() {
                    continue;
                }
                let next_total = total_bytes.checked_add(chunk.len());
                if next_total.is_none_or(|t| t > max_bytes) {
                    return Err(StorageError::ObjectTooLarge { max_bytes });
                }
                total_bytes = next_total.unwrap_or(max_bytes);
                hasher.update(&chunk);
                file.write_all(&chunk)
                    .map_err(|e| StorageError::Io(format!("write temp file: {}", e.kind())))?;
            }
            PutStreamCmd::Finish => {
                saw_finish = true;
                break;
            }
        }
    }

    if !saw_finish {
        return Err(StorageError::Cancelled);
    }

    let digest_bytes: [u8; 32] = hasher.finalize().into();
    let actual_sha256 = Sha256Digest::from_bytes(digest_bytes);
    if let Some(expected) = expected_sha256
        && actual_sha256 != expected
    {
        drop(file);
        return Err(StorageError::DigestMismatch {
            expected,
            actual: actual_sha256,
        });
    }

    check_cancel(cancel)?;
    file.sync_all()
        .map_err(|e| StorageError::Io(format!("sync temp file: {}", e.kind())))?;
    drop(file);

    commit_temp_file(
        &parent_dir,
        &target,
        &leaf,
        &mut temp_guard,
        content_type.as_deref(),
        now_secs,
        cancel,
    )?;

    Ok(ObjectMeta {
        size: u64::try_from(total_bytes).unwrap_or(u64::MAX),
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
    let (target, parent_dir, leaf, meta) = resolve_existing_file(root, key)?;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(StorageError::ObjectTooLarge { max_bytes });
    }

    let mut file = open_readonly_nofollow(&target)?;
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
    let mut hasher = Sha256::new();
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
            hasher.update(read_bytes);
            buf.extend_from_slice(read_bytes);
        }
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

    let content_type = read_sidecar_content_type(&parent_dir, &leaf);
    let size = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    Ok(ObjectData {
        bytes: Bytes::from(buf),
        meta: ObjectMeta {
            size,
            sha256: Some(actual_sha256),
            content_type,
            etag: Some(actual_sha256.to_hex()),
        },
    })
}

pub(super) fn get_stream_blocking(
    root: &Path,
    key: &ObjectKey,
    max_bytes: usize,
    meta_tx: oneshot::Sender<Result<ObjectMeta, StorageError>>,
    chunk_tx: mpsc::Sender<Result<Bytes, StorageError>>,
    cancel: &CancellationToken,
) {
    let open_res = (|| -> Result<(File, ObjectMeta), StorageError> {
        check_cancel(cancel)?;
        let (target, parent_dir, leaf, meta) = resolve_existing_file(root, key)?;
        let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        if meta.len() > max_u64 {
            return Err(StorageError::ObjectTooLarge { max_bytes });
        }

        let file = open_readonly_nofollow(&target)?;
        let opened_meta = file
            .metadata()
            .map_err(|e| StorageError::Io(format!("fstat object: {}", e.kind())))?;
        if !opened_meta.is_file() {
            return Err(StorageError::PathSecurity(
                "opened object is not a regular file",
            ));
        }
        if opened_meta.len() > max_u64 {
            return Err(StorageError::ObjectTooLarge { max_bytes });
        }

        let content_type = read_sidecar_content_type(&parent_dir, &leaf);
        Ok((
            file,
            ObjectMeta {
                size: opened_meta.len(),
                sha256: None,
                content_type,
                etag: None,
            },
        ))
    })();

    let (mut file, obj_meta) = match open_res {
        Ok(pair) => pair,
        Err(err) => {
            let _ = meta_tx.send(Err(err));
            return;
        }
    };

    if meta_tx.send(Ok(obj_meta)).is_err() {
        return;
    }

    let mut total_read = 0_usize;
    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    loop {
        if check_cancel(cancel).is_err() {
            let _ = chunk_tx.blocking_send(Err(StorageError::Cancelled));
            return;
        }
        match file.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                if total_read.saturating_add(n) > max_bytes {
                    let _ = chunk_tx.blocking_send(Err(StorageError::ObjectTooLarge { max_bytes }));
                    return;
                }
                total_read += n;
                let Some(slice) = chunk.get(..n) else {
                    return;
                };
                if chunk_tx
                    .blocking_send(Ok(Bytes::copy_from_slice(slice)))
                    .is_err()
                {
                    return;
                }
            }
            Err(e) => {
                let _ = chunk_tx.blocking_send(Err(StorageError::Io(format!(
                    "read object stream: {}",
                    e.kind()
                ))));
                return;
            }
        }
    }
}

pub(super) fn get_range_blocking(
    root: &Path,
    key: &ObjectKey,
    range: ByteRange,
    cancel: &CancellationToken,
) -> Result<RangeRead, StorageError> {
    check_cancel(cancel)?;
    let (target, _, _, _) = resolve_existing_file(root, key)?;

    let mut file = open_readonly_nofollow(&target)?;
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
    let (_, parent_dir, leaf, meta) = resolve_existing_file(root, key)?;
    let content_type = read_sidecar_content_type(&parent_dir, &leaf);
    Ok(ObjectMeta {
        size: meta.len(),
        sha256: None,
        content_type,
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
        Ok((target, parent_dir, leaf, _)) => {
            match fs::remove_file(&target) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(StorageError::Io(format!("delete object: {}", e.kind()))),
            }
            let sidecar = meta_sidecar_path(&parent_dir, &leaf);
            if let Ok(meta) = fs::symlink_metadata(&sidecar)
                && !meta.file_type().is_symlink()
                && meta.is_file()
            {
                let _ = fs::remove_file(&sidecar);
            }
            prune_empty_parent_dirs(root, &parent_dir);
            Ok(())
        }
        Err(StorageError::NotFound) => Ok(()),
        Err(err) => Err(err),
    }
}

enum WalkNode {
    Dir {
        path: PathBuf,
        rel_dir: String,
    },
    File {
        rel_path: String,
        meta: fs::Metadata,
    },
}

/// Traverses `root` in sorted lexicographic order without following symlinks, pruning subtrees
/// strictly `<= cursor` or outside `options.prefix()` and stopping immediately once
/// `max_keys + 1` keys have been collected.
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

    let prefix_str = options.prefix().as_str();
    let cursor = options.continuation_token();
    let max_keys = usize::try_from(options.clamped_max_keys()).unwrap_or(usize::MAX);
    let stop_at = max_keys.saturating_add(1);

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

    let mut stack: Vec<WalkNode> = vec![WalkNode::Dir {
        path: start_dir,
        rel_dir: rel_base,
    }];
    let mut items = Vec::with_capacity(stop_at.min(1024));
    let mut skipped_invalid_keys = 0_usize;

    while let Some(node) = stack.pop() {
        check_cancel(cancel)?;
        match node {
            WalkNode::File { rel_path, meta } => {
                if !rel_path.starts_with(prefix_str) {
                    continue;
                }
                if let Some(c) = cursor
                    && rel_path.as_str() <= c
                {
                    continue;
                }
                let Ok(key) = ObjectKey::parse(&rel_path) else {
                    if items.len() < max_keys {
                        skipped_invalid_keys = skipped_invalid_keys.saturating_add(1);
                    }
                    continue;
                };
                items.push(ListedObject {
                    key,
                    size: meta.len(),
                    last_modified: modified_epoch_ms(&meta),
                    etag: None,
                });
                if items.len() >= stop_at {
                    break;
                }
            }
            WalkNode::Dir { path: dir, rel_dir } => {
                let entries = match fs::read_dir(&dir) {
                    Ok(rd) => rd,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(StorageError::Io(format!("read dir: {}", e.kind()))),
                };

                // Sort entries by their full-key lexicographic comparison string:
                // `"<name>/"` for directories, `"<name>"` for files, which guarantees exact
                // global ASCII lexicographic ordering across files and subdirectories.
                let mut children: Vec<(String, WalkNode)> = Vec::new();
                for entry_res in entries {
                    check_cancel(cancel)?;
                    let entry = entry_res
                        .map_err(|e| StorageError::Io(format!("dir entry: {}", e.kind())))?;
                    let entry_path = entry.path();
                    let meta = match fs::symlink_metadata(&entry_path) {
                        Ok(m) => m,
                        Err(e) if e.kind() == ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(StorageError::Io(format!("stat entry: {}", e.kind())));
                        }
                    };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) else {
                        if meta.is_file() && items.len() < max_keys {
                            skipped_invalid_keys = skipped_invalid_keys.saturating_add(1);
                        }
                        continue;
                    };
                    // Skip internal staging temp files, metadata sidecars, and dot-prefixed entries.
                    if name.starts_with('.') {
                        continue;
                    }

                    let rel_path = if rel_dir.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{rel_dir}/{name}")
                    };

                    if meta.is_dir() {
                        let dir_with_slash = format!("{rel_path}/");
                        let matches_prefix = prefix_str.is_empty()
                            || dir_with_slash.starts_with(prefix_str)
                            || prefix_str.starts_with(&dir_with_slash);
                        if !matches_prefix {
                            continue;
                        }
                        if let Some(c) = cursor
                            && dir_with_slash.as_str() < c
                            && !c.starts_with(&dir_with_slash)
                        {
                            continue;
                        }
                        children.push((
                            dir_with_slash,
                            WalkNode::Dir {
                                path: entry_path,
                                rel_dir: rel_path,
                            },
                        ));
                    } else if meta.is_file() {
                        if !rel_path.starts_with(prefix_str) {
                            continue;
                        }
                        if let Some(c) = cursor
                            && rel_path.as_str() <= c
                        {
                            continue;
                        }
                        children.push((rel_path.clone(), WalkNode::File { rel_path, meta }));
                    }
                }

                // Sort descending so LIFO stack pops in exact ascending lexicographic order.
                children.sort_by(|a, b| b.0.cmp(&a.0));
                for (_, child) in children {
                    stack.push(child);
                }
            }
        }
    }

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
        skipped_invalid_keys,
    })
}

/// Read-only readiness check verifying `root` exists, is not a symlink, is a readable directory,
/// and has write permissions — performing zero disk writes during `/health/ready`.
pub(super) fn check_readiness_blocking(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<(), StorageError> {
    check_cancel(cancel)?;
    verify_root_intact(root)?;
    let meta =
        fs::metadata(root).map_err(|e| StorageError::Io(format!("stat root dir: {}", e.kind())))?;
    if !meta.is_dir() {
        return Err(StorageError::PathSecurity(
            "storage root is not a directory",
        ));
    }
    if meta.permissions().readonly() {
        return Err(StorageError::Io(
            "storage root directory is read-only".into(),
        ));
    }
    let _ =
        fs::read_dir(root).map_err(|e| StorageError::Io(format!("read root dir: {}", e.kind())))?;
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
