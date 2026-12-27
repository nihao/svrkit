//! Low-level filesystem safety primitives for [`super::LocalFsStorage`]: Unix `O_NOFOLLOW`
//! opening, symlink/root verification, RAII temporary file guard, companion metadata sidecars,
//! atomic commit helpers, and empty parent shard directory cleanup.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use svrkit_core::EpochMs;
use svrkit_core::crypto::{hex_lower, sha256};
use svrkit_core::runtime::cancel::CancellationToken;

use crate::ObjectKey;
use crate::storage::StorageError;

pub(super) const TEMP_FILE_PREFIX: &str = ".svrkit-tmp-";
pub(super) const TEMP_FILE_SUFFIX: &str = ".tmp";
const META_FILE_PREFIX: &str = ".svrkit-meta-";
const META_FILE_SUFFIX: &str = ".json";
const MAX_SIDECAR_BYTES: usize = 4096;
const MAX_TEMP_CREATE_ATTEMPTS: usize = 8;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Serialize, Deserialize)]
struct ObjectMetaSidecar {
    #[serde(skip_serializing_if = "Option::is_none")]
    content_type: Option<String>,
}

/// Platform `O_NOFOLLOW` flag without `unsafe_code` or external `libc` crate.
#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0x10000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "mips",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        all(
            target_os = "linux",
            not(any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "mips",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        )
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_eloop(err: &std::io::Error) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const ELOOP: i32 = 62;
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    const ELOOP: i32 = -1;

    err.raw_os_error() == Some(ELOOP)
}

pub(super) fn open_readonly_nofollow(path: &Path) -> Result<File, StorageError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flag = unix_o_nofollow_flag();
        if flag != 0 {
            opts.custom_flags(flag);
        }
    }
    opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if is_eloop(&e) {
            return StorageError::PathSecurity("symlink detected while opening object file");
        }
        if e.kind() == ErrorKind::NotFound {
            StorageError::NotFound
        } else {
            StorageError::Io(format!("open object: {}", e.kind()))
        }
    })
}

/// RAII guard removing a staging temporary file unless explicitly disarmed after commit.
pub(super) struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(super) fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub(super) fn disarm(&mut self) {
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

pub(super) fn check_cancel(cancel: &CancellationToken) -> Result<(), StorageError> {
    cancel.checkpoint().map_err(|_| StorageError::Cancelled)
}

pub(super) fn modified_epoch_ms(meta: &fs::Metadata) -> Option<EpochMs> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .map(EpochMs::from_millis)
}

pub(super) fn meta_sidecar_path(parent_dir: &Path, leaf: &str) -> PathBuf {
    let hash = hex_lower(&sha256(leaf.as_bytes()));
    parent_dir.join(format!("{META_FILE_PREFIX}{hash}{META_FILE_SUFFIX}"))
}

pub(super) fn read_sidecar_content_type(parent_dir: &Path, leaf: &str) -> Option<String> {
    let path = meta_sidecar_path(parent_dir, leaf);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() > u64::try_from(MAX_SIDECAR_BYTES).unwrap_or(u64::MAX)
    {
        return None;
    }
    let file = open_readonly_nofollow(&path).ok()?;
    let mut buf = Vec::new();
    file.take(u64::try_from(MAX_SIDECAR_BYTES).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .ok()?;
    let sidecar: ObjectMetaSidecar = serde_json::from_slice(&buf).ok()?;
    sidecar.content_type
}

pub(super) fn persist_or_clear_sidecar(
    parent_dir: &Path,
    leaf: &str,
    content_type: Option<&str>,
    now_secs: i64,
) -> Result<(), StorageError> {
    let sidecar_path = meta_sidecar_path(parent_dir, leaf);
    let Some(ct) = content_type else {
        if let Ok(meta) = fs::symlink_metadata(&sidecar_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            let _ = fs::remove_file(&sidecar_path);
        }
        return Ok(());
    };

    if let Ok(meta) = fs::symlink_metadata(&sidecar_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(StorageError::PathSecurity(
            "metadata sidecar path is a symlink or non-regular file",
        ));
    }

    let payload = serde_json::to_vec(&ObjectMetaSidecar {
        content_type: Some(ct.to_owned()),
    })
    .map_err(|_| StorageError::Io("serialize metadata sidecar".into()))?;

    let (mut file, mut guard) = create_unique_temp_file(parent_dir, now_secs)?;
    file.write_all(&payload)
        .map_err(|e| StorageError::Io(format!("write sidecar: {}", e.kind())))?;
    file.sync_all()
        .map_err(|e| StorageError::Io(format!("sync sidecar: {}", e.kind())))?;
    drop(file);

    let temp_path = guard
        .path()
        .ok_or_else(|| StorageError::Io("missing sidecar temp path".into()))?
        .to_path_buf();
    fs::rename(&temp_path, &sidecar_path)
        .map_err(|e| StorageError::Io(format!("rename sidecar: {}", e.kind())))?;
    guard.disarm();
    Ok(())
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
pub(super) fn resolve_parent_dir(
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

pub(super) fn resolve_existing_file(
    root: &Path,
    key: &ObjectKey,
) -> Result<(PathBuf, PathBuf, String, fs::Metadata), StorageError> {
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
    Ok((canon_target, parent_dir, leaf.to_owned(), meta))
}

pub(super) fn create_unique_temp_file(
    dir: &Path,
    now_secs: i64,
) -> Result<(File, TempFileGuard), StorageError> {
    let pid = std::process::id();
    let safe_secs = u64::try_from(now_secs.max(0)).unwrap_or(0);
    for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("{TEMP_FILE_PREFIX}{safe_secs}-{pid}-{seq:016x}{TEMP_FILE_SUFFIX}");
        let path = dir.join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let flag = unix_o_nofollow_flag();
            if flag != 0 {
                opts.custom_flags(flag);
            }
        }
        match opts.open(&path) {
            Ok(file) => return Ok((file, TempFileGuard::new(path))),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(StorageError::Io(format!("create temp file: {}", e.kind()))),
        }
    }
    Err(StorageError::Io(
        "failed to allocate unique temporary file".into(),
    ))
}

pub(super) fn prepare_target_for_put(
    root: &Path,
    key: &ObjectKey,
) -> Result<(PathBuf, PathBuf, String), StorageError> {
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

    Ok((parent_dir, target, leaf.to_owned()))
}

pub(super) fn commit_temp_file(
    parent_dir: &Path,
    target: &Path,
    leaf: &str,
    temp_guard: &mut TempFileGuard,
    content_type: Option<&str>,
    now_secs: i64,
    cancel: &CancellationToken,
) -> Result<(), StorageError> {
    check_cancel(cancel)?;
    if let Ok(meta) = fs::symlink_metadata(target)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(StorageError::PathSecurity(
            "target path changed to symlink or non-file before atomic rename",
        ));
    }

    persist_or_clear_sidecar(parent_dir, leaf, content_type, now_secs)?;

    let temp_path = temp_guard
        .path()
        .ok_or_else(|| StorageError::Io("missing temp path before rename".into()))?
        .to_path_buf();
    fs::rename(&temp_path, target)
        .map_err(|e| StorageError::Io(format!("atomic rename: {}", e.kind())))?;
    temp_guard.disarm();

    if let Ok(dir_file) = File::open(parent_dir) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

pub(super) fn prune_empty_parent_dirs(root: &Path, start_dir: &Path) {
    let mut cur = start_dir;
    while cur != root && cur.starts_with(root) {
        match fs::remove_dir(cur) {
            Ok(()) => {
                let Some(parent) = cur.parent() else {
                    break;
                };
                cur = parent;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let Some(parent) = cur.parent() else {
                    break;
                };
                cur = parent;
            }
            // Directory not empty or concurrently modified: stop cleanly.
            Err(_) => break,
        }
    }
}
