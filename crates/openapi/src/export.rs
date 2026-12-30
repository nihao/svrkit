//! Thin filesystem shell for OpenAPI canonical snapshot drift verification and atomic export.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use thiserror::Error;

use crate::json_pointer::{evaluate_openapi_snapshot_drift, first_differing_line};
use svrkit_core::to_canonical_json_pretty;

/// Mode for [`verify_or_export_openapi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenApiExportMode {
    /// Fail if the snapshot file does not exist or differs from the canonical JSON output.
    Verify,
    /// Atomically write the canonical JSON snapshot to disk when missing or changed.
    Export,
}

/// Outcome returned when [`verify_or_export_openapi`] succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenApiSnapshotOutcome {
    /// Snapshot on disk already matched the canonical OpenAPI JSON byte-for-byte.
    UpToDate,
    /// Snapshot was written or updated on disk (only returned in [`OpenApiExportMode::Export`]).
    Written,
}

/// Errors produced while verifying or exporting a canonical OpenAPI snapshot file.
#[derive(Debug, Error)]
pub enum OpenApiExportError {
    /// Failed to serialize the document to canonical JSON.
    #[error("failed to serialize canonical OpenAPI JSON: {0}")]
    Serialize(#[from] serde_json::Error),
    /// Snapshot file does not exist during [`OpenApiExportMode::Verify`].
    #[error("OpenAPI snapshot file does not exist: `{}`", path.display())]
    MissingSnapshot { path: PathBuf },
    /// Snapshot file content drifted from canonical OpenAPI JSON during [`OpenApiExportMode::Verify`].
    #[error(
        "OpenAPI snapshot drift detected at `{}` (expected {expected_bytes} bytes, found {actual_bytes} bytes{})",
        path.display(),
        first_diff_line.map_or_else(String::new, |line| format!(", first differing line {line}"))
    )]
    SnapshotDrift {
        path: PathBuf,
        expected_bytes: usize,
        actual_bytes: usize,
        first_diff_line: Option<usize>,
    },
    /// Underlying filesystem error.
    #[error("filesystem error for `{}`: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Verifies or exports `doc` as deterministic pretty-printed canonical JSON (with trailing `\n`).
///
/// - In [`OpenApiExportMode::Verify`] mode, reads `path` and fails with
///   [`OpenApiExportError::MissingSnapshot`] or [`OpenApiExportError::SnapshotDrift`] if the file
///   is absent or differs from the canonical serialization.
/// - In [`OpenApiExportMode::Export`] mode, creates parent directories if needed and writes the
///   canonical snapshot atomically via a unique sibling temporary file + `sync_all` + `rename`
///   only when absent or changed.
pub fn verify_or_export_openapi(
    doc: &Value,
    path: impl AsRef<Path>,
    mode: OpenApiExportMode,
) -> Result<OpenApiSnapshotOutcome, OpenApiExportError> {
    let target = path.as_ref();
    let mut expected = to_canonical_json_pretty(doc)?;
    expected.push('\n');

    let existing = match fs::read_to_string(target) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(OpenApiExportError::Io {
                path: target.to_path_buf(),
                source,
            });
        }
    };

    match mode {
        OpenApiExportMode::Verify => match existing {
            None => Err(OpenApiExportError::MissingSnapshot {
                path: target.to_path_buf(),
            }),
            Some(actual) if !evaluate_openapi_snapshot_drift(&expected, Some(&actual)) => {
                Ok(OpenApiSnapshotOutcome::UpToDate)
            }
            Some(actual) => Err(OpenApiExportError::SnapshotDrift {
                path: target.to_path_buf(),
                expected_bytes: expected.len(),
                actual_bytes: actual.len(),
                first_diff_line: first_differing_line(&expected, &actual),
            }),
        },
        OpenApiExportMode::Export => {
            if !evaluate_openapi_snapshot_drift(&expected, existing.as_deref()) {
                return Ok(OpenApiSnapshotOutcome::UpToDate);
            }
            if let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|source| OpenApiExportError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            atomic_write_file(target, expected.as_bytes())?;
            Ok(OpenApiSnapshotOutcome::Written)
        }
    }
}

/// RAII guard that removes a sibling temporary file unless disarmed after a successful rename.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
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

fn resolve_parent_dir(target: &Path) -> &Path {
    match target.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), OpenApiExportError> {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = resolve_parent_dir(target);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("openapi.json");
    let pid = std::process::id();

    let (temp_path, mut file) = loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp-{pid}-{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (candidate, f),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(OpenApiExportError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    };

    let mut guard = TempFileGuard::new(temp_path.clone());

    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| OpenApiExportError::Io {
            path: temp_path.clone(),
            source,
        })?;
    drop(file);

    fs::rename(&temp_path, target).map_err(|source| OpenApiExportError::Io {
        path: target.to_path_buf(),
        source,
    })?;
    guard.disarm();

    // Best-effort parent directory fsync so the atomic rename is durable on POSIX filesystems.
    let _ = fs::File::open(parent).and_then(|dir| dir.sync_all());

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct CurrentDirGuard {
        original: PathBuf,
        cleanup_dir: PathBuf,
    }

    impl Drop for CurrentDirGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.original);
            let _ = fs::remove_dir_all(&self.cleanup_dir);
        }
    }

    #[test]
    fn resolve_parent_dir_handles_relative_single_filename() {
        assert_eq!(
            resolve_parent_dir(Path::new("openapi.json")),
            Path::new(".")
        );
        assert_eq!(
            resolve_parent_dir(Path::new("./openapi.json")),
            Path::new(".")
        );
        assert_eq!(
            resolve_parent_dir(Path::new("nested/openapi.json")),
            Path::new("nested")
        );
        assert_eq!(
            resolve_parent_dir(Path::new("/tmp/openapi.json")),
            Path::new("/tmp")
        );
    }

    #[test]
    fn atomic_export_works_for_relative_single_filename() {
        let Ok(original) = std::env::current_dir() else {
            return;
        };
        let work_dir =
            std::env::temp_dir().join(format!("svrkit-openapi-rel-single-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work_dir);
        assert!(fs::create_dir_all(&work_dir).is_ok());
        let _guard = CurrentDirGuard {
            original,
            cleanup_dir: work_dir.clone(),
        };
        assert!(std::env::set_current_dir(&work_dir).is_ok());

        let doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Rel", "version": "1.0.0" },
            "paths": {}
        });
        let rel = Path::new("openapi.json");
        assert_eq!(
            verify_or_export_openapi(&doc, rel, OpenApiExportMode::Export).ok(),
            Some(OpenApiSnapshotOutcome::Written)
        );
        assert_eq!(
            verify_or_export_openapi(&doc, rel, OpenApiExportMode::Verify).ok(),
            Some(OpenApiSnapshotOutcome::UpToDate)
        );
        let entries: Vec<String> = fs::read_dir(&work_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|f| f.file_name().to_string_lossy().into_owned()))
            .collect();
        assert_eq!(entries, vec!["openapi.json".to_owned()]);
    }
}
