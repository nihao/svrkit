//! Thin filesystem shell for OpenAPI canonical snapshot drift verification and export.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use thiserror::Error;

use crate::pure::to_canonical_json_pretty;

/// Mode for [`verify_or_export_openapi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenApiExportMode {
    /// Fail if the snapshot file does not exist or differs from the canonical JSON output.
    Verify,
    /// Write the canonical JSON snapshot to disk when missing or changed.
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
///   canonical snapshot only when absent or changed.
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
            Some(actual) if actual == expected => Ok(OpenApiSnapshotOutcome::UpToDate),
            Some(actual) => Err(OpenApiExportError::SnapshotDrift {
                path: target.to_path_buf(),
                expected_bytes: expected.len(),
                actual_bytes: actual.len(),
                first_diff_line: first_differing_line(&expected, &actual),
            }),
        },
        OpenApiExportMode::Export => {
            if existing.as_deref() == Some(expected.as_str()) {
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
            fs::write(target, expected.as_bytes()).map_err(|source| OpenApiExportError::Io {
                path: target.to_path_buf(),
                source,
            })?;
            Ok(OpenApiSnapshotOutcome::Written)
        }
    }
}

fn first_differing_line(expected: &str, actual: &str) -> Option<usize> {
    let mut exp_lines = expected.lines();
    let mut act_lines = actual.lines();
    let mut line_no = 1usize;
    loop {
        match (exp_lines.next(), act_lines.next()) {
            (Some(a), Some(b)) if a == b => {
                line_no += 1;
            }
            (None, None) => return None,
            _ => return Some(line_no),
        }
    }
}
