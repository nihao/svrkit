//! Error types and result aggregation for `svrkit-arch-gate`.

use std::fmt;
use std::io;
use std::path::PathBuf;

/// Failure returned by an architecture or source-hygiene gate.
#[derive(Debug)]
pub enum GateError {
    /// Filesystem I/O failure while reading workspace files or directories.
    Io {
        /// Path associated with the failed I/O operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        source: io::Error,
    },
    /// Failure spawning or running a `cargo` subcommand.
    Cargo {
        /// Redacted command invocation description.
        command: String,
        /// Captured diagnostic details.
        details: String,
    },
    /// Failure parsing Cargo metadata, manifests, or Rust AST syntax.
    Parse {
        /// Logical target or relative file path being parsed.
        target: String,
        /// Underlying parser error message.
        details: String,
    },
    /// One or more architecture or source-hygiene rule violations.
    Violations(Vec<String>),
}

impl GateError {
    /// Construct an I/O error attached to `path`.
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Construct a parsing error attached to `target`.
    #[must_use]
    pub fn parse(target: impl Into<String>, details: impl fmt::Display) -> Self {
        Self::Parse {
            target: target.into(),
            details: details.to_string(),
        }
    }

    /// Return the slice of collected rule violations, or an empty slice for non-violation errors.
    #[must_use]
    pub fn violations(&self) -> &[String] {
        match self {
            Self::Violations(items) => items.as_slice(),
            Self::Io { .. } | Self::Cargo { .. } | Self::Parse { .. } => &[],
        }
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "I/O error at {}: {source}", path.display()),
            Self::Cargo { command, details } => {
                if details.is_empty() {
                    write!(f, "`{command}` failed")
                } else {
                    write!(f, "`{command}` failed: {details}")
                }
            }
            Self::Parse { target, details } => write!(f, "parse {target}: {details}"),
            Self::Violations(items) => {
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        writeln!(f)?;
                    }
                    f.write_str(item)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for GateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Cargo { .. } | Self::Parse { .. } | Self::Violations(_) => None,
        }
    }
}

/// Convert a list of violations into `Ok(())` when empty or `Err(GateError::Violations(_))`.
pub fn finish_violations(errors: Vec<String>) -> Result<(), GateError> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(GateError::Violations(errors))
    }
}
