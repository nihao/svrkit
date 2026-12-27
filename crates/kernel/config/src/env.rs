//! Process environment variable parsing and `.env` loading helpers.

#[cfg(feature = "dotenv")]
use std::path::{Path, PathBuf};

use crate::env_policy::{self, EnvError};
#[cfg(feature = "toml")]
use crate::template::ConfigTemplateError;

#[cfg(feature = "toml")]
pub(crate) fn os_env_lookup(name: &str) -> Result<Option<String>, ConfigTemplateError> {
    match std::env::var(name) {
        Ok(val) => Ok(Some(val)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ConfigTemplateError::NonUnicodeEnv {
            name: name.to_owned(),
        }),
    }
}

/// Parses an optional environment variable, trimming surrounding whitespace.
///
/// Missing or whitespace-only values return `Ok(None)`.
pub fn parse_optional_env(
    name: &'static str,
    raw: Result<String, std::env::VarError>,
) -> Result<Option<String>, EnvError> {
    match raw {
        Ok(value) => Ok(env_policy::parse_optional_trimmed(Some(value))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(EnvError::InvalidUnicode { name }),
    }
}

/// Parses a required non-blank environment variable.
pub fn parse_required_env(
    name: &'static str,
    raw: Result<String, std::env::VarError>,
) -> Result<String, EnvError> {
    match parse_optional_env(name, raw)? {
        Some(value) => Ok(value),
        None => Err(EnvError::Required { name }),
    }
}

/// Parses an optional unsigned 64-bit integer environment variable with a default.
pub fn parse_optional_u64(
    name: &'static str,
    default: u64,
    raw: Result<String, std::env::VarError>,
) -> Result<u64, EnvError> {
    let val = parse_optional_env(name, raw)?;
    env_policy::parse_u64_option(name, default, val)
}

/// Parses an optional strictly positive `u32` environment variable (`>= 1`).
pub fn parse_positive_u32(
    name: &'static str,
    default: u32,
    raw: Result<String, std::env::VarError>,
) -> Result<u32, EnvError> {
    let val = parse_optional_env(name, raw)?;
    env_policy::parse_positive_u32_option(name, default, val)
}

/// Parses an optional boolean environment variable (`1|true|yes|on` vs `0|false|no|off`).
pub fn parse_bool_env(
    name: &'static str,
    default: bool,
    raw: Result<String, std::env::VarError>,
) -> Result<bool, EnvError> {
    let val = parse_optional_env(name, raw)?;
    env_policy::parse_bool_option(name, default, val)
}

/// Errors returned when loading an optional `.env` file fails due to I/O or syntax errors.
///
/// Never embeds raw `.env` line contents so secrets cannot leak into diagnostics.
#[cfg(feature = "dotenv")]
#[derive(Debug, thiserror::Error)]
pub enum DotenvLoadError {
    #[error("failed to read `.env` file: {source}")]
    Io {
        #[source]
        source: std::io::Error,
    },
    #[error("malformed `.env` syntax near byte offset {index}")]
    MalformedSyntax { index: usize },
    #[error("invalid environment variable in `.env` file")]
    EnvVar,
}

#[cfg(feature = "dotenv")]
fn map_dotenvy_error(err: dotenvy::Error) -> Result<Option<PathBuf>, DotenvLoadError> {
    match err {
        dotenvy::Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        dotenvy::Error::Io(source) => Err(DotenvLoadError::Io { source }),
        dotenvy::Error::LineParse(_, index) => Err(DotenvLoadError::MalformedSyntax { index }),
        dotenvy::Error::EnvVar(_) => Err(DotenvLoadError::EnvVar),
        _ => Err(DotenvLoadError::MalformedSyntax { index: 0 }),
    }
}

/// Loads `.env` from the current or ancestor directories if present (existing env vars win).
///
/// Returns `Ok(None)` when no `.env` file exists, `Ok(Some(path))` when loaded, and
/// `Err(DotenvLoadError)` when a `.env` file exists but is unreadable or malformed.
#[cfg(feature = "dotenv")]
pub fn load_dotenv() -> Result<Option<PathBuf>, DotenvLoadError> {
    match dotenvy::dotenv() {
        Ok(path) => Ok(Some(path)),
        Err(err) => map_dotenvy_error(err),
    }
}

/// Loads an optional `.env` file from an explicit `path` (existing env vars win).
///
/// Returns `Ok(None)` when `path` does not exist, and fails closed on I/O or syntax errors.
#[cfg(feature = "dotenv")]
pub fn load_dotenv_from_path(path: &Path) -> Result<Option<PathBuf>, DotenvLoadError> {
    match dotenvy::from_path(path) {
        Ok(()) => Ok(Some(path.to_path_buf())),
        Err(err) => map_dotenvy_error(err),
    }
}
