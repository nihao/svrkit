//! Process environment variable parsing and zero-mutation read-only `.env` loading helpers.

#[cfg(feature = "dotenv")]
use std::collections::HashMap;
#[cfg(feature = "dotenv")]
use std::path::Path;

use crate::config::env_policy::{self, EnvError};
#[cfg(feature = "toml")]
use crate::config::template::ConfigTemplateError;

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

#[cfg(all(feature = "toml", feature = "dotenv"))]
pub(crate) fn merged_env_lookup(
    dotenv: Option<&HashMap<String, String>>,
    name: &str,
) -> Result<Option<String>, ConfigTemplateError> {
    if let Some(os_val) = os_env_lookup(name)? {
        return Ok(Some(os_val));
    }
    Ok(dotenv.and_then(|map| map.get(name).cloned()))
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

/// Errors returned when reading an optional `.env` file fails due to I/O or syntax errors.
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
fn map_dotenvy_error(
    err: dotenvy::Error,
) -> Result<Option<HashMap<String, String>>, DotenvLoadError> {
    match err {
        dotenvy::Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        dotenvy::Error::Io(source) => Err(DotenvLoadError::Io { source }),
        dotenvy::Error::LineParse(_, index) => Err(DotenvLoadError::MalformedSyntax { index }),
        dotenvy::Error::EnvVar(_) => Err(DotenvLoadError::EnvVar),
        _ => Err(DotenvLoadError::MalformedSyntax { index: 0 }),
    }
}

#[cfg(feature = "dotenv")]
fn collect_dotenv_iter<I>(iter: I) -> Result<HashMap<String, String>, DotenvLoadError>
where
    I: Iterator<Item = Result<(String, String), dotenvy::Error>>,
{
    let mut map = HashMap::new();
    for item in iter {
        match item {
            Ok((key, val)) => {
                map.insert(key, val);
            }
            Err(err) => {
                let _ = map_dotenvy_error(err)?;
            }
        }
    }
    Ok(map)
}

/// Reads `.env` from the current or ancestor directories into an in-memory map **without**
/// mutating process environment variables (safe under multithreaded Tokio runtimes and parallel
/// tests).
///
/// Returns `Ok(None)` when no `.env` file exists, `Ok(Some(map))` when parsed, and
/// `Err(DotenvLoadError)` when a `.env` file exists but is unreadable or malformed.
#[cfg(feature = "dotenv")]
pub fn read_dotenv_default() -> Result<Option<HashMap<String, String>>, DotenvLoadError> {
    match dotenvy::dotenv_iter() {
        Ok(iter) => collect_dotenv_iter(iter).map(Some),
        Err(err) => map_dotenvy_error(err),
    }
}

/// Reads an optional `.env` file from an explicit `path` into an in-memory map **without**
/// mutating process environment variables.
///
/// Returns `Ok(None)` when `path` does not exist, and fails closed on I/O or syntax errors.
#[cfg(feature = "dotenv")]
pub fn read_dotenv_file(path: &Path) -> Result<Option<HashMap<String, String>>, DotenvLoadError> {
    match dotenvy::from_path_iter(path) {
        Ok(iter) => collect_dotenv_iter(iter).map(Some),
        Err(err) => map_dotenvy_error(err),
    }
}
