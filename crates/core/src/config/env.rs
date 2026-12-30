//! Process environment lookup and zero-mutation read-only `.env` file loading helpers.

#[cfg(feature = "dotenv")]
use std::collections::HashMap;
#[cfg(feature = "dotenv")]
use std::path::Path;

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
