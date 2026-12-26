//! Process environment variable parsing and `.env` loading helpers.

use crate::env_policy::{self, EnvError};
use crate::template::{ConfigTemplateError, try_expand_env_template};

/// Expands `${...}` placeholders against process environment variables (`std::env::var`),
/// surfacing invalid UTF-8 values as [`ConfigTemplateError::NonUnicodeEnv`].
pub fn expand_env_template_os(template: &str) -> Result<String, ConfigTemplateError> {
    try_expand_env_template(template, &os_env_lookup)
}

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
) -> Result<u32, String> {
    let val = parse_optional_env(name, raw).map_err(|err| err.to_string())?;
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

/// Loads `.env` from the current or ancestor directories if present (existing env vars win).
#[cfg(feature = "dotenv")]
pub fn load_dotenv() {
    let _ = dotenvy::dotenv();
}
