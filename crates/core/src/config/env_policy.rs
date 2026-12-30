//! Pure, zero-I/O runtime environment boundary, zero-dependency secret-only `.env` policy
//! validators, and typed environment-variable parsers (`SK-AR-02`).

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::config::template::parse_ascii_identifier_len;

/// Closed runtime deployment environment boundary (`development`, `test`, `production`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RuntimeEnv {
    #[default]
    Development,
    Test,
    Production,
}

/// Error returned when parsing an unrecognized [`RuntimeEnv`] value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid runtime environment `{raw}`; expected `development`, `test`, or `production`")]
pub struct RuntimeEnvParseError {
    raw: String,
}

impl RuntimeEnvParseError {
    /// Returns the unrecognized raw environment value.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }
}

impl RuntimeEnv {
    /// Returns `true` when running in `Production`.
    #[must_use]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }

    /// Returns `true` when running in `Test`.
    #[must_use]
    pub const fn is_test(self) -> bool {
        matches!(self, Self::Test)
    }

    /// Returns `true` when running in `Development`.
    #[must_use]
    pub const fn is_development(self) -> bool {
        matches!(self, Self::Development)
    }

    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Test => "test",
            Self::Production => "production",
        }
    }
}

impl fmt::Display for RuntimeEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuntimeEnv {
    type Err = RuntimeEnvParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("development") || trimmed.eq_ignore_ascii_case("dev") {
            Ok(Self::Development)
        } else if trimmed.eq_ignore_ascii_case("test") || trimmed.eq_ignore_ascii_case("testing") {
            Ok(Self::Test)
        } else if trimmed.eq_ignore_ascii_case("production") || trimmed.eq_ignore_ascii_case("prod")
        {
            Ok(Self::Production)
        } else {
            Err(RuntimeEnvParseError {
                raw: trimmed.to_owned(),
            })
        }
    }
}

impl Serialize for RuntimeEnv {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RuntimeEnv {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<Self>().map_err(serde::de::Error::custom)
    }
}

/// Policy violations returned by [`validate_secret_env_template`] and [`validate_dotenv_allowlist`].
///
/// Error variants intentionally omit raw values so secret material can never leak into logs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretTemplateError {
    #[error("malformed dotenv entry (expected `KEY=VALUE`)")]
    MalformedLine,
    #[error("invalid environment variable name `{key}`")]
    InvalidKey { key: String },
    #[error("duplicate environment variable `{key}`")]
    DuplicateKey { key: String },
    #[error("secret placeholder `{key}=` in `.env.example` must be empty")]
    NonEmptySecretPlaceholder { key: String },
    #[error(
        "non-secret or unrecognized key `{key}` in dotenv file (non-secret settings belong in `config/*.toml`)"
    )]
    UnexpectedNonSecretKey { key: String },
    #[error("missing secret placeholder `{key}=` in `.env.example`")]
    MissingSecretKey { key: String },
}

/// Parses `KEY=VALUE` entries from `.env` / `.env.example` text without external I/O or `dotenvy`
/// dependencies, validating every key as an ASCII identifier.
pub fn parse_dotenv_entries(
    raw_dotenv: &str,
) -> Result<Vec<(String, String)>, SecretTemplateError> {
    let mut entries = Vec::new();
    for raw_line in raw_dotenv.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = if let Some(rest) = line.strip_prefix("export") {
            let trimmed_rest = rest.trim_start();
            if trimmed_rest.len() == rest.len() {
                line
            } else {
                trimmed_rest
            }
        } else {
            line
        };
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            return Err(SecretTemplateError::MalformedLine);
        };
        let key = raw_key.trim();
        if key.is_empty() || parse_ascii_identifier_len(key) != key.len() {
            return Err(SecretTemplateError::InvalidKey {
                key: key.to_owned(),
            });
        }
        let val = parse_dotenv_value(raw_val.trim())?;
        entries.push((key.to_owned(), val));
    }
    Ok(entries)
}

fn parse_dotenv_value(raw: &str) -> Result<String, SecretTemplateError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    let trailing = chars.as_str().trim();
                    if !trailing.is_empty() && !trailing.starts_with('#') {
                        return Err(SecretTemplateError::MalformedLine);
                    }
                    closed = true;
                    break;
                }
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return Err(SecretTemplateError::MalformedLine),
                },
                other => out.push(other),
            }
        }
        if !closed {
            return Err(SecretTemplateError::MalformedLine);
        }
        return Ok(out);
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some((content, trailing)) = rest.split_once('\'') else {
            return Err(SecretTemplateError::MalformedLine);
        };
        let trailing = trailing.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(SecretTemplateError::MalformedLine);
        }
        return Ok(content.to_owned());
    }
    // Unquoted value: strip trailing inline `# comment` separated by whitespace.
    let mut prev_ws = false;
    for (idx, ch) in raw.char_indices() {
        if ch == '#' && prev_ws {
            return Ok(raw.get(..idx).unwrap_or("").trim_end().to_owned());
        }
        prev_ws = ch.is_whitespace();
    }
    Ok(raw.to_owned())
}

/// Enforces the secret-only `.env.example` contract:
///
/// 1. Every entry must keep an empty placeholder value (`KEY=`).
/// 2. No duplicate keys may appear.
/// 3. Active keys must match `expected_secret_keys` exactly (rejecting non-secret config drift and
///    missing secret placeholders).
pub fn validate_secret_env_template(
    raw_dotenv_example: &str,
    expected_secret_keys: &[&str],
) -> Result<(), SecretTemplateError> {
    let entries = parse_dotenv_entries(raw_dotenv_example)?;
    let expected: BTreeSet<&str> = expected_secret_keys.iter().copied().collect();
    let mut seen = BTreeSet::new();

    for (key, val) in &entries {
        if !seen.insert(key.as_str()) {
            return Err(SecretTemplateError::DuplicateKey { key: key.clone() });
        }
        if !expected.contains(key.as_str()) {
            return Err(SecretTemplateError::UnexpectedNonSecretKey { key: key.clone() });
        }
        if !val.trim().is_empty() {
            return Err(SecretTemplateError::NonEmptySecretPlaceholder { key: key.clone() });
        }
    }

    for &req in &expected {
        if !seen.contains(req) {
            return Err(SecretTemplateError::MissingSecretKey {
                key: req.to_owned(),
            });
        }
    }

    Ok(())
}

/// Validates a live `.env` file against `allowed_secret_keys`, allowing populated secret values
/// while rejecting duplicates and non-secret keys that belong in `config/*.toml`.
pub fn validate_dotenv_allowlist(
    raw_dotenv: &str,
    allowed_secret_keys: &[&str],
) -> Result<(), SecretTemplateError> {
    let entries = parse_dotenv_entries(raw_dotenv)?;
    let allowed: BTreeSet<&str> = allowed_secret_keys.iter().copied().collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();

    for (key, _) in &entries {
        if !seen.insert(key.as_str()) {
            return Err(SecretTemplateError::DuplicateKey { key: key.clone() });
        }
        if !allowed.contains(key.as_str()) {
            return Err(SecretTemplateError::UnexpectedNonSecretKey { key: key.clone() });
        }
    }

    Ok(())
}

/// Errors produced when parsing typed environment variables.
#[derive(Debug, thiserror::Error)]
pub enum EnvError {
    #[error("{name} is required")]
    Required { name: &'static str },
    #[error("{name} contains non-unicode data")]
    InvalidUnicode { name: &'static str },
    #[error("{name} must be a valid integer")]
    InvalidInteger {
        name: &'static str,
        #[source]
        source: std::num::ParseIntError,
    },
    #[error("{name} must be greater than zero")]
    MustBePositive { name: &'static str },
    #[error("invalid boolean value for {name}; expected true or false")]
    InvalidBool { name: &'static str },
}

pub(crate) fn parse_optional_trimmed(raw: Option<String>) -> Option<String> {
    raw.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else if trimmed.len() == value.len() {
            Some(value)
        } else {
            Some(trimmed.to_owned())
        }
    })
}

pub(crate) fn parse_u64_option(
    name: &'static str,
    default: u64,
    value: Option<String>,
) -> Result<u64, EnvError> {
    match value {
        None => Ok(default),
        Some(text) => text
            .parse::<u64>()
            .map_err(|source| EnvError::InvalidInteger { name, source }),
    }
}

pub(crate) fn parse_positive_u32_option(
    name: &'static str,
    default: u32,
    value: Option<String>,
) -> Result<u32, EnvError> {
    let parsed = match value {
        None => default,
        Some(text) => text
            .parse::<u32>()
            .map_err(|source| EnvError::InvalidInteger { name, source })?,
    };
    if parsed == 0 {
        return Err(EnvError::MustBePositive { name });
    }
    Ok(parsed)
}

pub(crate) fn parse_bool_option(
    name: &'static str,
    default: bool,
    value: Option<String>,
) -> Result<bool, EnvError> {
    match value {
        None => Ok(default),
        Some(text) => {
            if text == "1"
                || text.eq_ignore_ascii_case("true")
                || text.eq_ignore_ascii_case("yes")
                || text.eq_ignore_ascii_case("on")
            {
                Ok(true)
            } else if text == "0"
                || text.eq_ignore_ascii_case("false")
                || text.eq_ignore_ascii_case("no")
                || text.eq_ignore_ascii_case("off")
            {
                Ok(false)
            } else {
                Err(EnvError::InvalidBool { name })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_env_parses_known_variants_and_rejects_typos() {
        assert_eq!(
            "development".parse::<RuntimeEnv>().expect("dev"),
            RuntimeEnv::Development
        );
        assert_eq!(
            "DEV".parse::<RuntimeEnv>().expect("DEV"),
            RuntimeEnv::Development
        );
        assert!(RuntimeEnv::Development.is_development());
        assert_eq!(
            "test".parse::<RuntimeEnv>().expect("test"),
            RuntimeEnv::Test
        );
        assert!(RuntimeEnv::Test.is_test());
        assert_eq!(
            "production".parse::<RuntimeEnv>().expect("prod"),
            RuntimeEnv::Production
        );
        assert_eq!(
            "PROD".parse::<RuntimeEnv>().expect("PROD"),
            RuntimeEnv::Production
        );
        assert!(RuntimeEnv::Production.is_production());
        assert_eq!(RuntimeEnv::Production.to_string(), "production");

        let err = "prodction".parse::<RuntimeEnv>().expect_err("typo");
        assert_eq!(err.raw(), "prodction");
    }

    #[test]
    fn secret_env_template_and_allowlist_guardrails_reject_drift_and_leaks() {
        let valid_example = "\
# Secrets only
AUTH_HMAC_SECRET=
export LLM_API_KEY=\"\"
WEAPP_APP_SECRET=''
";
        validate_secret_env_template(
            valid_example,
            &["AUTH_HMAC_SECRET", "LLM_API_KEY", "WEAPP_APP_SECRET"],
        )
        .expect("valid template");

        let leaked = "AUTH_HMAC_SECRET=top-secret-live-val\n";
        let leak_err =
            validate_secret_env_template(leaked, &["AUTH_HMAC_SECRET"]).expect_err("leaked");
        assert_eq!(
            leak_err,
            SecretTemplateError::NonEmptySecretPlaceholder {
                key: "AUTH_HMAC_SECRET".into()
            }
        );
        assert!(!leak_err.to_string().contains("top-secret-live-val"));

        let non_secret = "AUTH_HMAC_SECRET=\nBIND_ADDR=127.0.0.1:8080\n";
        assert_eq!(
            validate_secret_env_template(non_secret, &["AUTH_HMAC_SECRET"]).expect_err("drift"),
            SecretTemplateError::UnexpectedNonSecretKey {
                key: "BIND_ADDR".into()
            }
        );

        assert_eq!(
            validate_secret_env_template(
                "AUTH_HMAC_SECRET=\n",
                &["AUTH_HMAC_SECRET", "LLM_API_KEY"]
            )
            .expect_err("missing"),
            SecretTemplateError::MissingSecretKey {
                key: "LLM_API_KEY".into()
            }
        );

        let live_env = "AUTH_HMAC_SECRET=real-secret-value\nLLM_API_KEY=\n";
        validate_dotenv_allowlist(live_env, &["AUTH_HMAC_SECRET", "LLM_API_KEY"])
            .expect("live env");
        assert_eq!(
            validate_dotenv_allowlist(
                "AUTH_HMAC_SECRET=real\nRUST_LOG=debug\n",
                &["AUTH_HMAC_SECRET"]
            )
            .expect_err("non-secret"),
            SecretTemplateError::UnexpectedNonSecretKey {
                key: "RUST_LOG".into()
            }
        );
        assert_eq!(
            parse_dotenv_entries("MALFORMED LINE WITHOUT EQUALS\n"),
            Err(SecretTemplateError::MalformedLine)
        );
    }
}
