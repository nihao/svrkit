//! Pure, zero-I/O configuration types, dotenv secret-policy validators, typed value parsers,
//! field validators, and issue aggregation (`SK-AR-02`).

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::Deserialize;

use crate::template::parse_ascii_identifier_len;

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
    pub raw: String,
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
        match s.trim().to_ascii_lowercase().as_str() {
            "development" | "dev" => Ok(Self::Development),
            "test" | "testing" => Ok(Self::Test),
            "production" | "prod" => Ok(Self::Production),
            _ => Err(RuntimeEnvParseError {
                raw: s.trim().to_owned(),
            }),
        }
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
    #[error("malformed dotenv entry on line {line_number} (expected `KEY=VALUE`)")]
    MalformedLine { line_number: usize },
    #[error("invalid environment variable name `{key}` on line {line_number}")]
    InvalidKey { line_number: usize, key: String },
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

/// Parses `KEY=VALUE` entries from `.env` / `.env.example` text, ignoring blank lines and `#`
/// comments and stripping optional `export ` prefixes and matching outer quotes.
pub fn parse_dotenv_entries(
    raw_dotenv: &str,
) -> Result<Vec<(String, String)>, SecretTemplateError> {
    let mut entries = Vec::new();
    for (idx, raw_line) in raw_dotenv.lines().enumerate() {
        let line_number = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            return Err(SecretTemplateError::MalformedLine { line_number });
        };
        let key = raw_key.trim();
        if key.is_empty() || parse_ascii_identifier_len(key) != key.len() {
            return Err(SecretTemplateError::InvalidKey {
                line_number,
                key: key.to_owned(),
            });
        }
        let val = unquote_dotenv_value(raw_val.trim());
        entries.push((key.to_owned(), val.to_owned()));
    }
    Ok(entries)
}

fn unquote_dotenv_value(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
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
    let mut seen = BTreeSet::new();

    for (key, _) in entries {
        if !seen.insert(key.clone()) {
            return Err(SecretTemplateError::DuplicateKey { key });
        }
        if !allowed.contains(key.as_str()) {
            return Err(SecretTemplateError::UnexpectedNonSecretKey { key });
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
    #[error("invalid boolean value `{raw}` for {name}; expected true or false")]
    InvalidBool { name: &'static str, raw: String },
}

pub(crate) fn parse_optional_trimmed(raw: Option<String>) -> Option<String> {
    raw.and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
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
) -> Result<u32, String> {
    let parsed = match value {
        None => default,
        Some(text) => text
            .parse::<u32>()
            .map_err(|err| format!("{name} must be a positive integer: {err}"))?,
    };
    if parsed == 0 {
        return Err(format!("{name} must be positive"));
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
        Some(text) => match text.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(EnvError::InvalidBool { name, raw: text }),
        },
    }
}

/// Validates that a configuration field is non-empty after trimming whitespace.
pub fn require_non_empty(context: &str, field: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{context} '{field}' must not be empty"));
    }
    Ok(())
}

/// Validates that a configuration field is non-empty and returns the trimmed [`String`].
pub fn require_non_empty_trimmed(
    context: &str,
    field: &str,
    value: &str,
) -> Result<String, String> {
    require_non_empty(context, field, value)?;
    Ok(value.trim().to_owned())
}

/// Validates that a configuration field starts with `http://` or `https://` and has a non-empty host.
pub fn require_http_url(context: &str, field: &str, value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| {
            format!("{context} '{field}' must start with 'http://' or 'https://', got '{value}'")
        })?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(format!("{context} '{field}' URL host must not be empty"));
    }
    Ok(())
}

/// Validates an HTTP(S) URL via [`require_http_url`] and returns it trimmed of trailing slashes.
pub fn require_http_url_normalized(
    context: &str,
    field: &str,
    value: &str,
) -> Result<String, String> {
    require_http_url(context, field, value)?;
    Ok(value.trim().trim_end_matches('/').to_owned())
}

/// Validates a `host:port` or `[ipv6]:port` endpoint with a valid port in `1..=65535`.
pub fn require_host_port(context: &str, field: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, port)) = rest.split_once("]:") else {
            return Err(format!(
                "{context} '{field}' must be `[ipv6]:port`, got '{value}'"
            ));
        };
        (ipv6, port)
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(format!(
                "{context} '{field}' must be `host:port`, got '{value}'"
            ));
        };
        if h.contains(':') {
            return Err(format!(
                "{context} '{field}' IPv6 address must be bracketed as `[ipv6]:port`, got '{value}'"
            ));
        }
        (h, p)
    };

    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(format!("{context} '{field}' host must not be empty"));
    }
    let valid_port = !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0);
    if !valid_port {
        return Err(format!(
            "{context} '{field}' port must be in 1..=65535, got '{port_str}'"
        ));
    }
    Ok(trimmed.to_owned())
}

/// Accumulates multiple configuration validation failures so operators see all issues at once.
#[derive(Debug, Default)]
pub struct ConfigIssues {
    issues: Vec<String>,
}

impl ConfigIssues {
    /// Creates an empty issue collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no issues have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.issues.is_empty()
    }

    /// Returns the number of recorded issues.
    #[must_use]
    pub fn len(&self) -> usize {
        self.issues.len()
    }

    /// Returns the recorded issue descriptions.
    #[must_use]
    pub fn issues(&self) -> &[String] {
        &self.issues
    }

    /// Records an issue under configuration key `name`.
    pub fn push(&mut self, name: &'static str, reason: impl fmt::Display) {
        self.issues.push(format!("{name}: {reason}"));
    }

    /// Extracts `Ok(value)` or records `Err(err)` under `name` and returns `None`.
    pub fn record<T, E: fmt::Display>(
        &mut self,
        name: &'static str,
        result: Result<T, E>,
    ) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(err) => {
                self.push(name, err);
                None
            }
        }
    }

    /// Finalizes validation, returning an aggregated diagnostic message if any issues were recorded.
    pub fn finish<T>(self, value: Option<T>) -> Result<T, String> {
        if !self.issues.is_empty() {
            return Err(format!(
                "invalid server configuration ({} issue(s)):\n- {}",
                self.issues.len(),
                self.issues.join("\n- "),
            ));
        }
        value.ok_or_else(|| "incomplete server configuration".to_owned())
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
        assert_eq!(err.raw, "prodction");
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

        // Rejects committed secret value without leaking it in Display/Debug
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

        // Rejects non-secret drift
        let non_secret = "AUTH_HMAC_SECRET=\nBIND_ADDR=127.0.0.1:8080\n";
        assert_eq!(
            validate_secret_env_template(non_secret, &["AUTH_HMAC_SECRET"]).expect_err("drift"),
            SecretTemplateError::UnexpectedNonSecretKey {
                key: "BIND_ADDR".into()
            }
        );

        // Rejects missing placeholder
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

        // Live .env allowlist allows populated secrets, blocks non-secret keys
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
    }

    #[test]
    fn field_validators_validate_urls_and_host_ports() {
        assert_eq!(
            require_non_empty_trimmed("server.toml", "bucket", "  media  ").expect("trimmed"),
            "media"
        );
        assert!(require_non_empty("server.toml", "bucket", "   ").is_err());
        assert_eq!(
            require_http_url_normalized("server.toml", "base_url", " https://example.com/v1/ ")
                .expect("normalized"),
            "https://example.com/v1"
        );
        assert!(require_http_url("server.toml", "base_url", "http://127.0.0.1:8080/v1").is_ok());
        assert!(require_http_url("server.toml", "base_url", "ftp://example.com").is_err());
        assert!(require_http_url("server.toml", "base_url", "https://").is_err());
        assert!(require_http_url("server.toml", "base_url", "https:///path").is_err());

        assert_eq!(
            require_host_port("server.toml", "bind_addr", " 127.0.0.1:8080 ").expect("host port"),
            "127.0.0.1:8080"
        );
        assert_eq!(
            require_host_port("server.toml", "bind_addr", "[::1]:8080").expect("ipv6"),
            "[::1]:8080"
        );
        assert!(require_host_port("server.toml", "bind_addr", "::1:8080").is_err());
        assert!(require_host_port("server.toml", "bind_addr", "127.0.0.1:0").is_err());
        assert!(require_host_port("server.toml", "bind_addr", "127.0.0.1:70000").is_err());
        assert!(require_host_port("server.toml", "bind_addr", ":8080").is_err());
    }
}
