#![forbid(unsafe_code)]
//! Config-first settings management, AST-level `${ENV}` interpolation, secret redaction,
//! secret-only `.env` policy guardrails, and aggregated startup validation.

#[cfg(feature = "toml")]
mod loader;
mod template;

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use secrecy::zeroize::Zeroize;
use secrecy::{ExposeSecret as _, SecretBox};
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[cfg(feature = "toml")]
pub use loader::{
    ConfigLoadError, ConfigSource, TomlConfigLoader, interpolate_toml_value, parse_toml_str,
    parse_toml_with_env, parse_toml_with_lookup, parse_toml_with_map, try_interpolate_toml_value,
};
pub use template::{
    TemplateError, expand_env_template, expand_env_template_os, try_expand_env_template,
};

use template::parse_ascii_identifier_len;

/// Wrapper for sensitive values backed by `secrecy::SecretBox` that redacts its contents in
/// [`fmt::Debug`] and zeroizes memory on drop.
///
/// Implements [`serde::Deserialize`] so secret fields can be hydrated directly from interpolated
/// configuration files, while intentionally omitting `serde::Serialize` so secrets cannot be
/// accidentally serialized into HTTP responses or structured telemetry.
///
/// ```compile_fail
/// use svrkit_config::SecretString;
///
/// fn assert_serialize<T: serde::Serialize>() {}
/// assert_serialize::<SecretString>();
/// ```
pub struct Secret<T: Zeroize>(SecretBox<T>);

impl<T: Zeroize> Secret<T> {
    /// Wraps a sensitive value in a zeroizing `secrecy::SecretBox`.
    #[must_use]
    pub fn new(value: T) -> Self {
        Self(SecretBox::new(Box::new(value)))
    }

    /// Exposes a reference to the wrapped value.
    #[must_use]
    pub fn expose(&self) -> &T {
        self.0.expose_secret()
    }
}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self(SecretBox::init_with(|| self.0.expose_secret().clone()))
    }
}

impl Secret<String> {
    /// Constructs a redacted [`SecretString`] from any string-like value.
    #[must_use]
    pub fn from_str_value(value: impl Into<String>) -> Self {
        Self::new(value.into())
    }

    /// Trims surrounding whitespace and returns `None` when empty or `Some(SecretString)`
    /// otherwise.
    #[must_use]
    pub fn optional(raw: impl AsRef<str>) -> Option<Self> {
        let trimmed = raw.as_ref().trim();
        (!trimmed.is_empty()).then(|| Self::new(trimmed.to_owned()))
    }

    /// Exposes the secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.expose().as_str()
    }
}

impl<T: Zeroize> From<SecretBox<T>> for Secret<T> {
    fn from(value: SecretBox<T>) -> Self {
        Self(value)
    }
}

impl<T: Zeroize> From<Secret<T>> for SecretBox<T> {
    fn from(value: Secret<T>) -> Self {
        value.0
    }
}

impl From<secrecy::SecretString> for Secret<String> {
    fn from(value: secrecy::SecretString) -> Self {
        Self::new(value.expose_secret().to_owned())
    }
}

impl From<Secret<String>> for secrecy::SecretString {
    fn from(value: Secret<String>) -> Self {
        Self::from(value.expose_secret().to_owned())
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl<'de, T> Deserialize<'de> for Secret<T>
where
    T: Zeroize + Clone + DeserializeOwned,
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        SecretBox::<T>::deserialize(deserializer).map(Self)
    }
}

/// Convenience alias for a redacted string secret.
pub type SecretString = Secret<String>;

/// Serde helper for optional secret fields (`#[serde(default, deserialize_with = "deserialize_optional_secret")]`).
///
/// Treats missing values and empty/whitespace-only strings (such as an unset `${SECRET_VAR}` in
/// `config/*.toml`) uniformly as `Ok(None)`.
pub fn deserialize_optional_secret<'de, D>(
    deserializer: D,
) -> Result<Option<SecretString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(secret) = Option::<SecretString>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let raw = secret.expose_secret();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() == raw.len() {
        return Ok(Some(secret));
    }
    Ok(Some(SecretString::from_str_value(trimmed)))
}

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

/// Parses an optional environment variable, trimming surrounding whitespace.
///
/// Missing or whitespace-only values return `Ok(None)`.
pub fn parse_optional_env(
    name: &'static str,
    raw: Result<String, std::env::VarError>,
) -> Result<Option<String>, EnvError> {
    match raw {
        Ok(value) => {
            let trimmed = value.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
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
    match parse_optional_env(name, raw)? {
        None => Ok(default),
        Some(value) => value
            .parse::<u64>()
            .map_err(|source| EnvError::InvalidInteger { name, source }),
    }
}

/// Parses an optional strictly positive `u32` environment variable (`>= 1`).
pub fn parse_positive_u32(
    name: &'static str,
    default: u32,
    raw: Result<String, std::env::VarError>,
) -> Result<u32, String> {
    let value = match parse_optional_env(name, raw).map_err(|err| err.to_string())? {
        None => default,
        Some(text) => text
            .parse::<u32>()
            .map_err(|err| format!("{name} must be a positive integer: {err}"))?,
    };
    if value == 0 {
        return Err(format!("{name} must be positive"));
    }
    Ok(value)
}

/// Parses an optional boolean environment variable (`1|true|yes|on` vs `0|false|no|off`).
pub fn parse_bool_env(
    name: &'static str,
    default: bool,
    raw: Result<String, std::env::VarError>,
) -> Result<bool, EnvError> {
    match parse_optional_env(name, raw)? {
        None => Ok(default),
        Some(value) => match value.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(EnvError::InvalidBool { name, raw: value }),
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

/// Loads `.env` from the current or ancestor directories if present (existing env vars win).
#[cfg(feature = "dotenv")]
pub fn load_dotenv() {
    let _ = dotenvy::dotenv();
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn secret_redacts_debug_deserializes_and_supports_optional_empty_strings() {
        #[derive(Debug, Deserialize)]
        struct Cfg {
            api_key: SecretString,
            #[serde(default, deserialize_with = "deserialize_optional_secret")]
            optional_key: Option<SecretString>,
        }

        let populated: Cfg = serde_json::from_str(
            r#"{"api_key":"super-secret-token-123","optional_key":"  sk-opt-99  "}"#,
        )
        .unwrap();
        let debug = format!("{populated:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("super-secret-token-123"));
        assert!(!debug.contains("sk-opt-99"));
        assert_eq!(format!("{:?}", populated.api_key), "\"[REDACTED]\"");
        assert_eq!(populated.api_key.expose_secret(), "super-secret-token-123");
        assert_eq!(
            populated.optional_key.as_ref().unwrap().expose_secret(),
            "sk-opt-99"
        );

        let cloned = populated.api_key.clone();
        assert_eq!(cloned.expose_secret(), "super-secret-token-123");
        assert_eq!(format!("{cloned:?}"), "\"[REDACTED]\"");

        let exact_opt: Cfg =
            serde_json::from_str(r#"{"api_key":"k1","optional_key":"sk-exact"}"#).unwrap();
        assert_eq!(
            exact_opt.optional_key.as_ref().unwrap().expose_secret(),
            "sk-exact"
        );

        let blank_opt: Cfg =
            serde_json::from_str(r#"{"api_key":"k1","optional_key":"   "}"#).unwrap();
        assert!(blank_opt.optional_key.is_none());

        let null_opt: Cfg =
            serde_json::from_str(r#"{"api_key":"k1","optional_key":null}"#).unwrap();
        assert!(null_opt.optional_key.is_none());

        let missing_opt: Cfg = serde_json::from_str(r#"{"api_key":"k1"}"#).unwrap();
        assert!(missing_opt.optional_key.is_none());
    }

    #[test]
    fn generic_secret_zeroizes_on_drop_clones_and_deserializes() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct TrackingSecret {
            bytes: Vec<u8>,
            zeroized: Arc<AtomicBool>,
        }

        impl Zeroize for TrackingSecret {
            fn zeroize(&mut self) {
                self.bytes.zeroize();
                self.zeroized.store(true, Ordering::SeqCst);
            }
        }

        let zeroized = Arc::new(AtomicBool::new(false));
        {
            let secret = Secret::new(TrackingSecret {
                bytes: b"top-secret-bytes".to_vec(),
                zeroized: Arc::clone(&zeroized),
            });
            assert_eq!(format!("{secret:?}"), "\"[REDACTED]\"");
            assert_eq!(secret.expose().bytes, b"top-secret-bytes");
            assert!(!zeroized.load(Ordering::SeqCst));
        }
        assert!(zeroized.load(Ordering::SeqCst));

        let deserialized: Secret<Vec<u8>> = serde_json::from_str("[1, 2, 3]").unwrap();
        assert_eq!(format!("{deserialized:?}"), "\"[REDACTED]\"");
        assert_eq!(deserialized.expose().as_slice(), &[1, 2, 3]);
        assert_eq!(deserialized.clone().expose().as_slice(), &[1, 2, 3]);
    }

    #[test]
    fn runtime_env_parses_known_variants_and_rejects_typos() {
        assert_eq!(
            "development".parse::<RuntimeEnv>().unwrap(),
            RuntimeEnv::Development
        );
        assert_eq!(
            "DEV".parse::<RuntimeEnv>().unwrap(),
            RuntimeEnv::Development
        );
        assert!(RuntimeEnv::Development.is_development());
        assert_eq!("test".parse::<RuntimeEnv>().unwrap(), RuntimeEnv::Test);
        assert!(RuntimeEnv::Test.is_test());
        assert_eq!(
            "production".parse::<RuntimeEnv>().unwrap(),
            RuntimeEnv::Production
        );
        assert_eq!(
            "PROD".parse::<RuntimeEnv>().unwrap(),
            RuntimeEnv::Production
        );
        assert!(RuntimeEnv::Production.is_production());
        assert_eq!(RuntimeEnv::Production.to_string(), "production");

        let err = "prodction".parse::<RuntimeEnv>().unwrap_err();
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
        .unwrap();

        // Rejects committed secret value without leaking it in Display/Debug
        let leaked = "AUTH_HMAC_SECRET=top-secret-live-val\n";
        let leak_err = validate_secret_env_template(leaked, &["AUTH_HMAC_SECRET"]).unwrap_err();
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
            validate_secret_env_template(non_secret, &["AUTH_HMAC_SECRET"]).unwrap_err(),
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
            .unwrap_err(),
            SecretTemplateError::MissingSecretKey {
                key: "LLM_API_KEY".into()
            }
        );

        // Live .env allowlist allows populated secrets, blocks non-secret keys
        let live_env = "AUTH_HMAC_SECRET=real-secret-value\nLLM_API_KEY=\n";
        validate_dotenv_allowlist(live_env, &["AUTH_HMAC_SECRET", "LLM_API_KEY"]).unwrap();
        assert_eq!(
            validate_dotenv_allowlist(
                "AUTH_HMAC_SECRET=real\nRUST_LOG=debug\n",
                &["AUTH_HMAC_SECRET"]
            )
            .unwrap_err(),
            SecretTemplateError::UnexpectedNonSecretKey {
                key: "RUST_LOG".into()
            }
        );
    }

    #[test]
    fn env_parsers_handle_valid_default_and_error_cases() {
        assert_eq!(
            parse_optional_env("OPT", Err(std::env::VarError::NotPresent)).unwrap(),
            None
        );
        assert_eq!(
            parse_optional_env("OPT", Ok("  \t\n ".into())).unwrap(),
            None
        );
        assert_eq!(
            parse_optional_env("OPT", Ok("  hello  ".into())).unwrap(),
            Some("hello".into())
        );

        assert!(matches!(
            parse_required_env("REQ", Ok("   ".into())),
            Err(EnvError::Required { name: "REQ" })
        ));
        assert_eq!(
            parse_required_env("REQ", Ok(" val ".into())).unwrap(),
            "val"
        );

        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;
            let non_utf8 = Err(std::env::VarError::NotUnicode(OsString::from_vec(vec![
                0xff, 0xfe,
            ])));
            assert!(matches!(
                parse_optional_env("BAD", non_utf8),
                Err(EnvError::InvalidUnicode { name: "BAD" })
            ));
        }

        assert_eq!(
            parse_optional_u64("PORT", 8080, Err(std::env::VarError::NotPresent)).unwrap(),
            8080
        );
        assert_eq!(
            parse_optional_u64("PORT", 8080, Ok(" 9090 ".into())).unwrap(),
            9090
        );
        let int_err = parse_optional_u64("PORT", 8080, Ok("abc".into())).unwrap_err();
        assert!(matches!(
            int_err,
            EnvError::InvalidInteger { name: "PORT", .. }
        ));
        assert!(int_err.source().is_some());

        assert_eq!(
            parse_positive_u32("CONNS", 10, Err(std::env::VarError::NotPresent)).unwrap(),
            10
        );
        assert_eq!(
            parse_positive_u32("CONNS", 10, Ok(" 32 ".into())).unwrap(),
            32
        );
        assert!(parse_positive_u32("CONNS", 10, Ok("0".into())).is_err());
        assert!(parse_positive_u32("CONNS", 10, Ok("-5".into())).is_err());

        for truthy in ["1", "true", "TRUE", "Yes", "on"] {
            assert!(parse_bool_env("FLAG", false, Ok(truthy.into())).unwrap());
        }
        for falsy in ["0", "false", "FALSE", "No", "off"] {
            assert!(!parse_bool_env("FLAG", true, Ok(falsy.into())).unwrap());
        }
        assert!(parse_bool_env("FLAG", true, Err(std::env::VarError::NotPresent)).unwrap());
        assert!(matches!(
            parse_bool_env("FLAG", true, Ok("maybe".into())),
            Err(EnvError::InvalidBool { name: "FLAG", .. })
        ));
    }

    #[test]
    fn field_validators_and_config_issues_aggregate_errors() {
        assert_eq!(
            require_non_empty_trimmed("server.toml", "bucket", "  media  ").unwrap(),
            "media"
        );
        assert!(require_non_empty("server.toml", "bucket", "   ").is_err());
        assert_eq!(
            require_http_url_normalized("server.toml", "base_url", " https://example.com/v1/ ")
                .unwrap(),
            "https://example.com/v1"
        );
        assert!(require_http_url("server.toml", "base_url", "http://127.0.0.1:8080/v1").is_ok());
        assert!(require_http_url("server.toml", "base_url", "ftp://example.com").is_err());
        assert!(require_http_url("server.toml", "base_url", "https://").is_err());
        assert!(require_http_url("server.toml", "base_url", "https:///path").is_err());

        assert_eq!(
            require_host_port("server.toml", "bind_addr", " 127.0.0.1:8080 ").unwrap(),
            "127.0.0.1:8080"
        );
        assert_eq!(
            require_host_port("server.toml", "bind_addr", "[::1]:8080").unwrap(),
            "[::1]:8080"
        );
        assert!(require_host_port("server.toml", "bind_addr", "::1:8080").is_err());
        assert!(require_host_port("server.toml", "bind_addr", "127.0.0.1:0").is_err());
        assert!(require_host_port("server.toml", "bind_addr", "127.0.0.1:70000").is_err());
        assert!(require_host_port("server.toml", "bind_addr", ":8080").is_err());

        let mut issues = ConfigIssues::new();
        assert!(issues.is_empty());
        let db = issues.record(
            "DATABASE_URL",
            parse_required_env("DATABASE_URL", Err(std::env::VarError::NotPresent)),
        );
        let flag = issues.record(
            "ENABLE_MCP",
            parse_bool_env("ENABLE_MCP", true, Ok("nah".into())),
        );
        assert!(db.is_none());
        assert!(flag.is_none());
        assert_eq!(issues.len(), 2);
        assert_eq!(issues.issues().len(), 2);

        let err = issues.finish::<()>(None).unwrap_err();
        assert!(err.starts_with("invalid server configuration (2 issue(s)):\n- "));
        assert!(err.contains("DATABASE_URL"));
        assert!(err.contains("ENABLE_MCP"));

        let ok = ConfigIssues::new().finish(Some(42_u32)).unwrap();
        assert_eq!(ok, 42);
    }

    #[cfg(feature = "toml")]
    #[test]
    fn toml_feature_parses_struct() {
        #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
        struct Sample {
            bind: String,
            port: u16,
        }
        let parsed: Sample = parse_toml_str("bind = \"127.0.0.1\"\nport = 8080\n").unwrap();
        assert_eq!(
            parsed,
            Sample {
                bind: "127.0.0.1".into(),
                port: 8080,
            }
        );
    }

    #[test]
    fn secret_string_converts_cleanly_with_secrecy_types() {
        let cfg_secret = SecretString::from_str_value("top-secret-token");
        let secrecy_str: secrecy::SecretString = cfg_secret.clone().into();
        assert_eq!(secrecy_str.expose_secret(), "top-secret-token");

        let roundtrip: SecretString = secrecy_str.into();
        assert_eq!(roundtrip.expose_secret(), "top-secret-token");
        assert_eq!(format!("{roundtrip:?}"), "\"[REDACTED]\"");

        let boxed: SecretBox<String> = cfg_secret.into();
        let back: Secret<String> = boxed.into();
        assert_eq!(back.expose_secret(), "top-secret-token");
    }
}
