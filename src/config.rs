//! Typed configuration helpers, secret redaction, and aggregated startup validation.

use std::fmt;

/// Wrapper for sensitive values that redacts its contents in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    /// Wraps a sensitive value.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Exposes a reference to the wrapped value.
    #[must_use]
    pub const fn expose(&self) -> &T {
        &self.0
    }
}

impl Secret<String> {
    /// Constructs a redacted [`SecretString`] from any string-like value.
    #[must_use]
    pub fn from_str_value(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

/// Convenience alias for a redacted string secret.
pub type SecretString = Secret<String>;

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

/// Parses a TOML string into a strongly-typed configuration struct.
#[cfg(feature = "toml")]
pub fn parse_toml_str<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, toml::de::Error> {
    toml::from_str(raw)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn secret_redacts_debug_output_and_exposes_explicitly() {
        #[derive(Debug)]
        struct Cfg {
            api_key: SecretString,
            raw_bytes: Secret<Vec<u8>>,
        }

        let cfg = Cfg {
            api_key: SecretString::from_str_value("super-secret-token-123"),
            raw_bytes: Secret::new(vec![0xde, 0xad, 0xbe, 0xef]),
        };

        let debug = format!("{cfg:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("super-secret-token-123"));
        assert!(!debug.contains("222"));

        assert_eq!(cfg.api_key.expose_secret(), "super-secret-token-123");
        assert_eq!(cfg.api_key.expose(), "super-secret-token-123");
        assert_eq!(cfg.raw_bytes.expose(), &[0xde, 0xad, 0xbe, 0xef]);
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
        assert!(require_non_empty("server.toml", "bucket", "media").is_ok());
        assert!(require_non_empty("server.toml", "bucket", "   ").is_err());
        assert!(require_http_url("server.toml", "base_url", "https://example.com").is_ok());
        assert!(require_http_url("server.toml", "base_url", "http://127.0.0.1:8080/v1").is_ok());
        assert!(require_http_url("server.toml", "base_url", "ftp://example.com").is_err());
        assert!(require_http_url("server.toml", "base_url", "https://").is_err());
        assert!(require_http_url("server.toml", "base_url", "https:///path").is_err());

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
}
