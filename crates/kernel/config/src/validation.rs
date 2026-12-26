//! Pure, zero-I/O configuration field validators and startup issue aggregation (`SK-AR-02`).

use std::fmt;
use std::time::Duration;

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

/// Validates that a `u32` configuration field is strictly positive (`>= 1`).
pub fn require_positive_u32(context: &str, field: &str, value: u32) -> Result<u32, String> {
    if value == 0 {
        return Err(format!("{context} '{field}' must be greater than zero"));
    }
    Ok(value)
}

/// Validates that a `u64` configuration field is strictly positive (`>= 1`).
pub fn require_positive_u64(context: &str, field: &str, value: u64) -> Result<u64, String> {
    if value == 0 {
        return Err(format!("{context} '{field}' must be greater than zero"));
    }
    Ok(value)
}

/// Validates that a millisecond duration value is strictly positive and converts it to [`Duration`].
pub fn require_non_zero_duration_ms(
    context: &str,
    field: &str,
    ms: u64,
) -> Result<Duration, String> {
    require_positive_u64(context, field, ms)?;
    Ok(Duration::from_millis(ms))
}

/// Validates an optional millisecond duration value, rejecting `Some(0)`.
pub fn require_optional_non_zero_duration_ms(
    context: &str,
    field: &str,
    ms: Option<u64>,
) -> Result<Option<Duration>, String> {
    ms.map(|v| require_non_zero_duration_ms(context, field, v))
        .transpose()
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

    /// Finalizes validation without a constructed value, returning `Ok(())` when empty.
    pub fn into_result(self) -> Result<(), String> {
        self.finish(Some(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
