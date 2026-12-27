//! Pure `Host` / HTTP/2 `:authority` parsing and allowlist evaluation.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::protocol::origin::parse_host_port;

/// Error returned when parsing an [`AllowedHost`] entry or allowlist fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostValidationError {
    #[error("allowed host list cannot be empty")]
    Empty,
    #[error("invalid host or authority `{host}`")]
    InvalidHost { host: String },
}

/// Validated canonical HTTP `Host` / HTTP/2 `:authority` value (`host[:port]`).
///
/// Rejects schemes, userinfo (`user@`), paths, queries, fragments, port `0`, trailing dots,
/// unbracketed IPv6 literals, whitespace, and control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllowedHost {
    raw: String,
    host_end: usize,
    port: Option<u16>,
}

impl AllowedHost {
    /// Parses a single `host[:port]` authority string into canonical lowercase form.
    pub fn parse(raw: &str) -> Result<Self, HostValidationError> {
        if raw.is_empty()
            || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b))
            || raw.contains(['/', '\\', '?', '#', '@'])
        {
            return Err(HostValidationError::InvalidHost {
                host: raw.to_owned(),
            });
        }

        let Some((host, port)) = parse_host_port(raw) else {
            return Err(HostValidationError::InvalidHost {
                host: raw.to_owned(),
            });
        };

        let host_canonical = host.to_ascii_lowercase();
        let host_end = host_canonical.len();
        let mut canonical = String::with_capacity(raw.len());
        canonical.push_str(&host_canonical);
        if let Some(p) = port {
            canonical.push(':');
            canonical.push_str(&p.to_string());
        }

        Ok(Self {
            raw: canonical,
            host_end,
            port,
        })
    }

    /// Returns the canonical lowercase `host[:port]` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the canonical lowercase host portion (bracketed for IPv6, e.g. `"[::1]"`).
    #[must_use]
    pub fn host(&self) -> &str {
        self.raw.get(..self.host_end).unwrap_or(&self.raw)
    }

    /// Returns the explicit port if present.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}

impl fmt::Display for AllowedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for AllowedHost {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl FromStr for AllowedHost {
    type Err = HostValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for AllowedHost {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for AllowedHost {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Strictly parses a non-empty allowlist of [`AllowedHost`] entries.
pub fn parse_allowed_hosts<S: AsRef<str>>(
    hosts: &[S],
) -> Result<Vec<AllowedHost>, HostValidationError> {
    if hosts.is_empty() {
        return Err(HostValidationError::Empty);
    }
    let mut parsed = Vec::with_capacity(hosts.len());
    for host in hosts {
        parsed.push(AllowedHost::parse(host.as_ref())?);
    }
    Ok(parsed)
}

/// Pure error returned by [`evaluate_host_and_authority`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HostCheckError {
    #[error("request is missing both Host header and HTTP/2 :authority")]
    MissingHost,
    #[error("Host header or HTTP/2 :authority is malformed")]
    MalformedHost,
    #[error("Host header does not match HTTP/2 :authority")]
    HostAuthorityMismatch,
    #[error("Host or HTTP/2 :authority is not in the configured allowlist")]
    HostNotAllowed,
}

/// Strictly validates incoming HTTP/1.1 `Host` header and/or HTTP/2 `:authority` against
/// `allowed`.
pub fn evaluate_host_and_authority(
    host_header: Option<&str>,
    uri_authority: Option<&str>,
    allowed: &[AllowedHost],
) -> Result<AllowedHost, HostCheckError> {
    let resolved = match (host_header, uri_authority) {
        (None, None) => return Err(HostCheckError::MissingHost),
        (Some(host), None) => {
            AllowedHost::parse(host).map_err(|_| HostCheckError::MalformedHost)?
        }
        (None, Some(authority)) => {
            AllowedHost::parse(authority).map_err(|_| HostCheckError::MalformedHost)?
        }
        (Some(host), Some(authority)) => {
            let parsed_host =
                AllowedHost::parse(host).map_err(|_| HostCheckError::MalformedHost)?;
            let parsed_authority =
                AllowedHost::parse(authority).map_err(|_| HostCheckError::MalformedHost)?;
            if parsed_host != parsed_authority {
                return Err(HostCheckError::HostAuthorityMismatch);
            }
            parsed_host
        }
    };

    if allowed.iter().any(|entry| entry == &resolved) {
        Ok(resolved)
    } else {
        Err(HostCheckError::HostNotAllowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_host_and_authority_evaluation() {
        let allowed = parse_allowed_hosts(&["API.Example.COM", "[::1]:8443"]).expect("allowed");
        assert_eq!(
            evaluate_host_and_authority(Some("api.example.com"), None, &allowed)
                .expect("http1")
                .as_str(),
            "api.example.com"
        );
        assert_eq!(
            evaluate_host_and_authority(None, Some("[::1]:8443"), &allowed)
                .expect("http2")
                .as_str(),
            "[::1]:8443"
        );
        assert_eq!(
            evaluate_host_and_authority(None, None, &allowed),
            Err(HostCheckError::MissingHost)
        );
        assert_eq!(
            evaluate_host_and_authority(Some("api.example.com"), Some("[::1]:8443"), &allowed),
            Err(HostCheckError::HostAuthorityMismatch)
        );
        assert_eq!(
            evaluate_host_and_authority(Some("evil.example.com"), None, &allowed),
            Err(HostCheckError::HostNotAllowed)
        );
    }
}
