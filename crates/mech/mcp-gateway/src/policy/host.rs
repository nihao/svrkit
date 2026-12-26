//! Pure `Host` / HTTP/2 `:authority` parsing and allowlist evaluation (`SK-AR-02`).

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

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
        &self.raw[..self.host_end]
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
///
/// - Missing both `host_header` and `uri_authority` -> [`HostCheckError::MissingHost`].
/// - Malformed syntax (userinfo, path, invalid host/port) -> [`HostCheckError::MalformedHost`].
/// - Both present and canonically unequal -> [`HostCheckError::HostAuthorityMismatch`].
/// - Not present in `allowed` -> [`HostCheckError::HostNotAllowed`].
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

fn parse_host_port(host_port: &str) -> Option<(&str, Option<u16>)> {
    if host_port.is_empty() {
        return None;
    }

    if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6_str, remainder) = after_open.split_once(']')?;
        if ipv6_str.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let bracketed_host = &host_port[..ipv6_str.len() + 2];
        let port = match remainder {
            "" => None,
            _ => Some(parse_port(remainder.strip_prefix(':')?)?),
        };
        return Some((bracketed_host, port));
    }

    let (host, port_opt) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(parse_port(p)?)),
        None => (host_port, None),
    };

    if !is_valid_host(host) {
        return None;
    }

    Some((host, port_opt))
}

fn parse_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels
        .iter()
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && label
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_host_parses_valid_hosts_and_rejects_malformed() {
        let h1 = AllowedHost::parse("API.Example.COM:8443").expect("valid host");
        assert_eq!(h1.as_str(), "api.example.com:8443");
        assert_eq!(h1.host(), "api.example.com");
        assert_eq!(h1.port(), Some(8443));

        let h2 = AllowedHost::parse("[2001:DB8::1]:443").expect("valid ipv6");
        assert_eq!(h2.as_str(), "[2001:db8::1]:443");
        assert_eq!(h2.host(), "[2001:db8::1]");
        assert_eq!(h2.port(), Some(443));

        let h3 = AllowedHost::parse("127.0.0.1").expect("valid ipv4");
        assert_eq!(h3.as_str(), "127.0.0.1");
        assert_eq!(h3.port(), None);

        assert_eq!(
            parse_allowed_hosts::<&str>(&[]),
            Err(HostValidationError::Empty)
        );

        for bad in [
            "",
            " api.example.com",
            "api.example.com ",
            "https://api.example.com",
            "user@api.example.com",
            "api.example.com/mcp",
            "api.example.com?x=1",
            "api.example.com#frag",
            "api.example.com:",
            "api.example.com:0",
            "api.example.com:99999",
            "api.example.com:80:80",
            "::1",
            "[bad-ip]",
            "bad..example.com",
            "-lead.example.com",
            "trail-.example.com",
            "api.example.com.",
            "api.example.com\r\n",
        ] {
            assert!(
                AllowedHost::parse(bad).is_err(),
                "expected InvalidHost for `{bad}`"
            );
        }
    }

    #[test]
    fn evaluate_host_and_authority_handles_http1_http2_missing_mismatch_and_allowlist() {
        let allowed = parse_allowed_hosts(&["api.example.com", "[::1]:8443"]).expect("allowed");

        // HTTP/1.1 Host only
        assert_eq!(
            evaluate_host_and_authority(Some("API.Example.COM"), None, &allowed)
                .expect("http1")
                .as_str(),
            "api.example.com"
        );
        // HTTP/2 :authority only
        assert_eq!(
            evaluate_host_and_authority(None, Some("[::1]:8443"), &allowed)
                .expect("http2")
                .as_str(),
            "[::1]:8443"
        );
        // Both present and canonically equal
        assert_eq!(
            evaluate_host_and_authority(Some("api.example.com"), Some("API.EXAMPLE.COM"), &allowed)
                .expect("both")
                .as_str(),
            "api.example.com"
        );

        // Missing both -> explicit rejection
        assert_eq!(
            evaluate_host_and_authority(None, None, &allowed),
            Err(HostCheckError::MissingHost)
        );
        // Host and :authority mismatch -> explicit rejection
        assert_eq!(
            evaluate_host_and_authority(Some("api.example.com"), Some("[::1]:8443"), &allowed),
            Err(HostCheckError::HostAuthorityMismatch)
        );
        // Malformed host or userinfo in :authority -> explicit rejection
        assert_eq!(
            evaluate_host_and_authority(None, Some("user@api.example.com"), &allowed),
            Err(HostCheckError::MalformedHost)
        );
        // Valid syntax but not in allowlist
        assert_eq!(
            evaluate_host_and_authority(Some("evil.example.com"), None, &allowed),
            Err(HostCheckError::HostNotAllowed)
        );
        // Port mismatch is not silently ignored
        assert_eq!(
            evaluate_host_and_authority(Some("api.example.com:443"), None, &allowed),
            Err(HostCheckError::HostNotAllowed)
        );
    }
}
