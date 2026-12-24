//! Strict pure browser origin (`scheme://host[:port]`) parsing and TLS policy validation.
//!
//! Uses only `core::net` address parsers with zero I/O or external URL dependencies.

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// TLS requirement for allowed CORS / browser origins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginTlsPolicy {
    RequireHttps,
    AllowHttp,
}

/// Errors returned by [`PureOrigin::parse`] and [`validate_allowed_origins`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OriginValidationError {
    #[error("allowed origin list cannot be empty")]
    Empty,
    #[error("invalid origin URL `{origin}`")]
    InvalidUrl { origin: String },
    #[error("origin `{origin}` must not contain path, query, fragment, or userinfo")]
    NotPureOrigin { origin: String },
    #[error("production origin `{origin}` must use https://")]
    InsecureProductionOrigin { origin: String },
}

/// Validated pure browser origin strictly matching `scheme://host[:port]` (`http` or `https`).
///
/// Rejects paths (including trailing `/`), userinfo (`user@`), query strings (`?`), fragments
/// (`#`), empty hosts, invalid ports, invalid IP literals, and non-visible ASCII bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PureOrigin {
    raw: String,
    is_https: bool,
    host_start: usize,
    host_end: usize,
    port: Option<u16>,
}

impl PureOrigin {
    /// Parses `origin` enforcing `tls_policy`.
    pub fn parse(origin: &str, tls_policy: OriginTlsPolicy) -> Result<Self, OriginValidationError> {
        if origin.is_empty() || !origin.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        }

        let Some((scheme, rest)) = origin.split_once("://") else {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        };

        let is_https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        };

        if rest.is_empty() {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        }

        let (authority, suffix) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };

        let (has_userinfo, host_port) = match authority.rsplit_once('@') {
            Some((_, hp)) => (true, hp),
            None => (false, authority),
        };

        let Some((host, port)) = parse_host_port(host_port) else {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        };

        if has_userinfo || !suffix.is_empty() {
            return Err(OriginValidationError::NotPureOrigin {
                origin: origin.to_owned(),
            });
        }

        if matches!(tls_policy, OriginTlsPolicy::RequireHttps) && !is_https {
            return Err(OriginValidationError::InsecureProductionOrigin {
                origin: origin.to_owned(),
            });
        }

        let scheme_canonical = if is_https { "https" } else { "http" };
        let host_canonical = host.to_ascii_lowercase();
        let host_start = scheme_canonical.len() + 3;
        let host_end = host_start + host_canonical.len();
        let mut raw = String::with_capacity(origin.len());
        raw.push_str(scheme_canonical);
        raw.push_str("://");
        raw.push_str(&host_canonical);
        if let Some(p) = port {
            raw.push(':');
            raw.push_str(&p.to_string());
        }

        Ok(Self {
            raw,
            is_https,
            host_start,
            host_end,
            port,
        })
    }

    /// Parses either `http://` or `https://` pure origin (`OriginTlsPolicy::AllowHttp`).
    pub fn parse_any(origin: &str) -> Result<Self, OriginValidationError> {
        Self::parse(origin, OriginTlsPolicy::AllowHttp)
    }

    /// Returns the canonical lowercase origin string (`scheme://host[:port]`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns `"https"` or `"http"`.
    #[must_use]
    pub const fn scheme(&self) -> &'static str {
        if self.is_https { "https" } else { "http" }
    }

    /// Returns `true` when the origin uses `https://`.
    #[must_use]
    pub const fn is_https(&self) -> bool {
        self.is_https
    }

    /// Returns the normalized host portion (bracketed for IPv6 literals, e.g. `"[::1]"`).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.raw[self.host_start..self.host_end]
    }

    /// Returns the explicit port if present.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Consumes the origin and returns the canonical `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.raw
    }
}

impl fmt::Display for PureOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for PureOrigin {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl FromStr for PureOrigin {
    type Err = OriginValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_any(s)
    }
}

impl Serialize for PureOrigin {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for PureOrigin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_any(&raw).map_err(serde::de::Error::custom)
    }
}

/// Strictly parses a non-empty list of pure browser origins under `tls_policy`.
pub fn parse_allowed_origins<S: AsRef<str>>(
    origins: &[S],
    tls_policy: OriginTlsPolicy,
) -> Result<Vec<PureOrigin>, OriginValidationError> {
    if origins.is_empty() {
        return Err(OriginValidationError::Empty);
    }
    let mut parsed = Vec::with_capacity(origins.len());
    for origin in origins {
        parsed.push(PureOrigin::parse(origin.as_ref(), tls_policy)?);
    }
    Ok(parsed)
}

/// Strictly validates a non-empty list of pure browser origins (`scheme://host[:port]`).
pub fn validate_allowed_origins(
    origins: &[String],
    tls_policy: OriginTlsPolicy,
) -> Result<(), OriginValidationError> {
    parse_allowed_origins(origins, tls_policy).map(|_| ())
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
    fn pure_origin_parses_canonical_origins_and_extracts_parts() {
        let o1 = PureOrigin::parse(
            "HTTPS://App.Example.COM:8443",
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap();
        assert_eq!(o1.as_str(), "https://app.example.com:8443");
        assert_eq!(o1.scheme(), "https");
        assert!(o1.is_https());
        assert_eq!(o1.host(), "app.example.com");
        assert_eq!(o1.port(), Some(8443));

        let o2 =
            PureOrigin::parse("https://[2001:DB8::1]:8443", OriginTlsPolicy::RequireHttps).unwrap();
        assert_eq!(o2.host(), "[2001:db8::1]");
        assert_eq!(o2.port(), Some(8443));

        let o3: PureOrigin = "http://127.0.0.1:3000".parse().unwrap();
        assert!(!o3.is_https());
        assert_eq!(o3.host(), "127.0.0.1");
        assert_eq!(o3.port(), Some(3000));

        let parsed = parse_allowed_origins(
            &["https://a.example.com", "https://[::1]:8443"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap();
        assert_eq!(parsed.len(), 2);

        // Round-trip serde validates on deserialize.
        let json = serde_json::to_string(&o1).unwrap();
        assert_eq!(json, r#""https://app.example.com:8443""#);
        assert_eq!(serde_json::from_str::<PureOrigin>(&json).unwrap(), o1);
        assert!(serde_json::from_str::<PureOrigin>(r#""https://example.com/path""#).is_err());
    }

    #[test]
    fn validate_allowed_origins_matches_strict_matrix() {
        assert_eq!(
            validate_allowed_origins(&[], OriginTlsPolicy::RequireHttps),
            Err(OriginValidationError::Empty)
        );

        assert!(
            validate_allowed_origins(
                &[
                    "https://app.example.com".into(),
                    "https://app.example.com:8443".into(),
                    "https://127.0.0.1:8443".into(),
                    "https://[::1]:8443".into(),
                    "https://[::1]".into(),
                ],
                OriginTlsPolicy::RequireHttps,
            )
            .is_ok()
        );

        assert_eq!(
            validate_allowed_origins(
                &["http://app.example.com".into()],
                OriginTlsPolicy::RequireHttps,
            ),
            Err(OriginValidationError::InsecureProductionOrigin {
                origin: "http://app.example.com".into(),
            })
        );

        for not_pure in [
            "https://@example.com",
            "https://user:pass@example.com",
            "https://user@example.com",
            "https://example.com/",
            "https://example.com/api",
            "https://example.com?a=1",
            "https://example.com#frag",
        ] {
            assert_eq!(
                PureOrigin::parse(not_pure, OriginTlsPolicy::RequireHttps),
                Err(OriginValidationError::NotPureOrigin {
                    origin: not_pure.into(),
                }),
                "expected NotPureOrigin for {not_pure}"
            );
        }

        for invalid in [
            "",
            "not-a-url",
            "ftp://example.com",
            "https://",
            "https:///path",
            "https://user:pass@",
            "https://example.com:",
            "https://example.com:0",
            "https://example.com:99999",
            "https://example.com:80:80",
            "https://bad host.example.com",
            "https://[not-ipv6]",
            "https://::1",
            "https://999.999.999.999",
            "https://-leading-dash.example.com",
            "https://trailing-dash-.example.com",
            "https://example..com",
            "https://example.com.",
            "https://example.com\\path",
            " https://example.com",
            "https://example.com ",
        ] {
            assert_eq!(
                PureOrigin::parse(invalid, OriginTlsPolicy::AllowHttp),
                Err(OriginValidationError::InvalidUrl {
                    origin: invalid.into(),
                }),
                "expected InvalidUrl for {invalid}"
            );
        }
    }
}
