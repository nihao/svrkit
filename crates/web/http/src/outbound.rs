//! Fail-closed syntactic outbound URL policy for webhook and external provider delivery.
//!
//! This policy guards against accidental plaintext HTTP, embedded credentials (`userinfo@`),
//! loopback/private IP literals, and unapproved hostnames before any outbound HTTP call is made.
//! Note: DNS-rebinding defenses at socket connect time remain the responsibility of network
//! egress controls or a resolving connector.

use core::net::{Ipv4Addr, Ipv6Addr};
use std::collections::BTreeSet;

/// Errors returned when an outbound URL violates [`OutboundUrlPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutboundUrlError {
    #[error("outbound URL is syntactically invalid: {0}")]
    InvalidSyntax(&'static str),
    #[error("plaintext http:// scheme is disallowed by outbound URL policy")]
    HttpsRequired,
    #[error("outbound host `{host}` is a disallowed loopback, link-local, or private address")]
    PrivateOrLoopbackHost { host: String },
    #[error("outbound host `{host}` is not permitted by allowlist")]
    HostNotAllowed { host: String },
}

/// Fail-closed syntactic egress policy checked prior to outbound HTTP/webhook requests.
///
/// By default (`OutboundUrlPolicy::default()`):
/// - Requires `https://`.
/// - Rejects loopback, link-local, private, and unspecified IP literals plus `localhost`/`.local`.
/// - Denies all hosts unless explicitly added via [`Self::allow_host`],
///   [`Self::allow_host_suffix`], or [`Self::allow_any_public_host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundUrlPolicy {
    require_https: bool,
    deny_private_and_loopback: bool,
    allow_any_public: bool,
    allowed_hosts: BTreeSet<String>,
    allowed_suffixes: BTreeSet<String>,
}

impl Default for OutboundUrlPolicy {
    fn default() -> Self {
        Self {
            require_https: true,
            deny_private_and_loopback: true,
            allow_any_public: false,
            allowed_hosts: BTreeSet::new(),
            allowed_suffixes: BTreeSet::new(),
        }
    }
}

impl OutboundUrlPolicy {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Allows an exact lowercase hostname (for example `"hooks.slack.com"`).
    #[must_use]
    pub fn allow_host(mut self, host: impl Into<String>) -> Self {
        let normalized = host.into().trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            self.allowed_hosts.insert(normalized);
        }
        self
    }

    /// Allows any subdomain matching `.suffix` (and the apex `suffix` itself).
    #[must_use]
    pub fn allow_host_suffix(mut self, suffix: impl Into<String>) -> Self {
        let normalized = suffix
            .into()
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if !normalized.is_empty() {
            self.allowed_suffixes.insert(normalized);
        }
        self
    }

    /// Permits any public host (still enforcing `https://` and private/loopback rejection unless
    /// explicitly relaxed).
    #[must_use]
    pub const fn allow_any_public_host(mut self) -> Self {
        self.allow_any_public = true;
        self
    }

    /// Permits `http://` endpoints (intended for local testing or trusted private meshes).
    #[must_use]
    pub const fn with_require_https(mut self, require_https: bool) -> Self {
        self.require_https = require_https;
        self
    }

    /// Controls whether loopback/private/link-local IP literals and `localhost` are rejected.
    #[must_use]
    pub const fn with_deny_private_and_loopback(mut self, deny: bool) -> Self {
        self.deny_private_and_loopback = deny;
        self
    }

    /// Validates `raw_url` against this policy and returns the normalized lowercase host.
    pub fn check_url(&self, raw_url: &str) -> Result<String, OutboundUrlError> {
        if raw_url.is_empty() || raw_url.chars().any(char::is_control) {
            return Err(OutboundUrlError::InvalidSyntax(
                "URL must be non-empty and contain no control characters",
            ));
        }

        let (scheme, rest) = raw_url
            .split_once("://")
            .ok_or(OutboundUrlError::InvalidSyntax("missing scheme://"))?;

        let scheme_lower = scheme.to_ascii_lowercase();
        match scheme_lower.as_str() {
            "https" => {}
            "http" => {
                if self.require_https {
                    return Err(OutboundUrlError::HttpsRequired);
                }
            }
            _ => {
                return Err(OutboundUrlError::InvalidSyntax(
                    "only http and https schemes are supported",
                ));
            }
        }

        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err(OutboundUrlError::InvalidSyntax("missing authority host"));
        }
        if authority.contains('@') {
            return Err(OutboundUrlError::InvalidSyntax(
                "embedded userinfo is forbidden",
            ));
        }

        let host = extract_host(authority)?;
        if host.is_empty() {
            return Err(OutboundUrlError::InvalidSyntax("empty host"));
        }

        if self.deny_private_and_loopback && is_private_or_loopback_host(&host) {
            return Err(OutboundUrlError::PrivateOrLoopbackHost { host });
        }

        let allowed = self.allow_any_public
            || self.allowed_hosts.contains(&host)
            || self.allowed_suffixes.iter().any(|suffix| {
                host == *suffix
                    || (host.len() > suffix.len()
                        && host.ends_with(suffix.as_str())
                        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
            });

        if !allowed {
            return Err(OutboundUrlError::HostNotAllowed { host });
        }

        Ok(host)
    }
}

fn extract_host(authority: &str) -> Result<String, OutboundUrlError> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((addr, after)) = bracketed.split_once(']') else {
            return Err(OutboundUrlError::InvalidSyntax("unclosed IPv6 bracket"));
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(OutboundUrlError::InvalidSyntax("invalid IPv6 authority"));
            };
            if port_str.parse::<u16>().is_err() {
                return Err(OutboundUrlError::InvalidSyntax("invalid port"));
            }
        }
        return Ok(addr.to_ascii_lowercase());
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port_str) = port
        && port_str.parse::<u16>().is_err()
    {
        return Err(OutboundUrlError::InvalidSyntax("invalid port"));
    }
    Ok(host.trim_end_matches('.').to_ascii_lowercase())
}

fn is_private_or_loopback_host(host: &str) -> bool {
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return is_non_public_v4(ip);
    }
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        if let Some(mapped) = ip.to_ipv4_mapped() {
            return is_non_public_v4(mapped);
        }
        let seg0 = ip.segments()[0];
        let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
        let is_link_local = (seg0 & 0xffc0) == 0xfe80;
        return ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || is_unique_local
            || is_link_local;
    }
    false
}

const fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    let is_cgnat = a == 100 && (b & 0b1100_0000) == 64;
    let is_current_net = a == 0;
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || is_cgnat
        || is_current_net
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_denies_all_until_explicitly_allowed() {
        let policy = OutboundUrlPolicy::default();
        assert_eq!(
            policy.check_url("https://hooks.slack.com/services/T/B/X"),
            Err(OutboundUrlError::HostNotAllowed {
                host: "hooks.slack.com".to_owned()
            })
        );
    }

    #[test]
    fn enforces_https_private_ip_and_suffix_allowlist() {
        let policy = OutboundUrlPolicy::default()
            .allow_host("hooks.slack.com")
            .allow_host_suffix("feishu.cn");

        assert_eq!(
            policy.check_url("https://hooks.slack.com/services/1"),
            Ok("hooks.slack.com".to_owned())
        );
        assert_eq!(
            policy.check_url("https://open.feishu.cn/open-apis/bot/v2/hook/1"),
            Ok("open.feishu.cn".to_owned())
        );
        assert_eq!(
            policy.check_url("http://hooks.slack.com/services/1"),
            Err(OutboundUrlError::HttpsRequired)
        );
        assert!(matches!(
            policy.check_url("https://127.0.0.1/hook"),
            Err(OutboundUrlError::PrivateOrLoopbackHost { .. })
        ));
        assert!(matches!(
            policy.check_url("https://169.254.169.254/latest/meta-data"),
            Err(OutboundUrlError::PrivateOrLoopbackHost { .. })
        ));
        assert!(matches!(
            policy.check_url("https://[::1]:8443/hook"),
            Err(OutboundUrlError::PrivateOrLoopbackHost { .. })
        ));
        assert!(matches!(
            policy.check_url("https://user:pass@hooks.slack.com/x"),
            Err(OutboundUrlError::InvalidSyntax(_))
        ));
    }
}
