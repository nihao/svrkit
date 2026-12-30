//! Fail-closed outbound URL policy for webhook, OIDC, and external provider delivery.
//!
//! Guards against accidental plaintext HTTP, embedded credentials (`userinfo@`),
//! backslash/parser smuggling, obfuscated IP literals, non-global/reserved IPv4 & IPv6 ranges,
//! and unapproved hostnames before any outbound HTTP call is made.
//! When attached to [`crate::HttpClientConfig::outbound_policy`] or
//! `OidcHttpConfig::outbound_policy`, [`crate::PolicyDnsResolver`] also re-verifies resolved
//! socket IPs after DNS lookup (DNS-rebinding defense) and re-checks every redirect hop.

use core::net::{Ipv4Addr, Ipv6Addr};
use std::collections::BTreeSet;

use url::{Host, Url};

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
/// - Rejects loopback, link-local, private, and reserved/non-global IP literals plus
///   `localhost`/`.local`/`.internal`.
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
        if raw_url.contains('\\') {
            return Err(OutboundUrlError::InvalidSyntax(
                "URL must not contain backslashes",
            ));
        }

        // Require explicit `scheme://` authority separator (reject WHATWG scheme-relative
        // repair like `https:host/path`) and reject raw bare userinfo (`https://@host`) or `%`
        // in the raw authority before WHATWG normalization.
        let Some((_, rest)) = raw_url.split_once("://") else {
            return Err(OutboundUrlError::InvalidSyntax("missing scheme://"));
        };
        let raw_authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if raw_authority.contains('@') {
            return Err(OutboundUrlError::InvalidSyntax(
                "embedded userinfo is forbidden",
            ));
        }
        if raw_authority.contains('%') {
            return Err(OutboundUrlError::InvalidSyntax(
                "percent-encoding or IPv6 zone IDs are forbidden in host authority",
            ));
        }

        let parsed =
            Url::parse(raw_url).map_err(|_| OutboundUrlError::InvalidSyntax("malformed URL"))?;

        match parsed.scheme() {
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

        if parsed.cannot_be_a_base() {
            return Err(OutboundUrlError::InvalidSyntax(
                "opaque URLs without authority are forbidden",
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(OutboundUrlError::InvalidSyntax(
                "embedded userinfo is forbidden",
            ));
        }
        if parsed.port() == Some(0) {
            return Err(OutboundUrlError::InvalidSyntax("port 0 is forbidden"));
        }

        let Some(parsed_host) = parsed.host() else {
            return Err(OutboundUrlError::InvalidSyntax("missing host"));
        };

        let host = match parsed_host {
            Host::Ipv4(ip) => {
                let host_str = ip.to_string();
                if self.deny_private_and_loopback && is_non_public_v4(ip) {
                    return Err(OutboundUrlError::PrivateOrLoopbackHost { host: host_str });
                }
                host_str
            }
            Host::Ipv6(ip) => {
                let host_str = ip.to_string();
                if self.deny_private_and_loopback && is_non_public_v6(ip) {
                    return Err(OutboundUrlError::PrivateOrLoopbackHost { host: host_str });
                }
                host_str
            }
            Host::Domain(domain) => {
                if domain.contains('%') {
                    return Err(OutboundUrlError::InvalidSyntax(
                        "percent-encoded hostnames are forbidden",
                    ));
                }
                let host_str = domain.trim_end_matches('.').to_ascii_lowercase();
                if host_str.is_empty() {
                    return Err(OutboundUrlError::InvalidSyntax("empty host"));
                }
                if self.deny_private_and_loopback && is_private_or_loopback_domain(&host_str) {
                    return Err(OutboundUrlError::PrivateOrLoopbackHost { host: host_str });
                }
                host_str
            }
        };

        let allowed = self.allow_any_public
            || self.allowed_hosts.contains(&host)
            || self.allowed_suffixes.iter().any(|suffix| {
                host == *suffix
                    || host
                        .strip_suffix(suffix.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            });

        if !allowed {
            return Err(OutboundUrlError::HostNotAllowed { host });
        }

        Ok(host)
    }
}

fn is_private_or_loopback_domain(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
}

const fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_current_net = a == 0;
    let is_cgnat = a == 100 && (b & 0b1100_0000) == 64;
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;
    let is_benchmarking = a == 198 && (b == 18 || b == 19);
    let is_reserved_future = a >= 240;
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || is_current_net
        || is_cgnat
        || is_ietf_protocol
        || is_benchmarking
        || is_reserved_future
}

const fn is_non_public_v6(ip: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, _, _] = ip.segments();
    let is_unique_local = (s0 & 0xfe00) == 0xfc00;
    let is_link_local = (s0 & 0xffc0) == 0xfe80;
    let is_site_local = (s0 & 0xffc0) == 0xfec0;
    let is_ipv4_mapped = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff;
    let is_ipv4_compatible = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    let is_ipv4_translated = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0;
    let is_nat64_well_known =
        s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    let is_nat64_local = s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001;
    let is_discard_only = s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0;
    let is_teredo = s0 == 0x2001 && s1 == 0x0000;
    let is_benchmarking = s0 == 0x2001 && s1 == 0x0002 && s2 == 0;
    let is_documentation = s0 == 0x2001 && s1 == 0x0db8;
    let is_6to4 = s0 == 0x2002;

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_ipv4_mapped
        || is_ipv4_compatible
        || is_ipv4_translated
        || is_nat64_well_known
        || is_nat64_local
        || is_discard_only
        || is_teredo
        || is_benchmarking
        || is_documentation
        || is_6to4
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

    #[test]
    fn blocks_obfuscated_ips_backslashes_zone_ids_and_reserved_cidrs() {
        let policy = OutboundUrlPolicy::default().allow_any_public_host();

        // Syntax smuggling / userinfo / port 0 / zone IDs
        for invalid in [
            "https://hooks.slack.com\\@127.0.0.1/x",
            "https://@hooks.slack.com/x",
            "https://hooks.slack.com:0/x",
            "https://[fe80::1%25eth0]/x",
            "https://[fe80::1%eth0]/x",
            "https:hooks.slack.com/x",
        ] {
            assert!(
                matches!(
                    policy.check_url(invalid),
                    Err(OutboundUrlError::InvalidSyntax(_))
                ),
                "expected InvalidSyntax for {invalid}"
            );
        }

        // Obfuscated loopback and non-global IPv4/IPv6 ranges
        for blocked in [
            "https://0x7f000001/hook",
            "https://2130706433/hook",
            "https://0177.0.0.1/hook",
            "https://127.1/hook",
            "https://100.64.0.1/hook",
            "https://192.0.0.1/hook",
            "https://198.18.0.1/hook",
            "https://192.0.2.1/hook",
            "https://198.51.100.1/hook",
            "https://203.0.113.1/hook",
            "https://240.0.0.1/hook",
            "https://255.255.255.255/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:8.8.8.8]/hook",
            "https://[fc00::1]/hook",
            "https://[fe80::1]/hook",
            "https://[2001:db8::1]/hook",
            "https://[64:ff9b::127.0.0.1]/hook",
            "https://[64:ff9b:1::1]/hook",
            "https://[2002:7f00:0001::1]/hook",
            "https://[2001::1]/hook",
        ] {
            assert!(
                matches!(
                    policy.check_url(blocked),
                    Err(OutboundUrlError::PrivateOrLoopbackHost { .. })
                ),
                "expected PrivateOrLoopbackHost for {blocked}"
            );
        }

        // Legitimate public IPv4 & IPv6 still allowed under allow_any_public_host
        assert_eq!(
            policy.check_url("https://93.184.216.34/hook"),
            Ok("93.184.216.34".to_owned())
        );
        assert_eq!(
            policy.check_url("https://[2606:2800:220:1:248:1893:25c8:1946]/hook"),
            Ok("2606:2800:220:1:248:1893:25c8:1946".to_owned())
        );
    }
}
