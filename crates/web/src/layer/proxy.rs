//! Pure zero-I/O trusted reverse-proxy CIDR matching and right-hand `X-Forwarded-For` client IP
//! extraction value objects ([`CidrRange`], [`PeerIp`], [`TrustedProxyPolicy`]).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use http::HeaderMap;

pub(crate) const HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Error returned when parsing a [`CidrRange`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CidrParseError {
    #[error("invalid IP address in CIDR `{input}`")]
    InvalidIp { input: String },
    #[error("invalid prefix length `{prefix}` for address family")]
    InvalidPrefixLength { prefix: String },
}

/// IPv4 or IPv6 CIDR network range used by [`TrustedProxyPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CidrRange {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrRange {
    /// Creates an IPv4 CIDR range (`prefix_len` must be `0..=32`).
    pub fn ipv4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, CidrParseError> {
        if prefix_len > 32 {
            return Err(CidrParseError::InvalidPrefixLength {
                prefix: prefix_len.to_string(),
            });
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX
                .checked_shl(u32::from(32 - prefix_len))
                .unwrap_or(0)
        };
        Ok(Self::V4 {
            network: u32::from(addr) & mask,
            mask,
        })
    }

    /// Creates an IPv6 CIDR range (`prefix_len` must be `0..=128`).
    pub fn ipv6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, CidrParseError> {
        if prefix_len > 128 {
            return Err(CidrParseError::InvalidPrefixLength {
                prefix: prefix_len.to_string(),
            });
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u128::MAX
                .checked_shl(u32::from(128 - prefix_len))
                .unwrap_or(0)
        };
        Ok(Self::V6 {
            network: u128::from(addr) & mask,
            mask,
        })
    }

    /// Creates an exact single-host CIDR range (`/32` for IPv4, `/128` for IPv6).
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => Self::V4 {
                network: u32::from(v4),
                mask: u32::MAX,
            },
            IpAddr::V6(v6) => Self::V6 {
                network: u128::from(v6),
                mask: u128::MAX,
            },
        }
    }

    /// Parses either a CIDR string (`"10.0.0.0/8"`, `"fd00::/8"`) or a single IP literal
    /// (`"127.0.0.1"`, `"::1"`).
    pub fn parse(raw: &str) -> Result<Self, CidrParseError> {
        let trimmed = raw.trim();
        let Some((ip_part, prefix_part)) = trimmed.split_once('/') else {
            let ip: IpAddr = trimmed.parse().map_err(|_| CidrParseError::InvalidIp {
                input: trimmed.to_owned(),
            })?;
            return Ok(Self::from_ip(ip));
        };
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| CidrParseError::InvalidIp {
                input: trimmed.to_owned(),
            })?;
        let prefix: u8 =
            prefix_part
                .trim()
                .parse()
                .map_err(|_| CidrParseError::InvalidPrefixLength {
                    prefix: prefix_part.trim().to_owned(),
                })?;
        match ip {
            IpAddr::V4(v4) => Self::ipv4(v4, prefix),
            IpAddr::V6(v6) => Self::ipv6(v6, prefix),
        }
    }

    /// Returns `true` when `ip` falls inside this CIDR range (normalizing IPv4-mapped IPv6).
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Request extension carrying the direct TCP peer IP address for [`TrustedProxyPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerIp(pub IpAddr);

/// Right-hand trusted-proxy client IP extraction policy.
///
/// By default ([`TrustedProxyPolicy::direct`]), `X-Forwarded-For` is **never** trusted and the
/// direct peer socket IP is returned. When reverse proxies are configured, `X-Forwarded-For` is
/// walked strictly from **right to left**, skipping at most `trusted_hops` trusted proxy
/// addresses/CIDRs so attacker-injected leftmost `X-Forwarded-For` entries can never spoof a
/// client IP.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrustedProxyPolicy {
    trusted_proxies: Vec<CidrRange>,
    trusted_hops: usize,
}

impl TrustedProxyPolicy {
    /// Default fail-closed policy that ignores `X-Forwarded-For` and always uses peer socket IP.
    #[must_use]
    pub const fn direct() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            trusted_hops: 0,
        }
    }

    /// Opt-in preset trusting a single local reverse proxy on loopback (`127.0.0.0/8`, `::1/128`,
    /// `trusted_hops = 1`), suitable for co-located Caddy / Nginx TLS termination.
    #[must_use]
    pub fn loopback() -> Self {
        Self {
            trusted_proxies: vec![
                CidrRange::V4 {
                    network: u32::from(Ipv4Addr::new(127, 0, 0, 0)),
                    mask: 0xff00_0000,
                },
                CidrRange::V6 {
                    network: u128::from(Ipv6Addr::LOCALHOST),
                    mask: u128::MAX,
                },
            ],
            trusted_hops: 1,
        }
    }

    /// Creates a policy trusting up to `trusted_hops` reverse proxy hops matching `trusted_proxies`.
    ///
    /// - `trusted_hops == 0` or empty `trusted_proxies` behaves identically to [`Self::direct`].
    /// - `trusted_hops == 1` trusts a single direct reverse proxy (`peer_ip`) and returns the
    ///   rightmost `X-Forwarded-For` entry appended by that proxy.
    /// - `trusted_hops == N` skips up to `N - 1` additional trusted proxy entries inside
    ///   `X-Forwarded-For` walking from right to left.
    #[must_use]
    pub const fn new(trusted_proxies: Vec<CidrRange>, trusted_hops: usize) -> Self {
        Self {
            trusted_proxies,
            trusted_hops,
        }
    }

    /// Returns `true` if `ip` matches any configured trusted proxy CIDR.
    #[must_use]
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|cidr| cidr.contains(ip))
    }

    /// Returns the configured trusted proxy CIDR allowlist.
    #[must_use]
    pub fn trusted_proxies(&self) -> &[CidrRange] {
        &self.trusted_proxies
    }

    /// Returns the configured maximum trusted proxy hops.
    #[must_use]
    pub const fn trusted_hops(&self) -> usize {
        self.trusted_hops
    }

    /// Extracts the effective client IP address from `headers` and direct TCP `peer_ip`.
    ///
    /// - If `trusted_hops == 0` or `peer_ip` is not in `trusted_proxies`, returns `peer_ip`
    ///   without inspecting `X-Forwarded-For`.
    /// - If `peer_ip` is `None`, fails closed and returns `None` (cannot prove the request
    ///   arrived via a trusted proxy).
    #[must_use]
    pub fn extract_client_ip(
        &self,
        headers: &HeaderMap,
        peer_ip: Option<IpAddr>,
    ) -> Option<IpAddr> {
        let peer = normalize_ip(peer_ip?);
        if self.trusted_hops == 0 || !self.is_trusted(peer) {
            return Some(peer);
        }

        let mut xff_tokens: Vec<&str> = Vec::new();
        for hv in headers.get_all(HEADER_X_FORWARDED_FOR) {
            let Ok(raw) = hv.to_str() else {
                // Malformed non-ASCII X-Forwarded-For header: fail closed to peer IP.
                return Some(peer);
            };
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    xff_tokens.push(trimmed);
                }
            }
        }

        if xff_tokens.is_empty() {
            return Some(peer);
        }

        // Direct TCP peer counts as trusted hop #1.
        let mut hops_used: usize = 1;
        let mut last_valid = peer;

        for token in xff_tokens.into_iter().rev() {
            let Ok(parsed) = token.parse::<IpAddr>() else {
                // Stop immediately on unparseable hop; never trust entries further left.
                return Some(last_valid);
            };
            let ip = normalize_ip(parsed);
            if hops_used < self.trusted_hops && self.is_trusted(ip) {
                hops_used = hops_used.saturating_add(1);
                last_valid = ip;
                continue;
            }
            return Some(ip);
        }

        Some(last_valid)
    }
}
