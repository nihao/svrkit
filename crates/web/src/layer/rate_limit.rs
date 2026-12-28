//! 64-shard, pure-integer, monotonic-clock GCRA (Generic Cell Rate Algorithm) rate limiter with
//! flood-resistant eviction, right-hand trusted-proxy client IP extraction, and zero-`Box::pin`
//! (`pin_project_lite`) Tower middleware.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, header};
use pin_project_lite::pin_project;
use svrkit_core::ApplicationError;
use tower::{Layer, Service};

use crate::layer::context::render_problem_response;

/// Number of independent lock shards backing [`ShardedGcraRateLimiter`].
pub const RATE_LIMIT_SHARDS: usize = 64;
/// Default maximum number of distinct keys tracked across all 64 shards.
pub const DEFAULT_RATE_LIMIT_MAX_KEYS: usize = 10_000;

const NANOS_PER_SEC: u64 = 1_000_000_000;
const NANOS_PER_SEC_U128: u128 = 1_000_000_000;
const HEADER_RATELIMIT_LIMIT: &str = "x-ratelimit-limit";
const HEADER_RATELIMIT_REMAINING: &str = "x-ratelimit-remaining";
const HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";
const MAX_KEY_BYTES: usize = 128;

/// Monotonic nanosecond clock source immune to wall-clock / NTP jumps.
pub trait MonotonicClock: Send + Sync + fmt::Debug + 'static {
    /// Returns monotonic elapsed nanoseconds from an arbitrary fixed epoch.
    fn now_nanos(&self) -> u128;
}

/// System monotonic clock backed by [`std::time::Instant`].
#[derive(Debug, Clone)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemMonotonicClock {
    /// Creates a new [`SystemMonotonicClock`] anchored at `Instant::now()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now_nanos(&self) -> u128 {
        self.origin.elapsed().as_nanos()
    }
}

/// Deterministic manual monotonic clock for unit and property tests.
#[derive(Debug, Clone)]
pub struct ManualMonotonicClock {
    nanos: Arc<AtomicU64>,
}

impl ManualMonotonicClock {
    /// Creates a manual clock initialized to `initial_nanos`.
    #[must_use]
    pub fn new(initial_nanos: u64) -> Self {
        Self {
            nanos: Arc::new(AtomicU64::new(initial_nanos)),
        }
    }

    /// Advances the manual clock by `delta`, saturating at `u64::MAX`.
    pub fn advance(&self, delta: Duration) {
        let delta_ns = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        self.advance_nanos(delta_ns);
    }

    /// Advances the manual clock by `delta_nanos`, saturating at `u64::MAX`.
    pub fn advance_nanos(&self, delta_nanos: u64) {
        let _ = self
            .nanos
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_add(delta_nanos))
            });
    }

    /// Explicitly sets the manual clock timestamp in nanoseconds.
    pub fn set_nanos(&self, nanos: u64) {
        self.nanos.store(nanos, Ordering::Release);
    }
}

impl MonotonicClock for ManualMonotonicClock {
    fn now_nanos(&self) -> u128 {
        u128::from(self.nanos.load(Ordering::Acquire))
    }
}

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

/// Errors returned when constructing [`RateLimitPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RateLimitPolicyError {
    #[error("emission interval must be at least 1 nanosecond")]
    ZeroEmissionInterval,
    #[error("emission interval exceeds maximum representable nanosecond duration")]
    EmissionIntervalOverflow,
    #[error("burst tolerance (burst - 1) * emission_interval overflows u128")]
    BurstToleranceOverflow,
}

/// Immutable, invariant-preserving configuration for [`ShardedGcraRateLimiter`].
///
/// All fields are private so zero rates, `NaN`, or division-by-zero configurations are
/// unrepresentable at compile time and construction time.
#[derive(Clone)]
pub struct RateLimitPolicy {
    emission_interval_ns: NonZeroU64,
    burst: NonZeroU32,
    max_keys: usize,
    clock: Arc<dyn MonotonicClock>,
    include_headers: bool,
}

impl fmt::Debug for RateLimitPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimitPolicy")
            .field("emission_interval_ns", &self.emission_interval_ns)
            .field("burst", &self.burst)
            .field("max_keys", &self.max_keys)
            .field("clock", &self.clock)
            .field("include_headers", &self.include_headers)
            .finish()
    }
}

impl RateLimitPolicy {
    /// Creates a [`RateLimitPolicy`] from integer `requests_per_sec` and `burst` capacity.
    ///
    /// Computes the integer nanosecond emission interval $T = \lceil 10^9 / \text{rate} \rceil$
    /// so actual sustained throughput never exceeds `requests_per_sec`.
    pub fn try_new(
        requests_per_sec: NonZeroU32,
        burst: NonZeroU32,
    ) -> Result<Self, RateLimitPolicyError> {
        let interval_ns = NANOS_PER_SEC.div_ceil(u64::from(requests_per_sec.get()));
        let emission_interval_ns =
            NonZeroU64::new(interval_ns).ok_or(RateLimitPolicyError::ZeroEmissionInterval)?;
        Self::from_emission_interval_ns(emission_interval_ns, burst)
    }

    /// Creates a [`RateLimitPolicy`] from an explicit integer emission interval [`Duration`] and
    /// `burst` capacity (supporting sub-1-RPS rates such as 1 request every 10 seconds without
    /// floating-point arithmetic).
    pub fn from_emission_interval(
        emission_interval: Duration,
        burst: NonZeroU32,
    ) -> Result<Self, RateLimitPolicyError> {
        let raw_ns = u64::try_from(emission_interval.as_nanos())
            .map_err(|_| RateLimitPolicyError::EmissionIntervalOverflow)?;
        let emission_interval_ns =
            NonZeroU64::new(raw_ns).ok_or(RateLimitPolicyError::ZeroEmissionInterval)?;
        Self::from_emission_interval_ns(emission_interval_ns, burst)
    }

    fn from_emission_interval_ns(
        emission_interval_ns: NonZeroU64,
        burst: NonZeroU32,
    ) -> Result<Self, RateLimitPolicyError> {
        let burst_minus_one = u128::from(burst.get().saturating_sub(1));
        let t_ns = u128::from(emission_interval_ns.get());
        let _ = burst_minus_one
            .checked_mul(t_ns)
            .ok_or(RateLimitPolicyError::BurstToleranceOverflow)?;
        Ok(Self {
            emission_interval_ns,
            burst,
            max_keys: DEFAULT_RATE_LIMIT_MAX_KEYS,
            clock: Arc::new(SystemMonotonicClock::new()),
            include_headers: true,
        })
    }

    /// Sets the total maximum number of tracked keys across all 64 shards (clamped to at least
    /// [`RATE_LIMIT_SHARDS`] so every shard has capacity `>= 1`).
    #[must_use]
    pub fn with_max_keys(mut self, max_keys: NonZeroUsize) -> Self {
        self.max_keys = max_keys.get().max(RATE_LIMIT_SHARDS);
        self
    }

    /// Overrides the monotonic clock source (e.g. [`ManualMonotonicClock`] in tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn MonotonicClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Enables or disables `X-RateLimit-Limit` / `X-RateLimit-Remaining` response headers.
    #[must_use]
    pub const fn with_headers(mut self, include_headers: bool) -> Self {
        self.include_headers = include_headers;
        self
    }

    /// Returns the integer nanosecond GCRA emission interval $T$.
    #[must_use]
    pub const fn emission_interval_ns(&self) -> u64 {
        self.emission_interval_ns.get()
    }

    /// Returns the configured burst capacity.
    #[must_use]
    pub const fn burst(&self) -> NonZeroU32 {
        self.burst
    }

    /// Returns the total maximum number of tracked keys across all 64 shards.
    #[must_use]
    pub const fn max_keys(&self) -> usize {
        self.max_keys
    }

    /// Returns whether rate-limit headers are attached to responses.
    #[must_use]
    pub const fn include_headers(&self) -> bool {
        self.include_headers
    }

    #[must_use]
    const fn burst_tolerance_ns(&self) -> u128 {
        (self.burst.get() as u128 - 1) * (self.emission_interval_ns.get() as u128)
    }
}

/// Outcome of a GCRA rate-limit admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed { remaining: u32, limit: u32 },
    Limited { retry_after_secs: u64, limit: u32 },
}

/// Strategy for deriving a bounded rate-limit key from incoming request [`Parts`].
#[derive(Clone)]
pub enum RateLimitKeyExtractor {
    /// Shares one global bucket across all requests.
    Global,
    /// Keys by client IP extracted via right-hand [`TrustedProxyPolicy`] from [`PeerIp`] +
    /// `X-Forwarded-For` (never trusting leftmost attacker-injected `X-Forwarded-For` headers).
    ClientIp(TrustedProxyPolicy),
    /// Keys by a single trusted non-IP header value (e.g. `x-api-key`), bounded to 128 bytes.
    Header(HeaderName),
    /// Keys via a caller-supplied closure, bounded to 128 bytes.
    Custom(Arc<dyn Fn(&Parts) -> String + Send + Sync>),
}

impl fmt::Debug for RateLimitKeyExtractor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str("RateLimitKeyExtractor::Global"),
            Self::ClientIp(policy) => f
                .debug_tuple("RateLimitKeyExtractor::ClientIp")
                .field(policy)
                .finish(),
            Self::Header(name) => f
                .debug_tuple("RateLimitKeyExtractor::Header")
                .field(name)
                .finish(),
            Self::Custom(_) => f.write_str("RateLimitKeyExtractor::Custom(<fn>)"),
        }
    }
}

impl RateLimitKeyExtractor {
    /// Creates a client-IP key extractor governed by `policy`.
    #[must_use]
    pub const fn client_ip(policy: TrustedProxyPolicy) -> Self {
        Self::ClientIp(policy)
    }

    /// Creates a custom key extractor closure.
    #[must_use]
    pub fn custom<F>(f: F) -> Self
    where
        F: Fn(&Parts) -> String + Send + Sync + 'static,
    {
        Self::Custom(Arc::new(f))
    }

    /// Extracts a bounded bucket key from `parts`.
    #[must_use]
    pub fn extract(&self, parts: &Parts) -> String {
        match self {
            Self::Global => "global".to_owned(),
            Self::ClientIp(policy) => {
                let peer_ip = parts.extensions.get::<PeerIp>().map(|p| p.0);
                policy
                    .extract_client_ip(&parts.headers, peer_ip)
                    .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
            }
            Self::Header(name) => parts
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(
                    || "anonymous".to_owned(),
                    |s| truncate_key(s, MAX_KEY_BYTES),
                ),
            Self::Custom(f) => truncate_key(&f(parts), MAX_KEY_BYTES),
        }
    }
}

fn truncate_key(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw.get(..end).unwrap_or("").to_owned()
}

#[derive(Debug)]
struct GcraShard {
    capacity: usize,
    entries: HashMap<String, u128>,
    /// Conservative lower bound on the earliest `tat` among currently stored entries (`0` if empty).
    /// Enables $O(1)$ flood rejection without rescanning when the shard is 100% full of unexpired
    /// active entries.
    next_sweep_ns: u128,
}

impl GcraShard {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            next_sweep_ns: 0,
        }
    }

    fn check(
        &mut self,
        key: &str,
        now_ns: u128,
        t_ns: u128,
        tau_ns: u128,
        burst: u32,
    ) -> RateLimitDecision {
        // 1. Existing key fast path: evaluate GCRA in O(1).
        if let Some(entry_tat) = self.entries.get_mut(key) {
            let current_tat = *entry_tat;
            if current_tat.saturating_sub(now_ns) > tau_ns {
                let allow_at = current_tat.saturating_sub(tau_ns);
                let retry_after_secs = ceil_retry_after_secs(allow_at.saturating_sub(now_ns));
                return RateLimitDecision::Limited {
                    retry_after_secs,
                    limit: burst,
                };
            }
            let new_tat = current_tat.max(now_ns).saturating_add(t_ns);
            *entry_tat = new_tat;
            let remaining = compute_remaining(new_tat, now_ns, t_ns, burst);
            return RateLimitDecision::Allowed {
                remaining,
                limit: burst,
            };
        }

        // 2. Unseen key: if shard is full, evict ONLY expired entries (`tat <= now_ns`).
        //    Never evict an actively rate-limited (`tat > now_ns`) hot key!
        if self.entries.len() >= self.capacity {
            if now_ns >= self.next_sweep_ns {
                self.entries.retain(|_, tat| *tat > now_ns);
                self.next_sweep_ns = self.entries.values().copied().min().unwrap_or(0);
            }
            if self.entries.len() >= self.capacity {
                // Fail-closed overflow: reject uncached flood keys without resetting active keys.
                let retry_after_secs =
                    ceil_retry_after_secs(self.next_sweep_ns.saturating_sub(now_ns));
                return RateLimitDecision::Limited {
                    retry_after_secs,
                    limit: burst,
                };
            }
        }

        // 3. Admit unseen key into available shard slot.
        let new_tat = now_ns.saturating_add(t_ns);
        self.entries.insert(key.to_owned(), new_tat);
        if self.next_sweep_ns == 0 || new_tat < self.next_sweep_ns {
            self.next_sweep_ns = new_tat;
        }
        RateLimitDecision::Allowed {
            remaining: burst.saturating_sub(1),
            limit: burst,
        }
    }
}

fn ceil_retry_after_secs(wait_ns: u128) -> u64 {
    let secs = wait_ns.div_ceil(NANOS_PER_SEC_U128);
    u64::try_from(secs).unwrap_or(u64::MAX).max(1)
}

fn compute_remaining(new_tat: u128, now_ns: u128, t_ns: u128, burst: u32) -> u32 {
    let total_window = u128::from(burst).saturating_mul(t_ns);
    let used = new_tat.saturating_sub(now_ns);
    let avail = total_window.saturating_sub(used);
    let count = avail / t_ns;
    u32::try_from(count)
        .unwrap_or(0)
        .min(burst.saturating_sub(1))
}

/// 64-shard, pure-integer, monotonic-clock GCRA rate limiter.
///
/// Guarantees:
/// - Zero floating-point arithmetic and zero wall-clock vulnerability.
/// - 64 independent lock shards keyed by randomized per-instance SipHash (`RandomState`).
/// - Strictly bounded memory (`tracked_keys() <= config.max_keys()`).
/// - Flood-resistant eviction: actively tracked keys (`tat > now_ns`) are never evicted in favor
///   of unseen flood keys.
#[derive(Clone)]
pub struct ShardedGcraRateLimiter {
    config: RateLimitPolicy,
    key_extractor: RateLimitKeyExtractor,
    hasher: RandomState,
    shards: Arc<Vec<Mutex<GcraShard>>>,
}

impl fmt::Debug for ShardedGcraRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedGcraRateLimiter")
            .field("config", &self.config)
            .field("key_extractor", &self.key_extractor)
            .field("shards", &RATE_LIMIT_SHARDS)
            .field("tracked_keys", &self.tracked_keys())
            .finish()
    }
}

impl ShardedGcraRateLimiter {
    /// Creates a new 64-shard [`ShardedGcraRateLimiter`] from `config` and `key_extractor`.
    #[must_use]
    pub fn new(config: RateLimitPolicy, key_extractor: RateLimitKeyExtractor) -> Self {
        let base = config.max_keys / RATE_LIMIT_SHARDS;
        let rem = config.max_keys % RATE_LIMIT_SHARDS;
        let mut shards = Vec::with_capacity(RATE_LIMIT_SHARDS);
        for i in 0..RATE_LIMIT_SHARDS {
            let cap = base.saturating_add(usize::from(i < rem)).max(1);
            shards.push(Mutex::new(GcraShard::new(cap)));
        }
        Self {
            config,
            key_extractor,
            hasher: RandomState::new(),
            shards: Arc::new(shards),
        }
    }

    fn shard_index(&self, key: &str) -> usize {
        let hash = self.hasher.hash_one(key);
        (hash as usize) & (RATE_LIMIT_SHARDS - 1)
    }

    /// Evaluates GCRA admission for `key` at the current monotonic clock timestamp.
    #[must_use]
    pub fn check_key(&self, key: &str) -> RateLimitDecision {
        let now_ns = self.config.clock.now_nanos();
        self.check_key_at(key, now_ns)
    }

    /// Evaluates GCRA admission for `key` at an explicit nanosecond timestamp `now_ns`.
    #[must_use]
    pub fn check_key_at(&self, key: &str, now_ns: u128) -> RateLimitDecision {
        let idx = self.shard_index(key);
        let t_ns = u128::from(self.config.emission_interval_ns.get());
        let tau_ns = self.config.burst_tolerance_ns();
        let burst = self.config.burst.get();

        let Some(shard_lock) = self.shards.get(idx) else {
            return RateLimitDecision::Limited {
                retry_after_secs: 1,
                limit: burst,
            };
        };
        let mut shard = shard_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shard.check(key, now_ns, t_ns, tau_ns, burst)
    }

    /// Evaluates GCRA admission for request `parts` using the configured [`RateLimitKeyExtractor`].
    #[must_use]
    pub fn check_parts(&self, parts: &Parts) -> RateLimitDecision {
        let key = self.key_extractor.extract(parts);
        self.check_key(&key)
    }

    /// Returns the total number of currently tracked keys across all 64 shards.
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entries
                    .len()
            })
            .sum()
    }

    /// Returns the underlying [`RateLimitPolicy`].
    #[must_use]
    pub const fn config(&self) -> &RateLimitPolicy {
        &self.config
    }

    /// Returns whether rate-limit headers are enabled.
    #[must_use]
    pub const fn include_headers(&self) -> bool {
        self.config.include_headers
    }
}

/// Zero-`Box::pin` Tower [`Layer`] enforcing [`ShardedGcraRateLimiter`], returning RFC 9457
/// `429 RATE_LIMITED` + `Retry-After` + `Cache-Control: no-store` when throttled.
#[derive(Debug, Clone)]
pub struct ShardedGcraRateLimitLayer {
    limiter: ShardedGcraRateLimiter,
}

impl ShardedGcraRateLimitLayer {
    /// Creates a [`ShardedGcraRateLimitLayer`] backed by `limiter`.
    #[must_use]
    pub const fn new(limiter: ShardedGcraRateLimiter) -> Self {
        Self { limiter }
    }
}

impl<S> Layer<S> for ShardedGcraRateLimitLayer {
    type Service = ShardedGcraRateLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ShardedGcraRateLimitService {
            inner,
            limiter: self.limiter.clone(),
        }
    }
}

/// Zero-`Box::pin` Tower [`Service`] produced by [`ShardedGcraRateLimitLayer`].
#[derive(Debug, Clone)]
pub struct ShardedGcraRateLimitService<S> {
    inner: S,
    limiter: ShardedGcraRateLimiter,
}

pin_project! {
    /// Zero-`Box::pin` response future returned by [`ShardedGcraRateLimitService`].
    #[project = RateLimitFutureProj]
    pub enum ShardedGcraRateLimitFuture<F, ResBody> {
        /// Immediate `429 TOO_MANY_REQUESTS` rejection (zero allocation).
        Immediate {
            response: Option<Response<ResBody>>,
        },
        /// Request admitted; polling inner service future.
        Allowed {
            #[pin]
            inner: F,
            remaining: u32,
            limit: u32,
            include_headers: bool,
        },
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for ShardedGcraRateLimitService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: From<Bytes>,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = ShardedGcraRateLimitFuture<S::Future, ResBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let (parts, body) = req.into_parts();
        let decision = self.limiter.check_parts(&parts);
        let include_headers = self.limiter.include_headers();

        match decision {
            RateLimitDecision::Limited {
                retry_after_secs,
                limit,
            } => {
                let mut extra = Vec::with_capacity(3);
                extra.push((header::RETRY_AFTER, HeaderValue::from(retry_after_secs)));
                if include_headers {
                    extra.push((
                        HeaderName::from_static(HEADER_RATELIMIT_LIMIT),
                        HeaderValue::from(limit),
                    ));
                    extra.push((
                        HeaderName::from_static(HEADER_RATELIMIT_REMAINING),
                        HeaderValue::from_static("0"),
                    ));
                }
                let response = render_problem_response(
                    ApplicationError::rate_limited("RATE_LIMITED", "Too Many Requests"),
                    &parts.extensions,
                    true,
                    &extra,
                );
                ShardedGcraRateLimitFuture::Immediate {
                    response: Some(response),
                }
            }
            RateLimitDecision::Allowed { remaining, limit } => {
                let req = Request::from_parts(parts, body);
                ShardedGcraRateLimitFuture::Allowed {
                    inner: self.inner.call(req),
                    remaining,
                    limit,
                    include_headers,
                }
            }
        }
    }
}

impl<F, ResBody, E> Future for ShardedGcraRateLimitFuture<F, ResBody>
where
    F: Future<Output = Result<Response<ResBody>, E>>,
{
    type Output = Result<Response<ResBody>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            RateLimitFutureProj::Immediate { response } => match response.take() {
                Some(resp) => Poll::Ready(Ok(resp)),
                None => Poll::Pending,
            },
            RateLimitFutureProj::Allowed {
                inner,
                remaining,
                limit,
                include_headers,
            } => match inner.poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Ready(Ok(mut response)) => {
                    if *include_headers {
                        response.headers_mut().insert(
                            HeaderName::from_static(HEADER_RATELIMIT_LIMIT),
                            HeaderValue::from(*limit),
                        );
                        response.headers_mut().insert(
                            HeaderName::from_static(HEADER_RATELIMIT_REMAINING),
                            HeaderValue::from(*remaining),
                        );
                    }
                    Poll::Ready(Ok(response))
                }
            },
        }
    }
}

#[cfg(test)]
#[path = "rate_limit_tests.rs"]
mod tests;
