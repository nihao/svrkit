//! Bounded keyed token-bucket rate limiter returning RFC 9457 `429 RATE_LIMITED` + `Retry-After`.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue, header};
use axum::response::Response;
use svrkit_core::ApplicationError;
use svrkit_runtime::clock::EpochClock;
use tower::{Layer, Service};

use crate::response::ApiError;

/// Default maximum number of distinct rate-limit keys retained in memory.
pub const DEFAULT_RATE_LIMIT_MAX_KEYS: usize = 10_000;
/// Default idle eviction threshold for inactive token buckets.
pub const DEFAULT_RATE_LIMIT_IDLE_EVICT: Duration = Duration::from_secs(300);

const HEADER_RATELIMIT_LIMIT: &str = "x-ratelimit-limit";
const HEADER_RATELIMIT_REMAINING: &str = "x-ratelimit-remaining";

/// Configuration for [`RateLimiter`].
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum token burst capacity (clamped to `>= 1`).
    pub burst: u32,
    /// Sustained token refill rate in tokens per second (clamped to `> 0.0`).
    pub refill_per_sec: f64,
    /// Hard upper bound on simultaneously tracked keys (clamped to `>= 1`).
    pub max_keys: usize,
    /// Duration after which an untouched bucket may be evicted before LRU eviction.
    pub idle_evict_after: Duration,
    /// Clock used to compute token refills (supports deterministic [`EpochClock::fixed_millis`]).
    pub clock: EpochClock,
    /// Whether to attach `X-RateLimit-Limit` and `X-RateLimit-Remaining` headers on allowed
    /// responses.
    pub include_headers: bool,
}

impl RateLimitConfig {
    /// Creates a [`RateLimitConfig`] with explicit `burst` and `refill_per_sec`.
    #[must_use]
    pub fn new(burst: u32, refill_per_sec: f64) -> Self {
        Self {
            burst: burst.max(1),
            refill_per_sec: if refill_per_sec.is_finite() && refill_per_sec > 0.0 {
                refill_per_sec
            } else {
                1.0
            },
            max_keys: DEFAULT_RATE_LIMIT_MAX_KEYS,
            idle_evict_after: DEFAULT_RATE_LIMIT_IDLE_EVICT,
            clock: EpochClock::system(),
            include_headers: true,
        }
    }

    /// Sets the maximum number of distinct keys held simultaneously (`>= 1`).
    #[must_use]
    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys.max(1);
        self
    }

    /// Sets the idle eviction duration for inactive keys.
    #[must_use]
    pub const fn with_idle_evict_after(mut self, duration: Duration) -> Self {
        self.idle_evict_after = duration;
        self
    }

    /// Overrides the wall clock (for deterministic tests).
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    /// Enables or disables `X-RateLimit-Limit` / `X-RateLimit-Remaining` headers on allowed
    /// responses.
    #[must_use]
    pub const fn with_headers(mut self, include_headers: bool) -> Self {
        self.include_headers = include_headers;
        self
    }
}

/// Outcome of a token-bucket admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed { remaining: u32, limit: u32 },
    Limited { retry_after_secs: u64, limit: u32 },
}

/// Strategy for deriving a rate-limit bucket key from incoming request [`Parts`].
#[derive(Clone)]
pub enum RateLimitKeyExtractor {
    /// Shares one global bucket across all requests.
    Global,
    /// Keys by the first comma-delimited token of the given header (falls back to `"anonymous"`).
    Header(HeaderName),
    /// Keys via a caller-supplied closure.
    Custom(Arc<dyn Fn(&Parts) -> String + Send + Sync>),
}

impl fmt::Debug for RateLimitKeyExtractor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str("RateLimitKeyExtractor::Global"),
            Self::Header(name) => f
                .debug_tuple("RateLimitKeyExtractor::Header")
                .field(name)
                .finish(),
            Self::Custom(_) => f.write_str("RateLimitKeyExtractor::Custom(<fn>)"),
        }
    }
}

impl RateLimitKeyExtractor {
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
            Self::Header(name) => parts
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(|| "anonymous".to_owned(), |s| truncate_key(s, 128)),
            Self::Custom(f) => truncate_key(&f(parts), 128),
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
    raw[..end].to_owned()
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill_micros: i64,
    last_seen_seq: u64,
}

#[derive(Debug)]
struct LimiterState {
    buckets: HashMap<String, TokenBucket>,
    access_seq: u64,
}

/// Thread-safe, memory-bounded keyed token-bucket rate limiter.
///
/// Guarantees `tracked_keys() <= config.max_keys` under arbitrary attacker-controlled keys by
/// evicting idle entries first and least-recently-seen entries when full.
#[derive(Clone)]
pub struct RateLimiter {
    config: RateLimitConfig,
    key_extractor: RateLimitKeyExtractor,
    state: Arc<Mutex<LimiterState>>,
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiter")
            .field("config", &self.config)
            .field("key_extractor", &self.key_extractor)
            .field("tracked_keys", &self.tracked_keys())
            .finish()
    }
}

impl RateLimiter {
    /// Creates a new [`RateLimiter`] with `config` and `key_extractor`.
    #[must_use]
    pub fn new(config: RateLimitConfig, key_extractor: RateLimitKeyExtractor) -> Self {
        Self {
            config,
            key_extractor,
            state: Arc::new(Mutex::new(LimiterState {
                buckets: HashMap::new(),
                access_seq: 0,
            })),
        }
    }

    /// Evaluates admission for `key` at the current clock timestamp.
    #[must_use]
    pub fn check_key(&self, key: &str) -> RateLimitDecision {
        let now_micros = self.config.clock.now_micros();
        let burst_f = f64::from(self.config.burst);
        let idle_micros =
            i64::try_from(self.config.idle_evict_after.as_micros()).unwrap_or(i64::MAX);

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.access_seq = state.access_seq.saturating_add(1);
        let seq = state.access_seq;

        if !state.buckets.contains_key(key) && state.buckets.len() >= self.config.max_keys {
            // 1. Evict idle entries first.
            state
                .buckets
                .retain(|_, b| now_micros.saturating_sub(b.last_refill_micros) < idle_micros);

            // 2. If still at capacity, evict the least-recently-seen entry.
            if state.buckets.len() >= self.config.max_keys
                && let Some(oldest_key) = state
                    .buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen_seq)
                    .map(|(k, _)| k.clone())
            {
                state.buckets.remove(&oldest_key);
            }
        }

        let bucket = state
            .buckets
            .entry(key.to_owned())
            .or_insert_with(|| TokenBucket {
                tokens: burst_f,
                last_refill_micros: now_micros,
                last_seen_seq: seq,
            });

        let elapsed_micros = now_micros.saturating_sub(bucket.last_refill_micros).max(0);
        if elapsed_micros > 0 {
            let elapsed_secs = (elapsed_micros as f64) / 1_000_000.0;
            bucket.tokens =
                (bucket.tokens + elapsed_secs * self.config.refill_per_sec).min(burst_f);
            bucket.last_refill_micros = now_micros;
        }
        bucket.last_seen_seq = seq;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            let remaining = bucket.tokens.floor().clamp(0.0, burst_f) as u32;
            RateLimitDecision::Allowed {
                remaining,
                limit: self.config.burst,
            }
        } else {
            let deficit = (1.0 - bucket.tokens).max(0.0);
            let wait_secs = (deficit / self.config.refill_per_sec).ceil();
            let retry_after_secs = if wait_secs.is_finite() && wait_secs >= 1.0 {
                wait_secs as u64
            } else {
                1
            };
            RateLimitDecision::Limited {
                retry_after_secs,
                limit: self.config.burst,
            }
        }
    }

    /// Evaluates admission for request `parts` using the configured [`RateLimitKeyExtractor`].
    #[must_use]
    pub fn check_parts(&self, parts: &Parts) -> RateLimitDecision {
        let key = self.key_extractor.extract(parts);
        self.check_key(&key)
    }

    /// Returns the number of currently tracked keys (`<= config.max_keys`).
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .buckets
            .len()
    }

    /// Returns whether rate-limit response headers are enabled.
    #[must_use]
    pub const fn include_headers(&self) -> bool {
        self.config.include_headers
    }
}

/// Tower [`Layer`] enforcing [`RateLimiter`], returning `429 RATE_LIMITED` `application/problem+json`
/// with a compliant `Retry-After` header when limited.
#[derive(Debug, Clone)]
pub struct RateLimitLayer {
    limiter: RateLimiter,
}

impl RateLimitLayer {
    /// Creates a [`RateLimitLayer`] backed by `limiter`.
    #[must_use]
    pub const fn new(limiter: RateLimiter) -> Self {
        Self { limiter }
    }
}

impl<S> Layer<S> for RateLimitLayer {
    type Service = RateLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RateLimitService {
            inner,
            limiter: self.limiter.clone(),
        }
    }
}

/// Service produced by [`RateLimitLayer`].
#[derive(Debug, Clone)]
pub struct RateLimitService<S> {
    inner: S,
    limiter: RateLimiter,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for RateLimitService<S>
where
    S: Service<axum::http::Request<ReqBody>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: axum::http::Request<ReqBody>) -> Self::Future {
        let (parts, body) = req.into_parts();
        let decision = self.limiter.check_parts(&parts);
        let include_headers = self.limiter.include_headers();

        match decision {
            RateLimitDecision::Limited {
                retry_after_secs,
                limit,
            } => {
                let mut err = ApiError::new(ApplicationError::rate_limited(
                    "RATE_LIMITED",
                    "Too Many Requests",
                ))
                .with_no_store();
                if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                    err = err.with_header(header::RETRY_AFTER, val);
                }
                if include_headers {
                    if let Ok(val) = HeaderValue::from_str(&limit.to_string()) {
                        err = err.with_header(HeaderName::from_static(HEADER_RATELIMIT_LIMIT), val);
                    }
                    err = err.with_header(
                        HeaderName::from_static(HEADER_RATELIMIT_REMAINING),
                        HeaderValue::from_static("0"),
                    );
                }
                let extensions = parts.extensions;
                Box::pin(async move { Ok(err.into_response_for_extensions(&extensions)) })
            }
            RateLimitDecision::Allowed { remaining, limit } => {
                let req = axum::http::Request::from_parts(parts, body);
                let fut = self.inner.call(req);
                Box::pin(async move {
                    let mut response = fut.await?;
                    if include_headers {
                        if let Ok(val) = HeaderValue::from_str(&limit.to_string()) {
                            response
                                .headers_mut()
                                .insert(HeaderName::from_static(HEADER_RATELIMIT_LIMIT), val);
                        }
                        if let Ok(val) = HeaderValue::from_str(&remaining.to_string()) {
                            response
                                .headers_mut()
                                .insert(HeaderName::from_static(HEADER_RATELIMIT_REMAINING), val);
                        }
                    }
                    Ok(response)
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_enforces_burst_refill_retry_after_and_bounded_key_eviction() {
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let limiter = RateLimiter::new(
            RateLimitConfig::new(2, 0.5)
                .with_max_keys(3)
                .with_idle_evict_after(Duration::from_secs(60))
                .with_clock(clock.clone()),
            RateLimitKeyExtractor::Global,
        );

        assert_eq!(
            limiter.check_key("k1"),
            RateLimitDecision::Allowed {
                remaining: 1,
                limit: 2
            }
        );
        assert_eq!(
            limiter.check_key("k1"),
            RateLimitDecision::Allowed {
                remaining: 0,
                limit: 2
            }
        );
        assert_eq!(
            limiter.check_key("k1"),
            RateLimitDecision::Limited {
                retry_after_secs: 2,
                limit: 2
            }
        );

        // Advance 2 seconds at 0.5 tokens/sec -> 1 token refilled.
        clock.advance_duration(Duration::from_secs(2));
        assert_eq!(
            limiter.check_key("k1"),
            RateLimitDecision::Allowed {
                remaining: 0,
                limit: 2
            }
        );

        // Bounded eviction guarantees tracked_keys never exceeds max_keys=3.
        for i in 0..20 {
            let _ = limiter.check_key(&format!("attacker-{i}"));
            assert!(limiter.tracked_keys() <= 3);
        }
    }
}
