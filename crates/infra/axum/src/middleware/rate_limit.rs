//! 64-shard, pure-integer, monotonic-clock GCRA rate limiter re-exported from [`svrkit_tower`],
//! plus an Axum [`ConnectInfo<SocketAddr>`] client-IP extractor helper.

use std::net::SocketAddr;

use axum::extract::ConnectInfo;
pub use svrkit_tower::{
    CidrParseError, CidrRange, DEFAULT_RATE_LIMIT_MAX_KEYS, ManualMonotonicClock, MonotonicClock,
    PeerIp, RATE_LIMIT_SHARDS, RateLimitConfig, RateLimitConfigError, RateLimitDecision,
    RateLimitKeyExtractor, ShardedGcraRateLimitFuture, ShardedGcraRateLimitLayer,
    ShardedGcraRateLimitService, ShardedGcraRateLimiter, SystemMonotonicClock, TrustedProxyPolicy,
};

/// Canonical alias for [`ShardedGcraRateLimiter`].
pub type RateLimiter = ShardedGcraRateLimiter;
/// Canonical alias for [`ShardedGcraRateLimitLayer`].
pub type RateLimitLayer = ShardedGcraRateLimitLayer;
/// Canonical alias for [`ShardedGcraRateLimitService`].
pub type RateLimitService<S> = ShardedGcraRateLimitService<S>;

/// Builds a [`RateLimitKeyExtractor`] that reads the direct peer IP from Axum's
/// [`ConnectInfo<SocketAddr>`] (falling back to [`PeerIp`]) and resolves the client IP via
/// right-hand [`TrustedProxyPolicy`].
#[must_use]
pub fn axum_client_ip_extractor(policy: TrustedProxyPolicy) -> RateLimitKeyExtractor {
    RateLimitKeyExtractor::custom(move |parts| {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip())
            .or_else(|| parts.extensions.get::<PeerIp>().map(|p| p.0));
        policy
            .extract_client_ip(&parts.headers, peer_ip)
            .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
    })
}
