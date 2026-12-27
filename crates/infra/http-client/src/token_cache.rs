//! Cancellation-safe singleflight cache for expiring upstream bearer/access tokens.
//!
//! Deduplicates concurrent refresh storms via a `tokio::sync::Mutex` double-checked against a
//! `RwLock`-cached token, supports proactive expiry margins against an explicit [`EpochClock`],
//! and offers constant-time compare-and-swap invalidation for upstream `401` / expired-token
//! recovery.

use core::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use svrkit_core::crypto::constant_time_eq;
use svrkit_core::{Clock as _, EpochSecs, SecretString};
use svrkit_runtime::EpochClock;
use tokio::sync::{Mutex, RwLock};

/// Upstream token material returned by a refresh fetcher.
#[derive(Clone)]
pub struct FetchedToken {
    /// Redacted bearer/access token value.
    pub token: SecretString,
    /// Upstream-reported time-to-live for the token.
    pub expires_in: Duration,
}

impl FetchedToken {
    /// Constructs a [`FetchedToken`] from a secret token and its TTL.
    #[must_use]
    pub const fn new(token: SecretString, expires_in: Duration) -> Self {
        Self { token, expires_in }
    }
}

impl fmt::Debug for FetchedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedToken")
            .field("token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

#[derive(Clone)]
struct CachedToken {
    token: SecretString,
    expires_at: EpochSecs,
}

struct TokenCacheInner {
    clock: EpochClock,
    refresh_margin_secs: i64,
    cached: RwLock<Option<CachedToken>>,
    refresh_lock: Mutex<()>,
}

/// Cloneable, cancellation-safe singleflight cache for expiring upstream access tokens.
#[derive(Clone)]
pub struct SingleflightTokenCache {
    inner: Arc<TokenCacheInner>,
}

impl fmt::Debug for SingleflightTokenCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleflightTokenCache")
            .field("refresh_margin_secs", &self.inner.refresh_margin_secs)
            .finish_non_exhaustive()
    }
}

impl SingleflightTokenCache {
    /// Creates a new token cache using `clock` and refreshing proactively `refresh_margin` before
    /// upstream expiry.
    #[must_use]
    pub fn new(clock: EpochClock, refresh_margin: Duration) -> Self {
        let refresh_margin_secs = i64::try_from(refresh_margin.as_secs()).unwrap_or(i64::MAX);
        Self {
            inner: Arc::new(TokenCacheInner {
                clock,
                refresh_margin_secs,
                cached: RwLock::new(None),
                refresh_lock: Mutex::new(()),
            }),
        }
    }

    fn is_fresh(&self, entry: &CachedToken) -> bool {
        let now_secs = self.inner.clock.now_secs().as_secs();
        let refresh_at = entry
            .expires_at
            .as_secs()
            .saturating_sub(self.inner.refresh_margin_secs);
        now_secs < refresh_at
    }

    /// Returns a fresh cached token or deduplicates concurrent callers so only one executes `fetch`.
    ///
    /// Cancellation-safe: if a refreshing caller is dropped mid-`.await`, the singleflight mutex
    /// guard drops immediately and the next waiter runs a clean refresh.
    pub async fn get_or_refresh<E, F, Fut>(&self, fetch: F) -> Result<SecretString, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<FetchedToken, E>>,
    {
        {
            let guard = self.inner.cached.read().await;
            if let Some(entry) = guard.as_ref()
                && self.is_fresh(entry)
            {
                return Ok(entry.token.clone());
            }
        }

        let _refresh_guard = self.inner.refresh_lock.lock().await;

        {
            let guard = self.inner.cached.read().await;
            if let Some(entry) = guard.as_ref()
                && self.is_fresh(entry)
            {
                return Ok(entry.token.clone());
            }
        }

        let fetched = fetch().await?;
        let ttl_secs = i64::try_from(fetched.expires_in.as_secs()).unwrap_or(i64::MAX);
        let now_secs = self.inner.clock.now_secs().as_secs();
        let expires_at = EpochSecs::from_secs(now_secs.saturating_add(ttl_secs));
        let token = fetched.token;

        let mut guard = self.inner.cached.write().await;
        *guard = Some(CachedToken {
            token: token.clone(),
            expires_at,
        });
        Ok(token)
    }

    /// Unconditionally clears any cached token so the next caller refreshes from upstream.
    pub async fn invalidate(&self) {
        let mut guard = self.inner.cached.write().await;
        *guard = None;
    }

    /// Clears the cached token only if it still matches `stale` (constant-time comparison).
    ///
    /// Prevents concurrent upstream `401` handlers from evicting a newly refreshed token.
    pub async fn invalidate_if_matches(&self, stale: &SecretString) {
        let mut guard = self.inner.cached.write().await;
        if let Some(entry) = guard.as_ref()
            && constant_time_eq(
                entry.token.expose_secret().as_bytes(),
                stale.expose_secret().as_bytes(),
            )
        {
            *guard = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use svrkit_core::EpochMs;
    use tokio::sync::Notify;

    use super::*;

    #[tokio::test]
    async fn singleflight_deduplicates_concurrent_refreshes_and_respects_margin() {
        let clock = EpochClock::fixed(EpochMs::from_millis(1_000_000));
        let cache = SingleflightTokenCache::new(clock.clone(), Duration::from_secs(60));
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = cache.clone();
            let calls = Arc::clone(&calls);
            let gate = Arc::clone(&gate);
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_refresh(|| async move {
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            gate.notified().await;
                        }
                        Ok::<_, &'static str>(FetchedToken::new(
                            SecretString::from_str_value(format!("tok-{n}")),
                            Duration::from_secs(300),
                        ))
                    })
                    .await
            }));
        }

        tokio::task::yield_now().await;
        gate.notify_waiters();

        for h in handles {
            let tok = h.await.expect("join").expect("token fetch succeeds");
            assert_eq!(tok.expose_secret(), "tok-0");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Advance within margin (expires at +300s, margin 60s -> refresh at +240s).
        clock.advance(Duration::from_secs(241));
        let refreshed = cache
            .get_or_refresh(|| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, &'static str>(FetchedToken::new(
                    SecretString::from_str_value("tok-1"),
                    Duration::from_secs(300),
                ))
            })
            .await
            .expect("refresh succeeds");
        assert_eq!(refreshed.expose_secret(), "tok-1");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn invalidate_if_matches_only_clears_matching_stale_token() {
        let clock = EpochClock::fixed(EpochMs::from_millis(1_000_000));
        let cache = SingleflightTokenCache::new(clock, Duration::from_secs(30));

        let t1 = cache
            .get_or_refresh(|| async {
                Ok::<_, ()>(FetchedToken::new(
                    SecretString::from_str_value("tok-a"),
                    Duration::from_secs(300),
                ))
            })
            .await
            .expect("initial");

        // Mismatched stale token does not evict tok-a.
        cache
            .invalidate_if_matches(&SecretString::from_str_value("tok-other"))
            .await;
        let still_t1 = cache
            .get_or_refresh(|| async {
                Ok::<_, ()>(FetchedToken::new(
                    SecretString::from_str_value("tok-b"),
                    Duration::from_secs(300),
                ))
            })
            .await
            .expect("hit");
        assert_eq!(still_t1.expose_secret(), "tok-a");

        // Matching stale token evicts tok-a.
        cache.invalidate_if_matches(&t1).await;
        let t2 = cache
            .get_or_refresh(|| async {
                Ok::<_, ()>(FetchedToken::new(
                    SecretString::from_str_value("tok-b"),
                    Duration::from_secs(300),
                ))
            })
            .await
            .expect("refetched");
        assert_eq!(t2.expose_secret(), "tok-b");
    }

    #[tokio::test]
    async fn cancelled_refresh_releases_singleflight_lock_cleanly() {
        let clock = EpochClock::fixed(EpochMs::from_millis(1_000_000));
        let cache = SingleflightTokenCache::new(clock, Duration::from_secs(30));
        let started = Arc::new(Notify::new());

        let cache1 = cache.clone();
        let started1 = Arc::clone(&started);
        let first = tokio::spawn(async move {
            let _ = cache1
                .get_or_refresh(|| async move {
                    started1.notify_one();
                    std::future::pending::<Result<FetchedToken, ()>>().await
                })
                .await;
        });

        started.notified().await;
        first.abort();
        let _ = first.await;

        let recovered = cache
            .get_or_refresh(|| async {
                Ok::<_, ()>(FetchedToken::new(
                    SecretString::from_str_value("tok-recovered"),
                    Duration::from_secs(120),
                ))
            })
            .await
            .expect("recovered after abort");
        assert_eq!(recovered.expose_secret(), "tok-recovered");
    }
}
