//! Singleflight-cached dynamic [`TokenProvider`] for Vertex AI and short-lived OAuth 2.0 LLM
//! gateways backed by [`svrkit_http_client::SingleflightTokenCache`].

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use svrkit_core::{BoxFuture, SecretString};
use svrkit_http_client::{FetchedToken, SingleflightTokenCache};
use svrkit_runtime::EpochClock;

use crate::port::{TokenProvider, TokenProviderError};

type TokenFetcherFn =
    dyn Fn() -> BoxFuture<'static, Result<FetchedToken, TokenProviderError>> + Send + Sync;

/// Dynamic [`TokenProvider`] backed by [`SingleflightTokenCache`] and an async token fetcher.
///
/// Deduplicates concurrent token refreshes, refreshes proactively `refresh_margin` before expiry,
/// and supports compare-and-swap invalidation via [`TokenProvider::invalidate`] when upstream
/// responds with `401 Unauthorized`.
#[derive(Clone)]
pub struct DynamicTokenProvider {
    cache: SingleflightTokenCache,
    fetcher: Arc<TokenFetcherFn>,
}

impl fmt::Debug for DynamicTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicTokenProvider")
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

impl DynamicTokenProvider {
    /// Creates a [`DynamicTokenProvider`] backed by a fresh [`SingleflightTokenCache`] using
    /// `clock`, `refresh_margin`, and an async `fetcher` returning [`FetchedToken`].
    pub fn new<F, Fut>(clock: EpochClock, refresh_margin: Duration, fetcher: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<FetchedToken, TokenProviderError>> + Send + 'static,
    {
        let cache = SingleflightTokenCache::new(clock, refresh_margin);
        Self::with_cache(cache, fetcher)
    }

    /// Creates a [`DynamicTokenProvider`] sharing an existing [`SingleflightTokenCache`].
    pub fn with_cache<F, Fut>(cache: SingleflightTokenCache, fetcher: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<FetchedToken, TokenProviderError>> + Send + 'static,
    {
        let boxed: Arc<TokenFetcherFn> = Arc::new(move || Box::pin(fetcher()));
        Self {
            cache,
            fetcher: boxed,
        }
    }

    /// Returns a reference to the underlying [`SingleflightTokenCache`].
    #[must_use]
    pub const fn cache(&self) -> &SingleflightTokenCache {
        &self.cache
    }
}

impl TokenProvider for DynamicTokenProvider {
    fn get_token(&self) -> BoxFuture<'_, Result<SecretString, TokenProviderError>> {
        Box::pin(async move {
            let fetcher = Arc::clone(&self.fetcher);
            self.cache.get_or_refresh(move || (fetcher)()).await
        })
    }

    fn invalidate(&self, stale: &SecretString) -> BoxFuture<'_, ()> {
        let stale = stale.clone();
        Box::pin(async move {
            self.cache.invalidate_if_matches(&stale).await;
        })
    }
}
