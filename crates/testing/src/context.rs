//! Pre-allocated [`TestContext`] sharing a single advanceable [`EpochClock`], [`Lifecycle`],
//! [`ShutdownSignal`], [`ReadinessRegistry`], and [`HttpMetricsCollector`] across application
//! state, [`RequestContextConfig`], and [`TestClient`].

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::runtime::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, Lifecycle, ManualMonotonicClock,
    ReadinessRegistry, ShutdownSignal,
};
use svrkit_core::{Clock as _, EpochMs, EpochSecs};
use svrkit_web::layer::{HttpMetricsCollector, HttpMetricsSnapshot};
use svrkit_web::layer::{RequestContextConfig, RequestContextHook};
use svrkit_web::response::SseClock;
use svrkit_web::routing::{HttpPolicyConfig, RouterPolicyExt as _};

use crate::client::TestClient;
use crate::cookies::CookieJar;
use crate::csrf::TestCsrfConfig;
use crate::response::DEFAULT_MAX_RESPONSE_BYTES;

/// Pre-application test context allocating a single shared [`EpochClock`], [`Lifecycle`],
/// [`ShutdownSignal`], [`ReadinessRegistry`], and [`HttpMetricsCollector`] **before** `AppState`
/// and [`RequestContextConfig`] are constructed.
///
/// Calling [`TestContext::advance_clock`] advances the exact same clock seen by business handlers,
/// `RequestContextConfig` (`RequestContext::started_at`), [`ReadinessRegistry`] staleness checks,
/// cookie `Max-Age` expiration, and token/session expiry checks. Using
/// [`TestContext::http_policy`] / [`TestContext::build_app`] wires [`RequestContextConfig`] exactly
/// once to prevent double observation layers.
#[derive(Debug)]
pub struct TestContext {
    clock: EpochClock,
    monotonic_clock: ManualMonotonicClock,
    lifecycle: Arc<Lifecycle>,
    shutdown: ShutdownSignal,
    readiness: ReadinessRegistry,
    metrics: Arc<HttpMetricsCollector>,
    max_response_bytes: usize,
    csrf: Option<TestCsrfConfig>,
    cookies: Option<CookieJar>,
}

impl TestContext {
    /// Creates a [`TestContext`] with a deterministic fixed [`EpochClock`] initialized to
    /// `initial`.
    #[must_use]
    pub fn new(initial: EpochMs) -> Self {
        Self::with_clock(EpochClock::fixed(initial))
    }

    /// Creates a [`TestContext`] backed by a live system [`EpochClock`].
    #[must_use]
    pub fn with_system_clock() -> Self {
        Self::with_clock(EpochClock::system())
    }

    /// Creates a [`TestContext`] backed by an explicit [`EpochClock`].
    ///
    /// The pre-allocated [`ReadinessRegistry`] uses the same `clock` and [`ShutdownSignal`].
    #[must_use]
    pub fn with_clock(clock: EpochClock) -> Self {
        let lifecycle = Arc::new(Lifecycle::default());
        let shutdown = lifecycle.signal();
        let readiness = ReadinessRegistry::with_clock(
            shutdown.clone(),
            clock.clone(),
            DEFAULT_READINESS_REFRESH_INTERVAL,
            DEFAULT_READINESS_MAX_AGE,
        );
        Self {
            clock,
            monotonic_clock: ManualMonotonicClock::new(0),
            lifecycle,
            shutdown,
            readiness,
            metrics: Arc::new(HttpMetricsCollector::new()),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            csrf: None,
            cookies: None,
        }
    }

    /// Replaces the pre-allocated [`ReadinessRegistry`] with custom readiness intervals while
    /// preserving the shared [`EpochClock`] and [`ShutdownSignal`].
    #[must_use]
    pub fn with_readiness_intervals(
        mut self,
        refresh_interval: Duration,
        max_age: Duration,
    ) -> Self {
        self.readiness = ReadinessRegistry::with_clock(
            self.shutdown.clone(),
            self.clock.clone(),
            refresh_interval,
            max_age,
        );
        self
    }

    /// Overrides the maximum response body byte limit inherited by built [`TestClient`]s.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Configures a default [`TestCsrfConfig`] inherited by built [`TestClient`]s.
    #[must_use]
    pub fn with_csrf_config(mut self, csrf: TestCsrfConfig) -> Self {
        self.csrf = Some(csrf);
        self
    }

    /// Configures a shared [`CookieJar`] inherited by built [`TestClient`]s.
    #[must_use]
    pub fn with_cookie_jar(mut self, jar: CookieJar) -> Self {
        self.cookies = Some(jar);
        self
    }

    /// Enables an empty same-origin [`CookieJar`] inherited by built [`TestClient`]s.
    #[must_use]
    pub fn with_cookies(self) -> Self {
        self.with_cookie_jar(CookieJar::new())
    }

    /// Returns a reference to the shared [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Returns a reference to the shared [`ManualMonotonicClock`] used by rate limiters and SSE
    /// timers; advances automatically whenever [`Self::advance_clock`] is called.
    #[must_use]
    pub const fn monotonic_clock(&self) -> &ManualMonotonicClock {
        &self.monotonic_clock
    }

    /// Returns an [`SseClock::Manual`] bound to this context's shared [`ManualMonotonicClock`].
    #[must_use]
    pub fn sse_clock(&self) -> SseClock {
        SseClock::Manual(self.monotonic_clock.clone())
    }

    /// Returns the current clock timestamp in milliseconds since UNIX epoch.
    #[must_use]
    pub fn now_ms(&self) -> EpochMs {
        self.clock.now_ms()
    }

    /// Returns the current clock timestamp in whole seconds since UNIX epoch.
    #[must_use]
    pub fn now_secs(&self) -> EpochSecs {
        self.clock.now_secs()
    }

    /// Advances both the shared fixed [`EpochClock`] and the shared [`ManualMonotonicClock`]
    /// (waking any SSE/rate-limit waiters) by `delta`.
    pub fn advance_clock(&self, delta: Duration) {
        let _ = self.clock.advance(delta);
        self.monotonic_clock.advance(delta);
    }

    /// Sets the shared fixed [`EpochClock`] to `at`.
    ///
    /// Returns `true` for fixed clocks, or `false` for non-fixed clocks.
    pub fn set_clock(&self, at: EpochMs) -> bool {
        self.clock.set(at)
    }

    /// Returns the shared [`Lifecycle`] coordinator.
    #[must_use]
    pub const fn lifecycle(&self) -> &Arc<Lifecycle> {
        &self.lifecycle
    }

    /// Returns the shared [`ShutdownSignal`] linked to [`Self::lifecycle`].
    #[must_use]
    pub const fn shutdown(&self) -> &ShutdownSignal {
        &self.shutdown
    }

    /// Transitions [`Self::lifecycle`] into shutdown, immediately marking [`Self::readiness`]
    /// unready and waking any tasks awaiting [`Self::shutdown`].
    pub fn begin_shutdown(&self) {
        self.lifecycle.begin_shutdown();
    }

    /// Returns the shared [`ReadinessRegistry`] backed by [`Self::clock`] and [`Self::shutdown`].
    #[must_use]
    pub const fn readiness(&self) -> &ReadinessRegistry {
        &self.readiness
    }

    /// Returns a reference to the shared [`HttpMetricsCollector`].
    #[must_use]
    pub fn metrics(&self) -> &HttpMetricsCollector {
        &self.metrics
    }

    /// Returns a cloned [`Arc`] handle to the shared [`HttpMetricsCollector`].
    #[must_use]
    pub fn metrics_collector(&self) -> Arc<HttpMetricsCollector> {
        Arc::clone(&self.metrics)
    }

    /// Reads an atomic point-in-time [`HttpMetricsSnapshot`] from the shared collector.
    #[must_use]
    pub fn metrics_snapshot(&self) -> HttpMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Builds a [`RequestContextConfig`] pre-wired with this context's shared [`EpochClock`] and
    /// [`HttpMetricsCollector`] hook.
    #[must_use]
    pub fn request_context_config(&self) -> RequestContextConfig {
        let mut cfg = RequestContextConfig::new();
        cfg.clock = self.clock.clone();
        cfg.hook = Some(Arc::clone(&self.metrics) as Arc<dyn RequestContextHook>);
        cfg
    }

    /// Builds an [`HttpPolicyConfig`] pre-configured with [`TestContext::request_context_config`],
    /// guaranteeing a single request-context layer.
    #[must_use]
    pub fn http_policy(&self) -> HttpPolicyConfig {
        let mut policy = HttpPolicyConfig::default();
        policy.request_context = Some(self.request_context_config());
        policy
    }

    /// Builds a stateful application using `build(&ctx, Router::new()) -> (state, router)`,
    /// applies [`TestContext::http_policy`], and wraps the resulting [`Router`] into a
    /// [`TestClient`] sharing this context's clock, metrics, response byte limit, and optional
    /// CSRF/cookie configuration.
    #[must_use]
    pub fn build_app<S, F>(&self, build: F) -> TestClient
    where
        S: Clone + Send + Sync + 'static,
        F: FnOnce(&Self, Router<S>) -> (S, Router<S>),
    {
        let (state, app) = build(self, Router::new());
        let router = app.with_state(state).with_http_policy(self.http_policy());
        self.client_for_router(router)
    }

    /// Async variant of [`TestContext::build_app`] for applications whose `AppState` requires
    /// async setup (such as priming readiness probes or initializing pools).
    pub async fn build_app_async<'a, S, F, Fut>(&'a self, build: F) -> TestClient
    where
        S: Clone + Send + Sync + 'static,
        F: FnOnce(&'a Self, Router<S>) -> Fut,
        Fut: Future<Output = (S, Router<S>)> + 'a,
    {
        let (state, app) = build(self, Router::new()).await;
        let router = app.with_state(state).with_http_policy(self.http_policy());
        self.client_for_router(router)
    }

    /// Builds a stateless [`Router`] application wired with this context's shared
    /// [`HttpPolicyConfig`] and [`RequestContextConfig`].
    #[must_use]
    pub fn build_stateless_app<F>(&self, build: F) -> TestClient
    where
        F: FnOnce(&Self, Router) -> Router,
    {
        let app = build(self, Router::new());
        let router = app.with_http_policy(self.http_policy());
        self.client_for_router(router)
    }

    /// Builds a raw [`Router`] receiving `(&self, request_context_config)` and wraps it into a
    /// [`TestClient`] without adding any extra request-context middleware.
    #[must_use]
    pub fn build_router<F>(&self, build: F) -> TestClient
    where
        F: FnOnce(&Self, RequestContextConfig) -> Router,
    {
        let router = build(self, self.request_context_config());
        self.client_for_router(router)
    }

    /// Wraps an already-built [`Router`] into a [`TestClient`] sharing this context's clock,
    /// metrics collector, response byte limit, and optional CSRF/cookie configuration without
    /// adding a duplicate observation layer.
    #[must_use]
    pub fn client_for_router(&self, router: Router) -> TestClient {
        TestClient::from_context_parts(
            router,
            self.clock.clone(),
            Arc::clone(&self.metrics),
            self.max_response_bytes,
            self.csrf.clone(),
            self.cookies.clone(),
        )
    }

    /// Opens an isolated, keep-alive in-memory SQLite [`svrkit_db::sqlite::SqlitePoolHandle`] wired
    /// with this context's shared [`EpochClock`] for fast transactional integration tests.
    #[cfg(feature = "sqlite")]
    pub async fn open_in_memory_db(
        &self,
    ) -> Result<svrkit_db::sqlite::SqlitePoolHandle, svrkit_db::sqlite::SqliteError> {
        let mut cfg = svrkit_db::sqlite::SqlitePoolConfig::in_memory();
        cfg.clock = self.clock.clone();
        svrkit_db::sqlite::SqlitePoolHandle::connect(cfg).await
    }
}
