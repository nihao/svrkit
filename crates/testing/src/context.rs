//! Pre-allocated [`TestContext`] sharing a single advanceable [`EpochClock`], [`HostContext`],
//! and [`HttpMetricsCollector`] across application state, [`ObservationConfig`], and [`TestHost`].

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use svrkit_host::HostContext;
use svrkit_http::middleware::{HttpMetricsCollector, HttpMetricsSnapshot};
use svrkit_http::observation::{ObservationConfig, ObservationHook};
use svrkit_http::routing::AppBuilder;
use svrkit_runtime::clock::EpochClock;

use crate::cookies::CookieJar;
use crate::csrf::TestCsrfConfig;
use crate::host::TestHost;
use crate::response::DEFAULT_MAX_RESPONSE_BYTES;

/// Pre-application test context allocating a single shared [`EpochClock`], [`HostContext`], and
/// [`HttpMetricsCollector`] **before** `AppState` and [`ObservationConfig`] are constructed.
///
/// Calling [`TestContext::advance_clock`] advances the exact same clock seen by business handlers,
/// `ObservationConfig` (`ObservedContext::started_at_ms`), cookie `Max-Age` expiration, and
/// token/session expiry checks. Using [`TestContext::app_builder`] / [`TestContext::build_app`]
/// wires [`ObservationConfig`] exactly once to prevent double observation layers.
#[derive(Debug)]
pub struct TestContext {
    clock: EpochClock,
    host: HostContext,
    metrics: Arc<HttpMetricsCollector>,
    max_response_bytes: usize,
    csrf: Option<TestCsrfConfig>,
    cookies: Option<CookieJar>,
}

impl TestContext {
    /// Creates a [`TestContext`] with a deterministic fixed [`EpochClock`] initialized to
    /// `initial_ms` milliseconds since UNIX epoch.
    #[must_use]
    pub fn new(initial_ms: i64) -> Self {
        Self::with_clock(EpochClock::fixed_millis(initial_ms))
    }

    /// Creates a [`TestContext`] backed by a live system [`EpochClock`].
    #[must_use]
    pub fn with_system_clock() -> Self {
        Self::with_clock(EpochClock::system())
    }

    /// Creates a [`TestContext`] backed by an explicit [`EpochClock`].
    #[must_use]
    pub fn with_clock(clock: EpochClock) -> Self {
        Self {
            clock,
            host: HostContext::new(),
            metrics: Arc::new(HttpMetricsCollector::new()),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            csrf: None,
            cookies: None,
        }
    }

    /// Replaces the pre-allocated [`HostContext`] with custom readiness intervals.
    #[must_use]
    pub fn with_readiness_intervals(
        mut self,
        refresh_interval: Duration,
        max_age: Duration,
    ) -> Self {
        self.host = HostContext::with_readiness_intervals(refresh_interval, max_age);
        self
    }

    /// Overrides the maximum response body byte limit inherited by built [`TestHost`]s.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Configures a default [`TestCsrfConfig`] inherited by built [`TestHost`]s.
    #[must_use]
    pub fn with_csrf_config(mut self, csrf: TestCsrfConfig) -> Self {
        self.csrf = Some(csrf);
        self
    }

    /// Configures a shared [`CookieJar`] inherited by built [`TestHost`]s.
    #[must_use]
    pub fn with_cookie_jar(mut self, jar: CookieJar) -> Self {
        self.cookies = Some(jar);
        self
    }

    /// Enables an empty same-origin [`CookieJar`] inherited by built [`TestHost`]s.
    #[must_use]
    pub fn with_cookies(self) -> Self {
        self.with_cookie_jar(CookieJar::new())
    }

    /// Returns a reference to the shared [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Returns the current clock timestamp in milliseconds since UNIX epoch.
    #[must_use]
    pub fn now_millis(&self) -> i64 {
        self.clock.now_millis()
    }

    /// Returns the current clock timestamp in whole seconds since UNIX epoch.
    #[must_use]
    pub fn now_secs(&self) -> i64 {
        self.clock.now_secs()
    }

    /// Advances the shared fixed [`EpochClock`] by `delta`.
    pub fn advance_clock(&self, delta: Duration) {
        let _ = self.clock.advance_duration(delta);
    }

    /// Sets the shared fixed [`EpochClock`] to `millis` milliseconds since UNIX epoch.
    ///
    /// Returns `true` for fixed clocks, or `false` for non-fixed clocks.
    pub fn set_clock_millis(&self, millis: i64) -> bool {
        self.clock.set_micros(millis.saturating_mul(1_000))
    }

    /// Returns a reference to the pre-allocated [`HostContext`].
    #[must_use]
    pub const fn host(&self) -> &HostContext {
        &self.host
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

    /// Builds an [`ObservationConfig`] pre-wired with this context's shared [`EpochClock`] and
    /// [`HttpMetricsCollector`] hook.
    #[must_use]
    pub fn observation_config(&self) -> ObservationConfig {
        ObservationConfig::new()
            .with_clock(self.clock.clone())
            .with_hook(Arc::clone(&self.metrics) as Arc<dyn ObservationHook>)
    }

    /// Creates a fresh [`AppBuilder<S>`] pre-configured with [`TestContext::observation_config`],
    /// guaranteeing a single observation layer.
    #[must_use]
    pub fn app_builder<S>(&self) -> AppBuilder<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        AppBuilder::new().with_observation(self.observation_config())
    }

    /// Builds a stateful application using `build(&ctx, app_builder) -> (state, app_builder)` and
    /// wraps the resulting [`Router`] into a [`TestHost`] sharing this context's clock, metrics,
    /// response byte limit, and optional CSRF/cookie configuration.
    ///
    /// Because `app_builder` is already pre-wired with [`TestContext::observation_config`] and
    /// [`TestHost`] never adds a second observation layer, each request is observed exactly once.
    #[must_use]
    pub fn build_app<S, F>(&self, build: F) -> TestHost
    where
        S: Clone + Send + Sync + 'static,
        F: FnOnce(&Self, AppBuilder<S>) -> (S, AppBuilder<S>),
    {
        let (state, app) = build(self, self.app_builder());
        let router = app.build_with_state(state);
        self.host_for_router(router)
    }

    /// Async variant of [`TestContext::build_app`] for applications whose `AppState` requires
    /// async setup (such as priming readiness probes or initializing pools).
    pub async fn build_app_async<'a, S, F, Fut>(&'a self, build: F) -> TestHost
    where
        S: Clone + Send + Sync + 'static,
        F: FnOnce(&'a Self, AppBuilder<S>) -> Fut,
        Fut: Future<Output = (S, AppBuilder<S>)> + 'a,
    {
        let (state, app) = build(self, self.app_builder()).await;
        let router = app.build_with_state(state);
        self.host_for_router(router)
    }

    /// Builds a stateless [`AppBuilder<()>`] application wired with this context's shared
    /// [`ObservationConfig`].
    #[must_use]
    pub fn build_stateless_app<F>(&self, build: F) -> TestHost
    where
        F: FnOnce(&Self, AppBuilder<()>) -> AppBuilder<()>,
    {
        let app = build(self, self.app_builder());
        let router = app.build();
        self.host_for_router(router)
    }

    /// Builds a raw [`Router`] receiving `(&self, observation_config)` and wraps it into a
    /// [`TestHost`] without adding any extra observation middleware.
    #[must_use]
    pub fn build_router<F>(&self, build: F) -> TestHost
    where
        F: FnOnce(&Self, ObservationConfig) -> Router,
    {
        let router = build(self, self.observation_config());
        self.host_for_router(router)
    }

    /// Wraps an already-built [`Router`] into a [`TestHost`] sharing this context's clock,
    /// metrics collector, response byte limit, and optional CSRF/cookie configuration without
    /// adding a duplicate observation layer.
    #[must_use]
    pub fn host_for_router(&self, router: Router) -> TestHost {
        TestHost::from_context_parts(
            router,
            self.clock.clone(),
            Arc::clone(&self.metrics),
            self.max_response_bytes,
            self.csrf.clone(),
            self.cookies.clone(),
        )
    }
}
