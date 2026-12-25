//! Generic modular routing primitives: [`RouteModule`], [`RouteGroup`], and [`RouterBuilder`]
//! supporting both already-bound `Router<()>` and shared-state `Router<S>` composition, isolated
//! per-group limits/timeouts/concurrency/layers, recommended [`HttpDefaults`], and single-span
//! global observation.
//!
//! Standalone routers such as [`crate::health::health_router`] or audited OpenAPI routers from
//! `svrkit-openapi` compose directly through [`RouterBuilder::merge`] and
//! [`RouterBuilder::merge_stateless`].

use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::MethodRouter;
use svrkit_core::{DiagnosticRedactor, IdempotencyPolicy};
use svrkit_http::ProblemPolicy;
use tower::Layer;

use crate::admission::ConcurrencyBudget;
use crate::middleware::{
    RateLimitLayer, RateLimiter, SecurityHeadersConfig, SecurityHeadersLayer,
    apply_body_limit_layer, apply_concurrency_budget_layer, apply_timeout_layer,
    with_problem_fallbacks,
};
use crate::observation::{ObservationConfig, with_observation, with_single_http_trace};
use crate::request::IdempotencyPolicyLayer;
use crate::response::ProblemPolicyLayer;
use crate::stack::HttpDefaults;

/// Modular route registrar composed by [`RouterBuilder::module`] and [`RouteGroup::module`].
///
/// Defaults `S = ()` for stateless modules while supporting shared-state `RouteModule<S>`.
pub trait RouteModule<S = ()>
where
    S: Clone + Send + Sync + 'static,
{
    /// Registers this module's routes and layers onto `router`.
    fn register(self, router: Router<S>) -> Router<S>;
}

impl<S> RouteModule<S> for Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn register(self, router: Router<S>) -> Router<S> {
        router.merge(self)
    }
}

impl<S, F> RouteModule<S> for F
where
    S: Clone + Send + Sync + 'static,
    F: FnOnce(Router<S>) -> Router<S>,
{
    fn register(self, router: Router<S>) -> Router<S> {
        self(router)
    }
}

fn normalize_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn join_prefix(prefix: &str, path: &str) -> String {
    if prefix.is_empty() {
        return path.to_owned();
    }
    if path.is_empty() || path == "/" {
        return prefix.to_owned();
    }
    if path.starts_with('/') {
        format!("{prefix}{path}")
    } else {
        format!("{prefix}/{path}")
    }
}

/// Applies per-route/per-group request body limit, body-lifetime concurrency budget, and
/// time-to-response-headers timeout in canonical order (innermost -> outermost):
/// `body_limit` -> `concurrency_budget` -> `header_timeout`.
fn apply_route_limits_and_timeout(
    mut router: Router,
    body_limit: Option<Option<usize>>,
    concurrency_budget: Option<(ConcurrencyBudget, Option<Duration>)>,
    timeout: Option<(StatusCode, Duration)>,
) -> Router {
    if let Some(limit) = body_limit {
        router = apply_body_limit_layer(router, limit);
    }
    if let Some((budget, acquire_timeout)) = concurrency_budget {
        router = apply_concurrency_budget_layer(router, budget, acquire_timeout);
    }
    if let Some((status, duration)) = timeout {
        router = apply_timeout_layer(router, status, duration);
    }
    router
}

type RouterTransform<S> = Box<dyn FnOnce(Router<S>) -> Router<S>>;

/// Route group with an optional path prefix and isolated per-group body limit, timeout,
/// concurrency budget, idempotency policy, and custom middleware layers.
///
/// All routes in the group—whether added via [`RouteGroup::route`], [`RouteGroup::module`],
/// [`RouteGroup::merge`], or [`RouteGroup::merge_stateless`]—share the group's custom layers and
/// isolated limits without leaking to other groups or ungrouped routes.
pub struct RouteGroup<S = ()>
where
    S: Clone + Send + Sync + 'static,
{
    prefix: String,
    direct_router: Router<S>,
    nested_router: Option<Router<S>>,
    max_body_bytes: Option<Option<usize>>,
    request_timeout: Option<Option<(StatusCode, Duration)>>,
    concurrency_budget: Option<(ConcurrencyBudget, Option<Duration>)>,
    idempotency_policy: Option<IdempotencyPolicy>,
    layers: Vec<RouterTransform<S>>,
}

impl<S> RouteGroup<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Creates a new [`RouteGroup`] mounted under `prefix` (e.g. `"/rest"` or `"/upload"`).
    #[must_use]
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: normalize_prefix(&prefix.into()),
            direct_router: Router::new(),
            nested_router: None,
            max_body_bytes: None,
            request_timeout: None,
            concurrency_budget: None,
            idempotency_policy: None,
            layers: Vec::new(),
        }
    }

    /// Creates a root-level [`RouteGroup`] with no path prefix.
    #[must_use]
    pub fn root() -> Self {
        Self::new("")
    }

    /// Adds a route relative to this group's prefix.
    #[must_use]
    pub fn route(mut self, path: &str, method_router: MethodRouter<S>) -> Self {
        let full_path = join_prefix(&self.prefix, path);
        self.direct_router = self.direct_router.route(&full_path, method_router);
        self
    }

    /// Registers a [`RouteModule`] inside this group (mounted under this group's prefix).
    #[must_use]
    pub fn module<M: RouteModule<S>>(mut self, module: M) -> Self {
        if self.prefix.is_empty() {
            self.direct_router = module.register(self.direct_router);
        } else {
            let sub = self.nested_router.take().unwrap_or_default();
            self.nested_router = Some(module.register(sub));
        }
        self
    }

    /// Merges a stateful [`Router<S>`] into this group (mounted under this group's prefix).
    #[must_use]
    pub fn merge(mut self, router: Router<S>) -> Self {
        if self.prefix.is_empty() {
            self.direct_router = self.direct_router.merge(router);
        } else {
            let sub = self.nested_router.take().unwrap_or_default();
            self.nested_router = Some(sub.merge(router));
        }
        self
    }

    /// Merges an already-bound stateless [`Router<()>`] into this group (mounted under this
    /// group's prefix).
    ///
    /// Converts `router` into `Router<S>` via `router.with_state(())` before group finalization so
    /// every custom [`RouteGroup::layer`], limit, timeout, concurrency budget, and idempotency
    /// policy applies uniformly alongside stateful routes in the same group.
    #[must_use]
    pub fn merge_stateless(self, router: Router<()>) -> Self {
        self.merge(router.with_state(()))
    }

    /// Configures an isolated request body byte limit for this group (overriding any global
    /// [`HttpDefaults`] body limit). Pass `None` to disable body limits for this group (including
    /// overriding Axum's default 2 MiB extractor limit).
    #[must_use]
    pub const fn with_max_body_bytes(mut self, limit: Option<usize>) -> Self {
        self.max_body_bytes = Some(limit);
        self
    }

    /// Configures an isolated request header timeout for this group (overriding any global
    /// [`HttpDefaults`] timeout). Pass `None` to disable request timeouts for this group.
    ///
    /// Note: this timeout covers time-to-response-headers (`next.run(req)`), not post-header
    /// streaming body duration; configure SSE post-header idle timeouts and heartbeats on
    /// [`crate::response::SseConfig`].
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Option<(StatusCode, Duration)>) -> Self {
        self.request_timeout = Some(timeout);
        self
    }

    /// Configures an isolated [`ConcurrencyBudget`] for this group (immediate admission check).
    ///
    /// The acquired concurrency slot is retained for the full response body lifetime (including
    /// SSE / streaming responses) until EOF, stream error, or drop.
    #[must_use]
    pub fn with_concurrency_budget(mut self, budget: ConcurrencyBudget) -> Self {
        self.concurrency_budget = Some((budget, None));
        self
    }

    /// Configures an isolated [`ConcurrencyBudget`] with bounded queueing timeout.
    ///
    /// The acquired concurrency slot is retained for the full response body lifetime (including
    /// SSE / streaming responses) until EOF, stream error, or drop.
    #[must_use]
    pub fn with_concurrency_budget_timeout(
        mut self,
        budget: ConcurrencyBudget,
        acquire_timeout: Duration,
    ) -> Self {
        self.concurrency_budget = Some((budget, Some(acquire_timeout)));
        self
    }

    /// Configures an [`IdempotencyPolicy`] scoped to all routes in this group (overriding any
    /// global [`RouterBuilder::with_idempotency_policy`]).
    #[must_use]
    pub const fn with_idempotency_policy(mut self, policy: IdempotencyPolicy) -> Self {
        self.idempotency_policy = Some(policy);
        self
    }

    /// Attaches a custom Tower [`Layer`] isolated to all routes in this group (including routes
    /// added via [`RouteGroup::route`], [`RouteGroup::module`], [`RouteGroup::merge`], and
    /// [`RouteGroup::merge_stateless`]).
    #[must_use]
    pub fn layer<L>(mut self, layer: L) -> Self
    where
        L: Layer<axum::routing::Route> + Clone + Send + Sync + 'static,
        L::Service: tower::Service<axum::extract::Request> + Clone + Send + Sync + 'static,
        <L::Service as tower::Service<axum::extract::Request>>::Response:
            axum::response::IntoResponse + 'static,
        <L::Service as tower::Service<axum::extract::Request>>::Error:
            Into<std::convert::Infallible> + 'static,
        <L::Service as tower::Service<axum::extract::Request>>::Future: Send + 'static,
    {
        self.layers
            .push(Box::new(move |router| router.layer(layer)));
        self
    }

    /// Binds shared `state` into all routes in this group after applying all group-scoped custom
    /// layers, while preserving its isolated body limit, timeout, concurrency budget, and
    /// idempotency policy.
    #[must_use]
    pub fn with_state(self, state: S) -> RouteGroup<()> {
        let mut combined = self.direct_router;
        if let Some(nested) = self.nested_router {
            combined = combined.nest(&self.prefix, nested);
        }
        for transform in self.layers {
            combined = transform(combined);
        }

        RouteGroup {
            prefix: String::new(),
            direct_router: combined.with_state(state),
            nested_router: None,
            max_body_bytes: self.max_body_bytes,
            request_timeout: self.request_timeout,
            concurrency_budget: self.concurrency_budget,
            idempotency_policy: self.idempotency_policy,
            layers: Vec::new(),
        }
    }

    /// Finalizes this group into a bound [`Router<()>`] with `state` and fallback global limits.
    pub(crate) fn into_router_with_state(
        self,
        state: S,
        fallback_body_limit: Option<Option<usize>>,
        fallback_timeout: Option<(StatusCode, Duration)>,
    ) -> Router<()> {
        let bound_group = self.with_state(state);
        let mut router = bound_group.direct_router;

        if let Some(policy) = bound_group.idempotency_policy {
            router = router.layer(IdempotencyPolicyLayer::new(policy));
        }

        let effective_body_limit = bound_group.max_body_bytes.or(fallback_body_limit);
        let effective_timeout = match bound_group.request_timeout {
            Some(explicit) => explicit,
            None => fallback_timeout,
        };

        apply_route_limits_and_timeout(
            router,
            effective_body_limit,
            bound_group.concurrency_budget,
            effective_timeout,
        )
    }
}

/// Generic ergonomic builder for composing routes, [`RouteModule`]s, [`RouteGroup`]s, bound
/// `Router<()>`s (such as [`crate::health::health_router`]), [`HttpDefaults`], security/rate-limit
/// layers, and unified single-span [`ObservationConfig`].
///
/// [`RouterBuilder::new`] and [`RouterBuilder::default`] enable recommended [`HttpDefaults`]
/// (1 MiB body limit, 15s header timeout, baseline [`SecurityHeadersConfig`], single `http.request`
/// tracing span) and unified RFC 9457 `404`/`405` Problem Details fallbacks. Use
/// [`RouterBuilder::bare`] to disable recommended middleware and implicit fallbacks for raw native
/// composition.
///
/// Defaults `S = ()` for stateless applications while supporting shared-state `RouterBuilder<S>`.
pub struct RouterBuilder<S = ()>
where
    S: Clone + Send + Sync + 'static,
{
    router: Router<S>,
    bound_routers: Vec<Router<()>>,
    groups: Vec<RouteGroup<S>>,
    stateless_groups: Vec<RouteGroup<()>>,
    observation: Option<ObservationConfig>,
    defaults: Option<HttpDefaults>,
    problem_policy: Option<ProblemPolicy>,
    diagnostic_redactor: Option<DiagnosticRedactor>,
    idempotency_policy: Option<IdempotencyPolicy>,
    security_headers: Option<Option<SecurityHeadersConfig>>,
    rate_limiter: Option<RateLimiter>,
    problem_fallbacks: bool,
}

impl<S> Default for RouterBuilder<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self {
            router: Router::new(),
            bound_routers: Vec::new(),
            groups: Vec::new(),
            stateless_groups: Vec::new(),
            observation: None,
            defaults: Some(HttpDefaults::default()),
            problem_policy: None,
            diagnostic_redactor: None,
            idempotency_policy: None,
            security_headers: None,
            rate_limiter: None,
            problem_fallbacks: true,
        }
    }
}

impl<S> RouterBuilder<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Creates a [`RouterBuilder`] with recommended [`HttpDefaults`] (1 MiB body limit, 15s
    /// time-to-response-headers timeout, single `http.request` trace span, baseline
    /// [`SecurityHeadersConfig::default()`]) and unified `404`/`405` Problem Details fallbacks.
    ///
    /// Every default can be individually overridden or disabled via [`Self::with_defaults`],
    /// [`Self::with_security_headers`], [`Self::without_security_headers`],
    /// [`Self::with_problem_fallbacks`], or per-group [`RouteGroup`] settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a bare [`RouterBuilder`] with all recommended [`HttpDefaults`] middleware and
    /// implicit `404`/`405` Problem Details fallbacks disabled.
    ///
    /// Useful for raw native Axum composition or opt-in middleware selection. Note that Axum's
    /// own built-in extractor defaults (such as Axum's 2 MiB `DefaultBodyLimit` for `Bytes`,
    /// `String`, and `Json`) remain untouched unless explicitly overridden by a route,
    /// [`RouteGroup::with_max_body_bytes`], or [`Self::with_defaults`].
    #[must_use]
    pub fn bare() -> Self {
        Self {
            router: Router::new(),
            bound_routers: Vec::new(),
            groups: Vec::new(),
            stateless_groups: Vec::new(),
            observation: None,
            defaults: None,
            problem_policy: None,
            diagnostic_redactor: None,
            idempotency_policy: None,
            security_headers: None,
            rate_limiter: None,
            problem_fallbacks: false,
        }
    }

    /// Registers a [`RouteModule<S>`] onto the ungrouped router.
    #[must_use]
    pub fn module<M: RouteModule<S>>(mut self, module: M) -> Self {
        self.router = module.register(self.router);
        self
    }

    /// Merges an existing stateful [`Router<S>`] into this application.
    #[must_use]
    pub fn merge(mut self, router: Router<S>) -> Self {
        self.router = self.router.merge(router);
        self
    }

    /// Merges an already-bound stateless [`Router<()>`] (such as [`crate::health::health_router`]
    /// or an OpenAPI router) alongside stateful routes.
    #[must_use]
    pub fn merge_stateless(mut self, router: Router<()>) -> Self {
        self.bound_routers.push(router);
        self
    }

    /// Adds a single stateful route at `path`.
    #[must_use]
    pub fn route(mut self, path: &str, method_router: MethodRouter<S>) -> Self {
        self.router = self.router.route(path, method_router);
        self
    }

    /// Registers an isolated [`RouteGroup<S>`] with its own prefix, body limit, timeout,
    /// concurrency budget, and middleware layers.
    #[must_use]
    pub fn group(mut self, group: RouteGroup<S>) -> Self {
        self.groups.push(group);
        self
    }

    /// Registers an isolated stateless [`RouteGroup<()>`] alongside stateful routes.
    #[must_use]
    pub fn stateless_group(mut self, group: RouteGroup<()>) -> Self {
        self.stateless_groups.push(group);
        self
    }

    /// Configures global request observation middleware applied on build.
    #[must_use]
    pub fn with_observation(mut self, config: ObservationConfig) -> Self {
        self.observation = Some(config);
        self
    }

    /// Replaces the global [`HttpDefaults`] configuration (body limit, header timeout, CORS,
    /// baseline security headers, and single `http.request` tracing).
    ///
    /// Individual [`RouteGroup`] limits/timeouts override global defaults (including disabling
    /// them with `None`); tracing is coordinated with [`ObservationConfig`] so at most one
    /// `http.request` span is emitted. An explicit [`Self::with_security_headers`] or
    /// [`Self::without_security_headers`] call takes precedence over
    /// `defaults.security_headers`.
    #[must_use]
    pub fn with_defaults(mut self, defaults: HttpDefaults) -> Self {
        self.defaults = Some(defaults);
        self
    }

    /// Configures the default [`ProblemPolicy`] injected into requests for
    /// [`crate::response::ApiError`].
    #[must_use]
    pub fn with_problem_policy(mut self, policy: ProblemPolicy) -> Self {
        self.problem_policy = Some(policy);
        self
    }

    /// Configures an optional [`DiagnosticRedactor`] for fail-closed server error observations.
    #[must_use]
    pub const fn with_diagnostic_redactor(mut self, redactor: DiagnosticRedactor) -> Self {
        self.diagnostic_redactor = Some(redactor);
        self
    }

    /// Configures a global default [`IdempotencyPolicy`] injected into request extensions.
    #[must_use]
    pub const fn with_idempotency_policy(mut self, policy: IdempotencyPolicy) -> Self {
        self.idempotency_policy = Some(policy);
        self
    }

    /// Configures or overrides global security response headers (`nosniff`, `X-Frame-Options`,
    /// `Referrer-Policy`, optional HSTS, CSP, Permissions-Policy).
    ///
    /// Takes precedence over [`HttpDefaults::security_headers`].
    #[must_use]
    pub fn with_security_headers(mut self, config: SecurityHeadersConfig) -> Self {
        self.security_headers = Some(Some(config));
        self
    }

    /// Disables global security response headers (overriding [`HttpDefaults::security_headers`]).
    #[must_use]
    pub fn without_security_headers(mut self) -> Self {
        self.security_headers = Some(None);
        self
    }

    /// Configures a global bounded keyed token-bucket [`RateLimiter`] returning `429` +
    /// `Retry-After`.
    #[must_use]
    pub fn with_rate_limit(mut self, limiter: RateLimiter) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Enables or disables unified Problem-JSON `404`/`405` (with `Allow`) fallbacks (`true` on
    /// [`Self::new`], `false` on [`Self::bare`]).
    #[must_use]
    pub const fn with_problem_fallbacks(mut self, enabled: bool) -> Self {
        self.problem_fallbacks = enabled;
        self
    }

    /// Binds shared application `state` into all stateful routes and groups, yielding a stateless
    /// [`RouterBuilder<()>`] ready for additional stateless routes or [`RouterBuilder::build`].
    #[must_use]
    pub fn with_state(self, state: S) -> RouterBuilder<()> {
        let mut bound_routers = self.bound_routers;
        bound_routers.push(self.router.with_state(state.clone()));

        let mut stateless_groups = self.stateless_groups;
        for group in self.groups {
            stateless_groups.push(group.with_state(state.clone()));
        }

        RouterBuilder {
            router: Router::new(),
            bound_routers,
            groups: Vec::new(),
            stateless_groups,
            observation: self.observation,
            defaults: self.defaults,
            problem_policy: self.problem_policy,
            diagnostic_redactor: self.diagnostic_redactor,
            idempotency_policy: self.idempotency_policy,
            security_headers: self.security_headers,
            rate_limiter: self.rate_limiter,
            problem_fallbacks: self.problem_fallbacks,
        }
    }

    /// Finalizes this application with `state`, applying per-group limits, global CORS/rate-limit/
    /// security headers, unified `404`/`405` problem fallbacks, and single-span global observation.
    ///
    /// # Layer Order & Policy Precedence (outermost to innermost)
    ///
    /// 1. Global [`ObservationConfig`] (`http.request` single span, correlation/request IDs,
    ///    [`ProblemPolicy`] scoping, and hooks/metrics) — or standalone [`ProblemPolicyLayer`] +
    ///    single `http.request` span when no [`ObservationConfig`] is installed
    /// 2. Global [`SecurityHeadersConfig`] (explicit override or [`HttpDefaults::security_headers`])
    /// 3. Global CORS from [`HttpDefaults::cors`]
    /// 4. Global [`RateLimiter`]
    /// 5. Problem fallbacks (`404`/`405`, preserving non-empty custom fallbacks and `Allow`)
    /// 6. Global [`IdempotencyPolicy`] (overridden inside any [`RouteGroup`] that sets its own
    ///    [`RouteGroup::with_idempotency_policy`])
    /// 7. Ungrouped routes and per-group routers (header timeout -> body-lifetime concurrency
    ///    budget -> body limit -> group idempotency policy -> group custom `.layer(...)`);
    ///    per-group body limit and timeout override [`HttpDefaults`] (including disabling them
    ///    via `None`).
    pub fn build_with_state(self, state: S) -> Router {
        let (
            global_body_limit,
            global_timeout,
            global_cors,
            defaults_security_headers,
            defaults_trace,
        ) = match self.defaults {
            Some(defaults) => (
                Some(defaults.max_body_bytes),
                defaults.request_timeout,
                defaults.cors,
                defaults.security_headers,
                defaults.trace,
            ),
            None => (None, None, None, None, false),
        };

        let mut ungrouped = self.router.with_state(state.clone());
        for bound in self.bound_routers {
            ungrouped = ungrouped.merge(bound);
        }
        ungrouped =
            apply_route_limits_and_timeout(ungrouped, global_body_limit, None, global_timeout);

        let mut combined = ungrouped;
        for group in self.groups {
            let group_router =
                group.into_router_with_state(state.clone(), global_body_limit, global_timeout);
            combined = combined.merge(group_router);
        }
        for sgroup in self.stateless_groups {
            let group_router = sgroup.into_router_with_state((), global_body_limit, global_timeout);
            combined = combined.merge(group_router);
        }

        if let Some(policy) = self.idempotency_policy {
            combined = combined.layer(IdempotencyPolicyLayer::new(policy));
        }

        if self.problem_fallbacks {
            combined = with_problem_fallbacks(combined);
        }

        if let Some(limiter) = self.rate_limiter {
            combined = combined.layer(RateLimitLayer::new(limiter));
        }

        if let Some(cors) = global_cors {
            combined = combined.layer(cors);
        }

        let effective_security_headers = match self.security_headers {
            Some(explicit) => explicit,
            None => defaults_security_headers,
        };
        if let Some(sec_headers) = effective_security_headers {
            combined = combined.layer(SecurityHeadersLayer::new(sec_headers));
        }

        if let Some(mut obs) = self.observation {
            if defaults_trace {
                obs = obs.with_http_trace(true);
            }
            if let Some(policy) = self.problem_policy {
                obs = obs.with_problem_policy(policy);
            }
            if let Some(redactor) = self.diagnostic_redactor {
                obs = obs.with_diagnostic_redactor(redactor);
            }
            combined = with_observation(combined, obs);
        } else {
            if defaults_trace {
                combined = with_single_http_trace(combined);
            }
            if self.problem_policy.is_some() || self.diagnostic_redactor.is_some() {
                let mut layer = ProblemPolicyLayer::new(self.problem_policy.unwrap_or_default());
                if let Some(redactor) = self.diagnostic_redactor {
                    layer = layer.with_redactor(redactor);
                }
                combined = combined.layer(layer);
            }
        }

        combined
    }
}

impl RouterBuilder<()> {
    /// Finalizes a stateless [`RouterBuilder<()>`] into an Axum [`Router`].
    pub fn build(self) -> Router {
        self.build_with_state(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderValue, Request, StatusCode, header};
    use axum::routing::get;
    use serde_json::{Value, json};
    use svrkit_runtime::{Lifecycle, ReadinessRegistry};
    use tower::ServiceExt as _;

    use crate::health::health_router;
    use crate::middleware::SecurityHeadersConfig;
    use crate::observation::ObservationConfig;
    use crate::stack::{
        DEFAULT_MAX_BODY_BYTES, DEFAULT_REQUEST_TIMEOUT, DEFAULT_TIMEOUT_STATUS, HttpDefaults,
    };

    use super::*;

    struct PingModule;

    impl RouteModule for PingModule {
        fn register(self, router: Router) -> Router {
            router.route("/ping", get(|| async { "pong" }))
        }
    }

    #[test]
    fn router_builder_new_default_and_bare_initialize_expected_config() {
        for builder in [RouterBuilder::<()>::new(), RouterBuilder::<()>::default()] {
            let defaults = builder.defaults.as_ref().expect("defaults enabled");
            assert_eq!(defaults.max_body_bytes, Some(DEFAULT_MAX_BODY_BYTES));
            assert_eq!(
                defaults.request_timeout,
                Some((DEFAULT_TIMEOUT_STATUS, DEFAULT_REQUEST_TIMEOUT))
            );
            assert!(defaults.cors.is_none());
            assert_eq!(
                defaults.security_headers,
                Some(SecurityHeadersConfig::default())
            );
            assert!(defaults.trace);
            assert!(builder.problem_fallbacks);
            assert!(builder.security_headers.is_none());
        }

        let bare = RouterBuilder::<()>::bare();
        assert!(bare.defaults.is_none());
        assert!(!bare.problem_fallbacks);
        assert!(bare.security_headers.is_none());
    }

    #[tokio::test]
    async fn router_builder_composes_modules_health_router_defaults_and_observation() {
        let lifecycle = Lifecycle::default();
        let registry = ReadinessRegistry::new(lifecycle.signal());
        registry
            .register_critical("db", Duration::from_secs(1), || async {
                Ok::<(), &'static str>(())
            })
            .expect("register probe");

        let app = RouterBuilder::new()
            .module(PingModule)
            .merge_stateless(health_router("demo-api", "1.0.0", registry.clone()))
            .with_defaults(HttpDefaults::default().with_trace(false))
            .with_observation(ObservationConfig::new())
            .build();

        let live = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(live.status(), StatusCode::OK);
        assert!(live.headers().contains_key("x-correlation-id"));
        assert_eq!(
            live.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            live.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        let live_body = to_bytes(live.into_body(), 1024).await.expect("body");
        let live_json: Value = serde_json::from_slice(&live_body).expect("json");
        assert_eq!(
            live_json,
            json!({
                "status": "live",
                "code": "SERVICE_LIVE",
                "service": "demo-api",
                "version": "1.0.0"
            })
        );

        let not_ready = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(not_ready.into_body(), 2048).await.expect("body");
        let json_val: Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json_val["code"], "SERVICE_NOT_READY");

        let _ = registry.refresh_all().await;

        let ready = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(ready.status(), StatusCode::OK);
        let body = to_bytes(ready.into_body(), 1024).await.expect("body");
        let json_val: Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            json_val,
            json!({
                "status": "ready",
                "code": "SERVICE_READY",
                "service": "demo-api",
                "version": "1.0.0",
                "degraded": false
            })
        );

        let ping = app
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(ping.status(), StatusCode::OK);
        assert_eq!(
            ping.headers().get(header::X_FRAME_OPTIONS),
            Some(&HeaderValue::from_static("DENY"))
        );
    }
}
