//! Generic modular routing primitives: [`ServerModule`], [`RouteGroup`], and [`AppBuilder`]
//! supporting both already-bound `Router<()>` and shared-state `Router<S>` composition, isolated
//! per-group limits/timeouts/concurrency/layers, and single-span global observation.

use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{MethodRouter, get};
use axum::{Json, Router};
use serde_json::{Value, json};
use svrkit_core::{ApplicationError, DiagnosticRedactor, IdempotencyPolicy, ProblemPolicy};
use svrkit_runtime::{ReadinessMonitor, ReadinessRegistry};
use tower::Layer;

use crate::admission::ConcurrencyBudget;
use crate::middleware::{
    RateLimitLayer, RateLimiter, SecurityHeadersConfig, SecurityHeadersLayer,
    apply_body_limit_layer, apply_concurrency_budget_layer, apply_timeout_layer,
    with_problem_fallbacks,
};
use crate::observation::{ObservationConfig, current_correlation_id, with_observation};
use crate::problem::problem_json_response;
use crate::request::IdempotencyPolicyLayer;
use crate::response::{ApiError, ProblemPolicyLayer};
use crate::stack::HttpStack;

/// Modular route registrar composed by [`AppBuilder::module`] and [`RouteGroup::module`].
///
/// Defaults `S = ()` for full backwards compatibility with `0.2.0` stateless modules.
pub trait ServerModule<S = ()>
where
    S: Clone + Send + Sync + 'static,
{
    /// Registers this module's routes and layers onto `router`.
    fn register(self, router: Router<S>) -> Router<S>;
}

impl<S> ServerModule<S> for Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn register(self, router: Router<S>) -> Router<S> {
        router.merge(self)
    }
}

impl<S, F> ServerModule<S> for F
where
    S: Clone + Send + Sync + 'static,
    F: FnOnce(Router<S>) -> Router<S>,
{
    fn register(self, router: Router<S>) -> Router<S> {
        self(router)
    }
}

/// Validates that `doc` is a minimally well-formed OpenAPI 3.1 JSON document:
/// top-level object with `"openapi"` starting with `"3.1."`, an `"info"` object, and a `"paths"`
/// object.
pub fn validate_openapi_31_document(doc: &Value) -> Result<(), String> {
    let Some(obj) = doc.as_object() else {
        return Err("OpenAPI document must be a JSON object".to_owned());
    };
    let Some(version) = obj.get("openapi").and_then(Value::as_str) else {
        return Err("OpenAPI document is missing string field `openapi`".to_owned());
    };
    if !version.starts_with("3.1.") {
        return Err(format!(
            "OpenAPI version must start with `3.1.`, got `{version}`"
        ));
    }
    if !obj.get("info").is_some_and(Value::is_object) {
        return Err("OpenAPI document is missing object field `info`".to_owned());
    }
    if !obj.get("paths").is_some_and(Value::is_object) {
        return Err("OpenAPI document is missing object field `paths`".to_owned());
    }
    Ok(())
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

    /// Registers a [`ServerModule`] inside this group (mounted under this group's prefix).
    #[must_use]
    pub fn module<M: ServerModule<S>>(mut self, module: M) -> Self {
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
    /// [`HttpStack`] body limit). Pass `None` to disable body limits for this group.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, limit: Option<usize>) -> Self {
        self.max_body_bytes = Some(limit);
        self
    }

    /// Configures an isolated request header timeout for this group (overriding any global
    /// [`HttpStack`] timeout). Pass `None` to disable request timeouts for this group (recommended
    /// for SSE / long-lived streaming endpoints).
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
    /// global [`AppBuilder::with_idempotency_policy`]).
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
        if let Some(limit) = effective_body_limit {
            router = apply_body_limit_layer(router, limit);
        }

        if let Some((budget, acquire_timeout)) = bound_group.concurrency_budget {
            router = apply_concurrency_budget_layer(router, budget, acquire_timeout);
        }

        let effective_timeout = match bound_group.request_timeout {
            Some(explicit) => explicit,
            None => fallback_timeout,
        };
        if let Some((status, duration)) = effective_timeout {
            router = apply_timeout_layer(router, status, duration);
        }

        router
    }
}

/// Generic ergonomic builder for composing [`ServerModule`]s, [`RouteGroup`]s, bound
/// `Router<()>`s, health/OpenAPI endpoints, [`HttpStack`], security/rate-limit layers, and
/// unified single-span [`ObservationConfig`].
///
/// Defaults `S = ()` for full backwards compatibility with `0.2.0`.
pub struct AppBuilder<S = ()>
where
    S: Clone + Send + Sync + 'static,
{
    router: Router<S>,
    bound_routers: Vec<Router<()>>,
    groups: Vec<RouteGroup<S>>,
    stateless_groups: Vec<RouteGroup<()>>,
    observation: Option<ObservationConfig>,
    stack: Option<HttpStack>,
    problem_policy: Option<ProblemPolicy>,
    diagnostic_redactor: Option<DiagnosticRedactor>,
    idempotency_policy: Option<IdempotencyPolicy>,
    security_headers: Option<SecurityHeadersConfig>,
    rate_limiter: Option<RateLimiter>,
    problem_fallbacks: bool,
}

impl<S> Default for AppBuilder<S>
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
            stack: None,
            problem_policy: None,
            diagnostic_redactor: None,
            idempotency_policy: None,
            security_headers: None,
            rate_limiter: None,
            problem_fallbacks: true,
        }
    }
}

impl<S> AppBuilder<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Creates an empty [`AppBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a [`ServerModule<S>`] onto the ungrouped router.
    #[must_use]
    pub fn module<M: ServerModule<S>>(mut self, module: M) -> Self {
        self.router = module.register(self.router);
        self
    }

    /// Merges an existing stateful [`Router<S>`] into this application.
    #[must_use]
    pub fn merge(mut self, router: Router<S>) -> Self {
        self.router = self.router.merge(router);
        self
    }

    /// Merges an already-bound stateless [`Router<()>`] alongside stateful routes.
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

    /// Registers a `GET` liveness endpoint at `path` returning `200 OK` `{"status":"ok"}`.
    #[must_use]
    pub fn with_liveness_route(self, path: &str) -> Self {
        self.merge_stateless(Router::new().route(
            path,
            get(|| async { (StatusCode::OK, Json(json!({ "status": "ok" }))) }),
        ))
    }

    /// Registers a `GET` readiness endpoint at `path` backed by legacy [`ReadinessMonitor`].
    ///
    /// Returns `200 OK` `{"status":"ready"}` when `monitor.snapshot().ready`, otherwise
    /// `503 Service Unavailable` `{"status":"not_ready","reason": ...}`.
    #[must_use]
    pub fn with_readiness_route(self, path: &str, monitor: ReadinessMonitor) -> Self {
        self.merge_stateless(Router::new().route(
            path,
            get(move || {
                let monitor = monitor.clone();
                async move {
                    let snapshot = monitor.snapshot();
                    if snapshot.ready {
                        (StatusCode::OK, Json(json!({ "status": "ready" }))).into_response()
                    } else {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({
                                "status": "not_ready",
                                "reason": snapshot.reason,
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        ))
    }

    /// Registers a `GET` readiness endpoint at `path` backed by [`ReadinessRegistry`].
    ///
    /// Returns `200 OK` `{"status":"ready","degraded":<bool>}` when ready, or a fail-closed
    /// sanitized `503 SERVICE_NOT_READY` `application/problem+json` response when unready.
    #[must_use]
    pub fn with_readiness_registry_route(self, path: &str, registry: ReadinessRegistry) -> Self {
        self.merge_stateless(Router::new().route(
            path,
            get(move || {
                let registry = registry.clone();
                async move {
                    let snap = registry.public_snapshot();
                    if snap.ready {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "status": "ready",
                                "degraded": snap.degraded,
                            })),
                        )
                            .into_response()
                    } else {
                        let title = snap.reason.unwrap_or("Service not ready");
                        ApiError::new(ApplicationError::service_not_ready(title))
                            .with_no_store()
                            .into_response()
                    }
                }
            }),
        ))
    }

    /// Registers a `GET` OpenAPI 3.1 JSON document route at `path`.
    ///
    /// Validates the built document with [`validate_openapi_31_document`] and returns a `500`
    /// `application/problem+json` response if validation fails.
    #[must_use]
    pub fn with_openapi_31_route<F>(self, path: &str, build_doc: F) -> Self
    where
        F: Fn() -> Value + Clone + Send + Sync + 'static,
    {
        self.merge_stateless(Router::new().route(
            path,
            get(move || {
                let build_doc = build_doc.clone();
                async move { serve_openapi_31(&build_doc) }
            }),
        ))
    }

    /// Configures global request observation middleware applied on build.
    #[must_use]
    pub fn with_observation(mut self, config: ObservationConfig) -> Self {
        self.observation = Some(config);
        self
    }

    /// Configures the global [`HttpStack`] defaults (body limit, timeout, CORS, tracing).
    ///
    /// Individual [`RouteGroup`] limits/timeouts override global stack defaults; tracing is
    /// coordinated with [`ObservationConfig`] so at most one `http.request` span is emitted.
    #[must_use]
    pub fn with_stack(mut self, stack: HttpStack) -> Self {
        self.stack = Some(stack);
        self
    }

    /// Configures the default [`ProblemPolicy`] injected into requests for [`ApiError`].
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

    /// Configures global security response headers (`nosniff`, `X-Frame-Options`, `Referrer-Policy`,
    /// optional HSTS).
    #[must_use]
    pub fn with_security_headers(mut self, config: SecurityHeadersConfig) -> Self {
        self.security_headers = Some(config);
        self
    }

    /// Configures a global bounded keyed token-bucket [`RateLimiter`] returning `429` +
    /// `Retry-After`.
    #[must_use]
    pub fn with_rate_limit(mut self, limiter: RateLimiter) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Enables or disables unified Problem-JSON `404`/`405` (with `Allow`) fallbacks (default
    /// `true`).
    #[must_use]
    pub const fn with_problem_fallbacks(mut self, enabled: bool) -> Self {
        self.problem_fallbacks = enabled;
        self
    }

    /// Binds shared application `state` into all stateful routes and groups, yielding a stateless
    /// [`AppBuilder<()>`] ready for additional stateless routes or [`AppBuilder::build`].
    #[must_use]
    pub fn with_state(self, state: S) -> AppBuilder<()> {
        let mut bound_routers = self.bound_routers;
        bound_routers.push(self.router.with_state(state.clone()));

        let mut stateless_groups = self.stateless_groups;
        for group in self.groups {
            stateless_groups.push(group.with_state(state.clone()));
        }

        AppBuilder {
            router: Router::new(),
            bound_routers,
            groups: Vec::new(),
            stateless_groups,
            observation: self.observation,
            stack: self.stack,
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
    ///    [`ProblemPolicy`] scoping, and hooks/metrics)
    /// 2. Global [`SecurityHeadersConfig`]
    /// 3. Global CORS from [`HttpStack`]
    /// 4. Global [`RateLimiter`]
    /// 5. Problem fallbacks (`404`/`405`, preserving non-empty custom fallbacks and `Allow`)
    /// 6. Global [`IdempotencyPolicy`] (overridden inside any [`RouteGroup`] that sets its own
    ///    [`RouteGroup::with_idempotency_policy`])
    /// 7. Per-group middleware (header timeout -> body-lifetime concurrency budget -> body limit
    ///    -> group idempotency policy -> group custom `.layer(...)`); per-group body limit and
    ///    timeout override [`HttpStack`] defaults (including disabling them via `Some(None)`).
    pub fn build_with_state(self, state: S) -> Router {
        let (has_stack, global_body_limit, global_timeout, global_cors, stack_trace) =
            match self.stack {
                Some(stack) => (
                    true,
                    Some(stack.max_body_bytes),
                    stack.request_timeout,
                    stack.cors,
                    stack.trace,
                ),
                None => (false, None, None, None, false),
            };

        let mut ungrouped = self.router.with_state(state.clone());
        for bound in self.bound_routers {
            ungrouped = ungrouped.merge(bound);
        }

        if has_stack {
            if let Some(limit) = global_body_limit {
                ungrouped = apply_body_limit_layer(ungrouped, limit);
            }
            if let Some((status, duration)) = global_timeout {
                ungrouped = apply_timeout_layer(ungrouped, status, duration);
            }
        }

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

        if let Some(sec_headers) = self.security_headers {
            combined = combined.layer(SecurityHeadersLayer::new(sec_headers));
        }

        if let Some(mut obs) = self.observation {
            if stack_trace {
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
            if stack_trace {
                combined = crate::observation::with_single_http_trace(combined);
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

impl AppBuilder<()> {
    /// Finalizes a stateless [`AppBuilder<()>`] into an Axum [`Router`].
    pub fn build(self) -> Router {
        self.build_with_state(())
    }
}

fn serve_openapi_31<F: Fn() -> Value>(build_doc: &F) -> Response {
    let doc = build_doc();
    match validate_openapi_31_document(&doc) {
        Ok(()) => (StatusCode::OK, Json(doc)).into_response(),
        Err(reason) => {
            let corr = current_correlation_id();
            problem_json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                corr.as_deref(),
                &json!({
                    "status": 500,
                    "title": "Internal Server Error",
                    "detail": format!("invalid OpenAPI 3.1 document: {reason}"),
                }),
            )
        }
    }
}
