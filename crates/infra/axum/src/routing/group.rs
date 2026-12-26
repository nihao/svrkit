//! Modular route registrars ([`RouteModule`]) and isolated [`RouteGroup`] composition.

use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::MethodRouter;
use svrkit_core::IdempotencyPolicy;
use svrkit_http::IdempotencyMismatchPolicy;
use tower::Layer;

use crate::middleware::admission::ConcurrencyBudget;
use crate::middleware::{
    apply_body_limit_layer, apply_concurrency_budget_layer, apply_timeout_layer,
};
use crate::request::{IdempotencyMismatchPolicyLayer, IdempotencyPolicyLayer};

/// Modular route registrar composed by [`super::RouterBuilder::module`] and [`RouteGroup::module`].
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

/// Applies per-route/per-group request body limit, time-to-response-headers timeout, and
/// body-lifetime concurrency budget in canonical order (innermost -> outermost):
/// `body_limit` -> `header_timeout` -> `concurrency_budget`.
///
/// Placing `concurrency_budget` outside `header_timeout` guarantees deterministic admission
/// (`503`) vs handler execution timeout (`408`) semantics when a group configures a bounded
/// `acquire_timeout`.
pub(super) fn apply_route_limits_and_timeout(
    mut router: Router,
    body_limit: Option<Option<usize>>,
    concurrency_budget: Option<(ConcurrencyBudget, Option<Duration>)>,
    timeout: Option<(StatusCode, Duration)>,
) -> Router {
    if let Some(limit) = body_limit {
        router = apply_body_limit_layer(router, limit);
    }
    if let Some((status, duration)) = timeout {
        router = apply_timeout_layer(router, status, duration);
    }
    if let Some((budget, acquire_timeout)) = concurrency_budget {
        router = apply_concurrency_budget_layer(router, budget, acquire_timeout);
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
    idempotency_mismatch_policy: Option<IdempotencyMismatchPolicy>,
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
            idempotency_mismatch_policy: None,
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
    /// [`crate::stack::HttpDefaults`] body limit). Pass `None` to disable body limits for this
    /// group (including overriding Axum's default 2 MiB extractor limit).
    #[must_use]
    pub const fn with_max_body_bytes(mut self, limit: Option<usize>) -> Self {
        self.max_body_bytes = Some(limit);
        self
    }

    /// Configures an isolated request header timeout for this group (overriding any global
    /// [`crate::stack::HttpDefaults`] timeout). Pass `None` to disable request timeouts for this
    /// group.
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
    /// global [`super::RouterBuilder::with_idempotency_policy`]).
    #[must_use]
    pub const fn with_idempotency_policy(mut self, policy: IdempotencyPolicy) -> Self {
        self.idempotency_policy = Some(policy);
        self
    }

    /// Configures an [`IdempotencyMismatchPolicy`] scoped to all routes in this group (overriding
    /// any global [`super::RouterBuilder::with_idempotency_mismatch_policy`]).
    #[must_use]
    pub const fn with_idempotency_mismatch_policy(
        mut self,
        policy: IdempotencyMismatchPolicy,
    ) -> Self {
        self.idempotency_mismatch_policy = Some(policy);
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
            idempotency_mismatch_policy: self.idempotency_mismatch_policy,
            layers: Vec::new(),
        }
    }

    /// Finalizes this group into a bound [`Router<()>`] with `state` and fallback global limits.
    pub(super) fn into_router_with_state(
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
        if let Some(mismatch_policy) = bound_group.idempotency_mismatch_policy {
            router = router.layer(IdempotencyMismatchPolicyLayer::new(mismatch_policy));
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
