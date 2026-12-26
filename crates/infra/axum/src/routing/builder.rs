//! Top-level [`RouterBuilder`] application composer with canonical middleware ordering.

use axum::Router;
use axum::routing::MethodRouter;
use svrkit_core::{DiagnosticRedactor, IdempotencyPolicy};
use svrkit_http::{IdempotencyMismatchPolicy, ProblemPolicy};
use svrkit_runtime::ReadinessRegistry;

use crate::health::health_router;
use crate::middleware::limits::apply_global_concurrency_budget_layer;
use crate::middleware::{
    RateLimitLayer, RateLimiter, SecurityHeadersConfig, SecurityHeadersLayer,
    with_problem_fallbacks,
};
use crate::observation::{ObservationConfig, with_observation, with_single_http_trace};
use crate::request::{IdempotencyMismatchPolicyLayer, IdempotencyPolicyLayer};
use crate::response::ProblemPolicyLayer;
use crate::stack::HttpDefaults;

use super::group::{RouteGroup, RouteModule, apply_route_limits_and_timeout};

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
    idempotency_mismatch_policy: Option<IdempotencyMismatchPolicy>,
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
            idempotency_mismatch_policy: None,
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
            idempotency_mismatch_policy: None,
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

    /// Mounts the standard `/health/live` and `/health/ready` endpoints backed by `readiness`
    /// without manual `.merge_stateless(health_router(..., readiness.clone()))` boilerplate.
    #[must_use]
    pub fn with_health(
        self,
        service_name: impl Into<String>,
        version: impl Into<String>,
        readiness: &ReadinessRegistry,
    ) -> Self {
        self.merge_stateless(health_router(service_name, version, readiness.clone()))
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

    /// Configures a global default [`IdempotencyMismatchPolicy`] scoped onto requests for
    /// [`crate::response::ReplyWithEtag::from_idempotent_auto`] (overridden per [`RouteGroup`]).
    #[must_use]
    pub const fn with_idempotency_mismatch_policy(
        mut self,
        policy: IdempotencyMismatchPolicy,
    ) -> Self {
        self.idempotency_mismatch_policy = Some(policy);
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
            idempotency_mismatch_policy: self.idempotency_mismatch_policy,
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
    /// 4. Global in-flight concurrency cap from [`HttpDefaults::max_in_flight`] (`503` +
    ///    `Retry-After: 1`, exempting `/health/live` and `/health/ready`)
    /// 5. Global [`RateLimiter`]
    /// 6. Problem fallbacks (`404`/`405`, preserving non-empty custom fallbacks and `Allow`)
    /// 7. Global [`IdempotencyPolicy`] (overridden inside any [`RouteGroup`] that sets its own
    ///    [`RouteGroup::with_idempotency_policy`])
    /// 8. Ungrouped routes and per-group routers (body-lifetime concurrency budget -> header
    ///    timeout -> body limit -> group idempotency policy -> group custom `.layer(...)`);
    ///    per-group body limit and timeout override [`HttpDefaults`] (including disabling them
    ///    via `None`).
    pub fn build_with_state(self, state: S) -> Router {
        let (
            global_body_limit,
            global_max_in_flight,
            global_timeout,
            global_cors,
            defaults_security_headers,
            defaults_trace,
        ) = match self.defaults {
            Some(defaults) => (
                Some(defaults.max_body_bytes),
                defaults.max_in_flight,
                defaults.request_timeout,
                defaults.cors,
                defaults.security_headers,
                defaults.trace,
            ),
            None => (None, None, None, None, None, false),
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
        if let Some(mismatch_policy) = self.idempotency_mismatch_policy {
            combined = combined.layer(IdempotencyMismatchPolicyLayer::new(mismatch_policy));
        }

        if self.problem_fallbacks {
            combined = with_problem_fallbacks(combined);
        }

        if let Some(limiter) = self.rate_limiter {
            combined = combined.layer(RateLimitLayer::new(limiter));
        }

        if let Some(max_in_flight) = global_max_in_flight {
            combined = apply_global_concurrency_budget_layer(combined, max_in_flight);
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
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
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
        DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT, DEFAULT_REQUEST_TIMEOUT,
        DEFAULT_TIMEOUT_STATUS, HttpDefaults,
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
            assert_eq!(defaults.max_in_flight, Some(DEFAULT_MAX_IN_FLIGHT));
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

    #[tokio::test]
    async fn with_health_mismatch_policy_into_api_and_typed_id_path_work() {
        use crate::request::Path;
        use crate::response::{IntoApiResult as _, ReplyWithEtag};
        use svrkit_core::{IdFormatError, IdempotentExecution, TypedId};
        use svrkit_http::IdempotencyMismatchPolicy;

        struct ItemTag;
        type ItemId = TypedId<ItemTag>;

        let lifecycle = Lifecycle::default();
        let registry = ReadinessRegistry::new(lifecycle.signal());
        let _ = registry.refresh_all().await;

        let app = RouterBuilder::new()
            .with_defaults(HttpDefaults::default().with_trace(false))
            .with_health("orders", "0.6.0", &registry)
            .with_idempotency_mismatch_policy(IdempotencyMismatchPolicy::Rejected422)
            .route(
                "/mismatch-422",
                get(|| async {
                    ReplyWithEtag::<serde_json::Value>::from_idempotent_auto(
                        IdempotentExecution::<()>::Mismatch,
                        |()| ReplyWithEtag::ok_version(json!({}), 1),
                    )
                }),
            )
            .group(
                RouteGroup::new("/v2")
                    .with_idempotency_mismatch_policy(IdempotencyMismatchPolicy::Conflict409)
                    .route(
                        "/mismatch-409",
                        get(|| async {
                            ReplyWithEtag::<serde_json::Value>::from_idempotent_auto(
                                IdempotentExecution::<()>::Mismatch,
                                |()| ReplyWithEtag::ok_version(json!({}), 1),
                            )
                        }),
                    ),
            )
            .route(
                "/items/{id}",
                get(|Path(id): Path<ItemId>| async move {
                    let _: () = Err::<(), IdFormatError>(IdFormatError::Empty)
                        .or(Ok::<(), IdFormatError>(()))
                        .into_api()?;
                    Ok::<_, crate::ApiError>(id.as_str().to_owned())
                }),
            )
            .build();

        let live = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(live.status(), StatusCode::OK);

        let r422 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mismatch-422")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(r422.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let r409 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v2/mismatch-409")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(r409.status(), StatusCode::CONFLICT);

        let ok_id = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/items/item-42")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(ok_id.status(), StatusCode::OK);

        let bad_id = app
            .oneshot(
                Request::builder()
                    .uri("/items/%20%20")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(bad_id.status(), StatusCode::BAD_REQUEST);
    }
}
