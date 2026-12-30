//! Native Axum [`axum::Router`] policy extension ([`RouterPolicyExt`]) and value-typed
//! [`HttpPolicyConfig`].
//!
//! Preserves 100% native `axum::Router<S>` (and `utoipa_axum::OpenApiRouter`) composition without
//! black-box wrapper builders, while applying production defaults in canonical order:
//! - `1 MiB` request body limit (`413 PAYLOAD_TOO_LARGE` Problem Details)
//! - `512` global in-flight concurrency cap (`503 SERVICE_NOT_READY` + `Retry-After: 1`, exempting
//!   `/health/live` and `/health/ready`)
//! - `15s` time-to-response-headers timeout (`408 REQUEST_TIMEOUT` Problem Details)
//! - Baseline [`SecurityHeadersConfig`] (`nosniff`, `DENY`, `no-referrer`)
//! - Unified `404`/`405` (preserving RFC 9110 `Allow`) RFC 9457 Problem Details fallbacks
//! - Outer single-span [`crate::layer::RequestContextLayer`] (zero `tokio::task_local!`, zero `Box::pin`)

use std::time::Duration;

use crate::extract::auth::{AuthLayer, Authenticator};
use crate::extract::{
    IdempotencyMismatchPolicyLayer, IdempotencyPolicyLayer, TrustedProxyPolicyLayer,
};
use crate::layer::{
    ConcurrencyBudget, CorsLayer, CsrfOriginGuardLayer, CsrfOriginGuardPolicy, OriginGuardLayer,
    OriginGuardPolicy, RequestConcurrencyBudget, RequestContextConfig, RequestContextLayer,
    SecurityHeadersConfig, SecurityHeadersLayer, ShardedGcraRateLimitLayer as RateLimitLayer,
    ShardedGcraRateLimiter as RateLimiter, StreamSubscriptionBudget, TrustedProxyPolicy,
    UNMATCHED_ROUTE_LABEL,
};
use crate::protocol::IdempotencyMismatchPolicy;
use crate::routing::health::health_router;
use crate::routing::limits::{
    apply_body_limit_layer, apply_concurrency_budget_layer, apply_dual_concurrency_budget_layer,
    apply_global_concurrency_budget_layer, apply_stream_concurrency_budget_layer,
    apply_timeout_layer, with_problem_fallbacks,
};
use axum::Router;
use axum::extract::MatchedPath;
use axum::http::StatusCode;
use svrkit_core::IdempotencyPolicy;
use svrkit_core::runtime::ReadinessRegistry;

/// Attaches Axum's [`MatchedPath`] route-template extractor to `config` when
/// `config.route_extractor` is `None` (collapsing unmatched `404` requests to
/// [`UNMATCHED_ROUTE_LABEL`] `"__unmatched__"` to prevent high-cardinality metric/span label
/// explosions) and installs [`RequestContextLayer`] on `router`.
pub fn with_request_context<S>(router: Router<S>, mut config: RequestContextConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    if config.route_extractor.is_none() {
        config.route_extractor = Some(std::sync::Arc::new(|parts| {
            Some(parts.extensions.get::<MatchedPath>().map_or_else(
                || UNMATCHED_ROUTE_LABEL.to_owned(),
                |matched| matched.as_str().to_owned(),
            ))
        }));
    }
    router.layer(RequestContextLayer::new(config))
}

/// Default maximum request body size (`1 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
/// Default global maximum in-flight short requests (`512`).
pub const DEFAULT_MAX_IN_FLIGHT: usize = 512;
/// Default global maximum concurrent long-lived SSE / MCP stream subscriptions (`256`).
pub const DEFAULT_MAX_STREAM_SUBSCRIPTIONS: usize = 256;
/// Default per-request time-to-response-headers timeout duration (`15s`).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default HTTP status returned on request timeout (`408 Request Timeout`).
pub const DEFAULT_TIMEOUT_STATUS: StatusCode = StatusCode::REQUEST_TIMEOUT;

/// Flat dual-class HTTP policy configuration applied natively to [`axum::Router`] via
/// [`RouterPolicyExt::with_http_policy`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct HttpPolicyConfig {
    /// Maximum request body byte limit (`None` disables Axum's default limit).
    pub max_body_bytes: Option<usize>,
    /// Global short-request in-flight concurrency guardrail (`/health/*` exempt).
    pub max_in_flight: Option<usize>,
    /// Dedicated [`StreamSubscriptionBudget`] isolating long-lived SSE/stream endpoints.
    pub max_stream_subscriptions: Option<usize>,
    /// Time-to-response-headers request timeout returning RFC 9457 Problem Details.
    pub request_timeout: Option<(StatusCode, Duration)>,
    /// Optional global CORS layer.
    pub cors: Option<CorsLayer>,
    /// Optional unsafe-method `Origin` allowlist guard mounted inside [`RequestContextLayer`].
    pub origin_guard: Option<OriginGuardPolicy>,
    /// Optional Double-Submit CSRF + `Origin` guard mounted inside [`RequestContextLayer`].
    pub csrf_guard: Option<CsrfOriginGuardPolicy>,
    /// Optional baseline security response headers configuration.
    pub security_headers: Option<SecurityHeadersConfig>,
    /// Optional global bounded keyed GCRA [`RateLimiter`].
    pub rate_limiter: Option<RateLimiter>,
    /// Optional global [`IdempotencyPolicy`] injected into request extensions.
    pub idempotency_policy: Option<IdempotencyPolicy>,
    /// Optional global [`IdempotencyMismatchPolicy`] injected into request extensions.
    pub idempotency_mismatch_policy: Option<IdempotencyMismatchPolicy>,
    /// [`TrustedProxyPolicy`] injected for [`crate::ClientIp`] extraction (`direct` by default).
    pub trusted_proxies: TrustedProxyPolicy,
    /// Enables unified RFC 9457 `404`/`405` fallbacks (`true` by default).
    pub problem_fallbacks: bool,
    /// Optional outer [`crate::layer::RequestContextLayer`] configuration.
    pub request_context: Option<RequestContextConfig>,
}

impl Default for HttpPolicyConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            max_in_flight: Some(DEFAULT_MAX_IN_FLIGHT),
            max_stream_subscriptions: Some(DEFAULT_MAX_STREAM_SUBSCRIPTIONS),
            request_timeout: Some((DEFAULT_TIMEOUT_STATUS, DEFAULT_REQUEST_TIMEOUT)),
            cors: None,
            origin_guard: None,
            csrf_guard: None,
            security_headers: Some(SecurityHeadersConfig::default()),
            rate_limiter: None,
            idempotency_policy: None,
            idempotency_mismatch_policy: None,
            trusted_proxies: TrustedProxyPolicy::direct(),
            problem_fallbacks: true,
            request_context: Some(RequestContextConfig::default()),
        }
    }
}

impl HttpPolicyConfig {
    /// Creates an [`HttpPolicyConfig`] with recommended production defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a minimal [`HttpPolicyConfig`] with all optional layers disabled.
    #[must_use]
    pub fn minimal() -> Self {
        Self {
            max_body_bytes: None,
            max_in_flight: None,
            max_stream_subscriptions: None,
            request_timeout: None,
            cors: None,
            origin_guard: None,
            csrf_guard: None,
            security_headers: None,
            rate_limiter: None,
            idempotency_policy: None,
            idempotency_mismatch_policy: None,
            trusted_proxies: TrustedProxyPolicy::direct(),
            problem_fallbacks: false,
            request_context: None,
        }
    }
}

impl svrkit_core::config::ValidateConfig for HttpPolicyConfig {
    fn validate(&self, issues: &mut svrkit_core::config::ConfigIssues) {
        if self.max_body_bytes == Some(0) {
            issues.push(
                "http_policy.max_body_bytes",
                "max_body_bytes must be greater than zero when set",
            );
        }
        if self.max_in_flight == Some(0) {
            issues.push(
                "http_policy.max_in_flight",
                "max_in_flight must be greater than zero when set",
            );
        }
        if self.max_stream_subscriptions == Some(0) {
            issues.push(
                "http_policy.max_stream_subscriptions",
                "max_stream_subscriptions must be greater than zero when set",
            );
        }
        if let Some((_, timeout)) = self.request_timeout
            && timeout.is_zero()
        {
            issues.push(
                "http_policy.request_timeout",
                "request_timeout duration must be greater than zero",
            );
        }
        if let Some(sec) = &self.security_headers {
            sec.validate(issues);
        }
        if let Some(ctx) = &self.request_context {
            ctx.validate(issues);
        }
    }
}

/// Native extension trait applying `svrkit` HTTP policy layers directly to [`axum::Router<S>`].
pub trait RouterPolicyExt<S>: Sized
where
    S: Clone + Send + Sync + 'static,
{
    /// Applies `policy` in canonical order (innermost -> outermost):
    /// 1. Body byte limit (`413`)
    /// 2. Time-to-response-headers timeout (`408`)
    /// 3. Idempotency & mismatch policies (request extensions)
    /// 4. Unified `404`/`405` RFC 9457 Problem Details fallbacks
    /// 5. Rate limiter (`429`)
    /// 6. Global in-flight concurrency cap (`503`, exempting `/health/live` & `/health/ready`)
    /// 7. CORS
    /// 8. Security response headers
    /// 9. Outer [`crate::layer::RequestContextLayer`] (`correlation_id`, single `http.request`
    ///    span, once-only redacted `5xx` logging, and RFC 9457 `ProblemPolicy` re-rendering)
    #[must_use]
    fn with_http_policy(self, policy: HttpPolicyConfig) -> Self;

    /// Applies [`crate::layer::RequestContextLayer`] with Axum `MatchedPath` route extraction.
    #[must_use]
    fn with_request_context(self, config: RequestContextConfig) -> Self;

    /// Applies unified RFC 9457 Problem Details fallbacks for default empty `404` and `405`
    /// (preserving RFC 9110 `Allow`).
    #[must_use]
    fn with_problem_fallbacks(self) -> Self;

    /// Applies a per-router request body byte limit (`None` disables Axum's 2 MiB default).
    #[must_use]
    fn with_body_limit(self, max_bytes: Option<usize>) -> Self;

    /// Applies a per-router time-to-response-headers timeout returning RFC 9457 Problem Details.
    #[must_use]
    fn with_request_timeout(self, status: StatusCode, duration: Duration) -> Self;

    /// Applies a per-router body-lifetime [`ConcurrencyBudget`] admission layer.
    #[must_use]
    fn with_concurrency_budget(
        self,
        budget: ConcurrencyBudget,
        acquire_timeout: Option<Duration>,
    ) -> Self;

    /// Applies a dual-budget ([`RequestConcurrencyBudget`] + [`StreamSubscriptionBudget`])
    /// admission layer isolating short requests from long-lived streams.
    #[must_use]
    fn with_dual_concurrency_budget(
        self,
        request_budget: RequestConcurrencyBudget,
        stream_budget: StreamSubscriptionBudget,
        acquire_timeout: Option<Duration>,
    ) -> Self;

    /// Applies a stream-only [`StreamSubscriptionBudget`] admission layer for SSE/MCP sub-routers.
    #[must_use]
    fn with_stream_concurrency_budget(
        self,
        stream_budget: StreamSubscriptionBudget,
        acquire_timeout: Option<Duration>,
    ) -> Self;

    /// Mounts standard `/health/live` and `/health/ready` endpoints onto this router.
    #[must_use]
    fn with_health_routes(
        self,
        service_name: impl Into<String>,
        version: impl Into<String>,
        readiness: &ReadinessRegistry,
    ) -> Self;

    /// Guards all routes on this router with a required [`Authenticator`], rejecting
    /// unauthenticated requests fail-closed with `401` + `Cache-Control: no-store`.
    #[must_use]
    fn with_auth<A: Authenticator>(self, authenticator: A) -> Self;

    /// Attaches an optional [`Authenticator`] allowing anonymous requests when
    /// [`Authenticator::has_credentials`] returns `false`, while still rejecting invalid
    /// credentials fail-closed with `401`.
    #[must_use]
    fn with_optional_auth<A: Authenticator>(self, authenticator: A) -> Self;
}

impl<S> RouterPolicyExt<S> for Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn with_http_policy(self, policy: HttpPolicyConfig) -> Self {
        let mut router = apply_body_limit_layer(self, policy.max_body_bytes);

        if let Some((status, duration)) = policy.request_timeout {
            router = apply_timeout_layer(router, status, duration);
        }
        if let Some(idem_policy) = policy.idempotency_policy {
            router = router.layer(IdempotencyPolicyLayer::new(idem_policy));
        }
        if let Some(mismatch_policy) = policy.idempotency_mismatch_policy {
            router = router.layer(IdempotencyMismatchPolicyLayer::new(mismatch_policy));
        }
        if policy.trusted_proxies.trusted_hops() > 0 {
            router = router.layer(TrustedProxyPolicyLayer::new(policy.trusted_proxies));
        }
        if policy.problem_fallbacks {
            router = with_problem_fallbacks(router);
        }
        if let Some(limiter) = policy.rate_limiter {
            router = router.layer(RateLimitLayer::new(limiter));
        }
        if let Some(max_in_flight) = policy.max_in_flight {
            router = apply_global_concurrency_budget_layer(
                router,
                max_in_flight,
                policy.max_stream_subscriptions,
            );
        }
        if let Some(origin_guard) = policy.origin_guard {
            router = router.layer(OriginGuardLayer::new(origin_guard));
        }
        if let Some(csrf_guard) = policy.csrf_guard {
            router = router.layer(CsrfOriginGuardLayer::new(csrf_guard));
        }
        if let Some(cors) = policy.cors {
            router = router.layer(cors);
        }
        if let Some(sec_headers) = policy.security_headers {
            router = router.layer(SecurityHeadersLayer::new(sec_headers));
        }
        if let Some(ctx_cfg) = policy.request_context {
            router = with_request_context(router, ctx_cfg);
        }

        router
    }

    fn with_request_context(self, config: RequestContextConfig) -> Self {
        with_request_context(self, config)
    }

    fn with_problem_fallbacks(self) -> Self {
        with_problem_fallbacks(self)
    }

    fn with_body_limit(self, max_bytes: Option<usize>) -> Self {
        apply_body_limit_layer(self, max_bytes)
    }

    fn with_request_timeout(self, status: StatusCode, duration: Duration) -> Self {
        apply_timeout_layer(self, status, duration)
    }

    fn with_concurrency_budget(
        self,
        budget: ConcurrencyBudget,
        acquire_timeout: Option<Duration>,
    ) -> Self {
        apply_concurrency_budget_layer(self, budget, acquire_timeout)
    }

    fn with_dual_concurrency_budget(
        self,
        request_budget: RequestConcurrencyBudget,
        stream_budget: StreamSubscriptionBudget,
        acquire_timeout: Option<Duration>,
    ) -> Self {
        apply_dual_concurrency_budget_layer(self, request_budget, stream_budget, acquire_timeout)
    }

    fn with_stream_concurrency_budget(
        self,
        stream_budget: StreamSubscriptionBudget,
        acquire_timeout: Option<Duration>,
    ) -> Self {
        apply_stream_concurrency_budget_layer(self, stream_budget, acquire_timeout)
    }

    fn with_health_routes(
        self,
        service_name: impl Into<String>,
        version: impl Into<String>,
        readiness: &ReadinessRegistry,
    ) -> Self {
        let health = health_router(service_name, version, readiness.clone()).with_state(());
        self.merge(health)
    }

    fn with_auth<A: Authenticator>(self, authenticator: A) -> Self {
        self.layer(AuthLayer::new(authenticator))
    }

    fn with_optional_auth<A: Authenticator>(self, authenticator: A) -> Self {
        self.layer(AuthLayer::optional(authenticator))
    }
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderValue, Method, Request, header};
    use axum::routing::{get, post};
    use serde_json::{Value, json};
    use svrkit_core::runtime::{Lifecycle, ReadinessRegistry};
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn router_policy_ext_applies_defaults_health_exemption_and_fallbacks()
    -> Result<(), Box<dyn std::error::Error>> {
        let lifecycle = Lifecycle::default();
        let registry = ReadinessRegistry::new(lifecycle.signal());
        let _ = registry.refresh_all().await;

        let http_policy = HttpPolicyConfig {
            max_body_bytes: Some(8),
            ..HttpPolicyConfig::default()
        };
        let app = Router::new()
            .route("/ping", get(|| async { "pong" }))
            .route("/echo", post(|body: String| async move { body }))
            .with_health_routes("demo-api", "0.9.0", &registry)
            .with_http_policy(http_policy);

        let live = app
            .clone()
            .oneshot(Request::builder().uri("/health/live").body(Body::empty())?)
            .await?;
        assert_eq!(live.status(), StatusCode::OK);
        assert!(live.headers().contains_key("x-correlation-id"));
        assert_eq!(
            live.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );

        let not_found = app
            .clone()
            .oneshot(Request::builder().uri("/missing").body(Body::empty())?)
            .await?;
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        let nf_body = to_bytes(not_found.into_body(), 2048).await?;
        let nf_json: Value = serde_json::from_slice(&nf_body)?;
        assert_eq!(
            nf_json.get("code").and_then(Value::as_str),
            Some("ROUTE_NOT_FOUND")
        );

        let method_not_allowed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/ping")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(method_not_allowed.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(method_not_allowed.headers().contains_key(header::ALLOW));

        let too_large = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/echo")
                    .body(Body::from("123456789"))?,
            )
            .await?;
        assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let tl_body = to_bytes(too_large.into_body(), 2048).await?;
        let tl_json: Value = serde_json::from_slice(&tl_body)?;
        assert_eq!(
            tl_json.get("code").and_then(Value::as_str),
            Some("PAYLOAD_TOO_LARGE")
        );
        let _ = json!({});
        Ok(())
    }
}
