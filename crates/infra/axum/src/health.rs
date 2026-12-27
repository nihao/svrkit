//! Standard `/health/live` and `/health/ready` HTTP endpoints backed solely by
//! [`ReadinessRegistry`] with fail-closed `503 SERVICE_NOT_READY` RFC 9457 Problem Details
//! responses and `Cache-Control: no-store`.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use svrkit_core::ApplicationError;
use svrkit_http::ProblemPolicy;
use svrkit_runtime::ReadinessRegistry;

use crate::response::ApiError;
use crate::routing::RouteModule;

/// Default HTTP path for the liveness probe endpoint.
pub const HEALTH_LIVE_PATH: &str = "/health/live";
/// Default HTTP path for the readiness probe endpoint.
pub const HEALTH_READY_PATH: &str = "/health/ready";

/// Stable response code emitted by a passing liveness endpoint.
pub const HEALTH_CODE_LIVE: &str = "SERVICE_LIVE";
/// Stable response code emitted by a passing readiness endpoint.
pub const HEALTH_CODE_READY: &str = "SERVICE_READY";
/// Stable Problem Details code emitted by a failing readiness endpoint (`503`).
pub const HEALTH_CODE_NOT_READY: &str = "SERVICE_NOT_READY";

const STATIC_NOT_READY_TITLE: &str = "Service not ready";

/// Service identity metadata included in `/health/live` and `/health/ready` `200 OK` payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthInfo {
    pub service: String,
    pub version: String,
}

impl HealthInfo {
    /// Creates a [`HealthInfo`] descriptor from `service` name and `version`.
    #[must_use]
    pub fn new(service: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            version: version.into(),
        }
    }
}

/// JSON payload returned by `/health/live` (`200 OK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthLiveResponse {
    pub status: &'static str,
    pub code: &'static str,
    pub service: String,
    pub version: String,
}

/// JSON payload returned by `/health/ready` when ready (`200 OK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthReadyResponse {
    pub status: &'static str,
    pub code: &'static str,
    pub service: String,
    pub version: String,
    pub degraded: bool,
}

#[derive(Serialize)]
struct HealthLiveRef<'a> {
    status: &'static str,
    code: &'static str,
    service: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
struct HealthReadyRef<'a> {
    status: &'static str,
    code: &'static str,
    service: &'a str,
    version: &'a str,
    degraded: bool,
}

/// Renders the standard `200 OK` liveness HTTP response with `Cache-Control: no-store`.
#[must_use]
pub fn liveness_response(info: &HealthInfo) -> Response {
    let payload = HealthLiveRef {
        status: "live",
        code: HEALTH_CODE_LIVE,
        service: &info.service,
        version: &info.version,
    };
    let mut response = (StatusCode::OK, Json(payload)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Renders the standard readiness HTTP response from `registry.snapshot()`:
///
/// - When ready: `200 OK` JSON with `status: "ready"`, `code: "SERVICE_READY"`, `service`,
///   `version`, `degraded`, and `Cache-Control: no-store`.
/// - When unready: `503 Service Unavailable` `application/problem+json` with
///   `code: "SERVICE_NOT_READY"`, static `title: "Service not ready"`, `Cache-Control: no-store`,
///   and **no** internal probe reasons or dependency diagnostics.
#[must_use]
pub fn readiness_response(
    info: &HealthInfo,
    registry: &ReadinessRegistry,
    policy: Option<&ProblemPolicy>,
) -> Response {
    let snapshot = registry.snapshot();
    if snapshot.ready {
        let payload = HealthReadyRef {
            status: "ready",
            code: HEALTH_CODE_READY,
            service: &info.service,
            version: &info.version,
            degraded: snapshot.degraded,
        };
        let mut response = (StatusCode::OK, Json(payload)).into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }

    tracing::debug!(
        service = %info.service,
        readiness_code = snapshot.code.as_str(),
        "readiness probe returned not ready"
    );

    let mut api_error =
        ApiError::new(ApplicationError::service_not_ready(STATIC_NOT_READY_TITLE)).with_no_store();
    if let Some(policy) = policy {
        api_error = api_error.with_policy(policy.clone());
    }
    api_error.into_response()
}

/// Composable builder for standard `/health/live` and `/health/ready` routes backed by a single
/// [`ReadinessRegistry`].
///
/// Implements [`RouteModule`] for direct registration via `RouterBuilder::module(...)` as well as
/// [`HealthRoutes::into_router`] for standalone merging.
#[derive(Debug, Clone)]
pub struct HealthRoutes {
    info: HealthInfo,
    registry: ReadinessRegistry,
    live_path: String,
    ready_path: String,
    problem_policy: Option<ProblemPolicy>,
}

impl HealthRoutes {
    /// Creates [`HealthRoutes`] mounted at [`HEALTH_LIVE_PATH`] (`/health/live`) and
    /// [`HEALTH_READY_PATH`] (`/health/ready`).
    #[must_use]
    pub fn new(
        service: impl Into<String>,
        version: impl Into<String>,
        registry: ReadinessRegistry,
    ) -> Self {
        Self {
            info: HealthInfo::new(service, version),
            registry,
            live_path: HEALTH_LIVE_PATH.to_owned(),
            ready_path: HEALTH_READY_PATH.to_owned(),
            problem_policy: None,
        }
    }

    /// Overrides the liveness route path (default `"/health/live"`).
    #[must_use]
    pub fn with_live_path(mut self, path: impl Into<String>) -> Self {
        self.live_path = path.into();
        self
    }

    /// Overrides the readiness route path (default `"/health/ready"`).
    #[must_use]
    pub fn with_ready_path(mut self, path: impl Into<String>) -> Self {
        self.ready_path = path.into();
        self
    }

    /// Overrides the [`ProblemPolicy`] used to render `503 SERVICE_NOT_READY` responses.
    ///
    /// When omitted, `/health/ready` inherits the active request task-local [`ProblemPolicy`]
    /// configured on `RouterBuilder` / `ProblemPolicyLayer`.
    #[must_use]
    pub fn with_problem_policy(mut self, policy: ProblemPolicy) -> Self {
        self.problem_policy = Some(policy);
        self
    }

    /// Converts this configuration into a stateless Axum [`Router`].
    pub fn into_router(self) -> Router {
        let live_info = self.info.clone();
        let ready_info = self.info;
        let registry = self.registry;
        let policy = self.problem_policy;

        Router::new()
            .route(
                &self.live_path,
                get(move || {
                    let info = live_info.clone();
                    async move { liveness_response(&info) }
                }),
            )
            .route(
                &self.ready_path,
                get(move || {
                    let info = ready_info.clone();
                    let registry = registry.clone();
                    let policy = policy.clone();
                    async move { readiness_response(&info, &registry, policy.as_ref()) }
                }),
            )
    }
}

impl<S> RouteModule<S> for HealthRoutes
where
    S: Clone + Send + Sync + 'static,
{
    fn register(self, router: Router<S>) -> Router<S> {
        router.merge(self.into_router().with_state(()))
    }
}

/// Builds a stateless [`Router`] serving both `GET /health/live` and `GET /health/ready`.
pub fn health_router(
    service: impl Into<String>,
    version: impl Into<String>,
    registry: ReadinessRegistry,
) -> Router {
    HealthRoutes::new(service, version, registry).into_router()
}

/// Builds a stateless [`Router`] serving `GET /health/live`.
pub fn liveness_router(service: impl Into<String>, version: impl Into<String>) -> Router {
    let info = HealthInfo::new(service, version);
    Router::new().route(
        HEALTH_LIVE_PATH,
        get(move || {
            let info = info.clone();
            async move { liveness_response(&info) }
        }),
    )
}

/// Builds a stateless [`Router`] serving `GET /health/ready`.
pub fn readiness_router(
    service: impl Into<String>,
    version: impl Into<String>,
    registry: ReadinessRegistry,
) -> Router {
    let info = HealthInfo::new(service, version);
    Router::new().route(
        HEALTH_READY_PATH,
        get(move || {
            let info = info.clone();
            let registry = registry.clone();
            async move { readiness_response(&info, &registry, None) }
        }),
    )
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use serde_json::Value;
    use svrkit_runtime::{EpochClock, Lifecycle, ReadinessRegistry};
    use tower::ServiceExt as _;

    use crate::headers::{HEADER_CORRELATION_ID, PROBLEM_JSON_CONTENT_TYPE};
    use crate::observation::ObservationConfig;
    use crate::routing::RouterBuilder;

    use super::*;

    async fn call_get(
        app: &Router,
        path: &str,
        corr: Option<&str>,
    ) -> (StatusCode, Response, Value) {
        let mut req = Request::builder().uri(path);
        if let Some(id) = corr {
            req = req.header(HEADER_CORRELATION_ID, id);
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::empty()).expect("request"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let (parts, body) = resp.into_parts();
        let bytes = to_bytes(body, 16 * 1024).await.expect("body");
        let json: Value = serde_json::from_slice(&bytes).expect("valid json");
        (status, Response::from_parts(parts, Body::empty()), json)
    }

    #[tokio::test]
    async fn health_routes_serve_live_ready_degraded_and_sanitized_503_problem_json() {
        let lifecycle = Arc::new(Lifecycle::default());
        let clock = EpochClock::fixed_secs(1_700_000_000);
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            clock.clone(),
            Duration::from_secs(5),
            Duration::from_secs(15),
        );

        let db_ok = Arc::new(AtomicBool::new(false));
        let db_flag = Arc::clone(&db_ok);
        registry
            .register_critical("primary-db", Duration::from_secs(2), move || {
                let db_flag = Arc::clone(&db_flag);
                async move {
                    if db_flag.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err("postgres://admin:super-secret@10.0.0.5:5432/prod refused")
                    }
                }
            })
            .expect("register db");
        registry
            .register_non_critical("cache", Duration::from_secs(1), || async {
                Err::<(), &'static str>("redis://internal-secret:6379 timeout")
            })
            .expect("register cache");

        let policy = ProblemPolicy::new("urn:example:problem:").with_legacy_error_mirror(true);
        let app = RouterBuilder::new()
            .module(HealthRoutes::new("demo-api", "1.2.3", registry.clone()))
            .with_problem_policy(policy)
            .with_observation(ObservationConfig::new())
            .build();

        // 1. /health/live always returns 200 SERVICE_LIVE with service + version + no-store.
        let (status, resp, json) = call_get(&app, "/health/live", Some("corr-live-1")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(json["status"], "live");
        assert_eq!(json["code"], "SERVICE_LIVE");
        assert_eq!(json["service"], "demo-api");
        assert_eq!(json["version"], "1.2.3");

        // 2. Failed critical probe -> 503 SERVICE_NOT_READY Problem JSON with NO internal reason.
        let _ = registry.refresh_all().await;
        let (status, resp, json) = call_get(&app, "/health/ready", Some("corr-ready-503")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            resp.headers().get(HEADER_CORRELATION_ID),
            Some(&HeaderValue::from_static("corr-ready-503"))
        );
        assert_eq!(json["status"], 503);
        assert_eq!(json["code"], "SERVICE_NOT_READY");
        assert_eq!(json["title"], "Service not ready");
        assert_eq!(json["type"], "urn:example:problem:service_not_ready");
        assert_eq!(json["correlationId"], "corr-ready-503");
        assert!(json.get("detail").is_none());
        assert!(json.get("hint").is_none());
        assert!(json.get("reason").is_none());
        let raw_body = json.to_string();
        assert!(!raw_body.contains("super-secret"));
        assert!(!raw_body.contains("10.0.0.5"));
        assert!(!raw_body.contains("primary-db"));
        assert!(!raw_body.contains("dependency check failed"));

        // 3. Critical healthy + non-critical failing -> 200 SERVICE_READY with degraded=true.
        db_ok.store(true, Ordering::Release);
        let _ = registry.refresh_all().await;
        let (status, resp, json) = call_get(&app, "/health/ready", Some("corr-ready-200")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(json["status"], "ready");
        assert_eq!(json["code"], "SERVICE_READY");
        assert_eq!(json["service"], "demo-api");
        assert_eq!(json["version"], "1.2.3");
        assert_eq!(json["degraded"], true);
        assert!(!json.to_string().contains("internal-secret"));

        // 4. Stale probe via clock advance -> 503 SERVICE_NOT_READY without leaking staleness detail.
        clock.advance_duration(Duration::from_secs(16));
        let (status, _, json) = call_get(&app, "/health/ready", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], "SERVICE_NOT_READY");
        assert!(json.get("detail").is_none());

        // 5. Refresh healthy again, then begin_shutdown -> immediate 503 SERVICE_NOT_READY.
        let _ = registry.refresh_all().await;
        let (status, _, _) = call_get(&app, "/health/ready", None).await;
        assert_eq!(status, StatusCode::OK);

        lifecycle.begin_shutdown();
        let (status, _, json) = call_get(&app, "/health/ready", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], "SERVICE_NOT_READY");
        assert!(json.get("detail").is_none());
        assert!(!json.to_string().contains("shutting down"));
    }

    #[tokio::test]
    async fn health_router_and_standalone_helpers_support_empty_registry_and_custom_paths() {
        let lifecycle = Arc::new(Lifecycle::default());
        let registry = ReadinessRegistry::new(lifecycle.signal());

        let app = health_router("empty-svc", "0.3.0", registry.clone());
        let (status, resp, json) = call_get(&app, "/health/ready", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(json["status"], "ready");
        assert_eq!(json["code"], "SERVICE_READY");
        assert_eq!(json["service"], "empty-svc");
        assert_eq!(json["version"], "0.3.0");
        assert_eq!(json["degraded"], false);

        let custom = HealthRoutes::new("custom-svc", "1.0.0", registry.clone())
            .with_live_path("/livez")
            .with_ready_path("/readyz")
            .with_problem_policy(ProblemPolicy::new("urn:custom:problem:"))
            .into_router();

        let (status, _, json) = call_get(&custom, "/livez", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], "SERVICE_LIVE");

        lifecycle.begin_shutdown();
        let (status, resp, json) = call_get(&custom, "/readyz", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
        );
        assert_eq!(json["code"], "SERVICE_NOT_READY");
        assert_eq!(json["type"], "urn:custom:problem:service_not_ready");

        let live_only = liveness_router("live-only", "0.1.0");
        let (status, _, json) = call_get(&live_only, "/health/live", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["service"], "live-only");

        let ready_only = readiness_router("ready-only", "0.1.0", registry);
        let (status, _, json) = call_get(&ready_only, "/health/ready", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], "SERVICE_NOT_READY");
    }
}
