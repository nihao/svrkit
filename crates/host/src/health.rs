//! Standard `/health/live` and `/health/ready` HTTP endpoints with fail-closed
//! `503 SERVICE_NOT_READY` RFC 9457 Problem Details responses and [`ReadinessRegistry`] support.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use svrkit_core::{ApplicationError, ProblemPolicy};
use svrkit_http::response::ApiError;
use svrkit_http::routing::ServerModule;
use svrkit_runtime::{Readiness, ReadinessCode, ReadinessMonitor, ReadinessRegistry};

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

/// Supported readiness backends for `/health/ready`.
#[derive(Debug, Clone)]
pub enum ReadinessSource {
    /// Multi-probe concurrent [`ReadinessRegistry`] from `svrkit-runtime`.
    Registry(ReadinessRegistry),
    /// Legacy `0.2` [`ReadinessMonitor`] from `svrkit-runtime`.
    Monitor(ReadinessMonitor),
    /// Legacy `0.2` [`Readiness`] handle from `svrkit-runtime`.
    Handle(Readiness),
}

impl ReadinessSource {
    /// Evaluates whether the underlying readiness source currently reports ready.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        match self {
            Self::Registry(registry) => registry.public_snapshot().ready,
            Self::Monitor(monitor) => monitor.is_ready(),
            Self::Handle(handle) => handle.is_ready(),
        }
    }

    /// Evaluates whether the service is ready while one or more non-critical probes are unhealthy.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        match self {
            Self::Registry(registry) => {
                let snap = registry.public_snapshot();
                snap.ready && snap.degraded
            }
            Self::Monitor(_) | Self::Handle(_) => false,
        }
    }

    /// Returns `(ready, degraded, internal_code)` without exposing raw probe error strings.
    fn evaluate(&self) -> (bool, bool, Option<ReadinessCode>) {
        match self {
            Self::Registry(registry) => {
                let snap = registry.public_snapshot();
                (snap.ready, snap.degraded, Some(snap.code))
            }
            Self::Monitor(monitor) => (monitor.is_ready(), false, None),
            Self::Handle(handle) => (handle.is_ready(), false, None),
        }
    }
}

impl From<ReadinessRegistry> for ReadinessSource {
    fn from(value: ReadinessRegistry) -> Self {
        Self::Registry(value)
    }
}

impl From<ReadinessMonitor> for ReadinessSource {
    fn from(value: ReadinessMonitor) -> Self {
        Self::Monitor(value)
    }
}

impl From<Readiness> for ReadinessSource {
    fn from(value: Readiness) -> Self {
        Self::Handle(value)
    }
}

/// Renders the standard `200 OK` liveness HTTP response with `Cache-Control: no-store`.
#[must_use]
pub fn liveness_response(info: &HealthInfo) -> Response {
    let payload = HealthLiveResponse {
        status: "live",
        code: HEALTH_CODE_LIVE,
        service: info.service.clone(),
        version: info.version.clone(),
    };
    let mut response = (StatusCode::OK, Json(payload)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Renders the standard readiness HTTP response:
///
/// - When ready: `200 OK` JSON with `status: "ready"`, `code: "SERVICE_READY"`, `service`,
///   `version`, `degraded`, and `Cache-Control: no-store`.
/// - When unready: `503 Service Unavailable` `application/problem+json` with `code:
///   "SERVICE_NOT_READY"`, static `title: "Service not ready"`, `Cache-Control: no-store`, and
///   **no** internal probe reasons or dependency diagnostics.
#[must_use]
pub fn readiness_response(
    info: &HealthInfo,
    readiness: &ReadinessSource,
    policy: Option<&ProblemPolicy>,
) -> Response {
    let (ready, degraded, code) = readiness.evaluate();
    if ready {
        let payload = HealthReadyResponse {
            status: "ready",
            code: HEALTH_CODE_READY,
            service: info.service.clone(),
            version: info.version.clone(),
            degraded,
        };
        let mut response = (StatusCode::OK, Json(payload)).into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }

    tracing::debug!(
        service = %info.service,
        readiness_code = code.map_or("NOT_READY", ReadinessCode::as_str),
        "readiness probe returned not ready"
    );

    let mut api_error =
        ApiError::new(ApplicationError::service_not_ready(STATIC_NOT_READY_TITLE)).with_no_store();
    if let Some(policy) = policy {
        api_error = api_error.with_policy(policy.clone());
    }
    api_error.into_response()
}

/// Composable builder for standard `/health/live` and `/health/ready` routes.
///
/// Implements [`ServerModule`] for direct registration via `AppBuilder::module(...)` as well as
/// [`HealthRoutes::into_router`] for standalone merging.
#[derive(Debug, Clone)]
pub struct HealthRoutes {
    info: HealthInfo,
    readiness: ReadinessSource,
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
        readiness: impl Into<ReadinessSource>,
    ) -> Self {
        Self {
            info: HealthInfo::new(service, version),
            readiness: readiness.into(),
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
    /// configured on `AppBuilder` / `ProblemPolicyLayer`.
    #[must_use]
    pub fn with_problem_policy(mut self, policy: ProblemPolicy) -> Self {
        self.problem_policy = Some(policy);
        self
    }

    /// Converts this configuration into a stateless Axum [`Router`].
    pub fn into_router(self) -> Router {
        let live_info = self.info.clone();
        let ready_info = self.info;
        let readiness = self.readiness;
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
                    let readiness = readiness.clone();
                    let policy = policy.clone();
                    async move { readiness_response(&info, &readiness, policy.as_ref()) }
                }),
            )
    }
}

impl ServerModule for HealthRoutes {
    fn register(self, router: Router) -> Router {
        router.merge(self.into_router())
    }
}

/// Builds a stateless [`Router`] serving both `GET /health/live` and `GET /health/ready`.
pub fn health_router(
    service: impl Into<String>,
    version: impl Into<String>,
    readiness: impl Into<ReadinessSource>,
) -> Router {
    HealthRoutes::new(service, version, readiness).into_router()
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
    readiness: impl Into<ReadinessSource>,
) -> Router {
    let info = HealthInfo::new(service, version);
    let readiness = readiness.into();
    Router::new().route(
        HEALTH_READY_PATH,
        get(move || {
            let info = info.clone();
            let readiness = readiness.clone();
            async move { readiness_response(&info, &readiness, None) }
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use serde_json::Value;
    use svrkit_http::headers::{HEADER_CORRELATION_ID, PROBLEM_JSON_CONTENT_TYPE};
    use svrkit_http::observation::ObservationConfig;
    use svrkit_http::routing::AppBuilder;
    use svrkit_runtime::{EpochClock, Lifecycle};
    use tower::ServiceExt as _;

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

        let db_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let db_flag = Arc::clone(&db_ok);
        registry
            .register_critical("primary-db", Duration::from_secs(2), move || {
                let db_flag = Arc::clone(&db_flag);
                async move {
                    if db_flag.load(std::sync::atomic::Ordering::Acquire) {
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
        let app = AppBuilder::new()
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

        // 2. Pending / failed critical probe -> 503 SERVICE_NOT_READY Problem JSON with NO internal reason.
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
        db_ok.store(true, std::sync::atomic::Ordering::Release);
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
    async fn health_router_supports_legacy_readiness_monitor_and_strips_raw_reason() {
        let lifecycle = Arc::new(Lifecycle::default());
        let monitor = ReadinessMonitor::new(lifecycle.signal());
        let _ = monitor
            .refresh_once(|| async { Err::<(), &'static str>("secret-db-token-999") })
            .await;

        let app = health_router("legacy-svc", "0.2.0", monitor.clone());
        let (status, resp, json) = call_get(&app, "/health/ready", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
        );
        assert_eq!(json["code"], "SERVICE_NOT_READY");
        assert_eq!(json["title"], "Service not ready");
        assert!(json.get("detail").is_none());
        assert!(!json.to_string().contains("secret-db-token-999"));

        monitor
            .refresh_once(|| async { Ok::<(), &'static str>(()) })
            .await
            .expect("probe healthy");
        let (status, _, json) = call_get(&app, "/health/ready", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], "SERVICE_READY");
        assert_eq!(json["degraded"], false);
    }
}
