//! Modular Axum application builder with standard liveness, readiness, and OpenAPI 3.1 routes.

use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{MethodRouter, get};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::http::observation::{ObservationConfig, current_correlation_id, with_observation};
use crate::http::problem::problem_json_response;
use crate::http::stack::HttpStack;

/// Modular route registrar composed by [`AppBuilder::module`].
pub trait ServerModule {
    /// Registers this module's routes and layers onto `router`.
    fn register(self, router: Router) -> Router;
}

impl ServerModule for Router {
    fn register(self, router: Router) -> Router {
        router.merge(self)
    }
}

impl<F> ServerModule for F
where
    F: FnOnce(Router) -> Router,
{
    fn register(self, router: Router) -> Router {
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

/// Ergonomic builder for composing [`ServerModule`]s, health/OpenAPI endpoints, [`HttpStack`],
/// and [`ObservationConfig`] into an Axum [`Router`].
#[derive(Default)]
pub struct AppBuilder {
    router: Router,
    observation: Option<ObservationConfig>,
    stack: Option<HttpStack>,
}

impl AppBuilder {
    /// Creates an empty [`AppBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a [`ServerModule`] onto the underlying router.
    #[must_use]
    pub fn module<M: ServerModule>(mut self, module: M) -> Self {
        self.router = module.register(self.router);
        self
    }

    /// Merges an existing [`Router`] into this application.
    #[must_use]
    pub fn merge(mut self, router: Router) -> Self {
        self.router = self.router.merge(router);
        self
    }

    /// Adds a single route at `path`.
    #[must_use]
    pub fn route(mut self, path: &str, method_router: MethodRouter) -> Self {
        self.router = self.router.route(path, method_router);
        self
    }

    /// Registers a `GET` liveness endpoint at `path` returning `200 OK` `{"status":"ok"}`.
    #[must_use]
    pub fn with_liveness_route(self, path: &str) -> Self {
        self.route(
            path,
            get(|| async { (StatusCode::OK, Json(json!({ "status": "ok" }))) }),
        )
    }

    /// Registers a `GET` readiness endpoint at `path` backed by `monitor`.
    ///
    /// Returns `200 OK` `{"status":"ready"}` when `monitor.snapshot().ready`, otherwise
    /// `503 Service Unavailable` `{"status":"not_ready","reason": ...}`.
    #[cfg(feature = "host")]
    #[must_use]
    pub fn with_readiness_route(self, path: &str, monitor: crate::host::ReadinessMonitor) -> Self {
        self.route(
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
        )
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
        self.route(
            path,
            get(move || {
                let build_doc = build_doc.clone();
                async move { serve_openapi_31(&build_doc) }
            }),
        )
    }

    /// Configures request observation middleware applied on [`AppBuilder::build`].
    #[must_use]
    pub fn with_observation(mut self, config: ObservationConfig) -> Self {
        self.observation = Some(config);
        self
    }

    /// Configures the [`HttpStack`] middleware applied on [`AppBuilder::build`].
    #[must_use]
    pub fn with_stack(mut self, stack: HttpStack) -> Self {
        self.stack = Some(stack);
        self
    }

    /// Finalizes the application [`Router`], applying [`HttpStack`] (inner) and
    /// [`ObservationConfig`] (outermost so timeouts/body-limit responses still carry correlation
    /// headers and emit completion telemetry).
    pub fn build(self) -> Router {
        let mut router = self.router;
        if let Some(stack) = self.stack {
            router = stack.apply(router);
        }
        if let Some(observation) = self.observation {
            router = with_observation(router, observation);
        }
        router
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

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt as _;

    use super::*;

    struct PingModule;

    impl ServerModule for PingModule {
        fn register(self, router: Router) -> Router {
            router.route("/ping", get(|| async { "pong" }))
        }
    }

    #[test]
    fn validate_openapi_31_document_checks_required_fields() {
        let valid = json!({
            "openapi": "3.1.0",
            "info": { "title": "Demo", "version": "0.2.0" },
            "paths": {}
        });
        assert!(validate_openapi_31_document(&valid).is_ok());

        let wrong_version = json!({
            "openapi": "3.0.3",
            "info": { "title": "Demo", "version": "0.2.0" },
            "paths": {}
        });
        assert!(validate_openapi_31_document(&wrong_version).is_err());

        let missing_info = json!({ "openapi": "3.1.0", "paths": {} });
        assert!(validate_openapi_31_document(&missing_info).is_err());

        let missing_paths = json!({ "openapi": "3.1.0", "info": {} });
        assert!(validate_openapi_31_document(&missing_paths).is_err());

        assert!(validate_openapi_31_document(&json!([])).is_err());
    }

    #[tokio::test]
    async fn app_builder_composes_modules_health_openapi_stack_and_observation() {
        let app = AppBuilder::new()
            .module(PingModule)
            .with_liveness_route("/livez")
            .with_openapi_31_route("/openapi.json", || {
                json!({
                    "openapi": "3.1.0",
                    "info": { "title": "Test", "version": "1.0.0" },
                    "paths": { "/ping": {} }
                })
            })
            .with_stack(HttpStack::default().with_trace(false))
            .with_observation(ObservationConfig::new())
            .build();

        let live = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/livez")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(live.status(), StatusCode::OK);
        assert!(live.headers().contains_key("x-correlation-id"));
        let live_body = to_bytes(live.into_body(), 1024).await.expect("body");
        let live_json: Value = serde_json::from_slice(&live_body).expect("json");
        assert_eq!(live_json, json!({ "status": "ok" }));

        let spec = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(spec.status(), StatusCode::OK);
        let spec_body = to_bytes(spec.into_body(), 4096).await.expect("body");
        let spec_json: Value = serde_json::from_slice(&spec_body).expect("json");
        assert_eq!(spec_json["openapi"], "3.1.0");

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
    }

    #[cfg(feature = "host")]
    #[tokio::test]
    async fn app_builder_readiness_route_reflects_monitor_snapshot() {
        let lifecycle = crate::host::Lifecycle::default();
        let monitor = crate::host::ReadinessMonitor::new(lifecycle.signal());
        let app = AppBuilder::new()
            .with_readiness_route("/readyz", monitor.clone())
            .build();

        let not_ready = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(not_ready.into_body(), 1024).await.expect("body");
        let json_val: Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json_val["status"], "not_ready");

        monitor
            .refresh_once(|| async { Ok::<(), &'static str>(()) })
            .await
            .expect("probe ok");

        let ready = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(ready.status(), StatusCode::OK);
        let body = to_bytes(ready.into_body(), 1024).await.expect("body");
        let json_val: Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json_val, json!({ "status": "ready" }));
    }
}
