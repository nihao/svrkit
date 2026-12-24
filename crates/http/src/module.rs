//! Modular Axum application builder compatibility facade re-exporting [`crate::routing`].

pub use crate::routing::{AppBuilder, RouteGroup, ServerModule, validate_openapi_31_document};

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use serde_json::{Value, json};
    use svrkit_runtime::{Lifecycle, ReadinessMonitor};
    use tower::ServiceExt as _;

    use crate::observation::ObservationConfig;
    use crate::stack::HttpStack;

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

    #[tokio::test]
    async fn app_builder_readiness_route_reflects_monitor_snapshot() {
        let lifecycle = Lifecycle::default();
        let monitor = ReadinessMonitor::new(lifecycle.signal());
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
