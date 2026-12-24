//! Composable Axum middleware stack ensuring identical layer ordering in production and tests.

use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

/// Default maximum request body size (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
/// Default per-request timeout duration (15 seconds).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default HTTP status returned on request timeout (`408 Request Timeout`).
pub const DEFAULT_TIMEOUT_STATUS: StatusCode = StatusCode::REQUEST_TIMEOUT;

/// Composable HTTP middleware stack applying body limits, timeouts, CORS, and tracing in a
/// consistent order.
#[derive(Debug, Clone)]
pub struct HttpStack {
    pub max_body_bytes: Option<usize>,
    pub request_timeout: Option<(StatusCode, Duration)>,
    pub cors: Option<CorsLayer>,
    pub trace: bool,
}

impl Default for HttpStack {
    fn default() -> Self {
        Self {
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            request_timeout: Some((DEFAULT_TIMEOUT_STATUS, DEFAULT_REQUEST_TIMEOUT)),
            cors: None,
            trace: true,
        }
    }
}

impl HttpStack {
    /// Creates an [`HttpStack`] with default settings (1 MiB limit, 15s `408`, tracing enabled).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures or disables the maximum request body size limit.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: Option<usize>) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Configures or disables the per-request timeout and timeout status code.
    #[must_use]
    pub const fn with_request_timeout(
        mut self,
        request_timeout: Option<(StatusCode, Duration)>,
    ) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    /// Configures or disables the CORS layer.
    #[must_use]
    pub fn with_cors(mut self, cors: Option<CorsLayer>) -> Self {
        self.cors = cors;
        self
    }

    /// Enables or disables `tower_http::trace::TraceLayer::new_for_http()`.
    #[must_use]
    pub const fn with_trace(mut self, trace: bool) -> Self {
        self.trace = trace;
        self
    }

    /// Applies the configured middleware layers to `router` from innermost to outermost:
    /// `RequestBodyLimitLayer` -> `TimeoutLayer` -> `CorsLayer` -> `TraceLayer`.
    pub fn apply<S>(self, mut router: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        if let Some(limit) = self.max_body_bytes {
            router = router.layer(RequestBodyLimitLayer::new(limit));
        }
        if let Some((status, duration)) = self.request_timeout {
            router = router.layer(TimeoutLayer::with_status_code(status, duration));
        }
        if let Some(cors) = self.cors {
            router = router.layer(cors);
        }
        if self.trace {
            router = router.layer(TraceLayer::new_for_http());
        }
        router
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Method, Request, header};
    use axum::routing::{get, post};
    use tower::ServiceExt as _;

    use crate::http::cors::CorsPolicy;

    use super::*;

    #[tokio::test]
    async fn http_stack_enforces_body_limit_timeout_and_cors() {
        let base = Router::new()
            .route("/echo", post(|body: String| async move { body }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    "done"
                }),
            );

        let app = HttpStack::default()
            .with_max_body_bytes(Some(8))
            .with_request_timeout(Some((
                StatusCode::REQUEST_TIMEOUT,
                Duration::from_millis(30),
            )))
            .with_cors(Some(CorsPolicy::permissive()))
            .apply(base);

        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/echo")
                    .header(header::ORIGIN, "https://client.example")
                    .body(Body::from("12345678"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(
            ok.headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );

        let too_large = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/echo")
                    .header(header::ORIGIN, "https://client.example")
                    .body(Body::from("123456789"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            too_large
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );

        let timed_out = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/slow")
                    .header(header::ORIGIN, "https://client.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(timed_out.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(
            timed_out
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
    }
}
