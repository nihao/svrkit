//! Global HTTP default configuration values applied by [`crate::routing::RouterBuilder`].

use std::time::Duration;

use axum::http::StatusCode;
use tower_http::cors::CorsLayer;

use crate::middleware::SecurityHeadersConfig;

/// Default maximum request body size (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
/// Default global maximum in-flight concurrent requests (`512`).
pub const DEFAULT_MAX_IN_FLIGHT: usize = 512;
/// Default per-request time-to-response-headers timeout duration (15 seconds).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default HTTP status returned on request timeout (`408 Request Timeout`).
pub const DEFAULT_TIMEOUT_STATUS: StatusCode = StatusCode::REQUEST_TIMEOUT;

/// Pure configuration value for recommended global HTTP defaults assembled by
/// [`crate::routing::RouterBuilder`].
///
/// [`HttpDefaults::default`] enables:
/// - `1 MiB` request body limit (`413 PAYLOAD_TOO_LARGE` Problem Details),
/// - `512` global in-flight concurrency guardrail (`503 SERVICE_NOT_READY` + `Retry-After`,
///   exempting `/health/live` and `/health/ready` probes),
/// - `15s` time-to-response-headers timeout (`408 REQUEST_TIMEOUT` Problem Details),
/// - baseline [`SecurityHeadersConfig::default()`] (`nosniff`, `DENY`, `no-referrer`),
/// - single `http.request` tracing span (`trace: true`),
/// - no CORS layer (`cors: None`).
///
/// Apply customized defaults via [`crate::routing::RouterBuilder::with_defaults`], or opt out of
/// all recommended defaults with [`crate::routing::RouterBuilder::bare`].
#[derive(Debug, Clone)]
pub struct HttpDefaults {
    pub max_body_bytes: Option<usize>,
    pub max_in_flight: Option<usize>,
    pub request_timeout: Option<(StatusCode, Duration)>,
    pub cors: Option<CorsLayer>,
    pub security_headers: Option<SecurityHeadersConfig>,
    pub trace: bool,
}

impl Default for HttpDefaults {
    fn default() -> Self {
        Self {
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            max_in_flight: Some(DEFAULT_MAX_IN_FLIGHT),
            request_timeout: Some((DEFAULT_TIMEOUT_STATUS, DEFAULT_REQUEST_TIMEOUT)),
            cors: None,
            security_headers: Some(SecurityHeadersConfig::default()),
            trace: true,
        }
    }
}

impl HttpDefaults {
    /// Creates an [`HttpDefaults`] with recommended settings (1 MiB limit, 512 global in-flight
    /// cap, 15s `408` header timeout, baseline security headers, single `http.request` tracing
    /// span enabled).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures or disables (`None`) the maximum request body size limit.
    ///
    /// Passing `None` explicitly disables body limits (including overriding Axum's default 2 MiB
    /// extractor limit).
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: Option<usize>) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Configures or disables (`None`) the global maximum in-flight concurrency guardrail.
    ///
    /// When set, requests beyond the limit are immediately rejected with `503 SERVICE_NOT_READY`
    /// and `Retry-After: 1` (except `GET`/`HEAD` health probes at `/health/live` and
    /// `/health/ready`, which are always exempt).
    #[must_use]
    pub const fn with_max_in_flight(mut self, max_in_flight: Option<usize>) -> Self {
        self.max_in_flight = max_in_flight;
        self
    }

    /// Configures or disables (`None`) the per-request time-to-response-headers timeout and status
    /// code.
    ///
    /// Note: this timeout covers time-to-response-headers, not post-header response body streaming
    /// duration.
    #[must_use]
    pub const fn with_request_timeout(
        mut self,
        request_timeout: Option<(StatusCode, Duration)>,
    ) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    /// Configures or disables (`None`) the global CORS layer.
    #[must_use]
    pub fn with_cors(mut self, cors: Option<CorsLayer>) -> Self {
        self.cors = cors;
        self
    }

    /// Configures or disables (`None`) the baseline [`SecurityHeadersConfig`].
    #[must_use]
    pub fn with_security_headers(
        mut self,
        security_headers: Option<SecurityHeadersConfig>,
    ) -> Self {
        self.security_headers = security_headers;
        self
    }

    /// Enables or disables emitting a single `http.request` tracing span.
    ///
    /// Coordinated with [`crate::observation::ObservationConfig`] inside
    /// [`crate::routing::RouterBuilder`] so at most one `http.request` span is emitted per
    /// request.
    #[must_use]
    pub const fn with_trace(mut self, trace: bool) -> Self {
        self.trace = trace;
        self
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderValue, Method, Request, header};
    use axum::routing::{get, post};
    use tower::ServiceExt as _;

    use crate::routing::RouterBuilder;
    use crate::security::cors::CorsPolicy;

    use super::*;

    #[test]
    fn http_defaults_exposes_expected_recommended_values() {
        let defaults = HttpDefaults::default();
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
    }

    #[tokio::test]
    async fn http_defaults_enforces_body_limit_timeout_cors_and_security_headers() {
        let base = Router::new()
            .route("/echo", post(|body: String| async move { body }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    "done"
                }),
            );

        let app = RouterBuilder::new()
            .merge(base)
            .with_defaults(
                HttpDefaults::default()
                    .with_max_body_bytes(Some(8))
                    .with_request_timeout(Some((
                        StatusCode::REQUEST_TIMEOUT,
                        Duration::from_millis(30),
                    )))
                    .with_cors(Some(CorsPolicy::permissive())),
            )
            .build();

        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/echo")
                    .header(header::ORIGIN, "https://client.example")
                    .body(Body::from("12345678"))
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(
            ok.headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        assert_eq!(
            ok.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );

        let too_large = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/echo")
                    .header(header::ORIGIN, "https://client.example")
                    .body(Body::from("123456789"))
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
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
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(timed_out.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(
            timed_out
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
    }

    #[tokio::test]
    async fn http_defaults_overrides_axum_default_2mib_body_limit() {
        const TWO_AND_A_HALF_MIB: usize = (2 * 1024 * 1024) + (512 * 1024);
        const THREE_MIB: usize = 3 * 1024 * 1024;

        let payload = vec![b'x'; TWO_AND_A_HALF_MIB];

        let raised = RouterBuilder::new()
            .route(
                "/upload",
                post(|body: bytes::Bytes| async move { body.len().to_string() }),
            )
            .with_defaults(HttpDefaults::new().with_max_body_bytes(Some(THREE_MIB)))
            .build();

        let resp_raised = raised
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/upload")
                    .body(Body::from(payload.clone()))
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp_raised.status(), StatusCode::OK);
        let len_raised = axum::body::to_bytes(resp_raised.into_body(), 64)
            .await
            .expect("read body");
        assert_eq!(&len_raised[..], TWO_AND_A_HALF_MIB.to_string().as_bytes());

        let unlimited = RouterBuilder::new()
            .route(
                "/upload",
                post(|body: bytes::Bytes| async move { body.len().to_string() }),
            )
            .with_defaults(HttpDefaults::new().with_max_body_bytes(None))
            .build();

        let resp_unlimited = unlimited
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/upload")
                    .body(Body::from(payload))
                    .expect("valid request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp_unlimited.status(), StatusCode::OK);
        let len_unlimited = axum::body::to_bytes(resp_unlimited.into_body(), 64)
            .await
            .expect("read body");
        assert_eq!(
            &len_unlimited[..],
            TWO_AND_A_HALF_MIB.to_string().as_bytes()
        );
    }
}
