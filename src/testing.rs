//! Test support helpers gated behind the `test-support` feature.

use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tower::ServiceExt as _;

use crate::clock::EpochClock;
use crate::host::HostContext;
use crate::http::headers::{HEADER_CORRELATION_ID, HEADER_IDEMPOTENCY_KEY};

/// In-process HTTP test harness with optional deterministic [`EpochClock`] and fluent request
/// builders.
#[derive(Clone)]
pub struct TestHost {
    router: Router,
    clock: EpochClock,
}

impl TestHost {
    /// Creates a fresh [`HostContext`] with independent lifecycle, shutdown signal, and readiness
    /// monitor.
    #[must_use]
    pub fn context() -> HostContext {
        HostContext::new()
    }

    /// Creates a [`TestHost`] backed by `router` and a live system [`EpochClock`].
    #[must_use]
    pub fn new(router: Router) -> Self {
        Self {
            router,
            clock: EpochClock::system(),
        }
    }

    /// Creates a [`TestHost`] backed by `router` and a deterministic fixed [`EpochClock`]
    /// initialized to `initial_ms` milliseconds since UNIX epoch.
    #[must_use]
    pub fn with_clock(router: Router, initial_ms: i64) -> Self {
        Self {
            router,
            clock: EpochClock::fixed_millis(initial_ms),
        }
    }

    /// Returns a reference to the test host's [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Advances the test host's fixed [`EpochClock`] by `delta`.
    pub fn advance_clock(&self, delta: Duration) {
        let delta_micros = i64::try_from(delta.as_micros()).unwrap_or(i64::MAX);
        let _ = self.clock.advance_micros(delta_micros);
    }

    /// Dispatches a raw Axum [`Request`] against the hosted router and collects the response.
    pub async fn send(&self, req: Request<Body>) -> TestResponse {
        let (status, headers, body) = send_request(self.router.clone(), req)
            .await
            .expect("in-process test request body collection succeeded");
        TestResponse {
            status,
            headers,
            body,
        }
    }

    /// Starts building a request with an explicit HTTP `method` and `uri`.
    #[must_use]
    pub fn request(&self, method: Method, uri: &str) -> TestRequestBuilder<'_> {
        TestRequestBuilder {
            host: self,
            method,
            uri: uri.to_owned(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    /// Starts building a `GET` request to `uri`.
    #[must_use]
    pub fn get(&self, uri: &str) -> TestRequestBuilder<'_> {
        self.request(Method::GET, uri)
    }

    /// Starts building a `POST` request to `uri` with a JSON-serialized `payload`.
    pub fn post_json<T: Serialize>(
        &self,
        uri: &str,
        payload: &T,
    ) -> Result<TestRequestBuilder<'_>, serde_json::Error> {
        let bytes = serde_json::to_vec(payload)?;
        Ok(self
            .request(Method::POST, uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body_bytes(bytes))
    }
}

/// Fluent builder for constructing in-process HTTP requests against a [`TestHost`].
pub struct TestRequestBuilder<'a> {
    host: &'a TestHost,
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: Bytes,
}

impl TestRequestBuilder<'_> {
    /// Adds or replaces an HTTP header on the request.
    #[must_use]
    pub fn header<K, V>(mut self, name: K, value: V) -> Self
    where
        K: TryInto<HeaderName>,
        V: TryInto<HeaderValue>,
    {
        if let (Ok(name), Ok(value)) = (name.try_into(), value.try_into()) {
            self.headers.insert(name, value);
        }
        self
    }

    /// Sets `Authorization: Bearer <token>`.
    #[must_use]
    pub fn bearer(self, token: &str) -> Self {
        self.header(header::AUTHORIZATION, format!("Bearer {token}"))
    }

    /// Sets `x-correlation-id: <id>`.
    #[must_use]
    pub fn correlation_id(self, id: &str) -> Self {
        self.header(HeaderName::from_static(HEADER_CORRELATION_ID), id)
    }

    /// Sets `idempotency-key: <key>`.
    #[must_use]
    pub fn idempotency_key(self, key: &str) -> Self {
        self.header(HeaderName::from_static(HEADER_IDEMPOTENCY_KEY), key)
    }

    /// Sets `Content-Type: application/json` and encodes `value` as the request body.
    #[must_use]
    pub fn json_value(self, value: &Value) -> Self {
        let bytes = serde_json::to_vec(value).expect("serde_json::Value always serializes");
        self.header(header::CONTENT_TYPE, "application/json")
            .body_bytes(bytes)
    }

    /// Replaces the request body with `bytes`.
    #[must_use]
    pub fn body_bytes(mut self, bytes: impl Into<Bytes>) -> Self {
        self.body = bytes.into();
        self
    }

    /// Sends the constructed request against the [`TestHost`].
    pub async fn send(self) -> TestResponse {
        let mut builder = Request::builder().method(self.method).uri(&self.uri);
        if let Some(hdrs) = builder.headers_mut() {
            *hdrs = self.headers;
        }
        let req = builder
            .body(Body::from(self.body))
            .expect("valid in-process test request");
        self.host.send(req).await
    }
}

/// Collected in-process HTTP response returned by [`TestHost::send`] and
/// [`TestRequestBuilder::send`].
#[derive(Debug, Clone)]
pub struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl TestResponse {
    /// Returns the HTTP response status code.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the response headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the UTF-8 string value of header `name`, if present and valid UTF-8.
    #[must_use]
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Returns the echoed `x-correlation-id` response header, if present.
    #[must_use]
    pub fn correlation_id(&self) -> Option<&str> {
        self.header_str(HEADER_CORRELATION_ID)
    }

    /// Returns the raw response body bytes.
    #[must_use]
    pub const fn bytes(&self) -> &Bytes {
        &self.body
    }

    /// Decodes the response body as UTF-8 text.
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.body)
    }

    /// Deserializes the response body from JSON into `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Dispatches a single in-process HTTP request against `router` using `tower::ServiceExt::oneshot`
/// and collects the full response status, headers, and body bytes.
pub async fn send_request(
    router: Router,
    req: Request<Body>,
) -> Result<(StatusCode, HeaderMap, Bytes), axum::Error> {
    let response = router.oneshot(req).await.unwrap_or_else(|err| match err {});
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, headers, body))
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::routing::{get, post};
    use serde::{Deserialize, Serialize};

    use crate::http::module::AppBuilder;
    use crate::http::observation::ObservationConfig;

    use super::*;

    #[tokio::test]
    async fn test_host_and_send_request_drive_router_in_process() {
        let ctx = TestHost::context();
        ctx.readiness
            .refresh_once(|| async { Ok::<(), &'static str>(()) })
            .await
            .expect("probe ok");
        let readiness = ctx.readiness.handle();

        let app = Router::new().route(
            "/healthz",
            get(move || {
                let r = readiness.clone();
                async move {
                    if r.is_ready() {
                        (StatusCode::OK, "ready")
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, "not-ready")
                    }
                }
            }),
        );

        let (status, _headers, body) = send_request(
            app.clone(),
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("send_request ok");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"ready");

        ctx.lifecycle.begin_shutdown();
        let (status2, _headers2, body2) = send_request(
            app,
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("send_request ok");
        assert_eq!(status2, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(&body2[..], b"not-ready");
    }

    #[tokio::test]
    async fn rich_test_host_supports_clock_builders_and_json_responses() {
        #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
        struct EchoPayload {
            msg: String,
        }

        let app = AppBuilder::new()
            .route(
                "/echo",
                post(
                    |headers: HeaderMap, Json(payload): Json<EchoPayload>| async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let idem = headers
                            .get(HEADER_IDEMPOTENCY_KEY)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        Json(serde_json::json!({
                            "msg": payload.msg,
                            "auth": auth,
                            "idem": idem,
                        }))
                    },
                ),
            )
            .with_liveness_route("/livez")
            .with_observation(ObservationConfig::new())
            .build();

        let host = TestHost::with_clock(app, 1_760_000_000_000);
        assert_eq!(host.clock().now_millis(), 1_760_000_000_000);
        host.advance_clock(Duration::from_secs(5));
        assert_eq!(host.clock().now_millis(), 1_760_000_005_000);

        let live = host.get("/livez").correlation_id("corr-live").send().await;
        assert_eq!(live.status(), StatusCode::OK);
        assert_eq!(live.correlation_id(), Some("corr-live"));
        assert!(live.text().expect("utf8").contains("ok"));

        let echoed = host
            .post_json("/echo", &EchoPayload { msg: "hi".into() })
            .expect("serialize")
            .bearer("tok-42")
            .idempotency_key("idem-7")
            .correlation_id("corr-echo")
            .send()
            .await;
        assert_eq!(echoed.status(), StatusCode::OK);
        assert_eq!(echoed.correlation_id(), Some("corr-echo"));
        assert_eq!(echoed.header_str("x-correlation-id"), Some("corr-echo"));
        assert!(!echoed.bytes().is_empty());
        let val: Value = echoed.json().expect("json");
        assert_eq!(val["msg"], "hi");
        assert_eq!(val["auth"], "Bearer tok-42");
        assert_eq!(val["idem"], "idem-7");
    }
}
