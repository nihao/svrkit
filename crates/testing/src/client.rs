//! In-process [`TestClient`], fluent [`TestRequestBuilder`], and bounded request dispatch helpers.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use bytes::Bytes;
use serde::Serialize;
use serde_json::Value;
use svrkit_core::runtime::ManualMonotonicClock;
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::{Clock as _, EpochMs};
use svrkit_web::layer::{DEFAULT_CSRF_HEADER, HttpMetricsCollector, HttpMetricsSnapshot, PeerIp};
use svrkit_web::protocol::{CsrfError, CsrfPolicy, derive_csrf_token};
use svrkit_web::protocol::{HEADER_CORRELATION_ID, HEADER_IDEMPOTENCY_KEY, HEADER_REQUEST_ID};
use tower::ServiceExt as _;

use crate::cookies::CookieJar;
use crate::csrf::TestCsrfConfig;
use crate::response::{
    DEFAULT_MAX_RESPONSE_BYTES, TestResponse, TestResponseError, TestStreamResponse,
    collect_body_bounded,
};

const HEADER_LAST_EVENT_ID: &str = "last-event-id";

/// In-process HTTP test client with deterministic [`EpochClock`], optional [`CookieJar`],
/// configurable CSRF test strategy, bounded response limits, and fluent request builders.
#[derive(Clone)]
pub struct TestClient {
    router: Router,
    clock: EpochClock,
    monotonic_clock: Option<ManualMonotonicClock>,
    metrics: Option<Arc<HttpMetricsCollector>>,
    max_response_bytes: usize,
    csrf: Option<TestCsrfConfig>,
    cookies: Option<CookieJar>,
}

impl TestClient {
    /// Creates a [`TestClient`] backed by `router` and a live system [`EpochClock`].
    #[must_use]
    pub fn new(router: Router) -> Self {
        Self {
            router,
            clock: EpochClock::system(),
            monotonic_clock: None,
            metrics: None,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            csrf: None,
            cookies: None,
        }
    }

    /// Creates a [`TestClient`] backed by `router` and a deterministic fixed [`EpochClock`]
    /// initialized to `initial`.
    #[must_use]
    pub fn with_clock(router: Router, initial: EpochMs) -> Self {
        Self {
            router,
            clock: EpochClock::fixed(initial),
            monotonic_clock: None,
            metrics: None,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            csrf: None,
            cookies: None,
        }
    }

    pub(crate) const fn from_context_parts(
        router: Router,
        clock: EpochClock,
        monotonic_clock: ManualMonotonicClock,
        metrics: Arc<HttpMetricsCollector>,
        max_response_bytes: usize,
        csrf: Option<TestCsrfConfig>,
        cookies: Option<CookieJar>,
    ) -> Self {
        Self {
            router,
            clock,
            monotonic_clock: Some(monotonic_clock),
            metrics: Some(metrics),
            max_response_bytes,
            csrf,
            cookies,
        }
    }

    /// Overrides the maximum collected response body size in bytes (defaults to
    /// [`DEFAULT_MAX_RESPONSE_BYTES`]).
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Configures a [`TestCsrfConfig`] strategy used by [`TestRequestBuilder::with_csrf`].
    #[must_use]
    pub fn with_csrf_config(mut self, csrf: TestCsrfConfig) -> Self {
        self.csrf = Some(csrf);
        self
    }

    /// Attaches a shared same-origin [`CookieJar`] to this client.
    ///
    /// Responses automatically persist `Set-Cookie` headers into `jar`, and subsequent requests
    /// attach matching `Cookie` headers.
    #[must_use]
    pub fn with_cookie_jar(mut self, jar: CookieJar) -> Self {
        self.cookies = Some(jar);
        self
    }

    /// Returns a cloned [`TestClient`] backed by a fresh empty [`CookieJar`] (useful for simulating
    /// independent browser sessions against the same router).
    #[must_use]
    pub fn with_cookies(&self) -> Self {
        self.clone().with_cookie_jar(CookieJar::new())
    }

    /// Returns a reference to the attached [`CookieJar`], if configured.
    #[must_use]
    pub const fn cookie_jar(&self) -> Option<&CookieJar> {
        self.cookies.as_ref()
    }

    /// Returns the configured maximum response body byte bound.
    #[must_use]
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Returns a reference to this client's [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Advances this client's fixed [`EpochClock`] by `delta`, and also advances the shared
    /// [`ManualMonotonicClock`] when this client was created from a [`crate::TestContext`].
    pub fn advance_clock(&self, delta: Duration) {
        let _ = self.clock.advance(delta);
        if let Some(mono) = &self.monotonic_clock {
            mono.advance(delta);
        }
    }

    /// Returns the shared [`HttpMetricsCollector`] when this client was created via
    /// [`crate::TestContext`].
    #[must_use]
    pub fn metrics(&self) -> Option<&HttpMetricsCollector> {
        self.metrics.as_deref()
    }

    /// Reads a point-in-time [`HttpMetricsSnapshot`] when created via [`crate::TestContext`].
    #[must_use]
    pub fn metrics_snapshot(&self) -> Option<HttpMetricsSnapshot> {
        self.metrics.as_deref().map(HttpMetricsCollector::snapshot)
    }

    /// Dispatches a raw Axum [`Request`] against the router and collects a bounded
    /// [`TestResponse`].
    ///
    /// Panics if response body collection fails or exceeds [`Self::max_response_bytes`]. Use
    /// [`Self::try_send`] for fallible error-path testing.
    #[expect(
        clippy::expect_used,
        reason = "in-process test harness panics on request failure; use try_send for fallible path"
    )]
    pub async fn send(&self, req: Request<Body>) -> TestResponse {
        self.try_send(req)
            .await
            .expect("in-process test request body collection succeeded")
    }

    /// Fallible variant of [`Self::send`] returning [`TestResponseError`] on body limit overflow
    /// or read failure.
    pub async fn try_send(&self, req: Request<Body>) -> Result<TestResponse, TestResponseError> {
        self.try_send_with_limit(req, self.max_response_bytes, self.cookies.as_ref())
            .await
    }

    /// Dispatches a raw Axum [`Request`] and returns an incremental [`TestStreamResponse`] without
    /// waiting for EOF.
    pub async fn send_stream(&self, req: Request<Body>) -> TestStreamResponse {
        self.dispatch_stream(req, self.max_response_bytes, self.cookies.as_ref())
            .await
    }

    async fn try_send_with_limit(
        &self,
        req: Request<Body>,
        max_bytes: usize,
        jar: Option<&CookieJar>,
    ) -> Result<TestResponse, TestResponseError> {
        let response = self
            .router
            .clone()
            .oneshot(req)
            .await
            .unwrap_or_else(|err| match err {});
        let status = response.status();
        let headers = response.headers().clone();
        if let Some(jar) = jar {
            jar.store_from_headers_at(&headers, self.clock.now_secs());
        }
        let body = collect_body_bounded(response.into_body(), max_bytes).await?;
        Ok(TestResponse::new(status, headers, body))
    }

    async fn dispatch_stream(
        &self,
        req: Request<Body>,
        max_bytes: usize,
        jar: Option<&CookieJar>,
    ) -> TestStreamResponse {
        let response = self
            .router
            .clone()
            .oneshot(req)
            .await
            .unwrap_or_else(|err| match err {});
        let status = response.status();
        let headers = response.headers().clone();
        if let Some(jar) = jar {
            jar.store_from_headers_at(&headers, self.clock.now_secs());
        }
        TestStreamResponse::new(status, headers, response.into_body(), max_bytes)
    }

    /// Starts building a request with an explicit HTTP `method` and `uri`.
    #[must_use]
    pub fn request(&self, method: Method, uri: &str) -> TestRequestBuilder<'_> {
        TestRequestBuilder {
            client: self,
            method,
            uri: uri.to_owned(),
            headers: HeaderMap::new(),
            cookies: Vec::new(),
            body: Bytes::new(),
            peer_ip: None,
            connect_info: None,
            max_response_bytes: self.max_response_bytes,
            cookie_jar_override: CookieJarMode::UseClient,
            pending_error: None,
        }
    }

    /// Starts building a `GET` request to `uri`.
    #[must_use]
    pub fn get(&self, uri: &str) -> TestRequestBuilder<'_> {
        self.request(Method::GET, uri)
    }

    /// Starts building a `POST` request to `uri` with an empty body.
    #[must_use]
    pub fn post(&self, uri: &str) -> TestRequestBuilder<'_> {
        self.request(Method::POST, uri)
    }

    /// Starts building a `POST` request to `uri` with a JSON-serialized `payload`.
    pub fn post_json<T: Serialize>(
        &self,
        uri: &str,
        payload: &T,
    ) -> Result<TestRequestBuilder<'_>, serde_json::Error> {
        self.json_request(Method::POST, uri, payload)
    }

    /// Starts building a `PUT` request to `uri` with an empty body.
    #[must_use]
    pub fn put(&self, uri: &str) -> TestRequestBuilder<'_> {
        self.request(Method::PUT, uri)
    }

    /// Starts building a `PUT` request to `uri` with a JSON-serialized `payload`.
    pub fn put_json<T: Serialize>(
        &self,
        uri: &str,
        payload: &T,
    ) -> Result<TestRequestBuilder<'_>, serde_json::Error> {
        self.json_request(Method::PUT, uri, payload)
    }

    /// Starts building a `PATCH` request to `uri` with an empty body.
    #[must_use]
    pub fn patch(&self, uri: &str) -> TestRequestBuilder<'_> {
        self.request(Method::PATCH, uri)
    }

    /// Starts building a `PATCH` request to `uri` with a JSON-serialized `payload`.
    pub fn patch_json<T: Serialize>(
        &self,
        uri: &str,
        payload: &T,
    ) -> Result<TestRequestBuilder<'_>, serde_json::Error> {
        self.json_request(Method::PATCH, uri, payload)
    }

    /// Starts building a `DELETE` request to `uri`.
    #[must_use]
    pub fn delete(&self, uri: &str) -> TestRequestBuilder<'_> {
        self.request(Method::DELETE, uri)
    }

    /// Starts building a `DELETE` request to `uri` with a JSON-serialized `payload`.
    pub fn delete_json<T: Serialize>(
        &self,
        uri: &str,
        payload: &T,
    ) -> Result<TestRequestBuilder<'_>, serde_json::Error> {
        self.json_request(Method::DELETE, uri, payload)
    }

    /// Starts building a `HEAD` request to `uri`.
    #[must_use]
    pub fn head(&self, uri: &str) -> TestRequestBuilder<'_> {
        self.request(Method::HEAD, uri)
    }

    /// Starts building a `OPTIONS` request to `uri`.
    #[must_use]
    pub fn options(&self, uri: &str) -> TestRequestBuilder<'_> {
        self.request(Method::OPTIONS, uri)
    }

    fn json_request<T: Serialize>(
        &self,
        method: Method,
        uri: &str,
        payload: &T,
    ) -> Result<TestRequestBuilder<'_>, serde_json::Error> {
        let bytes = serde_json::to_vec(payload)?;
        Ok(self
            .request(method, uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body_bytes(bytes))
    }
}

enum CookieJarMode<'a> {
    UseClient,
    Custom(&'a CookieJar),
    Disabled,
}

/// Fluent builder for constructing in-process HTTP requests against a [`TestClient`].
pub struct TestRequestBuilder<'a> {
    client: &'a TestClient,
    method: Method,
    uri: String,
    headers: HeaderMap,
    cookies: Vec<(String, String)>,
    body: Bytes,
    peer_ip: Option<IpAddr>,
    connect_info: Option<SocketAddr>,
    max_response_bytes: usize,
    cookie_jar_override: CookieJarMode<'a>,
    pending_error: Option<TestResponseError>,
}

impl<'a> TestRequestBuilder<'a> {
    /// Adds or replaces an HTTP header on the request.
    ///
    /// Invalid header names or values are NEVER silently dropped: any parse error is recorded on
    /// the builder and surfaced deterministically when [`Self::try_send`] / [`Self::send`] (or
    /// their streaming variants) executes. Use [`Self::try_header`] for immediate `Result`
    /// checking.
    #[must_use]
    pub fn header<K, V>(mut self, name: K, value: V) -> Self
    where
        K: TryInto<HeaderName>,
        K::Error: fmt::Display,
        V: TryInto<HeaderValue>,
        V::Error: fmt::Display,
    {
        match (name.try_into(), value.try_into()) {
            (Ok(name), Ok(value)) => {
                self.headers.insert(name, value);
            }
            (Err(err), _) => {
                self.record_error(TestResponseError::InvalidHeader(format!(
                    "invalid header name: {err}"
                )));
            }
            (_, Err(err)) => {
                self.record_error(TestResponseError::InvalidHeader(format!(
                    "invalid header value: {err}"
                )));
            }
        }
        self
    }

    /// Fallible variant of [`Self::header`] returning [`TestResponseError::InvalidHeader`]
    /// immediately if `name` or `value` is not a valid HTTP header.
    pub fn try_header<K, V>(mut self, name: K, value: V) -> Result<Self, TestResponseError>
    where
        K: TryInto<HeaderName>,
        K::Error: fmt::Display,
        V: TryInto<HeaderValue>,
        V::Error: fmt::Display,
    {
        let name = name.try_into().map_err(|err| {
            TestResponseError::InvalidHeader(format!("invalid header name: {err}"))
        })?;
        let value = value.try_into().map_err(|err| {
            TestResponseError::InvalidHeader(format!("invalid header value: {err}"))
        })?;
        self.headers.insert(name, value);
        Ok(self)
    }

    /// Appends an HTTP header without replacing existing values of the same header name.
    ///
    /// Invalid header names or values are NEVER silently dropped: any parse error is recorded on
    /// the builder and surfaced deterministically when dispatching the request. Use
    /// [`Self::try_append_header`] for immediate `Result` checking.
    #[must_use]
    pub fn append_header<K, V>(mut self, name: K, value: V) -> Self
    where
        K: TryInto<HeaderName>,
        K::Error: fmt::Display,
        V: TryInto<HeaderValue>,
        V::Error: fmt::Display,
    {
        match (name.try_into(), value.try_into()) {
            (Ok(name), Ok(value)) => {
                self.headers.append(name, value);
            }
            (Err(err), _) => {
                self.record_error(TestResponseError::InvalidHeader(format!(
                    "invalid header name: {err}"
                )));
            }
            (_, Err(err)) => {
                self.record_error(TestResponseError::InvalidHeader(format!(
                    "invalid header value: {err}"
                )));
            }
        }
        self
    }

    /// Fallible variant of [`Self::append_header`] returning [`TestResponseError::InvalidHeader`]
    /// immediately if `name` or `value` is not a valid HTTP header.
    pub fn try_append_header<K, V>(mut self, name: K, value: V) -> Result<Self, TestResponseError>
    where
        K: TryInto<HeaderName>,
        K::Error: fmt::Display,
        V: TryInto<HeaderValue>,
        V::Error: fmt::Display,
    {
        let name = name.try_into().map_err(|err| {
            TestResponseError::InvalidHeader(format!("invalid header name: {err}"))
        })?;
        let value = value.try_into().map_err(|err| {
            TestResponseError::InvalidHeader(format!("invalid header value: {err}"))
        })?;
        self.headers.append(name, value);
        Ok(self)
    }

    fn record_error(&mut self, err: TestResponseError) {
        if self.pending_error.is_none() {
            self.pending_error = Some(err);
        }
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

    /// Sets `x-request-id: <id>`.
    #[must_use]
    pub fn request_id(self, id: &str) -> Self {
        self.header(HeaderName::from_static(HEADER_REQUEST_ID), id)
    }

    /// Sets `idempotency-key: <key>`.
    #[must_use]
    pub fn idempotency_key(self, key: &str) -> Self {
        self.header(HeaderName::from_static(HEADER_IDEMPOTENCY_KEY), key)
    }

    /// Sets `Origin: <origin>`.
    #[must_use]
    pub fn origin(self, origin: &str) -> Self {
        self.header(header::ORIGIN, origin)
    }

    /// Sets `Content-Type: <value>`.
    #[must_use]
    pub fn content_type(self, value: &str) -> Self {
        self.header(header::CONTENT_TYPE, value)
    }

    /// Sets `If-Match: <etag>`.
    #[must_use]
    pub fn if_match(self, etag: &str) -> Self {
        self.header(header::IF_MATCH, etag)
    }

    /// Sets `If-None-Match: <etag>`.
    #[must_use]
    pub fn if_none_match(self, etag: &str) -> Self {
        self.header(header::IF_NONE_MATCH, etag)
    }

    /// Sets `Last-Event-ID: <id>` for SSE replay/resumption testing.
    #[must_use]
    pub fn last_event_id(self, id: impl ToString) -> Self {
        self.header(
            HeaderName::from_static(HEADER_LAST_EVENT_ID),
            id.to_string(),
        )
    }

    /// Attaches a `Cookie` pair (`<name>=<value>`).
    ///
    /// Multiple `.cookie(...)` calls are combined into a single `Cookie` header, and explicit
    /// cookies take precedence over identically named entries in any attached [`CookieJar`].
    #[must_use]
    pub fn cookie(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let value = value.into();
        if let Some(existing) = self.cookies.iter_mut().find(|(k, _)| *k == name) {
            existing.1 = value;
        } else {
            self.cookies.push((name, value));
        }
        self
    }

    /// Attaches a specific [`CookieJar`] for this request (overriding any client-level jar).
    #[must_use]
    pub const fn with_cookie_jar(mut self, jar: &'a CookieJar) -> Self {
        self.cookie_jar_override = CookieJarMode::Custom(jar);
        self
    }

    /// Disables any client-level [`CookieJar`] for this single request.
    #[must_use]
    pub const fn without_cookie_jar(mut self) -> Self {
        self.cookie_jar_override = CookieJarMode::Disabled;
        self
    }

    /// Applies the client's configured [`TestCsrfConfig`] (or explicit `x-csrf-token: <cookie>`
    /// header when no policy is configured on the [`TestClient`]).
    ///
    /// When a [`TestCsrfConfig`] with a `session_cookie_name` or `default_origin` is configured on
    /// the client, those are also attached unless already overridden on this builder.
    #[must_use]
    pub fn with_csrf(mut self, cookie: &str) -> Self {
        let Some(cfg) = self.client.csrf.as_ref() else {
            return self.header(HeaderName::from_static(DEFAULT_CSRF_HEADER), cookie);
        };
        let header_name = cfg.header_name.clone();
        let session_cookie = cfg.session_cookie_name.clone();
        let default_origin = cfg.default_origin.clone();
        match cfg.derive_header_value(cookie) {
            Ok(token) => {
                self = self.header(header_name, token);
                if let Some(cookie_name) = session_cookie {
                    self = self.cookie(cookie_name, cookie);
                }
                if let Some(origin) = default_origin
                    && !self.headers.contains_key(header::ORIGIN)
                {
                    self = self.origin(&origin);
                }
                self
            }
            Err(err) => {
                self.record_error(TestResponseError::Csrf(err.to_string()));
                self
            }
        }
    }

    /// Looks up `cookie_name` in the active [`CookieJar`] (respecting the client clock) and applies
    /// [`Self::with_csrf`] with that cookie's value.
    #[must_use]
    pub fn with_csrf_from_jar(mut self, cookie_name: &str) -> Self {
        let jar = self.active_cookie_jar();
        let val = jar.and_then(|j| j.get_at(cookie_name, self.client.clock.now_secs()));
        match val {
            Some(cookie_val) => self.with_csrf(&cookie_val),
            None => {
                self.record_error(TestResponseError::Csrf(format!(
                    "cookie `{cookie_name}` not found in active CookieJar"
                )));
                self
            }
        }
    }

    /// Explicitly sets a custom CSRF header name and value (bypassing client CSRF policy).
    #[must_use]
    pub fn with_csrf_header<K>(self, header_name: K, value: &str) -> Self
    where
        K: TryInto<HeaderName>,
        K::Error: fmt::Display,
    {
        self.header(header_name, value)
    }

    /// Derives and attaches `x-csrf-token` using `svrkit-web`'s [`CsrfPolicy`] for
    /// `session_cookie`.
    pub fn with_csrf_policy(
        self,
        policy: &CsrfPolicy,
        session_cookie: &str,
    ) -> Result<Self, CsrfError> {
        let token = derive_csrf_token(policy, session_cookie)?;
        Ok(self.header(HeaderName::from_static(DEFAULT_CSRF_HEADER), token))
    }

    /// Attaches both `Cookie: <cookie_name>=<session_cookie>` and the derived `x-csrf-token`
    /// header for `policy`.
    pub fn with_host_session_csrf(
        self,
        policy: &CsrfPolicy,
        cookie_name: &str,
        session_cookie: &str,
    ) -> Result<Self, CsrfError> {
        self.cookie(cookie_name, session_cookie)
            .with_csrf_policy(policy, session_cookie)
    }

    /// Sets `Content-Type: application/json` and serializes `payload` as the request body.
    pub fn json<T: Serialize>(self, payload: &T) -> Result<Self, serde_json::Error> {
        let bytes = serde_json::to_vec(payload)?;
        Ok(self
            .header(header::CONTENT_TYPE, "application/json")
            .body_bytes(bytes))
    }

    /// Sets `Content-Type: application/json` and encodes `value` as the request body.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "serde_json::Value serialization into Vec<u8> is infallible"
    )]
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

    /// Attaches a synthetic peer IP address ([`PeerIp`]) and matching
    /// [`axum::extract::ConnectInfo<SocketAddr>`] (`port = 0`) to the request extensions so
    /// routes using `ClientIp` or `RateLimitKeyExtractor::ClientIp` can be tested in-process.
    #[must_use]
    pub const fn peer_ip(mut self, ip: IpAddr) -> Self {
        self.peer_ip = Some(ip);
        self.connect_info = Some(SocketAddr::new(ip, 0));
        self
    }

    /// Attaches a synthetic peer socket address as both [`axum::extract::ConnectInfo<SocketAddr>`]
    /// and [`PeerIp`] (`addr.ip()`) in the request extensions.
    #[must_use]
    pub const fn connect_info(mut self, addr: SocketAddr) -> Self {
        self.peer_ip = Some(addr.ip());
        self.connect_info = Some(addr);
        self
    }

    /// Overrides the maximum response body byte limit for this request.
    #[must_use]
    pub const fn max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Sends the constructed request against the [`TestClient`] and collects a bounded
    /// [`TestResponse`].
    #[expect(
        clippy::expect_used,
        reason = "in-process test harness panics on request failure; use try_send for fallible path"
    )]
    pub async fn send(self) -> TestResponse {
        self.try_send()
            .await
            .expect("in-process test request succeeded")
    }

    /// Fallible variant of [`Self::send`] returning [`TestResponseError`] (for example on CSRF
    /// derivation failure or bounded response overflow).
    pub async fn try_send(self) -> Result<TestResponse, TestResponseError> {
        let client = self.client;
        let max_bytes = self.max_response_bytes;
        let jar = self.active_cookie_jar();
        let req = self.build_request(jar)?;
        client.try_send_with_limit(req, max_bytes, jar).await
    }

    /// Sends the constructed request and returns an incremental [`TestStreamResponse`] without
    /// waiting for EOF.
    #[expect(
        clippy::expect_used,
        reason = "in-process test harness panics on stream failure; use try_send_stream for fallible path"
    )]
    pub async fn send_stream(self) -> TestStreamResponse {
        self.try_send_stream()
            .await
            .expect("in-process streaming test request succeeded")
    }

    /// Fallible variant of [`Self::send_stream`].
    pub async fn try_send_stream(self) -> Result<TestStreamResponse, TestResponseError> {
        let client = self.client;
        let max_bytes = self.max_response_bytes;
        let jar = self.active_cookie_jar();
        let req = self.build_request(jar)?;
        Ok(client.dispatch_stream(req, max_bytes, jar).await)
    }

    fn active_cookie_jar(&self) -> Option<&'a CookieJar> {
        match self.cookie_jar_override {
            CookieJarMode::UseClient => self.client.cookies.as_ref(),
            CookieJarMode::Custom(jar) => Some(jar),
            CookieJarMode::Disabled => None,
        }
    }

    fn build_request(
        mut self,
        jar: Option<&CookieJar>,
    ) -> Result<Request<Body>, TestResponseError> {
        if let Some(err) = self.pending_error.take() {
            return Err(err);
        }

        let mut merged_cookies: Vec<(String, String)> = Vec::new();
        if let Some(jar) = jar {
            for (k, v) in jar.matching_pairs(&self.uri, Some(self.client.clock.now_secs())) {
                if !self.cookies.iter().any(|(ek, _)| ek == &k) {
                    merged_cookies.push((k, v));
                }
            }
        }
        merged_cookies.extend(self.cookies);

        if !merged_cookies.is_empty() {
            let mut combined = String::new();
            for existing in self.headers.get_all(header::COOKIE) {
                if let Ok(s) = existing.to_str()
                    && !s.trim().is_empty()
                {
                    if !combined.is_empty() {
                        combined.push_str("; ");
                    }
                    combined.push_str(s.trim());
                }
            }
            for (k, v) in merged_cookies {
                if !combined.is_empty() {
                    combined.push_str("; ");
                }
                combined.push_str(&k);
                combined.push('=');
                combined.push_str(&v);
            }
            let val = HeaderValue::from_str(&combined).map_err(|err| {
                TestResponseError::InvalidRequest(format!("invalid Cookie header: {err}"))
            })?;
            self.headers.insert(header::COOKIE, val);
        }

        let mut builder = Request::builder().method(self.method).uri(&self.uri);
        if let Some(hdrs) = builder.headers_mut() {
            *hdrs = self.headers;
        }
        let mut req = builder
            .body(Body::from(self.body))
            .map_err(|err| TestResponseError::InvalidRequest(err.to_string()))?;
        if let Some(ip) = self.peer_ip {
            req.extensions_mut().insert(PeerIp(ip));
        }
        if let Some(addr) = self.connect_info {
            req.extensions_mut().insert(ConnectInfo(addr));
        }
        Ok(req)
    }
}

/// Dispatches a single in-process HTTP request against `router` using `tower::ServiceExt::oneshot`
/// and collects the response status, headers, and body bytes bounded by
/// [`DEFAULT_MAX_RESPONSE_BYTES`].
pub async fn send_request(
    router: Router,
    req: Request<Body>,
) -> Result<(StatusCode, HeaderMap, Bytes), axum::Error> {
    let resp = TestClient::new(router)
        .try_send(req)
        .await
        .map_err(|err| match err {
            TestResponseError::BodyRead(inner) => inner,
            other => axum::Error::new(other),
        })?;
    Ok((resp.status(), resp.headers().clone(), resp.bytes().clone()))
}

/// Dispatches a single in-process HTTP request against `router` and collects the response body up
/// to `max_bytes`, returning [`TestResponseError::BodyTooLarge`] when exceeded.
pub async fn send_request_bounded(
    router: Router,
    req: Request<Body>,
    max_bytes: usize,
) -> Result<(StatusCode, HeaderMap, Bytes), TestResponseError> {
    let resp = TestClient::new(router)
        .with_max_response_bytes(max_bytes)
        .try_send(req)
        .await?;
    Ok((resp.status(), resp.headers().clone(), resp.bytes().clone()))
}

/// Dispatches a single in-process HTTP request against `router` and returns an incremental
/// [`TestStreamResponse`] bounded by `max_bytes`.
pub async fn send_streaming_request(
    router: Router,
    req: Request<Body>,
    max_bytes: usize,
) -> TestStreamResponse {
    TestClient::new(router)
        .with_max_response_bytes(max_bytes)
        .send_stream(req)
        .await
}
