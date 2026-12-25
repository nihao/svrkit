//! Bounded async HTTP/JSON transport with explicit local `rustls` TLS (`ring` + `webpki-roots`),
//! truly incremental streaming, first-byte / chunk-idle / total-wall timeouts, `CancellationToken`
//! preemption, secret/URL/body redaction, and zero-port in-memory test backends.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_config::SecretString;
use svrkit_runtime::cancel::CancellationToken;
use tokio::sync::mpsc;

use crate::url::{HttpBaseUrl, HttpBaseUrlError};

/// Default timeout waiting for the response status line and headers (`12s`).
pub const DEFAULT_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(12);
/// Default idle timeout between consecutive response body chunks (`30s`).
pub const DEFAULT_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default total end-to-end wall timeout covering headers and the entire response stream (`60s`).
pub const DEFAULT_TOTAL_WALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Default upper bound on total response body bytes (`4 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for [`JsonTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportConfig {
    pub first_byte_timeout: Duration,
    pub chunk_idle_timeout: Duration,
    pub total_wall_timeout: Duration,
    pub max_response_bytes: usize,
    pub no_proxy: bool,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            first_byte_timeout: DEFAULT_FIRST_BYTE_TIMEOUT,
            chunk_idle_timeout: DEFAULT_CHUNK_IDLE_TIMEOUT,
            total_wall_timeout: DEFAULT_TOTAL_WALL_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            no_proxy: false,
        }
    }
}

impl TransportConfig {
    /// Sets the timeout waiting for response status and headers (first byte).
    #[must_use]
    pub const fn with_first_byte_timeout(mut self, timeout: Duration) -> Self {
        self.first_byte_timeout = timeout;
        self
    }

    /// Sets the idle timeout between consecutive response body chunks.
    #[must_use]
    pub const fn with_chunk_idle_timeout(mut self, timeout: Duration) -> Self {
        self.chunk_idle_timeout = timeout;
        self
    }

    /// Sets the end-to-end wall timeout across request dispatch and the entire response stream.
    #[must_use]
    pub const fn with_total_wall_timeout(mut self, timeout: Duration) -> Self {
        self.total_wall_timeout = timeout;
        self
    }

    /// Sets the maximum allowed response body bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Disables system/environment HTTP proxy resolution on the underlying `reqwest` client.
    #[must_use]
    pub const fn with_no_proxy(mut self, no_proxy: bool) -> Self {
        self.no_proxy = no_proxy;
        self
    }
}

/// Sanitized transport I/O failure classification.
///
/// Intentionally omits raw upstream error strings, URLs, query parameters, and credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFailureKind {
    Connect,
    Timeout,
    Redirect,
    Body,
    Decode,
    Request,
    Handler,
    Other,
}

impl fmt::Display for TransportFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Connect => "connection failed",
            Self::Timeout => "io timeout",
            Self::Redirect => "redirect rejected",
            Self::Body => "response body stream failed",
            Self::Decode => "response body decode failed",
            Self::Request => "request dispatch failed",
            Self::Handler => "in-memory handler failed",
            Self::Other => "transport error",
        };
        f.write_str(label)
    }
}

/// Errors returned by [`JsonTransport`] and [`StreamResponse`].
///
/// Both `Display` and `Debug` are structurally guaranteed never to echo credentials, raw URLs,
/// sensitive query parameters, or raw upstream response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("invalid endpoint URL: {0}")]
    InvalidUrl(#[from] HttpBaseUrlError),
    #[error("TLS client configuration failed")]
    TlsConfig,
    #[error("invalid outbound request: {reason}")]
    InvalidRequest { reason: &'static str },
    #[error("request JSON serialization failed")]
    RequestSerialization,
    #[error("request cancelled")]
    Cancelled,
    #[error("timed out waiting for response first byte after {timeout:?}")]
    FirstByteTimeout { timeout: Duration },
    #[error("response stream idle for more than {timeout:?}")]
    ChunkIdleTimeout { timeout: Duration },
    #[error("request exceeded total wall timeout of {timeout:?}")]
    TotalWallTimeout { timeout: Duration },
    #[error("response exceeded maximum size of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("upstream HTTP request failed with status {status}")]
    HttpStatus { status: u16 },
    #[error("response body is not valid UTF-8")]
    InvalidUtf8,
    #[error("response JSON decoding failed")]
    ResponseDeserialization,
    #[error("transport failure: {kind}")]
    Transport { kind: TransportFailureKind },
}

/// HTTP method supported by [`JsonTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

/// Per-request headers, credentials, query pairs, cancellation token, and budget overrides.
#[derive(Clone, Default)]
pub struct RequestOptions {
    headers: Vec<(String, String)>,
    secret_headers: Vec<(String, SecretString)>,
    query: Vec<(String, String)>,
    cancel: Option<CancellationToken>,
    first_byte_timeout: Option<Duration>,
    chunk_idle_timeout: Option<Duration>,
    total_wall_timeout: Option<Duration>,
    max_response_bytes: Option<usize>,
}

impl fmt::Debug for RequestOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if is_sensitive_header_name(k) {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        let redacted_secret_headers: Vec<(&str, &str)> = self
            .secret_headers
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        let redacted_query: Vec<(&str, &str)> = self
            .query
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("RequestOptions")
            .field("headers", &safe_headers)
            .field("secret_headers", &redacted_secret_headers)
            .field("query", &redacted_query)
            .field("has_cancel_token", &self.cancel.is_some())
            .field("first_byte_timeout", &self.first_byte_timeout)
            .field("chunk_idle_timeout", &self.chunk_idle_timeout)
            .field("total_wall_timeout", &self.total_wall_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl RequestOptions {
    /// Creates default options inheriting budgets from [`TransportConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a non-secret HTTP header.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Adds an `Authorization: Bearer <token>` header stored as a [`SecretString`].
    #[must_use]
    pub fn with_bearer_token(mut self, token: SecretString) -> Self {
        let header_value =
            SecretString::from_str_value(format!("Bearer {}", token.expose_secret()));
        self.secret_headers
            .push(("authorization".to_owned(), header_value));
        self
    }

    /// Adds a credential HTTP header (for example `x-goog-api-key`) stored as a [`SecretString`].
    #[must_use]
    pub fn with_secret_header(mut self, name: impl Into<String>, value: SecretString) -> Self {
        self.secret_headers.push((name.into(), value));
        self
    }

    /// Appends a query parameter pair (such as `("alt", "sse")`) to the request URI.
    #[must_use]
    pub fn with_query_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((key.into(), value.into()));
        self
    }

    /// Attaches a cooperative [`CancellationToken`] that preempts both first-byte and streaming reads.
    #[must_use]
    pub fn with_cancel_token(mut self, token: CancellationToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// Overrides the first-byte timeout for this request.
    #[must_use]
    pub const fn with_first_byte_timeout(mut self, timeout: Duration) -> Self {
        self.first_byte_timeout = Some(timeout);
        self
    }

    /// Overrides the chunk idle timeout for this request.
    #[must_use]
    pub const fn with_chunk_idle_timeout(mut self, timeout: Duration) -> Self {
        self.chunk_idle_timeout = Some(timeout);
        self
    }

    /// Overrides the total wall timeout for this request.
    #[must_use]
    pub const fn with_total_wall_timeout(mut self, timeout: Duration) -> Self {
        self.total_wall_timeout = Some(timeout);
        self
    }

    /// Overrides the maximum response body size in bytes for this request.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = Some(max_bytes);
        self
    }
}

/// Request snapshot delivered to [`JsonTransport::from_handler`] callbacks.
pub struct MockRequest {
    pub method: HttpMethod,
    pub url: HttpBaseUrl,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Option<Bytes>,
}

impl MockRequest {
    /// Returns the first header value matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the first query parameter value matching `key`.
    #[must_use]
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

impl fmt::Debug for MockRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if is_sensitive_header_name(k) {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        let redacted_query: Vec<(&str, &str)> = self
            .query
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("MockRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("query", &redacted_query)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.as_ref().map(Bytes::len))
            .finish()
    }
}

/// Response body returned by a [`JsonTransport::from_handler`] callback.
pub enum MockBody {
    /// Complete in-memory body yielded in a single chunk.
    Full(Bytes),
    /// Truly incremental chunk channel yielded as chunks arrive.
    Stream(mpsc::Receiver<Result<Bytes, TransportError>>),
}

/// Response returned by a [`JsonTransport::from_handler`] callback.
pub struct MockResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: MockBody,
}

impl MockResponse {
    /// Builds a full-body JSON response.
    pub fn json<T: Serialize + ?Sized>(status: u16, value: &T) -> Result<Self, TransportError> {
        let bytes = serde_json::to_vec(value).map_err(|_| TransportError::RequestSerialization)?;
        Ok(Self {
            status,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: MockBody::Full(Bytes::from(bytes)),
        })
    }

    /// Builds a full-body response from raw bytes.
    #[must_use]
    pub fn bytes(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: MockBody::Full(body.into()),
        }
    }

    /// Builds an incrementally streamed response backed by a bounded `mpsc::Receiver`.
    #[must_use]
    pub fn stream(status: u16, rx: mpsc::Receiver<Result<Bytes, TransportError>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: MockBody::Stream(rx),
        }
    }

    /// Appends a response header.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

type BoxHandlerFuture = Pin<Box<dyn Future<Output = Result<MockResponse, TransportError>> + Send>>;
type HandlerFn = Arc<dyn Fn(MockRequest) -> BoxHandlerFuture + Send + Sync>;

#[derive(Clone)]
enum TransportBackend {
    Reqwest(reqwest::Client),
    Handler(HandlerFn),
    #[cfg(feature = "router")]
    Router(axum::Router),
}

/// Bounded HTTP/JSON transport supporting real `reqwest` 0.13 (local `rustls` ring + `webpki-roots`),
/// in-memory handlers (`from_handler`), and optional `axum::Router` dispatch (`from_router`).
#[derive(Clone)]
pub struct JsonTransport {
    backend: TransportBackend,
    config: TransportConfig,
}

impl fmt::Debug for JsonTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let backend_name = match &self.backend {
            TransportBackend::Reqwest(_) => "reqwest",
            TransportBackend::Handler(_) => "handler",
            #[cfg(feature = "router")]
            TransportBackend::Router(_) => "router",
        };
        f.debug_struct("JsonTransport")
            .field("backend", &backend_name)
            .field("config", &self.config)
            .finish()
    }
}

impl JsonTransport {
    /// Builds a real `reqwest` 0.13 transport using an explicit local `rustls` `ring`
    /// `CryptoProvider` and Mozilla `webpki-roots` trust anchors.
    ///
    /// Never installs a process-global `CryptoProvider`, disables HTTP redirects and automatic
    /// retries, and honors `config.no_proxy`.
    pub fn new(config: TransportConfig) -> Result<Self, TransportError> {
        let client = build_reqwest_client(config.no_proxy, None, None)?;
        Ok(Self {
            backend: TransportBackend::Reqwest(client),
            config,
        })
    }

    /// Builds a real `reqwest` 0.13 transport with [`TransportConfig::default`].
    pub fn with_defaults() -> Result<Self, TransportError> {
        Self::new(TransportConfig::default())
    }

    /// Builds a zero-port in-memory transport backed by an async handler function.
    #[must_use]
    pub fn from_handler<F, Fut>(config: TransportConfig, handler: F) -> Self
    where
        F: Fn(MockRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<MockResponse, TransportError>> + Send + 'static,
    {
        let boxed: HandlerFn = Arc::new(move |req| Box::pin(handler(req)));
        Self {
            backend: TransportBackend::Handler(boxed),
            config,
        }
    }

    /// Builds a zero-port in-memory transport dispatching directly into an [`axum::Router`].
    #[cfg(feature = "router")]
    #[must_use]
    pub fn from_router(config: TransportConfig, router: axum::Router) -> Self {
        Self {
            backend: TransportBackend::Router(router),
            config,
        }
    }

    /// Returns the transport's default configuration.
    #[must_use]
    pub const fn config(&self) -> &TransportConfig {
        &self.config
    }

    /// Sends an HTTP `GET` request and deserializes a bounded JSON response body.
    pub async fn get<T: DeserializeOwned>(
        &self,
        url: &HttpBaseUrl,
        options: &RequestOptions,
    ) -> Result<T, TransportError> {
        let stream = self
            .dispatch(HttpMethod::Get, url, None, options, true)
            .await?;
        stream.into_json().await
    }

    /// Sends an HTTP `GET` request and collects a bounded UTF-8 response body.
    pub async fn get_text(
        &self,
        url: &HttpBaseUrl,
        options: &RequestOptions,
    ) -> Result<String, TransportError> {
        let stream = self
            .dispatch(HttpMethod::Get, url, None, options, true)
            .await?;
        stream.into_string().await
    }

    /// Sends an HTTP `POST` request with a JSON body and deserializes a bounded JSON response.
    pub async fn post_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        url: &HttpBaseUrl,
        body: &B,
        options: &RequestOptions,
    ) -> Result<T, TransportError> {
        let payload = serde_json::to_vec(body).map_err(|_| TransportError::RequestSerialization)?;
        let stream = self
            .dispatch(
                HttpMethod::Post,
                url,
                Some(Bytes::from(payload)),
                options,
                true,
            )
            .await?;
        stream.into_json().await
    }

    /// Sends an HTTP `POST` request with a JSON body and collects a bounded UTF-8 response string.
    pub async fn post_json_text<B: Serialize + ?Sized>(
        &self,
        url: &HttpBaseUrl,
        body: &B,
        options: &RequestOptions,
    ) -> Result<String, TransportError> {
        let payload = serde_json::to_vec(body).map_err(|_| TransportError::RequestSerialization)?;
        let stream = self
            .dispatch(
                HttpMethod::Post,
                url,
                Some(Bytes::from(payload)),
                options,
                true,
            )
            .await?;
        stream.into_string().await
    }

    /// Sends an HTTP `POST` request with a JSON body and returns a truly incremental bounded
    /// [`StreamResponse`] without buffering the upstream body.
    ///
    /// Returns [`TransportError::HttpStatus`] on non-2xx responses without reading or exposing the
    /// raw upstream body.
    pub async fn post_json_stream<B: Serialize + ?Sized>(
        &self,
        url: &HttpBaseUrl,
        body: &B,
        options: &RequestOptions,
    ) -> Result<StreamResponse, TransportError> {
        let payload = serde_json::to_vec(body).map_err(|_| TransportError::RequestSerialization)?;
        self.dispatch(
            HttpMethod::Post,
            url,
            Some(Bytes::from(payload)),
            options,
            true,
        )
        .await
    }

    /// Sends an HTTP `PUT` request with a JSON body and deserializes a bounded JSON response.
    pub async fn put_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        url: &HttpBaseUrl,
        body: &B,
        options: &RequestOptions,
    ) -> Result<T, TransportError> {
        let payload = serde_json::to_vec(body).map_err(|_| TransportError::RequestSerialization)?;
        let stream = self
            .dispatch(
                HttpMethod::Put,
                url,
                Some(Bytes::from(payload)),
                options,
                true,
            )
            .await?;
        stream.into_json().await
    }

    /// Sends an HTTP `PATCH` request with a JSON body and deserializes a bounded JSON response.
    pub async fn patch_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        url: &HttpBaseUrl,
        body: &B,
        options: &RequestOptions,
    ) -> Result<T, TransportError> {
        let payload = serde_json::to_vec(body).map_err(|_| TransportError::RequestSerialization)?;
        let stream = self
            .dispatch(
                HttpMethod::Patch,
                url,
                Some(Bytes::from(payload)),
                options,
                true,
            )
            .await?;
        stream.into_json().await
    }

    /// Sends an HTTP `DELETE` request and collects a bounded UTF-8 response string.
    pub async fn delete(
        &self,
        url: &HttpBaseUrl,
        options: &RequestOptions,
    ) -> Result<String, TransportError> {
        let stream = self
            .dispatch(HttpMethod::Delete, url, None, options, true)
            .await?;
        stream.into_string().await
    }

    /// Sends an HTTP `DELETE` request and deserializes a bounded JSON response.
    pub async fn delete_json<T: DeserializeOwned>(
        &self,
        url: &HttpBaseUrl,
        options: &RequestOptions,
    ) -> Result<T, TransportError> {
        let stream = self
            .dispatch(HttpMethod::Delete, url, None, options, true)
            .await?;
        stream.into_json().await
    }

    /// Sends an HTTP `POST` request with a JSON body and returns a [`StreamResponse`] for any
    /// HTTP status code (including non-2xx), allowing callers to inspect status codes or bounded
    /// prefixes explicitly.
    pub async fn send_json_stream_raw<B: Serialize + ?Sized>(
        &self,
        url: &HttpBaseUrl,
        body: &B,
        options: &RequestOptions,
    ) -> Result<StreamResponse, TransportError> {
        let payload = serde_json::to_vec(body).map_err(|_| TransportError::RequestSerialization)?;
        self.dispatch(
            HttpMethod::Post,
            url,
            Some(Bytes::from(payload)),
            options,
            false,
        )
        .await
    }

    async fn dispatch(
        &self,
        method: HttpMethod,
        url: &HttpBaseUrl,
        body: Option<Bytes>,
        options: &RequestOptions,
        fail_on_non_2xx: bool,
    ) -> Result<StreamResponse, TransportError> {
        let cancel = options.cancel.clone();
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(TransportError::Cancelled);
        }

        let first_byte_timeout = options
            .first_byte_timeout
            .unwrap_or(self.config.first_byte_timeout);
        let chunk_idle_timeout = options
            .chunk_idle_timeout
            .unwrap_or(self.config.chunk_idle_timeout);
        let total_wall_timeout = options
            .total_wall_timeout
            .unwrap_or(self.config.total_wall_timeout);
        let max_response_bytes = options
            .max_response_bytes
            .unwrap_or(self.config.max_response_bytes);

        let started_at = tokio::time::Instant::now();
        let wall_deadline = svrkit_runtime::checked_deadline(started_at, total_wall_timeout);
        let first_byte_deadline = svrkit_runtime::checked_deadline(started_at, first_byte_timeout);
        let effective_deadline = first_byte_deadline.min(wall_deadline);

        let send_fut = self.send_backend(method, url, body, options);
        let raw_head = tokio::select! {
            biased;
            () = wait_for_cancel(cancel.as_ref()) => {
                return Err(TransportError::Cancelled);
            }
            () = tokio::time::sleep_until(effective_deadline) => {
                return Err(if wall_deadline <= first_byte_deadline {
                    TransportError::TotalWallTimeout { timeout: total_wall_timeout }
                } else {
                    TransportError::FirstByteTimeout { timeout: first_byte_timeout }
                });
            }
            res = send_fut => res?,
        };

        let is_success = (200..=299).contains(&raw_head.status);
        if fail_on_non_2xx && !is_success {
            return Err(TransportError::HttpStatus {
                status: raw_head.status,
            });
        }

        if is_success
            && let Some(content_len) = raw_head.content_length
            && content_len > u64::try_from(max_response_bytes).unwrap_or(u64::MAX)
        {
            return Err(TransportError::ResponseTooLarge {
                max_bytes: max_response_bytes,
            });
        }

        Ok(StreamResponse {
            status: raw_head.status,
            headers: raw_head.headers,
            source: raw_head.source,
            started_at,
            chunk_idle_timeout,
            total_wall_timeout,
            max_response_bytes,
            bytes_read: 0,
            cancel,
            finished: false,
        })
    }

    async fn send_backend(
        &self,
        method: HttpMethod,
        url: &HttpBaseUrl,
        body: Option<Bytes>,
        options: &RequestOptions,
    ) -> Result<RawResponseHead, TransportError> {
        let mut merged_headers =
            Vec::with_capacity(options.headers.len() + options.secret_headers.len() + 2);
        let has_content_type =
            has_header(&options.headers, &options.secret_headers, "content-type");
        let has_accept = has_header(&options.headers, &options.secret_headers, "accept");

        if body.is_some() && !has_content_type {
            merged_headers.push(("content-type".to_owned(), "application/json".to_owned()));
        }
        if !has_accept {
            merged_headers.push(("accept".to_owned(), "application/json".to_owned()));
        }
        merged_headers.extend(options.headers.iter().cloned());
        for (name, secret) in &options.secret_headers {
            merged_headers.push((name.clone(), secret.expose_secret().to_owned()));
        }

        match &self.backend {
            TransportBackend::Reqwest(client) => {
                let target_url = url.with_query_pairs(&options.query);
                let mut req = match method {
                    HttpMethod::Get => client.get(target_url),
                    HttpMethod::Post => client.post(target_url),
                    HttpMethod::Put => client.put(target_url),
                    HttpMethod::Patch => client.patch(target_url),
                    HttpMethod::Delete => client.delete(target_url),
                };

                for (name, value) in &merged_headers {
                    let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| TransportError::InvalidRequest {
                            reason: "invalid header name",
                        })?;
                    let header_value =
                        reqwest::header::HeaderValue::from_str(value).map_err(|_| {
                            TransportError::InvalidRequest {
                                reason: "invalid header value",
                            }
                        })?;
                    req = req.header(header_name, header_value);
                }

                if let Some(payload) = body {
                    req = req.body(payload);
                }

                let resp = req.send().await.map_err(classify_reqwest_error)?;
                let status = resp.status().as_u16();
                let content_length = resp.content_length();
                let headers = resp
                    .headers()
                    .iter()
                    .filter_map(|(k, v)| {
                        v.to_str()
                            .ok()
                            .map(|val| (k.as_str().to_owned(), val.to_owned()))
                    })
                    .collect();

                Ok(RawResponseHead {
                    status,
                    headers,
                    content_length,
                    source: RawChunkSource::Reqwest(resp),
                })
            }
            TransportBackend::Handler(handler) => {
                let req = MockRequest {
                    method,
                    url: url.clone(),
                    query: options.query.clone(),
                    headers: merged_headers,
                    body,
                };
                let resp = handler(req).await?;
                let content_length = match &resp.body {
                    MockBody::Full(bytes) => Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
                    MockBody::Stream(_) => parse_content_length_header(&resp.headers),
                };
                let source = match resp.body {
                    MockBody::Full(bytes) => RawChunkSource::Full(Some(bytes)),
                    MockBody::Stream(rx) => RawChunkSource::Channel(rx),
                };
                Ok(RawResponseHead {
                    status: resp.status,
                    headers: resp.headers,
                    content_length,
                    source,
                })
            }
            #[cfg(feature = "router")]
            TransportBackend::Router(router) => {
                use tower::ServiceExt as _;

                let full_url = url.with_query_pairs(&options.query);
                let path_and_query = &full_url[url::Position::BeforePath..];
                let uri: axum::http::Uri =
                    path_and_query
                        .parse()
                        .map_err(|_| TransportError::InvalidRequest {
                            reason: "invalid router request URI",
                        })?;

                let mut builder = axum::http::Request::builder()
                    .method(match method {
                        HttpMethod::Get => axum::http::Method::GET,
                        HttpMethod::Post => axum::http::Method::POST,
                        HttpMethod::Put => axum::http::Method::PUT,
                        HttpMethod::Patch => axum::http::Method::PATCH,
                        HttpMethod::Delete => axum::http::Method::DELETE,
                    })
                    .uri(uri);

                if !has_header(&options.headers, &options.secret_headers, "host") {
                    let host_header = match url.port() {
                        Some(port) => format!("{}:{port}", url.host()),
                        None => url.host().to_owned(),
                    };
                    builder = builder.header(axum::http::header::HOST, host_header);
                }

                for (name, value) in &merged_headers {
                    let header_name = axum::http::header::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| TransportError::InvalidRequest {
                        reason: "invalid header name",
                    })?;
                    let header_value =
                        axum::http::header::HeaderValue::from_str(value).map_err(|_| {
                            TransportError::InvalidRequest {
                                reason: "invalid header value",
                            }
                        })?;
                    builder = builder.header(header_name, header_value);
                }

                let axum_body = match body {
                    Some(bytes) => axum::body::Body::from(bytes),
                    None => axum::body::Body::empty(),
                };
                let http_req =
                    builder
                        .body(axum_body)
                        .map_err(|_| TransportError::InvalidRequest {
                            reason: "failed to construct router request",
                        })?;

                let resp = router.clone().oneshot(http_req).await.map_err(|_| {
                    TransportError::Transport {
                        kind: TransportFailureKind::Handler,
                    }
                })?;

                let status = resp.status().as_u16();
                let headers: Vec<(String, String)> = resp
                    .headers()
                    .iter()
                    .filter_map(|(k, v)| {
                        v.to_str()
                            .ok()
                            .map(|val| (k.as_str().to_owned(), val.to_owned()))
                    })
                    .collect();
                let content_length = parse_content_length_header(&headers);
                let body = resp.into_body();

                Ok(RawResponseHead {
                    status,
                    headers,
                    content_length,
                    source: RawChunkSource::Axum(body),
                })
            }
        }
    }
}

struct RawResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
    source: RawChunkSource,
}

enum RawChunkSource {
    Reqwest(reqwest::Response),
    Full(Option<Bytes>),
    Channel(mpsc::Receiver<Result<Bytes, TransportError>>),
    #[cfg(feature = "router")]
    Axum(axum::body::Body),
}

impl RawChunkSource {
    async fn next_raw_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        match self {
            Self::Reqwest(resp) => resp.chunk().await.map_err(classify_reqwest_error),
            Self::Full(slot) => Ok(slot.take()),
            Self::Channel(rx) => match rx.recv().await {
                Some(Ok(chunk)) => Ok(Some(chunk)),
                Some(Err(err)) => Err(err),
                None => Ok(None),
            },
            #[cfg(feature = "router")]
            Self::Axum(body) => {
                use http_body_util::BodyExt as _;

                loop {
                    match body.frame().await {
                        Some(Ok(frame)) => {
                            if let Ok(data) = frame.into_data()
                                && !data.is_empty()
                            {
                                return Ok(Some(data));
                            }
                        }
                        Some(Err(_)) => {
                            return Err(TransportError::Transport {
                                kind: TransportFailureKind::Body,
                            });
                        }
                        None => return Ok(None),
                    }
                }
            }
        }
    }
}

/// Truly incremental, bounded HTTP response stream enforcing `chunk_idle_timeout`,
/// `total_wall_timeout`, `max_response_bytes`, and [`CancellationToken`] preemption on every chunk.
pub struct StreamResponse {
    status: u16,
    headers: Vec<(String, String)>,
    source: RawChunkSource,
    started_at: tokio::time::Instant,
    chunk_idle_timeout: Duration,
    total_wall_timeout: Duration,
    max_response_bytes: usize,
    bytes_read: usize,
    cancel: Option<CancellationToken>,
    finished: bool,
}

impl fmt::Debug for StreamResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamResponse")
            .field("status", &self.status)
            .field("bytes_read", &self.bytes_read)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("finished", &self.finished)
            .finish()
    }
}

impl StreamResponse {
    /// Returns the HTTP status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns the first response header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the number of response body bytes read so far.
    #[must_use]
    pub const fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    /// Reads the next non-empty byte chunk incrementally, enforcing `chunk_idle_timeout`,
    /// `total_wall_timeout`, `max_response_bytes`, and [`CancellationToken`] preemption.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, TransportError> {
        if self.finished {
            return Ok(None);
        }

        loop {
            if self
                .cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                self.finished = true;
                return Err(TransportError::Cancelled);
            }

            let now = tokio::time::Instant::now();
            let wall_deadline =
                svrkit_runtime::checked_deadline(self.started_at, self.total_wall_timeout);
            if now >= wall_deadline {
                self.finished = true;
                return Err(TransportError::TotalWallTimeout {
                    timeout: self.total_wall_timeout,
                });
            }

            let idle_deadline = svrkit_runtime::checked_deadline(now, self.chunk_idle_timeout);
            let effective_deadline = idle_deadline.min(wall_deadline);

            let chunk_res = tokio::select! {
                biased;
                () = wait_for_cancel(self.cancel.as_ref()) => {
                    self.finished = true;
                    return Err(TransportError::Cancelled);
                }
                () = tokio::time::sleep_until(effective_deadline) => {
                    self.finished = true;
                    return Err(if wall_deadline <= idle_deadline {
                        TransportError::TotalWallTimeout { timeout: self.total_wall_timeout }
                    } else {
                        TransportError::ChunkIdleTimeout { timeout: self.chunk_idle_timeout }
                    });
                }
                next = self.source.next_raw_chunk() => next,
            };

            match chunk_res {
                Ok(None) => {
                    self.finished = true;
                    return Ok(None);
                }
                Ok(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let next_total = self.bytes_read.checked_add(chunk.len());
                    if next_total.is_none_or(|total| total > self.max_response_bytes) {
                        self.finished = true;
                        return Err(TransportError::ResponseTooLarge {
                            max_bytes: self.max_response_bytes,
                        });
                    }
                    self.bytes_read = next_total.unwrap_or(self.max_response_bytes);
                    return Ok(Some(chunk));
                }
                Err(err) => {
                    self.finished = true;
                    return Err(err);
                }
            }
        }
    }

    /// Incrementally collects the full response body into [`Bytes`] within `max_response_bytes`.
    pub async fn into_bytes(mut self) -> Result<Bytes, TransportError> {
        let mut buf = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            buf.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(buf))
    }

    /// Incrementally collects the full response body into a UTF-8 [`String`].
    pub async fn into_string(self) -> Result<String, TransportError> {
        let bytes = self.into_bytes().await?;
        String::from_utf8(bytes.to_vec()).map_err(|_| TransportError::InvalidUtf8)
    }

    /// Incrementally collects the response body and deserializes it as JSON.
    pub async fn into_json<T: DeserializeOwned>(self) -> Result<T, TransportError> {
        let bytes = self.into_bytes().await?;
        serde_json::from_slice(&bytes).map_err(|_| TransportError::ResponseDeserialization)
    }
}

async fn wait_for_cancel(token: Option<&CancellationToken>) {
    match token {
        Some(t) => t.cancelled().await,
        None => std::future::pending().await,
    }
}

fn has_header(
    headers: &[(String, String)],
    secret_headers: &[(String, SecretString)],
    name: &str,
) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
        || secret_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn parse_content_length_header(headers: &[(String, String)]) -> Option<u64> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
}

fn is_sensitive_header_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("x-api-key")
        || name.eq_ignore_ascii_case("x-goog-api-key")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("set-cookie")
}

pub(crate) fn build_reqwest_client(
    no_proxy: bool,
    connect_timeout: Option<Duration>,
    total_timeout: Option<Duration>,
) -> Result<reqwest::Client, TransportError> {
    #[expect(
        deprecated,
        reason = "ring provider is explicitly used for portable cmake-free TLS without global CryptoProvider installation"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TransportError::TlsConfig)?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never());

    if let Some(timeout) = connect_timeout {
        builder = builder.connect_timeout(timeout);
    }
    if let Some(timeout) = total_timeout {
        builder = builder.timeout(timeout);
    }
    if no_proxy {
        builder = builder.no_proxy();
    }

    builder.build().map_err(|_| TransportError::TlsConfig)
}

pub(crate) fn classify_reqwest_failure_kind(err: &reqwest::Error) -> TransportFailureKind {
    if err.is_timeout() {
        TransportFailureKind::Timeout
    } else if err.is_redirect() {
        TransportFailureKind::Redirect
    } else if err.is_connect() {
        TransportFailureKind::Connect
    } else if err.is_body() {
        TransportFailureKind::Body
    } else if err.is_decode() {
        TransportFailureKind::Decode
    } else if err.is_request() {
        TransportFailureKind::Request
    } else {
        TransportFailureKind::Other
    }
}

fn classify_reqwest_error(err: reqwest::Error) -> TransportError {
    TransportError::Transport {
        kind: classify_reqwest_failure_kind(&err),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use tokio::sync::Notify;

    use super::*;

    #[test]
    fn transport_builds_without_global_crypto_provider_and_redacts_debug() {
        let cfg = TransportConfig::default().with_no_proxy(true);
        let transport = JsonTransport::new(cfg)
            .expect("reqwest transport builds cleanly without global CryptoProvider");

        let opts = RequestOptions::new()
            .with_bearer_token(SecretString::from_str_value("sk-live-secret-999"))
            .with_secret_header(
                "x-goog-api-key",
                SecretString::from_str_value("AIza-secret"),
            )
            .with_header("authorization", "Bearer raw-leak-check")
            .with_query_param("token", "query-secret-value");

        let dbg = format!("{transport:?} {opts:?}");
        assert!(!dbg.contains("sk-live-secret-999"));
        assert!(!dbg.contains("AIza-secret"));
        assert!(!dbg.contains("raw-leak-check"));
        assert!(!dbg.contains("query-secret-value"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn handler_transport_supports_get_post_json_and_true_incremental_streaming() {
        let chunk2_gate = Arc::new(Notify::new());
        let gate_clone = Arc::clone(&chunk2_gate);

        let transport = JsonTransport::from_handler(TransportConfig::default(), move |req| {
            let gate = Arc::clone(&gate_clone);
            async move {
                match (req.method, req.url.path()) {
                    (HttpMethod::Get, "/items") => {
                        assert_eq!(req.header("authorization"), Some("Bearer sk-demo"));
                        assert_eq!(req.query_param("page"), Some("2"));
                        MockResponse::json(200, &json!({ "ok": true, "items": [1, 2] }))
                    }
                    (HttpMethod::Post, "/echo") => {
                        let parsed: Value =
                            serde_json::from_slice(req.body.as_deref().unwrap_or(&[]))
                                .expect("valid json body");
                        MockResponse::json(200, &json!({ "echo": parsed }))
                    }
                    (HttpMethod::Post, "/stream") => {
                        let (tx, rx) = mpsc::channel(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"chunk-1:"))).await;
                            // Wait until caller has already observed chunk-1 before emitting chunk-2!
                            gate.notified().await;
                            let _ = tx.send(Ok(Bytes::from_static(b"chunk-2"))).await;
                        });
                        Ok(MockResponse::stream(200, rx))
                    }
                    (HttpMethod::Post, "/secret-error") => Ok(MockResponse::bytes(
                        502,
                        "RAW_UPSTREAM_INTERNAL_SECRET_BODY_DO_NOT_LEAK",
                    )),
                    _ => Ok(MockResponse::bytes(404, "not found")),
                }
            }
        });

        let get_url = HttpBaseUrl::parse("https://api.example.com/items").unwrap();
        let get_opts = RequestOptions::new()
            .with_bearer_token(SecretString::from_str_value("sk-demo"))
            .with_query_param("page", "2");
        let get_val: Value = transport.get(&get_url, &get_opts).await.unwrap();
        assert_eq!(get_val, json!({ "ok": true, "items": [1, 2] }));

        let post_url = HttpBaseUrl::parse("https://api.example.com/echo").unwrap();
        let post_val: Value = transport
            .post_json(&post_url, &json!({ "msg": "hi" }), &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(post_val, json!({ "echo": { "msg": "hi" } }));

        // Verify true incremental streaming: chunk-1 arrives BEFORE chunk-2 is even sent!
        let stream_url = HttpBaseUrl::parse("https://api.example.com/stream").unwrap();
        let mut stream = transport
            .post_json_stream(&stream_url, &json!({}), &RequestOptions::new())
            .await
            .unwrap();
        let first = stream.next_chunk().await.unwrap().expect("chunk 1");
        assert_eq!(&first[..], b"chunk-1:");
        chunk2_gate.notify_one();
        let second = stream.next_chunk().await.unwrap().expect("chunk 2");
        assert_eq!(&second[..], b"chunk-2");
        assert_eq!(stream.next_chunk().await.unwrap(), None);

        // Verify non-2xx error never leaks raw upstream body
        let err_url = HttpBaseUrl::parse("https://api.example.com/secret-error").unwrap();
        let err = transport
            .post_json::<Value, Value>(&err_url, &json!({}), &RequestOptions::new())
            .await
            .expect_err("must fail on 502");
        assert_eq!(err, TransportError::HttpStatus { status: 502 });
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains("RAW_UPSTREAM_INTERNAL_SECRET_BODY_DO_NOT_LEAK"));

        // Verify invalid JSON deserialization error never leaks raw upstream payload
        let bad_json_transport =
            JsonTransport::from_handler(TransportConfig::default(), |_| async {
                Ok(MockResponse::bytes(200, "NOT_JSON_RAW_SECRET_PAYLOAD_XYZ"))
            });
        let deser_err = bad_json_transport
            .get::<Value>(&err_url, &RequestOptions::new())
            .await
            .expect_err("must fail JSON decode");
        assert_eq!(deser_err, TransportError::ResponseDeserialization);
        assert!(
            !format!("{deser_err} | {deser_err:?}").contains("NOT_JSON_RAW_SECRET_PAYLOAD_XYZ")
        );
    }

    #[tokio::test]
    async fn reqwest_transport_disables_http_redirects() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_server = Arc::clone(&hits);

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            hits_server.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{addr}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let transport = JsonTransport::new(TransportConfig::default().with_no_proxy(true)).unwrap();
        let url = HttpBaseUrl::parse(&format!("http://{addr}/start")).unwrap();
        let err = transport
            .get_text(&url, &RequestOptions::new())
            .await
            .expect_err("302 must not be followed");
        assert_eq!(err, TransportError::HttpStatus { status: 302 });
        server.await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_token_preempts_before_dispatch_and_during_first_byte_wait() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_handler = Arc::clone(&calls);
        let transport = JsonTransport::from_handler(TransportConfig::default(), move |_req| {
            let c = Arc::clone(&calls_handler);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<Result<MockResponse, TransportError>>().await
            }
        });
        let url = HttpBaseUrl::parse("https://api.example.com/slow").unwrap();

        // Pre-cancelled token never invokes handler
        let pre = CancellationToken::new();
        pre.cancel();
        assert_eq!(
            transport
                .get_text(&url, &RequestOptions::new().with_cancel_token(pre))
                .await,
            Err(TransportError::Cancelled)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Cancelled during first-byte wait preempts immediately
        let mid = CancellationToken::new();
        let canceller = mid.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            canceller.cancel();
        });
        assert_eq!(
            transport
                .get_text(&url, &RequestOptions::new().with_cancel_token(mid))
                .await,
            Err(TransportError::Cancelled)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn deterministic_first_byte_chunk_idle_and_total_wall_timeouts() {
        let cfg = TransportConfig::default()
            .with_first_byte_timeout(Duration::from_secs(2))
            .with_chunk_idle_timeout(Duration::from_secs(3))
            .with_total_wall_timeout(Duration::from_secs(5));

        let transport = JsonTransport::from_handler(cfg, |req| async move {
            match req.url.path() {
                "/slow-first-byte" => {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok(MockResponse::bytes(200, "late"))
                }
                "/slow-idle" => {
                    let (tx, rx) = mpsc::channel(4);
                    tokio::spawn(async move {
                        let _ = tx.send(Ok(Bytes::from_static(b"ok"))).await;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        let _ = tx.send(Ok(Bytes::from_static(b"late"))).await;
                    });
                    Ok(MockResponse::stream(200, rx))
                }
                "/trickle-wall" => {
                    let (tx, rx) = mpsc::channel(4);
                    tokio::spawn(async move {
                        for _ in 0..10 {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            if tx.send(Ok(Bytes::from_static(b"x"))).await.is_err() {
                                break;
                            }
                        }
                    });
                    Ok(MockResponse::stream(200, rx))
                }
                _ => Ok(MockResponse::bytes(404, "")),
            }
        });

        // 1. First-byte timeout
        let fb_url = HttpBaseUrl::parse("https://api.example.com/slow-first-byte").unwrap();
        let fb_err = transport
            .get_text(&fb_url, &RequestOptions::new())
            .await
            .expect_err("first byte timeout");
        assert_eq!(
            fb_err,
            TransportError::FirstByteTimeout {
                timeout: Duration::from_secs(2)
            }
        );

        // 2. Chunk-idle timeout after chunk 1 arrives
        let idle_url = HttpBaseUrl::parse("https://api.example.com/slow-idle").unwrap();
        let mut idle_stream = transport
            .post_json_stream(&idle_url, &json!({}), &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(
            idle_stream.next_chunk().await.unwrap().as_deref(),
            Some(&b"ok"[..])
        );
        let idle_err = idle_stream
            .next_chunk()
            .await
            .expect_err("chunk idle timeout");
        assert_eq!(
            idle_err,
            TransportError::ChunkIdleTimeout {
                timeout: Duration::from_secs(3)
            }
        );

        // 3. Total wall timeout despite chunks trickling faster than chunk_idle_timeout
        let wall_url = HttpBaseUrl::parse("https://api.example.com/trickle-wall").unwrap();
        let wall_err = transport
            .post_json_text(&wall_url, &json!({}), &RequestOptions::new())
            .await
            .expect_err("total wall timeout");
        assert_eq!(
            wall_err,
            TransportError::TotalWallTimeout {
                timeout: Duration::from_secs(5)
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn enforces_max_response_bytes_and_cancel_token_preemption() {
        let transport = JsonTransport::from_handler(
            TransportConfig::default().with_max_response_bytes(8),
            |req| async move {
                match req.url.path() {
                    "/too-big" => {
                        let (tx, rx) = mpsc::channel(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"12345"))).await;
                            let _ = tx.send(Ok(Bytes::from_static(b"6789"))).await;
                        });
                        Ok(MockResponse::stream(200, rx))
                    }
                    "/hang" => {
                        let (tx, rx) = mpsc::channel(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"hi"))).await;
                            std::future::pending::<()>().await;
                        });
                        Ok(MockResponse::stream(200, rx))
                    }
                    _ => Ok(MockResponse::bytes(404, "")),
                }
            },
        );

        let big_url = HttpBaseUrl::parse("https://api.example.com/too-big").unwrap();
        let mut big_stream = transport
            .post_json_stream(&big_url, &json!({}), &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(
            big_stream.next_chunk().await.unwrap().as_deref(),
            Some(&b"12345"[..])
        );
        assert_eq!(
            big_stream.next_chunk().await,
            Err(TransportError::ResponseTooLarge { max_bytes: 8 })
        );

        // CancellationToken preempts in-flight streaming wait immediately
        let token = CancellationToken::new();
        let canceller = token.clone();
        let hang_url = HttpBaseUrl::parse("https://api.example.com/hang").unwrap();
        let mut hang_stream = transport
            .post_json_stream(
                &hang_url,
                &json!({}),
                &RequestOptions::new().with_cancel_token(token),
            )
            .await
            .unwrap();
        assert_eq!(
            hang_stream.next_chunk().await.unwrap().as_deref(),
            Some(&b"hi"[..])
        );
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            canceller.cancel();
        });
        assert_eq!(
            hang_stream.next_chunk().await,
            Err(TransportError::Cancelled)
        );
    }

    #[cfg(feature = "router")]
    #[tokio::test(start_paused = true)]
    async fn router_transport_supports_get_post_incremental_sse_and_cancel_without_tcp() {
        use axum::Json;
        use axum::body::Body;
        use axum::http::StatusCode;
        use axum::routing::{get, post};

        let chunk2_gate = Arc::new(Notify::new());
        let gate_for_route = Arc::clone(&chunk2_gate);

        let app =
            axum::Router::new()
                .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
                .route(
                    "/echo",
                    post(|Json(payload): Json<Value>| async move {
                        Json(json!({ "received": payload }))
                    }),
                )
                .route(
                    "/sse",
                    post(move || {
                        let gate = Arc::clone(&gate_for_route);
                        async move {
                            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                            tokio::spawn(async move {
                                let _ = tx
                                    .send(Ok(Bytes::from_static(b"data: {\"n\":1}\n\n")))
                                    .await;
                                gate.notified().await;
                                let _ = tx.send(Ok(Bytes::from_static(b"data: [DONE]\n\n"))).await;
                            });
                            let stream = ReceiverStream(rx);
                            (
                                StatusCode::OK,
                                [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                                Body::from_stream(stream),
                            )
                        }
                    }),
                );

        let transport = JsonTransport::from_router(TransportConfig::default(), app);

        let health_url = HttpBaseUrl::parse("https://internal.local/health").unwrap();
        let health: Value = transport
            .get(&health_url, &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(health, json!({ "status": "ok" }));

        let echo_url = HttpBaseUrl::parse("https://internal.local/echo").unwrap();
        let echoed: Value = transport
            .post_json(&echo_url, &json!({ "k": 42 }), &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(echoed, json!({ "received": { "k": 42 } }));

        // Truly incremental Axum Body::from_stream without TCP port binding!
        let sse_url = HttpBaseUrl::parse("https://internal.local/sse").unwrap();
        let mut sse = transport
            .post_json_stream(&sse_url, &json!({}), &RequestOptions::new())
            .await
            .unwrap();
        let c1 = sse.next_chunk().await.unwrap().expect("sse chunk 1");
        assert_eq!(&c1[..], b"data: {\"n\":1}\n\n");
        chunk2_gate.notify_one();
        let c2 = sse.next_chunk().await.unwrap().expect("sse chunk 2");
        assert_eq!(&c2[..], b"data: [DONE]\n\n");
        assert_eq!(sse.next_chunk().await.unwrap(), None);

        // Router chunk_idle_timeout, max_response_bytes, and CancellationToken preemption
        let stalled_app = axum::Router::new()
            .route(
                "/stall",
                post(|| async {
                    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                    tokio::spawn(async move {
                        let _ = tx.send(Ok(Bytes::from_static(b"1234"))).await;
                        std::future::pending::<()>().await;
                    });
                    Body::from_stream(ReceiverStream(rx))
                }),
            )
            .route(
                "/oversized",
                post(|| async {
                    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                    tokio::spawn(async move {
                        let _ = tx.send(Ok(Bytes::from_static(b"123456"))).await;
                        let _ = tx.send(Ok(Bytes::from_static(b"7890"))).await;
                    });
                    Body::from_stream(ReceiverStream(rx))
                }),
            );

        let router_t = JsonTransport::from_router(
            TransportConfig::default()
                .with_chunk_idle_timeout(Duration::from_secs(2))
                .with_max_response_bytes(8),
            stalled_app,
        );

        let stall_url = HttpBaseUrl::parse("https://internal.local/stall").unwrap();
        let mut s_idle = router_t
            .post_json_stream(&stall_url, &json!({}), &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(
            s_idle.next_chunk().await.unwrap().as_deref(),
            Some(&b"1234"[..])
        );
        assert_eq!(
            s_idle.next_chunk().await,
            Err(TransportError::ChunkIdleTimeout {
                timeout: Duration::from_secs(2)
            })
        );

        let token = CancellationToken::new();
        let cancel_trigger = token.clone();
        let mut s_cancel = router_t
            .post_json_stream(
                &stall_url,
                &json!({}),
                &RequestOptions::new().with_cancel_token(token),
            )
            .await
            .unwrap();
        assert_eq!(
            s_cancel.next_chunk().await.unwrap().as_deref(),
            Some(&b"1234"[..])
        );
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel_trigger.cancel();
        });
        assert_eq!(s_cancel.next_chunk().await, Err(TransportError::Cancelled));

        let big_url = HttpBaseUrl::parse("https://internal.local/oversized").unwrap();
        assert_eq!(
            router_t
                .post_json_text(&big_url, &json!({}), &RequestOptions::new())
                .await,
            Err(TransportError::ResponseTooLarge { max_bytes: 8 })
        );
    }

    #[tokio::test]
    async fn transport_supports_put_patch_delete_and_clamps_extreme_timeouts() {
        let transport = JsonTransport::from_handler(
            TransportConfig::default()
                .with_first_byte_timeout(Duration::MAX)
                .with_chunk_idle_timeout(Duration::MAX)
                .with_total_wall_timeout(Duration::MAX),
            |req| async move {
                match (req.method, req.url.path()) {
                    (HttpMethod::Put, "/item/1") => {
                        MockResponse::json(200, &json!({ "verb": "PUT" }))
                    }
                    (HttpMethod::Patch, "/item/1") => {
                        MockResponse::json(200, &json!({ "verb": "PATCH" }))
                    }
                    (HttpMethod::Delete, "/item/1") => {
                        MockResponse::json(200, &json!({ "verb": "DELETE" }))
                    }
                    _ => Ok(MockResponse::bytes(404, "not found")),
                }
            },
        );

        let url = HttpBaseUrl::parse("https://svc.internal/item/1").unwrap();
        let put_v: Value = transport
            .put_json(&url, &json!({"a": 1}), &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(put_v["verb"], "PUT");

        let patch_v: Value = transport
            .patch_json(&url, &json!({"a": 2}), &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(patch_v["verb"], "PATCH");

        let del_v: Value = transport
            .delete_json(&url, &RequestOptions::new())
            .await
            .unwrap();
        assert_eq!(del_v["verb"], "DELETE");

        let del_text = transport
            .delete(&url, &RequestOptions::new())
            .await
            .unwrap();
        assert!(del_text.contains("DELETE"));
    }

    #[cfg(feature = "router")]
    struct ReceiverStream<T>(mpsc::Receiver<T>);

    #[cfg(feature = "router")]
    impl<T> futures_core::Stream for ReceiverStream<T> {
        type Item = T;
        fn poll_next(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }
}
