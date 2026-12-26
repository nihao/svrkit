//! Bounded async HTTP/JSON transport with explicit local `rustls` TLS (`ring` + `webpki-roots`),
//! truly incremental streaming, first-byte / chunk-idle / total-wall timeouts, `CancellationToken`
//! preemption, secret/URL/body redaction, and optional zero-port in-memory `axum::Router` dispatch.

pub mod client;
mod config;
mod stream;

use std::fmt;

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_runtime::cancel::CancellationToken;

use crate::url::HttpBaseUrl;

pub use client::{
    BoundedReadError, HardenedClientConfig, build_hardened_reqwest_client,
    classify_reqwest_failure_kind, read_bounded_response_bytes,
};
pub use config::{
    DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TOTAL_WALL_TIMEOUT, HttpMethod, RequestOptions, TransportConfig, TransportError,
    TransportFailureKind,
};
pub use stream::StreamResponse;

use client::classify_reqwest_error;
use config::has_header;
#[cfg(feature = "router")]
use config::parse_content_length_header;
use stream::{RawChunkSource, RawResponseHead, wait_for_cancel};

/// Bounded raw HTTP response returned by [`JsonTransport::send_raw`].
///
/// Covers all received HTTP status codes (including non-2xx) so signed gateway adapters can
/// inspect provider error codes and verify response signature headers over exact body bytes.
/// [`fmt::Debug`] is redacted and never prints raw header values or response body contents.
#[derive(Clone, PartialEq, Eq)]
pub struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Bytes,
}

impl fmt::Debug for RawHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawHttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl RawHttpResponse {
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self.status, 200..=299)
    }

    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[must_use]
    pub const fn body(&self) -> &Bytes {
        &self.body
    }

    #[must_use]
    pub fn into_body(self) -> Bytes {
        self.body
    }

    /// Deserializes the bounded raw body bytes as JSON.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, TransportError> {
        serde_json::from_slice(&self.body).map_err(|_| TransportError::ResponseDeserialization)
    }
}

#[derive(Clone)]
enum TransportBackend {
    Reqwest(reqwest::Client),
    #[cfg(feature = "router")]
    Router(axum::Router),
}

/// Bounded HTTP/JSON transport supporting real `reqwest` 0.13 (local `rustls` ring + `webpki-roots`)
/// and optional zero-port `axum::Router` dispatch (`from_router`, behind the `router` feature).
#[derive(Clone)]
pub struct JsonTransport {
    backend: TransportBackend,
    config: TransportConfig,
}

impl fmt::Debug for JsonTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let backend_name = match &self.backend {
            TransportBackend::Reqwest(_) => "reqwest",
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
        let client_cfg = HardenedClientConfig::new().with_no_proxy(config.no_proxy);
        let client = build_hardened_reqwest_client(&client_cfg)?;
        Ok(Self {
            backend: TransportBackend::Reqwest(client),
            config,
        })
    }

    /// Builds a real `reqwest` 0.13 transport with [`TransportConfig::default`].
    pub fn with_defaults() -> Result<Self, TransportError> {
        Self::new(TransportConfig::default())
    }

    /// Builds a zero-port in-memory transport dispatching directly into an [`axum::Router`].
    ///
    /// # Example
    ///
    /// ```
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// use axum::Json;
    /// use axum::routing::get;
    /// use serde_json::{Value, json};
    /// use svrkit_http_client::{HttpBaseUrl, JsonTransport, RequestOptions, TransportConfig};
    ///
    /// let app = axum::Router::new().route("/v1/health", get(|| async { Json(json!({ "ok": true })) }));
    /// let transport = JsonTransport::from_router(TransportConfig::default(), app);
    ///
    /// let url = HttpBaseUrl::parse("https://api.example.com/v1/health").unwrap();
    /// let body: Value = transport.get(&url, &RequestOptions::new()).await.unwrap();
    /// assert_eq!(body["ok"], true);
    /// # });
    /// ```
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

    /// Sends an arbitrary HTTP request with optional raw body bytes and collects a bounded
    /// [`RawHttpResponse`] (`{ status, headers, body }`) for any received HTTP status code.
    ///
    /// Transport, timeout, cancellation, and response-size errors remain sanitized via
    /// [`TransportError`].
    pub async fn send_raw(
        &self,
        method: HttpMethod,
        url: &HttpBaseUrl,
        body: Option<Bytes>,
        options: &RequestOptions,
    ) -> Result<RawHttpResponse, TransportError> {
        let stream = self.dispatch(method, url, body, options, false).await?;
        let (status, headers, body) = stream.into_raw_parts().await?;
        Ok(RawHttpResponse {
            status,
            headers,
            body,
        })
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
        if let Some(policy) = &self.config.outbound_policy
            && let Err(err) = policy.check_url(url.as_str())
        {
            return Err(TransportError::from_outbound_policy_error(&err));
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

        if let Some(content_len) = raw_head.content_length
            && content_len > u64::try_from(max_response_bytes).unwrap_or(u64::MAX)
        {
            return Err(TransportError::ResponseTooLarge {
                max_bytes: max_response_bytes,
            });
        }

        Ok(StreamResponse::new(
            raw_head.status,
            raw_head.headers,
            raw_head.source,
            started_at,
            chunk_idle_timeout,
            total_wall_timeout,
            max_response_bytes,
            cancel,
        ))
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
            #[cfg(feature = "router")]
            TransportBackend::Router(router) => {
                use tower::ServiceExt as _;

                let path_and_query = url.canonical_path_and_query(&options.query);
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
                        kind: TransportFailureKind::Router,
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

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::sync::Arc;

    use svrkit_core::SecretString;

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
    async fn reqwest_transport_disables_http_redirects() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_server = Arc::clone(&hits);

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            hits_server.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{addr}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let transport =
            JsonTransport::new(TransportConfig::default().with_no_proxy(true)).expect("transport");
        let url = HttpBaseUrl::parse(&format!("http://{addr}/start")).expect("url");
        let err = transport
            .get_text(&url, &RequestOptions::new())
            .await
            .expect_err("302 must not be followed");
        assert_eq!(err, TransportError::HttpStatus { status: 302 });
        server.await.expect("server");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "router")]
    mod router_tests {
        use std::collections::HashMap;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use axum::Json;
        use axum::body::Body;
        use axum::extract::Query;
        use axum::http::{HeaderMap, StatusCode, header};
        use axum::routing::{delete, get, patch, post, put};
        use serde_json::{Value, json};
        use svrkit_core::SecretString;
        use tokio::sync::{Notify, mpsc};

        use super::super::*;

        struct ReceiverStream<T>(mpsc::Receiver<T>);

        impl<T> futures_core::Stream for ReceiverStream<T> {
            type Item = T;
            fn poll_next(
                mut self: Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                self.0.poll_recv(cx)
            }
        }

        #[tokio::test]
        async fn router_transport_supports_get_post_json_incremental_streaming_and_redacts_errors()
        {
            let chunk2_gate = Arc::new(Notify::new());
            let gate_clone = Arc::clone(&chunk2_gate);

            let app = axum::Router::new()
                .route(
                    "/items",
                    get(
                        |headers: HeaderMap, Query(params): Query<HashMap<String, String>>| async move {
                            assert_eq!(
                                headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()),
                                Some("Bearer sk-demo")
                            );
                            assert_eq!(params.get("page").map(String::as_str), Some("2"));
                            Json(json!({ "ok": true, "items": [1, 2] }))
                        },
                    ),
                )
                .route(
                    "/echo",
                    post(|Json(parsed): Json<Value>| async move { Json(json!({ "echo": parsed })) }),
                )
                .route(
                    "/stream",
                    post(move || {
                        let gate = Arc::clone(&gate_clone);
                        async move {
                            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                            tokio::spawn(async move {
                                let _ = tx.send(Ok(Bytes::from_static(b"chunk-1:"))).await;
                                // Wait until caller has already observed chunk-1 before emitting chunk-2!
                                gate.notified().await;
                                let _ = tx.send(Ok(Bytes::from_static(b"chunk-2"))).await;
                            });
                            Body::from_stream(ReceiverStream(rx))
                        }
                    }),
                )
                .route(
                    "/secret-error",
                    post(|| async {
                        (
                            StatusCode::BAD_GATEWAY,
                            "RAW_UPSTREAM_INTERNAL_SECRET_BODY_DO_NOT_LEAK",
                        )
                    }),
                )
                .route(
                    "/bad-json",
                    get(|| async { "NOT_JSON_RAW_SECRET_PAYLOAD_XYZ" }),
                );

            let transport = JsonTransport::from_router(TransportConfig::default(), app);

            let get_url = HttpBaseUrl::parse("https://api.example.com/items").expect("url");
            let get_opts = RequestOptions::new()
                .with_bearer_token(SecretString::from_str_value("sk-demo"))
                .with_query_param("page", "2");
            let get_val: Value = transport.get(&get_url, &get_opts).await.expect("get");
            assert_eq!(get_val, json!({ "ok": true, "items": [1, 2] }));

            let post_url = HttpBaseUrl::parse("https://api.example.com/echo").expect("url");
            let post_val: Value = transport
                .post_json(&post_url, &json!({ "msg": "hi" }), &RequestOptions::new())
                .await
                .expect("post");
            assert_eq!(post_val, json!({ "echo": { "msg": "hi" } }));

            // Verify true incremental streaming: chunk-1 arrives BEFORE chunk-2 is even sent!
            let stream_url = HttpBaseUrl::parse("https://api.example.com/stream").expect("url");
            let mut stream = transport
                .post_json_stream(&stream_url, &json!({}), &RequestOptions::new())
                .await
                .expect("stream");
            let first = stream.next_chunk().await.expect("chunk").expect("chunk 1");
            assert_eq!(&first[..], b"chunk-1:");
            chunk2_gate.notify_one();
            let second = stream.next_chunk().await.expect("chunk").expect("chunk 2");
            assert_eq!(&second[..], b"chunk-2");
            assert_eq!(stream.next_chunk().await.expect("eof"), None);

            // Verify non-2xx error never leaks raw upstream body
            let err_url = HttpBaseUrl::parse("https://api.example.com/secret-error").expect("url");
            let err = transport
                .post_json::<Value, Value>(&err_url, &json!({}), &RequestOptions::new())
                .await
                .expect_err("must fail on 502");
            assert_eq!(err, TransportError::HttpStatus { status: 502 });
            let rendered = format!("{err} | {err:?}");
            assert!(!rendered.contains("RAW_UPSTREAM_INTERNAL_SECRET_BODY_DO_NOT_LEAK"));

            // Verify invalid JSON deserialization error never leaks raw upstream payload
            let bad_json_url = HttpBaseUrl::parse("https://api.example.com/bad-json").expect("url");
            let deser_err = transport
                .get::<Value>(&bad_json_url, &RequestOptions::new())
                .await
                .expect_err("must fail JSON decode");
            assert_eq!(deser_err, TransportError::ResponseDeserialization);
            assert!(
                !format!("{deser_err} | {deser_err:?}").contains("NOT_JSON_RAW_SECRET_PAYLOAD_XYZ")
            );
        }

        #[tokio::test(start_paused = true)]
        async fn cancel_token_preempts_before_dispatch_and_during_first_byte_wait() {
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_handler = Arc::clone(&calls);
            let app = axum::Router::new().route(
                "/slow",
                get(move || {
                    let c = Arc::clone(&calls_handler);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        std::future::pending::<StatusCode>().await
                    }
                }),
            );
            let transport = JsonTransport::from_router(TransportConfig::default(), app);
            let url = HttpBaseUrl::parse("https://api.example.com/slow").expect("url");

            // Pre-cancelled token never invokes router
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

            let app = axum::Router::new()
                .route(
                    "/slow-first-byte",
                    get(|| async {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        "late"
                    }),
                )
                .route(
                    "/slow-idle",
                    post(|| async {
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"ok"))).await;
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            let _ = tx.send(Ok(Bytes::from_static(b"late"))).await;
                        });
                        Body::from_stream(ReceiverStream(rx))
                    }),
                )
                .route(
                    "/trickle-wall",
                    post(|| async {
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            for _ in 0..10 {
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                if tx.send(Ok(Bytes::from_static(b"x"))).await.is_err() {
                                    break;
                                }
                            }
                        });
                        Body::from_stream(ReceiverStream(rx))
                    }),
                );

            let transport = JsonTransport::from_router(cfg, app);

            // 1. First-byte timeout
            let fb_url =
                HttpBaseUrl::parse("https://api.example.com/slow-first-byte").expect("url");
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
            let idle_url = HttpBaseUrl::parse("https://api.example.com/slow-idle").expect("url");
            let mut idle_stream = transport
                .post_json_stream(&idle_url, &json!({}), &RequestOptions::new())
                .await
                .expect("stream");
            assert_eq!(
                idle_stream.next_chunk().await.expect("chunk").as_deref(),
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
            let wall_url = HttpBaseUrl::parse("https://api.example.com/trickle-wall").expect("url");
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
            let app = axum::Router::new()
                .route(
                    "/too-big",
                    post(|| async {
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"12345"))).await;
                            let _ = tx.send(Ok(Bytes::from_static(b"6789"))).await;
                        });
                        Body::from_stream(ReceiverStream(rx))
                    }),
                )
                .route(
                    "/hang",
                    post(|| async {
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"hi"))).await;
                            std::future::pending::<()>().await;
                        });
                        Body::from_stream(ReceiverStream(rx))
                    }),
                );

            let transport = JsonTransport::from_router(
                TransportConfig::default().with_max_response_bytes(8),
                app,
            );

            let big_url = HttpBaseUrl::parse("https://api.example.com/too-big").expect("url");
            let mut big_stream = transport
                .post_json_stream(&big_url, &json!({}), &RequestOptions::new())
                .await
                .expect("stream");
            assert_eq!(
                big_stream.next_chunk().await.expect("chunk").as_deref(),
                Some(&b"12345"[..])
            );
            assert_eq!(
                big_stream.next_chunk().await,
                Err(TransportError::ResponseTooLarge { max_bytes: 8 })
            );

            // CancellationToken preempts in-flight streaming wait immediately
            let token = CancellationToken::new();
            let canceller = token.clone();
            let hang_url = HttpBaseUrl::parse("https://api.example.com/hang").expect("url");
            let mut hang_stream = transport
                .post_json_stream(
                    &hang_url,
                    &json!({}),
                    &RequestOptions::new().with_cancel_token(token),
                )
                .await
                .expect("stream");
            assert_eq!(
                hang_stream.next_chunk().await.expect("chunk").as_deref(),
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

        #[tokio::test(start_paused = true)]
        async fn router_transport_supports_get_post_incremental_sse_and_cancel_without_tcp() {
            let chunk2_gate = Arc::new(Notify::new());
            let gate_for_route = Arc::clone(&chunk2_gate);

            let app = axum::Router::new()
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
                                [(header::CONTENT_TYPE, "text/event-stream")],
                                Body::from_stream(stream),
                            )
                        }
                    }),
                );

            let transport = JsonTransport::from_router(TransportConfig::default(), app);

            let health_url = HttpBaseUrl::parse("https://internal.local/health").expect("url");
            let health: Value = transport
                .get(&health_url, &RequestOptions::new())
                .await
                .expect("get");
            assert_eq!(health, json!({ "status": "ok" }));

            let echo_url = HttpBaseUrl::parse("https://internal.local/echo").expect("url");
            let echoed: Value = transport
                .post_json(&echo_url, &json!({ "k": 42 }), &RequestOptions::new())
                .await
                .expect("post");
            assert_eq!(echoed, json!({ "received": { "k": 42 } }));

            // Truly incremental Axum Body::from_stream without TCP port binding!
            let sse_url = HttpBaseUrl::parse("https://internal.local/sse").expect("url");
            let mut sse = transport
                .post_json_stream(&sse_url, &json!({}), &RequestOptions::new())
                .await
                .expect("stream");
            let c1 = sse.next_chunk().await.expect("chunk").expect("sse chunk 1");
            assert_eq!(&c1[..], b"data: {\"n\":1}\n\n");
            chunk2_gate.notify_one();
            let c2 = sse.next_chunk().await.expect("chunk").expect("sse chunk 2");
            assert_eq!(&c2[..], b"data: [DONE]\n\n");
            assert_eq!(sse.next_chunk().await.expect("eof"), None);
        }

        #[tokio::test]
        async fn transport_supports_put_patch_delete_and_clamps_extreme_timeouts() {
            let app = axum::Router::new()
                .route("/item/1", put(|| async { Json(json!({ "verb": "PUT" })) }))
                .route(
                    "/item/1",
                    patch(|| async { Json(json!({ "verb": "PATCH" })) }),
                )
                .route(
                    "/item/1",
                    delete(|| async { Json(json!({ "verb": "DELETE" })) }),
                );

            let transport = JsonTransport::from_router(
                TransportConfig::default()
                    .with_first_byte_timeout(Duration::MAX)
                    .with_chunk_idle_timeout(Duration::MAX)
                    .with_total_wall_timeout(Duration::MAX),
                app,
            );

            let url = HttpBaseUrl::parse("https://svc.internal/item/1").expect("url");
            let put_v: Value = transport
                .put_json(&url, &json!({"a": 1}), &RequestOptions::new())
                .await
                .expect("put");
            assert_eq!(put_v["verb"], "PUT");

            let patch_v: Value = transport
                .patch_json(&url, &json!({"a": 2}), &RequestOptions::new())
                .await
                .expect("patch");
            assert_eq!(patch_v["verb"], "PATCH");

            let del_v: Value = transport
                .delete_json(&url, &RequestOptions::new())
                .await
                .expect("delete_json");
            assert_eq!(del_v["verb"], "DELETE");

            let del_text = transport
                .delete(&url, &RequestOptions::new())
                .await
                .expect("delete");
            assert!(del_text.contains("DELETE"));
        }

        #[tokio::test]
        async fn send_raw_returns_headers_and_bounded_bytes_for_2xx_and_4xx_with_redacted_debug() {
            let app = axum::Router::new()
                .route(
                    "/v3/orders",
                    get(|uri: axum::http::Uri| async move {
                        (
                            StatusCode::OK,
                            [("x-provider-sig", "sig-secret-abc")],
                            Json(json!({ "target": uri.path_and_query().map_or("", |p| p.as_str()) })),
                        )
                    }),
                )
                .route(
                    "/v3/charge",
                    post(|| async {
                        (
                            StatusCode::CONFLICT,
                            [("x-provider-sig", "sig-err-xyz")],
                            Json(json!({ "code": "ORDERPAID", "secret_hint": "do-not-log" })),
                        )
                    }),
                )
                .route(
                    "/v3/oversized-err",
                    get(|| async { (StatusCode::BAD_GATEWAY, "0123456789abcdef") }),
                );

            let transport = JsonTransport::from_router(
                TransportConfig::default().with_max_response_bytes(1024),
                app,
            );

            let base = HttpBaseUrl::parse("https://api.gateway.example/v3/orders").expect("url");
            let opts = RequestOptions::new().with_query_param("mchid", "1900000109");
            let expected_target = base.canonical_path_and_query(&opts.query);
            let ok_resp = transport
                .send_raw(HttpMethod::Get, &base, None, &opts)
                .await
                .expect("send_raw 200");
            assert_eq!(ok_resp.status(), 200);
            assert!(ok_resp.is_success());
            assert_eq!(ok_resp.header("X-Provider-Sig"), Some("sig-secret-abc"));
            let ok_json: Value = ok_resp.json().expect("json");
            assert_eq!(ok_json["target"], expected_target);

            let charge_url =
                HttpBaseUrl::parse("https://api.gateway.example/v3/charge").expect("url");
            let err_resp = transport
                .send_raw(
                    HttpMethod::Post,
                    &charge_url,
                    Some(Bytes::from_static(br#"{"out_trade_no":"ord-1"}"#)),
                    &RequestOptions::new(),
                )
                .await
                .expect("send_raw 409");
            assert_eq!(err_resp.status(), 409);
            assert!(!err_resp.is_success());
            assert_eq!(err_resp.header("x-provider-sig"), Some("sig-err-xyz"));
            let err_json: Value = err_resp.json().expect("err json");
            assert_eq!(err_json["code"], "ORDERPAID");
            let dbg = format!("{err_resp:?}");
            assert!(!dbg.contains("do-not-log"));
            assert!(!dbg.contains("sig-err-xyz"));

            let oversized_url =
                HttpBaseUrl::parse("https://api.gateway.example/v3/oversized-err").expect("url");
            let too_big = transport
                .send_raw(
                    HttpMethod::Get,
                    &oversized_url,
                    None,
                    &RequestOptions::new().with_max_response_bytes(8),
                )
                .await;
            assert_eq!(
                too_big,
                Err(TransportError::ResponseTooLarge { max_bytes: 8 })
            );
        }

        #[tokio::test]
        async fn outbound_url_policy_blocks_before_dispatch_without_io() {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicUsize, Ordering};
            use svrkit_core::{ApplicationError, ErrorKind};
            use svrkit_http::OutboundUrlPolicy;

            let hits = Arc::new(AtomicUsize::new(0));
            let hits_ref = Arc::clone(&hits);
            let app = axum::Router::new().route(
                "/v1/ping",
                get(move || {
                    let hits_ref = Arc::clone(&hits_ref);
                    async move {
                        hits_ref.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "ok": true }))
                    }
                }),
            );
            let policy = OutboundUrlPolicy::new().allow_host("api.allowed.example");
            let transport = JsonTransport::from_router(
                TransportConfig::default().with_outbound_policy(policy),
                app,
            );

            let blocked_url =
                HttpBaseUrl::parse("https://evil.blocked.example/v1/ping").expect("url");
            let err = transport
                .get::<Value>(&blocked_url, &RequestOptions::new())
                .await
                .expect_err("policy must reject disallowed host");
            assert!(matches!(err, TransportError::OutboundPolicyDenied { .. }));
            assert!(!err.to_string().contains("evil.blocked.example"));
            assert_eq!(hits.load(Ordering::SeqCst), 0);

            let app_err: ApplicationError = err.into();
            assert_eq!(app_err.kind(), ErrorKind::Internal);
            assert!(app_err.is_internal());

            let allowed_url =
                HttpBaseUrl::parse("https://api.allowed.example/v1/ping").expect("url");
            let body: Value = transport
                .get(&allowed_url, &RequestOptions::new())
                .await
                .expect("allowed host succeeds");
            assert_eq!(body["ok"], true);
            assert_eq!(hits.load(Ordering::SeqCst), 1);
        }
    }
}
