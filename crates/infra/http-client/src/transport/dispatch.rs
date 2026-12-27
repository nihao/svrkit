//! Bounded HTTP/JSON transport dispatch (`reqwest` and optional in-memory `axum::Router`).

use std::fmt;

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_runtime::cancel::CancellationToken;

use crate::url::HttpBaseUrl;

use super::client::{HardenedClientConfig, build_hardened_reqwest_client, classify_reqwest_error};
use super::config::{HttpMethod, RequestOptions, TransportConfig, TransportError, has_header};
#[cfg(feature = "router")]
use super::config::{TransportFailureKind, parse_content_length_header};
use super::stream::{RawChunkSource, RawResponseHead, StreamResponse, wait_for_cancel};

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
        let has_content_type =
            has_header(&options.headers, &options.secret_headers, "content-type");
        let has_accept = has_header(&options.headers, &options.secret_headers, "accept");

        let default_ct =
            (body.is_some() && !has_content_type).then_some(("content-type", "application/json"));
        let default_accept = (!has_accept).then_some(("accept", "application/json"));
        let all_headers = default_ct
            .into_iter()
            .chain(default_accept)
            .chain(
                options
                    .headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            )
            .chain(
                options
                    .secret_headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.expose_secret())),
            );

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

                for (name, value) in all_headers {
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

                for (name, value) in all_headers {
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
