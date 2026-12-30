//! Bounded HTTP/JSON client dispatch (`reqwest` with DNS-rebinding/redirect hardening and
//! transport-agnostic [`OutboundExchange`] adapters).

use std::fmt;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use http::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_core::runtime::cancel::CancellationToken;

use crate::url::HttpBaseUrl;

use super::client::{
    HardenedClientConfig, SystemDnsResolver, build_hardened_reqwest_client_with_resolver,
    classify_reqwest_error,
};
use super::config::{
    HttpClientConfig, RequestOptions, TransportError, has_header, is_sensitive_header_name,
};
use super::stream::{
    OutboundExchange, RawChunkSource, RawResponseHead, StreamResponse, wait_for_cancel,
};

/// Bounded raw HTTP response returned by [`HttpClient::send_raw`].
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
    Reqwest {
        client: reqwest::Client,
        /// Preserved DNS resolver (either [`SystemDnsResolver`] or a custom resolver) so the
        /// lazily constructed `same_origin_client` enforces the exact same DNS policy/resolver.
        inner_resolver: Arc<dyn reqwest::dns::Resolve>,
        /// Lazily initialized same-origin-only redirect client used only when `max_redirects > 0`
        /// AND a request carries custom non-standard credential headers (e.g. `x-api-key`) that
        /// `reqwest` does not automatically strip on cross-origin redirects.
        same_origin_client: Arc<OnceLock<reqwest::Client>>,
    },
    Exchange(Arc<dyn OutboundExchange>),
}

/// Hardened bounded outbound HTTP/JSON client backed by local `rustls` (`ring` + `webpki-roots`),
/// post-DNS socket IP verification (DNS-rebinding defense), per-hop redirect validation, 3-tier
/// timeouts, and transport-agnostic [`OutboundExchange`] hooks.
#[derive(Clone)]
pub struct HttpClient {
    backend: TransportBackend,
    config: HttpClientConfig,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let backend_name = match &self.backend {
            TransportBackend::Reqwest { .. } => "reqwest",
            TransportBackend::Exchange(_) => "exchange",
        };
        f.debug_struct("HttpClient")
            .field("backend", &backend_name)
            .field("config", &self.config)
            .finish()
    }
}

fn hardened_config_from_http_config(
    config: &HttpClientConfig,
    same_origin_only: bool,
) -> HardenedClientConfig {
    let mut cfg = HardenedClientConfig::new();
    cfg.no_proxy = config.no_proxy;
    cfg.connect_timeout = Some(config.connect_timeout);
    cfg.max_redirects = config.max_redirects;
    cfg.same_origin_redirects_only = same_origin_only;
    cfg.outbound_policy.clone_from(&config.outbound_policy);
    cfg.root_ca_pems.clone_from(&config.root_ca_pems);
    cfg
}

impl HttpClient {
    /// Builds a hardened `reqwest` 0.13 [`HttpClient`] using an explicit local `rustls` `ring`
    /// `CryptoProvider`, Mozilla `webpki-roots` trust anchors (+ optional custom root CA PEMs),
    /// post-DNS IP verification against `outbound_policy`, and bounded redirect guards.
    pub fn new(config: HttpClientConfig) -> Result<Self, TransportError> {
        Self::with_dns_resolver_arc(config, Arc::new(SystemDnsResolver))
    }

    /// Builds a hardened [`HttpClient`] with [`HttpClientConfig::default`] (`no_proxy = true`,
    /// redirects disabled).
    pub fn with_defaults() -> Result<Self, TransportError> {
        Self::new(HttpClientConfig::default())
    }

    /// Builds an [`HttpClient`] backed by a custom [`OutboundExchange`] implementation
    /// (such as `svrkit_testing::http_client_from_router` for zero-port in-memory testing),
    /// validating `config` before constructing the client.
    pub fn try_from_exchange<E>(
        config: HttpClientConfig,
        exchange: E,
    ) -> Result<Self, TransportError>
    where
        E: OutboundExchange + 'static,
    {
        config.validate_strict()?;
        Ok(Self {
            backend: TransportBackend::Exchange(Arc::new(exchange)),
            config,
        })
    }

    /// Builds an [`HttpClient`] backed by a custom [`OutboundExchange`] implementation
    /// (such as `svrkit_testing::http_client_from_router` for zero-port in-memory testing).
    ///
    /// Invalid configuration values (zero timeouts or zero `max_response_bytes`) are still
    /// rejected fail-closed at request dispatch time; prefer [`Self::try_from_exchange`] when
    /// construction-time validation errors can be propagated.
    #[must_use]
    pub fn from_exchange<E>(config: HttpClientConfig, exchange: E) -> Self
    where
        E: OutboundExchange + 'static,
    {
        Self {
            backend: TransportBackend::Exchange(Arc::new(exchange)),
            config,
        }
    }

    fn with_dns_resolver_arc(
        config: HttpClientConfig,
        inner_resolver: Arc<dyn reqwest::dns::Resolve>,
    ) -> Result<Self, TransportError> {
        config.validate_strict()?;
        let client_cfg = hardened_config_from_http_config(&config, false);
        let client =
            build_hardened_reqwest_client_with_resolver(&client_cfg, Arc::clone(&inner_resolver))?;
        Ok(Self {
            backend: TransportBackend::Reqwest {
                client,
                inner_resolver,
                same_origin_client: Arc::new(OnceLock::new()),
            },
            config,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_dns_resolver<R>(
        config: HttpClientConfig,
        inner_resolver: R,
    ) -> Result<Self, TransportError>
    where
        R: reqwest::dns::Resolve + 'static,
    {
        Self::with_dns_resolver_arc(config, Arc::new(inner_resolver))
    }

    /// Returns the client's default configuration.
    #[must_use]
    pub const fn config(&self) -> &HttpClientConfig {
        &self.config
    }

    /// Sends an HTTP `GET` request and deserializes a bounded JSON response body.
    pub async fn get<T: DeserializeOwned>(
        &self,
        url: &HttpBaseUrl,
        options: &RequestOptions,
    ) -> Result<T, TransportError> {
        let stream = self.dispatch(Method::GET, url, None, options, true).await?;
        stream.into_json().await
    }

    /// Sends an HTTP `GET` request and collects a bounded UTF-8 response body.
    pub async fn get_text(
        &self,
        url: &HttpBaseUrl,
        options: &RequestOptions,
    ) -> Result<String, TransportError> {
        let stream = self.dispatch(Method::GET, url, None, options, true).await?;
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
            .dispatch(Method::POST, url, Some(Bytes::from(payload)), options, true)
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
            .dispatch(Method::POST, url, Some(Bytes::from(payload)), options, true)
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
        self.dispatch(Method::POST, url, Some(Bytes::from(payload)), options, true)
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
            .dispatch(Method::PUT, url, Some(Bytes::from(payload)), options, true)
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
                Method::PATCH,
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
            .dispatch(Method::DELETE, url, None, options, true)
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
            .dispatch(Method::DELETE, url, None, options, true)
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
            Method::POST,
            url,
            Some(Bytes::from(payload)),
            options,
            false,
        )
        .await
    }

    /// Sends an arbitrary HTTP request with optional raw body bytes and returns a truly
    /// incremental bounded [`StreamResponse`] for any received HTTP status code (including
    /// non-2xx), allowing callers to inspect status and headers before streaming body chunks or
    /// reading a bounded error payload.
    pub async fn send_stream_raw(
        &self,
        method: Method,
        url: &HttpBaseUrl,
        body: Option<Bytes>,
        options: &RequestOptions,
    ) -> Result<StreamResponse, TransportError> {
        self.dispatch(method, url, body, options, false).await
    }

    /// Sends an arbitrary HTTP request with optional raw body bytes and collects a bounded
    /// [`RawHttpResponse`] (`{ status, headers, body }`) for any received HTTP status code.
    ///
    /// Transport, timeout, cancellation, and response-size errors remain sanitized via
    /// [`TransportError`].
    pub async fn send_raw(
        &self,
        method: Method,
        url: &HttpBaseUrl,
        body: Option<Bytes>,
        options: &RequestOptions,
    ) -> Result<RawHttpResponse, TransportError> {
        let stream = self.send_stream_raw(method, url, body, options).await?;
        let (status, headers, body) = stream.into_raw_parts().await?;
        Ok(RawHttpResponse {
            status,
            headers,
            body,
        })
    }

    async fn dispatch(
        &self,
        method: Method,
        url: &HttpBaseUrl,
        body: Option<Bytes>,
        options: &RequestOptions,
        fail_on_non_2xx: bool,
    ) -> Result<StreamResponse, TransportError> {
        self.config.validate_strict()?;
        let cancel = options.cancel.clone();
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(TransportError::Cancelled);
        }
        if let Some(policy) = self.config.outbound_policy.as_ref()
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
        let wall_deadline = svrkit_core::runtime::checked_deadline(started_at, total_wall_timeout);
        let first_byte_deadline =
            svrkit_core::runtime::checked_deadline(started_at, first_byte_timeout);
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

        // For non-2xx raw streams (`fail_on_non_2xx == false`), defer body size enforcement to
        // incremental `StreamResponse::next_chunk` reads so callers can inspect the HTTP status
        // code and headers first instead of losing 4xx/5xx status behind `ResponseTooLarge`.
        if (fail_on_non_2xx || is_success)
            && let Some(content_len) = raw_head.content_length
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
        method: Method,
        url: &HttpBaseUrl,
        body: Option<Bytes>,
        options: &RequestOptions,
    ) -> Result<RawResponseHead, TransportError> {
        let has_content_type =
            has_header(&options.headers, &options.secret_headers, "content-type");
        let has_accept = has_header(&options.headers, &options.secret_headers, "accept");

        let default_ct = (body.is_some() && !has_content_type).then_some((
            "content-type",
            "application/json",
            false,
        ));
        let default_accept = (!has_accept).then_some(("accept", "application/json", false));
        let all_headers = default_ct
            .into_iter()
            .chain(default_accept)
            .chain(
                options
                    .headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str(), is_sensitive_header_name(k))),
            )
            .chain(
                options
                    .secret_headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.expose_secret(), true)),
            );

        match &self.backend {
            TransportBackend::Reqwest {
                client,
                inner_resolver,
                same_origin_client,
            } => {
                let effective_client =
                    if self.config.max_redirects > 0 && options.has_custom_credential_headers() {
                        if let Some(existing) = same_origin_client.get() {
                            existing
                        } else {
                            let cfg = hardened_config_from_http_config(&self.config, true);
                            let built = build_hardened_reqwest_client_with_resolver(
                                &cfg,
                                Arc::clone(inner_resolver),
                            )?;
                            let _ = same_origin_client.set(built);
                            same_origin_client.get().unwrap_or(client)
                        }
                    } else {
                        client
                    };

                let target_url = url.with_query_pairs(&options.query);
                let mut req = effective_client.request(method, target_url);

                for (name, value, is_sensitive) in all_headers {
                    let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| TransportError::InvalidRequest {
                            reason: "invalid header name",
                        })?;
                    let mut header_value =
                        reqwest::header::HeaderValue::from_str(value).map_err(|_| {
                            TransportError::InvalidRequest {
                                reason: "invalid header value",
                            }
                        })?;
                    if is_sensitive {
                        header_value.set_sensitive(true);
                    }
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
            TransportBackend::Exchange(exchange) => {
                let path_and_query = url.canonical_path_and_query(&options.query);
                let uri: http::Uri =
                    path_and_query
                        .parse()
                        .map_err(|_| TransportError::InvalidRequest {
                            reason: "invalid exchange request URI",
                        })?;

                let mut builder = http::Request::builder().method(method).uri(uri);

                if !has_header(&options.headers, &options.secret_headers, "host") {
                    let host_header = match url.port() {
                        Some(port) => format!("{}:{port}", url.host()),
                        None => url.host().to_owned(),
                    };
                    builder = builder.header(http::header::HOST, host_header);
                }

                for (name, value, is_sensitive) in all_headers {
                    let header_name = http::header::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| TransportError::InvalidRequest {
                            reason: "invalid header name",
                        })?;
                    let mut header_value =
                        http::header::HeaderValue::from_str(value).map_err(|_| {
                            TransportError::InvalidRequest {
                                reason: "invalid header value",
                            }
                        })?;
                    if is_sensitive {
                        header_value.set_sensitive(true);
                    }
                    builder = builder.header(header_name, header_value);
                }

                let http_req = builder.body(body.unwrap_or_default()).map_err(|_| {
                    TransportError::InvalidRequest {
                        reason: "failed to construct exchange request",
                    }
                })?;

                let resp = exchange.exchange(http_req).await?;
                let status = resp.status.as_u16();
                let headers: Vec<(String, String)> = resp
                    .headers
                    .iter()
                    .filter_map(|(k, v)| {
                        v.to_str()
                            .ok()
                            .map(|val| (k.as_str().to_owned(), val.to_owned()))
                    })
                    .collect();
                let content_length = resp.content_length.or_else(|| {
                    resp.headers
                        .get(http::header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                });

                Ok(RawResponseHead {
                    status,
                    headers,
                    content_length,
                    source: RawChunkSource::Exchange(resp.body),
                })
            }
        }
    }
}
