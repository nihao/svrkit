//! S3-compatible HTTP/HTTPS [`ObjectStorage`] backend using explicit local `rustls` (`ring` +
//! `webpki-roots`), SigV4 header signing ([`sign_headers_unix`]), redirect-disabled bounded HTTP,
//! strict `Range`/`Content-Range` validation, SHA-256 verification, and concurrency bulkheads.
//!
//! # Security & Trust Boundary
//!
//! - **Local TLS provider**: Constructs its own `rustls::ClientConfig` with `ring` +
//!   `webpki-roots`; never installs or depends on a process-global `CryptoProvider`.
//! - **No HTTP redirects**: Configured with `reqwest::redirect::Policy::none()` so signed
//!   `Authorization` headers are never forwarded to redirected hosts and `3xx` responses fail closed.
//! - **Bounded payloads & responses**: Enforces `max_object_bytes`, `max_range_bytes`, connect
//!   timeout, request timeout, and bounded error-body inspection.
//! - **Credential redaction**: `Debug` and error messages redact `access_key_id`,
//!   `secret_access_key`, `session_token`, SigV4 signatures, and sensitive URLs.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use svrkit_runtime::clock::EpochClock;
use tokio::sync::Semaphore;

use crate::pure::{
    ByteRange, ContentRange, ObjectKey, PresignError, PresignRequestUnixParams, PresignedUrl,
    S3AddressingStyle, Sha256Digest, SigV4Method, SigV4Payload, SigV4Target, SignHeadersUnixParams,
    parse_content_range, presign_url_unix, redact_endpoint_for_debug, sign_headers_unix,
};
use crate::storage::{
    BoxStorageFuture, DEFAULT_MAX_OBJECT_BYTES, DEFAULT_MAX_RANGE_BYTES, ObjectData, ObjectMeta,
    ObjectStorage, PutOptions, RangeRead, StorageConcurrency, StorageError,
    compute_sha256_offloaded,
};

/// Default TCP/TLS connect timeout for S3 requests (`5s`).
pub const DEFAULT_S3_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default end-to-end request timeout for S3 requests (`30s`).
pub const DEFAULT_S3_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_ERROR_BODY_BYTES: usize = 4096;
const MAX_S3_ERROR_CODE_LEN: usize = 64;

/// Configuration for [`S3Storage`].
///
/// [`fmt::Debug`] redacts `access_key_id`, `secret_access_key`, and `session_token`.
#[derive(Clone)]
pub struct S3StorageConfig {
    pub endpoint_base_url: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub addressing_style: S3AddressingStyle,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_object_bytes: usize,
    pub max_range_bytes: usize,
    pub concurrency: StorageConcurrency,
    pub no_proxy: bool,
    pub clock: EpochClock,
}

impl fmt::Debug for S3StorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_endpoint = redact_endpoint_for_debug(&self.endpoint_base_url);
        f.debug_struct("S3StorageConfig")
            .field("endpoint_base_url", &safe_endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("addressing_style", &self.addressing_style)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_object_bytes", &self.max_object_bytes)
            .field("max_range_bytes", &self.max_range_bytes)
            .field("concurrency", &self.concurrency)
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

impl S3StorageConfig {
    /// Creates an [`S3StorageConfig`] with hardened defaults.
    #[must_use]
    pub fn new(
        endpoint_base_url: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            endpoint_base_url: endpoint_base_url.into(),
            bucket: bucket.into(),
            region: region.into(),
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            connect_timeout: DEFAULT_S3_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_S3_REQUEST_TIMEOUT,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_range_bytes: DEFAULT_MAX_RANGE_BYTES,
            concurrency: StorageConcurrency::default(),
            no_proxy: false,
            clock: EpochClock::system(),
        }
    }

    /// Sets an optional temporary session token (`X-Amz-Security-Token`).
    #[must_use]
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    /// Sets the bucket addressing style (`Auto`, `PathStyle`, or `VirtualHosted`).
    #[must_use]
    pub const fn with_addressing_style(mut self, style: S3AddressingStyle) -> Self {
        self.addressing_style = style;
        self
    }

    /// Overrides connect and request timeouts.
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    /// Overrides maximum full-object size for `put` and `get`.
    #[must_use]
    pub const fn with_max_object_bytes(mut self, max_bytes: usize) -> Self {
        self.max_object_bytes = max_bytes;
        self
    }

    /// Overrides maximum byte span for `get_range`.
    #[must_use]
    pub const fn with_max_range_bytes(mut self, max_bytes: usize) -> Self {
        self.max_range_bytes = max_bytes;
        self
    }

    /// Overrides read/write concurrency semaphore limits.
    #[must_use]
    pub fn with_concurrency(mut self, concurrency: StorageConcurrency) -> Self {
        self.concurrency = concurrency.clamped();
        self
    }

    /// Disables environment HTTP proxy discovery on the underlying `reqwest::Client`.
    #[must_use]
    pub const fn with_no_proxy(mut self, no_proxy: bool) -> Self {
        self.no_proxy = no_proxy;
        self
    }

    /// Overrides the [`EpochClock`] used for SigV4 request timestamps.
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }
}

/// Internal zeroizing credential string kept inside [`S3Storage`] so credentials are overwritten
/// on drop without altering the public [`S3StorageConfig`] struct layout.
struct ZeroizedCredential(Vec<u8>);

impl ZeroizedCredential {
    fn from_string(value: String) -> Self {
        Self(value.into_bytes())
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl Drop for ZeroizedCredential {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

struct S3StorageInnerConfig {
    endpoint_base_url: String,
    bucket: String,
    region: String,
    access_key_id: ZeroizedCredential,
    secret_access_key: ZeroizedCredential,
    session_token: Option<ZeroizedCredential>,
    addressing_style: S3AddressingStyle,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_object_bytes: usize,
    max_range_bytes: usize,
    concurrency: StorageConcurrency,
    no_proxy: bool,
    clock: EpochClock,
}

impl fmt::Debug for S3StorageInnerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_endpoint = redact_endpoint_for_debug(&self.endpoint_base_url);
        f.debug_struct("S3StorageConfig")
            .field("endpoint_base_url", &safe_endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("addressing_style", &self.addressing_style)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_object_bytes", &self.max_object_bytes)
            .field("max_range_bytes", &self.max_range_bytes)
            .field("concurrency", &self.concurrency)
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

/// Async S3-compatible [`ObjectStorage`] backend.
#[derive(Clone)]
pub struct S3Storage {
    client: reqwest::Client,
    config: Arc<S3StorageInnerConfig>,
    read_semaphore: Arc<Semaphore>,
    write_semaphore: Arc<Semaphore>,
}

impl fmt::Debug for S3Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Storage")
            .field("config", &self.config)
            .field("available_read_permits", &self.available_read_permits())
            .field("available_write_permits", &self.available_write_permits())
            .finish()
    }
}

impl S3Storage {
    /// Builds a hardened [`S3Storage`] client with an explicit local `rustls` `ring` provider and
    /// `reqwest::redirect::Policy::none()`.
    pub fn new(mut config: S3StorageConfig) -> Result<Self, StorageError> {
        if config.max_object_bytes == 0 || config.max_range_bytes == 0 {
            return Err(StorageError::InvalidConfig(
                "max_object_bytes and max_range_bytes must be greater than zero".into(),
            ));
        }
        if config.connect_timeout.is_zero() || config.request_timeout.is_zero() {
            return Err(StorageError::InvalidConfig(
                "connect_timeout and request_timeout must be greater than zero".into(),
            ));
        }

        // Validate endpoint, bucket, region, and credentials upfront by dry-signing a bucket HEAD.
        let _ = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Head,
            endpoint_base_url: &config.endpoint_base_url,
            bucket: &config.bucket,
            target: SigV4Target::Bucket,
            region: &config.region,
            access_key_id: &config.access_key_id,
            secret_access_key: &config.secret_access_key,
            session_token: config.session_token.as_deref(),
            addressing_style: config.addressing_style,
            query_params: &[],
            extra_headers: &[],
            payload: SigV4Payload::Empty,
            now_unix_secs: 0,
        })?;

        config.concurrency = config.concurrency.clamped();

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
            .map_err(|err| StorageError::InvalidConfig(format!("TLS config error: {err}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let mut builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout);
        if config.no_proxy {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|err| {
            StorageError::InvalidConfig(format!("HTTP client build error: {err}"))
        })?;

        let read_semaphore = Arc::new(Semaphore::new(config.concurrency.max_concurrent_reads));
        let write_semaphore = Arc::new(Semaphore::new(config.concurrency.max_concurrent_writes));

        let inner_config = S3StorageInnerConfig {
            endpoint_base_url: config.endpoint_base_url,
            bucket: config.bucket,
            region: config.region,
            access_key_id: ZeroizedCredential::from_string(config.access_key_id),
            secret_access_key: ZeroizedCredential::from_string(config.secret_access_key),
            session_token: config.session_token.map(ZeroizedCredential::from_string),
            addressing_style: config.addressing_style,
            connect_timeout: config.connect_timeout,
            request_timeout: config.request_timeout,
            max_object_bytes: config.max_object_bytes,
            max_range_bytes: config.max_range_bytes,
            concurrency: config.concurrency,
            no_proxy: config.no_proxy,
            clock: config.clock,
        };

        Ok(Self {
            client,
            config: Arc::new(inner_config),
            read_semaphore,
            write_semaphore,
        })
    }

    /// Returns currently available read semaphore permits.
    #[must_use]
    pub fn available_read_permits(&self) -> usize {
        self.read_semaphore.available_permits()
    }

    /// Returns currently available write semaphore permits.
    #[must_use]
    pub fn available_write_permits(&self) -> usize {
        self.write_semaphore.available_permits()
    }

    /// Generates a SigV4 query-string [`PresignedUrl`] using this client's configured endpoint,
    /// credentials, addressing style, and [`EpochClock`].
    pub fn presign_url(
        &self,
        method: SigV4Method,
        key: &ObjectKey,
        expires_in_secs: u64,
        content_type: Option<&str>,
    ) -> Result<PresignedUrl, PresignError> {
        presign_url_unix(&PresignRequestUnixParams {
            method,
            endpoint_base_url: &self.config.endpoint_base_url,
            bucket: &self.config.bucket,
            object_key: key.as_str(),
            region: &self.config.region,
            access_key_id: self.config.access_key_id.as_str(),
            secret_access_key: self.config.secret_access_key.as_str(),
            session_token: self
                .config
                .session_token
                .as_ref()
                .map(ZeroizedCredential::as_str),
            addressing_style: self.config.addressing_style,
            content_type,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs,
            now_unix_secs: self.config.clock.now_secs(),
        })
    }

    async fn send_signed(
        &self,
        method: SigV4Method,
        target: SigV4Target<'_>,
        extra_headers: &[(&str, &str)],
        payload: SigV4Payload<'_>,
        body: Option<Bytes>,
    ) -> Result<reqwest::Response, StorageError> {
        let signed = sign_headers_unix(&SignHeadersUnixParams {
            method,
            endpoint_base_url: &self.config.endpoint_base_url,
            bucket: &self.config.bucket,
            target,
            region: &self.config.region,
            access_key_id: self.config.access_key_id.as_str(),
            secret_access_key: self.config.secret_access_key.as_str(),
            session_token: self
                .config
                .session_token
                .as_ref()
                .map(ZeroizedCredential::as_str),
            addressing_style: self.config.addressing_style,
            query_params: &[],
            extra_headers,
            payload,
            now_unix_secs: self.config.clock.now_secs(),
        })?;

        let req_method = match method {
            SigV4Method::Get => reqwest::Method::GET,
            SigV4Method::Put => reqwest::Method::PUT,
            SigV4Method::Head => reqwest::Method::HEAD,
            SigV4Method::Delete => reqwest::Method::DELETE,
        };

        let mut header_map = HeaderMap::with_capacity(signed.headers().len());
        for (name, value) in signed.headers() {
            let h_name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| StorageError::InvalidConfig("invalid signed header name".into()))?;
            let h_val = HeaderValue::from_str(value)
                .map_err(|_| StorageError::InvalidConfig("invalid signed header value".into()))?;
            header_map.insert(h_name, h_val);
        }

        let mut req = self
            .client
            .request(req_method, signed.url())
            .headers(header_map);
        if let Some(bytes) = body {
            req = req.body(bytes);
        }

        req.send()
            .await
            .map_err(|err| map_transport_error(err, &self.config))
    }
}

impl ObjectStorage for S3Storage {
    fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> BoxStorageFuture<'a, ObjectMeta> {
        Box::pin(async move {
            if data.len() > self.config.max_object_bytes {
                return Err(StorageError::ObjectTooLarge {
                    max_bytes: self.config.max_object_bytes,
                });
            }

            let actual_sha256 = compute_sha256_offloaded(data.clone()).await?;
            if let Some(expected) = options.expected_sha256
                && actual_sha256 != expected
            {
                return Err(StorageError::DigestMismatch {
                    expected,
                    actual: actual_sha256,
                });
            }

            let _permit = Arc::clone(&self.write_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let sha_hex = actual_sha256.to_hex();
            let mut extra_headers: Vec<(&str, &str)> = Vec::new();
            if let Some(ct) = options.content_type.as_deref() {
                extra_headers.push(("content-type", ct));
            }

            let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
            let resp = self
                .send_signed(
                    SigV4Method::Put,
                    SigV4Target::Object(key.as_str()),
                    &extra_headers,
                    SigV4Payload::Sha256Hex(&sha_hex),
                    Some(data),
                )
                .await?;

            let status = resp.status();
            if status.is_redirection() {
                return Err(StorageError::UnexpectedRedirect {
                    status: status.as_u16(),
                });
            }
            if !status.is_success() {
                return Err(map_error_status(resp, &self.config).await);
            }

            let etag = extract_header_str(resp.headers(), "etag");
            Ok(ObjectMeta {
                size,
                sha256: Some(actual_sha256),
                content_type: options.content_type,
                etag,
            })
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> BoxStorageFuture<'a, ObjectData> {
        Box::pin(async move {
            let _permit = Arc::clone(&self.read_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let resp = self
                .send_signed(
                    SigV4Method::Get,
                    SigV4Target::Object(key.as_str()),
                    &[],
                    SigV4Payload::Empty,
                    None,
                )
                .await?;

            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Err(StorageError::NotFound);
            }
            if status.is_redirection() {
                return Err(StorageError::UnexpectedRedirect {
                    status: status.as_u16(),
                });
            }
            if status != StatusCode::OK {
                return Err(map_error_status(resp, &self.config).await);
            }

            let content_type = extract_header_str(resp.headers(), "content-type");
            let etag = extract_header_str(resp.headers(), "etag");
            let body = read_bounded_body(resp, self.config.max_object_bytes, &self.config).await?;

            let actual_sha256 = compute_sha256_offloaded(body.clone()).await?;
            if let Some(expected) = expected_sha256
                && actual_sha256 != expected
            {
                return Err(StorageError::DigestMismatch {
                    expected,
                    actual: actual_sha256,
                });
            }

            let size = u64::try_from(body.len()).unwrap_or(u64::MAX);
            Ok(ObjectData {
                bytes: body,
                meta: ObjectMeta {
                    size,
                    sha256: Some(actual_sha256),
                    content_type,
                    etag,
                },
            })
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a ObjectKey,
        range: ByteRange,
    ) -> BoxStorageFuture<'a, RangeRead> {
        Box::pin(async move {
            let max_range_u64 = u64::try_from(self.config.max_range_bytes).unwrap_or(u64::MAX);
            let expected_len = range.validate_max_bytes(max_range_u64)?;

            let _permit = Arc::clone(&self.read_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let range_header = range.to_http_header();
            let resp = self
                .send_signed(
                    SigV4Method::Get,
                    SigV4Target::Object(key.as_str()),
                    &[("range", &range_header)],
                    SigV4Payload::Empty,
                    None,
                )
                .await?;

            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Err(StorageError::NotFound);
            }
            if status.is_redirection() {
                return Err(StorageError::UnexpectedRedirect {
                    status: status.as_u16(),
                });
            }
            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                let object_len = extract_header_str(resp.headers(), "content-range")
                    .and_then(|raw| parse_content_range(&raw).ok())
                    .map(|cr| match cr {
                        ContentRange::Unsatisfied { total_len }
                        | ContentRange::Bytes { total_len, .. } => total_len,
                    });
                return Err(StorageError::RangeOutOfBounds {
                    start: range.start(),
                    end_inclusive: range.end_inclusive(),
                    object_len,
                });
            }
            if status == StatusCode::OK {
                return Err(StorageError::InvalidServerResponse(
                    "server returned 200 OK instead of 206 Partial Content for range request",
                ));
            }
            if status != StatusCode::PARTIAL_CONTENT {
                return Err(map_error_status(resp, &self.config).await);
            }

            let raw_cr = extract_header_str(resp.headers(), "content-range").ok_or(
                StorageError::InvalidServerResponse(
                    "missing Content-Range header on 206 Partial Content response",
                ),
            )?;
            let parsed_cr = parse_content_range(&raw_cr).map_err(|_| {
                StorageError::InvalidServerResponse(
                    "malformed Content-Range header on 206 Partial Content response",
                )
            })?;
            let ContentRange::Bytes {
                start: resp_start,
                end_inclusive: resp_end,
                total_len,
            } = parsed_cr
            else {
                return Err(StorageError::InvalidServerResponse(
                    "unexpected unsatisfied Content-Range on 206 Partial Content response",
                ));
            };

            // Strictly detect out-of-bounds requested end even if server clamped `end_inclusive`.
            if range.start() >= total_len || range.end_inclusive() >= total_len {
                return Err(StorageError::RangeOutOfBounds {
                    start: range.start(),
                    end_inclusive: range.end_inclusive(),
                    object_len: Some(total_len),
                });
            }
            if resp_start != range.start() || resp_end != range.end_inclusive() {
                return Err(StorageError::InvalidServerResponse(
                    "server Content-Range span does not match requested byte range",
                ));
            }

            let expected_usize =
                usize::try_from(expected_len).map_err(|_| StorageError::ObjectTooLarge {
                    max_bytes: self.config.max_range_bytes,
                })?;
            let body = read_bounded_body(
                resp,
                expected_usize.min(self.config.max_range_bytes),
                &self.config,
            )
            .await
            .map_err(|err| match err {
                StorageError::ObjectTooLarge { .. } => StorageError::InvalidServerResponse(
                    "206 Partial Content body exceeded requested byte range length",
                ),
                other => other,
            })?;

            if body.len() != expected_usize {
                return Err(StorageError::InvalidServerResponse(
                    "206 Partial Content body length does not match Content-Range span",
                ));
            }

            Ok(RangeRead {
                bytes: body,
                range,
                total_len,
            })
        })
    }

    fn head<'a>(&'a self, key: &'a ObjectKey) -> BoxStorageFuture<'a, ObjectMeta> {
        Box::pin(async move {
            let _permit = Arc::clone(&self.read_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let resp = self
                .send_signed(
                    SigV4Method::Head,
                    SigV4Target::Object(key.as_str()),
                    &[],
                    SigV4Payload::Empty,
                    None,
                )
                .await?;

            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Err(StorageError::NotFound);
            }
            if status.is_redirection() {
                return Err(StorageError::UnexpectedRedirect {
                    status: status.as_u16(),
                });
            }
            if !status.is_success() {
                return Err(map_error_status(resp, &self.config).await);
            }

            let size = extract_header_str(resp.headers(), "content-length")
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(StorageError::InvalidServerResponse(
                    "missing or invalid Content-Length header on HEAD response",
                ))?;
            let content_type = extract_header_str(resp.headers(), "content-type");
            let etag = extract_header_str(resp.headers(), "etag");

            Ok(ObjectMeta {
                size,
                sha256: None,
                content_type,
                etag,
            })
        })
    }

    fn delete<'a>(&'a self, key: &'a ObjectKey) -> BoxStorageFuture<'a, ()> {
        Box::pin(async move {
            let _permit = Arc::clone(&self.write_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let resp = self
                .send_signed(
                    SigV4Method::Delete,
                    SigV4Target::Object(key.as_str()),
                    &[],
                    SigV4Payload::Empty,
                    None,
                )
                .await?;

            let status = resp.status();
            if status.is_redirection() {
                return Err(StorageError::UnexpectedRedirect {
                    status: status.as_u16(),
                });
            }
            if status == StatusCode::NOT_FOUND || status.is_success() {
                return Ok(());
            }

            Err(map_error_status(resp, &self.config).await)
        })
    }

    fn check_readiness<'a>(&'a self) -> BoxStorageFuture<'a, ()> {
        Box::pin(async move {
            let _permit = Arc::clone(&self.read_semaphore)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?;

            let resp = self
                .send_signed(
                    SigV4Method::Head,
                    SigV4Target::Bucket,
                    &[],
                    SigV4Payload::Empty,
                    None,
                )
                .await?;

            let status = resp.status();
            if status.is_redirection() {
                return Err(StorageError::UnexpectedRedirect {
                    status: status.as_u16(),
                });
            }
            if status.is_success() {
                return Ok(());
            }
            Err(map_error_status(resp, &self.config).await)
        })
    }
}

fn extract_header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn redact_secrets(mut text: String, config: &S3StorageInnerConfig) -> String {
    for secret in [
        config.secret_access_key.as_str(),
        config.access_key_id.as_str(),
        config
            .session_token
            .as_ref()
            .map_or("", ZeroizedCredential::as_str),
    ] {
        if !secret.is_empty() {
            text = text.replace(secret, "[REDACTED]");
        }
    }
    text
}

fn map_transport_error(err: reqwest::Error, config: &S3StorageInnerConfig) -> StorageError {
    if err.is_timeout() {
        return StorageError::Timeout {
            timeout: config.request_timeout,
        };
    }
    let sanitized = redact_secrets(err.without_url().to_string(), config);
    StorageError::Transport(sanitized)
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    config: &S3StorageInnerConfig,
) -> Result<Bytes, StorageError> {
    if let Some(len) = resp.content_length()
        && len > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(StorageError::ObjectTooLarge { max_bytes });
    }

    let initial_cap = resp
        .content_length()
        .and_then(|l| usize::try_from(l).ok())
        .map_or(0, |l| l.min(max_bytes));
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| map_transport_error(err, config))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(StorageError::ObjectTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(Bytes::from(buf))
}

async fn map_error_status(
    mut resp: reqwest::Response,
    config: &S3StorageInnerConfig,
) -> StorageError {
    let status = resp.status().as_u16();
    let mut snippet = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(snippet.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        snippet.extend_from_slice(&chunk[..take]);
    }
    let code = extract_s3_xml_error_code(&snippet).map(|c| redact_secrets(c, config));
    StorageError::HttpStatus { status, code }
}

/// Extracts only a safe S3 XML `<Code>...</Code>` token (`<= 64` `[A-Za-z0-9_-]` chars) so
/// arbitrary upstream error HTML/URLs/headers can never leak through [`StorageError`].
fn extract_s3_xml_error_code(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let start = text.find("<Code>")? + "<Code>".len();
    let rest = &text[start..];
    let end = rest.find("</Code>")?;
    let code = rest[..end].trim();
    if code.is_empty()
        || code.len() > MAX_S3_ERROR_CODE_LEN
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    Some(code.to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use svrkit_runtime::lifecycle::Lifecycle;
    use svrkit_runtime::readiness::{ProbeSpec, ReadinessRegistry};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::pure::RangeError;
    use crate::storage::{
        get_content_addressed, put_content_addressed, register_storage_readiness,
    };

    use super::*;

    const MOCK_AK: &str = "AKIA_MOCK_KEY_12345";
    const MOCK_SK: &str = "SUPER_SECRET_MOCK_S3_KEY_987654321";
    const MOCK_REGION: &str = "us-east-1";
    const MOCK_BUCKET: &str = "test-bucket";

    #[derive(Clone, Default)]
    enum RangeFault {
        #[default]
        None,
        Return200FullBody,
        WrongContentRange,
        TruncatedBody,
        ExtraBytesBody,
    }

    type MockObjectMap = HashMap<String, (Vec<u8>, Option<String>)>;

    #[derive(Default)]
    struct MockS3State {
        objects: Mutex<MockObjectMap>,
        force_redirect: AtomicBool,
        unhealthy_bucket: AtomicBool,
        corrupt_get: AtomicBool,
        force_500_with_sensitive_body: AtomicBool,
        range_fault: Mutex<RangeFault>,
        get_delay_ms: AtomicUsize,
        active_gets: AtomicUsize,
        max_concurrent_gets_observed: AtomicUsize,
        requests_seen: AtomicUsize,
    }

    struct MockS3Server {
        endpoint: String,
        state: Arc<MockS3State>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockS3Server {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn spawn_mock_s3() -> MockS3Server {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock");
        let addr = listener.local_addr().expect("local addr");
        let state = Arc::new(MockS3State::default());
        let state_srv = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&state_srv);
                tokio::spawn(async move {
                    handle_http_connection(&mut stream, &state).await;
                });
            }
        });

        MockS3Server {
            endpoint: format!("http://{addr}"),
            state,
            handle,
        }
    }

    async fn handle_http_connection(stream: &mut tokio::net::TcpStream, state: &MockS3State) {
        let mut buf = Vec::new();
        let mut tmp = [0_u8; 4096];
        let header_end;
        loop {
            let Ok(n) = stream.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }

        let header_text = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("/");

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let Ok(n) = stream.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);

        state.requests_seen.fetch_add(1, Ordering::Relaxed);

        // Verify SigV4 headers are present and `x-amz-content-sha256` matches body digest.
        let auth_ok = headers.get("authorization").is_some_and(|a| {
            a.starts_with("AWS4-HMAC-SHA256 Credential=") && a.contains("Signature=")
        });
        let date_ok = headers.contains_key("x-amz-date");
        let body_sha = Sha256Digest::of_bytes(&body).to_hex();
        let sha_ok = headers
            .get("x-amz-content-sha256")
            .is_some_and(|h| h == &body_sha);
        if !(auth_ok && date_ok && sha_ok) {
            let xml = "<Error><Code>SignatureDoesNotMatch</Code></Error>";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                xml.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return;
        }

        if state.force_redirect.load(Ordering::Acquire) {
            let resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            return;
        }

        let bucket_prefix = format!("/{MOCK_BUCKET}");
        if (path == bucket_prefix || path == format!("{bucket_prefix}/")) && method == "HEAD" {
            if state.unhealthy_bucket.load(Ordering::Acquire) {
                let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            } else {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            return;
        }

        if state.force_500_with_sensitive_body.load(Ordering::Acquire) {
            let xml = "<Error><Code>InternalError</Code><Message>https://internal.secret/?token=leak_me_123</Message></Error>";
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                xml.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return;
        }

        let Some(key) = path.strip_prefix(&format!("/{MOCK_BUCKET}/")) else {
            let xml = "<Error><Code>NoSuchBucket</Code></Error>";
            let resp = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                xml.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return;
        };

        match method {
            "PUT" => {
                let ct = headers.get("content-type").cloned();
                let etag = format!("\"{body_sha}\"");
                state
                    .objects
                    .lock()
                    .expect("lock")
                    .insert(key.to_owned(), (body, ct));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            "HEAD" => {
                let found = state.objects.lock().expect("lock").get(key).cloned();
                match found {
                    Some((data, ct)) => {
                        let ct_hdr =
                            ct.map_or_else(String::new, |c| format!("Content-Type: {c}\r\n"));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{ct_hdr}ETag: \"mock-etag\"\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    None => {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                }
            }
            "GET" => {
                let active = state.active_gets.fetch_add(1, Ordering::AcqRel) + 1;
                state
                    .max_concurrent_gets_observed
                    .fetch_max(active, Ordering::AcqRel);
                let delay = state.get_delay_ms.load(Ordering::Acquire);
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay as u64)).await;
                }

                let found = state.objects.lock().expect("lock").get(key).cloned();
                match found {
                    None => {
                        let xml = "<Error><Code>NoSuchKey</Code></Error>";
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                            xml.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    Some((mut data, ct)) => {
                        if let Some(range_hdr) = headers.get("range") {
                            let fault = state.range_fault.lock().expect("lock").clone();
                            match fault {
                                RangeFault::Return200FullBody => {
                                    let head = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        data.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                    let _ = stream.write_all(&data).await;
                                }
                                RangeFault::WrongContentRange => {
                                    let slice = &data[..data.len().min(2)];
                                    let head = format!(
                                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        data.len(),
                                        slice.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                    let _ = stream.write_all(slice).await;
                                }
                                RangeFault::TruncatedBody => {
                                    let head = format!(
                                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-5/{}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
                                        data.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                    let _ = stream.write_all(&data[2..4]).await;
                                }
                                RangeFault::ExtraBytesBody => {
                                    let head = format!(
                                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-5/{}\r\nContent-Length: 6\r\nConnection: close\r\n\r\n",
                                        data.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                    let _ = stream.write_all(&data[2..8]).await;
                                }
                                RangeFault::None => {
                                    let span = range_hdr.strip_prefix("bytes=").unwrap_or("");
                                    let (s_str, e_str) = span.split_once('-').unwrap_or(("0", "0"));
                                    let start: usize = s_str.parse().unwrap_or(0);
                                    let end: usize = e_str.parse().unwrap_or(0);
                                    if data.is_empty() || start >= data.len() {
                                        let resp = format!(
                                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                            data.len()
                                        );
                                        let _ = stream.write_all(resp.as_bytes()).await;
                                    } else {
                                        let clamped_end = end.min(data.len() - 1);
                                        let slice = &data[start..=clamped_end];
                                        let head = format!(
                                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{clamped_end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            data.len(),
                                            slice.len()
                                        );
                                        let _ = stream.write_all(head.as_bytes()).await;
                                        let _ = stream.write_all(slice).await;
                                    }
                                }
                            }
                        } else {
                            if state.corrupt_get.load(Ordering::Acquire) && !data.is_empty() {
                                data[0] ^= 0xff;
                            }
                            let ct_hdr =
                                ct.map_or_else(String::new, |c| format!("Content-Type: {c}\r\n"));
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{ct_hdr}ETag: \"mock-etag\"\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = stream.write_all(head.as_bytes()).await;
                            let _ = stream.write_all(&data).await;
                        }
                    }
                }
                state.active_gets.fetch_sub(1, Ordering::AcqRel);
            }
            "DELETE" => {
                state.objects.lock().expect("lock").remove(key);
                let resp =
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            _ => {
                let resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        }
    }

    fn build_test_s3(endpoint: &str) -> S3Storage {
        S3Storage::new(
            S3StorageConfig::new(endpoint, MOCK_BUCKET, MOCK_REGION, MOCK_AK, MOCK_SK)
                .with_addressing_style(S3AddressingStyle::PathStyle)
                .with_no_proxy(true)
                .with_clock(EpochClock::fixed_secs(1_700_000_000)),
        )
        .expect("build S3Storage without global rustls CryptoProvider")
    }

    #[tokio::test]
    async fn s3_e2e_put_get_head_delete_content_addressed_and_redaction() {
        let server = spawn_mock_s3().await;
        let storage = build_test_s3(&server.endpoint);

        // Debug MUST redact access key and secret key
        let dbg = format!("{storage:?}");
        assert!(!dbg.contains(MOCK_SK));
        assert!(!dbg.contains(MOCK_AK));

        let payload = Bytes::from_static(b"s3-content-addressed-payload-bytes");
        let (key, meta) = put_content_addressed(
            &storage,
            "objects",
            payload.clone(),
            Some("application/octet-stream".into()),
        )
        .await
        .expect("put_content_addressed");
        assert_eq!(meta.size, payload.len() as u64);

        let head = storage.head(&key).await.expect("head");
        assert_eq!(head.size, payload.len() as u64);
        assert_eq!(
            head.content_type.as_deref(),
            Some("application/octet-stream")
        );

        let got = get_content_addressed(&storage, &key)
            .await
            .expect("get_content_addressed");
        assert_eq!(got.bytes, payload);

        // Corrupted upstream response MUST fail SHA-256 verification
        server.state.corrupt_get.store(true, Ordering::Release);
        let corrupt_err = get_content_addressed(&storage, &key)
            .await
            .expect_err("corrupted body must fail sha256 verification");
        assert!(matches!(corrupt_err, StorageError::DigestMismatch { .. }));
        server.state.corrupt_get.store(false, Ordering::Release);

        // Mismatched expected SHA-256 on put MUST fail before hitting network
        let before = server.state.requests_seen.load(Ordering::Relaxed);
        let bad_put = storage
            .put(
                &key,
                Bytes::from_static(b"mismatch"),
                PutOptions::new().with_expected_sha256(Sha256Digest::of_bytes(b"other")),
            )
            .await
            .expect_err("put digest mismatch must fail locally");
        assert!(matches!(bad_put, StorageError::DigestMismatch { .. }));
        assert_eq!(server.state.requests_seen.load(Ordering::Relaxed), before);

        // Delete & verify NotFound
        storage.delete(&key).await.expect("delete");
        assert!(matches!(
            storage.get(&key, None).await,
            Err(StorageError::NotFound)
        ));
    }

    #[tokio::test]
    async fn s3_strict_range_validation_and_negative_server_responses() {
        let server = spawn_mock_s3().await;
        let storage = S3Storage::new(
            S3StorageConfig::new(&server.endpoint, MOCK_BUCKET, MOCK_REGION, MOCK_AK, MOCK_SK)
                .with_addressing_style(S3AddressingStyle::PathStyle)
                .with_no_proxy(true)
                .with_max_object_bytes(16)
                .with_max_range_bytes(6),
        )
        .expect("init s3");

        let key = ObjectKey::parse("range/data.bin").unwrap();
        storage
            .put(&key, Bytes::from_static(b"0123456789"), PutOptions::new())
            .await
            .expect("put");

        // Happy path
        let ok = storage
            .get_range(&key, ByteRange::new(2, 5).unwrap())
            .await
            .expect("valid range");
        assert_eq!(ok.bytes, Bytes::from_static(b"2345"));
        assert_eq!(ok.total_len, 10);

        // Exceeds max_range_bytes (7 > 6)
        assert!(matches!(
            storage.get_range(&key, ByteRange::new(0, 6).unwrap()).await,
            Err(StorageError::InvalidRange(
                RangeError::ExceedsMaxBytes { .. }
            ))
        ));

        // Out of bounds start -> 416 -> RangeOutOfBounds with object_len
        assert!(matches!(
            storage
                .get_range(&key, ByteRange::new(10, 12).unwrap())
                .await,
            Err(StorageError::RangeOutOfBounds {
                start: 10,
                end_inclusive: 12,
                object_len: Some(10)
            })
        ));

        // Out of bounds end (even though mock S3 clamps 206 to 8-9/10) -> RangeOutOfBounds!
        assert!(matches!(
            storage
                .get_range(&key, ByteRange::new(8, 11).unwrap())
                .await,
            Err(StorageError::RangeOutOfBounds {
                start: 8,
                end_inclusive: 11,
                object_len: Some(10)
            })
        ));

        // Server returns 200 OK instead of 206 -> InvalidServerResponse
        *server.state.range_fault.lock().unwrap() = RangeFault::Return200FullBody;
        assert!(matches!(
            storage.get_range(&key, ByteRange::new(2, 5).unwrap()).await,
            Err(StorageError::InvalidServerResponse(_))
        ));

        // Server returns mismatched Content-Range -> InvalidServerResponse
        *server.state.range_fault.lock().unwrap() = RangeFault::WrongContentRange;
        assert!(matches!(
            storage.get_range(&key, ByteRange::new(2, 5).unwrap()).await,
            Err(StorageError::InvalidServerResponse(_))
        ));

        // Server returns truncated 206 body -> InvalidServerResponse
        *server.state.range_fault.lock().unwrap() = RangeFault::TruncatedBody;
        assert!(matches!(
            storage.get_range(&key, ByteRange::new(2, 5).unwrap()).await,
            Err(StorageError::InvalidServerResponse(_))
        ));

        // Server returns extra bytes beyond Content-Range -> InvalidServerResponse
        *server.state.range_fault.lock().unwrap() = RangeFault::ExtraBytesBody;
        assert!(matches!(
            storage.get_range(&key, ByteRange::new(2, 5).unwrap()).await,
            Err(StorageError::InvalidServerResponse(_))
        ));

        // Oversize full object put rejected locally & oversize get rejected cleanly
        let big = Bytes::from(vec![b'x'; 17]);
        assert!(matches!(
            storage.put(&key, big, PutOptions::new()).await,
            Err(StorageError::ObjectTooLarge { max_bytes: 16 })
        ));
        server
            .state
            .objects
            .lock()
            .unwrap()
            .insert(key.as_str().to_owned(), (vec![b'y'; 32], None));
        assert!(matches!(
            storage.get(&key, None).await,
            Err(StorageError::ObjectTooLarge { max_bytes: 16 })
        ));

        // 500 error with sensitive URL in upstream body must only expose safe <Code>, never leak URL/token
        server
            .state
            .force_500_with_sensitive_body
            .store(true, Ordering::Release);
        let err_500 = storage.get(&key, None).await.expect_err("500 error");
        assert!(matches!(
            &err_500,
            StorageError::HttpStatus {
                status: 500,
                code: Some(c)
            } if c == "InternalError"
        ));
        let err_text = format!("{err_500} | {err_500:?}");
        assert!(!err_text.contains("internal.secret"));
        assert!(!err_text.contains("leak_me_123"));
        server
            .state
            .force_500_with_sensitive_body
            .store(false, Ordering::Release);

        // S3Storage::presign_url works for all 4 methods and redacts Debug/Display
        for method in [
            SigV4Method::Get,
            SigV4Method::Put,
            SigV4Method::Head,
            SigV4Method::Delete,
        ] {
            let ct = matches!(method, SigV4Method::Put).then_some("application/octet-stream");
            let url = storage.presign_url(method, &key, 300, ct).expect("presign");
            assert!(url.expose_url().contains("X-Amz-Signature="));
            assert!(!format!("{url:?}").contains("X-Amz-Signature="));
            assert!(!format!("{url}").contains(MOCK_AK));
        }
    }

    #[tokio::test]
    async fn s3_rejects_redirects_enforces_concurrency_and_integrates_readiness() {
        let server = spawn_mock_s3().await;
        let storage = Arc::new(
            S3Storage::new(
                S3StorageConfig::new(&server.endpoint, MOCK_BUCKET, MOCK_REGION, MOCK_AK, MOCK_SK)
                    .with_addressing_style(S3AddressingStyle::PathStyle)
                    .with_no_proxy(true)
                    .with_concurrency(StorageConcurrency::new(1, 1)),
            )
            .expect("init s3"),
        );

        let key = ObjectKey::parse("item/one.bin").unwrap();
        storage
            .put(&key, Bytes::from_static(b"hello"), PutOptions::new())
            .await
            .expect("put");

        // 1. Redirect forbidden (no redirect followed, no Location URL leaked)
        server.state.force_redirect.store(true, Ordering::Release);
        let redir_err = storage
            .get(&key, None)
            .await
            .expect_err("redirect must be rejected");
        assert!(matches!(
            redir_err,
            StorageError::UnexpectedRedirect { status: 302 }
        ));
        let err_msg = format!("{redir_err} | {redir_err:?}");
        assert!(!err_msg.contains("evil.example.com"));
        assert!(!err_msg.contains(MOCK_SK));
        server.state.force_redirect.store(false, Ordering::Release);

        // 2. Read semaphore limits concurrent in-flight GETs to 1
        server.state.get_delay_ms.store(40, Ordering::Release);
        let s1 = Arc::clone(&storage);
        let s2 = Arc::clone(&storage);
        let k1 = key.clone();
        let k2 = key.clone();
        let (r1, r2) = tokio::join!(s1.get(&k1, None), s2.get(&k2, None));
        r1.expect("get 1");
        r2.expect("get 2");
        assert_eq!(
            server
                .state
                .max_concurrent_gets_observed
                .load(Ordering::Acquire),
            1
        );
        server.state.get_delay_ms.store(0, Ordering::Release);

        // 3. ReadinessRegistry integration (healthy -> unhealthy on 503)
        let lifecycle = Arc::new(Lifecycle::default());
        let registry = ReadinessRegistry::with_clock(
            lifecycle.signal(),
            EpochClock::fixed_secs(1_700_000_000),
            Duration::from_secs(5),
            Duration::from_secs(15),
        );
        register_storage_readiness(
            &registry,
            ProbeSpec::critical("s3-storage", Duration::from_secs(2)),
            Arc::clone(&storage),
        )
        .expect("register s3 readiness");

        let report_ok = registry.refresh_all().await;
        assert!(report_ok.public.ready);

        server.state.unhealthy_bucket.store(true, Ordering::Release);
        let report_bad = registry.refresh_all().await;
        assert!(!report_bad.public.ready);
        assert_eq!(report_bad.public.reason, Some("dependency check failed"));
    }
}
