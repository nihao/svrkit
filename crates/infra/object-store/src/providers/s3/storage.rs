//! S3-compatible HTTP/HTTPS [`crate::ObjectStorage`] backend using explicit local `rustls` (`ring` +
//! `webpki-roots`), SigV4 header signing ([`sign_headers_unix`]), redirect-disabled bounded HTTP,
//! strict `Range`/`Content-Range` validation, `ListObjectsV2` pagination, SHA-256 verification, and
//! concurrency bulkheads.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{self, StatusCode};
use svrkit_core::{Clock as _, SecretString};
use svrkit_http_client::{
    BoundedReadError, HardenedClientConfig, build_hardened_reqwest_client,
    read_bounded_response_bytes,
};
use svrkit_runtime::clock::EpochClock;
use tokio::sync::Semaphore;

use crate::sigv4::redact_endpoint_for_debug;
use crate::storage::{
    DEFAULT_MAX_OBJECT_BYTES, DEFAULT_MAX_RANGE_BYTES, ObjectData, ObjectMeta, ObjectStorage,
    PutOptions, RangeRead, StorageConcurrency, StorageError, compute_sha256_offloaded,
};
use crate::{
    ByteRange, ContentRange, DEFAULT_MAX_LIST_RESPONSE_BYTES, ListObjectsOptions, ListObjectsPage,
    ObjectKey, PresignError, PresignRequestUnixParams, PresignedUrl, S3AddressingStyle,
    Sha256Digest, SigV4Method, SigV4Payload, SigV4Target, SignHeadersUnixParams,
    extract_s3_xml_error_code, parse_content_range, parse_s3_list_objects_v2_xml, presign_url_unix,
    sign_headers_unix,
};

/// Default TCP/TLS connect timeout for S3 requests (`5s`).
pub const DEFAULT_S3_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default end-to-end request timeout for S3 requests (`30s`).
pub const DEFAULT_S3_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_ERROR_BODY_BYTES: usize = 4096;

/// Configuration for [`S3Storage`].
///
/// [`fmt::Debug`] redacts `access_key_id`, `secret_access_key`, and `session_token`.
#[derive(Clone)]
pub struct S3StorageConfig {
    pub endpoint_base_url: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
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
        access_key_id: impl Into<SecretString>,
        secret_access_key: impl Into<SecretString>,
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
    pub fn with_session_token(mut self, token: impl Into<SecretString>) -> Self {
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

/// Async S3-compatible [`crate::ObjectStorage`] backend.
#[derive(Clone)]
pub struct S3Storage {
    client: reqwest::Client,
    config: Arc<S3StorageConfig>,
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

        let _ = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Head,
            endpoint_base_url: &config.endpoint_base_url,
            bucket: &config.bucket,
            target: SigV4Target::Bucket,
            region: &config.region,
            access_key_id: config.access_key_id.expose_secret(),
            secret_access_key: config.secret_access_key.expose_secret(),
            session_token: config
                .session_token
                .as_ref()
                .map(SecretString::expose_secret),
            addressing_style: config.addressing_style,
            query_params: &[],
            extra_headers: &[],
            payload: SigV4Payload::Empty,
            now_unix_secs: svrkit_core::EpochSecs::ZERO,
        })?;

        config.concurrency = config.concurrency.clamped();

        let client_cfg = HardenedClientConfig::new()
            .with_no_proxy(config.no_proxy)
            .with_connect_timeout(config.connect_timeout)
            .with_request_timeout(config.request_timeout);
        let client = build_hardened_reqwest_client(&client_cfg).map_err(|err| {
            StorageError::InvalidConfig(format!("HTTP/TLS client build error: {err}"))
        })?;

        let read_semaphore = Arc::new(Semaphore::new(config.concurrency.max_concurrent_reads));
        let write_semaphore = Arc::new(Semaphore::new(config.concurrency.max_concurrent_writes));

        Ok(Self {
            client,
            config: Arc::new(config),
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

    /// Returns the configured [`EpochClock`].
    #[must_use]
    pub fn clock(&self) -> &EpochClock {
        &self.config.clock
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
        self.presign_url_at(
            method,
            key,
            expires_in_secs,
            content_type,
            svrkit_core::Clock::now_ms(&self.config.clock),
        )
    }

    /// Generates a SigV4 query-string [`PresignedUrl`] anchored at explicit [`svrkit_core::EpochMs`].
    pub fn presign_url_at(
        &self,
        method: SigV4Method,
        key: &ObjectKey,
        expires_in_secs: u64,
        content_type: Option<&str>,
        now: svrkit_core::EpochMs,
    ) -> Result<PresignedUrl, PresignError> {
        presign_url_unix(&PresignRequestUnixParams {
            method,
            endpoint_base_url: &self.config.endpoint_base_url,
            bucket: &self.config.bucket,
            object_key: key.as_str(),
            region: &self.config.region,
            access_key_id: self.config.access_key_id.expose_secret(),
            secret_access_key: self.config.secret_access_key.expose_secret(),
            session_token: self
                .config
                .session_token
                .as_ref()
                .map(SecretString::expose_secret),
            addressing_style: self.config.addressing_style,
            content_type,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs,
            now_unix_secs: now.to_secs(),
        })
    }

    async fn send_signed(
        &self,
        method: SigV4Method,
        target: SigV4Target<'_>,
        query_params: &[(&str, &str)],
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
            access_key_id: self.config.access_key_id.expose_secret(),
            secret_access_key: self.config.secret_access_key.expose_secret(),
            session_token: self
                .config
                .session_token
                .as_ref()
                .map(SecretString::expose_secret),
            addressing_style: self.config.addressing_style,
            query_params,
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
    async fn put(
        &self,
        key: &ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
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
                &[],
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
    }

    async fn get(
        &self,
        key: &ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<ObjectData, StorageError> {
        let _permit = Arc::clone(&self.read_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Cancelled)?;

        let resp = self
            .send_signed(
                SigV4Method::Get,
                SigV4Target::Object(key.as_str()),
                &[],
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
    }

    async fn get_range(
        &self,
        key: &ObjectKey,
        range: ByteRange,
    ) -> Result<RangeRead, StorageError> {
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
                &[],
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
    }

    async fn head(&self, key: &ObjectKey) -> Result<ObjectMeta, StorageError> {
        let _permit = Arc::clone(&self.read_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Cancelled)?;

        let resp = self
            .send_signed(
                SigV4Method::Head,
                SigV4Target::Object(key.as_str()),
                &[],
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
    }

    async fn delete(&self, key: &ObjectKey) -> Result<(), StorageError> {
        let _permit = Arc::clone(&self.write_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Cancelled)?;

        let resp = self
            .send_signed(
                SigV4Method::Delete,
                SigV4Target::Object(key.as_str()),
                &[],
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
    }

    async fn list_prefix(
        &self,
        options: &ListObjectsOptions,
    ) -> Result<ListObjectsPage, StorageError> {
        options
            .validate_cursor()
            .map_err(StorageError::InvalidCursor)?;

        let _permit = Arc::clone(&self.read_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Cancelled)?;

        let max_keys_str = options.clamped_max_keys().to_string();
        let mut query_params: Vec<(&str, &str)> =
            vec![("list-type", "2"), ("max-keys", &max_keys_str)];
        if !options.prefix.is_empty() {
            query_params.push(("prefix", options.prefix.as_str()));
        }
        if let Some(token) = options.continuation_token.as_deref() {
            query_params.push(("continuation-token", token));
        }

        let resp = self
            .send_signed(
                SigV4Method::Get,
                SigV4Target::Bucket,
                &query_params,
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
        if status != StatusCode::OK {
            return Err(map_error_status(resp, &self.config).await);
        }

        let body = read_bounded_body(resp, DEFAULT_MAX_LIST_RESPONSE_BYTES, &self.config).await?;
        let xml = std::str::from_utf8(&body).map_err(|_| {
            StorageError::InvalidServerResponse("S3 ListObjectsV2 response is not valid UTF-8")
        })?;
        parse_s3_list_objects_v2_xml(xml).map_err(|_| {
            StorageError::InvalidServerResponse("malformed S3 ListObjectsV2 XML response")
        })
    }

    async fn check_readiness(&self) -> Result<(), StorageError> {
        let _permit = Arc::clone(&self.read_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Cancelled)?;

        let resp = self
            .send_signed(
                SigV4Method::Head,
                SigV4Target::Bucket,
                &[],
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
    }
}

fn extract_header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn redact_secrets(mut text: String, config: &S3StorageConfig) -> String {
    for secret in [
        config.secret_access_key.expose_secret(),
        config.access_key_id.expose_secret(),
        config
            .session_token
            .as_ref()
            .map_or("", SecretString::expose_secret),
    ] {
        if !secret.is_empty() {
            text = text.replace(secret, "[REDACTED]");
        }
    }
    text
}

fn map_transport_error(err: reqwest::Error, config: &S3StorageConfig) -> StorageError {
    if err.is_timeout() {
        return StorageError::Timeout {
            timeout: config.request_timeout,
        };
    }
    let sanitized = redact_secrets(err.without_url().to_string(), config);
    StorageError::Transport(sanitized)
}

async fn read_bounded_body(
    resp: reqwest::Response,
    max_bytes: usize,
    config: &S3StorageConfig,
) -> Result<Bytes, StorageError> {
    read_bounded_response_bytes(resp, max_bytes)
        .await
        .map_err(|err| match err {
            BoundedReadError::TooLarge { max_bytes } => StorageError::ObjectTooLarge { max_bytes },
            BoundedReadError::Reqwest(req_err) => map_transport_error(req_err, config),
        })
}

async fn map_error_status(mut resp: reqwest::Response, config: &S3StorageConfig) -> StorageError {
    let status = resp.status().as_u16();
    let mut snippet = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(snippet.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        if let Some(head) = chunk.get(..take) {
            snippet.extend_from_slice(head);
        }
    }
    let code = extract_s3_xml_error_code(&snippet).map(|c| redact_secrets(c, config));
    StorageError::HttpStatus { status, code }
}
