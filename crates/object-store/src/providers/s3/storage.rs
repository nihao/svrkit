//! S3-compatible HTTP/HTTPS [`crate::ObjectStorage`] backend routed exclusively through
//! hardened [`svrkit_http_client::HttpClient`], with SigV4 header signing ([`sign_headers_unix`]),
//! `OutboundUrlPolicy` / `no_proxy` enforcement, redirect-disabled bounded HTTP, `quick-xml`
//! `ListObjectsV2` & error parsing, strict `Range`/`Content-Range` validation, single-pass
//! SHA-256 verification, bounded streaming (`put_stream` / `get_stream`), and upfront concurrency
//! bulkheads.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use sha2::{Digest as _, Sha256};
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::{Clock as _, SecretString};
use svrkit_http_client::{
    HttpBaseUrl, HttpClient, HttpClientConfig, OutboundUrlPolicy, RawHttpResponse, RequestOptions,
    TransportError,
};
use tokio::sync::Semaphore;

use crate::sigv4::redact_endpoint_for_debug;
use crate::storage::{
    BoxByteStream, DEFAULT_MAX_OBJECT_BYTES, DEFAULT_MAX_RANGE_BYTES, ObjectByteStream, ObjectData,
    ObjectMeta, ObjectStorage, PutOptions, RangeRead, StorageConcurrency, StorageError,
    compute_sha256_offloaded, validate_content_type,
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

const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// Encapsulated configuration for [`S3Storage`].
///
/// Defaults to `no_proxy = true` and `addressing_style = S3AddressingStyle::Auto`.
/// [`fmt::Debug`] redacts `access_key_id`, `secret_access_key`, and `session_token`.
#[derive(Clone)]
pub struct S3StorageConfig {
    endpoint_base_url: String,
    bucket: String,
    region: String,
    access_key_id: SecretString,
    secret_access_key: SecretString,
    session_token: Option<SecretString>,
    addressing_style: S3AddressingStyle,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_object_bytes: usize,
    max_range_bytes: usize,
    concurrency: StorageConcurrency,
    no_proxy: bool,
    outbound_policy: Option<OutboundUrlPolicy>,
    clock: EpochClock,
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
            .field("has_outbound_policy", &self.outbound_policy.is_some())
            .finish()
    }
}

impl S3StorageConfig {
    /// Creates an [`S3StorageConfig`] with hardened defaults (`no_proxy = true`, redirects
    /// disabled).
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
            no_proxy: true,
            outbound_policy: None,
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

    /// Overrides maximum full-object size for `put`, `put_stream`, `get`, and `get_stream`.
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

    /// Controls whether ambient HTTP proxy environment variables are ignored (default: `true`).
    #[must_use]
    pub const fn with_no_proxy(mut self, no_proxy: bool) -> Self {
        self.no_proxy = no_proxy;
        self
    }

    /// Attaches an [`OutboundUrlPolicy`] enforced on every outbound request and post-DNS IP.
    #[must_use]
    pub fn with_outbound_policy(mut self, policy: OutboundUrlPolicy) -> Self {
        self.outbound_policy = Some(policy);
        self
    }

    /// Overrides the [`EpochClock`] used for SigV4 request timestamps.
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    /// Returns the configured S3 endpoint base URL.
    #[must_use]
    pub fn endpoint_base_url(&self) -> &str {
        &self.endpoint_base_url
    }

    /// Returns the configured bucket name.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Returns the configured region.
    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Returns the configured access key ID wrapper.
    #[must_use]
    pub const fn access_key_id(&self) -> &SecretString {
        &self.access_key_id
    }

    /// Returns the configured secret access key wrapper.
    #[must_use]
    pub const fn secret_access_key(&self) -> &SecretString {
        &self.secret_access_key
    }

    /// Returns the optional session token wrapper.
    #[must_use]
    pub const fn session_token(&self) -> Option<&SecretString> {
        self.session_token.as_ref()
    }

    /// Returns the configured [`S3AddressingStyle`].
    #[must_use]
    pub const fn addressing_style(&self) -> S3AddressingStyle {
        self.addressing_style
    }

    /// Returns the configured connect timeout.
    #[must_use]
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Returns the configured end-to-end request timeout.
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Returns the configured maximum object size in bytes.
    #[must_use]
    pub const fn max_object_bytes(&self) -> usize {
        self.max_object_bytes
    }

    /// Returns the configured maximum byte-range length in bytes.
    #[must_use]
    pub const fn max_range_bytes(&self) -> usize {
        self.max_range_bytes
    }

    /// Returns the configured read/write concurrency bulkhead limits.
    #[must_use]
    pub const fn concurrency(&self) -> StorageConcurrency {
        self.concurrency
    }

    /// Returns whether ambient proxy environment variables are disabled.
    #[must_use]
    pub const fn no_proxy(&self) -> bool {
        self.no_proxy
    }

    /// Returns the configured [`OutboundUrlPolicy`], if any.
    #[must_use]
    pub const fn outbound_policy(&self) -> Option<&OutboundUrlPolicy> {
        self.outbound_policy.as_ref()
    }

    /// Returns the configured [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }
}

/// Async S3-compatible [`crate::ObjectStorage`] backend routed exclusively through
/// [`svrkit_http_client::HttpClient`].
#[derive(Clone)]
pub struct S3Storage {
    client: HttpClient,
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
    /// Builds a hardened [`S3Storage`] backed by [`svrkit_http_client::HttpClient`] with local
    /// `rustls` (`ring` + `webpki-roots`), redirects disabled, `no_proxy` honored, and optional
    /// [`OutboundUrlPolicy`] enforcement.
    pub fn new(config: S3StorageConfig) -> Result<Self, StorageError> {
        let mut http_cfg = HttpClientConfig::new()
            .with_no_proxy(config.no_proxy)
            .with_max_redirects(0)
            .with_first_byte_timeout(config.request_timeout)
            .with_chunk_idle_timeout(config.request_timeout)
            .with_total_wall_timeout(config.request_timeout)
            .with_max_response_bytes(
                config
                    .max_object_bytes
                    .max(DEFAULT_MAX_LIST_RESPONSE_BYTES)
                    .max(MAX_ERROR_BODY_BYTES),
            );
        if let Some(policy) = config.outbound_policy.clone() {
            http_cfg = http_cfg.with_outbound_policy(policy);
        }
        let client = HttpClient::new(http_cfg).map_err(|err| {
            StorageError::InvalidConfig(format!("HTTP/TLS client build error: {err}"))
        })?;
        Self::with_http_client(config, client)
    }

    /// Builds an [`S3Storage`] using a caller-supplied hardened [`HttpClient`] (for custom root
    /// CAs or in-memory [`svrkit_http_client::OutboundExchange`] testing).
    pub fn with_http_client(
        mut config: S3StorageConfig,
        client: HttpClient,
    ) -> Result<Self, StorageError> {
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
        let read_semaphore = Arc::new(Semaphore::new(config.concurrency.max_concurrent_reads()));
        let write_semaphore = Arc::new(Semaphore::new(config.concurrency.max_concurrent_writes()));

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

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper bundling SigV4 signing parameters, payload, and response budget"
    )]
    async fn send_signed(
        &self,
        method: SigV4Method,
        target: SigV4Target<'_>,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        payload: SigV4Payload<'_>,
        body: Option<Bytes>,
        max_response_bytes: usize,
    ) -> Result<RawHttpResponse, StorageError> {
        let mut sorted_query: Vec<(&str, &str)> = query_params.to_vec();
        sorted_query.sort_unstable();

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
            query_params: &sorted_query,
            extra_headers,
            payload,
            now_unix_secs: self.config.clock.now_secs(),
        })?;

        let base_url_str = signed
            .url()
            .split_once('?')
            .map_or(signed.url(), |(base, _)| base);
        let url = HttpBaseUrl::parse(base_url_str)
            .map_err(|err| StorageError::InvalidConfig(format!("invalid signed S3 URL: {err}")))?;

        let mut req_opts = RequestOptions::new()
            .with_max_response_bytes(max_response_bytes)
            .with_header("accept", "*/*");

        for &(k, v) in &sorted_query {
            req_opts = req_opts.with_query_param(k, v);
        }
        for (name, value) in signed.headers() {
            if name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("x-amz-security-token")
            {
                req_opts =
                    req_opts.with_secret_header(name.clone(), SecretString::from_str_value(value));
            } else {
                req_opts = req_opts.with_header(name.clone(), value.clone());
            }
        }

        self.client
            .send_raw(method.to_http_method(), &url, body, &req_opts)
            .await
            .map_err(map_transport_error)
    }

    async fn put_with_verified_digest(
        &self,
        key: &ObjectKey,
        data: Bytes,
        actual_sha256: Sha256Digest,
        content_type: Option<String>,
    ) -> Result<ObjectMeta, StorageError> {
        let sha_hex = actual_sha256.to_hex();
        // Always set content-type on PUT so HttpClient does not default binary bodies to JSON.
        let effective_ct = content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let extra_headers = [("content-type", effective_ct)];

        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let resp = self
            .send_signed(
                SigV4Method::Put,
                SigV4Target::Object(key.as_str()),
                &[],
                &extra_headers,
                SigV4Payload::Sha256Hex(&sha_hex),
                Some(data),
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        let status = resp.status();
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if !resp.is_success() {
            return Err(map_error_status(&resp, &self.config));
        }

        let etag = extract_header_str(&resp, "etag");
        Ok(ObjectMeta {
            size,
            sha256: Some(actual_sha256),
            content_type,
            etag,
        })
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
        validate_content_type(options.content_type())?;

        // Acquire write concurrency permit UPFRONT before hashing or network I/O.
        let _permit = Arc::clone(&self.write_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Cancelled)?;

        let (content_type, expected_sha256, precomputed_sha256) = options.into_parts();
        let actual_sha256 =
            match precomputed_sha256.filter(|pre| expected_sha256.is_none_or(|exp| exp == *pre)) {
                Some(pre) => pre,
                None => compute_sha256_offloaded(data.clone()).await?,
            };
        if let Some(expected) = expected_sha256
            && actual_sha256 != expected
        {
            return Err(StorageError::DigestMismatch {
                expected,
                actual: actual_sha256,
            });
        }

        self.put_with_verified_digest(key, data, actual_sha256, content_type)
            .await
    }

    async fn put_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
        mut stream: BoxByteStream<'a>,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
        validate_content_type(options.content_type())?;

        let _permit = Arc::clone(&self.write_semaphore)
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Cancelled)?;

        let (content_type, expected_sha256, _) = options.into_parts();
        let max_bytes = self.config.max_object_bytes;
        let mut buf = Vec::new();
        let mut hasher = Sha256::new();

        while let Some(chunk_res) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
            let chunk = chunk_res?;
            if chunk.is_empty() {
                continue;
            }
            let next_total = buf.len().checked_add(chunk.len());
            if next_total.is_none_or(|t| t > max_bytes) {
                return Err(StorageError::ObjectTooLarge { max_bytes });
            }
            hasher.update(&chunk);
            buf.extend_from_slice(&chunk);
        }

        let digest_bytes: [u8; 32] = hasher.finalize().into();
        let actual_sha256 = Sha256Digest::from_bytes(digest_bytes);
        if let Some(expected) = expected_sha256
            && actual_sha256 != expected
        {
            return Err(StorageError::DigestMismatch {
                expected,
                actual: actual_sha256,
            });
        }

        self.put_with_verified_digest(key, Bytes::from(buf), actual_sha256, content_type)
            .await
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
                self.config.max_object_bytes.max(MAX_ERROR_BODY_BYTES),
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Err(StorageError::NotFound);
        }
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status != StatusCode::OK.as_u16() {
            return Err(map_error_status(&resp, &self.config));
        }

        let content_type = extract_header_str(&resp, "content-type");
        let etag = extract_header_str(&resp, "etag");
        let body = resp.into_body();
        if body.len() > self.config.max_object_bytes {
            return Err(StorageError::ObjectTooLarge {
                max_bytes: self.config.max_object_bytes,
            });
        }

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

    async fn get_stream(&self, key: &ObjectKey) -> Result<ObjectByteStream, StorageError> {
        let permit = Arc::clone(&self.read_semaphore)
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
                self.config.max_object_bytes.max(MAX_ERROR_BODY_BYTES),
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Err(StorageError::NotFound);
        }
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status != StatusCode::OK.as_u16() {
            return Err(map_error_status(&resp, &self.config));
        }

        let content_type = extract_header_str(&resp, "content-type");
        let etag = extract_header_str(&resp, "etag");
        let body = resp.into_body();
        if body.len() > self.config.max_object_bytes {
            return Err(StorageError::ObjectTooLarge {
                max_bytes: self.config.max_object_bytes,
            });
        }
        let size = u64::try_from(body.len()).unwrap_or(u64::MAX);
        let meta = ObjectMeta {
            size,
            sha256: None,
            content_type,
            etag,
        };
        Ok(ObjectByteStream::from_chunked_bytes(meta, body, permit))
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

        let expected_usize =
            usize::try_from(expected_len).map_err(|_| StorageError::ObjectTooLarge {
                max_bytes: self.config.max_range_bytes,
            })?;
        let range_limit = expected_usize.min(self.config.max_range_bytes);
        let range_header = range.to_http_header();

        let resp = self
            .send_signed(
                SigV4Method::Get,
                SigV4Target::Object(key.as_str()),
                &[],
                &[("range", &range_header)],
                SigV4Payload::Empty,
                None,
                range_limit.max(MAX_ERROR_BODY_BYTES),
            )
            .await
            .map_err(|err| match err {
                StorageError::ObjectTooLarge { .. } => StorageError::InvalidServerResponse(
                    "206 Partial Content body exceeded requested byte range length",
                ),
                other => other,
            })?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Err(StorageError::NotFound);
        }
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status == StatusCode::RANGE_NOT_SATISFIABLE.as_u16() {
            let object_len = extract_header_str(&resp, "content-range")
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
        if status == StatusCode::OK.as_u16() {
            return Err(StorageError::InvalidServerResponse(
                "server returned 200 OK instead of 206 Partial Content for range request",
            ));
        }
        if status != StatusCode::PARTIAL_CONTENT.as_u16() {
            return Err(map_error_status(&resp, &self.config));
        }

        let raw_cr = extract_header_str(&resp, "content-range").ok_or(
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

        let body = resp.into_body();
        if body.len() > range_limit {
            return Err(StorageError::InvalidServerResponse(
                "206 Partial Content body exceeded requested byte range length",
            ));
        }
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
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Err(StorageError::NotFound);
        }
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if !resp.is_success() {
            return Err(map_error_status(&resp, &self.config));
        }

        let size = extract_header_str(&resp, "content-length")
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(StorageError::InvalidServerResponse(
                "missing or invalid Content-Length header on HEAD response",
            ))?;
        let content_type = extract_header_str(&resp, "content-type");
        let etag = extract_header_str(&resp, "etag");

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
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        let status = resp.status();
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status == StatusCode::NOT_FOUND.as_u16() || resp.is_success() {
            return Ok(());
        }

        Err(map_error_status(&resp, &self.config))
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
        if !options.prefix().is_empty() {
            query_params.push(("prefix", options.prefix().as_str()));
        }
        if let Some(token) = options.continuation_token() {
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
                DEFAULT_MAX_LIST_RESPONSE_BYTES,
            )
            .await?;

        let status = resp.status();
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status != StatusCode::OK.as_u16() {
            return Err(map_error_status(&resp, &self.config));
        }

        let xml = std::str::from_utf8(resp.body()).map_err(|_| {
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
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        let status = resp.status();
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if resp.is_success() {
            return Ok(());
        }
        Err(map_error_status(&resp, &self.config))
    }
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 300..=399)
}

fn extract_header_str(resp: &RawHttpResponse, name: &str) -> Option<String> {
    resp.header(name)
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

fn map_transport_error(err: TransportError) -> StorageError {
    match err {
        TransportError::FirstByteTimeout { timeout }
        | TransportError::ChunkIdleTimeout { timeout }
        | TransportError::TotalWallTimeout { timeout } => StorageError::Timeout { timeout },
        TransportError::Cancelled => StorageError::Cancelled,
        TransportError::ResponseTooLarge { max_bytes } => {
            StorageError::ObjectTooLarge { max_bytes }
        }
        TransportError::OutboundPolicyDenied { reason } => {
            StorageError::Transport(format!("outbound URL policy denied: {reason}"))
        }
        TransportError::InvalidUrl(e) => {
            StorageError::InvalidConfig(format!("invalid endpoint URL: {e}"))
        }
        TransportError::InvalidRequest { reason } => {
            StorageError::InvalidConfig(format!("invalid S3 request: {reason}"))
        }
        TransportError::TlsConfig => {
            StorageError::InvalidConfig("TLS client configuration failed".into())
        }
        TransportError::Transport { kind } => StorageError::Transport(kind.to_string()),
        TransportError::HttpStatus { status } => StorageError::HttpStatus { status, code: None },
        TransportError::RequestSerialization
        | TransportError::InvalidUtf8
        | TransportError::ResponseDeserialization => {
            StorageError::InvalidServerResponse("unexpected HTTP transport serialization failure")
        }
    }
}

fn map_error_status(resp: &RawHttpResponse, config: &S3StorageConfig) -> StorageError {
    let status = resp.status();
    let snippet = resp
        .body()
        .get(..resp.body().len().min(MAX_ERROR_BODY_BYTES))
        .unwrap_or(resp.body().as_ref());
    let code = extract_s3_xml_error_code(snippet).map(|c| redact_secrets(c, config));
    StorageError::HttpStatus { status, code }
}
