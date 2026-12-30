//! S3-compatible HTTP/HTTPS [`crate::ObjectStorage`] backend routed exclusively through
//! hardened [`svrkit_http_client::HttpClient`], with SigV4 header signing ([`sign_headers_unix`]),
//! `OutboundUrlPolicy` / `no_proxy` enforcement, redirect-disabled bounded HTTP, `quick-xml`
//! `ListObjectsV2` & error parsing, strict `Range`/`Content-Range` validation, single-pass
//! SHA-256 verification, bounded streaming (`put_stream` / `get_stream`), and upfront concurrency
//! bulkheads.

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use svrkit_core::config::ConfigIssues;
use svrkit_core::crypto::Sha256Hasher;
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::{Clock as _, SecretString};
use svrkit_http_client::{
    HttpBaseUrl, HttpClient, HttpClientConfig, RequestOptions, StreamResponse,
};
use tokio::sync::Semaphore;

use crate::storage::{
    BoxByteStream, ObjectByteStream, ObjectData, ObjectMeta, ObjectStorage, PutOptions, RangeRead,
    StorageError, compute_sha256_offloaded, validate_content_type,
};
use crate::{
    ByteRange, ContentRange, DEFAULT_MAX_LIST_RESPONSE_BYTES, ListObjectsOptions, ListObjectsPage,
    ObjectKey, PresignError, PresignRequestUnixParams, PresignedUrl, Sha256Digest, SigV4Method,
    SigV4Payload, SigV4Target, SignHeadersUnixParams, parse_content_range,
    parse_s3_list_objects_v2_xml, presign_url_unix, sign_headers_unix,
};

use super::config::{
    MAX_ERROR_BODY_BYTES, S3_CONFIG_KEYS, S3ByteStream, S3StorageConfig, extract_stream_header_str,
    is_redirect_status, map_error_status_bytes, map_transport_error, normalize_object_too_large,
    read_bounded_stream_error_body, validate_s3_common_fields,
};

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
    /// [`svrkit_http_client::OutboundUrlPolicy`] enforcement.
    pub fn new(config: S3StorageConfig) -> Result<Self, StorageError> {
        let mut issues = ConfigIssues::new();
        validate_s3_common_fields(
            &mut issues,
            &S3_CONFIG_KEYS,
            &config.endpoint_base_url,
            &config.bucket,
            &config.region,
            &config.access_key_id,
            &config.secret_access_key,
            config.connect_timeout,
            config.request_timeout,
            config.max_object_bytes,
            config.max_range_bytes,
            None,
        );
        issues
            .into_result()
            .map_err(|err| StorageError::InvalidConfig(err.to_string()))?;

        let mut http_cfg = HttpClientConfig::new();
        http_cfg.no_proxy = config.no_proxy;
        http_cfg.max_redirects = 0;
        http_cfg.connect_timeout = config.connect_timeout;
        http_cfg.first_byte_timeout = config.request_timeout;
        http_cfg.chunk_idle_timeout = config.request_timeout;
        http_cfg.total_wall_timeout = config.request_timeout;
        http_cfg.max_response_bytes = config
            .max_object_bytes
            .max(DEFAULT_MAX_LIST_RESPONSE_BYTES)
            .max(MAX_ERROR_BODY_BYTES);
        http_cfg.outbound_policy = config.outbound_policy.clone();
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
        let mut issues = ConfigIssues::new();
        validate_s3_common_fields(
            &mut issues,
            &S3_CONFIG_KEYS,
            &config.endpoint_base_url,
            &config.bucket,
            &config.region,
            &config.access_key_id,
            &config.secret_access_key,
            config.connect_timeout,
            config.request_timeout,
            config.max_object_bytes,
            config.max_range_bytes,
            None,
        );
        issues
            .into_result()
            .map_err(|err| StorageError::InvalidConfig(err.to_string()))?;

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

    fn build_signed_request(
        &self,
        method: SigV4Method,
        target: SigV4Target<'_>,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        payload: SigV4Payload<'_>,
        max_response_bytes: usize,
    ) -> Result<(HttpBaseUrl, RequestOptions), StorageError> {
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
                req_opts = req_opts.with_secret_header(name.clone(), SecretString::new(value));
            } else {
                req_opts = req_opts.with_header(name.clone(), value.clone());
            }
        }
        Ok((url, req_opts))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper bundling SigV4 signing parameters, payload, and response budget"
    )]
    async fn send_signed_stream(
        &self,
        method: SigV4Method,
        target: SigV4Target<'_>,
        query_params: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        payload: SigV4Payload<'_>,
        body: Option<Bytes>,
        max_response_bytes: usize,
    ) -> Result<StreamResponse, StorageError> {
        let (url, req_opts) = self.build_signed_request(
            method,
            target,
            query_params,
            extra_headers,
            payload,
            max_response_bytes,
        )?;
        self.client
            .send_stream_raw(method.to_http_method(), &url, body, &req_opts)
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
        let stream = self
            .send_signed_stream(
                SigV4Method::Put,
                SigV4Target::Object(key.as_str()),
                &[],
                &extra_headers,
                SigV4Payload::Sha256Hex(&sha_hex),
                Some(data),
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        let status = stream.status();
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if !stream.is_success() {
            let err_body = read_bounded_stream_error_body(stream).await;
            return Err(map_error_status_bytes(status, &err_body, &self.config));
        }

        let etag = extract_stream_header_str(&stream, "etag");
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
        let mut hasher = Sha256Hasher::new();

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

        let digest_bytes = hasher.finalize();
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

        let stream = self
            .send_signed_stream(
                SigV4Method::Get,
                SigV4Target::Object(key.as_str()),
                &[],
                &[],
                SigV4Payload::Empty,
                None,
                self.config.max_object_bytes.max(MAX_ERROR_BODY_BYTES),
            )
            .await
            .map_err(|err| normalize_object_too_large(err, self.config.max_object_bytes))?;

        let status = stream.status();
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Err(StorageError::NotFound);
        }
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status != StatusCode::OK.as_u16() {
            let err_body = read_bounded_stream_error_body(stream).await;
            return Err(map_error_status_bytes(status, &err_body, &self.config));
        }

        if let Some(raw_cl) = stream.header("content-length").map(str::trim)
            && !raw_cl.is_empty()
            && let Ok(parsed) = raw_cl.parse::<u64>()
            && parsed > u64::try_from(self.config.max_object_bytes).unwrap_or(u64::MAX)
        {
            return Err(StorageError::ObjectTooLarge {
                max_bytes: self.config.max_object_bytes,
            });
        }

        let content_type = extract_stream_header_str(&stream, "content-type");
        let etag = extract_stream_header_str(&stream, "etag");
        let mut body_stream = stream;
        let mut buf = Vec::new();
        while let Some(chunk) = body_stream
            .next_chunk()
            .await
            .map_err(map_transport_error)
            .map_err(|err| normalize_object_too_large(err, self.config.max_object_bytes))?
        {
            let next_total = buf.len().checked_add(chunk.len());
            if next_total.is_none_or(|t| t > self.config.max_object_bytes) {
                return Err(StorageError::ObjectTooLarge {
                    max_bytes: self.config.max_object_bytes,
                });
            }
            buf.extend_from_slice(&chunk);
        }
        let body = Bytes::from(buf);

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

        let stream = self
            .send_signed_stream(
                SigV4Method::Get,
                SigV4Target::Object(key.as_str()),
                &[],
                &[],
                SigV4Payload::Empty,
                None,
                self.config.max_object_bytes.max(MAX_ERROR_BODY_BYTES),
            )
            .await
            .map_err(|err| normalize_object_too_large(err, self.config.max_object_bytes))?;

        let status = stream.status();
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Err(StorageError::NotFound);
        }
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status != StatusCode::OK.as_u16() {
            let err_body = read_bounded_stream_error_body(stream).await;
            return Err(map_error_status_bytes(status, &err_body, &self.config));
        }

        let declared_size = match stream.header("content-length").map(str::trim) {
            Some(raw) if !raw.is_empty() => {
                let parsed = raw.parse::<u64>().map_err(|_| {
                    StorageError::InvalidServerResponse(
                        "invalid Content-Length header on GET response",
                    )
                })?;
                if parsed > u64::try_from(self.config.max_object_bytes).unwrap_or(u64::MAX) {
                    return Err(StorageError::ObjectTooLarge {
                        max_bytes: self.config.max_object_bytes,
                    });
                }
                Some(parsed)
            }
            _ => None,
        };
        let content_type = extract_stream_header_str(&stream, "content-type");
        let etag = extract_stream_header_str(&stream, "etag");
        let meta = ObjectMeta {
            size: declared_size.unwrap_or(0),
            sha256: None,
            content_type,
            etag,
        };
        Ok(ObjectByteStream::from_stream(
            meta,
            S3ByteStream::new(stream, permit, self.config.max_object_bytes, declared_size),
        ))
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

        let stream = self
            .send_signed_stream(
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

        let status = stream.status();
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Err(StorageError::NotFound);
        }
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status == StatusCode::RANGE_NOT_SATISFIABLE.as_u16() {
            let object_len = extract_stream_header_str(&stream, "content-range")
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
            let err_body = read_bounded_stream_error_body(stream).await;
            return Err(map_error_status_bytes(status, &err_body, &self.config));
        }

        let raw_cr = extract_stream_header_str(&stream, "content-range").ok_or(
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

        let mut body_stream = stream;
        let mut buf = Vec::with_capacity(range_limit.min(64 * 1024));
        while let Some(chunk) = body_stream
            .next_chunk()
            .await
            .map_err(map_transport_error)
            .map_err(|err| match err {
                StorageError::ObjectTooLarge { .. } => StorageError::InvalidServerResponse(
                    "206 Partial Content body exceeded requested byte range length",
                ),
                other => other,
            })?
        {
            if buf
                .len()
                .checked_add(chunk.len())
                .is_none_or(|t| t > range_limit)
            {
                return Err(StorageError::InvalidServerResponse(
                    "206 Partial Content body exceeded requested byte range length",
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        let body = Bytes::from(buf);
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

        let stream = self
            .send_signed_stream(
                SigV4Method::Head,
                SigV4Target::Object(key.as_str()),
                &[],
                &[],
                SigV4Payload::Empty,
                None,
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        let status = stream.status();
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Err(StorageError::NotFound);
        }
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if !stream.is_success() {
            let err_body = read_bounded_stream_error_body(stream).await;
            return Err(map_error_status_bytes(status, &err_body, &self.config));
        }

        let size = extract_stream_header_str(&stream, "content-length")
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(StorageError::InvalidServerResponse(
                "missing or invalid Content-Length header on HEAD response",
            ))?;
        let content_type = extract_stream_header_str(&stream, "content-type");
        let etag = extract_stream_header_str(&stream, "etag");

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

        let stream = self
            .send_signed_stream(
                SigV4Method::Delete,
                SigV4Target::Object(key.as_str()),
                &[],
                &[],
                SigV4Payload::Empty,
                None,
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        let status = stream.status();
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status == StatusCode::NOT_FOUND.as_u16() || stream.is_success() {
            return Ok(());
        }

        let err_body = read_bounded_stream_error_body(stream).await;
        Err(map_error_status_bytes(status, &err_body, &self.config))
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

        let stream = self
            .send_signed_stream(
                SigV4Method::Get,
                SigV4Target::Bucket,
                &query_params,
                &[],
                SigV4Payload::Empty,
                None,
                DEFAULT_MAX_LIST_RESPONSE_BYTES,
            )
            .await?;

        let status = stream.status();
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if status != StatusCode::OK.as_u16() {
            let err_body = read_bounded_stream_error_body(stream).await;
            return Err(map_error_status_bytes(status, &err_body, &self.config));
        }

        let body = stream.into_bytes().await.map_err(map_transport_error)?;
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

        let stream = self
            .send_signed_stream(
                SigV4Method::Head,
                SigV4Target::Bucket,
                &[],
                &[],
                SigV4Payload::Empty,
                None,
                MAX_ERROR_BODY_BYTES,
            )
            .await?;

        let status = stream.status();
        if is_redirect_status(status) {
            return Err(StorageError::UnexpectedRedirect { status });
        }
        if stream.is_success() {
            return Ok(());
        }
        let err_body = read_bounded_stream_error_body(stream).await;
        Err(map_error_status_bytes(status, &err_body, &self.config))
    }
}
