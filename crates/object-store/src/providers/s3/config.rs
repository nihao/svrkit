//! Configuration, validation, error mapping, and incremental byte-stream helpers for
//! [`super::S3Storage`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use svrkit_core::config::ConfigIssues;
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::{CommitPhase, SafeDiagnosticError as _, SecretString};
use svrkit_http_client::{OutboundUrlPolicy, StreamResponse, TransportError};
use tokio::sync::OwnedSemaphorePermit;

use crate::sigv4::redact_endpoint_for_debug;
use crate::storage::{
    DEFAULT_MAX_OBJECT_BYTES, DEFAULT_MAX_RANGE_BYTES, StorageConcurrency, StorageError,
};
use crate::{S3AddressingStyle, extract_s3_xml_error_code};

/// Default TCP/TLS connect timeout for S3 requests (`5s`).
pub const DEFAULT_S3_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default end-to-end request timeout for S3 requests (`30s`).
pub const DEFAULT_S3_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// Flat dual-class configuration for [`super::S3Storage`].
///
/// Defaults to `no_proxy = true` and `addressing_style = S3AddressingStyle::Auto`.
/// [`fmt::Debug`] redacts `access_key_id`, `secret_access_key`, and `session_token`.
#[non_exhaustive]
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
    pub outbound_policy: Option<OutboundUrlPolicy>,
    pub clock: EpochClock,
}

impl Default for S3StorageConfig {
    fn default() -> Self {
        Self::new(
            String::new(),
            String::new(),
            String::new(),
            SecretString::new(""),
            SecretString::new(""),
        )
    }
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
}

pub(crate) struct S3ValidationKeys {
    pub(crate) section: &'static str,
    pub(crate) endpoint_base_url: &'static str,
    pub(crate) bucket: &'static str,
    pub(crate) region: &'static str,
    pub(crate) access_key_id: &'static str,
    pub(crate) secret_access_key: &'static str,
    pub(crate) connect_timeout: &'static str,
    pub(crate) request_timeout: &'static str,
    pub(crate) max_object_bytes: &'static str,
    pub(crate) max_range_bytes: &'static str,
}

pub(crate) const S3_CONFIG_KEYS: S3ValidationKeys = S3ValidationKeys {
    section: "s3",
    endpoint_base_url: "s3.endpoint_base_url",
    bucket: "s3.bucket",
    region: "s3.region",
    access_key_id: "s3.access_key_id",
    secret_access_key: "s3.secret_access_key",
    connect_timeout: "s3.connect_timeout",
    request_timeout: "s3.request_timeout",
    max_object_bytes: "s3.max_object_bytes",
    max_range_bytes: "s3.max_range_bytes",
};

pub(crate) const OBJECT_STORE_S3_KEYS: S3ValidationKeys = S3ValidationKeys {
    section: "object_store",
    endpoint_base_url: "object_store.endpoint_base_url",
    bucket: "object_store.bucket",
    region: "object_store.region",
    access_key_id: "object_store.access_key_id",
    secret_access_key: "object_store.secret_access_key",
    connect_timeout: "object_store.connect_timeout_ms",
    request_timeout: "object_store.request_timeout_ms",
    max_object_bytes: "object_store.max_object_bytes",
    max_range_bytes: "object_store.max_range_bytes",
};

#[expect(
    clippy::too_many_arguments,
    reason = "shared validation helper unifying S3StorageConfig and ObjectStoreConfig::S3"
)]
pub(crate) fn validate_s3_common_fields(
    issues: &mut ConfigIssues,
    keys: &S3ValidationKeys,
    endpoint_base_url: &str,
    bucket: &str,
    region: &str,
    access_key_id: &SecretString,
    secret_access_key: &SecretString,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_object_bytes: usize,
    max_range_bytes: usize,
    outbound_policy: Option<&OutboundUrlPolicy>,
) {
    let normalized_url = issues.record(
        keys.endpoint_base_url,
        svrkit_core::config::require_http_url_normalized(
            keys.section,
            "endpoint_base_url",
            endpoint_base_url,
        ),
    );
    if let (Some(url), Some(policy)) = (normalized_url.as_deref(), outbound_policy)
        && let Err(err) = policy.check_url(url)
    {
        issues.push(keys.endpoint_base_url, err.to_string());
    }
    let _ = issues.record(
        keys.bucket,
        svrkit_core::config::require_non_empty(keys.section, "bucket", bucket),
    );
    let _ = issues.record(
        keys.region,
        svrkit_core::config::require_non_empty(keys.section, "region", region),
    );
    let _ = issues.record(
        keys.access_key_id,
        svrkit_core::config::require_non_empty(
            keys.section,
            "access_key_id",
            access_key_id.expose_secret(),
        ),
    );
    let _ = issues.record(
        keys.secret_access_key,
        svrkit_core::config::require_non_empty(
            keys.section,
            "secret_access_key",
            secret_access_key.expose_secret(),
        ),
    );
    if connect_timeout.is_zero() {
        issues.push(
            keys.connect_timeout,
            "connect_timeout must be greater than zero",
        );
    }
    if request_timeout.is_zero() {
        issues.push(
            keys.request_timeout,
            "request_timeout must be greater than zero",
        );
    }
    if max_object_bytes == 0 {
        issues.push(
            keys.max_object_bytes,
            "max_object_bytes must be greater than zero",
        );
    }
    if max_range_bytes == 0 {
        issues.push(
            keys.max_range_bytes,
            "max_range_bytes must be greater than zero",
        );
    }
}

impl svrkit_core::config::ValidateConfig for S3StorageConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        validate_s3_common_fields(
            issues,
            &S3_CONFIG_KEYS,
            &self.endpoint_base_url,
            &self.bucket,
            &self.region,
            &self.access_key_id,
            &self.secret_access_key,
            self.connect_timeout,
            self.request_timeout,
            self.max_object_bytes,
            self.max_range_bytes,
            self.outbound_policy.as_ref(),
        );
    }
}

type S3ChunkFut =
    Pin<Box<dyn Future<Output = (StreamResponse, Result<Option<Bytes>, TransportError>)> + Send>>;

enum S3StreamState {
    Idle(StreamResponse),
    Reading(S3ChunkFut),
    Done,
}

/// Truly incremental S3 object byte stream holding the underlying [`StreamResponse`] and read
/// bulkhead [`OwnedSemaphorePermit`] until EOF, error, or drop.
pub(super) struct S3ByteStream {
    state: S3StreamState,
    permit: Option<OwnedSemaphorePermit>,
    max_object_bytes: usize,
    declared_size: Option<u64>,
    bytes_read: u64,
}

impl S3ByteStream {
    pub(super) fn new(
        response: StreamResponse,
        permit: OwnedSemaphorePermit,
        max_object_bytes: usize,
        declared_size: Option<u64>,
    ) -> Self {
        Self {
            state: S3StreamState::Idle(response),
            permit: Some(permit),
            max_object_bytes,
            declared_size,
            bytes_read: 0,
        }
    }

    fn finish(&mut self) {
        self.state = S3StreamState::Done;
        self.permit = None;
    }
}

impl Stream for S3ByteStream {
    type Item = Result<Bytes, StorageError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        loop {
            match std::mem::replace(&mut this.state, S3StreamState::Done) {
                S3StreamState::Done => {
                    this.permit = None;
                    return Poll::Ready(None);
                }
                S3StreamState::Idle(mut resp) => {
                    let fut: S3ChunkFut = Box::pin(async move {
                        let res = resp.next_chunk().await;
                        (resp, res)
                    });
                    this.state = S3StreamState::Reading(fut);
                }
                S3StreamState::Reading(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        this.state = S3StreamState::Reading(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((resp, Ok(Some(chunk)))) => {
                        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                        let next_total = this.bytes_read.checked_add(chunk_len);
                        let max_u64 = u64::try_from(this.max_object_bytes).unwrap_or(u64::MAX);
                        if next_total.is_none_or(|total| total > max_u64) {
                            this.finish();
                            return Poll::Ready(Some(Err(StorageError::ObjectTooLarge {
                                max_bytes: this.max_object_bytes,
                            })));
                        }
                        if let Some(declared) = this.declared_size
                            && next_total.is_none_or(|total| total > declared)
                        {
                            this.finish();
                            return Poll::Ready(Some(Err(StorageError::InvalidServerResponse(
                                "GET response body exceeded Content-Length header",
                            ))));
                        }
                        this.bytes_read = next_total.unwrap_or(max_u64);
                        this.state = S3StreamState::Idle(resp);
                        return Poll::Ready(Some(Ok(chunk)));
                    }
                    Poll::Ready((_resp, Ok(None))) => {
                        this.finish();
                        if let Some(declared) = this.declared_size
                            && this.bytes_read < declared
                        {
                            return Poll::Ready(Some(Err(StorageError::InvalidServerResponse(
                                "GET response body truncated before Content-Length",
                            ))));
                        }
                        return Poll::Ready(None);
                    }
                    Poll::Ready((_resp, Err(err))) => {
                        this.finish();
                        return Poll::Ready(Some(Err(normalize_object_too_large(
                            map_transport_error(err),
                            this.max_object_bytes,
                        ))));
                    }
                },
            }
        }
    }
}

pub(super) const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 300..=399)
}

pub(super) fn extract_stream_header_str(resp: &StreamResponse, name: &str) -> Option<String> {
    resp.header(name)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

pub(super) fn normalize_object_too_large(
    err: StorageError,
    max_object_bytes: usize,
) -> StorageError {
    match err {
        StorageError::ObjectTooLarge { .. } => StorageError::ObjectTooLarge {
            max_bytes: max_object_bytes,
        },
        other => other,
    }
}

pub(super) async fn read_bounded_stream_error_body(mut stream: StreamResponse) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < MAX_ERROR_BODY_BYTES {
        match stream.next_chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_ERROR_BODY_BYTES - out.len();
                let take = chunk.len().min(remaining);
                if let Some(slice) = chunk.get(..take) {
                    out.extend_from_slice(slice);
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    out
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

pub(crate) fn map_transport_error(err: TransportError) -> StorageError {
    let before = err.retry_class(CommitPhase::BeforeCommit);
    let during = err.retry_class(CommitPhase::DuringCommit);
    match err {
        TransportError::FirstByteTimeout { timeout }
        | TransportError::ChunkIdleTimeout { timeout }
        | TransportError::TotalWallTimeout { timeout } => StorageError::Timeout { timeout },
        TransportError::Cancelled => StorageError::Cancelled,
        TransportError::ResponseTooLarge { max_bytes } => {
            StorageError::ObjectTooLarge { max_bytes }
        }
        TransportError::OutboundPolicyDenied { reason } => StorageError::transport_with_retry(
            format!("outbound URL policy denied: {reason}"),
            before,
            during,
        ),
        TransportError::InvalidConfig { reason } => {
            StorageError::InvalidConfig(format!("invalid HTTP client configuration: {reason}"))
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
        TransportError::Transport { kind } => {
            StorageError::transport_with_retry(kind.to_string(), before, during)
        }
        TransportError::HttpStatus { status } => StorageError::HttpStatus { status, code: None },
        TransportError::RequestSerialization
        | TransportError::InvalidUtf8
        | TransportError::ResponseDeserialization => {
            StorageError::InvalidServerResponse("unexpected HTTP transport serialization failure")
        }
    }
}

pub(super) fn map_error_status_bytes(
    status: u16,
    body: &[u8],
    config: &S3StorageConfig,
) -> StorageError {
    let snippet = body
        .get(..body.len().min(MAX_ERROR_BODY_BYTES))
        .unwrap_or(body);
    let code = extract_s3_xml_error_code(snippet).map(|c| redact_secrets(c, config));
    StorageError::HttpStatus { status, code }
}
