//! Collected [`TestResponse`] assertions/parsers and incremental bounded [`TestStreamResponse`].

use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, header};
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt as _;
use serde::de::DeserializeOwned;
use svrkit_web::extract::content_type;
use svrkit_web::protocol::sse::SseDecodeError;
use svrkit_web::protocol::{
    HEADER_CORRELATION_ID, HEADER_IDEMPOTENCY_REPLAYED, HEADER_REQUEST_ID,
    PROBLEM_JSON_CONTENT_TYPE, ProblemDetails,
};

use svrkit_web::protocol::sse::{SseFrame, SseItem};

use crate::sse::{
    SseIncrementalParser, SseParseError, SseReadLimits, parse_sse_frames, parse_sse_items,
};

/// Default maximum response body byte bound enforced by [`crate::TestClient`] and
/// [`crate::send_request`] (`8 MiB`), preventing unbounded memory collection.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

const MAX_DIAGNOSTIC_PREVIEW_BYTES: usize = 512;

/// Error returned when constructing a test request or collecting a bounded response fails.
#[derive(Debug, thiserror::Error)]
pub enum TestResponseError {
    #[error("failed to build in-process HTTP request: {0}")]
    InvalidRequest(String),
    #[error("invalid HTTP header on test request: {0}")]
    InvalidHeader(String),
    #[error("CSRF preparation failed: {0}")]
    Csrf(String),
    #[error("response body exceeded maximum allowed size of {limit} bytes")]
    BodyTooLarge { limit: usize },
    #[error("failed to collect response body: {0}")]
    BodyRead(#[source] axum::Error),
}

/// Error returned by non-panicking [`TestResponse::check_status`], [`TestResponse::check_problem`],
/// and [`TestResponse::problem`] helpers.
#[derive(Debug, thiserror::Error)]
pub enum TestAssertionError {
    #[error(
        "expected HTTP status {expected}, got {actual} (correlation_id={correlation_id:?}, body={body_preview:?})"
    )]
    StatusMismatch {
        expected: StatusCode,
        actual: StatusCode,
        correlation_id: Option<String>,
        body_preview: String,
    },
    #[error(
        "expected Content-Type `{expected}`, got {actual:?} (status={status}, body={body_preview:?})"
    )]
    InvalidContentType {
        expected: &'static str,
        actual: Option<String>,
        status: StatusCode,
        body_preview: String,
    },
    #[error("failed to deserialize RFC 9457 ProblemDetails: {source} (body={body_preview:?})")]
    InvalidProblemJson {
        #[source]
        source: serde_json::Error,
        body_preview: String,
    },
    #[error("expected ProblemDetails status {expected}, got {actual} (code={code:?})")]
    ProblemStatusMismatch {
        expected: u16,
        actual: u16,
        code: String,
    },
    #[error(
        "expected ProblemDetails code {expected:?}, got {actual:?} (status={status}, title={title:?})"
    )]
    ProblemCodeMismatch {
        expected: String,
        actual: String,
        status: u16,
        title: String,
    },
}

/// Error returned while incrementally reading a [`TestStreamResponse`].
#[derive(Debug, thiserror::Error)]
pub enum TestStreamError {
    #[error("stream read timed out after {timeout:?}")]
    Timeout { timeout: Duration },
    #[error("stream exceeded byte limit of {limit} bytes (received {received} bytes)")]
    ByteLimitExceeded { limit: usize, received: usize },
    #[error("failed to read response stream chunk: {0}")]
    BodyRead(#[source] axum::Error),
    #[error("SSE stream contained invalid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
}

impl From<SseDecodeError> for TestStreamError {
    fn from(err: SseDecodeError) -> Self {
        match err {
            SseDecodeError::InvalidUtf8(utf8) => Self::InvalidUtf8(utf8),
            SseDecodeError::EventTooLarge { max_bytes } => Self::ByteLimitExceeded {
                limit: max_bytes,
                received: max_bytes.saturating_add(1),
            },
        }
    }
}

pub(crate) async fn collect_body_bounded(
    mut body: Body,
    max_bytes: usize,
) -> Result<Bytes, TestResponseError> {
    let mut out = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(TestResponseError::BodyRead)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(TestResponseError::BodyTooLarge { limit: max_bytes });
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out.freeze())
}

fn body_preview(bytes: &[u8]) -> String {
    let end = bytes.len().min(MAX_DIAGNOSTIC_PREVIEW_BYTES);
    let mut preview = String::from_utf8_lossy(bytes.get(..end).unwrap_or_default()).into_owned();
    if bytes.len() > MAX_DIAGNOSTIC_PREVIEW_BYTES {
        preview.push_str("...[truncated]");
    }
    preview
}

/// Collected in-process HTTP response returned by [`crate::TestClient::send`] and
/// [`crate::TestRequestBuilder::send`].
#[derive(Debug, Clone)]
pub struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl TestResponse {
    pub(crate) const fn new(status: StatusCode, headers: HeaderMap, body: Bytes) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }

    /// Returns the HTTP response status code.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the response headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the UTF-8 string value of header `name`, if present and valid UTF-8.
    #[must_use]
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Returns the echoed `x-correlation-id` response header, if present.
    #[must_use]
    pub fn correlation_id(&self) -> Option<&str> {
        self.header_str(HEADER_CORRELATION_ID)
    }

    /// Returns the echoed `x-request-id` response header, if present.
    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        self.header_str(HEADER_REQUEST_ID)
    }

    /// Returns the `ETag` response header value, if present and valid UTF-8.
    #[must_use]
    pub fn etag(&self) -> Option<&str> {
        self.header_str(header::ETAG.as_str())
    }

    /// Returns `true` when the response carries `Idempotency-Replayed: true`.
    #[must_use]
    pub fn is_idempotency_replayed(&self) -> bool {
        self.header_str(HEADER_IDEMPOTENCY_REPLAYED)
            .is_some_and(|val| val.trim().eq_ignore_ascii_case("true"))
    }

    /// Returns the raw response body bytes.
    #[must_use]
    pub const fn bytes(&self) -> &Bytes {
        &self.body
    }

    /// Decodes the response body as UTF-8 text.
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.body)
    }

    /// Deserializes the response body from JSON into `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }

    /// Checks that the response status equals `expected`, returning a structured diagnostic error
    /// on mismatch.
    pub fn check_status(&self, expected: StatusCode) -> Result<&Self, TestAssertionError> {
        if self.status == expected {
            Ok(self)
        } else {
            Err(TestAssertionError::StatusMismatch {
                expected,
                actual: self.status,
                correlation_id: self.correlation_id().map(str::to_owned),
                body_preview: body_preview(&self.body),
            })
        }
    }

    /// Asserts that the response status equals `expected`, panicking with a diagnostic summary on
    /// mismatch.
    #[track_caller]
    #[expect(
        clippy::panic,
        reason = "test assertion helper intentionally panics on status mismatch; use check_status for fallible path"
    )]
    pub fn assert_status(&self, expected: StatusCode) -> &Self {
        match self.check_status(expected) {
            Ok(resp) => resp,
            Err(err) => panic!("{err}"),
        }
    }

    /// Validates `Content-Type: application/problem+json` and deserializes the response body into
    /// a [`ProblemDetails`].
    pub fn problem(&self) -> Result<ProblemDetails, TestAssertionError> {
        let actual_ct = content_type(&self.headers);
        if !actual_ct.is_some_and(|ct| ct.eq_ignore_ascii_case(PROBLEM_JSON_CONTENT_TYPE)) {
            return Err(TestAssertionError::InvalidContentType {
                expected: PROBLEM_JSON_CONTENT_TYPE,
                actual: actual_ct.map(str::to_owned),
                status: self.status,
                body_preview: body_preview(&self.body),
            });
        }
        serde_json::from_slice::<ProblemDetails>(&self.body).map_err(|source| {
            TestAssertionError::InvalidProblemJson {
                source,
                body_preview: body_preview(&self.body),
            }
        })
    }

    /// Checks that the response has HTTP `expected_status`, `Content-Type:
    /// application/problem+json`, matching `ProblemDetails.status`, and `ProblemDetails.code ==
    /// expected_code`.
    pub fn check_problem(
        &self,
        expected_status: StatusCode,
        expected_code: &str,
    ) -> Result<ProblemDetails, TestAssertionError> {
        self.check_status(expected_status)?;
        let doc = self.problem()?;
        if doc.status != expected_status.as_u16() {
            return Err(TestAssertionError::ProblemStatusMismatch {
                expected: expected_status.as_u16(),
                actual: doc.status,
                code: doc.code,
            });
        }
        if doc.code != expected_code {
            return Err(TestAssertionError::ProblemCodeMismatch {
                expected: expected_code.to_owned(),
                actual: doc.code,
                status: doc.status,
                title: doc.title,
            });
        }
        Ok(doc)
    }

    /// Asserts that the response is an RFC 9457 Problem Details JSON response matching
    /// `expected_status` and `expected_code`, returning the parsed [`ProblemDetails`].
    #[track_caller]
    #[expect(
        clippy::panic,
        reason = "test assertion helper intentionally panics on problem mismatch; use check_problem for fallible path"
    )]
    pub fn assert_problem(
        &self,
        expected_status: StatusCode,
        expected_code: &str,
    ) -> ProblemDetails {
        match self.check_problem(expected_status, expected_code) {
            Ok(doc) => doc,
            Err(err) => panic!("{err}"),
        }
    }

    /// Parses all dispatched Server-Sent Event [`SseFrame`]s (including multi-line `data:`
    /// payloads) from the collected response body, skipping comment-only heartbeat blocks.
    pub fn sse_frames(&self) -> Result<Vec<SseFrame>, SseParseError> {
        parse_sse_frames(&self.body)
    }

    /// Parses all Server-Sent Event [`SseItem`]s (both dispatched frames and `: comment` lines)
    /// from the collected response body.
    pub fn sse_items(&self) -> Result<Vec<SseItem>, SseParseError> {
        parse_sse_items(&self.body)
    }
}

/// Incremental, bounded in-process streaming HTTP response returned by
/// [`crate::TestClient::send_stream`] and [`crate::TestRequestBuilder::send_stream`].
///
/// Unlike [`TestResponse`], this handle does not buffer the response until EOF; callers can read
/// bounded chunks or SSE frames with explicit frame, byte, and timeout limits and drop the handle
/// early to verify disconnect/cancellation behavior on active streams.
pub struct TestStreamResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Body,
    bytes_read: usize,
    max_bytes: usize,
    parser: SseIncrementalParser,
    eof: bool,
}

impl std::fmt::Debug for TestStreamResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestStreamResponse")
            .field("status", &self.status)
            .field("bytes_read", &self.bytes_read)
            .field("max_bytes", &self.max_bytes)
            .field("eof", &self.eof)
            .finish()
    }
}

impl TestStreamResponse {
    pub(crate) fn new(
        status: StatusCode,
        headers: HeaderMap,
        body: Body,
        max_bytes: usize,
    ) -> Self {
        Self {
            status,
            headers,
            body,
            bytes_read: 0,
            max_bytes,
            parser: SseIncrementalParser::with_max_event_bytes(max_bytes),
            eof: false,
        }
    }

    /// Returns the HTTP response status code.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the response headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the UTF-8 string value of header `name`, if present and valid UTF-8.
    #[must_use]
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Returns the echoed `x-correlation-id` response header, if present.
    #[must_use]
    pub fn correlation_id(&self) -> Option<&str> {
        self.header_str(HEADER_CORRELATION_ID)
    }

    /// Returns the echoed `x-request-id` response header, if present.
    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        self.header_str(HEADER_REQUEST_ID)
    }

    /// Returns the `ETag` response header value, if present and valid UTF-8.
    #[must_use]
    pub fn etag(&self) -> Option<&str> {
        self.header_str(header::ETAG.as_str())
    }

    /// Returns `true` when the response carries `Idempotency-Replayed: true`.
    #[must_use]
    pub fn is_idempotency_replayed(&self) -> bool {
        self.header_str(HEADER_IDEMPOTENCY_REPLAYED)
            .is_some_and(|val| val.trim().eq_ignore_ascii_case("true"))
    }

    /// Asserts that the streaming response status equals `expected`.
    #[track_caller]
    pub fn assert_status(&self, expected: StatusCode) -> &Self {
        assert_eq!(
            self.status,
            expected,
            "expected streaming HTTP status {expected}, got {} (correlation_id={:?})",
            self.status,
            self.correlation_id()
        );
        self
    }

    /// Returns the total number of raw body bytes read from this stream so far.
    #[must_use]
    pub const fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    /// Overrides the cumulative raw byte limit and SSE per-event byte limit for this streaming
    /// response.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self.parser.set_max_event_bytes(max_bytes);
        self
    }

    /// Reads the next raw body data chunk within `timeout`, enforcing the stream's cumulative byte
    /// bound. Returns `Ok(None)` on EOF.
    pub async fn next_chunk(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Bytes>, TestStreamError> {
        let deadline = tokio::time::Instant::now() + timeout;
        self.next_chunk_until(deadline, timeout, None).await
    }

    /// Reads the next [`SseItem`] (event frame or comment) within `timeout`, enforcing the
    /// stream's cumulative byte bound. Returns `Ok(None)` on EOF.
    pub async fn next_sse_item(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<SseItem>, TestStreamError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut call_bytes = 0;
        self.next_sse_item_until(deadline, timeout, None, &mut call_bytes)
            .await
    }

    /// Reads the next dispatched [`SseFrame`] within `timeout` (skipping comment-only keep-alive
    /// lines). Returns `Ok(None)` on EOF.
    pub async fn next_sse_frame(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<SseFrame>, TestStreamError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut call_bytes = 0;
        loop {
            match self
                .next_sse_item_until(deadline, timeout, None, &mut call_bytes)
                .await?
            {
                Some(SseItem::Frame(frame)) => return Ok(Some(frame)),
                Some(SseItem::Comment(_)) => continue,
                None => return Ok(None),
            }
        }
    }

    /// Incrementally reads up to `limits.max_frames` dispatched [`SseFrame`]s within
    /// `limits.timeout` and `limits.max_bytes` raw bytes, returning immediately once `max_frames`
    /// are received without waiting for EOF.
    pub async fn read_sse_frames(
        &mut self,
        limits: SseReadLimits,
    ) -> Result<Vec<SseFrame>, TestStreamError> {
        if limits.max_frames == 0 {
            return Ok(Vec::new());
        }
        let deadline = tokio::time::Instant::now() + limits.timeout;
        let mut frames = Vec::with_capacity(limits.max_frames.min(64));
        let mut call_bytes = 0;

        while frames.len() < limits.max_frames {
            match self
                .next_sse_item_until(
                    deadline,
                    limits.timeout,
                    Some(limits.max_bytes),
                    &mut call_bytes,
                )
                .await?
            {
                Some(SseItem::Frame(frame)) => frames.push(frame),
                Some(SseItem::Comment(_)) => continue,
                None => break,
            }
        }
        Ok(frames)
    }

    /// Incrementally reads up to `limits.max_frames` [`SseItem`]s (frames and `: comment` lines)
    /// within `limits.timeout` and `limits.max_bytes` raw bytes, returning immediately once the
    /// item cap is reached without waiting for EOF.
    pub async fn read_sse_items(
        &mut self,
        limits: SseReadLimits,
    ) -> Result<Vec<SseItem>, TestStreamError> {
        if limits.max_frames == 0 {
            return Ok(Vec::new());
        }
        let deadline = tokio::time::Instant::now() + limits.timeout;
        let mut items = Vec::with_capacity(limits.max_frames.min(64));
        let mut call_bytes = 0;

        while items.len() < limits.max_frames {
            match self
                .next_sse_item_until(
                    deadline,
                    limits.timeout,
                    Some(limits.max_bytes),
                    &mut call_bytes,
                )
                .await?
            {
                Some(item) => items.push(item),
                None => break,
            }
        }
        Ok(items)
    }

    /// Collects the remaining stream body into a [`TestResponse`] up to `max_bytes` within
    /// `timeout`.
    pub async fn collect_bounded(
        mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<TestResponse, TestStreamError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut out = BytesMut::new();
        while let Some(chunk) = self
            .next_chunk_until(deadline, timeout, Some(max_bytes))
            .await?
        {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(TestStreamError::ByteLimitExceeded {
                    limit: max_bytes,
                    received: out.len().saturating_add(chunk.len()),
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(TestResponse::new(self.status, self.headers, out.freeze()))
    }

    async fn next_sse_item_until(
        &mut self,
        deadline: tokio::time::Instant,
        configured_timeout: Duration,
        call_max_bytes: Option<usize>,
        call_bytes_read: &mut usize,
    ) -> Result<Option<SseItem>, TestStreamError> {
        loop {
            if let Some(item) = self.parser.pop_item() {
                return Ok(Some(item));
            }
            if self.eof {
                return Ok(None);
            }

            let remaining_call_budget =
                call_max_bytes.map(|cap| cap.saturating_sub(*call_bytes_read));
            match self
                .next_chunk_until(deadline, configured_timeout, remaining_call_budget)
                .await
            {
                Ok(Some(chunk)) => {
                    *call_bytes_read = call_bytes_read.saturating_add(chunk.len());
                    self.parser.push_bytes(&chunk)?;
                }
                Ok(None) => {
                    self.eof = true;
                    self.parser.finish()?;
                    return Ok(self.parser.pop_item());
                }
                Err(TestStreamError::ByteLimitExceeded { received, .. }) => {
                    if let Some(cap) = call_max_bytes {
                        let total_for_call = call_bytes_read.saturating_add(received);
                        if total_for_call > cap {
                            return Err(TestStreamError::ByteLimitExceeded {
                                limit: cap,
                                received: total_for_call,
                            });
                        }
                    }
                    return Err(TestStreamError::ByteLimitExceeded {
                        limit: self.max_bytes,
                        received: self.bytes_read.saturating_add(received),
                    });
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn next_chunk_until(
        &mut self,
        deadline: tokio::time::Instant,
        configured_timeout: Duration,
        per_call_remaining_bytes: Option<usize>,
    ) -> Result<Option<Bytes>, TestStreamError> {
        if self.eof {
            return Ok(None);
        }

        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(TestStreamError::Timeout {
                    timeout: configured_timeout,
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            let frame_opt = tokio::time::timeout(remaining, self.body.frame())
                .await
                .map_err(|_| TestStreamError::Timeout {
                    timeout: configured_timeout,
                })?;

            let Some(frame_res) = frame_opt else {
                self.eof = true;
                return Ok(None);
            };
            let frame = frame_res.map_err(TestStreamError::BodyRead)?;
            let Ok(data) = frame.into_data() else {
                // Skip HTTP trailers and continue reading data frames.
                continue;
            };
            if data.is_empty() {
                continue;
            }
            if let Some(rem_cap) = per_call_remaining_bytes
                && data.len() > rem_cap
            {
                return Err(TestStreamError::ByteLimitExceeded {
                    limit: rem_cap,
                    received: data.len(),
                });
            }
            let new_total = self.bytes_read.saturating_add(data.len());
            if new_total > self.max_bytes {
                return Err(TestStreamError::ByteLimitExceeded {
                    limit: self.max_bytes,
                    received: new_total,
                });
            }
            self.bytes_read = new_total;
            return Ok(Some(data));
        }
    }
}
