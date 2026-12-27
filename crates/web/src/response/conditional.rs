//! Conditional ETag responses ([`ReplyWithEtag`], [`conditional_immutable_response`]) and
//! safe attachment download responses ([`attachment_response`]).

use std::future::Future;

use crate::protocol::disposition::format_content_disposition_attachment;
use crate::protocol::etag::{ConditionalMethod, IfNoneMatchOutcome, evaluate_if_none_match};
use crate::protocol::idempotency::IdempotencyMismatchPolicy;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use svrkit_core::{ApplicationError, IdempotentExecution};

use crate::response::ApiError;

/// Projects a protocol-agnostic [`IdempotentExecution`] outcome into `(receipt, replayed)` or an
/// HTTP `409`/`422` [`ApiError`] according to `mismatch_policy`.
pub fn project_idempotent_execution<R>(
    execution: IdempotentExecution<R>,
    mismatch_policy: IdempotencyMismatchPolicy,
) -> Result<(R, bool), ApiError> {
    match execution {
        IdempotentExecution::Executed(receipt) => Ok((receipt, false)),
        IdempotentExecution::Replayed(receipt) => Ok((receipt, true)),
        IdempotentExecution::Mismatch => Err(ApiError::new(mismatch_policy.to_application_error())),
    }
}

/// Header echoed when a response is replayed from an idempotency store.
pub const HEADER_IDEMPOTENCY_REPLAYED: &str = "idempotency-replayed";

/// Default `Cache-Control` for immutable public content-addressed representations (when no
/// `Cookie` or `Authorization` request header is present).
pub const DEFAULT_IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

/// Default `Cache-Control` for Cookie- or Authorization-personalized conditional representations.
pub const DEFAULT_COOKIE_CACHE_CONTROL: &str = "private, no-cache";

/// Structured JSON response supporting status codes, optional `ETag`, optional `Location`,
/// optional `Idempotency-Replayed: true`, and `Cache-Control` (defaults to `no-store`).
#[derive(Debug, Clone)]
pub struct Reply<T> {
    status: StatusCode,
    body: T,
    etag: Option<String>,
    location: Option<String>,
    idempotency_replayed: bool,
    cache_control: Option<String>,
}

impl<T> Reply<T> {
    /// Creates a JSON response with explicit `status` and `body`.
    #[must_use]
    pub fn new(status: StatusCode, body: T) -> Self {
        Self {
            status,
            body,
            etag: None,
            location: None,
            idempotency_replayed: false,
            cache_control: Some("no-store".to_owned()),
        }
    }

    /// Creates a `200 OK` JSON response.
    #[must_use]
    pub fn ok(body: T) -> Self {
        Self::new(StatusCode::OK, body)
    }

    /// Creates a `201 Created` JSON response.
    #[must_use]
    pub fn created(body: T) -> Self {
        Self::new(StatusCode::CREATED, body)
    }

    /// Attaches a raw `ETag` header value.
    #[must_use]
    pub fn with_etag(mut self, etag: impl Into<String>) -> Self {
        self.etag = Some(etag.into());
        self
    }

    /// Attaches a strong versioned `ETag` (`"v{version}"`).
    #[must_use]
    pub fn with_etag_version(mut self, version: u64) -> Self {
        self.etag = Some(format!("\"v{version}\""));
        self
    }

    /// Attaches a `Location` header (typically on `201 Created` responses).
    #[must_use]
    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    /// Marks whether this response was replayed from an idempotency store, attaching
    /// `Idempotency-Replayed: true` when `replayed` is `true`.
    #[must_use]
    pub const fn with_idempotency_replayed(mut self, replayed: bool) -> Self {
        self.idempotency_replayed = replayed;
        self
    }

    /// Enables or clears the default `Cache-Control: no-store` header.
    #[must_use]
    pub fn with_no_store(mut self, no_store: bool) -> Self {
        self.cache_control = no_store.then(|| "no-store".to_owned());
        self
    }

    /// Overrides the `Cache-Control` header value.
    #[must_use]
    pub fn with_cache_control(mut self, cache_control: impl Into<String>) -> Self {
        self.cache_control = Some(cache_control.into());
        self
    }

    /// Projects an [`IdempotentExecution`] outcome through `mismatch_policy` and constructs a
    /// [`Reply`] with `Idempotency-Replayed: true` attached automatically on replay.
    pub fn from_idempotent<R>(
        execution: IdempotentExecution<R>,
        mismatch_policy: IdempotencyMismatchPolicy,
        build: impl FnOnce(R) -> Self,
    ) -> Result<Self, ApiError> {
        let (receipt, replayed) = project_idempotent_execution(execution, mismatch_policy)?;
        Ok(build(receipt).with_idempotency_replayed(replayed))
    }
}

impl<T: Serialize> IntoResponse for Reply<T> {
    fn into_response(self) -> Response {
        let bytes = match serde_json::to_vec(&self.body) {
            Ok(bytes) => bytes,
            Err(err) => {
                return ApiError::new(ApplicationError::internal_with_source(err))
                    .with_no_store()
                    .into_response();
            }
        };

        let mut response = Response::new(Body::from(bytes));
        *response.status_mut() = self.status;

        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(etag) = &self.etag
            && let Ok(val) = HeaderValue::from_str(etag)
        {
            headers.insert(header::ETAG, val);
        }
        if let Some(loc) = &self.location
            && let Ok(val) = HeaderValue::from_str(loc)
        {
            headers.insert(header::LOCATION, val);
        }
        if self.idempotency_replayed {
            headers.insert(
                HeaderName::from_static(HEADER_IDEMPOTENCY_REPLAYED),
                HeaderValue::from_static("true"),
            );
        }
        if let Some(cc) = &self.cache_control
            && let Ok(val) = HeaderValue::from_str(cc)
        {
            headers.insert(header::CACHE_CONTROL, val);
        }

        response
    }
}

/// Structured JSON response with `ETag`, optional `Location`, optional `Idempotency-Replayed`,
/// and `Cache-Control` (defaults to `no-store`).
#[derive(Debug, Clone)]
pub struct ReplyWithEtag<T> {
    status: StatusCode,
    body: T,
    etag: String,
    location: Option<String>,
    idempotency_replayed: bool,
    cache_control: Option<String>,
}

impl<T> ReplyWithEtag<T> {
    /// Creates a response with explicit `status`, JSON `body`, and `ETag` string.
    #[must_use]
    pub fn new(status: StatusCode, body: T, etag: impl Into<String>) -> Self {
        Self {
            status,
            body,
            etag: etag.into(),
            location: None,
            idempotency_replayed: false,
            cache_control: Some("no-store".to_owned()),
        }
    }

    /// Creates a `200 OK` JSON response carrying `etag`.
    #[must_use]
    pub fn ok(body: T, etag: impl Into<String>) -> Self {
        Self::new(StatusCode::OK, body, etag)
    }

    /// Creates a `201 Created` JSON response carrying `etag`.
    #[must_use]
    pub fn created(body: T, etag: impl Into<String>) -> Self {
        Self::new(StatusCode::CREATED, body, etag)
    }

    /// Attaches a `Location` header (typically on `201 Created` responses).
    #[must_use]
    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    /// Marks whether this response was replayed from an idempotency store, attaching
    /// `Idempotency-Replayed: true` when `replayed` is `true`.
    #[must_use]
    pub const fn with_idempotency_replayed(mut self, replayed: bool) -> Self {
        self.idempotency_replayed = replayed;
        self
    }

    /// Enables or clears the default `Cache-Control: no-store` header.
    #[must_use]
    pub fn with_no_store(mut self, no_store: bool) -> Self {
        self.cache_control = no_store.then(|| "no-store".to_owned());
        self
    }

    /// Overrides the `Cache-Control` header value.
    #[must_use]
    pub fn with_cache_control(mut self, cache_control: impl Into<String>) -> Self {
        self.cache_control = Some(cache_control.into());
        self
    }

    /// Projects an [`IdempotentExecution`] outcome through `mismatch_policy` and constructs a
    /// [`ReplyWithEtag`] with `Idempotency-Replayed: true` attached automatically on replay.
    pub fn from_idempotent<R>(
        execution: IdempotentExecution<R>,
        mismatch_policy: IdempotencyMismatchPolicy,
        build: impl FnOnce(R) -> Self,
    ) -> Result<Self, ApiError> {
        let (receipt, replayed) = project_idempotent_execution(execution, mismatch_policy)?;
        Ok(build(receipt).with_idempotency_replayed(replayed))
    }
}

impl<T: Serialize> IntoResponse for ReplyWithEtag<T> {
    fn into_response(self) -> Response {
        let bytes = match serde_json::to_vec(&self.body) {
            Ok(bytes) => bytes,
            Err(err) => {
                return ApiError::new(ApplicationError::internal_with_source(err))
                    .with_no_store()
                    .into_response();
            }
        };

        let mut response = Response::new(Body::from(bytes));
        *response.status_mut() = self.status;

        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Ok(val) = HeaderValue::from_str(&self.etag) {
            headers.insert(header::ETAG, val);
        }
        if let Some(loc) = &self.location
            && let Ok(val) = HeaderValue::from_str(loc)
        {
            headers.insert(header::LOCATION, val);
        }
        if self.idempotency_replayed {
            headers.insert(
                HeaderName::from_static(HEADER_IDEMPOTENCY_REPLAYED),
                HeaderValue::from_static("true"),
            );
        }
        if let Some(cc) = &self.cache_control
            && let Ok(val) = HeaderValue::from_str(cc)
        {
            headers.insert(header::CACHE_CONTROL, val);
        }

        response
    }
}

/// Evaluates RFC 9110 §13.1.2 `If-None-Match` preconditions for an immutable / ETag-backed
/// representation without invoking `load_body` on `304 Not Modified`, `HEAD`, or `412`.
///
/// - Malformed or non-UTF8 `If-None-Match` -> `400 INVALID_IF_NONE_MATCH`
/// - Matching `If-None-Match` on `GET`/`HEAD` -> `304 Not Modified` (`load_body` skipped); sets
///   `Content-Length` when `content_length` is `Some(len)` (never fabricates `0`)
/// - Matching `If-None-Match` on non-`GET`/`HEAD` -> `412 PRECONDITION_FAILED` (`load_body` skipped)
/// - Non-matching `HEAD` -> `200 OK` with metadata headers and empty body (`load_body` skipped)
/// - Non-matching `GET` -> calls `load_body().await` and returns `200 OK` with payload.
///
/// When `cache_control` is `None`:
/// - Requests carrying `Cookie` or `Authorization` default to `private, no-cache` with matching
///   `Vary` (`Cookie` / `Authorization`) to avoid caching personalized resources publicly.
/// - Requests without `Cookie` or `Authorization` default to [`DEFAULT_IMMUTABLE_CACHE_CONTROL`].
/// - Pass `Some(DEFAULT_IMMUTABLE_CACHE_CONTROL)` (or another explicit directive) to opt public
///   resources into public caching regardless of ambient request headers.
pub async fn conditional_immutable_response<F, Fut, E>(
    method: &Method,
    headers: &HeaderMap,
    etag: &str,
    content_type: &str,
    content_length: Option<u64>,
    cache_control: Option<&str>,
    load_body: F,
) -> Result<Response, ApiError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Bytes, E>>,
    E: Into<ApiError>,
{
    let (cc_val, vary) = match cache_control {
        Some(explicit) => (explicit, None),
        None => {
            let has_cookie = headers.contains_key(header::COOKIE);
            let has_auth = headers.contains_key(header::AUTHORIZATION);
            match (has_cookie, has_auth) {
                (true, true) => (DEFAULT_COOKIE_CACHE_CONTROL, Some("Authorization, Cookie")),
                (false, true) => (DEFAULT_COOKIE_CACHE_CONTROL, Some("Authorization")),
                (true, false) => (DEFAULT_COOKIE_CACHE_CONTROL, Some("Cookie")),
                (false, false) => (DEFAULT_IMMUTABLE_CACHE_CONTROL, None),
            }
        }
    };

    evaluate_conditional_response(
        ConditionalSpec {
            method,
            headers,
            etag,
            content_type,
            content_length,
            cache_control: cc_val,
            vary,
        },
        load_body,
    )
    .await
}

/// Evaluates RFC 9110 §13.1.2 `If-None-Match` preconditions for a Cookie-authenticated resource,
/// setting `Cache-Control: private, no-cache` and `Vary: Cookie` on `304`, `GET`, and `HEAD`.
///
/// Never calls `load_body` on `304 Not Modified`, `HEAD`, or `412 Precondition Failed`, and emits
/// `Content-Length: {content_length}` on `304` and `HEAD` (never fabricating `0` from the empty
/// `304` body).
pub async fn conditional_cookie_response<F, Fut, E>(
    method: &Method,
    headers: &HeaderMap,
    etag: &str,
    content_type: &str,
    content_length: u64,
    load_body: F,
) -> Result<Response, ApiError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Bytes, E>>,
    E: Into<ApiError>,
{
    evaluate_conditional_response(
        ConditionalSpec {
            method,
            headers,
            etag,
            content_type,
            content_length: Some(content_length),
            cache_control: DEFAULT_COOKIE_CACHE_CONTROL,
            vary: Some("Cookie"),
        },
        load_body,
    )
    .await
}

struct ConditionalSpec<'a> {
    method: &'a Method,
    headers: &'a HeaderMap,
    etag: &'a str,
    content_type: &'a str,
    content_length: Option<u64>,
    cache_control: &'a str,
    vary: Option<&'a str>,
}

async fn evaluate_conditional_response<F, Fut, E>(
    spec: ConditionalSpec<'_>,
    load_body: F,
) -> Result<Response, ApiError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Bytes, E>>,
    E: Into<ApiError>,
{
    let ConditionalSpec {
        method,
        headers,
        etag,
        content_type,
        content_length,
        cache_control,
        vary,
    } = spec;
    let mut if_none_match = Vec::new();
    for val in headers.get_all(header::IF_NONE_MATCH) {
        let s = val.to_str().map_err(|_| {
            ApiError::new(ApplicationError::bad_request(
                "INVALID_IF_NONE_MATCH",
                "Invalid If-None-Match header",
            ))
        })?;
        if_none_match.push(s);
    }

    let cond_method = ConditionalMethod::from_method_str(method.as_str());
    let outcome =
        evaluate_if_none_match(&if_none_match, Some(etag), cond_method).map_err(|_| {
            ApiError::new(ApplicationError::bad_request(
                "INVALID_IF_NONE_MATCH",
                "Malformed If-None-Match header",
            ))
        })?;

    match outcome {
        IfNoneMatchOutcome::PreconditionFailed => {
            Err(ApiError::new(ApplicationError::precondition_failed(
                "PRECONDITION_FAILED",
                "If-None-Match precondition failed",
            )))
        }
        IfNoneMatchOutcome::NotModified => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NOT_MODIFIED;
            insert_etag_cache_vary(response.headers_mut(), etag, cache_control, vary);
            if let Some(len) = content_length
                && let Ok(val) = HeaderValue::from_str(&len.to_string())
            {
                response.headers_mut().insert(header::CONTENT_LENGTH, val);
            }
            Ok(response)
        }
        IfNoneMatchOutcome::Proceed => {
            if *method == Method::HEAD {
                let mut response = Response::new(Body::empty());
                *response.status_mut() = StatusCode::OK;
                insert_representation_headers(
                    response.headers_mut(),
                    content_type,
                    etag,
                    cache_control,
                    vary,
                    content_length,
                );
                return Ok(response);
            }

            let body = load_body().await.map_err(Into::into)?;
            let len = u64::try_from(body.len()).ok();
            let mut response = Response::new(Body::from(body));
            *response.status_mut() = StatusCode::OK;
            insert_representation_headers(
                response.headers_mut(),
                content_type,
                etag,
                cache_control,
                vary,
                len.or(content_length),
            );
            Ok(response)
        }
    }
}

fn insert_etag_cache_vary(
    headers: &mut HeaderMap,
    etag: &str,
    cache_control: &str,
    vary: Option<&str>,
) {
    if let Ok(val) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, val);
    }
    if let Ok(val) = HeaderValue::from_str(cache_control) {
        headers.insert(header::CACHE_CONTROL, val);
    }
    if let Some(vary_val) = vary
        && let Ok(val) = HeaderValue::from_str(vary_val)
    {
        headers.insert(header::VARY, val);
    }
}

fn insert_representation_headers(
    headers: &mut HeaderMap,
    content_type: &str,
    etag: &str,
    cache_control: &str,
    vary: Option<&str>,
    content_length: Option<u64>,
) {
    let ct = HeaderValue::from_str(content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, ct);
    insert_etag_cache_vary(headers, etag, cache_control, vary);
    if let Some(len) = content_length
        && let Ok(val) = HeaderValue::from_str(&len.to_string())
    {
        headers.insert(header::CONTENT_LENGTH, val);
    }
}

/// Builds a safe file download response with RFC 5987 `Content-Disposition: attachment`,
/// `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
#[must_use]
pub fn attachment_response(
    filename: &str,
    fallback_ext: Option<&str>,
    content_type: &str,
    body: impl Into<Body>,
) -> Response {
    let disposition = format_content_disposition_attachment(filename, fallback_ext);
    let mut response = Response::new(body.into());
    *response.status_mut() = StatusCode::OK;

    let headers = response.headers_mut();
    let ct = HeaderValue::from_str(content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, ct);
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Builds a safe file download response from [`Bytes`], additionally setting `Content-Length`.
#[must_use]
pub fn attachment_bytes_response(
    filename: &str,
    fallback_ext: Option<&str>,
    content_type: &str,
    bytes: Bytes,
) -> Response {
    let len = bytes.len();
    let mut response = attachment_response(filename, fallback_ext, content_type, Body::from(bytes));
    if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
        response.headers_mut().insert(header::CONTENT_LENGTH, val);
    }
    response
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::body::to_bytes;

    use super::*;

    #[tokio::test]
    async fn reply_with_etag_sets_status_headers_and_body() {
        let resp = ReplyWithEtag::created(serde_json::json!({"id": "ord-1"}), "\"rev-3\"")
            .with_location("/v1/orders/ord-1")
            .with_idempotency_replayed(true)
            .into_response();

        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            resp.headers().get(header::ETAG),
            Some(&HeaderValue::from_static("\"rev-3\""))
        );
        assert_eq!(
            resp.headers().get(header::LOCATION),
            Some(&HeaderValue::from_static("/v1/orders/ord-1"))
        );
        assert_eq!(
            resp.headers().get(HEADER_IDEMPOTENCY_REPLAYED),
            Some(&HeaderValue::from_static("true"))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        let bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["id"], "ord-1");
    }

    #[tokio::test]
    async fn conditional_immutable_response_skips_body_read_on_304_head_and_412() {
        let reads = Arc::new(AtomicUsize::new(0));
        let etag = "\"sha256:0123456789abcdef\"";

        // 1. Matching weak If-None-Match on GET -> 304 without calling load_body.
        let mut headers = HeaderMap::new();
        headers.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("W/\"sha256:0123456789abcdef\""),
        );
        let r304 = conditional_immutable_response(
            &Method::GET,
            &headers,
            etag,
            "application/octet-stream",
            Some(5),
            None,
            {
                let reads = Arc::clone(&reads);
                move || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<Bytes, ApiError>(Bytes::from_static(b"hello"))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            r304.headers().get(header::CONTENT_LENGTH),
            Some(&HeaderValue::from_static("5"))
        );
        assert_eq!(
            r304.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static(DEFAULT_IMMUTABLE_CACHE_CONTROL))
        );
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // 1b. Matching If-None-Match with unknown length (None) -> 304 must NOT fabricate Content-Length: 0.
        let r304_no_len = conditional_immutable_response(
            &Method::GET,
            &headers,
            etag,
            "application/octet-stream",
            None,
            None,
            {
                let reads = Arc::clone(&reads);
                move || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<Bytes, ApiError>(Bytes::from_static(b"hello"))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(r304_no_len.status(), StatusCode::NOT_MODIFIED);
        assert!(r304_no_len.headers().get(header::CONTENT_LENGTH).is_none());
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // 2. Non-matching HEAD -> 200 with metadata headers, empty body, load_body skipped.
        let rhead = conditional_immutable_response(
            &Method::HEAD,
            &HeaderMap::new(),
            etag,
            "text/plain",
            Some(5),
            None,
            {
                let reads = Arc::clone(&reads);
                move || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<Bytes, ApiError>(Bytes::from_static(b"hello"))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(rhead.status(), StatusCode::OK);
        assert_eq!(
            rhead.headers().get(header::CONTENT_LENGTH),
            Some(&HeaderValue::from_static("5"))
        );
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // 3. Matching If-None-Match on PUT -> 412, load_body skipped.
        let err412 = conditional_immutable_response(
            &Method::PUT,
            &headers,
            etag,
            "text/plain",
            Some(5),
            None,
            {
                let reads = Arc::clone(&reads);
                move || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<Bytes, ApiError>(Bytes::from_static(b"hello"))
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err412.status(), StatusCode::PRECONDITION_FAILED);
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // 4. Non-matching GET -> calls load_body exactly once.
        let r200 = conditional_immutable_response(
            &Method::GET,
            &HeaderMap::new(),
            etag,
            "text/plain",
            Some(5),
            None,
            {
                let reads = Arc::clone(&reads);
                move || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<Bytes, ApiError>(Bytes::from_static(b"hello"))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(r200.status(), StatusCode::OK);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        let bytes = to_bytes(r200.into_body(), 64).await.unwrap();
        assert_eq!(&bytes[..], b"hello");
    }

    #[tokio::test]
    async fn conditional_cookie_and_default_auth_cache_safety() {
        let reads = Arc::new(AtomicUsize::new(0));
        let etag = "\"sha256:fedcba9876543210\"";

        // 1. conditional_cookie_response on 304: private, no-cache + Vary: Cookie + true Content-Length (never 0)
        let mut match_hdrs = HeaderMap::new();
        match_hdrs.insert(header::COOKIE, HeaderValue::from_static("__Host-sid=abc"));
        match_hdrs.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static(", \"other\", , \"sha256:fedcba9876543210\","),
        );
        let r304 =
            conditional_cookie_response(&Method::GET, &match_hdrs, etag, "image/png", 1234, {
                let reads = Arc::clone(&reads);
                move || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<Bytes, ApiError>(Bytes::from(vec![0u8; 1234]))
                }
            })
            .await
            .unwrap();
        assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            r304.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("private, no-cache"))
        );
        assert_eq!(
            r304.headers().get(header::VARY),
            Some(&HeaderValue::from_static("Cookie"))
        );
        assert_eq!(
            r304.headers().get(header::CONTENT_LENGTH),
            Some(&HeaderValue::from_static("1234"))
        );
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // 2. conditional_cookie_response on HEAD & GET
        let rhead =
            conditional_cookie_response(&Method::HEAD, &HeaderMap::new(), etag, "image/png", 5, {
                let reads = Arc::clone(&reads);
                move || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<Bytes, ApiError>(Bytes::from_static(b"hello"))
                }
            })
            .await
            .unwrap();
        assert_eq!(rhead.status(), StatusCode::OK);
        assert_eq!(
            rhead.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("private, no-cache"))
        );
        assert_eq!(
            rhead.headers().get(header::VARY),
            Some(&HeaderValue::from_static("Cookie"))
        );
        assert_eq!(
            rhead.headers().get(header::CONTENT_LENGTH),
            Some(&HeaderValue::from_static("5"))
        );
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        let rget =
            conditional_cookie_response(&Method::GET, &HeaderMap::new(), etag, "image/png", 5, {
                let reads = Arc::clone(&reads);
                move || async move {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<Bytes, ApiError>(Bytes::from_static(b"hello"))
                }
            })
            .await
            .unwrap();
        assert_eq!(rget.status(), StatusCode::OK);
        assert_eq!(
            rget.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("private, no-cache"))
        );
        assert_eq!(
            rget.headers().get(header::VARY),
            Some(&HeaderValue::from_static("Cookie"))
        );
        assert_eq!(reads.load(Ordering::SeqCst), 1);

        // 3. conditional_immutable_response with cache_control=None + Cookie/Authorization avoids public immutable
        let mut cookie_hdrs = HeaderMap::new();
        cookie_hdrs.insert(header::COOKIE, HeaderValue::from_static("__Host-sid=xyz"));
        let r_cookie_default = conditional_immutable_response(
            &Method::HEAD,
            &cookie_hdrs,
            etag,
            "application/octet-stream",
            Some(9),
            None,
            || async { Ok::<Bytes, ApiError>(Bytes::new()) },
        )
        .await
        .unwrap();
        assert_eq!(
            r_cookie_default.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("private, no-cache"))
        );
        assert_eq!(
            r_cookie_default.headers().get(header::VARY),
            Some(&HeaderValue::from_static("Cookie"))
        );

        let mut auth_hdrs = HeaderMap::new();
        auth_hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret"),
        );
        let r_auth_default = conditional_immutable_response(
            &Method::HEAD,
            &auth_hdrs,
            etag,
            "application/octet-stream",
            Some(9),
            None,
            || async { Ok::<Bytes, ApiError>(Bytes::new()) },
        )
        .await
        .unwrap();
        assert_eq!(
            r_auth_default.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("private, no-cache"))
        );
        assert_eq!(
            r_auth_default.headers().get(header::VARY),
            Some(&HeaderValue::from_static("Authorization"))
        );

        // Explicit public cache_control remains opt-in even when Cookie is present
        let r_explicit_public = conditional_immutable_response(
            &Method::HEAD,
            &cookie_hdrs,
            etag,
            "application/octet-stream",
            Some(9),
            Some(DEFAULT_IMMUTABLE_CACHE_CONTROL),
            || async { Ok::<Bytes, ApiError>(Bytes::new()) },
        )
        .await
        .unwrap();
        assert_eq!(
            r_explicit_public.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static(DEFAULT_IMMUTABLE_CACHE_CONTROL))
        );
    }

    #[tokio::test]
    async fn attachment_response_sets_safe_headers() {
        let resp = attachment_bytes_response(
            "../evil\r\nheader.csv",
            Some("csv"),
            "text/csv",
            Bytes::from_static(b"a,b\n1,2\n"),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_LENGTH),
            Some(&HeaderValue::from_static("8"))
        );
        let disp = resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(disp.starts_with("attachment; filename=\""));
        assert!(!disp.contains('\r'));
        assert!(!disp.contains('\n'));
    }
}
