//! Policy-driven `Idempotency-Key` Axum extractors reusing [`svrkit_core::IdempotencyPolicy`]
//! via request extensions (zero `tokio::task_local!`).

use std::ops::{Deref, DerefMut};
use std::task::{Context, Poll};

use crate::protocol::IdempotencyMismatchPolicy;
use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, MatchedPath, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_core::{
    ApplicationError, IdempotencyKey, IdempotencyKeyError, IdempotencyPolicy, IdempotentExecution,
    RequestDigest,
};
use tower::{Layer, Service};

use crate::extract::body::is_length_limit_error;
use crate::extract::headers::{HEADER_IDEMPOTENCY_KEY, SingleHeaderError, single_header};
use crate::response::{ApiError, Reply, project_idempotent_execution};

fn missing_idempotency_key_error() -> ApiError {
    ApiError::new(ApplicationError::bad_request(
        "IDEMPOTENCY_KEY_REQUIRED",
        "Idempotency-Key header is required",
    ))
}

/// Extracts and validates an optional `Idempotency-Key` header against `policy`.
///
/// - Duplicate header -> `400 DUPLICATE_IDEMPOTENCY_KEY` (never echoes raw header value)
/// - Non-ASCII / invalid header text -> `400 INVALID_IDEMPOTENCY_KEY` (never echoes raw value)
/// - Missing header when `policy.required == true` -> `400 IDEMPOTENCY_KEY_REQUIRED`
/// - Empty, overlong, or disallowed characters -> `400 INVALID_IDEMPOTENCY_KEY`
pub fn extract_idempotency_key(
    headers: &HeaderMap,
    policy: IdempotencyPolicy,
) -> Result<Option<IdempotencyKey>, ApiError> {
    let raw = match single_header(headers, HEADER_IDEMPOTENCY_KEY) {
        Ok(val) => val,
        Err(SingleHeaderError::Duplicate) => {
            return Err(ApiError::new(
                ApplicationError::bad_request(
                    "DUPLICATE_IDEMPOTENCY_KEY",
                    "Duplicate Idempotency-Key header",
                )
                .with_detail("At most one Idempotency-Key header is permitted"),
            ));
        }
        Err(SingleHeaderError::InvalidText) => {
            return Err(ApiError::new(
                ApplicationError::bad_request(
                    "INVALID_IDEMPOTENCY_KEY",
                    "Invalid Idempotency-Key header",
                )
                .with_detail("Idempotency-Key header must be valid ASCII"),
            ));
        }
    };

    let trimmed = raw.map(|s| s.trim_matches(|c: char| matches!(c, ' ' | '\t')));
    policy.parse_optional_key(trimmed).map_err(|err| match err {
        IdempotencyKeyError::Missing => missing_idempotency_key_error(),
        other => ApiError::from(other),
    })
}

/// Policy-driven `Idempotency-Key` extractor consulting the [`IdempotencyPolicy`] injected into
/// request extensions (defaulting to [`IdempotencyPolicy::OPTIONAL_128_PRINTABLE`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedIdempotencyKey(pub Option<IdempotencyKey>);

impl ExtractedIdempotencyKey {
    /// Unwraps the optional validated [`IdempotencyKey`].
    #[must_use]
    pub fn into_inner(self) -> Option<IdempotencyKey> {
        self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ExtractedIdempotencyKey {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let policy = parts
            .extensions
            .get::<IdempotencyPolicy>()
            .copied()
            .unwrap_or(IdempotencyPolicy::OPTIONAL_128_PRINTABLE);
        extract_idempotency_key(&parts.headers, policy).map(Self)
    }
}

/// Optional `Idempotency-Key` extractor (defaults to [`IdempotencyPolicy::OPTIONAL_128_PRINTABLE`],
/// or uses any layered [`IdempotencyPolicy`] with `required = false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalIdempotencyKey(pub Option<IdempotencyKey>);

impl OptionalIdempotencyKey {
    /// Unwraps the optional validated [`IdempotencyKey`].
    #[must_use]
    pub fn into_inner(self) -> Option<IdempotencyKey> {
        self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for OptionalIdempotencyKey {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let policy = parts
            .extensions
            .get::<IdempotencyPolicy>()
            .copied()
            .unwrap_or(IdempotencyPolicy::OPTIONAL_128_PRINTABLE)
            .with_required(false);
        extract_idempotency_key(&parts.headers, policy).map(Self)
    }
}

/// Required `Idempotency-Key` extractor (defaults to [`IdempotencyPolicy::REQUIRED_160_SAFE`],
/// or uses any layered [`IdempotencyPolicy`] with `required = true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredIdempotencyKey(pub IdempotencyKey);

impl RequiredIdempotencyKey {
    /// Unwraps the validated [`IdempotencyKey`].
    #[must_use]
    pub fn into_inner(self) -> IdempotencyKey {
        self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RequiredIdempotencyKey {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let policy = parts
            .extensions
            .get::<IdempotencyPolicy>()
            .copied()
            .unwrap_or(IdempotencyPolicy::REQUIRED_160_SAFE)
            .with_required(true);
        let key = extract_idempotency_key(&parts.headers, policy)?
            .ok_or_else(missing_idempotency_key_error)?;
        Ok(Self(key))
    }
}

/// Extractor reading the route-configured [`IdempotencyMismatchPolicy`] from request extensions
/// (defaulting to [`IdempotencyMismatchPolicy::Conflict409`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractedIdempotencyMismatchPolicy(pub IdempotencyMismatchPolicy);

impl ExtractedIdempotencyMismatchPolicy {
    /// Unwraps the [`IdempotencyMismatchPolicy`].
    #[must_use]
    pub const fn into_inner(self) -> IdempotencyMismatchPolicy {
        self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ExtractedIdempotencyMismatchPolicy {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let policy = parts
            .extensions
            .get::<IdempotencyMismatchPolicy>()
            .copied()
            .unwrap_or_default();
        Ok(Self(policy))
    }
}

/// Tower [`Layer`] injecting an [`IdempotencyPolicy`] into request extensions for downstream
/// [`ExtractedIdempotencyKey`], [`OptionalIdempotencyKey`], and [`RequiredIdempotencyKey`].
#[derive(Debug, Clone, Copy)]
pub struct IdempotencyPolicyLayer {
    policy: IdempotencyPolicy,
}

impl IdempotencyPolicyLayer {
    /// Creates an [`IdempotencyPolicyLayer`] with `policy`.
    #[must_use]
    pub const fn new(policy: IdempotencyPolicy) -> Self {
        Self { policy }
    }
}

impl<S> Layer<S> for IdempotencyPolicyLayer {
    type Service = IdempotencyPolicyService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        IdempotencyPolicyService {
            inner,
            policy: self.policy,
        }
    }
}

/// Service produced by [`IdempotencyPolicyLayer`].
#[derive(Debug, Clone)]
pub struct IdempotencyPolicyService<S> {
    inner: S,
    policy: IdempotencyPolicy,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for IdempotencyPolicyService<S>
where
    S: Service<axum::http::Request<ReqBody>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: axum::http::Request<ReqBody>) -> Self::Future {
        req.extensions_mut().insert(self.policy);
        self.inner.call(req)
    }
}

/// Zero-allocation Tower [`Layer`] attaching an [`IdempotencyMismatchPolicy`] to request
/// extensions (extracted via [`ExtractedIdempotencyMismatchPolicy`]).
#[derive(Debug, Clone, Copy)]
pub struct IdempotencyMismatchPolicyLayer {
    policy: IdempotencyMismatchPolicy,
}

impl IdempotencyMismatchPolicyLayer {
    /// Creates an [`IdempotencyMismatchPolicyLayer`] with `policy`.
    #[must_use]
    pub const fn new(policy: IdempotencyMismatchPolicy) -> Self {
        Self { policy }
    }
}

impl<S> Layer<S> for IdempotencyMismatchPolicyLayer {
    type Service = IdempotencyMismatchPolicyService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        IdempotencyMismatchPolicyService {
            inner,
            policy: self.policy,
        }
    }
}

/// Zero-allocation service produced by [`IdempotencyMismatchPolicyLayer`].
#[derive(Debug, Clone)]
pub struct IdempotencyMismatchPolicyService<S> {
    inner: S,
    policy: IdempotencyMismatchPolicy,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for IdempotencyMismatchPolicyService<S>
where
    S: Service<axum::http::Request<ReqBody>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: axum::http::Request<ReqBody>) -> Self::Future {
        req.extensions_mut().insert(self.policy);
        self.inner.call(req)
    }
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(ct) = headers.get(header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(raw) = ct.to_str() else {
        return false;
    };
    let mime = raw.split(';').next().unwrap_or("").trim();
    mime.eq_ignore_ascii_case("application/json")
        || (mime.len() > 5
            && mime.to_ascii_lowercase().starts_with("application/")
            && mime.to_ascii_lowercase().ends_with("+json"))
}

/// All-in-one HTTP idempotency & JSON body extractor binding `(Method, MatchedPath,
/// Idempotency-Key, IdempotencyMismatchPolicy, canonical JSON RequestDigest)` alongside the
/// deserialized JSON body `T`.
///
/// Respects the route's layered [`IdempotencyPolicy`] (defaulting to
/// [`IdempotencyPolicy::OPTIONAL_128_PRINTABLE`]) and [`IdempotencyMismatchPolicy`] (defaulting
/// to [`IdempotencyMismatchPolicy::Rejected422`]), enforces `Content-Type: application/json`
/// (`415`), honors request body limits (`413`), and maps malformed JSON to sanitized
/// `400 INVALID_JSON`.
#[derive(Debug, Clone)]
pub struct Idempotent<T> {
    operation: String,
    key: Option<IdempotencyKey>,
    mismatch_policy: IdempotencyMismatchPolicy,
    digest: RequestDigest,
    body: T,
}

impl<T> Idempotent<T> {
    /// Returns the canonical HTTP operation scope (`"<METHOD> <matched_route>"`).
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Returns the validated `Idempotency-Key`, if present.
    #[must_use]
    pub const fn key(&self) -> Option<&IdempotencyKey> {
        self.key.as_ref()
    }

    /// Returns the effective [`IdempotencyMismatchPolicy`] for this route.
    #[must_use]
    pub const fn mismatch_policy(&self) -> IdempotencyMismatchPolicy {
        self.mismatch_policy
    }

    /// Returns the canonical JSON SHA-256 [`RequestDigest`] of the parsed body `T`, matching
    /// `svrkit-db`'s `idempotent_write_tx` digest algorithm identically.
    #[must_use]
    pub const fn digest(&self) -> &RequestDigest {
        &self.digest
    }

    /// Returns the 64-character lowercase hex canonical JSON SHA-256 digest of `T`.
    #[must_use]
    pub fn body_sha256(&self) -> &str {
        self.digest.as_str()
    }

    /// Borrows the deserialized JSON body `T`.
    #[must_use]
    pub const fn body(&self) -> &T {
        &self.body
    }

    /// Unwraps the deserialized JSON body `T`.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.body
    }

    /// Projects a database [`IdempotentExecution`] outcome using this route's extracted
    /// [`IdempotencyMismatchPolicy`], returning `(receipt, replayed)` or a `409`/`422` [`ApiError`].
    pub fn project<R>(&self, execution: IdempotentExecution<R>) -> Result<(R, bool), ApiError> {
        project_idempotent_execution(execution, self.mismatch_policy)
    }

    /// Projects a database [`IdempotentExecution`] outcome directly into a [`Reply<B>`] with
    /// `Idempotency-Replayed: true` attached automatically on replay.
    pub fn reply<R, B>(
        &self,
        execution: IdempotentExecution<R>,
        build: impl FnOnce(R) -> Reply<B>,
    ) -> Result<Reply<B>, ApiError> {
        Reply::from_idempotent(execution, self.mismatch_policy, build)
    }
}

impl<T> Deref for Idempotent<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.body
    }
}

impl<T> DerefMut for Idempotent<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.body
    }
}

impl<S, T> FromRequest<S> for Idempotent<T>
where
    S: Send + Sync,
    T: Serialize + DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, body) = req.into_parts();
        if !is_json_content_type(&parts.headers) {
            return Err(ApiError::new(
                ApplicationError::unsupported_media_type(
                    "UNSUPPORTED_MEDIA_TYPE",
                    "Unsupported Media Type",
                )
                .with_detail("Expected Content-Type: application/json"),
            ));
        }

        let policy = parts
            .extensions
            .get::<IdempotencyPolicy>()
            .copied()
            .unwrap_or(IdempotencyPolicy::OPTIONAL_128_PRINTABLE);
        let key = extract_idempotency_key(&parts.headers, policy)?;
        let mismatch_policy = parts
            .extensions
            .get::<IdempotencyMismatchPolicy>()
            .copied()
            .unwrap_or_default();

        let route = MatchedPath::from_request_parts(&mut parts, state)
            .await
            .map_or_else(|_| parts.uri.path().to_owned(), |mp| mp.as_str().to_owned());
        let operation = format!("{} {route}", parts.method.as_str());

        let req = Request::from_parts(parts, body);
        let raw = Bytes::from_request(req, state).await.map_err(|rej| {
            if rej.status() == StatusCode::PAYLOAD_TOO_LARGE || is_length_limit_error(&rej) {
                ApiError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
                    .with_detail("Request body exceeds configured byte limit")
            } else {
                ApiError::bad_request("INVALID_JSON", "Invalid JSON request body")
                    .with_detail("Failed to read request body")
            }
        })?;

        let parsed: T = serde_json::from_slice(&raw).map_err(|err| {
            ApiError::new(
                ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                    .with_detail("Request body is not valid JSON or does not match expected schema")
                    .with_source(err),
            )
        })?;
        let digest = RequestDigest::from_canonical_json(&parsed).map_err(|err| {
            ApiError::new(
                ApplicationError::internal("DIGEST_ERROR", "Internal Server Error")
                    .with_source(err),
            )
        })?;

        Ok(Self {
            operation,
            key,
            mismatch_policy,
            digest,
            body: parsed,
        })
    }
}
