//! Policy-driven `Idempotency-Key` Axum extractors reusing [`svrkit_core::IdempotencyPolicy`].

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::request::Parts;
use svrkit_core::{ApplicationError, IdempotencyKey, IdempotencyKeyError, IdempotencyPolicy};
use svrkit_http::IdempotencyMismatchPolicy;
use tower::{Layer, Service};

use crate::headers::{HEADER_IDEMPOTENCY_KEY, SingleHeaderError, single_header};
use crate::response::ApiError;

fn missing_idempotency_key_error() -> ApiError {
    ApiError::new(ApplicationError::bad_request(
        "IDEMPOTENCY_KEY_REQUIRED",
        "Idempotency-Key header is required",
    ))
}

/// Extracts and validates an optional `Idempotency-Key` header against `policy`.
///
/// Leading and trailing HTTP OWS (`SP` / `HTAB`) are stripped before validation while internal
/// spaces are preserved for [`svrkit_core::IdempotencyKeyCharset::PrintableAscii`] and whitespace-
/// only values are rejected.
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

tokio::task_local! {
    /// Active per-request [`IdempotencyMismatchPolicy`] scoped by [`IdempotencyMismatchPolicyLayer`].
    pub static CURRENT_IDEMPOTENCY_MISMATCH_POLICY: IdempotencyMismatchPolicy;
}

/// Returns the active route/router-scoped [`IdempotencyMismatchPolicy`], defaulting to
/// [`IdempotencyMismatchPolicy::Conflict409`].
#[must_use]
pub fn current_idempotency_mismatch_policy() -> IdempotencyMismatchPolicy {
    CURRENT_IDEMPOTENCY_MISMATCH_POLICY
        .try_with(|policy| *policy)
        .unwrap_or_default()
}

/// Tower [`Layer`] attaching an [`IdempotencyMismatchPolicy`] to both request extensions and the
/// active task-local scope so handlers using [`crate::response::ReplyWithEtag::from_idempotent_auto`]
/// do not need to carry HTTP mismatch policies inside `AppState`.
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

/// Service produced by [`IdempotencyMismatchPolicyLayer`].
#[derive(Debug, Clone)]
pub struct IdempotencyMismatchPolicyService<S> {
    inner: S,
    policy: IdempotencyMismatchPolicy,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for IdempotencyMismatchPolicyService<S>
where
    S: Service<axum::http::Request<ReqBody>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: axum::http::Request<ReqBody>) -> Self::Future {
        let policy = self.policy;
        req.extensions_mut().insert(policy);
        let fut = self.inner.call(req);
        Box::pin(CURRENT_IDEMPOTENCY_MISMATCH_POLICY.scope(policy, fut))
    }
}
