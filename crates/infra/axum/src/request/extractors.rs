//! Problem-JSON Axum 0.8 extractors: [`Json`], [`Query`], [`Path`], and [`ParsedJson`].

use core::fmt;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;
use svrkit_core::ApplicationError;

use crate::middleware::admission::is_length_limit_error;
use crate::response::ApiError;

/// Local Problem-JSON [`axum::Json`] extractor mapping invalid media type -> `415`, oversized body
/// -> `413`, and malformed/incompatible JSON -> `400 INVALID_JSON`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Json<T>(pub T);

impl<T> Json<T> {
    /// Unwraps the inner deserialized value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Json<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Json<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S, T> FromRequest<S> for Json<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        axum::Json::<T>::from_request(req, state)
            .await
            .map(|axum::Json(value)| Self(value))
            .map_err(map_json_rejection)
    }
}

fn map_json_rejection(rejection: JsonRejection) -> ApiError {
    match rejection {
        JsonRejection::MissingJsonContentType(_) => ApiError::new(
            ApplicationError::unsupported_media_type(
                "UNSUPPORTED_MEDIA_TYPE",
                "Unsupported Media Type",
            )
            .with_detail("Expected Content-Type: application/json"),
        ),
        JsonRejection::BytesRejection(bytes_rej) => {
            if bytes_rej.status() == StatusCode::PAYLOAD_TOO_LARGE
                || is_length_limit_error(&bytes_rej)
            {
                ApiError::new(
                    ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
                        .with_detail("Request body exceeds configured byte limit"),
                )
            } else {
                ApiError::new(
                    ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                        .with_detail(bytes_rej.body_text()),
                )
            }
        }
        JsonRejection::JsonSyntaxError(err) => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail(err.body_text()),
        ),
        JsonRejection::JsonDataError(err) => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail(err.body_text()),
        ),
        other => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail(other.body_text()),
        ),
    }
}

/// Local Problem-JSON [`axum::extract::Query`] extractor mapping query errors to
/// `400 INVALID_QUERY`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Query<T>(pub T);

impl<T> Query<T> {
    /// Unwraps the inner deserialized query struct.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Query<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Query<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S, T> FromRequestParts<S> for Query<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Query::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(value)| Self(value))
            .map_err(map_query_rejection)
    }
}

fn map_query_rejection(rejection: QueryRejection) -> ApiError {
    ApiError::new(
        ApplicationError::bad_request("INVALID_QUERY", "Invalid query parameters")
            .with_detail(rejection.body_text()),
    )
}

/// Local Problem-JSON [`axum::extract::Path`] extractor mapping path deserialization errors to
/// `400 INVALID_PATH` and route-definition mismatches to fail-closed `500`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Path<T>(pub T);

impl<T> Path<T> {
    /// Unwraps the inner deserialized path parameters.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Path<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Path<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S, T> FromRequestParts<S> for Path<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Path::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Path(value)| Self(value))
            .map_err(map_path_rejection)
    }
}

fn map_path_rejection(rejection: PathRejection) -> ApiError {
    match rejection {
        PathRejection::FailedToDeserializePathParams(err) => ApiError::new(
            ApplicationError::bad_request("INVALID_PATH", "Invalid path parameter")
                .with_detail(err.body_text()),
        ),
        PathRejection::MissingPathParams(err) => {
            ApiError::new(ApplicationError::internal_with_source(err))
        }
        other => ApiError::new(
            ApplicationError::bad_request("INVALID_PATH", "Invalid path parameter")
                .with_detail(other.body_text()),
        ),
    }
}

/// Parse-don't-validate JSON extractor: deserializes `Raw` via [`Json`] (`400`/`413`/`415`), then
/// converts `Raw -> Domain` via [`TryFrom`].
///
/// - Only domain validation failures (e.g. [`svrkit_core::ValidationErrors`]) map to `422`.
/// - Returning an [`ApplicationError`] from `TryFrom` preserves its exact HTTP status, code,
///   title, detail, and invalid parameters.
pub struct ParsedJson<Raw, Domain> {
    value: Domain,
    _raw: PhantomData<fn() -> Raw>,
}

impl<Raw, Domain: fmt::Debug> fmt::Debug for ParsedJson<Raw, Domain> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ParsedJson").field(&self.value).finish()
    }
}

impl<Raw, Domain> ParsedJson<Raw, Domain> {
    /// Unwraps the validated `Domain` value.
    #[must_use]
    pub fn into_inner(self) -> Domain {
        self.value
    }

    /// Borrows the validated `Domain` value.
    #[must_use]
    pub const fn get(&self) -> &Domain {
        &self.value
    }
}

impl<Raw, Domain> Deref for ParsedJson<Raw, Domain> {
    type Target = Domain;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<Raw, Domain> DerefMut for ParsedJson<Raw, Domain> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl<S, Raw, Domain> FromRequest<S> for ParsedJson<Raw, Domain>
where
    S: Send + Sync,
    Raw: DeserializeOwned,
    Domain: TryFrom<Raw>,
    Domain::Error: Into<ApplicationError>,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(raw) = Json::<Raw>::from_request(req, state).await?;
        let domain = Domain::try_from(raw).map_err(|err| ApiError::new(err.into()))?;
        Ok(Self {
            value: domain,
            _raw: PhantomData,
        })
    }
}
