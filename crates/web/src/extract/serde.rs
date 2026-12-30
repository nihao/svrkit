//! Sanitized Problem-JSON Axum 0.8 serde extractors: [`Json`], [`Query`], [`Path`], and
//! [`ParsedJson`].
//!
//! Raw `serde` / Axum rejection messages are NEVER reflected verbatim in client-facing RFC 9457
//! `detail` strings (preventing internal Rust struct/field/variant disclosure and input reflection),
//! while raw rejection errors are preserved as `.source()` on [`ApplicationError`] for server-side
//! redacted diagnostics.

use core::fmt;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use axum::body::Body;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_core::ApplicationError;

use crate::extract::body::is_length_limit_error;
use crate::response::ApiError;

/// Self-contained Problem-JSON [`axum::Json`] extractor AND responder:
/// - On extraction: maps invalid media type -> `415`, oversized body -> `413`, and
///   malformed/incompatible JSON -> sanitized `400 INVALID_JSON`.
/// - On response: serializes `T` as `application/json` and fails closed with `500` Problem JSON
///   (`Cache-Control: no-store`) if serialization fails.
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

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(bytes) => {
                let mut resp = Response::new(Body::from(bytes));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                resp
            }
            Err(err) => ApiError::new(ApplicationError::internal_with_source(err))
                .with_no_store()
                .into_response(),
        }
    }
}

fn map_json_rejection(rejection: JsonRejection) -> ApiError {
    match rejection {
        JsonRejection::MissingJsonContentType(err) => ApiError::new(
            ApplicationError::unsupported_media_type(
                "UNSUPPORTED_MEDIA_TYPE",
                "Unsupported Media Type",
            )
            .with_detail("Expected Content-Type: application/json")
            .with_source(err),
        ),
        JsonRejection::BytesRejection(bytes_rej) => {
            if bytes_rej.status() == StatusCode::PAYLOAD_TOO_LARGE
                || is_length_limit_error(&bytes_rej)
            {
                ApiError::new(
                    ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
                        .with_detail("Request body exceeds configured byte limit")
                        .with_source(bytes_rej),
                )
            } else {
                ApiError::new(
                    ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                        .with_detail("Failed to read request body")
                        .with_source(bytes_rej),
                )
            }
        }
        JsonRejection::JsonSyntaxError(err) => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail("Request body is not valid JSON")
                .with_source(err),
        ),
        JsonRejection::JsonDataError(err) => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail("Request body does not match expected JSON schema")
                .with_source(err),
        ),
        other => ApiError::new(
            ApplicationError::bad_request("INVALID_JSON", "Invalid JSON request body")
                .with_detail("Request body could not be parsed as JSON")
                .with_source(other),
        ),
    }
}

/// Local Problem-JSON [`axum::extract::Query`] extractor mapping query errors to sanitized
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
            .with_detail("Query parameters are malformed or invalid")
            .with_source(rejection),
    )
}

/// Local Problem-JSON [`axum::extract::Path`] extractor mapping path deserialization errors to
/// sanitized `400 INVALID_PATH` and route-definition mismatches to fail-closed `500`.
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
                .with_detail("Path parameter format is invalid")
                .with_source(err),
        ),
        PathRejection::MissingPathParams(err) => {
            ApiError::new(ApplicationError::internal_with_source(err))
        }
        other => ApiError::new(
            ApplicationError::bad_request("INVALID_PATH", "Invalid path parameter")
                .with_detail("Path parameter format is invalid")
                .with_source(other),
        ),
    }
}

/// Parse-don't-validate JSON extractor: deserializes `Raw` via [`Json`] (`400`/`413`/`415`), then
/// converts `Raw -> Domain` via [`TryFrom`].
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

#[cfg(test)]
mod tests {
    use crate::protocol::IdempotencyMismatchPolicy;
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use axum::routing::post;
    use serde::{Deserialize, Serialize};
    use svrkit_core::{IdempotencyPolicy, RequestDigest};
    use tower::ServiceExt as _;

    use crate::extract::RequiredIdempotencyKey;
    use crate::response::Reply;
    use crate::routing::{HttpPolicyConfig, RouterPolicyExt as _};

    use super::*;

    #[tokio::test]
    async fn json_responder_and_idempotent_extractor_work_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Debug, Serialize, Deserialize)]
        struct CreateItem {
            name: String,
        }

        let app = Router::new()
            .route(
                "/items",
                post(
                    |RequiredIdempotencyKey(key): RequiredIdempotencyKey,
                     Json(item): Json<CreateItem>| async move {
                        let sha = RequestDigest::from_canonical_json(&item)
                            .expect("canonical digest")
                            .as_str()
                            .to_owned();
                        Reply::created(serde_json::json!({
                            "op": "items.create",
                            "key": key.as_str(),
                            "sha": sha,
                            "name": item.name,
                        }))
                        .with_etag_version(1)
                        .with_location("/items/1")
                    },
                ),
            )
            .route(
                "/echo",
                post(|Json(item): Json<CreateItem>| async move { Json(item) }),
            )
            .with_http_policy({
                let mut p = HttpPolicyConfig::default();
                if let Some(ctx) = p.request_context.as_mut() {
                    ctx.http_trace = false;
                }
                p.idempotency_policy = Some(IdempotencyPolicy::REQUIRED_160_SAFE);
                p.idempotency_mismatch_policy = Some(IdempotencyMismatchPolicy::Rejected422);
                p
            });

        // Missing required Idempotency-Key -> 400
        let missing_key = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/items")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"widget"}"#))?,
            )
            .await?;
        assert_eq!(missing_key.status(), StatusCode::BAD_REQUEST);

        // Valid idempotent request extracts operation, key, sha256, and body
        let created = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/items")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("idempotency-key", "idem-123")
                    .body(Body::from(r#"{"name":"widget"}"#))?,
            )
            .await?;
        assert_eq!(created.status(), StatusCode::CREATED);
        assert_eq!(
            created.headers().get(header::ETAG),
            Some(&HeaderValue::from_static("\"v1\""))
        );
        assert_eq!(
            created.headers().get(header::LOCATION),
            Some(&HeaderValue::from_static("/items/1"))
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&to_bytes(created.into_body(), 4096).await?)?;
        assert_eq!(
            parsed.get("op").and_then(serde_json::Value::as_str),
            Some("items.create")
        );
        assert_eq!(
            parsed.get("key").and_then(serde_json::Value::as_str),
            Some("idem-123")
        );
        assert_eq!(
            parsed
                .get("sha")
                .and_then(serde_json::Value::as_str)
                .map(str::len),
            Some(64)
        );

        // Self-contained svrkit_web::Json works as BOTH extractor and responder
        let echo = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/echo")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"pong"}"#))?,
            )
            .await?;
        assert_eq!(echo.status(), StatusCode::OK);
        assert_eq!(
            echo.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/json"))
        );
        let echo_val: CreateItem =
            serde_json::from_slice(&to_bytes(echo.into_body(), 1024).await?)?;
        assert_eq!(echo_val.name, "pong");
        Ok(())
    }
}
