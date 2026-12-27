//! RFC 9728 OAuth 2.0 Protected Resource Metadata builders, `WWW-Authenticate` formatters,
//! and Axum response / router helpers.

#[cfg(feature = "axum")]
use axum::Router;
#[cfg(feature = "axum")]
use axum::body::{Body, Bytes};
#[cfg(feature = "axum")]
use axum::http::{HeaderValue, StatusCode, header};
#[cfg(feature = "axum")]
use axum::response::{IntoResponse as _, Response};
#[cfg(feature = "axum")]
use axum::routing::get;
#[cfg(feature = "axum")]
use svrkit_axum::response::ApiError;
#[cfg(feature = "axum")]
use svrkit_core::ApplicationError;

pub use crate::policy::{
    DEFAULT_BEARER_METHOD, HeaderSafetyError, MetadataValidationError, ProtectedResourceMetadata,
    ProtectedResourceMetadataBuilder, WELL_KNOWN_OAUTH_PROTECTED_RESOURCE_PREFIX,
    build_www_authenticate_bearer, is_valid_scope_list,
};

#[cfg(feature = "axum")]
fn metadata_bytes_response(bytes: Bytes) -> Response {
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Builds a `200 OK` `application/json` response with `Cache-Control: no-store` for `metadata`.
#[cfg(feature = "axum")]
#[must_use]
pub fn protected_resource_metadata_response(metadata: &ProtectedResourceMetadata) -> Response {
    match serde_json::to_vec(metadata) {
        Ok(bytes) => metadata_bytes_response(Bytes::from(bytes)),
        Err(_) => ApiError::new(ApplicationError::internal(
            "METADATA_SERIALIZATION_ERROR",
            "Failed to serialize metadata",
        ))
        .with_no_store()
        .into_response(),
    }
}

/// Constructs an Axum [`Router`] serving RFC 9728 `GET` (and `HEAD`) metadata at
/// [`ProtectedResourceMetadata::well_known_path`].
///
/// For path-bearing resources (e.g., `https://api.example.com/v1/mcp`), this automatically mounts
/// `/.well-known/oauth-protected-resource/v1/mcp` per RFC 9728 §3.1.
///
/// **Discovery boundary**: Mount this route outside Bearer authentication middleware so
/// unauthenticated OAuth clients can fetch authorization server discovery metadata after
/// receiving `401` + `WWW-Authenticate: Bearer resource_metadata="..."`.
#[cfg(feature = "axum")]
pub fn protected_resource_metadata_router<S>(metadata: ProtectedResourceMetadata) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let path = metadata.well_known_path().to_owned();
    let pre_serialized = serde_json::to_vec(&metadata).ok().map(Bytes::from);
    Router::new().route(
        &path,
        get(move || {
            let body = pre_serialized.clone();
            async move {
                match body {
                    Some(bytes) => metadata_bytes_response(bytes),
                    None => ApiError::new(ApplicationError::internal(
                        "METADATA_SERIALIZATION_ERROR",
                        "Failed to serialize metadata",
                    ))
                    .with_no_store()
                    .into_response(),
                }
            }
        }),
    )
}
