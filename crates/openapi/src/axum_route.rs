//! Optional Axum router for serving assembly-time audited OpenAPI 3.1 / 3.2 JSON documents.

use axum::Router;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue};
use axum::response::IntoResponse;
use axum::routing::get;
use serde_json::Value;
use thiserror::Error;

use crate::audit_kernel::audit_openapi_31_with_policy;
use crate::model::{OpenApiAuditError, OpenApiAuditPolicy, PublicOpenApiPath, SecurityAuditError};
use crate::security_closure::audit_security_closure;
use svrkit_core::to_canonical_json;

pub(crate) const HEADER_NOSNIFF: HeaderName = HeaderName::from_static("x-content-type-options");

/// Errors produced while validating and mounting an OpenAPI 3.1 / 3.2 JSON document route.
#[derive(Debug, Error)]
pub enum OpenApiRouteError {
    /// Provided mount path is malformed or non-static.
    #[error("invalid OpenAPI route path `{path}`: {reason}")]
    InvalidPath { path: String, reason: &'static str },
    /// Document failed OpenAPI structural audit at assembly time.
    #[error(transparent)]
    InvalidDocument(#[from] OpenApiAuditError),
    /// Document failed OpenAPI security closure audit at assembly time.
    #[error(transparent)]
    SecurityAudit(#[from] SecurityAuditError),
    /// Failed to serialize the validated OpenAPI document into deterministic canonical JSON.
    #[error("failed to serialize canonical OpenAPI JSON: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Creates an Axum [`Router`] serving a `GET` OpenAPI 3.1 JSON document at `path`.
///
/// Audits `doc` once at assembly time via [`crate::audit_openapi_31`] using the default
/// [`OpenApiAuditPolicy`]. Non-compliant documents are rejected before the route can be mounted.
/// Compliant documents are pre-serialized once into deterministic canonical JSON and served with
/// `Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`, and
/// `X-Content-Type-Options: nosniff`.
///
/// Generic over application state `S` so it merges directly into stateful or stateless Axum
/// routers without depending on `svrkit-web`.
pub fn openapi_router<S>(path: &str, doc: &Value) -> Result<Router<S>, OpenApiRouteError>
where
    S: Clone + Send + Sync + 'static,
{
    openapi_router_with_policy(path, doc, &OpenApiAuditPolicy::default())
}

/// Creates an Axum [`Router`] serving a `GET` OpenAPI 3.1 / 3.2 JSON document at `path`, audited
/// once at assembly time against a custom [`OpenApiAuditPolicy`].
///
/// Rejects malformed mount paths or documents violating `policy` before mounting.
pub fn openapi_router_with_policy<S>(
    path: &str,
    doc: &Value,
    policy: &OpenApiAuditPolicy,
) -> Result<Router<S>, OpenApiRouteError>
where
    S: Clone + Send + Sync + 'static,
{
    build_openapi_router(path, doc, policy, None)
}

/// Creates an Axum [`Router`] serving a `GET` OpenAPI 3.1 / 3.2 JSON document at `path`,
/// running BOTH structural auditing ([`audit_openapi_31_with_policy`]) and security closure
/// verification ([`audit_security_closure`]) against `public_paths` at assembly time.
///
/// Rejects malformed mount paths, structurally invalid documents, or documents with undeclared
/// anonymous operations / redundant `public_paths` entries before the route can be mounted.
pub fn openapi_audited_router<S>(
    path: &str,
    doc: &Value,
    policy: &OpenApiAuditPolicy,
    public_paths: &[PublicOpenApiPath],
) -> Result<Router<S>, OpenApiRouteError>
where
    S: Clone + Send + Sync + 'static,
{
    build_openapi_router(path, doc, policy, Some(public_paths))
}

fn build_openapi_router<S>(
    path: &str,
    doc: &Value,
    policy: &OpenApiAuditPolicy,
    public_paths: Option<&[PublicOpenApiPath]>,
) -> Result<Router<S>, OpenApiRouteError>
where
    S: Clone + Send + Sync + 'static,
{
    validate_static_route_path(path).map_err(|reason| OpenApiRouteError::InvalidPath {
        path: path.to_owned(),
        reason,
    })?;
    audit_openapi_31_with_policy(doc, policy)?;
    if let Some(allowlist) = public_paths {
        audit_security_closure(doc, allowlist)?;
    }
    let spec_json = Bytes::from(to_canonical_json(doc)?);

    Ok(Router::new().route(
        path,
        get(move || {
            let spec_json = spec_json.clone();
            async move { json_response(spec_json) }
        }),
    ))
}

fn json_response(body: Bytes) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            ),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (HEADER_NOSNIFF, HeaderValue::from_static("nosniff")),
        ],
        body,
    )
}

pub(crate) fn validate_static_route_path(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("route path must start with `/`");
    }
    if path
        .chars()
        .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return Err("route path must not contain whitespace or control characters");
    }
    if path.contains('?') || path.contains('#') {
        return Err("route path must not contain query `?` or fragment `#`");
    }
    if path.contains("//") {
        return Err("route path must not contain empty segments (`//`)");
    }
    if path.contains('{') || path.contains('}') {
        return Err("route path must be a static path without `{` or `}` template braces");
    }
    Ok(())
}
