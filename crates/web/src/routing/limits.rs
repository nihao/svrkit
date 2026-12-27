//! Unified Problem-JSON request body limit (`413`), request timeout (`408`), concurrency
//! admission (`503`, backed by [`crate::layer::ConcurrencyLimitBodyLayer`]), and fallback
//! (`404`/`405` preserving RFC 9110 `Allow`) middleware.

use std::time::Duration;

use crate::layer::{
    ConcurrencyBudget, ConcurrencyLimitBodyLayer, RequestConcurrencyBudget, RequestTimedOut,
    StreamSubscriptionBudget,
};
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse as _, Response};
use http_body::Body as _;
use http_body_util::Limited;
use svrkit_core::ApplicationError;

use crate::extract::headers::PROBLEM_JSON_CONTENT_TYPE;
use crate::response::ApiError;

fn is_problem_json(response: &Response) -> bool {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .map(str::trim)
                .is_some_and(|media| media.eq_ignore_ascii_case(PROBLEM_JSON_CONTENT_TYPE))
        })
}

fn payload_too_large_response(max_bytes: usize) -> Response {
    ApiError::new(
        ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Payload Too Large")
            .with_detail(format!("Request body exceeds maximum of {max_bytes} bytes")),
    )
    .into_response()
}

fn request_timeout_response(status: StatusCode) -> Response {
    let api_error = match status {
        StatusCode::REQUEST_TIMEOUT => ApiError::new(ApplicationError::timeout(
            "REQUEST_TIMEOUT",
            "Request Timeout",
        )),
        StatusCode::GATEWAY_TIMEOUT => ApiError::new(ApplicationError::gateway_timeout(
            "GATEWAY_TIMEOUT",
            "Gateway Timeout",
        )),
        other => ApiError::new(ApplicationError::timeout(
            "REQUEST_TIMEOUT",
            "Request Timeout",
        ))
        .with_status(other),
    };
    let mut response = api_error.into_response();
    response.extensions_mut().insert(RequestTimedOut);
    response
}

async fn problem_not_found_handler() -> Response {
    ApiError::new(ApplicationError::not_found(
        "ROUTE_NOT_FOUND",
        "Route not found",
    ))
    .into_response()
}

/// Applies per-router/per-group request body byte limit returning unified `413 PAYLOAD_TOO_LARGE`
/// `application/problem+json` for both declared `Content-Length` and streaming bodies.
///
/// Overrides Axum's default 2 MiB [`DefaultBodyLimit`] so groups may configure limits smaller or
/// larger than 2 MiB (for example `64 KiB` vs `10 MiB` in the same application).
pub fn apply_body_limit_layer<S>(router: Router<S>, max_bytes: Option<usize>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    match max_bytes {
        Some(limit) => router
            .layer(DefaultBodyLimit::max(limit))
            .layer(middleware::from_fn(
                move |req: Request, next: Next| async move {
                    enforce_body_limit(limit, req, next).await
                },
            )),
        None => router.layer(DefaultBodyLimit::disable()),
    }
}

async fn enforce_body_limit(max_bytes: usize, req: Request, next: Next) -> Response {
    if let Some(content_len) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && content_len > max_bytes
    {
        return payload_too_large_response(max_bytes);
    }

    let (parts, body) = req.into_parts();
    let limited_req = Request::from_parts(parts, Body::new(Limited::new(body, max_bytes)));
    let response = next.run(limited_req).await;

    if response.status() == StatusCode::PAYLOAD_TOO_LARGE && !is_problem_json(&response) {
        return payload_too_large_response(max_bytes);
    }

    response
}

/// Applies a per-router/per-group request header timeout returning unified
/// `application/problem+json` (default `408 REQUEST_TIMEOUT`).
///
/// This timeout bounds time-to-response-headers (`next.run(req)`), not post-header response body
/// streaming duration. For SSE / long-lived streaming endpoints, disable per-router request
/// timeouts via [`crate::routing::HttpPolicyConfig::with_request_timeout`] (`None`) or size this
/// duration for handshake only, and enforce post-header idle limits via
/// [`crate::response::SseConfig::with_idle_timeout`].
pub fn apply_timeout_layer<S>(
    router: Router<S>,
    status: StatusCode,
    duration: Duration,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(middleware::from_fn(
        move |req: Request, next: Next| async move {
            match tokio::time::timeout(duration, next.run(req)).await {
                Ok(response) => response,
                Err(_) => request_timeout_response(status),
            }
        },
    ))
}

/// Applies a per-router/per-group [`ConcurrencyBudget`] admission layer backed by
/// [`crate::layer::ConcurrencyLimitBodyLayer`], returning fail-closed `503 SERVICE_NOT_READY`
/// `application/problem+json` with `Retry-After: 1` when saturated.
pub fn apply_concurrency_budget_layer<S>(
    router: Router<S>,
    budget: ConcurrencyBudget,
    acquire_timeout: Option<Duration>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .layer(ConcurrencyLimitBodyLayer::from_budget(budget).with_acquire_timeout(acquire_timeout))
}

/// Applies a dual-budget [`ConcurrencyLimitBodyLayer`] separating short request-response
/// concurrency ([`RequestConcurrencyBudget`]) from long-lived streams
/// ([`StreamSubscriptionBudget`]) while exempting `GET`/`HEAD` `/health/live` and `/health/ready`.
pub fn apply_dual_concurrency_budget_layer<S>(
    router: Router<S>,
    request_budget: RequestConcurrencyBudget,
    stream_budget: StreamSubscriptionBudget,
    acquire_timeout: Option<Duration>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(
        ConcurrencyLimitBodyLayer::new(request_budget, stream_budget)
            .with_acquire_timeout(acquire_timeout),
    )
}

/// Applies a stream-only [`StreamSubscriptionBudget`] admission layer for SSE / MCP sub-routers.
pub fn apply_stream_concurrency_budget_layer<S>(
    router: Router<S>,
    stream_budget: StreamSubscriptionBudget,
    acquire_timeout: Option<Duration>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(
        ConcurrencyLimitBodyLayer::for_streams(stream_budget).with_acquire_timeout(acquire_timeout),
    )
}

/// Applies a global immediate-reject [`ConcurrencyLimitBodyLayer`] returning `503
/// SERVICE_NOT_READY` + `Retry-After: 1` when saturated, while exempting standard `GET`/`HEAD`
/// liveness and readiness probe endpoints (`/health/live`, `/health/ready`).
pub(crate) fn apply_global_concurrency_budget_layer<S>(
    router: Router<S>,
    max_in_flight: usize,
    max_stream_subscriptions: Option<usize>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let req_budget = RequestConcurrencyBudget::new(max_in_flight);
    let layer = match max_stream_subscriptions {
        Some(max_streams) => {
            ConcurrencyLimitBodyLayer::new(req_budget, StreamSubscriptionBudget::new(max_streams))
        }
        None => ConcurrencyLimitBodyLayer::for_requests(req_budget),
    };
    router.layer(layer)
}

/// Installs unified RFC 9457 Problem-JSON fallbacks for default empty `404 ROUTE_NOT_FOUND` and
/// RFC 9110 `405 METHOD_NOT_ALLOWED` (preserving the exact `Allow` header generated by Axum).
///
/// Existing custom fallbacks or handlers that return a non-empty body or explicit `Content-Type`
/// are preserved untouched rather than overwritten.
pub fn with_problem_fallbacks<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(middleware::from_fn(normalize_fallback_responses))
}

async fn normalize_fallback_responses(req: Request, next: Next) -> Response {
    let response = next.run(req).await;

    if response.status() == StatusCode::METHOD_NOT_ALLOWED
        && !is_problem_json(&response)
        && response.headers().get(header::CONTENT_TYPE).is_none()
        && response.body().is_end_stream()
    {
        let allow_values: Vec<_> = response
            .headers()
            .get_all(header::ALLOW)
            .iter()
            .cloned()
            .collect();
        let mut problem = ApiError::new(ApplicationError::unsupported_operation(
            "METHOD_NOT_ALLOWED",
            "Method Not Allowed",
        ))
        .into_response();
        for allow in allow_values {
            problem.headers_mut().append(header::ALLOW, allow);
        }
        return problem;
    }

    // Upgrade Axum's default empty 404 without clobbering custom fallbacks or handler-produced
    // 404 responses that carry a non-empty body or explicit Content-Type.
    if response.status() == StatusCode::NOT_FOUND
        && response.headers().get(header::CONTENT_TYPE).is_none()
        && response.body().is_end_stream()
    {
        return problem_not_found_handler().await;
    }

    response
}
